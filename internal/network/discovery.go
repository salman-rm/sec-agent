// Package network discovers live hosts on the local subnet.
//
// Algorithm:
//  1. Parse the subnet CIDR from agent config.
//  2. Concurrently ping every host address (max 64 goroutines).
//  3. For each responding host — look up its MAC via the OS ARP cache and
//     resolve its hostname via reverse DNS.
//  4. Ship the resulting device list to /api/agent/network.
package network

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── Public types ──────────────────────────────────────────────────────────────

// Device represents one live host found on the subnet.
type Device struct {
	IP          string `json:"ip"`
	MAC         string `json:"mac,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	RespondedAt int64  `json:"respondedAt"` // Unix ms
}

// ScanResult is the payload sent to the platform.
type ScanResult struct {
	UID         string    `json:"uid"`
	AgentID     string    `json:"agentId"`
	Token       string    `json:"token"`
	Subnet      string    `json:"subnet"`
	Devices     []*Device `json:"devices"`
	ScannedAt   int64     `json:"scannedAt"`
	DurationSec float64   `json:"durationSec"`
}

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Scanner ───────────────────────────────────────────────────────────────────

// Scanner performs subnet discovery.
type Scanner struct {
	cfg         *config.Config
	client      *transport.Client
	log         Logger
	// OnDiscovery is called after each successful scan with the list of live IPs.
	OnDiscovery func(ips []string)
}

// New returns a new Scanner.
func New(cfg *config.Config, client *transport.Client, log Logger) *Scanner {
	return &Scanner{cfg: cfg, client: client, log: log}
}

// Run is called by the scheduler every 30 minutes.
func (s *Scanner) Run() {
	subnet := s.cfg.Subnet
	if subnet == "" {
		subnet = "192.168.1.0/24"
	}
	s.log.Infof("[network] scanning subnet %s …", subnet)

	start := time.Now()
	result, err := s.Scan(subnet)
	if err != nil {
		s.log.Errorf("[network] scan failed: %v", err)
		return
	}
	result.UID = s.cfg.UID
	result.AgentID = s.cfg.AgentID
	result.Token = s.cfg.Token

	err = s.client.PostWithRetry("/api/agent/network", result, nil, 3, 15*time.Second)
	if err != nil {
		s.log.Errorf("[network] POST failed : %v", err)
		return
	}
	s.log.Infof("[network] scan complete — %d device(s) in %.1fs",
		len(result.Devices), time.Since(start).Seconds())

	// Notify any registered callback with discovered IPs.
	if s.OnDiscovery != nil {
		var ips []string
		for _, d := range result.Devices {
			ips = append(ips, d.IP)
		}
		s.OnDiscovery(ips)
	}
}

// Scan pings all hosts in the CIDR subnet and returns a ScanResult.
// Up to 64 goroutines are used concurrently.
func (s *Scanner) Scan(subnet string) (*ScanResult, error) {
	start := time.Now()

	ips, err := hostsInCIDR(subnet)
	if err != nil {
		return nil, fmt.Errorf("parse CIDR %q: %w", subnet, err)
	}
	s.log.Infof("[network] pinging %d hosts …", len(ips))

	// ── Concurrently ping all hosts ──────────────────────────────────────────
	const maxWorkers = 64
	sem := make(chan struct{}, maxWorkers)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var devices []*Device

	// Populate ARP cache by pinging — then read the ARP table once at the end.
	for _, ip := range ips {
		wg.Add(1)
		sem <- struct{}{}
		go func(ipAddr string) {
			defer wg.Done()
			defer func() { <-sem }()
			if pingHost(ipAddr) {
				dev := &Device{IP: ipAddr, RespondedAt: time.Now().UnixMilli()}
				mu.Lock()
				devices = append(devices, dev)
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	// ── Enrich with ARP + reverse DNS ────────────────────────────────────────
	arpTable := readARPTable(s.log)
	for _, dev := range devices {
		if mac, ok := arpTable[dev.IP]; ok {
			dev.MAC = mac
		}
		dev.Hostname = reverseHostname(dev.IP)
	}

	return &ScanResult{
		Subnet:      subnet,
		Devices:     devices,
		ScannedAt:   start.UnixMilli(),
		DurationSec: time.Since(start).Seconds(),
	}, nil
}

// ── IP helpers ────────────────────────────────────────────────────────────────

// hostsInCIDR returns all usable host addresses in a CIDR block
// (excludes network address and broadcast for IPv4).
func hostsInCIDR(cidr string) ([]string, error) {
	ip, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []string
	for ip = ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
		addr := ip.String()
		// Skip network address (all-zero host) and broadcast (all-one host)
		if addr == ipnet.IP.String() {
			continue
		}
		if isBroadcast(ip, ipnet) {
			continue
		}
		ips = append(ips, addr)
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] != 0 {
			break
		}
	}
}

func isBroadcast(ip net.IP, ipnet *net.IPNet) bool {
	broadcast := make(net.IP, len(ip))
	for i := range ip {
		broadcast[i] = ip[i] | ^ipnet.Mask[i%len(ipnet.Mask)]
	}
	return ip.Equal(broadcast)
}

// ── Ping ──────────────────────────────────────────────────────────────────────

// pingHost returns true if the host responds to a single ICMP ping.
func pingHost(ip string) bool {
	var cmd *exec.Cmd
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	switch runtime.GOOS {
	case "windows":
		// -n 1 packet, -w 1000ms timeout
		cmd = exec.CommandContext(ctx, "ping", "-n", "1", "-w", "1000", ip)
	default:
		// -c 1 packet, -W 1s timeout
		cmd = exec.CommandContext(ctx, "ping", "-c", "1", "-W", "1", ip)
	}

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = nil

	if err := cmd.Run(); err != nil {
		return false
	}

	// Verify the output confirms a reply (avoids false positives from exit code)
	out := buf.String()
	switch runtime.GOOS {
	case "windows":
		return strings.Contains(out, "Reply from")
	default:
		return strings.Contains(out, "1 received") || strings.Contains(out, "1 packets received")
	}
}

// ── ARP cache ─────────────────────────────────────────────────────────────────

// readARPTable parses the OS ARP cache and returns a map of IP → MAC.
func readARPTable(log Logger) map[string]string {
	result := map[string]string{}

	switch runtime.GOOS {
	case "windows":
		out, err := runCmd("arp", "-a")
		if err != nil {
			log.Warnf("[network] arp -a failed: %v", err)
			return result
		}
		// Line format: "  192.168.1.1          aa-bb-cc-dd-ee-ff     dynamic"
		for _, line := range strings.Split(out, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ip := fields[0]
				mac := strings.ReplaceAll(fields[1], "-", ":")
				if net.ParseIP(ip) != nil && len(mac) == 17 {
					result[ip] = mac
				}
			}
		}

	case "linux":
		// Prefer /proc/net/arp (no external binary needed)
		data, err := os.ReadFile("/proc/net/arp")
		if err == nil {
			// Header: "IP address  HW type  Flags  HW address  Mask  Device"
			for _, line := range strings.Split(string(data), "\n")[1:] {
				fields := strings.Fields(line)
				if len(fields) >= 4 {
					ip := fields[0]
					mac := fields[3]
					if net.ParseIP(ip) != nil && mac != "00:00:00:00:00:00" {
						result[ip] = mac
					}
				}
			}
			return result
		}
		// Fallback: arp -n
		out, err := runCmd("arp", "-n")
		if err != nil {
			return result
		}
		for _, line := range strings.Split(out, "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				ip := fields[0]
				mac := fields[2]
				if net.ParseIP(ip) != nil && mac != "(incomplete)" {
					result[ip] = mac
				}
			}
		}

	default:
		out, err := runCmd("arp", "-a")
		if err == nil {
			for _, line := range strings.Split(out, "\n") {
				// BSD/macOS format: "hostname (ip) at mac on iface"
				if strings.Contains(line, " at ") {
					parts := strings.Split(line, " at ")
					if len(parts) == 2 {
						leftParts := strings.Fields(parts[0])
						ipStr := ""
						for _, p := range leftParts {
							p = strings.Trim(p, "()")
							if net.ParseIP(p) != nil {
								ipStr = p
							}
						}
						mac := strings.Fields(parts[1])[0]
						if ipStr != "" && len(mac) >= 17 {
							result[ipStr] = mac
						}
					}
				}
			}
		}
	}
	return result
}

// ── Reverse DNS ───────────────────────────────────────────────────────────────

// reverseHostname resolves ip → hostname via DNS PTR lookup.
// Returns empty string on failure (non-fatal).
func reverseHostname(ip string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
	defer cancel()
	r := &net.Resolver{}
	names, err := r.LookupAddr(ctx, ip)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}

// ── Shell helper ──────────────────────────────────────────────────────────────

func runCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var buf bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &buf
	cmd.Stderr = nil
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

var _ = fmt.Sprintf // ensure fmt is used
