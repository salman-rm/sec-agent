// Package scanner runs Nmap against each discovered network device and
// ships the results (open ports, services, versions) to the platform.
//
// Nmap must be installed on the host.  The scanner gracefully skips execution
// if the binary is not found.
//
// Schedule: every 3600 s (1 hour).
// Endpoint: POST /api/agent/scan
package scanner

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── Nmap XML types ────────────────────────────────────────────────────────────

type nmapRun struct {
	XMLName xml.Name   `xml:"nmaprun"`
	Hosts   []nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    nmapStatus    `xml:"status"`
	Addresses []nmapAddress `xml:"address"`
	Hostnames []nmapHostnamePart `xml:"hostnames>hostname"`
	Ports     nmapPorts     `xml:"ports"`
}

type nmapStatus struct {
	State string `xml:"state,attr"`
}

type nmapAddress struct {
	AddrType string `xml:"addrtype,attr"`
	Addr     string `xml:"addr,attr"`
}

type nmapHostnamePart struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type nmapPorts struct {
	Ports []nmapPort `xml:"port"`
}

type nmapPort struct {
	Protocol string      `xml:"protocol,attr"`
	PortID   int         `xml:"portid,attr"`
	State    nmapState   `xml:"state"`
	Service  nmapService `xml:"service"`
}

type nmapState struct {
	State string `xml:"state,attr"`
}

type nmapService struct {
	Name    string `xml:"name,attr"`
	Product string `xml:"product,attr"`
	Version string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
}

// ── Public types ──────────────────────────────────────────────────────────────

// PortResult holds one open port's details.
type PortResult struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	State    string `json:"state"`
	Service  string `json:"service,omitempty"`
	Product  string `json:"product,omitempty"`
	Version  string `json:"version,omitempty"`
}

// HostResult holds the scan result for one IP.
type HostResult struct {
	IP       string       `json:"ip"`
	Hostname string       `json:"hostname,omitempty"`
	Status   string       `json:"status"`
	Ports    []PortResult `json:"ports"`
}

// ScanPayload is the body sent to /api/agent/scan.
type ScanPayload struct {
	UID       string       `json:"uid"`
	AgentID   string       `json:"agentId"`
	Token     string       `json:"token"`
	Hosts     []HostResult `json:"hosts"`
	ScannedAt int64        `json:"scannedAt"`
}

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Scanner ───────────────────────────────────────────────────────────────────

// Scanner wraps nmap execution and result shipping.
type Scanner struct {
	cfg    *config.Config
	client *transport.Client
	log    Logger
	// getTargets is called at Run() time to get the current device IP list.
	// Callers should set this to a function that reads from the local network
	// discovery state (or from a shared in-memory list updated by network.Scanner).
	GetTargets func() []string
}

// New returns a new Scanner.
func New(cfg *config.Config, client *transport.Client, log Logger) *Scanner {
	return &Scanner{cfg: cfg, client: client, log: log}
}

// Run is called by the scheduler every 3600 s.
func (s *Scanner) Run() {
	// Verify nmap is available before doing any work
	if _, err := exec.LookPath("nmap"); err != nil {
		s.log.Warnf("[scanner] nmap not found — skipping scan (install nmap to enable)")
		return
	}

	targets := []string{}
	if s.GetTargets != nil {
		targets = s.GetTargets()
	}
	// Fallback: scan the configured subnet directly
	if len(targets) == 0 {
		subnet := s.cfg.Subnet
		if subnet == "" {
			subnet = "192.168.1.0/24"
		}
		targets = []string{subnet}
	}

	s.log.Infof("[scanner] nmap scanning %d target(s) …", len(targets))
	start := time.Now()

	var results []HostResult
	for _, target := range targets {
		hosts, err := nmapScan(target, s.log)
		if err != nil {
			s.log.Warnf("[scanner] nmap %s error: %v", target, err)
			continue
		}
		results = append(results, hosts...)
	}

	payload := ScanPayload{
		UID:       s.cfg.UID,
		AgentID:   s.cfg.AgentID,
		Token:     s.cfg.Token,
		Hosts:     results,
		ScannedAt: start.UnixMilli(),
	}

	err := s.client.PostWithRetry("/api/agent/scan", payload, nil, 3, 15*time.Second)
	if err != nil {
		s.log.Errorf("[scanner] POST failed : %v", err)
		return
	}
	s.log.Infof("[scanner] scan complete — %d host(s) in %.1fs",
		len(results), time.Since(start).Seconds())
}

// ── Nmap execution ────────────────────────────────────────────────────────────

// nmapScan runs nmap against a single target (IP or CIDR) and parses XML output.
// Flags used:
//   -sV          : version detection
//   --top-ports 100 : scan top 100 most common ports (fast + effective)
//   -T4          : aggressive timing (good on LAN)
//   -oX -        : output XML to stdout
//   --open       : only show open ports
func nmapScan(target string, log Logger) ([]HostResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	args := []string{
		"-sV",
		"--top-ports", "100",
		"-T4",
		"--open",
		"-oX", "-",
		target,
	}
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "nmap", args...)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		// nmap exits 0 even if no hosts are up; non-zero usually means an error
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = err.Error()
		}
		return nil, fmt.Errorf("nmap: %s", errMsg)
	}

	return parseNmapXML(stdout.Bytes())
}

// parseNmapXML decodes nmap's XML output into HostResults.
func parseNmapXML(data []byte) ([]HostResult, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("parse XML: %w", err)
	}

	var results []HostResult
	for _, h := range run.Hosts {
		if h.Status.State != "up" {
			continue
		}
		hr := HostResult{Status: h.Status.State}
		for _, addr := range h.Addresses {
			if addr.AddrType == "ipv4" {
				hr.IP = addr.Addr
			}
		}
		for _, hn := range h.Hostnames {
			if hn.Type == "PTR" || hr.Hostname == "" {
				hr.Hostname = hn.Name
			}
		}
		for _, p := range h.Ports.Ports {
			if p.State.State != "open" {
				continue
			}
			version := p.Service.Version
			if p.Service.ExtraInfo != "" && version != "" {
				version += " (" + p.Service.ExtraInfo + ")"
			}
			hr.Ports = append(hr.Ports, PortResult{
				Port:     p.PortID,
				Protocol: p.Protocol,
				State:    p.State.State,
				Service:  p.Service.Name,
				Product:  p.Service.Product,
				Version:  version,
			})
		}
		results = append(results, hr)
	}
	return results, nil
}
