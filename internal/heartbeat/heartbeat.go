// Package heartbeat sends periodic liveness pings to /api/agent/heartbeat
// including real-time CPU %, RAM %, system uptime, hostname, and IP.
package heartbeat

import (
	"net"
	"os"
	"runtime"
	"time"

	gocpu  "github.com/shirou/gopsutil/v3/cpu"
	gohost "github.com/shirou/gopsutil/v3/host"
	gomem  "github.com/shirou/gopsutil/v3/mem"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/logger"
	"github.com/sec-platform/sec-agent/internal/transport"
)

const agentVersion = "1.0.0"

// Service collects metrics and sends heartbeat payloads.
type Service struct {
	client *transport.Client
	cfg    *config.Config
	log    *logger.Logger
}

// New returns a new heartbeat Service.
func New(client *transport.Client, cfg *config.Config, log *logger.Logger) *Service {
	return &Service{client: client, cfg: cfg, log: log}
}

// heartbeatPayload is the JSON body sent to /api/agent/heartbeat.
type heartbeatPayload struct {
	// Auth
	UID      string `json:"uid"`
	AgentID  string `json:"agentId"`
	Token    string `json:"token"`
	DeviceID string `json:"deviceId"`

	// Timing
	Timestamp string `json:"timestamp"`

	// Identity
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	OS       string `json:"os"`
	Status   string `json:"status"`
	Version  string `json:"version"`

	// Metrics
	CPUPercent float64 `json:"cpu_percent"`
	RAMPercent float64 `json:"ram_percent"`
	UptimeSecs uint64  `json:"uptime_secs"`
}

// Send collects live system metrics and POSTs a heartbeat to the platform.
// Called by the scheduler every 60 seconds.
func (s *Service) Send() {
	hostname, _ := os.Hostname()
	ip := primaryIP()

	// CPU — measure over 1 second sample interval
	cpuPcts, err := gocpu.Percent(1*time.Second, false)
	cpuPct := 0.0
	if err == nil && len(cpuPcts) > 0 {
		cpuPct = cpuPcts[0]
	}

	// RAM
	vmStat, err := gomem.VirtualMemory()
	ramPct := 0.0
	if err == nil {
		ramPct = vmStat.UsedPercent
	}

	// Uptime
	uptimeSecs, _ := gohost.Uptime()

	payload := heartbeatPayload{
		UID:        s.cfg.UID,
		AgentID:    s.cfg.AgentID,
		Token:      s.cfg.Token,
		DeviceID:   s.cfg.DeviceID,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Hostname:   hostname,
		IP:         ip,
		OS:         runtime.GOOS,
		Status:     "online",
		Version:    agentVersion,
		CPUPercent: cpuPct,
		RAMPercent: ramPct,
		UptimeSecs: uptimeSecs,
	}

	err = s.client.PostWithRetry(
		"/api/agent/heartbeat",
		payload,
		nil,
		3,
		10*time.Second,
	)
	if err != nil {
		s.log.Errorf("Heartbeat failed: %v", err)
		return
	}
	s.log.Infof("Heartbeat OK — CPU: %.1f%%  RAM: %.1f%%  uptime: %ds",
		cpuPct, ramPct, uptimeSecs)
}

// primaryIP returns the first non-loopback IPv4 address found.
func primaryIP() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "unknown"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ip string
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP.String()
			case *net.IPAddr:
				ip = v.IP.String()
			}
			if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
				return ip
			}
		}
	}
	return "unknown"
}
