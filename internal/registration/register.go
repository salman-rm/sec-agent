// Package registration handles first-run device registration with the
// SEC platform.
//
// Flow:
//  1. Generate a UUID for this device (stored in config for all future runs).
//  2. Collect hostname, OS, IP, MAC, architecture.
//  3. POST to /api/agent/register using the existing agentId + token for auth.
//  4. Platform records the device metadata and returns { ok, agentId, token }.
//  5. Caller persists the (possibly updated) token and deviceId to config.
package registration

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"time"

	"github.com/google/uuid"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/logger"
	"github.com/sec-platform/sec-agent/internal/transport"
)

const agentVersion = "1.0.0"

// Registrar sends the first-run registration request to the platform.
type Registrar struct {
	client *transport.Client
	log    *logger.Logger
}

// New returns a new Registrar.
func New(client *transport.Client, log *logger.Logger) *Registrar {
	return &Registrar{client: client, log: log}
}

// registerRequest is the JSON body sent to /api/agent/register.
type registerRequest struct {
	UID          string `json:"uid"`
	AgentID      string `json:"agentId"`
	Token        string `json:"token"`
	DeviceID     string `json:"deviceId"`
	Hostname     string `json:"hostname"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	IP           string `json:"ip"`
	MAC          string `json:"mac"`
	AgentVersion string `json:"agentVersion"`
	RegisteredAt string `json:"registeredAt"`
}

// registerResponse is decoded from the platform's 200 response.
type registerResponse struct {
	OK      bool   `json:"ok"`
	AgentID string `json:"agentId"`
	Token   string `json:"token"`
}

// Register performs first-run registration and returns the values to persist
// in config:  deviceID, agentID, token.
// If the platform does not return a new agentId / token the existing values
// from cfg are returned unchanged.
func (r *Registrar) Register(cfg *config.Config) (deviceID, agentID, token string, err error) {
	deviceID = uuid.New().String()
	hostname, _ := os.Hostname()
	ip, mac := primaryNetworkInfo()

	body := registerRequest{
		UID:          cfg.UID,
		AgentID:      cfg.AgentID,
		Token:        cfg.Token,
		DeviceID:     deviceID,
		Hostname:     hostname,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		IP:           ip,
		MAC:          mac,
		AgentVersion: agentVersion,
		RegisteredAt: time.Now().UTC().Format(time.RFC3339),
	}

	r.log.Infof("Registering — deviceId=%s  hostname=%s  ip=%s", deviceID, hostname, ip)

	var result registerResponse
	err = r.client.PostWithRetry("/api/agent/register", body, &result, 3, 10*time.Second)
	if err != nil {
		return "", "", "", fmt.Errorf("register POST: %w", err)
	}

	// Use platform-returned values if provided; fall back to existing config.
	agentID = cfg.AgentID
	if result.AgentID != "" {
		agentID = result.AgentID
	}
	token = cfg.Token
	if result.Token != "" {
		token = result.Token
	}

	r.log.Infof("Registration OK — agentId=%s", agentID)
	return deviceID, agentID, token, nil
}

// primaryNetworkInfo returns the first non-loopback IPv4 address and its
// hardware (MAC) address.
func primaryNetworkInfo() (ip, mac string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "unknown", "unknown"
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ipStr string
			switch v := addr.(type) {
			case *net.IPNet:
				ipStr = v.IP.String()
			case *net.IPAddr:
				ipStr = v.IP.String()
			}
			if ipStr == "" || ipStr == "127.0.0.1" || ipStr == "::1" {
				continue
			}
			// Prefer IPv4
			if net.ParseIP(ipStr).To4() != nil {
				return ipStr, iface.HardwareAddr.String()
			}
		}
	}
	return "unknown", "unknown"
}
