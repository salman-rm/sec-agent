// Package ioc performs Indicator of Compromise enrichment on discovered network
// devices using the AbuseIPDB v2 API.
//
// After each network discovery run, the scanner passes the live IP list to
// this engine.  Each non-RFC1918 IP is checked against AbuseIPDB.  Any IP
// with abuseConfidenceScore > 50 triggers an incident report shipped to the
// platform.
//
// Private / reserved IP ranges are skipped automatically — no point checking
// 192.168.x.x or 10.x.x.x against a public abuse database.
//
// Schedule: triggered by network.Scanner.OnDiscovery callback (not a fixed interval).
// Endpoint: POST /api/agent/ioc-alert
package ioc

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── AbuseIPDB response types ──────────────────────────────────────────────────

type abuseResponse struct {
	Data abuseData `json:"data"`
}

type abuseData struct {
	IPAddress            string `json:"ipAddress"`
	AbuseConfidenceScore int    `json:"abuseConfidenceScore"`
	CountryCode          string `json:"countryCode"`
	UsageType            string `json:"usageType"`
	ISP                  string `json:"isp"`
	Domain               string `json:"domain"`
	TotalReports         int    `json:"totalReports"`
	LastReportedAt       string `json:"lastReportedAt"`
}

// ── Public types ──────────────────────────────────────────────────────────────

// IOCHit is one confirmed malicious IP.
type IOCHit struct {
	IP              string `json:"ip"`
	ConfidenceScore int    `json:"confidenceScore"`
	CountryCode     string `json:"countryCode"`
	ISP             string `json:"isp"`
	Domain          string `json:"domain"`
	TotalReports    int    `json:"totalReports"`
	LastReportedAt  string `json:"lastReportedAt"`
	DetectedAt      int64  `json:"detectedAt"`
}

// AlertPayload is the body sent to /api/agent/ioc-alert.
type AlertPayload struct {
	UID         string   `json:"uid"`
	AgentID     string   `json:"agentId"`
	Token       string   `json:"token"`
	Hits        []IOCHit `json:"hits"`
	ScannedIPs  int      `json:"scannedIPs"`
	AlertedAt   int64    `json:"alertedAt"`
}

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Engine ────────────────────────────────────────────────────────────────────

// Engine checks discovered IPs for IOC hits.
type Engine struct {
	cfg        *config.Config
	client     *transport.Client
	httpClient *http.Client
	log        Logger
	// Threshold: minimum AbuseIPDB confidence score to trigger an alert.
	Threshold int
}

// New returns a new Engine.
// apiKey is the AbuseIPDB API key (stored in agent config as abuseipdb_key).
func New(cfg *config.Config, client *transport.Client, log Logger) *Engine {
	return &Engine{
		cfg:       cfg,
		client:    client,
		log:       log,
		Threshold: 50,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}
}

// CheckDevices checks a list of IPs and POSTs any hits to the platform.
// Called by the network discovery callback after each sweep.
func (e *Engine) CheckDevices(ips []string) {
	if e.cfg.AbuseIPDBKey == "" {
		e.log.Warnf("[ioc] AbuseIPDB key not configured — skipping IOC check")
		return
	}

	// Filter to public IPs only (skip RFC1918 + loopback)
	public := filterPublic(ips)
	if len(public) == 0 {
		e.log.Infof("[ioc] all %d IPs are private — nothing to check", len(ips))
		return
	}

	e.log.Infof("[ioc] checking %d public IP(s) against AbuseIPDB …", len(public))

	var hits []IOCHit
	for _, ip := range public {
		data, err := e.checkIP(ip)
		if err != nil {
			e.log.Warnf("[ioc] check %s failed: %v", ip, err)
			continue
		}
		if data.AbuseConfidenceScore >= e.Threshold {
			hit := IOCHit{
				IP:              ip,
				ConfidenceScore: data.AbuseConfidenceScore,
				CountryCode:     data.CountryCode,
				ISP:             data.ISP,
				Domain:          data.Domain,
				TotalReports:    data.TotalReports,
				LastReportedAt:  data.LastReportedAt,
				DetectedAt:      time.Now().UnixMilli(),
			}
			hits = append(hits, hit)
			e.log.Warnf("[ioc] IOC HIT: %s score=%d ISP=%s", ip, data.AbuseConfidenceScore, data.ISP)
		}
	}

	if len(hits) == 0 {
		e.log.Infof("[ioc] no IOC hits (checked %d IPs)", len(public))
		return
	}

	payload := AlertPayload{
		UID:        e.cfg.UID,
		AgentID:    e.cfg.AgentID,
		Token:      e.cfg.Token,
		Hits:       hits,
		ScannedIPs: len(public),
		AlertedAt:  time.Now().UnixMilli(),
	}

	err := e.client.PostWithRetry("/api/agent/ioc-alert", payload, nil, 3, 10*time.Second)
	if err != nil {
		e.log.Errorf("[ioc] POST failed : %v", err)
		return
	}
	e.log.Infof("[ioc] %d IOC alert(s) sent to platform", len(hits))
}

// checkIP calls the AbuseIPDB v2 /check endpoint for one IP.
func (e *Engine) checkIP(ip string) (*abuseData, error) {
	url := fmt.Sprintf("https://api.abuseipdb.com/api/v2/check?ipAddress=%s&maxAgeInDays=90", ip)
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Key", e.cfg.AbuseIPDBKey)
	req.Header.Set("Accept", "application/json")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("AbuseIPDB HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result abuseResponse
	if err := json.Unmarshal(body, &result); err != nil {
		return nil, fmt.Errorf("parse response: %w", err)
	}
	return &result.Data, nil
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// privateRanges holds all RFC1918 + loopback + link-local blocks.
var privateRanges []*net.IPNet

func init() {
	for _, cidr := range []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
	} {
		_, block, _ := net.ParseCIDR(cidr)
		if block != nil {
			privateRanges = append(privateRanges, block)
		}
	}
}

func isPrivate(ip net.IP) bool {
	for _, block := range privateRanges {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

func filterPublic(ips []string) []string {
	var out []string
	for _, s := range ips {
		ip := net.ParseIP(strings.TrimSpace(s))
		if ip == nil || isPrivate(ip) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// Keep bytes import used
