// Package inventory collects a full hardware + software snapshot of the host.
//
// Collected data (cross-platform, Windows + Linux):
//   - Hostname, OS family, version, build number
//   - CPU model + core/thread counts
//   - RAM total + available
//   - Disk partitions — total + free per mount
//   - Network interfaces — name, MAC, IPs
//   - Installed software (Windows: registry Uninstall keys via PowerShell;
//                         Linux: dpkg-query or rpm -qa)
//   - Running browsers (chrome, firefox, edge)
//   - Antivirus status (Windows: Get-MpComputerStatus; Linux: clamav check)
//   - Firewall status (Windows: netsh; Linux: ufw/iptables)
//   - Machine serial number (Windows: wmic bios; Linux: dmidecode)
package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	gCPU  "github.com/shirou/gopsutil/v3/cpu"
	gDisk "github.com/shirou/gopsutil/v3/disk"
	gMem  "github.com/shirou/gopsutil/v3/mem"
	gProc "github.com/shirou/gopsutil/v3/process"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── Public types ──────────────────────────────────────────────────────────────

// CPUInfo holds processor details.
type CPUInfo struct {
	Model   string  `json:"model"`
	Cores   int     `json:"physicalCores"`
	Threads int     `json:"logicalCores"`
	UsagePct float64 `json:"usagePct"`
}

// RAMInfo holds memory details in gibibytes.
type RAMInfo struct {
	TotalGB     float64 `json:"totalGB"`
	AvailableGB float64 `json:"availableGB"`
	UsedPct     float64 `json:"usedPct"`
}

// DiskInfo holds per-partition storage details.
type DiskInfo struct {
	Mount   string  `json:"mount"`
	TotalGB float64 `json:"totalGB"`
	FreeGB  float64 `json:"freeGB"`
	UsedPct float64 `json:"usedPct"`
}

// NetInterface holds one network adapter.
type NetInterface struct {
	Name string   `json:"name"`
	MAC  string   `json:"mac"`
	IPs  []string `json:"ips"`
}

// SoftwareEntry is one installed application.
type SoftwareEntry struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Publisher string `json:"publisher,omitempty"`
}

// AntivirusInfo captures AV status (Windows Defender / ClamAV).
type AntivirusInfo struct {
	Enabled            bool   `json:"enabled"`
	RealTimeProtection bool   `json:"realTimeProtection"`
	SignatureDate      string `json:"signatureDate,omitempty"`
	ProductName        string `json:"productName,omitempty"`
}

// FirewallInfo captures per-profile firewall state.
type FirewallInfo struct {
	Enabled bool              `json:"enabled"`
	Profiles map[string]bool  `json:"profiles,omitempty"` // domain/private/public
}

// Payload is the full inventory snapshot sent to the platform.
type Payload struct {
	UID          string          `json:"uid"`
	AgentID      string          `json:"agentId"`
	Token        string          `json:"token"`
	Hostname     string          `json:"hostname"`
	OS           string          `json:"os"`
	OSVersion    string          `json:"osVersion"`
	BuildNumber  string          `json:"buildNumber"`
	Architecture string          `json:"architecture"`
	CPU          CPUInfo         `json:"cpu"`
	RAM          RAMInfo         `json:"ram"`
	Disks        []DiskInfo      `json:"disks"`
	Interfaces   []NetInterface  `json:"interfaces"`
	Software     []SoftwareEntry `json:"installedSoftware"`
	Browsers     []string        `json:"runningBrowsers"`
	Antivirus    AntivirusInfo   `json:"antivirus"`
	Firewall     FirewallInfo    `json:"firewall"`
	SerialNumber string          `json:"serialNumber"`
	CollectedAt  int64           `json:"collectedAt"`
}

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Collector ─────────────────────────────────────────────────────────────────

// Collector gathers host inventory and ships it to the platform.
type Collector struct {
	cfg    *config.Config
	client *transport.Client
	log    Logger
}

// New returns a new Collector.
func New(cfg *config.Config, client *transport.Client, log Logger) *Collector {
	return &Collector{cfg: cfg, client: client, log: log}
}

// Run is called by the scheduler — collects inventory and POSTs it.
func (c *Collector) Run() {
	c.log.Infof("[inventory] collecting host snapshot ...")
	p := c.collect()
	err := c.client.PostWithRetry("/api/agent/inventory", p, nil, 3, 15*time.Second)
	if err != nil {
		c.log.Errorf("[inventory] POST failed : %v", err)
		return
	}
	c.log.Infof("[inventory] sent OK — software=%d disks=%d", len(p.Software), len(p.Disks))
}

// collect builds the full Payload from the current host.
func (c *Collector) collect() Payload {
	p := Payload{
		UID:         c.cfg.UID,
		AgentID:     c.cfg.AgentID,
		Token:       c.cfg.Token,
		CollectedAt: time.Now().UnixMilli(),
		Architecture: runtime.GOARCH,
	}

	p.Hostname, _ = os.Hostname()
	p.OS = runtime.GOOS
	p.OSVersion, p.BuildNumber = osVersion()
	p.CPU = collectCPU()
	p.RAM = collectRAM()
	p.Disks = collectDisks()
	p.Interfaces = collectInterfaces()
	p.Software = collectSoftware(c.log)
	p.Browsers = collectBrowsers(c.log)
	p.Antivirus = collectAntivirus(c.log)
	p.Firewall = collectFirewall(c.log)
	p.SerialNumber = collectSerial(c.log)

	return p
}

// ── CPU ───────────────────────────────────────────────────────────────────────

func collectCPU() CPUInfo {
	info := CPUInfo{}

	if infos, err := gCPU.Info(); err == nil && len(infos) > 0 {
		info.Model = infos[0].ModelName
	}
	if n, err := gCPU.Counts(false); err == nil {
		info.Cores = n
	}
	if n, err := gCPU.Counts(true); err == nil {
		info.Threads = n
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if pcts, err := gCPU.PercentWithContext(ctx, 0, false); err == nil && len(pcts) > 0 {
		info.UsagePct = round2(pcts[0])
	}
	return info
}

// ── RAM ───────────────────────────────────────────────────────────────────────

func collectRAM() RAMInfo {
	v, err := gMem.VirtualMemory()
	if err != nil {
		return RAMInfo{}
	}
	return RAMInfo{
		TotalGB:     round2(float64(v.Total) / (1 << 30)),
		AvailableGB: round2(float64(v.Available) / (1 << 30)),
		UsedPct:     round2(v.UsedPercent),
	}
}

// ── Disks ─────────────────────────────────────────────────────────────────────

func collectDisks() []DiskInfo {
	parts, err := gDisk.Partitions(false)
	if err != nil {
		return nil
	}
	var out []DiskInfo
	for _, p := range parts {
		usage, err := gDisk.Usage(p.Mountpoint)
		if err != nil {
			continue
		}
		out = append(out, DiskInfo{
			Mount:   p.Mountpoint,
			TotalGB: round2(float64(usage.Total) / (1 << 30)),
			FreeGB:  round2(float64(usage.Free) / (1 << 30)),
			UsedPct: round2(usage.UsedPercent),
		})
	}
	return out
}

// ── Network interfaces ────────────────────────────────────────────────────────

func collectInterfaces() []NetInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []NetInterface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		ni := NetInterface{
			Name: iface.Name,
			MAC:  iface.HardwareAddr.String(),
		}
		addrs, _ := iface.Addrs()
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip != nil && !ip.IsLoopback() {
				ni.IPs = append(ni.IPs, ip.String())
			}
		}
		if ni.MAC != "" || len(ni.IPs) > 0 {
			out = append(out, ni)
		}
	}
	return out
}

// ── OS version ────────────────────────────────────────────────────────────────

func osVersion() (version, build string) {
	switch runtime.GOOS {
	case "windows":
		out, err := runCmd("cmd", "/C", "ver")
		if err == nil {
			v := strings.TrimSpace(strings.ReplaceAll(out, "Microsoft Windows [Version ", ""))
			v = strings.TrimSuffix(v, "]")
			parts := strings.Split(v, ".")
			if len(parts) >= 4 {
				version = strings.Join(parts[:3], ".")
				build = parts[3]
			} else {
				version = strings.TrimSpace(v)
			}
		}
	case "linux":
		// Try /etc/os-release
		data, err := os.ReadFile("/etc/os-release")
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "PRETTY_NAME=") {
					version = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				}
				if strings.HasPrefix(line, "VERSION_ID=") {
					build = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"`)
				}
			}
		}
		if version == "" {
			out, _ := runCmd("uname", "-r")
			version = strings.TrimSpace(out)
		}
	case "darwin":
		out, _ := runCmd("sw_vers", "-productVersion")
		version = strings.TrimSpace(out)
	}
	return
}

// ── Installed software ────────────────────────────────────────────────────────

func collectSoftware(log Logger) []SoftwareEntry {
	switch runtime.GOOS {
	case "windows":
		return softwareWindows(log)
	case "linux":
		return softwareLinux(log)
	default:
		return nil
	}
}

func softwareWindows(log Logger) []SoftwareEntry {
	// PowerShell query: both 64-bit and 32-bit uninstall keys
	script := `
$paths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$apps = $paths | ForEach-Object {
  if (Test-Path $_) { Get-ItemProperty $_ }
} | Where-Object { $_.DisplayName -ne $null -and $_.DisplayName -ne '' } |
  Select-Object DisplayName, DisplayVersion, Publisher |
  Sort-Object DisplayName -Unique
ConvertTo-Json -InputObject @($apps) -Compress
`
	out, err := runPS(script)
	if err != nil {
		log.Warnf("[inventory] software query failed: %v", err)
		return nil
	}
	var raw []struct {
		DisplayName    string `json:"DisplayName"`
		DisplayVersion string `json:"DisplayVersion"`
		Publisher      string `json:"Publisher"`
	}
	if err := json.Unmarshal([]byte(cleanUTF8(out)), &raw); err != nil {
		return nil
	}
	out2 := make([]SoftwareEntry, 0, len(raw))
	for _, r := range raw {
		if r.DisplayName != "" {
			out2 = append(out2, SoftwareEntry{
				Name:      r.DisplayName,
				Version:   r.DisplayVersion,
				Publisher: r.Publisher,
			})
		}
	}
	return out2
}

func softwareLinux(log Logger) []SoftwareEntry {
	// Try dpkg first
	out, err := runCmd("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n")
	if err == nil {
		return parseTabSoftware(out)
	}
	// Fallback to rpm
	out, err = runCmd("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}\t%{VENDOR}\n")
	if err == nil {
		return parseTabSoftware(out)
	}
	return nil
}

func parseTabSoftware(out string) []SoftwareEntry {
	var entries []SoftwareEntry
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "\t", 3)
		if len(parts) < 1 || parts[0] == "" {
			continue
		}
		e := SoftwareEntry{Name: parts[0]}
		if len(parts) > 1 {
			e.Version = parts[1]
		}
		if len(parts) > 2 {
			e.Publisher = parts[2]
		}
		entries = append(entries, e)
	}
	return entries
}

// ── Running browsers ──────────────────────────────────────────────────────────

func collectBrowsers(log Logger) []string {
	knownBrowsers := map[string]string{
		"chrome.exe":       "Chrome",
		"chrome":           "Chrome",
		"firefox.exe":      "Firefox",
		"firefox":          "Firefox",
		"msedge.exe":       "Edge",
		"msedge":           "Edge",
		"brave.exe":        "Brave",
		"brave":            "Brave",
		"opera.exe":        "Opera",
		"opera":            "Opera",
		"iexplore.exe":     "Internet Explorer",
		"safari":           "Safari",
	}
	procs, err := gProc.Processes()
	if err != nil {
		log.Warnf("[inventory] process list failed: %v", err)
		return nil
	}
	seen := map[string]bool{}
	for _, p := range procs {
		name, _ := p.Name()
		lower := strings.ToLower(strings.TrimSpace(name))
		if browser, ok := knownBrowsers[lower]; ok {
			seen[browser] = true
		}
	}
	var result []string
	for b := range seen {
		result = append(result, b)
	}
	return result
}

// ── Antivirus ─────────────────────────────────────────────────────────────────

func collectAntivirus(log Logger) AntivirusInfo {
	switch runtime.GOOS {
	case "windows":
		return antivirusWindows(log)
	case "linux":
		return antivirusLinux(log)
	default:
		return AntivirusInfo{}
	}
}

func antivirusWindows(log Logger) AntivirusInfo {
	script := `
try {
  $s = Get-MpComputerStatus -ErrorAction Stop
  @{
    AMServiceEnabled        = [bool]$s.AMServiceEnabled
    RealTimeProtectionEnabled = [bool]$s.RealTimeProtectionEnabled
    AntispywareSignatureLastUpdated = $s.AntispywareSignatureLastUpdated.ToString("yyyy-MM-dd")
  } | ConvertTo-Json -Compress
} catch {
  '{"AMServiceEnabled":false,"RealTimeProtectionEnabled":false,"AntispywareSignatureLastUpdated":""}'
}
`
	out, err := runPS(script)
	if err != nil {
		log.Warnf("[inventory] antivirus query failed: %v", err)
		return AntivirusInfo{ProductName: "Unknown"}
	}
	var raw struct {
		AMServiceEnabled                  bool   `json:"AMServiceEnabled"`
		RealTimeProtectionEnabled         bool   `json:"RealTimeProtectionEnabled"`
		AntispywareSignatureLastUpdated   string `json:"AntispywareSignatureLastUpdated"`
	}
	if err := json.Unmarshal([]byte(cleanUTF8(out)), &raw); err != nil {
		return AntivirusInfo{ProductName: "Windows Defender"}
	}
	return AntivirusInfo{
		ProductName:        "Windows Defender",
		Enabled:            raw.AMServiceEnabled,
		RealTimeProtection: raw.RealTimeProtectionEnabled,
		SignatureDate:      raw.AntispywareSignatureLastUpdated,
	}
}

func antivirusLinux(log Logger) AntivirusInfo {
	// Check for ClamAV
	_, err := exec.LookPath("clamscan")
	if err != nil {
		return AntivirusInfo{ProductName: "None detected"}
	}
	out, _ := runCmd("clamd", "--version")
	return AntivirusInfo{
		ProductName: "ClamAV",
		Enabled:     true,
		SignatureDate: strings.TrimSpace(out),
	}
}

// ── Firewall ──────────────────────────────────────────────────────────────────

func collectFirewall(log Logger) FirewallInfo {
	switch runtime.GOOS {
	case "windows":
		return firewallWindows(log)
	case "linux":
		return firewallLinux(log)
	default:
		return FirewallInfo{}
	}
}

func firewallWindows(log Logger) FirewallInfo {
	out, err := runCmd("netsh", "advfirewall", "show", "allprofiles", "state")
	if err != nil {
		log.Warnf("[inventory] firewall query failed: %v", err)
		return FirewallInfo{}
	}
	profiles := map[string]bool{}
	anyOn := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		// Lines like: "State                                 ON"
		if strings.HasPrefix(strings.ToLower(line), "state") {
			on := strings.Contains(strings.ToUpper(line), "ON")
			// Figure out which profile this belongs to by looking at prior lines
			// Simple heuristic: count occurrences
			if on {
				anyOn = true
			}
		}
		if strings.Contains(strings.ToLower(line), "domain profile") {
			profiles["domain"] = false
		}
		if strings.Contains(strings.ToLower(line), "private profile") {
			profiles["private"] = false
		}
		if strings.Contains(strings.ToLower(line), "public profile") {
			profiles["public"] = false
		}
	}
	// Re-parse properly: find profile name then its State
	currentProfile := ""
	for _, line := range strings.Split(out, "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		if strings.HasSuffix(lower, "domain profile settings:") {
			currentProfile = "domain"
		} else if strings.HasSuffix(lower, "private profile settings:") {
			currentProfile = "private"
		} else if strings.HasSuffix(lower, "public profile settings:") {
			currentProfile = "public"
		} else if strings.HasPrefix(lower, "state") && currentProfile != "" {
			profiles[currentProfile] = strings.Contains(strings.ToUpper(line), "ON")
		}
	}
	return FirewallInfo{Enabled: anyOn, Profiles: profiles}
}

func firewallLinux(log Logger) FirewallInfo {
	// Try ufw
	out, err := runCmd("ufw", "status")
	if err == nil {
		active := strings.Contains(strings.ToLower(out), "status: active")
		return FirewallInfo{Enabled: active}
	}
	// Try firewalld
	out, err = runCmd("firewall-cmd", "--state")
	if err == nil {
		return FirewallInfo{Enabled: strings.TrimSpace(out) == "running"}
	}
	// Check iptables for non-default rules
	out, err = runCmd("iptables", "-L", "-n")
	if err == nil {
		// If there are rules beyond the default ACCEPT, firewall is active
		lines := strings.Split(out, "\n")
		ruleCount := 0
		for _, l := range lines {
			if strings.HasPrefix(l, "ACCEPT") || strings.HasPrefix(l, "DROP") || strings.HasPrefix(l, "REJECT") {
				ruleCount++
			}
		}
		return FirewallInfo{Enabled: ruleCount > 0}
	}
	return FirewallInfo{}
}

// ── Serial number ─────────────────────────────────────────────────────────────

func collectSerial(log Logger) string {
	switch runtime.GOOS {
	case "windows":
		out, err := runCmd("wmic", "bios", "get", "SerialNumber", "/format:list")
		if err != nil {
			log.Warnf("[inventory] serial query failed: %v", err)
			return ""
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "SerialNumber=") {
				return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "SerialNumber="))
			}
		}
	case "linux":
		out, err := runCmd("dmidecode", "-s", "system-serial-number")
		if err == nil {
			return strings.TrimSpace(out)
		}
		// Try reading from sysfs
		data, err := os.ReadFile("/sys/class/dmi/id/product_serial")
		if err == nil {
			return strings.TrimSpace(string(data))
		}
	case "darwin":
		out, err := runCmd("system_profiler", "SPHardwareDataType")
		if err == nil {
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, "Serial Number") {
					parts := strings.SplitN(line, ":", 2)
					if len(parts) == 2 {
						return strings.TrimSpace(parts[1])
					}
				}
			}
		}
	}
	return ""
}

// ── Helpers ───────────────────────────────────────────────────────────────────

// runCmd runs a command with a 30-second timeout and returns stdout.
func runCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var buf bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout = &buf
	cmd.Stderr = nil // discard stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// runPS runs a PowerShell script and returns stdout.
func runPS(script string) (string, error) {
	return runCmd("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
}

// round2 rounds a float to 2 decimal places.
func round2(f float64) float64 {
	return float64(int(f*100+0.5)) / 100
}

// cleanUTF8 removes invalid UTF-8 sequences and BOM.
func cleanUTF8(s string) string {
	s = strings.TrimPrefix(s, "\xef\xbb\xbf") // BOM
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
	return strings.TrimSpace(s)
}

// ── Ensure gProc import isn't unused on unsupported build ────────────────────
var _ = fmt.Sprintf
var _ = gProc.NewProcess
