// Package monitor implements four continuous monitoring engines:
//
//  1. Processes  — lists running processes, flags suspicious names.
//                  Runs every 300 s → POST /api/agent/processes
//
//  2. Logins     — reads recent login events from the OS event log.
//                  Runs every 300 s → POST /api/agent/logins
//
//  3. File Integrity (FIM) — computes SHA-256 of sensitive files, compares
//                  against a baseline stored in sec_agent_baseline.json.
//                  Ships changed files only.
//                  Runs every 900 s → POST /api/agent/integrity
//
//  4. USB (Windows only) — detects newly inserted removable drives.
//                  Runs every 60 s → POST /api/agent/usb
package monitor

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	gProc "github.com/shirou/gopsutil/v3/process"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Monitor ───────────────────────────────────────────────────────────────────

// Monitor holds all four monitoring engines.
type Monitor struct {
	cfg          *config.Config
	client       *transport.Client
	log          Logger
	baselinePath string
	// usb tracking: set of drive IDs seen at last check
	seenDrives   map[string]bool
}

// New returns a new Monitor.
func New(cfg *config.Config, client *transport.Client, log Logger) *Monitor {
	return &Monitor{
		cfg:          cfg,
		client:       client,
		log:          log,
		baselinePath: "sec_agent_baseline.json",
		seenDrives:   map[string]bool{},
	}
}

// ═══════════════════════════════════════════════════════════════════════════════
//  1. PROCESSES
// ═══════════════════════════════════════════════════════════════════════════════

// suspiciousNames is a static list of process names associated with malware,
// hacking tools, and remote-access trojans.
var suspiciousNames = map[string]string{
	"mimikatz.exe":    "credential harvester",
	"wce.exe":         "credential harvester",
	"pwdump.exe":      "credential harvester",
	"fgdump.exe":      "credential harvester",
	"psexec.exe":      "lateral movement tool",
	"nc.exe":          "netcat",
	"ncat.exe":        "netcat",
	"netcat.exe":      "netcat",
	"meterpreter.exe": "metasploit",
	"beacon.exe":      "cobalt strike",
	"cobaltstrike.exe":"cobalt strike",
	"nmap.exe":        "network scanner",
	"masscan.exe":     "network scanner",
	"wireshark.exe":   "packet sniffer",
	"tshark.exe":      "packet sniffer",
	"procdump.exe":    "memory dumper",
	"dumpert.exe":     "memory dumper",
	"lazagne.exe":     "password stealer",
	"sharphound.exe":  "AD recon",
	"bloodhound.exe":  "AD recon",
}

// ProcessEntry holds info about one running process.
type ProcessEntry struct {
	PID       int32   `json:"pid"`
	Name      string  `json:"name"`
	Exe       string  `json:"exe,omitempty"`
	Username  string  `json:"username,omitempty"`
	CPUPct    float64 `json:"cpuPct,omitempty"`
	MemoryMB  float32 `json:"memoryMB,omitempty"`
	Suspicious bool   `json:"suspicious"`
	ThreatNote string `json:"threatNote,omitempty"`
}

// ProcessPayload is the body sent to /api/agent/processes.
type ProcessPayload struct {
	UID          string         `json:"uid"`
	AgentID      string         `json:"agentId"`
	Token        string         `json:"token"`
	Processes    []ProcessEntry `json:"processes"`
	Suspicious   []ProcessEntry `json:"suspicious"`
	CollectedAt  int64          `json:"collectedAt"`
}

// RunProcesses collects the process list and ships it.
func (m *Monitor) RunProcesses() {
	procs, err := gProc.Processes()
	if err != nil {
		m.log.Warnf("[monitor/processes] list failed: %v", err)
		return
	}

	var entries []ProcessEntry
	var suspicious []ProcessEntry

	for _, p := range procs {
		name, _ := p.Name()
		exe, _ := p.Exe()
		user, _ := p.Username()
		cpuPct, _ := p.CPUPercent()
		memInfo, _ := p.MemoryInfo()

		memMB := float32(0)
		if memInfo != nil {
			memMB = float32(memInfo.RSS) / (1 << 20)
		}

		lower := strings.ToLower(name)
		threat, isSusp := suspiciousNames[lower]

		entry := ProcessEntry{
			PID:        p.Pid,
			Name:       name,
			Exe:        exe,
			Username:   user,
			CPUPct:     cpuPct,
			MemoryMB:   memMB,
			Suspicious: isSusp,
			ThreatNote: threat,
		}
		entries = append(entries, entry)
		if isSusp {
			suspicious = append(suspicious, entry)
			m.log.Warnf("[monitor/processes] SUSPICIOUS: %s (PID=%d) — %s", name, p.Pid, threat)
		}
	}

	payload := ProcessPayload{
		UID:         m.cfg.UID,
		AgentID:     m.cfg.AgentID,
		Token:       m.cfg.Token,
		Processes:   entries,
		Suspicious:  suspicious,
		CollectedAt: time.Now().UnixMilli(),
	}

	err = m.client.PostWithRetry("/api/agent/processes", payload, nil, 2, 10*time.Second)
	if err != nil {
		m.log.Errorf("[monitor/processes] POST failed : %v", err)
		return
	}
	m.log.Infof("[monitor/processes] sent %d process(es), %d suspicious", len(entries), len(suspicious))
}

// ═══════════════════════════════════════════════════════════════════════════════
//  2. LOGINS
// ═══════════════════════════════════════════════════════════════════════════════

// LoginEvent represents one login / logoff event.
type LoginEvent struct {
	EventID   int    `json:"eventId,omitempty"`
	Type      string `json:"type"`   // "success" | "failure" | "logoff"
	Username  string `json:"username,omitempty"`
	Domain    string `json:"domain,omitempty"`
	SourceIP  string `json:"sourceIp,omitempty"`
	Timestamp string `json:"timestamp,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

// LoginPayload is the body sent to /api/agent/logins.
type LoginPayload struct {
	UID         string       `json:"uid"`
	AgentID     string       `json:"agentId"`
	Token       string       `json:"token"`
	Events      []LoginEvent `json:"events"`
	Failures    int          `json:"failures"`
	CollectedAt int64        `json:"collectedAt"`
}

// RunLogins collects recent login events and ships them.
func (m *Monitor) RunLogins() {
	var events []LoginEvent

	switch runtime.GOOS {
	case "windows":
		events = loginsWindows(m.log)
	case "linux":
		events = loginsLinux(m.log)
	}

	failures := 0
	for _, e := range events {
		if e.Type == "failure" {
			failures++
		}
	}

	payload := LoginPayload{
		UID:         m.cfg.UID,
		AgentID:     m.cfg.AgentID,
		Token:       m.cfg.Token,
		Events:      events,
		Failures:    failures,
		CollectedAt: time.Now().UnixMilli(),
	}

	err := m.client.PostWithRetry("/api/agent/logins", payload, nil, 2, 10*time.Second)
	if err != nil {
		m.log.Errorf("[monitor/logins] POST failed : %v", err)
		return
	}
	m.log.Infof("[monitor/logins] sent %d event(s), %d failure(s)", len(events), failures)
}

func loginsWindows(log Logger) []LoginEvent {
	// Query Security event log for last 50 login events (4624=success, 4625=failure)
	query := `*[System[EventID=4624 or EventID=4625 or EventID=4634]]`
	out, err := runCmd("wevtutil", "qe", "Security",
		"/q:"+query, "/c:50", "/rd:true", "/f:text")
	if err != nil {
		log.Warnf("[monitor/logins] wevtutil failed (need admin?): %v", err)
		return nil
	}

	var events []LoginEvent
	var current LoginEvent
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Date:") {
			if current.Timestamp != "" {
				events = append(events, current)
				current = LoginEvent{}
			}
			current.Timestamp = strings.TrimSpace(strings.TrimPrefix(line, "Date:"))
		}
		if strings.HasPrefix(line, "Event ID:") {
			idStr := strings.TrimSpace(strings.TrimPrefix(line, "Event ID:"))
			switch idStr {
			case "4624":
				current.EventID = 4624
				current.Type = "success"
			case "4625":
				current.EventID = 4625
				current.Type = "failure"
			case "4634":
				current.EventID = 4634
				current.Type = "logoff"
			}
		}
		if strings.Contains(line, "Account Name:") {
			val := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			if current.Username == "" && val != "" && val != "-" {
				current.Username = val
			}
		}
		if strings.Contains(line, "Account Domain:") {
			val := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			if current.Domain == "" {
				current.Domain = val
			}
		}
		if strings.Contains(line, "Source Network Address:") {
			val := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			if val != "-" && val != "" {
				current.SourceIP = val
			}
		}
	}
	if current.Timestamp != "" {
		events = append(events, current)
	}
	return events
}

func loginsLinux(log Logger) []LoginEvent {
	out, err := runCmd("last", "-n", "50", "-F")
	if err != nil {
		log.Warnf("[monitor/logins] last failed: %v", err)
		return nil
	}
	var events []LoginEvent
	for _, line := range strings.Split(out, "\n") {
		if line == "" || strings.HasPrefix(line, "wtmp") || strings.HasPrefix(line, "btmp") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		user := fields[0]
		if user == "reboot" || user == "shutdown" {
			continue
		}
		tty := fields[1]
		sourceIP := ""
		if len(fields) > 2 {
			sourceIP = fields[2]
		}
		events = append(events, LoginEvent{
			Type:      "success",
			Username:  user,
			SourceIP:  sourceIP,
			Raw:       tty,
		})
	}

	// Also check auth.log for failures
	failOut, _ := runCmd("grep", "-i", "failed password", "/var/log/auth.log")
	for _, line := range strings.Split(failOut, "\n") {
		if line == "" { continue }
		events = append(events, LoginEvent{
			Type: "failure",
			Raw:  line,
		})
	}
	return events
}

// ═══════════════════════════════════════════════════════════════════════════════
//  3. FILE INTEGRITY MONITORING
// ═══════════════════════════════════════════════════════════════════════════════

// sensitiveFiles is the default monitored file set.
var sensitiveFilesWindows = []string{
	`C:\Windows\System32\drivers\etc\hosts`,
	`C:\Windows\System32\config\SAM`,
	`C:\Windows\System32\config\SYSTEM`,
	`C:\Windows\System32\config\SECURITY`,
	`C:\Windows\SysWOW64\drivers\etc\hosts`,
}
var sensitiveFilesLinux = []string{
	"/etc/passwd",
	"/etc/shadow",
	"/etc/sudoers",
	"/etc/hosts",
	"/etc/ssh/sshd_config",
	"/etc/crontab",
	"/etc/fstab",
}

type fileBaseline map[string]string // path → SHA256 hex

// FIMEvent describes one changed or new file.
type FIMEvent struct {
	Path      string `json:"path"`
	Event     string `json:"event"` // "modified" | "added" | "removed"
	OldHash   string `json:"oldHash,omitempty"`
	NewHash   string `json:"newHash,omitempty"`
}

// FIMPayload is the body sent to /api/agent/integrity.
type FIMPayload struct {
	UID         string     `json:"uid"`
	AgentID     string     `json:"agentId"`
	Token       string     `json:"token"`
	Changes     []FIMEvent `json:"changes"`
	CollectedAt int64      `json:"collectedAt"`
}

// RunFIM checks monitored files for changes vs. the on-disk baseline.
func (m *Monitor) RunFIM() {
	targets := sensitiveFilesLinux
	if runtime.GOOS == "windows" {
		targets = sensitiveFilesWindows
	}

	// Load existing baseline
	baseline := m.loadBaseline()
	newBaseline := make(fileBaseline)
	var changes []FIMEvent

	for _, path := range targets {
		hash, err := sha256File(path)
		if err != nil {
			// File unreadable / not found
			if old, existed := baseline[path]; existed {
				changes = append(changes, FIMEvent{
					Path: path, Event: "removed", OldHash: old,
				})
			}
			continue
		}
		newBaseline[path] = hash

		old, existed := baseline[path]
		if !existed {
			changes = append(changes, FIMEvent{
				Path: path, Event: "added", NewHash: hash,
			})
		} else if old != hash {
			changes = append(changes, FIMEvent{
				Path: path, Event: "modified", OldHash: old, NewHash: hash,
			})
			m.log.Warnf("[monitor/fim] CHANGED: %s", path)
		}
	}

	// Persist updated baseline
	if err := m.saveBaseline(newBaseline); err != nil {
		m.log.Warnf("[monitor/fim] could not save baseline: %v", err)
	}

	// Only ship if there are changes (or first run to establish baseline)
	if len(changes) == 0 && len(baseline) > 0 {
		m.log.Infof("[monitor/fim] no file changes detected")
		return
	}

	payload := FIMPayload{
		UID:         m.cfg.UID,
		AgentID:     m.cfg.AgentID,
		Token:       m.cfg.Token,
		Changes:     changes,
		CollectedAt: time.Now().UnixMilli(),
	}

	err := m.client.PostWithRetry("/api/agent/integrity", payload, nil, 2, 10*time.Second)
	if err != nil {
		m.log.Errorf("[monitor/fim] POST failed : %v", err)
		return
	}
	m.log.Infof("[monitor/fim] sent %d file change(s)", len(changes))
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil { return "", err }
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil { return "", err }
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (m *Monitor) loadBaseline() fileBaseline {
	b := make(fileBaseline)
	data, err := os.ReadFile(m.baselinePath)
	if err != nil { return b }
	_ = json.Unmarshal(data, &b)
	return b
}

func (m *Monitor) saveBaseline(b fileBaseline) error {
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil { return err }
	return os.WriteFile(m.baselinePath, data, 0600)
}

// ═══════════════════════════════════════════════════════════════════════════════
//  4. USB MONITORING (Windows only)
// ═══════════════════════════════════════════════════════════════════════════════

// USBDrive represents a removable drive.
type USBDrive struct {
	DeviceID   string `json:"deviceId"`
	VolumeName string `json:"volumeName,omitempty"`
	InsertedAt int64  `json:"insertedAt"`
}

// USBPayload is the body sent to /api/agent/usb.
type USBPayload struct {
	UID         string     `json:"uid"`
	AgentID     string     `json:"agentId"`
	Token       string     `json:"token"`
	Drives      []USBDrive `json:"drives"`    // all currently connected
	NewDrives   []USBDrive `json:"newDrives"`  // only newly inserted since last poll
	CollectedAt int64      `json:"collectedAt"`
}

// RunUSB is called every 60 seconds on Windows.
func (m *Monitor) RunUSB() {
	if runtime.GOOS != "windows" {
		return
	}
	drives := detectUSBDrives(m.log)
	now := time.Now().UnixMilli()

	currentSet := map[string]bool{}
	var newDrives []USBDrive
	for _, d := range drives {
		currentSet[d.DeviceID] = true
		if !m.seenDrives[d.DeviceID] {
			d.InsertedAt = now
			newDrives = append(newDrives, d)
			m.log.Warnf("[monitor/usb] NEW USB drive: %s (%s)", d.DeviceID, d.VolumeName)
		}
	}
	m.seenDrives = currentSet

	// Only POST when there's something new (or on first run)
	if len(newDrives) == 0 {
		return
	}

	payload := USBPayload{
		UID:         m.cfg.UID,
		AgentID:     m.cfg.AgentID,
		Token:       m.cfg.Token,
		Drives:      drives,
		NewDrives:   newDrives,
		CollectedAt: now,
	}

	err := m.client.PostWithRetry("/api/agent/usb", payload, nil, 2, 10*time.Second)
	if err != nil {
		m.log.Errorf("[monitor/usb] POST failed : %v", err)
		return
	}
	m.log.Infof("[monitor/usb] %d new drive(s) detected", len(newDrives))
}

func detectUSBDrives(log Logger) []USBDrive {
	// DriveType=2 → Removable
	out, err := runCmd("wmic", "logicaldisk", "where", "drivetype=2",
		"get", "DeviceID,VolumeName", "/format:csv")
	if err != nil {
		log.Warnf("[monitor/usb] wmic failed: %v", err)
		return nil
	}
	var drives []USBDrive
	for _, line := range strings.Split(out, "\n") {
		// CSV: Node,DeviceID,VolumeName
		parts := strings.Split(strings.TrimSpace(line), ",")
		if len(parts) < 3 { continue }
		id := strings.TrimSpace(parts[1])
		vol := strings.TrimSpace(parts[2])
		if id == "DeviceID" || id == "" { continue }
		drives = append(drives, USBDrive{DeviceID: id, VolumeName: vol})
	}
	return drives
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

// Ensure all imports used
var _ = filepath.Join
var _ = fmt.Sprintf
var _ = io.EOF
