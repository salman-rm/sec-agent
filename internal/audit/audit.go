// Package audit performs a security configuration audit of the host and
// computes a Compliance Score (0–100).
//
// Windows checks (10 total):
//   1.  Firewall enabled (all 3 profiles)
//   2.  Windows Defender service running
//   3.  Real-time protection enabled
//   4.  Defender signatures up-to-date (< 7 days old)
//   5.  RDP Network Level Auth required
//   6.  RDP disabled or restricted (not exposed to everyone)
//   7.  Password complexity enabled
//   8.  Account lockout policy set
//   9.  Guest account disabled
//  10.  No unexpected local admin accounts
//
// Linux checks (10 total):
//   1.  SSH root login disabled
//   2.  SSH password authentication disabled (key-only)
//   3.  SSH port is non-default (not 22) — advisory
//   4.  UFW / firewalld active
//   5.  SELinux or AppArmor enforcing
//   6.  Fail2ban running
//   7.  Automatic security updates enabled
//   8.  No world-writable files in /etc
//   9.  No UID-0 accounts other than root
//  10.  /tmp mounted with noexec
//
// Score = (passed checks / total checks) * 100, rounded to nearest int.
//
// Schedule: every 43200 s (12 hours).
// Endpoint: POST /api/agent/audit
package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── Public types ──────────────────────────────────────────────────────────────

// CheckResult is a single audit finding.
type CheckResult struct {
	ID         string   `json:"id"`
	Category   string   `json:"category"`
	Name       string   `json:"name"`
	Passed     bool     `json:"passed"`
	Detail     string   `json:"detail,omitempty"`
	Severity   string   `json:"severity"`   // "critical" | "high" | "medium" | "low"
	Frameworks []string `json:"frameworks"` // compliance frameworks this check satisfies
}

// Payload is the body sent to /api/agent/audit.
type Payload struct {
	UID             string        `json:"uid"`
	AgentID         string        `json:"agentId"`
	Token           string        `json:"token"`
	OS              string        `json:"os"`
	ComplianceScore int           `json:"complianceScore"`
	Passed          int           `json:"passed"`
	Failed          int           `json:"failed"`
	Total           int           `json:"total"`
	Checks          []CheckResult `json:"checks"`
	CollectedAt     int64         `json:"collectedAt"`
}

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Auditor ───────────────────────────────────────────────────────────────────

// Auditor runs security checks and ships results.
type Auditor struct {
	cfg    *config.Config
	client *transport.Client
	log    Logger
}

// New returns a new Auditor.
func New(cfg *config.Config, client *transport.Client, log Logger) *Auditor {
	return &Auditor{cfg: cfg, client: client, log: log}
}

// Run is called by the scheduler every 12 hours.
func (a *Auditor) Run() {
	a.log.Infof("[audit] running security checks …")
	p := a.audit()
	err := a.client.PostWithRetry("/api/agent/audit", p, nil, 3, 20*time.Second)
	if err != nil {
		a.log.Errorf("[audit] POST failed : %v", err)
		return
	}
	a.log.Infof("[audit] score=%d/100 passed=%d/%d", p.ComplianceScore, p.Passed, p.Total)
}

func (a *Auditor) audit() Payload {
	p := Payload{
		UID:         a.cfg.UID,
		AgentID:     a.cfg.AgentID,
		Token:       a.cfg.Token,
		OS:          runtime.GOOS,
		CollectedAt: time.Now().UnixMilli(),
	}

	var checks []CheckResult
	switch runtime.GOOS {
	case "windows":
		checks = auditWindows(a.log)
	case "linux":
		checks = auditLinux(a.log)
	default:
		checks = []CheckResult{{ID: "unsupported", Name: "Unsupported OS", Passed: false, Severity: "low", Frameworks: []string{}}}
	}

	passed := 0
	for _, c := range checks {
		if c.Passed {
			passed++
		}
	}
	total := len(checks)
	score := 0
	if total > 0 {
		score = int(float64(passed)/float64(total)*100 + 0.5)
	}

	p.Checks = checks
	p.Passed = passed
	p.Failed = total - passed
	p.Total = total
	p.ComplianceScore = score
	return p
}

// ── Windows audit ─────────────────────────────────────────────────────────────

func auditWindows(log Logger) []CheckResult {
	var checks []CheckResult

	// 1. Firewall — all 3 profiles
	{
		out, err := runCmd("netsh", "advfirewall", "show", "allprofiles", "state")
		onCount := strings.Count(strings.ToUpper(out), " ON")
		passed := err == nil && onCount >= 3
		detail := fmt.Sprintf("%d/3 profiles enabled", onCount)
		if err != nil { detail = err.Error() }
		checks = append(checks, CheckResult{
			ID: "win_firewall", Category: "Network", Severity: "critical",
			Name: "Windows Firewall (all profiles)", Passed: passed, Detail: detail,
			Frameworks: []string{"CIS", "NIST", "ISO27001", "PCI-DSS"},
		})
	}

	// 2–4. Windows Defender
	{
		script := `
try {
  $s = Get-MpComputerStatus -ErrorAction Stop
  $age = ([DateTime]::Now - $s.AntispywareSignatureLastUpdated).TotalDays
  @{
    svc = [bool]$s.AMServiceEnabled
    rtp = [bool]$s.RealTimeProtectionEnabled
    age = [int]$age
  } | ConvertTo-Json -Compress
} catch { '{"svc":false,"rtp":false,"age":999}' }
`
		out, err := runPS(script)
		var wdInfo struct {
			SVC bool `json:"svc"`
			RTP bool `json:"rtp"`
			Age int  `json:"age"`
		}
		if err == nil {
			_ = json.Unmarshal([]byte(cleanOutput(out)), &wdInfo)
		}
		checks = append(checks,
			CheckResult{ID: "win_defender_svc", Category: "Antivirus", Severity: "critical",
				Name: "Windows Defender Service", Passed: wdInfo.SVC,
				Detail: fmt.Sprintf("AMServiceEnabled=%v", wdInfo.SVC),
				Frameworks: []string{"CIS", "NIST", "ISO27001", "SOC2"}},
			CheckResult{ID: "win_defender_rtp", Category: "Antivirus", Severity: "critical",
				Name: "Real-Time Protection", Passed: wdInfo.RTP,
				Detail: fmt.Sprintf("RealTimeProtectionEnabled=%v", wdInfo.RTP),
				Frameworks: []string{"CIS", "NIST", "ISO27001", "SOC2"}},
			CheckResult{ID: "win_defender_sigs", Category: "Antivirus", Severity: "high",
				Name: "Defender Signature Age < 7 days", Passed: wdInfo.Age < 7,
				Detail: fmt.Sprintf("Signature age: %d days", wdInfo.Age),
				Frameworks: []string{"CIS", "NIST", "ISO27001", "SOC2"}},
		)
	}

	// 5–6. RDP
	{
		nlaOut, _ := runCmd("reg", "query",
			`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`,
			"/v", "UserAuthentication")
		nlaEnabled := strings.Contains(nlaOut, "0x1")

		rdpOut, _ := runCmd("reg", "query",
			`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`,
			"/v", "fDenyTSConnections")
		rdpDisabled := strings.Contains(rdpOut, "0x1")

		checks = append(checks,
			CheckResult{ID: "win_rdp_nla", Category: "Remote Access", Severity: "high",
				Name: "RDP Network Level Authentication", Passed: nlaEnabled,
				Detail: fmt.Sprintf("NLA (UserAuthentication=1): %v", nlaEnabled),
				Frameworks: []string{"CIS", "NIST", "SOC2"}},
			CheckResult{ID: "win_rdp_disabled", Category: "Remote Access", Severity: "medium",
				Name: "RDP Disabled or NLA Protected", Passed: rdpDisabled || nlaEnabled,
				Detail: fmt.Sprintf("fDenyTSConnections=%v / NLA=%v", rdpDisabled, nlaEnabled),
				Frameworks: []string{"CIS", "NIST", "SOC2"}},
		)
	}

	// 7–8. Password policy
	{
		out, err := runCmd("net", "accounts")
		complexityEnabled := false
		lockoutSet := false
		if err == nil {
			lower := strings.ToLower(out)
			// net accounts doesn't directly show complexity; check via secpol or secedit
			// For lockout: "Lockout threshold:" should not be "Never"
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(strings.ToLower(line), "lockout threshold") {
					lockoutSet = !strings.Contains(strings.ToLower(line), "never")
				}
			}
			_ = lower
		}
		// Check complexity via secedit export
		seceditOut, err2 := runCmd("secedit", "/export", "/cfg", os.TempDir()+"\\secpol.cfg", "/quiet")
		if err2 == nil {
			_ = seceditOut
			data, err3 := os.ReadFile(os.TempDir() + "\\secpol.cfg")
			if err3 == nil {
				for _, line := range strings.Split(string(data), "\n") {
					if strings.Contains(line, "PasswordComplexity") && strings.Contains(line, "= 1") {
						complexityEnabled = true
					}
				}
				_ = os.Remove(os.TempDir() + "\\secpol.cfg")
			}
		}
		checks = append(checks,
			CheckResult{ID: "win_pw_complexity", Category: "Password Policy", Severity: "high",
				Name: "Password Complexity Enabled", Passed: complexityEnabled,
				Detail: fmt.Sprintf("PasswordComplexity=%v", complexityEnabled),
				Frameworks: []string{"CIS", "NIST", "ISO27001"}},
			CheckResult{ID: "win_lockout", Category: "Password Policy", Severity: "high",
				Name: "Account Lockout Policy Set", Passed: lockoutSet,
				Detail: fmt.Sprintf("Lockout threshold configured: %v", lockoutSet),
				Frameworks: []string{"CIS", "NIST", "ISO27001"}},
		)
	}

	// 9. Guest account
	{
		out, _ := runCmd("net", "user", "guest")
		guestDisabled := strings.Contains(strings.ToLower(out), "account active               no")
		checks = append(checks, CheckResult{
			ID: "win_guest_disabled", Category: "Account Security", Severity: "medium",
			Name: "Guest Account Disabled", Passed: guestDisabled,
			Detail: fmt.Sprintf("Guest account active: %v", !guestDisabled),
			Frameworks: []string{"CIS", "NIST"},
		})
	}

	// 10. Local admins (warn if more than 2 besides the built-in administrator)
	{
		out, _ := runCmd("net", "localgroup", "administrators")
		adminLines := 0
		inMembers := false
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "---") {
				inMembers = true
				continue
			}
			if inMembers && line != "" && !strings.HasPrefix(line, "The command") {
				adminLines++
			}
		}
		// A typical machine has 1–2 admins; >3 is suspicious
		fewAdmins := adminLines <= 3
		checks = append(checks, CheckResult{
			ID: "win_admin_count", Category: "Account Security", Severity: "medium",
			Name: "Limited Local Admin Accounts (≤3)", Passed: fewAdmins,
			Detail: fmt.Sprintf("Found %d admin account(s)", adminLines),
			Frameworks: []string{"CIS", "NIST"},
		})
	}

	return checks
}

// ── Linux audit ───────────────────────────────────────────────────────────────

func auditLinux(log Logger) []CheckResult {
	var checks []CheckResult

	// 1. SSH root login disabled
	{
		conf := readSSHConfig()
		rootLogin := conf["PermitRootLogin"]
		passed := rootLogin == "no" || rootLogin == "without-password" || rootLogin == "forced-commands-only"
		checks = append(checks, CheckResult{
			ID: "ssh_no_root", Category: "SSH", Severity: "critical",
			Name: "SSH Root Login Disabled", Passed: passed,
			Detail: fmt.Sprintf("PermitRootLogin=%s", rootLogin),
			Frameworks: []string{"CIS", "NIST", "PCI-DSS"},
		})
	}

	// 2. SSH password auth disabled
	{
		conf := readSSHConfig()
		pwAuth := conf["PasswordAuthentication"]
		passed := pwAuth == "no"
		checks = append(checks, CheckResult{
			ID: "ssh_no_pw_auth", Category: "SSH", Severity: "high",
			Name: "SSH Password Authentication Disabled", Passed: passed,
			Detail: fmt.Sprintf("PasswordAuthentication=%s", pwAuth),
			Frameworks: []string{"CIS", "NIST", "PCI-DSS"},
		})
	}

	// 3. SSH non-default port
	{
		conf := readSSHConfig()
		port := conf["Port"]
		if port == "" {
			port = "22"
		}
		nonDefault := port != "22"
		checks = append(checks, CheckResult{
			ID: "ssh_nondefault_port", Category: "SSH", Severity: "low",
			Name: "SSH Using Non-Default Port", Passed: nonDefault,
			Detail: fmt.Sprintf("SSH Port=%s", port),
			Frameworks: []string{"CIS", "NIST", "PCI-DSS"},
		})
	}

	// 4. Firewall active
	{
		ufwOut, err := runCmd("ufw", "status")
		active := err == nil && strings.Contains(strings.ToLower(ufwOut), "status: active")
		if !active {
			out2, err2 := runCmd("firewall-cmd", "--state")
			active = err2 == nil && strings.TrimSpace(out2) == "running"
		}
		checks = append(checks, CheckResult{
			ID: "linux_firewall", Category: "Network", Severity: "critical",
			Name: "Firewall Active (ufw/firewalld)", Passed: active,
			Frameworks: []string{"CIS", "NIST", "ISO27001", "PCI-DSS"},
		})
	}

	// 5. SELinux or AppArmor
	{
		seOut, _ := runCmd("sestatus")
		seEnabled := strings.Contains(strings.ToLower(seOut), "enabled") &&
			strings.Contains(strings.ToLower(seOut), "enforcing")
		aaOut, _ := runCmd("aa-status")
		aaEnabled := strings.Contains(strings.ToLower(aaOut), "profiles are in enforce mode")
		passed := seEnabled || aaEnabled
		detail := "Not enabled"
		if seEnabled { detail = "SELinux enforcing" }
		if aaEnabled { detail = "AppArmor enforcing" }
		checks = append(checks, CheckResult{
			ID: "linux_mac", Category: "Access Control", Severity: "high",
			Name: "MAC (SELinux/AppArmor) Enforcing", Passed: passed, Detail: detail,
			Frameworks: []string{"CIS", "NIST", "SOC2"},
		})
	}

	// 6. Fail2ban
	{
		out, err := runCmd("systemctl", "is-active", "fail2ban")
		passed := err == nil && strings.TrimSpace(out) == "active"
		checks = append(checks, CheckResult{
			ID: "linux_fail2ban", Category: "Intrusion Prevention", Severity: "medium",
			Name: "Fail2ban Active", Passed: passed,
			Frameworks: []string{"ISO27001", "SOC2", "PCI-DSS", "HIPAA"},
		})
	}

	// 7. Automatic security updates
	{
		// Check unattended-upgrades (Debian/Ubuntu)
		_, err := os.Stat("/etc/apt/apt.conf.d/20auto-upgrades")
		autoUpdate := err == nil
		if !autoUpdate {
			// Check yum-cron or dnf-automatic
			out, _ := runCmd("systemctl", "is-active", "yum-cron")
			autoUpdate = strings.TrimSpace(out) == "active"
		}
		if !autoUpdate {
			out, _ := runCmd("systemctl", "is-active", "dnf-automatic")
			autoUpdate = strings.TrimSpace(out) == "active"
		}
		checks = append(checks, CheckResult{
			ID: "linux_auto_updates", Category: "Patching", Severity: "medium",
			Name: "Automatic Security Updates Enabled", Passed: autoUpdate,
			Frameworks: []string{"CIS", "NIST", "PCI-DSS"},
		})
	}

	// 8. No world-writable files in /etc
	{
		out, _ := runCmd("find", "/etc", "-maxdepth", "2", "-perm", "-o+w", "-type", "f")
		ww := strings.TrimSpace(out)
		passed := ww == ""
		detail := "None found"
		if !passed {
			lines := strings.Split(ww, "\n")
			detail = fmt.Sprintf("%d world-writable file(s): %s", len(lines), strings.Join(lines[:min(3, len(lines))], ", "))
		}
		checks = append(checks, CheckResult{
			ID: "linux_world_writable", Category: "File Permissions", Severity: "high",
			Name: "No World-Writable Files in /etc", Passed: passed, Detail: detail,
			Frameworks: []string{"CIS", "NIST", "ISO27001"},
		})
	}

	// 9. No UID-0 other than root
	{
		out, err := runCmd("awk", "-F:", "$3==0{print $1}", "/etc/passwd")
		uid0s := []string{}
		if err == nil {
			for _, name := range strings.Split(strings.TrimSpace(out), "\n") {
				if name != "" {
					uid0s = append(uid0s, name)
				}
			}
		}
		onlyRoot := len(uid0s) == 1 && uid0s[0] == "root"
		detail := fmt.Sprintf("UID=0 accounts: %s", strings.Join(uid0s, ", "))
		checks = append(checks, CheckResult{
			ID: "linux_uid0", Category: "Account Security", Severity: "critical",
			Name: "Only root has UID 0", Passed: onlyRoot, Detail: detail,
			Frameworks: []string{"CIS", "NIST"},
		})
	}

	// 10. /tmp noexec
	{
		out, _ := runCmd("findmnt", "-n", "-o", "OPTIONS", "/tmp")
		noexec := strings.Contains(out, "noexec")
		checks = append(checks, CheckResult{
			ID: "linux_tmp_noexec", Category: "Filesystem", Severity: "medium",
			Name: "/tmp Mounted with noexec", Passed: noexec,
			Detail: fmt.Sprintf("Options: %s", strings.TrimSpace(out)),
			Frameworks: []string{"CIS", "NIST"},
		})
	}

	return checks
}

// ── SSH config reader ─────────────────────────────────────────────────────────

func readSSHConfig() map[string]string {
	result := map[string]string{}
	data, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return result
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			result[parts[0]] = parts[1]
		}
	}
	return result
}

// ── Helpers ───────────────────────────────────────────────────────────────────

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

func runPS(script string) (string, error) {
	return runCmd("powershell", "-NoProfile", "-NonInteractive", "-Command", script)
}

func cleanOutput(s string) string {
	return strings.TrimSpace(strings.TrimPrefix(s, "\xef\xbb\xbf"))
}

func min(a, b int) int {
	if a < b { return a }
	return b
}

// Suppress unused import warning
var _ = strconv.Itoa
