// Package patches detects installed and missing OS patches.
//
// Windows: queries the Windows Update history via PowerShell (Get-HotFix) and
//          checks for pending updates via the Windows Update COM API.
// Linux:   uses apt list --upgradable (Debian/Ubuntu) or yum check-update (RHEL).
//
// Schedule: every 21600 s (6 hours).
// Endpoint: POST /api/agent/patches
package patches

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// ── Public types ──────────────────────────────────────────────────────────────

// PatchEntry represents one patch / update.
type PatchEntry struct {
	ID          string `json:"id"`                    // KB number or package name
	Description string `json:"description,omitempty"`
	InstalledOn string `json:"installedOn,omitempty"` // date string
	Status      string `json:"status"`                // "installed" | "pending"
	Severity    string `json:"severity,omitempty"`    // if available
}

// Payload is the body sent to /api/agent/patches.
type Payload struct {
	UID            string       `json:"uid"`
	AgentID        string       `json:"agentId"`
	Token          string       `json:"token"`
	OS             string       `json:"os"`
	InstalledCount int          `json:"installedCount"`
	PendingCount   int          `json:"pendingCount"`
	Installed      []PatchEntry `json:"installed"`
	Pending        []PatchEntry `json:"pending"`
	CollectedAt    int64        `json:"collectedAt"`
}

// ── Logger interface ──────────────────────────────────────────────────────────

type Logger interface {
	Infof(format string, args ...interface{})
	Warnf(format string, args ...interface{})
	Errorf(format string, args ...interface{})
}

// ── Collector ─────────────────────────────────────────────────────────────────

// Collector gathers patch information and ships it to the platform.
type Collector struct {
	cfg    *config.Config
	client *transport.Client
	log    Logger
}

// New returns a new Collector.
func New(cfg *config.Config, client *transport.Client, log Logger) *Collector {
	return &Collector{cfg: cfg, client: client, log: log}
}

// Run is called by the scheduler every 6 hours.
func (c *Collector) Run() {
	c.log.Infof("[patches] collecting patch data …")
	p := c.collect()
	err := c.client.PostWithRetry("/api/agent/patches", p, nil, 3, 20*time.Second)
	if err != nil {
		c.log.Errorf("[patches] POST failed : %v", err)
		return
	}
	c.log.Infof("[patches] sent OK — installed=%d pending=%d", p.InstalledCount, p.PendingCount)
}

func (c *Collector) collect() Payload {
	p := Payload{
		UID:         c.cfg.UID,
		AgentID:     c.cfg.AgentID,
		Token:       c.cfg.Token,
		OS:          runtime.GOOS,
		CollectedAt: time.Now().UnixMilli(),
	}
	switch runtime.GOOS {
	case "windows":
		p.Installed, p.Pending = patchesWindows(c.log)
	case "linux":
		p.Installed, p.Pending = patchesLinux(c.log)
	}
	p.InstalledCount = len(p.Installed)
	p.PendingCount = len(p.Pending)
	return p
}

// ── Windows ───────────────────────────────────────────────────────────────────

func patchesWindows(log Logger) (installed, pending []PatchEntry) {
	// 1. Installed hotfixes via Get-HotFix
	script := `
Get-HotFix | Select-Object HotFixID, Description, InstalledOn |
  Sort-Object InstalledOn -Descending |
  ForEach-Object {
    @{
      id          = $_.HotFixID
      description = $_.Description
      installedOn = if ($_.InstalledOn) { $_.InstalledOn.ToString("yyyy-MM-dd") } else { "" }
    }
  } | ConvertTo-Json -Compress -AsArray
`
	out, err := runPS(script)
	if err != nil {
		log.Warnf("[patches] Get-HotFix failed: %v", err)
	} else {
		var raw []struct {
			ID          string `json:"id"`
			Description string `json:"description"`
			InstalledOn string `json:"installedOn"`
		}
		if err := json.Unmarshal([]byte(cleanOutput(out)), &raw); err == nil {
			for _, r := range raw {
				installed = append(installed, PatchEntry{
					ID:          r.ID,
					Description: r.Description,
					InstalledOn: r.InstalledOn,
					Status:      "installed",
				})
			}
		}
	}

	// 2. Pending updates via Windows Update Agent COM API (requires COM — use WUA via PSv5)
	pendingScript := `
$wu = New-Object -ComObject Microsoft.Update.Session -ErrorAction SilentlyContinue
if ($wu) {
  $searcher = $wu.CreateUpdateSearcher()
  $result = $searcher.Search("IsInstalled=0 and Type='Software'")
  $result.Updates | Select-Object Title, MsrcSeverity |
    ForEach-Object {
      @{ title = $_.Title; severity = if ($_.MsrcSeverity) { $_.MsrcSeverity } else { "Unknown" } }
    } | ConvertTo-Json -Compress -AsArray
} else { '[]' }
`
	out2, err := runPS(pendingScript)
	if err != nil {
		log.Warnf("[patches] pending update query failed (may need admin): %v", err)
	} else {
		var raw []struct {
			Title    string `json:"title"`
			Severity string `json:"severity"`
		}
		if err := json.Unmarshal([]byte(cleanOutput(out2)), &raw); err == nil {
			for _, r := range raw {
				pending = append(pending, PatchEntry{
					ID:       r.Title,
					Severity: r.Severity,
					Status:   "pending",
				})
			}
		}
	}
	return
}

// ── Linux ─────────────────────────────────────────────────────────────────────

func patchesLinux(log Logger) (installed, pending []PatchEntry) {
	// Installed: use dpkg-query or rpm
	out, err := runCmd("dpkg-query", "-W", "-f=${Package}\t${Version}\n")
	if err == nil {
		for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
			parts := strings.SplitN(line, "\t", 2)
			if len(parts) == 2 && parts[0] != "" {
				installed = append(installed, PatchEntry{
					ID:      parts[0],
					Description: parts[1],
					Status:  "installed",
				})
			}
		}
	} else {
		// Try rpm
		out, err = runCmd("rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n")
		if err == nil {
			for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
				parts := strings.SplitN(line, "\t", 2)
				if len(parts) == 2 {
					installed = append(installed, PatchEntry{
						ID:     parts[0],
						Description: parts[1],
						Status: "installed",
					})
				}
			}
		}
	}

	// Pending upgrades: apt
	out, err = runCmd("apt", "list", "--upgradable")
	if err == nil {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "Listing") || line == "" {
				continue
			}
			// Format: "package/stable version arch [upgradable from: oldver]"
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				pkgName := strings.SplitN(parts[0], "/", 2)[0]
				pending = append(pending, PatchEntry{
					ID:     pkgName,
					Status: "pending",
				})
			}
		}
		return
	}
	// Fallback: yum check-update (exits 100 when updates exist)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var buf bytes.Buffer
	cmd := exec.CommandContext(ctx, "yum", "check-update")
	cmd.Stdout = &buf
	cmd.Stderr = nil
	_ = cmd.Run() // exit 100 = updates available; we just parse stdout
	for _, line := range strings.Split(buf.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 3 && strings.Contains(fields[0], ".") {
			// line like: "kernel.x86_64  5.14.0-1  updates"
			pending = append(pending, PatchEntry{
				ID:     fields[0],
				Status: "pending",
			})
		}
	}
	return
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func runCmd(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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
	// Remove UTF-8 BOM
	s = strings.TrimPrefix(s, "\xef\xbb\xbf")
	return strings.TrimSpace(s)
}
