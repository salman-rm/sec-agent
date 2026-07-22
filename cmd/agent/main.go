// SEC Agent — Go implementation v2.1.0
//
// Usage:
//   ./sec-agent                               # run with default config file
//   ./sec-agent -config /path/to/config.json  # custom config path
//
// Schedule summary:
//   Every  60 s   — heartbeat (CPU/RAM/uptime), USB monitoring, command poll
//   Every 300 s   — process monitoring, login monitoring
//   Every 900 s   — full host inventory, file integrity monitoring
//   Every 1800 s  — network discovery (ping sweep + ARP)
//   Every 3600 s  — Nmap vulnerability scanner
//   Every 21600 s — patch detection
//   Every 43200 s — security audit + compliance score
//   Flush every 5 min — event bus drain
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sec-platform/sec-agent/internal/audit"
	"github.com/sec-platform/sec-agent/internal/commands"
	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/events"
	"github.com/sec-platform/sec-agent/internal/heartbeat"
	"github.com/sec-platform/sec-agent/internal/inventory"
	"github.com/sec-platform/sec-agent/internal/ioc"
	"github.com/sec-platform/sec-agent/internal/logger"
	"github.com/sec-platform/sec-agent/internal/monitor"
	"github.com/sec-platform/sec-agent/internal/network"
	"github.com/sec-platform/sec-agent/internal/patches"
	"github.com/sec-platform/sec-agent/internal/registration"
	"github.com/sec-platform/sec-agent/internal/scanner"
	"github.com/sec-platform/sec-agent/internal/scheduler"
	"github.com/sec-platform/sec-agent/internal/transport"
)

const version = "2.1.0"

// stdLogger adapts the internal logger to the Logger interfaces
// used by events, ioc, and commands packages.
type stdLogger struct{ inner *logger.Logger }

func (s stdLogger) Printf(format string, args ...interface{}) {
	s.inner.Infof(format, args...)
}
func (s stdLogger) Infof(format string, args ...interface{}) {
	s.inner.Infof(format, args...)
}
func (s stdLogger) Warnf(format string, args ...interface{}) {
	s.inner.Warnf(format, args...)
}
func (s stdLogger) Errorf(format string, args ...interface{}) {
	s.inner.Errorf(format, args...)
}

func main() {
	cfgPath := flag.String("config", "sec_agent_config.json", "path to config JSON file")
	flag.Parse()

	// ── Logger ────────────────────────────────────────────────────────────────
	log, err := logger.New("sec_agent.log")
	if err != nil {
		fmt.Fprintf(os.Stderr, "FATAL: cannot create logger: %v\n", err)
		os.Exit(1)
	}
	sl := stdLogger{log}

	log.Infof("═══════════════════════════════════════════════════")
	log.Infof("  SEC Agent v%s", version)
	log.Infof("═══════════════════════════════════════════════════")

	// ── Config ────────────────────────────────────────────────────────────────
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Errorf("Config error: %v", err)
		log.Error("Create sec_agent_config.json with api_url, uid, agent_id, token.")
		os.Exit(1)
	}
	log.Infof("Config loaded from %s", *cfgPath)
	log.Infof("Platform : %s", cfg.APIURL)
	log.Infof("AgentID  : %s", cfg.AgentID)

	// ── Transport ─────────────────────────────────────────────────────────────
	client := transport.NewClient(cfg.APIURL, cfg.Token).
		WithConfig(cfg, *cfgPath).
		WithLogger(sl)

	// ── Registration (first run only) ─────────────────────────────────────────
	if cfg.DeviceID == "" {
		log.Info("First run detected — registering device with platform ...")
		reg := registration.New(client, log)
		deviceID, agentID, token, err := reg.Register(cfg)
		if err != nil {
			log.Errorf("Registration failed: %v", err)
			os.Exit(1)
		}
		cfg.DeviceID = deviceID
		cfg.AgentID = agentID
		cfg.Token = token
		client.UpdateToken(token)
		if saveErr := config.Save(*cfgPath, cfg); saveErr != nil {
			log.Warnf("Could not persist config: %v", saveErr)
		} else {
			log.Infof("Config saved — device_id=%s", deviceID)
		}
	} else {
		log.Infof("DeviceID : %s (registered)", cfg.DeviceID)
	}

	// ── Subsystems ────────────────────────────────────────────────────────────
	hb      := heartbeat.New(client, cfg, log)
	inv     := inventory.New(cfg, client, log)
	netScan := network.New(cfg, client, log)
	nmap    := scanner.New(cfg, client, log)
	patch   := patches.New(cfg, client, log)
	aud     := audit.New(cfg, client, log)
	mon     := monitor.New(cfg, client, log)

	// ── Event Bus ─────────────────────────────────────────────────────────────
	evBus := events.New(cfg, client, sl)

	// ── IOC Engine ───────────────────────────────────────────────────────────
	var iocEngine *ioc.Engine
	if cfg.AbuseIPDBKey != "" {
		iocEngine = ioc.New(cfg, client, sl)
		// Wire: after network discovery, check discovered IPs for abuse reports.
		log.Info("IOC engine enabled (AbuseIPDB)")
	} else {
		log.Info("IOC engine disabled — set abuseipdb_key in config to enable")
	}

	// ── Commands Handler ──────────────────────────────────────────────────────
	sched := scheduler.New(log)
	cmdHandler := commands.New(cfg, client, sl, sched.RunOnce)

	// Target list for nmap: live hosts discovered by network scanner
	var liveHosts []string
	netScan.OnDiscovery = func(ips []string) {
		liveHosts = ips
		// Also trigger IOC check if engine is wired
		if iocEngine != nil {
			go iocEngine.CheckDevices(ips)
		}
	}
	nmap.GetTargets = func() []string { return liveHosts }

	// ── Scheduler ─────────────────────────────────────────────────────────────
	//  60 s — heartbeat + USB + command poll
	sched.Every(60,    "heartbeat",  hb.Send)
	sched.Every(60,    "usb",        mon.RunUSB)
	sched.Every(60,    "commands",   cmdHandler.Poll)
	// 300 s — process list + login events
	sched.Every(300,   "processes",  mon.RunProcesses)
	sched.Every(300,   "logins",     mon.RunLogins)
	// 900 s — full host inventory + file integrity
	sched.Every(900,   "inventory",  inv.Run)
	sched.Every(900,   "fim",        mon.RunFIM)
	// 1800 s — network discovery (triggers IOC check + updates liveHosts)
	sched.Every(1800,  "network",    netScan.Run)
	// 3600 s — nmap vulnerability scanner
	sched.Every(3600,  "scanner",    nmap.Run)
	// 21600 s — patch detection
	sched.Every(21600, "patches",    patch.Run)
	// 43200 s — security audit
	sched.Every(43200, "audit",      aud.Run)
	// 300 s — event bus flush
	sched.Every(300,   "events",     func() { _ = evBus.Flush() })

	log.Info("Scheduler started:")
	log.Info("  60s   → heartbeat, usb, commands")
	log.Info("  5m    → processes, logins, event-flush")
	log.Info("  15m   → inventory, fim")
	log.Info("  30m   → network discovery")
	log.Info("  1h    → nmap scan")
	log.Info("  6h    → patch detection")
	log.Info("  12h   → security audit")
	log.Info("Press Ctrl+C to stop.")
	sched.Start()

	// Flush any queued events at shutdown
	defer func() {
		log.Info("Flushing event bus before exit ...")
		ctx := make(chan struct{})
		go func() {
			_ = evBus.Flush()
			close(ctx)
		}()
		select {
		case <-ctx:
		case <-time.After(5 * time.Second):
		}
	}()

	// ── Graceful shutdown ─────────────────────────────────────────────────────
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	<-quit

	log.Info("Shutdown signal received — stopping scheduler ...")
	sched.Stop()
	log.Info("Agent stopped cleanly.")
}
