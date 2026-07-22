// Package commands polls the platform for operator-dispatched commands and
// executes them locally on the agent host.
//
// Supported commands:
//   scan_now    — triggers the network + nmap scanner immediately
//   restart     — graceful agent restart (re-execs the binary)
//   update      — placeholder (logs intent; no-op in this build)
//   fim_baseline — rebuilds the FIM baseline hash file
//   clear_queue  — deletes the offline JSONL queue file
package commands

import (
	"fmt"
	"os"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// Logger is the minimal interface the handler needs.
type Logger interface {
	Printf(format string, args ...interface{})
}

// RunFunc is a callback that triggers a named scheduler task by name.
type RunFunc func(name string) bool

// Handler polls for commands and executes them.
type Handler struct {
	cfg    *config.Config
	client *transport.Client
	log    Logger
	runFn  RunFunc // calls scheduler.RunOnce
}

// New creates a Handler. runFn is scheduler.RunOnce (may be nil).
func New(cfg *config.Config, client *transport.Client, log Logger, runFn RunFunc) *Handler {
	return &Handler{cfg: cfg, client: client, log: log, runFn: runFn}
}

type commandItem struct {
	ID        string                 `json:"id"`
	Command   string                 `json:"command"`
	Params    map[string]interface{} `json:"params"`
	CreatedAt int64                  `json:"createdAt"`
}

type pollResponse struct {
	Commands []commandItem `json:"commands"`
}

// Poll fetches pending commands and executes each one. Called every 60 s.
func (h *Handler) Poll() {
	url := fmt.Sprintf("/api/agent/commands?uid=%s&agentId=%s&token=%s",
		h.cfg.UID, h.cfg.AgentID, h.cfg.Token)

	// Use a simple GET via the http client embedded in transport.
	// We wrap it as a Post-like call by using the shared httpClient via a helper.
	var result pollResponse
	if err := h.client.Get(url, &result); err != nil {
		h.log.Printf("[commands] poll error: %v", err)
		return
	}

	for _, cmd := range result.Commands {
		h.log.Printf("[commands] executing: %s (id=%s)", cmd.Command, cmd.ID)
		resStr, execErr := h.execute(cmd)
		h.acknowledge(cmd.ID, resStr, execErr)
	}
}

// execute runs a single command and returns a result string or error.
func (h *Handler) execute(cmd commandItem) (string, error) {
	switch cmd.Command {
	case "scan_now":
		if h.runFn != nil {
			h.runFn("network")
			h.runFn("scanner")
		}
		return "scan triggered", nil

	case "restart":
		h.log.Printf("[commands] restart requested — exiting for process manager to restart")
		go func() {
			time.Sleep(2 * time.Second)
			os.Exit(0)
		}()
		return "restarting", nil

	case "update":
		h.log.Printf("[commands] update requested (manual step required)")
		return "update noted — please run installer manually", nil

	case "fim_baseline":
		if h.runFn != nil {
			h.runFn("fim")
		}
		return "fim baseline triggered", nil

	case "clear_queue":
		path := "sec_agent_queue.jsonl"
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "", fmt.Errorf("remove queue: %w", err)
		}
		return "queue cleared", nil

	default:
		return "", fmt.Errorf("unknown command: %s", cmd.Command)
	}
}

// acknowledge posts the command result back to the platform.
func (h *Handler) acknowledge(commandID, result string, execErr error) {
	var errStr string
	if execErr != nil {
		errStr = execErr.Error()
	}
	payload := map[string]interface{}{
		"uid":         h.cfg.UID,
		"agentId":     h.cfg.AgentID,
		"token":       h.cfg.Token,
		"commandId":   commandID,
		"result":      result,
		"error":       errStr,
		"completedAt": time.Now().UnixMilli(),
	}
	_ = h.client.Post("/api/agent/command-result", payload, nil)
}
