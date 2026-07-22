package events

import (
	"sync"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
	"github.com/sec-platform/sec-agent/internal/transport"
)

// Logger is the minimal interface the engine writes to.
type Logger interface {
	Printf(format string, args ...interface{})
}

// AgentEvent is a single structured event emitted by any module.
type AgentEvent struct {
	// Core identity
	AgentID  string `json:"agentId"`
	UID      string `json:"uid"`
	// Classification
	Category string `json:"category"` // "ioc"|"process"|"login"|"fim"|"usb"|"audit"|"network"|"scan"|"heartbeat"
	Severity string `json:"severity"`  // "critical"|"high"|"medium"|"low"|"info"
	Title    string `json:"title"`
	Detail   string `json:"detail,omitempty"`
	// Optional structured payload (serialised to JSON string)
	Payload  interface{} `json:"payload,omitempty"`
	// Timestamps
	OccurredAt int64 `json:"occurredAt"` // Unix ms
}

// Bus accumulates events and flushes them in batches.
type Bus struct {
	mu     sync.Mutex
	queue  []AgentEvent
	cfg    *config.Config
	client *transport.Client
	log    Logger

	// FlushSize is the max events per HTTP POST (default 50).
	FlushSize int
}

// New creates a ready Bus.
func New(cfg *config.Config, client *transport.Client, log Logger) *Bus {
	return &Bus{
		cfg:       cfg,
		client:    client,
		log:       log,
		FlushSize: 50,
	}
}

// Submit enqueues an event. Thread-safe.
func (b *Bus) Submit(category, severity, title, detail string, payload interface{}) {
	ev := AgentEvent{
		AgentID:    b.cfg.AgentID,
		UID:        b.cfg.UID,
		Category:   category,
		Severity:   severity,
		Title:      title,
		Detail:     detail,
		Payload:    payload,
		OccurredAt: time.Now().UnixMilli(),
	}
	b.mu.Lock()
	b.queue = append(b.queue, ev)
	sz := len(b.queue)
	b.mu.Unlock()

	// Auto-flush when we hit the size limit.
	if sz >= b.FlushSize {
		go func() { _ = b.Flush() }()
	}
}

// Flush drains the queue and POSTs to /api/agent/events. Returns the first error.
func (b *Bus) Flush() error {
	b.mu.Lock()
	if len(b.queue) == 0 {
		b.mu.Unlock()
		return nil
	}
	batch := b.queue
	b.queue = nil
	b.mu.Unlock()

	payload := map[string]interface{}{
		"uid":     b.cfg.UID,
		"agentId": b.cfg.AgentID,
		"token":   b.cfg.Token,
		"events":  batch,
		"sentAt":  time.Now().UnixMilli(),
	}

	var resp struct {
		OK      bool `json:"ok"`
		Stored  int  `json:"stored"`
	}
	if err := b.client.PostWithRetry(
		"/api/agent/events",
		payload,
		&resp,
		3,
		5*time.Second,
	); err != nil {
		// Re-queue on failure so events aren't lost.
		b.mu.Lock()
		b.queue = append(batch, b.queue...)
		b.mu.Unlock()
		b.log.Printf("[events] flush failed (%d events re-queued): %v", len(batch), err)
		return err
	}

	b.log.Printf("[events] flushed %d events (stored=%d)", len(batch), resp.Stored)
	return nil
}

// Len returns the current pending queue size.
func (b *Bus) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.queue)
}
