// Package transport provides an HTTP client that attaches the agent's bearer
// token to every request, retries transient failures, buffers payloads to a
// local JSONL queue when the platform is unreachable, and automatically
// rotates the token on 401 responses.
package transport

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/sec-platform/sec-agent/internal/config"
)

const (
	queueFile      = "sec_agent_queue.jsonl"
	maxQueueBytes  = 10 * 1024 * 1024 // 10 MB hard limit
	drainBatchSize = 20               // entries to re-send per cycle
)

// Logger is the minimal interface transport needs.
type Logger interface {
	Printf(format string, args ...interface{})
}

// queueEntry is one persisted offline request.
type queueEntry struct {
	Path     string `json:"path"`
	BodyB64  string `json:"body_b64"` // base64-encoded JSON body
	QueuedAt int64  `json:"queued_at"` // Unix ms
}

// Client is a configured HTTP client for the SEC platform API.
type Client struct {
	mu         sync.Mutex
	baseURL    string
	token      string
	cfg        *config.Config // nil if no config save needed
	cfgPath    string         // path to persist config updates
	httpClient *http.Client
	log        Logger
	queuePath  string
}

// NewClient returns a Client pointed at baseURL, authenticating with token.
func NewClient(baseURL, token string) *Client {
	return &Client{
		baseURL:    baseURL,
		token:      token,
		httpClient: &http.Client{Timeout: 30 * time.Second},
		queuePath:  queueFile,
	}
}

// WithConfig attaches the live config so the client can persist token rotations.
func (c *Client) WithConfig(cfg *config.Config, cfgPath string) *Client {
	c.cfg = cfg
	c.cfgPath = cfgPath
	return c
}

// WithLogger attaches a logger.
func (c *Client) WithLogger(log Logger) *Client {
	c.log = log
	return c
}

// UpdateToken replaces the in-memory bearer token.
func (c *Client) UpdateToken(token string) {
	c.mu.Lock()
	c.token = token
	c.mu.Unlock()
}

func (c *Client) logf(format string, args ...interface{}) {
	if c.log != nil {
		c.log.Printf(format, args...)
	}
}

// ─── Core helpers ─────────────────────────────────────────────────────────────

// marshalPayload converts payload to JSON bytes.
// If payload is already []byte it is used as-is.
func marshalPayload(payload interface{}) ([]byte, error) {
	if payload == nil {
		return nil, nil
	}
	if b, ok := payload.([]byte); ok {
		return b, nil
	}
	return json.Marshal(payload)
}

// postBytes sends pre-marshalled bytes to path and decodes the response into dst.
// Returns (statusCode, error).
func (c *Client) postBytes(path string, body []byte, dst interface{}) (int, error) {
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()

	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, fmt.Errorf("http do: %w", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))

	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		if c.rotateToken() {
			return c.postBytes(path, body, dst) // one retry with new token
		}
		return 401, fmt.Errorf("authentication failed (401)")

	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		if dst != nil && len(respBody) > 0 {
			if err := json.Unmarshal(respBody, dst); err != nil {
				return resp.StatusCode, fmt.Errorf("decode response: %w", err)
			}
		}
		return resp.StatusCode, nil

	default:
		return resp.StatusCode, fmt.Errorf("server %d: %s", resp.StatusCode, string(respBody))
	}
}

// ─── Public API ───────────────────────────────────────────────────────────────

// Post marshals payload as JSON and POSTs it to path, decoding the response
// into dst (may be nil).  No retry, no queue.
func (c *Client) Post(path string, payload interface{}, dst interface{}) error {
	body, err := marshalPayload(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	_, err = c.postBytes(path, body, dst)
	return err
}

// PostWithRetry marshals payload as JSON and POSTs to path, retrying up to
// maxRetries times (with retryDelay between).  On 401 the token is rotated
// once and retried.  If all retries fail the payload is appended to the local
// JSONL offline queue so it can be delivered when connectivity returns.
// Decodes the successful response into dst (may be nil).
func (c *Client) PostWithRetry(path string, payload interface{}, dst interface{}, maxRetries int, retryDelay time.Duration) error {
	body, err := marshalPayload(payload)
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}

	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		status, err := c.postBytes(path, body, dst)
		if err == nil {
			go c.drainQueue()
			return nil
		}
		if status == 401 {
			return err // already rotated inside postBytes
		}
		lastErr = err
		c.logf("[transport] attempt %d/%d for %s failed: %v", attempt+1, maxRetries+1, path, err)
		if attempt < maxRetries {
			time.Sleep(retryDelay)
		}
	}

	c.enqueue(path, body)
	return fmt.Errorf("all %d attempt(s) failed (queued): %w", maxRetries+1, lastErr)
}

// Get sends a GET to baseURL+path and decodes the JSON response into dst.
func (c *Client) Get(path string, dst interface{}) error {
	c.mu.Lock()
	tok := c.token
	c.mu.Unlock()

	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http do: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 65536))

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server %d: %s", resp.StatusCode, string(body))
	}
	if dst != nil {
		return json.Unmarshal(body, dst)
	}
	return nil
}

// ─── Token Rotation ───────────────────────────────────────────────────────────

func (c *Client) rotateToken() bool {
	c.mu.Lock()
	cfg := c.cfg
	c.mu.Unlock()
	if cfg == nil {
		return false
	}

	reqBody, _ := json.Marshal(map[string]string{
		"uid":     cfg.UID,
		"agentId": cfg.AgentID,
		"token":   cfg.Token,
	})
	req, err := http.NewRequest(http.MethodPost, c.baseURL+"/api/agent/refresh-token", bytes.NewReader(reqBody))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		return false
	}
	defer resp.Body.Close()

	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Token == "" {
		return false
	}

	c.mu.Lock()
	c.token = out.Token
	cfg.Token = out.Token
	c.mu.Unlock()

	c.logf("[transport] token rotated successfully")
	if c.cfgPath != "" {
		_ = config.Save(c.cfgPath, cfg)
	}
	return true
}

// ─── JSONL Offline Queue ──────────────────────────────────────────────────────

func (c *Client) enqueue(path string, body []byte) {
	if info, err := os.Stat(c.queuePath); err == nil && info.Size() >= maxQueueBytes {
		c.logf("[transport] queue at limit — dropping %s", path)
		return
	}
	entry := queueEntry{
		Path:     path,
		BodyB64:  base64.StdEncoding.EncodeToString(body),
		QueuedAt: time.Now().UnixMilli(),
	}
	line, _ := json.Marshal(entry)
	f, err := os.OpenFile(c.queuePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = fmt.Fprintf(f, "%s\n", line)
	c.logf("[transport] queued %s (%d bytes)", path, len(body))
}

func (c *Client) drainQueue() {
	f, err := os.Open(c.queuePath)
	if err != nil {
		return
	}
	var kept []queueEntry
	var sent int

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 2*1024*1024), 2*1024*1024)
	for scanner.Scan() {
		var e queueEntry
		if err := json.Unmarshal(scanner.Bytes(), &e); err != nil {
			continue
		}
		if sent < drainBatchSize {
			body, err := base64.StdEncoding.DecodeString(e.BodyB64)
			if err != nil {
				continue
			}
			status, err := c.postBytes(e.Path, body, nil)
			if err == nil || status == 401 {
				sent++
				continue
			}
		}
		kept = append(kept, e)
	}
	f.Close()

	if sent == 0 {
		return
	}
	if len(kept) == 0 {
		_ = os.Remove(c.queuePath)
	} else {
		tmp := c.queuePath + ".tmp"
		out, err := os.Create(tmp)
		if err == nil {
			for _, e := range kept {
				line, _ := json.Marshal(e)
				_, _ = fmt.Fprintf(out, "%s\n", line)
			}
			out.Close()
			_ = os.Rename(tmp, c.queuePath)
		}
	}
	c.logf("[transport] drained %d queued request(s), %d remaining", sent, len(kept))
}

// QueuePath returns the JSONL queue file path.
func (c *Client) QueuePath() string {
	abs, _ := filepath.Abs(c.queuePath)
	return abs
}
