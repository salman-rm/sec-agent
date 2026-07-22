// Package config handles reading and writing sec_agent_config.json.
//
// Config file layout (initial download — provided by platform):
//
//	{
//	  "api_url":  "https://sec-platform.vercel.app",
//	  "uid":      "<firebase_uid>",
//	  "agent_id": "<agentId>",
//	  "token":    "<hex_token>",
//	  "subnet":   "192.168.1.0/24"
//	}
//
// After first-run registration the agent adds:
//
//	  "device_id":      "<uuid>",
//	  "registered_at":  "<RFC3339>"
package config

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config is the full agent configuration, persisted to disk as JSON.
type Config struct {
	APIURL         string `json:"api_url"`
	UID            string `json:"uid"`
	AgentID        string `json:"agent_id"`
	Token          string `json:"token"`
	Subnet         string `json:"subnet,omitempty"`
	DeviceID       string `json:"device_id,omitempty"`
	RegisteredAt   string `json:"registered_at,omitempty"`
	// Optional enrichment keys — embedded in the installer .ps1 by the platform.
	AbuseIPDBKey   string `json:"abuseipdb_key,omitempty"`
}

// Load reads and validates the config from path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse JSON: %w", err)
	}
	if cfg.APIURL == "" {
		return nil, fmt.Errorf("config missing api_url")
	}
	if cfg.UID == "" {
		return nil, fmt.Errorf("config missing uid")
	}
	if cfg.AgentID == "" {
		return nil, fmt.Errorf("config missing agent_id")
	}
	if cfg.Token == "" {
		return nil, fmt.Errorf("config missing token")
	}
	return &cfg, nil
}

// Save writes cfg to path atomically via a temp file + rename.
func Save(path string, cfg *Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return fmt.Errorf("write tmp: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename: %w", err)
	}
	return nil
}
