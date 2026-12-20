package storage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrSentinelMissing is returned when a storage requires a mount sentinel
// (e.g. an encrypted ZFS dataset guard) that is absent or unreadable.
// Callers (sync, lazy scan, index, delete, trash purge) MUST hard-fail and
// never tombstone or purge catalogue rows when this error is returned.
var ErrSentinelMissing = errors.New("storage: mount sentinel missing or dataset unmounted/locked")

// SentinelConfig controls hard-fail mount verification for a storage backend.
type SentinelConfig struct {
	SentinelPath    string
	RequireSentinel bool
}

// ParseSentinelConfig reads sentinel_path and require_sentinel from ConfigJSON.
func ParseSentinelConfig(configJSON []byte) SentinelConfig {
	if len(configJSON) == 0 {
		return SentinelConfig{}
	}
	var raw map[string]any
	if err := json.Unmarshal(configJSON, &raw); err != nil {
		return SentinelConfig{}
	}
	return SentinelConfigFromMap(raw)
}

// SentinelConfigFromMap reads sentinel_path and require_sentinel from a decoded config map.
func SentinelConfigFromMap(cfg map[string]any) SentinelConfig {
	if cfg == nil {
		return SentinelConfig{}
	}
	sp := strings.TrimSpace(ConfigString(cfg, "sentinel_path"))
	sp = strings.TrimLeft(strings.ReplaceAll(sp, `\`, "/"), "/")
	req := configBool(cfg["require_sentinel"])
	return SentinelConfig{SentinelPath: sp, RequireSentinel: req}
}

// IsPerUserSMB reports whether a storage's config JSON enables per-user SMB authentication.
func IsPerUserSMB(driver string, configJSON []byte) bool {
	if driver != "smb" || len(configJSON) == 0 {
		return false
	}
	var raw map[string]any
	if err := json.Unmarshal(configJSON, &raw); err != nil {
		return false
	}
	return IsPerUserSMBMap(driver, raw)
}

// IsPerUserSMBMap reports whether a decoded driver config enables per-user SMB authentication.
func IsPerUserSMBMap(driver string, cfg map[string]any) bool {
	if driver != "smb" || cfg == nil {
		return false
	}
	return configBool(cfg["per_user_auth"])
}

func configBool(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "1", "true", "yes", "on":
			return true
		}
	case float64:
		return b != 0
	case int:
		return b != 0
	}
	return false
}

// CheckSentinel verifies the configured sentinel file/path exists via drv.Stat.
// When RequireSentinel is true and SentinelPath is empty, it fails closed with
// ErrSentinelMissing. Any Stat error fails closed with ErrSentinelMissing.
func CheckSentinel(ctx context.Context, drv Driver, cfg SentinelConfig) error {
	if !cfg.RequireSentinel && cfg.SentinelPath == "" {
		return nil
	}
	if cfg.SentinelPath == "" {
		return fmt.Errorf("%w: require_sentinel is enabled but sentinel_path is empty", ErrSentinelMissing)
	}
	if drv == nil {
		return fmt.Errorf("%w: %s: storage driver unavailable", ErrSentinelMissing, cfg.SentinelPath)
	}
	if _, err := drv.Stat(ctx, cfg.SentinelPath); err != nil {
		return fmt.Errorf("%w: %s: %v", ErrSentinelMissing, cfg.SentinelPath, err)
	}
	return nil
}
