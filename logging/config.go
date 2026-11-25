// Package logging centralises the service logger: one UTC, four-column console
// format, JSON mode, caller reporting, request correlation and redaction.
package logging

import (
	"fmt"
	"strings"
)

// Config is the optional logging block in config.yaml.
type Config struct {
	Level  string `yaml:"level"`
	Format string `yaml:"format"`
	Color  string `yaml:"color"`
	Caller *bool  `yaml:"caller"`
}

// DefaultConfig returns the settings used when the logging block is omitted.
func DefaultConfig() Config {
	caller := true
	return Config{Level: "info", Format: "console", Color: "auto", Caller: &caller}
}

// ApplyDefaults fills every omitted setting. A pointer is used for caller so
// an explicit false survives, while an omitted value still defaults to true.
func (c *Config) ApplyDefaults() {
	if strings.TrimSpace(c.Level) == "" {
		c.Level = "info"
	}
	if strings.TrimSpace(c.Format) == "" {
		c.Format = "console"
	}
	if strings.TrimSpace(c.Color) == "" {
		c.Color = "auto"
	}
	if c.Caller == nil {
		caller := true
		c.Caller = &caller
	}
}

// CallerEnabled reports the effective caller setting.
func (c Config) CallerEnabled() bool {
	return c.Caller == nil || *c.Caller
}

// Validate rejects an invalid logging block at startup. Unknown YAML keys are
// already rejected by the strict configuration decoder.
func (c Config) Validate() error {
	switch strings.ToLower(strings.TrimSpace(c.Level)) {
	case "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("logging.level must be one of debug, info, warn, error; got %q", c.Level)
	}
	switch strings.ToLower(strings.TrimSpace(c.Format)) {
	case "console", "json":
	default:
		return fmt.Errorf("logging.format must be console or json; got %q", c.Format)
	}
	switch strings.ToLower(strings.TrimSpace(c.Color)) {
	case "auto", "always", "never":
	default:
		return fmt.Errorf("logging.color must be auto, always or never; got %q", c.Color)
	}
	return nil
}
