package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Config holds the full Sentinel configuration
type Config struct {
	Target      string      `yaml:"target"`
	Output      string      `yaml:"output"`
	Concurrency int         `yaml:"concurrency"`
	FullScan    bool        `yaml:"full_scan"`
	RateLimit   int         `yaml:"rate_limit_ms"` // milliseconds between requests
	Timeout     int         `yaml:"timeout_s"`     // HTTP timeout in seconds
	Proxy       string      `yaml:"proxy"`
	UserAgent   string      `yaml:"user_agent"`
	Verbose     bool        `yaml:"verbose"`
	ReportHTML  bool        `yaml:"report_html"`
	Recon       ReconConfig `yaml:"recon"`
	Scan        ScanConfig  `yaml:"scan"`
}

type ReconConfig struct {
	CrtSh       bool `yaml:"crtsh"`
	DNSBrute    bool `yaml:"dns_bruteforce"`
	ResolveOnly bool `yaml:"resolve_only"` // only keep subdomains that resolve
}

type ScanConfig struct {
	Headers        bool `yaml:"headers"`
	SensitiveFiles bool `yaml:"sensitive_files"`
	TLS            bool `yaml:"tls"`
	CORS           bool `yaml:"cors"`
	HTTPMethods    bool `yaml:"http_methods"`
	ServerInfo     bool `yaml:"server_info"`
}

// DefaultConfig returns sensible defaults
func DefaultConfig() *Config {
	return &Config{
		Output:      "report.json",
		Concurrency: 10,
		RateLimit:   100,
		Timeout:     10,
		UserAgent:   "Sentinel/2.0 Security Scanner",
		Verbose:     false,
		ReportHTML:  true,
		Recon: ReconConfig{
			CrtSh:       true,
			DNSBrute:    true,
			ResolveOnly: true,
		},
		Scan: ScanConfig{
			Headers:        true,
			SensitiveFiles: true,
			TLS:            true,
			CORS:           true,
			HTTPMethods:    true,
			ServerInfo:     true,
		},
	}
}

// LoadFromFile loads config from a YAML file, merging with defaults
func LoadFromFile(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %v", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config YAML: %v", err)
	}

	return cfg, nil
}

// Validate checks that the config is valid
func (c *Config) Validate() error {
	if c.Target == "" {
		return fmt.Errorf("target domain is required")
	}
	if c.Concurrency < 1 {
		c.Concurrency = 1
	}
	if c.Concurrency > 50 {
		c.Concurrency = 50
	}
	if c.Timeout < 1 {
		c.Timeout = 10
	}
	if c.RateLimit < 0 {
		c.RateLimit = 0
	}
	return nil
}
