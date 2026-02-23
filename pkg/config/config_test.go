package config

import (
	"os"
	"testing"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.Concurrency != 10 {
		t.Errorf("expected concurrency 10, got %d", cfg.Concurrency)
	}
	if cfg.Timeout != 10 {
		t.Errorf("expected timeout 10, got %d", cfg.Timeout)
	}
	if cfg.Output != "report.json" {
		t.Errorf("expected output report.json, got %s", cfg.Output)
	}
	if !cfg.Recon.CrtSh {
		t.Error("expected crtsh to be enabled by default")
	}
	if !cfg.Scan.Headers {
		t.Error("expected headers scan to be enabled by default")
	}
	if !cfg.Scan.TLS {
		t.Error("expected TLS scan to be enabled by default")
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     *Config
		wantErr bool
	}{
		{
			name:    "empty target",
			cfg:     &Config{},
			wantErr: true,
		},
		{
			name:    "valid config",
			cfg:     &Config{Target: "example.com", Concurrency: 5, Timeout: 10},
			wantErr: false,
		},
		{
			name:    "negative concurrency gets corrected",
			cfg:     &Config{Target: "example.com", Concurrency: -1},
			wantErr: false,
		},
		{
			name:    "excessive concurrency gets capped",
			cfg:     &Config{Target: "example.com", Concurrency: 100},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateConcurrencyCap(t *testing.T) {
	cfg := &Config{Target: "example.com", Concurrency: 100}
	_ = cfg.Validate()
	if cfg.Concurrency != 50 {
		t.Errorf("expected concurrency capped at 50, got %d", cfg.Concurrency)
	}

	cfg2 := &Config{Target: "example.com", Concurrency: -5}
	_ = cfg2.Validate()
	if cfg2.Concurrency != 1 {
		t.Errorf("expected concurrency minimum 1, got %d", cfg2.Concurrency)
	}
}

func TestLoadFromFile(t *testing.T) {
	content := `
target: test.example.com
output: test-report.json
concurrency: 5
full_scan: true
rate_limit_ms: 200
timeout_s: 15
verbose: true
recon:
  crtsh: true
  dns_bruteforce: false
scan:
  headers: true
  tls: false
`
	tmpFile, err := os.CreateTemp("", "sentinel-config-*.yml")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	defer os.Remove(tmpFile.Name())

	if _, err := tmpFile.Write([]byte(content)); err != nil {
		t.Fatalf("failed to write temp file: %v", err)
	}
	tmpFile.Close()

	cfg, err := LoadFromFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("LoadFromFile() error: %v", err)
	}

	if cfg.Target != "test.example.com" {
		t.Errorf("expected target test.example.com, got %s", cfg.Target)
	}
	if cfg.Concurrency != 5 {
		t.Errorf("expected concurrency 5, got %d", cfg.Concurrency)
	}
	if !cfg.FullScan {
		t.Error("expected full_scan true")
	}
	if cfg.RateLimit != 200 {
		t.Errorf("expected rate_limit 200, got %d", cfg.RateLimit)
	}
	if !cfg.Recon.CrtSh {
		t.Error("expected crtsh true")
	}
	if cfg.Recon.DNSBrute {
		t.Error("expected dns_bruteforce false")
	}
	if cfg.Scan.TLS {
		t.Error("expected tls false")
	}
}

func TestLoadFromFileNotFound(t *testing.T) {
	_, err := LoadFromFile("/nonexistent/config.yml")
	if err == nil {
		t.Error("expected error for nonexistent file")
	}
}
