package report

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"sentinel/pkg/scan"
)

func TestGenerateJSON(t *testing.T) {
	results := []scan.ScanResult{
		{
			URL:         "https://example.com",
			Type:        "Missing Header",
			Severity:    "Medium",
			Description: "Missing security header: X-Frame-Options",
			CVSSScore:   4.3,
			Remediation: "Add X-Frame-Options header",
		},
		{
			URL:         "https://example.com",
			Type:        "Info Leak",
			Severity:    "Low",
			Description: "Server header exposed: nginx",
			CVSSScore:   2.6,
		},
	}

	tmpFile, err := os.CreateTemp("", "sentinel-report-*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpFile.Close()
	defer os.Remove(tmpFile.Name())

	err = Generate(results, "example.com", tmpFile.Name(), time.Now().Add(-30*time.Second), false)
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	// Read and verify JSON
	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}

	var report Report
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to parse report JSON: %v", err)
	}

	if report.Target != "example.com" {
		t.Errorf("expected target example.com, got %s", report.Target)
	}
	if report.TotalIssues != 2 {
		t.Errorf("expected 2 issues, got %d", report.TotalIssues)
	}
	if report.Summary.Medium != 1 {
		t.Errorf("expected 1 medium issue, got %d", report.Summary.Medium)
	}
	if report.Summary.Low != 1 {
		t.Errorf("expected 1 low issue, got %d", report.Summary.Low)
	}
	if report.RiskScore <= 0 {
		t.Error("expected positive risk score")
	}
}

func TestGenerateHTML(t *testing.T) {
	results := []scan.ScanResult{
		{
			URL:         "https://example.com/.env",
			Type:        "Sensitive File",
			Severity:    "Critical",
			Description: "Environment file exposed",
			CVSSScore:   9.8,
			Remediation: "Block access to .env files",
		},
		{
			URL:         "https://example.com",
			Type:        "Missing Header",
			Severity:    "Medium",
			Description: "Missing CSP header",
			CVSSScore:   5.0,
		},
	}

	tmpJSON, err := os.CreateTemp("", "sentinel-report-*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpJSON.Close()
	defer os.Remove(tmpJSON.Name())

	// HTML file will be generated alongside
	htmlFile := tmpJSON.Name()[:len(tmpJSON.Name())-5] + ".html"
	defer os.Remove(htmlFile)

	err = Generate(results, "example.com", tmpJSON.Name(), time.Now().Add(-60*time.Second), true)
	if err != nil {
		t.Fatalf("Generate() with HTML error: %v", err)
	}

	// Check HTML file exists
	if _, err := os.Stat(htmlFile); os.IsNotExist(err) {
		t.Error("expected HTML report file to be created")
	}

	// Check HTML content
	htmlData, err := os.ReadFile(htmlFile)
	if err != nil {
		t.Fatalf("failed to read HTML report: %v", err)
	}

	htmlStr := string(htmlData)
	if len(htmlStr) < 100 {
		t.Error("HTML report seems too short")
	}
}

func TestRiskScoreCalculation(t *testing.T) {
	results := []scan.ScanResult{
		{Severity: "Critical", CVSSScore: 9.8},
		{Severity: "Critical", CVSSScore: 9.5},
	}

	tmpFile, err := os.CreateTemp("", "sentinel-report-*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpFile.Close()
	defer os.Remove(tmpFile.Name())

	err = Generate(results, "example.com", tmpFile.Name(), time.Now(), false)
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}

	var report Report
	json.Unmarshal(data, &report)

	if report.RiskLevel != "Critical" {
		t.Errorf("expected Critical risk level for all-critical findings, got %s", report.RiskLevel)
	}
	if report.RiskScore > 10 {
		t.Error("risk score should be capped at 10")
	}
}

func TestEmptyResults(t *testing.T) {
	var results []scan.ScanResult

	tmpFile, err := os.CreateTemp("", "sentinel-report-*.json")
	if err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}
	tmpFile.Close()
	defer os.Remove(tmpFile.Name())

	err = Generate(results, "safe.example.com", tmpFile.Name(), time.Now(), false)
	if err != nil {
		t.Fatalf("Generate() error: %v", err)
	}

	data, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}

	var report Report
	json.Unmarshal(data, &report)

	if report.RiskLevel != "Safe" {
		t.Errorf("expected Safe risk level for no findings, got %s", report.RiskLevel)
	}
	if report.RiskScore != 0 {
		t.Errorf("expected 0 risk score, got %.1f", report.RiskScore)
	}
}
