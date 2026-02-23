package report

import (
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"sort"
	"strings"
	"time"

	"sentinel/pkg/logger"
	"sentinel/pkg/scan"
)

// Report holds the full scan report data
type Report struct {
	Target      string            `json:"target"`
	ScanDate    string            `json:"scan_date"`
	Duration    string            `json:"duration"`
	TotalIssues int               `json:"total_issues"`
	RiskScore   float64           `json:"risk_score"`
	RiskLevel   string            `json:"risk_level"`
	Summary     SeveritySummary   `json:"summary"`
	Results     []scan.ScanResult `json:"results"`
}

// SeveritySummary holds counts per severity
type SeveritySummary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Generate creates JSON and optional HTML reports
func Generate(results []scan.ScanResult, target, filename string, startTime time.Time, generateHTML bool) error {
	// Sort results by severity
	severityOrder := map[string]int{"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
	sort.Slice(results, func(i, j int) bool {
		return severityOrder[results[i].Severity] < severityOrder[results[j].Severity]
	})

	// Build summary
	summary := SeveritySummary{}
	var totalCVSS float64
	for _, r := range results {
		switch r.Severity {
		case "Critical":
			summary.Critical++
		case "High":
			summary.High++
		case "Medium":
			summary.Medium++
		case "Low":
			summary.Low++
		case "Info":
			summary.Info++
		}
		totalCVSS += r.CVSSScore
	}

	// Calculate risk score (weighted average)
	riskScore := 0.0
	if len(results) > 0 {
		weighted := float64(summary.Critical)*10 + float64(summary.High)*7.5 + float64(summary.Medium)*5 + float64(summary.Low)*2.5 + float64(summary.Info)*0.5
		riskScore = weighted / float64(len(results))
		if riskScore > 10 {
			riskScore = 10
		}
	}

	riskLevel := "Safe"
	switch {
	case riskScore >= 8:
		riskLevel = "Critical"
	case riskScore >= 6:
		riskLevel = "High"
	case riskScore >= 4:
		riskLevel = "Medium"
	case riskScore >= 2:
		riskLevel = "Low"
	}

	report := Report{
		Target:      target,
		ScanDate:    time.Now().Format("2006-01-02 15:04:05"),
		Duration:    time.Since(startTime).Round(time.Second).String(),
		TotalIssues: len(results),
		RiskScore:   riskScore,
		RiskLevel:   riskLevel,
		Summary:     summary,
		Results:     results,
	}

	// Print summary to console
	logger.Info("═══════════════════════════════════════")
	logger.Info("SCAN SUMMARY for %s", target)
	logger.Info("═══════════════════════════════════════")
	logger.Info("Total Issues: %d", report.TotalIssues)
	logger.Info("Risk Score:   %.1f/10 (%s)", report.RiskScore, report.RiskLevel)
	logger.Info("Critical: %d | High: %d | Medium: %d | Low: %d | Info: %d",
		summary.Critical, summary.High, summary.Medium, summary.Low, summary.Info)
	logger.Info("Duration: %s", report.Duration)

	// Generate JSON report
	if err := generateJSON(report, filename); err != nil {
		return err
	}
	logger.Info("JSON report saved to %s", filename)

	// Generate HTML report
	if generateHTML {
		htmlFile := strings.TrimSuffix(filename, ".json") + ".html"
		if err := generateHTMLReport(report, htmlFile); err != nil {
			logger.Warn("Failed to generate HTML report: %v", err)
		} else {
			logger.Info("HTML report saved to %s", htmlFile)
		}
	}

	return nil
}

func generateJSON(report Report, filename string) error {
	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create report file: %v", err)
	}
	defer file.Close()

	encoder := json.NewEncoder(file)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func generateHTMLReport(report Report, filename string) error {
	tmpl, err := template.New("report").Funcs(template.FuncMap{
		"severityColor": func(sev string) string {
			switch sev {
			case "Critical":
				return "#dc2626"
			case "High":
				return "#ea580c"
			case "Medium":
				return "#d97706"
			case "Low":
				return "#2563eb"
			default:
				return "#6b7280"
			}
		},
		"riskColor": func(level string) string {
			switch level {
			case "Critical":
				return "#dc2626"
			case "High":
				return "#ea580c"
			case "Medium":
				return "#d97706"
			case "Low":
				return "#2563eb"
			default:
				return "#16a34a"
			}
		},
		"tof": func(i int) float64 { return float64(i) },
		"mulf": func(a, b float64) float64 { return a * b },
		"divf": func(a, b float64) float64 {
			if b == 0 {
				return 0
			}
			return a / b
		},
	}).Parse(htmlTemplate)
	if err != nil {
		return fmt.Errorf("template parse error: %v", err)
	}

	file, err := os.Create(filename)
	if err != nil {
		return fmt.Errorf("failed to create HTML file: %v", err)
	}
	defer file.Close()

	return tmpl.Execute(file, report)
}

const htmlTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Sentinel Security Report - {{.Target}}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0f172a; color: #e2e8f0; line-height: 1.6; }
  .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
  .header { text-align: center; padding: 40px 0; border-bottom: 1px solid #334155; }
  .header h1 { font-size: 2.5em; color: #a78bfa; margin-bottom: 10px; }
  .header .target { font-size: 1.3em; color: #94a3b8; }
  .header .meta { margin-top: 15px; color: #64748b; font-size: 0.9em; }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; margin: 30px 0; }
  .stat-card { background: #1e293b; border-radius: 12px; padding: 24px; text-align: center; border: 1px solid #334155; }
  .stat-card .number { font-size: 2.5em; font-weight: bold; }
  .stat-card .label { color: #94a3b8; margin-top: 5px; font-size: 0.9em; }
  .risk-score { background: linear-gradient(135deg, #1e293b, #0f172a); border: 2px solid {{riskColor .RiskLevel}}; }
  .risk-score .number { color: {{riskColor .RiskLevel}}; }
  .severity-bar { display: flex; height: 8px; border-radius: 4px; overflow: hidden; margin: 30px 0; }
  .severity-bar div { transition: width 0.3s; }
  .findings { margin: 30px 0; }
  .findings h2 { font-size: 1.5em; margin-bottom: 20px; color: #a78bfa; }
  .finding { background: #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 12px; border-left: 4px solid; }
  .finding-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
  .finding-type { font-weight: 600; font-size: 1.1em; }
  .badge { padding: 4px 12px; border-radius: 20px; font-size: 0.8em; font-weight: 600; color: white; }
  .finding-url { color: #60a5fa; font-family: monospace; font-size: 0.9em; word-break: break-all; }
  .finding-desc { color: #cbd5e1; margin: 8px 0; }
  .finding-remediation { color: #94a3b8; font-size: 0.85em; padding: 10px; background: #0f172a; border-radius: 6px; margin-top: 10px; }
  .finding-remediation strong { color: #a78bfa; }
  .cvss { font-family: monospace; color: #94a3b8; font-size: 0.85em; }
  .footer { text-align: center; padding: 30px 0; color: #475569; border-top: 1px solid #334155; margin-top: 40px; }
  @media (max-width: 768px) { .stats { grid-template-columns: 1fr 1fr; } }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <h1>SENTINEL</h1>
    <div class="target">Security Report for <strong>{{.Target}}</strong></div>
    <div class="meta">Scanned on {{.ScanDate}} | Duration: {{.Duration}}</div>
  </div>

  <div class="stats">
    <div class="stat-card risk-score">
      <div class="number">{{printf "%.1f" .RiskScore}}</div>
      <div class="label">Risk Score ({{.RiskLevel}})</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color: #dc2626;">{{.Summary.Critical}}</div>
      <div class="label">Critical</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color: #ea580c;">{{.Summary.High}}</div>
      <div class="label">High</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color: #d97706;">{{.Summary.Medium}}</div>
      <div class="label">Medium</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color: #2563eb;">{{.Summary.Low}}</div>
      <div class="label">Low</div>
    </div>
    <div class="stat-card">
      <div class="number" style="color: #6b7280;">{{.Summary.Info}}</div>
      <div class="label">Info</div>
    </div>
  </div>

  {{if .Results}}
  <div class="severity-bar">
    {{if .Summary.Critical}}<div style="width: {{printf "%.0f" (divf (mulf (tof .Summary.Critical) 100) (tof .TotalIssues))}}%; background: #dc2626;"></div>{{end}}
    {{if .Summary.High}}<div style="width: {{printf "%.0f" (divf (mulf (tof .Summary.High) 100) (tof .TotalIssues))}}%; background: #ea580c;"></div>{{end}}
    {{if .Summary.Medium}}<div style="width: {{printf "%.0f" (divf (mulf (tof .Summary.Medium) 100) (tof .TotalIssues))}}%; background: #d97706;"></div>{{end}}
    {{if .Summary.Low}}<div style="width: {{printf "%.0f" (divf (mulf (tof .Summary.Low) 100) (tof .TotalIssues))}}%; background: #2563eb;"></div>{{end}}
    {{if .Summary.Info}}<div style="width: {{printf "%.0f" (divf (mulf (tof .Summary.Info) 100) (tof .TotalIssues))}}%; background: #6b7280;"></div>{{end}}
  </div>
  {{end}}

  <div class="findings">
    <h2>Findings ({{.TotalIssues}} issues)</h2>
    {{range .Results}}
    <div class="finding" style="border-left-color: {{severityColor .Severity}};">
      <div class="finding-header">
        <span class="finding-type">{{.Type}}</span>
        <span>
          <span class="badge" style="background: {{severityColor .Severity}};">{{.Severity}}</span>
          <span class="cvss">CVSS {{printf "%.1f" .CVSSScore}}</span>
        </span>
      </div>
      <div class="finding-url">{{.URL}}</div>
      <div class="finding-desc">{{.Description}}</div>
      {{if .Remediation}}
      <div class="finding-remediation"><strong>Remediation:</strong> {{.Remediation}}</div>
      {{end}}
    </div>
    {{end}}
  </div>

  <div class="footer">
    Generated by Sentinel v2.0 - Advanced Blackbox Security Scanner
  </div>
</div>
</body>
</html>`
