package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"sentinel/pkg/config"
	"sentinel/pkg/logger"
	"sentinel/pkg/recon"
	"sentinel/pkg/report"
	"sentinel/pkg/scan"
)

func main() {
	// CLI flags
	target := flag.String("target", "", "Target domain (e.g., example.com)")
	output := flag.String("output", "report.json", "Output file for the report")
	concurrency := flag.Int("concurrency", 10, "Number of concurrent workers")
	fullScan := flag.Bool("full", false, "Enable full scan (sensitive files, all checks)")
	configFile := flag.String("config", "", "Path to YAML config file")
	verbose := flag.Bool("verbose", false, "Enable verbose/debug output")
	rateLimit := flag.Int("rate", 100, "Rate limit in ms between requests")
	timeout := flag.Int("timeout", 10, "HTTP timeout in seconds")
	proxy := flag.String("proxy", "", "HTTP proxy URL (e.g., http://127.0.0.1:8080)")
	noHTML := flag.Bool("no-html", false, "Disable HTML report generation")
	noDNSBrute := flag.Bool("no-dns-brute", false, "Disable DNS bruteforce")
	noResolve := flag.Bool("no-resolve", false, "Don't filter unresolved subdomains")
	userAgent := flag.String("ua", "Sentinel/2.0 Security Scanner", "Custom User-Agent string")

	flag.Parse()

	// Load config
	var cfg *config.Config
	if *configFile != "" {
		var err error
		cfg, err = config.LoadFromFile(*configFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading config: %v\n", err)
			os.Exit(1)
		}
	} else {
		cfg = config.DefaultConfig()
	}

	// CLI flags override config file
	if *target != "" {
		cfg.Target = *target
	}
	if *output != "report.json" || cfg.Output == "" {
		cfg.Output = *output
	}
	cfg.Concurrency = *concurrency
	cfg.FullScan = *fullScan
	cfg.Verbose = *verbose
	cfg.RateLimit = *rateLimit
	cfg.Timeout = *timeout
	cfg.Proxy = *proxy
	cfg.ReportHTML = !*noHTML
	cfg.UserAgent = *userAgent
	cfg.Recon.DNSBrute = !*noDNSBrute
	cfg.Recon.ResolveOnly = !*noResolve

	// Validate
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		fmt.Println("\nUsage: sentinel -target <domain> [options]")
		flag.PrintDefaults()
		os.Exit(1)
	}

	// Setup logger
	logger.Verbose = cfg.Verbose

	// Print banner
	logger.Banner()

	startTime := time.Now()
	logger.Info("Target: %s", cfg.Target)
	logger.Info("Concurrency: %d | Rate Limit: %dms | Timeout: %ds", cfg.Concurrency, cfg.RateLimit, cfg.Timeout)
	if cfg.FullScan {
		logger.Info("Mode: FULL SCAN (all checks enabled)")
	} else {
		logger.Info("Mode: QUICK SCAN (use -full for complete scan)")
	}

	// Build HTTP client
	client := buildHTTPClient(cfg)

	// ═══════════════════════════════════════════
	// Phase 1: Reconnaissance
	// ═══════════════════════════════════════════
	logger.Phase(1, "Reconnaissance (Subdomain Enumeration)")

	subdomains, err := recon.EnumerateSubdomains(cfg.Target, cfg.Recon.DNSBrute, cfg.Recon.ResolveOnly, client)
	if err != nil {
		logger.Error("Recon failed: %v", err)
		os.Exit(1)
	}

	aliveCount := 0
	var targetList []string
	for _, sub := range subdomains {
		if sub.Alive {
			aliveCount++
		}
		targetList = append(targetList, sub.Name)
		logger.Debug("  [%s] %s (alive=%v)", sub.Source, sub.Name, sub.Alive)
	}
	logger.Info("Found %d subdomains (%d alive)", len(subdomains), aliveCount)

	// ═══════════════════════════════════════════
	// Phase 2: Vulnerability Scanning
	// ═══════════════════════════════════════════
	logger.Phase(2, "Vulnerability Scanning")

	vulns := scan.RunScan(targetList, cfg, client)

	// Print findings with colors
	fmt.Println()
	for _, v := range vulns {
		logger.Result(v.Severity, v.URL, v.Description)
	}

	// ═══════════════════════════════════════════
	// Phase 3: Report Generation
	// ═══════════════════════════════════════════
	logger.Phase(3, "Report Generation")

	if err := report.Generate(vulns, cfg.Target, cfg.Output, startTime, cfg.ReportHTML); err != nil {
		logger.Error("Failed to generate report: %v", err)
		os.Exit(1)
	}

	logger.Info("Scan completed in %s", time.Since(startTime).Round(time.Second))
}

// buildHTTPClient creates an HTTP client with proxy, timeout, and TLS config
func buildHTTPClient(cfg *config.Config) *http.Client {
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		MaxIdleConns:    100,
		IdleConnTimeout: 30 * time.Second,
	}

	// Proxy support
	if cfg.Proxy != "" {
		proxyURL, err := url.Parse(cfg.Proxy)
		if err != nil {
			logger.Warn("Invalid proxy URL: %v (continuing without proxy)", err)
		} else {
			transport.Proxy = http.ProxyURL(proxyURL)
			logger.Info("Using proxy: %s", cfg.Proxy)
		}
	}

	client := &http.Client{
		Timeout:   time.Duration(cfg.Timeout) * time.Second,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	// Set User-Agent via a custom RoundTripper wrapper
	client.Transport = &uaTransport{
		inner:     transport,
		userAgent: cfg.UserAgent,
	}

	return client
}

// uaTransport wraps http.RoundTripper to inject User-Agent
type uaTransport struct {
	inner     http.RoundTripper
	userAgent string
}

func (t *uaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", t.userAgent)
	return t.inner.RoundTrip(req)
}
