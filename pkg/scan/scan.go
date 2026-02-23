package scan

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/config"
	"sentinel/pkg/logger"
)

// ScanResult represents a single vulnerability finding
type ScanResult struct {
	URL         string  `json:"url"`
	Type        string  `json:"type"`
	Severity    string  `json:"severity"` // Critical, High, Medium, Low, Info
	Description string  `json:"description"`
	CVSSScore   float64 `json:"cvss_score"`
	Remediation string  `json:"remediation,omitempty"`
}

// securityHeaders defines headers to check with their severity and remediation
var securityHeaders = []struct {
	Name        string
	Severity    string
	CVSSScore   float64
	Remediation string
}{
	{"X-Frame-Options", "Medium", 4.3, "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' header to prevent clickjacking"},
	{"X-Content-Type-Options", "Low", 3.1, "Add 'X-Content-Type-Options: nosniff' header"},
	{"Content-Security-Policy", "Medium", 5.0, "Implement a Content-Security-Policy header to prevent XSS and injection attacks"},
	{"Strict-Transport-Security", "High", 6.1, "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header"},
	{"Permissions-Policy", "Low", 2.5, "Add Permissions-Policy header to control browser features"},
	{"Referrer-Policy", "Low", 3.0, "Add 'Referrer-Policy: strict-origin-when-cross-origin' header"},
	{"X-XSS-Protection", "Low", 2.0, "Add 'X-XSS-Protection: 1; mode=block' header (legacy browsers)"},
	{"Cross-Origin-Opener-Policy", "Low", 2.5, "Add 'Cross-Origin-Opener-Policy: same-origin' header"},
	{"Cross-Origin-Resource-Policy", "Low", 2.5, "Add 'Cross-Origin-Resource-Policy: same-origin' header"},
}

// sensitiveFiles defines files/paths to check for exposure
var sensitiveFiles = []struct {
	Path        string
	Description string
	Severity    string
	CVSSScore   float64
}{
	{"/.git/HEAD", "Git repository exposed", "Critical", 9.1},
	{"/.git/config", "Git config exposed", "Critical", 9.1},
	{"/.env", "Environment file exposed (may contain secrets)", "Critical", 9.8},
	{"/.env.backup", "Environment backup exposed", "Critical", 9.8},
	{"/.env.local", "Local environment file exposed", "Critical", 9.8},
	{"/robots.txt", "Robots.txt found (may disclose paths)", "Info", 0.0},
	{"/sitemap.xml", "Sitemap found (may disclose structure)", "Info", 0.0},
	{"/admin", "Admin panel accessible", "High", 7.5},
	{"/admin/login", "Admin login page found", "Medium", 5.0},
	{"/wp-admin", "WordPress admin found", "Medium", 5.0},
	{"/wp-login.php", "WordPress login found", "Medium", 5.0},
	{"/phpinfo.php", "PHP info page exposed", "High", 7.3},
	{"/.htaccess", "Apache htaccess exposed", "High", 6.5},
	{"/.htpasswd", "Apache htpasswd exposed", "Critical", 9.5},
	{"/server-status", "Apache server-status exposed", "High", 7.0},
	{"/server-info", "Apache server-info exposed", "High", 7.0},
	{"/.svn/entries", "SVN repository exposed", "Critical", 9.1},
	{"/.DS_Store", "macOS DS_Store file exposed", "Medium", 4.0},
	{"/backup.sql", "SQL backup file exposed", "Critical", 9.8},
	{"/database.sql", "SQL database dump exposed", "Critical", 9.8},
	{"/dump.sql", "SQL dump exposed", "Critical", 9.8},
	{"/config.php", "PHP config file exposed", "High", 8.0},
	{"/config.yml", "YAML config file exposed", "High", 8.0},
	{"/config.json", "JSON config file exposed", "High", 8.0},
	{"/web.config", "IIS web.config exposed", "High", 7.5},
	{"/crossdomain.xml", "Flash crossdomain policy found", "Medium", 4.3},
	{"/.well-known/security.txt", "Security.txt found (informational)", "Info", 0.0},
	{"/api/swagger.json", "Swagger API docs exposed", "Medium", 5.3},
	{"/api/v1/", "API endpoint accessible", "Info", 0.0},
	{"/graphql", "GraphQL endpoint found", "Medium", 5.0},
	{"/.dockerenv", "Docker environment file exposed", "High", 7.0},
	{"/docker-compose.yml", "Docker compose file exposed", "High", 8.0},
	{"/Dockerfile", "Dockerfile exposed", "Medium", 5.5},
	{"/.aws/credentials", "AWS credentials file exposed", "Critical", 10.0},
	{"/debug", "Debug endpoint accessible", "High", 7.5},
	{"/trace", "Trace endpoint accessible", "High", 7.5},
	{"/actuator", "Spring Boot actuator exposed", "High", 7.5},
	{"/actuator/health", "Spring Boot health endpoint", "Info", 0.0},
	{"/elmah.axd", "ELMAH error log exposed", "High", 7.0},
}

// dangerousHTTPMethods lists HTTP methods that should typically be disabled
var dangerousHTTPMethods = []string{"PUT", "DELETE", "TRACE", "CONNECT", "PATCH"}

// RunScan performs all security checks on the given targets
func RunScan(targets []string, cfg *config.Config, client *http.Client) []ScanResult {
	var results []ScanResult
	var mu sync.Mutex
	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup

	total := len(targets)
	completed := 0

	for _, target := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()

			url := ensureProtocol(t)
			logger.Debug("Scanning %s", url)

			var localResults []ScanResult

			// Rate limiting
			if cfg.RateLimit > 0 {
				time.Sleep(time.Duration(cfg.RateLimit) * time.Millisecond)
			}

			// 1. Header checks
			if cfg.Scan.Headers {
				localResults = append(localResults, checkHeaders(url, client)...)
			}

			// 2. Server info leak
			if cfg.Scan.ServerInfo {
				localResults = append(localResults, checkServerInfo(url, client)...)
			}

			// 3. TLS/SSL checks
			if cfg.Scan.TLS {
				localResults = append(localResults, checkTLS(t)...)
			}

			// 4. CORS misconfiguration
			if cfg.Scan.CORS {
				localResults = append(localResults, checkCORS(url, client)...)
			}

			// 5. HTTP methods
			if cfg.Scan.HTTPMethods {
				localResults = append(localResults, checkHTTPMethods(url, client)...)
			}

			// 6. Sensitive files (full scan only)
			if cfg.FullScan && cfg.Scan.SensitiveFiles {
				localResults = append(localResults, checkSensitiveFiles(url, client, cfg.RateLimit)...)
			}

			mu.Lock()
			results = append(results, localResults...)
			completed++
			logger.Info("Progress: %d/%d hosts scanned", completed, total)
			mu.Unlock()

		}(target)
	}

	wg.Wait()
	return results
}

func ensureProtocol(target string) string {
	if !strings.HasPrefix(target, "http") {
		return "https://" + target
	}
	return target
}

// checkHeaders verifies security headers are present
func checkHeaders(url string, client *http.Client) []ScanResult {
	var results []ScanResult

	resp, err := client.Get(url)
	if err != nil {
		// Fallback to HTTP
		httpURL := strings.Replace(url, "https://", "http://", 1)
		resp, err = client.Get(httpURL)
		if err != nil {
			return results
		}
	}
	defer resp.Body.Close()

	for _, h := range securityHeaders {
		if resp.Header.Get(h.Name) == "" {
			results = append(results, ScanResult{
				URL:         url,
				Type:        "Missing Header",
				Severity:    h.Severity,
				Description: fmt.Sprintf("Missing security header: %s", h.Name),
				CVSSScore:   h.CVSSScore,
				Remediation: h.Remediation,
			})
		}
	}

	return results
}

// checkServerInfo checks for information disclosure in response headers
func checkServerInfo(url string, client *http.Client) []ScanResult {
	var results []ScanResult

	resp, err := client.Get(url)
	if err != nil {
		return results
	}
	defer resp.Body.Close()

	// Server header
	if server := resp.Header.Get("Server"); server != "" {
		results = append(results, ScanResult{
			URL:         url,
			Type:        "Info Leak",
			Severity:    "Low",
			Description: fmt.Sprintf("Server header exposed: %s", server),
			CVSSScore:   2.6,
			Remediation: "Remove or obfuscate the Server header to prevent version disclosure",
		})
	}

	// X-Powered-By header
	if poweredBy := resp.Header.Get("X-Powered-By"); poweredBy != "" {
		results = append(results, ScanResult{
			URL:         url,
			Type:        "Info Leak",
			Severity:    "Low",
			Description: fmt.Sprintf("X-Powered-By header exposed: %s", poweredBy),
			CVSSScore:   2.6,
			Remediation: "Remove the X-Powered-By header to prevent technology disclosure",
		})
	}

	// X-AspNet-Version header
	if aspnet := resp.Header.Get("X-AspNet-Version"); aspnet != "" {
		results = append(results, ScanResult{
			URL:         url,
			Type:        "Info Leak",
			Severity:    "Medium",
			Description: fmt.Sprintf("ASP.NET version exposed: %s", aspnet),
			CVSSScore:   3.7,
			Remediation: "Remove X-AspNet-Version header from responses",
		})
	}

	// X-AspNetMvc-Version header
	if mvc := resp.Header.Get("X-AspNetMvc-Version"); mvc != "" {
		results = append(results, ScanResult{
			URL:         url,
			Type:        "Info Leak",
			Severity:    "Medium",
			Description: fmt.Sprintf("ASP.NET MVC version exposed: %s", mvc),
			CVSSScore:   3.7,
			Remediation: "Remove X-AspNetMvc-Version header from responses",
		})
	}

	return results
}

// checkTLS checks TLS/SSL configuration
func checkTLS(host string) []ScanResult {
	var results []ScanResult

	// Strip protocol
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")

	// Add port if missing
	if !strings.Contains(host, ":") {
		host = host + ":443"
	}

	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		host,
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		results = append(results, ScanResult{
			URL:         host,
			Type:        "TLS",
			Severity:    "High",
			Description: fmt.Sprintf("TLS connection failed: %v", err),
			CVSSScore:   7.4,
			Remediation: "Ensure TLS is properly configured and the certificate is valid",
		})
		return results
	}
	defer conn.Close()

	state := conn.ConnectionState()

	// Check TLS version
	switch state.Version {
	case tls.VersionTLS10:
		results = append(results, ScanResult{
			URL:         host,
			Type:        "TLS",
			Severity:    "High",
			Description: "TLS 1.0 is supported (deprecated and insecure)",
			CVSSScore:   7.4,
			Remediation: "Disable TLS 1.0 and use TLS 1.2 or higher",
		})
	case tls.VersionTLS11:
		results = append(results, ScanResult{
			URL:         host,
			Type:        "TLS",
			Severity:    "Medium",
			Description: "TLS 1.1 is supported (deprecated)",
			CVSSScore:   5.9,
			Remediation: "Disable TLS 1.1 and use TLS 1.2 or higher",
		})
	case tls.VersionTLS12:
		logger.Debug("TLS 1.2 supported on %s", host)
	case tls.VersionTLS13:
		logger.Debug("TLS 1.3 supported on %s (excellent)", host)
	}

	// Check certificate expiration
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]

		if time.Now().After(cert.NotAfter) {
			results = append(results, ScanResult{
				URL:         host,
				Type:        "TLS",
				Severity:    "Critical",
				Description: fmt.Sprintf("SSL certificate expired on %s", cert.NotAfter.Format("2006-01-02")),
				CVSSScore:   9.1,
				Remediation: "Renew the SSL/TLS certificate immediately",
			})
		} else if time.Until(cert.NotAfter) < 30*24*time.Hour {
			results = append(results, ScanResult{
				URL:         host,
				Type:        "TLS",
				Severity:    "Medium",
				Description: fmt.Sprintf("SSL certificate expires soon: %s", cert.NotAfter.Format("2006-01-02")),
				CVSSScore:   4.0,
				Remediation: "Plan certificate renewal before expiration",
			})
		}

		// Check for self-signed
		if cert.Issuer.CommonName == cert.Subject.CommonName {
			results = append(results, ScanResult{
				URL:         host,
				Type:        "TLS",
				Severity:    "Medium",
				Description: "Self-signed certificate detected",
				CVSSScore:   5.3,
				Remediation: "Use a certificate from a trusted Certificate Authority",
			})
		}
	}

	return results
}

// checkCORS checks for CORS misconfigurations
func checkCORS(url string, client *http.Client) []ScanResult {
	var results []ScanResult

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return results
	}
	req.Header.Set("Origin", "https://evil-attacker.com")

	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	defer resp.Body.Close()

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	acac := resp.Header.Get("Access-Control-Allow-Credentials")

	if acao == "*" {
		sev := "Medium"
		cvss := 5.3
		desc := "CORS allows any origin (Access-Control-Allow-Origin: *)"
		if acac == "true" {
			sev = "High"
			cvss = 8.1
			desc = "CORS allows any origin WITH credentials (critical misconfiguration)"
		}
		results = append(results, ScanResult{
			URL:         url,
			Type:        "CORS Misconfiguration",
			Severity:    sev,
			Description: desc,
			CVSSScore:   cvss,
			Remediation: "Restrict Access-Control-Allow-Origin to trusted domains only",
		})
	} else if acao == "https://evil-attacker.com" {
		results = append(results, ScanResult{
			URL:         url,
			Type:        "CORS Misconfiguration",
			Severity:    "High",
			Description: "CORS reflects arbitrary Origin header (allows any domain)",
			CVSSScore:   8.1,
			Remediation: "Validate Origin header against a whitelist of trusted domains",
		})
	}

	return results
}

// checkHTTPMethods checks for dangerous HTTP methods enabled
func checkHTTPMethods(url string, client *http.Client) []ScanResult {
	var results []ScanResult

	// First check OPTIONS
	req, err := http.NewRequest("OPTIONS", url, nil)
	if err != nil {
		return results
	}

	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	defer resp.Body.Close()

	allow := resp.Header.Get("Allow")
	if allow != "" {
		for _, method := range dangerousHTTPMethods {
			if strings.Contains(strings.ToUpper(allow), method) {
				sev := "Medium"
				cvss := 5.3
				if method == "PUT" || method == "DELETE" {
					sev = "High"
					cvss = 7.5
				}
				if method == "TRACE" {
					sev = "Medium"
					cvss = 5.3
				}
				results = append(results, ScanResult{
					URL:         url,
					Type:        "HTTP Method",
					Severity:    sev,
					Description: fmt.Sprintf("Dangerous HTTP method enabled: %s", method),
					CVSSScore:   cvss,
					Remediation: fmt.Sprintf("Disable the %s HTTP method if not required", method),
				})
			}
		}
	}

	// Check TRACE specifically
	req, err = http.NewRequest("TRACE", url, nil)
	if err != nil {
		return results
	}
	resp2, err := client.Do(req)
	if err == nil {
		defer resp2.Body.Close()
		if resp2.StatusCode == 200 {
			results = append(results, ScanResult{
				URL:         url,
				Type:        "HTTP Method",
				Severity:    "Medium",
				Description: "TRACE method is enabled (potential XST vulnerability)",
				CVSSScore:   5.3,
				Remediation: "Disable the TRACE HTTP method to prevent Cross-Site Tracing attacks",
			})
		}
	}

	return results
}

// checkSensitiveFiles probes for common sensitive files/paths
func checkSensitiveFiles(baseURL string, client *http.Client, rateLimit int) []ScanResult {
	var results []ScanResult

	for _, file := range sensitiveFiles {
		if rateLimit > 0 {
			time.Sleep(time.Duration(rateLimit) * time.Millisecond)
		}

		checkURL := baseURL + file.Path
		resp, err := client.Get(checkURL)
		if err != nil {
			continue
		}

		if resp.StatusCode == 200 {
			results = append(results, ScanResult{
				URL:         checkURL,
				Type:        "Sensitive File",
				Severity:    file.Severity,
				Description: file.Description,
				CVSSScore:   file.CVSSScore,
				Remediation: fmt.Sprintf("Block public access to %s", file.Path),
			})
		}
		resp.Body.Close()
	}

	return results
}
