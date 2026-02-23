package scan

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/crawl"
	"sentinel/pkg/fuzz"
)

type ScanResult struct {
	URL         string `json:"url"`
	Type        string `json:"type"` // SQLi, XSS, Info, etc.
	Severity    string `json:"severity"` // High, Medium, Low, Info
	Description string `json:"description"`
}

func RunScan(targets []string, concurrency int, fullScan bool) []ScanResult {
	var results []ScanResult
	var mu sync.Mutex
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup

	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // Don't follow redirects automatically for header checks
		},
	}

	for _, target := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t string) {
			defer wg.Done()
			defer func() { <-sem }()

			// Ensure target has protocol
			url := t
			if !strings.HasPrefix(url, "http") {
				url = "https://" + url
			}

			fmt.Printf("[Scan] Checking %s\n", url)

			// 1. Basic Availability & Headers check
			resp, err := client.Get(url)
			if err != nil {
				// Try HTTP if HTTPS fails
				url = "http://" + t
				resp, err = client.Get(url)
				if err != nil {
					return // Host down or unreachable
				}
			}
			defer resp.Body.Close()

			// Check Security Headers
			headers := []string{"X-Frame-Options", "X-Content-Type-Options", "Content-Security-Policy"}
			for _, h := range headers {
				if resp.Header.Get(h) == "" {
					mu.Lock()
					results = append(results, ScanResult{
						URL:         url,
						Type:        "Missing Header",
						Severity:    "Low",
						Description: fmt.Sprintf("Missing security header: %s", h),
					})
					mu.Unlock()
				}
			}

			// Check Server Header (Info Leak)
			if server := resp.Header.Get("Server"); server != "" {
				mu.Lock()
				results = append(results, ScanResult{
					URL:         url,
					Type:        "Info Leak",
					Severity:    "Info",
					Description: fmt.Sprintf("Server header exposed: %s", server),
				})
				mu.Unlock()
			}

			// 2. Common Vulnerabilities & Fuzzing
			if fullScan {
				// Check for sensitive files
				commonFiles := []string{"/.git/HEAD", "/.env", "/robots.txt", "/admin"}
				for _, file := range commonFiles {
					checkURL := url + file
					r, err := client.Get(checkURL)
					if err == nil && r.StatusCode == 200 {
						mu.Lock()
						results = append(results, ScanResult{
							URL:         checkURL,
							Type:        "Sensitive File",
							Severity:    "High", // Could be critical depending on file
							Description: fmt.Sprintf("Found accessible file: %s", file),
						})
						mu.Unlock()
						r.Body.Close()
					}
				}

				// 3. Crawler & Fuzzer (Intelligent Scan)
				fmt.Printf("[Crawler] Starting crawl on %s\n", url)
				crawledURLs, err := crawl.Crawl(url)
				if err == nil {
					fmt.Printf("[Crawler] Found %d interesting URLs on %s\n", len(crawledURLs), url)
					for _, crawledURL := range crawledURLs {
						// SQLi Check
						isSQLi, details := fuzz.CheckSQLi(crawledURL)
						if isSQLi {
							mu.Lock()
							results = append(results, ScanResult{
								URL:         crawledURL,
								Type:        "SQL Injection",
								Severity:    "Critical",
								Description: details,
							})
							mu.Unlock()
						}

						// XSS Check
						isXSS, details := fuzz.CheckXSS(crawledURL)
						if isXSS {
							mu.Lock()
							results = append(results, ScanResult{
								URL:         crawledURL,
								Type:        "Reflected XSS",
								Severity:    "High",
								Description: details,
							})
							mu.Unlock()
						}
					}
				}
			}

		}(target)
	}

	wg.Wait()
	return results
}
