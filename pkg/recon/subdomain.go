package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"sentinel/pkg/logger"
)

// CrtShEntry represents a certificate transparency entry
type CrtShEntry struct {
	NameValue string `json:"name_value"`
}

// SubdomainResult holds a subdomain with its resolution info
type SubdomainResult struct {
	Name    string   `json:"name"`
	IPs     []string `json:"ips,omitempty"`
	Alive   bool     `json:"alive"`
	Source  string   `json:"source"`
}

// commonSubdomains is a wordlist for DNS bruteforce
var commonSubdomains = []string{
	"www", "mail", "ftp", "smtp", "pop", "imap", "webmail",
	"admin", "portal", "api", "dev", "staging", "test", "beta",
	"app", "apps", "cdn", "cloud", "ns1", "ns2", "ns3",
	"mx", "mx1", "mx2", "vpn", "remote", "gateway",
	"blog", "shop", "store", "docs", "wiki", "forum",
	"git", "gitlab", "github", "ci", "jenkins", "deploy",
	"monitor", "grafana", "kibana", "elastic", "prometheus",
	"db", "database", "mysql", "postgres", "redis", "mongo",
	"backup", "bak", "old", "new", "v2", "v3",
	"internal", "intranet", "extranet", "corp", "office",
	"auth", "sso", "login", "oauth", "id", "identity",
	"s3", "storage", "assets", "static", "media", "images",
	"status", "health", "metrics", "logs",
	"demo", "sandbox", "preview", "stage", "uat", "qa",
	"support", "help", "helpdesk", "ticket",
	"cpanel", "whm", "plesk", "panel",
	"m", "mobile", "wap",
	"pay", "payment", "billing", "checkout",
	"crm", "erp", "hr",
}

// EnumerateSubdomains performs passive + active subdomain enumeration
func EnumerateSubdomains(domain string, dnsbrute bool, resolveOnly bool, client *http.Client) ([]SubdomainResult, error) {
	subdomainMap := make(map[string]string) // name -> source
	var mu sync.Mutex

	// Phase 1: crt.sh passive enumeration
	logger.Info("Querying crt.sh for %s...", domain)
	crtResults, err := queryCrtSh(domain, client)
	if err != nil {
		logger.Warn("crt.sh failed: %v (continuing...)", err)
	} else {
		mu.Lock()
		for _, sub := range crtResults {
			subdomainMap[sub] = "crt.sh"
		}
		mu.Unlock()
		logger.Info("crt.sh returned %d unique subdomains", len(crtResults))
	}

	// Phase 2: DNS bruteforce
	if dnsbrute {
		logger.Info("Starting DNS bruteforce (%d words)...", len(commonSubdomains))
		bruteResults := dnsBruteforce(domain)
		mu.Lock()
		for _, sub := range bruteResults {
			if _, exists := subdomainMap[sub]; !exists {
				subdomainMap[sub] = "bruteforce"
			}
		}
		mu.Unlock()
		logger.Info("Bruteforce found %d additional subdomains", len(bruteResults))
	}

	// Ensure the target itself is included
	if _, exists := subdomainMap[domain]; !exists {
		subdomainMap[domain] = "target"
	}

	// Phase 3: DNS resolution
	logger.Info("Resolving %d subdomains...", len(subdomainMap))
	var results []SubdomainResult
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20) // limit concurrent DNS lookups

	for name, source := range subdomainMap {
		wg.Add(1)
		sem <- struct{}{}
		go func(n, s string) {
			defer wg.Done()
			defer func() { <-sem }()

			ips, err := net.LookupHost(n)
			alive := err == nil && len(ips) > 0

			if resolveOnly && !alive {
				return
			}

			mu.Lock()
			results = append(results, SubdomainResult{
				Name:   n,
				IPs:    ips,
				Alive:  alive,
				Source: s,
			})
			mu.Unlock()

			if alive {
				logger.Debug("  ✓ %s → %s", n, strings.Join(ips, ", "))
			}
		}(name, source)
	}

	wg.Wait()
	return results, nil
}

// queryCrtSh queries certificate transparency logs
func queryCrtSh(domain string, client *http.Client) ([]string, error) {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)

	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("returned status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %v", err)
	}

	if strings.Contains(string(body), "<!DOCTYPE html>") {
		return nil, fmt.Errorf("returned HTML instead of JSON (likely overloaded)")
	}

	var entries []CrtShEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %v", err)
	}

	subdomains := make(map[string]struct{})
	for _, entry := range entries {
		name := strings.ReplaceAll(entry.NameValue, "*.", "")
		names := strings.Split(name, "\n")
		for _, n := range names {
			n = strings.TrimSpace(n)
			if n != "" {
				subdomains[n] = struct{}{}
			}
		}
	}

	var result []string
	for sub := range subdomains {
		result = append(result, sub)
	}
	return result, nil
}

// dnsBruteforce tries common subdomain names
func dnsBruteforce(domain string) []string {
	var found []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 30)

	for _, prefix := range commonSubdomains {
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()

			candidate := fmt.Sprintf("%s.%s", p, domain)
			resolver := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
					d := net.Dialer{Timeout: 3 * time.Second}
					return d.DialContext(ctx, network, "8.8.8.8:53")
				},
			}

			_, err := resolver.LookupHost(context.Background(), candidate)
			if err == nil {
				mu.Lock()
				found = append(found, candidate)
				mu.Unlock()
			}
		}(prefix)
	}

	wg.Wait()
	return found
}
