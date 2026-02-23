package recon

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// CrtShEntry represents a certificate transparency entry from crt.sh
type CrtShEntry struct {
	NameValue string `json:"name_value"`
}

// EnumerateSubdomains queries public sources (crt.sh) for subdomains
func EnumerateSubdomains(domain string) ([]string, error) {
	fmt.Printf("[*] Querying crt.sh for %s...\n", domain)
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)

	resp, err := http.Get(url)
	if err != nil {
		return nil, fmt.Errorf("crt.sh request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crt.sh returned status: %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("failed to read crt.sh response: %v", err)
	}

	// Sometimes crt.sh returns HTML error pages instead of JSON on overload
	if strings.Contains(string(body), "<!DOCTYPE html>") {
		return nil, fmt.Errorf("crt.sh returned HTML instead of JSON (likely overloaded)")
	}

	var entries []CrtShEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("failed to parse crt.sh JSON: %v", err)
	}

	subdomains := make(map[string]struct{})
	for _, entry := range entries {
		// Clean up wildcard entries like *.example.com
		name := strings.ReplaceAll(entry.NameValue, "*.", "")
		// Split multi-line entries
		names := strings.Split(name, "\n")
		for _, n := range names {
			subdomains[n] = struct{}{}
		}
	}

	var result []string
	for sub := range subdomains {
		result = append(result, sub)
	}

	return result, nil
}
