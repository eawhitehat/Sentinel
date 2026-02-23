package crawl

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// ExtractLinks finds URLs in HTML content (simple regex approach)
func ExtractLinks(baseURL string, body string) []string {
	var links []string
	// Basic regex for href="..." and src="..."
	re := regexp.MustCompile(`(href|src)=["'](.*?)["']`)
	matches := re.FindAllStringSubmatch(body, -1)

	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}

	seen := make(map[string]bool)

	for _, match := range matches {
		if len(match) < 3 {
			continue
		}
		link := match[2]
		
		// Ignore empty or internal fragments
		if link == "" || strings.HasPrefix(link, "#") || strings.HasPrefix(link, "javascript:") || strings.HasPrefix(link, "mailto:") {
			continue
		}

		// Handle relative URLs
		u, err := url.Parse(link)
		if err != nil {
			continue
		}
		
		resolved := base.ResolveReference(u)
		
		// Only stay on same host
		if resolved.Host != base.Host {
			continue
		}

		finalURL := resolved.String()
		if !seen[finalURL] {
			links = append(links, finalURL)
			seen[finalURL] = true
		}
	}
	return links
}

// Crawl performs a simple crawl to find interesting URLs (with parameters)
func Crawl(startURL string) ([]string, error) {
	// Ensure protocol
	if !strings.HasPrefix(startURL, "http") {
		startURL = "https://" + startURL
	}

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	fmt.Printf("[Crawler] Fetching %s\n", startURL)
	resp, err := client.Get(startURL)
	if err != nil {
		// Fallback to HTTP
		startURL = strings.Replace(startURL, "https://", "http://", 1)
		resp, err = client.Get(startURL)
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	links := ExtractLinks(startURL, string(bodyBytes))
	
	var interesting []string
	seen := make(map[string]bool)

	// Add the start URL if it has params
	if strings.Contains(startURL, "?") {
		interesting = append(interesting, startURL)
		seen[startURL] = true
	}

	for _, link := range links {
		// We are interested in parameters for fuzzing
		if strings.Contains(link, "?") {
			if !seen[link] {
				interesting = append(interesting, link)
				seen[link] = true
			}
		}
	}

	return interesting, nil
}
