package fuzz

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// CheckXSS tests for Reflected XSS
func CheckXSS(targetURL string) (bool, string) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false, ""
	}

	params := u.Query()
	if len(params) == 0 {
		return false, ""
	}

	// XSS Payloads (using a canary to detect reflection)
	canary := "S3nt1n3lXSS"
	payloads := []string{
		fmt.Sprintf("<script>alert('%s')</script>", canary),
		fmt.Sprintf("\"><script>alert('%s')</script>", canary),
		fmt.Sprintf("<img src=x onerror=alert('%s')>", canary),
	}

	for param := range params {
		originalVal := params.Get(param)
		
		for _, payload := range payloads {
			// Inject payload
			params.Set(param, payload)
			u.RawQuery = params.Encode()
			
			// Test
			resp, err := http.Get(u.String())
			if err != nil {
				continue
			}
			
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			bodyStr := string(body)

			// Check if payload is reflected in response
			if strings.Contains(bodyStr, payload) || strings.Contains(bodyStr, canary) {
				// Basic check: if payload is reflected verbatim, it's likely vulnerable
				// A real scanner would check if it's inside script tags or properly escaped
				// For this MVP, exact match of the canary/payload is a strong indicator
				return true, fmt.Sprintf("Reflected XSS found in param '%s' with payload '%s'", param, payload)
			}
		}
		// Reset param
		params.Set(param, originalVal)
	}

	return false, ""
}
