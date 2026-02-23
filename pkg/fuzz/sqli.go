package fuzz

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// CheckSQLi tests for basic SQL Injection
func CheckSQLi(targetURL string) (bool, string) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return false, ""
	}

	params := u.Query()
	if len(params) == 0 {
		return false, ""
	}

	// Basic Error-Based SQLi Payloads
	payloads := []string{
		"'",
		"\"",
		"' OR '1'='1",
		"\" OR \"1\"=\"1",
		"';--",
	}

	// SQL Error Signatures
	errors := []string{
		"SQL syntax",
		"mysql_fetch",
		"ORA-",
		"PostgreSQL",
		"Syntax error",
	}

	for param := range params {
		originalVal := params.Get(param)
		
		for _, payload := range payloads {
			// Inject payload
			params.Set(param, originalVal+payload)
			u.RawQuery = params.Encode()
			
			// Test
			resp, err := http.Get(u.String())
			if err != nil {
				continue
			}
			
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			bodyStr := string(body)

			for _, errSig := range errors {
				if strings.Contains(bodyStr, errSig) {
					return true, fmt.Sprintf("SQLi found in param '%s' with payload '%s' (Error: %s)", param, payload, errSig)
				}
			}
		}
		// Reset param
		params.Set(param, originalVal)
	}

	return false, ""
}
