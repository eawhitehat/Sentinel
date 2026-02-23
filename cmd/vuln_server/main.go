package main

import (
	"fmt"
	"net/http"
	"strings"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body>
			<h1>Vulnerable Server</h1>
			<a href="/sqli?id=1">Check SQLi</a>
			<a href="/xss?q=test">Check XSS</a>
		</body></html>`)
	})

	// Simulates SQL Injection vulnerability
	http.HandleFunc("/sqli", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "'") || strings.Contains(id, "\"") {
			// Simulate SQL error
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "Error: SQL syntax error near '%s'", id)
		} else {
			fmt.Fprintf(w, "User ID: %s", id)
		}
	})

	// Simulates Reflected XSS vulnerability
	http.HandleFunc("/xss", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		// Reflects input without sanitization
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "Search results for: %s", q)
	})

	fmt.Println("Vulnerable server running on :8080")
	http.ListenAndServe(":8080", nil)
}
