package scan

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"sentinel/pkg/config"
)

func TestCheckHeaders(t *testing.T) {
	// Server with no security headers
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestServer/1.0")
		w.WriteHeader(200)
		w.Write([]byte("OK"))
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkHeaders(ts.URL, client)

	if len(results) == 0 {
		t.Error("expected missing header findings, got none")
	}

	// Check that at least X-Frame-Options is flagged
	found := false
	for _, r := range results {
		if r.Type == "Missing Header" {
			found = true
			break
		}
	}
	if !found {
		t.Error("expected Missing Header type findings")
	}
}

func TestCheckHeadersAllPresent(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.Header().Set("Referrer-Policy", "strict-origin")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkHeaders(ts.URL, client)

	if len(results) != 0 {
		t.Errorf("expected 0 missing headers, got %d", len(results))
		for _, r := range results {
			t.Logf("  - %s", r.Description)
		}
	}
}

func TestCheckServerInfo(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		w.Header().Set("X-Powered-By", "PHP/7.4.3")
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkServerInfo(ts.URL, client)

	if len(results) != 2 {
		t.Errorf("expected 2 info leak findings, got %d", len(results))
	}
}

func TestCheckCORS(t *testing.T) {
	// Wildcard CORS
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkCORS(ts.URL, client)

	if len(results) != 1 {
		t.Errorf("expected 1 CORS finding, got %d", len(results))
	}
	if len(results) > 0 && results[0].Severity != "Medium" {
		t.Errorf("expected Medium severity, got %s", results[0].Severity)
	}
}

func TestCheckCORSReflected(t *testing.T) {
	// Reflecting Origin
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkCORS(ts.URL, client)

	if len(results) != 1 {
		t.Errorf("expected 1 CORS finding, got %d", len(results))
	}
	if len(results) > 0 && results[0].Severity != "High" {
		t.Errorf("expected High severity for reflected origin, got %s", results[0].Severity)
	}
}

func TestCheckSensitiveFiles(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.env":
			w.WriteHeader(200)
			w.Write([]byte("DB_PASSWORD=secret"))
		case "/.git/HEAD":
			w.WriteHeader(200)
			w.Write([]byte("ref: refs/heads/main"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkSensitiveFiles(ts.URL, client, 0)

	criticalCount := 0
	for _, r := range results {
		if r.Severity == "Critical" {
			criticalCount++
		}
	}

	if criticalCount < 2 {
		t.Errorf("expected at least 2 critical findings (.env and .git), got %d", criticalCount)
	}
}

func TestCheckHTTPMethods(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "OPTIONS" {
			w.Header().Set("Allow", "GET, POST, PUT, DELETE, OPTIONS")
			w.WriteHeader(200)
			return
		}
		if r.Method == "TRACE" {
			w.WriteHeader(200)
			return
		}
		w.WriteHeader(200)
	}))
	defer ts.Close()

	client := ts.Client()
	results := checkHTTPMethods(ts.URL, client)

	if len(results) == 0 {
		t.Error("expected findings for dangerous HTTP methods")
	}
}

func TestRunScan(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "TestServer")
		w.WriteHeader(200)
	}))
	defer ts.Close()

	cfg := config.DefaultConfig()
	cfg.Target = "test"
	cfg.Concurrency = 2
	cfg.RateLimit = 0
	cfg.FullScan = false

	targets := []string{ts.URL}
	results := RunScan(targets, cfg, ts.Client())

	if len(results) == 0 {
		t.Error("expected at least some findings from scan")
	}
}

func TestEnsureProtocol(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"example.com", "https://example.com"},
		{"https://example.com", "https://example.com"},
		{"http://example.com", "http://example.com"},
	}

	for _, tt := range tests {
		result := ensureProtocol(tt.input)
		if result != tt.expected {
			t.Errorf("ensureProtocol(%s) = %s, want %s", tt.input, result, tt.expected)
		}
	}
}
