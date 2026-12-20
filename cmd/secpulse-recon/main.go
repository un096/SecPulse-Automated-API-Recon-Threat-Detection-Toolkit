// secpulse-recon is the Go component of SecPulse: a fast, concurrent recon and
// lightweight fuzzing CLI. It is deliberately constrained to a safe-mode target
// allowlist (default http://127.0.0.1:8080) so it cannot be pointed at arbitrary
// external systems by accident.
//
// Output is a single JSON document on stdout that the Python pipeline consumes.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// -------------------------------------------------------------------------- //
// Safe-mode allowlist
// -------------------------------------------------------------------------- //

// defaultAllowHosts are the only hosts permitted unless --allow-host extends it.
var defaultAllowHosts = []string{"127.0.0.1", "localhost", "::1", "demo-target"}

func hostAllowed(raw string, extra []string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := u.Hostname()
	for _, h := range append(defaultAllowHosts, extra...) {
		if strings.EqualFold(host, h) {
			return true
		}
	}
	return false
}

// -------------------------------------------------------------------------- //
// Result types
// -------------------------------------------------------------------------- //

type Finding struct {
	ID          string            `json:"id"`
	Category    string            `json:"category"`
	Severity    string            `json:"severity"`
	Title       string            `json:"title"`
	Endpoint    string            `json:"endpoint"`
	Method      string            `json:"method"`
	Evidence    map[string]string `json:"evidence"`
	Description string            `json:"description"`
}

type EndpointResult struct {
	Path       string              `json:"path"`
	Method     string              `json:"method"`
	Status     int                 `json:"status"`
	Length     int                 `json:"length"`
	Headers    map[string]string   `json:"headers"`
	Discovered bool                `json:"discovered"`
}

type PortResult struct {
	Port int    `json:"port"`
	Open bool   `json:"open"`
	Note string `json:"note"`
}

type Report struct {
	Tool      string           `json:"tool"`
	Version   string           `json:"version"`
	Target    string           `json:"target"`
	StartedAt string           `json:"started_at"`
	Endpoints []EndpointResult `json:"endpoints"`
	Ports     []PortResult     `json:"ports"`
	Findings  []Finding        `json:"findings"`
}

// -------------------------------------------------------------------------- //
// Wordlists / payloads (lab-scoped detection payloads)
// -------------------------------------------------------------------------- //

var commonPaths = []string{
	"/", "/health", "/debug", "/openapi.json", "/swagger.json", "/api-docs",
	"/login", "/orders", "/admin", "/admin/users", "/search", "/metrics",
	"/.git/config", "/.env", "/robots.txt", "/status",
}

// Benign detection payloads: each is designed to reveal whether input is
// reflected or breaks a query, NOT to cause damage. They run only against the
// allowlisted lab target.
var fuzzPayloads = map[string][]string{
	"sqli": {"'", "' OR '1'='1", "1; --", "') OR ('1'='1"},
	"xss":  {"<script>secpulse</script>", "\"><img src=x onerror=secpulse>"},
}

// -------------------------------------------------------------------------- //
// HTTP client
// -------------------------------------------------------------------------- //

func newClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, // lab only
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 50,
			DisableKeepAlives:   false,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func headerSubset(h http.Header) map[string]string {
	keep := []string{
		"Server", "Content-Type", "Access-Control-Allow-Origin",
		"Access-Control-Allow-Credentials", "X-Frame-Options",
		"X-Content-Type-Options", "Content-Security-Policy",
		"Strict-Transport-Security", "X-Ratelimit-Limit", "Retry-After",
	}
	out := map[string]string{}
	for _, k := range keep {
		if v := h.Get(k); v != "" {
			out[k] = v
		}
	}
	return out
}

// -------------------------------------------------------------------------- //
// Scans
// -------------------------------------------------------------------------- //

func discoverEndpoints(client *http.Client, target string, workers int) []EndpointResult {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []EndpointResult
		sem     = make(chan struct{}, workers)
	)
	for _, p := range commonPaths {
		wg.Add(1)
		sem <- struct{}{}
		go func(path string) {
			defer wg.Done()
			defer func() { <-sem }()
			req, err := http.NewRequest(http.MethodGet, target+path, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "secpulse-recon/1.0")
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			mu.Lock()
			results = append(results, EndpointResult{
				Path:       path,
				Method:     http.MethodGet,
				Status:     resp.StatusCode,
				Length:     len(body),
				Headers:    headerSubset(resp.Header),
				Discovered: resp.StatusCode > 0 && resp.StatusCode < 400,
			})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Path < results[j].Path })
	return results
}

func probePorts(host string, ports []int, timeout time.Duration) []PortResult {
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		out []PortResult
	)
	for _, p := range ports {
		wg.Add(1)
		go func(port int) {
			defer wg.Done()
			addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
			conn, err := net.DialTimeout("tcp", addr, timeout)
			open := err == nil
			note := ""
			if open {
				conn.Close()
				note = "service responded"
			}
			mu.Lock()
			out = append(out, PortResult{Port: port, Open: open, Note: note})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func analyzeHeaders(endpoints []EndpointResult, target string) []Finding {
	var findings []Finding
	for _, e := range endpoints {
		if e.Status == 0 {
			continue
		}
		// Wildcard CORS with credentials.
		if e.Headers["Access-Control-Allow-Origin"] == "*" &&
			strings.EqualFold(e.Headers["Access-Control-Allow-Credentials"], "true") {
			findings = append(findings, Finding{
				ID:       "RECON-CORS-001",
				Category: "cors",
				Severity: "Medium",
				Title:    "Wildcard CORS with credentials",
				Endpoint: e.Path, Method: e.Method,
				Evidence: map[string]string{
					"Access-Control-Allow-Origin":      "*",
					"Access-Control-Allow-Credentials": "true",
				},
				Description: "Server reflects ACAO:* while allowing credentials, enabling cross-origin credentialed reads.",
			})
		}
		// Missing security headers on successful HTML/JSON responses.
		if e.Discovered {
			if e.Headers["X-Content-Type-Options"] == "" {
				findings = append(findings, Finding{
					ID: "RECON-HDR-001", Category: "headers", Severity: "Low",
					Title: "Missing X-Content-Type-Options", Endpoint: e.Path, Method: e.Method,
					Evidence:    map[string]string{"header": "absent"},
					Description: "Response lacks X-Content-Type-Options: nosniff.",
				})
			}
			if e.Headers["Content-Security-Policy"] == "" {
				findings = append(findings, Finding{
					ID: "RECON-HDR-002", Category: "headers", Severity: "Low",
					Title: "Missing Content-Security-Policy", Endpoint: e.Path, Method: e.Method,
					Evidence:    map[string]string{"header": "absent"},
					Description: "Response lacks a Content-Security-Policy header.",
				})
			}
		}
		// Exposed debug / docs routes.
		if e.Discovered && (e.Path == "/debug" || e.Path == "/openapi.json" ||
			e.Path == "/swagger.json" || e.Path == "/.env" || e.Path == "/.git/config") {
			sev := "Medium"
			if e.Path == "/.env" || e.Path == "/.git/config" || e.Path == "/debug" {
				sev = "High"
			}
			findings = append(findings, Finding{
				ID: "RECON-EXPOSE-001", Category: "exposure", Severity: sev,
				Title: "Exposed sensitive route", Endpoint: e.Path, Method: e.Method,
				Evidence:    map[string]string{"status": fmt.Sprintf("%d", e.Status)},
				Description: fmt.Sprintf("Route %s is reachable and may disclose internal information.", e.Path),
			})
		}
	}
	return findings
}

func fuzzSearch(client *http.Client, target string) []Finding {
	var findings []Finding
	endpoint := "/search"
	for class, payloads := range fuzzPayloads {
		for _, pl := range payloads {
			u := fmt.Sprintf("%s%s?q=%s", target, endpoint, url.QueryEscape(pl))
			req, _ := http.NewRequest(http.MethodGet, u, nil)
			req.Header.Set("User-Agent", "secpulse-recon/1.0")
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			text := string(body)
			switch class {
			case "sqli":
				// Error-based signal: a DB error reflected back.
				if strings.Contains(strings.ToLower(text), "sql") ||
					strings.Contains(strings.ToLower(text), "syntax") ||
					resp.StatusCode == 500 {
					findings = append(findings, Finding{
						ID: "RECON-SQLI-001", Category: "injection", Severity: "High",
						Title: "Possible SQL injection (error-based)", Endpoint: endpoint, Method: "GET",
						Evidence: map[string]string{
							"payload": pl, "status": fmt.Sprintf("%d", resp.StatusCode),
						},
						Description: "Query parameter appears to reach a SQL statement; a crafted value produced a database error.",
					})
				}
			case "xss":
				// Reflection signal: payload echoed unescaped.
				if strings.Contains(text, "<script>secpulse</script>") ||
					strings.Contains(text, "onerror=secpulse") {
					findings = append(findings, Finding{
						ID: "RECON-XSS-001", Category: "injection", Severity: "Medium",
						Title: "Reflected input (possible XSS)", Endpoint: endpoint, Method: "GET",
						Evidence:    map[string]string{"payload": pl},
						Description: "Input is reflected into the response without encoding.",
					})
				}
			}
		}
	}
	return findings
}

// dedupeFindings keeps one finding per (ID, Endpoint).
func dedupeFindings(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range in {
		k := f.ID + "|" + f.Endpoint
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// -------------------------------------------------------------------------- //
// main
// -------------------------------------------------------------------------- //

func main() {
	var (
		target    = flag.String("target", "http://127.0.0.1:8080", "target base URL (must be in the safe-mode allowlist)")
		allowHost = flag.String("allow-host", "", "comma-separated extra allowed hosts (explicit authorization)")
		timeoutMs = flag.Int("timeout-ms", 4000, "per-request timeout in milliseconds")
		workers   = flag.Int("workers", 20, "concurrent workers")
		doFuzz    = flag.Bool("fuzz", true, "run lightweight parameter fuzzing")
		doPorts   = flag.Bool("ports", true, "probe common local ports")
		unsafe    = flag.Bool("i-have-authorization", false, "required to scan a non-default allowlisted host")
	)
	flag.Parse()

	extra := []string{}
	if *allowHost != "" {
		for _, h := range strings.Split(*allowHost, ",") {
			if h = strings.TrimSpace(h); h != "" {
				extra = append(extra, h)
			}
		}
	}

	if !hostAllowed(*target, extra) {
		fmt.Fprintf(os.Stderr, "[secpulse-recon] refusing: target %q is not in the safe-mode allowlist %v\n", *target, append(defaultAllowHosts, extra...))
		os.Exit(2)
	}
	if len(extra) > 0 && !*unsafe {
		fmt.Fprintln(os.Stderr, "[secpulse-recon] refusing: --allow-host requires --i-have-authorization to confirm you are authorized to scan it")
		os.Exit(2)
	}

	client := newClient(time.Duration(*timeoutMs) * time.Millisecond)

	report := Report{
		Tool:      "secpulse-recon",
		Version:   "1.0.0",
		Target:    *target,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}

	report.Endpoints = discoverEndpoints(client, *target, *workers)
	report.Findings = append(report.Findings, analyzeHeaders(report.Endpoints, *target)...)

	if *doFuzz {
		report.Findings = append(report.Findings, fuzzSearch(client, *target)...)
	}
	if *doPorts {
		u, _ := url.Parse(*target)
		host := u.Hostname()
		report.Ports = probePorts(host, []int{80, 443, 5432, 6379, 8080, 8000, 9200}, 600*time.Millisecond)
	}

	report.Findings = dedupeFindings(report.Findings)

	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		fmt.Fprintf(os.Stderr, "[secpulse-recon] encode error: %v\n", err)
		os.Exit(1)
	}
}
