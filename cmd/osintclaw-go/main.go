package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

type result struct {
	URL        string `json:"url"`
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Error      string `json:"error,omitempty"`
	Bytes      int    `json:"bytes,omitempty"`
}

type fetchConfig struct {
	URL       string
	Timeout   time.Duration
	MaxBytes  int64
	UserAgent string
}

func fetch(client *http.Client, cfg fetchConfig) result {
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = 2 << 20
	}
	if cfg.UserAgent == "" {
		cfg.UserAgent = "OSINTClaw-Go/0.1 (+https://denck.pro/security/osintclaw)"
	}
	req, err := http.NewRequest(http.MethodGet, cfg.URL, nil)
	if err != nil {
		return result{URL: cfg.URL, OK: false, Error: err.Error()}
	}
	req.Header.Set("User-Agent", cfg.UserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return result{URL: cfg.URL, OK: false, Error: err.Error()}
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, cfg.MaxBytes))
	if err != nil {
		return result{URL: cfg.URL, OK: false, StatusCode: resp.StatusCode, Error: err.Error()}
	}
	return result{URL: cfg.URL, OK: resp.StatusCode >= 200 && resp.StatusCode < 300, StatusCode: resp.StatusCode, Bytes: len(b)}
}

func run(args []string, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("osintclaw-go", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "URL to fetch")
	timeout := fs.Duration("timeout", 20*time.Second, "HTTP timeout")
	maxBytes := fs.Int64("max-bytes", 2<<20, "Maximum response bytes to read")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res := fetch(client, fetchConfig{URL: *url, Timeout: *timeout, MaxBytes: *maxBytes})
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(res)
	if !res.OK {
		fmt.Fprintln(stderr, "fetch failed")
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, nil))
}
