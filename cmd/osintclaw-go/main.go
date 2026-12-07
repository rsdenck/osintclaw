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

func main() {
	url := flag.String("url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "URL to fetch")
	flag.Parse()
	client := &http.Client{Timeout: 20 * time.Second}
	req, _ := http.NewRequest("GET", *url, nil)
	req.Header.Set("User-Agent", "OSINTClaw-Go/0.1 (+https://denck.pro/security/osintclaw)")
	resp, err := client.Do(req)
	if err != nil {
		json.NewEncoder(os.Stdout).Encode(result{URL: *url, OK: false, Error: err.Error()})
		os.Exit(1)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	out := result{URL: *url, OK: resp.StatusCode >= 200 && resp.StatusCode < 300, StatusCode: resp.StatusCode, Bytes: len(b)}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(out)
	if !out.OK {
		fmt.Fprintln(os.Stderr, "fetch failed")
		os.Exit(2)
	}
}
