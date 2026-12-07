package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFetchSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ua := r.Header.Get("User-Agent"); ua == "" {
			t.Fatalf("expected user-agent")
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	res := fetch(srv.Client(), fetchConfig{URL: srv.URL, Timeout: 2 * time.Second, MaxBytes: 1024})
	if !res.OK {
		t.Fatalf("expected ok, got %+v", res)
	}
	if res.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", res.StatusCode)
	}
	if res.Bytes <= 0 {
		t.Fatalf("expected bytes > 0")
	}
}

func TestFetchHTTPErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer srv.Close()

	res := fetch(srv.Client(), fetchConfig{URL: srv.URL, Timeout: 2 * time.Second, MaxBytes: 1024})
	if res.OK {
		t.Fatalf("expected not ok")
	}
	if res.StatusCode != 500 {
		t.Fatalf("expected 500, got %d", res.StatusCode)
	}
}

func TestFetch404(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	res := fetch(srv.Client(), fetchConfig{URL: srv.URL, Timeout: 2 * time.Second, MaxBytes: 1024})
	if res.OK || res.StatusCode != 404 {
		t.Fatalf("expected 404 not ok, got %+v", res)
	}
}

func TestFetchTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(200 * time.Millisecond)
		w.WriteHeader(200)
	}))
	defer srv.Close()

	client := srv.Client()
	client.Timeout = 20 * time.Millisecond
	res := fetch(client, fetchConfig{URL: srv.URL, Timeout: 20 * time.Millisecond, MaxBytes: 1024})
	if res.OK {
		t.Fatalf("expected timeout error")
	}
	if res.Error == "" {
		t.Fatalf("expected error message")
	}
}

func TestFetchBodyLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(strings.Repeat("a", 2048)))
	}))
	defer srv.Close()

	res := fetch(srv.Client(), fetchConfig{URL: srv.URL, Timeout: 2 * time.Second, MaxBytes: 100})
	if !res.OK {
		t.Fatalf("expected ok, got %+v", res)
	}
	if res.Bytes != 100 {
		t.Fatalf("expected 100 bytes, got %d", res.Bytes)
	}
}

func TestRunOutputsJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	var out bytes.Buffer
	var errBuf bytes.Buffer
	code := run([]string{"-url", srv.URL, "-timeout", "2s", "-max-bytes", "100"}, &out, &errBuf, srv.Client())
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stderr=%s", code, errBuf.String())
	}
	var got result
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("invalid json: %v output=%s", err, out.String())
	}
	if !got.OK || got.StatusCode != 200 {
		t.Fatalf("unexpected result: %+v", got)
	}
}

func TestRunFailureExitCode(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	var out bytes.Buffer
	var errBuf bytes.Buffer
	code := run([]string{"-url", srv.URL}, &out, &errBuf, srv.Client())
	if code != 1 {
		t.Fatalf("expected exit 1, got %d", code)
	}
}
