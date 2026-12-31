package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/link"
)

// A control plane with one scope: a port on this machine where nothing listens.
func TestDaemonRounds(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	var log strings.Builder
	public, private, _ := ed25519.GenerateKey(nil)
	beats, signed, uploads, status, scopes := 0, 0, 0, http.StatusCreated, `[{"id":"scp_1","name":"a","version":1}]`
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Every   int      `json:"every_seconds"`
			Modules []string `json:"modules"`
		}
		if json.NewDecoder(r.Body).Decode(&b) != nil || b.Every != 7200 || len(b.Modules) == 0 {
			t.Errorf("heartbeat: %+v", b)
		}
		beats++
		io.WriteString(w, `{}`)
	})
	mux.HandleFunc("GET /api/scopes", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"scopes":`+scopes+`}`) })
	mux.HandleFunc("GET /api/scopes/scp_1", func(w http.ResponseWriter, _ *http.Request) {
		signed++
		p, _ := json.Marshal(map[string]any{"scope_id": "scp_1", "version": 1, "runner_id": "run_1", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"scope": map[string]any{"version": 1, "name": "a", "authorized_by": "a", "authorized_at": "2026-12-16",
				"targets": []any{map[string]any{"host": "127.0.0.1", "ports": []any{map[string]any{"port": port, "protocol": "tls"}}}}}})
		json.NewEncoder(w).Encode(map[string][]byte{"payload": p, "signature": ed25519.Sign(private, append([]byte("codiprobe-scope-v1\n"), p...))})
	})
	mux.HandleFunc("POST /api/scans", func(w http.ResponseWriter, r *http.Request) {
		var doc struct {
			Mode      string `json:"mode"`
			Endpoints []any  `json:"endpoints"`
		}
		if json.NewDecoder(r.Body).Decode(&doc) != nil || doc.Mode != "linked" || len(doc.Endpoints) != 1 {
			t.Errorf("upload: %+v", doc)
		}
		uploads++
		w.WriteHeader(status)
		io.WriteString(w, `{"url":"x"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	d := &daemonRun{config: &link.Config{URL: srv.URL, RunnerID: "run_1", ServerKey: public, Seed: make([]byte, ed25519.SeedSize)},
		every: 2 * time.Hour, modules: []string{"quantum"}, opts: options{timeout: time.Second}, jobs: map[string]*job{}, out: &log}
	start := time.Now()
	for i, step := range []struct {
		after                  time.Duration
		status, scans, uploads int
	}{
		{0, 503, 1, 1},         // scanned, the upload failed
		{time.Hour, 201, 1, 2}, // uploaded without scanning again
		{90 * time.Minute, 201, 1, 2},
		{2 * time.Hour, 422, 2, 3}, // due again, and refused
		{3 * time.Hour, 201, 2, 3}, // a refused result is not sent again
	} {
		status = step.status
		d.round(context.Background(), start.Add(step.after))
		if signed != step.scans || uploads != step.uploads || beats != i+1 {
			t.Fatalf("round %d: %d scans, %d uploads, %d heartbeats", i, signed, uploads, beats)
		}
	}
	// One line per scan with totals; never a host (the scope's host is 127.0.0.1).
	if out := log.String(); strings.Contains(out, "127.0.0.1") || !strings.Contains(out, "Scanned a, quantum: 1 endpoints: 1 unknown; ") {
		t.Errorf("daemon log:\n%s", out)
	}
	scopes = `[]`
	d.round(context.Background(), start.Add(4*time.Hour))
	if signed != 2 || len(d.jobs) != 0 {
		t.Errorf("a scope that is gone was scanned or kept: %d, %v", signed, d.jobs)
	}
}

func TestDaemonInterval(t *testing.T) {
	for _, every := range []string{"59m", "721h", "0"} {
		if err := daemon(context.Background(), []string{"--every", every}, io.Discard); err == nil || err.Error() != "--every must be between 1h and 720h" {
			t.Errorf("%s: %v", every, err)
		}
	}
}

func TestDaemonModules(t *testing.T) {
	if err := daemon(context.Background(), []string{"--modules", "quantum,live"}, io.Discard); err == nil || !strings.Contains(err.Error(), `"live"`) {
		t.Error(err)
	}
}
