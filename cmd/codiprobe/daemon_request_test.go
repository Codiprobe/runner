package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/link"
)

// Scans someone asked for: run once, reported, only for this daemon's scope, and only from a signed scope.
func TestDaemonRequestedScans(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	requests, uploadStatus, listStatus := `[]`, http.StatusCreated, http.StatusOK
	var took, finished []string
	signed, uploads := 0, 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/scan-requests", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(listStatus)
		io.WriteString(w, `{"requests":`+requests+`}`)
	})
	mux.HandleFunc("POST /api/scan-requests/{id}/take", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "srq_other" {
			w.WriteHeader(http.StatusConflict)
		} else {
			took = append(took, r.PathValue("id"))
		}
		io.WriteString(w, `{}`)
	})
	mux.HandleFunc("POST /api/scan-requests/{id}/finish", func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Error string }
		json.NewDecoder(r.Body).Decode(&b)
		finished = append(finished, r.PathValue("id")+"="+b.Error)
		io.WriteString(w, `{}`)
	})
	mux.HandleFunc("GET /api/scopes/{id}", func(w http.ResponseWriter, r *http.Request) {
		signed++
		key := private
		if r.PathValue("id") == "scp_forged" {
			_, key, _ = ed25519.GenerateKey(nil)
		}
		p, _ := json.Marshal(map[string]any{"scope_id": r.PathValue("id"), "version": 1, "runner_id": "run_1", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"scope": map[string]any{"version": 1, "name": "a", "authorized_by": "a", "authorized_at": "2026-12-16",
				"targets": []any{map[string]any{"host": "127.0.0.1", "ports": []any{map[string]any{"port": 1, "protocol": "tls"}}}}}})
		json.NewEncoder(w).Encode(map[string][]byte{"payload": p, "signature": ed25519.Sign(key, append([]byte("codiprobe-scope-v1\n"), p...))})
	})
	mux.HandleFunc("POST /api/scans", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		uploads++
		w.WriteHeader(uploadStatus)
		io.WriteString(w, `{"url":"x"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var log strings.Builder
	d := &daemonRun{config: &link.Config{URL: srv.URL, RunnerID: "run_1", ServerKey: public, Seed: make([]byte, ed25519.SeedSize)},
		every: 2 * time.Hour, modules: []string{"quantum"}, opts: options{timeout: time.Second}, jobs: map[string]*job{}, out: &log}

	d.requested(context.Background())
	if signed != 0 || log.Len() != 0 {
		t.Fatalf("nothing was asked for: %d scans, log %q", signed, log.String())
	}

	// It runs although the scope was scanned a moment ago, and its own next scan moves up.
	d.jobs["quantum scp_1"] = &job{next: time.Now().Add(time.Minute)}
	requests = `[{"id":"srq_1","scope_id":"scp_1"},{"id":"srq_other","scope_id":"scp_1"}]`
	d.requested(context.Background())
	if signed != 1 || uploads != 1 || strings.Join(took, " ") != "srq_1" || strings.Join(finished, " ") != "srq_1=" {
		t.Fatalf("%d scans, %d uploads, took %v, finished %v", signed, uploads, took, finished)
	}
	if next := d.jobs["quantum scp_1"].next; time.Until(next) < 119*time.Minute {
		t.Errorf("the next scan is at %s", next)
	}

	// An upload that fails and a scope with a wrong signature are reported as such.
	uploadStatus, finished = http.StatusServiceUnavailable, nil
	requests = `[{"id":"srq_2","scope_id":"scp_1"},{"id":"srq_3","scope_id":"scp_forged"}]`
	d.requested(context.Background())
	if len(finished) != 2 || !strings.Contains(finished[0], "the upload failed") || !strings.Contains(finished[1], "not signed by the control plane") || uploads != 2 {
		t.Errorf("%d uploads, finished %q", uploads, finished)
	}

	// Another scope than --scope is left for another runner.
	d.scope, took = "scp_9", nil
	d.requested(context.Background())
	if len(took) != 0 {
		t.Errorf("took %v", took)
	}

	// An older control plane, or one that is away: one line in the log, not one per minute.
	log.Reset()
	listStatus = http.StatusNotFound
	d.requested(context.Background())
	d.requested(context.Background())
	if n := strings.Count(log.String(), "\n"); n != 1 {
		t.Errorf("%d lines:\n%s", n, log.String())
	}
}
