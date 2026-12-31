package link

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/codiprobe/runner/live"
	"time"
)

var serverPublic, serverPrivate, _ = ed25519.GenerateKey(nil)

func payload(t *testing.T, change func(map[string]any)) (data, signature []byte) {
	t.Helper()
	p := map[string]any{
		"scope_id": "scp_1", "version": 3, "runner_id": "run_1", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"scope": map[string]any{"version": 1, "name": "t", "authorized_by": "a", "authorized_at": "2026-12-16",
			"targets": []any{map[string]any{"host": "a.test", "ports": []int{443}}}},
	}
	if change != nil {
		change(p)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return data, ed25519.Sign(serverPrivate, append([]byte(scopeContext), data...))
}

func TestSignedScope(t *testing.T) {
	c := &Config{RunnerID: "run_1", ServerKey: serverPublic}
	data, sig := payload(t, nil)
	s, err := c.open(data, sig, "scp_1", time.Now())
	if err != nil || s.Version != 3 || len(s.Endpoints()) != 1 {
		t.Fatalf("%+v, %v", s, err)
	}
	if _, err := c.open(data, sig, "scp_1", time.Now().Add(2*time.Hour)); err == nil {
		t.Error("accepted an expired scope")
	}
	if _, err := c.open([]byte(strings.Replace(string(data), "a.test", "b.test", 1)), sig, "scp_1", time.Now()); err == nil {
		t.Error("accepted a changed scope")
	}
	if _, err := c.open(data, ed25519.Sign(serverPrivate, data), "scp_1", time.Now()); err == nil {
		t.Error("accepted a signature made for something else")
	}
	for name, change := range map[string]func(map[string]any){
		"other runner": func(p map[string]any) { p["runner_id"] = "run_2" },
		"other scope":  func(p map[string]any) { p["scope_id"] = "scp_2" },
		"unknown rule": func(p map[string]any) { p["only_at_night"] = true },
		"no targets":   func(p map[string]any) { p["scope"].(map[string]any)["targets"] = []any{} },
		"no expiry":    func(p map[string]any) { delete(p, "expires_at") },
	} {
		data, sig := payload(t, change)
		if _, err := c.open(data, sig, "scp_1", time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoginAndSignedRequest(t *testing.T) {
	var public ed25519.PublicKey
	polls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/device/code", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			PublicKey []byte `json:"public_key"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		public = in.PublicKey
		io.WriteString(w, `{"device_code":"d","user_code":"ABCD-EFGH","verification_uri":"http://x/link","expires_in":60,"interval":1}`)
	})
	mux.HandleFunc("POST /api/device/token", func(w http.ResponseWriter, r *http.Request) {
		if polls++; polls == 1 {
			io.WriteString(w, `{"status":"pending"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "approved", "runner_id": "run_1", "workspace": "Acme", "server_key": []byte(serverPublic)})
	})
	mux.HandleFunc("POST /api/scans", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("Codiprobe-Signature"))
		if r.Header.Get("Codiprobe-Runner") != "run_1" || !ed25519.Verify(public, signed("POST", "/api/scans", r.Header.Get("Codiprobe-Timestamp"), body), sig) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		io.WriteString(w, `{"url":"http://x/scan"}`)
	})
	var liveRun map[string]any
	mux.HandleFunc("POST /api/scopes/scp_1/live/runs", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sig, _ := base64.StdEncoding.DecodeString(r.Header.Get("Codiprobe-Signature"))
		if !ed25519.Verify(public, signed("POST", "/api/scopes/scp_1/live/runs", r.Header.Get("Codiprobe-Timestamp"), body), sig) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		liveRun = nil
		json.Unmarshal(body, &liveRun)
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"id":"lrn_1","url":"http://x/live/lrn_1"}`)
	})
	mux.HandleFunc("GET /api/scopes", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c, err := Login(context.Background(), srv.URL, "n", "v", func(_, code, fp string) {
		if code != "ABCD-EFGH" || fp != Fingerprint(public) {
			t.Errorf("prompt: %s %s", code, fp)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sub", "runner.json")
	if err := c.Save(path); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("config file: %v, %v", st.Mode(), err)
	}
	if c, err = Load(path); err != nil {
		t.Fatal(err)
	}
	if u, err := c.Upload(context.Background(), []byte(`{}`)); err != nil || u != "http://x/scan" {
		t.Errorf("upload: %q, %v", u, err)
	}
	sum := &live.Summary{Version: 2, StopReason: "the engine finished", Findings: map[string]int{"high": 1}, Totals: live.Totals{Requests: 7},
		Results: &live.Results{Accounts: []string{"alice"}}}
	u, err := c.LiveRun(context.Background(), "scp_1", sum, false)
	if _, sent := liveRun["results"]; err != nil || sent || u != "http://x/live/lrn_1" || liveRun["requests"] != 7.0 || liveRun["version"] != 2.0 {
		t.Errorf("live run, counts only: %v, %q, %v", liveRun, u, err)
	}
	if _, err := c.LiveRun(context.Background(), "scp_1", sum, true); err != nil || liveRun["results"] == nil || liveRun["requests"] != 7.0 {
		t.Errorf("live run with results: %v, %v", liveRun, err)
	}
	var api *APIError
	if _, err := c.Scopes(context.Background()); !errors.As(err, &api) || api.Status != http.StatusFound {
		t.Errorf("followed a redirect: %v", err)
	}
}

func TestURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://app.example.com": true, "https://app.example.com/": true, "http://localhost:8010": true, "http://127.0.0.1:1": true,
		"http://app.example.com": false, "http://localhost.evil.test": false, "app.example.com": false, "https://u:p@a.test": false, "https://a.test/x": false, "ftp://a.test": false,
	} {
		if err := checkURL(u); (err == nil) != ok {
			t.Errorf("%s: %v", u, err)
		}
	}
}

func TestNotLinked(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "none")); !errors.Is(err, ErrNotLinked) {
		t.Error(err)
	}
}

func livePayload(t *testing.T, change func(map[string]any)) (data, signature []byte) {
	t.Helper()
	now := time.Now().UTC()
	p := map[string]any{
		"scope_id": "scp_1", "version": 2, "runner_id": "run_1", "expires_at": now.Add(5 * time.Minute).Format(time.RFC3339),
		"stopped_at": nil, "confirmed_by": "Luuk <l@example.com>",
		"live": map[string]any{"environment": "staging", "from": now.Format(time.RFC3339), "until": now.Add(time.Hour).Format(time.RFC3339),
			"classes": []string{"access_control"}, "budget": 100, "per_second": 2,
			"writes": []any{map[string]any{"methods": []string{"POST"}, "prefix": "/api/test/"}}, "contact": map[string]any{"name": "Luuk", "phone": "+31 6"}},
	}
	if change != nil {
		change(p)
	}
	data, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return data, ed25519.Sign(serverPrivate, append([]byte(liveContext), data...))
}

func TestSignedLive(t *testing.T) {
	c := &Config{RunnerID: "run_1", ServerKey: serverPublic}
	data, sig := livePayload(t, nil)
	l, err := c.openLive(data, sig, "scp_1", time.Now())
	if err != nil || l.Version != 2 || l.StoppedAt != nil || l.Budget != 100 || l.Writes[0].Prefix != "/api/test/" {
		t.Fatalf("%+v, %v", l, err)
	}
	// A scope signature never passes as a live part, nor the other way around.
	if _, err := c.openLive(data, ed25519.Sign(serverPrivate, append([]byte(scopeContext), data...)), "scp_1", time.Now()); err == nil {
		t.Error("accepted a scope signature")
	}
	if _, err := c.open(data, sig, "scp_1", time.Now()); err == nil {
		t.Error("a live signature passed as a scope")
	}
	stopped, sig2 := livePayload(t, func(p map[string]any) { p["stopped_at"] = time.Now().UTC().Format(time.RFC3339) })
	if l, err := c.openLive(stopped, sig2, "scp_1", time.Now()); err != nil || l.StoppedAt == nil {
		t.Errorf("stopped: %+v, %v", l, err)
	}
	for name, change := range map[string]func(map[string]any){
		"other runner":  func(p map[string]any) { p["runner_id"] = "run_2" },
		"other scope":   func(p map[string]any) { p["scope_id"] = "scp_2" },
		"expired":       func(p map[string]any) { p["expires_at"] = time.Now().Add(-time.Second).UTC().Format(time.RFC3339) },
		"unknown rule":  func(p map[string]any) { p["live"].(map[string]any)["only_at_night"] = true },
		"unknown class": func(p map[string]any) { p["live"].(map[string]any)["classes"] = []string{"dos"} },
	} {
		data, sig := livePayload(t, change)
		if _, err := c.openLive(data, sig, "scp_1", time.Now()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
