package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/codiprobe/runner/link"
	"github.com/codiprobe/runner/scope"
)

// Many daemon rounds with both modules and port checks against a real local HTTPS server: goroutines and memory must not
// grow. Slow, so only with CODIPROBE_SOAK=<rounds>: CODIPROBE_SOAK=300 tools/go.sh test -run Soak -v ./cmd/codiprobe
func TestDaemonSoak(t *testing.T) {
	rounds, _ := strconv.Atoi(os.Getenv("CODIPROBE_SOAK"))
	if rounds < 40 {
		t.Skip("set CODIPROBE_SOAK to the number of rounds, at least 40")
	}
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "s", Value: "x"})
		if r.URL.Path == "/" {
			io.WriteString(w, "<html>hi</html>")
			return
		}
		http.NotFound(w, r)
	}))
	defer site.Close()
	sitePort := site.Listener.Addr().(*net.TCPAddr).Port
	open, err := net.Listen("tcp", "127.0.0.1:0") // a common port that is open
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	go func() {
		for {
			c, err := open.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	defer func(old []int) { scope.CommonPorts = old }(scope.CommonPorts)
	scope.CommonPorts = []int{open.Addr().(*net.TCPAddr).Port, 1, 9}

	public, private, _ := ed25519.GenerateKey(nil)
	uploads := 0
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/heartbeat", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{}`) })
	mux.HandleFunc("GET /api/scopes", func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, `{"scopes":[{"id":"scp_1","name":"a","version":1}]}`)
	})
	mux.HandleFunc("GET /api/scopes/scp_1", func(w http.ResponseWriter, _ *http.Request) {
		p, _ := json.Marshal(map[string]any{"scope_id": "scp_1", "version": 1, "runner_id": "run_1", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"scope": map[string]any{"version": 1, "name": "a", "authorized_by": "a", "authorized_at": "2026-12-16", "check_ports": "common",
				"rate":    map[string]any{"connections_per_second": 50},
				"targets": []any{map[string]any{"host": "127.0.0.1", "server_name": "site.test", "ports": []any{sitePort}}}}})
		json.NewEncoder(w).Encode(map[string][]byte{"payload": p, "signature": ed25519.Sign(private, append([]byte("codiprobe-scope-v1\n"), p...))})
	})
	mux.HandleFunc("POST /api/scans", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		uploads++
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"url":"x"}`)
	})
	api := httptest.NewServer(mux)
	defer api.Close()

	d := &daemonRun{config: &link.Config{URL: api.URL, RunnerID: "run_1", ServerKey: public, Seed: make([]byte, ed25519.SeedSize)},
		every: time.Hour, modules: []string{"quantum", "surface"}, opts: options{timeout: 2 * time.Second}, jobs: map[string]*job{}, out: io.Discard}
	measure := func() (int, uint64) {
		time.Sleep(200 * time.Millisecond) // let closed connections end their goroutines
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return runtime.NumGoroutine(), m.HeapAlloc
	}
	start := time.Now()
	var g0 int
	var h0 uint64
	for i := range rounds {
		d.round(context.Background(), start.Add(time.Duration(i)*time.Hour))
		if i == 19 { // after warming up: pools, caches and the TLS session state are there
			g0, h0 = measure()
		}
	}
	g1, h1 := measure()
	t.Logf("%d rounds, %d uploads, %s: goroutines %d -> %d, heap %d KiB -> %d KiB", rounds, uploads, time.Since(start).Round(time.Second), g0, g1, h0>>10, h1>>10)
	if uploads != 2*rounds {
		t.Errorf("%d uploads, want %d", uploads, 2*rounds)
	}
	if g1 > g0+5 {
		t.Errorf("goroutines grew from %d to %d", g0, g1)
	}
	if h1 > h0+h0/2+(1<<20) {
		t.Errorf("heap grew from %d KiB to %d KiB", h0>>10, h1>>10)
	}
}
