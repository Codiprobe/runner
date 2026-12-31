package live

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/codiprobe/runner/scope"
)

type target struct {
	srv  *httptest.Server
	hits atomic.Int32
	code atomic.Int32
}

// setup starts a local HTTPS server, and a proxy whose scope lists only that server.
func setup(t *testing.T, p Policy) (*Proxy, *target, *bytes.Buffer) {
	t.Helper()
	tg := &target{}
	tg.code.Store(http.StatusOK)
	tg.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tg.hits.Add(1)
		w.WriteHeader(int(tg.code.Load()))
	}))
	t.Cleanup(tg.srv.Close)
	port, _ := strconv.Atoi(strings.Split(tg.srv.Listener.Addr().String(), ":")[1])
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 50},
		Targets: []scope.Target{{Host: "127.0.0.1", Internal: true, Ports: []scope.Port{{Number: port, Protocol: scope.TLS}}}}}
	if p.Environment == "" {
		p.Environment = "staging"
	}
	if p.From.IsZero() {
		p.From, p.Until = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	if p.Budget == 0 {
		p.Budget = 1000
	}
	if p.PerSecond == 0 {
		p.PerSecond = 50
	}
	log := &bytes.Buffer{}
	px, err := New(s, p, scope.NewGuard(s), log)
	if err != nil {
		t.Fatal(err)
	}
	px.interval = 0
	pool := x509.NewCertPool()
	pool.AddCert(tg.srv.Certificate())
	px.forward.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return px, tg, log
}

func send(px *Proxy, method, rawURL string) int {
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, httptest.NewRequest(method, rawURL, nil))
	return rec.Code
}

func (tg *target) url(path string) string { return tg.srv.URL + path }

func TestAllowsOnlyTheScope(t *testing.T) {
	px, tg, log := setup(t, Policy{})
	if c := send(px, "GET", tg.url("/account?token=s3cret&page=2")); c != 200 {
		t.Fatalf("in scope: %d", c)
	}
	other := strings.Replace(tg.url("/"), "127.0.0.1:", "127.0.0.1:1", 1)
	for _, u := range []string{other, "https://example.com/", strings.Replace(tg.url("/"), "https://", "http://", 1), "/relative"} {
		if c := send(px, "GET", u); c != http.StatusForbidden && c != http.StatusBadRequest {
			t.Errorf("%s: %d", u, c)
		}
	}
	if c := send(px, http.MethodConnect, other); c != http.StatusForbidden {
		t.Errorf("CONNECT out of scope: %d", c)
	}
	if tg.hits.Load() != 1 || px.Used() != 1 {
		t.Errorf("hits %d, used %d", tg.hits.Load(), px.Used())
	}
	if strings.Contains(log.String(), "s3cret") {
		t.Error("a query value is in the log")
	}
	var first Entry
	if err := json.NewDecoder(log).Decode(&first); err != nil || !first.Allowed || first.Status != 200 || !strings.Contains(first.URL, "token=") {
		t.Errorf("first log line: %+v, %v", first, err)
	}
}

func TestStatusIsWhatTheTargetGave(t *testing.T) {
	px, tg, _ := setup(t, Policy{})
	send(px, "GET", tg.url("/orders/1?id=2"))
	if a, b, c := px.Status("GET", tg.url("/orders/1?id=2"), ""), px.Status("GET", tg.url("/orders/1?id=3"), ""), px.Status("GET", tg.url("/orders/1?id=2"), "bob"); a != 200 || b != 0 || c != 0 {
		t.Errorf("%d %d %d", a, b, c)
	}
	for _, code := range []int32{412, 412, 200} { // another kind of answer to the same request: neither counts, also not later
		tg.code.Store(code)
		send(px, "GET", tg.url("/orders/1?id=2"))
		if got := px.Status("GET", tg.url("/orders/1?id=2"), ""); got != 0 {
			t.Errorf("after %d: %d", code, got)
		}
	}
}

func TestWritesNeedARule(t *testing.T) {
	px, tg, _ := setup(t, Policy{Writes: []Write{{Methods: []string{"POST", "DELETE"}, Prefix: "/api/test/"}}})
	cases := map[string]int{
		"POST /api/test/1":            200,
		"DELETE /api/test/1/":         200,
		"POST /api/test":              200,
		"PUT /api/test/1":             403,
		"POST /api/testing":           403,
		"POST /api/test/../admin":     403,
		"POST /api/test/%2e%2e/admin": 403,
		"POST /api/test%2f..%2fadmin": 403,
		"POST //api/test/1":           403,
		"POST /admin":                 403,
		"OPTIONS /admin":              200,
	}
	for c, want := range cases {
		method, p, _ := strings.Cut(c, " ")
		if got := send(px, method, tg.url(p)); got != want {
			t.Errorf("%s: %d, want %d", c, got, want)
		}
	}
}

func TestTimeWindowBudgetAndStop(t *testing.T) {
	px, tg, _ := setup(t, Policy{Budget: 2})
	px.now = func() time.Time { return time.Now().Add(2 * time.Hour) }
	if c := send(px, "GET", tg.url("/")); c != http.StatusForbidden {
		t.Fatalf("after the window: %d", c)
	}
	px.now = time.Now
	send(px, "GET", tg.url("/"))
	send(px, "GET", tg.url("/"))
	if c := send(px, "GET", tg.url("/")); c != http.StatusTooManyRequests || px.Stopped() == "" {
		t.Fatalf("over budget: %d, %q", c, px.Stopped())
	}

	px, tg, _ = setup(t, Policy{})
	px.Stop("stopped from the dashboard")
	if c := send(px, "GET", tg.url("/")); c != http.StatusServiceUnavailable || tg.hits.Load() != 0 {
		t.Fatalf("after Stop: %d, hits %d", c, tg.hits.Load())
	}
}

func TestStopsWhenTheTargetFails(t *testing.T) {
	px, tg, _ := setup(t, Policy{})
	tg.code.Store(http.StatusInternalServerError)
	for range Window {
		send(px, "GET", tg.url("/"))
	}
	if px.Stopped() == "" {
		t.Fatal("still running after 50 server errors")
	}
	if c := send(px, "GET", tg.url("/")); c != http.StatusServiceUnavailable || tg.hits.Load() != Window {
		t.Errorf("after the stop: %d, hits %d", c, tg.hits.Load())
	}
}

func TestValidate(t *testing.T) {
	now := time.Now()
	good := Policy{Environment: "staging", From: now, Until: now.Add(time.Hour), Budget: 10, PerSecond: 5}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(p *Policy){
		func(p *Policy) { p.Environment = "prod" },
		func(p *Policy) { p.Until = p.From },
		func(p *Policy) { p.Budget = 0 },
		func(p *Policy) { p.PerSecond = 100 },
		func(p *Policy) { p.Writes = []Write{{Methods: []string{"POST"}, Prefix: "api"}} },
		func(p *Policy) { p.Writes = []Write{{Methods: []string{"POST"}, Prefix: "/a/../b"}} },
		func(p *Policy) { p.Writes = []Write{{Prefix: "/a"}} },
	}
	for i, change := range bad {
		p := good
		change(&p)
		if p.Validate() == nil {
			t.Errorf("case %d passed", i)
		}
	}
}
