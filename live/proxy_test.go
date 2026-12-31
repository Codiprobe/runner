package live

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"slices"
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
	px.TrustRoots(pool)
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

// raw sends one request with these headers and gives back the status that the engine sees.
func raw(px *Proxy, method, rawURL, body string, headers map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, rawURL, strings.NewReader(body))
	for k, v := range headers {
		r.Header[k] = []string{v} // as it came, also with an underscore
	}
	rec := httptest.NewRecorder()
	px.ServeHTTP(rec, r)
	return rec
}

func TestNothingMisleadsTheRules(t *testing.T) {
	px, tg, _ := setup(t, Policy{Writes: []Write{{Methods: []string{"POST"}, Prefix: "/api/test"}, {Methods: []string{"POST", "PUT", "PATCH", "DELETE"}, Prefix: "/free"}}})
	var got http.Header
	var body string
	tg.srv.Config.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		got, body = r.Header, string(data)
	})
	rec := raw(px, "POST", tg.url("/api/test/1"), "a=1", map[string]string{"X-Http-Method-Override": "DELETE", "X_HTTP_METHOD_OVERRIDE": "DELETE", "X-Original-Url": "/admin",
		"X-Rewrite-Url": "/admin", "X-Host": "other.test", "X-Forwarded-Server": "other.test", "X-Http-Host-Override": "other.test", "Upgrade": "websocket", "Connection": "upgrade", "X-Mine": "1"})
	if rec.Code != 200 || got.Get("X-Mine") != "1" || body != "a=1" {
		t.Fatalf("status %d, headers %v, body %q", rec.Code, got, body)
	}
	for h := range got {
		if !slices.Contains([]string{"X-Mine", "Content-Length", "Accept-Encoding", "User-Agent"}, h) {
			t.Errorf("the target got %s", h)
		}
	}
	hits := px.Used()
	for _, c := range []struct{ path, body, encoding string }{
		{"/api/test/..;/admin", "", ""}, {"/api/test/%252e%252e%252fadmin", "", ""}, {"/api/test/1%3bx", "", ""}, {"/api/test/1?_method=DELETE", "", ""}, {"/api/test/1?%5fmethod=DELETE", "", ""},
		{"/api/test/1", "_method=DELETE", ""}, {"/api/test/1", "%5F%6dethod=DELETE", ""}, {"/api/test/1", `{"\u005fmethod":"DELETE"}`, ""}, {"/api/test/1", "x", "gzip"},
		{"/api/test/1", "a=1&.method=DELETE", ""}, {"/api/test/1", "[method=DELETE", ""}, {"/api/test/1", "a=1&%20+%5fmethod=DELETE", ""}, {"/api/test/1?+.method=DELETE", "", ""},
		{"/api/test/1", "--x\r\nContent-Disposition: form-data; name=\"_m\\ethod\"\r\n\r\nDELETE\r\n--x--", ""},
		{"/api/test/1", "--x\r\nContent-Disposition: form-data; name=\".method\"\r\n\r\nDELETE\r\n--x--", ""},
		{"/api/test/1", strings.Repeat("x", maxField+1), ""},
	} {
		headers := map[string]string{}
		if c.encoding != "" {
			headers["Content-Encoding"] = c.encoding
		}
		if code := raw(px, "POST", tg.url(c.path), c.body, headers).Code; code != http.StatusForbidden {
			t.Errorf("%s %.30s %s: %d", c.path, c.body, c.encoding, code)
		}
	}
	trailer := httptest.NewRequest("POST", tg.url("/api/test/1"), strings.NewReader("a=1"))
	trailer.Header.Set("Trailer", "X-Http-Method-Override")
	trailer.Trailer = http.Header{"X-Http-Method-Override": {"DELETE"}}
	if px.ServeHTTP(httptest.NewRecorder(), trailer); trailer.Trailer != nil || got.Get("Trailer") != "" {
		t.Errorf("a header after the body goes on: %v", trailer.Trailer)
	}
	hits++
	two := httptest.NewRequest("POST", tg.url("/api/test/1"), strings.NewReader("x"))
	two.Header["Content-Encoding"] = []string{"", "gzip"}
	rec = httptest.NewRecorder()
	if px.ServeHTTP(rec, two); rec.Code != http.StatusForbidden {
		t.Errorf("a second Content-Encoding: %d", rec.Code)
	}
	if code := raw(px, "POST", tg.url("/api/test/1"), "note=payment method&b=1", nil).Code; code != 200 {
		t.Errorf("a text about a method: %d", code)
	}
	hits++
	if code := raw(px, "POST", tg.url("/free/1"), "_method=DELETE", nil).Code; code != 200 {
		t.Errorf("where every method is allowed: %d", code)
	}
	r := httptest.NewRequest("GET", tg.url("/"), nil)
	r.URL.Opaque = "http://other.test/"
	rec = httptest.NewRecorder()
	if px.ServeHTTP(rec, r); rec.Code != http.StatusBadRequest {
		t.Errorf("an opaque address: %d", rec.Code)
	}
	if px.Used() != hits+1 {
		t.Errorf("used %d", px.Used())
	}
}

func TestANewLoginStaysHere(t *testing.T) {
	px, tg, _ := setup(t, Policy{})
	tg.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</x>")
		w.Header().Set("X-Auth-Token", "s3cret")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Trailer", "X-Late")
		w.Header().Set("Set-Cookie", "s=s3cret")
		w.Header().Set("Authorization", "Bearer s3cret")
		w.Header().Set("X-Seen", r.Header.Get("Cookie"))
		_, _ = io.WriteString(w, "ok")
		w.Header().Set("X-Late", "s3cret")
		w.Header().Set(http.TrailerPrefix+"X-Later", "s3cret")
	})
	if err := px.SetAccounts(map[string]Account{"a": {Headers: map[string]string{"Cookie": "mine"}, Hosts: []string{strings.TrimPrefix(tg.srv.URL, "https://")}}}); err != nil {
		t.Fatal(err)
	}
	early := 0
	srv := httptest.NewServer(px)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	r, _ := http.NewRequest("GET", "http"+strings.TrimPrefix(tg.url("/"), "https"), nil)
	r.URL.Scheme = "https"
	r.Header.Set(AccountHeader, "a")
	r.Header.Set("Connection", "Cookie") // asks to remove the login
	r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{Got1xxResponse: func(int, textproto.MIMEHeader) error { early++; return nil }}))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(px.CACertificate())
	res, err := (&http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: pool}}).RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if string(body) != "ok" || res.Header.Get("X-Seen") != "mine" || early != 0 || strings.Contains(fmt.Sprint(res.Header, res.Trailer), "s3cret") {
		t.Errorf("body %q, %d early answers, headers %v, trailers %v", body, early, res.Header, res.Trailer)
	}
}

func TestABrokenAnswerIsLogged(t *testing.T) {
	px, tg, log := setup(t, Policy{})
	tg.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		_, _ = io.WriteString(w, "short")
	})
	srv := httptest.NewServer(px) // ReverseProxy only panics inside a server
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := client(t, px)
	c.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	if res, err := c.Get(tg.url("/")); err == nil {
		_, _ = io.ReadAll(res.Body)
		res.Body.Close()
	}
	px.mu.Lock()
	defer px.mu.Unlock()
	if !strings.Contains(log.String(), `"status":200`) || px.seen[askedKey("GET", mustParse(t, tg.url("/")), "")] != 200 {
		t.Errorf("log %q", log.String())
	}
}

func mustParse(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestStopAlsoHoldsWhatWaits(t *testing.T) {
	px, tg, _ := setup(t, Policy{})
	px.interval = time.Hour
	send(px, "GET", tg.url("/")) // takes the first turn
	done := make(chan int)
	go func() { done <- send(px, "GET", tg.url("/")) }()
	for px.Used() < 2 {
		time.Sleep(time.Millisecond)
	}
	px.Stop("test")
	if code := <-done; code != http.StatusServiceUnavailable || tg.hits.Load() != 1 || px.Used() != 1 {
		t.Errorf("status %d, hits %d, used %d", code, tg.hits.Load(), px.Used())
	}
}

func TestStopsWhenTheTargetIsGoneOrTheEngineKeepsAsking(t *testing.T) {
	px, tg, _ := setup(t, Policy{})
	tg.srv.Close()
	for range Window {
		send(px, "GET", tg.url("/"))
	}
	if px.Stopped() == "" || px.Totals().ServerErrors != 0 {
		t.Errorf("no answers: stopped %q, %+v", px.Stopped(), px.Totals())
	}

	px, _, log := setup(t, Policy{Budget: 5})
	for range 3 * maxRefused {
		send(px, "GET", "https://other.test/"+strings.Repeat("x", 3000))
	}
	if px.Stopped() == "" || strings.Count(log.String(), "\n") > 5+2*maxRefused || strings.Index(log.String(), "\n") > 2300 {
		t.Errorf("refused requests: stopped %q, %d lines", px.Stopped(), strings.Count(log.String(), "\n"))
	}
}
