// Package live holds the safety rails of the live pentest: a proxy that is the only network route of the test engine.
// It lets through only requests to the HTTPS endpoints of the scope, inside the time window, within the request budget
// and the rate, and only the changing requests the policy allows. It logs every request without bodies or secrets, and
// stops for good when it is told to or when the target starts failing.
//
// This part is open source, like the scope guard: the rules that keep a test safe can be read by everyone.
package live

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/codiprobe/runner/scope"
)

// Policy is what the customer allowed for one run, on top of the hosts and ports of the scope.
type Policy struct {
	Environment string    // "staging" or "production"
	From, Until time.Time // the time window
	Budget      int       // requests in the whole run
	PerSecond   int       // requests per second, for the whole run
	// Writes lists the requests that may change something. GET, HEAD and OPTIONS are always allowed; any other method
	// only when a rule matches. On production a customer typically allows only paths of objects their test accounts own.
	Writes []Write
	// StopAt stops the run when this share of the last Window answers were server errors (5xx). 0 means 0.2.
	StopAt float64
}

// Write allows the methods on every path under Prefix ("/api/test/" allows "/api/test/1", not "/api/testing").
type Write struct {
	Methods []string `json:"methods"`
	Prefix  string   `json:"prefix"`
}

// Window is how many answers the error check looks at. It only stops a run once it has seen that many.
const Window = 50

var safe = []string{http.MethodGet, http.MethodHead, http.MethodOptions}

// Validate checks a policy before a run.
func (p Policy) Validate() error {
	switch {
	case p.Environment != "staging" && p.Environment != "production":
		return fmt.Errorf("environment must be staging or production, not %q", p.Environment)
	case p.From.IsZero() || p.Until.IsZero() || !p.From.Before(p.Until):
		return errors.New("the time window needs a start before its end")
	case p.Budget < 1:
		return errors.New("the request budget must be at least 1")
	case p.PerSecond < 1 || p.PerSecond > 50:
		return errors.New("requests per second must be between 1 and 50")
	case p.StopAt < 0 || p.StopAt > 1:
		return errors.New("the error share to stop at must be between 0 and 1")
	}
	for _, w := range p.Writes {
		if w.Prefix != "/" && (!strings.HasPrefix(w.Prefix, "/") || path.Clean(w.Prefix) != strings.TrimSuffix(w.Prefix, "/")) {
			return fmt.Errorf("write rule %q: the prefix must be a clean path that starts with /", w.Prefix)
		}
		if len(w.Methods) == 0 {
			return fmt.Errorf("write rule %q: name its methods", w.Prefix)
		}
	}
	return nil
}

// Entry is one line of the local log: what was asked and what happened, never a body, a header or a query value.
type Entry struct {
	Time     time.Time `json:"time"`
	Method   string    `json:"method"`
	URL      string    `json:"url"` // scheme, host, path and the names of the query parameters
	Allowed  bool      `json:"allowed"`
	Reason   string    `json:"reason,omitempty"` // why it was refused
	Status   int       `json:"status,omitempty"`
	Duration float64   `json:"duration_ms,omitempty"`
	Account  string    `json:"account,omitempty"` // the name of the test account, never its headers
}

// Proxy is an HTTP proxy for https:// endpoints of the scope. It takes absolute https:// URLs, and tunnels (CONNECT) to an
// endpoint of the scope, which it reads with a certificate of the run (see CACertificate): it must see every request.
type Proxy struct {
	policy    Policy
	endpoints map[string]scope.Endpoint // host:port
	guard     *scope.Guard
	forward   *httputil.ReverseProxy
	ca        *authority
	now       func() time.Time

	mu       sync.Mutex
	log      *json.Encoder
	used     int
	answers  []bool // true for a server error, the last Window answers
	stopped  string
	done     chan struct{} // closed when the run stops
	refused  int
	errors5  int
	next     time.Time
	interval time.Duration
	accounts map[string]Account
	seen     map[[32]byte]int // the last status the target gave, by askedKey
}

// New makes the proxy for one run. Every connection goes through the guard of the same scope.
func New(s *scope.Scope, p Policy, g *scope.Guard, log io.Writer) (*Proxy, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if p.StopAt == 0 {
		p.StopAt = 0.2
	}
	px := &Proxy{policy: p, endpoints: map[string]scope.Endpoint{}, guard: g, now: time.Now, log: json.NewEncoder(log), done: make(chan struct{}),
		interval: time.Second / time.Duration(p.PerSecond)}
	for _, e := range s.Endpoints() {
		if e.Protocol == scope.TLS {
			px.endpoints[e.String()] = e
		}
	}
	if len(px.endpoints) == 0 {
		return nil, errors.New("the scope has no TLS endpoint to test")
	}
	var hosts []string
	for _, e := range px.endpoints {
		if !slices.Contains(hosts, strings.ToLower(e.Host)) {
			hosts = append(hosts, strings.ToLower(e.Host))
		}
	}
	ca, err := newAuthority(hosts, p.Until)
	if err != nil {
		return nil, err
	}
	px.ca = ca
	transport := &http.Transport{
		DialContext:           px.dial,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   4,
		ForceAttemptHTTP2:     true,
	}
	px.forward = &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.URL = r.In.URL; r.Out.Host = r.In.URL.Host },
		Transport: transport,
		ModifyResponse: func(res *http.Response) error {
			if loggedIn(res.Request.Context()) {
				res.Header.Del("Set-Cookie")
			}
			res.Header.Del(RefusedHeader) // only the proxy says this
			px.answered(res.StatusCode >= 500)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			reason := "the target could not be reached"
			if errors.Is(err, scope.ErrOutOfScope) {
				reason = err.Error()
			}
			http.Error(w, reason, http.StatusBadGateway)
		},
	}
	return px, nil
}

// Stop ends the run for good: every later request is refused. The kill switch, locally or from the dashboard.
func (px *Proxy) Stop(reason string) {
	px.mu.Lock()
	defer px.mu.Unlock()
	px.stop(reason)
}

// stop sets the reason the first time; px.mu must be held.
func (px *Proxy) stop(reason string) {
	if px.stopped == "" {
		px.stopped = reason
		close(px.done)
	}
}

// Done is closed when the run stops, for whatever reason.
func (px *Proxy) Done() <-chan struct{} { return px.done }

// Totals counts what happened in a run, for its summary.
type Totals struct {
	Requests     int `json:"requests"`      // sent to the target
	Refused      int `json:"refused"`       // stopped by the proxy
	ServerErrors int `json:"server_errors"` // answers with a 5xx status
}

// Totals says what happened so far.
func (px *Proxy) Totals() Totals {
	px.mu.Lock()
	defer px.mu.Unlock()
	return Totals{Requests: px.used, Refused: px.refused, ServerErrors: px.errors5}
}

// Stopped says why the run stopped, or "" while it runs.
func (px *Proxy) Stopped() string {
	px.mu.Lock()
	defer px.mu.Unlock()
	return px.stopped
}

// Used says how many requests went out.
func (px *Proxy) Used() int {
	px.mu.Lock()
	defer px.mu.Unlock()
	return px.used
}

func (px *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		px.tunnel(w, r)
		return
	}
	start := px.now()
	account, err := px.login(r)
	if err != nil {
		px.write(Entry{Time: start, Method: r.Method, URL: shown(r.URL), Reason: err.Error(), Status: http.StatusBadRequest, Account: account})
		refuse(w, err.Error(), http.StatusBadRequest)
		return
	}
	if account != "" {
		r = r.WithContext(context.WithValue(r.Context(), asAccount{}, account))
	}
	status, reason := px.decide(r)
	if reason == "" {
		if err := px.wait(r.Context()); err != nil {
			status, reason = http.StatusServiceUnavailable, "the request was cancelled"
		}
	}
	if reason != "" {
		px.write(Entry{Time: start, Method: r.Method, URL: shown(r.URL), Reason: reason, Status: status, Account: account})
		refuse(w, reason, status)
		return
	}
	key := askedKey(r.Method, r.URL, account)
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	px.forward.ServeHTTP(rec, r)
	px.mu.Lock()
	if px.seen == nil {
		px.seen = map[[32]byte]int{}
	}
	if last, again := px.seen[key]; again && last/100 != rec.status/100 {
		px.seen[key] = 0 // two kinds of answers to one request, perhaps by a header that the engine added: proves nothing
	} else {
		px.seen[key] = rec.status // no more of these than the budget of the run
	}
	px.mu.Unlock()
	px.write(Entry{Time: start, Method: r.Method, URL: shown(r.URL), Allowed: true, Status: rec.status,
		Duration: float64(px.now().Sub(start).Microseconds()) / 1000, Account: account})
}

// askedKey is one address asked as one account, as a hash: the address can hold a secret.
func askedKey(method string, u *url.URL, account string) [32]byte {
	return sha256.Sum256([]byte(method + "\n" + hostPort(u) + "\n" + u.RequestURI() + "\n" + account))
}

// Status is the last answer of the target to this request as this account ("" is without a login), or 0 when there was none or
// when they differed in kind.
func (px *Proxy) Status(method, address, account string) int {
	u, err := url.Parse(address)
	if err != nil {
		return 0
	}
	px.mu.Lock()
	defer px.mu.Unlock()
	return px.seen[askedKey(method, u, account)]
}

// RefusedHeader marks an answer that the proxy gave itself. It is removed from the answers of a target, so an engine can
// tell the two apart; the text of the answer proves nothing.
const RefusedHeader = "Codiprobe-Refused"

func refuse(w http.ResponseWriter, reason string, status int) {
	w.Header().Set(RefusedHeader, "1")
	http.Error(w, "Codiprobe scope proxy: "+reason, status)
}

// decide returns a status and a reason when the request must not go out, and counts it against the budget when it may.
func (px *Proxy) decide(r *http.Request) (int, string) {
	px.mu.Lock()
	defer px.mu.Unlock()
	now := px.now()
	u := r.URL
	switch {
	case px.stopped != "":
		return http.StatusServiceUnavailable, "the run has stopped: " + px.stopped
	case !u.IsAbs() || u.Scheme != "https" || u.Host == "" || u.User != nil:
		return http.StatusBadRequest, "only absolute https:// URLs, without a user name"
	case now.Before(px.policy.From) || !now.Before(px.policy.Until):
		return http.StatusForbidden, "outside the time window of the scope"
	}
	if _, ok := px.endpoints[hostPort(u)]; !ok {
		return http.StatusForbidden, hostPort(u) + " is not in the scope"
	}
	if !px.policy.allows(r.Method, u.EscapedPath()) {
		return http.StatusForbidden, r.Method + " on this path is not allowed by the scope"
	}
	if px.used >= px.policy.Budget {
		px.stop("the request budget is used up")
		return http.StatusTooManyRequests, "the run has stopped: " + px.stopped
	}
	px.used++
	return 0, ""
}

func (pol Policy) allows(method, escapedPath string) bool {
	if slices.Contains(safe, method) {
		return true
	}
	// Judge the path a server will see. A path with an encoded slash or backslash, dot segments or double slashes is not
	// something a test needs, and could reach outside a prefix on some servers, so it is refused.
	p, err := url.PathUnescape(escapedPath)
	lower := strings.ToLower(escapedPath)
	if err != nil || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.Contains(p, "\\") {
		return false
	}
	if p == "" {
		p = "/"
	}
	clean := path.Clean(p)
	if !strings.HasPrefix(p, "/") || (clean != p && clean != strings.TrimSuffix(p, "/")) {
		return false
	}
	for _, w := range pol.Writes {
		prefix := strings.TrimSuffix(w.Prefix, "/")
		if slices.Contains(w.Methods, method) && (w.Prefix == "/" || clean == prefix || strings.HasPrefix(clean, prefix+"/")) {
			return true
		}
	}
	return false
}

// answered records whether an answer was a server error, and stops the run when too many recent ones were.
func (px *Proxy) answered(serverError bool) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if serverError {
		px.errors5++
	}
	px.answers = append(px.answers, serverError)
	if len(px.answers) > Window {
		px.answers = px.answers[1:]
	}
	if len(px.answers) < Window {
		return
	}
	n := 0
	for _, e := range px.answers {
		if e {
			n++
		}
	}
	if float64(n)/Window >= px.policy.StopAt {
		px.stop(fmt.Sprintf("%d of the last %d answers were server errors", n, Window))
	}
}

func (px *Proxy) wait(ctx context.Context) error {
	px.mu.Lock()
	now := px.now()
	if px.next.Before(now) {
		px.next = now
	}
	d := px.next.Sub(now)
	px.next = px.next.Add(px.interval)
	px.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// dial connects to an endpoint of the scope through the guard, trying its addresses in turn.
func (px *Proxy) dial(ctx context.Context, _, addr string) (net.Conn, error) {
	e, ok := px.endpoints[addr]
	if !ok {
		return nil, fmt.Errorf("%s: %w", addr, scope.ErrOutOfScope)
	}
	addrs, err := px.guard.Addresses(ctx, e)
	if err != nil {
		return nil, err
	}
	var errs []error
	for _, a := range addrs {
		c, err := px.guard.Dial(ctx, e, a, 10*time.Second)
		if err == nil {
			return c, nil
		}
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}

func (px *Proxy) write(e Entry) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if !e.Allowed {
		px.refused++
	}
	_ = px.log.Encode(e)
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// shown is the URL for the log: query values can hold tokens, so only their names are kept.
func shown(u *url.URL) string {
	c := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}
	if q := u.Query(); len(q) > 0 {
		names := make([]string, 0, len(q))
		for k := range q {
			names = append(names, url.QueryEscape(k)+"=")
		}
		slices.Sort(names)
		c.RawQuery = strings.Join(names, "&")
	}
	return c.String()
}

type recorder struct {
	http.ResponseWriter
	status int
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}
