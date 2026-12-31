// Package live holds the safety rails of the live pentest: a proxy that is the only network route of the test engine.
// It lets through only requests to the HTTPS endpoints of the scope, inside the time window, within the request budget
// and the rate, and only the changing requests the policy allows. It logs every request without bodies or secrets, and
// stops for good when it is told to or when the target starts failing.
//
// This part is open source, like the scope guard: the rules that keep a test safe can be read by everyone.
package live

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"regexp"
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
	transport *http.Transport
	ca        *authority
	now       func() time.Time

	bodies   chan struct{} // so many bodies are in memory at once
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
	px := &Proxy{policy: p, endpoints: map[string]scope.Endpoint{}, guard: g, now: time.Now, log: json.NewEncoder(log), done: make(chan struct{}), bodies: make(chan struct{}, 8),
		interval: time.Second / time.Duration(p.PerSecond)}
	for _, e := range s.Endpoints() {
		if e.Protocol == scope.TLS || e.Protocol == scope.HTTP && g.LoopbackOnly { // plain HTTP never leaves this machine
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
	px.transport = &http.Transport{
		DialContext:           px.dial,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   4,
		ForceAttemptHTTP2:     true,
	}
	px.forward = &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.URL = r.In.URL; r.Out.Host = r.In.URL.Host },
		Transport: noTrailers{px.transport},
		ErrorLog:  stdlog.New(io.Discard, "", 0), // it can quote the target; the log of the run says what happened
		ModifyResponse: func(res *http.Response) error {
			if loggedIn(res.Request.Context()) {
				for h := range res.Header {
					if loginInAnswer.MatchString(h) {
						res.Header.Del(h)
					}
				}
			}
			res.Header.Del(RefusedHeader) // only the proxy says this
			px.answered(res.StatusCode >= 500, false)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			reason := "the target could not be reached"
			asked, _ := r.Context().Value(sentAs{}).(sent)
			switch {
			case errors.Is(err, scope.ErrOutOfScope):
				reason = err.Error()
			case r.Context().Err() == nil || px.now().Sub(asked.at) > patience: // not a request that the engine itself broke off
				px.answered(false, true)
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
	status, reason := px.decide(r)
	if reason == "" {
		status, reason = px.turn(r.Context())
	}
	if reason != "" {
		px.write(Entry{Time: start, Method: r.Method, URL: shown(r.URL), Reason: reason, Status: status, Account: account})
		refuse(w, reason, status)
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), sentAs{}, sent{account, px.now()}))
	key := askedKey(r.Method, r.URL, account)
	rec := &recorder{ResponseWriter: w, status: http.StatusOK}
	defer func() { // also when the answer breaks off: then ReverseProxy panics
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
	}()
	px.forward.ServeHTTP(rec, r)
}

// sentAs is the key in the context of a request that goes out, for the answer to it.
type sentAs struct{}

type sent struct {
	account string // "" without a login
	at      time.Time
}

func loggedIn(ctx context.Context) bool {
	s, _ := ctx.Value(sentAs{}).(sent)
	return s.account != ""
}

// patience is how long the engine must wait for the target before its giving up counts against the target.
const patience = 5 * time.Second

// loginInAnswer are headers that can hold a new login. The engine doesn't get those in an answer to a test account.
var loginInAnswer = regexp.MustCompile(`(?i)cookie|token|session|authori[sz]ation|authentication-info|api-?key|secret|jwt|^codigate-`)

// noTrailers drops the headers after a body: they come too late for ModifyResponse.
type noTrailers struct{ http.RoundTripper }

func (t noTrailers) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := t.RoundTripper.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	c := *res // the transport fills in the trailers of its own copy
	c.Trailer = nil
	return &c, nil
}

// misleading says whether a header can make a server see another method, path or host than the ones that the proxy judged.
// Some servers read "_" in a name as "-".
func misleading(header string) bool {
	h := strings.ReplaceAll(strings.ToLower(header), "_", "-")
	return strings.Contains(h, "override") || strings.HasPrefix(h, "x-original-") || strings.HasPrefix(h, "x-rewrite-") ||
		strings.HasPrefix(h, "x-forwarded") || strings.HasPrefix(h, "x-envoy-") || slices.Contains([]string{"forwarded", "x-http-method", "x-method", "x-host", "x-real-host", "x-url", "x-uri", "x-path"}, h)
}

// methodField finds the form field "_method", with which frameworks let a POST be a DELETE, also when it is encoded.
func methodField(s string) bool {
	plain := encoded.ReplaceAllStringFunc(s, func(m string) string {
		b, _ := hex.DecodeString(m[len(m)-2:])
		return string(b)
	})
	if strings.Contains(plain, "\\") && methodField(strings.ReplaceAll(plain, "\\", "")) { // name="_m\ethod" in a multipart body
		return true
	}
	return strings.Contains(strings.ToLower(plain), "_method") || mangled.MatchString(plain)
}

// mangled is a field name that PHP turns into _method: it drops spaces in front, and makes "_" of a dot, a space and a "[".
var mangled = regexp.MustCompile(`(?i)(?:^|[&;="'\n])[\s+\x00]*[_.\[ +]method`)

var encoded = regexp.MustCompile(`(?i)%[0-9a-f]{2}|\\u00[0-9a-f]{2}`)

// maxField is how much of a body is searched for that field. A longer body is refused.
const maxField = 1 << 20

// fieldInBody looks for the field in the body of a request that may change something, unless the rules allow whatever it can
// say. The body goes on unchanged.
func (px *Proxy) fieldInBody(r *http.Request) string {
	if slices.Contains(safe, r.Method) || r.Body == nil || r.Body == http.NoBody {
		return ""
	}
	free := true
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		free = free && px.policy.allows(m, r.URL.EscapedPath())
	}
	if free {
		return ""
	}
	if len(r.Header.Values("Content-Encoding")) > 0 {
		return "a compressed body can't be checked against the rules of the scope"
	}
	select { // an engine that never finishes its bodies holds up itself, not the memory of this machine
	case px.bodies <- struct{}{}:
		defer func() { <-px.bodies }()
	case <-r.Context().Done():
		return "the body can't be read"
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxField+1))
	switch {
	case err != nil:
		return "the body can't be read"
	case len(body) > maxField:
		return "the body is too large to check against the rules of the scope"
	case methodField(string(body)):
		return "the field _method can stand for a method that the scope does not allow"
	}
	r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	return ""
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
	// The body last, and only of a request that may go out: reading it takes memory. Then again, because that can take a while.
	if status, reason := px.judge(r); reason != "" {
		return status, reason
	}
	if bad := px.fieldInBody(r); bad != "" {
		return http.StatusForbidden, bad
	}
	r.Trailer = nil // headers after the body: some servers read those as headers, and nobody judged them
	r.Header.Del("Trailer")
	px.mu.Lock()
	defer px.mu.Unlock()
	if status, reason := px.over(); reason != "" {
		return status, reason
	}
	if px.used >= px.policy.Budget {
		px.stop("the request budget is used up")
		return http.StatusTooManyRequests, "the run has stopped: " + px.stopped
	}
	px.used++
	return 0, ""
}

// judge looks at everything but the body.
func (px *Proxy) judge(r *http.Request) (int, string) {
	px.mu.Lock()
	defer px.mu.Unlock()
	u := r.URL
	if status, reason := px.over(); reason != "" {
		return status, reason
	}
	switch {
	case u.Opaque != "" || u.Path != "" && !strings.HasPrefix(u.Path, "/"): // could name another host than u.Host
		return http.StatusBadRequest, "the address of the request can be read in two ways"
	case !u.IsAbs() || u.Scheme != "https" && !(u.Scheme == "http" && px.guard.LoopbackOnly) || u.Host == "" || u.User != nil:
		return http.StatusBadRequest, "only absolute https:// URLs, without a user name"
	case methodField(u.RawQuery):
		return http.StatusForbidden, "the field _method can stand for a method that the scope does not allow"
	}
	if e, ok := px.endpoints[hostPort(u)]; !ok || scheme(e) != u.Scheme {
		return http.StatusForbidden, hostPort(u) + " is not in the scope"
	}
	if !px.policy.allows(r.Method, u.EscapedPath()) {
		return http.StatusForbidden, cut(r.Method, 20) + " on this path is not allowed by the scope"
	}
	return 0, ""
}

// over says why nothing may go out at this moment, if so; px.mu must be held.
func (px *Proxy) over() (int, string) {
	now := px.now()
	switch {
	case px.stopped != "":
		return http.StatusServiceUnavailable, "the run has stopped: " + px.stopped
	case now.Before(px.policy.From) || !now.Before(px.policy.Until):
		return http.StatusForbidden, "outside the time window of the scope"
	}
	return 0, ""
}

func (pol Policy) allows(method, escapedPath string) bool {
	if slices.Contains(safe, method) {
		return true
	}
	// Judge the path a server will see. A path with an encoded slash or backslash, a parameter (";"), something that is
	// encoded twice, dot segments or double slashes is not something a test needs, and could reach outside a prefix on some servers, so it is refused.
	p, err := url.PathUnescape(escapedPath)
	lower := strings.ToLower(escapedPath)
	if err != nil || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") || strings.ContainsAny(p, "\\;%") {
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

// answered records whether an answer was a server error or did not come, and stops the run when too many recent ones were.
func (px *Proxy) answered(serverError, none bool) {
	px.mu.Lock()
	defer px.mu.Unlock()
	if serverError {
		px.errors5++
	}
	px.answers = append(px.answers, serverError || none)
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
		px.stop(fmt.Sprintf("%d of the last %d requests got a server error or no answer", n, Window))
	}
}

// turn waits until the rate allows the next request, and then looks again: the run can have ended meanwhile.
func (px *Proxy) turn(ctx context.Context) (int, string) {
	err := px.wait(ctx)
	px.mu.Lock()
	defer px.mu.Unlock()
	status, reason := px.over()
	if reason == "" && err != nil {
		status, reason = http.StatusServiceUnavailable, "the request was cancelled"
	}
	if reason != "" {
		px.used-- // it was not sent
	}
	return status, reason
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
	case <-px.done:
		return nil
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
		if px.refused > px.policy.Budget+maxRefused { // these cost no budget, but each one is a line on this machine's disk
			px.stop("the engine keeps asking for what the scope does not allow")
		}
		if px.refused > px.policy.Budget+2*maxRefused {
			return
		}
	}
	e.Method, e.URL, e.Account, e.Reason = cut(e.Method, 20), cut(e.URL, 2000), cut(e.Account, 100), cut(e.Reason, 500)
	_ = px.log.Encode(e)
}

const maxRefused = 1000

func cut(s string, most int) string {
	if len(s) <= most {
		return s
	}
	return strings.ToValidUTF8(s[:most], "") + "..."
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "443"
		if u.Scheme == "http" {
			port = "80"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func scheme(e scope.Endpoint) string {
	if e.Protocol == scope.HTTP {
		return "http"
	}
	return "https"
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
	if code < 200 {
		return // an answer before the answer: its headers skipped ModifyResponse, and nothing needs them
	}
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}
