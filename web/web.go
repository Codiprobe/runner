// Package web checks how HTTPS endpoints answer an ordinary visit: security headers, cookies, redirects and CORS.
package web

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

const (
	maxRedirects = 3
	maxValue     = 1000 // longer header values are cut
	maxCookies   = 50
	maxCookie    = 100 // characters of a cookie's name
	// maxEndpoint is the time for the front pages of one name. Each address gets its part of what is left, so a slow one takes nothing
	// from the others; the files have a limit of their own and don't count.
	maxEndpoint = 5 * time.Minute
	// origin is a website that does not exist, to see whether the server lets any site read its answers.
	origin = "https://codiprobe.invalid"
)

// Recorded are the headers a result holds.
var Recorded = []string{"Access-Control-Allow-Credentials", "Access-Control-Allow-Origin", "Content-Security-Policy", "Content-Type", "Referrer-Policy", "Server",
	"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options", "X-Powered-By"}

// Checker visits endpoints through a scope guard.
type Checker struct {
	Guard   *scope.Guard
	Timeout time.Duration
	Version string // for the User-Agent
	// SkipFiles leaves out the files that should not be public and security.txt: about 45 requests per endpoint.
	SkipFiles bool
}

// Applies says whether an endpoint can be a website.
func Applies(ep scope.Endpoint) bool { return ep.Protocol == scope.TLS }

// Check asks for the front page on every address of the endpoint's host. It returns at least one result.
func (c *Checker) Check(ctx context.Context, ep scope.Endpoint) []result.Web {
	blank := result.Web{Host: ep.Host, Port: ep.Port, ServerName: ep.ServerName, MeasuredAt: time.Now().UTC().Truncate(time.Second), Issues: []result.Issue{}}
	addrs, err := c.Guard.Addresses(ctx, ep)
	if err != nil {
		blank.Status, blank.Error = result.Unreachable, err.Error()
		return []result.Web{blank}
	}
	var out []result.Web
	// The files on one address only: more requests look like an attack, and the addresses of a name mostly hold the same site.
	files := true
	left := maxEndpoint
	for i, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		w := blank
		w.Address = a.String()
		left -= c.visit(ctx, ep, a, &w, files, max(left/time.Duration(len(addrs)-i), time.Second))
		files = files && w.Status != result.Measured
		out = append(out, w)
	}
	if n := c.Guard.LeftOut(ep); n > 0 && len(out) > 0 {
		// A result of its own, so an issue that only one of those has doesn't count as solved.
		w := blank
		w.Status, w.Error = result.Failed, fmt.Sprintf("the name has %d more addresses, which were not visited", n)
		out = append(out, w)
	}
	return out
}

type dialError struct{ error }

// visit returns the time it took, without the files. The limit is for the front page.
func (c *Checker) visit(ctx context.Context, ep scope.Endpoint, addr netip.Addr, w *result.Web, files bool, limit time.Duration) (spent time.Duration) {
	start := time.Now()
	defer func() { spent = time.Since(start) }()
	page, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	host := ep.Host
	if ep.ServerName != "" {
		host = ep.ServerName
	}
	transport := &http.Transport{
		// Every connection goes to this address, whatever the URL says. No proxy from the environment.
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := c.Guard.Dial(ctx, ep, addr, c.Timeout)
			if err != nil {
				return nil, dialError{err}
			}
			return conn, nil
		},
		// Whether the certificate is trusted is the quantum module's question. Nothing secret is sent.
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, ServerName: ep.ServerName, MinVersion: tls.VersionTLS10},
		TLSHandshakeTimeout:    c.Timeout,
		ResponseHeaderTimeout:  c.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		// A new connection for every request, so the scope's rate counts for requests too.
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	authority := net.JoinHostPort(host, strconv.Itoa(ep.Port))
	if ep.Port == 443 {
		authority = strings.TrimSuffix(authority, ":443")
	}
	at := &url.URL{Scheme: "https", Host: authority, Path: "/"}
	for hop := 0; ; hop++ {
		res, err := c.get(page, transport, at, false)
		if err == nil {
			res.Body.Close() // the page itself is not read
		}
		var dial dialError
		switch {
		case errors.As(err, &dial):
			w.Status, w.Error = result.Unreachable, err.Error()
			return
		case err != nil && strings.Contains(err.Error(), "malformed HTTP"):
			w.Status = result.NotHTTP
			return
		case err != nil:
			w.Status, w.Error = result.Failed, clean(err.Error()) // it can quote the server
			return
		}
		next := location(at, res)
		if next != nil && next.Scheme == at.Scheme && strings.EqualFold(next.Host, at.Host) && hop < maxRedirects {
			at = next
			continue
		}
		w.Status = result.Measured
		record(w, res, next)
		judge(w, res, next, net.ParseIP(host) != nil)
		if files && !c.SkipFiles {
			began := time.Now()
			c.exposed(ctx, transport, &url.URL{Scheme: "https", Host: authority}, w)
			if net.ParseIP(host) == nil {
				c.securityTxt(ctx, transport, &url.URL{Scheme: "https", Host: authority}, w, time.Now())
			}
			start = start.Add(time.Since(began))
		}
		return
	}
}

// get asks for a page, or for the first part of a file. The caller closes the body.
func (c *Checker) get(ctx context.Context, t *http.Transport, u *url.URL, part bool) (*http.Response, error) {
	// The wait for the rate limit is in here too, so this is a backstop. The transport has the real timeouts.
	ctx, cancel := context.WithTimeout(ctx, 4*c.Timeout+time.Minute)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("User-Agent", "codiprobe/"+c.Version)
	req.Header.Set("Accept", "text/html,*/*;q=0.8")
	if part {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBody-1))
	} else {
		req.Header.Set("Origin", origin)
	}
	res, err := t.RoundTrip(req)
	if err != nil {
		cancel()
		return nil, err
	}
	res.Body = &body{res.Body, cancel}
	return res, nil
}

type body struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *body) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}

// location is where a redirect leads, or nil.
func location(at *url.URL, res *http.Response) *url.URL {
	if res.StatusCode < 300 || res.StatusCode > 399 || res.Header.Get("Location") == "" {
		return nil
	}
	next, err := at.Parse(res.Header.Get("Location"))
	if err != nil || next.Host == "" {
		return nil
	}
	if next.Scheme == "https" {
		next.Host = strings.TrimSuffix(next.Host, ":443")
	}
	next.User, next.Fragment = nil, ""
	return next
}

func record(w *result.Web, res *http.Response, next *url.URL) {
	w.HTTPStatus = res.StatusCode
	if next != nil {
		w.RedirectTo = clean(next.Scheme + "://" + next.Host)
	}
	for _, name := range Recorded {
		if v := strings.Join(res.Header.Values(name), ", "); v != "" {
			if w.Headers == nil {
				w.Headers = map[string]string{}
			}
			w.Headers[strings.ToLower(name)] = clean(v)
		}
	}
	sameSite := map[http.SameSite]string{http.SameSiteLaxMode: "lax", http.SameSiteStrictMode: "strict", http.SameSiteNoneMode: "none"}
	for _, c := range res.Cookies() {
		if len(w.Cookies) == maxCookies {
			break
		}
		w.Cookies = append(w.Cookies, result.Cookie{Name: cut(clean(c.Name), maxCookie), Secure: c.Secure, HTTPOnly: c.HttpOnly, SameSite: sameSite[c.SameSite]})
	}
}

func judge(w *result.Web, res *http.Response, next *url.URL, byAddress bool) {
	h := res.Header
	add := func(code, severity, message string) {
		w.Issues = append(w.Issues, result.Issue{Code: code, Severity: severity, Message: message})
	}
	if next != nil && next.Scheme == "http" {
		add("redirect_to_http", "medium", "Sends visitors on to an unencrypted http:// address.")
	}
	// Browsers ignore HSTS on an address.
	if !byAddress {
		switch age, ok := maxAge(h.Get("Strict-Transport-Security")); {
		case !ok:
			add("no_hsts", "medium", "No HSTS: a browser may visit over unencrypted HTTP first (header Strict-Transport-Security).")
		case age < 180*24*3600:
			add("short_hsts", "low", fmt.Sprintf("HSTS lasts %d days. Half a year or more is usual.", age/86400))
		}
	}
	if allowed := h.Get("Access-Control-Allow-Origin"); allowed == origin && strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true") {
		add("cors_any_origin", "high", "Any website may read the answers with the visitor's cookies: the server allows every Origin, with credentials.")
	}
	var open, readable []string
	for _, c := range w.Cookies {
		if !c.Secure {
			open = append(open, c.Name)
		}
		if !c.HTTPOnly {
			readable = append(readable, c.Name)
		}
	}
	if open != nil {
		add("cookie_not_secure", "medium", "Cookies without Secure also go over unencrypted HTTP: "+names(open)+".")
	}
	if readable != nil {
		add("cookie_readable", "info", "Cookies without HttpOnly can be read by scripts on the page, which may be intended: "+names(readable)+".")
	}
	if next == nil && strings.HasPrefix(strings.ToLower(h.Get("Content-Type")), "text/html") {
		csp := strings.ToLower(strings.Join(h.Values("Content-Security-Policy"), "; "))
		if csp == "" {
			add("no_csp", "low", "No Content-Security-Policy, which limits what injected scripts can do.")
		}
		if h.Get("X-Frame-Options") == "" && !strings.Contains(csp, "frame-ancestors") {
			add("framing_allowed", "low", "Other websites may show this page in a frame (clickjacking): no frame-ancestors or X-Frame-Options.")
		}
		if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
			add("no_nosniff", "low", "No X-Content-Type-Options: nosniff, so a browser may guess the type of a file.")
		}
	}
	for _, name := range []string{"Server", "X-Powered-By"} {
		if v := h.Get(name); strings.ContainsAny(v, "0123456789") {
			add("version_shown", "info", "The header "+name+" shows a version: "+clean(v)+".")
		}
	}
}

// maxAge reads a Strict-Transport-Security header. max-age=0 turns HSTS off.
func maxAge(v string) (int, bool) {
	for part := range strings.SplitSeq(v, ";") {
		if k, n, ok := strings.Cut(strings.TrimSpace(part), "="); ok && strings.EqualFold(strings.TrimSpace(k), "max-age") {
			age, err := strconv.Atoi(strings.Trim(strings.TrimSpace(n), `"`))
			return age, err == nil && age > 0
		}
	}
	return 0, false
}

func names(list []string) string {
	slices.Sort(list)
	list = slices.Compact(list)
	if len(list) > 5 {
		return strings.Join(list[:5], ", ") + " and " + strconv.Itoa(len(list)-5) + " more"
	}
	return strings.Join(list, ", ")
}

func cut(s string, longest int) string { return s[:min(len(s), longest)] }

// clean makes text of a server short and printable.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r >= 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > maxValue {
		s = s[:maxValue]
	}
	return s
}

// securityTxt looks for /.well-known/security.txt (RFC 9116): where to report a vulnerability, and until when that holds.
// Only on a name, not an address, and only when the file pass ran to the end.
func (c *Checker) securityTxt(ctx context.Context, t *http.Transport, base *url.URL, w *result.Web, now time.Time) {
	if !w.FilesChecked {
		return
	}
	u := *base
	u.Path = "/.well-known/security.txt"
	var text string
	for hop := 0; hop < 2; hop++ {
		res, err := c.get(ctx, t, &u, true)
		if err != nil {
			return
		}
		b, _ := io.ReadAll(io.LimitReader(res.Body, 32<<10))
		res.Body.Close()
		if next := location(&u, res); next != nil && next.Scheme == "https" && strings.EqualFold(next.Host, u.Host) && hop == 0 {
			u = *next
			continue
		}
		switch res.StatusCode {
		case http.StatusOK, http.StatusPartialContent:
			text = string(b)
		case http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusForbidden:
			return // no answer we can judge
		}
		break
	}
	add := func(code, severity, message string) {
		w.Issues = append(w.Issues, result.Issue{Code: code, Severity: severity, Message: message})
	}
	contact, expires := "", ""
	for line := range strings.SplitSeq(text, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
		switch {
		case !ok:
		case strings.EqualFold(k, "Contact") && contact == "":
			contact = strings.TrimSpace(v)
		case strings.EqualFold(k, "Expires") && expires == "":
			expires = strings.TrimSpace(v)
		}
	}
	if strings.Contains(text, "<") || contact == "" {
		add("no_security_txt", "info", "No security.txt (RFC 9116) at /.well-known/security.txt, so someone who finds a problem doesn't know where to report it.")
		return
	}
	if expires == "" {
		add("security_txt_no_expires", "info", "security.txt has no Expires line, which RFC 9116 asks for.")
		return
	}
	if at, err := time.Parse(time.RFC3339, expires); err != nil {
		add("security_txt_no_expires", "info", "security.txt has an Expires line that isn't a date in RFC 3339 form: "+clean(expires)+".")
	} else if at.Before(now) {
		add("security_txt_expired", "low", "security.txt expired on "+at.UTC().Format(time.DateOnly)+", so its contact details may be out of date.")
	}
}
