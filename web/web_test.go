package web

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

func check(t *testing.T, addr net.Addr) result.Web { t.Helper(); return checkWith(t, addr, false) }

func checkWith(t *testing.T, addr net.Addr, skipFiles bool) result.Web {
	t.Helper()
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 1000}, Targets: []scope.Target{{Host: "127.0.0.1", ServerName: "host.test",
		Ports: []scope.Port{{Number: addr.(*net.TCPAddr).Port, Protocol: scope.TLS}}}}}
	r := (&Checker{Guard: scope.NewGuard(s), Timeout: 2 * time.Second, SkipFiles: skipFiles}).Check(context.Background(), s.Endpoints()[0])
	if len(r) != 1 {
		t.Fatalf("%d results", len(r))
	}
	return r[0]
}

func TestJudge(t *testing.T) {
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		codes   string
	}{
		"bare page": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
		}, "framing_allowed no_csp no_hsts no_nosniff"},
		"good page": {func(w http.ResponseWriter, _ *http.Request) {
			h := w.Header()
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
			h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Server", "nginx")
			h.Add("Set-Cookie", "a=very-secret; Secure; HttpOnly; SameSite=Lax")
		}, ""},
		"api with problems": {func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("Content-Type", "application/json")
			h.Set("Strict-Transport-Security", `max-age="86400"`)
			h.Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Server", "Apache/2.4.1")
			h.Add("Set-Cookie", "sid=very-secret")
		}, "cookie_not_secure cookie_readable cors_any_origin short_hsts version_shown"},
		"to http": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Strict-Transport-Security", "max-age=0")
			w.Header().Set("Location", "http://user:pw@elsewhere.test/path?token=very-secret")
			w.WriteHeader(302)
		}, "no_hsts redirect_to_http"},
		"own redirects are followed": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				w.Header().Set("Location", "/login")
				w.WriteHeader(302)
				return
			}
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}, ""},
	} {
		srv := httptest.NewTLSServer(c.handler)
		w := checkWith(t, srv.Listener.Addr(), true) // the files and security.txt have their own tests
		srv.Close()
		var codes []string
		for _, i := range w.Issues {
			codes = append(codes, i.Code)
		}
		slices.Sort(codes)
		if got := strings.Join(codes, " "); w.Status != result.Measured || got != c.codes {
			t.Errorf("%s: %s %q, %s", name, w.Status, got, w.Error)
		}
		if name == "to http" && w.RedirectTo != "http://elsewhere.test" {
			t.Errorf("redirect: %q", w.RedirectTo)
		}
		if data, _ := json.Marshal(w); strings.Contains(string(data), "very-secret") {
			t.Errorf("%s: holds a secret", name)
		}
	}
}

func TestOtherServers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	if w := check(t, l.Addr()); w.Status != result.Unreachable {
		t.Errorf("closed port: %+v", w)
	}

	loop := httptest.NewTLSServer(http.RedirectHandler("/again", 302))
	defer loop.Close()
	if w := check(t, loop.Listener.Addr()); w.Status != result.Measured || w.HTTPStatus != 302 {
		t.Errorf("loop: %+v", w)
	}

	smtp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		c.Write([]byte("220 mail.test ESMTP\r\n"))
		c.Close()
	}))
	defer smtp.Close()
	if w := check(t, smtp.Listener.Addr()); w.Status != result.NotHTTP {
		t.Errorf("smtp: %+v", w)
	}
}

func TestSecurityTxt(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		code   string
	}{
		"missing":    {404, "", "no_security_txt"},
		"a web page": {200, "<!doctype html><title>Shop</title>", "no_security_txt"},
		"good":       {200, "Contact: mailto:security@example.com\nExpires: 2099-01-01T00:00:00Z\n", ""},
		"expired":    {200, "Contact: mailto:security@example.com\nExpires: 2020-01-01T00:00:00Z\n", "security_txt_expired"},
		"no expires": {200, "Contact: https://example.com/report\n", "security_txt_no_expires"},
		"rate limit": {429, "", ""},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/":
				w.WriteHeader(200)
			case "/.well-known/security.txt":
				w.WriteHeader(c.status)
				w.Write([]byte(c.body))
			default:
				w.WriteHeader(404)
			}
		}))
		w := check(t, srv.Listener.Addr())
		srv.Close()
		var got []string
		for _, i := range w.Issues {
			if strings.Contains(i.Code, "security_txt") {
				got = append(got, i.Code)
			}
		}
		if strings.Join(got, " ") != c.code {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A scope may name an IPv6 address; the visit and the file pass work the same.
func TestIPv6(t *testing.T) {
	l, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback here:", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Write([]byte("DB_PASSWORD=hunter2\n"))
			return
		}
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}))
	srv.Listener = l
	srv.StartTLS()
	defer srv.Close()
	port := l.Addr().(*net.TCPAddr).Port
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 1000}, Targets: []scope.Target{{Host: "::1", Internal: true, Ports: []scope.Port{{Number: port, Protocol: scope.TLS}}}}}
	r := (&Checker{Guard: scope.NewGuard(s), Timeout: 2 * time.Second}).Check(context.Background(), s.Endpoints()[0])
	if len(r) != 1 || r[0].Status != result.Measured || r[0].Address != "::1" || len(r[0].Exposed) != 1 {
		t.Fatalf("%+v", r)
	}
}
