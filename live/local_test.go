package live

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/scope"
)

func ask(urls ...string) []byte {
	var b strings.Builder
	for i, u := range urls {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"url":"` + u + `","owner":"a"}`)
	}
	return []byte(`{"requests":[` + b.String() + `]}`)
}

func TestLocalIsOnlyThisMachine(t *testing.T) {
	for _, u := range []string{"http://10.0.0.1/", "https://192.168.1.10:8443/x", "http://8.8.8.8/", "http://0.0.0.0:3000/", "http://[::]/", "http://169.254.169.254/latest",
		"http://[fd00::1]/", "http://[::ffff:10.0.0.1]/", "http://no-such-name.invalid/", "ftp://127.0.0.1/", "//127.0.0.1/", "http://bob:pw@127.0.0.1/", "127.0.0.1:3000/x", "file:///etc/passwd", ""} {
		if _, _, _, err := Local(t.Context(), ask("http://127.0.0.1:3000/ok", u), 2); err == nil {
			t.Errorf("%q was accepted", u)
		}
	}
	if _, _, _, err := Local(t.Context(), ask("http://127.0.0.1:3000/", "https://127.0.0.1:3000/"), 2); err == nil {
		t.Error("one port with two schemes")
	}
	for host, want := range map[string]bool{"localhost": true, "LOCALHOST": true, "a.localhost": true, "shop.test": true, "127.8.8.8": true, "::1": true, "::ffff:127.0.0.1": true,
		"test": false, "localhost.example.com": false, "xlocalhost": false, "10.0.0.1": false, "": false, "shop.test.": false} {
		if LocalName(host) != want {
			t.Errorf("%q", host)
		}
	}
	if _, _, _, err := Local(t.Context(), []byte(`{}`), 2); err == nil {
		t.Error("no requests")
	}
	s, spec, g, err := Local(t.Context(), ask("http://127.0.0.1:3000/a", "http://127.0.0.1:3000/b", "https://127.9.9.9/", "http://[::1]/", "http://LOCALHOST:8080/"), 2)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range s.Endpoints() {
		got = append(got, scheme(e)+"://"+e.String())
	}
	if want := []string{"http://127.0.0.1:3000", "https://127.9.9.9:443", "http://[::1]:80", "http://localhost:8080"}; !slices.Equal(got, want) {
		t.Errorf("endpoints %v", got)
	}
	if !g.LoopbackOnly || spec.Budget != 15 || len(spec.Writes) != 0 {
		t.Errorf("guard %v, spec %+v", g.LoopbackOnly, spec)
	}
}

// A local run over plain HTTP: the engine reaches the app on this machine, as an account too, and nothing else.
func TestLocalRun(t *testing.T) {
	var cookies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookies = append(cookies, r.Method+" "+r.Header.Get("Cookie"))
		http.Redirect(w, r, "http://203.0.113.7/", http.StatusFound)
	}))
	defer srv.Close()
	base := srv.URL
	host := strings.TrimPrefix(base, "http://")
	input := ask(base + "/orders/1")
	s, spec, g, err := Local(t.Context(), input, 2)
	if err != nil {
		t.Fatal(err)
	}
	rc := RunConfig{Scope: s, Spec: spec, Version: 1, Guard: g, Log: io.Discard, Input: input, Accounts: map[string]Account{"a": {Headers: map[string]string{"Cookie": "s=a"}, Hosts: []string{host}}}}
	codes := map[string]int{}
	rc.Engine = fakeEngine(func(ctx context.Context, dir string) (int, error) {
		if task, _ := os.ReadFile(filepath.Join(dir, TaskFile)); !strings.Contains(string(task), `"`+base+`"`) {
			t.Errorf("task: %s", task)
		}
		c := viaSocket(t, dir)
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		for _, r := range [][2]string{{"GET", base + "/orders/1"}, {"POST", base + "/orders/1"}, {"GET", "http://203.0.113.7/"}, {"GET", "http://" + strings.Replace(host, "127.0.0.1", "localhost", 1)}} {
			req, _ := http.NewRequest(r[0], r[1], nil)
			req.Header.Set(AccountHeader, "a")
			res, err := c.Do(req)
			if err != nil {
				return 1, err
			}
			res.Body.Close()
			codes[r[0]+" "+r[1]] = res.StatusCode
		}
		if res, err := c.Get("https://" + host + "/"); err == nil { // a tunnel to a plain HTTP endpoint
			res.Body.Close()
			t.Error("a tunnel opened")
		}
		return 0, nil
	})
	sum, err := Run(t.Context(), rc)
	if err != nil {
		t.Fatal(err)
	}
	if codes["GET "+base+"/orders/1"] != 302 || len(cookies) != 1 || cookies[0] != "GET s=a" || sum.Requests != 1 {
		t.Errorf("codes %v, the app saw %v, %d requests", codes, cookies, sum.Requests)
	}
	for k, c := range codes {
		if k != "GET "+base+"/orders/1" && c != http.StatusForbidden && c != http.StatusBadRequest {
			t.Errorf("%s: %d", k, c)
		}
	}
}

func TestPlainHTTPOnlyOnThisMachine(t *testing.T) {
	s := &scope.Scope{Name: "x", Rate: scope.Rate{ConnectionsPerSecond: 5}, Targets: []scope.Target{{Host: "127.0.0.1", Internal: true, Ports: []scope.Port{{Number: 80, Protocol: scope.HTTP}}}}}
	pol := Policy{Environment: "staging", From: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Budget: 1, PerSecond: 1}
	if _, err := New(s, pol, scope.NewGuard(s), io.Discard); err == nil {
		t.Error("plain HTTP in a run with a scope")
	}
	rc, _ := runSetup(t)
	rc.Check = nil
	rc.Engine = fakeEngine(func(context.Context, string) (int, error) { t.Error("it ran"); return 0, nil })
	if _, err := Run(t.Context(), rc); err == nil {
		t.Error("a run with a scope, but no way to stop it from the dashboard")
	}
	px, tg, _ := setup(t, Policy{})
	u, _ := url.Parse(tg.url("/"))
	u.Scheme = "http"
	if c := send(px, "GET", u.String()); c != http.StatusBadRequest {
		t.Errorf("http:// to a TLS endpoint: %d", c)
	}
}
