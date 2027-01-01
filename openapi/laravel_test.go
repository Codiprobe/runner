package openapi

import (
	"slices"
	"strings"
	"testing"
)

const routes = `[
{"domain":null,"method":"GET|HEAD","uri":"/","middleware":["web"]},
{"domain":null,"method":"GET|HEAD","uri":"orders","middleware":["web","auth:web"]},
{"domain":null,"method":"GET|HEAD","uri":"orders/{order}/lines/{line:number}","middleware":["web","Illuminate\\Auth\\Middleware\\Authenticate:web"]},
{"domain":null,"method":"GET|HEAD","uri":"docs/{page?}","middleware":["web","auth"]},
{"domain":null,"method":"GET|HEAD","uri":"invoices/{invoice}","middleware":["web"]},
{"domain":null,"method":"GET|HEAD","uri":"api/me","middleware":"api\nApp\\Http\\Middleware\\AuthenticateApiToken"},
{"domain":null,"method":"GET|HEAD","uri":"session","middleware":["web","Illuminate\\Session\\Middleware\\AuthenticateSession"]},
{"domain":null,"method":"GET|HEAD","uri":"_debugbar/open/{id}","middleware":["auth"]},
{"domain":null,"method":"GET|HEAD","uri":"login","middleware":["web","guest:web"]},
{"domain":null,"method":"GET|HEAD","uri":"account/logout","middleware":["web","auth"]},
{"domain":null,"method":"GET|HEAD","uri":"verify/{id}/{hash}","middleware":["web","auth","signed:relative"]},
{"domain":"admin.example.com","method":"GET|HEAD","uri":"users","middleware":["web","auth"]},
{"domain":null,"method":"POST","uri":"orders","middleware":["web","auth"]},
{"domain":null,"method":"GET|HEAD","uri":"a@evil.test?x=\u001b[1m#/{id}","middleware":[]}
]`

func urls(d *Draft) (out []string) {
	for _, r := range d.Requests {
		out = append(out, r.Owner+" "+r.URL)
	}
	return out
}

func TestLaravel(t *testing.T) {
	d, err := Laravel([]byte(routes), "http://localhost:8000/")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"FILL-IN http://localhost:8000/orders",
		"FILL-IN http://localhost:8000/orders/FILL-IN/lines/FILL-IN",
		"FILL-IN http://localhost:8000/docs",
		"FILL-IN http://localhost:8000/invoices/FILL-IN", // no login, but a record: worth asking
		"FILL-IN http://localhost:8000/api/me",
		"FILL-IN http://localhost:8000/a@evil.test%3Fx=%1B%5B1m%23/FILL-IN",
	}
	if got := urls(d); !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if d.Missing[1] != "GET /orders/{order}/lines/{line:number}: owner, order, line" {
		t.Errorf("%q", d.Missing[1])
	}
	out := strings.Join(d.LeftOut, "\n")
	for _, w := range []string{"/: no login", "/session: no login", "/_debugbar/open/{id}: a page of a developer", "/login: it is for", "/account/logout: it can end", "/verify/{id}/{hash}: it needs a signed", "/users: it is on another", "1 routes that are not GET"} {
		if !strings.Contains(out, w) {
			t.Errorf("not named: %s in\n%s", w, out)
		}
	}
	if strings.Contains(out+strings.Join(d.Missing, ""), "\x1b") {
		t.Error("a control character reaches the terminal")
	}
}

func TestFillIn(t *testing.T) {
	d, err := Laravel([]byte(routes), "http://localhost:8000")
	if err != nil {
		t.Fatal(err)
	}
	err = d.FillIn(map[string]map[string]string{"bob": {"order": "2"}, "alice": {"order": "FILL-IN/../1", "line": "a b"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	got := urls(d)
	for _, w := range []string{"alice http://localhost:8000/orders", "bob http://localhost:8000/orders", "alice http://localhost:8000/orders/FILL-IN%2F..%2F1/lines/a%20b"} {
		if !slices.Contains(got, w) {
			t.Errorf("no %s in\n%s", w, strings.Join(got, "\n"))
		}
	}
	if n := len(slices.DeleteFunc(slices.Clone(got), func(u string) bool { return !strings.Contains(u, "/lines/") })); n != 1 {
		t.Errorf("bob has no line, so only alice gets that address: %d", n)
	}
	if out := strings.Join(d.LeftOut, "\n"); len(d.Missing) != 0 || strings.Contains(strings.Join(got, ""), "invoices") || !strings.Contains(out, "GET /invoices/{invoice}: no account has all of its ids: invoice") {
		t.Errorf("still open: %q, left out: %s", d.Missing, out)
	}
	for _, r := range d.Requests {
		if r.Personal == strings.Contains(r.URL, "/lines/") {
			t.Errorf("personal is %v for %s", r.Personal, r.URL)
		}
	}
	// The same for an OpenAPI description, with a query.
	if d, err = Import([]byte(`{"openapi":"3.0.0","paths":{"/o/{id}":{"get":{"parameters":[{"name":"year","in":"query","required":true}]}}}}`), "http://localhost"); err != nil {
		t.Fatal(err)
	}
	if err := d.FillIn(map[string]map[string]string{"a": {"id": "1", "year": "2&x=3"}}, true); err != nil || urls(d)[0] != "a http://localhost/o/1?year=2%26x%3D3" || d.Requests[0].Personal {
		t.Errorf("%v %+v", err, d.Requests)
	}
}

func TestOnly(t *testing.T) {
	d, err := Laravel([]byte(routes), "http://localhost:8000/sub")
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Only([]string{"/orders", "/api"}); err != nil || len(d.Requests) != 3 || len(d.Missing) != 3 || !strings.HasPrefix(d.LeftOut[len(d.LeftOut)-1], "3 addresses") {
		t.Errorf("%v %q %q", err, urls(d), d.LeftOut)
	}
	if err := d.Only([]string{"/nothing"}); err == nil {
		t.Error("nothing is left, and no error")
	}
}

func TestFillInStops(t *testing.T) {
	d := &Draft{}
	for range maxRequests {
		d.Requests, d.Missing = append(d.Requests, Request{URL: "http://localhost/"}), append(d.Missing, "")
	}
	if err := d.FillIn(map[string]map[string]string{"a": {}, "b": {}}, false); err == nil {
		t.Error("more requests than one file may have")
	}
}

func TestLaravelRefuses(t *testing.T) {
	for name, c := range map[string][2]string{
		"no json":       {"GET|HEAD  orders", "http://localhost"},
		"another json":  {`{"openapi":"3.0.0"}`, "http://localhost"},
		"no uri":        {`[{"method":"GET"}]`, "http://localhost"},
		"nothing to do": {`[{"method":"GET","uri":"/","middleware":["web"]}]`, "http://localhost"},
		"a bad address": {routes, "localhost:8000"},
		"a login in it": {routes, "http://a:b@localhost"},
	} {
		if _, err := Laravel([]byte(c[0]), c[1]); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
