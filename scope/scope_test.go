package scope

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const head = "version: 1\nname: t\nauthorized_by: Test\nauthorized_at: 2026-12-16\n"

func TestParse(t *testing.T) {
	s, err := Parse([]byte(head + `
targets:
  - host: Example.test.
    ports: [443, 22, 5432, {port: 2525, protocol: smtp}]
  - host: 10.0.0.1
    server_name: db.internal
    vpn: post_quantum
    ports: [3306]
  - host: "::1"
    ports: [8443]
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []Endpoint{
		{"example.test", 443, TLS, "example.test", "", false}, {"example.test", 22, SSH, "example.test", "", false},
		{"example.test", 5432, Postgres, "example.test", "", false}, {"example.test", 2525, SMTP, "example.test", "", false},
		{"10.0.0.1", 3306, MySQL, "db.internal", "post_quantum", false}, {"::1", 8443, TLS, "", "", false},
	}
	got := s.Endpoints()
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("endpoint %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
	if s.Rate.ConnectionsPerSecond != defaultRate {
		t.Errorf("default rate not applied: %d", s.Rate.ConnectionsPerSecond)
	}
}

func TestParseRejects(t *testing.T) {
	target := func(s string) string { return head + "targets:\n  - {host: " + s + "}\n" }
	for name, in := range map[string]string{
		"range":          target(`10.0.0.0/24, ports: [443]`),
		"dash range":     target(`10.0.0.1-20, ports: [443]`),
		"wildcard":       target(`"*.example.test", ports: [443]`),
		"url":            target(`"https://example.test", ports: [443]`),
		"bad address":    target(`10.0.0.300, ports: [443]`),
		"no ports":       target(`example.test`),
		"port 0":         target(`example.test, ports: [0]`),
		"port range":     target(`example.test, ports: ["1-100"]`),
		"bad protocol":   target(`example.test, ports: [{port: 1, protocol: ftp}]`),
		"port typo":      target(`example.test, ports: [{port: 1, protocl: ssh}]`),
		"bad vpn":        target(`a.test, vpn: yes, ports: [1]`),
		"duplicate":      target(`example.test, ports: [443, 443]`),
		"unknown key":    head + "tragets: []\n",
		"no targets":     head,
		"no authority":   "version: 1\nname: t\ntargets:\n  - {host: a.test, ports: [1]}\n",
		"rate too high":  head + "rate: {connections_per_second: 1000}\ntargets:\n  - {host: a.test, ports: [1]}\n",
		"two documents":  target(`a.test, ports: [1]`) + "---\nversion: 1\n",
		"future version": strings.Replace(target(`a.test, ports: [1]`), "version: 1", "version: 2", 1),
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGuard(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	in := Endpoint{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	s := &Scope{Version: 1, Name: "t", AuthorizedBy: "t", AuthorizedAt: "2026-12-16", Rate: Rate{20},
		Targets: []Target{{Host: in.Host, Ports: []Port{{Number: in.Port}}}}}
	if err := s.validate(); err != nil {
		t.Fatal(err)
	}
	g := NewGuard(s)
	local := netip.MustParseAddr("127.0.0.1")
	for _, out := range []Endpoint{{Host: in.Host, Port: in.Port + 1}, {Host: "localhost", Port: in.Port}} {
		if _, err := g.Dial(context.Background(), out, local, time.Second); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: want ErrOutOfScope, got %v", out, err)
		}
	}
	if _, err := g.Dial(context.Background(), in, netip.MustParseAddr("127.0.0.2"), time.Second); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("another address: want ErrOutOfScope, got %v", err)
	}
	start := time.Now()
	for range 5 {
		c, err := g.Dial(context.Background(), in, local, time.Second)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	if d := time.Since(start); d < 190*time.Millisecond {
		t.Errorf("5 connections at 20/s took %s: the rate limit does not hold", d)
	}
	if g.Opened(in, local) != 5 {
		t.Errorf("opened = %d", g.Opened(in, local))
	}
}

func TestAddressRules(t *testing.T) {
	public, private := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("10.1.2.3")
	for _, c := range []struct {
		name     string
		internal bool
		guard    *Guard
		addr     netip.Addr
		ok       bool
	}{
		{"default public", false, &Guard{}, public, true},
		{"default private", false, &Guard{}, private, true},
		{"internal, private", true, &Guard{}, private, true},
		{"internal, public", true, &Guard{}, public, false},
		{"public only, public", false, &Guard{PublicOnly: true}, public, true},
		{"public only, private", false, &Guard{PublicOnly: true}, private, false},
		{"denied, as IPv6", false, &Guard{Deny: []netip.Prefix{netip.MustParsePrefix("8.8.0.0/16")}}, netip.MustParseAddr("::ffff:8.8.8.8"), false},
		{"denied", false, &Guard{Deny: []netip.Prefix{netip.MustParsePrefix("8.8.0.0/16")}}, public, false},
	} {
		err := c.guard.checkAddress(Endpoint{Host: "a.test", Internal: c.internal}, c.addr)
		if (err == nil) != c.ok || err != nil && !errors.Is(err, ErrOutOfScope) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func TestIsPublic(t *testing.T) {
	for addr, want := range map[string]bool{
		"1.1.1.1": true, "2606:4700::1111": true, "100.128.0.1": true,
		"127.0.0.1": false, "169.254.169.254": false, "172.31.0.1": false, "100.64.0.1": false, "0.0.0.0": false, "255.255.255.255": false,
		"::1": false, "::": false, "fe80::1": false, "fd00:ec2::254": false, "::ffff:10.0.0.1": false, "64:ff9b::a00:1": false, "2002:a00:1::": false,
	} {
		if got := IsPublic(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: %v", addr, got)
		}
	}
}

// The control plane sends a scope as JSON, which is also YAML: one parser for both.
func TestParseJSON(t *testing.T) {
	s, err := Parse([]byte(`{"version":1,"name":"t","authorized_by":"a","authorized_at":"2026-12-16","rate":{"connections_per_second":5},
		"targets":[{"host":"db.internal","internal":true,"ports":[5432,{"port":8443,"protocol":"tls"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if e := s.Endpoints(); len(e) != 2 || !e[0].Internal || e[0].Protocol != Postgres || e[1].Protocol != TLS {
		t.Errorf("%+v", e)
	}
}

func TestCheckPorts(t *testing.T) {
	s, err := Parse([]byte(head + "check_ports: common\ntargets:\n  - {host: www.example.com, ports: [443, 22]}\n  - {host: db.example.com, internal: true, ports: [5432]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Endpoints()) != 3 {
		t.Fatalf("the quantum scan must not see the port checks: %v", s.Endpoints())
	}
	checks := s.PortChecks()
	if len(checks) != 2*len(CommonPorts)-3 {
		t.Fatalf("%d checks", len(checks))
	}
	for _, e := range checks {
		if e.Protocol != Connect || e.Host == "www.example.com" && (e.Port == 443 || e.Port == 22) || e.Host == "db.example.com" && (e.Port == 5432 || !e.Internal) {
			t.Fatalf("%+v", e)
		}
	}
	g := NewGuard(s)
	if _, err := g.Addresses(context.Background(), Endpoint{Host: "www.example.com", Port: 6379}); errors.Is(err, ErrOutOfScope) {
		t.Fatal("a port check is not allowed")
	}
	if _, err := g.Addresses(context.Background(), Endpoint{Host: "www.example.com", Port: 6380}); !errors.Is(err, ErrOutOfScope) {
		t.Fatal("a port outside the common list is allowed")
	}
	if got := s.Listed()["www.example.com"]; len(got) != 2 || got[0] != 22 {
		t.Fatal(got)
	}

	if _, err := Parse([]byte(head + "check_ports: all\ntargets:\n  - {host: www.example.com, ports: [443]}\n")); err == nil {
		t.Fatal("check_ports: all is accepted")
	}
	if _, err := Parse([]byte(head + "targets:\n  - {host: www.example.com, ports: [{port: 443, protocol: connect}]}\n")); err == nil {
		t.Fatal("protocol connect is accepted in a scope file")
	}
	off, _ := Parse([]byte(head + "targets:\n  - {host: www.example.com, ports: [443]}\n"))
	if off.PortChecks() != nil {
		t.Fatal("port checks without check_ports")
	}
}
