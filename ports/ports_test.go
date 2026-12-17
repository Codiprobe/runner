package ports

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/scope"
)

// listen opens n local ports and returns them; closed returns n ports that were open a moment ago and are closed now.
func listen(t *testing.T, n int) []int {
	t.Helper()
	var out []int
	for range n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		out = append(out, l.Addr().(*net.TCPAddr).Port)
	}
	return out
}

func closed(t *testing.T, n int) []int {
	t.Helper()
	var out []int
	for range n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, l.Addr().(*net.TCPAddr).Port)
		l.Close()
	}
	return out
}

func TestOpenPortsThatTheScopeDoesNotList(t *testing.T) {
	open, shut := listen(t, 3), closed(t, 2)
	defer func(old []int) { scope.CommonPorts = old }(scope.CommonPorts)
	scope.CommonPorts = append(append([]int{}, open...), shut...)

	// The scope lists the first open port: it is expected, so it is not checked.
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 1000}, CheckPorts: "common",
		Targets: []scope.Target{{Host: "127.0.0.1", Internal: true, Ports: []scope.Port{{Number: open[0], Protocol: scope.TLS}}}}}
	got := (&Checker{Guard: scope.NewGuard(s), Timeout: time.Second}).Check(context.Background(), s)
	if len(got) != 1 {
		t.Fatalf("%d hosts", len(got))
	}
	r := got[0]
	want := slices.Sorted(slices.Values(open[1:]))
	if r.Status != "measured" || !slices.Equal(r.Open, want) || len(r.Checked) != 4 || !slices.Equal(r.Listed, []int{open[0]}) || r.Address != "127.0.0.1" {
		t.Fatalf("%+v, want open %v", r, want)
	}
	if len(r.Issues) != 2 || !strings.HasPrefix(r.Issues[0].Code, "port:") {
		t.Fatalf("issues %+v", r.Issues)
	}
}

func TestSeverity(t *testing.T) {
	public, private := net.ParseIP("93.184.215.14"), net.ParseIP("10.0.0.5")
	for _, c := range []struct {
		port     int
		ip       net.IP
		internal bool
		want     string
	}{
		{6379, public, false, "high"}, {6379, private, false, "medium"}, {6379, public, true, "medium"},
		{8080, public, false, "medium"}, {80, public, false, "info"}, {80, private, false, "info"}, {12345, public, false, "medium"},
	} {
		addr, _ := netipFrom(c.ip)
		if i := issue("h.example", addr, c.port, c.internal); i.Severity != c.want {
			t.Errorf("%d %s internal=%v: %s, want %s", c.port, c.ip, c.internal, i.Severity, c.want)
		}
	}
	if i := issue("h.example", mustAddr("93.184.215.14"), 6379, false); !strings.Contains(i.Message, "Port 6379 (Redis) is open on h.example (93.184.215.14)") {
		t.Error(i.Message)
	}
}

func TestNothingWithoutCheckPorts(t *testing.T) {
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 1000}, Targets: []scope.Target{{Host: "127.0.0.1", Ports: []scope.Port{{Number: 443, Protocol: scope.TLS}}}}}
	if got := (&Checker{Guard: scope.NewGuard(s)}).Check(context.Background(), s); got != nil {
		t.Fatal(got)
	}
}

// A public-only runner refuses a private address: the host is reported as an error, not as "all closed".
func TestRefusedAddressIsAnError(t *testing.T) {
	defer func(old []int) { scope.CommonPorts = old }(scope.CommonPorts)
	scope.CommonPorts = closed(t, 2)
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 1000}, CheckPorts: "common", Targets: []scope.Target{{Host: "127.0.0.1", Ports: []scope.Port{{Number: 1, Protocol: scope.TLS}}}}}
	g := scope.NewGuard(s)
	g.PublicOnly = true
	r := (&Checker{Guard: g, Timeout: time.Second}).Check(context.Background(), s)[0]
	if r.Status != "error" || !strings.Contains(r.Error, "not a public address") || len(r.Issues) != 0 {
		t.Fatalf("%+v", r)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

func netipFrom(ip net.IP) (netip.Addr, bool) {
	a, ok := netip.AddrFromSlice(ip)
	return a.Unmap(), ok
}
