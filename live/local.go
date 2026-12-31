package live

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/codiprobe/runner/scope"
)

const maxLocal = 20 // endpoints in one local run

// Local makes the scope, the rules and the guard of a run without a signed scope: the endpoints that the requests in the input
// name, and only when each of them is this machine itself. Nothing is confirmed by anyone here, so there is no way to add another
// host: the guard refuses every address that is not loopback, also when a name points somewhere else later.
func Local(ctx context.Context, input []byte, accounts int) (*scope.Scope, Spec, *scope.Guard, error) {
	requests := asked(input)
	if len(requests) == 0 {
		return nil, Spec{}, nil, errors.New(`the input has no requests: {"requests": [{"url": "http://localhost:3000/orders/1", "owner": "alice"}]}`)
	}
	s := &scope.Scope{Version: 1, Name: "This machine", Rate: scope.Rate{ConnectionsPerSecond: 50}}
	seen := map[string]string{}
	for i, r := range requests {
		u, err := url.Parse(r.URL)
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || endpoint(u.Host) == "" || u.User != nil {
			return nil, Spec{}, nil, fmt.Errorf("request %d: the address must start with http:// or https:// and have no login in it", i+1)
		}
		if !LocalName(u.Hostname()) {
			return nil, Spec{}, nil, fmt.Errorf("request %d: %s is not a name of this machine: codiprobe access takes localhost, names under .localhost and .test, and loopback addresses. Another host needs a scope: codiprobe live", i+1, u.Hostname())
		}
		key := hostPort(u)
		if was, ok := seen[key]; ok {
			if was != u.Scheme {
				return nil, Spec{}, nil, fmt.Errorf("request %d: %s is used with both http:// and https://", i+1, key)
			}
			continue
		}
		if seen[key] = u.Scheme; len(seen) > maxLocal {
			return nil, Spec{}, nil, fmt.Errorf("more than %d different hosts and ports", maxLocal)
		}
		port, protocol := u.Port(), scope.TLS
		if u.Scheme == "http" {
			protocol = scope.HTTP
		}
		if port == "" {
			port = map[string]string{scope.TLS: "443", scope.HTTP: "80"}[protocol]
		}
		n, _ := strconv.Atoi(port)
		s.Targets = append(s.Targets, scope.Target{Host: strings.ToLower(u.Hostname()), Internal: true, Ports: []scope.Port{{Number: n, Protocol: protocol}}})
	}
	g := scope.NewGuard(s)
	g.LoopbackOnly = true
	for _, e := range s.Endpoints() {
		addrs, err := g.Addresses(ctx, e)
		if err != nil {
			return nil, Spec{}, nil, err
		}
		for _, a := range addrs {
			if !a.IsLoopback() {
				return nil, Spec{}, nil, fmt.Errorf("%s is %s, not this machine: codiprobe access only tests an application on this machine. Another host needs a scope: codiprobe live", e.Host, a)
			}
		}
	}
	now := time.Now()
	return s, Spec{Environment: "staging", From: now.Add(-time.Minute), Until: now.Add(time.Hour), Classes: []string{"access_control"},
		Budget: len(requests) * (accounts + 1), PerSecond: 50}, g, nil
}

// LocalName says whether a name can only mean this machine: localhost, a name under .localhost, a loopback address, or a name
// under .test, which never exists on the internet (RFC 6761). The guard still checks where a name points.
func LocalName(host string) bool {
	host = strings.ToLower(host)
	if a, err := netip.ParseAddr(host); err == nil {
		return a.Unmap().IsLoopback()
	}
	return host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".test")
}
