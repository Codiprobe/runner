// Package ports finds ports that are open on a host but not listed in the scope (check_ports). It opens and closes a TCP
// connection, through the scope's Guard, so the rate limit and every address rule apply. On an open plain-HTTP port it sends
// one GET for / to see whether the port only redirects to HTTPS; nothing else is sent.
package ports

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

// MaxTimeout caps the wait per port: a firewall that drops packets would otherwise cost the whole scan timeout each time.
const MaxTimeout = 3 * time.Second

// parallel is how many connections may wait for an answer at once; the Guard still spaces their start.
const parallel = 16

type port struct {
	name string
	// severity on a public address; on an internal one it is one level lower.
	severity string
	why      string
}

var known = map[int]port{
	21:    {"FTP", "medium", "FTP sends passwords without encryption."},
	22:    {"SSH", "medium", "Anyone can try passwords on it."},
	23:    {"Telnet", "high", "Telnet sends everything, passwords too, without encryption."},
	25:    {"SMTP", "low", ""},
	53:    {"DNS", "low", "An open resolver can be used in attacks on others."},
	80:    {"HTTP", "info", ""},
	110:   {"POP3", "low", ""},
	111:   {"rpcbind", "high", "It tells anyone which other services run here."},
	135:   {"Windows RPC", "high", "Windows services that should not face the internet."},
	139:   {"NetBIOS", "high", "Windows file sharing, often attacked."},
	143:   {"IMAP", "low", ""},
	443:   {"HTTPS", "low", ""},
	445:   {"SMB", "high", "Windows file sharing, often attacked."},
	465:   {"SMTP over TLS", "low", ""},
	587:   {"SMTP submission", "low", ""},
	993:   {"IMAP over TLS", "low", ""},
	995:   {"POP3 over TLS", "low", ""},
	1433:  {"SQL Server", "high", "A database should not be reachable from here."},
	1521:  {"Oracle", "high", "A database should not be reachable from here."},
	2375:  {"Docker API", "high", "Without TLS, this gives full control of the machine."},
	2376:  {"Docker API", "high", "It gives control of the machine to anyone with a client certificate."},
	3000:  {"web app or dashboard", "medium", "Often a development server or an admin panel."},
	3306:  {"MySQL", "high", "A database should not be reachable from here."},
	3389:  {"Remote Desktop", "high", "Often attacked with guessed and stolen passwords."},
	5432:  {"PostgreSQL", "high", "A database should not be reachable from here."},
	5601:  {"Kibana", "medium", "A dashboard over your logs."},
	5900:  {"VNC", "high", "Remote control of a screen, often with a weak password."},
	5984:  {"CouchDB", "high", "A database should not be reachable from here."},
	6379:  {"Redis", "high", "Redis often answers without a password."},
	6443:  {"Kubernetes API", "medium", "The control of a cluster."},
	8000:  {"web app", "medium", "Often a development server or an admin panel."},
	8080:  {"web app or proxy", "medium", "Often a development server, an admin panel or a proxy."},
	8443:  {"web app over TLS", "medium", "Often an admin panel."},
	9000:  {"web app or admin panel", "medium", "Often an admin panel."},
	9090:  {"admin panel", "medium", "Often Prometheus or Cockpit."},
	9200:  {"Elasticsearch", "high", "Elasticsearch often answers without a password."},
	9300:  {"Elasticsearch nodes", "high", "The traffic between Elasticsearch nodes."},
	10250: {"Kubernetes kubelet", "high", "It can run commands on the node."},
	11211: {"Memcached", "high", "Memcached has no passwords."},
	27017: {"MongoDB", "high", "MongoDB often answers without a password."},
}

// plainHTTP are the ports where an open port that only redirects to HTTPS is expected, so it is no issue. A variable for the tests.
var plainHTTP = map[int]bool{80: true}

var lower = map[string]string{"high": "medium", "medium": "low", "low": "info", "info": "info"}

// Checker tries the common ports of every host in the scope.
type Checker struct {
	Guard   *scope.Guard
	Timeout time.Duration
}

// Check tries the extra endpoints of the scope's check_ports, on one address per host (IPv4 first). Nil without check_ports.
func (c *Checker) Check(ctx context.Context, s *scope.Scope) []result.Ports {
	checks := s.PortChecks()
	if len(checks) == 0 {
		return nil
	}
	listed := s.Listed()
	var hosts []string
	byHost := map[string][]scope.Endpoint{}
	for _, e := range checks {
		if byHost[e.Host] == nil {
			hosts = append(hosts, e.Host)
		}
		byHost[e.Host] = append(byHost[e.Host], e)
	}
	timeout := min(c.Timeout, MaxTimeout)
	if timeout <= 0 {
		timeout = MaxTimeout
	}
	var out []result.Ports
	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		out = append(out, c.host(ctx, byHost[h], listed[h], timeout))
	}
	return out
}

func (c *Checker) host(ctx context.Context, eps []scope.Endpoint, listed []int, timeout time.Duration) result.Ports {
	r := result.Ports{Host: eps[0].Host, MeasuredAt: time.Now().UTC().Truncate(time.Second), Listed: listed, Checked: []int{}, Open: []int{}, Issues: []result.Issue{}}
	if r.Listed == nil {
		r.Listed = []int{}
	}
	for _, e := range eps {
		r.Checked = append(r.Checked, e.Port)
	}
	slices.Sort(r.Checked)
	addrs, err := c.Guard.Addresses(ctx, eps[0])
	if err != nil || len(addrs) == 0 {
		r.Status, r.Error = "error", "the name does not resolve"
		if err != nil {
			r.Error = result.Clean(err.Error(), 500)
		}
		return r
	}
	addr := addrs[0]
	r.Address = addr.String()

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		refused error
		slots   = make(chan struct{}, parallel)
	)
	for _, e := range eps {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			open, err := c.try(ctx, e, addr, timeout)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err != nil:
				refused = err
			case open:
				r.Open = append(r.Open, e.Port)
			}
		}()
	}
	wg.Wait()
	slices.Sort(r.Open)
	switch {
	case refused != nil:
		r.Status, r.Error = "error", refused.Error()
	case ctx.Err() != nil:
		r.Status, r.Error = "error", "interrupted"
	default:
		r.Status = "measured"
	}
	for _, p := range r.Open {
		if plainHTTP[p] && ctx.Err() == nil {
			if i := slices.IndexFunc(eps, func(e scope.Endpoint) bool { return e.Port == p }); i >= 0 && c.redirects(ctx, eps[i], addr, timeout) {
				continue
			}
		}
		r.Issues = append(r.Issues, issue(r.Host, addr, p, eps[0].Internal))
	}
	return r
}

// redirects says whether a plain-HTTP port answers GET / with a redirect to an https:// address. False on any doubt, so the
// port is reported as before.
func (c *Checker) redirects(ctx context.Context, e scope.Endpoint, addr netip.Addr, timeout time.Duration) bool {
	conn, err := c.Guard.Dial(ctx, e, addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	host := e.Host
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() {
		host = "[" + host + "]"
	}
	if _, err := fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: codiprobe\r\nAccept: */*\r\nConnection: close\r\n\r\n", host); err != nil {
		return false
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 64<<10)), nil)
	if err != nil {
		return false
	}
	resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return false
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// try says whether the port accepted a connection. An error only for what says nothing about the port: the scope refused the
// address, or the scan was stopped.
func (c *Checker) try(ctx context.Context, e scope.Endpoint, addr netip.Addr, timeout time.Duration) (bool, error) {
	conn, err := c.Guard.Dial(ctx, e, addr, timeout)
	if err == nil {
		conn.Close()
		return true, nil
	}
	if errors.Is(err, scope.ErrOutOfScope) {
		return false, err
	}
	if ctx.Err() != nil {
		return false, nil // counted as interrupted by the caller
	}
	return false, nil // refused, dropped or timed out: closed from here
}

func issue(host string, addr netip.Addr, p int, internal bool) result.Issue {
	k, ok := known[p]
	if !ok {
		k = port{name: "port " + strconv.Itoa(p), severity: "medium"}
	}
	sev := k.severity
	if internal || !scope.IsPublic(addr) {
		sev = lower[sev]
	}
	msg := fmt.Sprintf("Port %d (%s) is open on %s (%s), but the scope does not list it.", p, k.name, host, addr)
	if k.why != "" {
		msg += " " + k.why
	}
	if plainHTTP[p] {
		msg += " It does not answer with a redirect to HTTPS, so visitors who type the name may get the site without encryption."
	}
	msg += " If nobody needs it from here, close it in the firewall; if it should be open, add it to the scope."
	return result.Issue{Code: "port:" + strconv.Itoa(p), Severity: sev, Message: msg}
}
