// Package scope loads the list of endpoints a scan may touch and enforces it: every network
// connection of the runner goes through Guard.Dial, which refuses anything that is not listed.
package scope

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Protocols the probe speaks. "tls" is TLS from the first byte; the others upgrade first, except ssh.
const (
	TLS      = "tls"
	SSH      = "ssh"
	SMTP     = "smtp"
	IMAP     = "imap"
	Postgres = "postgres"
	MySQL    = "mysql"
	// Connect only opens and closes a TCP connection. Never in a scope file: check_ports adds these endpoints.
	Connect = "connect"
	// HTTP is plain HTTP. Never in a scope file: only `codiprobe access` makes these endpoints, on this machine (Guard.LoopbackOnly).
	HTTP = "http"
)

// CommonPorts are the ports check_ports tries: remote access, databases, caches, container and cluster APIs, admin panels,
// mail and web. Chosen for what is often open by mistake, not to be complete.
var CommonPorts = []int{21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993, 995, 1433, 1521, 2375, 2376, 3000,
	3306, 3389, 5432, 5601, 5900, 5984, 6379, 6443, 8000, 8080, 8443, 9000, 9090, 9200, 9300, 10250, 11211, 27017}

var defaultProtocol = map[int]string{22: SSH, 25: SMTP, 587: SMTP, 143: IMAP, 3306: MySQL, 5432: Postgres}

const (
	defaultRate = 5
	maxRate     = 50
)

// Scope is the parsed scope file.
type Scope struct {
	Version      int      `yaml:"version"`
	Name         string   `yaml:"name"`
	AuthorizedBy string   `yaml:"authorized_by"`
	AuthorizedAt string   `yaml:"authorized_at"`
	Rate         Rate     `yaml:"rate"`
	Targets      []Target `yaml:"targets"`
	// CheckPorts "common": `scan surface` also tries a TCP connect to CommonPorts on every host, to find ports that are open
	// but not listed. It sends nothing over those connections.
	CheckPorts string `yaml:"check_ports"`

	SHA256 string `yaml:"-"` // of the file as read
}

// Rate limits the whole scan, not one host.
type Rate struct {
	ConnectionsPerSecond int `yaml:"connections_per_second"`
}

// Target is one host and the ports on it that may be touched.
type Target struct {
	Host       string `yaml:"host"`
	ServerName string `yaml:"server_name"` // SNI when Host is an address or an internal alias
	VPN        string `yaml:"vpn"`         // "classical" or "post_quantum": reachable only through such a VPN
	Internal   bool   `yaml:"internal"`    // the name has a private address: refuse a public one. Without it, a private one is refused
	Ports      []Port `yaml:"ports"`
}

// Port is a number, or {port, protocol} when the protocol can't be derived from the number.
type Port struct {
	Number   int    `yaml:"port"`
	Protocol string `yaml:"protocol"`
}

// UnmarshalYAML accepts both 443 and {port: 8443, protocol: tls}.
func (p *Port) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		return n.Decode(&p.Number)
	}
	for i := 0; i+1 < len(n.Content); i += 2 { // KnownFields does not reach custom unmarshalers
		if k := n.Content[i].Value; k != "port" && k != "protocol" {
			return fmt.Errorf("line %d: unknown field %q in a port", n.Content[i].Line, k)
		}
	}
	type plain Port
	return n.Decode((*plain)(p))
}

// Endpoint is one host:port to probe.
type Endpoint struct {
	Host       string
	Port       int
	Protocol   string
	ServerName string // empty: no SNI (the host is an address)
	VPN        string
	Internal   bool
}

func (e Endpoint) String() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }

// Load reads and validates a scope file. Unknown keys are an error, so a typo never widens or narrows a scan silently.
func Load(path string) (*Scope, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse validates the YAML of a scope file.
func Parse(data []byte) (*Scope, error) {
	var s Scope
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("scope: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("scope: more than one YAML document in the file")
	}
	sum := sha256.Sum256(data)
	s.SHA256 = hex.EncodeToString(sum[:])
	return &s, s.validate()
}

func (s *Scope) validate() error {
	switch {
	case s.Version != 1:
		return fmt.Errorf("scope: version must be 1, got %d", s.Version)
	case s.Name == "":
		return errors.New("scope: name is required")
	case s.AuthorizedBy == "" || s.AuthorizedAt == "":
		return errors.New("scope: authorized_by and authorized_at are required: scan only what you have authority over")
	case len(s.Targets) == 0:
		return errors.New("scope: no targets")
	}
	if _, err := time.Parse(time.DateOnly, s.AuthorizedAt); err != nil {
		return fmt.Errorf("scope: authorized_at must be YYYY-MM-DD: %w", err)
	}
	if s.Rate.ConnectionsPerSecond == 0 {
		s.Rate.ConnectionsPerSecond = defaultRate
	}
	if r := s.Rate.ConnectionsPerSecond; r < 1 || r > maxRate {
		return fmt.Errorf("scope: connections_per_second must be 1 to %d, got %d", maxRate, r)
	}
	if s.CheckPorts != "" && s.CheckPorts != "common" {
		return fmt.Errorf("scope: check_ports must be common or left out, got %q", s.CheckPorts)
	}
	seen := map[string]bool{}
	for i := range s.Targets {
		t := &s.Targets[i]
		t.Host = strings.ToLower(strings.TrimSuffix(t.Host, "."))
		if err := checkHost(t.Host); err != nil {
			return fmt.Errorf("scope: target %d: %w", i+1, err)
		}
		if t.ServerName != "" {
			if _, err := netip.ParseAddr(t.ServerName); err == nil || checkHost(t.ServerName) != nil {
				return fmt.Errorf("scope: %s: server_name %q is not a hostname", t.Host, t.ServerName)
			}
		}
		if t.VPN != "" && t.VPN != "classical" && t.VPN != "post_quantum" {
			return fmt.Errorf("scope: %s: vpn must be classical or post_quantum, got %q", t.Host, t.VPN)
		}
		if len(t.Ports) == 0 {
			return fmt.Errorf("scope: %s: no ports", t.Host)
		}
		for j := range t.Ports {
			p := &t.Ports[j]
			if p.Number < 1 || p.Number > 65535 {
				return fmt.Errorf("scope: %s: port %d is out of range", t.Host, p.Number)
			}
			if p.Protocol == "" {
				if p.Protocol = defaultProtocol[p.Number]; p.Protocol == "" {
					p.Protocol = TLS
				}
			}
			switch p.Protocol {
			case TLS, SSH, SMTP, IMAP, Postgres, MySQL:
			default:
				return fmt.Errorf("scope: %s:%d: unknown protocol %q", t.Host, p.Number, p.Protocol)
			}
			key := fmt.Sprintf("%s|%d|%s", t.Host, p.Number, t.ServerName)
			if seen[key] {
				return fmt.Errorf("scope: %s:%d is listed twice", t.Host, p.Number)
			}
			seen[key] = true
		}
	}
	return nil
}

// checkHost accepts exactly one address or one hostname: no ranges, wildcards, URLs or ports.
func checkHost(h string) error {
	if _, err := netip.ParseAddr(h); err == nil {
		return nil
	}
	if h == "" || len(h) > 253 {
		return fmt.Errorf("host %q is not a hostname or address", h)
	}
	for _, label := range strings.Split(h, ".") {
		ok := label != "" && len(label) <= 63 && label[0] != '-' && label[len(label)-1] != '-'
		for _, c := range label {
			ok = ok && (c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z')
		}
		if !ok {
			return fmt.Errorf("host %q is not one hostname or address (ranges and wildcards are not supported)", h)
		}
	}
	// "10.0.0.300" and "10.0.0.1-20" pass as labels but are a typo and a range, not names.
	if last := h[strings.LastIndexByte(h, '.')+1:]; !strings.ContainsAny(strings.ToLower(last), "abcdefghijklmnopqrstuvwxyz") {
		return fmt.Errorf("host %q is not a valid address (ranges are not supported)", h)
	}
	return nil
}

// PortChecks lists the extra endpoints of check_ports: per host, every common port the scope does not list for it. A host
// that one target marks internal is internal for these too.
func (s *Scope) PortChecks() []Endpoint {
	if s.CheckPorts == "" {
		return nil
	}
	listed := map[string]map[int]bool{}
	first := map[string]Endpoint{}
	var hosts []string
	for _, e := range s.Endpoints() {
		if listed[e.Host] == nil {
			listed[e.Host] = map[int]bool{}
			hosts = append(hosts, e.Host)
			first[e.Host] = Endpoint{Host: e.Host, Protocol: Connect, VPN: e.VPN}
		}
		listed[e.Host][e.Port] = true
		if f := first[e.Host]; e.Internal && !f.Internal {
			f.Internal = true
			first[e.Host] = f
		}
	}
	var out []Endpoint
	for _, h := range hosts {
		for _, p := range CommonPorts {
			if !listed[h][p] {
				e := first[h]
				e.Port = p
				out = append(out, e)
			}
		}
	}
	return out
}

// Listed returns the ports the scope lists for each host, sorted.
func (s *Scope) Listed() map[string][]int {
	out := map[string][]int{}
	for _, e := range s.Endpoints() {
		if !slices.Contains(out[e.Host], e.Port) {
			out[e.Host] = append(out[e.Host], e.Port)
		}
	}
	for h := range out {
		slices.Sort(out[h])
	}
	return out
}

// Endpoints lists every host:port in the scope, in file order.
func (s *Scope) Endpoints() []Endpoint {
	var out []Endpoint
	for _, t := range s.Targets {
		name := t.ServerName
		if _, err := netip.ParseAddr(t.Host); name == "" && err != nil {
			name = t.Host
		}
		for _, p := range t.Ports {
			out = append(out, Endpoint{Host: t.Host, Port: p.Number, Protocol: p.Protocol, ServerName: name, VPN: t.VPN, Internal: t.Internal})
		}
	}
	return out
}

// ErrOutOfScope is returned for any connection to an endpoint the scope does not list.
var ErrOutOfScope = errors.New("not in the scope")

// Guard is the only way the runner opens connections. It allows listed endpoints only, keeps to the
// rate limit and resolves every name once, so the addresses can't change during a scan.
type Guard struct {
	// PublicOnly refuses every address that is not on the public internet. For a scanner that runs inside a network
	// and takes names from others: their DNS decides where a name points.
	PublicOnly bool
	// LoopbackOnly refuses every address that is not this machine itself, whatever a name says. For tests without a signed scope.
	LoopbackOnly bool
	// Deny lists addresses that are never touched, whatever the scope says.
	Deny []netip.Prefix

	allowed  map[string]bool
	interval time.Duration

	mu       sync.Mutex
	next     time.Time
	resolved map[string][]netip.Addr
	opened   map[string]int
}

// NewGuard builds the guard for a validated scope.
func NewGuard(s *Scope) *Guard {
	g := &Guard{
		allowed:  map[string]bool{},
		interval: time.Second / time.Duration(s.Rate.ConnectionsPerSecond),
		resolved: map[string][]netip.Addr{},
		opened:   map[string]int{},
	}
	for _, e := range append(s.Endpoints(), s.PortChecks()...) {
		g.allowed[e.String()] = true
	}
	return g
}

// Dial opens a TCP connection to one address of an endpoint in the scope. The timeout starts after the wait
// for the rate limit.
func (g *Guard) Dial(ctx context.Context, e Endpoint, addr netip.Addr, timeout time.Duration) (net.Conn, error) {
	if !g.allowed[e.String()] {
		return nil, fmt.Errorf("%s: %w", e, ErrOutOfScope)
	}
	addrs, err := g.Addresses(ctx, e)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(addrs, addr) {
		return nil, fmt.Errorf("%s is not an address of %s: %w", addr, e.Host, ErrOutOfScope)
	}
	if err := g.checkAddress(e, addr); err != nil {
		return nil, err
	}
	if err := g.wait(ctx); err != nil {
		return nil, err
	}
	target := netip.AddrPortFrom(addr, uint16(e.Port)).String()
	g.mu.Lock()
	g.opened[e.String()+"|"+target]++
	g.mu.Unlock()
	d := net.Dialer{Timeout: timeout}
	return d.DialContext(ctx, "tcp", target)
}

// metadata are the addresses where clouds give programs on a machine its settings and passwords, besides the link-local one.
var metadata = []netip.Addr{netip.MustParseAddr("fd00:ec2::254"), netip.MustParseAddr("fd20:ce::254"), netip.MustParseAddr("100.100.100.200"), netip.MustParseAddr("192.0.0.192"), netip.MustParseAddr("168.63.129.16")}

func (g *Guard) checkAddress(e Endpoint, addr netip.Addr) error {
	inner := embedded(addr)
	switch public := IsPublic(addr); {
	case g.LoopbackOnly && !addr.Unmap().IsLoopback():
		return fmt.Errorf("%s (%s) is not this machine: %w", e.Host, addr, ErrOutOfScope)
	case !g.LoopbackOnly && isName(e.Host) && (inner.IsLoopback() || inner.IsLinkLocalUnicast() || inner.IsUnspecified() || inner.IsMulticast() || slices.Contains(metadata, inner)):
		// Whoever runs its DNS would choose a service on this machine or the metadata of its cloud.
		return fmt.Errorf("%s points to %s, which is this machine, its link or the metadata of its cloud: list the address itself to scan it: %w", e.Host, addr, ErrOutOfScope)
	case !g.LoopbackOnly && !e.Internal && isName(e.Host) && !public && !IsPublic(inner):
		// The same for a machine inside the network of whoever runs this: they say so themselves.
		return fmt.Errorf("%s points to the private address %s. If that is right, mark the host as private in the scope (internal: true in a scope file): %w", e.Host, addr, ErrOutOfScope)
	case e.Internal && inner != addr:
		return fmt.Errorf("%s is marked internal but %s leads to another address, through a tunnel or translation: %w", e.Host, addr, ErrOutOfScope)
	case e.Internal && public:
		return fmt.Errorf("%s is marked internal but %s is a public address: %w", e.Host, addr, ErrOutOfScope)
	case g.PublicOnly && !public:
		return fmt.Errorf("%s is not a public address: %w", addr, ErrOutOfScope)
	case slices.ContainsFunc(g.Deny, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }):
		return fmt.Errorf("%s is on the deny list: %w", addr, ErrOutOfScope)
	}
	return nil
}

// special lists the ranges of the IANA special-purpose registries that are not reachable on the public internet, plus
// those that carry another address inside (NAT64, 6to4, Teredo), which could lead to a private one.
var special = func() (out []netip.Prefix) {
	for _, p := range strings.Fields(`0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
		192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3`) {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

var (
	globalV6  = netip.MustParsePrefix("2000::/3")
	specialV6 = []netip.Prefix{netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("3fff::/20")}
)

// carriers are the IPv6 ranges that hold an IPv4 address, and where in it.
var carriers = []struct {
	prefix netip.Prefix
	at     int
}{{netip.MustParsePrefix("64:ff9b::/96"), 12}, {netip.MustParsePrefix("2002::/16"), 2}, {netip.MustParsePrefix("::/96"), 12}}

// embedded is the IPv4 address that a translated or tunnelled address leads to (NAT64, 6to4), or the address itself. Of Teredo, local-use
// NAT64 and the old relay range we can't tell where they lead: the unspecified address.
func embedded(a netip.Addr) netip.Addr {
	a = a.Unmap()
	b := a.As16()
	for _, c := range carriers {
		if a != netip.IPv6Loopback() && a != netip.IPv6Unspecified() && c.prefix.Contains(a) {
			return netip.AddrFrom4([4]byte(b[c.at : c.at+4]))
		}
	}
	for _, p := range []string{"2001::/32", "64:ff9b:1::/48", "192.88.99.0/24"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return netip.IPv4Unspecified()
		}
	}
	return a
}

// isName says whether DNS decides where a host is. Not for localhost: that is this machine everywhere.
func isName(host string) bool {
	_, err := netip.ParseAddr(host)
	return err != nil && host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

// IsPublic says whether an address is on the public internet.
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	in := func(p netip.Prefix) bool { return p.Contains(a) }
	if a.Is4() {
		return !slices.ContainsFunc(special, in)
	}
	return globalV6.Contains(a) && !slices.ContainsFunc(specialV6, in)
}

// MaxAddresses is how many addresses of one name are used: its DNS could list thousands.
const MaxAddresses = 16

// Addresses returns the addresses of an endpoint's host, IPv4 first, at most MaxAddresses. A name is looked up once per scan. Next to
// public addresses, the private ones of a name that isn't internal are left out: they are not that public host.
func (g *Guard) Addresses(ctx context.Context, e Endpoint) ([]netip.Addr, error) {
	all, err := g.all(ctx, e)
	return all[:min(len(all), MaxAddresses)], err
}

// LeftOut says how many addresses of a host Addresses leaves out because there are too many.
func (g *Guard) LeftOut(e Endpoint) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return max(0, len(usable(e, g.resolved[e.Host]))-MaxAddresses)
}

func usable(e Endpoint, addrs []netip.Addr) []netip.Addr {
	if e.Internal || !slices.ContainsFunc(addrs, IsPublic) {
		return addrs
	}
	return slices.DeleteFunc(slices.Clone(addrs), func(a netip.Addr) bool { return !IsPublic(a) && !IsPublic(embedded(a)) })
}

func (g *Guard) all(ctx context.Context, e Endpoint) ([]netip.Addr, error) {
	if !g.allowed[e.String()] {
		return nil, fmt.Errorf("%s: %w", e, ErrOutOfScope)
	}
	if a, err := netip.ParseAddr(e.Host); err == nil {
		return []netip.Addr{a.Unmap()}, nil // ::ffff:10.0.0.1 is 10.0.0.1, also for the deny list
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if a, ok := g.resolved[e.Host]; ok {
		return usable(e, a), nil
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", e.Host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s: no address", e.Host)
	}
	for i := range addrs {
		addrs[i] = addrs[i].Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare) // IPv4 sorts before IPv6
	addrs = slices.Compact(addrs)
	g.resolved[e.Host] = addrs
	return usable(e, addrs), nil
}

// Opened says how many connections went to one address of an endpoint.
func (g *Guard) Opened(e Endpoint, addr netip.Addr) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.opened[e.String()+"|"+netip.AddrPortFrom(addr, uint16(e.Port)).String()]
}

func (g *Guard) wait(ctx context.Context) error {
	g.mu.Lock()
	now := time.Now()
	if g.next.Before(now) {
		g.next = now
	}
	d := g.next.Sub(now)
	g.next = g.next.Add(g.interval)
	g.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
