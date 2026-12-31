// Package probe measures the key exchange, versions, ciphers and certificates of TLS and SSH endpoints.
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

// Prober measures endpoints through a scope guard.
type Prober struct {
	Guard   *scope.Guard
	Timeout time.Duration  // per connection; 10 seconds when zero
	Roots   *x509.CertPool // nil: the system's
}

// maxTimeouts ends a measurement: a host that stops answering should not be asked 40 more times.
const maxTimeouts = 3

// maxSpent is the time all connections to one endpoint may take together, without the waits for the rate limit: some 100 quick ones
// need seconds, and a server that answers just in time every time would hold up the scan of every other host. Three of these fit in the time
// that the control plane has for one batch.
const maxSpent = 4 * time.Minute

// share is what one address may spend: its part of what is left, so a slow one takes nothing from the others.
func share(left time.Duration, addresses int) time.Duration { return left / time.Duration(addresses) }

// Probe measures one endpoint on every address of its host: servers behind one name can differ. It always
// returns at least one result; what went wrong is in Status and Error.
func (p *Prober) Probe(ctx context.Context, ep scope.Endpoint) []result.Endpoint {
	addrs, err := p.Guard.Addresses(ctx, ep)
	if err != nil {
		e := newResult(ep)
		e.Status, e.Error = result.Unreachable, err.Error()
		result.Judge(&e, time.Now())
		return []result.Endpoint{e}
	}
	var out []result.Endpoint
	left := maxSpent
	for i, a := range addrs {
		if ctx.Err() != nil {
			break
		}
		r, spent := p.probe(ctx, ep, a, share(left, len(addrs)-i))
		out = append(out, r)
		left = max(0, left-spent)
	}
	if n := p.Guard.LeftOut(ep); n > 0 && len(out) > 0 {
		// Not a note but a result of its own: the verdict on the name must not rest on the addresses that were measured only.
		e := newResult(ep)
		e.Status, e.Error = result.Failed, fmt.Sprintf("the name has %d more addresses, which were not measured", n)
		result.Judge(&e, time.Now())
		out = append(out, e)
	}
	return out
}

func newResult(ep scope.Endpoint) result.Endpoint {
	e := result.Endpoint{
		Host: ep.Host, Port: ep.Port, Protocol: ep.Protocol, VPN: ep.VPN, MeasuredAt: time.Now().UTC().Truncate(time.Second),
		Status: result.Measured,
	}
	if ep.Protocol != scope.SSH {
		e.ServerName = ep.ServerName
	}
	return e
}

func (p *Prober) probe(ctx context.Context, ep scope.Endpoint, addr netip.Addr, budget time.Duration) (result.Endpoint, time.Duration) {
	e := newResult(ep)
	e.Address = addr.String()
	s := &session{p: p, ctx: ctx, ep: ep, addr: addr, e: &e, budget: budget}
	var err error
	if ep.Protocol == scope.SSH {
		err = s.with(func(c net.Conn) error { return readSSH(c, &e) })
	} else {
		err = s.tls()
	}
	var notTLS errNotTLS
	var dial dialError
	switch {
	case err == nil:
		e.Encrypted = new(true)
	case errors.Is(err, errNoTLS):
		e.Encrypted = new(false)
	case errors.As(err, &notTLS) && strings.HasPrefix(string(notTLS.start), "HTTP"):
		e.Encrypted = new(false)
		e.Error = "answers with plain HTTP"
	case errors.As(err, &dial):
		e.Status, e.Error = result.Unreachable, err.Error()
	default:
		e.Status, e.Error = result.Failed, err.Error()
	}
	e.Error = result.Clean(e.Error, 500) // it can quote the server
	e.Connections = p.Guard.Opened(ep, addr)
	result.Judge(&e, time.Now())
	return e, s.spent
}

// session is the measurement of one endpoint on one address.
type session struct {
	p        *Prober
	ctx      context.Context
	ep       scope.Endpoint
	addr     netip.Addr
	e        *result.Endpoint
	timeouts int
	budget   time.Duration
	spent    time.Duration
}

type dialError struct{ error }

func (d dialError) Unwrap() error { return d.error }

// with opens one connection, upgrades it to the point where TLS (or SSH) starts and hands it to f.
func (s *session) with(f func(net.Conn) error) error {
	if s.timeouts >= maxTimeouts {
		return errors.New("stopped: the server keeps timing out")
	}
	if s.spent >= s.budget {
		return errors.New("stopped: the server answers too slowly")
	}
	timeout := s.p.Timeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	// The wait for the rate limit is not part of the timeout.
	c, err := s.p.Guard.Dial(s.ctx, s.ep, s.addr, timeout)
	if err != nil {
		return dialError{err}
	}
	defer c.Close()
	start := time.Now()
	defer func() { s.spent += time.Since(start) }()
	c.SetDeadline(start.Add(timeout))
	if err = upgrade(c, s.ep.Protocol); err == nil {
		err = f(c)
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		s.timeouts++
	}
	return err
}

func (s *session) ask(h hello) (a *answer, err error) {
	h.sni = s.ep.ServerName
	err = s.with(func(c net.Conn) error { a, err = h.ask(c); return err })
	if a != nil && a.stalled {
		s.timeouts++
	}
	return a, err
}

// tls runs all questions. An error means the measurement is incomplete.
func (s *session) tls() error {
	versions := map[uint16]bool{}

	// The same offer in two orders: the same choice twice is the server's own preference.
	forward, errF := s.ask(hello{version: tls13, suites: tls13Suites, groups: allGroups})
	if fatal(errF) {
		return errF
	}
	if errF == nil && forward.version == tls13 {
		versions[tls13] = true
		backward, err := s.ask(hello{version: tls13, suites: tls13Suites, groups: reversed(allGroups)})
		if fatal(err) {
			return err
		}
		if err == nil && backward.group == forward.group {
			s.e.PreferredGroup, s.e.GroupSelection = groupName(forward.group), "server"
		} else if err == nil {
			s.e.GroupSelection = "client"
		}
	}

	var chain [][]byte
	var legacy *answer // the newest version up to TLS 1.2
	for _, v := range []uint16{tls12, tls11, tls10, ssl30} {
		a, err := s.ask(hello{version: v, suites: suiteChunks[0], groups: classicalOffer})
		if fatal(err) {
			return err
		}
		if err == nil && a.version == v {
			versions[v] = true
			s.noteDH(a)
			if legacy == nil {
				legacy, chain = a, a.certs
			}
		}
	}
	if len(versions) == 0 {
		if errF != nil {
			return fmt.Errorf("no TLS version accepted: %w", errF)
		}
		return errors.New("no TLS version accepted")
	}
	for _, v := range []uint16{tls13, tls12, tls11, tls10, ssl30} {
		if versions[v] {
			s.e.TLSVersions = append(s.e.TLSVersions, versionName(v))
		}
	}

	// What a current client gets. Naming the groups makes Go send key shares for X25519MLKEM768 and X25519, like
	// browsers do; Go's own default sends P-384 as the second share, which some servers then prefer.
	state, err := s.handshake(&tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: currentClient})
	if fatal(err) {
		return err
	}
	if err == nil {
		s.e.NegotiatedGroup = ""
		if state.CurveID != 0 {
			s.e.NegotiatedGroup = groupName(uint16(state.CurveID))
		}
		chain = nil
		for _, c := range state.PeerCertificates {
			chain = append(chain, c.Raw)
		}
	} else if legacy != nil && !versions[tls13] && legacy.group != 0 {
		s.e.NegotiatedGroup = groupName(legacy.group) // a server too old for Go
	}
	s.certificates(chain)

	if err := s.groups(versions[tls13], versions[tls12]); err != nil {
		return err
	}
	if s.e.GroupSelection == "client" {
		s.e.PreferredGroup = s.e.NegotiatedGroup
	}
	if versions[tls13] {
		if err := s.ciphers(tls13, [][]uint16{tls13Suites}); err != nil {
			return err
		}
	}
	if legacy != nil {
		return s.ciphers(legacy.version, suiteChunks)
	}
	return nil
}

// groups offers every group alone.
func (s *session) groups(has13, has12 bool) error {
	for _, g := range append(slices.Clone(hybridGroups), classicalGroups...) {
		r := result.Group{Name: groupName(g), PostQuantum: slices.Contains(hybridGroups, g)}
		if has13 {
			out, err := s.group13(g)
			if fatal(err) {
				return err
			}
			r.TLS13 = out
		}
		if has12 && !r.PostQuantum { // the hybrid groups are defined for TLS 1.3 only
			out, err := s.group12(g)
			if fatal(err) {
				return err
			}
			r.TLS12 = out
		}
		s.e.TLSGroups = append(s.e.TLSGroups, r)
		if r.TLS13 == result.Accepted || r.TLS12 == result.Accepted {
			s.e.TLSGroupsAccepted = append(s.e.TLSGroupsAccepted, r.Name)
		}
	}
	return nil
}

// group13 completes a real TLS 1.3 handshake with one group, so "accepted" is proven and not just announced.
func (s *session) group13(g uint16) (string, error) {
	for try := 0; ; try++ {
		state, err := s.handshake(&tls.Config{
			MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.CurveID(g)},
		})
		var alert *net.OpError
		switch {
		case err == nil && uint16(state.CurveID) == g:
			return result.Accepted, nil
		case errors.As(err, &alert) && alert.Op == "remote error":
			return result.Rejected, nil
		case fatal(err):
			return "", err
		case isRefused(classify(err)) && try == 0:
			continue // closed without an alert: ask again before believing it
		case isRefused(classify(err)):
			return result.Rejected, nil
		case errors.Is(err, os.ErrDeadlineExceeded):
			return result.Undecided, nil
		}
		// Go stopped the handshake itself, for example over the certificate. The server's choice still counts.
		a, err := s.ask(hello{version: tls13, suites: tls13Suites, groups: []uint16{g}})
		switch {
		case err == nil && a.version == tls13 && a.group == g:
			return result.Accepted, nil
		case isRefused(err):
			return result.Rejected, nil
		}
		return result.Undecided, err
	}
}

// group12 asks for a TLS 1.2 ECDHE key exchange on one curve.
func (s *session) group12(g uint16) (string, error) {
	h := hello{version: tls12, suites: ecdheSuites, groups: []uint16{g}}
	a, err := s.ask(h)
	if isRefused(err) && s.ecdsaCurve() != 0 && s.ecdsaCurve() != g {
		// In TLS 1.2 the list of curves also limits the certificate, so a server with only an ECDSA
		// certificate refuses for that reason. Offer its curve too, after the one we ask about.
		h.groups = append(h.groups, s.ecdsaCurve())
		if a, err = s.ask(h); err == nil && a.group != g {
			return result.Undecided, nil // it may support g and still prefer its own order
		}
	}
	switch {
	case err == nil && a.version == tls12 && a.group == g:
		return result.Accepted, nil
	case err == nil || isRefused(err):
		return result.Rejected, nil
	}
	return result.Undecided, err
}

func (s *session) ecdsaCurve() uint16 {
	return map[string]uint16{"ECDSA P-256": p256, "ECDSA P-384": p384, "ECDSA P-521": p521}[s.e.CertKey]
}

// ciphers lists the accepted suites of one version: offer a list, remove the one chosen, repeat.
func (s *session) ciphers(version uint16, chunks [][]uint16) error {
	for _, chunk := range chunks {
		left := slices.Clone(chunk)
		for len(left) > 0 {
			groups := classicalOffer
			if version == tls13 {
				groups = allGroups
			}
			a, err := s.ask(hello{version: version, suites: left, groups: groups})
			if fatal(err) {
				return err
			}
			if err != nil && !isRefused(err) {
				return fmt.Errorf("the cipher list is incomplete: %w", err)
			}
			if err != nil || a.version != version {
				break
			}
			i := slices.Index(left, a.suite)
			if i < 0 {
				break // a suite we did not offer: a broken server, don't loop on it
			}
			left = slices.Delete(left, i, i+1)
			s.e.Ciphers = append(s.e.Ciphers, suiteName(a.suite))
			s.noteDH(a)
		}
	}
	return nil
}

// noteDH leaves out the anonymous suites: those have their own issue.
func (s *session) noteDH(a *answer) {
	if a.dhBits > 0 && kexOf(a.suite) == "DHE" && (s.e.DHBits == 0 || a.dhBits < s.e.DHBits) {
		s.e.DHBits = a.dhBits
	}
}

func (s *session) handshake(cfg *tls.Config) (tls.ConnectionState, error) {
	// Nothing is sent over the connection and the chain is checked separately, so that an internal or
	// expired certificate is measured instead of ending the measurement.
	cfg.InsecureSkipVerify = true
	cfg.ServerName = s.ep.ServerName
	var state tls.ConnectionState
	err := s.with(func(c net.Conn) error {
		t := tls.Client(c, cfg)
		if err := t.HandshakeContext(s.ctx); err != nil {
			return err
		}
		state = t.ConnectionState()
		return nil
	})
	return state, err
}

const maxName = 500 // characters of the subject or issuer of a certificate

// jsonTime keeps a date within what JSON can hold: 9999-12-31 with a time zone west of Greenwich is in the year 10000 in UTC, and
// one such certificate would make the whole result impossible to write.
func jsonTime(t time.Time) time.Time {
	first, last := time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)
	switch t = t.UTC(); {
	case t.Before(first):
		return first
	case t.After(last):
		return last
	}
	return t
}

func (s *session) certificates(raw [][]byte) {
	var chain []*x509.Certificate
	if len(raw) > maxChain {
		raw = raw[:maxChain]
	}
	for _, der := range raw {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			s.e.CertChain = append(s.e.CertChain, result.Certificate{Subject: result.Clean("unreadable certificate: "+err.Error(), maxName)})
			continue
		}
		chain = append(chain, c)
		sum := sha256.Sum256(der)
		s.e.CertChain = append(s.e.CertChain, result.Certificate{
			Subject: result.Clean(c.Subject.String(), maxName), Issuer: result.Clean(c.Issuer.String(), maxName), Key: keyName(c), Signature: c.SignatureAlgorithm.String(),
			NotBefore: jsonTime(c.NotBefore), NotAfter: jsonTime(c.NotAfter), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	if len(chain) == 0 || s.e.CertChain[0].Key == "" {
		return
	}
	leaf := s.e.CertChain[0]
	s.e.CertKey, s.e.CertSig, s.e.CertExpiresAt = leaf.Key, leaf.Signature, &leaf.NotAfter
	if s.ep.ServerName != "" {
		s.e.CertNameMatch = new(chain[0].VerifyHostname(s.ep.ServerName) == nil)
	}
	pool := x509.NewCertPool()
	for _, c := range chain[1:] {
		pool.AddCert(c)
	}
	// Trust is about the issuer; expiry is its own issue, so check at a moment the leaf was valid.
	at := time.Now()
	if at.After(chain[0].NotAfter) {
		at = chain[0].NotAfter
	}
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: s.p.Roots, Intermediates: pool, CurrentTime: at})
	s.e.CertTrusted = new(err == nil)
}

func keyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

// fatal errors end the measurement; a refusal or a single timeout is an answer to one question.
func fatal(err error) bool {
	var notTLS errNotTLS
	var dial dialError
	return errors.Is(err, errNoTLS) || errors.As(err, &notTLS) || errors.As(err, &dial) || errors.Is(err, context.Canceled)
}

// classify turns a connection the server closed into a refusal.
func classify(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) {
		return refused{"connection closed"}
	}
	return err
}

func reversed(v []uint16) []uint16 {
	v = slices.Clone(v)
	slices.Reverse(v)
	return v
}

var (
	tls13Suites    = []uint16{0x1301, 0x1302, 0x1303, 0x1304, 0x1305}
	currentClient  = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384}
	classicalOffer = []uint16{x25519, p256, p384, p521, x448, 256, 257}
	ecdheSuites    []uint16
	// suiteChunks holds the suites up to TLS 1.2, the common ones first. Some servers fail on a ClientHello
	// with more than 128 suites.
	suiteChunks [][]uint16
)

func init() {
	var common, rare []uint16
	for id, name := range suiteNames {
		kex := kexOf(id)
		switch {
		case kex == "" || strings.Contains(name, "PSK") || strings.Contains(name, "KRB5") || strings.Contains(name, "SRP") || strings.Contains(name, "GOST") || kex == "ECCPWD":
			continue // TLS 1.3, or it needs credentials we don't have
		case kex == "ECDHE" || kex == "DHE" || kex == "RSA":
			if strings.Contains(name, "_AES_") || strings.Contains(name, "CHACHA20") || strings.Contains(name, "_3DES_") || strings.Contains(name, "_RC4_") {
				common = append(common, id)
				if kex == "ECDHE" {
					ecdheSuites = append(ecdheSuites, id)
				}
				continue
			}
		}
		rare = append(rare, id)
	}
	slices.Sort(common)
	slices.Sort(rare)
	slices.Sort(ecdheSuites)
	suiteChunks = append(suiteChunks, common)
	suiteChunks = slices.AppendSeq(suiteChunks, slices.Chunk(rare, 120))
}
