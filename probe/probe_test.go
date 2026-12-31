package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

// serve runs f for every connection and returns a prober whose scope holds only this listener.
func serve(t *testing.T, protocol string, f func(net.Conn)) (*Prober, scope.Endpoint) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); f(c) }()
		}
	}()
	s := &scope.Scope{Rate: scope.Rate{ConnectionsPerSecond: 1000}, Targets: []scope.Target{{
		Host: "127.0.0.1", ServerName: "host.test",
		Ports: []scope.Port{{Number: ln.Addr().(*net.TCPAddr).Port, Protocol: protocol}},
	}}}
	return &Prober{Guard: scope.NewGuard(s), Timeout: time.Second}, s.Endpoints()[0]
}

func tlsServer(t *testing.T, cfg *tls.Config) func(net.Conn) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "host.test"}, DNSNames: []string{"host.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	return func(c net.Conn) { tls.Server(c, cfg).Handshake() }
}

func TestTLS(t *testing.T) {
	for _, c := range []struct {
		name     string
		cfg      *tls.Config
		verdict  string
		accepted []string
	}{
		{"hybrid", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}, result.Protected, []string{"X25519MLKEM768", "X25519"}},
		{"classical", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}, result.NotProtected, []string{"X25519", "P-256"}},
		{"tls12", &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.CurveP256}}, result.NotProtected, []string{"P-256"}},
		{"only secp384 hybrid", &tls.Config{CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}, result.Protected, []string{"SecP384r1MLKEM1024"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, ep := serve(t, scope.TLS, tlsServer(t, c.cfg))
			e := p.Probe(context.Background(), ep)[0]
			if e.Status != result.Measured || e.Verdict != c.verdict || !slices.Equal(e.TLSGroupsAccepted, c.accepted) {
				t.Fatalf("got %+v", e)
			}
			if e.CertKey != "ECDSA P-256" || !*e.CertNameMatch || *e.CertTrusted {
				t.Errorf("certificate: %s, name %v, trusted %v", e.CertKey, *e.CertNameMatch, *e.CertTrusted)
			}
		})
	}
}

// Broken and hostile servers must give "unknown" or "not encrypted", quickly, and never a wrong verdict.
func TestOddServers(t *testing.T) {
	write := func(s string) func(net.Conn) {
		return func(c net.Conn) { io.CopyN(io.Discard, c, 1); io.WriteString(c, s) }
	}
	for _, c := range []struct {
		name, protocol string
		f              func(net.Conn)
		status         string
		verdict        string
	}{
		{"http", scope.TLS, write("HTTP/1.1 400 Bad Request\r\n\r\n"), result.Measured, result.NotProtected},
		{"garbage", scope.TLS, write("\x00\x01\x02\x03\x04\x05\x06"), result.Failed, result.Unknown},
		{"closes", scope.TLS, func(net.Conn) {}, result.Failed, result.Unknown},
		{"silent", scope.TLS, func(c net.Conn) { io.Copy(io.Discard, c) }, result.Failed, result.Unknown},
		{"huge record", scope.TLS, write("\x16\x03\x03\xff\xff" + strings.Repeat("\xff", 70000)), result.Failed, result.Unknown},
		{"short hello", scope.TLS, write("\x16\x03\x03\x00\x06\x02\x00\x00\x02\x03\x03"), result.Failed, result.Unknown},
		{"smtp without starttls", scope.SMTP, func(c net.Conn) {
			io.WriteString(c, "220 hi\r\n")
			readLine(c)
			io.WriteString(c, "250-hi\r\n250 SIZE\r\n")
		}, result.Measured, result.NotProtected},
		{"smtp busy", scope.SMTP, write("421 try later\r\n"), result.Failed, result.Unknown},
		{"imap without starttls", scope.IMAP, func(c net.Conn) { io.WriteString(c, "* OK hi\r\n"); readLine(c); io.WriteString(c, "a1 BAD no\r\n") }, result.Measured, result.NotProtected},
		{"mysql blocked", scope.MySQL, func(c net.Conn) { io.WriteString(c, "\x05\x00\x00\x00\xff\x69\x04no") }, result.Failed, result.Unknown},
		{"ssh cut off", scope.SSH, func(c net.Conn) { io.WriteString(c, "SSH-2.0-x\r\n\x00\x00") }, result.Failed, result.Unknown},
		{"ssh bad length", scope.SSH, func(c net.Conn) { io.WriteString(c, "SSH-2.0-x\r\n\xff\xff\xff\xff\x04") }, result.Failed, result.Unknown},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, ep := serve(t, c.protocol, c.f)
			p.Timeout = 100 * time.Millisecond
			e := p.Probe(context.Background(), ep)[0]
			if e.Status != c.status || e.Verdict != c.verdict {
				t.Errorf("status %s, verdict %s (%s)", e.Status, e.Verdict, e.Error)
			}
			if e.Connections > 10 {
				t.Errorf("%d connections to a broken server", e.Connections)
			}
		})
	}
}

func TestUnreachable(t *testing.T) {
	p, ep := serve(t, scope.TLS, nil)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	ep.Port = ln.Addr().(*net.TCPAddr).Port // not in the scope: refused before any connection
	ln.Close()
	if e := p.Probe(context.Background(), ep)[0]; e.Status != result.Unreachable || e.Connections != 0 {
		t.Errorf("got %+v", e)
	}
}

func TestParseKexInit(t *testing.T) {
	m := append([]byte{20}, make([]byte, 16)...)
	for _, l := range []string{"mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "a", "b", "", "c"} {
		m = append(m, 0, 0, 0, byte(len(l)))
		m = append(m, l...)
	}
	lists, err := parseKexInit(m)
	if err != nil || len(lists[0]) != 2 || lists[4] != nil || lists[5][0] != "c" {
		t.Fatalf("%v %v", lists, err)
	}
	for i := range m {
		if _, err := parseKexInit(m[:i]); err == nil {
			t.Fatalf("accepted a message cut at %d", i)
		}
	}
}

// Anonymous suites once fell out of the generated table, so a server that accepted them was not flagged.
func TestParseKexInitRefuses(t *testing.T) {
	msg := func(size uint32, list string) []byte {
		m := append(make([]byte, 17), binary.BigEndian.AppendUint32(nil, size)...)
		m[0] = 20
		return append(append(m, list...), make([]byte, 40)...)
	}
	for name, m := range map[string][]byte{
		"a length that is negative in 32 bits": msg(0xfffffff0, "a"),
		"too many names":                       msg(2*maxNames+1, strings.Repeat("a,", maxNames)+"a"),
		"an empty name":                        msg(2, "a,"),
		"a long name":                          msg(65, strings.Repeat("a", 65)),
		"control characters":                   msg(2, "a\x1b"),
		"what JSON writes in six bytes":        msg(2, "a<"),
	} {
		if _, err := parseKexInit(m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCertificateLimits(t *testing.T) {
	var m builder
	m.vec(3, func(b *builder) {
		for range 100 {
			b.vec(3, func(b *builder) { b.raw([]byte("x")) })
		}
	})
	if n := len(parseCertificates(m)); n != maxChain {
		t.Errorf("%d certificates kept", n)
	}
	late := time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -3600))
	if _, err := json.Marshal(jsonTime(late)); err != nil {
		t.Error(err)
	}
}

// A server that chooses and then goes silent costs the full timeout each time, so it counts as one.
func TestAStallAfterTheChoiceCountsAsATimeout(t *testing.T) {
	p, ep := serve(t, scope.TLS, func(c net.Conn) {
		io.ReadAtLeast(c, make([]byte, 4096), 50)
		var b builder
		b.u8(22)
		b.u16(tls12)
		b.vec(2, func(b *builder) {
			b.u8(2)
			b.vec(3, func(b *builder) {
				b.u16(tls12)
				b.raw(make([]byte, 32))
				b.u8(0)
				b.u16(0xc02f)
				b.u8(0)
			})
		})
		c.Write(b)
		io.Copy(io.Discard, c)
	})
	p.Timeout = 100 * time.Millisecond
	start := time.Now()
	r := p.Probe(context.Background(), ep)[0]
	if r.Status != result.Failed || r.Connections > 2*maxTimeouts || time.Since(start) > 3*time.Second {
		t.Errorf("%s after %d connections in %s: %s", r.Status, r.Connections, time.Since(start), r.Error)
	}
}

func TestSuitesOffered(t *testing.T) {
	offered := slices.Concat(suiteChunks...)
	for _, s := range []uint16{0x0034, 0xc018, 0x0001, 0x0003, 0x0005, 0x000a, 0x002f, 0x009e, 0xc02f, 0xc030, 0xcca8} {
		if !slices.Contains(offered, s) {
			t.Errorf("%s (0x%04x) is never offered", suiteName(s), s)
		}
	}
	for _, c := range suiteChunks {
		if len(c) > 127 {
			t.Errorf("a ClientHello with %d suites", len(c))
		}
	}
	if kexOf(0x0034) != "DH_anon" || kexOf(0xc018) != "ECDH_anon" || kexOf(0xc02f) != "ECDHE" || kexOf(0x002f) != "RSA" || kexOf(0x1301) != "" {
		t.Error("kexOf is wrong")
	}
}

func FuzzParseServerHello(f *testing.F) {
	f.Add([]byte("\x03\x03" + strings.Repeat("r", 32) + "\x00\x13\x01\x00\x00\x0c\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x02\x11\xec"))
	f.Fuzz(func(t *testing.T, m []byte) {
		parseServerHello(m)
		parseCertificates(m)
		parseKeyExchange(0xc02f, m)
		parseKeyExchange(0x009e, m)
	})
}

// A slow address can only use its own part of the time for a name.
func TestShare(t *testing.T) {
	const n = 4
	left := maxSpent
	first := share(left, n)
	if first != maxSpent/n {
		t.Errorf("the first gets %s", first)
	}
	left -= first // all of it; the second is quick and leaves its part to the others
	left -= time.Second
	if third := share(left, n-2); third <= first || share(maxSpent, 1) != maxSpent {
		t.Errorf("the third gets %s", third)
	}
}
