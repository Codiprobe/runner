package live

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// authority is the certificate authority of one run. It lets the proxy read the requests inside a tunnel (CONNECT), so
// the same rules apply to a browser that only speaks through tunnels. The key exists in memory only and dies with the
// run. Only the engine of this run trusts the certificate, and its name constraints limit it to the hosts of the scope.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte

	mu      sync.Mutex
	leafKey *ecdsa.PrivateKey
	leaves  map[string]*tls.Certificate
}

func newAuthority(hosts []string, until time.Time) (*authority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     pkix.Name{CommonName: "Codiprobe live run (only for the hosts of one scope)"},
		NotBefore:                   time.Now().Add(-time.Minute),
		NotAfter:                    until.Add(time.Hour),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign,
		PermittedDNSDomainsCritical: true,
	}
	for _, h := range hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			tmpl.PermittedIPRanges = append(tmpl.PermittedIPRanges, &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())})
		} else {
			tmpl.PermittedDNSDomains = append(tmpl.PermittedDNSDomains, h)
		}
	}
	// An empty list would allow every name of that kind.
	if len(tmpl.PermittedDNSDomains) == 0 {
		tmpl.PermittedDNSDomains = []string{"invalid"}
	}
	if len(tmpl.PermittedIPRanges) == 0 {
		tmpl.ExcludedIPRanges = []*net.IPNet{{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, leafKey: leafKey, leaves: map[string]*tls.Certificate{},
		pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}, nil
}

// leaf returns the certificate the proxy shows for one host of the scope.
func (a *authority) leaf(host string) (*tls.Certificate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leaves[host]; ok {
		return c, nil
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    a.cert.NotBefore,
		NotAfter:     a.cert.NotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &a.leafKey.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: a.leafKey}
	a.leaves[host] = c
	return c, nil
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	return n
}

// CACertificate is the PEM certificate the engine of this run must trust. It holds no secret.
func (px *Proxy) CACertificate() []byte { return px.ca.pem }

// tunnel answers a CONNECT to an endpoint of the scope by reading the TLS inside it with a certificate of the run, and
// sends every request in it through the same checks as a plain request. A CONNECT elsewhere is refused before any
// connection is made.
func (px *Proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	start := px.now()
	authority := r.Host
	host, port, err := net.SplitHostPort(authority)
	target := net.JoinHostPort(strings.ToLower(host), port)
	status, reason := 0, ""
	switch {
	case err != nil:
		status, reason = http.StatusBadRequest, "CONNECT needs host:port"
	default:
		status, reason = px.admit(target)
	}
	if reason != "" {
		px.write(Entry{Time: start, Method: http.MethodConnect, URL: "https://" + authority, Reason: reason, Status: status})
		refuse(w, reason, status)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		refuse(w, "tunnels are not possible here", http.StatusInternalServerError)
		return
	}
	conn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		conn.Close()
		return
	}
	name := strings.ToLower(host)
	tlsConn := tls.Server(&buffered{Conn: conn, r: buf.Reader}, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" && !strings.EqualFold(hello.ServerName, name) {
				return nil, fmt.Errorf("the server name %q is not the host of the tunnel", hello.ServerName)
			}
			return px.ca.leaf(name)
		},
	})
	inner := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, in *http.Request) {
			// The tunnel decides the host; a request in it can't name another.
			if h, p, err := net.SplitHostPort(in.Host); in.Host != "" && !strings.EqualFold(in.Host, host) &&
				(err != nil || !strings.EqualFold(h, host) || p != port) {
				px.write(Entry{Time: px.now(), Method: in.Method, URL: "https://" + authority, Reason: "the Host header differs from the tunnel", Status: http.StatusMisdirectedRequest})
				refuse(w, "the Host header differs from the tunnel", http.StatusMisdirectedRequest)
				return
			}
			if in.URL.Host != "" { // a tunnel has paths only
				px.write(Entry{Time: px.now(), Method: in.Method, URL: "https://" + authority, Reason: "a full address inside a tunnel", Status: http.StatusBadRequest})
				refuse(w, "a full address inside a tunnel", http.StatusBadRequest)
				return
			}
			in.URL.Scheme, in.URL.Host = "https", authority
			px.ServeHTTP(w, in)
		}),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       time.Minute,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	_ = inner.Serve(newSingle(tlsConn))
}

// admit checks a tunnel before it opens: the run is going, it is inside the window, and the endpoint is in the scope.
func (px *Proxy) admit(target string) (int, string) {
	px.mu.Lock()
	defer px.mu.Unlock()
	now := px.now()
	switch {
	case px.stopped != "":
		return http.StatusServiceUnavailable, "the run has stopped: " + px.stopped
	case now.Before(px.policy.From) || !now.Before(px.policy.Until):
		return http.StatusForbidden, "outside the time window of the scope"
	}
	if e, ok := px.endpoints[target]; !ok || scheme(e) != "https" {
		return http.StatusForbidden, target + " is not in the scope"
	}
	return 0, ""
}

// buffered reads what the client sent after CONNECT and was already buffered, before reading the connection itself.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

// single is a listener with one connection. Accept waits until that connection is closed, so Serve ends with it.
type single struct {
	conn net.Conn
	once sync.Once
	done chan struct{}
	gave bool
}

func newSingle(c net.Conn) *single { return &single{conn: c, done: make(chan struct{})} }

func (s *single) Accept() (net.Conn, error) {
	if !s.gave {
		s.gave = true
		return &closing{Conn: s.conn, s: s}, nil
	}
	<-s.done
	return nil, net.ErrClosed
}

func (s *single) Close() error   { s.once.Do(func() { close(s.done) }); return nil }
func (s *single) Addr() net.Addr { return s.conn.LocalAddr() }

type closing struct {
	net.Conn
	s *single
}

func (c *closing) Close() error {
	err := c.Conn.Close()
	c.s.Close()
	return err
}
