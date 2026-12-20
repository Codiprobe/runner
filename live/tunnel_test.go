package live

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// client talks to the proxy like a browser: through tunnels, trusting only the certificate of the run.
func client(t *testing.T, px *Proxy) *http.Client {
	t.Helper()
	srv := httptest.NewServer(px)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(px.CACertificate()) {
		t.Fatal("no certificate")
	}
	u, _ := url.Parse(srv.URL)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(u), TLSClientConfig: &tls.Config{RootCAs: pool}}}
}

func TestTunnelsGetTheSameRules(t *testing.T) {
	px, tg, log := setup(t, Policy{Writes: []Write{{Methods: []string{"POST"}, Prefix: "/api/test"}}})
	c := client(t, px)
	do := func(method, path string) int {
		req, _ := http.NewRequest(method, tg.url(path), strings.NewReader("x"))
		res, err := c.Do(req)
		if err != nil {
			return -1
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	if got := do("GET", "/page?secret=s3cret"); got != 200 {
		t.Fatalf("GET through a tunnel: %d", got)
	}
	if got := do("POST", "/api/test/1"); got != 200 {
		t.Errorf("allowed POST: %d", got)
	}
	if got := do("POST", "/admin"); got != http.StatusForbidden {
		t.Errorf("POST without a rule: %d", got)
	}
	if tg.hits.Load() != 2 || px.Used() != 2 {
		t.Errorf("hits %d, used %d", tg.hits.Load(), px.Used())
	}
	if strings.Contains(log.String(), "s3cret") || !strings.Contains(log.String(), `"allowed":true`) {
		t.Errorf("log: %s", log.String())
	}

	// A request in the tunnel can't name another host.
	req, _ := http.NewRequest("GET", tg.url("/"), nil)
	req.Host = "example.com"
	if res, err := c.Do(req); err != nil || res.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("other Host header: %v %v", res, err)
	} else {
		res.Body.Close()
	}

	// A tunnel to a port that is not in the scope is refused before it opens.
	res, err := c.Get(strings.Replace(tg.url("/"), "127.0.0.1:", "127.0.0.1:1", 1))
	if err == nil {
		res.Body.Close()
		t.Error("a tunnel outside the scope opened")
	}

	px.Stop("test")
	if got := do("GET", "/"); got == 200 {
		t.Error("a request went through after Stop")
	}
}

func TestTheCertificateOfARunIsLimitedToTheScope(t *testing.T) {
	px, _, _ := setup(t, Policy{})
	b, _ := pem.Decode(px.CACertificate())
	ca, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.IsCA || !ca.MaxPathLenZero || !ca.PermittedDNSDomainsCritical {
		t.Error("not a constrained CA")
	}
	if len(ca.PermittedIPRanges) != 1 || !ca.PermittedIPRanges[0].Contains(net.ParseIP("127.0.0.1")) || ca.PermittedIPRanges[0].Contains(net.ParseIP("127.0.0.2")) {
		t.Errorf("IP ranges: %v", ca.PermittedIPRanges)
	}
	if len(ca.PermittedDNSDomains) != 1 || ca.PermittedDNSDomains[0] != "invalid" {
		t.Errorf("DNS names: %v", ca.PermittedDNSDomains)
	}
	if ca.NotAfter.After(px.policy.Until.Add(time.Hour + time.Second)) {
		t.Errorf("valid until %s", ca.NotAfter)
	}
	// Even a leaf for another name, made with the run's key, does not verify.
	a := px.ca
	a.mu.Lock()
	delete(a.leaves, "example.com")
	a.mu.Unlock()
	leaf, err := a.leaf("example.com")
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(leaf.Certificate[0])
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "example.com"}); err == nil {
		t.Error("a certificate for a name outside the scope verified")
	}
}
