//go:build matrix

// Package testmatrix proves the verdicts against real servers. Start it with run.sh.
package testmatrix

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/codiprobe/runner/probe"
	"github.com/codiprobe/runner/result"
	"github.com/codiprobe/runner/scope"
)

const (
	yes = result.Protected
	no  = result.NotProtected
)

// run.sh and oracle.sh read the first three columns: host name, Debian version, case in servers.sh.
// negotiated: the group of a current client. issues: exactly these codes, without cert_untrusted and
// classical_fallback (checked separately).
var cases = []struct {
	name       string
	debian     int
	server     string
	port       int
	verdict    string
	negotiated string
	issues     string
}{
	{"nginx-pq", 13, "nginx-default", 443, yes, "X25519MLKEM768", "cert_short_key weak_cipher"},
	{"nginx-old", 12, "nginx-default", 443, no, "X25519", "cert_short_key weak_cipher"},
	{"nginx-ecdsa-pq", 13, "nginx-ecdsa", 443, yes, "X25519MLKEM768", "weak_cipher"},
	{"nginx-ecdsa-old", 12, "nginx-ecdsa", 443, no, "X25519", "weak_cipher"},
	{"nginx-classical", 13, "nginx-classical", 443, no, "X25519", "cert_short_key weak_cipher"},
	{"nginx-all-hybrid", 13, "nginx-all-hybrid", 443, yes, "X25519MLKEM768", ""},
	{"nginx-pq-only", 13, "nginx-pq-only", 443, yes, "X25519MLKEM768", ""},
	{"nginx-prefers-classical", 13, "nginx-prefers-classical", 443, no, "X25519", ""},
	{"nginx-tls12", 13, "nginx-tls12", 443, no, "X25519", "cert_short_key no_tls13"},
	{"nginx-mtls", 13, "nginx-mtls", 443, yes, "X25519MLKEM768", ""},
	{"legacy", 12, "openssl-legacy", 443, no, "X25519",
		"cert_expires_soon cert_weak_key cert_weak_signature no_tls13 tls_version_obsolete weak_cipher weak_dh"},
	{"http", 13, "http", 443, no, "", "no_encryption"},
	{"sshd-pq", 13, "sshd-default", 22, yes, "", ""},
	{"sshd-sntrup", 12, "sshd-default", 22, yes, "", ""},
	{"sshd-classical", 13, "sshd-classical", 22, no, "", ""},
	{"sshd-legacy", 12, "sshd-legacy", 22, no, "", "ssh_weak_cipher ssh_weak_hostkey ssh_weak_kex"},
	// Postfix 3.10 has its own list (tls_eecdh_auto_curves) without hybrid groups, also on OpenSSL 3.5.
	{"postfix-new", 13, "postfix", 25, no, "X25519", "cert_short_key tls_version_obsolete weak_cipher weak_dh"},
	{"postfix-pq", 13, "postfix-hybrid", 25, yes, "X25519MLKEM768", "cert_short_key tls_version_obsolete weak_cipher weak_dh"},
	{"postfix-old", 12, "postfix", 25, no, "X25519", "cert_short_key tls_version_obsolete weak_cipher weak_dh"},
	{"postfix-plain", 13, "postfix-plain", 25, no, "", "no_encryption"},
	{"postgres-new", 13, "postgres", 5432, no, "P-256", "weak_cipher"}, // PostgreSQL 17: ssl_ecdh_curve is one curve, prime256v1
	{"postgres-old", 12, "postgres", 5432, no, "P-256", "weak_cipher"},
	{"postgres-plain", 13, "postgres-plain", 5432, no, "", "no_encryption"},
	{"postgres18", 0, "ssl_groups", 5432, yes, "X25519MLKEM768", "cert_short_key weak_cipher weak_dh"},
	{"mysql", 0, "8.4", 3306, no, "", "cert_name_mismatch cert_short_key weak_cipher weak_dh"}, // its auto-generated certificate
	{"mysql-plain", 0, "8.4", 3306, no, "", "no_encryption"},
}

func TestMatrix(t *testing.T) {
	oracle := readOracle(t)
	yaml := "version: 1\nname: matrix\nauthorized_by: test\nauthorized_at: 2026-12-16\nrate: {connections_per_second: 50}\ntargets:\n"
	for _, c := range cases {
		yaml += fmt.Sprintf("  - {host: %s.test, internal: true, ports: [%d]}\n", c.name, c.port)
	}
	s, err := scope.Parse([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	p := &probe.Prober{Guard: scope.NewGuard(s)}
	compared := 0
	for i, ep := range s.Endpoints() {
		c := cases[i]
		t.Run(c.name, func(t *testing.T) {
			all := p.Probe(context.Background(), ep)
			if len(all) != 1 {
				t.Fatalf("%d results for a name with one address", len(all))
			}
			e := all[0]
			defer func() {
				if t.Failed() {
					out, _ := json.MarshalIndent(e, "", "  ")
					t.Logf("%s", out)
				}
			}()
			t.Logf("%-13s %-15s groups=%v preferred=%s by %s, %d connections", e.Verdict, e.NegotiatedGroup, e.TLSGroupsAccepted, e.PreferredGroup, e.GroupSelection, e.Connections)
			if e.Status != result.Measured {
				t.Fatalf("status %s: %s", e.Status, e.Error)
			}
			if e.Verdict != c.verdict {
				t.Errorf("verdict %s, want %s", e.Verdict, c.verdict)
			}
			if c.negotiated != "" && e.NegotiatedGroup != c.negotiated {
				t.Errorf("negotiated %s, want %s", e.NegotiatedGroup, c.negotiated)
			}
			var codes []string
			for _, is := range e.Issues {
				if is.Code != "cert_untrusted" && is.Code != "classical_fallback" {
					codes = append(codes, is.Code)
				}
			}
			slices.Sort(codes)
			if got := strings.Join(slices.Compact(codes), " "); got != c.issues {
				t.Errorf("issues %q, want %q", got, c.issues)
			}
			for name, want := range oracle[c.name] {
				got := result.Rejected
				if c.port == 22 {
					if slices.Contains(e.SSHKex, name) {
						got = result.Accepted
					}
				} else if j := slices.IndexFunc(e.TLSGroups, func(g result.Group) bool { return g.Name == name }); j >= 0 && e.TLSGroups[j].TLS13 != "" {
					got = e.TLSGroups[j].TLS13
				}
				if compared++; got != want {
					t.Errorf("%s: probe says %s, the reference client says %s", name, got, want)
				}
			}
		})
	}
	t.Logf("%d endpoints, %d answers compared with the reference clients", len(cases), compared)
}

// Two servers behind one name must give two results, not one verdict that depends on which one answered.
func TestTwoServersBehindOneName(t *testing.T) {
	s, err := scope.Parse([]byte("version: 1\nname: two\nauthorized_by: test\nauthorized_at: 2026-12-16\nrate: {connections_per_second: 50}\ntargets:\n  - {host: two.test, internal: true, ports: [443]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := &probe.Prober{Guard: scope.NewGuard(s)}
	count := map[string]int{}
	for _, e := range p.Probe(context.Background(), s.Endpoints()[0]) {
		t.Logf("%s: %s, %s", e.Address, e.Verdict, e.NegotiatedGroup)
		count[e.Verdict]++
	}
	if count[yes] != 1 || count[no] != 1 || len(count) != 2 {
		t.Errorf("got %v, want one protected and one not protected", count)
	}
}

func readOracle(t *testing.T) map[string]map[string]string {
	data, err := os.ReadFile(os.Getenv("MATRIX_ORACLE"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]string{}
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if out[f[0]] == nil {
			out[f[0]] = map[string]string{}
		}
		out[f[0]][f[1]] = f[2]
	}
	return out
}
