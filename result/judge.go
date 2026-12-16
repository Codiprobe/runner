package result

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// SSH key exchanges with a post-quantum part, as registered or as shipped by OpenSSH.
var pqSSH = []string{
	"mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
	"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
}

// IsPostQuantumGroup says whether a TLS group has a post-quantum part.
func IsPostQuantumGroup(name string) bool {
	return strings.Contains(name, "MLKEM") || strings.Contains(name, "Kyber")
}

// Judge fills the verdict and the issues of a measured endpoint.
func Judge(e *Endpoint, now time.Time) {
	e.Issues = []Issue{}
	e.Verdict, e.VerdictReason = verdict(e)
	if e.Status != Measured {
		return
	}
	add := func(severity, code, format string, args ...any) *Issue {
		e.Issues = append(e.Issues, Issue{Code: code, Severity: severity, Message: fmt.Sprintf(format, args...)})
		return &e.Issues[len(e.Issues)-1]
	}
	if e.Encrypted != nil && !*e.Encrypted {
		switch e.VPN {
		case VPNPostQuantum:
			add("low", "no_encryption", "The port offers no encryption. The scope declares a VPN with post-quantum protection around it, which the runner did not measure.")
		case VPNClassical:
			add("medium", "no_encryption", "The port offers no encryption. The scope declares a VPN with classical key exchange around it, which the runner did not measure.")
		default:
			add("high", "no_encryption", "The port offers no encryption: traffic is readable on the network it crosses.")
		}
		return
	}
	if e.Protocol == "ssh" {
		judgeSSH(e, add)
	} else {
		judgeTLS(e, add)
		judgeCertificate(e, now, add)
	}
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	slices.SortStableFunc(e.Issues, func(a, b Issue) int { return rank[a.Severity] - rank[b.Severity] })
}

func verdict(e *Endpoint) (string, string) {
	switch {
	case e.Status == Unreachable:
		return Unknown, "No connection, so nothing was measured."
	case e.Encrypted != nil && !*e.Encrypted:
		return NotProtected, "The port offers no encryption at all."
	case e.Protocol == "ssh":
		if len(e.SSHKex) == 0 {
			return Unknown, "The server's key exchange list could not be read."
		}
		if pq := slices.DeleteFunc(slices.Clone(e.SSHKex), func(k string) bool { return !slices.Contains(pqSSH, k) }); len(pq) > 0 {
			return Protected, "Offers post-quantum hybrid key exchange (" + strings.Join(pq, ", ") + ")."
		}
		return NotProtected, "Offers classical key exchange only."
	case IsPostQuantumGroup(e.NegotiatedGroup):
		return Protected, "A current client gets " + e.NegotiatedGroup + "."
	}
	undecided := false
	for _, g := range e.TLSGroups {
		if g.PostQuantum && g.TLS13 == Accepted {
			if e.NegotiatedGroup == "" {
				return Unknown, "Accepts " + g.Name + ", but a normal connection could not be measured."
			}
			return NotProtected, fmt.Sprintf("Accepts %s, but picks %s when a client offers both.", g.Name, e.NegotiatedGroup)
		}
		undecided = undecided || g.PostQuantum && g.TLS13 == Undecided
	}
	switch {
	case undecided || e.Status != Measured:
		return Unknown, "The post-quantum groups gave no clear answer."
	case !slices.Contains(e.TLSVersions, "TLS 1.3"):
		return NotProtected, "No TLS 1.3, and the hybrid groups exist only in TLS 1.3."
	}
	// "Classical only" needs a classical exchange that worked. A server without a site on this name may answer and refuse them all.
	if e.NegotiatedGroup == "" && !slices.ContainsFunc(e.TLSGroups, func(g Group) bool { return g.TLS13 == Accepted || g.TLS12 == Accepted }) {
		return Unknown, "The server refused every key exchange we offered. Maybe there is no site on this name."
	}
	return NotProtected, "Accepts classical key exchange only."
}

type addFunc func(severity, code, format string, args ...any) *Issue

func judgeTLS(e *Endpoint, add addFunc) {
	for _, v := range e.TLSVersions {
		switch v {
		case "SSL 3.0":
			add("high", "tls_version_obsolete", "Accepts %s.", v).NCSCLevel = Insufficient
		case "TLS 1.0", "TLS 1.1":
			add("medium", "tls_version_obsolete", "Accepts %s, deprecated by RFC 8996.", v).NCSCLevel = Insufficient
		}
	}
	if !slices.Contains(e.TLSVersions, "TLS 1.3") {
		add("medium", "no_tls13", "Does not accept TLS 1.3, which the hybrid post-quantum groups need.")
	}
	type group struct{ severity, why, level string }
	weak := map[group][]string{}
	var order []group
	for _, c := range e.Ciphers {
		why, sev, level := weakness(c)
		if why == "" {
			continue
		}
		if e.Protocol == "smtp" && e.Port == 25 && strings.Contains(c, "_anon_") {
			// Mail between servers encrypts without checking who answers, and Postfix offers these by default.
			why, sev = "suites without server authentication (usual between mail servers)", "low"
		}
		g := group{sev, why, level}
		if weak[g] == nil {
			order = append(order, g)
		}
		weak[g] = append(weak[g], c)
	}
	for _, g := range order {
		add(g.severity, "weak_cipher", "Accepts %s: %s.", g.why, strings.Join(weak[g], ", ")).NCSCLevel = g.level
	}
	switch {
	case e.DHBits == 0:
	case e.DHBits < 2048:
		add("high", "weak_dh", "Uses a %d-bit Diffie-Hellman group.", e.DHBits).NCSCLevel = Insufficient
	case e.DHBits < 3072:
		add("medium", "weak_dh", "Uses a %d-bit Diffie-Hellman group.", e.DHBits).NCSCLevel = Insufficient
	}
	if IsPostQuantumGroup(e.NegotiatedGroup) {
		classical := slices.ContainsFunc(e.TLSGroupsAccepted, func(g string) bool { return !IsPostQuantumGroup(g) })
		if classical || slices.Contains(e.TLSVersions, "TLS 1.2") {
			add("info", "classical_fallback", "Also accepts classical key exchange: sessions of clients without post-quantum support are not protected.")
		}
		if !slices.Contains(e.TLSGroupsAccepted, "X25519MLKEM768") {
			add("low", "uncommon_hybrid", "Does not accept X25519MLKEM768, the hybrid group most clients offer.")
		}
	}
}

// Levels of the NCSC TLS guidelines 2025-05 that lead to an issue.
const (
	Insufficient = "insufficient"
	PhaseOut     = "to_be_phased_out"
)

// weakness names what is wrong with a cipher suite and its level in the NCSC TLS guidelines 2025-05, or ""
// when the guidelines rate it good or sufficient. What is broken in itself is high; otherwise insufficient
// is medium and to be phased out is low.
func weakness(c string) (why, severity, level string) {
	kex, _, _ := strings.Cut(strings.TrimPrefix(c, "TLS_"), "_WITH_")
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(p string) bool { return strings.Contains(c, p) })
	}
	switch {
	case has("_NULL"):
		return "suites without encryption", "high", Insufficient
	case has("_anon_"):
		return "suites without server authentication", "high", Insufficient
	case has("EXPORT", "_RC4_", "_RC2_", "_DES_", "_DES40_"):
		return "broken ciphers", "high", Insufficient
	case strings.HasPrefix(kex, "RSA") || strings.HasPrefix(kex, "DH_") || strings.HasPrefix(kex, "ECDH_"):
		return "suites without forward secrecy", "medium", Insufficient
	case has("_3DES_", "_IDEA_", "_SEED_"):
		return "outdated ciphers", "medium", Insufficient
	case strings.HasSuffix(kex, "_DSS"):
		return "suites with DSS signatures", "medium", Insufficient
	case has("_CCM_8"):
		return "suites with a short authentication tag", "medium", Insufficient
	case strings.HasSuffix(c, "_SHA"):
		return "suites with a SHA-1 MAC", "medium", Insufficient
	case strings.HasPrefix(kex, "DHE"):
		return "suites with finite-field DHE", "low", PhaseOut
	case has("_CBC_"):
		return "suites in CBC mode", "low", PhaseOut
	case has("_ARIA_", "_CAMELLIA_"):
		return "suites with rarely used ciphers", "low", PhaseOut
	}
	return "", "", ""
}

func judgeCertificate(e *Endpoint, now time.Time, add addFunc) {
	if len(e.CertChain) == 0 {
		return
	}
	leaf := e.CertChain[0]
	switch left := leaf.NotAfter.Sub(now); {
	case left <= 0:
		add("high", "cert_expired", "The certificate expired on %s.", leaf.NotAfter.Format(time.DateOnly))
	case left < 14*24*time.Hour:
		add("medium", "cert_expires_soon", "The certificate expires on %s.", leaf.NotAfter.Format(time.DateOnly))
	}
	if now.Before(leaf.NotBefore) {
		add("high", "cert_not_yet_valid", "The certificate is valid from %s.", leaf.NotBefore.Format(time.DateOnly))
	}
	var bits int
	switch n, _ := fmt.Sscanf(leaf.Key, "RSA %d", &bits); {
	case n == 0 || bits >= 3072:
	case bits < 2048:
		add("high", "cert_weak_key", "The certificate has a %d-bit RSA key.", bits).NCSCLevel = Insufficient
	default:
		add("low", "cert_short_key", "The certificate has a %d-bit RSA key.", bits).NCSCLevel = PhaseOut
	}
	for i, c := range e.CertChain {
		// The signature of a self-signed root proves nothing, so its hash does not matter.
		if s := strings.ToUpper(c.Signature); (strings.Contains(s, "SHA1") || strings.Contains(s, "MD5")) && (i == 0 || c.Subject != c.Issuer) {
			add("high", "cert_weak_signature", "%s is signed with %s.", c.Subject, c.Signature)
		}
	}
	if e.CertNameMatch != nil && !*e.CertNameMatch {
		add("medium", "cert_name_mismatch", "The certificate is not valid for %s.", e.ServerName)
	}
	if e.CertTrusted != nil && !*e.CertTrusted {
		add("low", "cert_untrusted", "The chain does not lead to a CA this machine trusts (self-signed or an internal CA).")
	}
}

func judgeSSH(e *Endpoint, add addFunc) {
	pick := func(list []string, bad func(string) bool) string {
		return strings.Join(slices.DeleteFunc(slices.Clone(list), func(s string) bool { return !bad(s) }), ", ")
	}
	if l := pick(e.SSHKex, func(s string) bool { return strings.HasSuffix(s, "-sha1") }); l != "" {
		add("medium", "ssh_weak_kex", "Offers key exchange with SHA-1: %s.", l)
	}
	if l := pick(e.SSHHostkeys, func(s string) bool { return s == "ssh-rsa" || s == "ssh-dss" }); l != "" {
		add("medium", "ssh_weak_hostkey", "Offers host key signatures with SHA-1: %s.", l)
	}
	if l := pick(e.Ciphers, func(s string) bool {
		return strings.HasPrefix(s, "arcfour") || strings.HasSuffix(s, "-cbc") || s == "none"
	}); l != "" {
		add("medium", "ssh_weak_cipher", "Offers outdated ciphers: %s.", l)
	}
	if l := pick(e.SSHMACs, func(s string) bool { return strings.Contains(s, "md5") || s == "none" }); l != "" {
		add("medium", "ssh_weak_mac", "Offers outdated MACs: %s.", l)
	}
	classical := slices.ContainsFunc(e.SSHKex, func(k string) bool {
		return !slices.Contains(pqSSH, k) && !strings.HasPrefix(k, "ext-info-") && !strings.HasPrefix(k, "kex-strict-")
	})
	if e.Verdict == Protected && classical {
		add("info", "classical_fallback", "Also offers classical key exchange: sessions of clients without post-quantum support are not protected.")
	}
}
