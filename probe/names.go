package probe

import (
	"fmt"
	"strings"
)

// Group code points, from the IANA TLS Supported Groups registry (verified 2026-12-16).
const (
	p256               = 23
	p384               = 24
	p521               = 25
	x25519             = 29
	x448               = 30
	secP256r1MLKEM768  = 4587
	x25519MLKEM768     = 4588
	secP384r1MLKEM1024 = 4589
)

var groupNames = map[uint16]string{
	p256: "P-256", p384: "P-384", p521: "P-521", x25519: "X25519", x448: "X448",
	22: "secp256k1", 26: "brainpoolP256r1", 27: "brainpoolP384r1", 28: "brainpoolP512r1",
	256: "ffdhe2048", 257: "ffdhe3072", 258: "ffdhe4096", 259: "ffdhe6144", 260: "ffdhe8192",
	512: "MLKEM512", 513: "MLKEM768", 514: "MLKEM1024",
	secP256r1MLKEM768: "SecP256r1MLKEM768", x25519MLKEM768: "X25519MLKEM768", secP384r1MLKEM1024: "SecP384r1MLKEM1024",
	25497: "X25519Kyber768Draft00", 25498: "SecP256r1Kyber768Draft00",
}

func groupName(g uint16) string {
	if n, ok := groupNames[g]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", g)
}

// Tested one at a time, in report order.
var (
	hybridGroups    = []uint16{x25519MLKEM768, secP256r1MLKEM768, secP384r1MLKEM1024}
	classicalGroups = []uint16{x25519, p256, p384}
)

// Offered together to learn the server's own preference.
var allGroups = []uint16{
	x25519MLKEM768, secP256r1MLKEM768, secP384r1MLKEM1024, 514, 513, 512, 25497, 25498,
	x25519, p256, x448, p384, p521, 256, 257, 258, 259, 260,
}

func versionName(v uint16) string {
	switch v {
	case ssl30:
		return "SSL 3.0"
	case tls10:
		return "TLS 1.0"
	case tls11:
		return "TLS 1.1"
	case tls12:
		return "TLS 1.2"
	case tls13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func suiteName(s uint16) string {
	if n, ok := suiteNames[s]; ok {
		return n
	}
	return fmt.Sprintf("0x%04x", s)
}

// kexOf is the key exchange of a TLS 1.2 (or older) suite: ECDHE, DHE, ECDH_anon, DH_anon, RSA, ...
func kexOf(s uint16) string {
	kex, _, ok := strings.Cut(strings.TrimPrefix(suiteName(s), "TLS_"), "_WITH_")
	if !ok {
		return ""
	}
	if strings.Contains(kex, "_anon") {
		return strings.TrimSuffix(kex, "_EXPORT")
	}
	kex, _, _ = strings.Cut(kex, "_")
	return kex
}
