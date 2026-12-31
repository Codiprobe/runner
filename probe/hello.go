package probe

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
)

// TLS protocol versions, as on the wire.
const (
	ssl30 = 0x0300
	tls10 = 0x0301
	tls11 = 0x0302
	tls12 = 0x0303
	tls13 = 0x0304
)

// hello describes one ClientHello. Go's crypto/tls can't offer old versions, most old cipher suites or a
// chosen group order, so these questions are asked with our own message. The handshake is never
// completed: the server's first answer already holds its choice.
type hello struct {
	version uint16 // the only version offered
	suites  []uint16
	groups  []uint16
	sni     string
}

// answer is what the server chose.
type answer struct {
	version uint16
	suite   uint16
	group   uint16   // TLS 1.3: from key_share; TLS 1.2 and older: the ServerKeyExchange curve, 0 if none
	dhBits  int      // finite-field DH size in TLS 1.2 and older
	certs   [][]byte // TLS 1.2 and older only: the chain is encrypted in TLS 1.3
	stalled bool     // it chose, and then sent nothing more until the time was up
}

// refused is a server's clear "no": an alert, or a close instead of an answer.
type refused struct{ reason string }

func (r refused) Error() string { return "refused: " + r.reason }

func isRefused(err error) bool {
	var r refused
	return errors.As(err, &r)
}

// errNotTLS means the port answered with something that is not a TLS record.
type errNotTLS struct{ start []byte }

func (e errNotTLS) Error() string { return fmt.Sprintf("not TLS: the answer starts with %q", e.start) }

type builder []byte

func (b *builder) u8(v int)     { *b = append(*b, byte(v)) }
func (b *builder) u16(v int)    { *b = binary.BigEndian.AppendUint16(*b, uint16(v)) }
func (b *builder) raw(v []byte) { *b = append(*b, v...) }

// vec appends a vector with a length prefix of n bytes.
func (b *builder) vec(n int, f func(*builder)) {
	at := len(*b)
	*b = append(*b, make([]byte, n)...)
	f(b)
	for i, l := 0, len(*b)-at-n; i < n; i++ {
		(*b)[at+i] = byte(l >> (8 * (n - 1 - i)))
	}
}

func (b *builder) list16(v []uint16) {
	b.vec(2, func(b *builder) {
		for _, x := range v {
			b.u16(int(x))
		}
	})
}

// Signature schemes offered: everything a server may need to pick any of its certificates, old ones included.
var sigSchemes = []uint16{
	0x0403, 0x0503, 0x0603, // ECDSA P-256/384/521
	0x0807, 0x0808, // Ed25519, Ed448
	0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b, // RSA-PSS
	0x0904, 0x0905, 0x0906, // ML-DSA-44/65/87
	0x0401, 0x0501, 0x0601, 0x0301, 0x0303, // RSA PKCS#1, SHA-224
	0x0203, 0x0201, 0x0402, 0x0202, // SHA-1, DSA
}

func (h hello) marshal() []byte {
	var b builder
	b.u8(22)
	b.u16(int(min(h.version, tls10))) // the record version stays low, like every client does
	b.vec(2, func(b *builder) {
		b.u8(1) // ClientHello
		b.vec(3, func(b *builder) {
			b.u16(int(min(h.version, tls12)))
			random := make([]byte, 64)
			rand.Read(random)
			b.raw(random[:32])
			b.vec(1, func(b *builder) {
				if h.version == tls13 {
					b.raw(random[32:]) // middlebox compatibility mode (RFC 8446 D.4)
				}
			})
			suites := h.suites
			if h.version < tls13 {
				suites = append(slices.Clone(suites), 0x00ff) // secure renegotiation
			}
			b.list16(suites)
			b.vec(1, func(b *builder) { b.u8(0) })
			if h.version > ssl30 {
				b.vec(2, h.extensions)
			}
		})
	})
	return b
}

func (h hello) extensions(b *builder) {
	ext := func(id int, f func(*builder)) { b.u16(id); b.vec(2, f) }
	if h.sni != "" {
		ext(0, func(b *builder) {
			b.vec(2, func(b *builder) { b.u8(0); b.vec(2, func(b *builder) { b.raw([]byte(h.sni)) }) })
		})
	}
	if len(h.groups) > 0 {
		ext(10, func(b *builder) { b.list16(h.groups) })
		ext(11, func(b *builder) { b.vec(1, func(b *builder) { b.u8(0) }) })
	}
	if h.version >= tls12 {
		ext(13, func(b *builder) { b.list16(sigSchemes) })
	}
	if h.version < tls13 {
		ext(23, func(*builder) {}) // extended master secret
		return
	}
	ext(43, func(b *builder) { b.vec(1, func(b *builder) { b.u16(tls13) }) })
	// No key shares: the server must name the group it wants in a HelloRetryRequest (RFC 8446 4.2.8),
	// which shows its choice without favouring the groups we would have sent a share for.
	ext(51, func(b *builder) { b.vec(2, func(*builder) {}) })
}

// ask sends the hello and reads the server's choice.
func (h hello) ask(c net.Conn) (*answer, error) {
	if _, err := c.Write(h.marshal()); err != nil {
		return nil, classify(err)
	}
	r := &handshakeReader{c: c}
	typ, msg, err := r.next()
	if err != nil {
		return nil, err
	}
	if typ != 2 {
		return nil, fmt.Errorf("expected a ServerHello, got handshake message %d", typ)
	}
	a, err := parseServerHello(msg)
	if err != nil {
		return nil, err
	}
	if a.version == tls13 {
		return a, nil
	}
	// Up to TLS 1.2 the certificate and the key exchange parameters follow in the clear.
	for {
		typ, msg, err := r.next()
		if err != nil {
			a.stalled = errors.Is(err, os.ErrDeadlineExceeded)
			return a, nil // the choice itself is known
		}
		switch typ {
		case 11:
			a.certs = parseCertificates(msg)
		case 12:
			a.group, a.dhBits = parseKeyExchange(a.suite, msg)
			return a, nil
		case 14: // ServerHelloDone
			return a, nil
		}
	}
}

var errShort = errors.New("malformed handshake message")

func parseServerHello(m []byte) (*answer, error) {
	if len(m) < 38 {
		return nil, errShort
	}
	a := &answer{version: binary.BigEndian.Uint16(m)}
	sid := int(m[34])
	if len(m) < 38+sid {
		return nil, errShort
	}
	a.suite = binary.BigEndian.Uint16(m[35+sid:])
	m = m[38+sid:]
	if len(m) < 2 {
		return a, nil
	}
	for m = m[2:]; len(m) >= 4; {
		id, n := binary.BigEndian.Uint16(m), int(binary.BigEndian.Uint16(m[2:]))
		if len(m) < 4+n {
			return nil, errShort
		}
		if body := m[4 : 4+n]; n >= 2 {
			switch id {
			case 43:
				a.version = binary.BigEndian.Uint16(body)
			case 51:
				a.group = binary.BigEndian.Uint16(body)
			}
		}
		m = m[4+n:]
	}
	return a, nil
}

// maxChain is more certificates than any real chain has. Every one of them goes into the result.
const maxChain = 16

func parseCertificates(m []byte) [][]byte {
	var out [][]byte
	if len(m) < 3 {
		return nil
	}
	for m = m[3:]; len(m) >= 3 && len(out) < maxChain; {
		n := int(m[0])<<16 | int(m[1])<<8 | int(m[2])
		if len(m) < 3+n {
			return out
		}
		out = append(out, m[3:3+n])
		m = m[3+n:]
	}
	return out
}

func parseKeyExchange(suite uint16, m []byte) (group uint16, dhBits int) {
	switch kexOf(suite) {
	case "ECDHE", "ECDH_anon":
		if len(m) >= 3 && m[0] == 3 { // named_curve
			return binary.BigEndian.Uint16(m[1:]), 0
		}
	case "DHE", "DH_anon":
		if len(m) >= 2 {
			if n := int(binary.BigEndian.Uint16(m)); len(m) >= 2+n {
				p := m[2 : 2+n]
				for len(p) > 0 && p[0] == 0 {
					p = p[1:]
				}
				return 0, len(p) * 8
			}
		}
	}
	return 0, 0
}

// handshakeReader reassembles handshake messages from records.
type handshakeReader struct {
	c     net.Conn
	buf   []byte
	total int
}

const maxHandshake = 1 << 18 // a chain is a few kB; stop a server that keeps sending

func (r *handshakeReader) next() (typ byte, msg []byte, err error) {
	for {
		if len(r.buf) >= 4 {
			n := int(r.buf[1])<<16 | int(r.buf[2])<<8 | int(r.buf[3])
			if len(r.buf) >= 4+n {
				typ, msg = r.buf[0], r.buf[4:4+n]
				r.buf = r.buf[4+n:]
				return typ, msg, nil
			}
		}
		var head [5]byte
		if n, err := io.ReadFull(r.c, head[:]); err != nil {
			if n > 0 && head[0] != 22 && head[0] != 21 {
				return 0, nil, errNotTLS{head[:n]}
			}
			return 0, nil, classify(err)
		}
		if (head[0] < 20 || head[0] > 23) || head[1] != 3 {
			return 0, nil, errNotTLS{head[:]}
		}
		body := make([]byte, binary.BigEndian.Uint16(head[3:]))
		if _, err := io.ReadFull(r.c, body); err != nil {
			return 0, nil, classify(err)
		}
		if r.total += len(body); r.total > maxHandshake {
			return 0, nil, errors.New("the server's handshake is too large")
		}
		switch head[0] {
		case 21:
			if len(body) < 2 {
				return 0, nil, errShort
			}
			if body[0] == 1 && body[1] != 0 { // a warning (unrecognized_name) is not an answer
				continue
			}
			return 0, nil, refused{fmt.Sprintf("alert %d", body[1])}
		case 22:
			r.buf = append(r.buf, body...)
		}
	}
}
