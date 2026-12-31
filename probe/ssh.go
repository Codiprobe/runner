package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"

	"github.com/codiprobe/runner/result"
)

// readSSH reads the server's algorithm lists from its KEXINIT and leaves. One connection is enough, and
// more would trip OpenSSH's PerSourcePenalties or fail2ban.
func readSSH(c net.Conn, e *result.Endpoint) error {
	if _, err := io.WriteString(c, "SSH-2.0-codiprobe\r\n"); err != nil {
		return err
	}
	for i := 0; ; i++ { // a server may send other lines before its version (RFC 4253 4.2)
		line, err := readLine(c)
		if err != nil {
			return fmt.Errorf("SSH: no version line: %w", err)
		}
		if strings.HasPrefix(line, "SSH-") {
			if !strings.HasPrefix(line, "SSH-2.0-") && !strings.HasPrefix(line, "SSH-1.99-") {
				return fmt.Errorf("SSH: unsupported version %q", line)
			}
			e.SSHSoftware = result.Clean(line, 255) // the longest line RFC 4253 allows
			break
		}
		if i == 50 {
			return errors.New("SSH: no version line")
		}
	}
	var head [5]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return fmt.Errorf("SSH: no KEXINIT: %w", err)
	}
	n, pad := int(binary.BigEndian.Uint32(head[:])), int(head[4])
	if n < 1+pad+17 || n > 1<<16 {
		return errors.New("SSH: malformed packet")
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(c, body); err != nil {
		return fmt.Errorf("SSH: no KEXINIT: %w", err)
	}
	lists, err := parseKexInit(body[:len(body)-pad])
	if err != nil {
		return err
	}
	e.SSHKex, e.SSHHostkeys = lists[0], lists[1]
	e.Ciphers, e.SSHMACs = lists[3], lists[5] // server to client
	return nil
}

const maxNames = 100 // OpenSSH offers about 40 in its longest list

// badName says whether a name breaks RFC 4251 section 6: printable US-ASCII, at most 64 characters. The names go into the result and its issues,
// and the characters that JSON writes as six bytes are in no real name: with them one server could make the result too large to send.
func badName(s string) bool {
	return s == "" || len(s) > 64 || strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r >= 0x7f || strings.ContainsRune(`<>&"\`, r) })
}

// parseKexInit returns the first six name-lists: kex, host key, ciphers c2s and s2c, MACs c2s and s2c.
func parseKexInit(m []byte) ([][]string, error) {
	if len(m) < 17 || m[0] != 20 {
		return nil, errors.New("SSH: expected KEXINIT")
	}
	m = m[17:]
	lists := make([][]string, 6)
	for i := range lists {
		if len(m) < 4 {
			return nil, errShort
		}
		size := binary.BigEndian.Uint32(m)
		if uint64(size) > uint64(len(m)-4) { // compared before the conversion: an int has 32 bits on ARMv7
			return nil, errShort
		}
		n := int(size)
		if n > 0 {
			lists[i] = strings.Split(string(m[4:4+n]), ",")
			if len(lists[i]) > maxNames || slices.ContainsFunc(lists[i], badName) {
				return nil, errors.New("SSH: malformed list of algorithms")
			}
		}
		m = m[4+n:]
	}
	return lists, nil
}
