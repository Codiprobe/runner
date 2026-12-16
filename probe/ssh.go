package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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
			e.SSHSoftware = line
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
		n := int(binary.BigEndian.Uint32(m))
		if n > len(m)-4 {
			return nil, errShort
		}
		if n > 0 {
			lists[i] = strings.Split(string(m[4:4+n]), ",")
		}
		m = m[4+n:]
	}
	return lists, nil
}
