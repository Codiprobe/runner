package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"github.com/codiprobe/runner/scope"
)

// errNoTLS means the service works but does not offer TLS.
var errNoTLS = errors.New("the server does not offer TLS")

// upgrade runs the plaintext part of a protocol up to the first TLS byte.
func upgrade(c net.Conn, protocol string) error {
	switch protocol {
	case scope.SMTP:
		return upgradeSMTP(c)
	case scope.IMAP:
		return upgradeIMAP(c)
	case scope.Postgres:
		return upgradePostgres(c)
	case scope.MySQL:
		return upgradeMySQL(c)
	}
	return nil
}

// readLine reads byte by byte: a buffered reader could swallow the start of the TLS handshake.
func readLine(c io.Reader) (string, error) {
	var line []byte
	var b [1]byte
	for len(line) < 4096 {
		if _, err := io.ReadFull(c, b[:]); err != nil {
			return "", err
		}
		if b[0] == '\n' {
			return strings.TrimRight(string(line), "\r"), nil
		}
		line = append(line, b[0])
	}
	return "", errors.New("the server sent a line that is too long")
}

func upgradeSMTP(c net.Conn) error {
	reply := func(code string) (lines []string, err error) {
		for range 100 {
			line, err := readLine(c)
			if err != nil {
				return nil, err
			}
			if len(line) < 3 || line[:3] != code {
				return nil, fmt.Errorf("SMTP: expected %s, got %q", code, line)
			}
			lines = append(lines, line)
			if len(line) == 3 || line[3] != '-' {
				return lines, nil
			}
		}
		return nil, errors.New("SMTP: endless reply")
	}
	if _, err := reply("220"); err != nil {
		return err
	}
	if _, err := io.WriteString(c, "EHLO codiprobe.invalid\r\n"); err != nil {
		return err
	}
	lines, err := reply("250")
	if err != nil {
		return err
	}
	offered := false
	for _, l := range lines {
		offered = offered || len(l) > 4 && strings.EqualFold(strings.TrimSpace(l[4:]), "STARTTLS")
	}
	if !offered {
		return errNoTLS
	}
	if _, err := io.WriteString(c, "STARTTLS\r\n"); err != nil {
		return err
	}
	_, err = reply("220")
	return err
}

func upgradeIMAP(c net.Conn) error {
	greeting, err := readLine(c)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(greeting, "* OK") {
		return fmt.Errorf("IMAP: unexpected greeting %q", greeting)
	}
	if _, err := io.WriteString(c, "a1 STARTTLS\r\n"); err != nil {
		return err
	}
	for range 100 {
		line, err := readLine(c)
		if err != nil {
			return err
		}
		if rest, ok := strings.CutPrefix(line, "a1 "); ok {
			if strings.HasPrefix(strings.ToUpper(rest), "OK") {
				return nil
			}
			return errNoTLS
		}
	}
	return errors.New("IMAP: endless reply")
}

func upgradePostgres(c net.Conn) error {
	// SSLRequest: length 8, code 80877103.
	if _, err := c.Write([]byte{0, 0, 0, 8, 4, 210, 22, 47}); err != nil {
		return err
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	switch b[0] {
	case 'S':
		return nil
	case 'N':
		return errNoTLS
	}
	return fmt.Errorf("PostgreSQL: unexpected answer %q to SSLRequest", b[0])
}

func upgradeMySQL(c net.Conn) error {
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return err
	}
	greeting := make([]byte, int(head[0])|int(head[1])<<8|int(head[2])<<16)
	if len(greeting) > 1<<16 {
		return errors.New("MySQL: greeting too large")
	}
	if _, err := io.ReadFull(c, greeting); err != nil {
		return err
	}
	if len(greeting) > 3 && greeting[0] == 0xff { // for example 1129: host blocked, 1130: host not allowed
		return fmt.Errorf("MySQL: error %d before the handshake", binary.LittleEndian.Uint16(greeting[1:]))
	}
	version, rest, ok := strings.Cut(string(greeting), "\x00")
	if !ok || version == "" || version[0] != 10 || len(rest) < 4+8+1+2 {
		return errors.New("MySQL: unexpected greeting")
	}
	const clientSSL, clientProtocol41, clientSecureConnection = 0x800, 0x200, 0x8000
	if binary.LittleEndian.Uint16([]byte(rest[13:15]))&clientSSL == 0 {
		return errNoTLS
	}
	req := make([]byte, 4+32)
	req[0], req[3] = 32, 1
	binary.LittleEndian.PutUint32(req[4:], clientSSL|clientProtocol41|clientSecureConnection)
	binary.LittleEndian.PutUint32(req[8:], 1<<24)
	req[12] = 45 // utf8mb4
	_, err := c.Write(req)
	return err
}
