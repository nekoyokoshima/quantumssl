package tlsprobe

import (
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/cryptobyte"
)

// STARTTLS protocols (SPEC §7.1) and their default ports.
var StartTLSPorts = map[string]int{
	"smtp": 25, "imap": 143, "pop3": 110, "ftp": 21, "ldap": 389, "postgres": 5432,
}

const (
	maxLineLen = 4096
	maxLines   = 100
)

var errLineTooLong = errors.New("server line too long")

// lineConn reads CRLF-terminated lines byte by byte, so nothing after the upgrade point is
// consumed from the connection (the TLS bytes must stay unread).
type lineConn struct {
	c     net.Conn
	lines int
}

func (l *lineConn) readLine() (string, error) {
	l.lines++
	if l.lines > maxLines {
		return "", errors.New("too many lines from server")
	}
	var b []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(l.c, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		if len(b) >= maxLineLen {
			return "", errLineTooLong
		}
		b = append(b, one[0])
	}
}

func (l *lineConn) send(s string) error {
	_, err := l.c.Write([]byte(s + "\r\n"))
	return err
}

// readReply reads an SMTP/FTP style reply (multi-line "250-..." ending with "250 ...") and
// returns its code.
func (l *lineConn) readReply() (string, error) {
	for {
		line, err := l.readLine()
		if err != nil {
			return "", err
		}
		if len(line) < 3 || !isDigits(line[:3]) {
			return "", fmt.Errorf("not a reply: %q", truncate(line))
		}
		if len(line) == 3 || line[3] == ' ' {
			return line[:3], nil
		}
	}
}

func expectCode(l *lineConn, want string) error {
	code, err := l.readReply()
	if err != nil {
		return err
	}
	if code != want {
		return fmt.Errorf("server replied %s, want %s", code, want)
	}
	return nil
}

// startTLS runs the plaintext preamble for a STARTTLS protocol. After it returns, the next
// bytes on the connection are TLS.
func startTLS(c net.Conn, proto string) error {
	l := &lineConn{c: c}
	switch proto {
	case "smtp": // RFC 3207
		if err := expectCode(l, "220"); err != nil {
			return err
		}
		if err := l.send("EHLO quantumssl.invalid"); err != nil {
			return err
		}
		if err := expectCode(l, "250"); err != nil {
			return err
		}
		if err := l.send("STARTTLS"); err != nil {
			return err
		}
		return expectCode(l, "220")
	case "ftp": // RFC 4217
		if err := expectCode(l, "220"); err != nil {
			return err
		}
		if err := l.send("AUTH TLS"); err != nil {
			return err
		}
		return expectCode(l, "234")
	case "imap": // RFC 9051 §6.2.1
		if line, err := l.readLine(); err != nil {
			return err
		} else if !strings.HasPrefix(line, "* OK") {
			return fmt.Errorf("unexpected greeting %q", truncate(line))
		}
		if err := l.send("a1 STARTTLS"); err != nil {
			return err
		}
		for {
			line, err := l.readLine()
			if err != nil {
				return err
			}
			if strings.HasPrefix(line, "a1 ") {
				if strings.HasPrefix(line, "a1 OK") {
					return nil
				}
				return fmt.Errorf("STARTTLS refused: %q", truncate(line))
			}
		}
	case "pop3": // RFC 2595 §4
		if line, err := l.readLine(); err != nil {
			return err
		} else if !strings.HasPrefix(line, "+OK") {
			return fmt.Errorf("unexpected greeting %q", truncate(line))
		}
		if err := l.send("STLS"); err != nil {
			return err
		}
		line, err := l.readLine()
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, "+OK") {
			return fmt.Errorf("STLS refused: %q", truncate(line))
		}
		return nil
	case "ldap":
		return ldapStartTLS(c)
	case "postgres":
		return postgresSSLRequest(c)
	}
	return fmt.Errorf("unsupported STARTTLS protocol %q", proto)
}

func isDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func truncate(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}
	return s
}

// ldapStartTLSOID is the StartTLS extended operation (RFC 4511 §4.14.1).
const ldapStartTLSOID = "1.3.6.1.4.1.1466.20037"

// ldapStartTLS sends an ExtendedRequest for StartTLS and checks the ExtendedResponse result.
func ldapStartTLS(c net.Conn) error {
	var b cryptobyte.Builder
	b.AddASN1(0x30, func(b *cryptobyte.Builder) { // LDAPMessage
		b.AddASN1Int64(1)                             // messageID
		b.AddASN1(0x77, func(b *cryptobyte.Builder) { // [APPLICATION 23] ExtendedRequest
			b.AddASN1(0x80, func(b *cryptobyte.Builder) { b.AddBytes([]byte(ldapStartTLSOID)) }) // [0] requestName
		})
	})
	if _, err := c.Write(b.BytesOrPanic()); err != nil {
		return err
	}
	// Read one BER element: tag, length (short or long form, at most 4 bytes), body.
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x30 {
		return fmt.Errorf("ldap: unexpected tag 0x%02x", hdr[0])
	}
	n := int(hdr[1])
	if n&0x80 != 0 {
		k := n & 0x7f
		if k == 0 || k > 2 {
			return errors.New("ldap: unsupported length")
		}
		lb := make([]byte, k)
		if _, err := io.ReadFull(c, lb); err != nil {
			return err
		}
		n = 0
		for _, x := range lb {
			n = n<<8 | int(x)
		}
	}
	if n > maxLineLen {
		return errors.New("ldap: response too long")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return err
	}
	return parseLDAPExtendedResponse(body)
}

// parseLDAPExtendedResponse checks an LDAPMessage body (inside the SEQUENCE) for an
// ExtendedResponse with resultCode success (0).
func parseLDAPExtendedResponse(body []byte) error {
	s := cryptobyte.String(body)
	var id int64
	var resp cryptobyte.String
	if !s.ReadASN1Integer(&id) || !s.ReadASN1(&resp, 0x78) { // [APPLICATION 24] ExtendedResponse
		return errors.New("ldap: not an ExtendedResponse")
	}
	var code cryptobyte.String
	if !resp.ReadASN1(&code, 0x0a) || len(code) != 1 { // ENUMERATED resultCode
		return errors.New("ldap: malformed resultCode")
	}
	if code[0] != 0 {
		return fmt.Errorf("ldap: StartTLS refused (resultCode %d)", code[0])
	}
	return nil
}

// postgresSSLRequest sends the SSLRequest message and expects 'S' (PostgreSQL protocol §55.2.10).
func postgresSSLRequest(c net.Conn) error {
	if _, err := c.Write([]byte{0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f}); err != nil { // 80877103
		return err
	}
	b := make([]byte, 1)
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	switch b[0] {
	case 'S':
		return nil
	case 'N':
		return errors.New("postgres: server does not support SSL")
	}
	return fmt.Errorf("postgres: unexpected reply 0x%02x", b[0])
}
