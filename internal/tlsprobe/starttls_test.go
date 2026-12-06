package tlsprobe

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// readLineRaw reads one line from the client without buffering past it.
func readLineRaw(c net.Conn) (string, error) {
	var b []byte
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(c, one); err != nil {
			return "", err
		}
		if one[0] == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		b = append(b, one[0])
	}
}

// fakeStartTLSServer plays the server side of each STARTTLS protocol (RFC 3207, 9051, 2595,
// 4217, 4511 and the PostgreSQL SSLRequest).
func fakeStartTLSServer(c net.Conn, proto string) error {
	w := func(s string) error { _, err := c.Write([]byte(s)); return err }
	expect := func(want string) error {
		line, err := readLineRaw(c)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(line, want) {
			return fmt.Errorf("got %q, want %q", line, want)
		}
		return nil
	}
	switch proto {
	case "smtp":
		if err := w("220-mail.test ESMTP\r\n220 ready\r\n"); err != nil {
			return err
		}
		if err := expect("EHLO "); err != nil {
			return err
		}
		if err := w("250-mail.test\r\n250-STARTTLS\r\n250 OK\r\n"); err != nil {
			return err
		}
		if err := expect("STARTTLS"); err != nil {
			return err
		}
		return w("220 go ahead\r\n")
	case "ftp":
		if err := w("220 ftp ready\r\n"); err != nil {
			return err
		}
		if err := expect("AUTH TLS"); err != nil {
			return err
		}
		return w("234 AUTH TLS ok\r\n")
	case "imap":
		if err := w("* OK IMAP4rev2 ready\r\n"); err != nil {
			return err
		}
		if err := expect("a1 STARTTLS"); err != nil {
			return err
		}
		return w("* informational\r\na1 OK Begin TLS\r\n")
	case "pop3":
		if err := w("+OK POP3 ready\r\n"); err != nil {
			return err
		}
		if err := expect("STLS"); err != nil {
			return err
		}
		return w("+OK Begin TLS\r\n")
	case "ldap":
		req := make([]byte, 31)
		if _, err := io.ReadFull(c, req); err != nil {
			return err
		}
		if !strings.Contains(string(req), ldapStartTLSOID) {
			return errors.New("no StartTLS OID")
		}
		// LDAPMessage { messageID 1, ExtendedResponse { resultCode success, matchedDN "", diag "" } }
		return w(string([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}))
	case "postgres":
		req := make([]byte, 8)
		if _, err := io.ReadFull(c, req); err != nil {
			return err
		}
		return w("S")
	}
	return errors.New("unknown protocol")
}

func pipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	_ = a.SetDeadline(time.Now().Add(5 * time.Second))
	_ = b.SetDeadline(time.Now().Add(5 * time.Second))
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func TestStartTLS_Protocols(t *testing.T) {
	t.Parallel()
	for proto := range StartTLSPorts {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			client, server := pipePair(t)
			errc := make(chan error, 1)
			go func() { errc <- fakeStartTLSServer(server, proto) }()
			require.NoError(t, startTLS(client, proto))
			require.NoError(t, <-errc)
		})
	}
}

// scripted runs a server that sends replies in order. Line protocols: the first reply is the
// greeting and each later one answers one client line. LDAP and PostgreSQL: the client speaks
// first, then every reply is sent.
func scripted(t *testing.T, proto string, replies ...string) error {
	t.Helper()
	client, server := pipePair(t)
	go func() {
		defer server.Close()
		if proto == "ldap" || proto == "postgres" {
			buf := make([]byte, 64)
			_, _ = server.Read(buf)
			for _, rep := range replies {
				_, _ = server.Write([]byte(rep))
			}
			return
		}
		r := bufio.NewReader(server)
		for i, rep := range replies {
			if i > 0 {
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
			}
			if _, err := server.Write([]byte(rep)); err != nil {
				return
			}
		}
	}()
	return startTLS(client, proto)
}

func TestStartTLS_Refusals(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", maxLineLen+10) + "\r\n"
	cases := []struct {
		name, proto string
		replies     []string
		want        string
	}{
		{"smtp bad greeting", "smtp", []string{"554 go away\r\n"}, "replied 554"},
		{"smtp no ehlo", "smtp", []string{"220 hi\r\n", "500 no\r\n"}, "replied 500"},
		{"smtp starttls refused", "smtp", []string{"220 hi\r\n", "250 ok\r\n", "454 TLS not available\r\n"}, "replied 454"},
		{"smtp short reply", "smtp", []string{"22\r\n"}, "not a reply"},
		{"smtp not a code", "smtp", []string{"* OK imap\r\n"}, "not a reply"},
		{"smtp line too long", "smtp", []string{long}, "too long"},
		{"smtp closed", "smtp", nil, "EOF"},
		{"ftp refused", "ftp", []string{"220 hi\r\n", "502 no\r\n"}, "replied 502"},
		{"ftp closed", "ftp", nil, "EOF"},
		{"imap greeting", "imap", []string{"* BYE\r\n"}, "unexpected greeting"},
		{"imap refused", "imap", []string{"* OK hi\r\n", "a1 NO nope\r\n"}, "STARTTLS refused"},
		{"imap closed after", "imap", []string{"* OK hi\r\n"}, "closed pipe"},
		{"imap closed", "imap", nil, "EOF"},
		{"pop3 greeting", "pop3", []string{"-ERR\r\n"}, "unexpected greeting"},
		{"pop3 refused", "pop3", []string{"+OK hi\r\n", "-ERR no\r\n"}, "STLS refused"},
		{"pop3 closed after", "pop3", []string{"+OK hi\r\n"}, "closed pipe"},
		{"pop3 closed", "pop3", nil, "EOF"},
		{"postgres no ssl", "postgres", []string{"N"}, "does not support SSL"},
		{"postgres odd", "postgres", []string{"E"}, "unexpected reply"},
		{"postgres closed", "postgres", nil, "EOF"},
		{"ldap tag", "ldap", []string{"\x04\x00"}, "unexpected tag"},
		{"ldap refused", "ldap", []string{"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00"}, "resultCode 2"},
		{"ldap long form", "ldap", []string{"\x30\x81\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"}, ""},
		{"ldap length form", "ldap", []string{"\x30\x80"}, "unsupported length"},
		{"ldap huge", "ldap", []string{"\x30\x82\xff\xff"}, "too long"},
		{"ldap not extended", "ldap", []string{"\x30\x03\x02\x01\x01"}, "not an ExtendedResponse"},
		{"ldap bad code", "ldap", []string{"\x30\x07\x02\x01\x01\x78\x02\x04\x00"}, "malformed resultCode"},
		{"ldap closed", "ldap", nil, "EOF"},
		{"ldap truncated", "ldap", []string{"\x30\x0c\x02"}, "EOF"},
		{"ldap truncated length", "ldap", []string{"\x30\x81"}, "EOF"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := scripted(t, tc.proto, tc.replies...)
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestStartTLS_TooManyLines(t *testing.T) {
	t.Parallel()
	err := scripted(t, "smtp", strings.Repeat("220-x\r\n", maxLines+1))
	require.ErrorContains(t, err, "too many lines")
}

func TestStartTLS_Unknown(t *testing.T) {
	t.Parallel()
	client, _ := pipePair(t)
	require.ErrorContains(t, startTLS(client, "gopher"), "unsupported")
	require.Equal(t, strings.Repeat("a", 80)+"...", truncate(strings.Repeat("a", 100)))
}

// writeFails is a conn whose writes fail.
type writeFails struct{ net.Conn }

func (writeFails) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestStartTLS_WriteErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ proto, greeting string }{
		{"smtp", "220 hi\r\n"}, {"ftp", "220 hi\r\n"}, {"imap", "* OK hi\r\n"}, {"pop3", "+OK hi\r\n"}, {"ldap", ""}, {"postgres", ""},
	} {
		client, server := pipePair(t)
		go func() {
			if tc.greeting != "" {
				_, _ = server.Write([]byte(tc.greeting))
			}
		}()
		require.ErrorContains(t, startTLS(writeFails{client}, tc.proto), "write failed", tc.proto)
	}
}
