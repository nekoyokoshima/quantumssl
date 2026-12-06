// Package tlsprobe enumerates what a TLS server accepts by sending hand-built ClientHello
// messages and reading only the server's first flight (SPEC §8.1). It never completes a
// handshake with a raw hello; the only full handshake is the crypto/tls one used to collect the
// certificate chain, with verification done separately in internal/certs.
package tlsprobe

import (
	"errors"
	"fmt"
	"io"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
)

// Record content types (RFC 9846 §5.1).
const (
	recordChangeCipherSpec uint8 = 20
	recordAlert            uint8 = 21
	recordHandshake        uint8 = 22
	recordApplicationData  uint8 = 23
)

// Handshake message types.
const (
	typeClientHello       uint8 = 1
	typeServerHello       uint8 = 2
	typeNewSessionTicket  uint8 = 4
	typeCertificate       uint8 = 11
	typeServerKeyExchange uint8 = 12
	typeServerHelloDone   uint8 = 14
)

// Protocol versions.
const (
	VersionSSL2  uint16 = 0x0002
	VersionSSL3  uint16 = 0x0300
	VersionTLS10 uint16 = 0x0301
	VersionTLS11 uint16 = 0x0302
	VersionTLS12 uint16 = 0x0303
	VersionTLS13 uint16 = 0x0304
)

// Limits on what a server may send. A hostile server must not make the probe allocate without
// bound or wait forever (the per-connection deadline covers time).
const (
	maxRecordLen    = 16384 + 2048 // RFC 9846 allows 2^14 + 2048 for ciphertext
	maxHandshakeLen = 1 << 17      // 128 KiB: long certificate chains
	maxConnRead     = 1 << 19      // 512 KiB read per connection
	maxChainCerts   = 20
)

// ProtocolID returns the rules.yaml identifier for a version ("tls1.2"), or "" if unknown.
func ProtocolID(v uint16) string {
	switch v {
	case VersionSSL2:
		return algo.SSL2
	case VersionSSL3:
		return algo.SSL3
	case VersionTLS10:
		return algo.TLS10
	case VersionTLS11:
		return algo.TLS11
	case VersionTLS12:
		return algo.TLS12
	case VersionTLS13:
		return algo.TLS13
	}
	return ""
}

// Alert descriptions used by the probe (RFC 9846 §6, RFC 7507).
const (
	AlertHandshakeFailure     uint8 = 40
	AlertIllegalParameter     uint8 = 47
	AlertProtocolVersion      uint8 = 70
	AlertInappropriateFallbck uint8 = 86
)

var alertNames = map[uint8]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
	40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error",
	51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
	86: "inappropriate_fallback", 109: "missing_extension", 110: "unsupported_extension",
	112: "unrecognized_name", 120: "no_application_protocol",
}

// Alert is a TLS alert received from the server.
type Alert struct {
	Level       uint8
	Description uint8
}

func (a *Alert) Error() string {
	name, ok := alertNames[a.Description]
	if !ok {
		name = fmt.Sprintf("alert %d", a.Description)
	}
	return "server sent " + name
}

// ParseAlert parses the body of an alert record.
func ParseAlert(b []byte) (*Alert, error) {
	if len(b) != 2 {
		return nil, fmt.Errorf("alert: %d bytes, want 2", len(b))
	}
	if b[0] != 1 && b[0] != 2 {
		return nil, fmt.Errorf("alert: invalid level %d", b[0])
	}
	return &Alert{Level: b[0], Description: b[1]}, nil
}

var (
	errUnexpectedRecord = errors.New("unexpected record type")
	errTooLarge         = errors.New("server sent more data than the probe accepts")
)

// recordReader reads TLS records from a connection with size limits.
type recordReader struct {
	r     io.Reader
	total int
}

func (rr *recordReader) readFull(b []byte) error {
	if rr.total+len(b) > maxConnRead {
		return errTooLarge
	}
	_, err := io.ReadFull(rr.r, b)
	rr.total += len(b)
	return err
}

// next returns the next record's type and body.
func (rr *recordReader) next() (uint8, []byte, error) {
	var hdr [5]byte
	if err := rr.readFull(hdr[:]); err != nil {
		return 0, nil, err
	}
	typ := hdr[0]
	if typ < recordChangeCipherSpec || typ > recordApplicationData || hdr[1] != 3 {
		return 0, nil, fmt.Errorf("not a TLS record (header % x)", hdr[:3])
	}
	n := int(hdr[3])<<8 | int(hdr[4])
	if n == 0 || n > maxRecordLen {
		return 0, nil, fmt.Errorf("record length %d out of range", n)
	}
	body := make([]byte, n)
	if err := rr.readFull(body); err != nil {
		return 0, nil, err
	}
	return typ, body, nil
}

// handshakeReader reassembles handshake messages that span records. An alert record is
// returned as an *Alert error.
type handshakeReader struct {
	rr  *recordReader
	buf []byte
}

func (h *handshakeReader) next() (uint8, []byte, error) {
	for {
		if len(h.buf) >= 4 {
			n := int(h.buf[1])<<16 | int(h.buf[2])<<8 | int(h.buf[3])
			if n > maxHandshakeLen {
				return 0, nil, fmt.Errorf("handshake message of %d bytes", n)
			}
			if len(h.buf) >= 4+n {
				typ, body := h.buf[0], h.buf[4:4+n:4+n]
				h.buf = h.buf[4+n:]
				return typ, body, nil
			}
		}
		typ, body, err := h.rr.next()
		if err != nil {
			return 0, nil, err
		}
		switch typ {
		case recordHandshake:
			h.buf = append(h.buf, body...)
		case recordAlert:
			a, err := ParseAlert(body)
			if err != nil {
				return 0, nil, err
			}
			return 0, nil, a
		default:
			return 0, nil, errUnexpectedRecord
		}
	}
}
