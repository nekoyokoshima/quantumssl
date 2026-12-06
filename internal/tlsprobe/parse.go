package tlsprobe

import (
	"bytes"
	"errors"
	"fmt"

	"golang.org/x/crypto/cryptobyte"
)

// helloRetryRandom is the ServerHello.random value that marks a HelloRetryRequest (RFC 9846 §4.1.3).
var helloRetryRandom = []byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

// ServerHello is a parsed ServerHello or HelloRetryRequest.
type ServerHello struct {
	LegacyVersion uint16
	// Version is the negotiated version: supported_versions when present, else LegacyVersion.
	Version     uint16
	Random      []byte
	SessionID   []byte
	Suite       uint16
	Compression uint8
	// HRR is set for a HelloRetryRequest.
	HRR bool
	// Group is the group named in key_share (the selected group in an HRR); HasGroup says
	// whether key_share was present.
	Group    uint16
	HasGroup bool
	// KeyShare is the server's key_share data in a ServerHello (empty in an HRR).
	KeyShare []byte
	// SecureRenegotiation is set when renegotiation_info is present (RFC 5746).
	SecureRenegotiation bool
	Extensions          []uint16
}

var errDecode = errors.New("malformed message")

// ParseServerHello parses a ServerHello (or HelloRetryRequest) body.
func ParseServerHello(body []byte) (*ServerHello, error) {
	s := cryptobyte.String(body)
	sh := &ServerHello{}
	var random, sid []byte
	if !s.ReadUint16(&sh.LegacyVersion) || !s.ReadBytes(&random, 32) ||
		!s.ReadUint8LengthPrefixed((*cryptobyte.String)(&sid)) || !s.ReadUint16(&sh.Suite) ||
		!s.ReadUint8(&sh.Compression) {
		return nil, fmt.Errorf("server hello: %w", errDecode)
	}
	if len(sid) > 32 {
		return nil, fmt.Errorf("server hello: session id of %d bytes", len(sid))
	}
	sh.Random, sh.SessionID = random, sid
	sh.HRR = bytes.Equal(random, helloRetryRandom)
	sh.Version = sh.LegacyVersion
	if s.Empty() {
		return sh, nil // no extensions (SSL 3.0, old TLS)
	}
	var exts cryptobyte.String
	if !s.ReadUint16LengthPrefixed(&exts) || !s.Empty() {
		return nil, fmt.Errorf("server hello: extensions: %w", errDecode)
	}
	seen := map[uint16]bool{}
	for !exts.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&typ) || !exts.ReadUint16LengthPrefixed(&data) {
			return nil, fmt.Errorf("server hello: extension: %w", errDecode)
		}
		if seen[typ] {
			return nil, fmt.Errorf("server hello: duplicate extension %d", typ)
		}
		seen[typ] = true
		sh.Extensions = append(sh.Extensions, typ)
		switch typ {
		case extSupportedVersions:
			if !data.ReadUint16(&sh.Version) || !data.Empty() {
				return nil, fmt.Errorf("server hello: supported_versions: %w", errDecode)
			}
		case extKeyShare:
			if !data.ReadUint16(&sh.Group) {
				return nil, fmt.Errorf("server hello: key_share: %w", errDecode)
			}
			sh.HasGroup = true
			if sh.HRR {
				if !data.Empty() {
					return nil, fmt.Errorf("server hello: HRR key_share: %w", errDecode)
				}
			} else if !data.Empty() {
				var ks []byte
				if !data.ReadUint16LengthPrefixed((*cryptobyte.String)(&ks)) || !data.Empty() || len(ks) == 0 {
					return nil, fmt.Errorf("server hello: key_share: %w", errDecode)
				}
				sh.KeyShare = ks
			}
		case extRenegotiationInfo:
			sh.SecureRenegotiation = true
		}
	}
	return sh, nil
}

// ParseHelloRetryRequest parses a HelloRetryRequest and fails for an ordinary ServerHello.
func ParseHelloRetryRequest(body []byte) (*ServerHello, error) {
	sh, err := ParseServerHello(body)
	if err != nil {
		return nil, err
	}
	if !sh.HRR {
		return nil, errors.New("not a HelloRetryRequest")
	}
	if sh.Version != VersionTLS13 {
		return nil, fmt.Errorf("HelloRetryRequest for version 0x%04x", sh.Version)
	}
	return sh, nil
}

// ServerKeyExchange is the part of a TLS 1.2 (or earlier) ServerKeyExchange the probe reads:
// the group, never the signature.
type ServerKeyExchange struct {
	// EC: CurveType 3 is named_curve; 1 and 2 are explicit curves (RFC 8422 §5.4).
	CurveType uint8
	Curve     uint16
	// DH parameters (DHE, anonymous DH).
	P, G []byte
	// RSA export: the temporary modulus.
	RSAModulus []byte
}

// ParseServerKeyExchange parses a ServerKeyExchange for a suite key exchange kind
// (rules.SuiteKex*): ecdhe/ecdh_anon, dhe/dh_anon and their export forms, or rsa_export.
func ParseServerKeyExchange(body []byte, kex string) (*ServerKeyExchange, error) {
	s := cryptobyte.String(body)
	ske := &ServerKeyExchange{}
	switch kex {
	case "ecdhe", "ecdh_anon":
		if !s.ReadUint8(&ske.CurveType) {
			return nil, fmt.Errorf("server key exchange: %w", errDecode)
		}
		if ske.CurveType != 3 {
			return ske, nil // explicit curve: classified as "other curve"
		}
		var point []byte
		if !s.ReadUint16(&ske.Curve) || !s.ReadUint8LengthPrefixed((*cryptobyte.String)(&point)) || len(point) == 0 {
			return nil, fmt.Errorf("server key exchange: named curve: %w", errDecode)
		}
	case "dhe", "dh_anon", "dhe_export", "dh_anon_export":
		var ys []byte
		if !s.ReadUint16LengthPrefixed((*cryptobyte.String)(&ske.P)) || !s.ReadUint16LengthPrefixed((*cryptobyte.String)(&ske.G)) ||
			!s.ReadUint16LengthPrefixed((*cryptobyte.String)(&ys)) || len(ske.P) == 0 || len(ske.G) == 0 {
			return nil, fmt.Errorf("server key exchange: DH parameters: %w", errDecode)
		}
	case "rsa_export":
		var exp []byte
		if !s.ReadUint16LengthPrefixed((*cryptobyte.String)(&ske.RSAModulus)) || !s.ReadUint16LengthPrefixed((*cryptobyte.String)(&exp)) || len(ske.RSAModulus) == 0 {
			return nil, fmt.Errorf("server key exchange: RSA parameters: %w", errDecode)
		}
	default:
		return nil, fmt.Errorf("server key exchange: unexpected for key exchange %q", kex)
	}
	return ske, nil
}

// ParseCertificateMsg parses a TLS 1.2 (or SSL 3.0) Certificate message into DER certificates.
func ParseCertificateMsg(body []byte) ([][]byte, error) {
	s := cryptobyte.String(body)
	var list cryptobyte.String
	if !s.ReadUint24LengthPrefixed(&list) || !s.Empty() {
		return nil, fmt.Errorf("certificate: %w", errDecode)
	}
	var out [][]byte
	for !list.Empty() {
		var der []byte
		if !list.ReadUint24LengthPrefixed((*cryptobyte.String)(&der)) || len(der) == 0 {
			return nil, fmt.Errorf("certificate: entry: %w", errDecode)
		}
		if len(out) == maxChainCerts {
			return nil, fmt.Errorf("certificate: more than %d certificates", maxChainCerts)
		}
		out = append(out, der)
	}
	return out, nil
}
