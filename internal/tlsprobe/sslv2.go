package tlsprobe

import (
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/cryptobyte"
)

// SSL 2.0 (draft-hickman-netscape-ssl-00, 1995). No OpenSSL since 1.1.0 can serve it, so the
// parser is tested on hand-built bytes (DECISIONS D-073).

const (
	sslv2ClientHello uint8 = 1
	sslv2ServerHello uint8 = 4
	maxSSLv2Record         = 1 << 15
)

// sslv2Ciphers are the seven SSL 2.0 cipher kinds, mapped to rules.yaml cipher IDs. RC2 has no
// rules row and is reported as unrecognised (D-054); any SSL 2.0 server is F under R1 anyway.
var sslv2Ciphers = map[uint32]string{
	0x010080: "RC4",
	0x020080: "EXPORT",
	0x030080: "RC2",
	0x040080: "EXPORT",
	0x050080: "IDEA",
	0x060040: "DES",
	0x0700C0: "3DES-EDE",
}

// sslv2Specs are the seven SSL 2.0 cipher kinds offered.
var sslv2Specs = [7]uint32{0x010080, 0x020080, 0x030080, 0x040080, 0x050080, 0x060040, 0x0700C0}

// The CLIENT-HELLO has a fixed size: type, version, three lengths, seven 3-byte specs and a
// 16-byte challenge.
const (
	sslv2SpecsLen     = 7 * 3
	sslv2ChallengeLen = 16
	sslv2HelloLen     = 1 + 2 + 2 + 2 + 2 + sslv2SpecsLen + sslv2ChallengeLen
)

// sslv2ClientHelloRecord builds an SSL 2.0 CLIENT-HELLO offering every SSL 2.0 cipher kind.
func sslv2ClientHelloRecord(challenge [sslv2ChallengeLen]byte) []byte {
	var b cryptobyte.Builder
	b.AddUint16(0x8000 | sslv2HelloLen) // two-byte record header
	b.AddUint8(sslv2ClientHello)
	b.AddUint16(VersionSSL2)
	b.AddUint16(sslv2SpecsLen)
	b.AddUint16(0) // session id length
	b.AddUint16(sslv2ChallengeLen)
	for _, s := range sslv2Specs {
		b.AddUint24(s)
	}
	b.AddBytes(challenge[:])
	return b.BytesOrPanic()
}

// SSLv2ServerHello is a parsed SSL 2.0 SERVER-HELLO.
type SSLv2ServerHello struct {
	Version     uint16
	CipherSpecs []uint32
	Certificate []byte
}

// ParseSSLv2ServerHello parses a SERVER-HELLO message body (the record header removed).
func ParseSSLv2ServerHello(msg []byte) (*SSLv2ServerHello, error) {
	s := cryptobyte.String(msg)
	var typ, hit, certType uint8
	var certLen, specLen, connIDLen uint16
	sh := &SSLv2ServerHello{}
	if !s.ReadUint8(&typ) || !s.ReadUint8(&hit) || !s.ReadUint8(&certType) || !s.ReadUint16(&sh.Version) ||
		!s.ReadUint16(&certLen) || !s.ReadUint16(&specLen) || !s.ReadUint16(&connIDLen) {
		return nil, fmt.Errorf("sslv2 server hello: %w", errDecode)
	}
	if typ != sslv2ServerHello {
		return nil, fmt.Errorf("sslv2: message type %d, want SERVER-HELLO", typ)
	}
	if specLen%3 != 0 || connIDLen < 16 || connIDLen > 32 {
		return nil, fmt.Errorf("sslv2 server hello: lengths: %w", errDecode)
	}
	var specs, connID []byte
	if !s.ReadBytes(&sh.Certificate, int(certLen)) || !s.ReadBytes(&specs, int(specLen)) || !s.ReadBytes(&connID, int(connIDLen)) {
		return nil, fmt.Errorf("sslv2 server hello: body: %w", errDecode)
	}
	for i := 0; i < len(specs); i += 3 {
		sh.CipherSpecs = append(sh.CipherSpecs, uint32(specs[i])<<16|uint32(specs[i+1])<<8|uint32(specs[i+2]))
	}
	return sh, nil
}

var errNotSSLv2 = errors.New("not an SSL 2.0 record")

// readSSLv2Record reads one SSL 2.0 record with a two-byte header.
func readSSLv2Record(r *recordReader) ([]byte, error) {
	var hdr [2]byte
	if err := r.readFull(hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0]&0x80 == 0 {
		return nil, errNotSSLv2 // a TLS alert or a three-byte SSL 2.0 header: not a SERVER-HELLO
	}
	n := int(hdr[0]&0x7f)<<8 | int(hdr[1])
	if n == 0 || n > maxSSLv2Record {
		return nil, fmt.Errorf("sslv2 record length %d out of range", n)
	}
	body := make([]byte, n)
	if err := r.readFull(body); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, fmt.Errorf("sslv2: %w", err)
		}
		return nil, err
	}
	return body, nil
}
