package tlsprobe

import (
	"golang.org/x/crypto/cryptobyte"
)

// Extension code points (IANA TLS ExtensionType Values).
const (
	extServerName          uint16 = 0
	extSupportedGroups     uint16 = 10
	extECPointFormats      uint16 = 11
	extSignatureAlgorithms uint16 = 13
	extPadding             uint16 = 21
	extExtendedMS          uint16 = 23
	extEarlyData           uint16 = 42
	extSupportedVersions   uint16 = 43
	extPSKModes            uint16 = 45
	extKeyShare            uint16 = 51
	extRenegotiationInfo   uint16 = 0xff01
)

// Signalling cipher suite values.
const (
	suiteEmptyRenegotiationSCSV uint16 = 0x00FF
	suiteFallbackSCSV           uint16 = 0x5600
)

// DefaultSignatureSchemes is every scheme a probe offers, ML-DSA first (SPEC §8.1; D-071): the
// probe must not be refused for lack of a scheme, including legacy SHA-1 and DSA schemes on old
// servers. Code points from the IANA TLS SignatureScheme registry (D-011).
var DefaultSignatureSchemes = []uint16{
	0x0906, 0x0905, 0x0904, // mldsa87, mldsa65, mldsa44
	0x0807, 0x0808, // ed25519, ed448
	0x0503, 0x0603, 0x0403, // ecdsa_secp384r1_sha384, secp521r1_sha512, secp256r1_sha256
	0x0805, 0x0806, 0x0804, // rsa_pss_rsae_sha384/512/256
	0x080a, 0x080b, 0x0809, // rsa_pss_pss_sha384/512/256
	0x0501, 0x0601, 0x0401, // rsa_pkcs1_sha384/512/256
	0x081b, 0x081c, 0x081a, // ecdsa_brainpool*tls13
	0x0911, 0x0912, 0x0913, 0x0914, 0x0915, 0x0916, 0x0917, 0x0918, 0x0919, 0x091a, 0x091b, 0x091c, // slh-dsa
	0x0303, 0x0301, 0x0302, // sha224 ecdsa, rsa, dsa
	0x0203, 0x0201, 0x0202, // sha1 ecdsa, rsa, dsa
	0x0402, 0x0502, 0x0602, // dsa sha256/384/512
}

// KeyShareEntry is one client key share (RFC 9846 §4.2.8).
type KeyShareEntry struct {
	Group uint16
	Data  []byte
}

// ClientHello describes a hand-built ClientHello.
type ClientHello struct {
	// Version is legacy_version; RecordVersion is the record-layer version (0x0300 for SSL 3.0,
	// 0x0301 otherwise).
	Version       uint16
	RecordVersion uint16
	Random        []byte // 32 bytes
	SessionID     []byte // 0 or 32 bytes
	Suites        []uint16
	Compression   []uint8 // nil means [null]
	ServerName    string
	Groups        []uint16
	// KeyShare adds a key_share extension. With no Shares it carries an empty client_shares
	// list, which makes a server answer with a HelloRetryRequest naming its group (SPEC §8.1).
	KeyShare          bool
	Shares            []KeyShareEntry
	SupportedVersions []uint16
	SigAlgs           []uint16
	// Legacy adds ec_point_formats, renegotiation_info and extended_master_secret.
	Legacy bool
	// Pad adds a padding extension so the hello is at least 512 bytes, avoiding servers that
	// hang on hellos of 256 to 511 bytes (RFC 7685 §1).
	Pad bool
}

// Marshal returns the handshake message (type, length and body).
func (c *ClientHello) Marshal() []byte {
	body := c.body(0)
	if c.Pad && len(body)+4 < 512 {
		pad := 512 - (len(body) + 4) - 4
		if pad < 0 {
			pad = 0
		}
		body = c.body(pad + 1) // +1: body() uses pad-1 as the length (0 means none)
	}
	var b cryptobyte.Builder
	b.AddUint8(typeClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(body) })
	return b.BytesOrPanic()
}

func (c *ClientHello) body(pad int) []byte {
	var b cryptobyte.Builder
	b.AddUint16(c.Version)
	random := c.Random
	if len(random) != 32 {
		random = make([]byte, 32)
	}
	b.AddBytes(random)
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c.SessionID) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		for _, s := range c.Suites {
			b.AddUint16(s)
		}
	})
	comp := c.Compression
	if comp == nil {
		comp = []uint8{0}
	}
	b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(comp) })
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		ext := func(typ uint16, f func(*cryptobyte.Builder)) {
			b.AddUint16(typ)
			b.AddUint16LengthPrefixed(f)
		}
		if c.ServerName != "" {
			ext(extServerName, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddUint8(0) // host_name
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(c.ServerName)) })
				})
			})
		}
		if len(c.Groups) > 0 {
			ext(extSupportedGroups, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, g := range c.Groups {
						b.AddUint16(g)
					}
				})
			})
		}
		if c.Legacy {
			ext(extECPointFormats, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(0) }) // uncompressed
			})
			ext(extRenegotiationInfo, func(b *cryptobyte.Builder) { b.AddUint8(0) })
			ext(extExtendedMS, func(*cryptobyte.Builder) {})
		}
		if len(c.SigAlgs) > 0 {
			ext(extSignatureAlgorithms, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, s := range c.SigAlgs {
						b.AddUint16(s)
					}
				})
			})
		}
		if len(c.SupportedVersions) > 0 {
			ext(extSupportedVersions, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, v := range c.SupportedVersions {
						b.AddUint16(v)
					}
				})
			})
			ext(extPSKModes, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint8(1) }) // psk_dhe_ke
			})
		}
		if c.KeyShare {
			ext(extKeyShare, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, ks := range c.Shares {
						b.AddUint16(ks.Group)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(ks.Data) })
					}
				})
			})
		}
		if pad > 0 {
			ext(extPadding, func(b *cryptobyte.Builder) { b.AddBytes(make([]byte, pad-1)) })
		}
	})
	return b.BytesOrPanic()
}

// Record wraps the ClientHello in a handshake record.
func (c *ClientHello) Record() []byte {
	rv := c.RecordVersion
	if rv == 0 {
		rv = VersionTLS10
	}
	var b cryptobyte.Builder
	b.AddUint8(recordHandshake)
	b.AddUint16(rv)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(c.Marshal()) })
	return b.BytesOrPanic()
}
