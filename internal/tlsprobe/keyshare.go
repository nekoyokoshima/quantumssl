package tlsprobe

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
)

// Group code points the probe's own TLS 1.3 handshake can compute (D-077). Layouts and
// component order from RFC 10024 §3 (docs/references.md §2): X25519MLKEM768 puts ML-KEM first;
// the SecP*MLKEM* hybrids put the ECDH point first. The shared secret concatenates the
// components in the same order.
const (
	groupSecp256r1          uint16 = 0x0017
	groupSecp384r1          uint16 = 0x0018
	groupSecp521r1          uint16 = 0x0019
	groupX25519             uint16 = 0x001D
	groupMLKEM512           uint16 = 0x0200
	groupMLKEM768           uint16 = 0x0201
	groupMLKEM1024          uint16 = 0x0202
	groupSecP256r1MLKEM768  uint16 = 0x11EB
	groupX25519MLKEM768     uint16 = 0x11EC
	groupSecP384r1MLKEM1024 uint16 = 0x11ED
)

// computableGroups lists the groups in the order the probe prefers them.
var computableGroups = []uint16{
	groupMLKEM1024, groupSecP384r1MLKEM1024, groupMLKEM768, groupX25519MLKEM768, groupSecP256r1MLKEM768,
	groupMLKEM512, groupSecp384r1, groupSecp521r1, groupX25519, groupSecp256r1,
}

// kemPart is one component of a key share.
type kemPart interface {
	share() []byte
	// shared consumes the server's component and returns the shared secret.
	shared(server []byte) ([]byte, error)
	serverLen() int
}

type ecdhPart struct {
	priv *ecdh.PrivateKey
	slen int
}

func (e *ecdhPart) share() []byte  { return e.priv.PublicKey().Bytes() }
func (e *ecdhPart) serverLen() int { return e.slen }
func (e *ecdhPart) shared(server []byte) ([]byte, error) {
	pub, err := e.priv.Curve().NewPublicKey(server)
	if err != nil {
		return nil, err
	}
	return e.priv.ECDH(pub)
}

func newECDH(c ecdh.Curve, rand io.Reader, slen int) (*ecdhPart, error) {
	k, err := c.GenerateKey(rand)
	if err != nil {
		return nil, err
	}
	return &ecdhPart{priv: k, slen: slen}, nil
}

type mlkem768Part struct{ dk *mlkem.DecapsulationKey768 }

func (m *mlkem768Part) share() []byte  { return m.dk.EncapsulationKey().Bytes() }
func (m *mlkem768Part) serverLen() int { return mlkem.CiphertextSize768 }
func (m *mlkem768Part) shared(ct []byte) ([]byte, error) {
	return m.dk.Decapsulate(ct)
}

type mlkem1024Part struct{ dk *mlkem.DecapsulationKey1024 }

func (m *mlkem1024Part) share() []byte  { return m.dk.EncapsulationKey().Bytes() }
func (m *mlkem1024Part) serverLen() int { return mlkem.CiphertextSize1024 }
func (m *mlkem1024Part) shared(ct []byte) ([]byte, error) {
	return m.dk.Decapsulate(ct)
}

type mlkem512Part struct {
	pk, sk []byte
}

func (m *mlkem512Part) share() []byte  { return m.pk }
func (m *mlkem512Part) serverLen() int { return mlkem512.CiphertextSize }
func (m *mlkem512Part) shared(ct []byte) ([]byte, error) {
	sch := mlkem512.Scheme()
	sk, err := sch.UnmarshalBinaryPrivateKey(m.sk)
	if err != nil {
		return nil, err
	}
	return sch.Decapsulate(sk, ct)
}

func newMLKEM512(rand io.Reader) (*mlkem512Part, error) {
	seed := make([]byte, mlkem512.Scheme().SeedSize())
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, err
	}
	pk, sk := mlkem512.Scheme().DeriveKeyPair(seed)
	pkb, err := pk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	skb, err := sk.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &mlkem512Part{pk: pkb, sk: skb}, nil
}

// keyShare is a client key share for one group: one or two components.
type keyShare struct {
	group uint16
	parts []kemPart
}

func (k *keyShare) data() []byte {
	var out []byte
	for _, p := range k.parts {
		out = append(out, p.share()...)
	}
	return out
}

// shared splits the server's key share into components and concatenates the secrets.
func (k *keyShare) shared(server []byte) ([]byte, error) {
	want := 0
	for _, p := range k.parts {
		want += p.serverLen()
	}
	if len(server) != want {
		return nil, fmt.Errorf("server key share for 0x%04x is %d bytes, want %d", k.group, len(server), want)
	}
	var out []byte
	for _, p := range k.parts {
		ss, err := p.shared(server[:p.serverLen()])
		if err != nil {
			return nil, err
		}
		out = append(out, ss...)
		server = server[p.serverLen():]
	}
	return out, nil
}

var errGroupNotComputable = errors.New("group not supported by the probe's own handshake")

// newKeyShare generates a key share for a group.
func newKeyShare(group uint16, rand io.Reader) (*keyShare, error) {
	ec := func(c ecdh.Curve, slen int) (kemPart, error) { return newECDH(c, rand, slen) }
	m768 := func() (kemPart, error) {
		dk, err := mlkem.GenerateKey768()
		return &mlkem768Part{dk: dk}, err
	}
	m1024 := func() (kemPart, error) {
		dk, err := mlkem.GenerateKey1024()
		return &mlkem1024Part{dk: dk}, err
	}
	var builders []func() (kemPart, error)
	switch group {
	case groupX25519:
		builders = append(builders, func() (kemPart, error) { return ec(ecdh.X25519(), 32) })
	case groupSecp256r1:
		builders = append(builders, func() (kemPart, error) { return ec(ecdh.P256(), 65) })
	case groupSecp384r1:
		builders = append(builders, func() (kemPart, error) { return ec(ecdh.P384(), 97) })
	case groupSecp521r1:
		builders = append(builders, func() (kemPart, error) { return ec(ecdh.P521(), 133) })
	case groupMLKEM512:
		builders = append(builders, func() (kemPart, error) { return newMLKEM512(rand) })
	case groupMLKEM768:
		builders = append(builders, m768)
	case groupMLKEM1024:
		builders = append(builders, m1024)
	case groupX25519MLKEM768:
		builders = append(builders, m768, func() (kemPart, error) { return ec(ecdh.X25519(), 32) })
	case groupSecP256r1MLKEM768:
		builders = append(builders, func() (kemPart, error) { return ec(ecdh.P256(), 65) }, m768)
	case groupSecP384r1MLKEM1024:
		builders = append(builders, func() (kemPart, error) { return ec(ecdh.P384(), 97) }, m1024)
	default:
		return nil, errGroupNotComputable
	}
	ks := &keyShare{group: group}
	for _, b := range builders {
		p, err := b()
		if err != nil {
			return nil, err
		}
		ks.parts = append(ks.parts, p)
	}
	return ks, nil
}
