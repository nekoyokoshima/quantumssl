// Package testkeys generates private keys in every format the portal must refuse (SPEC §9.3,
// plan §5 and §15, G15), and certificates to mix them with. Everything is generated at run time;
// no key is ever committed (spec/TESTING.md §6). Only tests import this package.
package testkeys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/ssh"
	"software.sslmate.com/src/go-pkcs12"
)

// Sample is one input in one format.
type Sample struct {
	Name string
	Data []byte
}

// Set holds generated keys and a self-signed certificate.
type Set struct {
	RSA     *rsa.PrivateKey
	EC      *ecdsa.PrivateKey
	Ed25519 ed25519.PrivateKey
	Cert    *x509.Certificate
	CertDER []byte
	CertPEM []byte
}

// The validity of the generated certificate.
var (
	certNotBefore = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	certNotAfter  = time.Date(2036, 1, 1, 0, 0, 0, 0, time.UTC)
)

// New generates the keys and a self-signed P-256 certificate.
func New(t testing.TB) *Set {
	t.Helper()
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	ek, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(t, err)
	_, edk, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	// Fixed dates, never the real clock (D-118): the tests behave the same whenever they run, and
	// the certificate is valid on the test servers' injected clock (5 December 2026).
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "upload.test"},
		DNSNames: []string{"upload.test"}, NotBefore: certNotBefore, NotAfter: certNotAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &ek.PublicKey, ek)
	must(t, err)
	c, err := x509.ParseCertificate(der)
	must(t, err)
	return &Set{RSA: rk, EC: ek, Ed25519: edk, Cert: c, CertDER: der,
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

// oidMLDSA87 is id-ml-dsa-87 (NIST CSOR, RFC 9881).
var oidMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}

type pkcs8 struct {
	Version int
	Algo    pkix.AlgorithmIdentifier
	Key     []byte
}

type encryptedPKCS8 struct {
	Algo pkix.AlgorithmIdentifier
	Data []byte
}

// Keys returns every private-key encoding the portal must refuse, alone and mixed with
// certificates. The DER forms are raw, as a .der or .key file would be.
func (s *Set) Keys(t testing.TB) []Sample {
	t.Helper()
	pkcs1 := x509.MarshalPKCS1PrivateKey(s.RSA)
	sec1, err := x509.MarshalECPrivateKey(s.EC)
	must(t, err)
	p8, err := x509.MarshalPKCS8PrivateKey(s.EC)
	must(t, err)
	p8ed, err := x509.MarshalPKCS8PrivateKey(s.Ed25519)
	must(t, err)
	_, mk, err := mldsa87.GenerateKey(rand.Reader)
	must(t, err)
	seed, err := mk.MarshalBinary()
	must(t, err)
	octet, err := asn1.Marshal(seed)
	must(t, err)
	p8ml, err := asn1.Marshal(pkcs8{Version: 0, Algo: pkix.AlgorithmIdentifier{Algorithm: oidMLDSA87}, Key: octet})
	must(t, err)
	enc, err := asn1.Marshal(encryptedPKCS8{Algo: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, Data: make([]byte, 64)})
	must(t, err)
	sshBlock, err := ssh.MarshalPrivateKey(crypto.PrivateKey(s.Ed25519), "")
	must(t, err)
	p12, err := pkcs12.Modern.Encode(s.EC, s.Cert, nil, "secret")
	must(t, err)
	p12empty, err := pkcs12.Modern.Encode(s.EC, s.Cert, nil, "")
	must(t, err)
	raw, err := s.EC.Bytes()
	must(t, err)
	d := base64.RawURLEncoding.EncodeToString(raw)
	jwk, err := json.Marshal(map[string]string{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA", "d": d})
	must(t, err)
	jwks := []byte(`{"keys": [ {"kty": "RSA", "n": "AQAB", "e": "AQAB", "d" : "AQAB"} ]}`)
	oct := []byte(`{"kty":"oct","k":"c2VjcmV0"}`)
	ppk := []byte("PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\nPublic-Lines: 2\nAAAA\nAAAA\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: 00\n")
	wrap := func(b []byte) []byte {
		e := base64.StdEncoding.EncodeToString(b)
		var out []byte
		for len(e) > 64 {
			out = append(append(out, e[:64]...), '\n')
			e = e[64:]
		}
		return append(append(out, e...), '\n')
	}
	sshBody := sshBlock.Bytes
	return []Sample{
		{"PEM PKCS#1", pemOf("RSA PRIVATE KEY", pkcs1)},
		{"PEM SEC1", pemOf("EC PRIVATE KEY", sec1)},
		{"PEM PKCS#8", pemOf("PRIVATE KEY", p8)},
		{"PEM encrypted PKCS#8", pemOf("ENCRYPTED PRIVATE KEY", enc)},
		{"PEM OpenSSH", pem.EncodeToMemory(sshBlock)},
		{"PEM Ed25519 PKCS#8", pemOf("PRIVATE KEY", p8ed)},
		{"PEM ML-DSA-87 PKCS#8", pemOf("PRIVATE KEY", p8ml)},
		{"PEM block with a neutral type", pemOf("DATA", p8)},
		{"DER PKCS#1", pkcs1},
		{"DER SEC1", sec1},
		{"DER PKCS#8", p8},
		{"DER encrypted PKCS#8", enc},
		{"DER ML-DSA-87 PKCS#8", p8ml},
		{"PKCS#12 with a password", p12},
		{"PKCS#12 without a password", p12empty},
		{"PuTTY PPK", ppk},
		{"JWK EC private", jwk},
		{"JWK set RSA private", jwks},
		{"JWK symmetric", oct},
		{"bare base64 PKCS#8", wrap(p8)},
		{"bare base64url PKCS#8", []byte(base64.RawURLEncoding.EncodeToString(p8))},
		{"bare base64 PKCS#12", wrap(p12)},
		{"bare base64 PKCS#1", []byte(base64.StdEncoding.EncodeToString(pkcs1))},
		{"bare base64 OpenSSH body", wrap(sshBody)},
		{"key after a certificate", append(append([]byte{}, s.CertPEM...), pemOf("PRIVATE KEY", p8)...)},
		{"key between two certificates", append(append(append([]byte{}, s.CertPEM...), pemOf("EC PRIVATE KEY", sec1)...), s.CertPEM...)},
	}
}

// Certificates returns inputs that hold no private key (must not be refused as keys).
func (s *Set) Certificates() []Sample {
	jwkPublic, _ := json.Marshal(map[string]string{"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"})
	return []Sample{
		{"PEM certificate", s.CertPEM},
		{"DER certificate", s.CertDER},
		{"bare base64 certificate", []byte(base64.StdEncoding.EncodeToString(s.CertDER))},
		{"public JWK", jwkPublic},
		{"text", []byte("hello world, this is not a key at all")},
		{"public key PEM", pemOf("PUBLIC KEY", mustPub(s))},
	}
}

func mustPub(s *Set) []byte {
	b, err := x509.MarshalPKIXPublicKey(&s.EC.PublicKey)
	if err != nil {
		panic(err)
	}
	return b
}
