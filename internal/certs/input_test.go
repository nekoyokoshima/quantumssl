package certs_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"software.sslmate.com/src/go-pkcs12"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

var cliOpts = certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, MaxCerts: certs.CLIMaxCerts}
var portalOpts = certs.ParseOptions{MaxBytes: certs.PortalMaxBytes, MaxCerts: certs.PortalMaxCerts, RejectPrivateKeys: true}

// genKeyMaterial makes a throwaway EC key and self-signed certificate in memory. Keys are
// never written to disk (spec/TESTING.md §6).
func genKeyMaterial(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "k"}, NotBefore: testNow, NotAfter: testNow.Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return k, c
}

func TestParseBytes_Formats(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file string
		want       int
	}{
		{"input/PEM chain", "mldsa87.pem", 2},
		{"input/DER single", "mldsa87-leaf.der", 1},
		{"input/PKCS7 DER", "mldsa87-chain.p7b", 2},
		{"input/PEM roots", "roots.pem", 12},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			b, err := certs.ParseBytes(c.file, fixture(t, c.file), cliOpts)
			require.NoError(t, err)
			assert.Len(t, b.DER, c.want)
			assert.False(t, b.PrivateKeyFound)
		})
	}

	p7 := pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: fixture(t, "mldsa87-chain.p7b")})
	b, err := certs.ParseBytes("p7.pem", p7, cliOpts)
	require.NoError(t, err)
	assert.Len(t, b.DER, 2, "PEM-wrapped PKCS#7")

	mixed := append(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{1}}), fixture(t, "p384.pem")...)
	mixed = append(mixed, pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: []byte{0x30, 0x00}})...)
	b, err = certs.ParseBytes("mixed.pem", mixed, cliOpts)
	require.NoError(t, err)
	assert.Len(t, b.DER, 2)
	notes := strings.Join(b.Notes, "\n")
	assert.Contains(t, notes, "Skipped a PEM block of type X509 CRL")
	assert.Contains(t, notes, "Skipped a PKCS#7 block")
}

func TestParseBytes_Limits(t *testing.T) {
	t.Parallel()
	big := bytes.Repeat([]byte("A"), certs.PortalMaxBytes+1)
	_, err := certs.ParseBytes("big", big, portalOpts)
	require.ErrorContains(t, err, "the limit is")

	_, err = certs.ParseBytes("many.pem", append(fixture(t, "roots.pem"), fixture(t, "p384.pem")...), portalOpts)
	require.ErrorContains(t, err, "14 certificates, the limit is 10")

	_, err = certs.ParseBytes("empty.pem", []byte("-----BEGIN NOTHING-----\nAA==\n-----END NOTHING-----\n"), cliOpts)
	require.ErrorIs(t, err, certs.ErrNoCertificates)

	_, err = certs.ParseBytes("junk", []byte{0x01, 0x02}, cliOpts)
	require.ErrorIs(t, err, certs.ErrNoCertificates)

	_, err = certs.ParseBytes("badp7", []byte{0x30, 0x0b, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}, cliOpts)
	require.ErrorContains(t, err, "malformed PKCS#7")
}

// TestPrivateKeys: the portal rejects every private-key encoding; the CLI skips the key and
// says so. Keys are generated in memory.
func TestPrivateKeys(t *testing.T) {
	t.Parallel()
	ek, cert := genKeyMaterial(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(ek)
	require.NoError(t, err)
	sec1, err := x509.MarshalECPrivateKey(ek)
	require.NoError(t, err)
	pkcs1 := x509.MarshalPKCS1PrivateKey(rk)
	encPKCS8, err := asn1.Marshal(struct {
		Alg  pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}}, []byte("ciphertext")})
	require.NoError(t, err)
	p12, err := pkcs12.Modern.Encode(ek, cert, nil, "pw")
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})

	cases := []struct {
		name string
		data []byte
	}{
		{"privkey/PEM PKCS#8", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})},
		{"privkey/PEM SEC1", pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})},
		{"privkey/PEM PKCS#1", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: pkcs1})},
		{"privkey/PEM encrypted", pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: encPKCS8})},
		{"privkey/OpenSSH header", []byte("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaA==\n-----END OPENSSH PRIVATE KEY-----\n")},
		{"privkey/PEM cert plus key", append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})...)},
		{"privkey/PEM key under another label", pem.EncodeToMemory(&pem.Block{Type: "DATA", Bytes: pkcs8})},
		{"privkey/DER PKCS#8", pkcs8},
		{"privkey/DER SEC1", sec1},
		{"privkey/DER PKCS#1", pkcs1},
		{"privkey/DER encrypted PKCS#8", encPKCS8},
		{"privkey/PKCS#12", p12},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			require.True(t, certs.ContainsPrivateKey(c.data))
			_, err := certs.ParseBytes("upload", c.data, portalOpts)
			require.ErrorIs(t, err, certs.ErrPrivateKey)
		})
	}
	for _, f := range []string{"mldsa87.pem", "mldsa87-leaf.der", "mldsa87-chain.p7b", "rsa3072.pem"} {
		assert.False(t, certs.ContainsPrivateKey(fixture(t, f)), "certificates are not private keys: %s", f)
	}

	b, err := certs.ParseBytes("cli.pem", append(certPEM, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})...), cliOpts)
	require.NoError(t, err)
	assert.True(t, b.PrivateKeyFound)
	assert.Len(t, b.DER, 1)
	assert.Contains(t, b.Notes[0], "ignored")

	_, err = certs.ParseBytes("key.der", pkcs8, cliOpts)
	require.ErrorIs(t, err, certs.ErrNoCertificates, "a key alone has no certificate")
}

func TestPKCS12(t *testing.T) {
	t.Parallel()
	ek, cert := genKeyMaterial(t)
	p12, err := pkcs12.Modern.Encode(ek, cert, nil, "pw")
	require.NoError(t, err)
	trust, err := pkcs12.Modern.EncodeTrustStore([]*x509.Certificate{cert}, "pw")
	require.NoError(t, err)

	pw := "pw"
	b, err := certs.ParseBytes("a.p12", p12, certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, PKCS12Password: &pw})
	require.NoError(t, err)
	assert.Len(t, b.DER, 1)
	assert.True(t, b.PrivateKeyFound, "the key is noted, never kept")

	b, err = certs.ParseBytes("t.p12", trust, certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, PKCS12Password: &pw})
	require.NoError(t, err)
	assert.Len(t, b.DER, 1)

	bad := "nope"
	_, err = certs.ParseBytes("a.p12", p12, certs.ParseOptions{PKCS12Password: &bad})
	require.ErrorContains(t, err, "QUANTUMSSL_P12_PASSWORD")

	_, err = certs.ParseBytes("a.p12", p12, cliOpts)
	require.ErrorContains(t, err, "not accepted")
}

func TestParsePKCS7_NoCerts(t *testing.T) {
	t.Parallel()
	// SignedData with an empty certificates field omitted.
	der := []byte{0x30, 0x1a, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02, 0xa0, 0x0d,
		0x30, 0x0b, 0x02, 0x01, 0x01, 0x31, 0x00, 0x30, 0x02, 0x06, 0x00, 0x31, 0x00}
	got, err := certs.ParsePKCS7(der)
	require.NoError(t, err)
	assert.Empty(t, got)
}
