package certs_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// TestROCA checks the fingerprint on a modulus built to have it and on a random key.
func TestROCA(t *testing.T) {
	t.Parallel()
	// Product of the ROCA primes; any N congruent to a power of 65537 modulo it has the fingerprint.
	m := big.NewInt(1)
	for _, p := range []int64{3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167} {
		m.Mul(m, big.NewInt(p))
	}
	fp := new(big.Int).Exp(big.NewInt(65537), big.NewInt(12345), m)
	n := new(big.Int).Add(fp, new(big.Int).Mul(m, new(big.Int).Lsh(big.NewInt(1), 1800)))
	assert.True(t, certs.IsROCA(n), "constructed fingerprint")

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	assert.False(t, certs.IsROCA(k.N), "a random key")
	assert.False(t, certs.IsROCA(nil))
	assert.False(t, certs.IsROCA(big.NewInt(0)))
}

func TestParse_Fields(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	b, err := certs.ParseBytes("rsa3072.pem", fixture(t, "rsa3072.pem"), cliOpts)
	require.NoError(t, err)
	c, err := certs.Parse(b.DER[0], r)
	require.NoError(t, err)
	assert.Equal(t, []string{"rsa3072.quantumssl.test"}, c.SANs)
	assert.Equal(t, []string{"http://ocsp.quantumssl.test"}, c.OCSP)
	assert.False(t, c.IsCA)
	assert.Equal(t, certs.Fingerprint(b.DER[0]), c.SHA256)
	assert.Contains(t, c.Subject, "rsa3072.quantumssl.test")
	assert.Equal(t, "1.2.840.113549.1.1.1", c.Key.OID)

	inter, err := certs.Parse(b.DER[1], r)
	require.NoError(t, err)
	assert.True(t, inter.IsCA)

	slh, err := certs.ParseBytes("slhdsa.pem", fixture(t, "slhdsa.pem"), cliOpts)
	require.NoError(t, err)
	sc, err := certs.Parse(slh.DER[0], r)
	require.NoError(t, err)
	require.NotNil(t, sc.X509)
	assert.Equal(t, x509.UnknownPublicKeyAlgorithm, sc.X509.PublicKeyAlgorithm, "crypto/x509 does not know SLH-DSA")
	assert.Equal(t, "SLH-DSA-SHA2-128f", sc.Key.Param)
	assert.Contains(t, sc.Subject, "slhdsa.quantumssl.test", "subject read from raw ASN.1")

	_, err = certs.Parse([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, r)
	require.Error(t, err)
}

// TestParse_RSAPSS checks that the PSS hash comes from the parameters.
func TestParse_RSAPSS(t *testing.T) {
	t.Parallel()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	for _, tc := range []struct {
		alg  x509.SignatureAlgorithm
		want string
	}{{x509.SHA256WithRSAPSS, "SHA-256"}, {x509.SHA384WithRSAPSS, "SHA-384"}, {x509.SHA512WithRSAPSS, "SHA-512"}} {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pss"}, NotBefore: testNow, NotAfter: testNow.Add(time.Hour), SignatureAlgorithm: tc.alg}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		require.NoError(t, err)
		c, err := certs.Parse(der, testRules(t))
		require.NoError(t, err)
		assert.Equal(t, tc.want, c.Signature.Hash)
		assert.Equal(t, "RSASSA-PSS with "+tc.want, c.Signature.Name)
		assert.Equal(t, 3072, c.Key.Bits)
	}
}

func TestTrustStore(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Bundle: true})
	require.NoError(t, err)
	assert.Greater(t, ts.Len(), 100, "the Mozilla NSS bundle has well over 100 roots")

	_, err = certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "bad", PEM: []byte("nope")}}})
	require.Error(t, err)

	// A ca-bundle that repeats a root is deduplicated.
	roots := fixture(t, "roots.pem")
	ts, err = certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "a", PEM: roots}, {Label: "b", PEM: roots}}})
	require.NoError(t, err)
	assert.Equal(t, 12, ts.Len())
}

func TestAssess_PickLeafAndErrors(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	// Intermediate first, leaf second: the leaf is still found.
	b, err := certs.ParseBytes("rsa3072.pem", fixture(t, "rsa3072.pem"), cliOpts)
	require.NoError(t, err)
	b.DER[0], b.DER[1] = b.DER[1], b.DER[0]
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: testTrust(t), Now: fixedClock})
	require.NoError(t, err)
	assert.Contains(t, a.Leaf.Subject, "rsa3072.quantumssl.test")

	_, err = certs.Assess(context.Background(), &certs.Bundle{Name: "x", DER: [][]byte{{0x30, 0x00}}}, certs.Options{Rules: r, Trust: testTrust(t)})
	require.ErrorIs(t, err, certs.ErrNoCertificates)

	// Default clock: real time is used when none is given (fixtures are valid until 2036).
	a, err = certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: testTrust(t)})
	require.NoError(t, err)
	assert.Equal(t, "trusted", string(a.Trust))
}

func TestAssess_SystemStoreFallback(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{System: true})
	require.NoError(t, err)
	b, err := certs.ParseBytes("unknownca.pem", fixture(t, "unknownca.pem"), cliOpts)
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: ts, Now: fixedClock})
	require.NoError(t, err)
	assert.Equal(t, "untrusted", string(a.Trust), "a test CA is not in any system store")
}

func TestAssess_BadIntermediateSignature(t *testing.T) {
	t.Parallel()
	r := testRules(t)
	// Leaf from the p384 chain presented with the unknownca intermediate that has the same name
	// layout but a different key: the signature does not verify.
	leafPEM := fixture(t, "p256.pem")
	blk, _ := pem.Decode(leafPEM)
	otherBlk, rest := pem.Decode(fixture(t, "unknownca.pem"))
	_ = otherBlk
	inter, _ := pem.Decode(rest)
	data := append(pem.EncodeToMemory(blk), pem.EncodeToMemory(inter)...)
	b, err := certs.ParseBytes("mixed.pem", data, cliOpts)
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: testTrust(t), Now: fixedClock})
	require.NoError(t, err)
	assert.Equal(t, "untrusted", string(a.Trust))
	assert.Equal(t, algo.FamilyECDSA, a.Leaf.Key.Family)
}
