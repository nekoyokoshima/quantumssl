package certs_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// D-118: a certificate for every minute of one day, none refused as a private key, in DER, PEM
// and bare base64. Before D-118 every certificate whose validity started at 07:05 UTC was refused:
// the ASCII digits of its times formed SEQUENCE { INTEGER 0, ... }.
func TestContainsPrivateKey_CertificateSweep(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	day := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	refused := 0
	for m := 0; m < 24*60; m++ {
		nb := day.Add(time.Duration(m) * time.Minute)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(int64(m + 1)), Subject: pkix.Name{CommonName: "upload.test"},
			DNSNames: []string{"upload.test"}, NotBefore: nb, NotAfter: nb.Add(25 * time.Hour)}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		require.NoError(t, err)
		for _, in := range [][]byte{der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), []byte(base64.StdEncoding.EncodeToString(der))} {
			if certs.ContainsPrivateKey(in) {
				refused++
				t.Errorf("certificate starting %s refused as a key", nb.Format("15:04"))
			}
		}
		if m%60 == 0 {
			_, err := certs.ParseBytes("upload", der, portalOpts)
			require.NoError(t, err, nb.Format("15:04"))
		}
	}
	assert.Zero(t, refused)
}

// D-118: every key format is still refused, alone and after a certificate (DER and PEM), and
// so are keys for algorithms Go cannot load.
func TestContainsPrivateKey_EveryFormat(t *testing.T) {
	t.Parallel()
	set := testkeys.New(t)
	extra := []testkeys.Sample{
		{Name: "DER SLH-DSA-SHA2-128s PKCS#8", Data: pkcs8Of(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 20}, 64)},
		{Name: "DER SLH-DSA-SHAKE-256f PKCS#8", Data: pkcs8Of(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 31}, 128)},
		{Name: "DER ML-KEM-768 PKCS#8", Data: pkcs8Of(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}, 64)},
		{Name: "DER Ed448 PKCS#8", Data: pkcs8Of(t, asn1.ObjectIdentifier{1, 3, 101, 113}, 57)},
		{Name: "DER X448 PKCS#8", Data: pkcs8Of(t, asn1.ObjectIdentifier{1, 3, 101, 111}, 56)},
		{Name: "DER brainpoolP256r1 SEC1", Data: brainpoolSEC1(t)},
		{Name: "DER PBES1 encrypted PKCS#8", Data: encryptedOf(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 10})},
		{Name: "DER PKCS#12 PBE encrypted PKCS#8", Data: encryptedOf(t, asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 12, 1, 3})},
	}
	for _, s := range append(set.Keys(t), extra...) {
		assert.True(t, certs.ContainsPrivateKey(s.Data), "alone: %s", s.Name)
		assert.True(t, certs.ContainsPrivateKey(append(append([]byte{}, set.CertDER...), s.Data...)), "after a DER certificate: %s", s.Name)
		assert.True(t, certs.ContainsPrivateKey(append(append([]byte{}, set.CertPEM...), s.Data...)), "after a PEM certificate: %s", s.Name)
		_, err := certs.ParseBytes("upload", s.Data, portalOpts)
		assert.ErrorIs(t, err, certs.ErrPrivateKey, s.Name)
	}
	for _, s := range set.Certificates() {
		assert.False(t, certs.ContainsPrivateKey(s.Data), s.Name)
	}
}

// D-118: shapes that only look like keys are not keys: an unknown PKCS#8 algorithm, an encrypted
// key with an unknown algorithm, trailing bytes, a PKCS#1 with a toy modulus.
func TestContainsPrivateKey_LookAlikes(t *testing.T) {
	t.Parallel()
	unknown := pkcs8Of(t, asn1.ObjectIdentifier{1, 2, 3, 4}, 32)
	assert.False(t, certs.ContainsPrivateKey(unknown), "unknown algorithm")
	assert.False(t, certs.ContainsPrivateKey(encryptedOf(t, asn1.ObjectIdentifier{1, 2, 3, 4})), "unknown encryption")
	known := pkcs8Of(t, asn1.ObjectIdentifier{1, 3, 101, 112}, 32)
	require.True(t, certs.ContainsPrivateKey(known))
	trailing := append(append([]byte{}, known...), 0x00)
	assert.True(t, certs.ContainsPrivateKey(trailing), "a key followed by a byte is still found inside")
	toy, err := asn1.Marshal(struct{ V, N, E, D, P, Q, DP, DQ, QI int }{0, 3233, 17, 2753, 61, 53, 53, 49, 38})
	require.NoError(t, err)
	assert.False(t, certs.ContainsPrivateKey(toy), "a 12-bit modulus is not an RSA key")
	digits := []byte("0\x0b\x02\x01\x000\x06\x02\x01\x00\x02\x01\x00")
	assert.False(t, certs.ContainsPrivateKey(digits), "SEQUENCE { INTEGER 0, ... } alone")
}

func pkcs8Of(t *testing.T, oid asn1.ObjectIdentifier, size int) []byte {
	t.Helper()
	inner, err := asn1.Marshal(make([]byte, size))
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: oid}, inner})
	require.NoError(t, err)
	return der
}

func encryptedOf(t *testing.T, oid asn1.ObjectIdentifier) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Algo pkix.AlgorithmIdentifier
		Data []byte
	}{pkix.AlgorithmIdentifier{Algorithm: oid}, make([]byte, 48)})
	require.NoError(t, err)
	return der
}

func brainpoolSEC1(t *testing.T) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Version int
		Key     []byte
		Curve   asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
	}{1, make([]byte, 32), asn1.ObjectIdentifier{1, 3, 36, 3, 3, 2, 8, 1, 1, 7}})
	require.NoError(t, err)
	return der
}
