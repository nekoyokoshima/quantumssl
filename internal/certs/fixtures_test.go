package certs_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestFixtures is the Phase 1 "done when": every SPEC §11 certificate fixture is parsed, its
// chain assessed, and graded with the certificate-only grade (rating guide §5).
func TestFixtures(t *testing.T) {
	t.Parallel()
	e, err := rating.Default()
	require.NoError(t, err)
	cases := []struct {
		file     string
		leaf     string // algo.Key.String() of the leaf
		sig      string // leaf signature name
		trust    rating.Trust
		chainLen int
		cnsa2    string
		nist     string
	}{
		{"rsa2048.pem", "RSA 2048", "sha256WithRSAEncryption", rating.Trusted, 3, "D", "C"},
		{"rsa3072.pem", "RSA 3072", "sha384WithRSAEncryption", rating.Trusted, 3, "C", "C"},
		{"rsa4096.pem", "RSA 4096", "sha384WithRSAEncryption", rating.Trusted, 3, "C", "C"},
		{"p256.pem", "ECDSA P-256", "ecdsa-with-SHA384", rating.Trusted, 3, "D", "C"},
		{"p384.pem", "ECDSA P-384", "ecdsa-with-SHA384", rating.Trusted, 3, "C", "C"},
		{"p521.pem", "ECDSA P-521", "ecdsa-with-SHA512", rating.Trusted, 3, "C", "C"},
		{"ed25519.pem", "Ed25519", "Ed25519", rating.Trusted, 3, "D", "C"},
		{"dsa.pem", "DSA 2048", "sha384WithRSAEncryption", rating.Trusted, 3, "E", "E"},
		{"mldsa44.pem", "ML-DSA-44", "ML-DSA-44", rating.Trusted, 3, "A", "A+"},
		{"mldsa65.pem", "ML-DSA-65", "ML-DSA-65", rating.Trusted, 3, "A", "A+"},
		{"mldsa87.pem", "ML-DSA-87", "ML-DSA-87", rating.Trusted, 3, "A+", "A+"},
		{"mldsa87-chain.p7b", "ML-DSA-87", "ML-DSA-87", rating.Trusted, 3, "A+", "A+"},
		{"mldsa87-leaf-only.pem", "ML-DSA-87", "ML-DSA-87", rating.IssuerMissing, 1, "A", "A"},
		{"mldsa87-leaf.der", "ML-DSA-87", "ML-DSA-87", rating.IssuerMissing, 1, "A", "A"},
		{"root-mldsa87-ca.pem", "ML-DSA-87", "ML-DSA-87", rating.Trusted, 1, "A+", "A+"},
		{"slhdsa.pem", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", rating.Trusted, 3, "A", "A+"},
		{"sha1.pem", "RSA 2048", "sha1WithRSAEncryption", rating.Unverifiable, 2, "T", "T"},
		{"md5.pem", "RSA 2048", "md5WithRSAEncryption", rating.Unverifiable, 2, "F", "F"},
		{"rsa1024.pem", "RSA 1024", "sha256WithRSAEncryption", rating.Trusted, 3, "F", "F"},
		{"expired.pem", "RSA 3072", "sha384WithRSAEncryption", rating.Trusted, 3, "F", "F"},
		{"notyetvalid.pem", "RSA 3072", "sha384WithRSAEncryption", rating.Trusted, 3, "F", "F"},
		{"selfsigned.pem", "ECDSA P-384", "ecdsa-with-SHA384", rating.Untrusted, 1, "T", "T"},
		{"unknownca.pem", "ECDSA P-384", "ecdsa-with-SHA384", rating.Untrusted, 2, "T", "T"},
		{"norevocation.pem", "ECDSA P-384", "ecdsa-with-SHA384", rating.Trusted, 3, "C", "C"},
	}
	for _, c := range cases {
		t.Run("fixture/"+c.file, func(t *testing.T) {
			t.Parallel()
			a := assess(t, c.file, "")
			assert.Equal(t, c.leaf, a.Leaf.Key.String())
			assert.Equal(t, c.sig, a.Leaf.Signature.Name)
			assert.Equal(t, c.trust, a.Trust, a.TrustDetail)
			assert.Len(t, a.Chain, c.chainLen)
			ev := a.Evidence()
			for p, want := range map[rating.Profile]string{rating.CNSA2: c.cnsa2, rating.NIST: c.nist} {
				res, err := e.RateCertificate(ev, p)
				require.NoError(t, err)
				assert.Equal(t, want, res.Grade, "%s under %s (if trusted %s, caps %v, notes %v)", c.file, p, res.IfTrustedGrade, res.CapIDs(), res.Notes)
			}
		})
	}
}

func TestFixtures_HostnameMismatch(t *testing.T) {
	t.Parallel()
	a := assess(t, "p384.pem", "wrong.example")
	require.True(t, a.Mismatch)
	res, err := mustEngine(t).RateCertificate(a.Evidence(), rating.CNSA2)
	require.NoError(t, err)
	assert.Equal(t, "M", res.Grade)

	a = assess(t, "p384.pem", "p384.quantumssl.test")
	assert.False(t, a.Mismatch)
}

func TestFixtures_Evidence(t *testing.T) {
	t.Parallel()
	ev := assess(t, "rsa2048.pem", "").Evidence()
	require.NotNil(t, ev.Root)
	assert.Equal(t, "RSA 4096", ev.Root.String())
	assert.Equal(t, []algo.Key{{Family: algo.FamilyRSA, Bits: 2048, OID: "1.2.840.113549.1.1.1"}}, ev.Intermediates)
	require.Len(t, ev.Signatures, 2, "leaf and intermediate signatures; the root self-signature is excluded")
	assert.Equal(t, "RSA 2048", ev.Signatures[0].SignerKey.String())
	assert.Equal(t, "RSA 4096", ev.Signatures[1].SignerKey.String())
	assert.True(t, ev.HasRevocationURL)
	assert.False(t, ev.LeafOnly)
	assert.Contains(t, ev.TrustAnchor, "test roots")

	ev = assess(t, "norevocation.pem", "").Evidence()
	assert.False(t, ev.HasRevocationURL)

	ev = assess(t, "mldsa87-leaf-only.pem", "").Evidence()
	assert.True(t, ev.LeafOnly)
	assert.Nil(t, ev.Root)
	require.Len(t, ev.Signatures, 1)
	assert.Nil(t, ev.Signatures[0].SignerKey)

	ev = assess(t, "selfsigned.pem", "").Evidence()
	require.NotNil(t, ev.Root)
	require.Len(t, ev.Signatures, 1)
	assert.NotNil(t, ev.Signatures[0].SignerKey)
}

func TestFixtures_TrustDetails(t *testing.T) {
	t.Parallel()
	assert.Contains(t, assess(t, "slhdsa.pem", "").TrustDetail, "QuantumSSL path builder")
	assert.Contains(t, assess(t, "selfsigned.pem", "").TrustDetail, "self-signed")
	assert.Contains(t, assess(t, "unknownca.pem", "").TrustDetail, "unknown CA")
	assert.Contains(t, assess(t, "mldsa87-leaf-only.pem", "").TrustDetail, "only the leaf")
	assert.True(t, strings.Contains(assess(t, "sha1.pem", "").TrustDetail, "cannot verify"))
	exp := assess(t, "expired.pem", "")
	assert.True(t, exp.Expired)
	assert.Equal(t, rating.Trusted, exp.Trust, "trust is judged apart from expiry")
	assert.True(t, assess(t, "notyetvalid.pem", "").NotYetValid)
}

func mustEngine(t *testing.T) *rating.Engine {
	t.Helper()
	e, err := rating.Default()
	require.NoError(t, err)
	return e
}
