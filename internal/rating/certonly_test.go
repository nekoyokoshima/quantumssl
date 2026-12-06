package rating_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// TestCertificateOnly covers rating guide §5 and decisions D-039 to D-041.
func TestCertificateOnly(t *testing.T) {
	t.Parallel()
	leafOnly := func(k algo.Key, s algo.Signature) rating.CertEvidence {
		return rating.CertEvidence{
			LeafSubject: "CN=leaf.test", Leaf: k, LeafOnly: true,
			Signatures: []rating.SignatureEvidence{{Subject: "CN=leaf.test", Signature: s}},
			Trust:      rating.IssuerMissing, TrustDetail: "issuer not supplied", Revoked: algo.Unknown,
		}
	}
	cases := []struct {
		name      string
		profile   rating.Profile
		ce        rating.CertEvidence
		score     string
		grade     string
		caps      []string
		noteMatch string
	}{
		{"5/cnsa2/ML-DSA-87 chain trusted is A+", cnsa2, chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87")), "100", "A+", nil, ""},
		{"5/nist/ML-DSA-65 chain trusted is A+ (D-041)", nist, chain(mldsa("ML-DSA-65"), mldsa("ML-DSA-65"), mldsa("ML-DSA-65"), sigMLDSA("ML-DSA-65")), "100", "A+", nil, ""},
		{"5/cnsa2/ML-DSA-65 chain is A", cnsa2, chain(mldsa("ML-DSA-65"), mldsa("ML-DSA-65"), mldsa("ML-DSA-65"), sigMLDSA("ML-DSA-65")), "80", "A", nil, ""},
		{"5/cnsa2/leaf only: UNKNOWN trust, never A+ (Q-3)", cnsa2, leafOnly(mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87")), "100", "A", nil, "Upload the full chain"},
		{"5/cnsa2/RSA 2048 SHA-256 chain", cnsa2, chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-256")), "40", "D", nil, ""},
		{"5/cnsa2/R9 applies to P-256 leaf", cnsa2, chain(ecKey("P-256"), ecKey("P-384"), ecKey("P-384"), sigEC("SHA-384")), "40", "D", []string{"R9"}, ""},
		{"5/cnsa2/R10 applies when root present", cnsa2, chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), rsaKey(2048), sigMLDSA("ML-DSA-87")), "100", "A-", []string{"R10"}, ""},
		{"5/cnsa2/R11 applies when root present", cnsa2, chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), rsaKey(1024), sigMLDSA("ML-DSA-87")), "100", "C", []string{"R11"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res := rateCert(t, c.ce, c.profile)
			require.Equal(t, "certificate", res.Kind)
			require.Equal(t, c.score, res.Score.String())
			require.Equal(t, c.grade, res.Grade)
			require.ElementsMatch(t, c.caps, res.CapIDs())
			require.Nil(t, res.Baseline, "no baseline for certificate uploads (D-032)")
			if c.noteMatch != "" {
				assert.Contains(t, strings.Join(res.Notes, "\n"), c.noteMatch)
			}
		})
	}
}

func TestCertificateOnly_R13IsFindingNotCap(t *testing.T) {
	t.Parallel()
	ce := chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87"))
	ce.HasRevocationURL = false
	res := rateCert(t, ce, cnsa2)
	require.Equal(t, "A+", res.Grade)
	require.NotContains(t, res.CapIDs(), "R13")
	var rev *rating.Finding
	for i := range res.Findings {
		if res.Findings[i].Category == "revocation_info" {
			rev = &res.Findings[i]
		}
	}
	require.NotNil(t, rev)
	assert.Equal(t, rules.Weak, rev.Status)
	assert.Contains(t, rev.Detail, "not a cap")
}

func TestCertificateOnly_LeafOnlyNoRoot(t *testing.T) {
	t.Parallel()
	ce := rating.CertEvidence{
		LeafSubject: "CN=x", Leaf: rsaKey(2048), LeafOnly: true, Trust: rating.IssuerMissing,
		Signatures: []rating.SignatureEvidence{{Subject: "CN=x", Signature: sigRSA("SHA-256")}},
	}
	res := rateCert(t, ce, cnsa2)
	require.Empty(t, res.Inspection, "a missing issuer is not grade T (D-040)")
	for _, c := range res.Checklist {
		if c.Action == 3 {
			assert.Equal(t, rules.Unknown, c.Status, "root of trust unknown")
		}
	}
}

func TestCertificateOnly_CANote(t *testing.T) {
	t.Parallel()
	ce := chain(ecKey("P-384"), ecKey("P-384"), ecKey("P-384"), sigEC("SHA-384"))
	ce.LeafIsCA = true
	res := rateCert(t, ce, cnsa2)
	assert.Contains(t, strings.Join(res.Notes, "\n"), "CA certificate")
}

func TestCertificateOnly_UnknownAlgorithms(t *testing.T) {
	t.Parallel()
	ce := rating.CertEvidence{
		LeafSubject: "CN=x", Leaf: algo.Key{Family: "FN-DSA"}, Trust: rating.Unverifiable, TrustDetail: "unsupported signature",
		Signatures: []rating.SignatureEvidence{{Subject: "CN=x", Signature: algo.Signature{Name: "FN-DSA-1024", Family: algo.FamilyUnknown}}},
	}
	res := rateCert(t, ce, cnsa2)
	require.Equal(t, "F", res.Grade, "an algorithm that cannot be assessed is never a pass")
	notes := strings.Join(res.Notes, "\n")
	assert.Contains(t, notes, "Not assessed")
	assert.Contains(t, notes, "Trust could not be determined")
}

func TestRate_Errors(t *testing.T) {
	t.Parallel()
	e := engine(t)
	_, err := e.RateEndpoint(rating.Endpoint{}, cnsa2)
	require.ErrorIs(t, err, rating.ErrNoData)
	_, err = e.RateEndpoint(perfect(), "fips")
	require.Error(t, err)
	_, err = e.RateCertificate(rating.CertEvidence{}, "fips")
	require.Error(t, err)
	ep := perfect()
	ep.Protocols = []string{"dtls9"}
	res, err := e.RateEndpoint(ep, cnsa2)
	require.NoError(t, err)
	assert.Equal(t, rating.Score(0), res.Score, "a category with nothing recognised scores zero")
	assert.Contains(t, strings.Join(res.Notes, "\n"), "protocol dtls9 is not recognised")
	assert.NotNil(t, e.Config())
	assert.NotNil(t, e.Rules())
}
