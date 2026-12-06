package rating_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestCertInspection covers each condition in rating guide §2.1 (fires / does not fire).
func TestCertInspection(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*rating.CertEvidence)
		id     string
		grade  string
	}{
		{"2.1/cnsa2/fires/name mismatch", func(c *rating.CertEvidence) { c.HostnameChecked, c.HostnameMismatch = true, true }, "CI-MISMATCH", "M"},
		{"2.1/cnsa2/no-fire/mismatch without a hostname", func(c *rating.CertEvidence) { c.HostnameChecked, c.HostnameMismatch = false, true }, "", "A+"},
		{"2.1/cnsa2/fires/untrusted", func(c *rating.CertEvidence) { c.Trust, c.TrustDetail = rating.Untrusted, "self-signed" }, "CI-UNTRUSTED", "T"},
		{"2.1/cnsa2/no-fire/issuer missing is not T (D-040)", func(c *rating.CertEvidence) { c.Trust = rating.IssuerMissing }, "", "A"},
		{"2.1/cnsa2/no-fire/unverifiable is not T", func(c *rating.CertEvidence) { c.Trust = rating.Unverifiable }, "", "A"},
		{"2.1/cnsa2/fires/SHA-1 below the root", func(c *rating.CertEvidence) { c.Signatures[1].Signature = sigRSA("SHA-1") }, "CI-SHA1", "T"},
		{"2.1/cnsa2/fires/not yet valid", func(c *rating.CertEvidence) { c.NotYetValid = true }, "CI-NOTYET", "F"},
		{"2.1/cnsa2/fires/expired", func(c *rating.CertEvidence) { c.Expired = true }, "CI-EXPIRED", "F"},
		{"2.1/cnsa2/fires/revoked (checked)", func(c *rating.CertEvidence) { c.Revoked = algo.Yes }, "CI-REVOKED", "F"},
		{"2.1/cnsa2/no-fire/revocation not checked", func(c *rating.CertEvidence) { c.Revoked = algo.Unknown }, "", "A+"},
		{"2.1/cnsa2/fires/MD5", func(c *rating.CertEvidence) { c.Signatures[0].Signature = sigRSA("MD5") }, "CI-MD", "F"},
		{"2.1/cnsa2/fires/MD2", func(c *rating.CertEvidence) { c.Signatures[0].Signature = sigRSA("MD2") }, "CI-MD", "F"},
		{"2.1/cnsa2/fires/RSA 1024 leaf", func(c *rating.CertEvidence) { c.Leaf = rsaKey(1024) }, "CI-WEAKKEY", "F"},
		{"2.1/cnsa2/fires/RSA 1024 intermediate", func(c *rating.CertEvidence) { c.Intermediates = []algo.Key{rsaKey(1024)} }, "CI-WEAKKEY", "F"},
		{"2.1/cnsa2/fires/DSA 1024", func(c *rating.CertEvidence) { c.Leaf = algo.Key{Family: algo.FamilyDSA, Bits: 1024} }, "CI-WEAKKEY", "F"},
		{"2.1/cnsa2/fires/P-192", func(c *rating.CertEvidence) { c.Leaf = ecKey("P-192") }, "CI-WEAKKEY", "F"},
		{"2.1/cnsa2/fires/ROCA", func(c *rating.CertEvidence) {
			c.Leaf = algo.Key{Family: algo.FamilyRSA, Bits: 2048, Weak: true, WeakReason: "ROCA"}
		}, "CI-WEAKKEY", "F"},
		{"2.1/cnsa2/no-fire/RSA 2048 leaf", func(c *rating.CertEvidence) { c.Leaf = rsaKey(2048) }, "", "A"},
		{"2.1/cnsa2/no-fire/P-224 leaf", func(c *rating.CertEvidence) { c.Leaf = ecKey("P-224") }, "", "B"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ep := perfect()
			c.mutate(&ep.Cert)
			res := rate(t, ep, cnsa2)
			ids := []string{}
			for _, h := range res.Inspection {
				ids = append(ids, h.ID)
				assert.NotEmpty(t, h.Sources)
			}
			if c.id != "" {
				require.Contains(t, ids, c.id)
			} else {
				require.Empty(t, ids)
			}
			require.Equal(t, c.grade, res.Grade)
		})
	}
}

// TestCertInspection_Precedence checks D-031: F beats T beats M, and the "if trusted" grade
// is always computed.
func TestCertInspection_Precedence(t *testing.T) {
	t.Parallel()
	ep := perfect()
	ep.Cert.Trust, ep.Cert.TrustDetail = rating.Untrusted, "self-signed"
	ep.Cert.HostnameChecked, ep.Cert.HostnameMismatch = true, true
	res := rate(t, ep, cnsa2)
	require.Equal(t, "T", res.Grade, "T beats M")
	require.Equal(t, "A+", res.IfTrustedGrade)

	ep.Cert.Expired = true
	res = rate(t, ep, cnsa2)
	require.Equal(t, "F", res.Grade, "F beats T")
	require.Len(t, res.Inspection, 3)
}
