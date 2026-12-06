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

func statuses(res *rating.Result) map[int]rules.Status {
	m := map[int]rules.Status{}
	for _, c := range res.Checklist {
		m[c.Action] = c.Status
	}
	return m
}

// TestChecklist covers rating guide §6 and the roll-up in D-021.
func TestChecklist(t *testing.T) {
	t.Parallel()
	ex1 := rating.Endpoint{
		Protocols: []string{algo.TLS12, algo.TLS13}, KeyExchanges: groups("x25519", "secp256r1"),
		Ciphers: []string{"AES-128-GCM", "AES-256-GCM"}, EarlyData: algo.No,
		Cert: chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-256")),
	}
	cases := []struct {
		name    string
		profile rating.Profile
		ep      rating.Endpoint
		want    map[int]rules.Status
	}{
		{"6/cnsa2/CNSA 2.0 profile: all PASS", cnsa2, perfect(), map[int]rules.Status{1: rules.Pass, 2: rules.Pass, 3: rules.Pass, 4: rules.Pass, 5: rules.Pass, 6: rules.Pass}},
		{"6/cnsa2/example 1: WEAK, mitigation needed", cnsa2, ex1, map[int]rules.Status{1: rules.Pass, 2: rules.Weak, 3: rules.Interim, 4: rules.Weak, 5: rules.Weak, 6: rules.Weak}},
		{"6/nist/example 1: INTERIM, mitigation needed", nist, ex1, map[int]rules.Status{1: rules.Pass, 2: rules.Interim, 3: rules.Interim, 4: rules.Interim, 5: rules.Interim, 6: rules.Interim}},
		{"6/cnsa2/hybrid group: PQC_NON_PROFILE rolls up to INTERIM", cnsa2, func() rating.Endpoint {
			ep := perfect()
			ep.KeyExchanges = groups("SecP384r1MLKEM1024")
			return ep
		}(), map[int]rules.Status{1: rules.Pass, 2: rules.PQCNonProfile, 3: rules.Pass, 4: rules.Pass, 5: rules.PQCNonProfile, 6: rules.Interim}},
		{"6/cnsa2/early_data unknown: inventory and mitigation UNKNOWN", cnsa2, func() rating.Endpoint {
			ep := perfect()
			ep.EarlyData = algo.Unknown
			return ep
		}(), map[int]rules.Status{1: rules.Unknown, 2: rules.Unknown, 3: rules.Pass, 4: rules.Pass, 5: rules.Pass, 6: rules.Unknown}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			res := rate(t, c.ep, c.profile)
			require.Equal(t, c.want, statuses(res))
			for _, it := range res.Checklist {
				assert.NotEmpty(t, it.Sources)
				if it.Action == 6 {
					if it.Status == rules.Pass {
						assert.Empty(t, it.POAM)
					} else {
						assert.Contains(t, it.POAM, "POA&M")
					}
				}
			}
		})
	}
}

func TestChecklist_CertificateUpload(t *testing.T) {
	t.Parallel()
	res := rateCert(t, chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87")), cnsa2)
	s := statuses(res)
	assert.Equal(t, rules.NotApplicable, s[2])
	assert.Equal(t, rules.NotApplicable, s[5])
	assert.Equal(t, rules.Pass, s[4])
	assert.Equal(t, rules.Pass, s[6])
}

func TestChecklist_POAMPaths(t *testing.T) {
	t.Parallel()
	ep := perfect()
	ep.KeyExchanges = groups("MLKEM1024", "x25519")
	res := rate(t, ep, cnsa2)
	var poam string
	for _, it := range res.Checklist {
		if it.Action == 6 {
			poam = it.POAM
		}
	}
	assert.Contains(t, poam, "Reconfigure TLS")

	res = rateCert(t, rating.CertEvidence{LeafSubject: "CN=x", Leaf: mldsa("ML-DSA-87"), Trust: rating.Unverifiable,
		Signatures: []rating.SignatureEvidence{{Subject: "CN=x", Signature: sigMLDSA("ML-DSA-87")}}, HasRevocationURL: true}, cnsa2)
	for _, it := range res.Checklist {
		if it.Action == 6 {
			assert.Equal(t, rules.Unknown, it.Status)
			assert.Contains(t, it.POAM, "Complete the assessment")
		}
	}
}

// TestFindings checks statuses, sources and the INTERIM dates under nist (Q-5).
func TestFindings(t *testing.T) {
	t.Parallel()
	ep := perfect()
	ep.KeyExchanges = groups("MLKEM1024", "x25519")
	ep.Cert = chain(ecKey("P-384"), ecKey("P-384"), rsaKey(2048), sigEC("SHA-384"))
	ep.EarlyData = algo.Yes

	res := rate(t, ep, nist)
	byItem := map[string]rating.Finding{}
	for _, f := range res.Findings {
		byItem[f.Category+"/"+f.Item] = f
		assert.NotZero(t, f.Action)
		if f.Status != rules.Unknown {
			assert.NotEmpty(t, f.Sources, "%s/%s cites a source", f.Category, f.Item)
		}
	}
	x := byItem["key_exchange/x25519"]
	assert.Equal(t, rules.Interim, x.Status)
	// x25519 has its own NIST note, so the generic Interim note is not added after it (owner's
	// checkpoint review, point 1); an item without one, such as the P-384 leaf key, gets it.
	assert.Equal(t, "SP 800-56A Rev. 3 Table 24 does not list Curve25519/Curve448; SP 800-186 recommends the curve. QuantumSSL keeps it Interim", x.Detail)
	for _, f := range res.Findings {
		if f.Category == "leaf_key" {
			assert.Contains(t, f.Detail, "deprecated after 2030")
			assert.Contains(t, f.Detail, "disallowed after 2035")
		}
	}
	assert.Equal(t, 5, x.Action)
	assert.Equal(t, rules.Weak, byItem["early_data/0-RTT"].Status)

	res = rate(t, ep, cnsa2)
	for _, f := range res.Findings {
		if f.Category == "root_key" {
			assert.Equal(t, rules.Weak, f.Status)
			assert.Contains(t, f.Detail, "burned-in root of trust")
			assert.Equal(t, 3, f.Action)
		}
		if f.Category == "leaf_key" {
			assert.Equal(t, rules.Interim, f.Status)
			assert.True(t, strings.Contains(f.Detail, "CNSA 1.0"))
		}
	}
}
