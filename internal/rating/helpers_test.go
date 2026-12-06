package rating_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

const (
	cnsa2 = rating.CNSA2
	nist  = rating.NIST
)

// Clock values for R15 (Chrome's P-256 CA distrust from 2027-03-15T00:00:00Z).
var (
	testNow      = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) // the tests' pinned clock
	beforeChrome = time.Date(2027, 3, 14, 23, 59, 59, 0, time.UTC)
	atChrome     = time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC)
)

func engine(t *testing.T) *rating.Engine {
	t.Helper()
	e, err := rating.Default()
	require.NoError(t, err)
	return e
}

func groups(names ...string) []algo.KeyExchange {
	out := make([]algo.KeyExchange, 0, len(names))
	for _, n := range names {
		out = append(out, algo.KeyExchange{Kind: algo.KexGroup, Group: n})
	}
	return out
}

func rsaKey(bits int) algo.Key { return algo.Key{Family: algo.FamilyRSA, Bits: bits} }
func ecKey(curve string) algo.Key {
	bits := map[string]int{"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521}[curve]
	return algo.Key{Family: algo.FamilyECDSA, Curve: curve, Bits: bits}
}
func mldsa(param string) algo.Key { return algo.Key{Family: algo.FamilyMLDSA, Param: param} }
func keyPtr(k algo.Key) *algo.Key { return &k }

func sigRSA(hash string) algo.Signature {
	return algo.Signature{Name: "RSA-" + hash, Family: algo.FamilyRSA, Hash: hash}
}
func sigEC(hash string) algo.Signature {
	return algo.Signature{Name: "ECDSA-" + hash, Family: algo.FamilyECDSA, Hash: hash}
}
func sigMLDSA(param string) algo.Signature {
	return algo.Signature{Name: param, Family: algo.FamilyMLDSA, Param: param}
}

// chain builds trusted certificate evidence: leaf <- intermediate <- root, where sig signs both
// the leaf and the intermediate. It has an OCSP URL (rating guide §7, D-017).
func chain(leaf, inter, root algo.Key, sig algo.Signature) rating.CertEvidence {
	return rating.CertEvidence{
		LeafSubject:   "CN=leaf.test",
		Leaf:          leaf,
		Intermediates: []algo.Key{inter},
		Signatures: []rating.SignatureEvidence{
			{Subject: "CN=leaf.test", Signature: sig, SignerKey: keyPtr(inter)},
			{Subject: "CN=Intermediate", Signature: sig, SignerKey: keyPtr(root)},
		},
		Root:             keyPtr(root),
		RootSubject:      "CN=Root",
		Trust:            rating.Trusted,
		TrustAnchor:      "CN=Root (test anchor)",
		Revoked:          algo.Unknown,
		HasRevocationURL: true,
		AssessedAt:       testNow,
	}
}

// p256InterChain is worked example 7's chain: RSA 3072 leaf <- ECDSA P-256 intermediate
// (ecdsa-with-SHA384) <- RSA 3072 root (sha384WithRSA), with an OCSP URL.
func p256InterChain(anchor rating.AnchorKind, at time.Time) rating.CertEvidence {
	ce := chain(rsaKey(3072), ecKey("P-256"), rsaKey(3072), sigRSA("SHA-384"))
	ce.IntermediateSubjects = []string{"CN=P-256 Intermediate"}
	ce.Signatures[0].Signature = sigEC("SHA-384")
	ce.AnchorKind, ce.AssessedAt = anchor, at
	return ce
}

// perfect is worked example 4: the CNSA 2.0 TLS profile exactly (A+ in both profiles).
func perfect() rating.Endpoint {
	return rating.Endpoint{
		Protocols:    []string{algo.TLS13},
		KeyExchanges: groups("MLKEM1024"),
		Ciphers:      []string{"AES-256-GCM"},
		EarlyData:    algo.No,
		Cert:         chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87")),
	}
}

func rate(t *testing.T, ep rating.Endpoint, p rating.Profile) *rating.Result {
	t.Helper()
	res, err := engine(t).RateEndpoint(ep, p)
	require.NoError(t, err)
	return res
}

func rateCert(t *testing.T, ce rating.CertEvidence, p rating.Profile) *rating.Result {
	t.Helper()
	res, err := engine(t).RateCertificate(ce, p)
	require.NoError(t, err)
	return res
}
