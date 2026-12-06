package rating_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestBaseline covers the unmodified SSL Labs 2009r tables (D-032).
func TestBaseline(t *testing.T) {
	t.Parallel()
	base := func() rating.Endpoint {
		return rating.Endpoint{
			Protocols:    []string{algo.TLS12, algo.TLS13},
			KeyExchanges: groups("x25519", "secp256r1"),
			Ciphers:      []string{"AES-128-GCM", "AES-256-GCM"},
			EarlyData:    algo.No,
			Cert:         chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-256")),
		}
	}
	cases := []struct {
		name   string
		mutate func(*rating.Endpoint)
		score  string
		grade  string
	}{
		{"baseline/T3-T5/example 1 is A (classical A, PQC C)", func(*rating.Endpoint) {}, "93", "A"},
		{"baseline/T3/TLS 1.1 averages to a half point", func(ep *rating.Endpoint) { ep.Protocols = []string{algo.TLS11, algo.TLS13} }, "92.25", "A"},
		{"baseline/T3/SSL 2.0 only zeroes the score", func(ep *rating.Endpoint) { ep.Protocols = []string{algo.SSL2} }, "0", "F"},
		{"baseline/T3/SSL 3.0 is 80", func(ep *rating.Endpoint) { ep.Protocols = []string{algo.SSL3} }, "87", "A"},
		{"baseline/T4/4096-bit server key and P-384", func(ep *rating.Endpoint) {
			ep.KeyExchanges = groups("secp384r1")
			ep.Cert.Leaf = rsaKey(4096)
		}, "96", "A"},
		{"baseline/T4/DHE 1024 is 80", func(ep *rating.Endpoint) {
			ep.KeyExchanges = []algo.KeyExchange{{Kind: algo.KexDHE, Bits: 1024}}
		}, "90", "A"},
		{"baseline/T4/export is 40", func(ep *rating.Endpoint) {
			ep.KeyExchanges = []algo.KeyExchange{{Kind: algo.KexExport, Bits: 512}}
		}, "78", "B"},
		{"baseline/T4/DH 256 is 20", func(ep *rating.Endpoint) {
			ep.KeyExchanges = []algo.KeyExchange{{Kind: algo.KexDHE, Bits: 256}}
		}, "72", "B"},
		{"baseline/T4/anonymous zeroes", func(ep *rating.Endpoint) {
			ep.KeyExchanges = []algo.KeyExchange{{Kind: algo.KexAnonymous}}
		}, "0", "F"},
		{"baseline/T4/ML-DSA-87 key and MLKEM1024", func(ep *rating.Endpoint) {
			ep.KeyExchanges = groups("MLKEM1024")
			ep.Cert = chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87"))
		}, "96", "A"},
		{"baseline/T5/3DES counts as 168 bits (80)", func(ep *rating.Endpoint) { ep.Ciphers = []string{"3DES-EDE", "AES-256-GCM"} }, "93", "A"},
		{"baseline/T5/RC4 128 (80) and DES 56 (20)", func(ep *rating.Endpoint) { ep.Ciphers = []string{"RC4", "DES"} }, "77", "B"},
		{"baseline/T5/NULL zeroes", func(ep *rating.Endpoint) { ep.Ciphers = []string{"NULL"} }, "0", "F"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ep := base()
			c.mutate(&ep)
			res := rate(t, ep, cnsa2)
			require.NotNil(t, res.Baseline)
			require.Equal(t, "Baseline (SSL Labs 2009r tables, no Changes rules)", res.Baseline.Label)
			require.Equal(t, c.score, res.Baseline.Score.String())
			require.Equal(t, c.grade, res.Baseline.Grade)
		})
	}
}

func TestBaseline_Inspection(t *testing.T) {
	t.Parallel()
	ep := perfect()
	ep.Cert.Signatures[1].Signature = sigRSA("SHA-1")
	res := rate(t, ep, cnsa2)
	require.Equal(t, "T", res.Grade, "PQC grade applies the SHA-1 rule")
	require.NotEqual(t, "T", res.Baseline.Grade, "the SSL guide has no SHA-1 rule (D-032)")

	ep = perfect()
	ep.Cert.Expired = true
	res = rate(t, ep, cnsa2)
	require.Equal(t, "F", res.Baseline.Grade)
	require.Equal(t, "A", res.Baseline.IfTrusted)
}

func TestBaseline_NotAssessed(t *testing.T) {
	t.Parallel()
	ep := perfect()
	ep.KeyExchanges = append(ep.KeyExchanges,
		algo.KeyExchange{Kind: algo.KexGroup, Group: "FrodoKEM"},
		algo.KeyExchange{Kind: algo.KexECDHEOtherCurve})
	ep.Ciphers = append(ep.Ciphers, "ROT13")
	ep.Protocols = append(ep.Protocols, "dtls9")
	ep.Cert.Leaf = algo.Key{Family: algo.FamilyComposite}
	res := rate(t, ep, cnsa2)
	notes := strings.Join(res.Baseline.Notes, "\n")
	assert.Contains(t, notes, "FrodoKEM")
	assert.Contains(t, notes, "ROT13")
	assert.Contains(t, notes, "Server key strength unknown")

	ep = perfect()
	ep.KeyExchanges = []algo.KeyExchange{{Kind: algo.KexGroup, Group: "FrodoKEM"}}
	res = rate(t, ep, cnsa2)
	assert.Equal(t, rating.Score(0), res.Baseline.Score)
	assert.Contains(t, strings.Join(res.Baseline.Notes, "\n"), "Not assessed: key_exchange")
}

func TestBaseline_KeyBits(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name string
		key  algo.Key
		want string
	}{
		{"baseline/keybits/SLH-DSA-128 is 3072", algo.Key{Family: algo.FamilySLHDSA, Param: "SLH-DSA-SHA2-128s"}, "93"},
		{"baseline/keybits/SLH-DSA-192 is 7680", algo.Key{Family: algo.FamilySLHDSA, Param: "SLH-DSA-SHA2-192s"}, "96"},
		{"baseline/keybits/SLH-DSA-256 is 15360", algo.Key{Family: algo.FamilySLHDSA, Param: "SLH-DSA-SHAKE-256f"}, "96"},
		{"baseline/keybits/Ed25519 is 3072", algo.Key{Family: algo.FamilyEd25519}, "93"},
		{"baseline/keybits/ECDSA P-256 is 3072", ecKey("P-256"), "93"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			ep := perfect()
			ep.Ciphers = []string{"AES-128-GCM", "AES-256-GCM"}
			ep.Cert.Leaf = c.key
			res := rate(t, ep, cnsa2)
			require.Equal(t, c.want, res.Baseline.Score.String())
		})
	}
}
