package rating_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// TestSummary_WorkedExamples pins the summary of every worked example in both profiles.
func TestSummary_WorkedExamples(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for _, ex := range workedExamples() {
		for _, p := range []rating.Profile{cnsa2, nist} {
			res := rate(t, ex.ep, p)
			fmt.Fprintf(&b, "7/%s/%s\n  %s %s\n", p, ex.name, res.Grade, res.Summary)
			checkSummaryShape(t, res.Summary)
		}
	}
	checkGolden(t, "summaries", b.String())
}

var summaryInternalRef = regexp.MustCompile(`\bD-\d{3}\b|\bG\d{2}\b|\bR\d{1,2}\b|CI-[A-Z]|spec/|docs/|_|--`)

// checkSummaryShape checks the plan §6 rules every summary follows.
func checkSummaryShape(t *testing.T, s string) {
	t.Helper()
	require.NotEmpty(t, s)
	assert.True(t, strings.HasSuffix(s, "."), s)
	assert.NotContains(t, strings.TrimSuffix(s, "."), ". ", "one sentence: %s", s)
	assert.LessOrEqual(t, len(s), 240, s)
	assert.NotRegexp(t, summaryInternalRef, s)
	assert.NotContains(t, s, "!", s)
	assert.Regexp(t, `^[A-Z]`, s)
}

// TestSummary_Rules checks each of the seven rules (plan §6.1) with an exact sentence, both
// profiles where they differ. The rows marked "plan §6.2" are the plan's worked examples.
func TestSummary_Rules(t *testing.T) {
	t.Parallel()
	w := workedExamples()
	ep := func(i int) rating.Endpoint { return w[i].ep }
	mut := func(e rating.Endpoint, f func(*rating.Endpoint)) rating.Endpoint { f(&e); return e }
	certRes := func(ce rating.CertEvidence, p rating.Profile) *rating.Result { return rateCert(t, ce, p) }
	expired := chain(rsaKey(3072), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384"))
	expired.Expired = true
	untrusted := chain(ecKey("P-384"), ecKey("P-384"), ecKey("P-384"), sigEC("SHA-384"))
	untrusted.Trust, untrusted.TrustDetail = rating.Untrusted, "self-signed"
	leafOnly := chain(mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), mldsa("ML-DSA-87"), sigMLDSA("ML-DSA-87"))
	leafOnly.Intermediates, leafOnly.IntermediateSubjects, leafOnly.Root, leafOnly.RootSubject = nil, nil, nil, ""
	leafOnly.Signatures = leafOnly.Signatures[:1]
	leafOnly.Trust, leafOnly.LeafOnly, leafOnly.AnchorKind = rating.IssuerMissing, true, rating.AnchorUnknown
	rsa2048 := chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-256"))
	mismatch := chain(rsaKey(3072), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384"))
	mismatch.HostnameChecked, mismatch.HostnameMismatch = true, true
	cases := []struct {
		name string
		res  *rating.Result
		want string
	}{
		// Rule 4: A+ (plan §6.2 #1 is testenv S8, the worked example 7.4).
		{"4/A+/endpoint/cnsa2", rate(t, perfect(), cnsa2), "Matches the CNSA 2.0 TLS profile in every point QuantumSSL checks: TLS 1.3, MLKEM1024, AES-256-GCM and ML-DSA-87 only."},
		{"4/A+/endpoint/nist", rate(t, perfect(), nist), "Post-quantum throughout: TLS 1.3 only, ML-KEM key exchange, AES-256-GCM and post-quantum signatures."},
		{"4/A+/certificate/cnsa2", certRes(perfect().Cert, cnsa2), "Every key and signature in the chain is ML-DSA-87, and the chain is trusted."},
		{"4/A+/certificate/nist", certRes(perfect().Cert, nist), "Every key and signature in the chain is post-quantum and NIST-approved, and the chain is trusted."},
		// Rule 5: A, not A+ (plan §6.2 #2: S1 = 7.2; #9: the leaf-only ML-DSA-87 certificate).
		{"5/S1/cnsa2", rate(t, ep(1), cnsa2), "Not A+ because a key exchange group other than MLKEM1024 is accepted; first, offer MLKEM1024 too."},
		{"5/leaf only/nist", certRes(leafOnly, nist), "Not A+ because the chain's trust could not be determined; first, supply the full chain, or the root as a trust anchor."},
		// Rule 3: a cap lowered the grade (plan §6.2 #3: S2 = 7.5).
		{"3/S2/cnsa2", rate(t, ep(4), cnsa2), "Held at A- because classical-only key exchange is still accepted next to post-quantum; first, remove the classical-only key exchange groups."},
		{"3/0-RTT/nist", rate(t, mut(ep(1), func(e *rating.Endpoint) { e.EarlyData = algo.Yes }), nist), "Held at A- because the server offers 0-RTT (early data); first, turn off 0-RTT (early data)."},
		// Rule 6: a cap fired without lowering the grade (plan §6.2 #4 and #5: S3 = 7.1).
		{"6/S3/cnsa2", rate(t, ep(0), cnsa2), "Graded on score: no post-quantum key exchange is accepted; first, enable MLKEM1024 key exchange in TLS 1.3."},
		{"6/S3/nist", rate(t, ep(0), nist), "Graded on score: no post-quantum key exchange is accepted; first, enable post-quantum key exchange in TLS 1.3, such as X25519MLKEM768."},
		// Rule 2: a set:F cap (plan §6.2 #6: S5, the worked example 7.6).
		{"2/SSL 3.0/cnsa2", rate(t, ep(5), cnsa2), "Fails because SSL 2.0 or SSL 3.0 is accepted; first, turn off SSL 2.0 and SSL 3.0."},
		// Rule 1: inspection (plan §6.2 #7 expired, #8 untrusted).
		{"1/expired/cnsa2", certRes(expired, cnsa2), "Fails because the certificate has expired (C without this); first, renew the certificate."},
		{"1/untrusted/nist", certRes(untrusted, nist), "Not trusted because the chain does not validate (C without this); first, serve a chain that ends at a trusted root."},
		{"1/Chrome P-256/cnsa2", rate(t, ep(7), cnsa2), "Not trusted by Chrome, Edge and Apple because a CA in the chain has an ECDSA P-256 key (B without this); first, get a certificate from a CA that does not use an ECDSA P-256 key."},
		{"1/mismatch/cnsa2", certRes(mismatch, cnsa2), "The certificate does not match the host name (C without this); first, serve a certificate that names this host."},
		// Rule 7: the issue behind the weakest category (plan §6.2 #10).
		{"7/RSA 2048/nist", certRes(rsa2048, nist), "Graded on score: the leaf key is allowed for now but not post-quantum; first, plan to reissue the certificate with ML-DSA."},
		{"7/RSA 2048/cnsa2", certRes(rsa2048, cnsa2), "Graded on score: the leaf key is not approved under CNSA 2.0 or CNSA 1.0; first, reissue the certificate with a P-384 or RSA 3072 key, and plan ML-DSA-87."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, c.res.Summary)
			checkSummaryShape(t, c.res.Summary)
		})
	}
}

// TestSummary_NoUntrustedText checks that certificate text never reaches the summary, even when
// the certificate's subjects are the only thing that differs.
func TestSummary_NoUntrustedText(t *testing.T) {
	t.Parallel()
	const evil = "CN=evil\u202e<script>"
	ce := chain(rsaKey(2048), rsaKey(2048), rsaKey(2048), sigRSA("SHA-1"))
	ce.LeafSubject, ce.RootSubject, ce.TrustAnchor, ce.TrustDetail = evil, evil, evil, evil
	ce.Trust = rating.Untrusted
	for i := range ce.Signatures {
		ce.Signatures[i].Subject = evil
	}
	for _, p := range []rating.Profile{cnsa2, nist} {
		res := rateCert(t, ce, p)
		assert.NotContains(t, res.Summary, "evil", p)
		checkSummaryShape(t, res.Summary)
	}
}

// TestRemedies_EveryNonPass checks that every finding, cap and inspection hit that is not Pass
// carries a remedy with sources, and that no Pass finding has one.
func TestRemedies_EveryNonPass(t *testing.T) {
	t.Parallel()
	var results []*rating.Result
	for _, ex := range workedExamples() {
		for _, p := range []rating.Profile{cnsa2, nist} {
			results = append(results, rate(t, ex.ep, p))
		}
	}
	weird := chain(algo.Key{Family: algo.FamilyRSA, Bits: 2048, Weak: true, WeakReason: "ROCA"}, rsaKey(1024), ecKey("P-192"), sigRSA("MD5"))
	weird.Expired, weird.HasRevocationURL, weird.Trust = true, false, rating.Unverifiable
	weird.AssessedAt = time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	for _, p := range []rating.Profile{cnsa2, nist} {
		results = append(results, rateCert(t, weird, p))
	}
	n := 0
	for _, res := range results {
		for _, f := range res.Findings {
			if f.Status == rules.Pass {
				assert.Nil(t, f.Remedy, f.Item)
				continue
			}
			require.NotNil(t, f.Remedy, "%s %s %s", res.Profile, f.Category, f.Item)
			assert.NotEmpty(t, f.Remedy.Sources, f.Item)
			assert.True(t, strings.HasSuffix(f.Remedy.Text, "."), f.Remedy.Text)
			n++
		}
		for _, c := range res.Caps {
			require.NotNil(t, c.Remedy, c.ID)
			assert.NotEmpty(t, c.Remedy.Sources, c.ID)
		}
		for _, h := range res.Inspection {
			require.NotNil(t, h.Remedy, h.ID)
			assert.NotEmpty(t, h.Remedy.Sources, h.ID)
		}
	}
	assert.Greater(t, n, 100)
}
