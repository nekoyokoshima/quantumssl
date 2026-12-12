package rating_test

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// row2 is worked example 2 (TLS 1.3, SecP384r1MLKEM1024, AES-256-GCM) with a given chain.
func row2(ce rating.CertEvidence) rating.Endpoint {
	return rating.Endpoint{
		Protocols: []string{algo.TLS13}, KeyExchanges: groups("SecP384r1MLKEM1024"),
		Ciphers: []string{"AES-256-GCM"}, EarlyData: algo.No, Cert: ce,
	}
}

func inspectionIDs(r *rating.Result) []string {
	var out []string
	for _, h := range r.Inspection {
		out = append(out, h.ID)
	}
	return out
}

func findingsIn(r *rating.Result, category string) []rating.Finding {
	var out []rating.Finding
	for _, f := range r.Findings {
		if f.Category == category {
			out = append(out, f)
		}
	}
	return out
}

// TestR15 checks rating guide R15 on both sides of 15 March 2027 (00:00:00 UTC) and for public,
// private and unknown anchors, in both profiles (SPEC §14 Phase 2.5; DECISIONS D-083).
func TestR15(t *testing.T) {
	t.Parallel()
	p256Root := func(anchor rating.AnchorKind, at time.Time) rating.CertEvidence {
		ce := chain(rsaKey(3072), rsaKey(3072), ecKey("P-256"), sigRSA("SHA-384"))
		ce.Signatures[1].Signature = sigEC("SHA-384")
		ce.AnchorKind, ce.AssessedAt = anchor, at
		return ce
	}
	cases := []struct {
		name     string
		ce       rating.CertEvidence
		r15      bool   // cap R15 fired
		t        bool   // CI-CHROME-P256 fired (grade T)
		grade    string // nist grade (no R9 under nist)
		finding  bool   // browser_trust finding present
		warning  bool   // private-anchor note note
		evidence string
	}{
		{"public/one second before", p256InterChain(rating.AnchorPublic, beforeChrome), true, false, "B", true, false, "1 day left"},
		{"public/test clock (101 days before)", p256InterChain(rating.AnchorPublic, testNow), true, false, "B", true, false, "101 days left"},
		{"public/at the deadline", p256InterChain(rating.AnchorPublic, atChrome), true, true, "T", true, false, "since 15 March 2027"},
		{"public/after", p256InterChain(rating.AnchorPublic, atChrome.AddDate(1, 0, 0)), true, true, "T", true, false, "since 15 March 2027"},
		{"private/before", p256InterChain(rating.AnchorPrivate, beforeChrome), false, false, "A", true, true, ""},
		{"private/after", p256InterChain(rating.AnchorPrivate, atChrome), false, false, "A", true, true, ""},
		{"unknown anchor/before (treated as public for the cap)", p256InterChain(rating.AnchorUnknown, beforeChrome), true, false, "B", true, false, "1 day left"},
		{"unknown anchor/after (no T without a public root)", p256InterChain(rating.AnchorUnknown, atChrome), true, false, "B", true, false, "since"},
		{"P-256 root/public/after", p256Root(rating.AnchorPublic, atChrome), true, true, "T", true, false, "CN=Root has an ECDSA P-256 key"},
		{"P-256 root/private/after", p256Root(rating.AnchorPrivate, atChrome), false, false, "A", true, true, ""},
		{"no P-256 CA/after", func() rating.CertEvidence {
			ce := chain(rsaKey(3072), ecKey("P-384"), rsaKey(3072), sigRSA("SHA-384"))
			ce.AnchorKind, ce.AssessedAt = rating.AnchorPublic, atChrome
			return ce
		}(), false, false, "A", false, false, ""},
		{"P-256 leaf only (subscriber keys not affected)/after", func() rating.CertEvidence {
			ce := chain(ecKey("P-256"), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384"))
			ce.AnchorKind, ce.AssessedAt = rating.AnchorPublic, atChrome
			return ce
		}(), false, false, "A", false, false, ""},
	}
	for _, tc := range cases {
		for _, p := range []rating.Profile{cnsa2, nist} {
			t.Run(tc.name+"/"+string(p), func(t *testing.T) {
				t.Parallel()
				res := rate(t, row2(tc.ce), p)
				assert.Equal(t, tc.r15, contains(res.CapIDs(), "R15"), "R15 cap")
				assert.Equal(t, tc.t, contains(inspectionIDs(res), "CI-CHROME-P256"), "CI-CHROME-P256")
				if p == nist {
					assert.Equal(t, tc.grade, res.Grade)
				}
				if tc.t {
					assert.Equal(t, "T", res.Grade)
				}
				if tc.r15 {
					assert.Contains(t, capByID(res, "R15").Evidence, tc.evidence)
				}
				fs := findingsIn(res, "browser_trust")
				assert.Equal(t, tc.finding, len(fs) > 0, "browser_trust finding")
				for _, f := range fs {
					assert.Equal(t, rules.Weak, f.Status)
					assert.Contains(t, f.Deadlines, rules.ChromeP256Deadline)
				}
				hasWarning := false
				for _, n := range res.Notes {
					hasWarning = hasWarning || strings.HasPrefix(n, "Note: an ECDSA P-256 CA key")
				}
				assert.Equal(t, tc.warning, hasWarning, "private-anchor note")
			})
		}
	}
}

// TestR15_Unknown: R15 never fires on missing data, but blocks A+ (D-038).
func TestR15_Unknown(t *testing.T) {
	t.Parallel()
	t.Run("no assessment time", func(t *testing.T) {
		ce := p256InterChain(rating.AnchorPublic, time.Time{})
		res := rate(t, row2(ce), nist)
		assert.NotContains(t, res.CapIDs(), "R15")
		assert.Equal(t, "A", res.Grade, "no cap, but no A+ either")
		assert.Contains(t, res.APlusBlockers, "some items could not be checked")
		assert.Contains(t, strings.Join(res.Notes, ";"), "Not assessed: whether a CA in the chain has an ECDSA P-256 key that Chrome, Edge and Apple will stop trusting.")
	})
	t.Run("root not known", func(t *testing.T) {
		ep := perfect()
		ep.Cert.Root = nil
		res := rate(t, ep, cnsa2)
		assert.NotContains(t, res.CapIDs(), "R15")
		assert.Equal(t, "A", res.Grade)
		assert.Contains(t, res.APlusBlockers, "some items could not be checked")
		assert.Contains(t, strings.Join(res.Notes, ";"), "Not assessed: whether a CA in the chain has an ECDSA P-256 key that Chrome, Edge and Apple will stop trusting.")
	})
	t.Run("ML-DSA chain with known root still gets A+", func(t *testing.T) {
		assert.Equal(t, "A+", rate(t, perfect(), cnsa2).Grade)
	})
}

// TestR15_CertificateOnly: R15 also applies to uploads (rating guide §5 step 3).
func TestR15_CertificateOnly(t *testing.T) {
	t.Parallel()
	res := rateCert(t, p256InterChain(rating.AnchorPublic, atChrome), nist)
	assert.Contains(t, res.CapIDs(), "R15")
	assert.Equal(t, "T", res.Grade)
	res = rateCert(t, p256InterChain(rating.AnchorPrivate, atChrome), nist)
	assert.NotContains(t, res.CapIDs(), "R15")
	assert.NotEqual(t, "T", res.Grade)
	// A lone uploaded P-256 CA certificate (leaf is the CA) counts too.
	ca := rating.CertEvidence{
		LeafSubject: "CN=P-256 CA", Leaf: ecKey("P-256"), LeafIsCA: true, Trust: rating.Trusted,
		Root: keyPtr(ecKey("P-256")), RootSubject: "CN=P-256 CA", RootSameAsLeaf: true, AnchorKind: rating.AnchorPublic, AssessedAt: testNow,
		Signatures: []rating.SignatureEvidence{{Subject: "CN=P-256 CA", Signature: sigEC("SHA-256"), SignerKey: keyPtr(ecKey("P-256"))}},
		Revoked:    algo.Unknown,
	}
	res = rateCert(t, ca, nist)
	require.Contains(t, res.CapIDs(), "R15")
	assert.Len(t, findingsIn(res, "browser_trust"), 1, "the CA is listed once, not as leaf and root")
	// Two CAs whose display subjects are equal but which are different certificates (the raw
	// subjects differ, for example by a dropped zero-width character): both are listed. The
	// rating never compares display strings (D-109).
	ca.RootSameAsLeaf = false
	res = rateCert(t, ca, nist)
	require.Contains(t, res.CapIDs(), "R15")
	assert.Len(t, findingsIn(res, "browser_trust"), 2, "equal display subjects do not make one certificate")
}

// TestP256LeafFinding: a P-256 leaf key gets the browsers' advice in both profiles, no score change.
func TestP256LeafFinding(t *testing.T) {
	t.Parallel()
	ce := chain(ecKey("P-256"), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384"))
	for _, p := range []rating.Profile{cnsa2, nist} {
		res := rate(t, row2(ce), p)
		leaf := findingsIn(res, "leaf_key")
		require.Len(t, leaf, 1)
		assert.Contains(t, leaf[0].Detail, "Chrome and Microsoft urge moving server keys off ECDSA P-256, and Apple urges CAs to stop issuing such certificates now.")
		assert.Contains(t, leaf[0].Detail, "possibly with little notice")
	}
	res := rate(t, row2(chain(ecKey("P-384"), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384"))), nist)
	assert.NotContains(t, findingsIn(res, "leaf_key")[0].Detail, "Chrome")
}

// TestDeadlines checks that findings carry the deadlines that apply (SPEC §9.6 item 6).
func TestDeadlines(t *testing.T) {
	t.Parallel()
	ids := func(r *rating.Result) []string {
		var out []string
		for _, d := range r.Deadlines {
			out = append(out, d.ID)
		}
		return out
	}
	ex1 := rating.Endpoint{
		Protocols: []string{algo.TLS12}, KeyExchanges: groups("x25519"), Ciphers: []string{"AES-128-GCM", "3DES-EDE"},
		EarlyData: algo.No, Cert: chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-1")),
	}
	res := rate(t, ex1, nist)
	assert.Equal(t, []string{"ir8547-112bit", "eo14306-tls13", "eo14412-pqc-key-establishment", "ir8547-sha1", "ir8547-deprecated", "eo14412-pqc-signatures", "ir8547-disallowed"}, ids(res))
	// SHA-224 signatures get the 112-bit date ("2030"), not SHA-1's "after 2030" (D-124).
	ex224 := ex1
	ex224.Ciphers = []string{"AES-128-GCM"}
	ex224.Cert = chain(rsaKey(2048), rsaKey(2048), rsaKey(4096), sigRSA("SHA-224"))
	got := ids(rate(t, ex224, nist))
	assert.Contains(t, got, "ir8547-112bit")
	assert.NotContains(t, got, "ir8547-sha1")
	for _, d := range res.Deadlines {
		require.NotNil(t, d.Days)
		assert.False(t, d.Passed)
	}
	res = rate(t, ex1, cnsa2)
	assert.Equal(t, []string{"cnssp15-new-acquisitions", "cnssp15-burned-in-roots", "eo14306-tls13", "cnssp15-phase-out", "cnssp15-full-qr"}, ids(res),
		"date order; the RSA 4096 root is INTERIM under cnsa2, so the 2027 burned-in root rule applies")
	assert.NotContains(t, ids(res), "ir8547-deprecated", "IR 8547 dates are for the nist profile")

	// Chrome deadline: days left, passed, and its "may move earlier" note.
	res = rate(t, row2(p256InterChain(rating.AnchorPublic, testNow)), nist)
	d, ok := res.NextDeadline(findingsIn(res, "browser_trust")[0])
	require.True(t, ok)
	assert.Equal(t, rules.ChromeP256Deadline, d.ID)
	assert.Equal(t, 101, *d.Days)
	assert.Equal(t, "in 101 days", d.Relative())
	assert.Contains(t, d.Note, "may move earlier")
	res = rate(t, row2(p256InterChain(rating.AnchorPublic, atChrome.AddDate(0, 0, 3))), nist)
	d, _ = res.NextDeadline(findingsIn(res, "browser_trust")[0])
	assert.True(t, d.Passed)
	assert.Equal(t, "passed 3 days ago", d.Relative())

	// A PASS finding has no deadline.
	res = rate(t, perfect(), cnsa2)
	assert.Empty(t, res.Deadlines)
	_, ok = res.NextDeadline(res.Findings[0])
	assert.False(t, ok)
}

// TestP256Dates: Apple's and Windows' earlier dates sit on the findings they are about, for public
// and unknown roots only, and the P-256 CA finding keeps 15 March as its next date (D-152, G127).
func TestP256Dates(t *testing.T) {
	t.Parallel()
	const apple, windows = "apple-p256-issuance", "windows-p256-roots"
	day := func(m time.Month, d int) time.Time { return time.Date(2027, m, d, 0, 0, 0, 0, time.UTC) }
	with := func(ce rating.CertEvidence, a rating.AnchorKind, at time.Time) rating.CertEvidence {
		ce.AnchorKind, ce.AssessedAt = a, at
		return ce
	}
	p256Root := func() rating.CertEvidence { // RSA leaf <- RSA intermediate <- P-256 root
		return chain(rsaKey(3072), rsaKey(3072), ecKey("P-256"), sigRSA("SHA-384"))
	}
	both := func() rating.CertEvidence { // RSA leaf <- P-256 intermediate <- P-256 root
		return chain(rsaKey(3072), ecKey("P-256"), ecKey("P-256"), sigEC("SHA-256"))
	}
	named := func() rating.CertEvidence { // names that say P-256 do not make a P-256 key
		ce := p256InterChain(rating.AnchorPublic, testNow)
		ce.RootSubject, ce.Signatures[1].Subject = "CN=ECDSA P-256 (ECDSA P-256)", "CN=ECDSA P-256"
		ce.Intermediates[0] = ecKey("P-384")
		ce.Intermediates = append(ce.Intermediates, ecKey("P-256"))
		ce.Signatures[0].SignerKey = keyPtr(ecKey("P-384"))
		ce.Signatures[1].SignerKey = keyPtr(ecKey("P-256"))
		return ce
	}
	caLeaf := func() rating.CertEvidence {
		ce := p256InterChain(rating.AnchorPublic, testNow)
		ce.LeafIsCA = true
		return ce
	}
	cases := []struct {
		name           string
		ce             rating.CertEvidence
		apple, windows bool
	}{
		{"P-256 intermediate/public", with(p256InterChain("", testNow), rating.AnchorPublic, testNow), true, false},
		{"P-256 intermediate/unknown root counts as public", with(p256InterChain("", testNow), rating.AnchorUnknown, testNow), true, false},
		{"P-256 intermediate/private", with(p256InterChain("", testNow), rating.AnchorPrivate, testNow), false, false},
		{"P-256 root, RSA issuing CA/public", with(p256Root(), rating.AnchorPublic, testNow), false, true},
		{"P-256 root, RSA issuing CA/private", with(p256Root(), rating.AnchorPrivate, testNow), false, false},
		{"P-256 intermediate and root/public", with(both(), rating.AnchorPublic, testNow), true, true},
		{"no assessment time", with(both(), rating.AnchorPublic, time.Time{}), false, false},
		{"names only", with(named(), rating.AnchorPublic, testNow), false, false},
		{"an uploaded CA certificate is not a server certificate", with(caLeaf(), rating.AnchorPublic, testNow), false, false},
		{"P-256 leaf only", with(chain(ecKey("P-256"), rsaKey(3072), rsaKey(3072), sigRSA("SHA-384")), rating.AnchorPublic, testNow), false, false},
	}
	for _, tc := range cases {
		for _, p := range []rating.Profile{cnsa2, nist} {
			t.Run(tc.name+"/"+string(p), func(t *testing.T) {
				res := rate(t, row2(tc.ce), p)
				for _, f := range res.Findings {
					first := f.Category == "signature" && strings.HasSuffix(f.Item, " on "+tc.ce.LeafSubject)
					assert.Equal(t, tc.apple && first, contains(f.Deadlines, apple), "%s %s: Apple's date", f.Category, f.Item)
					assert.Equal(t, tc.windows && f.Category == "root_key", contains(f.Deadlines, windows), "%s %s: Windows' date", f.Category, f.Item)
				}
				root := findingsIn(res, "root_key")[0]
				assert.Equal(t, isP256Root(tc.ce) && tc.ce.AnchorKind != rating.AnchorPrivate,
					strings.Contains(root.Detail, "If this root is in the Microsoft Trusted Root Program, Windows stops trusting it on 23 February 2027."), root.Detail)
				for _, f := range findingsIn(res, "browser_trust") {
					assert.Equal(t, []string{rules.ChromeP256Deadline}, f.Deadlines)
				}
			})
		}
	}

	// Both sides of each date, and no grade moves before 15 March.
	for _, tc := range []struct {
		at                         time.Time
		applePassed, windowsPassed bool
	}{
		{day(1, 15).Add(-time.Second), false, false}, {day(1, 15), true, false},
		{day(2, 23).Add(-time.Second), true, false}, {day(2, 23), true, true}, {beforeChrome, true, true},
	} {
		res := rate(t, row2(with(both(), rating.AnchorPublic, tc.at)), nist)
		assert.Equal(t, "B", res.Grade, tc.at)
		got := map[string]bool{}
		for _, d := range res.Deadlines {
			got[d.ID] = d.Passed
		}
		assert.Equal(t, tc.applePassed, got[apple], tc.at)
		assert.Equal(t, tc.windowsPassed, got[windows], tc.at)
		d, ok := res.NextDeadline(findingsIn(res, "browser_trust")[0])
		require.True(t, ok)
		assert.Equal(t, rules.ChromeP256Deadline, d.ID, "the P-256 CA finding keeps 15 March")
	}
}

func isP256Root(ce rating.CertEvidence) bool { return ce.Root != nil && ce.Root.Curve == "P-256" }

// TestP256Texts: the finding names Chrome, Edge and Apple, says that Firefox has no date, and does
// not call a root private as a fact or promise that Edge spares private CAs (D-152).
func TestP256Texts(t *testing.T) {
	t.Parallel()
	detail := func(a rating.AnchorKind, at time.Time) string {
		return findingsIn(rate(t, row2(p256InterChain(a, at)), nist), "browser_trust")[0].Detail
	}
	assert.Equal(t, "Chrome, Edge and Apple block publicly trusted chains that rely on an ECDSA P-256 CA key from 15 March 2027 (101 days left; Chrome says the date may move earlier). Firefox has announced no date.", detail(rating.AnchorPublic, testNow))
	assert.Equal(t, "Chrome, Edge and Apple have blocked publicly trusted chains that rely on an ECDSA P-256 CA key since 15 March 2027: users of Chrome and Edge see a full-page warning. Firefox has announced no date.", detail(rating.AnchorPublic, atChrome))
	assert.Equal(t, "Chrome, Edge and Apple block publicly trusted chains that rely on an ECDSA P-256 CA key from 15 March 2027 (assessment date unknown). Firefox has announced no date.", detail(rating.AnchorPublic, time.Time{}))
	assert.True(t, strings.HasSuffix(detail(rating.AnchorUnknown, testNow), "Firefox has announced no date. The trust anchor is not known, so the chain is treated as public."))
	assert.Equal(t, "This chain ends at a trust anchor that is not in the Chrome Root Store, so it is treated as private and no grade cap applies. Chrome and Apple block only CAs in their own root programmes from 15 March 2027; Microsoft does not say whether Edge spares private CAs.", detail(rating.AnchorPrivate, testNow))
}

func TestDeadlineView_Relative(t *testing.T) {
	t.Parallel()
	n := func(i int) *int { return &i }
	assert.Equal(t, "assessment date unknown", rating.DeadlineView{}.Relative())
	assert.Equal(t, "today", rating.DeadlineView{Passed: true, Days: n(0)}.Relative())
	assert.Equal(t, "later today", rating.DeadlineView{Days: n(0)}.Relative())
	assert.Equal(t, "in 2 days", rating.DeadlineView{Days: n(2)}.Relative())
	// Days under one year, then whole years (owner's review of the G43 goldens).
	for days, want := range map[int]string{1: "in 1 day", 364: "in 364 days", 365: "in 1 year", 729: "in 1 year",
		730: "in 2 years", 1488: "in 4 years", 1853: "in 5 years"} {
		assert.Equal(t, want, rating.DeadlineView{Days: n(days)}.Relative(), days)
	}
	assert.Equal(t, "passed 1 year ago", rating.DeadlineView{Passed: true, Days: n(-400)}.Relative())
	assert.Equal(t, "passed 30 days ago", rating.DeadlineView{Passed: true, Days: n(-30)}.Relative())
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func capByID(r *rating.Result, id string) rating.AppliedCap {
	for _, c := range r.Caps {
		if c.ID == id {
			return c
		}
	}
	return rating.AppliedCap{}
}
