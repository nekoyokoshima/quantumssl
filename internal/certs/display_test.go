package certs_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestDisplay: certificate text keeps printable Unicode, NFC-normalised, and drops control,
// format, private-use and unassigned characters; at most four combining marks follow a base
// character; a field is cut at 256 characters with "…" (DECISIONS D-109).
func TestDisplay(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, in, want string }{
		{"ascii", "CN=example.com,O=Example", "CN=example.com,O=Example"},
		{"hebrew", "CN=רשות אישורים", "CN=רשות אישורים"},
		{"cyrillic", "CN=Тестовый сервер", "CN=Тестовый сервер"},
		{"rtl override inside O=", "O=Acme \u202etxt.exe\u202c Ltd", "O=Acme txt.exe Ltd"},
		{"isolates", "a\u2066b\u2069c\u2067d\u2068e", "abcde"},
		{"zero width", "zero\u200bwidth\u200c\u200djoin\u2060er\ufeff", "zerowidthjoiner"},
		{"soft hyphen", "soft\u00adhyphen", "softhyphen"},
		{"controls", "nul\x00 bell\x07 \x1b[31mred\x7f\u0085", "nul bell [31mred"},
		{"tag characters", "tag\U000E0041\U000E007F", "tag"},
		{"private use", "pua\ue000\U000F0000", "pua"},
		{"unassigned and noncharacters", "x\u0378\ufdd0\uffffy", "xy"},
		{"line and paragraph separators", "a\u2028b\u2029c", "abc"},
		{"hangul fillers", "a\u115fb\u1160c\u3164d\uffa0e", "abcde"},
		{"combining grapheme joiner", "CN=Trusted Root CA\u034f", "CN=Trusted Root CA"},
		{"mongolian vowel separator", "a\u180eb", "ab"},
		{"variation selectors", "a\ufe00b\ufe0fc\U000e0100d\U000e01efe", "abcde"},
		{"tag range", "a\U000e0000b\U000e007fc", "abc"},
		{"nfc", "e\u0301 A\u030a", "é Å"},
		{"spaces kept", "a\u00a0b\u3000c", "a\u00a0b\u3000c"},
		{"symbols kept", "≥ ✓ → €", "≥ ✓ → €"},
		{"invalid utf-8 shows a replacement", "a\xffb", "a�b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := certs.Display(tc.in)
			assert.Equal(t, tc.want, got)
			assert.Equal(t, got, certs.Display(got), "idempotent")
		})
	}
}

func TestDisplay_CombiningMarks(t *testing.T) {
	t.Parallel()
	in := "Z" + strings.Repeat("\u0301\u0308\u0323", 20) + "algo" + strings.Repeat("\u0300", 9)
	got := certs.Display(in)
	assert.LessOrEqual(t, maxMarkRun(got), certs.MaxMarks)
	assert.True(t, strings.HasSuffix(got, "algo"+strings.Repeat("\u0300", 4)) || strings.Contains(got, "alg"), got)
	assert.Less(t, utf8.RuneCountInString(got), 16, "a mark flood shrinks to the base and four marks: %q", got)
	assert.Equal(t, got, certs.Display(got), "idempotent")
}

func TestDisplay_Long(t *testing.T) {
	t.Parallel()
	in := strings.Repeat("ab", 500) // 1,000 characters
	got := certs.Display(in)
	assert.Equal(t, certs.MaxDisplay, utf8.RuneCountInString(got))
	assert.True(t, strings.HasSuffix(got, "…"))
	assert.Equal(t, in[:certs.MaxDisplay-1]+"…", got)
	assert.Equal(t, got, certs.Display(got), "idempotent")
	exact := strings.Repeat("x", certs.MaxDisplay)
	assert.Equal(t, exact, certs.Display(exact), "256 characters fit")
	marks := strings.Repeat("y", certs.MaxDisplay) + strings.Repeat("\u0301", 10)
	assert.Equal(t, certs.MaxDisplay, utf8.RuneCountInString(certs.Display(marks)), "counted after the marks are capped")
}

func maxMarkRun(s string) int {
	longest, run := 0, 0
	for _, r := range s {
		if unicode.In(r, unicode.Mn, unicode.Mc, unicode.Me) {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return longest
}

// TestUnicodeFixture: the hostile Unicode chain (unicode.pem) keeps its Hebrew and Cyrillic
// subjects, loses the override, zero-width and excess combining characters, and cuts the
// 1,000-character CN; its chain still builds, on the raw names.
func TestUnicodeFixture(t *testing.T) {
	t.Parallel()
	a := assess(t, "unicode.pem", "")
	require.Len(t, a.Chain, 3, "the chain links on raw subject and issuer bytes")
	leaf, inter, root := a.Chain[0], a.Chain[1], a.Chain[2]
	assert.Contains(t, leaf.Subject, "CN=Тестовый сервер")
	assert.Contains(t, leaf.Subject, "O=Acme txt.exe Ltd")
	assert.Contains(t, leaf.Subject, "OU=zerowidthjoiner")
	assert.Contains(t, leaf.Subject, "ST=invisible filler mvs vs tag", "invisible letters, marks and selectors dropped (review 4, R4-L2)")
	assert.Contains(t, root.Subject, "CN=רשות אישורים לבדיקה")
	assert.Equal(t, root.Subject, inter.Issuer)
	assert.Equal(t, certs.MaxDisplay, utf8.RuneCountInString(inter.Subject))
	assert.True(t, strings.HasSuffix(inter.Subject, "…"))
	assert.Equal(t, inter.Subject, leaf.Issuer, "the same cut on both sides")
	assert.Equal(t, rating.Untrusted, a.Trust, "the root is not an anchor")
	for _, c := range a.Chain {
		for _, s := range append([]string{c.Subject, c.Issuer}, c.SANs...) {
			for _, r := range s {
				assert.True(t, unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Zs), "U+%04X in %q", r, s)
				assert.False(t, certs.Invisible(r), "U+%04X in %q", r, s)
			}
			assert.LessOrEqual(t, maxMarkRun(s), certs.MaxMarks, s)
		}
	}
}

// selfSigned makes a CA certificate; issue makes a leaf it signs.
func selfSigned(t *testing.T, subject pkix.Name) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: subject, NotBefore: testNow.AddDate(-1, 0, 0),
		NotAfter: testNow.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c, k
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, dns ...string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "leaf"}, DNSNames: dns,
		NotBefore: testNow.AddDate(-1, 0, 0), NotAfter: testNow.AddDate(1, 0, 0), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &k.PublicKey, caKey)
	require.NoError(t, err)
	return der
}

func pemCerts(ders ...[]byte) []byte {
	var b []byte
	for _, d := range ders {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d})...)
	}
	return b
}

func assessWith(t *testing.T, bundle, anchors []byte, hostname string) *certs.Assessment {
	t.Helper()
	ts, err := certs.NewTrustStore(testRules(t), certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "test", PEM: anchors}}})
	require.NoError(t, err)
	b, err := certs.ParseBytes("in.pem", bundle, certs.ParseOptions{MaxBytes: certs.CLIMaxBytes, MaxCerts: certs.CLIMaxCerts})
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: ts, Hostname: hostname, Now: fixedClock})
	require.NoError(t, err)
	return a
}

// TestRawCertificateNotDisplay proves the owner's rule for D-109: validation, host name matching
// and the rating use the raw certificate, never the display string.
func TestRawCertificateNotDisplay(t *testing.T) {
	t.Parallel()
	// Two CAs whose subjects differ only by a zero-width space: their display strings are equal.
	realCA, realCAKey := selfSigned(t, pkix.Name{CommonName: "Root", Organization: []string{"Example\u200bCorp"}})
	fake, _ := selfSigned(t, pkix.Name{CommonName: "Root", Organization: []string{"ExampleCorp"}})
	leaf := issue(t, realCA, realCAKey, "host.example")
	realCAPEM, fakePEM := pemCerts(realCA.Raw), pemCerts(fake.Raw)
	pr, err := certs.Parse(realCA.Raw, testRules(t))
	require.NoError(t, err)
	pf, err := certs.Parse(fake.Raw, testRules(t))
	require.NoError(t, err)
	require.Equal(t, pr.Subject, pf.Subject, "the display strings are the same")

	t.Run("validation", func(t *testing.T) {
		t.Parallel()
		a := assessWith(t, pemCerts(leaf), fakePEM, "")
		assert.NotEqual(t, rating.Trusted, a.Trust, "an anchor with the same display subject is not the issuer: %s", a.TrustDetail)
		a = assessWith(t, pemCerts(leaf), realCAPEM, "")
		assert.Equal(t, rating.Trusted, a.Trust, a.TrustDetail)
		// The real CA supplied with the leaf, the fake one trusted: still not trusted.
		a = assessWith(t, pemCerts(leaf, realCA.Raw), fakePEM, "")
		assert.NotEqual(t, rating.Trusted, a.Trust)
	})

	t.Run("host name", func(t *testing.T) {
		t.Parallel()
		// A DNS SAN longer than a displayed field: the display is cut, matching uses the raw SAN.
		long := strings.Repeat(strings.Repeat("a", 60)+".", 5) + "example"
		lc := issue(t, realCA, realCAKey, long)
		a := assessWith(t, pemCerts(lc), realCAPEM, long)
		require.NotEqual(t, long, a.Leaf.SANs[0], "the displayed SAN is cut")
		assert.False(t, a.Mismatch, "the full name matches the raw SAN")
		cut := strings.TrimSuffix(a.Leaf.SANs[0], "…")
		a = assessWith(t, pemCerts(lc), realCAPEM, cut)
		assert.True(t, a.Mismatch, "the displayed prefix does not match")
	})

	t.Run("rating", func(t *testing.T) {
		t.Parallel()
		// A lone CA certificate is its own root: decided on the raw certificate.
		a := assessWith(t, realCAPEM, realCAPEM, "")
		assert.True(t, a.Evidence().RootSameAsLeaf)
		// A CA certificate issued by the real root whose subject displays exactly as the root's:
		// equal display subjects, different certificates.
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: fake.Subject, NotBefore: testNow.AddDate(-1, 0, 0),
			NotAfter: testNow.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, tpl, realCA, &k.PublicKey, realCAKey)
		require.NoError(t, err)
		a = assessWith(t, pemCerts(der), realCAPEM, "")
		ev := a.Evidence()
		require.NotNil(t, ev.Root, a.TrustDetail)
		require.True(t, ev.LeafIsCA)
		require.Equal(t, ev.RootSubject, ev.LeafSubject, "the display subjects are equal")
		assert.False(t, ev.RootSameAsLeaf, "but they are two certificates")
	})
}
