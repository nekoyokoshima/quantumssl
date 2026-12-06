package report

import (
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

func TestClean(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, want string }{
		{"plain text ≥ αβγ доменное", "plain text ≥ αβγ доменное"},
		{"bell\x07 nul\x00 esc\x1b[31m del\x7f c1\u0085", "bell[U+0007] nul[U+0000] esc[U+001B][31m del[U+007F] c1[U+0085]"},
		{"\u202eevil\u202c \u2066x\u2069 \u200e\u200f\u061c", "[U+202E]evil[U+202C] [U+2066]x[U+2069] [U+200E][U+200F][U+061C]"},
		{"zero\u200bwidth \ufeff soft\u00adhyphen tag\U000E0041", "zero[U+200B]width [U+FEFF] soft[U+00AD]hyphen tag[U+E0041]"},
		{"line\u2028para\u2029 tab\t nl\n", "line[U+2028]para[U+2029] tab[U+0009] nl[U+000A]"},
		{"private\ue000 nonchar\ufdd0\uffff\U0001FFFE", "private[U+E000] nonchar[U+FDD0][U+FFFF][U+1FFFE]"},
		{"bad\xffutf8\xc3", "bad�utf8�"},
		{"", ""},
	}
	for _, tc := range cases {
		got := Clean(tc.in)
		assert.Equal(t, tc.want, got, "%q", tc.in)
		assert.Equal(t, got, Clean(got), "idempotent: %q", tc.in)
	}
	long := strings.Repeat("x", 5000)
	got := Clean(long)
	assert.LessOrEqual(t, utf8.RuneCountInString(got), MaxValue)
	assert.True(t, strings.HasSuffix(got, "… [4008 more characters]"), got[len(got)-40:])
	assert.Equal(t, got, Clean(got))
	exact := strings.Repeat("y", MaxValue)
	assert.Equal(t, exact, Clean(exact), "exactly MaxValue characters is kept")
	expands := strings.Repeat("\x07", 600)
	got = Clean(expands)
	assert.LessOrEqual(t, utf8.RuneCountInString(got), MaxValue, "escapes count towards the cap")
	assert.Contains(t, got, "more characters]")
	assert.Equal(t, got, Clean(got))
}

func TestMarkdownCode(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   string
		cell bool
		want string
	}{
		{"plain", false, "`plain`"},
		{"a | b", false, "`a | b`"},
		{"a | b", true, "`a \\| b`"},
		{"has `tick`", false, "`` has `tick` ``"},
		{"`lead", false, "`` `lead ``"},
		{"two `` ticks", false, "```two `` ticks```"},
		{" spaced ", false, "`  spaced  `"},
		{"multi\nline", false, "`multi[U+000A]line`"},
		{"", false, ""},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, mdCode(tc.in, tc.cell), "%q", tc.in)
	}
	assert.Equal(t, `a\\b \| c &lt;d&gt; \*e\* \_f\_ \[g\] \#h \`+"`"+`i`, md("a\\b | c <d> *e* _f_ [g] #h `i"))
}

func TestCSVCell(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"=SUM(A1)": "'=SUM(A1)", "+1": "'+1", "-1": "'-1", "@cmd": "'@cmd", "\tx": "'[U+0009]x",
		"\rx": "'[U+000D]x", "example.com": "example.com", "": "", "a=b": "a=b",
	} {
		got := CSVCell(in)
		if strings.HasPrefix(in, "\t") || strings.HasPrefix(in, "\r") {
			// Clean escapes the control character first, so the cell starts with '['.
			assert.Equal(t, strings.TrimPrefix(want, "'"), got, "%q", in)
			continue
		}
		assert.Equal(t, want, got, "%q", in)
	}
}

var fileNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func TestFileNames(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 5, 9, 30, 15, 0, time.FixedZone("x", 3600))
	cases := []struct {
		target, sha, grade, ext, want string
	}{
		{"example.com", "", "A+", "pdf", "quantumssl_example.com_20261205-083015_Aplus.pdf"},
		{"Example.COM", "", "A-", "html", "quantumssl_example.com_20261205-083015_A-.html"},
		{"example.com", "", "", "md", "quantumssl_example.com_20261205-083015_nograde.md"},
		{"CN=<script>", "ABCDEF0123456789aa", "T", "json", "quantumssl_cert-abcdef012345_20261205-083015_T.json"},
		{`evil"; filename=x.exe` + "\r\nX-Header: 1", "", "B", "pdf", "quantumssl_evil___filename_x.exe__x-header__1_20261205-083015_B.pdf"},
		{"xn--bcher-kva.example", "", "C", "pdf", "quantumssl_xn--bcher-kva.example_20261205-083015_C.pdf"},
		{"bücher.example", "", "C", "pdf", "quantumssl_b_cher.example_20261205-083015_C.pdf"},
		{"...", "", "C", "pdf", "quantumssl_target_20261205-083015_C.pdf"},
		{strings.Repeat("a", 300), "", "F", "pdf", "quantumssl_" + strings.Repeat("a", 64) + "_20261205-083015_F.pdf"},
	}
	for _, tc := range cases {
		got := FileName(tc.target, tc.sha, at, tc.grade, tc.ext)
		assert.Equal(t, tc.want, got)
		assert.Regexp(t, fileNameRE, got)
	}
	c := ComparisonFileName("example.com", at, at.Add(time.Hour), "md")
	assert.Equal(t, "quantumssl_compare_example.com_20261205-083015_20261205-093015.md", c)
	assert.Regexp(t, fileNameRE, ComparisonFileName("a b/c\\d", at, at, "x y"))
}

func TestHostName(t *testing.T) {
	t.Parallel()
	cases := []struct{ in, label string }{
		{"example.com", "example.com"},
		{"xn--bcher-kva.example", "xn--bcher-kva.example (bücher.example)"},
		{"XN--BCHER-KVA.EXAMPLE", "XN--BCHER-KVA.EXAMPLE (bücher.example)"},
		{"xn--pple-43d.com", "xn--pple-43d.com (аpple.com)"},
		{"xn--zz.example", "xn--zz.example"},
		{"xn--4dbrk0ce.example", "xn--4dbrk0ce.example (ישראל.example)"},
		{"a\u202e.xn--bcher-kva.example", "a[U+202E].xn--bcher-kva.example"},
	}
	for _, tc := range cases {
		h := NewHostName(tc.in)
		assert.Equal(t, tc.label, h.String(), tc.in)
	}
	h := NewHostName("xn--bcher-kva.example")
	assert.Equal(t, "xn--bcher-kva.example", h.Label(func(string) bool { return false }), "the PDF's fonts refuse it")
}

func TestWords(t *testing.T) {
	t.Parallel()
	for s, w := range map[rules.Status]string{rules.Pass: "Pass", rules.Interim: "Interim", rules.PQCNonProfile: "Post-quantum, not in profile",
		rules.Weak: "Weak", rules.Unknown: "Unknown", rules.NotApplicable: "Not applicable", "ODD\x07": "ODD[U+0007]"} {
		assert.Equal(t, w, StatusWord(s))
	}
	assert.Equal(t, "CNSA 2.0", ProfileName("cnsa2"))
	assert.Equal(t, "NIST", ProfileName("nist"))
	assert.Equal(t, "x", ProfileName("x"))
	for in, want := range map[string]Paper{"": A4, "a4": A4, "A4": A4, " letter ": Letter} {
		p, err := ParsePaper(in)
		require.NoError(t, err)
		assert.Equal(t, want, p)
	}
	_, err := ParsePaper("legal")
	require.Error(t, err)
	assert.Equal(t, "lowest of leaf key and weakest signature", methodText("min_of_leaf_key_and_weakest_signature"))
	assert.Equal(t, "other", methodText("other"))
	for _, tc := range []struct{ in, host, port string }{
		{"example.com:443", "example.com", "443"}, {"[2001:db8::1]:443", "2001:db8::1", "443"}, {"example.com", "example.com", ""}, {"[2001:db8::1]", "[2001:db8::1]", ""},
	} {
		h, p := splitTarget(tc.in)
		assert.Equal(t, tc.host, h, tc.in)
		assert.Equal(t, tc.port, p, tc.in)
	}
	for _, tr := range []string{"trusted", "untrusted", "issuer_missing", "unverifiable", "other"} {
		assert.NotEmpty(t, trustWord(rating.Trust(tr)))
	}
}
