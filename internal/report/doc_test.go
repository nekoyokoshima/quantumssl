package report_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/html"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

var genTime = time.Date(2026, 12, 5, 9, 30, 0, 0, time.UTC)

// certReport grades one certificate fixture without a trust bundle for hostile.pem (its CA is
// its own) and with the fixture roots otherwise.
func certReport(t *testing.T, name string, profile rules.Profile) *report.Report {
	t.Helper()
	r := rules.MustLoad()
	e, err := rating.Default()
	require.NoError(t, err)
	fx := filepath.Join("..", "certs", "testdata", "certs")
	roots, err := os.ReadFile(filepath.Join(fx, "roots.pem"))
	require.NoError(t, err)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "test roots", PEM: roots}}})
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(fx, name)) // #nosec G304 -- fixture names
	require.NoError(t, err)
	b, err := certs.ParseBytes(name, data, certs.ParseOptions{MaxBytes: certs.CLIMaxBytes})
	require.NoError(t, err)
	host := ""
	if name == "hostile.pem" {
		host = "hostile.quantumssl.test"
	}
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: ts, Hostname: host, Now: func() time.Time { return testNow }})
	require.NoError(t, err)
	res, err := e.RateCertificate(a.Evidence(), profile)
	require.NoError(t, err)
	return &report.Report{Tool: "QuantumSSL", Build: version.Info{Version: "test"}, Generated: testNow, AssessedAsOf: testNow,
		Profile: profile, RulesVersion: r.Version, RatingVersion: e.Config().Version, Disclaimer: report.Disclaimer,
		Items: []report.Item{report.CertItem(name, a, res)}}
}

// endpointWith is endpointReport's first item graded with other groups and ciphers.
func endpointWith(t *testing.T, kex []algo.KeyExchange, ciphers []string) *report.Report {
	t.Helper()
	rep := endpointReport(t)
	rep.Items = rep.Items[:1]
	e, err := rating.Default()
	require.NoError(t, err)
	fx := filepath.Join("..", "certs", "testdata", "certs")
	r := rules.MustLoad()
	roots, err := os.ReadFile(filepath.Join(fx, "roots.pem"))
	require.NoError(t, err)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{Extra: []certs.ExtraAnchors{{Label: "test roots", PEM: roots}}})
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join(fx, "p384.pem"))
	require.NoError(t, err)
	b, err := certs.ParseBytes("p384.pem", data, certs.ParseOptions{MaxBytes: certs.CLIMaxBytes})
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: r, Trust: ts, Hostname: "p384.quantumssl.test", Now: func() time.Time { return testNow }})
	require.NoError(t, err)
	res, err := e.RateEndpoint(rating.Endpoint{Protocols: []string{algo.TLS13}, KeyExchanges: kex, Ciphers: ciphers,
		EarlyData: algo.No, Cert: a.Evidence()}, rating.CNSA2)
	require.NoError(t, err)
	rep.Items[0] = report.CertItem("p384.quantumssl.test:443", a, res)
	rep.AssessedAsOf = testNow
	return rep
}

func comparison(t *testing.T) *report.Comparison {
	t.Helper()
	before := endpointWith(t, []algo.KeyExchange{{Kind: algo.KexGroup, Group: "X25519MLKEM768"}, {Kind: algo.KexGroup, Group: "x25519"}},
		[]string{"AES-256-GCM", "AES-128-GCM"})
	after := endpointWith(t, []algo.KeyExchange{{Kind: algo.KexGroup, Group: "MLKEM1024"}}, []string{"AES-256-GCM"})
	after.AssessedAsOf = testNow.Add(24 * time.Hour)
	c, err := report.Compare(before, after, report.DocMeta{Origin: "portal", Generated: genTime})
	require.NoError(t, err)
	return c
}

// golden compares out with testdata/golden/<name> (rewritten with -update).
// fontData is an embedded font in an HTML report: the golden files hold a placeholder instead of
// about 72 KB of base64 (TestHTMLBrandFiles checks the fonts themselves).
var fontData = regexp.MustCompile(`url\(data:font/woff2;base64,[A-Za-z0-9+/=]+\)`)

func golden(t *testing.T, name, out string) {
	t.Helper()
	if strings.HasSuffix(name, ".html.golden") {
		out = fontData.ReplaceAllString(out, "url(data:font/woff2;base64,…)")
	}
	path := filepath.Join("testdata", "golden", name)
	if *update {
		require.NoError(t, os.WriteFile(path, []byte(out), 0o600))
	}
	want, err := os.ReadFile(path) // #nosec G304 -- fixed test path
	require.NoError(t, err, "run go test ./internal/report -update")
	assert.Equal(t, string(want), out, name)
}

func render(t *testing.T, format string, rep *report.Report, o report.Options) string {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, report.Write(&buf, format, rep, o))
	return buf.String()
}

// The HTML and Markdown reports, golden-tested for a TLS result, a certificate result, the
// hostile certificate, the hostile Unicode chain (D-109) and a comparison, on both paper sizes
// for HTML (plan §17).
func TestReports_Golden(t *testing.T) {
	t.Parallel()
	o := report.Options{Origin: "CLI"}
	cases := map[string]*report.Report{
		"tls":     tlsReport(t),
		"cert":    certReport(t, "mldsa87.pem", rules.CNSA2),
		"hostile": certReport(t, "hostile.pem", rules.NIST),
		"unicode": certReport(t, "unicode.pem", rules.CNSA2), // D-109
	}
	for name, rep := range cases {
		golden(t, name+".html.golden", render(t, "html", rep, o))
		if name != "tls" { // tls_report.md.golden (TestWrite_TLSGolden)
			golden(t, name+".md.golden", render(t, "md", rep, o))
		}
	}
	letter := render(t, "html", cases["cert"], report.Options{Origin: "portal", Paper: report.Letter})
	assert.Contains(t, letter, "@page{size:letter;")
	assert.Contains(t, letter, report.StyleHash(report.Letter))
	assert.NotEqual(t, report.StyleHash(report.A4), report.StyleHash(report.Letter))

	c := comparison(t)
	var h, m bytes.Buffer
	require.NoError(t, report.WriteComparisonHTML(&h, c))
	require.NoError(t, report.WriteComparisonMarkdown(&m, c))
	golden(t, "compare.html.golden", h.String())
	golden(t, "compare.md.golden", m.String())
}

// allowed are the only elements and attributes an HTML report may contain.
var (
	allowedElements = map[string]bool{"html": true, "head": true, "meta": true, "title": true, "style": true, "body": true,
		"header": true, "main": true, "footer": true, "section": true, "h1": true, "h2": true, "h3": true, "h4": true,
		"p": true, "strong": true, "dl": true, "dt": true, "dd": true, "bdi": true, "table": true, "thead": true,
		"tbody": true, "tr": true, "th": true, "td": true, "ul": true, "li": true, "br": true,
		// Plan 3c §10.1: the badge, the chips and the inline logo.
		"div": true, "span": true, "svg": true, "path": true}
	allowedAttrs = map[string]bool{"lang": true, "http-equiv": true, "content": true, "charset": true, "class": true,
		"scope": true, "role": true, "xmlns": true, "viewbox": true, "aria-hidden": true, "focusable": true, "d": true,
		"fill": true, "fill-rule": true, "stroke": true, "stroke-width": true, "stroke-linecap": true}
	// allowedClasses are the template's class names; none comes from report data.
	allowedClasses = map[string]bool{"report-header": true, "brand": true, "logo": true, "facts": true, "disclaimer": true,
		"target": true, "mono": true, "error": true, "grade-block": true, "badge": true, "badge-label": true,
		"badge-letter": true, "chip": true, "grade-a": true, "grade-b": true, "grade-c": true, "grade-f": true,
		"grade-t": true, "warning": true, "note": true, "notice": true, "report-footer": true, "meta": true}
)

// checkHTMLSafe tokenises an HTML report: only the template's elements and attributes, exactly
// one <style> whose hash the meta CSP names, and the CSP first in <head>.
func checkHTMLSafe(t *testing.T, page string) {
	t.Helper()
	z := html.NewTokenizer(strings.NewReader(page))
	var styles []string
	inStyle, sawHead, firstInHead := false, false, ""
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		tok := z.Token()
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			require.True(t, allowedElements[tok.Data], "element <%s>", tok.Data)
			for _, a := range tok.Attr {
				require.True(t, allowedAttrs[a.Key], "attribute %s on <%s>", a.Key, tok.Data)
				if a.Key == "class" {
					for _, c := range strings.Fields(a.Val) {
						require.True(t, allowedClasses[c], "class %q on <%s>", c, tok.Data)
					}
				}
			}
			if sawHead && firstInHead == "" && !(tok.Data == "meta" && attr(tok, "charset") != "") {
				// the first element after <meta charset> (which must come within 1,024 bytes)
				firstInHead = tok.Data
				require.Equal(t, "meta", tok.Data)
				require.Equal(t, "Content-Security-Policy", attr(tok, "http-equiv"))
				require.Contains(t, attr(tok, "content"), "default-src 'none'")
			}
			if tok.Data == "head" {
				sawHead = true
			}
			if tok.Data == "style" {
				inStyle = true
			}
		case html.TextToken:
			if inStyle {
				styles = append(styles, tok.Data)
			}
		case html.EndTagToken:
			if tok.Data == "style" {
				inStyle = false
			}
		}
	}
	require.Len(t, styles, 1)
	sum := sha256.Sum256([]byte(styles[0]))
	assert.Contains(t, page, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'", "the meta CSP allows exactly this stylesheet")
	// G49: the only URLs are the embedded fonts, and the policy allows data: fonts only.
	for _, u := range regexp.MustCompile(`url\(([^)]{0,40})`).FindAllStringSubmatch(styles[0], -1) {
		assert.True(t, strings.HasPrefix(u[1], "data:font/woff2;base64,"), "url(%s…)", u[1])
	}
	assert.Contains(t, page, "font-src data:;")
	assert.NotContains(t, styles[0], "@import")
}

func attr(tok html.Token, key string) string {
	for _, a := range tok.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

// stripCodeSpans removes CommonMark code spans: a backtick run up to the next run of the same
// length.
func stripCodeSpans(line string) string {
	var b strings.Builder
	for i := 0; i < len(line); {
		if line[i] == '\\' && i+1 < len(line) { // a backslash escape is literal text, never a fence
			b.WriteString(line[i : i+2])
			i += 2
			continue
		}
		if line[i] != '`' {
			b.WriteByte(line[i])
			i++
			continue
		}
		n := 0
		for i+n < len(line) && line[i+n] == '`' {
			n++
		}
		fence := line[i : i+n]
		end := -1
		for j := i + n; j < len(line); {
			k := strings.Index(line[j:], fence)
			if k < 0 {
				break
			}
			k += j
			m := 0
			for k+m < len(line) && line[k+m] == '`' {
				m++
			}
			if m == n {
				end = k + n
				break
			}
			j = k + m
		}
		if end < 0 { // no closing run: the backticks are literal
			b.WriteString(fence)
			i += n
			continue
		}
		i = end
	}
	return b.String()
}

// checkMarkdownSafe: outside code spans there is no HTML, no link syntax and nothing that a
// renderer could autolink; inside them every pipe of a table row is escaped.
func checkMarkdownSafe(t *testing.T, out string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		// Outside code spans and with backslash escapes removed, nothing may be left that
		// Markdown turns into a tag, a link or an autolink (our own text is escaped, G43).
		rest := backslashEscape.ReplaceAllString(stripCodeSpans(line), "")
		for _, bad := range []string{"<", "[", "](", "://", "www.", "@"} {
			assert.NotContains(t, rest, bad, "outside code spans: %q", line)
		}
	}
}

// backslashEscape is a Markdown backslash escape of one ASCII punctuation character.
var backslashEscape = regexp.MustCompile(`\\[!-/:-@\[-` + "`" + `{-~]`)

// checkPrintable: no control or format character in text output except the newline.
func checkPrintable(t *testing.T, out string) {
	t.Helper()
	for _, r := range out {
		if r != '\n' && (unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r)) {
			t.Fatalf("control or format character U+%04X in output", r)
		}
	}
}

// rawHostile is a report whose every untrusted field holds hostile text directly, bypassing the
// certificate parser's own clean-up, so the report layer is tested on its own (plan §7.2).
func rawHostile(t *testing.T) *report.Report {
	t.Helper()
	rep := endpointReport(t)
	bad := "<script>alert(1)</script> [x](javascript:alert(1)) | a | `b` **c** # d <!-- \u202eevil\u202c \u2066x\u2069 \u200b\ufeff\U000E0041 \x00\x07\x1b[31mred https://evil.example www.evil.example \xff"
	it := &rep.Items[0]
	it.Source = bad
	it.InputNotes = []string{bad, "Warning: " + bad}
	it.Trust.Anchor, it.Trust.Detail, it.Trust.Hostname = bad, bad, "xn--pple-43d.com"
	for i := range it.Chain {
		c := &it.Chain[i]
		c.Subject, c.Issuer, c.Key, c.Signature = bad, bad, bad, bad
		c.SANs = []string{bad, "xn--bcher-kva.example", "xn--zz.example", strings.Repeat("x", 3000)}
		c.OCSP, c.CRLDP = []string{bad}, []string{bad}
	}
	it.Result.Findings[0].Item, it.Result.Findings[0].Detail = bad, bad
	it.Result.Caps[0].Reason, it.Result.Caps[0].Evidence = bad, bad
	it.Result.Checklist[0].Evidence = []string{bad}
	it.Result.Checklist[0].POAM = bad
	rep.Items[1].Error = bad
	return rep
}

func TestReports_HostileOutput(t *testing.T) {
	t.Parallel()
	for name, rep := range map[string]*report.Report{
		"fixture": certReport(t, "hostile.pem", rules.CNSA2),
		"raw":     rawHostile(t),
	} {
		t.Run(name, func(t *testing.T) {
			page := render(t, "html", rep, report.Options{})
			checkHTMLSafe(t, page)
			assert.NotContains(t, page, "<script>")
			assert.Contains(t, page, "&lt;script&gt;")
			mdOut := render(t, "md", rep, report.Options{})
			checkMarkdownSafe(t, mdOut)
			text := render(t, "text", rep, report.Options{})
			checkPrintable(t, text)
			checkPrintable(t, mdOut)
			checkPrintable(t, page)
		})
	}
	raw := render(t, "md", rawHostile(t), report.Options{})
	assert.Contains(t, raw, "[U+202E]evil[U+202C]", "bidi controls are shown, not applied")
	assert.Contains(t, raw, "[U+E0041]")
	assert.Contains(t, raw, "[U+001B][31mred")
	assert.Contains(t, raw, "�", "invalid UTF-8")
	assert.Contains(t, raw, "xn--pple-43d.com (аpple.com)", "a look-alike shows its A-label first (G29)")
	assert.Contains(t, raw, "xn--bcher-kva.example (bücher.example)")
	assert.Contains(t, raw, "`xn--zz.example`", "invalid Punycode: the A-label only")
	assert.Contains(t, raw, "… [2008 more characters]", "values are capped at 1,024 characters, marker included")
}

// The report templates contain no script, event handler, style attribute or URL.
func TestReportTemplates_NoActiveContent(t *testing.T) {
	t.Parallel()
	err := fs.WalkDir(os.DirFS("templates"), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(filepath.Join("templates", p)) // #nosec G304 -- walking our own templates
		require.NoError(t, err)
		s := strings.ToLower(string(b))
		for _, bad := range []string{"<script", " on", "style=", "href=", "src=", "http:", "https:", "url(", "<link", "<img", "<a "} {
			if bad == " on" {
				assert.NotRegexp(t, `\son[a-z]+=`, s, p)
				continue
			}
			assert.NotContains(t, s, bad, p)
		}
		return nil
	})
	require.NoError(t, err)
}

func TestNewDoc_Limits(t *testing.T) {
	t.Parallel()
	rep := certReport(t, "hostile.pem", rules.CNSA2)
	res := rep.Items[0].Result
	f := res.Findings[0]
	res.Findings = nil
	for range report.MaxFindings + 5 {
		res.Findings = append(res.Findings, f)
	}
	d, err := report.NewDoc(rep, report.DocMeta{Generated: genTime})
	require.NoError(t, err)
	s := d.Sections[0]
	assert.Len(t, s.Findings, report.MaxFindings)
	assert.Equal(t, 5, s.FindingsTruncated)
	assert.Contains(t, render(t, "md", rep, report.Options{}), "Truncated: 5 more findings; see the JSON report.")
	assert.Contains(t, render(t, "html", rep, report.Options{}), "Truncated: 5 more findings; see the JSON report.")
	leaf := s.Chain[0]
	assert.Len(t, leaf.SANs, report.MaxSANs)
	assert.Equal(t, 209-report.MaxSANs, leaf.MoreSANs)
	assert.Equal(t, report.A4, d.Paper)

	_, err = report.NewDoc(nil, report.DocMeta{})
	require.Error(t, err)
}

func TestSection_Heading(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		s    report.Section
		want string
	}{
		{report.Section{Kind: "TLS endpoint", Host: report.NewHostName("example.com"), Port: "443"}, "example.com:443"},
		{report.Section{Kind: "TLS endpoint", Host: report.NewHostName("xn--bcher-kva.example")}, "xn--bcher-kva.example (bücher.example)"},
		{report.Section{Kind: "Certificates", Subject: "CN=x"}, "CN=x"},
		{report.Section{Kind: "Certificates", Source: "file.pem"}, "file.pem"},
	} {
		assert.Equal(t, tc.want, tc.s.Heading())
	}
	d, err := report.NewDoc(tlsReport(t), report.DocMeta{})
	require.NoError(t, err)
	assert.Equal(t, "mail.example.test", d.Sections[0].Host.ASCII)
	assert.Equal(t, "25", d.Sections[0].Port)
}

// The four comparison groups (G44) and the other parts of a comparison.
func TestCompare(t *testing.T) {
	t.Parallel()
	c := comparison(t)
	assert.Equal(t, "B → A", c.GradeChange)
	assert.Equal(t, "+17", c.ScoreChange)
	assert.False(t, c.LeafChanged)
	assert.False(t, c.ProfilesDiffer)
	var removed []string
	for _, r := range c.CapsRemoved {
		removed = append(removed, r.ID)
	}
	assert.Equal(t, []string{"R7", "R8"}, removed)
	assert.Empty(t, c.CapsAdded)
	assert.NotEmpty(t, c.Fixed)
	assert.Equal(t, "Fixed", c.FindingGroups()[0].Title)

	mk := func(fs ...rating.Finding) *report.Report {
		rep := certReport(t, "mldsa87.pem", rules.CNSA2)
		rep.Items[0].Result.Findings = fs
		return rep
	}
	f := func(item string, s rules.Status) rating.Finding {
		return rating.Finding{Category: "c", Item: item, Status: s}
	}
	before := mk(f("fixed-gone", rules.Weak), f("fixed-pass", rules.Weak), f("changed", rules.Weak), f("same", rules.Interim),
		f("pass-both", rules.Pass), f("new-from-pass", rules.Pass))
	after := mk(f("fixed-pass", rules.Pass), f("changed", rules.Interim), f("same", rules.Interim), f("pass-both", rules.Pass),
		f("new-from-pass", rules.Weak), f("new", rules.Unknown))
	cc, err := report.Compare(before, after, report.DocMeta{})
	require.NoError(t, err)
	items := func(rows []report.FindingChange) []string {
		var out []string
		for _, r := range rows {
			out = append(out, r.Item.String()+":"+r.Before+">"+r.After)
		}
		return out
	}
	assert.Equal(t, []string{"fixed-gone:Weak>", "fixed-pass:Weak>Pass"}, items(cc.Fixed))
	assert.Equal(t, []string{"new-from-pass:Pass>Weak", "new:>Unknown"}, items(cc.New))
	assert.Equal(t, []string{"changed:Weak>Interim"}, items(cc.Changed))
	assert.Equal(t, []string{"same:Interim>Interim"}, items(cc.Unchanged))

	other := certReport(t, "mldsa87.pem", rules.NIST)
	cc, err = report.Compare(before, other, report.DocMeta{})
	require.NoError(t, err)
	assert.True(t, cc.ProfilesDiffer)
	var m bytes.Buffer
	require.NoError(t, report.WriteComparisonMarkdown(&m, cc))
	assert.Contains(t, m.String(), "different profiles")

	_, err = report.Compare(endpointReport(t), other, report.DocMeta{})
	require.Error(t, err, "two items")
	bad := certReport(t, "mldsa87.pem", rules.CNSA2)
	bad.Items[0].Result = nil
	_, err = report.Compare(bad, other, report.DocMeta{})
	require.Error(t, err, "not graded")
}
