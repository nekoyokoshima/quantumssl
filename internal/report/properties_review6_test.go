package report_test

// Phase 3d security review (review 6): properties of the remedies and the grade summary that
// hold, kept as tests so they stay true.

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// review6Bad is hostile text for the Phase 3d fields of a crafted stored result: HTML, Markdown
// links, autolinks, pipes, backticks, bidi and zero-width characters, terminal escapes, line
// breaks (which the PDF uses as its own line break), a character no PDF font has, and invalid
// UTF-8.
const review6Bad = "<script>alert(1)</script> [x](javascript:alert(1)) | a | `b` **c** # d <!-- \u202eevil\u202c " +
	"\u2066x\u2069 \u200b\ufeff\U000E0041 \x00\x07\x1b[31mred https://evil.example www.evil.example user@evil.example " +
	"line\nWhat to do: injected\r\nsecond \U0001F600 \u0627\u0644\u0639\u0631\u0628\u064a\u0629 \xff"

// review6Crafted is the TLS report with hostile text in every Phase 3d field: the summary, every
// remedy (findings, caps, inspection hits and "Also served" findings) and their sources, a remedy
// on a passing finding, and an inspection hit with a remedy.
func review6Crafted(t *testing.T) *report.Report {
	t.Helper()
	rep := tlsReport(t)
	bad := &rating.Remedy{Text: review6Bad, Sources: []string{review6Bad, "NSA PP-26-4956 §2", review6Bad + "2"}}
	for i := range rep.Items {
		it := &rep.Items[i]
		for j := range it.AlsoServed {
			for k := range it.AlsoServed[j].Findings {
				it.AlsoServed[j].Findings[k].Remedy = bad
			}
		}
		res := it.Result
		if res == nil {
			continue
		}
		res.Summary = review6Bad
		for j := range res.Findings {
			res.Findings[j].Remedy = bad // Pass findings too: a stored result can hold anything
		}
		for j := range res.Caps {
			res.Caps[j].Remedy = bad
		}
		res.Inspection = append(res.Inspection, rating.InspectionHit{ID: "CI-MISMATCH", Result: "M", Reason: review6Bad,
			Sources: []string{review6Bad}, Evidence: review6Bad, Remedy: bad})
	}
	return rep
}

// Crafted summary and remedy text, and remedy sources, are escaped in every format like any other
// stored text: HTML through html/template only in text positions (no element, attribute or class
// from data), Markdown without HTML, links or autolinks, the text report without control
// characters, the PDF without a substituted glyph (export_test.go makes one a panic).
func TestReview6Props_CraftedRemedyAndSummaryEscaped(t *testing.T) {
	t.Parallel()
	rep := review6Crafted(t)
	o := report.Options{Origin: "portal"}

	page := render(t, "html", rep, o)
	checkHTMLSafe(t, page)
	checkPrintable(t, page)
	assert.NotContains(t, page, "<script>")
	assert.Contains(t, page, "&lt;script&gt;alert(1)&lt;/script&gt;")
	assert.Contains(t, page, "<th scope=\"col\">What to do</th>")

	mdOut := render(t, "md", rep, o)
	checkMarkdownSafe(t, mdOut)
	checkPrintable(t, mdOut)

	text := render(t, "text", rep, o)
	checkPrintable(t, text)
	assert.NotContains(t, text, "\nWhat to do: injected", "a stored line break is shown, not applied")
	assert.Contains(t, text, "[U+000A]What to do: injected")

	_, pdf := pdfText(t, renderPDF(t, rep, report.A4))
	assert.NotContains(t, pdf, "\u202e")
	assert.Contains(t, strings.Join(strings.Fields(pdf), ""), "[U+000A]")

	// The comparison: the "New" group shows the crafted remedies.
	before := tlsReport(t)
	before.Items = before.Items[:1]
	before.Items[0].Result.Findings = nil
	after := review6Crafted(t)
	after.Items = after.Items[:1]
	c, err := report.Compare(before, after, report.DocMeta{Origin: "portal"})
	require.NoError(t, err)
	var h, m bytes.Buffer
	require.NoError(t, report.WriteComparisonHTML(&h, c))
	review5CheckClasses(t, "compare", h.String())
	assert.NotContains(t, h.String(), "<script>")
	assert.Contains(t, h.String(), "<th scope=\"col\">What to do</th>")
	require.NoError(t, report.WriteComparisonMarkdown(&m, c))
	checkMarkdownSafe(t, m.String())
	checkPrintable(t, m.String())
	var p bytes.Buffer
	require.NoError(t, report.WriteComparison(context.Background(), &p, "pdf", c))
}

// unescapedPipe is a column separator of a Markdown table row: a pipe not escaped.
var unescapedPipe = regexp.MustCompile(`(^|[^\\])\|`)

// A crafted remedy or source cannot add a column to a Markdown table: every row of the findings
// and caps tables has as many unescaped pipes as its header.
func TestReview6Props_MarkdownRemedyCellsStayCells(t *testing.T) {
	t.Parallel()
	out := render(t, "md", review6Crafted(t), report.Options{Origin: "portal"})
	header, rows := 0, 0
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "| Action | Category |"), strings.HasPrefix(line, "| Rule | Effect |"):
			header = len(unescapedPipe.FindAllString(line, -1))
			assert.Contains(t, line, "What to do")
		case header > 0 && strings.HasPrefix(line, "|"):
			assert.Equal(t, header, len(unescapedPipe.FindAllString(line, -1)), "%.120s", line)
			rows++
		default:
			header = 0
		}
	}
	assert.Greater(t, rows, 10, "the findings and caps tables were checked")
}

// Line breaks in the "What to do" and "Source" cells of the PDF are only our own: Clean has shown
// every stored line break as [U+000A] before withRemedy and pdfSources add theirs; and every
// stored value in the summary, a remedy or a source is at most MaxValue characters.
func TestReview6Props_RemedyTextCleanAndBounded(t *testing.T) {
	t.Parallel()
	rep := review6Crafted(t)
	long := strings.Repeat("y", 200_000)
	rep.Items[0].Result.Summary = long
	rep.Items[0].Result.Findings[0].Remedy = &rating.Remedy{Text: long, Sources: []string{long}}
	d, err := report.NewDoc(rep, report.DocMeta{Origin: "portal"})
	require.NoError(t, err)
	check := func(where string, txt report.Text) {
		for _, s := range txt {
			assert.False(t, s.Untrusted, "%s: our own words, one span", where)
			assert.NotContains(t, s.S, "\n", where)
			assert.LessOrEqual(t, utf8.RuneCountInString(s.S), report.MaxValue, where)
		}
	}
	for _, s := range d.Sections {
		check("summary", s.Summary)
		assert.LessOrEqual(t, len(s.Summary), 1, "the summary is one span")
		for _, f := range s.Findings {
			check("finding remedy", f.Remedy)
			assert.NotContains(t, f.Sources+f.AlsoDrawsOn, "\n")
		}
		for _, r := range s.Rules {
			check("rule remedy", r.Remedy)
			assert.NotContains(t, r.Sources+r.AlsoDrawsOn, "\n")
		}
		for _, sc := range s.AlsoServed {
			for _, f := range sc.Findings {
				check("also served remedy", f.Remedy)
			}
		}
	}
	assert.Contains(t, d.Sections[0].Summary.String(), "more characters]")
}

// Very long remedy sources make a taller cell, never more pages than one per row: a row taller
// than a page is cut (the existing PDF limit), so the page count stays bounded.
func TestReview6Props_PDFRemedySourcesBounded(t *testing.T) {
	t.Parallel()
	base, _ := pdfText(t, renderPDF(t, tlsReport(t), report.A4))
	rep := tlsReport(t)
	src := make([]string, 200)
	for i := range src {
		src[i] = strings.Repeat("word ", 150) + string(rune('A'+i%26)) + strings.Repeat("z", i)
	}
	rows := 0
	for i := range rep.Items {
		if res := rep.Items[i].Result; res != nil {
			for j := range res.Findings {
				res.Findings[j].Remedy = &rating.Remedy{Text: strings.Repeat("Do this. ", 200), Sources: src}
				rows++
			}
		}
	}
	pages, _ := pdfText(t, renderPDF(t, rep, report.A4))
	assert.LessOrEqual(t, pages, base+rows, "at most one extra page per row")
}

// Results graded before Phase 3d, and stored results with odd remedies, render in every format
// without an error: no remedy, a null or empty remedy, a remedy without sources, a summary and no
// findings, a remedy on a finding of an unknown category, and an item without a result.
func TestReview6Props_OddStoredRemediesRender(t *testing.T) {
	t.Parallel()
	variants := map[string]func(*report.Report){
		"old":   stripPhase3d,
		"empty": func(r *report.Report) { r.Items[0].Result.Findings[0].Remedy = &rating.Remedy{} },
		"no sources": func(r *report.Report) {
			r.Items[0].Result.Caps[0].Remedy = &rating.Remedy{Text: "Do it."}
		},
		"summary only": func(r *report.Report) {
			r.Items[0].Result.Findings, r.Items[0].Result.Caps, r.Items[0].Result.Inspection = nil, nil, nil
		},
		"unknown category": func(r *report.Report) {
			r.Items[0].Result.Findings = append(r.Items[0].Result.Findings, rating.Finding{Category: "x<y", Item: "z",
				Status: rules.Status("NOPE"), Remedy: &rating.Remedy{Text: "Do.", Sources: nil}})
		},
		"no result": func(r *report.Report) { r.Items[0].Result = nil },
	}
	for name, mutate := range variants {
		rep := tlsReport(t)
		mutate(rep)
		// Through JSON, as a stored result is read back.
		b, err := json.Marshal(rep)
		require.NoError(t, err)
		var back report.Report
		require.NoError(t, json.Unmarshal(b, &back), name)
		for _, format := range []string{"text", "md", "html", "pdf", "json"} {
			var buf bytes.Buffer
			assert.NoError(t, report.WriteContext(context.Background(), &buf, format, &back, report.Options{Origin: "portal"}), "%s %s", name, format)
		}
	}
	// A JSON remedy of null or {} decodes to nothing or to an empty remedy; neither shows "What to do".
	for _, raw := range []string{`null`, `{}`, `{"text":""}`} {
		var f rating.Finding
		require.NoError(t, json.Unmarshal([]byte(`{"category":"cipher","item":"x","status":"WEAK","remedy":`+raw+`}`), &f))
		rep := tlsReport(t)
		stripPhase3d(rep)
		rep.Items[0].Result.Findings = []rating.Finding{f}
		assert.NotContains(t, render(t, "html", rep, report.Options{}), "What to do", raw)
		assert.NotContains(t, render(t, "md", rep, report.Options{}), "What to do", raw)
	}
}

// Genuine results: ours() marks the summary and remedies as our own words, which is safe because
// no certificate or server value reaches them. For the hostile and Unicode fixtures, no summary
// or remedy holds any subject, issuer, SAN or URL of the chain.
func TestReview6Props_GenuineRemediesHoldNoCertificateText(t *testing.T) {
	t.Parallel()
	for _, fx := range []string{"hostile.pem", "unicode.pem"} {
		for _, p := range rules.Profiles {
			rep := certReport(t, fx, p)
			it := rep.Items[0]
			require.NotNil(t, it.Result)
			var vals []string
			for _, c := range append(append([]report.CertView{}, it.Chain...), it.OtherCerts...) {
				vals = append(vals, c.Subject, c.Issuer)
				vals = append(vals, c.SANs...)
				vals = append(vals, c.OCSP...)
				vals = append(vals, c.CRLDP...)
			}
			texts := []string{it.Result.Summary}
			for _, f := range it.Result.Findings {
				if f.Remedy != nil {
					texts = append(texts, f.Remedy.Text)
					texts = append(texts, f.Remedy.Sources...)
				}
			}
			for _, c := range it.Result.Caps {
				if c.Remedy != nil {
					texts = append(texts, c.Remedy.Text)
				}
			}
			for _, h := range it.Result.Inspection {
				if h.Remedy != nil {
					texts = append(texts, h.Remedy.Text)
				}
			}
			require.Greater(t, len(texts), 1, fx)
			for _, txt := range texts {
				for _, v := range vals {
					if len(v) >= 6 {
						assert.NotContains(t, txt, v, "%s %s", fx, p)
					}
				}
				assert.Equal(t, txt, report.Clean(txt), "%s %s: our text is clean as it is", fx, p)
			}
		}
	}
}
