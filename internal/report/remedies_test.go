package report_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
)

// stripPhase3d removes what Phase 3d added to a result, as for a result stored before it.
func stripPhase3d(rep *report.Report) {
	for i := range rep.Items {
		for j := range rep.Items[i].AlsoServed {
			for k := range rep.Items[i].AlsoServed[j].Findings {
				rep.Items[i].AlsoServed[j].Findings[k].Remedy = nil
			}
		}
		res := rep.Items[i].Result
		if res == nil {
			continue
		}
		res.Summary = ""
		for j := range res.Findings {
			res.Findings[j].Remedy = nil
		}
		for j := range res.Caps {
			res.Caps[j].Remedy = nil
		}
		for j := range res.Inspection {
			res.Inspection[j].Remedy = nil
		}
	}
}

// TestReports_Remedies checks that every format shows the grade summary and what to do (plan
// §7.2), and that a result graded before Phase 3d is shown as it was: no summary, no "What to
// do" column or line.
func TestReports_Remedies(t *testing.T) {
	t.Parallel()
	o := report.Options{Origin: "CLI"}
	rep := tlsReport(t)
	res := rep.Items[0].Result
	require.NotEmpty(t, res.Summary)
	var remedy string
	for _, f := range res.Findings {
		if f.Remedy != nil {
			remedy = f.Remedy.Text
			break
		}
	}
	require.NotEmpty(t, remedy)
	plain := func(format string, r *report.Report) string {
		if format == "pdf" {
			_, text := pdfText(t, renderPDF(t, r, report.A4))
			return strings.Join(strings.Fields(text), " ")
		}
		return render(t, format, r, o)
	}
	for _, format := range []string{"text", "md", "html", "pdf", "json"} {
		out := plain(format, rep)
		assert.Contains(t, out, firstWords(res.Summary, 6), format)
		if format == "pdf" { // extracted PDF text interleaves table cells, so only the label is checked
			assert.Contains(t, out, "What to do:", format)
		} else {
			assert.Contains(t, out, firstWords(remedy, 4), format)
		}
		if format != "json" {
			assert.Contains(t, strings.ToLower(out), "what to do", format)
		}
	}

	old := tlsReport(t)
	stripPhase3d(old)
	for _, format := range []string{"text", "md", "html", "pdf"} {
		out := plain(format, old)
		assert.NotContains(t, strings.ToLower(out), "what to do", format)
		assert.NotContains(t, out, firstWords(res.Summary, 6), format)
	}
}

// firstWords is the start of a sentence, which survives line wrapping in the PDF text.
func firstWords(s string, n int) string {
	w := strings.Fields(s)
	if len(w) > n {
		w = w[:n]
	}
	return strings.Join(w, " ")
}

// TestCompare_Remedies checks that only the "New" group says what to do (plan §7.2).
func TestCompare_Remedies(t *testing.T) {
	t.Parallel()
	c := comparison(t)
	for _, g := range c.FindingGroups() {
		for _, f := range g.Rows {
			if g.Title == "New" {
				assert.False(t, f.Remedy.Empty(), f.Item.String())
			} else {
				assert.True(t, f.Remedy.Empty(), "%s: %s", g.Title, f.Item.String())
			}
		}
		assert.Equal(t, g.Title == "New" && len(g.Rows) > 0, g.ShowRemedy, g.Title)
	}
}

// TestSourceLists checks the owner's checkpoint point 3: one list of the item's sources, each
// once, and only the remedy's other sources as "What to do also draws on".
func TestSourceLists(t *testing.T) {
	t.Parallel()
	cases := []struct {
		own          []string
		remedy       *rating.Remedy
		sources, add string
	}{
		{[]string{"A", "B", "A"}, nil, "A; B", ""},
		{[]string{"A", "B"}, &rating.Remedy{Sources: []string{"B", "A"}}, "A; B", ""},
		{[]string{"A"}, &rating.Remedy{Sources: []string{"A", "C", "C", "D"}}, "A", "C; D"},
		{nil, &rating.Remedy{Sources: []string{"C"}}, "", "C"},
	}
	for _, c := range cases {
		s, add := report.SourceLists(c.own, c.remedy)
		assert.Equal(t, c.sources, s)
		assert.Equal(t, c.add, add)
	}
}

// TestReports_AlsoDrawsOn checks that every format names a remedy's extra sources the same way.
func TestReports_AlsoDrawsOn(t *testing.T) {
	t.Parallel()
	rep := tlsReport(t)
	for _, format := range []string{"text", "md", "html"} {
		assert.Contains(t, render(t, format, rep, report.Options{Origin: "CLI"}), "What to do also draws on: NSA PP-26-4956 §2", format)
	}
	_, text := pdfText(t, renderPDF(t, rep, report.A4))
	assert.Contains(t, strings.Join(strings.Fields(text), " "), "What to do also draws on:", "pdf")
}

// TestMarkdown_BaselineLineStaysParagraph is review 6's R6-I2 for the baseline line: a crafted
// stored label cannot start a list, a numbered item or a code block.
func TestMarkdown_BaselineLineStaysParagraph(t *testing.T) {
	t.Parallel()
	for _, label := range []string{"- Baseline", "+ Baseline", "1. Baseline", "2) Baseline", "    Baseline"} {
		rep := tlsReport(t)
		require.NotNil(t, rep.Items[0].Result.Baseline)
		rep.Items[0].Result.Baseline.Label = label
		out := render(t, "md", rep, report.Options{Origin: "portal"})
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "Baseline") && strings.Contains(line, "(score ") {
				assert.NotRegexp(t, `^( {4}|[-+] |\d{1,9}[.)] )`, line, label)
			}
		}
	}
}

// TestText_EmptyRemedyNoLine checks the owner's decision on review 6: a remedy with empty text
// prints no "What to do:" line in the text report.
func TestText_EmptyRemedyNoLine(t *testing.T) {
	t.Parallel()
	rep := tlsReport(t)
	stripPhase3d(rep)
	res := rep.Items[0].Result
	for i := range res.Findings {
		res.Findings[i].Remedy = &rating.Remedy{Text: "  ", Sources: []string{"X"}}
	}
	assert.NotContains(t, render(t, "text", rep, report.Options{Origin: "CLI"}), "What to do")
}
