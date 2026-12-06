package report_test

// Phase 3c security review (review 5): properties checked that hold.

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

var review5Class = regexp.MustCompile(`class="([^"]*)"`)

// review5Classes are every class token the report templates can write (constants and the brand
// table of GradeToken and StatusToken).
var review5Classes = map[string]bool{"report-header": true, "brand": true, "logo": true, "facts": true, "disclaimer": true,
	"report-footer": true, "target": true, "mono": true, "error": true, "grade-block": true, "badge": true,
	"badge-label": true, "badge-letter": true, "chip": true, "notice": true, "warning": true, "note": true, "meta": true,
	"grade-a": true, "grade-b": true, "grade-c": true, "grade-f": true, "grade-t": true}

func review5CheckClasses(t *testing.T, name, page string) {
	t.Helper()
	for _, m := range review5Class.FindAllStringSubmatch(page, -1) {
		for _, c := range strings.Fields(m[1]) {
			assert.True(t, review5Classes[c], "%s: class %q is not one of the template's constants", name, c)
		}
	}
}

// Hostile grades and status codes in a stored result never reach a class attribute, an SVG or a
// style in the HTML report or the comparison: gradeToken and statusToken map them to constants.
func TestReview5Props_ReportClassesAreConstants(t *testing.T) {
	t.Parallel()
	bad := `A" onclick="alert(1)" x="<svg onload=alert(1)>`
	rep := rawHostile(t)
	res := rep.Items[0].Result
	res.Grade, res.ScoreGrade, res.IfTrustedGrade = bad, bad, bad
	for i := range res.Findings {
		res.Findings[i].Status = rules.Status(bad)
	}
	for i := range res.Checklist {
		res.Checklist[i].Status = rules.Status(bad)
	}
	page := render(t, "html", rep, report.Options{})
	review5CheckClasses(t, "report", page)
	assert.NotContains(t, page, `onclick="`, "the grade is text, escaped")
	assert.Contains(t, page, `onclick=&#34;`)
	assert.NotContains(t, page, "<svg onload")
	assert.Equal(t, 1, strings.Count(page, "<svg"), "only the logo")
	assert.Equal(t, 1, strings.Count(page, "<style>"), "one stylesheet, the hashed one")

	before, after := rawHostile(t), rep
	before.Items, after.Items = before.Items[:1], after.Items[:1]
	c, err := report.Compare(before, after, report.DocMeta{Origin: "portal"})
	require.NoError(t, err)
	var h bytes.Buffer
	require.NoError(t, report.WriteComparisonHTML(&h, c))
	review5CheckClasses(t, "compare", h.String())
	assert.NotContains(t, h.String(), `onclick="`)
	assert.Contains(t, h.String(), `onclick=&#34;`)
}

// The HTML report's policy allows only its own stylesheet (by hash) and data: fonts: no script
// source, no inline style attributes, no network.
func TestReview5Props_ReportCSP(t *testing.T) {
	t.Parallel()
	for _, p := range []report.Paper{report.A4, report.Letter} {
		c := report.HTMLReportCSP(p)
		assert.Equal(t, "default-src 'none'; style-src "+report.StyleHash(p)+"; font-src data:; base-uri 'none'; form-action 'none'", c)
		assert.NotContains(t, c, "unsafe")
		assert.NotContains(t, c, "script-src")
	}
}
