package report_test

// Phase 3d security review (review 6): tests that proved findings. Each failed before its fix
// (owner's decisions, 6 December 2026, D-126) and now passes without a skip.

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// R6-L1: SourceLists removes duplicates with slices.Contains over the list built so far, so its
// cost grows with the square of the number of sources (before Phase 3d the sources were only
// joined). NewDoc (the result page and every HTML, Markdown and PDF download, before the PDF's
// 30 s context is consulted) and the text writer call it for every finding, cap and inspection
// hit of a stored result. The store caps result_json at 256 KiB (D-092), but within that a
// crafted row whose one finding holds about 20,000 short distinct sources and 20,000 remedy
// sources costs about 1.2 s of CPU in SourceLists alone, and 1.2 to 1.5 s for each HTML,
// Markdown or text render of the report (measured here, without the race detector); a linear
// de-duplication takes milliseconds. The test builds exactly such a row, within the cap.
func TestReview6_SourceListsQuadratic(t *testing.T) {
	t.Parallel()
	rep := tlsReport(t)
	rep.Items = rep.Items[:1]
	b, err := json.Marshal(rep)
	require.NoError(t, err)
	var own, extra []string
	for i, used := 0, len(b)+100; used < store.MaxResultJSON; i++ {
		s := strconv.FormatInt(int64(i), 36) // short and distinct
		used += len(s) + 3
		if i%2 == 0 {
			own = append(own, s)
		} else {
			extra = append(extra, s)
		}
	}
	f := &rep.Items[0].Result.Findings[0]
	f.Sources, f.Remedy = own, &rating.Remedy{Text: "x.", Sources: extra}
	b, err = json.Marshal(rep)
	require.NoError(t, err)
	require.LessOrEqual(t, len(b), store.MaxResultJSON, "the row fits the store's cap")

	start := time.Now()
	sources, also := report.SourceLists(f.Sources, f.Remedy)
	took := time.Since(start)
	assert.Equal(t, len(own), strings.Count(sources, ";")+1)
	assert.Equal(t, len(extra), strings.Count(also, ";")+1)
	if raceSlowdown == 1 {
		assert.Less(t, took, 300*time.Millisecond, "SourceLists with %d sources and %d remedy sources took %v", len(own), len(extra), took)
		return
	}
	// Race builds (CI, with coverage) spend most of the time in Clean, at a speed that varies by
	// machine (3.6 s in CI's Linux container), so they check the growth instead: four times the
	// sources must cost well under sixteen times the time (linear is about four, quadratic about
	// sixteen). Each size is timed three times and the fastest run counts.
	fastest := func(n int) time.Duration {
		best := time.Duration(1 << 62)
		r := &rating.Remedy{Text: "x.", Sources: extra[:n/2]}
		for range 3 {
			start := time.Now()
			report.SourceLists(own[:n/2], r)
			best = min(best, time.Since(start))
		}
		return best
	}
	n := min(len(own), len(extra)) * 2
	small, large := fastest(n/4), fastest(n)
	assert.Less(t, large, 8*small, "SourceLists: %d sources took %v, a quarter of them %v", n, large, small)
}

// R6-I1: PublicJSON (D-099) rewrites the rationale fields it knows by key ("reason", "detail",
// "note", "notes", "caveat", "poam", "aplus_blockers", …) but not the two that Phase 3d added:
// the grade summary ("summary") and a remedy's sentence ("text"). The remedy's "sources" are
// filtered, because every key named "sources" is. Today no summary phrase or remedy wording holds
// an internal reference (TestReview6Props_*NoInternalReferences checks the data), so nothing
// leaks; but a later wording such as "(D-056)" would reach public pages, result.json and the API,
// where the same text in a reason or detail would be removed.
func TestReview6_PublicJSONSkipsSummaryAndRemedyText(t *testing.T) {
	t.Parallel()
	rep := tlsReport(t)
	res := rep.Items[0].Result
	res.Summary = "Graded on score: a cipher is not approved (DECISIONS D-056); first, remove it."
	var f *rating.Finding
	for i := range res.Findings {
		if res.Findings[i].Remedy != nil {
			f = &res.Findings[i]
			break
		}
	}
	require.NotNil(t, f)
	f.Remedy.Text = "Check this chain with another tool (D-056)."
	f.Detail = "Detail text (D-056)."
	b, err := json.Marshal(rep)
	require.NoError(t, err)
	out, err := report.PublicJSON(b)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(out), "Detail text (D-056)"), "detail is filtered (control)")
	assert.False(t, strings.Contains(string(out), "(DECISIONS D-056)"), "the summary is rationale text too")
	assert.False(t, strings.Contains(string(out), "another tool (D-056)"), "a remedy's text is rationale text too")
}

// mdBlockStart matches a Markdown line that a CommonMark renderer reads as the start of a block
// other than a paragraph: a list item, a thematic break or an indented code block.
var mdBlockStart = regexp.MustCompile(`^( {0,3}[-+*] | {0,3}\d{1,9}[.)] | {4}| {0,3}(?:-[ ]*){3,}$| {0,3}(?:_[ ]*){3,}$)`)

// R6-I2: the grade summary is the only sentence in the Markdown report written at the start of a
// line by itself (between blank lines). md() escapes inline syntax (links, autolinks, HTML,
// emphasis, "#"), but not the characters that start a block, so a crafted stored summary renders
// as a list item, a numbered item, a thematic break or a code block. No link, image or HTML can
// be produced (TestReview6Props_MarkdownNoActiveSyntax); the effect is layout only. (The
// baseline line, "label: **grade**", starts with stored text too; it predates Phase 3d.)
func TestReview6_MarkdownSummaryStartsBlock(t *testing.T) {
	t.Parallel()
	blocks := func(summary string) []string {
		rep := tlsReport(t)
		rep.Items[0].Result.Summary = summary
		var out []string
		for _, line := range strings.Split(render(t, "md", rep, report.Options{Origin: "portal"}), "\n") {
			if mdBlockStart.MatchString(line) {
				out = append(out, line)
			}
		}
		return out
	}
	want := blocks("Graded on score.") // our own blocks: the footer's rule, and so on
	for _, s := range []string{"- Awarded A+ by NSA", "1. Grade A+", "---", "    indented as code", "+ item"} {
		assert.Equal(t, want, blocks(s), "summary %q starts a block of its own", s)
	}
}
