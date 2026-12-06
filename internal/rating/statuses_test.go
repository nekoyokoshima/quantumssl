package rating_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
)

// TestStatusesSnapshot pins every grade, score, cap, inspection hit and finding status of the
// worked examples. It was written before Phase 3d changed anything and must stay byte-identical
// through it: remedies and the summary add text, never a grade, score or status (plan §9).
func TestStatusesSnapshot(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	for _, ex := range workedExamples() {
		for _, p := range []rating.Profile{cnsa2, nist} {
			writeStatuses(&b, fmt.Sprintf("7/%s/%s", p, ex.name), rate(t, ex.ep, p))
		}
	}
	checkGolden(t, "statuses", b.String())
}

// writeStatuses writes one result's grade, score, caps, inspection hits and findings.
func writeStatuses(b *strings.Builder, name string, res *rating.Result) {
	var insp []string
	for _, h := range res.Inspection {
		insp = append(insp, h.ID)
	}
	fmt.Fprintf(b, "%s\n  grade %s, if trusted %s, score %s (%s), A+ %t, caps %v, inspection %v\n",
		name, res.Grade, res.IfTrustedGrade, res.Score, res.ScoreGrade, res.APlus, res.CapIDs(), insp)
	for _, f := range res.Findings {
		fmt.Fprintf(b, "  %-16s %-16s %q\n", f.Category, f.Status, f.Item)
	}
}
