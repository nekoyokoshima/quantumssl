//go:build !race

package report_test

// Timing test of the report's source lists (review 6). It has a fixed wall-clock limit, so it is
// left out of race builds (see internal/certs/timing_test.go).

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
)

// R6-L1: SourceLists removed duplicates with slices.Contains over the list built so far, so its
// cost grew with the square of the number of sources. NewDoc (the result page and every HTML,
// Markdown and PDF download) and the text writer call it for every finding, cap and inspection hit
// of a stored result. A crafted row within the store's 256 KiB cap (D-092) holds about 20,000 short
// distinct sources on a finding and as many on its remedy, and cost about 1.2 s of CPU per render.
//
// The test uses four times as many, so that the quadratic version takes about sixteen times as
// long, far over the limit, while the linear one takes about a tenth of a second.
func TestReview6_SourceListsQuadratic(t *testing.T) {
	const limit, n = 2 * time.Second, 80_000
	own, extra := make([]string, n), make([]string, n)
	for i := range n {
		own[i], extra[i] = strconv.FormatInt(int64(2*i), 36), strconv.FormatInt(int64(2*i+1), 36)
	}
	start := time.Now()
	sources, also := report.SourceLists(own, &rating.Remedy{Text: "x.", Sources: extra})
	took := time.Since(start)
	assert.Equal(t, n, strings.Count(sources, ";")+1)
	assert.Equal(t, n, strings.Count(also, ";")+1)
	assert.Less(t, took, limit, "SourceLists with %d sources and %d remedy sources", n, n)
}
