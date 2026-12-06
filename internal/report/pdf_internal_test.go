package report

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Owner's final review: no status word breaks mid-word in a PDF table. Every word of every status
// word, in SemiBold at the table size, fits its column on both paper sizes.
func TestPDFStatusColumnsFit(t *testing.T) {
	t.Parallel()
	for _, paper := range []Paper{A4, Letter} {
		p, err := newPDF(context.Background(), paper, "t", time.Unix(0, 0))
		require.NoError(t, err)
		require.NoError(t, p.g.SetFont(fontBold, "", tableSize))
		width := p.w - 2*marginX
		for word := range statusWords {
			for _, w := range append(strings.Fields(word), "absent") {
				mw, err := p.g.MeasureTextWidth(w)
				require.NoError(t, err)
				for name, frac := range map[string]float64{"checklist": checklistStatusFrac, "findings": findingsStatusFrac} {
					assert.LessOrEqual(t, mw+2*cellPad, frac*width, "%s %s column: %q", paper, name, w)
				}
			}
		}
	}
	assert.Equal(t, "6 December 2026, 14:00 UTC", brandTime(time.Date(2026, 12, 6, 15, 0, 0, 0, time.FixedZone("CET", 3600))))
}
