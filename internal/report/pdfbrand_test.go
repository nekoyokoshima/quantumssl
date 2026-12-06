package report_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
)

// G57: the PDF draws the mark from the master's geometry: the numbers it uses are read back from
// brand/logos/quantumssl-mark.svg.
func TestPDFMarkGeometry(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile(filepath.Join("..", "..", "brand", "logos", "quantumssl-mark.svg"))
	require.NoError(t, err)
	svg := string(b)
	f := func(s string) float64 {
		v, err := strconv.ParseFloat(s, 64)
		require.NoError(t, err)
		return v
	}
	m := report.MarkGeometry
	// The shackle: "M20 30 V20 a12 12 0 0 1 24 0 V30" with stroke-width 6.
	sh := regexp.MustCompile(`d="M([\d.]+) ([\d.]+) V([\d.]+) a([\d.]+) [\d.]+ 0 0 1 ([\d.]+) 0 V([\d.]+)" fill="none" stroke="currentColor" stroke-width="([\d.]+)"`).FindStringSubmatch(svg)
	require.NotNil(t, sh, "the shackle path")
	assert.Equal(t, f(sh[1]), m.ShackleLeft)
	assert.Equal(t, f(sh[2]), m.ShackleBottom)
	assert.Equal(t, f(sh[3]), m.ShackleTop)
	assert.Equal(t, f(sh[4]), m.ShackleRadius)
	assert.Equal(t, f(sh[1])+f(sh[5]), m.ShackleRight)
	assert.Equal(t, f(sh[7]), m.ShackleWidth)
	// The body: "M14,30h36a6,6 0 0 1 6,6v20a6,6 …": a rounded rectangle of radius 6.
	body := regexp.MustCompile(`M([\d.]+),([\d.]+)h([\d.]+)a([\d.]+),[\d.]+ 0 0 1 [\d.]+,[\d.]+v([\d.]+)`).FindStringSubmatch(svg)
	require.NotNil(t, body, "the body path")
	r := f(body[4])
	assert.Equal(t, r, m.BodyRadius)
	assert.Equal(t, f(body[1])-r, m.BodyX0)
	assert.Equal(t, f(body[2]), m.BodyY0)
	assert.Equal(t, f(body[1])+f(body[3])+r, m.BodyX1)
	assert.Equal(t, f(body[2])+r+f(body[5])+r, m.BodyY1)
	// The holes: "M19.4,38a2.6,2.6 0 1,0 5.2,0…": circles of radius 2.6 centred 2.6 right of M.
	var holes [][2]float64
	for _, h := range regexp.MustCompile(`M([\d.]+),([\d.]+)a([\d.]+),[\d.]+ 0 1,0`).FindAllStringSubmatch(svg, -1) {
		assert.Equal(t, f(h[3]), m.HoleRadius)
		holes = append(holes, [2]float64{f(h[1]) + f(h[3]), f(h[2])})
	}
	assert.ElementsMatch(t, holes, m.Holes)
}
