package report_test

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
)

// Plan 3c §10.1: the report's fonts and logo are byte-identical copies of brand.
func TestHTMLBrandFiles(t *testing.T) {
	t.Parallel()
	for name, src := range map[string]string{
		"ibm-plex-sans-latin-400-normal.woff2": "fonts/ibm-plex-sans-latin-400-normal.woff2",
		"ibm-plex-sans-latin-600-normal.woff2": "fonts/ibm-plex-sans-latin-600-normal.woff2",
		"ibm-plex-mono-latin-400-normal.woff2": "fonts/ibm-plex-mono-latin-400-normal.woff2",
		"OFL-LICENSE.txt":                      "fonts/OFL-LICENSE.txt",
		"quantumssl-lockup.svg":                "logos/quantumssl-lockup.svg",
	} {
		got, err := os.ReadFile(filepath.Join("brand", name))
		require.NoError(t, err, name)
		want, err := os.ReadFile(filepath.Join("..", "..", "brand", src))
		require.NoError(t, err, src)
		assert.True(t, bytes.Equal(want, got), "internal/report/brand/%s differs from brand/%s", name, src)
	}
}

type xmlPath struct {
	D        string `xml:"d,attr"`
	Fill     string `xml:"fill,attr"`
	FillRule string `xml:"fill-rule,attr"`
	Stroke   string `xml:"stroke,attr"`
}

func svgPaths(t *testing.T, svg []byte) []xmlPath {
	t.Helper()
	var out []xmlPath
	d := xml.NewDecoder(bytes.NewReader(svg))
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local == "path" {
			var p xmlPath
			require.NoError(t, d.DecodeElement(&p, &se))
			out = append(out, p)
		}
	}
	return out
}

// Plan 3c §10.1: the inline logo has exactly the master's paths, nothing else of the master (no
// metadata), drawn in currentColor and hidden from screen readers.
func TestHTMLLogo(t *testing.T) {
	t.Parallel()
	master, err := os.ReadFile(filepath.Join("..", "..", "brand", "logos", "quantumssl-lockup.svg"))
	require.NoError(t, err)
	svg := report.LockupSVG()
	want := svgPaths(t, master)
	require.NotEmpty(t, want)
	assert.Equal(t, want, svgPaths(t, []byte(svg)))
	assert.NotContains(t, svg, "metadata")
	assert.NotContains(t, svg, "c2pa")
	assert.Contains(t, svg, `aria-hidden="true"`)
	assert.NotContains(t, svg, "#", "no colour of its own: currentColor only")
	assert.True(t, strings.HasPrefix(svg, `<svg class="logo" `))
}
