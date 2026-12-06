package report_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ledongthuc/pdf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
)

// pdfText extracts a PDF's text, one string per printed line (text grouped by its Y position,
// ordered by X, with a space where two runs are apart), and its page count. gopdf's output
// leaves one stray U+FFFD at the end of each run, which is dropped (D-103).
func pdfText(t *testing.T, b []byte) (int, string) {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	var out strings.Builder
	for i := 1; i <= r.NumPage(); i++ {
		fmt.Fprintf(&out, "--- page %d\n", i)
		type run struct {
			x, w float64
			s    string
		}
		lines := map[float64][]run{}
		for _, tx := range r.Page(i).Content().Text {
			y := math.Round(tx.Y*2) / 2
			lines[y] = append(lines[y], run{tx.X, tx.W, strings.ReplaceAll(tx.S, "�", "")})
		}
		var ys []float64
		for y := range lines {
			ys = append(ys, y)
		}
		sort.Sort(sort.Reverse(sort.Float64Slice(ys)))
		for _, y := range ys {
			rs := lines[y]
			sort.SliceStable(rs, func(a, b int) bool { return rs[a].x < rs[b].x })
			var b strings.Builder
			end := math.Inf(-1)
			for _, r := range rs {
				if b.Len() > 0 && r.x-end > 1.5 {
					b.WriteByte(' ')
				}
				b.WriteString(r.s)
				end = r.x + r.w
			}
			if s := strings.TrimSpace(b.String()); s != "" {
				out.WriteString(s + "\n")
			}
		}
	}
	return r.NumPage(), out.String()
}

func renderPDF(t *testing.T, rep *report.Report, paper report.Paper) []byte {
	t.Helper()
	var buf bytes.Buffer
	require.NoError(t, report.WriteContext(context.Background(), &buf, "pdf", rep, report.Options{Origin: "CLI", Paper: paper}))
	require.True(t, bytes.HasPrefix(buf.Bytes(), []byte("%PDF-")))
	return buf.Bytes()
}

// PDF goldens: the extracted text by line and the page count, for a TLS result, a certificate
// result, the hostile certificate and a comparison, on A4 and Letter (SPEC §9.6, plan §17).
func TestPDF_Golden(t *testing.T) {
	t.Parallel()
	cases := map[string]func(report.Paper) []byte{
		"tls":     func(p report.Paper) []byte { return renderPDF(t, tlsReport(t), p) },
		"cert":    func(p report.Paper) []byte { return renderPDF(t, certReport(t, "mldsa87.pem", rules.CNSA2), p) },
		"hostile": func(p report.Paper) []byte { return renderPDF(t, certReport(t, "hostile.pem", rules.NIST), p) },
		"unicode": func(p report.Paper) []byte { return renderPDF(t, certReport(t, "unicode.pem", rules.CNSA2), p) },
		"compare": func(p report.Paper) []byte {
			c := comparison(t)
			c.Paper = p
			var buf bytes.Buffer
			require.NoError(t, report.WriteComparison(context.Background(), &buf, "pdf", c))
			return buf.Bytes()
		},
	}
	for name, render := range cases {
		for _, paper := range []report.Paper{report.A4, report.Letter} {
			b := render(paper)
			n, text := pdfText(t, b)
			golden(t, fmt.Sprintf("%s.%s.pdf.golden", name, paper), fmt.Sprintf("pages: %d\n%s", n, text))
			assert.Contains(t, text, "Advisory output, not a compliance certification. Page 1 of ", name)
			assert.Contains(t, text, fmt.Sprintf("Page %d of %d.", n, n), "%s: the footer is on every page", name)
			assert.Equal(t, b, render(paper), "%s %s: the same input and clock give the same bytes", name, paper)
		}
	}
}

// The Info dictionary has the creation date from the clock and no other moving part.
func TestPDF_Metadata(t *testing.T) {
	t.Parallel()
	rep := certReport(t, "mldsa87.pem", rules.CNSA2)
	b := renderPDF(t, rep, report.A4)
	assert.Contains(t, string(b), "/CreationDate(D:20261204120000")
	assert.NotContains(t, string(b), "/ID", "no document ID: gopdf writes one only with encryption, which is not used")
	assert.NotContains(t, string(b), "/URI", "no links")
	assert.NotContains(t, string(b), "/JavaScript")
	assert.NotContains(t, string(b), "/Annots")
	rep.Generated = rep.Generated.Add(time.Hour)
	assert.NotEqual(t, b, renderPDF(t, rep, report.A4), "the clock is the only time source")
}

// No fallback font (G28): what the run's font cannot draw is escaped before gopdf sees it; a
// substituted glyph panics in tests (export_test.go).
func TestPDF_Coverage(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "score ≥ 80 → αβγ доменное łőș", report.EscapeFor(report.FontSans, "score ≥ 80 → αβγ доменное łőș"))
	assert.Equal(t, "[U+03B1][U+03B2] доменное", report.EscapeFor(report.FontMono, "αβ доменное"), "Plex Mono has no Greek")
	assert.Equal(t, "[U+2717] [U+05D0] [U+4E2D]", report.EscapeFor(report.FontSans, "✗ א 中"))
	h := report.NewHostName("xn--4dbrk0ce.example")
	assert.Equal(t, "xn--4dbrk0ce.example (ישראל.example)", h.String())

	rep := rawHostile(t)
	rep.Items[0].InputNotes = append(rep.Items[0].InputNotes, "Greek αβγ, Hebrew אבג, CJK 中文, check ✗")
	_, text := pdfText(t, renderPDF(t, rep, report.A4))
	assert.Contains(t, text, "Greek αβγ, Hebrew [U+05D0][U+05D1][U+05D2], CJK [U+4E2D][U+6587], check [U+2717]")
	assert.Contains(t, text, "xn--bcher-kva.example (bücher.example)", "a U-label Plex Mono can draw")
	assert.Contains(t, text, "[U+202E]evil", "bidi controls are shown, not applied")
	assert.NotContains(t, text, "\u202e")
}

func TestPDF_Deadline(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := report.WriteContext(ctx, &bytes.Buffer{}, "pdf", tlsReport(t), report.Options{})
	require.ErrorIs(t, err, report.ErrRenderTimeout)
	err = report.WriteComparison(ctx, &bytes.Buffer{}, "pdf", comparison(t))
	require.ErrorIs(t, err, report.ErrRenderTimeout)
}

// Every report format, and the comparison formats.
func TestWriteComparison_Formats(t *testing.T) {
	t.Parallel()
	c := comparison(t)
	for _, f := range []string{"html", "md", "pdf", "json"} {
		var buf bytes.Buffer
		require.NoError(t, report.WriteComparison(context.Background(), &buf, f, c), f)
		assert.NotEmpty(t, buf.Bytes(), f)
	}
	require.Error(t, report.WriteComparison(context.Background(), &bytes.Buffer{}, "text", c))
}

// The embedded fonts are the unmodified release files (D-104).
func TestFonts_Pinned(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"IBMPlexSans-Regular.ttf":  "b47ebd72b5ce53b60f909033ff84d6fc12358cc147e2981f8c321ad3f36246b6",
		"IBMPlexSans-SemiBold.ttf": "c51119b25f4a296da2b66edf3201b9aa1735091ed7efc1fca0313346f3851a4d",
		"IBMPlexMono-Regular.ttf":  "7c6fbddca4b700be918f5f6183d9bd4464fa427fe435f0b480d77fe2bb8c5a43",
	} {
		b, err := os.ReadFile(filepath.Join("fonts", name)) // #nosec G304 -- fixed names
		require.NoError(t, err)
		sum := sha256.Sum256(b)
		assert.Equal(t, want, hex.EncodeToString(sum[:]), name)
	}
	lic, err := os.ReadFile(filepath.Join("fonts", "OFL.txt"))
	require.NoError(t, err)
	assert.Contains(t, string(lic), `Reserved Font Name "Plex"`)
	assert.Contains(t, string(lic), "SIL Open Font License, Version 1.1")
}
