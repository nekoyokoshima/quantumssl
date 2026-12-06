package report_test

// Phase 3b security review (review 4): properties that hold today.

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
)

var hostileValues = []string{
	"x\"; filename*=UTF-8''evil.html",
	"a\r\nSet-Cookie: s=1",
	"<img src=x onerror=alert(1)>",
	"[click](javascript:alert(1))",
	"https://evil.example/x",
	"www.evil.example",
	"user@evil.example",
	"a|b|c",
	"```code```",
	"\u202Egnp.exe",
	"a\u200Bb\u2066c",
	"\x1b[31mred",
	strings.Repeat("W", 5000),
	"../../etc/passwd",
	"..\\..\\evil.exe",
}

// File names for every hostile target and leaf hash use only [A-Za-z0-9._-] and stay short.
func TestReview4_FileNamesSafe(t *testing.T) {
	t.Parallel()
	safe := regexp.MustCompile(`^quantumssl_[A-Za-z0-9._-]+$`)
	when := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	for _, v := range hostileValues {
		for _, name := range []string{
			report.FileName(v, "", when, v, "pdf"),
			report.FileName("host", v, when, "A+", v),
			report.ComparisonFileName(v, when, when, "md"),
		} {
			assert.Regexp(t, safe, name, "%q", v)
			assert.LessOrEqual(t, len(name), 120, "%q", v)
		}
	}
}

// Clean makes every value valid UTF-8 without C0, C1, bidi or zero-width characters, at most
// MaxValue characters, and is idempotent; CSVCell guards every formula start.
func TestReview4_CleanAndCSVCell(t *testing.T) {
	t.Parallel()
	for _, v := range append(hostileValues, "\xff\xfe", "=cmd|' /C calc'!A0", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1") {
		c := report.Clean(v)
		assert.Equal(t, c, report.Clean(c), "%q", v)
		assert.LessOrEqual(t, len([]rune(c)), report.MaxValue, "%q", v)
		for _, r := range c {
			assert.False(t, r < 0x20 || (r >= 0x7f && r <= 0x9f) || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
				r == 0x200B || r == 0xFFFE, "%q keeps U+%04X", v, r)
		}
		cell := report.CSVCell(v)
		if cell != "" {
			assert.NotContains(t, "=+-@\t\r", cell[:1], "%q", v)
		}
	}
}

// A hostile TLS target reaches the PDF Info dictionary only as the file-safe target, and the
// PDF holds no link, annotation, action or script.
func TestReview4_PDFInfoAndActions(t *testing.T) {
	t.Parallel()
	rep := tlsReport(t)
	rep.Items[0].TLS.Target = "evil)/JavaScript(app.alert(1))/S/Launch(x.example:443"
	rep.Items[0].Chain = []report.CertView{{Position: "leaf", Subject: "CN=" + hostileValues[2], Issuer: hostileValues[3],
		SANs: hostileValues[:6], Key: "k", Signature: "s", SHA256: strings.Repeat("a", 64)}}
	var buf bytes.Buffer
	require.NoError(t, report.WriteContext(context.Background(), &buf, "pdf", rep, report.Options{Origin: "portal"}))
	pdf := buf.String()
	for _, bad := range []string{"/JavaScript", "/JS", "/Launch", "/URI", "/Annots", "/OpenAction", "/AA", "/EmbeddedFile"} {
		assert.NotContains(t, pdf, bad)
	}
}

// In Markdown, hostile values never produce active syntax: no raw HTML tag, link, image or
// autolink outside a code span.
func TestReview4_MarkdownValuesStayInCode(t *testing.T) {
	t.Parallel()
	rep := tlsReport(t)
	rep.Items[0].Chain = []report.CertView{{Position: "leaf", Subject: "CN=" + hostileValues[2], Issuer: hostileValues[3],
		SANs: hostileValues, Key: "k", Signature: "s", SHA256: strings.Repeat("a", 64)}}
	var buf bytes.Buffer
	require.NoError(t, report.WriteContext(context.Background(), &buf, "md", rep, report.Options{Origin: "portal"}))
	outside := codeSpanRE.ReplaceAllString(buf.String(), "")
	for _, bad := range []string{"<img", "](javascript", "https://evil", "<https", "\u202E", "\x1b"} {
		assert.NotContains(t, outside, bad)
	}
	assert.NotRegexp(t, `(^|[^\\])www\.evil`, outside)
	assert.NotRegexp(t, `(^|[^\\])@evil`, outside)
}

// codeSpanRE matches a code span with any fence length (Go's regexp has no backreferences, so
// fences of one to four backticks are listed).
var codeSpanRE = regexp.MustCompile("````[^`](?s:.*?)````|```[^`](?s:.*?)```|``[^`](?s:.*?)``|`[^`\n]*`")
