package report_test

// Phase 3b security review (review 4): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/report"
)

// defaultIgnorables are invisible characters that are neither control nor format characters:
// Unicode's Other_Default_Ignorable_Code_Point (combining grapheme joiner, Hangul fillers, Khmer
// inherent vowels) and Variation_Selector. They draw nothing, so "CN=www.example.com" followed by
// one of them looks the same as the real name.
var defaultIgnorables = []rune{0x034F, 0x115F, 0x1160, 0x17B4, 0x180B, 0x3164, 0xFE0F, 0xFFA0, 0xE0100}

// R4-L2: Clean (and certs.Display before it) promises that untrusted text "holds no control or
// invisible character", but default-ignorable code points pass through every format unchanged.
func TestReview4_CleanKeepsDefaultIgnorables(t *testing.T) {
	t.Parallel()
	for _, r := range defaultIgnorables {
		in := "www.example.com" + string(r)
		assert.NotContains(t, report.Clean(certs.Display(in)), string(r), "U+%04X stays invisible", r)
	}

	// The report layer on its own (values that did not come through Display): Clean shows them.
	rep := tlsReport(t)
	rep.Items[0].Chain = []report.CertView{{Position: "leaf", Subject: "CN=www.example.com\u3164",
		Issuer: "CN=Trusted Root CA\u034F", Key: "k", Signature: "s", SHA256: strings.Repeat("a", 64)}}
	for _, f := range []string{"html", "md"} {
		var buf bytes.Buffer
		require.NoError(t, report.WriteContext(context.Background(), &buf, f, rep, report.Options{Origin: "portal"}))
		out := html.UnescapeString(buf.String()) // html/template writes "+" as &#43;
		for _, r := range []rune{0x3164, 0x034F} {
			assert.NotContains(t, out, string(r), "%s report: U+%04X printed as is", f, r)
			assert.Contains(t, out, fmt.Sprintf("[U+%04X]", r), "%s report: U+%04X not made visible", f, r)
		}
	}
}
