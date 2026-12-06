package report_test

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
)

var (
	fuzzBaseOnce sync.Once
	fuzzBase     []byte
)

// fuzzReport is the TLS fixture report (every section filled) with two fuzzed strings in every
// untrusted field: a as the certificate and server values, b as the sentences that quote them
// (plan §17).
func fuzzReport(t *testing.T, a, b string) *report.Report {
	t.Helper()
	fuzzBaseOnce.Do(func() {
		var err error
		fuzzBase, err = json.Marshal(tlsReport(t))
		require.NoError(t, err)
	})
	var rep report.Report
	require.NoError(t, json.Unmarshal(fuzzBase, &rep))
	it := &rep.Items[0]
	it.Source = a
	it.InputNotes = []string{b, "Warning: " + b + " " + a}
	it.Trust.Anchor, it.Trust.Detail, it.Trust.Hostname = a+" (label)", b+" "+a, a
	it.TLS.Target, it.TLS.SNI, it.TLS.Address, it.TLS.StartTLS = a+":443", a, b, a
	it.TLS.Notes = []string{b}
	for i := range it.Chain {
		c := &it.Chain[i]
		c.Subject, c.Issuer, c.Key, c.Signature = a, b, b, b
		c.SANs, c.OCSP, c.CRLDP = []string{a, b}, []string{b}, []string{a}
	}
	res := it.Result
	res.Findings[0].Item, res.Findings[0].Detail = b, "about "+a
	res.Caps[0].Reason, res.Caps[0].Evidence = b, a
	res.Checklist[0].Evidence = []string{b + ": " + a}
	res.Checklist[0].POAM = b
	res.Notes = []string{a, b}
	rep.Items[1].Error = b
	return &rep
}

// FuzzReportRender (plan §17): random strings in every untrusted field, rendered as HTML,
// Markdown, PDF and text. No panic; the HTML holds only the template's elements and attributes;
// the Markdown has nothing active outside code spans; no output carries a control or format
// character.
func FuzzReportRender(f *testing.F) {
	for _, s := range []string{"CN=x", "<script>alert(1)</script>", "[x](javascript:alert(1)) | `b` **c** # d <!--",
		"\u202eevil\u202c\u200b\U000E0041\x00\x1b[31m", "\xff", "https://evil.example www.evil.example a@b.c", "רשות אישורים", "x\ny"} {
		f.Add(s, s)
		f.Add("CN=Root", s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		rep := fuzzReport(t, a, b)
		o := report.Options{Origin: "portal"}
		page := render(t, "html", rep, o)
		checkHTMLSafe(t, page)
		md := render(t, "md", rep, o)
		checkMarkdownSafe(t, md)
		text := render(t, "text", rep, o)
		for _, out := range []string{page, md, text} {
			checkPrintable(t, out)
		}
		var pdf bytes.Buffer
		require.NoError(t, report.WriteContext(context.Background(), &pdf, "pdf", rep, o))
		require.Greater(t, pdf.Len(), 1000)
	})
}
