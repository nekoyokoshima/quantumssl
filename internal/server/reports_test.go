package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/ledongthuc/pdf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// pdfPlain is the text of a PDF, its runs joined in page order (enough to search it).
func pdfPlain(t *testing.T, b []byte) string {
	t.Helper()
	r, err := pdf.NewReader(bytes.NewReader(b), int64(len(b)))
	require.NoError(t, err)
	var out strings.Builder
	for i := 1; i <= r.NumPage(); i++ {
		texts := r.Page(i).Content().Text
		sort.SliceStable(texts, func(a, b int) bool {
			if texts[a].Y != texts[b].Y {
				return texts[a].Y > texts[b].Y
			}
			return texts[a].X < texts[b].X
		})
		for _, tx := range texts {
			out.WriteString(strings.ReplaceAll(tx.S, "�", ""))
		}
		out.WriteString("\n")
	}
	return out.String()
}

var dispositionRE = regexp.MustCompile(`^attachment; filename="(quantumssl_[A-Za-z0-9._-]+)"$`)

// Every format and paper size of a scan report: content types, attachment names, the HTML
// report's own CSP, nosniff and no-store; the JSON is the stored result (plan §7.9).
func TestScanReport_Formats(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "100")
	id := seedTLSWithChains(t, ts, rules.NIST)
	sc, err := ts.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	for _, tc := range []struct{ format, paper, ctype string }{
		{"pdf", "", "application/pdf"}, {"pdf", "letter", "application/pdf"}, {"html", "a4", "text/html; charset=utf-8"},
		{"html", "LETTER", "text/html; charset=utf-8"}, {"md", "", "text/markdown; charset=utf-8"}, {"json", "", "application/json"},
	} {
		resp := ts.do(req{path: "/scans/" + id + "/report?format=" + tc.format + "&paper=" + tc.paper})
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s %s: %s", tc.format, tc.paper, b)
		assert.Equal(t, tc.ctype, resp.Header.Get("Content-Type"))
		m := dispositionRE.FindStringSubmatch(resp.Header.Get("Content-Disposition"))
		require.NotNil(t, m, resp.Header.Get("Content-Disposition"))
		assert.Equal(t, "quantumssl_www.example.com_20261205-120000_"+sc.Grade+"."+tc.format, strings.ReplaceAll(m[1], "Aplus", "A+"))
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		paper := report.A4
		if strings.EqualFold(tc.paper, "letter") {
			paper = report.Letter
		}
		switch tc.format {
		case "pdf":
			assert.True(t, bytes.HasPrefix(b, []byte("%PDF-")))
			text := pdfPlain(t, b)
			assert.Contains(t, text, "Advisory output, not a compliance certification.")
			assert.Contains(t, text, "Source")
			assert.Contains(t, text, "portal")
			assert.Contains(t, text, "Generated 5 December 2026, 12:00 UTC", "the download time from the clock, in the brand format")
			assert.Contains(t, resp.Header.Get("Content-Security-Policy"), "default-src 'none'", "the page policy")
		case "html":
			assert.Equal(t, report.HTMLReportCSP(paper)+"; frame-ancestors 'none'; sandbox", resp.Header.Get("Content-Security-Policy"))
			assert.Contains(t, string(b), "<dt>Source</dt><dd>portal</dd>")
			assert.NotContains(t, string(b), "<script")
		case "json":
			assert.Equal(t, string(sc.ResultJSON), string(b))
		case "md":
			assert.Contains(t, string(b), "| Source | portal |")
		}
	}
	for _, q := range []string{"", "?format=xml", "?format=pdf&paper=legal", "?format=text"} {
		resp := ts.do(req{path: "/scans/" + id + "/report" + q})
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, q)
	}
	page := body(t, ts.do(req{path: "/scans/" + id}))
	assert.Contains(t, page, `<form class="report-links" method="get" action="/scans/`+id+`/report">`)
	checkPage(t, "result with report links", page)
	unsaved := body(t, ts.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")}))
	assert.Contains(t, unsaved, "This result is not stored.")
	assert.NotContains(t, unsaved, `class="report-links"`, "unsaved uploads have no download")
}

// A certificate result's report is named after the leaf's SHA-256, never the subject.
func TestScanReport_CertName(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	resp := ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "hostile.pem")})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var out map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	id := out["id"].(string)
	resp = ts.do(req{path: "/api/v1/scans/" + id + "/report?format=html", headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Regexp(t, `^attachment; filename="quantumssl_cert-[0-9a-f]{12}_\d{8}-\d{6}_T\.html"$`, resp.Header.Get("Content-Disposition"))
	html := body(t, resp)
	assert.NotContains(t, html, "<script>")
	assert.Contains(t, html, `\&lt;script\&gt;`)
}

// Not done, unknown, expired and opted-out scans give 404; a "Do not keep" result has its
// downloads during its hour; the API needs a token.
func TestScanReport_Access(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "100")
	queued := ts.putScan(testNow, store.StatusQueued, nil)
	failed := ts.putScan(testNow, store.StatusError, nil)
	_ = failed
	unlisted := seedTLSWithChains(t, ts, rules.NIST)
	ts.exec(`UPDATE scans SET listed = 0, expires_at = ? WHERE id = ?`,
		testNow.Add(time.Hour).UTC().Format("2006-01-02T15:04:05.000000Z"), unlisted)
	for _, p := range []string{"/scans/" + queued.ID + "/report?format=md", "/scans/nope/report?format=md",
		"/scans/aaaaaaaaaaaaaaaaaaaaaaaaaa/report?format=md"} {
		assert.Equal(t, http.StatusNotFound, ts.do(req{path: p}).StatusCode, p)
	}
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/scans/" + unlisted + "/report?format=md"}).StatusCode, "during its hour")
	ts.clock.advance(time.Hour)
	assert.Equal(t, http.StatusNotFound, ts.do(req{path: "/scans/" + unlisted + "/report?format=md"}).StatusCode, "after it")

	opted := seedTLSWithChains(t, ts, rules.CNSA2)
	ts.exec(`INSERT INTO opt_out (suffix, created_by, created_at) VALUES ('example.com', 'admin', '2026-12-05T12:00:00.000000Z')`)
	assert.Equal(t, http.StatusNotFound, ts.do(req{path: "/scans/" + opted + "/report?format=md"}).StatusCode)

	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	id := seedTLSWithChains(t, in, rules.CNSA2)
	resp := in.do(req{path: "/api/v1/scans/" + id + "/report?format=md"})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp = in.do(req{path: "/api/v1/scans/" + id + "/report?format=md", headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	md := body(t, resp)
	assert.Empty(t, internalRefsIn(md, 3), "internal mode has no internal references either (owner, 6 December 2026)")
	assert.Contains(t, md, "QuantumSSL rating guide", "the guide is cited by name")
}

// Anonymous public downloads use the report bucket (G39); authenticated users do not.
func TestScanReport_RateLimit(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "2", "QUANTUMSSL_PUBLIC_REPORT_RATE", "1")
	id := seedTLSWithChains(t, ts, rules.NIST)
	for range 2 {
		assert.Equal(t, http.StatusOK, ts.do(req{path: "/scans/" + id + "/report?format=md"}).StatusCode)
	}
	resp := ts.do(req{path: "/scans/" + id + "/report?format=md"})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.NotEmpty(t, resp.Header.Get("Retry-After"))
	resp = ts.do(req{path: "/scans/" + id + "/report?format=md", remote: "198.51.100.99:1"})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "another client has its own bucket")
	resp = ts.do(req{path: "/api/v1/scans/" + id + "/report?format=md", headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "a token holder is not limited by the anonymous bucket")
}

// At most two PDFs render at once; a third waits, then gets 503. A render past its deadline is
// 503 too. Other formats need no slot.
func TestScanReport_PDFLimits(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "100")
	id := seedTLSWithChains(t, ts, rules.NIST)
	ts.s.pdfWait = 10 * time.Millisecond
	ts.s.pdfSlots <- struct{}{}
	ts.s.pdfSlots <- struct{}{}
	resp := ts.do(req{path: "/scans/" + id + "/report?format=pdf"})
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, "10", resp.Header.Get("Retry-After"))
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/scans/" + id + "/report?format=html"}).StatusCode)
	<-ts.s.pdfSlots
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/scans/" + id + "/report?format=pdf"}).StatusCode)
	assert.Len(t, ts.s.pdfSlots, 1, "the slot is released")
	<-ts.s.pdfSlots

	ts.s.reportTimeout = time.Nanosecond
	resp = ts.do(req{path: "/scans/" + id + "/report?format=pdf"})
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Contains(t, body(t, resp), "took too long")
}

// The comparison report (plan §9.4): both visible and done, same kind, graded, two different
// IDs; the older one is "before".
func TestCompareReport(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "100")
	older := seedTLSWithChains(t, ts, rules.CNSA2)
	ts.clock.advance(time.Hour)
	newer := seedTLSWithChains(t, ts, rules.NIST)
	for _, f := range []string{"pdf", "html", "md", "json"} {
		resp := ts.do(req{path: "/compare/report?a=" + newer + "&b=" + older + "&format=" + f})
		b := body(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%s: %s", f, b)
		assert.Regexp(t, `^attachment; filename="quantumssl_compare_www\.example\.com_20261205-120000_20261205-130000\.`+f+`"$`,
			resp.Header.Get("Content-Disposition"))
		if f == "md" {
			assert.Contains(t, b, "| Profile | CNSA 2.0 | NIST |", "the older result is before")
			assert.Contains(t, b, "different profiles")
		}
	}
	resp := ts.do(req{path: "/api/v1/compare/report?a=" + older + "&b=" + newer + "&format=json"})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	upload := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")}, mpPart{name: "save", data: []byte("on")})
	cert := strings.TrimPrefix(upload.Header.Get("Location"), "/scans/")
	queued := ts.putScan(testNow, store.StatusQueued, nil)
	cases := []struct {
		q      string
		status int
	}{
		{"a=" + older + "&b=" + older, http.StatusBadRequest},
		{"a=" + older + "&b=" + queued.ID, http.StatusNotFound},
		{"a=" + older + "&b=" + cert, http.StatusNotFound}, // public uploads are permalink-only (G32)
		{"a=" + older + "&b=nope", http.StatusNotFound},
		{"a=" + older, http.StatusNotFound},
		{"a=" + older + "&b=" + newer + "&format=xml", http.StatusBadRequest},
	}
	for _, tc := range cases {
		q := tc.q
		if !strings.Contains(q, "format=") {
			q += "&format=md"
		}
		assert.Equal(t, tc.status, ts.do(req{path: "/compare/report?" + q}).StatusCode, tc.q)
	}

	in := newUploadServer(t)
	a := seedTLSWithChains(t, in, rules.CNSA2)
	r := in.apiUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")})
	var out map[string]any
	require.NoError(t, json.NewDecoder(r.Body).Decode(&out))
	c := out["id"].(string)
	resp = in.do(req{path: "/api/v1/compare/report?a=" + a + "&b=" + c + "&format=md", headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "different kinds")
	assert.Contains(t, body(t, resp), "same kind")
	ungraded := in.putScan(testNow, store.StatusDone, func(s *store.Scan) { s.Target = "www.example.com" })
	in.exec(`UPDATE scans SET grade = NULL WHERE id = ?`, ungraded.ID)
	resp = in.do(req{path: "/api/v1/compare/report?a=" + a + "&b=" + ungraded.ID + "&format=md", headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "not graded")
}

// Public reports in every format carry no internal references (D-099), like the pages.
func TestPublicMode_ReportsHaveNoInternalReferences(t *testing.T) {
	t.Parallel()
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "1000")
	ids := []string{seedTLSWithChains(t, pub, rules.CNSA2), seedTLSWithChains(t, pub, rules.NIST), seedTLSWithExtra(t, pub)}
	for _, f := range []string{"p256-intermediate.pem", "md5.pem"} {
		resp := pub.formUpload(mpPart{name: "file", filename: f, data: fixtureBytes(t, f)}, mpPart{name: "save", data: []byte("on")})
		require.Equal(t, http.StatusSeeOther, resp.StatusCode, f)
		ids = append(ids, strings.TrimPrefix(resp.Header.Get("Location"), "/scans/"))
	}
	for _, id := range ids {
		for _, f := range []string{"html", "md", "json", "pdf"} {
			resp := pub.do(req{path: "/scans/" + id + "/report?format=" + f})
			b, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode, "%s %s", id, f)
			text := string(b)
			if f == "pdf" {
				text = pdfPlain(t, b)
			}
			assert.Empty(t, internalRefsIn(text, 3), "%s %s", id, f)
		}
	}
	resp := pub.do(req{path: "/compare/report?a=" + ids[0] + "&b=" + ids[1] + "&format=md"})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Empty(t, internalRefsIn(body(t, resp), 3), "comparison")
}
