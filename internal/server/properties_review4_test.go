package server

// Phase 3b security review (review 4): properties that hold today.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Compare, its report and the compare API never reach a result that is not visible (plan \u00A75):
// unlisted, expired, opted out, queued, running, failed, a public upload or an unknown ID, in
// either position next to a visible one. Each gives the same neutral 404 and never names the
// hidden result's target, and the kind check comes only after visibility (no kind oracle).
func TestReview4_CompareNeverReachesInvisibleResults(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "1000")
	visible := seedTLSWithChains(t, ts, rules.NIST)
	_, err := ts.db.AddOptOut(context.Background(), store.OptOut{Suffix: "opted.example", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	at := testNow.Add(-time.Minute)
	mk := func(target, status string, mod func(*store.Scan)) string {
		return ts.putScan(at, status, func(s *store.Scan) {
			s.Target = target
			if mod != nil {
				mod(s)
			}
		}).ID
	}
	upload := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, upload.StatusCode)
	hidden := map[string]string{
		"unlisted": mk("hidden-unlisted.example", store.StatusDone, func(s *store.Scan) { s.Listed, s.ExpiresAt = false, testNow.Add(time.Hour) }),
		"expired":  mk("hidden-expired.example", store.StatusDone, func(s *store.Scan) { s.ExpiresAt = testNow.Add(-time.Second) }),
		"queued":   mk("hidden-queued.example", store.StatusQueued, nil),
		"running":  mk("hidden-running.example", store.StatusRunning, nil),
		"upload":   strings.TrimPrefix(upload.Header.Get("Location"), "/scans/"),
		"unknown":  store.NewID(),
	}
	// A result that finishes after its host was opted out (the opt-out spares running scans).
	opted := ts.putScan(at, store.StatusRunning, func(s *store.Scan) { s.Target = "www.opted.example" })
	require.NoError(t, ts.db.FinishScan(context.Background(), opted.ID, &store.Outcome{Grade: "A", Score: 900000,
		ResultJSON: []byte(`{}`), FinishedAt: testNow}))
	hidden["opted out"] = opted.ID
	failed := ts.putScan(at, store.StatusRunning, func(s *store.Scan) { s.Target = "hidden-failed.example" })
	require.NoError(t, ts.db.FailScan(context.Background(), failed.ID, "x", testNow))
	hidden["failed"] = failed.ID

	for name, id := range hidden {
		require.True(t, store.ValidID(id), name)
		for _, q := range []string{"a=" + visible + "&b=" + id, "a=" + id + "&b=" + visible} {
			for _, p := range []req{{path: "/compare?" + q}, {path: "/compare/report?format=md&" + q},
				{path: "/compare/report?format=pdf&" + q}, {path: "/api/v1/compare?" + q, headers: bearer(testOpsToken)}} {
				resp := ts.do(p)
				b := body(t, resp)
				assert.Equal(t, http.StatusNotFound, resp.StatusCode, "%s: %s", name, p.path)
				assert.NotContains(t, b, "hidden-", "%s: %s", name, p.path)
				assert.NotContains(t, b, "opted.example", "%s: %s", name, p.path)
				assert.NotContains(t, b, "same kind", "%s: %s", name, p.path)
			}
		}
	}
}

// Report, result and comparison file names stay [A-Za-z0-9._-] whatever the stored target holds:
// no quote, CR, LF, semicolon or filename* can reach Content-Disposition.
func TestReview4_DownloadNamesSafeForHostileTargets(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "1000")
	a := seedTLSWithChains(t, ts, rules.NIST)
	ts.clock.advance(time.Minute)
	b := seedTLSWithChains(t, ts, rules.CNSA2)
	safe := regexp.MustCompile(`^attachment; filename="[A-Za-z0-9._-]+"$`)
	for _, target := range []string{"x\"; filename*=UTF-8''evil.html", "a\r\nSet-Cookie: s=1", "..\\..\\evil.exe", "\u202Egnp.exe", "", "...", strings.Repeat("a", 5000)} {
		ts.exec(`UPDATE scans SET target = ? WHERE id IN (?, ?)`, target, a, b)
		for _, p := range []string{"/scans/" + a + "/report?format=html", "/scans/" + a + "/report?format=pdf", "/scans/" + a + "/report?format=md",
			"/scans/" + a + "/report?format=json", "/scans/" + a + "/result.json", "/compare/report?format=md&a=" + a + "&b=" + b} {
			resp := ts.do(req{path: p})
			require.Equal(t, http.StatusOK, resp.StatusCode, "%q %s", target, p)
			cd := resp.Header.Get("Content-Disposition")
			assert.Regexp(t, safe, cd, "%q %s", target, p)
			assert.LessOrEqual(t, len(cd), 200, "%q %s", target, p)
		}
	}
}

var (
	styleRE = regexp.MustCompile(`<style>([^<]*)</style>`)
	tagRE   = regexp.MustCompile(`<([A-Za-z][A-Za-z0-9]*)([^>]*)>`)
	attrRE  = regexp.MustCompile(`\s([A-Za-z_:][-A-Za-z0-9_:.]*)\s*=`)
	// reportTags and reportAttrs are what an HTML report may contain: no element or attribute
	// that loads, links, submits or runs anything.
	reportTags = map[string]bool{"html": true, "head": true, "meta": true, "style": true, "title": true, "body": true, "header": true,
		"footer": true, "main": true, "section": true, "h1": true, "h2": true, "h3": true, "h4": true, "dl": true, "dt": true, "dd": true,
		"p": true, "strong": true, "em": true, "table": true, "caption": true, "thead": true, "tbody": true, "tr": true, "th": true,
		"td": true, "bdi": true, "ul": true, "ol": true, "li": true, "code": true, "span": true, "div": true, "br": true,
		// Plan 3c §10.1: the inline logo (paths only; it loads nothing).
		"svg": true, "path": true}
	reportAttrs = map[string]bool{"lang": true, "charset": true, "http-equiv": true, "content": true, "class": true, "scope": true,
		"colspan": true, "rowspan": true, "id": true, "aria-labelledby": true, "dir": true,
		"xmlns": true, "viewbox": true, "aria-hidden": true, "focusable": true, "d": true, "fill": true, "fill-rule": true,
		"stroke": true, "stroke-width": true, "stroke-linecap": true}
)

// The HTML report is served with exactly one Content-Security-Policy: its own, with sandbox and
// frame-ancestors, and the meta element inside the file carries the same policy whose style hash
// is that of the one <style> element. Nothing in it loads or runs anything.
func TestReview4_HTMLReportPolicy(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "1000")
	up := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "hostile.pem")}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, up.StatusCode)
	cert := strings.TrimPrefix(up.Header.Get("Location"), "/scans/")
	a, b := seedTLSWithChains(t, ts, rules.NIST), seedTLSWithChains(t, ts, rules.CNSA2)
	for _, p := range []string{"/scans/" + cert + "/report?format=html&paper=letter", "/scans/" + a + "/report?format=html",
		"/compare/report?format=html&a=" + a + "&b=" + b} {
		resp := ts.do(req{path: p})
		html := body(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, p)
		csp := resp.Header.Values("Content-Security-Policy")
		require.Len(t, csp, 1, p)
		assert.True(t, strings.HasPrefix(csp[0], "default-src 'none'; style-src 'sha256-"), p)
		assert.True(t, strings.HasSuffix(csp[0], "; frame-ancestors 'none'; sandbox"), p)
		meta := strings.TrimSuffix(csp[0], "; frame-ancestors 'none'; sandbox")
		assert.Contains(t, html, "<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\""+meta+"\">", p)
		styles := styleRE.FindAllStringSubmatch(html, -1)
		require.Len(t, styles, 1, p)
		h := sha256.Sum256([]byte(styles[0][1]))
		assert.Contains(t, meta, "'sha256-"+base64.StdEncoding.EncodeToString(h[:])+"'", p)
		for _, m := range tagRE.FindAllStringSubmatch(html, -1) {
			assert.True(t, reportTags[strings.ToLower(m[1])], "%s: element %s", p, m[0])
			for _, a := range attrRE.FindAllStringSubmatch(m[2], -1) {
				assert.True(t, reportAttrs[strings.ToLower(a[1])], "%s: attribute %s in %s", p, a[1], m[0])
			}
		}
		// G49 (plan 3c): the only URLs are the embedded fonts.
		for _, u := range regexp.MustCompile(`url\(([^)]{0,40})`).FindAllStringSubmatch(styles[0][1], -1) {
			assert.True(t, strings.HasPrefix(u[1], "data:font/woff2;base64,"), "%s: url(%s…)", p, u[1])
		}
		assert.NotContains(t, styles[0][1], "@import", p)
	}
}

// Lookup and the per-target page refuse an opted-out host in every spelling (case, trailing dot,
// percent-encoded dot, A-label, any port), refuse U-labels, and neither ever resolves a name or
// connects. A result stored for the host after the opt-out stays hidden.
func TestReview4_LookupAndTargetPageOptOutSpellings(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_LOOKUP_BURST", "1000")
	ctx := context.Background()
	for _, s := range []string{"opted.example", "xn--bcher-kva.example"} {
		_, err := e.db.AddOptOut(ctx, store.OptOut{Suffix: s, CreatedBy: "admin", CreatedAt: testNow})
		require.NoError(t, err)
	}
	late := e.putScan(testNow, store.StatusDone, func(s *store.Scan) { s.Target = "www.opted.example" })
	looked, dialed := len(e.net.looked()), len(e.net.dialed())

	for _, q := range []string{"host=www.opted.example", "host=WWW.OPTED.EXAMPLE.&port=8443", "host=Opted.Example", "host=a.b.opted.example.&port=25",
		"host=XN--BCHER-KVA.EXAMPLE", "host=www.xn--bcher-kva.example."} {
		resp := e.do(req{path: "/lookup?" + q})
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, q)
		assert.Contains(t, body(t, resp), optOutMessage, q)
	}
	for _, q := range []string{"host=b%C3%BCcher.example", "host=www.opted.example%2F", "host=www.opted.example%3A443", "host=%2E%2E"} {
		assert.Equal(t, http.StatusBadRequest, e.do(req{path: "/lookup?" + q}).StatusCode, q)
	}
	for _, p := range []string{"/history/www.opted.example", "/history/WWW.Opted.EXAMPLE.", "/history/www.opted.example%2E?port=443",
		"/history/www%2Eopted%2Eexample", "/history/www.opted.example?port=8443", "/history/XN--BCHER-KVA.example",
		"/history/b%C3%BCcher.example", "/history/www.opted.example%2F..%2F"} {
		resp := e.do(req{path: p})
		b := body(t, resp)
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, p)
		assert.NotContains(t, b, late.ID, p)
	}
	for _, p := range []string{"/scans/" + late.ID, "/scans/" + late.ID + "/result.json", "/scans/" + late.ID + "/report?format=md"} {
		assert.Equal(t, http.StatusNotFound, e.do(req{path: p}).StatusCode, p)
	}
	assert.Len(t, e.net.looked(), looked, "lookup and the per-target page never resolve")
	assert.Len(t, e.net.dialed(), dialed, "lookup and the per-target page never connect")
}

// The public cache never answers with a scan made with another SNI, STARTTLS, port or profile, nor
// with an unlisted, expired or failed one: such a request gets a scan of its own.
func TestReview4_CacheKeyIsExact(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.roomy()
	at := testNow.Add(-30 * time.Minute) // outside the 10-minute window, inside the 1 h TTL
	seeded := map[string]bool{}
	for _, mod := range []func(*store.Scan){
		func(s *store.Scan) { s.SNI = "alt.example.com" },
		func(s *store.Scan) { s.StartTLS = "smtp" },
		func(s *store.Scan) { s.Port = 8443 },
		func(s *store.Scan) { s.Listed, s.ExpiresAt = false, testNow.Add(time.Hour) },
		func(s *store.Scan) { s.ExpiresAt = testNow.Add(-time.Second) },
	} {
		sc := e.putScan(at, store.StatusDone, func(s *store.Scan) { s.Target, s.Profile = "www.example.com", "nist"; mod(s) })
		seeded[sc.ID] = true
	}
	failed := e.putScan(at, store.StatusRunning, func(s *store.Scan) { s.Target, s.Profile = "www.example.com", "nist" })
	require.NoError(t, e.db.FailScan(context.Background(), failed.ID, "x", at))
	seeded[failed.ID] = true

	resp, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	id := out["id"].(string)
	assert.False(t, seeded[id])
	assert.Nil(t, out["cached"])
	sc := e.wait(id)
	assert.Equal(t, store.StatusDone, sc.Status, sc.Error)
	assert.Empty(t, sc.ReuseOf, "not derived from any of them")
}

// Anonymous comparison reports spend the public report bucket (G39) like scan reports; a token
// holder does not.
func TestReview4_CompareReportRateLimited(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "2", "QUANTUMSSL_PUBLIC_REPORT_RATE", "1")
	a := seedTLSWithChains(t, ts, rules.NIST)
	ts.clock.advance(time.Minute)
	b := seedTLSWithChains(t, ts, rules.CNSA2)
	q := "?format=md&a=" + a + "&b=" + b
	for range 2 {
		assert.Equal(t, http.StatusOK, ts.do(req{path: "/compare/report" + q}).StatusCode)
	}
	resp := ts.do(req{path: "/scans/" + a + "/report?format=md"})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "one bucket for scan and comparison reports")
	assert.Equal(t, http.StatusTooManyRequests, ts.do(req{path: "/compare/report" + q}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/api/v1/compare/report" + q, headers: bearer(testOpsToken)}).StatusCode)
}

// Downloads: names are matched exactly (no case folding, no encoded separators), a file that
// does not match checksums.txt answers 404 to HEAD and Range too, and a Range header with more
// ranges than Go's limit is ignored rather than producing a large multipart answer.
func TestReview4_DownloadsServeOnlyListedNames(t *testing.T) {
	t.Parallel()
	dir := downloadsFixture(t)
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_DOWNLOADS_DIR", dir)
	for _, p := range []string{"/downloads/QUANTUMSSL_1.2.3_LINUX_AMD64.TAR.GZ", "/downloads/quantumssl_1.2.3_linux_amd64.tar.gz%00",
		"/downloads/quantumssl_1.2.3_linux_amd64.tar.gz%2F", "/downloads/.%2Fchecksums.txt", "/downloads/%2Fetc%2Fpasswd",
		"/downloads/checksums.txt%20", "/downloads/checksums.txt.", "/downloads/%5Cchecksums.txt", "/downloads/C:%5Cchecksums.txt"} {
		assert.Equal(t, http.StatusNotFound, ts.do(req{path: p}).StatusCode, p)
	}
	mismatch := "/downloads/quantumssl_1.2.3_darwin_arm64.tar.gz"
	assert.Equal(t, http.StatusNotFound, ts.do(req{method: http.MethodHead, path: mismatch}).StatusCode)
	assert.Equal(t, http.StatusNotFound, ts.do(req{path: mismatch, headers: map[string]string{"Range": "bytes=0-1"}}).StatusCode)

	many := "bytes=" + strings.TrimSuffix(strings.Repeat("0-0,", 300), ",")
	resp := ts.do(req{path: "/downloads/quantumssl_1.2.3_linux_amd64.tar.gz", headers: map[string]string{"Range": many}})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "0123456789 archive linux_amd64", body(t, resp))
	assert.NotContains(t, resp.Header.Get("Content-Type"), "multipart")
}

// The PDF's Info dictionary holds only our own words and the file-safe target, whatever the
// stored result's host holds.
func TestReview4_PDFInfoFromStoredResult(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "1000")
	id := seedTLSWithChains(t, ts, rules.NIST)
	sc, err := ts.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	var rep report.Report
	require.NoError(t, json.Unmarshal(sc.ResultJSON, &rep))
	rep.Items[0].TLS.Target = "evil)/JavaScript(app.alert(1))/Author(x\u202E.example:443"
	b, err := json.Marshal(rep)
	require.NoError(t, err)
	ts.exec(`UPDATE scans SET result_json = ? WHERE id = ?`, b, id)
	pdf := body(t, ts.do(req{path: "/scans/" + id + "/report?format=pdf"}))
	require.True(t, strings.HasPrefix(pdf, "%PDF-"))
	// gopdf writes Info strings as UTF-16BE hex with a byte order mark.
	info := map[string]string{}
	for _, m := range regexp.MustCompile(`/(Title|Author|Creator|Producer|Subject|Keywords) <FEFF([0-9A-F]*)>`).FindAllStringSubmatch(pdf, -1) {
		raw, err := hex.DecodeString(m[2])
		require.NoError(t, err)
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = uint16(raw[2*i])<<8 | uint16(raw[2*i+1])
		}
		info[m[1]] = string(utf16.Decode(u))
	}
	assert.Regexp(t, `^QuantumSSL report [A-Za-z0-9._-]+$`, info["Title"])
	assert.Equal(t, map[string]string{"Title": info["Title"], "Author": "QuantumSSL", "Creator": "QuantumSSL", "Producer": "QuantumSSL"}, info)
	assert.NotContains(t, pdf, "/JavaScript")
}
