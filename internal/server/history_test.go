package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/web"
)

// chartSHA256 is the vendored web/static/chart.umd.min.js from Chart.js 4.6.2 (D-103).
const chartSHA256 = "3f288f4f26882c26b58931fb586a9b4f30370b5de38d69dc005b0bd05b08e113"

func TestStatic_ChartJSIsTheVendoredFile(t *testing.T) {
	t.Parallel()
	b, err := fs.ReadFile(web.Static, "static/chart.umd.min.js")
	require.NoError(t, err)
	sum := sha256.Sum256(b)
	assert.Equal(t, chartSHA256, hex.EncodeToString(sum[:]))
	assert.Len(t, b, 212619)
	lic, err := fs.ReadFile(web.Static, "static/chart.LICENSE")
	require.NoError(t, err)
	assert.Contains(t, string(lic), "The MIT License (MIT)")
	assert.Contains(t, string(lic), "Chart.js Contributors")
}

// Plan §9.3: trend.js reads the table and builds the chart with createElement, setAttribute and
// textContent only.
func TestStatic_TrendJSUsesNoHTMLSinks(t *testing.T) {
	t.Parallel()
	b, err := fs.ReadFile(web.Static, "static/trend.js")
	require.NoError(t, err)
	src := string(b)
	for _, banned := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "eval", "Function(", "document.write",
		"fetch(", "XMLHttpRequest", "sendBeacon", "localStorage", ".style", "setAttribute(\"style", "setAttribute('style", "href", "src"} {
		assert.NotContains(t, src, banned)
	}
	assert.Contains(t, src, "createElement")
	assert.Contains(t, src, "textContent")
	assert.Contains(t, src, `getElementById("trend")`, "the data comes from the table")
	// Plan 3c §8: colours from the page's custom properties only, no animation, the grade
	// markers in the brand table's colours.
	assert.NotRegexp(t, `#[0-9A-Fa-f]{3,8}\b|rgba?\(`, src, "no colour literal")
	assert.Contains(t, src, "getPropertyValue(name)")
	assert.Contains(t, src, `token("--petrol")`)
	assert.Contains(t, src, "animation: false")
	assert.Contains(t, src, `borderDash: p === "CNSA 2.0" ? [6, 4] : []`)
	for _, g := range []string{"A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"} {
		assert.Contains(t, src, fmt.Sprintf(`"%s": "--%s"`, g, report.GradeToken(g)), g)
	}
	assert.Equal(t, "text/javascript; charset=utf-8", newTestServer(t).do(req{path: "/static/trend.js"}).Header.Get("Content-Type"))
}

// historyScans seeds a varied history: kinds, grades, profiles, statuses, sources and days.
func historyScans(ts *testServer) map[string]*store.Scan {
	day := func(d int) time.Time { return testNow.AddDate(0, 0, -d) }
	return map[string]*store.Scan{
		"tls-a":     ts.putScan(day(1), store.StatusDone, func(s *store.Scan) { s.Target = "alpha.example" }),
		"tls-nist":  ts.putScan(day(2), store.StatusDone, func(s *store.Scan) { s.Target = "beta.example"; s.Profile = "nist" }),
		"cert":      ts.putScan(day(3), store.StatusDone, func(s *store.Scan) { s.Kind = "cert"; s.Target = "CN=upload"; s.Port = 0 }),
		"cli":       ts.putScan(day(4), store.StatusDone, func(s *store.Scan) { s.Target = "gamma.example"; s.Source = "cli" }),
		"queued":    ts.putScan(day(5), store.StatusQueued, func(s *store.Scan) { s.Target = "alpha.example" }),
		"like-wild": ts.putScan(day(6), store.StatusDone, func(s *store.Scan) { s.Target = "a_b.example" }),
	}
}

func historyIDs(t *testing.T, page string) []string {
	t.Helper()
	var out []string
	for _, m := range regexp.MustCompile(`<td class="mono"><a href="/scans/([a-z2-7]{26})">`).FindAllStringSubmatch(page, -1) {
		out = append(out, m[1])
	}
	return out
}

// Every filter, valid and invalid (plan §9.1).
func TestHistory_Filters(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	sc := historyScans(ts)
	ts.exec(`UPDATE scans SET grade = 'B' WHERE id = ?`, sc["tls-nist"].ID)
	ids := func(names ...string) []string {
		var out []string
		for _, n := range names {
			out = append(out, sc[n].ID)
		}
		return out
	}
	cases := []struct {
		q    string
		want []string
	}{
		{"", ids("tls-a", "tls-nist", "cert", "cli", "queued", "like-wild")},
		{"target=alpha", ids("tls-a", "queued")},
		{"target=a_b", ids("like-wild")},
		{"target=a%25", nil},
		{"kind=cert", ids("cert")},
		{"kind=tls&status=done", ids("tls-a", "tls-nist", "cli", "like-wild")},
		{"grade=B", ids("tls-nist")},
		{"grade=A%2B", nil},
		{"profile=nist", ids("tls-nist")},
		{"status=queued", ids("queued")},
		{"source=cli", ids("cli")},
		{"from=" + testNow.AddDate(0, 0, -3).Format("2006-01-02"), ids("tls-a", "tls-nist", "cert")},
		{"to=" + testNow.AddDate(0, 0, -4).Format("2006-01-02"), ids("cli", "queued", "like-wild")},
		{"from=" + testNow.AddDate(0, 0, -2).Format("2006-01-02") + "&to=" + testNow.AddDate(0, 0, -2).Format("2006-01-02"), ids("tls-nist")},
	}
	for _, tc := range cases {
		resp := ts.do(req{path: "/history?" + tc.q, headers: bearer(testOpsToken)})
		page := body(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, tc.q)
		assert.Equal(t, tc.want, historyIDs(t, page), tc.q)
	}
	for _, q := range []string{"kind=ssh", "grade=Z", "profile=cnsa1", "status=gone", "source=api", "from=2026-13-01",
		"to=yesterday", "from=2026-12-05&to=2026-12-01", "target=" + strings.Repeat("a", 254), "target=a%00b", "cursor=xyz", "format=xml"} {
		assert.Equal(t, http.StatusBadRequest, ts.do(req{path: "/history?" + q, headers: bearer(testOpsToken)}).StatusCode, q)
	}
	page := body(t, ts.do(req{path: "/history?kind=tls&grade=B", headers: bearer(testOpsToken)}))
	checkPage(t, "history", page)
	assert.Contains(t, page, `<option value="tls" selected>`, "the form keeps the filters")
	assert.Contains(t, page, `href="/history?format=csv&amp;grade=B&amp;kind=tls"`, "the export keeps the filters")
	assert.Contains(t, page, `<a href="/history" aria-current="page">History</a>`, "the navigation links the history in internal mode, marked as the current page")
}

// Keyset paging: 50 a page, next and first links, strict cursors (plan §9.1).
func TestHistory_Paging(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	for i := range 120 {
		ts.putScan(testNow.Add(-time.Duration(i/2)*time.Minute), store.StatusDone, nil) // two at each time
	}
	seen := map[string]bool{}
	path := "/history"
	for page := 1; ; page++ {
		out := body(t, ts.do(req{path: path, headers: bearer(testOpsToken)}))
		got := historyIDs(t, out)
		for _, id := range got {
			assert.False(t, seen[id], "a row on two pages")
			seen[id] = true
		}
		m := regexp.MustCompile(`<a class="btn" href="(/history\?cursor=[A-Za-z0-9_-]+)">Next page</a>`).FindStringSubmatch(out)
		if page == 3 {
			assert.Len(t, got, 20)
			assert.Nil(t, m, "no next page after the last")
			assert.Contains(t, out, `<a class="btn" href="/history">First page</a>`)
			break
		}
		assert.Len(t, got, historyPageSize)
		require.NotNil(t, m, "page %d has a next link", page)
		path = m[1]
	}
	assert.Len(t, seen, 120)

	good := encodeCursor(&store.Cursor{CreatedAt: testNow, ID: store.NewID()})
	c, err := decodeCursor(good)
	require.NoError(t, err)
	assert.Equal(t, good, encodeCursor(c))
	b64 := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	for _, bad := range []string{"!!", good + "=", base64.URLEncoding.EncodeToString([]byte("x")), b64("2026-12-05T12:00:00.000000Z"),
		b64("2026-12-05T12:00:00Z|" + store.NewID()), b64("2026-12-05T12:00:00.000000Z|nope"), b64("x|" + store.NewID()),
		b64("2026-12-05T12:00:00.000000Z|" + store.NewID() + "' OR 1=1"), strings.Repeat("A", cursorMax+1)} {
		_, err := decodeCursor(bad)
		assert.Error(t, err, bad)
		assert.Equal(t, http.StatusBadRequest, ts.do(req{path: "/history?cursor=" + url.QueryEscape(bad), headers: bearer(testOpsToken)}).StatusCode, bad)
	}
}

// Exports: CSV with formula-guarded cells and JSON, attachments, at most 10,000 rows (plan §9.1).
func TestHistory_Export(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	ts.putScan(testNow, store.StatusDone, func(s *store.Scan) { s.Kind = "cert"; s.Target = `=HYPERLINK("http://evil.example","x")`; s.Port = 0 })
	ts.putScan(testNow.Add(-time.Minute), store.StatusDone, func(s *store.Scan) { s.Target = "plain.example" })

	resp := ts.do(req{path: "/history?format=csv", headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/csv; charset=utf-8", resp.Header.Get("Content-Type"))
	assert.Equal(t, `attachment; filename="quantumssl_history_20261205-120000.csv"`, resp.Header.Get("Content-Disposition"))
	assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"))
	recs, err := csv.NewReader(strings.NewReader(body(t, resp))).ReadAll()
	require.NoError(t, err)
	require.Len(t, recs, 3)
	assert.Equal(t, "target", recs[0][4])
	assert.Equal(t, `'=HYPERLINK("http://evil.example","x")`, recs[1][4], "formula guard")
	assert.Equal(t, "plain.example", recs[2][4])
	assert.Equal(t, "90", recs[2][10], "score as text")
	for _, rec := range recs[1:] {
		for _, cell := range rec {
			if cell != "" {
				assert.NotContains(t, "=+-@\t\r", cell[:1], "cell %q", cell)
			}
		}
	}

	resp = ts.do(req{path: "/history?format=json&kind=tls", headers: bearer(testOpsToken)})
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, `attachment; filename="quantumssl_history_20261205-120000.json"`, resp.Header.Get("Content-Disposition"))
	var out struct {
		Scans []historyRow `json:"scans"`
	}
	require.NoError(t, json.Unmarshal([]byte(body(t, resp)), &out))
	require.Len(t, out.Scans, 1, "the filters apply")
	assert.Equal(t, "plain.example", out.Scans[0].Target)

	// The cap: 10,005 rows give 10,000.
	var vals []string
	for i := range 10005 {
		vals = append(vals, fmt.Sprintf(`('%s','tls','bulk%d.example',443,'cnsa2','portal','x','d','r','g','%s','done',1)`,
			store.NewID(), i, testNow.Add(-time.Hour-time.Duration(i)*time.Second).UTC().Format(cursorTime)))
	}
	ts.exec(`INSERT INTO scans (id, kind, target, port, profile, source, submitted_by, tool_version, rules_version, rating_version, created_at, status, listed) VALUES ` + strings.Join(vals, ","))
	recs, err = csv.NewReader(strings.NewReader(body(t, ts.do(req{path: "/history?format=csv", headers: bearer(testOpsToken)})))).ReadAll()
	require.NoError(t, err)
	assert.Len(t, recs, exportMax+1, "header and 10,000 rows")
	require.NoError(t, json.Unmarshal([]byte(body(t, ts.do(req{path: "/history?format=json", headers: bearer(testOpsToken)}))), &out))
	assert.Len(t, out.Scans, exportMax)
}

// Public mode: /history is 404 for everyone (G40); /admin/history is behind the admin gate and
// scope; the history API needs admin. Internal mode: read.
func TestHistory_Modes(t *testing.T) {
	t.Parallel()
	pub := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_CIDRS", "10.9.0.0/16")
	pub.putScan(testNow, store.StatusDone, nil)
	assert.Equal(t, http.StatusNotFound, pub.do(req{path: "/history"}).StatusCode)
	assert.Equal(t, http.StatusNotFound, pub.do(req{path: "/history?format=csv", headers: bearer(testOpsToken)}).StatusCode)
	assert.NotContains(t, body(t, pub.do(req{path: "/"})), `href="/history"`, "no history link in public mode")
	assert.Equal(t, http.StatusNotFound, pub.do(req{path: "/admin/history", headers: bearer(testAdminToken)}).StatusCode, "outside ADMIN_CIDRS")
	inside := "10.9.0.5:5000"
	assert.Equal(t, http.StatusSeeOther, pub.do(req{path: "/admin/history", remote: inside}).StatusCode, "anonymous: to the login page")
	resp := pub.do(req{path: "/admin/history", remote: inside, headers: bearer(testAdminToken)})
	page := body(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	checkPage(t, "admin history", page)
	assert.Contains(t, page, "Full history")
	assert.Len(t, historyIDs(t, page), 1)
	assert.Equal(t, http.StatusOK, pub.do(req{path: "/admin/history?format=csv", remote: inside, headers: bearer(testAdminToken)}).StatusCode)

	assert.Equal(t, http.StatusUnauthorized, pub.do(req{path: "/api/v1/history"}).StatusCode)
	readOnly := "qssl_test-read-token-0123456789abcdefghijklmnopqrst" // #nosec G101 -- test value
	require.NoError(t, pub.db.CreateToken(t.Context(), &store.Token{ID: store.NewID(), Name: "reader", Hash: hashOf(readOnly),
		Scopes: []string{scopeRead}, CreatedBy: "test", CreatedAt: testNow}))
	assert.Equal(t, http.StatusForbidden, pub.do(req{path: "/api/v1/history", headers: bearer(readOnly)}).StatusCode, "public mode: admin only")
	resp = pub.do(req{path: "/api/v1/history?limit=10", headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var out struct {
		Scans []historyRow `json:"scans"`
		Next  string       `json:"next"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.Len(t, out.Scans, 1)
	assert.Empty(t, out.Next)

	in := newTestServer(t)
	for range 3 {
		in.putScan(testNow, store.StatusDone, nil)
	}
	resp = in.do(req{path: "/api/v1/history?limit=2", headers: bearer(testOpsToken)})
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.Len(t, out.Scans, 2)
	require.NotEmpty(t, out.Next)
	resp = in.do(req{path: "/api/v1/history?limit=2&cursor=" + out.Next, headers: bearer(testOpsToken)})
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.Len(t, out.Scans, 1)
	for _, q := range []string{"limit=0", "limit=201", "limit=x", "grade=Z"} {
		assert.Equal(t, http.StatusBadRequest, in.do(req{path: "/api/v1/history?" + q, headers: bearer(testOpsToken)}).StatusCode, q)
	}
	assert.Equal(t, http.StatusSeeOther, in.do(req{path: "/history"}).StatusCode, "internal: read needed")
}

// The per-target page (plan §9.2): latest result, trend table and chart scripts, results with the
// compare form; visible results only in public mode; unknown, opted-out and IP targets are 404.
func TestTargetPage(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"internal", "public"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ts := newUploadServer(t, "QUANTUMSSL_MODE", mode, "QUANTUMSSL_PUBLIC_LOOKUP_BURST", "100")
			h := map[string]string{}
			if mode == "internal" {
				h = bearer(testOpsToken)
			}
			older := seedTLSWithChains(t, ts, rules.CNSA2)
			ts.clock.advance(time.Hour)
			newer := seedTLSWithChains(t, ts, rules.NIST)
			hidden := ts.putScan(ts.clock.Now().Add(-30*time.Minute), store.StatusDone, func(s *store.Scan) {
				s.Target, s.Listed, s.ExpiresAt = "www.example.com", false, ts.clock.Now().Add(time.Hour)
			})
			resp := ts.do(req{path: "/history/www.example.com", headers: h})
			page := body(t, resp)
			require.Equal(t, http.StatusOK, resp.StatusCode, page)
			checkPage(t, "target "+mode, page)
			assert.Contains(t, page, `<h1 class="heading-mono"><bdi>www.example.com</bdi>:443</h1>`)
			assert.Contains(t, page, `<script src="/static/chart.umd.min.js" defer></script>`)
			assert.Contains(t, page, `<script src="/static/trend.js" defer></script>`)
			assert.Contains(t, page, `<table id="trend" class="data-table">`)
			trendRows := regexp.MustCompile(`<tr data-time="([^"]+)" data-series="([^"]+)" data-grade="([^"]+)" data-score="([^"]+)">`).FindAllStringSubmatch(page, -1)
			wantPoints := 2 // the two graded visible results
			if mode == "internal" {
				wantPoints = 3 // and the unlisted one: internal mode shows every result
			}
			require.Len(t, trendRows, wantPoints)
			assert.Equal(t, "CNSA 2.0", trendRows[0][2], "oldest first")
			assert.Equal(t, "NIST", trendRows[len(trendRows)-1][2], "newest last")
			assert.Contains(t, page, `name="a" value="`+older+`"`)
			assert.Contains(t, page, `name="b" value="`+newer+`"`)
			assert.Contains(t, page, `action="/scans/`+newer+`/rescan"`, "Scan again on the latest result")
			assert.Contains(t, page, `href="/scans/`+newer+`">Open the result</a>`)
			if mode == "public" {
				assert.NotContains(t, page, hidden.ID, "a \"Do not keep\" result is not listed")
			} else {
				assert.Contains(t, page, hidden.ID, "internal mode lists every result")
			}

			api := ts.do(req{path: "/api/v1/history/www.example.com/trend?port=443", headers: bearer(testOpsToken)})
			require.Equal(t, http.StatusOK, api.StatusCode)
			var tr struct {
				Target string       `json:"target"`
				Port   int          `json:"port"`
				Points []trendPoint `json:"points"`
			}
			require.NoError(t, json.NewDecoder(api.Body).Decode(&tr))
			assert.Equal(t, "www.example.com", tr.Target)
			require.Len(t, tr.Points, wantPoints)
			assert.Equal(t, older, tr.Points[0].ID)
			assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/api/v1/history/www.example.com/trend"}).StatusCode)

			for path, status := range map[string]int{
				"/history/www.example.com?port=0":    http.StatusBadRequest,
				"/history/www.example.com?port=8443": http.StatusNotFound,
				"/history/other.example":             http.StatusNotFound,
				"/history/a..b":                      http.StatusNotFound,
			} {
				assert.Equal(t, status, ts.do(req{path: path, headers: h}).StatusCode, path)
			}
			ip := ts.do(req{path: "/history/8.8.8.8", headers: h}).StatusCode
			if mode == "public" {
				assert.Equal(t, http.StatusNotFound, ip, "public mode: host names only")
			}
			_, err := ts.db.AddOptOut(t.Context(), store.OptOut{Suffix: "example.com", CreatedBy: "test", CreatedAt: testNow})
			require.NoError(t, err)
			resp = ts.do(req{path: "/history/www.example.com", headers: h})
			assert.Equal(t, http.StatusNotFound, resp.StatusCode, "opted out")
			assert.Contains(t, body(t, resp), "No result is stored for www.example.com:443.", "the same answer as an unknown host (review 4, R4-I1)")
		})
	}
}

// Compare (plan §9.4): grade and score change, the profiles notice, the four groups and the
// report links; only two visible, done, graded results of the same kind.
func TestComparePage(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	older := seedTLSWithChains(t, ts, rules.CNSA2)
	ts.clock.advance(time.Hour)
	newer := seedTLSWithChains(t, ts, rules.NIST)
	resp := ts.do(req{path: "/compare?a=" + newer + "&b=" + older})
	page := body(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, page)
	checkPage(t, "compare", page)
	assert.Contains(t, page, "different profiles")
	assert.Regexp(t, `<span>Grade:</span><span class="chip chip-grade grade-[A-Za-z]+">[^<]+</span><span>to</span><span class="chip chip-grade grade-[A-Za-z]+">[^<]+</span><span>Score change: <span class="delta-(up|down|none)">[^<]+</span>\.`, page)
	assert.Contains(t, page, "<td>Key exchange</td>", "category names in words, not codes")
	assert.Regexp(t, `<tr><th scope="row">Profile</th><td>CNSA 2.0</td><td>NIST</td></tr>`, page, "the older one is before")
	for _, g := range []string{"Findings fixed", "Findings new", "Findings changed", "Findings unchanged"} {
		assert.Contains(t, page, g)
	}
	assert.Contains(t, page, `<form class="report-links" method="get" action="/compare/report">`)
	assert.Contains(t, page, `<input type="hidden" name="a" value="`+older+`">`)
	assert.Contains(t, page, `<input type="hidden" name="b" value="`+newer+`">`)

	upload := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")}, mpPart{name: "save", data: []byte("on")})
	cert := strings.TrimPrefix(upload.Header.Get("Location"), "/scans/")
	hidden := ts.putScan(ts.clock.Now(), store.StatusDone, func(s *store.Scan) { s.Target = "www.example.com"; s.Listed = false })
	for q, status := range map[string]int{
		"a=" + older + "&b=" + older:     http.StatusBadRequest,
		"a=" + older + "&b=" + cert:      http.StatusNotFound, // a public upload is permalink-only (G32)
		"a=" + older + "&b=" + hidden.ID: http.StatusNotFound, // "Do not keep"
		"a=" + older + "&b=nope":         http.StatusNotFound,
		"a=" + older:                     http.StatusNotFound,
	} {
		assert.Equal(t, status, ts.do(req{path: "/compare?" + q}).StatusCode, q)
	}

	api := ts.do(req{path: "/api/v1/compare?a=" + older + "&b=" + newer, headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, api.StatusCode)
	assert.Equal(t, "application/json", api.Header.Get("Content-Type"))
	var c map[string]any
	require.NoError(t, json.NewDecoder(api.Body).Decode(&c))
	assert.Equal(t, true, c["ProfilesDiffer"])
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/api/v1/compare?a=" + older + "&b=" + newer}).StatusCode)

	in := newUploadServer(t)
	a := seedTLSWithChains(t, in, rules.CNSA2)
	r := in.apiUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")})
	var out map[string]any
	require.NoError(t, json.NewDecoder(r.Body).Decode(&out))
	resp = in.do(req{path: "/compare?a=" + a + "&b=" + out["id"].(string), headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "different kinds")
	assert.Contains(t, body(t, resp), "same kind")
}
