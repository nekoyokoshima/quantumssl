//go:build e2e

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Phase 3b e2e (plan §17), against testenv S1 and S3 (testenv/README.md). The clock is injected,
// so the per-target window and the cache TTL pass without waiting.

const s3 = "127.0.0.1:44303"

func (e *e2eServer) bytes(method, path string, hdr map[string]string) (*http.Response, []byte) {
	e.t.Helper()
	resp := e.req(method, path, "", "", hdr)
	b, err := io.ReadAll(resp.Body)
	require.NoError(e.t, err)
	return resp, b
}

// Internal leg: two results of one target with different grades (S1, then S3 under the same
// name), the history, the per-target trend, compare, every report format, the APIs, downloads and
// the API docs.
func TestE2E_HistoryInternal(t *testing.T) {
	clock := &fakeClock{now: time.Now().UTC()}
	n := e2eNet{names: map[string]string{"e2e.example.com.": "8.8.8.8"}, routes: map[string]string{"8.8.8.8:44301": s1}, mu: &sync.Mutex{}}
	e := startE2E(t, []string{"QUANTUMSSL_ADMIN_TOKEN=" + testAdminToken, "QUANTUMSSL_ALLOWED_TARGETS=e2e.example.com",
		"QUANTUMSSL_ALLOWED_PORTS=44301", "QUANTUMSSL_DOWNLOADS_DIR=" + downloadsFixture(t)}, n, func(o *Options) { o.Now = clock.Now })
	admin := map[string]string{"Authorization": "Bearer " + testAdminToken}
	resp := e.req(http.MethodPost, "/admin/tokens", "application/x-www-form-urlencoded", url.Values{"name": {"e2e"}, "scope": {"read", "scan"}}.Encode(), admin)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	tok := regexp.MustCompile(`<code class="token token-box">(qssl_[A-Za-z0-9_-]{43})</code>`).FindStringSubmatch(readAll(t, resp))
	require.NotNil(t, tok)
	user := map[string]string{"Authorization": "Bearer " + tok[1]}

	scan := func() (string, string) {
		resp := e.req(http.MethodPost, "/api/v1/scans/tls", "application/json", `{"host":"e2e.example.com","port":44301,"sni":"localhost","profile":"cnsa2"}`, user)
		raw := readAll(t, resp)
		require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
		var c map[string]string
		require.NoError(t, json.Unmarshal([]byte(raw), &c))
		e.wait(c["id"])
		sc, err := e.db.GetScan(t.Context(), c["id"])
		require.NoError(t, err)
		require.Equal(t, store.StatusDone, sc.Status, sc.Error)
		return sc.ID, sc.Grade
	}
	first, g1 := scan()
	assert.Equal(t, "A", g1, "S1")
	clock.advance(11 * time.Minute) // past the per-target window
	n.route("8.8.8.8:44301", s3)
	second, g2 := scan()
	require.NotEqual(t, g1, g2, "S3 grades lower")

	hist := readAll(t, e.req(http.MethodGet, "/history", "", "", user))
	assert.Contains(t, hist, `href="/scans/`+first+`"`)
	assert.Contains(t, hist, `href="/scans/`+second+`"`)
	target := readAll(t, e.req(http.MethodGet, "/history/e2e.example.com?port=44301", "", "", user))
	assert.Len(t, regexp.MustCompile(`<tr data-time=`).FindAllString(target, -1), 2, "two trend rows")
	assert.Contains(t, target, `<script src="/static/trend.js" defer></script>`)
	cmp := readAll(t, e.req(http.MethodGet, "/compare?a="+second+"&b="+first, "", "", user))
	chip := `<span class="chip chip-grade grade-[A-Za-z]+">`
	assert.Regexp(t, `<span>Grade:</span>`+chip+regexp.QuoteMeta(g1)+`</span><span>to</span>`+chip+regexp.QuoteMeta(g2)+`</span>`, cmp, "older first")

	types := map[string]string{"pdf": "application/pdf", "html": "text/html; charset=utf-8", "md": "text/markdown; charset=utf-8", "json": "application/json"}
	for f, ct := range types {
		resp, b := e.bytes(http.MethodGet, "/api/v1/scans/"+first+"/report?format="+f, user)
		require.Equal(t, http.StatusOK, resp.StatusCode, f)
		assert.Equal(t, ct, resp.Header.Get("Content-Type"), f)
		assert.Regexp(t, `^attachment; filename="quantumssl_e2e\.example\.com_\d{8}-\d{6}_A\.`+f+`"$`, resp.Header.Get("Content-Disposition"))
		if f == "pdf" {
			text := pdfPlain(t, b)
			assert.Contains(t, text, report.Footer)
			assert.Contains(t, text, "Page 1 of")
			assert.Contains(t, text, "Grade")
		}
		resp, b = e.bytes(http.MethodGet, "/api/v1/compare/report?a="+first+"&b="+second+"&format="+f, user)
		require.Equal(t, http.StatusOK, resp.StatusCode, f)
		assert.Equal(t, ct, resp.Header.Get("Content-Type"), f)
		if f == "pdf" {
			assert.Contains(t, pdfPlain(t, b), "Page 1 of")
		}
	}

	var page struct {
		Scans []historyRow `json:"scans"`
	}
	require.NoError(t, json.NewDecoder(e.req(http.MethodGet, "/api/v1/history?target=e2e", "", "", user).Body).Decode(&page))
	assert.Len(t, page.Scans, 2)
	var tr struct {
		Points []trendPoint `json:"points"`
	}
	require.NoError(t, json.NewDecoder(e.req(http.MethodGet, "/api/v1/history/e2e.example.com/trend?port=44301", "", "", user).Body).Decode(&tr))
	assert.Len(t, tr.Points, 2)
	var c map[string]any
	require.NoError(t, json.NewDecoder(e.req(http.MethodGet, "/api/v1/compare?a="+first+"&b="+second, "", "", user).Body).Decode(&c))
	assert.Equal(t, g1+" → "+g2, c["GradeChange"])

	dl := readAll(t, e.req(http.MethodGet, "/downloads", "", "", user))
	assert.Contains(t, dl, "quantumssl_1.2.3_linux_amd64.tar.gz")
	resp, b := e.bytes(http.MethodGet, "/downloads/quantumssl_1.2.3_linux_amd64.tar.gz", user)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "0123456789 archive linux_amd64", string(b))
	assert.Equal(t, http.StatusNotFound, e.req(http.MethodGet, "/api/docs", "", "", user).StatusCode, "for the admin only, at /admin/api (F-005)")
}

// Public leg: the cache, "Do not keep" with a second visitor's derived scan (no connection),
// an admin opt-out, /history closed to visitors, and the report download headers.
func TestE2E_HistoryPublic(t *testing.T) {
	clock := &fakeClock{now: time.Now().UTC()}
	dials := &atomic.Int64{}
	n := e2eNet{names: map[string]string{"e2e.example.com.": "8.8.8.8", "dnk.example.com.": "8.8.4.4"},
		routes: map[string]string{"8.8.8.8:443": s1, "8.8.4.4:443": s1}, dials: dials}
	e := startE2E(t, []string{"QUANTUMSSL_MODE=public", "QUANTUMSSL_PAGES_DIR=" + testPages, "QUANTUMSSL_ADMIN_TOKEN=" + testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME=127.0.0.1",
		"QUANTUMSSL_ADMIN_CIDRS=127.0.0.0/8", "QUANTUMSSL_PUBLIC_SCAN_BURST=10"}, n, func(o *Options) { o.Now = clock.Now })
	field := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(readAll(t, e.req(http.MethodGet, "/", "", "", nil)))
	require.NotNil(t, field)
	submit := func(host string, keep bool) (int, string) {
		form := url.Values{"csrf": {field[1]}, "host": {host}, "sni": {"localhost"}, "profile": {"cnsa2"}}
		if !keep {
			form.Set("donotkeep", "on")
		}
		resp := e.req(http.MethodPost, "/scans", "application/x-www-form-urlencoded", form.Encode(), nil)
		return resp.StatusCode, strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
	}

	status, id := submit("e2e.example.com", true)
	require.Equal(t, http.StatusSeeOther, status)
	e.wait(id)
	clock.advance(11 * time.Minute) // past the window, inside the one-hour cache
	before := dials.Load()
	status, again := submit("e2e.example.com", true)
	require.Equal(t, http.StatusSeeOther, status)
	assert.Equal(t, id, again, "a cache hit returns the same scan")
	assert.Equal(t, before, dials.Load(), "and connects to nothing")

	status, dnk := submit("dnk.example.com", false)
	require.Equal(t, http.StatusSeeOther, status)
	e.wait(dnk)
	resp := e.req(http.MethodGet, "/lookup?host=dnk.example.com", "", "", nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, http.StatusNotFound, e.req(http.MethodGet, resp.Header.Get("Location"), "", "", nil).StatusCode, "\"Do not keep\" is not listed")
	before = dials.Load()
	status, other := submit("dnk.example.com", true) // a second visitor, inside the window
	require.Equal(t, http.StatusSeeOther, status)
	require.NotEqual(t, dnk, other, "never the unlisted result")
	e.wait(other)
	assert.Equal(t, before, dials.Load(), "a derived scan: no connection")
	sc, err := e.db.GetScan(t.Context(), other)
	require.NoError(t, err)
	assert.Equal(t, dnk, sc.ReuseOf)

	assert.Equal(t, http.StatusNotFound, e.req(http.MethodGet, "/history", "", "", nil).StatusCode)
	rep := e.req(http.MethodGet, "/scans/"+id+"/report?format=html", "", "", nil)
	require.Equal(t, http.StatusOK, rep.StatusCode)
	assert.Equal(t, "text/html; charset=utf-8", rep.Header.Get("Content-Type"))
	assert.Contains(t, rep.Header.Get("Content-Security-Policy"), "sandbox")
	assert.Equal(t, "nosniff", rep.Header.Get("X-Content-Type-Options"))
	assert.Regexp(t, `^attachment; filename="quantumssl_e2e\.example\.com_\d{8}-\d{6}_A\.html"$`, rep.Header.Get("Content-Disposition"))

	admin := map[string]string{"Authorization": "Bearer " + testAdminToken}
	resp = e.req(http.MethodPost, "/admin/optout", "application/x-www-form-urlencoded", url.Values{"suffix": {"example.com"}}.Encode(), admin)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	status, _ = submit("e2e.example.com", true)
	assert.Equal(t, http.StatusUnprocessableEntity, status, "the opted-out host is refused")
	assert.Equal(t, http.StatusNotFound, e.req(http.MethodGet, "/history/e2e.example.com", "", "", nil).StatusCode)
	assert.Equal(t, http.StatusNotFound, e.req(http.MethodGet, "/scans/"+id, "", "", nil).StatusCode, "and its results are gone")
}
