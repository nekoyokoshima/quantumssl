package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// roomy lifts the anonymous scan limits so that a test can submit many times.
func (e *scanEnv) roomy() {
	big := Rate{Per: 10000, Period: time.Hour, Burst: 10000}
	e.s.pubScan, e.s.pubScan48 = newLimiter(big, e.clock.Now), newLimiter(big, e.clock.Now)
	e.s.user, e.s.ip = newLimiter(big, e.clock.Now), newLimiter(big, e.clock.Now)
}

// formScan submits the scan form as an anonymous visitor; it returns the response and the scan
// ID from the redirect (empty if there is none).
func (e *scanEnv) formScan(form url.Values) (*http.Response, string) {
	e.t.Helper()
	field, cookies := e.formCSRF("/", req{})
	form.Set("csrf", field)
	resp := e.do(req{method: http.MethodPost, path: "/scans", form: form, cookies: cookies})
	return resp, strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
}

func (e *scanEnv) apiScanJSON(body string) (*http.Response, map[string]any) {
	e.t.Helper()
	resp := e.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: body,
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + testOpsToken}})
	out := map[string]any{}
	if resp.StatusCode < 300 {
		require.NoError(e.t, json.NewDecoder(resp.Body).Decode(&out))
	}
	return resp, out
}

// The public result cache (plan 3b §6.2, G31): a hit inside the TTL after the window, a miss
// just after it, another profile derived with no dial, failed scans never cached, and "Scan
// again" skipping the cache but not the window.
func TestCache_Public(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.roomy()
	_, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	first := out["id"].(string)
	require.Equal(t, store.StatusDone, e.wait(first).Status)
	dials := len(e.net.dialed())

	e.clock.advance(time.Hour - time.Second) // past the 10-minute window, inside the 1 h TTL
	resp, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, first, out["id"])
	assert.Equal(t, true, out["cached"])
	resp, id := e.formScan(url.Values{"host": {"WWW.EXAMPLE.COM."}, "profile": {"nist"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, first, id, "the form gets the cached result too")

	// Another profile inside the TTL: a derived scan, graded from the stored probe.
	resp, out = e.apiScanJSON(`{"host":"www.example.com","profile":"cnsa2"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	d := e.wait(out["id"].(string))
	require.Equal(t, store.StatusDone, d.Status, d.Error)
	assert.Equal(t, first, d.ReuseOf)
	assert.Len(t, e.net.dialed(), dials, "a derived scan never connects")

	// Other SNI: not the same cache key, and the derived scan just opened a window: 429.
	resp, _ = e.apiScanJSON(`{"host":"www.example.com","sni":"www.example.com","profile":"nist"}`)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)

	// One second past the TTL (the first scan finished at its creation time): a fresh scan.
	e.clock.advance(11 * time.Minute)
	dials = len(e.net.dialed())
	resp, out = e.apiScanJSON(`{"host":"alt.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	altFirst := out["id"].(string)
	require.Equal(t, store.StatusDone, e.wait(altFirst).Status)
	e.clock.advance(time.Hour + time.Second)
	resp, out = e.apiScanJSON(`{"host":"alt.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	assert.NotEqual(t, altFirst, out["id"])
	require.Equal(t, store.StatusDone, e.wait(out["id"].(string)).Status)
	assert.Greater(t, len(e.net.dialed()), dials+1)
}

func TestCache_FailedScansAndScanAgain(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.roomy()
	e.net.mu.Lock()
	e.net.fail = assert.AnError
	e.net.mu.Unlock()
	_, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	failed := out["id"].(string)
	require.Equal(t, store.StatusError, e.wait(failed).Status)
	e.net.mu.Lock()
	e.net.fail = nil
	e.net.mu.Unlock()
	e.clock.advance(11 * time.Minute)
	resp, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, "a failed scan is never a cache hit")
	good := out["id"].(string)
	require.Equal(t, store.StatusDone, e.wait(good).Status)

	// "Scan again" inside the window returns the same scan (no token, no dial).
	dials := len(e.net.dialed())
	field, cookies := e.formCSRF("/scans/"+good, req{})
	resp = e.do(req{method: http.MethodPost, path: "/scans/" + good + "/rescan", form: url.Values{"csrf": {field}}, cookies: cookies})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/scans/"+good, resp.Header.Get("Location"))
	assert.Len(t, e.net.dialed(), dials)

	// Outside the window but inside the TTL, "Scan again" skips the cache: a fresh scan.
	e.clock.advance(11 * time.Minute)
	field, cookies = e.formCSRF("/scans/"+good, req{})
	resp = e.do(req{method: http.MethodPost, path: "/scans/" + good + "/rescan", form: url.Values{"csrf": {field}}, cookies: cookies})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	again := strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
	assert.NotEqual(t, good, again)
	require.Equal(t, store.StatusDone, e.wait(again).Status)
	assert.Greater(t, len(e.net.dialed()), dials)

	// The result page shows its age and the button.
	page := body(t, e.do(req{path: "/scans/" + again}))
	assert.Contains(t, page, ", less than a minute ago.</p>")
	assert.Contains(t, page, "Scan again")
}

// Internal mode has no cache: every submission is a new scan.
func TestCache_InternalModeUnchanged(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	e.roomy()
	resp, a := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	require.Equal(t, store.StatusDone, e.wait(a).Status)
	resp, b := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	assert.NotEqual(t, a, b)
	e.wait(b)
	resp, _ = e.apiScan(testOpsToken, `{"host":"www.example.com","keep":false}`)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "Do not keep is public mode only")
}

// "Do not keep" (G30): stored unlisted with a one-hour expiry; never handed to another request
// (a derived scan of its own instead, with no dial); not recorded by recent.js; gone after the
// hour at every permalink route.
func TestDoNotKeep(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_API", "true")
	e.roomy()
	resp, id := e.formScan(url.Values{"host": {"www.example.com"}, "profile": {"nist"}, "donotkeep": {"on"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	sc := e.wait(id)
	require.Equal(t, store.StatusDone, sc.Status)
	assert.False(t, sc.Listed)
	assert.Equal(t, sc.CreatedAt.Add(time.Hour), sc.ExpiresAt)
	assert.Contains(t, e.auditActions(), "scan.create")
	page := body(t, e.do(req{path: "/scans/" + id}))
	assert.Contains(t, page, "This result is not kept")
	assert.NotContains(t, page, "scan-record", "recent.js never records it")
	checkPage(t, "do-not-keep result", page)
	dials := len(e.net.dialed())

	// A second visitor inside the window: its own derived scan, not the unlisted one.
	resp, other := e.formScan(url.Values{"host": {"www.example.com"}, "profile": {"nist"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.NotEqual(t, id, other)
	o := e.wait(other)
	require.Equal(t, store.StatusDone, o.Status, o.Error)
	assert.Equal(t, id, o.ReuseOf)
	assert.True(t, o.Listed)
	assert.Equal(t, sc.Grade, o.Grade)
	assert.Len(t, e.net.dialed(), dials, "no connection to the target")

	// Lookup never shows the unlisted one.
	loc := e.do(req{path: "/lookup?host=www.example.com"}).Header.Get("Location")
	require.Equal(t, "/history/www.example.com?port=443", loc)
	tp := body(t, e.do(req{path: loc}))
	assert.Contains(t, tp, `href="/scans/`+other+`"`)
	assert.NotContains(t, tp, id, "the per-target page never shows the unlisted result")

	// After the hour every permalink route answers 404.
	e.clock.advance(time.Hour)
	for _, p := range []string{"/scans/" + id, "/scans/" + id + "/status", "/scans/" + id + "/result.json", "/api/v1/scans/" + id} {
		assert.Equal(t, http.StatusNotFound, e.do(req{path: p}).StatusCode, p)
	}
	assert.Equal(t, http.StatusOK, e.do(req{path: "/scans/" + other}).StatusCode)
}

// Lookup reads the database only, follows visibility, refuses bad input and is rate-limited.
func TestLookup(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_LOOKUP_BURST", "11", "QUANTUMSSL_PUBLIC_LOOKUP_RATE", "1")
	e.roomy()
	_, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	id := out["id"].(string)
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	looked := len(e.net.looked())

	cases := []struct {
		q      string
		status int
		want   string
	}{
		{"host=www.example.com", http.StatusSeeOther, ""},
		{"host=WWW.Example.COM.&port=443", http.StatusSeeOther, ""},
		{"host=www.example.com&port=8443", http.StatusSeeOther, ""},
		{"host=8.8.8.8", http.StatusBadRequest, "Enter a host name."},
		{"host=www.example.com&port=0", http.StatusBadRequest, "The port must be"},
		{"host=www.example.com&port=x", http.StatusBadRequest, "The port must be"},
		{"host=a%20b", http.StatusBadRequest, ""},
		{"host=", http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		resp := e.do(req{path: "/lookup?" + tc.q})
		assert.Equal(t, tc.status, resp.StatusCode, tc.q)
		assert.Contains(t, body(t, resp), tc.want, tc.q)
	}
	// The per-target page the lookup sends to: lowercased, trailing dot removed, port kept.
	loc := e.do(req{path: "/lookup?host=WWW.Example.COM.&port=443"}).Header.Get("Location")
	require.Equal(t, "/history/www.example.com?port=443", loc)
	assert.Contains(t, body(t, e.do(req{path: loc})), `href="/scans/`+id+`"`)
	resp := e.do(req{path: "/history/www.example.com?port=8443"})
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Contains(t, body(t, resp), "No result is stored for www.example.com:8443")
	assert.Len(t, e.net.looked(), looked, "lookup and the per-target page never resolve")
	resp = e.do(req{path: "/lookup?host=www.example.com"})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "the lookup bucket (burst 11), shared with the per-target page")
	assert.NotEmpty(t, resp.Header.Get("Retry-After"))
}

// The opt-out list (G33): added by an admin, it deletes existing results with an audited count,
// refuses scans before anything is spent, hides results at every route, and can be removed.
func TestOptOut(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_SCAN_BURST", "1")
	_, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	id := out["id"].(string)
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	running := e.putScan(testNow, store.StatusRunning, func(s *store.Scan) { s.Target = "alt.example.com" })

	sess := e.login(testAdminToken)
	post := func(path string, form url.Values) *http.Response {
		field, cookies := e.formCSRF("/admin", req{cookies: []*http.Cookie{sess}})
		form.Set("csrf", field)
		return e.do(req{method: http.MethodPost, path: path, form: form, cookies: append(cookies, sess)})
	}
	for _, bad := range []string{"com", "*.example.com", ".example.com", "8.8.8.8", "a.com,b.com", "10.0.0.0/8", "", "exa mple.com"} {
		assert.Equal(t, http.StatusBadRequest, post("/admin/optout", url.Values{"suffix": {bad}}).StatusCode, bad)
	}
	resp := post("/admin/optout", url.Values{"suffix": {"Example.COM."}, "note": {"asked by mail"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, http.StatusConflict, post("/admin/optout", url.Values{"suffix": {"example.com"}}).StatusCode)
	es, err := e.db.AuditPage(context.Background(), 0, 50)
	require.NoError(t, err)
	var detail string
	for _, a := range es {
		if a.Action == "optout.add" {
			detail = a.Detail
		}
	}
	assert.Equal(t, "suffix example.com deleted 1 results", detail)
	assert.False(t, e.scanExists(id), "the finished result is deleted")
	assert.Equal(t, http.StatusNotFound, e.do(req{path: "/scans/" + running.ID}).StatusCode, "a running scan is hidden")
	admin := body(t, e.do(req{path: "/admin", cookies: []*http.Cookie{sess}}))
	assert.Contains(t, admin, "example.com")
	assert.Contains(t, admin, "asked by mail")
	checkPage(t, "admin with opt-out", admin)

	// Scans are refused before anything is spent: the burst of 1 is still there afterwards.
	before := e.count("scans")
	for _, h := range []string{"www.example.com", "WWW.EXAMPLE.COM.", "example.com"} {
		resp, out := e.apiScanJSON(`{"host":"` + h + `"}`)
		_ = out
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, h)
		assert.Contains(t, body(t, resp), optOutMessage)
	}
	resp, _ = e.formScan(url.Values{"host": {"www.example.com"}})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Equal(t, before, e.count("scans"))
	resp = e.do(req{path: "/lookup?host=www.example.com"})
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Contains(t, body(t, resp), optOutMessage)

	assert.Equal(t, http.StatusNotFound, post("/admin/optout/other.example/remove", url.Values{}).StatusCode)
	assert.Equal(t, http.StatusNotFound, post("/admin/optout/com/remove", url.Values{}).StatusCode)
	require.Equal(t, http.StatusSeeOther, post("/admin/optout/example.com/remove", url.Values{}).StatusCode)
	assert.Contains(t, e.auditActions(), "optout.remove")
	resp, _ = e.apiScanJSON(`{"host":"www.example.com"}`)
	assert.Equal(t, http.StatusAccepted, resp.StatusCode, "scannable again, and the burst was never spent")
}

// fakeChallenge records calls and refuses unless allow is set.
type fakeChallenge struct {
	allow bool
	calls atomic.Int32
}

func (f *fakeChallenge) Verify(w http.ResponseWriter, _ *http.Request) bool {
	f.calls.Add(1)
	if f.allow {
		return true
	}
	http.Error(w, "challenge required", http.StatusForbidden)
	return false
}

// The challenge hook (plan 3b §14) runs on the scan, rescan and upload forms, after CSRF; a
// refusal leaves no row, no queue entry and no audit entry, and no scan token is spent. The API
// is never challenged.
func TestChallengeHook(t *testing.T) {
	t.Parallel()
	ch := &fakeChallenge{}
	e := newScanEnvOpts(t, func(o *Options) { o.Challenge = ch }, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_SCAN_BURST", "1")
	_, out := e.apiScanJSON(`{"host":"alt.example.com","profile":"nist"}`)
	require.Equal(t, int32(0), ch.calls.Load(), "the API is not challenged")
	existing := out["id"].(string)
	e.wait(existing)
	rows := e.count("scans")
	audits := len(e.auditActions())

	resp, _ := e.formScan(url.Values{"host": {"www.example.com"}})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, body(t, resp), "challenge required")
	field, cookies := e.formCSRF("/scans/"+existing, req{})
	resp = e.do(req{method: http.MethodPost, path: "/scans/" + existing + "/rescan", form: url.Values{"csrf": {field}}, cookies: cookies})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int32(2), ch.calls.Load())
	// Not called before CSRF: a bad CSRF field gets the form-expired page.
	resp = e.do(req{method: http.MethodPost, path: "/scans", form: url.Values{"csrf": {"x"}, "host": {"www.example.com"}}, cookies: cookies})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int32(2), ch.calls.Load())
	assert.Equal(t, rows, e.count("scans"))
	assert.Equal(t, 0, e.s.q.size())
	assert.Len(t, e.auditActions(), audits)

	ch.allow = true
	resp, id := e.formScan(url.Values{"host": {"www.example.com"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "the burst of 1 was not spent by the refusals")
	e.wait(id)

	up := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	uch := &fakeChallenge{}
	up.s.challenge = uch
	resp = up.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Equal(t, int32(1), uch.calls.Load())
	assert.NotContains(t, up.auditActions(), "upload.unsaved")
	resp = up.apiUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the upload API is not challenged")
	assert.Equal(t, int32(1), uch.calls.Load())

	// The forms carry the placeholder for a later challenge field.
	home := body(t, e.do(req{path: "/"}))
	assert.Equal(t, 2, strings.Count(home, `method="post"`), "the scan and upload forms")
}

// Public uploads saved with "Create a shareable link" are permalink-only (G32) and still recorded
// by recent.js (they do not expire).
func TestUpload_PublicSavedIsUnlisted(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	resp := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	id := strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
	sc, err := ts.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	assert.False(t, sc.Listed)
	assert.True(t, sc.ExpiresAt.IsZero())
	assert.Contains(t, body(t, ts.do(req{path: "/scans/" + id})), "scan-record")

	internal := newUploadServer(t)
	resp = internal.apiUpload(mpPart{name: "file", filename: "c.pem", data: fixtureBytes(t, "mldsa87.pem")})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var out map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	sc, err = internal.db.GetScan(context.Background(), out["id"].(string))
	require.NoError(t, err)
	assert.True(t, sc.Listed, "internal uploads stay in the team history")
}

func TestAge(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{
		0: "less than a minute", 59 * time.Second: "less than a minute", time.Minute: "1 minute",
		23 * time.Minute: "23 minutes", time.Hour: "1 hour", 47 * time.Hour: "47 hours", 48 * time.Hour: "2 days",
	} {
		assert.Equal(t, want, age(d), d.String())
	}
}
