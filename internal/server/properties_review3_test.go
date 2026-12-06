package server

// Whole-server security review 3 (2026-12-05): properties that hold today.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// Sessions (plan §6, §8): a new ID at every login, the previous session deleted (rotation);
// logout deletes the row, so the old cookie no longer authenticates.
func TestReview3_SessionRotationAndLogout(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	c1 := ts.login(testAdminToken)
	field, _ := ts.formCSRF("/login", req{cookies: []*http.Cookie{c1}}) // the session's synchronizer token
	resp := ts.do(req{method: http.MethodPost, path: "/login", cookies: []*http.Cookie{c1},
		form: url.Values{"csrf": {field}, "token": {testAdminToken}}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	c2 := cookieNamed(resp, "quantumssl_session")
	require.NotNil(t, c2)
	assert.NotEqual(t, c1.Value, c2.Value)
	assert.Equal(t, 1, ts.count("sessions"), "the previous session is deleted at login")
	assert.Equal(t, http.StatusSeeOther, ts.do(req{path: "/admin", cookies: []*http.Cookie{c1}}).StatusCode, "old cookie is dead")
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", cookies: []*http.Cookie{c2}}).StatusCode)

	field, _ = ts.formCSRF("/", req{cookies: []*http.Cookie{c2}})
	resp = ts.do(req{method: http.MethodPost, path: "/logout", cookies: []*http.Cookie{c2}, form: url.Values{"csrf": {field}}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, 0, ts.count("sessions"))
	assert.Equal(t, http.StatusSeeOther, ts.do(req{path: "/admin", cookies: []*http.Cookie{c2}}).StatusCode, "a logged-out cookie is dead")
	cleared := cookieNamed(resp, "quantumssl_session")
	require.NotNil(t, cleared)
	assert.True(t, cleared.MaxAge < 0 && cleared.HttpOnly && cleared.SameSite == http.SameSiteStrictMode)
}

// CSRF (plan §7): cross-site requests are refused even with a valid token; the field must
// match the cookie's nonce, the cookie must carry this process's MAC and be under 2 h old; a
// session user must send the session's token; the API never takes a session cookie and needs
// application/json.
func TestReview3_CSRFRules(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	field, cookies := ts.formCSRF("/", req{})
	post := func(f string, cs []*http.Cookie, hdr map[string]string) int {
		return ts.do(req{method: http.MethodPost, path: "/scans", form: url.Values{"csrf": {f}, "host": {""}}, cookies: cs, headers: hdr}).StatusCode
	}
	assert.Equal(t, http.StatusUnprocessableEntity, post(field, cookies, nil), "valid: past CSRF, refused for the empty host")
	assert.Equal(t, http.StatusForbidden, post(field, cookies, map[string]string{"Sec-Fetch-Site": "cross-site"}))
	assert.Equal(t, http.StatusForbidden, post(field, cookies, map[string]string{"Origin": "https://evil.example"}))
	assert.Equal(t, http.StatusForbidden, post("", cookies, nil))
	assert.Equal(t, http.StatusForbidden, post(field, nil, nil))
	field2, cookies2 := ts.formCSRF("/", req{})
	assert.Equal(t, http.StatusForbidden, post(field, cookies2, nil), "a field from another cookie")
	assert.Equal(t, http.StatusUnprocessableEntity, post(field2, cookies2, nil))

	other := newTestServer(t, "QUANTUMSSL_MODE", "public")
	field3, cookies3 := other.formCSRF("/", req{})
	assert.Equal(t, http.StatusForbidden, post(field3, cookies3, nil), "a pair signed by another process (restart)")

	ts.clock.advance(csrfMaxAge)
	assert.Equal(t, http.StatusForbidden, post(field, cookies, nil), "2 h old")

	tm := newTestServer(t)
	sess := tm.login(testAdminToken)
	anonField, anonCookies := tm.formCSRF("/login", req{})
	resp := tm.do(req{method: http.MethodPost, path: "/logout", cookies: append([]*http.Cookie{sess}, anonCookies...),
		form: url.Values{"csrf": {anonField}}})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode, "a session user needs the session's token")

	api := func(hdr map[string]string, cs []*http.Cookie) int {
		return tm.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: `{"host":"www.example.com"}`, headers: hdr, cookies: cs}).StatusCode
	}
	assert.Equal(t, http.StatusUnauthorized, api(map[string]string{"Content-Type": "application/json"}, []*http.Cookie{sess}), "no session cookie on the API")
	assert.Equal(t, http.StatusUnsupportedMediaType, api(map[string]string{"Content-Type": "text/plain", "Authorization": "Bearer " + testOpsToken}, nil))
	assert.Equal(t, http.StatusUnsupportedMediaType, api(map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Bearer " + testOpsToken}, nil))
}

// G18, D-096: outside QUANTUMSSL_ADMIN_CIDRS every spelling of the gated paths is 404, whatever
// the request carries; inside, /admin reaches the login redirect.
func TestReview3_AdminGatePathSpellings(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_CIDRS", "203.0.113.0/24")
	out := "198.51.100.7:1"
	hostile := map[string]string{"Authorization": "Bearer wrong", "Sec-Fetch-Site": "cross-site"}
	for _, q := range []req{
		{path: "/admin/"}, {path: "//admin"}, {path: "/%61dmin"}, {path: "/admin/../admin"}, {path: "/x/../admin/audit?before=1"},
		{path: "/admin/audit", headers: hostile}, {method: http.MethodPost, path: "/admin/tokens", headers: hostile},
		{method: http.MethodPost, path: "/admin/tokens/aaaaaaaaaaaaaaaaaaaaaaaaaa/revoke"},
		{path: "/login"}, {method: http.MethodPost, path: "/login", headers: hostile}, {method: http.MethodPost, path: "/logout", headers: hostile},
	} {
		q.remote = out
		resp := ts.do(q)
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "%s %s", q.method, q.path)
		assert.Empty(t, resp.Header.Get("WWW-Authenticate"), q.path)
	}
	assert.Equal(t, http.StatusSeeOther, ts.do(req{path: "/admin", remote: "203.0.113.5:1"}).StatusCode)
}

var tokenRE = regexp.MustCompile(`qssl_[A-Za-z0-9_-]{43}`)

// Plan §6, §13: a new token is shown once (no-store), stored only as its SHA-256, never logged
// or audited; revoking it makes it fail at once.
func TestReview3_TokenShownOnceNeverLogged(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	sess := ts.login(testAdminToken)
	cs := []*http.Cookie{sess}
	field, _ := ts.formCSRF("/admin", req{cookies: cs})
	resp := ts.do(req{method: http.MethodPost, path: "/admin/tokens", cookies: cs,
		form: url.Values{"csrf": {field}, "name": {"ci-runner"}, "scope": {"read", "scan"}}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	tok := tokenRE.FindString(body(t, resp))
	require.NotEmpty(t, tok)

	st, err := ts.db.TokenByHash(context.Background(), hashOf(tok))
	require.NoError(t, err)
	assert.Equal(t, "ci-runner", st.Name)
	assert.NotContains(t, body(t, ts.do(req{path: "/admin", cookies: cs})), tok, "shown once")
	assert.NotContains(t, ts.logs.String(), tok)
	es, err := ts.db.AuditPage(context.Background(), 0, 100)
	require.NoError(t, err)
	for _, e := range es {
		assert.NotContains(t, e.Detail, tok)
		assert.NotContains(t, e.Detail, base64.RawURLEncoding.EncodeToString(st.Hash))
	}
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", headers: bearer(tok)}).StatusCode)

	resp = ts.do(req{method: http.MethodPost, path: "/admin/tokens/" + st.ID + "/revoke", cookies: cs, form: url.Values{"csrf": {field}}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/", headers: bearer(tok)}).StatusCode, "revoked at once")
}

// Plan §9: the security headers are on every kind of response, including refusals that come
// from the middleware (401, 403, 404, 429) and static files; no-store everywhere but static;
// HSTS only over HTTPS.
func TestReview3_HeadersOnEveryResponse(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	for range 10 { // use up the login bucket of 10.0.0.9
		ts.do(req{method: http.MethodPost, path: "/login", remote: "10.0.0.9:1", form: url.Values{}})
	}
	cases := []struct {
		name   string
		q      req
		status int
	}{
		{"page", req{path: "/"}, http.StatusOK},
		{"not found", req{path: "/nope"}, http.StatusNotFound},
		{"bad bearer", req{path: "/", headers: bearer("wrong")}, http.StatusUnauthorized},
		{"cross-site", req{method: http.MethodPost, path: "/scans", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}}, http.StatusForbidden},
		{"rate limited", req{method: http.MethodPost, path: "/login", remote: "10.0.0.9:1", form: url.Values{}}, http.StatusTooManyRequests},
		{"api", req{path: "/api/v1/scans/aaaaaaaaaaaaaaaaaaaaaaaaaa"}, http.StatusUnauthorized},
		{"health", req{path: "/healthz"}, http.StatusOK},
		{"static", req{path: "/static/app.css"}, http.StatusOK},
		{"https page", req{path: "/", https: true}, http.StatusOK},
	}
	for _, c := range cases {
		resp := ts.do(c.q)
		h := resp.Header
		require.Equal(t, c.status, resp.StatusCode, c.name)
		assert.Equal(t, csp, h.Get("Content-Security-Policy"), c.name)
		assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"), c.name)
		assert.Equal(t, "DENY", h.Get("X-Frame-Options"), c.name)
		assert.Equal(t, "no-referrer", h.Get("Referrer-Policy"), c.name)
		assert.Equal(t, "same-origin", h.Get("Cross-Origin-Opener-Policy"), c.name)
		assert.Equal(t, "same-origin", h.Get("Cross-Origin-Resource-Policy"), c.name)
		assert.NotEmpty(t, h.Get("Permissions-Policy"), c.name)
		if c.name == "static" {
			assert.Equal(t, "public, max-age=3600", h.Get("Cache-Control"))
		} else {
			assert.Equal(t, "no-store", h.Get("Cache-Control"), c.name)
		}
		assert.Equal(t, c.q.https, h.Get("Strict-Transport-Security") != "", c.name)
	}
}

// html/template escapes certificate data on a public permalink: an uploaded certificate whose
// subject is markup shows as text in the page, the data-* record and the download name.
func TestReview3_UploadedSubjectIsEscaped(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	evil := `<script>alert(1)</script>" hx-get="/x" onmouseover="alert(2)`
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: evil, Organization: []string{"<img src=x onerror=alert(3)>"}},
		NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	resp := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})},
		mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, body(t, resp))
	loc := resp.Header.Get("Location")
	page := body(t, ts.do(req{path: loc}))
	for _, raw := range []string{"<script>alert", "<img src=x", `" hx-get="/x"`, `" onmouseover=`} {
		assert.NotContains(t, page, raw)
	}
	assert.Contains(t, page, `CN=\&lt;script\&gt;alert(1)\&lt;/script\&gt;`, "shown as text (RFC 4514 escaped, cut at 64 characters)")
	j := ts.do(req{path: loc + "/result.json"})
	assert.Regexp(t, `^attachment; filename="[A-Za-z0-9._-]+"$`, j.Header.Get("Content-Disposition"))
}

// SSRF wiring: a rescan is vetted again (DNS may have changed since the first scan), and the
// refused address is never dialed.
func TestReview3_RescanIsVettedAgain(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	resp, id := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	e.net.mu.Lock()
	e.net.answers["www.example.com."] = []string{"127.0.0.1"}
	e.net.mu.Unlock()
	resp = e.do(req{method: http.MethodPost, path: "/scans/" + id + "/rescan", headers: bearer(testOpsToken), form: url.Values{}})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.NotContains(t, body(t, resp), "127.0.0.1")
	for _, d := range e.net.dialed() {
		assert.NotContains(t, d, "127.0.0.1")
	}
	assert.Contains(t, e.auditActions(), "scan.refused_ssrf")
}

// SPEC §9.3, plan §10: neither an upload's file name nor a refused key's bytes reach the log,
// the audit table or any file in the data directory.
func TestReview3_UploadLeavesNoNameOrKeyAnywhere(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	set := testkeys.New(t)
	okName, keyName := "do-not-log-FN7731.pem", "secret-key-FN7732.pem"
	resp := ts.formUpload(mpPart{name: "file", filename: okName, data: set.CertPEM}, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, body(t, resp))
	keys := set.Keys(t)
	keyPEM := keys[2].Data // PEM PKCS#8
	resp = ts.formUpload(mpPart{name: "file", filename: keyName, data: keyPEM})
	require.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	blk, _ := pem.Decode(keyPEM)
	require.NotNil(t, blk)
	keyB64 := base64.StdEncoding.EncodeToString(blk.Bytes)[20:60]

	es, err := ts.db.AuditPage(context.Background(), 0, 100)
	require.NoError(t, err)
	var audit strings.Builder
	for _, e := range es {
		audit.WriteString(e.Action + " " + e.Detail + "\n")
	}
	files, err := os.ReadDir(ts.dir)
	require.NoError(t, err)
	var data []byte
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(ts.dir, f.Name()))
		require.NoError(t, err)
		data = append(data, b...)
	}
	for _, s := range []string{okName, keyName, keyB64} {
		assert.NotContains(t, ts.logs.String(), s)
		assert.NotContains(t, audit.String(), s)
		assert.NotContains(t, string(data), s)
	}
	assert.NotContains(t, string(data), string(blk.Bytes[10:40]), "no raw key bytes in the database files")
}

// Plan §4, §6: bodies are bounded before parsing (form 4 KiB, scan JSON 4 KiB, login 4 KiB).
func TestReview3_BodyLimits(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	field, cookies := ts.formCSRF("/", req{})
	big := strings.Repeat("a", 5<<10)
	resp := ts.do(req{method: http.MethodPost, path: "/scans", cookies: cookies, form: url.Values{"csrf": {field}, "host": {big}}})
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	resp = ts.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: `{"host":"` + big + `"}`,
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + testOpsToken}})
	assert.Equal(t, http.StatusRequestEntityTooLarge, resp.StatusCode)
	field, cookies = ts.formCSRF("/login", req{})
	resp = ts.do(req{method: http.MethodPost, path: "/login", cookies: cookies, form: url.Values{"csrf": {field}, "token": {big}}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
}

// §9.7, G24: an anonymous IPv6 visitor is logged and audited as its /48, never the address.
func TestReview3_AnonymousIPv6Truncated(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	remote := "[2001:db8:1:2:3::4]:1"
	field, cookies := ts.formCSRF("/login", req{remote: remote})
	ts.do(req{method: http.MethodPost, path: "/login", remote: remote, cookies: cookies, form: url.Values{"csrf": {field}, "token": {"qssl_wrong"}}})
	logs := ts.logs.String()
	assert.Contains(t, logs, `"client_ip":"2001:db8:1::/48"`)
	assert.NotContains(t, logs, "2001:db8:1:2:3::4")
	es, err := ts.db.AuditPage(context.Background(), 0, 10)
	require.NoError(t, err)
	require.NotEmpty(t, es)
	for _, e := range es {
		assert.Equal(t, "2001:db8:1::/48", e.ClientIP, e.Action)
	}
}
