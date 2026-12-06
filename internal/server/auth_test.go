package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

func bearer(tok string) map[string]string { return map[string]string{"Authorization": "Bearer " + tok} }

func TestHealth(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/healthz"}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/readyz"}).StatusCode)
	ts.s.SetDraining()
	assert.Equal(t, http.StatusServiceUnavailable, ts.do(req{path: "/readyz"}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/healthz"}).StatusCode)

	ts = newTestServer(t)
	require.NoError(t, ts.db.Close())
	assert.Equal(t, http.StatusServiceUnavailable, ts.do(req{path: "/readyz"}).StatusCode, "DB closed")
}

func TestNewToken(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	tok, h := ts.s.NewToken()
	assert.True(t, strings.HasPrefix(tok, TokenPrefix))
	assert.Len(t, tok, len(TokenPrefix)+43, "32 bytes, base64url without padding")
	assert.Equal(t, hashOf(tok), h)
	tok2, _ := ts.s.NewToken()
	assert.NotEqual(t, tok, tok2)
}

// addToken stores a token with scopes and returns it.
func (ts *testServer) addToken(name string, scopes ...string) (string, *store.Token) {
	ts.t.Helper()
	tok, h := ts.s.NewToken()
	st := &store.Token{ID: store.NewID(), Name: name, Hash: h, Scopes: scopes, CreatedBy: "admin", CreatedAt: ts.clock.Now()}
	require.NoError(ts.t, ts.db.CreateToken(context.Background(), st))
	return tok, st
}

func TestAuth_TokenMode(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	resp := ts.do(req{path: "/"})
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "pages redirect to the login page")
	assert.Equal(t, "/login", resp.Header.Get("Location"))
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", headers: bearer(testOpsToken)}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", headers: bearer(testOpsToken)}).StatusCode)

	for _, h := range []map[string]string{
		bearer("qssl_wrong"), bearer(testAdminToken + "x"), {"Authorization": "Basic YWRtaW46eA=="},
		{"Authorization": "Bearer "}, bearer(strings.Repeat("a", 600)),
	} {
		resp := ts.do(req{path: "/", headers: h})
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "%v", h)
		assert.Equal(t, `Bearer realm="QuantumSSL"`, resp.Header.Get("WWW-Authenticate"))
	}

	readTok, st := ts.addToken("reader", scopeRead)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", headers: bearer(readTok)}).StatusCode)
	assert.Equal(t, http.StatusForbidden, ts.do(req{path: "/admin", headers: bearer(readTok)}).StatusCode, "scopes")
	adminTok, _ := ts.addToken("ops", AllScopes...)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", headers: bearer(adminTok)}).StatusCode)

	require.NoError(t, ts.db.RevokeToken(context.Background(), st.ID, ts.clock.Now()))
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/", headers: bearer(readTok)}).StatusCode, "revoked at once")
	assert.NotContains(t, ts.logs.String(), readTok)
	assert.NotContains(t, ts.logs.String(), testAdminToken)
}

// last_used_at is written at most once a minute (plan §6).
func TestAuth_TokenTouch(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	tok, st := ts.addToken("ci", scopeRead)
	last := func() time.Time {
		got, err := ts.db.TokenByHash(context.Background(), st.Hash)
		require.NoError(t, err)
		return got.LastUsedAt
	}
	ts.do(req{path: "/", headers: bearer(tok)})
	assert.Equal(t, testNow, last().UTC())
	ts.clock.advance(30 * time.Second)
	ts.do(req{path: "/", headers: bearer(tok)})
	assert.Equal(t, testNow, last().UTC(), "not within the minute")
	ts.clock.advance(31 * time.Second)
	ts.do(req{path: "/", headers: bearer(tok)})
	assert.Equal(t, testNow.Add(61*time.Second), last().UTC())
}

func TestLogin(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	field, cookies := ts.formCSRF("/login", req{})
	require.Len(t, cookies, 1, "the signed CSRF cookie, no session")
	assert.Equal(t, 0, ts.count("sessions"), "no anonymous session rows (G25)")

	// Wrong token: 401, audited without the value.
	resp := ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {"qssl_guess"}}, cookies: cookies})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Contains(t, body(t, resp), "The token is not valid.")
	// No CSRF cookie: the form expired.
	resp = ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {testAdminToken}}})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, body(t, resp), formExpired)
	assert.Equal(t, 0, ts.count("sessions"))

	sc := ts.login(testAdminToken)
	assert.True(t, sc.HttpOnly)
	assert.Equal(t, http.SameSiteStrictMode, sc.SameSite)
	assert.Equal(t, "/", sc.Path)
	assert.Empty(t, sc.Domain)
	assert.Zero(t, sc.MaxAge, "session cookie: no Max-Age (A3)")
	assert.False(t, sc.Secure, "plain HTTP")
	assert.Equal(t, 1, ts.count("sessions"))

	resp = ts.do(req{path: "/", cookies: []*http.Cookie{sc}})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	b := body(t, resp)
	assert.Contains(t, b, "admin")
	assert.Contains(t, b, `action="/logout"`)

	// A second login rotates: the old session is deleted.
	field, cookies = ts.formCSRF("/login", req{cookies: []*http.Cookie{sc}})
	resp = ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {testAdminToken}},
		cookies: append(cookies, sc)})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	sc2 := cookieNamed(resp, "quantumssl_session")
	require.NotNil(t, sc2)
	assert.NotEqual(t, sc.Value, sc2.Value)
	assert.Equal(t, 1, ts.count("sessions"))
	assert.Equal(t, http.StatusSeeOther, ts.do(req{path: "/", cookies: []*http.Cookie{sc}}).StatusCode, "old session gone")

	assert.Equal(t, []string{"login.failed", "login.ok", "login.ok"}, ts.auditActions())
	logs := ts.logs.String()
	assert.NotContains(t, logs, testAdminToken)
	assert.NotContains(t, logs, "qssl_guess")
	assert.NotContains(t, logs, sc.Value)
	assert.NotContains(t, logs, field)
}

func TestLogin_HTTPS(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16")
	for _, q := range []req{{https: true}, {remote: "10.0.0.2:5000", headers: map[string]string{"X-Forwarded-Proto": "https"}}} {
		q.path = "/login"
		resp := ts.do(q)
		b := body(t, resp)
		assert.NotContains(t, b, "plain HTTP", "no A4 warning over HTTPS")
		c := cookieNamed(resp, "__Host-quantumssl_csrf")
		require.NotNil(t, c, "__Host- prefix over HTTPS")
		assert.True(t, c.Secure)
		field := csrfFieldRE.FindStringSubmatch(b)[1]
		q.method, q.form, q.cookies = http.MethodPost, url.Values{"csrf": {field}, "token": {testAdminToken}}, []*http.Cookie{c}
		resp = ts.do(q)
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		sc := cookieNamed(resp, "__Host-quantumssl_session")
		require.NotNil(t, sc)
		assert.True(t, sc.Secure)
		assert.True(t, sc.HttpOnly)
	}
	// An untrusted X-Forwarded-Proto is ignored.
	resp := ts.do(req{path: "/login", headers: map[string]string{"X-Forwarded-Proto": "https"}})
	assert.Contains(t, body(t, resp), "plain HTTP", "A4 warning")
	assert.NotNil(t, cookieNamed(resp, "quantumssl_csrf"))
}

func TestSession_ExpiryAndLogout(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	sc := ts.login(testAdminToken)
	ts.clock.advance(SessionLifetime - time.Second)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", cookies: []*http.Cookie{sc}}).StatusCode)
	ts.clock.advance(2 * time.Second)
	resp := ts.do(req{path: "/", cookies: []*http.Cookie{sc}})
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "expired after 12 h")
	if c := cookieNamed(resp, "quantumssl_session"); assert.NotNil(t, c) {
		assert.Equal(t, -1, c.MaxAge, "the dead cookie is cleared")
	}

	sc = ts.login(testAdminToken)
	page := ts.do(req{path: "/", cookies: []*http.Cookie{sc}})
	field := csrfFieldRE.FindStringSubmatch(body(t, page))[1]
	// Without the session's CSRF token the logout is refused.
	resp = ts.do(req{method: http.MethodPost, path: "/logout", form: url.Values{"csrf": {"x"}}, cookies: []*http.Cookie{sc}})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp = ts.do(req{method: http.MethodPost, path: "/logout", form: url.Values{"csrf": {field}}, cookies: []*http.Cookie{sc}})
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, -1, cookieNamed(resp, "quantumssl_session").MaxAge)
	assert.Equal(t, 0, ts.count("sessions"))
	assert.Contains(t, ts.auditActions(), "logout")
	assert.Equal(t, http.StatusSeeOther, ts.do(req{path: "/", cookies: []*http.Cookie{sc}}).StatusCode)
}

// Revoking a token deletes the sessions created from it (plan §6).
func TestSession_RevokedToken(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	tok, st := ts.addToken("alice", scopeRead, scopeScan)
	sc := ts.login(tok)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", cookies: []*http.Cookie{sc}}).StatusCode)
	require.NoError(t, ts.db.RevokeToken(context.Background(), st.ID, ts.clock.Now()))
	assert.Equal(t, http.StatusSeeOther, ts.do(req{path: "/", cookies: []*http.Cookie{sc}}).StatusCode)
	assert.Equal(t, 0, ts.count("sessions"))
}

func TestLogin_RateLimit(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	field, cookies := ts.formCSRF("/login", req{})
	post := func() *http.Response {
		return ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {"qssl_x"}}, cookies: cookies})
	}
	for range 10 {
		assert.Equal(t, http.StatusUnauthorized, post().StatusCode)
	}
	resp := post()
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, "6", resp.Header.Get("Retry-After"), "one attempt refills every 6 s")
	post()
	assert.Equal(t, 1, strings.Count(strings.Join(ts.auditActions(), " "), "ratelimit.exceeded"), "one entry per key per minute")
	ts.clock.advance(6 * time.Second)
	assert.Equal(t, http.StatusUnauthorized, post().StatusCode)
	// Another IP has its own bucket.
	resp = ts.do(req{method: http.MethodPost, path: "/login", remote: "203.0.113.9:1", form: url.Values{"csrf": {field}, "token": {"qssl_x"}}, cookies: cookies})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestAuth_ProxyMode(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16", "QUANTUMSSL_PROXY_ADMINS", "root")
	fromProxy := func(path, user string) *http.Response {
		return ts.do(req{path: path, remote: "10.0.0.2:5000", headers: map[string]string{"X-User": user}})
	}
	assert.Equal(t, http.StatusOK, fromProxy("/", "alice").StatusCode)
	assert.Equal(t, http.StatusForbidden, fromProxy("/admin", "alice").StatusCode)
	assert.Equal(t, http.StatusOK, fromProxy("/admin", "root").StatusCode, "QUANTUMSSL_PROXY_ADMINS")
	assert.Equal(t, http.StatusUnauthorized, fromProxy("/", "").StatusCode)
	assert.Equal(t, http.StatusUnauthorized, fromProxy("/", "bad\x01user").StatusCode)
	resp := ts.do(req{path: "/", remote: "198.51.100.7:1", headers: map[string]string{"X-User": "root"}})
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the header counts only from a trusted proxy")
	assert.Equal(t, http.StatusNotFound, fromProxy("/login", "alice").StatusCode, "no login page in proxy mode")
	tok, _ := ts.addToken("ci", scopeRead)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", headers: bearer(tok)}).StatusCode, "Bearer tokens also work")
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/admin", remote: "10.0.0.2:5000", headers: bearer(testAdminToken)}).StatusCode,
		"no bootstrap admin token outside token mode")
}

// G19: in public proxy mode the user header counts only on /admin/* and /logout.
func TestAuth_PublicProxyHeaderOnlyOnAdmin(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16", "QUANTUMSSL_PROXY_ADMINS", "root")
	resp := ts.do(req{path: "/", remote: "10.0.0.2:5000", headers: map[string]string{"X-User": "root"}})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.NotContains(t, body(t, resp), `class="who">root`, "anonymous on public pages")
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", remote: "10.0.0.2:5000", headers: map[string]string{"X-User": "root"}}).StatusCode)
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/admin", remote: "10.0.0.2:5000"}).StatusCode)
}

func TestAuth_PublicMode(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	resp := ts.do(req{path: "/"})
	assert.Equal(t, http.StatusOK, resp.StatusCode, "anonymous pages")
	assert.NotContains(t, body(t, resp), `href="/login"`, "public mode never links to the login page (D-099)")
	resp = ts.do(req{path: "/admin"})
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "admin refuses anonymous visitors")
	assert.Equal(t, "/login", resp.Header.Get("Location"))
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", headers: bearer(testOpsToken)}).StatusCode)
	sc := ts.login(testAdminToken)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", cookies: []*http.Cookie{sc}}).StatusCode)
	assert.Equal(t, 1, ts.count("sessions"), "sessions only for authenticated users")
}

// G18: ADMIN_CIDRS hides /admin in both modes, and /login and /logout in public mode (404).
func TestAdminGate(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"internal", "public"} {
		ts := newTestServer(t, "QUANTUMSSL_MODE", mode, "QUANTUMSSL_ADMIN_CIDRS", "10.9.0.0/16", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16")
		outside := req{remote: "198.51.100.7:1", headers: bearer(testOpsToken)}
		inside := req{remote: "10.9.1.1:1", headers: bearer(testOpsToken)}
		for _, path := range []string{"/admin"} {
			outside.path, inside.path = path, path
			assert.Equal(t, http.StatusNotFound, ts.do(outside).StatusCode, "%s %s outside, even with a valid token", mode, path)
			assert.Equal(t, http.StatusOK, ts.do(inside).StatusCode, "%s %s inside", mode, path)
		}
		// X-Forwarded-For is believed only from a trusted proxy.
		forged := req{path: "/admin", remote: "198.51.100.7:1", headers: map[string]string{"Authorization": "Bearer " + testOpsToken, "X-Forwarded-For": "10.9.1.1"}}
		assert.Equal(t, http.StatusNotFound, ts.do(forged).StatusCode, "%s forged X-Forwarded-For", mode)
		viaProxy := req{path: "/admin", remote: "10.0.0.2:1", headers: map[string]string{"Authorization": "Bearer " + testOpsToken, "X-Forwarded-For": "10.9.1.1"}}
		assert.Equal(t, http.StatusOK, ts.do(viaProxy).StatusCode, "%s via the trusted proxy", mode)

		login := ts.do(req{path: "/login", remote: "198.51.100.7:1"}).StatusCode
		if mode == "public" {
			assert.Equal(t, http.StatusNotFound, login, "public /login outside ADMIN_CIDRS")
			assert.Equal(t, http.StatusNotFound, ts.do(req{method: http.MethodPost, path: "/logout", remote: "198.51.100.7:1"}).StatusCode)
			assert.NotContains(t, body(t, ts.do(req{path: "/", remote: "198.51.100.7:1"})), `href="/login"`, "no login link outside")
		} else {
			assert.Equal(t, http.StatusOK, login, "internal /login is not gated")
		}
	}
}

func TestAuth_NoneMode(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080")
	resp := ts.do(req{path: "/"})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, body(t, resp), "Authentication is disabled")
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin"}).StatusCode, "every scope")
	assert.Equal(t, http.StatusNotFound, ts.do(req{path: "/login"}).StatusCode)
	assert.Equal(t, 0, ts.count("sessions"))
}
