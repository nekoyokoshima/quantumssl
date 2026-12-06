package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Owner's check 1 (step 5): the Secure flag and the __Host- prefix of both cookies follow the
// G10 rule: r.TLS set, or X-Forwarded-Proto: https from a trusted proxy. An untrusted peer's
// X-Forwarded-Proto is ignored. HSTS follows the same rule.
func TestCookies_HTTPSRule(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16")
	xfp := map[string]string{"X-Forwarded-Proto": "https"}
	cases := []struct {
		name  string
		q     req
		https bool
	}{
		{"r.TLS set", req{https: true}, true},
		{"trusted proxy says https", req{remote: "10.0.0.2:5000", headers: xfp}, true},
		{"untrusted peer says https", req{remote: "198.51.100.7:5000", headers: xfp}, false},
		{"trusted proxy says http", req{remote: "10.0.0.2:5000", headers: map[string]string{"X-Forwarded-Proto": "http"}}, false},
		{"plain HTTP", req{}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			csrfName, sessName := "quantumssl_csrf", "quantumssl_session"
			if c.https {
				csrfName, sessName = "__Host-quantumssl_csrf", "__Host-quantumssl_session"
			}
			q := c.q
			q.path = "/login"
			resp := ts.do(q)
			assert.Equal(t, c.https, resp.Header.Get("Strict-Transport-Security") != "", "HSTS")
			b := body(t, resp)
			assert.Equal(t, !c.https, containsPlainHTTPWarning(b), "A4 warning only over plain HTTP")
			cc := cookieNamed(resp, csrfName)
			require.NotNil(t, cc, "CSRF cookie %s", csrfName)
			assert.Equal(t, c.https, cc.Secure, "CSRF cookie Secure")
			require.Len(t, resp.Cookies(), 1, "only the expected cookie name")

			q.method, q.cookies = http.MethodPost, []*http.Cookie{cc}
			q.form = url.Values{"csrf": {csrfFieldRE.FindStringSubmatch(b)[1]}, "token": {testAdminToken}}
			resp = ts.do(q)
			require.Equal(t, http.StatusSeeOther, resp.StatusCode)
			sc := cookieNamed(resp, sessName)
			require.NotNil(t, sc, "session cookie %s", sessName)
			assert.Equal(t, c.https, sc.Secure, "session cookie Secure")
			assert.True(t, sc.HttpOnly)
			assert.Equal(t, http.SameSiteStrictMode, sc.SameSite)
			assert.Equal(t, "/", sc.Path)
			assert.Empty(t, sc.Domain)
		})
	}
}

func containsPlainHTTPWarning(b string) bool { return strings.Contains(b, "served over plain HTTP") }

// Owner's check 2 (step 5): in public mode with ADMIN_CIDRS, /admin, /admin/*, /login and
// /logout answer 404 to clients outside the ranges, before any redirect to /login, whatever the
// client sends (no token, a bad or a valid token, a session cookie, a cross-site POST, a path
// that cleans to /admin). Inside, anonymous visitors are redirected to /login as usual.
func TestAdminGate_PublicOutsideIs404First(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_CIDRS", "10.9.0.0/16")
	inside := "10.9.1.1:1"
	sc := ts.login2(inside)
	outside := "198.51.100.7:1"
	for _, q := range []req{
		{path: "/admin"},
		{path: "/admin/"},
		{path: "/admin/tokens"},
		{path: "/admin/audit?before=5"},
		{path: "/x/../admin"},
		{path: "/login"},
		{method: http.MethodPost, path: "/login", form: url.Values{"token": {testAdminToken}}},
		{method: http.MethodPost, path: "/logout", form: url.Values{"csrf": {"x"}}},
		{path: "/admin", headers: bearer("qssl_bad")},
		{path: "/admin", headers: bearer(testOpsToken)},
		{path: "/admin", cookies: []*http.Cookie{sc}},
		{method: http.MethodPost, path: "/logout", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}},
		{path: "/admin", headers: map[string]string{"X-Forwarded-For": "10.9.1.1"}}, // not a trusted proxy
	} {
		q.remote = outside
		resp := ts.do(q)
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "%s %s %v", q.method, q.path, q.headers)
		assert.Empty(t, resp.Header.Get("Location"), "no redirect")
		assert.Empty(t, resp.Header.Get("WWW-Authenticate"))
	}
	resp := ts.do(req{path: "/admin", remote: inside})
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "inside: anonymous is sent to the login page")
	assert.Equal(t, "/login", resp.Header.Get("Location"))
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", remote: inside, cookies: []*http.Cookie{sc}}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", remote: outside}).StatusCode, "public pages are not gated")
	assert.NotContains(t, body(t, ts.do(req{path: "/", remote: outside})), `href="/login"`)
}

// login2 logs in from a given client address.
func (ts *testServer) login2(remote string) *http.Cookie {
	ts.t.Helper()
	field, cookies := ts.formCSRF("/login", req{remote: remote})
	resp := ts.do(req{method: http.MethodPost, path: "/login", remote: remote, form: url.Values{"csrf": {field}, "token": {testAdminToken}}, cookies: cookies})
	require.Equal(ts.t, http.StatusSeeOther, resp.StatusCode)
	c := cookieNamed(resp, "quantumssl_session")
	require.NotNil(ts.t, c)
	return c
}

// D-101 (review M3): with QUANTUMSSL_PUBLIC_HOSTNAME set, any other Host gets 421 before anything
// else; /healthz and /readyz from loopback are exempt; with no names every Host is served.
func TestHostCheck(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu")
	assert.Equal(t, http.StatusOK, ts.doHost("quantumssl.eu", req{path: "/", remote: "198.51.100.7:1"}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.doHost("QUANTUMSSL.EU.:443", req{path: "/", remote: "198.51.100.7:1"}).StatusCode)
	for _, h := range []string{"rebind.attacker.example", "localhost", "127.0.0.1", "www.quantumssl.eu"} {
		assert.Equal(t, http.StatusMisdirectedRequest, ts.doHost(h, req{path: "/", remote: "198.51.100.7:1"}).StatusCode, h)
		assert.Equal(t, http.StatusMisdirectedRequest, ts.doHost(h, req{path: "/admin", remote: "198.51.100.7:1", headers: bearer(testAdminToken)}).StatusCode, h)
	}
	assert.Equal(t, http.StatusOK, ts.doHost("localhost", req{path: "/healthz", remote: "127.0.0.1:5000"}).StatusCode, "container health check")
	assert.Equal(t, http.StatusOK, ts.doHost("localhost", req{path: "/readyz", remote: "[::1]:5000"}).StatusCode)
	assert.Equal(t, http.StatusMisdirectedRequest, ts.doHost("localhost", req{path: "/healthz", remote: "198.51.100.7:1"}).StatusCode)
	assert.Equal(t, http.StatusMisdirectedRequest, ts.doHost("localhost", req{path: "/", remote: "127.0.0.1:5000"}).StatusCode)

	in := newTestServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	assert.Equal(t, http.StatusSeeOther, in.doHost("anything.example", req{path: "/"}).StatusCode, "internal without names: any Host (warned)")
	none := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080")
	for _, h := range []string{"localhost:8080", "127.0.0.1:8080", "[::1]:8080"} {
		assert.Equal(t, http.StatusOK, none.doHost(h, req{path: "/"}).StatusCode, h)
	}
}

// D-101 (review L1): the bootstrap admin token is a Bearer token only on /admin; elsewhere it
// is an unknown token (and counts as a failure). The login form accepts it everywhere.
func TestBootstrapTokenOnlyOnAdmin(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin", headers: bearer(testAdminToken)}).StatusCode)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin/audit", headers: bearer(testAdminToken)}).StatusCode)
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/", headers: bearer(testAdminToken)}).StatusCode)
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/api/v1/scans/" + store.NewID(), headers: bearer(testAdminToken)}).StatusCode)
	sc := ts.login(testAdminToken)
	assert.Equal(t, http.StatusOK, ts.do(req{path: "/", cookies: []*http.Cookie{sc}}).StatusCode, "a session from the login form works everywhere")
	assert.Contains(t, strings.Join(ts.auditActions(), " "), "auth.bearer_failed")
}
