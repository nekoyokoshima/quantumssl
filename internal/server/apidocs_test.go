package server

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/server/openapi"
)

// Plan §11: every /api/v1 route has an operation, every operation is a route, with the same
// scope; and the table is the only place /api/v1 routes are registered.
func TestOpenAPI_MatchesRoutes(t *testing.T) {
	t.Parallel()
	spec, err := openapi.Parse()
	require.NoError(t, err)
	routes := map[string]string{}
	for _, rt := range apiRoutes {
		scope := rt.Scope
		if scope == "" {
			scope = scopeRead // apiLookup: read, or anonymous under QUANTUMSSL_PUBLIC_API
		}
		routes[strings.ToLower(rt.Method)+" "+rt.Path] = scope
	}
	ops := map[string]string{}
	for path, methods := range spec.Paths {
		for method, op := range methods {
			ops[method+" "+path] = op.Scope
		}
	}
	assert.Equal(t, routes, ops)

	src, err := os.ReadFile("server.go")
	require.NoError(t, err)
	assert.Empty(t, regexp.MustCompile(`mux\.HandleFunc\("[A-Z]+ /api/v1`).FindAllString(string(src), -1),
		"no /api/v1 route outside the apiRoutes table")
}

// F-005: the documentation is for the admin, in both modes. Outside QUANTUMSSL_ADMIN_CIDRS it is a 404
// like every admin page, and the old addresses are gone for everybody.
func TestAPIDocs(t *testing.T) {
	t.Parallel()
	docs := []string{"/admin/api", "/admin/api/openapi.json"}
	for _, mode := range []string{"public", "internal"} {
		ts := newTestServer(t, "QUANTUMSSL_MODE", mode, "QUANTUMSSL_ADMIN_CIDRS", "198.51.100.0/24")
		home := "198.51.100.7:1"
		sess := ts.login2(home)
		user, _ := ts.addToken("user", scopeRead, scopeScan)
		for _, p := range docs {
			resp := ts.do(req{path: p, remote: home})
			assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "%s %s: logged out", mode, p)
			assert.Equal(t, "/login", resp.Header.Get("Location"))
			assert.Equal(t, http.StatusForbidden, ts.do(req{path: p, remote: home, headers: bearer(user)}).StatusCode, "%s %s: a token without admin", mode, p)
			for _, r := range []req{{path: p}, {path: p, cookies: []*http.Cookie{sess}}, {path: p, headers: bearer(testAdminToken)}} {
				r.remote = "203.0.113.9:1"
				assert.Equal(t, http.StatusNotFound, ts.do(r).StatusCode, "%s %s: outside the admin network", mode, p)
			}
		}
		for _, p := range []string{"/api/docs", "/api/openapi.json"} {
			for _, r := range []req{{path: p}, {path: p, cookies: []*http.Cookie{sess}}, {path: p, headers: bearer(testOpsToken)}} {
				r.remote = home
				assert.Equal(t, http.StatusNotFound, ts.do(r).StatusCode, "%s %s: the old address", mode, p)
			}
		}
		resp := ts.do(req{path: docs[1], remote: home, cookies: []*http.Cookie{sess}})
		require.Equal(t, http.StatusOK, resp.StatusCode, mode)
		assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
		assert.Equal(t, string(openapi.JSON()), body(t, resp))
		resp = ts.do(req{path: docs[0], remote: home, cookies: []*http.Cookie{sess}})
		require.Equal(t, http.StatusOK, resp.StatusCode, mode)
		page := body(t, resp)
		checkPage(t, "api docs", page)
		assert.NotContains(t, page, "<script src=\"/static/chart", "no extra scripts")
		assert.Contains(t, page, `<h3 id="op-createTLSScan" class="row"><span class="api-method">POST</span><code class="wrap-anywhere">/api/v1/scans/tls</code></h3>`)
		assert.Contains(t, page, `class="card api-op api-method-post"`)
		assert.Contains(t, page, "Scope: scan.")
		assert.Contains(t, page, "&#34;host&#34;: &#34;www.example.com&#34;", "the example in <pre>")
		assert.Contains(t, body(t, ts.do(req{path: "/admin", remote: home, cookies: []*http.Cookie{sess}})), `href="/admin/api"`)
	}
	// No page of a visitor names it.
	pub := newTestServer(t, "QUANTUMSSL_MODE", "public")
	for _, p := range []string{"/", "/about", "/privacy", "/terms", "/opt-out", "/downloads", "/nope"} {
		page := body(t, pub.do(req{path: p}))
		assert.NotContains(t, page, "/api/", p)
		assert.NotContains(t, page, "/admin", p)
	}
}
