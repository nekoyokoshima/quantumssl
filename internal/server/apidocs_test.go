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

func TestAPIDocs(t *testing.T) {
	t.Parallel()
	pub := newTestServer(t, "QUANTUMSSL_MODE", "public")
	resp := pub.do(req{path: "/api/openapi.json"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "anonymous in public mode")
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	assert.Equal(t, string(openapi.JSON()), body(t, resp))
	resp = pub.do(req{path: "/api/docs"})
	page := body(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	checkPage(t, "api docs", page)
	assert.NotContains(t, page, "<script src=\"/static/chart", "no extra scripts")
	assert.Contains(t, page, `<h3 id="op-createTLSScan" class="row"><span class="api-method">POST</span><code class="wrap-anywhere">/api/v1/scans/tls</code></h3>`)
	assert.Contains(t, page, `class="card api-op api-method-post"`)
	assert.Contains(t, page, "Scope: scan.")
	assert.Contains(t, page, `<a href="/api/docs">API</a>`, "the navigation links the page")
	assert.Contains(t, page, "&#34;host&#34;: &#34;www.example.com&#34;", "the example in <pre>")

	in := newTestServer(t)
	assert.Equal(t, http.StatusUnauthorized, in.do(req{path: "/api/docs"}).StatusCode, "internal mode: read needed")
	assert.Equal(t, http.StatusOK, in.do(req{path: "/api/docs", headers: bearer(testOpsToken)}).StatusCode)
	assert.Equal(t, http.StatusOK, in.do(req{path: "/api/openapi.json", headers: bearer(testOpsToken)}).StatusCode)
}
