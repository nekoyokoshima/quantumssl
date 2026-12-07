package server

import (
	"net/http"
	"sync"

	"github.com/nekoyokoshima/quantumssl/internal/server/openapi"
)

// The OpenAPI spec and its server-rendered viewer (docs/plans/phase-3b.md §11, G42): no script,
// the page CSP, and the same templates and classes as every other page. For the admin only, in both
// modes (F-005): under /admin, so the admin gate, the login and the proxy rule apply as they are. The
// spec is in the public repository for everybody who has a token.

var apiDocsView = sync.OnceValues(func() (*openapi.Page, error) {
	spec, err := openapi.Parse()
	if err != nil {
		return nil, err
	}
	if err := spec.Resolve(); err != nil {
		return nil, err
	}
	return spec.View()
})

// openAPIJSON is GET /admin/api/openapi.json.
func (s *Server) openAPIJSON(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(openapi.JSON())
}

// apiDocs is GET /admin/api.
func (s *Server) apiDocs(w http.ResponseWriter, r *http.Request) {
	page, err := apiDocsView()
	if err != nil {
		s.log.Error("api docs", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	s.render(w, r, http.StatusOK, "apidocs", pageData{Title: "API", Data: page})
}
