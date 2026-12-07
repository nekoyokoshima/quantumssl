package server

import (
	"context"
	"encoding/pem"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

func TestResultID(t *testing.T) {
	t.Parallel()
	id := store.NewID()
	for _, v := range []string{id, "  " + id + "\n", "https://quantumssl.eu/scans/" + id, "/scans/" + id + "/report?format=pdf", "https://x/scans/" + id + "#chain"} {
		got, ok := resultID(v)
		assert.True(t, ok, v)
		assert.Equal(t, id, got, v)
	}
	for _, v := range []string{"", "x", "https://quantumssl.eu/", "/scans/", "/scans/" + id + "a", id + "/x", "' OR 1=1 --"} {
		_, ok := resultID(v)
		assert.False(t, ok, v)
	}
}

// D-143: the admin can remove a certificate that somebody published with a shareable link, which the
// opt-out list does not cover. The page, the link and the stored certificate are gone, and the audit
// log says that it happened without naming anyone.
func TestAdminDeleteResult(t *testing.T) {
	t.Parallel()
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	set := testkeys.New(t)
	resp := pub.formUpload(mpPart{name: "file", filename: "c.pem", data: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: set.CertDER})},
		mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	link := resp.Header.Get("Location")
	id := strings.TrimPrefix(link, "/scans/")
	require.Equal(t, http.StatusOK, pub.do(req{path: link}).StatusCode)
	require.Equal(t, 1, pub.count("certificates"))

	sess := pub.login(testAdminToken)
	row, err := pub.db.SessionByHash(context.Background(), hashOf(sess.Value))
	require.NoError(t, err)
	post := func(csrf string, form url.Values, cookies ...*http.Cookie) *http.Response {
		form.Set("csrf", csrf)
		return pub.do(req{method: http.MethodPost, path: "/admin/results/delete", cookies: cookies, form: form})
	}
	good := func() url.Values {
		return url.Values{"result": {"https://quantumssl.eu" + link}, "confirm": {"on"}}
	}
	// Refused: not an admin, no CSRF token, no confirmation, not a result.
	field, cookies := pub.formCSRF("/", req{})
	assert.NotEqual(t, http.StatusOK, post(field, good(), cookies...).StatusCode, "anonymous")
	assert.Equal(t, http.StatusForbidden, post("wrong", good(), sess).StatusCode)
	resp = post(row.CSRF, url.Values{"result": {id}}, sess)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	fieldErrorShown(t, "confirm", body(t, resp), "confirm", "Confirm that the result is to be deleted.")
	resp = post(row.CSRF, url.Values{"result": {"<b>x"}, "confirm": {"on"}}, sess)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.NotContains(t, body(t, resp), "<b>x")
	assert.Equal(t, http.StatusNotFound, post(row.CSRF, url.Values{"result": {store.NewID()}, "confirm": {"on"}}, sess).StatusCode)
	require.Equal(t, http.StatusOK, pub.do(req{path: link}).StatusCode, "still there after every refusal")

	resp = post(row.CSRF, good(), sess)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	page := body(t, resp)
	checkPage(t, "admin", page)
	assert.Contains(t, page, "Deleted: 1 result.")
	assert.Equal(t, http.StatusNotFound, pub.do(req{path: link}).StatusCode)
	assert.Zero(t, pub.count("scans"))
	assert.Zero(t, pub.count("certificates"))
	files, err := filepath.Glob(filepath.Join(pub.dir, store.FileName+"*"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- a test's temporary folder
		require.NoError(t, err)
		assert.NotContains(t, string(b), "BEGIN CERTIFICATE", "%s: gone from the file too", filepath.Base(f))
	}
	es, err := pub.db.AuditPage(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, "result.delete", es[0].Action)
	assert.Equal(t, "scan "+id+" deleted 1 results", es[0].Detail)

	// Still queued: 409, nothing deleted.
	open := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: "nist", Source: "portal", SubmittedBy: "anonymous",
		ToolVersion: "t", RulesVersion: "t", RatingVersion: "t", CreatedAt: pub.clock.Now(), Listed: true}
	require.NoError(t, pub.db.CreateScan(context.Background(), open))
	assert.Equal(t, http.StatusConflict, post(row.CSRF, url.Values{"result": {open.ID}, "confirm": {"on"}}, sess).StatusCode)
	assert.Equal(t, 1, pub.count("scans"))
}
