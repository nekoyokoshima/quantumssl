package server

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

func writePages(t *testing.T, change func(dir string)) string {
	t.Helper()
	dir := t.TempDir()
	for _, p := range sitePageFiles {
		require.NoError(t, os.WriteFile(filepath.Join(dir, p.File), []byte("<h1>"+p.Title+"</h1>"), 0o600))
	}
	if change != nil {
		change(dir)
	}
	return dir
}

// D-144: in public mode the four pages are required and a problem stops the start; in internal mode
// the folder is optional, but a file that is there must be usable.
func TestLoadSitePages(t *testing.T) {
	t.Parallel()
	put := func(name, text string) func(string) {
		return func(dir string) { require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)) }
	}
	outside := filepath.Join(t.TempDir(), "secret.html")
	require.NoError(t, os.WriteFile(outside, []byte("secret"), 0o600))
	cases := []struct {
		name             string
		change           func(dir string)
		public, internal string // the error, or "" for none
		posix            bool
	}{
		{name: "complete"},
		{name: "a file is missing", change: func(d string) { require.NoError(t, os.Remove(filepath.Join(d, "terms.html"))) }, public: "terms.html"},
		{name: "empty", change: put("privacy.html", " \n"), public: "privacy.html: empty", internal: "privacy.html: empty"},
		{name: "too large", change: put("about.html", strings.Repeat("x", maxSitePage+1)), public: "larger than 256 KiB", internal: "larger than 256 KiB"},
		{name: "largest", change: put("about.html", strings.Repeat("x", maxSitePage))},
		{name: "not UTF-8", change: put("about.html", "\xff\xfe"), public: "not UTF-8", internal: "not UTF-8"},
		{name: "a folder", change: func(d string) {
			require.NoError(t, os.Remove(filepath.Join(d, "opt-out.html")))
			require.NoError(t, os.Mkdir(filepath.Join(d, "opt-out.html"), 0o700))
		}, public: "not a regular file", internal: "not a regular file"},
		{name: "a link out of the folder", posix: true, change: func(d string) {
			require.NoError(t, os.Remove(filepath.Join(d, "about.html")))
			require.NoError(t, os.Symlink(outside, filepath.Join(d, "about.html")))
		}, public: "about.html", internal: "about.html"},
		{name: "a link inside the folder", posix: true, change: func(d string) {
			require.NoError(t, os.Rename(filepath.Join(d, "about.html"), filepath.Join(d, "v2.html")))
			require.NoError(t, os.Symlink("v2.html", filepath.Join(d, "about.html")))
		}},
		{name: "other files are ignored", change: put("admin.html", "x")},
	}
	for _, c := range cases {
		if c.posix && runtime.GOOS == "windows" {
			continue // links need a privilege there
		}
		dir := writePages(t, c.change)
		for _, required := range []bool{true, false} {
			want := c.internal
			if required {
				want = c.public
			}
			pages, err := loadSitePages(dir, required)
			if want == "" {
				require.NoError(t, err, c.name)
				assert.LessOrEqual(t, len(pages), 4)
				continue
			}
			require.ErrorContains(t, err, want, c.name)
			require.ErrorContains(t, err, "QUANTUMSSL_PAGES_DIR", c.name)
		}
	}
	for _, dir := range []string{"", filepath.Join(t.TempDir(), "nope")} {
		_, err := loadSitePages(dir, true)
		require.ErrorContains(t, err, "QUANTUMSSL_PAGES_DIR")
	}
	pages, err := loadSitePages("", false)
	require.NoError(t, err)
	assert.Empty(t, pages)

	_, _, err = LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME", "portal.example",
		"QUANTUMSSL_ADMIN_CIDRS", "any"), Overrides{})
	require.ErrorContains(t, err, "QUANTUMSSL_PAGES_DIR is required in public mode", "the portal does not start")
}

func TestSitePages(t *testing.T) {
	t.Parallel()
	pub := newTestServer(t, "QUANTUMSSL_MODE", "public")
	const footer = `<nav aria-label="Footer"><a href="/about">About</a><a href="/privacy">Privacy</a><a href="/terms">Terms</a><a href="/opt-out">Opt out</a>`
	for _, p := range sitePageFiles {
		resp := pub.do(req{path: p.Path})
		require.Equal(t, http.StatusOK, resp.StatusCode, p.Path)
		page := body(t, resp)
		checkPage(t, p.Path, page)
		want, err := os.ReadFile(filepath.Join(testPages, p.File))
		require.NoError(t, err)
		assert.Contains(t, page, string(want), "%s: the file as it is", p.Path)
		assert.Contains(t, page, "<title>"+p.Title+" | QuantumSSL</title>")
		assert.Contains(t, page, footer)
		assert.Equal(t, csp, resp.Header.Get("Content-Security-Policy"))
	}
	assert.Contains(t, body(t, pub.do(req{path: "/nope"})), footer, "error pages too")
	home := body(t, pub.do(req{path: "/"}))
	assert.Contains(t, home, footer)
	assert.Contains(t, home, `its link stops working after one hour. More in the <a href="/privacy">privacy policy</a>.`)
	assert.Contains(t, home, "Files that contain a private key are refused and never stored.")
	// The notice Legal signed off, word for word, directly under the checkbox.
	assert.Contains(t, home, "Create a shareable link (otherwise the certificate is not stored)</label>\n"+
		`<p id="save-help" class="meta">A shareable link makes the certificate's details public. Don't create one for a certificate that names a person unless you're allowed to.</p>`)

	// Internal mode without a folder: no pages, no links; the notice is only for public links.
	in := newTestServer(t)
	assert.Equal(t, http.StatusNotFound, in.do(req{path: "/privacy", headers: bearer(testOpsToken)}).StatusCode)
	page := body(t, in.do(req{path: "/", headers: bearer(testOpsToken)}))
	assert.NotContains(t, page, `href="/privacy"`)
	assert.NotContains(t, page, "A shareable link")
	// Internal mode with some of them: those, for people who are logged in.
	dir := writePages(t, func(d string) { require.NoError(t, os.Remove(filepath.Join(d, "terms.html"))) })
	in = newTestServer(t, "QUANTUMSSL_PAGES_DIR", dir)
	assert.Equal(t, http.StatusSeeOther, in.do(req{path: "/about"}).StatusCode, "to the login page")
	page = body(t, in.do(req{path: "/about", headers: bearer(testOpsToken)}))
	assert.Contains(t, page, `href="/opt-out"`)
	assert.NotContains(t, page, `href="/terms"`)
}

// D-143: no result about anybody's server in a search engine. Only named pages may be listed.
func TestNoIndex(t *testing.T) {
	t.Parallel()
	pub := newTestServer(t, "QUANTUMSSL_MODE", "public")
	sc := pub.putScan(pub.clock.Now(), store.StatusDone, nil)
	for _, p := range []string{"/scans/" + sc.ID, "/scans/" + sc.ID + "/status", "/scans/" + sc.ID + "/result.json", "/scans/" + sc.ID + "/report?format=html",
		"/lookup?host=www.example.com", "/history/www.example.com", "/compare?a=x&b=y", "/compare/report", "/admin", "/login", "/nope", "/api/v1/history"} {
		assert.Equal(t, "noindex", pub.do(req{path: p}).Header.Get("X-Robots-Tag"), p)
	}
	for _, p := range []string{"/", "/about", "/privacy", "/terms", "/opt-out", "/downloads", "/static/app.css", "/robots.txt"} {
		assert.Empty(t, pub.do(req{path: p}).Header.Get("X-Robots-Tag"), p)
	}
	assert.Equal(t, "User-agent: *\nDisallow:\n", body(t, pub.do(req{path: "/robots.txt"})), "a blocked page could not say noindex")

	in := newTestServer(t)
	assert.Equal(t, "noindex", in.do(req{path: "/login"}).Header.Get("X-Robots-Tag"))
	assert.Equal(t, "User-agent: *\nDisallow: /\n", body(t, in.do(req{path: "/robots.txt"})))
}
