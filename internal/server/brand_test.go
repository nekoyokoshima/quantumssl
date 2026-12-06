package server

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/web"
)

// brandAssets are the favicon set and social image copied from brand (D-102): the copies in
// web/static must stay byte-identical to the owner's files.
var brandAssets = map[string]string{
	"favicon.ico":                    "favicons/favicon.ico",
	"favicon.svg":                    "favicons/favicon.svg",
	"favicon-16.png":                 "favicons/favicon-16.png",
	"favicon-32.png":                 "favicons/favicon-32.png",
	"apple-touch-icon.png":           "favicons/apple-touch-icon.png",
	"icon-192.png":                   "favicons/icon-192.png",
	"icon-512.png":                   "favicons/icon-512.png",
	"icon-maskable-512.png":          "favicons/icon-maskable-512.png",
	"quantumssl-social-1200x630.png": "logos/quantumssl-social-1200x630.png",
	// Phase 3c (plan §3.2, §3.3): the self-hosted fonts with their licence, and the logo masters.
	"fonts/ibm-plex-sans-latin-400-normal.woff2": "fonts/ibm-plex-sans-latin-400-normal.woff2",
	"fonts/ibm-plex-sans-latin-600-normal.woff2": "fonts/ibm-plex-sans-latin-600-normal.woff2",
	"fonts/ibm-plex-mono-latin-400-normal.woff2": "fonts/ibm-plex-mono-latin-400-normal.woff2",
	"fonts/ibm-plex-mono-latin-500-normal.woff2": "fonts/ibm-plex-mono-latin-500-normal.woff2",
	"fonts/OFL-LICENSE.txt":                      "fonts/OFL-LICENSE.txt",
	"quantumssl-mark.svg":                        "logos/quantumssl-mark.svg",
	"quantumssl-wordmark.svg":                    "logos/quantumssl-wordmark.svg",
	"quantumssl-lockup.svg":                      "logos/quantumssl-lockup.svg",
}

func TestBrandAssetsMatchDocsBrand(t *testing.T) {
	t.Parallel()
	for name, src := range brandAssets {
		got, err := fs.ReadFile(web.Static, "static/"+name)
		require.NoError(t, err, name)
		want, err := os.ReadFile(filepath.Join("..", "..", "brand", filepath.FromSlash(src)))
		require.NoError(t, err, src)
		assert.True(t, bytes.Equal(want, got), "web/static/%s differs from brand/%s", name, src)
	}
}

// The assets are served with explicit content types (responses are nosniff) and the public
// static cache.
func TestBrandAssetsServed(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	byExt := map[string]string{
		".ico": "image/x-icon", ".svg": "image/svg+xml", ".png": "image/png", ".woff2": "font/woff2",
		".txt": "text/plain; charset=utf-8",
	}
	want := map[string]string{"site.webmanifest": "application/manifest+json"}
	for name := range brandAssets {
		want[name] = byExt[filepath.Ext(name)]
		require.NotEmpty(t, want[name], name)
	}
	for name, ct := range want {
		resp := ts.do(req{path: "/static/" + name})
		require.Equal(t, http.StatusOK, resp.StatusCode, name)
		assert.Equal(t, ct, resp.Header.Get("Content-Type"), name)
		assert.Equal(t, "public, max-age=3600", resp.Header.Get("Cache-Control"), name)
		assert.Equal(t, "nosniff", resp.Header.Get("X-Content-Type-Options"), name)
	}
	assert.Equal(t, "text/css; charset=utf-8", ts.do(req{path: "/static/app.css"}).Header.Get("Content-Type"))
	assert.Equal(t, "text/javascript; charset=utf-8", ts.do(req{path: "/static/recent.js"}).Header.Get("Content-Type"))
}

// site.webmanifest is the one in brand/favicons/README.md, and every icon it names exists.
func TestWebManifest(t *testing.T) {
	t.Parallel()
	b, err := fs.ReadFile(web.Static, "static/site.webmanifest")
	require.NoError(t, err)
	var m struct {
		Name            string `json:"name"`
		Short           string `json:"short_name"`
		ThemeColor      string `json:"theme_color"`
		BackgroundColor string `json:"background_color"`
		Display         string `json:"display"`
		Icons           []struct{ Src, Sizes, Type, Purpose string }
	}
	require.NoError(t, json.Unmarshal(b, &m))
	assert.Equal(t, "QuantumSSL", m.Name)
	assert.Equal(t, "QuantumSSL", m.Short)
	assert.Equal(t, "#00616B", m.ThemeColor)
	assert.Equal(t, "#F5F6F8", m.BackgroundColor)
	assert.Equal(t, "browser", m.Display)
	require.Len(t, m.Icons, 3)
	for _, ic := range m.Icons {
		_, err := fs.Stat(web.Static, "static/"+filepath.Base(ic.Src))
		assert.NoError(t, err, ic.Src)
		assert.Equal(t, "/static/"+filepath.Base(ic.Src), ic.Src)
	}
	assert.Equal(t, "maskable", m.Icons[2].Purpose)
}

// Every page carries the favicon, manifest, theme-colour and social-image tags, and the
// product name in its title.
func TestPagesHaveBrandHead(t *testing.T) {
	t.Parallel()
	for mode, path := range map[string]string{"internal": "/login", "public": "/"} {
		ts := newTestServer(t, "QUANTUMSSL_MODE", mode)
		resp := ts.do(req{path: path})
		require.Equal(t, http.StatusOK, resp.StatusCode, mode)
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		page := string(b)
		for _, tag := range []string{
			`<link rel="icon" href="/static/favicon.ico" sizes="48x48">`,
			`<link rel="icon" href="/static/favicon.svg" type="image/svg+xml">`,
			`<link rel="apple-touch-icon" href="/static/apple-touch-icon.png">`,
			`<link rel="manifest" href="/static/site.webmanifest">`,
			`<meta name="theme-color" content="#00616B">`,
			`<meta property="og:image" content="https://quantumssl.eu/static/quantumssl-social-1200x630.png">`,
			`| QuantumSSL</title>`,
		} {
			assert.Contains(t, page, tag, mode)
		}
		assert.NotContains(t, page, "pqc"+"-scan", mode, "old product name (split so the D-102 grep stays clean)")
	}
}
