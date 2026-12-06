package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// downloadsFixture is a release folder (plan §10): five matching archives, one that does not match
// checksums.txt, a signature, an SBOM, and a symbolic link out of the folder.
func downloadsFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var sums []string
	for _, osArch := range []string{"linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64", "windows_amd64"} {
		ext := ".tar.gz"
		if strings.HasPrefix(osArch, "windows") {
			ext = ".zip"
		}
		name := "quantumssl_1.2.3_" + osArch + ext
		data := []byte("0123456789 archive " + osArch)
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o600))
		h := sha256.Sum256(data)
		if osArch == "darwin_arm64" {
			h = [32]byte{}
		}
		sums = append(sums, hex.EncodeToString(h[:])+"  "+name)
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(strings.Join(sums, "\n")+"\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "checksums.txt.sig"), []byte("sig"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "quantumssl_1.2.3.spdx.json"), []byte(`{}`), 0o600))
	outside := filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(outside, []byte("secret"), 0o600))
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "secret.txt")))
	}
	return dir
}

func TestDownloads_Page(t *testing.T) {
	t.Parallel()
	dir := downloadsFixture(t)
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_DOWNLOADS_DIR", dir, "QUANTUMSSL_DOCKER_IMAGE", "registry.example/quantumssl:1.2.3")
	resp := ts.do(req{path: "/downloads"})
	page := body(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "anonymous in public mode")
	checkPage(t, "downloads", page)
	assert.Contains(t, page, `<a href="/downloads">Downloads</a>`, "the navigation links the page")
	assert.Contains(t, page, "Version 1.2.3.")
	assert.Contains(t, page, `<a href="/downloads/quantumssl_1.2.3_linux_amd64.tar.gz" download>quantumssl_1.2.3_linux_amd64.tar.gz</a>`)
	assert.Contains(t, page, "matches checksums.txt")
	assert.Regexp(t, `<tr class="download-windows"><td>Windows</td><td>arm64</td>\s*<td colspan="4" class="meta">Not published</td>`, page, "a missing target")
	assert.Regexp(t, `<tr class="download-darwin"><td>macOS</td><td>arm64</td>\s*<td colspan="4" class="meta">Not available: the file does not match checksums.txt</td>`, page, "G41: a mismatch")
	assert.NotContains(t, page, `href="/downloads/quantumssl_1.2.3_darwin_arm64.tar.gz"`)
	assert.NotContains(t, page, `id="h-na"`, "a withdrawn file shows only in its own row (owner's final review)")
	for _, li := range regexp.MustCompile(`<li><a class="mono" href="/downloads/checksums\.txt[^"]*" download>[^<]*</a>.*?</li>`).FindAllString(page, -1) {
		assert.NotContains(t, li, "checksums.txt</span>", "no checksum note on checksums.txt or its signature")
		assert.NotContains(t, li, "not in checksums.txt")
	}
	assert.NotContains(t, page, "secret.txt", "a symbolic link is never listed")
	assert.NotContains(t, page, dir, "the page does not reveal the folder's path")
	assert.Contains(t, page, "sha256sum -c --ignore-missing checksums.txt")
	assert.Contains(t, page, "shasum -a 256 -c --ignore-missing checksums.txt")
	assert.Contains(t, page, "Get-FileHash .\\quantumssl_1.2.3_windows_amd64.zip")
	assert.Contains(t, page, "cosign verify-blob", "a signature exists")
	assert.Contains(t, page, "docker pull registry.example/quantumssl:1.2.3")
	assert.Contains(t, page, "quantumssl_1.2.3.spdx.json")

	api := ts.do(req{path: "/api/v1/downloads", headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, api.StatusCode)
	var out struct {
		Files []map[string]any `json:"files"`
	}
	require.NoError(t, json.NewDecoder(api.Body).Decode(&out))
	var names []string
	for _, f := range out.Files {
		names = append(names, f["name"].(string))
	}
	assert.NotContains(t, names, "quantumssl_1.2.3_darwin_arm64.tar.gz", "G41")
	assert.Contains(t, names, "quantumssl_1.2.3_linux_amd64.tar.gz")
	assert.Equal(t, http.StatusUnauthorized, ts.do(req{path: "/api/v1/downloads"}).StatusCode)

	empty := newTestServer(t, "QUANTUMSSL_DOWNLOADS_DIR", filepath.Join(t.TempDir(), "missing"))
	page = body(t, empty.do(req{path: "/downloads", headers: bearer(testOpsToken)}))
	assert.Contains(t, page, "No downloads are available on this server yet.")
	assert.Contains(t, empty.logs.String(), "QUANTUMSSL_DOWNLOADS_DIR cannot be read", "a startup warning, not a refusal")
	assert.Equal(t, http.StatusSeeOther, empty.do(req{path: "/downloads"}).StatusCode, "internal mode: read needed")
	assert.NotContains(t, page, "docker pull")
}

func TestDownloads_Serve(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_DOWNLOADS_DIR", downloadsFixture(t))
	resp := ts.do(req{path: "/downloads/quantumssl_1.2.3_linux_amd64.tar.gz"})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "0123456789 archive linux_amd64", body(t, resp))
	h := resp.Header
	assert.Equal(t, "application/gzip", h.Get("Content-Type"))
	assert.Equal(t, `attachment; filename="quantumssl_1.2.3_linux_amd64.tar.gz"`, h.Get("Content-Disposition"))
	assert.Equal(t, "public, max-age=3600", h.Get("Cache-Control"))
	assert.Equal(t, "nosniff", h.Get("X-Content-Type-Options"))
	assert.Equal(t, "bytes", h.Get("Accept-Ranges"))
	assert.NotEmpty(t, h.Get("Last-Modified"))

	resp = ts.do(req{path: "/downloads/quantumssl_1.2.3_linux_amd64.tar.gz", headers: map[string]string{"Range": "bytes=0-9"}})
	assert.Equal(t, http.StatusPartialContent, resp.StatusCode)
	assert.Equal(t, "0123456789", body(t, resp))
	assert.Equal(t, "bytes 0-9/30", resp.Header.Get("Content-Range"))
	resp = ts.do(req{path: "/downloads/quantumssl_1.2.3_linux_amd64.tar.gz", headers: map[string]string{"Range": "bytes=100-"}})
	assert.Equal(t, http.StatusRequestedRangeNotSatisfiable, resp.StatusCode)
	resp = ts.do(req{method: http.MethodHead, path: "/downloads/checksums.txt"})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "text/plain; charset=utf-8", resp.Header.Get("Content-Type"))
	assert.Empty(t, body(t, resp))
	lm := ts.do(req{path: "/downloads/checksums.txt"}).Header.Get("Last-Modified")
	assert.Equal(t, http.StatusNotModified, ts.do(req{path: "/downloads/checksums.txt", headers: map[string]string{"If-Modified-Since": lm}}).StatusCode)

	for _, p := range []string{"/downloads/quantumssl_1.2.3_darwin_arm64.tar.gz", "/downloads/secret.txt", "/downloads/..%2fx",
		"/downloads/%2e%2e%2fx", "/downloads/a/b", "/downloads/.hidden", "/downloads/nope", "/downloads/..%5csecret.txt", "/downloads/CHECKSUMS.TXT"} {
		resp := ts.do(req{path: p})
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, p)
		assert.NotContains(t, body(t, resp), "secret", p)
	}

	in := newTestServer(t, "QUANTUMSSL_DOWNLOADS_DIR", downloadsFixture(t))
	assert.Equal(t, http.StatusSeeOther, in.do(req{path: "/downloads/checksums.txt"}).StatusCode, "internal mode: read needed")
	resp = in.do(req{path: "/downloads/checksums.txt", headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "private, max-age=3600", resp.Header.Get("Cache-Control"), "behind authentication: no shared caches")
}

func TestConfig_DockerImage(t *testing.T) {
	t.Parallel()
	for v, ok := range map[string]bool{"registry.example/quantumssl:1.2.3": true, "ghcr.io/x/y@sha256:" + strings.Repeat("a", 64): true,
		"bad image": false, "-x": false, "a;b": false, strings.Repeat("a", 256): false} {
		_, _, err := LoadConfig(env("QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_DOCKER_IMAGE", v), Overrides{})
		assert.Equal(t, ok, err == nil, "%q: %v", v, err)
	}
}
