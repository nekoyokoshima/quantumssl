package server

// Phase 3c security review (review 5): properties checked that hold.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// The API keeps its JSON errors and status codes: field errors are re-rendered on pages only.
func TestReview5Props_APIErrorsStayJSON(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	auth := map[string]string{"Authorization": "Bearer " + testOpsToken, "Content-Type": "application/json"}
	resp := ts.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: `{"host":"not a host"}`, headers: auth})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	resp = ts.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: `{"host":"www.example.com","starttls":"x"}`, headers: auth})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))

	resp = ts.apiUpload(mpPart{name: "hostname", data: []byte("x.example")})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	set := testkeys.New(t)
	resp = ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: set.CertPEM}, mpPart{name: "hostname", data: []byte("bad host")})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
}

// An upload refused on the form's page never shows the file, and a key refusal shows neither the
// key nor the other fields' key-bearing content.
func TestReview5Props_UploadErrorNeverEchoesFile(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	set := testkeys.New(t)
	b64 := base64.StdEncoding.EncodeToString(set.CertDER)
	resp := ts.formUpload(mpPart{name: "file", filename: "c.pem", data: set.CertPEM}, mpPart{name: "hostname", data: []byte(`bad"host<x>`)})
	page := body(t, resp)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, page, `value="bad&#34;host&lt;x&gt;"`, "the typed host name is shown back, escaped")
	assert.NotContains(t, page, b64[:60], "the certificate file is never shown back")
	for _, k := range set.Keys(t) {
		resp := ts.formUpload(mpPart{name: "file", filename: "k", data: k.Data}, mpPart{name: "hostname", data: []byte("x.example")})
		page := body(t, resp)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, k.Name)
		assert.NotContains(t, page, string(k.Data[:min(40, len(k.Data))]), k.Name)
		assert.NotContains(t, page, `value="x.example"`, "%s: a key refusal does not read or echo the other fields", k.Name)
	}
}

// The page re-rendered before the upload's CSRF check is not reachable cross-site: the
// cross-origin check answers first, with the error page.
func TestReview5Props_CrossSiteUploadRefusedBeforeReading(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	mp, ct := multipartBody(t, mpPart{name: "hostname", data: []byte("x.example")})
	resp := ts.do(req{method: http.MethodPost, path: "/certs", rawBody: mp, headers: map[string]string{
		"Authorization": "Bearer " + testOpsToken, "Content-Type": ct, "Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}})
	page := body(t, resp)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, page, "Cross-site request refused.")
	assert.NotContains(t, page, `id="h-recent"`)
}

// ?host= fills the scan form only with a valid host name: never an address, markup or an
// over-long value; nothing is scanned.
func TestReview5Props_HomeHostPrefill(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	for q, want := range map[string]string{
		"www.example.com":                 `value="www.example.com"`,
		"8.8.8.8":                         "",
		"[::1]":                           "",
		`a"><script>x</script>.example`:   "",
		strings.Repeat("a.", 130) + "com": "",
	} {
		resp := ts.do(req{path: "/?host=" + url.QueryEscape(q)})
		page := body(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, q)
		host := page[strings.Index(page, `id="host"`):]
		host = host[:strings.Index(host, ">")]
		if want == "" {
			assert.NotContains(t, host, "value=", q)
		} else {
			assert.Contains(t, host, want, q)
		}
		assert.NotContains(t, page, "<script>x", q)
	}
	assert.Equal(t, 0, ts.count("scans"))
}

// The certificate result's "Scan host" link uses a DNS name from the SANs only: never a wildcard,
// an address or a name that is not a host name, and it is URL-escaped in the query.
func TestReview5Props_ScanHostLink(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "x"},
		DNSNames:    []string{"*.wild.example", `evil"onmouseover=1.example`, "real.example"},
		IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}, NotBefore: testNow.AddDate(0, -1, 0), NotAfter: testNow.AddDate(0, 6, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	require.NoError(t, err)
	resp := ts.formUpload(mpPart{name: "file", filename: "c.der", data: der})
	page := body(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Contains(t, page, `href="/?host=real.example#scan"`)
	assert.NotContains(t, page, "host=10.0.0.1")
	assert.NotContains(t, page, "host=%2a")
	assert.NotContains(t, page, `onmouseover=1`)
	checkPage(t, "cert result", page)
}

// Pages keep a strict policy: no inline script or style, fonts and the manifest from self only.
func TestReview5Props_PageCSP(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	c := ts.do(req{path: "/"}).Header.Get("Content-Security-Policy")
	assert.NotContains(t, c, "unsafe")
	assert.NotContains(t, c, "data:")
	for _, d := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "font-src 'self'", "manifest-src 'self'", "base-uri 'none'", "frame-ancestors 'none'"} {
		assert.Contains(t, c, d)
	}
}
