package server

// Phase 3c security review (review 5): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// R5-H1 (portal path): readUploadAs runs certs.ContainsPrivateKey on every part as it is read,
// before the CSRF check, outside the upload semaphore and its 5 s budget. An anonymous visitor in
// public mode sends one 1 MiB file of PEM markers, without a CSRF cookie, and the request costs
// about 36 s of CPU before the 403 (measured). The same bytes with a valid CSRF field cost the
// same again inside gradeUpload, whose goroutine keeps its upload slot after the 5 s answer.
func TestReview5_AnonymousUploadCostsSecondsOfCPU(t *testing.T) {
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	unit := "\n-----BEGIN X-----\n-----END Y-----\n"
	data := bytes.Repeat([]byte(unit), (1<<20)/len(unit))
	b, ct := multipartBody(t, mpPart{name: "file", filename: "c.pem", data: data})
	done := make(chan int, 1)
	go func() {
		resp := ts.do(req{method: http.MethodPost, path: "/certs", rawBody: b, headers: map[string]string{"Content-Type": ct}})
		done <- resp.StatusCode
	}()
	select {
	case code := <-done:
		assert.Equal(t, http.StatusForbidden, code, "no CSRF cookie: the form has expired")
	case <-time.After(raceSlowdown * 3 * time.Second):
		t.Fatalf("an anonymous upload without a CSRF cookie was still being read after %d s", raceSlowdown*3)
	}
}

// R5-M1 (portal path): a .p7b whose certificate set also carries the PKCS#8 private key is
// graded and stored (201), not refused with the private-key message.
func TestReview5_UploadOfPKCS7WithKeyAccepted(t *testing.T) {
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	ks := testkeys.New(t)
	p8, err := x509.MarshalPKCS8PrivateKey(ks.EC)
	require.NoError(t, err)
	var cb cryptobyte.Builder
	cb.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2})
		b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
			b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
				b.AddASN1Int64(1)
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
				b.AddASN1(cbasn1.SEQUENCE, func(b *cryptobyte.Builder) {
					b.AddASN1ObjectIdentifier(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1})
				})
				b.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(b *cryptobyte.Builder) {
					b.AddBytes(ks.CertDER)
					b.AddBytes(p8)
				})
				b.AddASN1(cbasn1.SET, func(*cryptobyte.Builder) {})
			})
		})
	})
	resp := ts.apiUpload(mpPart{name: "file", filename: "chain.p7b", data: cb.BytesOrPanic()}, mpPart{name: "save", data: []byte("true")})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Contains(t, body(t, resp), "contains a private key")
	assert.Equal(t, 0, ts.count("scans"), "nothing is stored for a file that holds a key")
}

// R5-L2: a field error on POST /scans or POST /certs re-renders the home page, and in internal
// mode homeView reads the shared "Recent scans" list. Both routes need only the scan scope, while
// GET / (the same list) needs read: a token or session with scan only reads every user's recent
// targets, grades and permalinks by sending an invalid host or no file.
func TestReview5_ScanOnlyTokenReadsRecentScans(t *testing.T) {
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	const scanOnly = "qssl_review5-scan-only-token-0123456789abcdefghijklm" // #nosec G101 -- test value
	require.NoError(t, ts.db.CreateToken(context.Background(), &store.Token{ID: store.NewID(), Name: "scanner",
		Hash: hashOf(scanOnly), Scopes: []string{scopeScan}, CreatedBy: "test", CreatedAt: testNow}))
	sc := ts.putScan(testNow.Add(-time.Hour), store.StatusDone, func(s *store.Scan) { s.Target = "payroll.internal.example" })
	auth := map[string]string{"Authorization": "Bearer " + scanOnly}

	resp := ts.do(req{path: "/", headers: auth})
	require.Equal(t, http.StatusForbidden, resp.StatusCode, "the token has no read scope: the home page is refused")

	resp = ts.do(req{method: http.MethodPost, path: "/scans", headers: auth, form: url.Values{"host": {"not a host"}}})
	page := body(t, resp)
	assert.NotContains(t, page, "payroll.internal.example", "POST /scans with an invalid host shows the shared recent list")
	assert.NotContains(t, page, sc.ID)

	mp, ct := multipartBody(t, mpPart{name: "hostname", data: []byte("x.example")})
	resp = ts.do(req{method: http.MethodPost, path: "/certs", rawBody: mp, headers: map[string]string{"Authorization": "Bearer " + scanOnly, "Content-Type": ct}})
	assert.NotContains(t, body(t, resp), "payroll.internal.example", "POST /certs without a file shows the shared recent list")
}
