package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

func pemOf(der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}) }

// corpPKI is a private CA and a leaf it issued (P-384), as an enterprise would add.
func corpPKI(t *testing.T) (caPEM, leafPEM, keyPEM []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Corp Root CA"},
		NotBefore: testNow.AddDate(-1, 0, 0), NotAfter: testNow.AddDate(5, 0, 0), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "app.corp.example"},
		DNSNames: []string{"app.corp.example"}, NotBefore: testNow.AddDate(-1, 0, 0), NotAfter: testNow.AddDate(1, 0, 0),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CRLDistributionPoints: []string{"http://crl.corp.example/root.crl"}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caTpl, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	kb, err := x509.MarshalECPrivateKey(leafKey)
	require.NoError(t, err)
	return pemOf(caDER), pemOf(leafDER), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func (ts *testServer) postAnchors(file []byte, label string) *http.Response {
	ts.t.Helper()
	b, ct := multipartBody(ts.t, mpPart{name: "file", filename: "ca.pem", data: file}, mpPart{name: "label", data: []byte(label)})
	return ts.do(req{method: http.MethodPost, path: "/admin/anchors", rawBody: b,
		headers: map[string]string{"Content-Type": ct, "Authorization": "Bearer " + testOpsToken}})
}

// trustOf uploads a certificate (saved) and returns its stored trust status and anchor.
func (ts *testServer) trustOf(leaf []byte) (id, status, anchor string) {
	ts.t.Helper()
	resp := ts.apiUpload(mpPart{name: "file", filename: "leaf.pem", data: leaf}, mpPart{name: "save", data: []byte("on")})
	require.Equal(ts.t, http.StatusCreated, resp.StatusCode)
	var out struct {
		ID     string        `json:"id"`
		Result report.Report `json:"result"`
	}
	require.NoError(ts.t, json.NewDecoder(resp.Body).Decode(&out))
	tv := out.Result.Items[0].Trust
	return out.ID, string(tv.Status), tv.Anchor
}

// Plan §12 (G36): admin trust anchors, internal mode only; the trust store is swapped for new
// work and stored results are not regraded.
func TestAdmin_TrustAnchors(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	caPEM, leafPEM, keyPEM := corpPKI(t)

	before, status, _ := ts.trustOf(leafPEM)
	require.NotEqual(t, "trusted", status, "the private CA is not trusted yet")

	resp := ts.postAnchors(caPEM, "Corp root")
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, body(t, resp))
	assert.Equal(t, "/admin#anchors", resp.Header.Get("Location"))
	anchors, err := ts.db.TrustAnchors(context.Background())
	require.NoError(t, err)
	require.Len(t, anchors, 1)
	assert.Equal(t, "Corp root", anchors[0].Label)
	assert.Equal(t, "CN=Corp Root CA", anchors[0].Subject)
	assert.Equal(t, string(caPEM), anchors[0].PEM, "re-encoded from the parsed DER")
	assert.Contains(t, ts.auditActions(), "anchor.add")

	_, status, anchor := ts.trustOf(leafPEM)
	assert.Equal(t, "trusted", status, "the next upload uses the new trust store")
	assert.Equal(t, "CN=Corp Root CA (admin trust anchor: Corp root)", anchor)
	sc, err := ts.db.GetScan(context.Background(), before)
	require.NoError(t, err)
	var rep report.Report
	require.NoError(t, json.Unmarshal(sc.ResultJSON, &rep))
	assert.NotEqual(t, "trusted", string(rep.Items[0].Trust.Status), "earlier results are not regraded")

	page := body(t, ts.do(req{path: "/admin", headers: bearer(testOpsToken)}))
	checkPage(t, "admin", page)
	assert.Contains(t, page, anchors[0].SHA256)
	assert.Contains(t, page, `action="/admin/anchors/`+anchors[0].SHA256+`/remove"`)

	// Refusals: nothing is stored.
	n := len(ts.auditActions())
	resp = ts.postAnchors(append(append([]byte{}, caPEM...), keyPEM...), "with key")
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	assert.Contains(t, body(t, resp), "private key")
	es, err := ts.db.AuditPage(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, "anchor.rejected_private_key", es[0].Action)
	assert.Empty(t, es[0].Detail, "no file details in the audit")
	assert.Equal(t, http.StatusUnprocessableEntity, ts.postAnchors(leafPEM, "a leaf").StatusCode, "not a CA")
	var eleven []byte
	for range 11 {
		ca, _, _ := corpPKI(t)
		eleven = append(eleven, ca...)
	}
	assert.Equal(t, http.StatusUnprocessableEntity, ts.postAnchors(eleven, "too many").StatusCode)
	assert.Equal(t, http.StatusUnprocessableEntity, ts.postAnchors([]byte("not a certificate"), "junk").StatusCode)
	for _, label := range []string{"", strings.Repeat("x", 65), "\x07\u200b"} { // nothing visible left after cleaning (review 4)
		assert.Equal(t, http.StatusBadRequest, ts.postAnchors(caPEM, label).StatusCode, strconv.Quote(label))
	}
	b, ct := multipartBody(t, mpPart{name: "file", filename: "ca.pem", data: caPEM}, mpPart{name: "hostname", data: []byte("x")})
	assert.Equal(t, http.StatusBadRequest, ts.do(req{method: http.MethodPost, path: "/admin/anchors", rawBody: b,
		headers: map[string]string{"Content-Type": ct, "Authorization": "Bearer " + testOpsToken}}).StatusCode, "an upload field is unknown here")
	assert.Len(t, ts.auditActions(), n+1, "only the key refusal was audited")
	anchors, err = ts.db.TrustAnchors(context.Background())
	require.NoError(t, err)
	assert.Len(t, anchors, 1)

	// A session needs the CSRF field.
	cookie := ts.login(testAdminToken)
	b, ct = multipartBody(t, mpPart{name: "file", filename: "ca.pem", data: caPEM}, mpPart{name: "label", data: []byte("x")})
	assert.Equal(t, http.StatusForbidden, ts.do(req{method: http.MethodPost, path: "/admin/anchors", rawBody: b, cookies: []*http.Cookie{cookie},
		headers: map[string]string{"Content-Type": ct}}).StatusCode)

	// Remove.
	for _, sha := range []string{strings.Repeat("0", 64), "nope", strings.ToUpper(anchors[0].SHA256)} {
		assert.Equal(t, http.StatusNotFound, ts.do(req{method: http.MethodPost, path: "/admin/anchors/" + sha + "/remove",
			form: url.Values{}, headers: bearer(testOpsToken)}).StatusCode, sha)
	}
	resp = ts.do(req{method: http.MethodPost, path: "/admin/anchors/" + anchors[0].SHA256 + "/remove", form: url.Values{}, headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Contains(t, ts.auditActions(), "anchor.remove")
	_, status, _ = ts.trustOf(leafPEM)
	assert.NotEqual(t, "trusted", status, "removed: the next upload is untrusted again")

	// Public mode: the routes are 404 and the page says so.
	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	assert.Equal(t, http.StatusNotFound, pub.postAnchors(caPEM, "x").StatusCode)
	assert.Equal(t, http.StatusNotFound, pub.do(req{method: http.MethodPost, path: "/admin/anchors/" + strings.Repeat("a", 64) + "/remove",
		form: url.Values{}, headers: bearer(testOpsToken)}).StatusCode)
	page = body(t, pub.do(req{path: "/admin", headers: bearer(testOpsToken)}))
	assert.Contains(t, page, "Not available in public mode.")
}

// Anchors stored before a restart are trusted again at start (internal mode).
func TestAdmin_AnchorsLoadedAtStart(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	caPEM, leafPEM, _ := corpPKI(t)
	block, _ := pem.Decode(caPEM)
	c, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	_, err = ts.db.AddTrustAnchors(context.Background(), []store.TrustAnchor{{SHA256: "x", PEM: string(caPEM), Subject: c.Subject.String(),
		Label: "stored", AddedBy: "test", AddedAt: testNow}})
	require.NoError(t, err)
	base := ts.s.baseTrust
	s2, err := New(ts.s.cfg, ts.db, Options{Now: ts.clock.Now, Trust: func(to *certs.TrustOptions) { *to = base }})
	require.NoError(t, err)
	ts.s, ts.h = s2, s2.Handler()
	big := Rate{Per: 10000, Period: time.Hour, Burst: 10000}
	ts.s.user, ts.s.ip = newLimiter(big, ts.clock.Now), newLimiter(big, ts.clock.Now)
	_, status, anchor := ts.trustOf(leafPEM)
	assert.Equal(t, "trusted", status)
	assert.Contains(t, anchor, "admin trust anchor: stored")
}

// Plan §12 (G35): the retention period is the only setting a browser session may change; it is
// stored, shown with its source, used by the daily job, audited, and can be reset.
func TestAdmin_RetentionSetting(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	post := func(form url.Values) *http.Response {
		return ts.do(req{method: http.MethodPost, path: "/admin/settings", form: form, headers: bearer(testOpsToken)})
	}
	page := body(t, ts.do(req{path: "/admin", headers: bearer(testOpsToken)}))
	assert.Contains(t, page, "Now: <strong>365 days</strong> (environment default)")
	assert.Contains(t, page, `<a class="btn" href="/admin/history">Full history</a>`)
	assert.Contains(t, page, "Last daily run: not yet.")
	for _, v := range []string{"0", "3651", "x", ""} {
		assert.Equal(t, http.StatusBadRequest, post(url.Values{"retention_days": {v}}).StatusCode, v)
	}
	old := ts.putScan(testNow.AddDate(0, 0, -40), store.StatusDone, nil)
	resp := post(url.Values{"retention_days": {"30"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	v, ok, err := ts.db.Setting(context.Background(), settingRetentionDays)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "30", v)
	page = body(t, ts.do(req{path: "/admin", headers: bearer(testOpsToken)}))
	assert.Contains(t, page, "Now: <strong>30 days</strong> (set by an administrator; the environment default is 365 days)")
	es, err := ts.db.AuditPage(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, "settings.change", es[0].Action)
	assert.Equal(t, "retention_days 365 -> 30 (set by admin)", es[0].Detail)

	ts.s.Sweep(context.Background())
	assert.False(t, ts.scanExists(old.ID), "the daily job used the admin's period")
	page = body(t, ts.do(req{path: "/admin", headers: bearer(testOpsToken)}))
	assert.Regexp(t, `<tr><td>Results past the retention period</td><td>1</td></tr>`, page)
	assert.NotContains(t, page, "Last daily run: not yet.")

	resp = post(url.Values{"reset": {"1"}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	_, ok, err = ts.db.Setting(context.Background(), settingRetentionDays)
	require.NoError(t, err)
	assert.False(t, ok)
	es, err = ts.db.AuditPage(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, "retention_days 30 -> 365 (environment default)", es[0].Detail)

	cookie := ts.login(testAdminToken)
	assert.Equal(t, http.StatusForbidden, ts.do(req{method: http.MethodPost, path: "/admin/settings",
		form: url.Values{"retention_days": {"10"}}, cookies: []*http.Cookie{cookie}}).StatusCode, "CSRF")
}
