package server

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// mpPart is one multipart part: a form field, or a file when filename is set.
type mpPart struct {
	name, filename string
	data           []byte
}

func multipartBody(t testing.TB, parts ...mpPart) (string, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	for _, p := range parts {
		var w interface{ Write([]byte) (int, error) }
		var err error
		if p.filename != "" {
			w, err = mw.CreateFormFile(p.name, p.filename)
		} else {
			w, err = mw.CreateFormField(p.name)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(p.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String(), mw.FormDataContentType()
}

// failNet fails the test on any DNS lookup or connection (uploads never reach the network).
type failNet struct{ t *testing.T }

func (f failNet) DialContext(_ context.Context, network, addr string) (net.Conn, error) {
	f.t.Errorf("upload dialed %s %s", network, addr)
	return nil, fmt.Errorf("no network")
}

func fixtureBytes(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "certs", "testdata", "certs", name))
	require.NoError(t, err)
	return b
}

// newUploadServer has the test roots as extra anchors, no network, and roomy rate limits.
func newUploadServer(t *testing.T, kv ...string) *testServer {
	t.Helper()
	roots := fixtureBytes(t, "roots.pem")
	ts := newTestServerOpts(t, Options{Dialer: failNet{t}, Resolver: failResolver{t},
		Trust: func(to *certs.TrustOptions) {
			to.System = false
			to.Extra = append(to.Extra, certs.ExtraAnchors{Label: "test roots", PEM: roots})
		}}, kv...)
	big := Rate{Per: 10000, Period: time.Hour, Burst: 10000}
	ts.s.user, ts.s.ip, ts.s.pubUpload = newLimiter(big, ts.clock.Now), newLimiter(big, ts.clock.Now), newLimiter(big, ts.clock.Now)
	ts.s.pubUpload48 = newLimiter(big, ts.clock.Now)
	return ts
}

type failResolver struct{ t *testing.T }

func (f failResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	f.t.Errorf("upload resolved %s", host)
	return nil, fmt.Errorf("no DNS")
}

func (ts *testServer) apiUpload(parts ...mpPart) *http.Response {
	ts.t.Helper()
	body, ct := multipartBody(ts.t, parts...)
	return ts.do(req{method: http.MethodPost, path: "/api/v1/certs", rawBody: body,
		headers: map[string]string{"Content-Type": ct, "Authorization": "Bearer " + testOpsToken}})
}

// formUpload posts the upload form as an anonymous visitor with a valid CSRF cookie.
func (ts *testServer) formUpload(parts ...mpPart) *http.Response {
	ts.t.Helper()
	field, cookies := ts.formCSRF("/", req{})
	body, ct := multipartBody(ts.t, append([]mpPart{{name: "csrf", data: []byte(field)}}, parts...)...)
	return ts.do(req{method: http.MethodPost, path: "/certs", rawBody: body, cookies: cookies,
		headers: map[string]string{"Content-Type": ct}})
}

// Plan §5 step 3, §15: every private-key format is refused with 422 before anything else, in
// any part; nothing is stored; the audit entry has no file name, size or content; nothing about
// the file is logged.
func TestUpload_PrivateKeysRefused(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	set := testkeys.New(t)
	samples := set.Keys(t)
	check := func(name string, resp *http.Response) {
		t.Helper()
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, name)
		assert.Contains(t, body(t, resp), "contains a private key", name)
	}
	for _, k := range samples {
		check("api "+k.Name, ts.apiUpload(mpPart{name: "file", filename: "secret-key-file.pem", data: k.Data}, mpPart{name: "save", data: []byte("true")}))
		check("form "+k.Name, ts.formUpload(mpPart{name: "file", filename: "secret-key-file.pem", data: k.Data}, mpPart{name: "save", data: []byte("on")}))
	}
	key := samples[2].Data // PEM PKCS#8
	check("key in a second file part", ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: set.CertPEM}, mpPart{name: "file", filename: "k.pem", data: key}))
	check("key in a second part under another name", ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: set.CertPEM}, mpPart{name: "extra", filename: "k.pem", data: key}))
	check("key in the hostname field", ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: set.CertPEM}, mpPart{name: "hostname", data: []byte(`{"kty":"oct","k":"c2VjcmV0"}`)}))

	assert.Equal(t, 0, ts.count("scans"))
	assert.Equal(t, 0, ts.count("certificates"))
	es, err := ts.db.AuditPage(context.Background(), 0, 1000)
	require.NoError(t, err)
	n := 0
	for _, e := range es {
		if e.Action == "upload.rejected_private_key" {
			n++
			assert.Empty(t, e.Detail, "no file name, size or content")
			if e.Actor == actorAnonymous {
				assert.Equal(t, "198.51.100.0/24", e.ClientIP, "anonymous: truncated")
			} else {
				assert.Equal(t, "198.51.100.7", e.ClientIP, "authenticated: the full address")
			}
		}
	}
	assert.Equal(t, 2*len(samples)+3, n)
	logs := ts.logs.String()
	assert.NotContains(t, logs, "secret-key-file")
	for _, k := range samples {
		assert.NotContains(t, logs, string(k.Data[:min(24, len(k.Data))]), k.Name)
	}
}

// Plan §5 step 2: sizes, part structure and certificate counts.
func TestUpload_Limits(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	set := testkeys.New(t)
	file := func(b []byte) mpPart { return mpPart{name: "file", filename: "c.pem", data: b} }
	status := func(resp *http.Response) int { return resp.StatusCode }
	bigFile := append(bytes.Repeat([]byte("A"), certs.PortalMaxBytes), '\n')
	assert.Equal(t, http.StatusRequestEntityTooLarge, status(ts.apiUpload(file(bigFile))), "1 MiB + 1 byte")
	huge := bytes.Repeat([]byte("x"), certs.PortalMaxBytes+maxEnvelope+10)
	assert.Equal(t, http.StatusRequestEntityTooLarge, status(ts.apiUpload(mpPart{name: "hostname", data: huge})), "oversized body")
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(file(set.CertPEM), file(set.CertPEM))), "two file parts")
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(file(set.CertPEM), mpPart{name: "other", data: []byte("x")})), "unknown part")
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(mpPart{name: "hostname", data: []byte("a.example")})), "no file")
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(file(nil))), "empty file")
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(file(set.CertPEM), mpPart{name: "hostname", data: bytes.Repeat([]byte("a"), 2000)})), "long field")
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(file(set.CertPEM), mpPart{name: "profile", data: []byte("fips")})))
	assert.Equal(t, http.StatusBadRequest, status(ts.apiUpload(file(set.CertPEM), mpPart{name: "hostname", data: []byte("not a host")})))
	assert.Equal(t, http.StatusUnprocessableEntity, status(ts.apiUpload(file([]byte("-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n")))), "malformed PEM")
	assert.Equal(t, http.StatusUnprocessableEntity, status(ts.apiUpload(file([]byte("hello")))), "no certificate")
	ten := bytes.Repeat(set.CertPEM, 10)
	assert.Equal(t, http.StatusCreated, status(ts.apiUpload(file(ten))), "10 certificates")
	resp := ts.apiUpload(file(append(ten, set.CertPEM...)))
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "11 certificates")
	assert.Contains(t, body(t, resp), "more than 10")
	resp = ts.do(req{method: http.MethodPost, path: "/api/v1/certs", rawBody: "x", headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + testOpsToken}})
	assert.Equal(t, http.StatusUnsupportedMediaType, resp.StatusCode)
	resp = ts.do(req{method: http.MethodPost, path: "/certs", rawBody: "x", headers: map[string]string{"Content-Type": "text/plain", "Authorization": "Bearer " + testOpsToken}})
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "the form needs multipart too")
	assert.Equal(t, 1, ts.count("scans"))
}

// Plan §5 step 4: parsing and grading run under a 5 s timeout; a timeout gives 503.
func TestUpload_Timeout(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	release := make(chan struct{})
	ts.s.uploadHook = func() { <-release }
	defer close(release)
	resp := ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: testkeys.New(t).CertPEM})
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.NotEmpty(t, resp.Header.Get("Retry-After"))
}

// Plan §5 step 6, G14: what is stored when.
func TestUpload_Save(t *testing.T) {
	t.Parallel()
	set := testkeys.New(t)
	der := mpPart{name: "file", filename: "c.der", data: set.CertDER}

	pub := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	resp := pub.formUpload(der)
	require.Equal(t, http.StatusOK, resp.StatusCode, "public form: unticked by default, shown inline")
	assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
	page := body(t, resp)
	assert.Contains(t, page, "Certificate result")
	assert.Contains(t, page, "This result is not stored.")
	assert.NotContains(t, page, "/scans/")
	resp = pub.apiUpload(der)
	require.Equal(t, http.StatusOK, resp.StatusCode, "public API: save=false by default")
	var out map[string]json.RawMessage
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.NotContains(t, out, "id")
	assert.Contains(t, out, "result")
	assert.Equal(t, 0, pub.count("scans"))
	assert.Equal(t, 0, pub.count("certificates"))

	resp = pub.formUpload(der, mpPart{name: "save", data: []byte("on")})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "ticked: a permalink")
	id := strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
	sc, err := pub.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, "cert", sc.Kind)
	assert.Equal(t, "CN=upload.test", sc.Target, "the leaf subject")
	assert.Zero(t, sc.Port)
	assert.Equal(t, "done", sc.Status)
	chains, err := pub.db.ScanCertificates(context.Background(), id)
	require.NoError(t, err)
	require.Len(t, chains, 1)
	blk, _ := pem.Decode([]byte(chains[0].PEM))
	require.NotNil(t, blk)
	assert.Equal(t, set.CertDER, blk.Bytes, "the public certificate re-encoded as PEM, not the uploaded bytes")
	acts := strings.Join(pub.auditActions(), " ")
	assert.Equal(t, 2, strings.Count(acts, "upload.unsaved"))
	assert.Equal(t, 1, strings.Count(acts, "upload.saved"))

	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	resp = in.apiUpload(der)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "internal API: save=true by default")
	out = nil
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	assert.Contains(t, out, "id")
	resp = in.apiUpload(der, mpPart{name: "save", data: []byte("false")})
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, 1, in.count("scans"))
}

// Review 2 M2, D-096: uploads never get revocation checks, even with QUANTUMSSL_CHECK_REVOCATION;
// the certificate's OCSP URL is never fetched (failNet fails the test on any lookup or dial).
func TestUpload_NoRevocation(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com", "QUANTUMSSL_CHECK_REVOCATION", "true")
	require.NotNil(t, ts.s.guard.RevocationConfig(), "revocation is on for scans")
	data := fixtureBytes(t, "mldsa87.pem") // has an OCSP URL
	resp := ts.apiUpload(mpPart{name: "file", filename: "c.pem", data: data})
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var out struct {
		Result struct {
			Items []report.Item `json:"items"`
		} `json:"result"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
	require.Len(t, out.Result.Items, 1)
	assert.Nil(t, out.Result.Items[0].Revocation, "not checked")
}

// Rating guide §5: the upload is graded by the same certificate-only grade as the CLI (R15 on
// both sides of its date; the leaf-only rule: issuer missing, trust UNKNOWN, never A+).
func TestUpload_CertificateGrade(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	direct := func(name string, profile rules.Profile) string {
		b, err := certs.ParseBytes("upload", fixtureBytes(t, name), certs.ParseOptions{MaxBytes: certs.PortalMaxBytes, MaxCerts: 10, RejectPrivateKeys: true})
		require.NoError(t, err)
		_, res := ts.s.eng().GradeCert(context.Background(), "upload", b, profile, assess.Options{Now: ts.clock.Now})
		require.NotNil(t, res)
		return res.Grade + " " + res.Score.String()
	}
	upload := func(name string, profile rules.Profile) report.Item {
		resp := ts.apiUpload(mpPart{name: "file", filename: name, data: fixtureBytes(t, name)}, mpPart{name: "profile", data: []byte(profile)},
			mpPart{name: "save", data: []byte("false")})
		require.Equal(t, http.StatusOK, resp.StatusCode, name)
		var out struct {
			Result struct {
				Items []report.Item `json:"items"`
			} `json:"result"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&out))
		return out.Result.Items[0]
	}
	for _, when := range []time.Duration{0, 120 * 24 * time.Hour} { // before and after 15 March 2027 (R15)
		ts.clock.advance(when)
		for _, name := range []string{"mldsa87.pem", "mldsa87-leaf-only.pem", "p256-intermediate.pem", "p256-root.pem", "p384.pem"} {
			for _, p := range []rules.Profile{rules.CNSA2, rules.NIST} {
				it := upload(name, p)
				require.NotNil(t, it.Result, name)
				assert.Equal(t, direct(name, p), it.Result.Grade+" "+it.Result.Score.String(), "%s %s at %s", name, p, ts.clock.Now())
			}
		}
	}
	it := upload("mldsa87-leaf-only.pem", rules.CNSA2)
	require.NotNil(t, it.Trust)
	assert.Equal(t, "issuer_missing", string(it.Trust.Status))
	assert.NotEqual(t, "A+", it.Result.Grade, "never A+ without the issuer (D-040)")
}

// Upload limits (plan §12, §9.7): public anonymous uploads have their own per-IP bucket.
func TestUpload_RateLimit(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_UPLOAD_BURST", "2")
	ts.s.pubUpload = newLimiter(ts.s.cfg.Limits.PublicUpload, ts.clock.Now)
	der := mpPart{name: "file", filename: "c.der", data: testkeys.New(t).CertDER}
	assert.Equal(t, http.StatusOK, ts.formUpload(der).StatusCode)
	assert.Equal(t, http.StatusOK, ts.formUpload(der).StatusCode)
	resp := ts.formUpload(der)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.NotEmpty(t, resp.Header.Get("Retry-After"))
	assert.Contains(t, strings.Join(ts.auditActions(), " "), "ratelimit.exceeded")
}

func TestUpload_CSRF(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	body, ct := multipartBody(t, mpPart{name: "csrf", data: []byte("forged")}, mpPart{name: "file", filename: "c.der", data: testkeys.New(t).CertDER})
	resp := ts.do(req{method: http.MethodPost, path: "/certs", rawBody: body, headers: map[string]string{"Content-Type": ct}})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
}

// A key gives 422 whatever else is wrong with the body: before a malformed later part, and in
// a part cut short by a missing closing boundary.
func TestUpload_KeyBeforeMalformedPart(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t)
	key := testkeys.New(t).Keys(t)[2].Data
	const b = "XYZ"
	bodies := map[string]string{
		"then a malformed part": "--" + b + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"k\"\r\n\r\n" + string(key) +
			"\r\n--" + b + "\r\nbroken header line without colon\r\n\r\nx\r\n--" + b + "--\r\n",
		"cut short": "--" + b + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"k\"\r\n\r\n" + string(key),
	}
	for name, body := range bodies {
		resp := ts.do(req{method: http.MethodPost, path: "/api/v1/certs", rawBody: body,
			headers: map[string]string{"Content-Type": "multipart/form-data; boundary=" + b, "Authorization": "Bearer " + testOpsToken}})
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, name)
	}
	assert.Equal(t, 0, ts.count("scans"))
}

// G14: the public form offers "Create a shareable link", unticked; internal "Save to history",
// ticked.
func TestUpload_FormDefaults(t *testing.T) {
	t.Parallel()
	pub := body(t, newUploadServer(t, "QUANTUMSSL_MODE", "public").do(req{path: "/"}))
	assert.Contains(t, pub, `<input type="checkbox" id="save" name="save" value="on" aria-describedby="save-help">Create a shareable link (otherwise the certificate is not stored)</label>`)
	in := newUploadServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	page := body(t, in.do(req{path: "/", headers: bearer(testOpsToken)}))
	assert.Contains(t, page, `<input type="checkbox" id="save" name="save" value="on" checked>Save to history</label>`)
	assert.Contains(t, page, `enctype="multipart/form-data"`)
}
