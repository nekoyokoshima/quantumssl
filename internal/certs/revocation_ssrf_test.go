package certs_test

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/algo"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
)

// SSRF review (2026-12-05) of the revocation fetches the portal routes through its guarded
// client (plan §11, A5; D-093). The review's findings H1, H2, M2 and L5 are fixed; each test
// names the finding it proves.

func checker(t *testing.T, c certs.RevocationConfig) *certs.RevocationChecker {
	t.Helper()
	rc, err := certs.NewRevocationChecker(c)
	require.NoError(t, err)
	return rc
}

// recordTransport records every request and fails it with err, without touching the network.
type recordTransport struct {
	mu   sync.Mutex
	reqs []string // "METHOD URL"
	err  error
}

func (rt *recordTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.reqs = append(rt.reqs, r.Method+" "+r.URL.String())
	rt.mu.Unlock()
	if rt.err != nil {
		return nil, rt.err
	}
	return nil, errors.New("recordTransport: no network")
}

func (rt *recordTransport) count() int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return len(rt.reqs)
}

// Every revocation request goes through the injected client: OCSP by POST, CRL by GET, nothing
// else. The guard can therefore enforce its rules in that client's transport.
func TestRevocation_OnlyTheInjectedClientFetches(t *testing.T) {
	t.Parallel()
	rt := &recordTransport{}
	p := newPKI(t, "http://ocsp.example/o", "http://crl.example/c.crl")
	p.assess(t, &http.Client{Transport: rt})
	assert.Equal(t, []string{"POST http://ocsp.example/o", "GET http://crl.example/c.crl"}, rt.reqs)
}

// Finding H1: there is no default client. Revocation without a client is refused.
func TestRevocation_RequiresClient(t *testing.T) {
	t.Parallel()
	_, err := certs.NewRevocationChecker(certs.RevocationConfig{})
	require.ErrorIs(t, err, certs.ErrNoRevocationClient)
	// A checker built without the constructor has no client either: nothing is fetched.
	p := newPKI(t, "http://ocsp.example/o", "")
	b, err := certs.ParseBytes("rev.pem", p.pemData, cliOpts)
	require.NoError(t, err)
	a, err := certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Now: fixedClock,
		Revocation: &certs.RevocationChecker{}})
	require.NoError(t, err)
	assert.False(t, a.Revocation.Checked)
	assert.Contains(t, a.Revocation.Detail, "not checked")
}

// URLs that are not absolute http(s) URLs with a host are skipped before any request.
func TestRevocation_SkipsUnsafeSchemes(t *testing.T) {
	t.Parallel()
	urls := []string{
		"gopher://169.254.169.254/_x", "ftp://ocsp.example/", "file:///etc/passwd", "data:text/plain,x",
		"javascript:alert(1)", "dict://127.0.0.1:11211/", "ldap://ocsp.example/", "http:///no-host",
		"//no-scheme.example/", "ocsp.example/relative", "", "http://[::1", "http://%41/",
	}
	p := newPKIURLs(t, urls, urls)
	a := p.assess(t, &http.Client{Transport: failTransport{t}})
	assert.Contains(t, a.Revocation.Detail, "skipped non-HTTP URL")
	assert.NotContains(t, a.Revocation.Detail, "169.254", "the detail is a reason class")
}

// Uppercase schemes are normalised by net/url and fetched like http (no bypass, no surprise).
func TestRevocation_UppercaseSchemeIsHTTP(t *testing.T) {
	t.Parallel()
	rt := &recordTransport{}
	p := newPKI(t, "HTTP://OCSP.EXAMPLE/o", "")
	p.assess(t, &http.Client{Transport: rt})
	require.Len(t, rt.reqs, 1)
	assert.True(t, strings.HasPrefix(rt.reqs[0], "POST http://OCSP.EXAMPLE/o"), rt.reqs[0])
}

// Finding H2: at most 2 URLs per certificate (A5).
func TestRevocation_URLsPerCertificateAreLimited(t *testing.T) {
	t.Parallel()
	var urls []string
	for i := range 10 {
		urls = append(urls, fmt.Sprintf("http://victim.example/%d", i))
	}
	rt := &recordTransport{}
	a := newPKIURLs(t, urls, urls).assess(t, &http.Client{Transport: rt})
	assert.Equal(t, certs.DefaultURLsPerCertificate, rt.count())
	assert.Contains(t, a.Revocation.Detail, "further URLs not tried (at most 2 per certificate)")
}

// Finding H2: the per-scan budget is shared by every assessment that uses one checker (the
// chains of one endpoint; internal/assess makes one checker per grading).
func TestRevocation_PerScanBudgetAcrossChains(t *testing.T) {
	t.Parallel()
	rt := &recordTransport{}
	rc := checker(t, certs.RevocationConfig{Client: &http.Client{Transport: rt}})
	p := newPKI(t, "http://ocsp.example/o", "http://crl.example/c")
	b, err := certs.ParseBytes("rev.pem", p.pemData, cliOpts)
	require.NoError(t, err)
	var last *certs.Assessment
	for range 6 {
		last, err = certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Now: fixedClock, Revocation: rc})
		require.NoError(t, err)
	}
	assert.Equal(t, certs.DefaultURLsPerScan, rt.count())
	assert.Contains(t, last.Revocation.Detail, "URL limit for this scan reached (8)")
}

// fakeClock is the budget clock of a revocation checker (spec/TESTING.md §6: no real clock).
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// slowTransport stands in for a fetch that takes `took` on the budget clock and then times
// out. It records the time each request was given (its context deadline).
type slowTransport struct {
	clock *fakeClock
	took  time.Duration
	mu    sync.Mutex
	given []time.Duration
}

func (s *slowTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	dl, ok := r.Context().Deadline()
	if !ok {
		return nil, errors.New("no deadline")
	}
	s.mu.Lock()
	s.given = append(s.given, time.Until(dl))
	s.mu.Unlock()
	s.clock.advance(s.took)
	return nil, context.DeadlineExceeded
}

// Finding H2: one total budget covers every fetch of an assessment (A5: 20 s by default), on
// an injected clock, counted from the first fetch. Build #12 failed when this test used the wall
// clock; it no longer waits or depends on timing.
func TestRevocation_TotalDeadline(t *testing.T) {
	t.Parallel()
	clock := &fakeClock{now: testNow}
	st := &slowTransport{clock: clock, took: 12 * time.Second}
	rc := checker(t, certs.RevocationConfig{Client: &http.Client{Transport: st}, Now: clock.Now})
	p := newPKI(t, "http://ocsp.example/o", "http://crl.example/c")
	b, err := certs.ParseBytes("rev.pem", p.pemData, cliOpts)
	require.NoError(t, err)
	clock.advance(time.Hour) // time before the first fetch does not count
	assessOnce := func() *certs.Assessment {
		a, err := certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Now: fixedClock, Revocation: rc})
		require.NoError(t, err)
		return a
	}
	a := assessOnce()
	assert.Equal(t, algo.Unknown, a.Revocation.Revoked)
	assert.Equal(t, "OCSP: timed out; CRL: timed out", a.Revocation.Detail, "12 s, then the 8 s left")
	a = assessOnce()
	assert.Equal(t, "time limit for revocation checks reached", a.Revocation.Detail)
	require.Len(t, st.given, 2)
	assert.LessOrEqual(t, st.given[0], certs.DefaultRevocationTotal, "the first fetch gets the whole budget at most")
	assert.LessOrEqual(t, st.given[1], 8*time.Second, "the second gets what is left")
}

// Finding M2: transport errors are mapped to reason classes; no address, port, host or resolver
// reaches the user-visible detail (A2).
func TestRevocation_DetailHidesAddresses(t *testing.T) {
	t.Parallel()
	rt := &recordTransport{err: &net.OpError{Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 80}, Err: syscall.ECONNREFUSED}}
	p := newPKI(t, "http://a.b/", "")
	a := p.assess(t, &http.Client{Transport: rt})
	assert.NotContains(t, a.Revocation.Detail, "10.0.0.5")
	assert.Equal(t, "OCSP: connection failed", a.Revocation.Detail)
}

// policyErr stands in for an ssrf.RefusedError (certs cannot import the server packages).
type policyErr struct{}

func (policyErr) Error() string         { return "refused: 169.254.169.254 is blocked" }
func (policyErr) RefusedByPolicy() bool { return true }

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout to 10.0.0.9:80" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestRevocation_ReasonClasses(t *testing.T) {
	t.Parallel()
	cases := []struct {
		err  error
		want string
	}{
		{policyErr{}, "OCSP: refused by the address policy"},
		{fmt.Errorf("wrapped: %w", policyErr{}), "OCSP: refused by the address policy"},
		{context.DeadlineExceeded, "OCSP: timed out"},
		{timeoutErr{}, "OCSP: timed out"},
		{&net.DNSError{Err: "no such host", Name: "a.b", Server: "192.0.2.53:53", IsNotFound: true}, "OCSP: DNS lookup failed"},
		{errors.New("dial tcp [fd00::1]:80: connect: no route to host"), "OCSP: connection failed"},
	}
	for _, c := range cases {
		a := newPKI(t, "http://a.b/", "").assess(t, &http.Client{Transport: &recordTransport{err: c.err}})
		assert.Equal(t, c.want, a.Revocation.Detail, "%v", c.err)
	}
}

// Policy refusals are kept for the audit log (plan §11 revocation.refused_ssrf), not shown.
func TestRevocation_RefusalsForAudit(t *testing.T) {
	t.Parallel()
	rc := checker(t, certs.RevocationConfig{Client: &http.Client{Transport: &recordTransport{err: policyErr{}}}})
	p := newPKI(t, "http://a.b/", "http://c.d/")
	b, err := certs.ParseBytes("rev.pem", p.pemData, cliOpts)
	require.NoError(t, err)
	_, err = certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Now: fixedClock, Revocation: rc})
	require.NoError(t, err)
	refusals := rc.Refusals()
	require.Len(t, refusals, 2)
	assert.Contains(t, refusals[0].Error(), "169.254.169.254", "the audit copy keeps the detail")
}

// Public mode (G21): one message for every failure.
func TestRevocation_OneMessage(t *testing.T) {
	t.Parallel()
	for _, err := range []error{policyErr{}, &net.DNSError{Err: "no such host", Name: "a.b", IsNotFound: true}, context.DeadlineExceeded} {
		rc := checker(t, certs.RevocationConfig{Client: &http.Client{Transport: &recordTransport{err: err}}, OneMessage: true})
		p := newPKI(t, "http://a.b/", "http://c.d/")
		b, perr := certs.ParseBytes("rev.pem", p.pemData, cliOpts)
		require.NoError(t, perr)
		a, aerr := certs.Assess(context.Background(), b, certs.Options{Rules: testRules(t), Trust: testTrust(t), Now: fixedClock, Revocation: rc})
		require.NoError(t, aerr)
		assert.Equal(t, certs.OneRevocationMessage, a.Revocation.Detail)
	}
}

// Finding L5: URLs with user info are skipped (Go would send them as Basic credentials).
func TestRevocation_RefusesUserinfo(t *testing.T) {
	t.Parallel()
	p := newPKI(t, "http://user:pass@ocsp.example/", "http://user@crl.example/")
	a := p.assess(t, &http.Client{Transport: failTransport{t}})
	assert.Equal(t, "OCSP: skipped URL with user information; CRL: skipped URL with user information", a.Revocation.Detail)
	assert.NotContains(t, a.Revocation.Detail, "pass")
}

// A5: only application/ocsp-response for OCSP, and DER or PEM CRL types for CRLs.
func TestRevocation_ContentTypes(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, ocspType, crlType string
		ocsp, crl, pemCRL       bool
		want                    algo.Tri
		detail                  string
	}{
		{"OCSP as HTML", "text/html", "", true, false, false, algo.Unknown, "OCSP: unexpected content type"},
		{"OCSP without type", "-", "", true, false, false, algo.Unknown, "OCSP: unexpected content type"},
		{"OCSP with parameters", "application/ocsp-response; charset=binary", "", true, false, false, algo.No, "good"},
		{"OCSP malformed type", "application/ocsp-response; =", "", true, false, false, algo.Unknown, "OCSP: unexpected content type"},
		{"CRL as JSON", "", "application/json", false, true, false, algo.Unknown, "CRL: unexpected content type"},
		{"CRL as text", "", "text/plain", false, true, false, algo.Unknown, "CRL: unexpected content type"},
		{"CRL pkix-crl", "", "application/pkix-crl", false, true, false, algo.No, "not listed"},
		{"CRL without type", "", "-", false, true, false, algo.No, "not listed"},
		{"CRL octet-stream", "", "application/octet-stream", false, true, false, algo.No, "not listed"},
		{"CRL as PEM", "", "application/x-pem-file", false, true, true, algo.No, "not listed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			var p *pki
			inner := &server{ocspStatus: 0}
			hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				inner.ServeHTTP(rec, r)
				body := rec.Body.Bytes()
				if c.pemCRL {
					body = pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: body})
				}
				typ := c.crlType
				if strings.HasPrefix(r.URL.Path, "/ocsp") {
					typ = c.ocspType
				}
				if typ == "-" {
					w.Header()["Content-Type"] = nil // no header, and no sniffing
				} else {
					w.Header().Set("Content-Type", typ)
				}
				_, _ = w.Write(body)
			}))
			t.Cleanup(hs.Close)
			var ou, cu string
			if c.ocsp {
				ou = hs.URL + "/ocsp"
			}
			if c.crl {
				cu = hs.URL + "/crl"
			}
			p = newPKI(t, ou, cu)
			inner.p = p
			a := p.assess(t, hs.Client())
			assert.Equal(t, c.want, a.Revocation.Revoked, a.Revocation.Detail)
			assert.Equal(t, c.detail, a.Revocation.Detail)
		})
	}
}

// HTTP errors and bad bodies are reason classes too.
func TestRevocation_ResponseClasses(t *testing.T) {
	t.Parallel()
	notFound := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(notFound.Close)
	a := newPKI(t, notFound.URL+"/ocsp", "").assess(t, notFound.Client())
	assert.Equal(t, "OCSP: HTTP status 404", a.Revocation.Detail)

	junk := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/ocsp") {
			w.Header().Set("Content-Type", "application/ocsp-response")
		} else {
			w.Header().Set("Content-Type", "application/pkix-crl")
		}
		_, _ = w.Write([]byte("not DER"))
	}))
	t.Cleanup(junk.Close)
	a = newPKI(t, junk.URL+"/ocsp", junk.URL+"/crl").assess(t, junk.Client())
	assert.Equal(t, "OCSP: response could not be parsed or verified; CRL: response could not be parsed", a.Revocation.Detail)
}

// A CRL signed by another key does not verify.
func TestRevocation_CRLWrongSigner(t *testing.T) {
	t.Parallel()
	other := newPKI(t, "", "")
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
			ThisUpdate: testNow.Add(-time.Hour), NextUpdate: testNow.Add(time.Hour)}, other.ca, other.caKey)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(crl)
	}))
	t.Cleanup(hs.Close)
	a := newPKI(t, "", hs.URL+"/crl").assess(t, hs.Client())
	assert.Equal(t, "CRL: CRL signature does not verify", a.Revocation.Detail)
}
