package server

// Whole-server security review 3 (2026-12-05): tests that prove findings. Each one failed
// before its t.Skip was added; remove the skip together with the fix.

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/testkeys"
)

// doHost sends a request with a chosen Host header (the req helper always uses portal.example).
func (ts *testServer) doHost(host string, q req) *http.Response {
	ts.t.Helper()
	var body *strings.Reader
	if q.form != nil {
		body = strings.NewReader(q.form.Encode())
	} else {
		body = strings.NewReader(q.rawBody)
	}
	if q.method == "" {
		q.method = http.MethodGet
	}
	r := httptest.NewRequest(q.method, "http://"+host+q.path, body)
	if q.form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.RemoteAddr = q.remote
	if r.RemoteAddr == "" {
		r.RemoteAddr = "127.0.0.1:50000"
	}
	for k, v := range q.headers {
		r.Header.Set(k, v)
	}
	for _, c := range q.cookies {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	ts.h.ServeHTTP(w, r)
	return w.Result()
}

// M1: the client address is the right-most X-Forwarded-For entry that is not inside a trusted
// range. With Cloudflare's published ranges trusted (SPEC §12.1), a client whose own address
// is a Cloudflare address (a Cloudflare Worker's subrequest arrives with the Worker egress
// address 2a06:98c0:3600::103 as the visitor) is skipped as if it were a proxy hop, and the
// entry the client wrote to its left becomes "the client". That forges QUANTUMSSL_ADMIN_CIDRS and
// every per-IP bucket. The walk should trust only as many entries as there are proxy hops.
func TestReview3_XFFClientInsideTrustedRangeForgesAddress(t *testing.T) {
	t.Parallel()
	// The fix (D-101): the direct peer (NPM) is QUANTUMSSL_TRUSTED_PROXIES, Cloudflare's ranges are
	// QUANTUMSSL_TRUSTED_EDGE, trusted for exactly one hop.
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_TRUSTED_PROXIES", "172.18.0.0/16",
		"QUANTUMSSL_TRUSTED_EDGE", strings.Join(cloudflareRanges, ","), "QUANTUMSSL_ADMIN_CIDRS", "203.0.113.0/24")
	npm := "172.18.0.5:41000"
	// Worker wrote "203.0.113.9"; Cloudflare appended the Worker's egress address; NPM appended
	// the Cloudflare edge that connected to it.
	xff := "203.0.113.9, 2a06:98c0:3600::103, 104.16.5.6"
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = npm
	r.Header.Set("X-Forwarded-For", xff)
	assert.Equal(t, "2a06:98c0:3600::103", ts.s.clientIP(r).String(), "the Worker is the client")

	resp := ts.do(req{path: "/admin", remote: npm, headers: map[string]string{"X-Forwarded-For": xff}})
	assert.Equal(t, http.StatusNotFound, resp.StatusCode, "ADMIN_CIDRS opened by a forged entry")

	// The same trick gives a fresh rate-limit bucket per request.
	keys := map[string]bool{}
	for i := range 5 {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = npm
		r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d, 2a06:98c0:3600::103, 104.16.5.6", i+1))
		keys[rateKey(ts.s.clientIP(r))] = true
	}
	assert.Len(t, keys, 1, "one Worker, one bucket")
}

// M2: the queue (100) is global and first come, first served, and G22 runs one scan per
// destination address at a time. Anonymous visitors holding one IPv6 /48 (34 of its /64s, 3
// scans each at the default burst) fill the queue with wildcard names that resolve to one
// address they control; one scan runs (a tarpit keeps it up to the 5-minute deadline), three
// workers sit idle, and every other visitor gets 503 for hours.
func TestReview3_QueueFilledThroughOneDestination(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	block, first := make(chan struct{}), make(chan struct{})
	e.net.mu.Lock()
	e.net.block, e.net.first = block, first
	for i := range MaxQueue + 1 {
		e.net.answers[fmt.Sprintf("t%d.wild.example.net.", i)] = []string{"8.8.8.8"}
	}
	e.net.mu.Unlock()
	t.Cleanup(func() { // runs before the env's Shutdown
		e.net.mu.Lock()
		e.net.fail = errors.New("test over")
		e.net.mu.Unlock()
		close(block)
	})
	field, cookies := e.formCSRF("/", req{})
	submit := func(remote, host string) *http.Response {
		return e.do(req{method: http.MethodPost, path: "/scans", remote: remote, cookies: cookies,
			form: url.Values{"csrf": {field}, "host": {host}}})
	}
	// The fix (D-101): queued plus running scans are capped per destination (5) and per
	// anonymous client (/64: 5, /48: 15), so the attacker cannot fill the queue.
	accepted := 0
	for i := range MaxQueue + 1 {
		remote := fmt.Sprintf("[2001:db8:42:%x::1]:40000", i/3) // 34 /64s of one /48
		resp := submit(remote, fmt.Sprintf("t%d.wild.example.net", i))
		if resp.StatusCode == http.StatusSeeOther {
			accepted++
			if accepted == 1 {
				select { // the first scan is running (blocked in its dial) before the rest queue
				case <-first:
				case <-time.After(30 * time.Second):
					t.Fatal("the first scan did not start")
				}
			}
			continue
		}
		require.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "attacker scan %d", i)
	}
	assert.Equal(t, MaxPerDest, accepted, "one destination: at most MaxPerDest queued or running")
	assert.Less(t, e.s.q.size(), MaxQueue)
	resp := submit("198.51.100.200:40000", "alt.example.com") // another destination, another client
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "a visitor is not refused")

	// Spread over many destinations, one /48 is held to MaxPerClient48 queued or running.
	e.net.mu.Lock()
	for i := range 40 {
		e.net.answers[fmt.Sprintf("d%d.wild.example.net.", i)] = []string{fmt.Sprintf("8.8.%d.%d", 10+i/200, i%200+1)}
	}
	e.net.mu.Unlock()
	spread := 0
	for i := range 40 {
		if submit(fmt.Sprintf("[2001:db8:42:%x::1]:40000", 100+i/3), fmt.Sprintf("d%d.wild.example.net", i)).StatusCode == http.StatusSeeOther {
			spread++
		}
	}
	assert.LessOrEqual(t, accepted+spread, MaxPerClient48, "one /48 in all")
}

// M3: no Host header check. In internal none mode (A6: loopback only, every visitor has every
// scope) a web page that rebinds its own name to 127.0.0.1 is same-origin with the portal:
// http.CrossOriginProtection compares Origin with Host, and the CSRF cookie is set for the
// attacker's name. The page reads /admin, then creates an admin token.
func TestReview3_NoneModeAcceptsAnyHost(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080")
	host := "rebind.attacker.example:8080"
	same := map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "http://" + host}
	page := ts.doHost(host, req{path: "/admin", headers: same})
	b := body(t, page)
	m := csrfFieldRE.FindStringSubmatch(b)
	if m == nil || page.StatusCode != http.StatusOK {
		return // refused: the property holds
	}
	resp := ts.doHost(host, req{method: http.MethodPost, path: "/admin/tokens", headers: same, cookies: page.Cookies(),
		form: url.Values{"csrf": {m[1]}, "name": {"rebound"}, "scope": {"admin"}}})
	assert.NotEqual(t, http.StatusOK, resp.StatusCode, "a rebinding page created a token")
	assert.Equal(t, 0, ts.count("tokens"))
}

// L1: Bearer tokens are checked on every route with no rate limit and no audit, so the login
// form's 10-a-minute limit (G12) and QUANTUMSSL_ADMIN_CIDRS (which hides only the gated paths) do
// not slow down guessing the bootstrap admin token: any public path answers 401 or 200.
func TestReview3_BearerGuessingNotRateLimited(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_CIDRS", "203.0.113.0/24")
	limited := false
	for i := range 30 {
		resp := ts.do(req{path: "/static/app.css", headers: bearer(fmt.Sprintf("guess-%02d-%s", i, strings.Repeat("x", 32)))})
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = true
			break
		}
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	}
	assert.True(t, limited, "30 wrong tokens from one address, no 429")
}

// L2: sessions created with the bootstrap admin token have no token_id, so nothing revokes them
// when the operator rotates QUANTUMSSL_ADMIN_TOKEN (for example after a leak): they stay valid for
// up to 12 hours on the restarted server.
func TestReview3_BootstrapSessionSurvivesTokenRotation(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	c := ts.login(testAdminToken)
	cfg, _, err := LoadConfig(env("QUANTUMSSL_ADMIN_TOKEN", "rotated-admin-token-ABCDEFGHIJKLMNOPQRSTUVWXYZ"), Overrides{})
	require.NoError(t, err)
	s2, err := New(cfg, ts.db, Options{Now: ts.clock.Now, Logger: ts.s.log, Trust: func(to *certs.TrustOptions) { to.System = false }})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodGet, "http://portal.example/admin", nil)
	r.RemoteAddr = "198.51.100.7:40000"
	r.AddCookie(c)
	w := httptest.NewRecorder()
	s2.Handler().ServeHTTP(w, r)
	assert.Equal(t, http.StatusSeeOther, w.Code, "the old admin token's session still opens /admin")
}

// L3: the private-key check misses a key that follows a PEM certificate without PEM armour (bare
// base64 or raw DER). ContainsPrivateKey tries bare base64 on the whole input only, and the PEM
// parser ignores the trailing bytes, so the upload is graded instead of refused (SPEC §9.3:
// "reject any file containing a private key"; plan §5 G15: no false negatives). Only parsed
// certificates are ever stored, so the key itself is not stored.
func TestReview3_KeyAfterPEMCertificateNotRefused(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	set := testkeys.New(t)
	p8, err := x509.MarshalPKCS8PrivateKey(set.EC)
	require.NoError(t, err)
	cases := map[string][]byte{
		"bare base64 PKCS#8 after a PEM certificate": append(append([]byte{}, set.CertPEM...), base64.StdEncoding.EncodeToString(p8)+"\n"...),
		"DER PKCS#8 after a PEM certificate":         append(append([]byte{}, set.CertPEM...), p8...),
	}
	for name, data := range cases {
		assert.True(t, certs.ContainsPrivateKey(data), "%s: not detected", name)
		resp := ts.apiUpload(mpPart{name: "file", filename: "upload.pem", data: data})
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "%s: %s", name, body(t, resp))
	}
}

// L4: the wait for an upload slot (4 at once) is bounded only by the client's connection: the
// 5 s budget starts after a slot is taken. A timed-out parse keeps its slot until it ends, and
// every waiting request holds its read body (up to 1 MiB) meanwhile.
func TestReview3_UploadSlotWaitUnbounded(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public")
	for range maxUploadsAtOne {
		ts.s.uploads <- struct{}{}
	}
	t.Cleanup(func() {
		for range maxUploadsAtOne {
			<-ts.s.uploads
		}
	})
	b, ct := multipartBody(t, mpPart{name: "file", filename: "c.pem", data: testkeys.New(t).CertPEM})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := httptest.NewRequest(http.MethodPost, "http://portal.example/api/v1/certs", strings.NewReader(b)).WithContext(ctx)
	r.Header.Set("Content-Type", ct)
	r.Header.Set("Authorization", "Bearer "+testOpsToken)
	r.RemoteAddr = "198.51.100.7:40000"
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { ts.h.ServeHTTP(w, r); close(done) }()
	select {
	case <-done:
		assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	case <-time.After(uploadTimeout + 2*time.Second):
		cancel()
		<-done
		t.Error("the upload waited for a slot past the 5 s budget")
	}
}

// L5: restart recovery vets every queued scan again, one after another, inside Start, which
// serve calls before it listens. Names served by a slow authoritative DNS (each lookup up to the
// 10 s resolve timeout) keep the portal from listening for up to 100 x 10 s.
func TestReview3_RestartRecoveryBlocksStart(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	ctx := context.Background()
	for i := range 3 {
		sc := &store.Scan{Kind: "tls", Target: fmt.Sprintf("s%d.example.com", i), Port: 443, Profile: "cnsa2", Source: "portal",
			SubmittedBy: "admin", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(), Listed: true}
		require.NoError(t, ts.db.CreateScan(ctx, sc))
	}
	res := &slowResolver{started: make(chan struct{}), release: make(chan struct{})}
	s2, err := New(ts.s.cfg, ts.db, Options{Now: ts.clock.Now, Logger: ts.s.log, Resolver: res, Dialer: refuseDialer{},
		Trust: func(to *certs.TrustOptions) { to.System = false }})
	require.NoError(t, err)
	started := make(chan error, 1)
	go func() { started <- s2.Start(ctx) }()
	<-res.started
	var returned bool
	select {
	case err := <-started:
		require.NoError(t, err)
		returned = true
	case <-time.After(2 * time.Second):
	}
	close(res.release)
	if !returned {
		require.NoError(t, <-started)
	}
	s2.Shutdown(ctx)
	assert.True(t, returned, "Start waited for DNS before the portal could listen")
}

type slowResolver struct {
	once             sync.Once
	started, release chan struct{}
}

func (s *slowResolver) LookupNetIP(ctx context.Context, _, _ string) ([]netip.Addr, error) {
	s.once.Do(func() { close(s.started) })
	select {
	case <-s.release:
	case <-ctx.Done():
	}
	return nil, errors.New("test: no such host") // the scans fail; nothing is ever dialed
}

// refuseDialer never connects (the tests must not touch the network).
type refuseDialer struct{}

func (refuseDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	return nil, errors.New("test: no network")
}

// L6: QUANTUMSSL_PROXY_USER_HEADER is read with Header.Get, the first value. A reverse proxy that
// appends its own value instead of replacing the client's (several values, or a second header
// line) makes the client's value the user, including a QUANTUMSSL_PROXY_ADMINS name. Several
// values should be refused. In internal mode there is no startup warning about it (G19 warns in
// public mode only).
func TestReview3_ProxyHeaderFirstValueWins(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16", "QUANTUMSSL_PROXY_ADMINS", "root")
	r := httptest.NewRequest(http.MethodGet, "http://portal.example/admin", nil)
	r.RemoteAddr = "10.0.0.2:5000"
	r.Header["X-User"] = []string{"root", "alice"} // the client's line, then the proxy's
	w := httptest.NewRecorder()
	ts.h.ServeHTTP(w, r)
	assert.NotEqual(t, http.StatusOK, w.Code, "the client-written value made the request an admin")
}

// L7 (D-101, owner's decision): public mode refuses to start without QUANTUMSSL_ADMIN_CIDRS; the
// explicit value "any" starts with a warning (and an audit entry at start).
func TestReview3_PublicModeWarnsWithoutAdminCIDRs(t *testing.T) {
	t.Parallel()
	_, _, err := LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16"), Overrides{})
	require.ErrorContains(t, err, "QUANTUMSSL_ADMIN_CIDRS is required in public mode")
	c, warnings, err := LoadConfig(env("QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_TOKEN", testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME", "quantumssl.eu",
		"QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16", "QUANTUMSSL_ADMIN_CIDRS", "ANY", "QUANTUMSSL_PAGES_DIR", testPages), Overrides{})
	require.NoError(t, err)
	assert.True(t, c.AdminAny)
	assert.Contains(t, strings.Join(warnings, "\n"), "QUANTUMSSL_ADMIN_CIDRS=any")
}
