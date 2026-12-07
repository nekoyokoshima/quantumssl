package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"html/template"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// tlsTarget is an in-process TLS server for www.example.com with its own test CA. It records
// the SNI of every handshake.
type tlsTarget struct {
	addr  string
	roots []byte
	mu    sync.Mutex
	snis  []string
}

func newTLSTarget(t *testing.T) *tlsTarget {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "scan test CA"},
		NotBefore: testNow.Add(-24 * time.Hour), NotAfter: testNow.Add(365 * 24 * time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	leafKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "www.example.com"},
		DNSNames: []string{"www.example.com"}, NotBefore: testNow.Add(-time.Hour), NotAfter: testNow.Add(90 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, ca, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	tt := &tlsTarget{roots: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey}},
		MinVersion:   tls.VersionTLS12,
		GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			tt.mu.Lock()
			tt.snis = append(tt.snis, h.ServerName)
			tt.mu.Unlock()
			return nil, nil
		},
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	tt.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if tc, ok := c.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}()
		}
	}()
	return tt
}

func (tt *tlsTarget) seenSNIs() []string {
	tt.mu.Lock()
	defer tt.mu.Unlock()
	return append([]string(nil), tt.snis...)
}

// netEnv is the DNS and network the guard sees: names resolve to public test addresses, and the
// inner dialer connects vetted addresses to local servers (D-093: the tables are never relaxed).
type netEnv struct {
	mu      sync.Mutex
	answers map[string][]string
	lookups []string
	routes  map[string]string // vetted "ip:port" -> local address
	dials   []string
	fail    error         // every dial fails with this
	block   chan struct{} // dials wait for this or their context
	first   chan struct{} // closed at the first dial
	once    sync.Once
	hold    chan struct{} // lookups wait for this; waiting counts them
	waiting atomic.Int64
}

func (n *netEnv) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	n.mu.Lock()
	if hold := n.hold; hold != nil {
		n.mu.Unlock()
		n.waiting.Add(1)
		<-hold
		n.mu.Lock()
	}
	defer n.mu.Unlock()
	n.lookups = append(n.lookups, host)
	list, ok := n.answers[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, Server: "192.0.2.53:53", IsNotFound: true}
	}
	var out []netip.Addr
	for _, a := range list {
		out = append(out, netip.MustParseAddr(a))
	}
	return out, nil
}

func (n *netEnv) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.dials = append(n.dials, addr)
	to, ok := n.routes[addr]
	fail, block := n.fail, n.block
	n.mu.Unlock()
	if n.first != nil {
		n.once.Do(func() { close(n.first) })
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if fail != nil {
		return nil, fail
	}
	if !ok {
		return nil, fmt.Errorf("test: no route to %s", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

func (n *netEnv) looked() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.lookups...)
}

func (n *netEnv) dialed() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.dials...)
}

type scanEnv struct {
	*testServer
	tgt  *tlsTarget
	net  *netEnv
	done chan string
}

// newScanEnv: www.example.com -> 8.8.8.8, routed to an in-process TLS server; loop.example.com
// -> 127.0.0.1 (always blocked). The workers are started.
func newScanEnv(t *testing.T, kv ...string) *scanEnv {
	t.Helper()
	return newScanEnvOpts(t, nil, kv...)
}

// newScanEnvOpts is newScanEnv with a hook to adjust the server options.
func newScanEnvOpts(t *testing.T, adjust func(*Options), kv ...string) *scanEnv {
	t.Helper()
	tgt := newTLSTarget(t)
	n := &netEnv{
		answers: map[string][]string{"www.example.com.": {"8.8.8.8"}, "alt.example.com.": {"8.8.4.4"},
			"loop.example.com.": {"127.0.0.1"}, "same-ip.example.com.": {"8.8.8.8"}},
		routes: map[string]string{"8.8.8.8:443": tgt.addr, "8.8.4.4:443": tgt.addr},
	}
	o := Options{Resolver: n, Dialer: n,
		Trust: func(to *certs.TrustOptions) {
			to.System = false
			to.Extra = append(to.Extra, certs.ExtraAnchors{Label: "scan test CA", PEM: tgt.roots})
		},
		Probe: func(po *tlsprobe.Options) {
			po.Rate, po.Concurrency, po.Timeout, po.TicketWindow = -1, 4, 5*time.Second, 100*time.Millisecond
		},
	}
	if adjust != nil {
		adjust(&o)
	}
	ts := newTestServerOpts(t, o, kv...)
	done := make(chan string, 200)
	ts.s.jobDone = done
	require.NoError(t, ts.s.Start(context.Background()))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		ts.s.Shutdown(ctx)
	})
	return &scanEnv{testServer: ts, tgt: tgt, net: n, done: done}
}

// wait blocks until the job id finishes (bounded by a context deadline, no sleeps).
func (e *scanEnv) wait(id string) *store.Scan {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		select {
		case got := <-e.done:
			if got != id {
				continue
			}
			sc, err := e.db.GetScan(context.Background(), id)
			require.NoError(e.t, err)
			return sc
		case <-ctx.Done():
			e.t.Fatalf("scan %s did not finish", id)
		}
	}
}

func (e *scanEnv) apiScan(tok string, body string) (*http.Response, string) {
	e.t.Helper()
	h := map[string]string{"Content-Type": "application/json"}
	if tok != "" {
		h["Authorization"] = "Bearer " + tok
	}
	resp := e.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", headers: h, rawBody: body})
	var out struct {
		ID string `json:"id"`
	}
	if resp.StatusCode < 300 {
		require.NoError(e.t, json.NewDecoder(resp.Body).Decode(&out))
	}
	return resp, out.ID
}

func TestScanFlow_Internal(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	resp, id := e.apiScan(testOpsToken, `{"host":"WWW.Example.com.","port":443}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	require.True(t, store.ValidID(id))
	sc := e.wait(id)
	require.Equal(t, store.StatusDone, sc.Status, sc.Error)
	assert.Equal(t, "www.example.com", sc.Target, "stored normalised")
	assert.NotEmpty(t, sc.Grade)
	assert.Equal(t, []string{"www.example.com."}, e.net.looked(), "the absolute name, resolved once")
	for _, d := range e.net.dialed() {
		require.Equal(t, "8.8.8.8:443", d, "every connection to the vetted address")
	}
	for _, sni := range e.tgt.seenSNIs() {
		require.Equal(t, "www.example.com", sni, "SNI is the typed name (review M5)")
	}

	// The API, the page, the fragment and the download.
	resp = e.do(req{path: "/api/v1/scans/" + id, headers: bearer(testOpsToken)})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var v apiScanView
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&v))
	assert.Equal(t, "done", v.Status)
	assert.Equal(t, sc.Grade, v.Grade)
	var rep struct {
		Items []struct {
			Source string `json:"source"`
		} `json:"items"`
	}
	require.NoError(t, json.Unmarshal(v.Result, &rep))
	require.Len(t, rep.Items, 1)
	assert.Equal(t, "www.example.com:443", rep.Items[0].Source)
	page := body(t, e.do(req{path: "/scans/" + id, headers: bearer(testOpsToken)}))
	assert.Contains(t, page, `<span class="badge-letter">`+template.HTMLEscapeString(sc.Grade)+`</span>`)
	st := e.do(req{path: "/scans/" + id + "/status", headers: bearer(testOpsToken)})
	assert.Equal(t, "true", st.Header.Get("HX-Refresh"))
	dl := e.do(req{path: "/scans/" + id + "/result.json", headers: bearer(testOpsToken)})
	assert.Equal(t, "application/json", dl.Header.Get("Content-Type"))
	assert.Equal(t, `attachment; filename="quantumssl-www.example.com-`+id+`.json"`, dl.Header.Get("Content-Disposition"))

	assert.Positive(t, e.count("findings"))
	assert.Positive(t, e.count("scan_certificates"))
	assert.Equal(t, 2, e.count("certificates"), "leaf and CA, stored once")
	probe, err := e.db.ProbeJSON(context.Background(), id)
	require.NoError(t, err)
	assert.NotEmpty(t, probe)
	acts := strings.Join(e.auditActions(), " ")
	assert.Contains(t, acts, "scan.create")
	assert.Contains(t, acts, "scan.done")
}

// A stored probe grades exactly like the original (G16): the derived scan's grade, score and
// findings equal a fresh probe's for the same profile.
func TestScanFlow_DerivedScanGradesLikeAFreshOne(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	_, first := e.apiScan(testOpsToken, `{"host":"www.example.com","profile":"cnsa2"}`)
	require.Equal(t, store.StatusDone, e.wait(first).Status)
	dials := len(e.net.dialed())

	resp, derived := e.apiScan(testOpsToken, `{"host":"www.example.com","profile":"nist"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	d := e.wait(derived)
	require.Equal(t, store.StatusDone, d.Status, d.Error)
	assert.Equal(t, first, d.ReuseOf)
	assert.Len(t, e.net.dialed(), dials, "a derived scan never connects")
	_, err := e.db.ProbeJSON(context.Background(), derived)
	require.ErrorIs(t, err, store.ErrNotFound, "only the probing scan stores probe evidence")

	// The same settings and profile reuse the scan: 200, the same ID, no rate-limit token.
	for range 5 {
		resp, again := e.apiScan(testOpsToken, `{"host":"www.example.com","profile":"nist"}`)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, derived, again)
	}
	// Other settings inside the window: 429 with Retry-After.
	resp, _ = e.apiScan(testOpsToken, `{"host":"www.example.com","sni":"other.example.com"}`)
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	assert.Equal(t, "600", resp.Header.Get("Retry-After"))

	// After the window and the cache TTL a fresh nist scan probes again and grades the same.
	e.clock.advance(61 * time.Minute)
	_, fresh := e.apiScan(testOpsToken, `{"host":"www.example.com","profile":"nist"}`)
	f := e.wait(fresh)
	require.Equal(t, store.StatusDone, f.Status, f.Error)
	assert.Empty(t, f.ReuseOf)
	assert.Greater(t, len(e.net.dialed()), dials)
	assert.Equal(t, f.Grade, d.Grade)
	assert.Equal(t, *f.Score, *d.Score)
	df, err := e.db.Findings(context.Background(), derived)
	require.NoError(t, err)
	ff, err := e.db.Findings(context.Background(), fresh)
	require.NoError(t, err)
	assert.Equal(t, ff, df)
}

// Probe failures are stored as fixed messages mapped from the typed error (D-093, D-096): never
// an address, the resolver or the error text.
func TestScanFlow_ErrorsHoldNoAddresses(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	e.net.mu.Lock()
	e.net.fail = &net.OpError{Op: "dial", Net: "tcp", Source: &net.TCPAddr{IP: net.ParseIP("10.9.9.9"), Port: 5000},
		Addr: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 443}, Err: syscall.ECONNREFUSED}
	e.net.mu.Unlock()
	_, id := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	sc := e.wait(id)
	require.Equal(t, store.StatusError, sc.Status)
	assert.Equal(t, "Could not connect to www.example.com:443.", sc.Error)
	resp := e.do(req{path: "/api/v1/scans/" + id, headers: bearer(testOpsToken)})
	b := body(t, resp)
	page := body(t, e.do(req{path: "/scans/" + id, headers: bearer(testOpsToken)}))
	for _, leak := range []string{"8.8.8.8", "10.9.9.9", "refused", "dial"} {
		assert.NotContains(t, b, leak)
		assert.NotContains(t, page, leak)
	}
	es, err := e.db.AuditPage(context.Background(), 0, 10)
	require.NoError(t, err)
	assert.Equal(t, "scan.error", es[0].Action)
	assert.Contains(t, es[0].Detail, "8.8.8.8", "the admins' audit keeps the detail")
}

func TestProbeMessage(t *testing.T) {
	t.Parallel()
	cases := map[tlsprobe.ErrorKind]string{
		tlsprobe.KindConnect: "Could not connect to h.example:8443.", tlsprobe.KindStartTLS: msgStartTLS,
		tlsprobe.KindConnectionLimit: msgConnLimit, tlsprobe.KindCanceled: msgTimeout, tlsprobe.KindNetwork: msgNetwork,
		tlsprobe.KindResolve: msgFailed, tlsprobe.KindInvalid: msgFailed,
	}
	for k, want := range cases {
		assert.Equal(t, want, probeMessage(&tlsprobe.Error{Kind: k, Err: errors.New("dial 192.0.2.1")}, "h.example", 8443), k)
	}
	assert.Equal(t, msgFailed, probeMessage(errors.New("x 192.0.2.1"), "h", 443))
}

// SSRF refusals: 422 with the guard's message, an audit entry with the details, no scan row.
func TestScanFlow_Refused(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	resp, _ := e.apiScan(testOpsToken, `{"host":"loop.example.com"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	b := body(t, resp)
	assert.Contains(t, b, "can never be scanned")
	assert.NotContains(t, b, "127.0.0.1")
	assert.Equal(t, 0, e.count("scans"))
	es, err := e.db.AuditPage(context.Background(), 0, 1)
	require.NoError(t, err)
	assert.Equal(t, "scan.refused_ssrf", es[0].Action)
	assert.Contains(t, es[0].Detail, "127.0.0.1")

	resp, _ = e.apiScan(testOpsToken, `{"host":"www.example.com","port":22}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "port not allowed")
	resp, _ = e.apiScan(testOpsToken, `{"host":"0x7f000001"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode)
	resp, _ = e.apiScan(testOpsToken, `{"host":"www.example.com","sni":"192.0.2.1"}`)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "SNI must be a name")
	resp, _ = e.apiScan(testOpsToken, `{"host":"www.example.com","starttls":"gopher"}`)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	resp, _ = e.apiScan(testOpsToken, `{"host":"www.example.com","profile":"fips"}`)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Equal(t, 0, e.count("scans"))
}

func TestScanFlow_Disabled(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t)
	resp, _ := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	assert.Contains(t, body(t, resp), "QUANTUMSSL_ALLOWED_TARGETS")
	assert.Empty(t, e.net.looked(), "no DNS query")
}

// Plan §7 3, §13: JSON endpoints need application/json (415 otherwise), one object with known
// fields, and API authentication (never a session cookie).
func TestScanAPI_Contract(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	post := func(ct, body string, hdr map[string]string, cookies ...*http.Cookie) int {
		h := map[string]string{"Content-Type": ct}
		for k, v := range hdr {
			h[k] = v
		}
		return e.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", headers: h, rawBody: body, cookies: cookies}).StatusCode
	}
	auth := bearer(testOpsToken)
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "", "application/jsonx"} {
		assert.Equal(t, http.StatusUnsupportedMediaType, post(ct, `{"host":"www.example.com"}`, auth), ct)
	}
	assert.Equal(t, http.StatusBadRequest, post("application/json", `{"host":"www.example.com","extra":1}`, auth))
	assert.Equal(t, http.StatusBadRequest, post("application/json", `{"host":"www.example.com"}{}`, auth))
	assert.Equal(t, http.StatusBadRequest, post("application/json", `[]`, auth))
	assert.Equal(t, http.StatusRequestEntityTooLarge, post("application/json", `{"host":"`+strings.Repeat("a", 5000)+`"}`, auth))
	assert.Equal(t, http.StatusUnauthorized, post("application/json", `{"host":"www.example.com"}`, nil))
	sc := e.login(testAdminToken)
	assert.Equal(t, http.StatusUnauthorized, post("application/json", `{"host":"www.example.com"}`, nil, sc), "no session cookies on the API")
	readTok, _ := e.addToken("reader", scopeRead)
	assert.Equal(t, http.StatusForbidden, post("application/json", `{"host":"www.example.com"}`, bearer(readTok)))
	assert.Equal(t, http.StatusAccepted, post("application/json; charset=utf-8", `{"host":"www.example.com"}`, auth))
	assert.Equal(t, http.StatusNotFound, e.do(req{path: "/api/v1/scans/notanid", headers: auth}).StatusCode)
	assert.Equal(t, http.StatusNotFound, e.do(req{path: "/api/v1/scans/" + store.NewID(), headers: auth}).StatusCode)
}

// The scan form: CSRF, 303 to the permalink, rescan.
func TestScanForm(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	field, cookies := e.formCSRF("/", req{})
	resp := e.do(req{method: http.MethodPost, path: "/scans", form: url.Values{"csrf": {"bad"}, "host": {"www.example.com"}}, cookies: cookies})
	assert.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp = e.do(req{method: http.MethodPost, path: "/scans", form: url.Values{"csrf": {field}, "host": {"www.example.com"}, "port": {"443"}, "profile": {"nist"}}, cookies: cookies})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, body(t, resp))
	id := strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
	require.True(t, store.ValidID(id))
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	page := e.do(req{path: "/scans/" + id, cookies: cookies})
	assert.Contains(t, body(t, page), `action="/scans/`+id+`/rescan"`)
	// A rescan inside the window is the same scan (G16).
	resp = e.do(req{method: http.MethodPost, path: "/scans/" + id + "/rescan", form: url.Values{"csrf": {field}}, cookies: cookies})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, "/scans/"+id, resp.Header.Get("Location"))
	resp = e.do(req{method: http.MethodPost, path: "/scans", form: url.Values{"csrf": {field}, "host": {"8.8.8.8"}}, cookies: cookies})
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "public mode: hostnames only")
	assert.Contains(t, body(t, resp), "not an IP address")
}

// G26: anonymous API lookups only with QUANTUMSSL_PUBLIC_API, under the lookup limit.
func TestScanAPI_PublicLookup(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_API", "true", "QUANTUMSSL_PUBLIC_LOOKUP_BURST", "2")
	_, id := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	e.wait(id)
	assert.Equal(t, http.StatusOK, e.do(req{path: "/api/v1/scans/" + id}).StatusCode)
	assert.Equal(t, http.StatusOK, e.do(req{path: "/api/v1/scans/" + id}).StatusCode)
	assert.Equal(t, http.StatusTooManyRequests, e.do(req{path: "/api/v1/scans/" + id}).StatusCode)
	assert.Equal(t, http.StatusOK, e.do(req{path: "/api/v1/scans/" + id, headers: bearer(testOpsToken)}).StatusCode, "tokens are not limited")

	f := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	assert.Equal(t, http.StatusUnauthorized, f.do(req{path: "/api/v1/scans/" + store.NewID()}).StatusCode, "no anonymous API without PUBLIC_API")
	resp, _ := f.apiScan("", `{"host":"www.example.com"}`)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode, "anonymous visitors cannot use the scan API")
}

// Plan §4 step 10: running scans fail with "interrupted by a restart"; queued ones are vetted
// again, and queued with the new address or failed with the refusal message.
func TestScanFlow_RestartRecovery(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	ctx := context.Background()
	mk := func(target string) *store.Scan {
		sc := &store.Scan{Kind: "tls", Target: target, Port: 443, Profile: "cnsa2", Source: "portal", SubmittedBy: "admin",
			ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: e.clock.Now(), Listed: true}
		require.NoError(t, e.db.CreateScan(ctx, sc))
		return sc
	}
	running, ok, refused := mk("www.example.com"), mk("alt.example.com"), mk("loop.example.com")
	require.NoError(t, e.db.StartScan(ctx, running.ID, e.clock.Now()))

	// A second server on the same database stands for the restarted process.
	o := Options{Resolver: e.net, Dialer: e.net, Trust: func(to *certs.TrustOptions) {
		to.System = false
		to.Extra = append(to.Extra, certs.ExtraAnchors{Label: "t", PEM: e.tgt.roots})
	}, Probe: func(po *tlsprobe.Options) { po.Rate, po.Concurrency, po.TicketWindow = -1, 4, 100*time.Millisecond }, Now: e.clock.Now}
	s2, err := New(e.s.cfg, e.db, o)
	require.NoError(t, err)
	done := make(chan string, 10)
	s2.jobDone = done
	require.NoError(t, s2.Start(ctx))
	defer s2.Shutdown(ctx)
	select {
	case got := <-done:
		require.Equal(t, ok.ID, got)
	case <-time.After(60 * time.Second):
		t.Fatal("the re-vetted scan did not run")
	}
	get := func(id string) *store.Scan {
		sc, err := e.db.GetScan(ctx, id)
		require.NoError(t, err)
		return sc
	}
	assert.Equal(t, store.StatusError, get(running.ID).Status)
	assert.Equal(t, msgRestart, get(running.ID).Error)
	assert.Equal(t, store.StatusDone, get(ok.ID).Status)
	r := get(refused.ID)
	assert.Equal(t, store.StatusError, r.Status)
	assert.Contains(t, r.Error, "can never be scanned")
	assert.NotContains(t, r.Error, "127.0.0.1")
}

// Shutdown: a running scan is cancelled after the grace period and marked "interrupted by a
// shutdown".
func TestScanFlow_Shutdown(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	e.net.mu.Lock()
	e.net.block, e.net.first = make(chan struct{}), make(chan struct{}) // dials hang until cancelled
	e.net.mu.Unlock()
	_, id := e.apiScan(testOpsToken, `{"host":"www.example.com"}`)
	select {
	case <-e.net.first: // the worker is dialing
	case <-time.After(60 * time.Second):
		t.Fatal("no dial")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // no grace: cancel the running scan at once
	e.s.Shutdown(ctx)
	sc, err := e.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, store.StatusError, sc.Status)
	assert.Equal(t, msgShutdown, sc.Error)
	assert.Equal(t, http.StatusServiceUnavailable, e.do(req{path: "/readyz"}).StatusCode, "draining")
}

// Plan §4 step 5: at most MaxQueue queued scans; the next gets 503 with Retry-After and no row.
func TestScanFlow_QueueFull(t *testing.T) {
	t.Parallel()
	answers := map[string][]string{}
	for i := range MaxQueue + 1 { // distinct destinations: the per-destination cap (D-101) is not what is tested
		answers[fmt.Sprintf("q%d.example.com.", i)] = []string{fmt.Sprintf("8.8.%d.%d", i/200, i%200+1)}
	}
	ts := newTestServerOpts(t, Options{Resolver: &netEnv{answers: answers}},
		"QUANTUMSSL_ALLOWED_TARGETS", "example.com", "QUANTUMSSL_RATE_LIMIT_USER", "1000", "QUANTUMSSL_RATE_LIMIT_IP", "1000")
	ts.s.user = newLimiter(Rate{Per: 1000, Period: time.Hour, Burst: 1000}, ts.clock.Now)
	ts.s.ip = newLimiter(Rate{Per: 1000, Period: time.Hour, Burst: 1000}, ts.clock.Now)
	for i := range MaxQueue {
		resp := ts.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: fmt.Sprintf(`{"host":"q%d.example.com"}`, i),
			headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + testOpsToken}})
		require.Equal(t, http.StatusAccepted, resp.StatusCode, i)
	}
	resp := ts.do(req{method: http.MethodPost, path: "/api/v1/scans/tls", rawBody: fmt.Sprintf(`{"host":"q%d.example.com"}`, MaxQueue),
		headers: map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + testOpsToken}})
	assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
	assert.Equal(t, "30", resp.Header.Get("Retry-After"))
	assert.Equal(t, MaxQueue, ts.count("scans"), "no row for the refused scan")
	assert.Equal(t, MaxQueue, ts.s.q.size())
}

// Plan §4 step 6, G22: one running scan per target and per destination address; a derived scan
// waits for its source.
func TestQueue_Scheduling(t *testing.T) {
	t.Parallel()
	q := newQueue()
	v := func(addr string) *ssrf.Vetted { return &ssrf.Vetted{Addr: netip.MustParseAddrPort(addr)} }
	a1 := &job{id: "a1", target: "a.example", port: 443, vetted: v("8.8.8.8:443")}
	a2 := &job{id: "a2", target: "a.example", port: 443, vetted: v("8.8.4.4:443")}
	b := &job{id: "b", target: "b.example", port: 443, vetted: v("8.8.8.8:443")} // same destination as a1
	c := &job{id: "c", target: "c.example", port: 443, vetted: v("1.1.1.1:443")}
	d := &job{id: "d", reuseOf: "a1", target: "a.example", port: 443}
	for _, j := range []*job{a1, a2, b, d, c} {
		require.NoError(t, q.add(j, true, func() error { return nil }))
	}
	ctx := context.Background()
	assert.Equal(t, "a1", q.next(ctx).id)
	assert.Equal(t, "c", q.next(ctx).id, "a2: same target; b: same destination (G22); d: source still running")
	q.done(a1)
	assert.Equal(t, "a2", q.next(ctx).id)
	assert.Equal(t, "b", q.next(ctx).id, "a1's destination is free; a2 uses another address")
	assert.Equal(t, "d", q.next(ctx).id, "the source finished")
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	assert.Nil(t, q.next(cctx), "empty queue: returns when the context ends")
}

// A derived scan copies its source's error, and fails with a fixed message when the source has
// no stored probe (for example over the size cap) (plan §4 step 2a).
func TestRun_DerivedFailures(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	ctx := context.Background()
	mk := func(reuseOf string) *store.Scan {
		sc := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: "nist", Source: "portal",
			SubmittedBy: "anonymous", ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: ts.clock.Now(),
			ReuseOf: reuseOf, Listed: true}
		require.NoError(t, ts.db.CreateScan(ctx, sc))
		return sc
	}
	failed := mk("")
	require.NoError(t, ts.db.FailScan(ctx, failed.ID, "Could not connect to www.example.com:443.", ts.clock.Now()))
	d1 := mk(failed.ID)
	ts.s.run(&job{id: d1.ID, target: "www.example.com", port: 443, profile: "nist", submittedBy: "anonymous", reuseOf: failed.ID})
	got, err := ts.db.GetScan(ctx, d1.ID)
	require.NoError(t, err)
	assert.Equal(t, store.StatusError, got.Status)
	assert.Equal(t, "Could not connect to www.example.com:443.", got.Error, "the source's error is copied")

	noProbe := mk("")
	require.NoError(t, ts.db.StartScan(ctx, noProbe.ID, ts.clock.Now()))
	require.NoError(t, ts.db.FinishScan(ctx, noProbe.ID, &store.Outcome{ResultJSON: []byte(`{}`), FinishedAt: ts.clock.Now()}))
	d2 := mk(noProbe.ID)
	ts.s.run(&job{id: d2.ID, target: "www.example.com", port: 443, profile: "nist", submittedBy: "anonymous", reuseOf: noProbe.ID})
	got, err = ts.db.GetScan(ctx, d2.ID)
	require.NoError(t, err)
	assert.Equal(t, msgNoProbe, got.Error)

	d3 := mk("")
	ts.s.run(&job{id: d3.ID, target: "www.example.com", port: 443, profile: "nist", submittedBy: "anonymous", reuseOf: store.NewID()})
	got, err = ts.db.GetScan(ctx, d3.ID)
	require.NoError(t, err)
	assert.Equal(t, msgNoProbe, got.Error, "a missing source")
	assert.Equal(t, 3, strings.Count(strings.Join(ts.auditActions(), " "), "scan.error"))
}

// Plan §4 order (D-096): parse → TargetCheck (opt-out) → window → rate limit → vet → queue. An
// opted-out host gets no stored result from the window, no derived scan, spends no rate-limit
// token and creates no queue entry or row.
func TestScanFlow_OptOutRunsBeforeTheWindow(t *testing.T) {
	t.Parallel()
	var optedOut atomic.Bool
	optOut := func(_ context.Context, h ssrf.Host, _ int) error {
		if optedOut.Load() && h.Name == "www.example.com" {
			return &ssrf.RefusedError{Reason: ssrf.ReasonTargetCheck, Detail: "opt-out list"}
		}
		return nil
	}
	e := newScanEnvOpts(t, func(o *Options) { o.TargetCheck = optOut }, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_SCAN_BURST", "2")
	field, cookies := e.formCSRF("/", req{})
	submit := func(host, profile string) *http.Response {
		return e.do(req{method: http.MethodPost, path: "/scans", cookies: cookies,
			form: url.Values{"csrf": {field}, "host": {host}, "profile": {profile}}})
	}
	resp := submit("www.example.com", "cnsa2") // token 1 of 2
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	first := strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
	require.Equal(t, store.StatusDone, e.wait(first).Status)
	dials, rows := len(e.net.dialed()), e.count("scans")

	optedOut.Store(true)
	for _, profile := range []string{"cnsa2", "cnsa2", "nist", "nist"} {
		resp := submit("www.example.com", profile)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "%s: refused, not the stored scan and not a derived one", profile)
		assert.Empty(t, resp.Header.Get("Location"))
	}
	apiResp, _ := e.apiScan(testOpsToken, `{"host":"www.example.com","profile":"cnsa2"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, apiResp.StatusCode, "the API too: no 200 with the stored scan")
	assert.Equal(t, rows, e.count("scans"), "no new row")
	assert.Equal(t, 0, e.s.q.size(), "no queue entry")
	assert.Len(t, e.net.dialed(), dials, "no connection")
	assert.Equal(t, 5, strings.Count(strings.Join(e.auditActions(), " "), "scan.refused_target"))

	resp = submit("alt.example.com", "cnsa2") // token 2: the refusals spent none
	require.Equal(t, http.StatusSeeOther, resp.StatusCode, "the second token is still there")
	assert.Equal(t, http.StatusTooManyRequests, submit("same-ip.example.com", "cnsa2").StatusCode, "and now the burst is used up")
}

// D-101 (review M2): queued plus running scans per anonymous client (/64 or IPv4, and /48) and
// per destination are capped; finishing a job frees its slots; restart recovery is not capped.
func TestQueue_Caps(t *testing.T) {
	t.Parallel()
	q := newQueue()
	n := 0
	add := func(client, client48, dest string) error {
		n++
		j := &job{id: fmt.Sprintf("j%d", n), target: fmt.Sprintf("t%d.example", n), port: 443, client: client, client48: client48}
		if dest != "" {
			j.vetted = &ssrf.Vetted{Addr: netip.MustParseAddrPort(dest)}
		}
		return q.add(j, true, func() error { return nil })
	}
	for i := range MaxPerClient {
		require.NoError(t, add("c1", "n1", fmt.Sprintf("8.8.8.%d:443", i+1)))
	}
	assert.ErrorIs(t, add("c1", "n1", "8.8.8.99:443"), ErrClientCap, "/64 cap")
	for i := range MaxPerClient48 - MaxPerClient {
		require.NoError(t, add(fmt.Sprintf("c%d", 10+i), "n1", fmt.Sprintf("8.8.9.%d:443", i+1)))
	}
	assert.ErrorIs(t, add("c99", "n1", "8.8.10.1:443"), ErrClientCap, "/48 cap")
	for i := range MaxPerDest {
		require.NoError(t, add("", "", "1.1.1.1:443"), i)
	}
	assert.ErrorIs(t, add("", "", "1.1.1.1:443"), ErrDestCap)
	assert.NoError(t, add("", "", "1.1.1.1:8443"), "another port is another destination")

	j := q.next(context.Background())
	require.NotNil(t, j)
	q.done(j)
	if j.client == "c1" {
		assert.NoError(t, add("c1", "n1", "8.8.8.98:443"), "a finished job frees its slots")
	}
	assert.NoError(t, q.add(&job{id: "recovered", target: "r.example", port: 443, client: "c1", client48: "n1",
		vetted: &ssrf.Vetted{Addr: netip.MustParseAddrPort("1.1.1.1:443")}}, false, func() error { return nil }), "recovery is not capped")
}
