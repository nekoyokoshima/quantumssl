//go:build e2e

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Portal end to end (plan §15 e2e), against testenv S1 (127.0.0.1:44301, testenv/README.md:
// cnsa2 A 89). Run with the testenv up:
//
//	make testenv-up && go test -tags e2e -run TestE2E ./internal/server
//
// The guard is never relaxed (D-093): an injected resolver maps the test name to a public
// address, and the injected inner dialer connects that vetted address to the testenv. S1's
// certificate names localhost, so the scans set SNI localhost.

const s1 = "127.0.0.1:44301"

// e2eNet resolves e2e names to public addresses and dials them on the testenv.
type e2eNet struct {
	names  map[string]string // absolute name -> address
	routes map[string]string // vetted ip:port -> testenv address
	mu     *sync.Mutex       // guards routes when a test changes them; nil when they never change
	dials  *atomic.Int64     // connections made, when counted
}

// route changes where a vetted address goes (the second scan of a target reaches another server).
func (n e2eNet) route(from, to string) {
	n.mu.Lock()
	n.routes[from] = to
	n.mu.Unlock()
}

func (n e2eNet) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	a, ok := n.names[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return []netip.Addr{netip.MustParseAddr(a)}, nil
}

func (n e2eNet) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if n.mu != nil {
		n.mu.Lock()
	}
	to, ok := n.routes[addr]
	if n.mu != nil {
		n.mu.Unlock()
	}
	if n.dials != nil {
		n.dials.Add(1)
	}
	if !ok {
		return nil, errors.New("e2e: no route to " + addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, to)
}

// e2eServer is the real http.Server on a random loopback port with a temporary database.
type e2eServer struct {
	t    *testing.T
	base string
	s    *Server
	db   *store.DB
	done chan string
	c    *http.Client
}

func startE2E(t *testing.T, environ []string, n e2eNet, adjust ...func(*Options)) *e2eServer {
	t.Helper()
	if c, err := net.DialTimeout("tcp", s1, 2*time.Second); err != nil {
		t.Skipf("testenv S1 is not up (%v): run make testenv-up", err)
	} else {
		_ = c.Close()
	}
	cfg, _, err := LoadConfig(environ, Overrides{DataDir: t.TempDir()})
	require.NoError(t, err)
	db, err := store.Open(context.Background(), cfg.DataDir, store.Options{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	roots, err := os.ReadFile(filepath.Join("..", "..", "testenv", "pki", "roots.pem"))
	require.NoError(t, err)
	o := Options{Resolver: n, Dialer: n, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil)),
		Trust: func(to *certs.TrustOptions) {
			to.System = false
			to.Extra = append(to.Extra, certs.ExtraAnchors{Label: "testenv roots", PEM: roots})
		}}
	for _, f := range adjust {
		f(&o)
	}
	s, err := New(cfg, db, o)
	require.NoError(t, err)
	done := make(chan string, 20)
	s.jobDone = done
	require.NoError(t, s.Start(context.Background()))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	hs := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = hs.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = hs.Shutdown(ctx)
		s.Shutdown(ctx)
	})
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	c := &http.Client{Jar: jar, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &e2eServer{t: t, base: "http://" + ln.Addr().String(), s: s, db: db, done: done, c: c}
}

func (e *e2eServer) req(method, path, ct, body string, hdr map[string]string) *http.Response {
	e.t.Helper()
	r, err := http.NewRequest(method, e.base+path, strings.NewReader(body))
	require.NoError(e.t, err)
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := e.c.Do(r)
	require.NoError(e.t, err)
	e.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func readAll(t *testing.T, r *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	return string(b)
}

// wait blocks until the scan finishes, bounded by a context deadline (no sleeps).
func (e *e2eServer) wait(id string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for {
		select {
		case got := <-e.done:
			if got == id {
				return
			}
		case <-ctx.Done():
			e.t.Fatalf("scan %s did not finish", id)
		}
	}
}

func TestE2E_Internal(t *testing.T) {
	n := e2eNet{names: map[string]string{"e2e.example.com.": "8.8.8.8", "loop.example.com.": "127.0.0.1"},
		routes: map[string]string{"8.8.8.8:44301": s1}}
	e := startE2E(t, []string{"QUANTUMSSL_ADMIN_TOKEN=" + testAdminToken, "QUANTUMSSL_ALLOWED_TARGETS=e2e.example.com",
		"QUANTUMSSL_ALLOWED_PORTS=44301"}, n)
	admin := map[string]string{"Authorization": "Bearer " + testAdminToken} // the bootstrap token works on /admin (D-101)

	// A token created with the admin token (the admin page, Bearer: no CSRF).
	resp := e.req(http.MethodPost, "/admin/tokens", "application/x-www-form-urlencoded", url.Values{"name": {"e2e"}, "scope": {"read", "scan"}}.Encode(), admin)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	tok := regexp.MustCompile(`<code class="token token-box">(qssl_[A-Za-z0-9_-]{43})</code>`).FindStringSubmatch(readAll(t, resp))
	require.NotNil(t, tok)
	user := map[string]string{"Authorization": "Bearer " + tok[1]}

	resp = e.req(http.MethodPost, "/api/v1/scans/tls", "application/json", `{"host":"e2e.example.com","port":44301,"sni":"localhost","profile":"cnsa2"}`, user)
	raw := readAll(t, resp)
	require.Equal(t, http.StatusAccepted, resp.StatusCode, raw)
	var created map[string]string
	require.NoError(t, json.Unmarshal([]byte(raw), &created))
	id := created["id"]
	e.wait(id)

	resp = e.req(http.MethodGet, "/api/v1/scans/"+id, "", "", user)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var v apiScanView
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&v))
	require.Equal(t, "done", v.Status, v.Error)
	assert.Equal(t, "A", v.Grade, "testenv/README.md S1 cnsa2")
	sc, err := e.db.GetScan(context.Background(), id)
	require.NoError(t, err)
	assert.Equal(t, int64(890000), *sc.Score, "89 points")
	assert.Equal(t, "token:e2e", sc.SubmittedBy)
	assert.NotEmpty(t, sc.ToolVersion)
	assert.NotEmpty(t, sc.RulesVersion)
	assert.NotEmpty(t, sc.RatingVersion)
	f, err := e.db.Findings(context.Background(), id)
	require.NoError(t, err)
	assert.NotEmpty(t, f)
	chains, err := e.db.ScanCertificates(context.Background(), id)
	require.NoError(t, err)
	assert.NotEmpty(t, chains)
	page := readAll(t, e.req(http.MethodGet, "/scans/"+id, "", "", user))
	assert.Contains(t, page, `<span class="badge-letter">A</span>`)
	assert.Contains(t, page, "Target: <bdi>e2e.example.com:44301</bdi> (<bdi>8.8.8.8:44301</bdi>), SNI <bdi>localhost</bdi>")

	// A certificate upload and its page.
	pemData, err := os.ReadFile(filepath.Join("..", "certs", "testdata", "certs", "mldsa87.pem"))
	require.NoError(t, err)
	body, ct := multipartBody(t, mpPart{name: "file", filename: "c.pem", data: pemData}, mpPart{name: "save", data: []byte("true")})
	resp = e.req(http.MethodPost, "/api/v1/certs", ct, body, user)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	var up map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&up))
	page = readAll(t, e.req(http.MethodGet, "/scans/"+up["id"].(string), "", "", user))
	assert.Contains(t, page, "certificate-only grade")

	// Loopback stays refused: the tables are never relaxed.
	for _, host := range []string{"127.0.0.1", "loop.example.com"} {
		resp = e.req(http.MethodPost, "/api/v1/scans/tls", "application/json", `{"host":"`+host+`","port":44301}`, user)
		assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, host)
	}
}

func TestE2E_Public(t *testing.T) {
	n := e2eNet{names: map[string]string{"e2e.example.com.": "8.8.8.8"}, routes: map[string]string{"8.8.8.8:443": s1}}
	e := startE2E(t, []string{"QUANTUMSSL_MODE=public", "QUANTUMSSL_PAGES_DIR=" + testPages, "QUANTUMSSL_ADMIN_TOKEN=" + testAdminToken, "QUANTUMSSL_PUBLIC_HOSTNAME=127.0.0.1",
		"QUANTUMSSL_ADMIN_CIDRS=127.0.0.0/8"}, n)

	home := e.req(http.MethodGet, "/", "", "", nil)
	require.Equal(t, http.StatusOK, home.StatusCode)
	field := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(readAll(t, home))
	require.NotNil(t, field)
	form := url.Values{"csrf": {field[1]}, "host": {"e2e.example.com"}, "sni": {"localhost"}, "profile": {"cnsa2"}}.Encode()
	resp := e.req(http.MethodPost, "/scans", "application/x-www-form-urlencoded", form, nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	loc := resp.Header.Get("Location")
	id := strings.TrimPrefix(loc, "/scans/")
	require.True(t, store.ValidID(id))
	page := readAll(t, e.req(http.MethodGet, loc, "", "", nil))
	assert.True(t, strings.Contains(page, "hx-get") || strings.Contains(page, `class="badge-letter"`), "waiting or done")
	e.wait(id)
	page = readAll(t, e.req(http.MethodGet, loc, "", "", nil))
	assert.Contains(t, page, `<span class="badge-letter">A</span>`)
	assert.Contains(t, page, `id="scan-record"`, "recent.js record")

	// Inside the window the same request is the same scan.
	resp = e.req(http.MethodPost, "/scans", "application/x-www-form-urlencoded", form, nil)
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	assert.Equal(t, loc, resp.Header.Get("Location"))

	resp = e.req(http.MethodGet, "/admin", "", "", nil)
	assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "admin refuses the anonymous visitor")
	assert.Equal(t, "/login", resp.Header.Get("Location"))
}
