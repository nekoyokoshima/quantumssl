package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

var testNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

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

// syncBuffer is a log sink safe for concurrent writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type testServer struct {
	t     *testing.T
	s     *Server
	h     http.Handler
	db    *store.DB
	dir   string
	clock *fakeClock
	logs  *syncBuffer
	host  string // the Host of test requests
}

// newTestServer builds a server from environment pairs (the admin token is added in token mode
// unless given) on a temporary database, a fake clock and a captured log.
func newTestServer(t *testing.T, kv ...string) *testServer {
	t.Helper()
	return newTestServerOpts(t, Options{}, kv...)
}

// newTestServerOpts is newTestServer with server options (resolver, dialer, trust, probe).
func newTestServerOpts(t *testing.T, o Options, kv ...string) *testServer {
	t.Helper()
	pairs := append([]string(nil), kv...)
	if !hasKey(pairs, "QUANTUMSSL_AUTH_MODE") || valueOf(pairs, "QUANTUMSSL_AUTH_MODE") == "token" {
		if !hasKey(pairs, "QUANTUMSSL_ADMIN_TOKEN") {
			pairs = append(pairs, "QUANTUMSSL_ADMIN_TOKEN", testAdminToken)
		}
	}
	if !hasKey(pairs, "QUANTUMSSL_DOWNLOADS_DIR") { // an empty folder: no startup warning in the logs
		pairs = append(pairs, "QUANTUMSSL_DOWNLOADS_DIR", t.TempDir())
	}
	if valueOf(pairs, "QUANTUMSSL_MODE") == "public" { // required in public mode (D-101)
		if !hasKey(pairs, "QUANTUMSSL_PUBLIC_HOSTNAME") {
			pairs = append(pairs, "QUANTUMSSL_PUBLIC_HOSTNAME", "portal.example")
		}
		if !hasKey(pairs, "QUANTUMSSL_PAGES_DIR") { // required in public mode (D-144)
			pairs = append(pairs, "QUANTUMSSL_PAGES_DIR", testPages)
		}
		if !hasKey(pairs, "QUANTUMSSL_ADMIN_CIDRS") {
			pairs = append(pairs, "QUANTUMSSL_ADMIN_CIDRS", "any")
		}
	}
	cfg, _, err := LoadConfig(env(pairs...), Overrides{})
	require.NoError(t, err)
	clock := &fakeClock{now: testNow}
	dir := t.TempDir()
	db, err := store.Open(context.Background(), dir, store.Options{Now: clock.Now})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	logs := &syncBuffer{}
	o.Now, o.Logger = clock.Now, slog.New(slog.NewJSONHandler(logs, nil))
	if o.Trust == nil {
		o.Trust = func(to *certs.TrustOptions) { to.System = false }
	}
	s, err := New(cfg, db, o)
	require.NoError(t, err)
	ts := &testServer{t: t, s: s, h: s.Handler(), db: db, dir: dir, clock: clock, logs: logs, host: "portal.example"}
	if cfg.AuthMode == AuthNone {
		ts.host = "localhost" // none mode answers only to loopback names (D-101)
	}
	ts.addOpsToken()
	return ts
}

// testOpsToken is a stored token with every scope: the tests' ordinary API credential. The
// bootstrap admin token works as a Bearer token only on /admin (D-101, review L1).
const testOpsToken = "qssl_test-ops-token-0123456789abcdefghijklmnopqrstu" // #nosec G101 -- test value

func (ts *testServer) addOpsToken() {
	ts.t.Helper()
	st := &store.Token{ID: store.NewID(), Name: "ops", Hash: hashOf(testOpsToken), Scopes: AllScopes, CreatedBy: "test", CreatedAt: ts.clock.Now()}
	require.NoError(ts.t, ts.db.CreateToken(context.Background(), st))
}

func hasKey(kv []string, k string) bool {
	for i := 0; i < len(kv); i += 2 {
		if kv[i] == k {
			return true
		}
	}
	return false
}

func valueOf(kv []string, k string) string {
	for i := 0; i < len(kv); i += 2 {
		if kv[i] == k {
			return kv[i+1]
		}
	}
	return ""
}

// req describes one request.
type req struct {
	method, path string
	form         url.Values
	remote       string // RemoteAddr; default 198.51.100.7:40000
	headers      map[string]string
	cookies      []*http.Cookie
	rawBody      string // a request body as is (the API)
	https        bool   // r.TLS set
}

func (ts *testServer) do(q req) *http.Response {
	ts.t.Helper()
	var body io.Reader
	if q.form != nil {
		body = strings.NewReader(q.form.Encode())
	} else if q.rawBody != "" {
		body = strings.NewReader(q.rawBody)
	}
	if q.method == "" {
		q.method = http.MethodGet
	}
	host := ts.host
	if host == "" {
		host = "portal.example"
	}
	r := httptest.NewRequest(q.method, "http://"+host+q.path, body)
	if q.form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.RemoteAddr = q.remote
	if r.RemoteAddr == "" {
		r.RemoteAddr = "198.51.100.7:40000"
	}
	if q.https {
		r.TLS = &tls.ConnectionState{}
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

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return string(b)
}

func cookieNamed(resp *http.Response, name string) *http.Cookie {
	for _, c := range resp.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var csrfFieldRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

// formCSRF fetches a page and returns its CSRF field and the cookies it set.
func (ts *testServer) formCSRF(path string, q req) (string, []*http.Cookie) {
	ts.t.Helper()
	q.path = path
	resp := ts.do(q)
	b := body(ts.t, resp)
	m := csrfFieldRE.FindStringSubmatch(b)
	require.NotNil(ts.t, m, "no csrf field on %s:\n%s", path, b)
	return m[1], resp.Cookies()
}

// login logs in with tok and returns the session cookie.
func (ts *testServer) login(tok string) *http.Cookie {
	ts.t.Helper()
	field, cookies := ts.formCSRF("/login", req{})
	resp := ts.do(req{method: http.MethodPost, path: "/login", form: url.Values{"csrf": {field}, "token": {tok}}, cookies: cookies})
	require.Equal(ts.t, http.StatusSeeOther, resp.StatusCode, body(ts.t, resp))
	c := cookieNamed(resp, "quantumssl_session")
	require.NotNil(ts.t, c)
	return c
}

// count runs SELECT COUNT(*) on a table of the test database (a separate read-only handle).
func (ts *testServer) count(table string) int {
	ts.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(ts.dir, store.FileName)+"?_pragma=query_only(1)")
	require.NoError(ts.t, err)
	defer db.Close()
	var n int
	require.NoError(ts.t, db.QueryRow("SELECT COUNT(*) FROM "+table).Scan(&n)) // #nosec G202 -- test-only fixed table names
	return n
}

// exec runs a statement on the test database through a separate connection (tests only).
func (ts *testServer) exec(q string, args ...any) {
	ts.t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(ts.dir, store.FileName)+"?_pragma=busy_timeout(5000)")
	require.NoError(ts.t, err)
	defer db.Close()
	_, err = db.Exec(q, args...)
	require.NoError(ts.t, err)
}

func (ts *testServer) auditActions() []string {
	ts.t.Helper()
	es, err := ts.db.AuditPage(context.Background(), 0, 1000)
	require.NoError(ts.t, err)
	var out []string
	for i := len(es) - 1; i >= 0; i-- {
		out = append(out, es[i].Action)
	}
	return out
}

// testPages are the pages of a made-up operator.
const testPages = "testdata/pages"
