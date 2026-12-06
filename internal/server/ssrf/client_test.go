package ssrf

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rewriteDialer connects vetted public addresses to local test servers. It records every dial,
// and refuses any address it has no mapping for, so a test sees exactly where the client went.
type rewriteDialer struct {
	mu    sync.Mutex
	to    map[string]string // vetted "ip:port" -> local listener
	dials []string
}

func (d *rewriteDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	d.dials = append(d.dials, network+" "+addr)
	local, ok := d.to[addr]
	d.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("test: no server for %s", addr)
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, local)
}

func (d *rewriteDialer) all() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.dials...)
}

// fetchEnv is a guard whose HTTP client reaches one local server as http://ca.example.com,
// http://ca2.example.com ... (vetted as public addresses).
type fetchEnv struct {
	g   *Guard
	c   *http.Client
	d   *rewriteDialer
	res *fakeResolver
	mux *http.ServeMux
}

func newFetchEnv(t *testing.T, m Mode, o Options) *fetchEnv {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	local := srv.Listener.Addr().String()
	res := testResolver()
	res.answers["ca.example.com."] = []string{"1.1.1.1"}
	res.answers["ca2.example.com."] = []string{"1.0.0.1"}
	res.answers["dual.ca.example.com."] = []string{"1.1.1.1", "10.0.0.5"}
	d := &rewriteDialer{to: map[string]string{"1.1.1.1:80": local, "1.0.0.1:80": local, "8.8.8.8:80": local}}
	// Revocation is on in internal mode; public mode cannot enable it (D-093).
	p, err := NewPolicy(Config{Mode: m, AllowedTargets: "only-for-scans.example", CheckRevocation: m == Internal})
	require.NoError(t, err)
	o.Resolver, o.Dialer = res, d
	g := New(p, o)
	return &fetchEnv{g: g, c: g.HTTPClient(), d: d, res: res, mux: mux}
}

func (e *fetchEnv) get(t *testing.T, raw string) (string, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, raw, nil)
	require.NoError(t, err)
	resp, err := e.c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestHTTPClient_Fetches(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.mux.HandleFunc("/crl", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "crl") })
	body, err := e.get(t, "http://CA.example.com/crl")
	require.NoError(t, err)
	assert.Equal(t, "crl", body)
	// The target allowlist does not apply to revocation URLs (plan §11), the address rules do.
	assert.Equal(t, []string{"tcp 1.1.1.1:80"}, e.d.all())
	assert.Equal(t, []string{"ip ca.example.com."}, e.res.lookups())
}

func TestHTTPClient_Settings(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	assert.Nil(t, e.c.Jar, "no cookies")
	assert.Equal(t, FetchTimeout, e.c.Timeout)
	gt, ok := e.c.Transport.(*guardedTransport)
	require.True(t, ok)
	tr, ok := gt.next.(*http.Transport)
	require.True(t, ok)
	assert.Nil(t, tr.Proxy, "no proxy from the environment")
	assert.True(t, tr.DisableKeepAlives, "no connection reuse")
	assert.True(t, tr.DisableCompression)
}

// No proxy from the environment: with HTTP_PROXY and HTTPS_PROXY set, the client still dials
// the vetted address of the URL's host, never the proxy. (Not parallel: t.Setenv.)
func TestHTTPClient_IgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://8.8.8.8:80")
	t.Setenv("HTTPS_PROXY", "http://8.8.8.8:80")
	t.Setenv("http_proxy", "http://8.8.8.8:80")
	t.Setenv("NO_PROXY", "")
	e := newFetchEnv(t, Internal, Options{})
	e.mux.HandleFunc("/x", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/x", r.RequestURI, "a proxy request would carry the absolute URL")
	})
	_, err := e.get(t, "http://ca.example.com/x")
	require.NoError(t, err)
	assert.Equal(t, []string{"tcp 1.1.1.1:80"}, e.d.all())
}

// No connection reuse: each request (and each redirect hop) is a new, vetted connection.
func TestHTTPClient_NoKeepAlive(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.mux.HandleFunc("/a", func(http.ResponseWriter, *http.Request) {})
	for range 3 {
		_, err := e.get(t, "http://ca.example.com/a")
		require.NoError(t, err)
	}
	assert.Len(t, e.d.all(), 3)
	assert.Len(t, e.res.lookups(), 3)
}

func TestHTTPClient_Redirects(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.mux.HandleFunc("/hop/", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("to")
		http.Redirect(w, r, next, http.StatusFound)
	})
	e.mux.HandleFunc("/end", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "end") })
	chain := func(n int) string {
		u := "http://ca2.example.com/end"
		for i := range n {
			host := "ca.example.com"
			if i%2 == 1 {
				host = "ca2.example.com"
			}
			u = "http://" + host + "/hop/?to=" + url.QueryEscape(u)
		}
		return u
	}
	body, err := e.get(t, chain(MaxRedirects))
	require.NoError(t, err, "three redirects are allowed")
	assert.Equal(t, "end", body)
	assert.Len(t, e.d.all(), MaxRedirects+1, "every hop is a new dial")
	assert.Len(t, e.res.lookups(), MaxRedirects+1, "every hop is resolved and vetted")

	_, err = e.get(t, chain(MaxRedirects+1))
	assertRefused(t, err, ReasonTooManyHops)

	refused := []struct {
		to   string
		want Reason
		ip   string
	}{
		{"http://169.254.169.254/latest/meta-data/", ReasonBlockedAddr, "169.254.169.254"},
		{"http://[fd00:ec2::254]/", ReasonBlockedAddr, "fd00:ec2::254"},
		{"http://127.0.0.1/", ReasonBlockedAddr, "127.0.0.1"},
		{"http://[::ffff:127.0.0.1]/", ReasonBlockedAddr, "127.0.0.1"},
		{"http://localhost/", ReasonBlockedName, ""},
		{"http://LOCALHOST./", ReasonBlockedName, ""},
		{"http://metadata.google.internal/", ReasonBlockedName, ""},
		{"http://loop.example.com/", ReasonBlockedAddr, "127.0.0.1"},
		{"http://private.example.com/", ReasonBlockedAddr, "10.0.0.5"},
		{"http://dual.ca.example.com/", ReasonBlockedAddr, "10.0.0.5"},
		{"http://2130706433/", ReasonInvalidHost, ""},
		{"http://0x7f.1/", ReasonInvalidHost, ""},
		{"http://ca.example.com:22/", ReasonURL, ""},
		{"http://ca.example.com:8080/", ReasonURL, ""},
		{"https://ca.example.com:8443/", ReasonURL, ""},
		{"ftp://ca.example.com/", ReasonURL, ""},
		{"gopher://ca.example.com/", ReasonURL, ""},
		{"file:///etc/passwd", ReasonURL, ""},
		{"http://user:pass@ca.example.com/", ReasonURL, ""},
	}
	for _, r := range refused {
		_, err := e.get(t, "http://ca.example.com/hop/?to="+url.QueryEscape(r.to))
		require.Error(t, err, r.to)
		var re *RefusedError
		require.ErrorAs(t, err, &re, r.to)
		assert.Equal(t, r.want, re.Reason, "%s: %s", r.to, re.Detail)
		if r.ip != "" {
			assert.NotContains(t, re.Error(), r.ip, r.to)
			assert.Contains(t, re.Detail, r.ip, r.to)
		}
	}
	for _, d := range e.d.all() {
		assert.Contains(t, []string{"tcp 1.1.1.1:80", "tcp 1.0.0.1:80"}, d, "only vetted public addresses are dialed")
	}
}

// URLs are checked before any connection: scheme, user info, port.
func TestHTTPClient_RefusesURLsBeforeDialing(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	for _, raw := range []string{
		"https://ca.example.com:8443/", "http://ca.example.com:22/", "http://user@ca.example.com/",
		"http://user:pw@ca.example.com/", "HTTP://u:p@ca.example.com/", "ftp://ca.example.com/", "http:///x",
	} {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		_, err = e.c.Do(&http.Request{Method: http.MethodGet, URL: u, Header: http.Header{}})
		require.Error(t, err, raw)
	}
	assert.Empty(t, e.d.all())
	assert.Empty(t, e.res.lookups())
	require.NoError(t, CheckURL(mustURL(t, "https://ca.example.com:443/x")))
	require.NoError(t, CheckURL(mustURL(t, "http://ca.example.com:80/x")))
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	require.NoError(t, err)
	return u
}

// Public mode never fetches (revocation cannot be enabled there, D-093; review 2 L1). The hop
// rules still give G21's single message and refuse special-use names, as defence in depth.
func TestHTTPClient_PublicMode(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Public, Options{})
	assert.Nil(t, e.g.RevocationConfig())
	for _, raw := range []string{"http://ca.example.com/", "http://private.example.com/"} {
		_, err := e.get(t, raw)
		assertRefused(t, err, ReasonRevocation)
	}
	for _, host := range []string{"private.example.com:80", "nx.example.com:80", "loop.example.com:443"} {
		_, err := e.g.dialURLHost(context.Background(), "tcp", host)
		r := assertRefused(t, err, ReasonUnresolvable)
		assert.Equal(t, NotResolvableMessage, r.Error())
	}
	for _, host := range []string{"x.test:80", "intranet:80"} {
		_, err := e.g.dialURLHost(context.Background(), "tcp", host)
		assertRefused(t, err, ReasonBlockedName)
	}
	assert.Empty(t, e.d.all())
}

// RevocationConfig is the only way to build revocation settings (review 2 L1, M2; D-094): nil
// when revocation is off or scans are disabled, else the guarded client.
func TestRevocationConfig(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		cfg Config
		on  bool
	}{
		{Config{Mode: Internal, AllowedTargets: "example.com", CheckRevocation: true}, true},
		{Config{Mode: Internal, AllowedTargets: "example.com"}, false},
		{Config{Mode: Internal, CheckRevocation: true}, false}, // scans disabled
		{Config{Mode: Public}, false},
	} {
		p, err := NewPolicy(c.cfg)
		require.NoError(t, err)
		g := New(p, Options{Resolver: testResolver(), Dialer: failDialer{t}})
		rc := g.RevocationConfig()
		if !c.on {
			assert.Nil(t, rc, "%+v", c.cfg)
			_, err := g.HTTPClient().Get("http://ca.example.com/")
			assertRefused(t, err, ReasonRevocation)
			continue
		}
		require.NotNil(t, rc)
		require.NotNil(t, rc.Client)
		assert.False(t, rc.OneMessage)
		_, ok := rc.Client.Transport.(*guardedTransport)
		assert.True(t, ok, "the guarded client")
	}
}

// Review 2 M2: a private revocation host must be inside an allowlist CIDR; a suffix match is not
// enough, and public revocation hosts need no allowlist entry.
func TestHTTPClient_PrivateNeedsAllowlistCIDR(t *testing.T) {
	t.Parallel()
	p, err := NewPolicy(Config{Mode: Internal, AllowedTargets: "example.com,10.20.0.0/16", AllowPrivate: true, CheckRevocation: true})
	require.NoError(t, err)
	d := &rewriteDialer{to: map[string]string{}}
	res := testResolver()
	res.answers["ca.intranet.example.com."] = []string{"10.20.0.9"}
	g := New(p, Options{Resolver: res, Dialer: d})
	for host, want := range map[string]Reason{
		"private.example.com:80": ReasonPrivateAddr, // 10.0.0.5: suffix matches, CIDR does not
		"10.99.0.1:443":          ReasonPrivateAddr,
	} {
		_, err := g.dialURLHost(context.Background(), "tcp", host)
		assertRefused(t, err, want)
	}
	assert.Empty(t, d.all())
	for _, host := range []string{"ca.intranet.example.com:80", "10.20.0.1:80", "www.example.com:80"} {
		_, err := g.dialURLHost(context.Background(), "tcp", host)
		require.Error(t, err) // the test dialer has no server: the dial was attempted
		assert.False(t, IsRefused(err), host)
	}
	assert.Equal(t, []string{"tcp 10.20.0.9:80", "tcp 10.20.0.1:80", "tcp 8.8.8.8:80"}, d.all())
}

// At most MaxFetches fetches at once across the guard; a slot is freed when the body is closed.
func TestHTTPClient_ConcurrencyLimit(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{MaxFetches: 1})
	e.mux.HandleFunc("/a", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "a") })
	first, err := e.c.Get("http://ca.example.com/a")
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ca.example.com/a", nil)
	require.NoError(t, err)
	_, err = e.c.Do(req)
	require.ErrorIs(t, err, context.DeadlineExceeded, "the second fetch waits for the slot")

	require.NoError(t, first.Body.Close())
	require.NoError(t, first.Body.Close(), "closing twice frees the slot once")
	body, err := e.get(t, "http://ca.example.com/a")
	require.NoError(t, err)
	assert.Equal(t, "a", body)
	body, err = e.get(t, "http://ca.example.com/a")
	require.NoError(t, err, "the slot is free again after the body is read and closed")
	assert.Equal(t, "a", body)
}

// A failed round trip frees its slot.
func TestHTTPClient_FailureFreesSlot(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{MaxFetches: 1})
	e.d.to = map[string]string{} // every dial fails
	for range 3 {
		_, err := e.get(t, "http://ca.example.com/a")
		require.Error(t, err)
		assert.False(t, IsRefused(err))
	}
}

func TestDialURLHost(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	for _, c := range []struct{ network, addr string }{
		{"udp", "ca.example.com:80"}, {"tcp", "ca.example.com:8080"}, {"tcp", "ca.example.com"}, {"unix", "/tmp/x"},
	} {
		_, err := e.g.dialURLHost(context.Background(), c.network, c.addr)
		assertRefused(t, err, ReasonURL)
	}
	_, err := e.g.dialURLHost(context.Background(), "tcp", "exa mple.com:80")
	assertRefused(t, err, ReasonInvalidHost)
	conn, err := e.g.dialURLHost(context.Background(), "tcp4", "ca.example.com:80")
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	assert.Equal(t, []string{"tcp 1.1.1.1:80"}, e.d.all())
}

// Refusals during a fetch are reported to the context's sink (the server audits them as
// revocation.refused_ssrf): dial refusals, refused URLs and refused redirects.
func TestHTTPClient_RefusalSink(t *testing.T) {
	t.Parallel()
	e := newFetchEnv(t, Internal, Options{})
	e.mux.HandleFunc("/hop/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("to"), http.StatusFound)
	})
	var mu sync.Mutex
	var got []Reason
	ctx := WithRefusalSink(context.Background(), func(r *RefusedError) {
		mu.Lock()
		got = append(got, r.Reason)
		mu.Unlock()
	})
	for _, raw := range []string{
		"http://loop.example.com/", "http://ca.example.com:8080/",
		"http://ca.example.com/hop/?to=" + url.QueryEscape("ftp://ca.example.com/"),
		"http://ca.example.com/hop/?to=" + url.QueryEscape("http://169.254.169.254/"),
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		require.NoError(t, err)
		_, err = e.c.Do(req)
		require.Error(t, err)
	}
	assert.Equal(t, []Reason{ReasonBlockedAddr, ReasonURL, ReasonURL, ReasonBlockedAddr}, got)
	_, err := e.c.Get("http://loop.example.com/") // no sink: nothing to report, no panic
	require.Error(t, err)
}
