package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/web"
)

var wantHeaders = map[string]string{
	"Content-Security-Policy":      "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; manifest-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", // font-src: plan 3c G48
	"X-Content-Type-Options":       "nosniff",
	"Referrer-Policy":              "no-referrer",
	"X-Frame-Options":              "DENY",
	"Cross-Origin-Opener-Policy":   "same-origin",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), interest-cohort=()",
}

// Plan §9: every response gets the headers, on pages, errors, the API and static assets.
func TestSecurityHeaders(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	cases := []struct {
		q     req
		cache string
	}{
		{req{path: "/login"}, "no-store"},
		{req{path: "/", headers: bearer(testOpsToken)}, "no-store"},
		{req{path: "/nope"}, "no-store"},
		{req{path: "/api/v1/nope", headers: bearer(testOpsToken)}, "no-store"},
		{req{path: "/", headers: bearer("qssl_bad")}, "no-store"},
		{req{path: "/healthz"}, "no-store"},
		{req{path: "/static/app.css"}, "public, max-age=3600"},
	}
	for _, c := range cases {
		resp := ts.do(c.q)
		for k, v := range wantHeaders {
			assert.Equal(t, v, resp.Header.Get(k), "%s %s", c.q.path, k)
		}
		assert.Equal(t, c.cache, resp.Header.Get("Cache-Control"), c.q.path)
		assert.Empty(t, resp.Header.Get("Strict-Transport-Security"), "no HSTS over plain HTTP")
		assert.Len(t, resp.Header.Get("X-Request-Id"), 16)
	}
	resp := ts.do(req{path: "/login", https: true})
	assert.Equal(t, "max-age=31536000", resp.Header.Get("Strict-Transport-Security"))

	resp = ts.do(req{path: "/api/v1/nope", headers: bearer(testOpsToken)})
	assert.Equal(t, http.StatusNotFound, resp.StatusCode)
	assert.Equal(t, "application/json", resp.Header.Get("Content-Type"))
	var e map[string]string
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&e))
	assert.NotEmpty(t, e["error"])

	assert.Equal(t, http.StatusNotFound, ts.do(req{path: "/static/"}).StatusCode, "no directory listing")
	assert.Equal(t, http.StatusNotFound, ts.do(req{path: "/static/nope.js"}).StatusCode)
}

// Plan §9: templates have no inline script, style attribute or event handler.
func TestTemplatesHaveNoInlineCode(t *testing.T) {
	t.Parallel()
	bad := regexp.MustCompile(`(?i)<script(\s[^>]*)?>[^<]|<script(?:[^>]*)>\s*</script>|\sstyle\s*=|<style|\son[a-z]+\s*=|javascript:`)
	names, err := fs.Glob(web.Templates, "templates/*.html")
	require.NoError(t, err)
	require.NotEmpty(t, names)
	for _, n := range names {
		b, err := fs.ReadFile(web.Templates, n)
		require.NoError(t, err)
		for _, m := range bad.FindAllString(string(b), -1) {
			if strings.Contains(strings.ToLower(m), "<script") && strings.Contains(m, " src=") {
				continue // external script files are allowed
			}
			t.Errorf("%s: inline code %q", n, m)
		}
	}
	assert.NotEmpty(t, bad.FindString(`<a onclick="x">`), "the pattern finds handlers")
	assert.NotEmpty(t, bad.FindString(`<p style="color:red">`))
	assert.NotEmpty(t, bad.FindString(`<script>alert(1)</script>`))
}

// D-101 (review M1): X-Forwarded-For is trusted by position, never by range: the entry the
// direct peer appended, or with an edge the one entry left of a verified edge hop.
func TestClientIP(t *testing.T) {
	t.Parallel()
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16"), netip.MustParsePrefix("2001:db8::/32")}
	edge := []netip.Prefix{netip.MustParsePrefix("104.16.0.0/13"), netip.MustParsePrefix("2a06:98c0::/29")}
	cases := []struct {
		remote, xff string
		edge        bool
		want        string
	}{
		{"198.51.100.7:1", "", false, "198.51.100.7"},
		{"198.51.100.7:1", "10.9.9.9", false, "198.51.100.7"}, // untrusted peer: XFF ignored
		{"198.51.100.7:1", "10.9.9.9", true, "198.51.100.7"},
		{"10.0.0.2:1", "", false, "10.0.0.2"},
		{"10.0.0.2:1", "203.0.113.5", false, "203.0.113.5"},
		{"10.0.0.2:1", "1.2.3.4, 203.0.113.5", false, "203.0.113.5"}, // client-written entries on the left are ignored
		{"10.0.0.2:1", "203.0.113.5, 10.0.0.3", false, "10.0.0.3"},   // the appended entry, even inside a trusted range
		{"10.0.0.2:1", "203.0.113.5, junk", false, "10.0.0.2"},       // malformed: the peer
		{"10.0.0.2:1", "[2001:db9::1]:443", false, "2001:db9::1"},    // bracketed with port
		{"10.0.0.2:1", "2001:db9::1", false, "2001:db9::1"},          // bare IPv6
		{"10.0.0.2:1", "::ffff:203.0.113.5", false, "203.0.113.5"},   // mapped
		{"[::ffff:10.0.0.2]:1", "203.0.113.5", false, "203.0.113.5"}, // mapped peer
		{"[2001:db8::5]:1", "198.51.100.9", false, "198.51.100.9"},   // IPv6 proxy
		{"[fe80::1%en0]:1", "", false, "fe80::1"},                    // zone dropped
		{"not-an-address", "", false, "invalid IP"},
		// with an edge (Cloudflare): the entry left of the verified edge hop
		{"10.0.0.2:1", "198.51.100.23, 104.16.5.6", true, "198.51.100.23"},
		{"10.0.0.2:1", "203.0.113.9, 198.51.100.23, 104.16.5.6", true, "198.51.100.23"},
		{"10.0.0.2:1", "203.0.113.9, 2a06:98c0:3600::103, 104.16.5.6", true, "2a06:98c0:3600::103"}, // a Worker is a client
		{"10.0.0.2:1", "203.0.113.9, 192.0.2.66", true, "192.0.2.66"},                               // bypassed the edge
		{"10.0.0.2:1", "104.16.5.6", true, "104.16.5.6"},                                            // the edge sent no visitor
		{"10.0.0.2:1", "junk, 104.16.5.6", true, "104.16.5.6"},                                      // malformed visitor
	}
	for _, c := range cases {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		var e []netip.Prefix
		if c.edge {
			e = edge
		}
		assert.Equal(t, c.want, clientIP(r, trusted, e).String(), "%s / %s / edge %v", c.remote, c.xff, c.edge)
	}
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.2:1"
	r.Header.Add("X-Forwarded-For", "1.1.1.1")
	r.Header.Add("X-Forwarded-For", "203.0.113.5")
	assert.Equal(t, "203.0.113.5", clientIP(r, trusted, nil).String(), "several headers are one list")
}

func TestIsHTTPS(t *testing.T) {
	t.Parallel()
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/16")}
	for _, c := range []struct {
		remote, proto string
		want          bool
	}{
		{"10.0.0.2:1", "https", true}, {"10.0.0.2:1", "HTTPS", true}, {"10.0.0.2:1", "http", false},
		{"10.0.0.2:1", "http, https", true}, {"10.0.0.2:1", "https, http", false}, {"10.0.0.2:1", "", false},
		{"198.51.100.7:1", "https", false}, {"bad", "https", false},
	} {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = c.remote
		if c.proto != "" {
			r.Header.Set("X-Forwarded-Proto", c.proto)
		}
		assert.Equal(t, c.want, isHTTPS(r, trusted), "%s %s", c.remote, c.proto)
	}
}

func TestTruncatedIPAndRateKey(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"203.0.113.77": "203.0.113.0/24", "2001:db8:1234:5678::1": "2001:db8:1234::/48",
	} {
		assert.Equal(t, want, truncatedIP(netip.MustParseAddr(in)))
	}
	assert.Empty(t, truncatedIP(netip.Addr{}))
	assert.Equal(t, "203.0.113.77", rateKey(netip.MustParseAddr("203.0.113.77")))
	assert.Equal(t, "2001:db8:1234:5678::/64", rateKey(netip.MustParseAddr("2001:db8:1234:5678::1")))
	assert.Equal(t, rateKey(netip.MustParseAddr("2001:db8:1234:5678::1")), rateKey(netip.MustParseAddr("2001:db8:1234:5678:ffff::9")), "G23")
	assert.Equal(t, "invalid", rateKey(netip.Addr{}))
}

func TestLimiter(t *testing.T) {
	t.Parallel()
	clock := &fakeClock{now: testNow}
	l := newLimiter(Rate{Per: 10, Period: time.Hour, Burst: 3}, clock.Now)
	for range 3 {
		ok, _ := l.allow("a")
		assert.True(t, ok)
	}
	ok, wait := l.allow("a")
	assert.False(t, ok)
	assert.Equal(t, 6*time.Minute, wait)
	assert.Equal(t, "360", retryAfter(wait))
	ok, _ = l.allow("b")
	assert.True(t, ok, "keys are separate")
	clock.advance(6 * time.Minute)
	ok, _ = l.allow("a")
	assert.True(t, ok, "one token refilled")
	ok, _ = l.allow("a")
	assert.False(t, ok)
	clock.advance(time.Hour)
	assert.Equal(t, 2, l.size())
	l.prune()
	assert.Equal(t, 0, l.size(), "idle buckets are pruned")
	assert.Equal(t, "1", retryAfter(10*time.Millisecond))
}

// Plan §12: scan and upload limits by principal (step 5 and 6 handlers call allowSubmit).
func TestAllowSubmit(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	hit := func(kind, remote string, p *principal) int {
		r, _ := http.NewRequest(http.MethodPost, "/scans", nil)
		r.RemoteAddr = remote
		if p != nil {
			r = withPrincipal(r, p)
		}
		w := &recorder{h: http.Header{}}
		if ts.s.allowSubmit(w, r, kind) {
			return http.StatusOK
		}
		return w.code
	}
	anon := &principal{actor: actorAnonymous, scopes: []string{scopeRead, scopeScan}}
	for range 3 {
		assert.Equal(t, http.StatusOK, hit("scan", "198.51.100.7:1", anon))
	}
	assert.Equal(t, http.StatusTooManyRequests, hit("scan", "198.51.100.7:1", anon), "public scan burst 3")
	assert.Equal(t, http.StatusOK, hit("upload", "198.51.100.7:1", anon), "uploads have their own bucket")
	for range 3 {
		assert.Equal(t, http.StatusOK, hit("scan", "[2001:db8:1:2::1]:1", anon))
	}
	assert.Equal(t, http.StatusTooManyRequests, hit("scan", "[2001:db8:1:2:ffff::9]:1", anon), "same /64 (G23)")
	assert.Equal(t, http.StatusOK, hit("scan", "[2001:db8:1:3::1]:1", anon), "another /64")
	user := &principal{actor: "token:ci", scopes: AllScopes}
	for range 10 {
		assert.Equal(t, http.StatusOK, hit("scan", "198.51.100.8:1", user))
	}
	assert.Equal(t, http.StatusTooManyRequests, hit("scan", "198.51.100.9:1", user), "per user, burst 10")
	assert.Equal(t, 3, strings.Count(strings.Join(ts.auditActions(), " "), "ratelimit.exceeded"),
		"one entry per limit and key: the IPv4 client, the IPv6 /64 and the user")
}

type recorder struct {
	h    http.Header
	code int
}

func (r *recorder) Header() http.Header         { return r.h }
func (r *recorder) Write(b []byte) (int, error) { return len(b), nil }
func (r *recorder) WriteHeader(c int)           { r.code = c }

// Plan §10, D-143: the access log has the fields, never a secret and never a client address, not
// even a truncated one. In the audit log anonymous addresses are truncated (§9.7) and authenticated
// actors keep the full address.
func TestLogging(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	ts.do(req{path: "/?q=secret-query", remote: "203.0.113.77:1"})
	field, cookies := ts.formCSRF("/login", req{remote: "203.0.113.77:1"})
	ts.do(req{method: http.MethodPost, path: "/login", remote: "203.0.113.77:1", form: map[string][]string{"csrf": {field}, "token": {"qssl_wrong"}}, cookies: cookies})
	sc := ts.login(testAdminToken)
	ts.do(req{path: "/admin", remote: "198.51.100.44:1", cookies: []*http.Cookie{sc}})

	logs := ts.logs.String()
	for _, secret := range []string{"secret-query", "qssl_wrong", testAdminToken, sc.Value, field, cookies[0].Value, "203.0.113.", "198.51.100.", "client_ip"} {
		assert.NotContains(t, logs, secret)
	}
	var line map[string]any
	first := strings.SplitN(logs, "\n", 2)[0]
	require.NoError(t, json.Unmarshal([]byte(first), &line))
	assert.Equal(t, "request", line["msg"])
	assert.Equal(t, "GET /{$}", line["route"])
	assert.Equal(t, float64(200), line["status"])
	assert.Equal(t, "anonymous", line["actor"])
	assert.Contains(t, logs, `"actor":"admin"`)

	es, err := ts.db.AuditPage(t.Context(), 0, 10)
	require.NoError(t, err)
	ips := map[string]string{}
	for _, e := range es {
		ips[e.Action+" "+e.Actor] = e.ClientIP
	}
	assert.Equal(t, "203.0.113.0/24", ips["login.failed anonymous"], "anonymous audit IPs truncated (§9.7)")
	assert.Equal(t, "198.51.100.7", ips["login.ok admin"], "authenticated actors keep the full address")
}

func TestSweep(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	ts.login(testAdminToken)
	ok, _ := ts.s.login.allow("x")
	require.True(t, ok)
	assert.Equal(t, 1, ts.count("sessions"))
	ts.clock.advance(SessionLifetime + time.Minute)
	ts.s.Sweep(t.Context())
	assert.Equal(t, 0, ts.count("sessions"))
	assert.Equal(t, 0, ts.s.login.size())
	assert.Contains(t, ts.logs.String(), "expired sessions deleted")
}
