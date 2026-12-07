package server

// Phase 6 security review (review 8): properties that were attacked and hold, kept as tests so they
// stay true.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// review8Token stores a token with the given scopes and returns its headers.
func review8Token(t *testing.T, ts *testServer, name string, scopes ...string) map[string]string {
	t.Helper()
	tok := "qssl_review8-" + name + "-0123456789abcdefghijklmnopqrstuvwxyz" // #nosec G101 -- test value
	require.NoError(t, ts.db.CreateToken(context.Background(), &store.Token{ID: store.NewID(), Name: name, Hash: hashOf(tok),
		Scopes: scopes, CreatedBy: "test", CreatedAt: testNow}))
	return bearer(tok)
}

// Other spellings of a host, "Do not keep", another SNI and "Scan again" do not open the window.
func TestReview8_WindowHoldsForEverySpelling(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ALLOWED_PORTS", allPublicPorts)
	first := scanID(t, e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}, "donotkeep": {"on"}}))
	require.Equal(t, store.StatusDone, e.wait(first).Status)
	dials, lookups := len(e.net.dialed()), len(e.net.looked())
	e.clock.advance(9*time.Minute + 59*time.Second)
	i := 0
	for _, host := range []string{"www.example.com", "WWW.Example.COM", "www.example.com.", "  www.example.com\t"} {
		for _, extra := range []url.Values{{}, {"port": {"0443"}}, {"port": {"8443"}}, {"sni": {"junk.example.com"}}, {"donotkeep": {"on"}}, {"profile": {"cnsa2"}}} {
			i++
			form := url.Values{"host": {host}}
			for k, v := range extra {
				form[k] = v
			}
			resp := e.submitFrom(fmt.Sprintf("203.0.113.%d:1", i), form)
			assert.Contains(t, []int{http.StatusSeeOther, http.StatusTooManyRequests}, resp.StatusCode, "%q %v", host, extra)
			if resp.StatusCode == http.StatusSeeOther {
				id := scanID(t, resp)
				sc, err := e.db.GetScan(t.Context(), id)
				require.NoError(t, err)
				assert.Equal(t, first, sc.ReuseOf, "%q %v: graded from the stored probe", host, extra)
			}
		}
	}
	field, cookies := e.formCSRF("/", req{remote: "203.0.113.200:1"})
	e.do(req{method: http.MethodPost, path: "/scans/" + first + "/rescan", remote: "203.0.113.200:1", cookies: cookies, form: url.Values{"csrf": {field}}})
	assert.Len(t, e.net.dialed(), dials, "no connection")
	assert.Len(t, e.net.looked(), lookups, "no DNS query")
}

// A restart does not open the window: a scan that was running counts from its start.
func TestReview8_WindowSurvivesARestart(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.putScan(e.clock.Now(), store.StatusRunning, func(s *store.Scan) { s.Target, s.SNI = "www.example.com", "x.example.com" })
	_, err := e.db.FailRunning(t.Context(), msgRestart, e.clock.Now()) // what Start does
	require.NoError(t, err)
	e.clock.advance(5 * time.Minute)
	assert.Equal(t, http.StatusTooManyRequests, e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}}).StatusCode)
	assert.Empty(t, e.net.dialed())
}

// The strict limit holds for requests at the same moment and after pruning, and keeps at most Per
// times for a key.
func TestReview8_StrictLimitUnderConcurrency(t *testing.T) {
	t.Parallel()
	clock := &fakeClock{now: testNow}
	l := newStrictLimiter(Rate{Per: 10, Period: time.Hour, Burst: 100}, clock.Now)
	var ok atomic.Int64
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 50 {
				if allowed, _ := l.allow("k"); allowed {
					ok.Add(1)
				}
				l.prune()
			}
		})
	}
	wg.Wait()
	assert.Equal(t, int64(10), ok.Load())
	for range 500 {
		clock.advance(7 * time.Minute)
		l.allow("k")
		l.prune()
		assert.LessOrEqual(t, len(l.buckets["k"].took), 10)
		assert.LessOrEqual(t, cap(l.buckets["k"].took), 64)
	}
}

// The API documentation and "delete a result" need the admin scope in every authentication mode and
// in both portal modes, and outside QUANTUMSSL_ADMIN_CIDRS they do not exist.
func TestReview8_NewAdminRoutesNeedTheAdmin(t *testing.T) {
	t.Parallel()
	proxy := []string{"QUANTUMSSL_AUTH_MODE", "proxy", "QUANTUMSSL_PROXY_USER_HEADER", "X-User", "QUANTUMSSL_TRUSTED_PROXIES", "10.0.0.0/16", "QUANTUMSSL_PROXY_ADMINS", "root"}
	for _, mode := range []string{"public", "internal"} {
		for _, auth := range [][]string{nil, proxy} {
			kv := append([]string{"QUANTUMSSL_MODE", mode, "QUANTUMSSL_ADMIN_CIDRS", "198.51.100.0/24"}, auth...)
			ts := newTestServer(t, kv...)
			sc := ts.putScan(testNow, store.StatusDone, nil)
			user := review8Token(t, ts, "user", scopeRead, scopeScan, scopeReport)
			form := func() url.Values { return url.Values{"result": {sc.ID}, "confirm": {"on"}} }
			inside, outside := "198.51.100.7:1", "203.0.113.7:1"
			type who struct {
				name   string
				remote string
				h      map[string]string
			}
			refused := []who{{"anonymous", inside, nil}, {"token without admin", inside, user},
				{"a user header that no proxy sent", inside, map[string]string{"X-User": "root"}}}
			if auth != nil {
				refused = append(refused, who{"proxy user", "10.0.0.1:1", map[string]string{"X-User": "bob", "X-Forwarded-For": "198.51.100.7"}})
			}
			for _, w := range refused {
				for _, p := range []string{"/admin/api", "/admin/api/openapi.json", "/admin//api", "/x/../admin/api"} {
					resp := ts.do(req{path: p, remote: w.remote, headers: w.h})
					assert.NotEqual(t, http.StatusOK, resp.StatusCode, "%s %v %s %s", mode, auth, w.name, p)
					assert.NotContains(t, body(t, resp), "/api/v1/scans/tls")
				}
				assert.NotEqual(t, http.StatusOK, ts.do(req{method: http.MethodPost, path: "/admin/results/delete", remote: w.remote, headers: w.h, form: form()}).StatusCode, w.name)
			}
			for _, p := range []string{"/admin/api", "/admin/api/openapi.json", "/admin//api"} {
				assert.Equal(t, http.StatusNotFound, ts.do(req{path: p, remote: outside, headers: bearer(testOpsToken)}).StatusCode, "outside the ranges: %s", p)
			}
			assert.Equal(t, http.StatusNotFound, ts.do(req{method: http.MethodPost, path: "/admin/results/delete", remote: outside, headers: bearer(testOpsToken), form: form()}).StatusCode)
			assert.NotEqual(t, http.StatusOK, ts.do(req{path: "/admin/results/delete?confirm=on&result=" + sc.ID, remote: inside, headers: bearer(testOpsToken)}).StatusCode, "GET")
			if auth != nil { // a proxy admin still needs the form's CSRF token
				admin := map[string]string{"X-User": "root", "X-Forwarded-For": "198.51.100.7"}
				assert.Equal(t, http.StatusOK, ts.do(req{path: "/admin/api", remote: "10.0.0.1:1", headers: admin}).StatusCode)
				assert.Equal(t, http.StatusForbidden, ts.do(req{method: http.MethodPost, path: "/admin/results/delete", remote: "10.0.0.1:1", headers: admin, form: form()}).StatusCode)
			}
			assert.Equal(t, 1, ts.count("scans"), "nothing was deleted")
			for _, p := range []string{"/api/docs", "/api/openapi.json"} {
				assert.Equal(t, http.StatusNotFound, ts.do(req{path: p, remote: inside, headers: bearer(testOpsToken)}).StatusCode)
			}
		}
	}
	none := newTestServer(t, "QUANTUMSSL_AUTH_MODE", "none", "QUANTUMSSL_LISTEN", "127.0.0.1:8080")
	sc := none.putScan(testNow, store.StatusDone, nil)
	assert.Equal(t, http.StatusForbidden, none.do(req{method: http.MethodPost, path: "/admin/results/delete", form: url.Values{"result": {sc.ID}, "confirm": {"on"}}}).StatusCode, "none mode: CSRF still applies")
	assert.Equal(t, 1, none.count("scans"))
}

// Neither a visitor's address nor a host name reaches the container's log, whatever happens to the request.
func TestReview8_NoAddressOrHostInTheLog(t *testing.T) {
	t.Parallel()
	for _, remote := range []string{"203.0.113.77:4711", "[2001:db8:77:1::9]:4711"} {
		e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ADMIN_CIDRS", "198.51.100.0/24")
		id := scanID(t, e.submitFrom(remote, url.Values{"host": {"www.example.com"}}))
		e.wait(id)
		for _, h := range []string{"loop.example.com", "nope.secret-host.example", "8.8.8.8", "www.example.com:8443"} {
			e.submitFrom(remote, url.Values{"host": {h}, "sni": {"secret-sni.example"}})
		}
		for _, p := range []string{"/", "/admin", "/login", "/history/www.example.com", "/lookup?host=secret-host.example", "/scans/" + id, "/nope/secret-host.example"} {
			e.do(req{path: p, remote: remote, headers: map[string]string{"X-Forwarded-For": "203.0.113.77", "User-Agent": "secret-agent"}})
		}
		for range 15 {
			e.do(req{path: "/api/v1/history", remote: remote, headers: bearer("qssl_wrong")})
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		e.s.Sweep(ctx) // every job fails: error lines
		e.s.Sweep(t.Context())
		logs := e.logs.String()
		for _, secret := range []string{"203.0.113", "2001:db8", "example.com", "secret", "8.8.8.8", "qssl_wrong", id} {
			assert.NotContains(t, logs, secret)
		}
		assert.Contains(t, logs, `"msg":"request"`)
	}
}

// Every path but the named ones carries noindex, also in other spellings and for other methods.
func TestReview8_NoIndexSpellings(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	sc := ts.putScan(ts.clock.Now(), store.StatusDone, nil)
	for _, p := range []string{"/scans/" + sc.ID + "/", "//scans/" + sc.ID, "/about/", "/About", "/downloads/x", "/history/www.example.com?port=443", "/lookup?host=x"} {
		for _, m := range []string{http.MethodGet, http.MethodHead} {
			assert.Equal(t, "noindex", ts.do(req{method: m, path: p}).Header.Get("X-Robots-Tag"), "%s %s", m, p)
		}
	}
	// A result is never answered under /static/ or another path without the header.
	for _, p := range []string{"/static/../scans/" + sc.ID, "/static/%2e%2e/scans/" + sc.ID, "/about/../scans/" + sc.ID} {
		resp := ts.do(req{path: p})
		if resp.Header.Get("X-Robots-Tag") == "" {
			assert.NotEqual(t, http.StatusOK, resp.StatusCode, p)
			assert.NotContains(t, body(t, resp), "host.example", p)
		}
	}
}
