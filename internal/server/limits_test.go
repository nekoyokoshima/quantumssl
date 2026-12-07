package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// What /about promises about scans (D-143): a host is scanned at most once every 10 minutes,
// whatever the port and however many people ask; a visitor gets at most 10 scans an hour; and the
// scanner sends nothing but TLS handshakes.

const allPublicPorts = "465,636,853,993,995,8443"

// submitFrom posts the scan form as an anonymous visitor at remote.
func (e *scanEnv) submitFrom(remote string, form url.Values) *http.Response {
	e.t.Helper()
	field, cookies := e.formCSRF("/", req{remote: remote})
	form.Set("csrf", field)
	return e.do(req{method: http.MethodPost, path: "/scans", remote: remote, cookies: cookies, form: form})
}

func scanID(t *testing.T, resp *http.Response) string {
	t.Helper()
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	return strings.TrimPrefix(resp.Header.Get("Location"), "/scans/")
}

func TestLimits_OneScanPerHostWhateverThePort(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ALLOWED_PORTS", allPublicPorts)
	e.net.mu.Lock()
	e.net.routes["8.8.8.8:8443"] = e.tgt.addr
	e.net.mu.Unlock()
	first := scanID(t, e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}, "port": {"443"}, "profile": {"nist"}}))
	require.Equal(t, store.StatusDone, e.wait(first).Status)
	dials := len(e.net.dialed())

	for i, port := range []string{"465", "636", "853", "993", "995", "8443"} {
		resp := e.submitFrom(fmt.Sprintf("198.51.100.%d:1", 10+i), url.Values{"host": {"www.example.com"}, "port": {port}})
		assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "port %s inside the window", port)
		assert.Contains(t, body(t, resp), msgWindowBusy)
	}
	assert.Len(t, e.net.dialed(), dials, "no further connection to the host")

	// The stored result of the scanned port is still shown, and the other profile is graded from it.
	assert.Equal(t, first, scanID(t, e.submitFrom("198.51.100.20:1", url.Values{"host": {"www.example.com"}, "port": {"443"}, "profile": {"nist"}})))
	derived := scanID(t, e.submitFrom("198.51.100.21:1", url.Values{"host": {"www.example.com"}, "port": {"443"}, "profile": {"cnsa2"}}))
	require.Equal(t, first, e.wait(derived).ReuseOf)
	assert.Len(t, e.net.dialed(), dials)

	e.clock.advance(11 * time.Minute)
	second := scanID(t, e.submitFrom("198.51.100.22:1", url.Values{"host": {"www.example.com"}, "port": {"8443"}, "profile": {"nist"}}))
	require.Equal(t, store.StatusDone, e.wait(second).Status)
	dials = len(e.net.dialed())
	// Port 8443 holds the window now. Port 443 is graded again from its stored probe: no connection.
	e.clock.advance(time.Minute)
	assert.Equal(t, first, scanID(t, e.submitFrom("198.51.100.23:1", url.Values{"host": {"www.example.com"}, "port": {"443"}, "profile": {"nist"}})))
	resp := e.do(req{method: http.MethodPost, path: "/scans/" + first + "/rescan", remote: "198.51.100.24:1"})
	assert.NotEqual(t, http.StatusSeeOther, resp.StatusCode, "without a CSRF token")
	field, cookies := e.formCSRF("/", req{remote: "198.51.100.24:1"})
	resp = e.do(req{method: http.MethodPost, path: "/scans/" + first + "/rescan", remote: "198.51.100.24:1", cookies: cookies, form: url.Values{"csrf": {field}}})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "Scan again of another port waits too")
	assert.Len(t, e.net.dialed(), dials)
}

// Many visitors at the same moment, on every port: one scan is stored and run.
func TestLimits_OneScanWhenManyAskAtOnce(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ALLOWED_PORTS", allPublicPorts)
	const n = 40
	gate := make(chan struct{})
	e.net.mu.Lock()
	e.net.hold = gate // every DNS answer waits here, so all requests are past the first window check
	e.net.mu.Unlock()
	ports := append(strings.Split(allPublicPorts, ","), "443")
	type form struct {
		remote  string
		field   string
		cookies []*http.Cookie
		port    string
	}
	var forms []form
	for i := range n {
		remote := fmt.Sprintf("203.0.%d.1:1", i)
		field, cookies := e.formCSRF("/", req{remote: remote})
		forms = append(forms, form{remote, field, cookies, ports[i%len(ports)]})
	}
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i, f := range forms {
		wg.Go(func() {
			codes[i] = e.do(req{method: http.MethodPost, path: "/scans", remote: f.remote, cookies: f.cookies,
				form: url.Values{"csrf": {f.field}, "host": {"www.example.com"}, "port": {f.port}, "profile": {"nist"}}}).StatusCode
		})
	}
	require.Eventually(t, func() bool { return e.net.waiting.Load() == n }, 20*time.Second, time.Millisecond)
	close(gate)
	wg.Wait()
	fresh := 0
	rows, err := e.db.HostScans(t.Context(), e.clock.Now().Add(-time.Hour), "www.example.com")
	require.NoError(t, err)
	for _, sc := range rows {
		if sc.ReuseOf == "" {
			fresh++
		}
	}
	assert.Equal(t, 1, fresh, "one fresh scan, whoever was first")
	for i, c := range codes {
		assert.Contains(t, []int{http.StatusSeeOther, http.StatusTooManyRequests}, c, "request %d", i)
	}
}

// A scan that waited in the queue counts from its start, not from when it was asked for.
func TestLimits_WindowCountsFromTheStart(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	sc := &store.Scan{Kind: "tls", Target: "www.example.com", Port: 443, Profile: "nist", Source: "portal", SubmittedBy: "anonymous",
		ToolVersion: "t", RulesVersion: "t", RatingVersion: "t", CreatedAt: e.clock.Now(), Listed: true, SNI: "other.example.com"}
	require.NoError(t, e.db.CreateScan(t.Context(), sc))
	ask := func() int {
		return e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}, "profile": {"nist"}}).StatusCode
	}
	e.clock.advance(15 * time.Minute)
	assert.Equal(t, http.StatusTooManyRequests, ask(), "still queued")
	require.NoError(t, e.db.StartScan(t.Context(), sc.ID, e.clock.Now()))
	require.NoError(t, e.db.FailScan(t.Context(), sc.ID, "x", e.clock.Now()))
	e.clock.advance(9 * time.Minute)
	assert.Equal(t, http.StatusTooManyRequests, ask(), "9 minutes after its start")
	e.clock.advance(2 * time.Minute)
	assert.Equal(t, http.StatusSeeOther, ask())
}

// Never more than 10 in any 60 minutes, with the burst of 3 kept.
func TestLimits_TenScansInAnyHour(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	var took []time.Time
	for range 6 * 60 { // six hours, a try every minute
		for {
			ok, wait := ts.s.pubScan.allow("198.51.100.1")
			if !ok {
				assert.Positive(t, wait)
				break
			}
			took = append(took, ts.clock.Now())
		}
		ts.clock.advance(time.Minute)
	}
	most := 0
	for i := range took {
		n := 0
		for _, at := range took[i:] {
			if at.Sub(took[i]) < time.Hour {
				n++
			}
		}
		most = max(most, n)
	}
	assert.Equal(t, 10, most, "the limit, and not less")
	assert.Equal(t, took[0], took[2], "3 at once")
	assert.True(t, took[3].After(took[0]))
	assert.GreaterOrEqual(t, len(took), 55, "10 an hour stays possible hour after hour")

	// The wait it names is enough, and idle entries are dropped.
	l := ts.s.pubScan
	for {
		ok, wait := l.allow("198.51.100.1")
		if !ok {
			ts.clock.advance(wait)
			ok, _ = l.allow("198.51.100.1")
			assert.True(t, ok, "after Retry-After")
			break
		}
	}
	l.prune()
	assert.Equal(t, 1, l.size(), "kept while it still counts")
	ts.clock.advance(time.Hour)
	l.prune()
	assert.Equal(t, 0, l.size())
}

// In public mode STARTTLS is accepted only on its own port, and the public ports have none: the
// form does not offer it, and no plaintext command can be sent to a server.
func TestLimits_NoSTARTTLSOnTLSPorts(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_ALLOWED_PORTS", allPublicPorts)
	assert.NotContains(t, body(t, e.do(req{path: "/"})), `name="starttls"`)
	for i, o := range startTLSOptions {
		for _, port := range []string{"", "443", "465", "8443"} {
			resp := e.submitFrom(fmt.Sprintf("198.51.100.%d:1", i), url.Values{"host": {"www.example.com"}, "port": {port}, "starttls": {o.Value}})
			assert.Contains(t, []int{http.StatusBadRequest, http.StatusUnprocessableEntity}, resp.StatusCode, "%s on %q", o.Value, port)
		}
		resp, _ := e.apiScan(testOpsToken, `{"host":"www.example.com","port":443,"starttls":"`+o.Value+`"}`)
		assert.Equal(t, http.StatusBadRequest, resp.StatusCode, "API: %s", o.Value)
	}
	assert.Empty(t, e.net.dialed())
	assert.Zero(t, e.count("scans"))

	in := newTestServer(t, "QUANTUMSSL_ALLOWED_TARGETS", "example.com")
	assert.Contains(t, body(t, in.do(req{path: "/", headers: bearer(testOpsToken)})), `name="starttls"`, "internal mode keeps it")
}
