package server

// Phase 6 security review (review 8): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// review8Post builds an anonymous POST /scans whose client can hang up (ctx).
func review8Post(ctx context.Context, remote, csrf string, cookies []*http.Cookie, form url.Values) *http.Request {
	form.Set("csrf", csrf)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://portal.example/scans", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = remote
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// R8-M1: CreateScan runs with the request's context. When the visitor hangs up while the row is
// being written, the SQLite driver can commit the row and still return the context's error: the row
// is "queued", but no job is. The per-host window counts every queued row whatever its age (HostScans),
// the retention jobs skip queued rows and "Delete a result" refuses them, so nobody can scan that host
// again until the portal restarts.
func TestReview8_HangingUpBlocksAHostUntilRestart(t *testing.T) {
	t.Skip("review 8: R8-M1, waiting for the owner's decision")
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	go func() {
		for range e.done { // the workers must not wait for this test
		}
	}()
	e.net.mu.Lock()
	e.net.fail = errors.New("test: no network")
	e.net.mu.Unlock()
	field, cookies := e.formCSRF("/", req{})
	for i := range 4000 {
		host := fmt.Sprintf("h%d.example.com", i)
		e.net.mu.Lock()
		e.net.answers[host+"."] = []string{fmt.Sprintf("8.9.%d.%d", i/250, 1+i%250)}
		e.net.mu.Unlock()
		ctx, cancel := context.WithCancel(t.Context())
		stop := time.AfterFunc(time.Duration(i%400)*5*time.Microsecond, cancel)
		e.h.ServeHTTP(httptest.NewRecorder(), review8Post(ctx, fmt.Sprintf("100.%d.%d.1:1", 70+i/250, i%250), field, cookies,
			url.Values{"host": {host}, "sni": {"junk.example.com"}}))
		stop.Stop()
		cancel()
	}
	idle := func() bool {
		e.s.q.mu.Lock()
		defer e.s.q.mu.Unlock()
		return len(e.s.q.active) == 0
	}
	require.Eventually(t, idle, 30*time.Second, 5*time.Millisecond)
	stuck, err := e.db.ScansByStatus(t.Context(), store.StatusQueued)
	require.NoError(t, err)
	if !assert.Empty(t, stuck, "rows that are queued although the queue is empty") {
		e.clock.advance(400 * 24 * time.Hour) // longer than every retention period
		e.s.Sweep(t.Context())
		resp := e.submitFrom("203.0.113.9:1", url.Values{"host": {stuck[0].Target}})
		assert.Equal(t, http.StatusSeeOther, resp.StatusCode, "400 days later another visitor still cannot scan %s", stuck[0].Target)
		_, err := e.db.DeleteResult(t.Context(), stuck[0].ID)
		assert.NoError(t, err, "and the admin cannot delete it")
	}
}

// R8-M2: /about: "The same host is scanned at most once every 10 minutes, however many people ask."
// The window looks at the typed host only, not at the server name that is sent or at the address.
// Names of somebody else that point to the same server (a wildcard record, a public service that
// answers with the address in the name) together with the SNI field scan one host again and again: the server sees its own name every time.
func TestReview8_SameHostThroughTheSNI(t *testing.T) {
	t.Skip("review 8: R8-M2, waiting for the owner's decision")
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	first := scanID(t, e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}}))
	require.Equal(t, store.StatusDone, e.wait(first).Status)
	dials := len(e.net.dialed())
	for i := range 2 { // the burst of one visitor
		alias := fmt.Sprintf("a%d.attacker.example.net", i)
		e.net.mu.Lock()
		e.net.answers[alias+"."] = []string{"8.8.8.8"}
		e.net.mu.Unlock()
		resp := e.submitFrom("198.51.100.1:1", url.Values{"host": {alias}, "sni": {"www.example.com"}})
		if resp.StatusCode == http.StatusSeeOther {
			e.wait(scanID(t, resp))
		}
	}
	assert.Len(t, e.net.dialed(), dials, "www.example.com got more connections inside its 10 minutes")
}

// R8-L1: the audit entry of a new scan is written with the request's context too. A visitor who hangs
// up right after the scan was stored gets the scan without a scan.create entry, the only one
// that has the shortened address. The privacy policy says that the scan "appears in our audit log",
// and abuse reports are answered from it.
func TestReview8_HangingUpSkipsTheAuditEntry(t *testing.T) {
	t.Skip("review 8: R8-L1, waiting for the owner's decision")
	n := &netEnv{answers: map[string][]string{"www.example.com.": {"8.8.8.8"}}}
	ts := newTestServerOpts(t, Options{Resolver: n, Dialer: n}, "QUANTUMSSL_MODE", "public") // no workers
	field, cookies := ts.formCSRF("/", req{})
	ctx, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	ts.s.now = func() time.Time { // the first look at the clock after the row is stored: the visitor is gone
		if rows, err := ts.db.ScansByStatus(context.Background(), store.StatusQueued); err == nil && len(rows) > 0 {
			hangUp()
		}
		return ts.clock.Now()
	}
	ts.h.ServeHTTP(httptest.NewRecorder(), review8Post(ctx, "198.51.100.7:1", field, cookies, url.Values{"host": {"www.example.com"}}))
	require.Equal(t, 1, ts.count("scans"), "the scan is stored and will run")
	require.Equal(t, 1, ts.s.q.size())
	assert.Contains(t, ts.auditActions(), "scan.create")
}

// R8-L2: "Do not keep" results are "deleted from the database at the next sweep (every 10 minutes)"
// (facts of the privacy policy). The result is, but its certificates, with every name in them, stay
// until the next daily run.
func TestReview8_DoNotKeepLeavesTheCertificates(t *testing.T) {
	t.Skip("review 8: R8-L2, waiting for the owner's decision")
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.s.Sweep(t.Context()) // today's daily run is done
	id := scanID(t, e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}, "donotkeep": {"on"}}))
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	require.Positive(t, e.count("certificates"))
	e.clock.advance(70 * time.Minute)
	e.s.Sweep(t.Context())
	require.Zero(t, e.count("scans"))
	assert.Zero(t, e.count("certificates"), "certificates of a deleted \"Do not keep\" result")
}

// R8-L3: /opt-out: "A scan of another name that turns out to serve a certificate for a blocked domain
// is not stored or shown." That is checked when a scan finishes. A result that was stored before the
// domain was blocked stays, and is shown and found by the lookup for up to a year.
func TestReview8_OptOutLeavesEarlierCertificateMatches(t *testing.T) {
	t.Skip("review 8: R8-L3, waiting for the owner's decision")
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	id := scanID(t, e.submitFrom("198.51.100.1:1", url.Values{"host": {"alt.example.com"}}))
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	resp := e.do(req{method: http.MethodPost, path: "/admin/optout", headers: bearer(testOpsToken), form: url.Values{"suffix": {"www.example.com"}}})
	require.Equal(t, http.StatusSeeOther, resp.StatusCode)
	e.s.Sweep(t.Context())
	assert.Equal(t, http.StatusNotFound, e.do(req{path: "/scans/" + id}).StatusCode, "the result shows the certificate of www.example.com, which is blocked")
}

// R8-I1: with a window longer than one hour (allowed up to 24h), a "Do not keep" scan is deleted
// before its window ends, and the host can be scanned again. Not with the default of 10 minutes.
func TestReview8_DoNotKeepEndsALongWindow(t *testing.T) {
	t.Skip("review 8: R8-I1, waiting for the owner's decision")
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_TARGET_INTERVAL", "3h")
	id := scanID(t, e.submitFrom("198.51.100.1:1", url.Values{"host": {"www.example.com"}, "donotkeep": {"on"}}))
	require.Equal(t, store.StatusDone, e.wait(id).Status)
	e.clock.advance(61 * time.Minute)
	e.s.Sweep(t.Context())
	resp := e.submitFrom("198.51.100.2:1", url.Values{"host": {"www.example.com"}, "donotkeep": {"on"}})
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode, "61 minutes into a window of 3 hours")
}
