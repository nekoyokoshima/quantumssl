package server

// Phase 3b security review (review 4): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// R4-M1: the opt-out check looks at the host only. A public visitor scans any other host with
// the opted-out name as SNI, and the portal sends that name in every ClientHello and stores and
// lists the result (the opted-out site's certificate on shared hosting).
func TestReview4_OptOutBypassedThroughSNI(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.roomy()
	_, err := e.db.AddOptOut(context.Background(), store.OptOut{Suffix: "example.org", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)

	resp, out := e.apiScanJSON(`{"host":"www.example.com","sni":"secret.example.org","profile":"nist"}`)
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "an opted-out SNI must be refused like an opted-out host")
	if id, ok := out["id"].(string); ok {
		sc := e.wait(id)
		assert.NotEqual(t, store.StatusDone, sc.Status, "a result for the opted-out name was stored (listed %v, SNI %s)", sc.Listed, sc.SNI)
	}
	assert.NotContains(t, e.tgt.seenSNIs(), "secret.example.org", "the opted-out name reached the server in a ClientHello")
}

// R4-M1 (stored results): adding an opt-out deletes and hides results by target only. A result
// whose SNI is the opted-out name survives the deletion and stays reachable everywhere.
func TestReview4_OptOutLeavesResultsWithThatSNI(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_API", "true")
	sc := ts.putScan(testNow, store.StatusDone, func(s *store.Scan) { s.Target, s.SNI = "shared-host.example", "secret.example.org" })
	n, err := ts.db.AddOptOut(context.Background(), store.OptOut{Suffix: "example.org", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "the result for SNI secret.example.org should be deleted with the opt-out")
	assert.Equal(t, http.StatusNotFound, ts.do(req{path: "/api/v1/scans/" + sc.ID}).StatusCode, "the permalink still answers")
	tp := body(t, ts.do(req{path: "/history/shared-host.example"}))
	assert.NotContains(t, tp, sc.ID, "the per-target page still lists it")
}

// R4-L1: a "Do not keep" scan is never handed to another request (G30), but the per-target window
// answered every other visitor with a Retry-After to the second, dating the unlisted scan. Fixed
// (owner's decision): the 429 has the same text and a Retry-After of the whole window whether the
// blocking scan is listed or not, and however long ago it was made.
func TestReview4_WindowRevealsDoNotKeepScan(t *testing.T) {
	t.Parallel()
	answer := func(keep bool) (int, string, string) {
		e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
		e.roomy()
		form := url.Values{"host": {"www.example.com"}, "sni": {"alt.example.com"}}
		if !keep {
			form.Set("donotkeep", "on")
		}
		resp, id := e.formScan(form)
		require.Equal(t, http.StatusSeeOther, resp.StatusCode)
		require.Equal(t, store.StatusDone, e.wait(id).Status)
		e.clock.advance(3 * time.Minute)
		field, cookies := e.formCSRF("/", req{remote: "203.0.113.50:1234"})
		resp = e.do(req{method: http.MethodPost, path: "/scans", remote: "203.0.113.50:1234", cookies: cookies,
			form: url.Values{"csrf": {field}, "host": {"www.example.com"}}})
		return resp.StatusCode, body(t, resp), resp.Header.Get("Retry-After")
	}
	ls, lb, lr := answer(true)
	us, ub, ur := answer(false)
	assert.Equal(t, http.StatusTooManyRequests, ls)
	assert.Equal(t, ls, us, "the same status")
	assert.Equal(t, lb, ub, "the same page")
	assert.Contains(t, ub, msgWindowBusy)
	assert.Equal(t, "600", lr, "the whole window")
	assert.Equal(t, lr, ur, "the same Retry-After")
}

// R4-I1: the per-target page answers an opted-out host with a different 404 from an unknown one
// ("No result is stored for ..."), although the plan (§5, §6.5) and the code comment say it is the
// same answer. (Lookup names opt-outs openly by design, so this only matters if that changes.)
func TestReview4_PerTargetOptedOutDiffersFromUnknown(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t, "QUANTUMSSL_MODE", "public")
	_, err := ts.db.AddOptOut(context.Background(), store.OptOut{Suffix: "opted.example", CreatedBy: "admin", CreatedAt: testNow})
	require.NoError(t, err)
	opted := ts.do(req{path: "/history/www.opted.example"})
	unknown := ts.do(req{path: "/history/www.never-scanned.example"})
	ob, ub := body(t, opted), body(t, unknown)
	assert.Equal(t, unknown.StatusCode, opted.StatusCode)
	assert.Equal(t, strings.Contains(ub, "No result is stored"), strings.Contains(ob, "No result is stored"),
		"an opted-out host can be told apart from an unknown one")
}

// R4-I2: cache freshness is measured from the finish of the returned scan, not from its probe. A
// derived scan made near the end of the TTL is itself a cache hit for another TTL, so a visitor is
// served (as "cached") a probe almost twice QUANTUMSSL_CACHE_TTL old, and the result page calls it
// minutes old.
func TestReview4_CacheServesProbeOlderThanTTL(t *testing.T) {
	t.Parallel()
	e := newScanEnv(t, "QUANTUMSSL_MODE", "public")
	e.roomy()
	_, out := e.apiScanJSON(`{"host":"www.example.com","profile":"nist"}`)
	probed := out["id"].(string)
	require.Equal(t, store.StatusDone, e.wait(probed).Status)
	probedAt := e.clock.Now()

	e.clock.advance(59 * time.Minute) // inside the TTL: the other profile is derived, no connection
	resp, out := e.apiScanJSON(`{"host":"www.example.com","profile":"cnsa2"}`)
	require.Equal(t, http.StatusAccepted, resp.StatusCode)
	derived := out["id"].(string)
	d := e.wait(derived)
	require.Equal(t, store.StatusDone, d.Status, d.Error)
	require.Equal(t, probed, d.ReuseOf)

	e.clock.advance(58 * time.Minute)
	resp, out = e.apiScanJSON(`{"host":"www.example.com","profile":"cnsa2"}`)
	age := e.clock.Now().Sub(probedAt)
	assert.Greater(t, age, time.Hour, "the probe behind the answer is older than the TTL")
	assert.NotEqual(t, true, out["cached"], "a %s old probe is served as a cache hit (status %d)", age, resp.StatusCode)
}

// blockingWriter is a client that reads slowly: Write blocks until release is closed.
type blockingWriter struct {
	h       http.Header
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWriter) Header() http.Header { return b.h }
func (b *blockingWriter) WriteHeader(int)     {}
func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return len(p), nil
}

// R4-L4: sendReport releases the PDF render slot only after the response is written. Two clients
// that read slowly (a small receive window) hold both slots for up to the server's 60 s write
// timeout each, with two requests a minute, and every other PDF download gets 503 meanwhile.
func TestReview4_SlowReaderHoldsPDFSlot(t *testing.T) {
	t.Parallel()
	ts := newUploadServer(t, "QUANTUMSSL_MODE", "public", "QUANTUMSSL_PUBLIC_REPORT_BURST", "100")
	id := seedTLSWithChains(t, ts, rules.NIST)
	ts.s.pdfWait = 10 * time.Millisecond
	release := make(chan struct{})
	var wg sync.WaitGroup
	for _, remote := range []string{"198.51.100.7:40000", "198.51.100.8:40000"} {
		bw := &blockingWriter{h: http.Header{}, started: make(chan struct{}), release: release}
		r := httptest.NewRequest(http.MethodGet, "http://portal.example/scans/"+id+"/report?format=pdf", nil)
		r.RemoteAddr = remote
		wg.Add(1)
		go func() { defer wg.Done(); ts.h.ServeHTTP(bw, r) }()
		<-bw.started // this client has its PDF rendered and is reading it slowly
	}
	held := len(ts.s.pdfSlots)
	other := ts.do(req{path: "/scans/" + id + "/report?format=pdf", remote: "203.0.113.9:1"})
	close(release)
	wg.Wait()
	assert.Equal(t, 0, held, "both render slots are taken by clients that are only reading")
	assert.Equal(t, http.StatusOK, other.StatusCode, "a third visitor's PDF is refused while two slow clients read theirs")
}
