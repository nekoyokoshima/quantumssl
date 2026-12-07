package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

func newScan() *store.Scan {
	return &store.Scan{
		Kind: "tls", Target: "example.com", Port: 443, SNI: "www.example.com", Profile: "cnsa2",
		Source: "portal", SubmittedBy: "anonymous", ToolVersion: "dev", RulesVersion: "r1", RatingVersion: "g1",
		CreatedAt: testNow, Listed: true,
	}
}

func outcome(at time.Time) *store.Outcome {
	return &store.Outcome{
		Grade: "A", Score: 925000, BaselineGrade: "A+", ResultJSON: []byte(`{"items":[]}`), ProbeJSON: []byte(`{"v":1}`),
		Findings: []store.Finding{
			{Action: 2, Category: "key_exchange", Item: "X25519MLKEM768", Status: "INTERIM", Detail: "hybrid", SourceRef: "CNSA-TLS, FAQ-17"},
			{Category: "baseline", Item: "note", Status: "PASS"},
		},
		Certificates: []store.Certificate{
			{SHA256: "aa", PEM: "-----BEGIN CERTIFICATE-----", Subject: "CN=leaf", Issuer: "CN=ca", NotAfter: testNow.AddDate(1, 0, 0), KeyAlg: "ML-DSA-87", SigAlg: "ML-DSA-87"},
			{SHA256: "bb", PEM: "-----BEGIN CERTIFICATE-----", Subject: "CN=ca", Issuer: "CN=ca", NotAfter: testNow.AddDate(5, 0, 0), KeyAlg: "ML-DSA-87", SigAlg: "ML-DSA-87"},
		},
		Chains: []store.ChainCert{
			{ChainKind: "graded", Position: 0, SHA256: "aa"},
			{ChainKind: "graded", Position: 1, SHA256: "bb"},
			{ChainKind: "browser", Position: 0, SHA256: "aa"},
		},
		FinishedAt: at,
	}
}

func count(t *testing.T, db *store.DB, table string) string {
	t.Helper()
	rows, err := store.RawQuery(db, "SELECT COUNT(*) FROM "+table) // #nosec G202 -- fixed table names in tests
	require.NoError(t, err)
	return rows[0]
}

func TestScanLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	s := newScan()
	require.NoError(t, db.CreateScan(ctx, s))
	require.True(t, store.ValidID(s.ID))

	got, err := db.GetScan(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, store.StatusQueued, got.Status)
	assert.Nil(t, got.Score)
	assert.True(t, got.StartedAt.IsZero())
	assert.Equal(t, testNow, got.CreatedAt)

	queued, err := db.ScansByStatus(ctx, store.StatusQueued)
	require.NoError(t, err)
	require.Len(t, queued, 1)

	require.ErrorIs(t, db.FinishScan(ctx, s.ID, outcome(testNow)), store.ErrConflict, "not running yet")
	require.NoError(t, db.StartScan(ctx, s.ID, testNow.Add(time.Second)))
	require.ErrorIs(t, db.StartScan(ctx, s.ID, testNow), store.ErrConflict)
	require.NoError(t, db.FinishScan(ctx, s.ID, outcome(testNow.Add(time.Minute))))

	got, err = db.GetScan(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, store.StatusDone, got.Status)
	assert.Equal(t, "A", got.Grade)
	assert.Equal(t, int64(925000), *got.Score)
	assert.Equal(t, "A+", got.BaselineGrade)
	assert.Equal(t, `{"items":[]}`, string(got.ResultJSON))
	assert.Equal(t, testNow.Add(time.Minute), got.FinishedAt)
	assert.Equal(t, "www.example.com", got.SNI)

	probe, err := db.ProbeJSON(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, `{"v":1}`, string(probe))

	fs, err := db.Findings(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, outcome(testNow).Findings, fs)

	chain, err := db.ScanCertificates(ctx, s.ID)
	require.NoError(t, err)
	require.Len(t, chain, 3)
	assert.Equal(t, "browser", chain[0].ChainKind)
	assert.Equal(t, "aa", chain[0].ChainCert.SHA256)
	assert.Equal(t, "CN=leaf", chain[0].Subject)
	assert.Equal(t, "graded", chain[2].ChainKind)
	assert.Equal(t, 1, chain[2].Position)
	assert.Equal(t, testNow.AddDate(5, 0, 0), chain[2].NotAfter)

	require.ErrorIs(t, db.FailScan(ctx, s.ID, "late", testNow), store.ErrConflict, "already done")
	_, err = db.GetScan(ctx, "nope")
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = db.ProbeJSON(ctx, "nope")
	require.ErrorIs(t, err, store.ErrNotFound)
}

// A certificate seen again keeps first_seen and moves last_seen forward.
func TestCertificatesUpsert(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	for i, at := range []time.Time{testNow, testNow.Add(time.Hour), testNow.Add(30 * time.Minute)} {
		s := newScan()
		s.CreatedAt = at
		require.NoError(t, db.SaveDone(ctx, s, outcome(at)), i)
	}
	assert.Equal(t, "2", count(t, db, "certificates"))
	s := newScan()
	require.NoError(t, db.SaveDone(ctx, s, outcome(testNow)))
	chain, err := db.ScanCertificates(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, testNow, chain[0].FirstSeen)
	assert.Equal(t, testNow.Add(time.Hour), chain[0].LastSeen)
}

func TestFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	queued, running := newScan(), newScan()
	require.NoError(t, db.CreateScan(ctx, queued))
	require.NoError(t, db.CreateScan(ctx, running))
	require.NoError(t, db.StartScan(ctx, running.ID, testNow))

	n, err := db.FailRunning(ctx, "interrupted by a restart", testNow.Add(time.Minute))
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	got, err := db.GetScan(ctx, running.ID)
	require.NoError(t, err)
	assert.Equal(t, store.StatusError, got.Status)
	assert.Equal(t, "interrupted by a restart", got.Error)

	require.NoError(t, db.FailScan(ctx, queued.ID, "could not connect to example.com:443", testNow))
	got, err = db.GetScan(ctx, queued.ID)
	require.NoError(t, err)
	assert.Equal(t, store.StatusError, got.Status)
	require.ErrorIs(t, db.FailScan(ctx, "nope", "x", testNow), store.ErrConflict)
}

func TestTargetScansAndRecent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	add := func(target string, port int, profile string, at time.Time) string {
		s := newScan()
		s.Target, s.Port, s.Profile, s.CreatedAt = target, port, profile, at
		require.NoError(t, db.CreateScan(ctx, s))
		return s.ID
	}
	old := add("example.com", 443, "cnsa2", testNow.Add(-11*time.Minute))
	a := add("example.com", 443, "cnsa2", testNow.Add(-9*time.Minute))
	b := add("example.com", 443, "nist", testNow.Add(-time.Minute))
	add("example.com", 8443, "cnsa2", testNow)
	add("other.example", 443, "cnsa2", testNow)

	got, err := db.TargetScans(ctx, "example.com", 443, testNow.Add(-10*time.Minute))
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, []string{b, a}, []string{got[0].ID, got[1].ID})

	// The per-host window (D-143): every port, and a scan that was asked for earlier but is still
	// queued, or started late, counts.
	ids := func(list []store.Scan, err error) (out []string) {
		require.NoError(t, err)
		for _, s := range list {
			out = append(out, s.ID)
		}
		return out
	}
	since := testNow.Add(-10 * time.Minute)
	assert.Len(t, ids(db.HostScans(ctx, "example.com", since)), 4, "both ports, and the old one is still queued")
	require.NoError(t, db.StartScan(ctx, old, testNow.Add(-5*time.Minute)))
	require.NoError(t, db.FailScan(ctx, old, "x", testNow))
	assert.Contains(t, ids(db.HostScans(ctx, "example.com", since)), old, "started 5 minutes ago")
	assert.NotContains(t, ids(db.HostScans(ctx, "example.com", testNow.Add(-4*time.Minute))), old)

	recent, err := db.RecentScans(ctx, 3)
	require.NoError(t, err)
	require.Len(t, recent, 3)
	assert.NotContains(t, []string{recent[0].ID, recent[1].ID, recent[2].ID}, old)
	assert.Empty(t, recent[0].ResultJSON, "lists never load result_json")
}

// Derived scans (G16) reference their source; deleting the source keeps them (ON DELETE SET NULL).
func TestReuseOfAndCascade(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	src := newScan()
	require.NoError(t, db.SaveDone(ctx, src, outcome(testNow)))
	derived := newScan()
	derived.Profile, derived.ReuseOf, derived.Listed = "nist", src.ID, false
	derived.ExpiresAt = testNow.Add(time.Hour)
	require.NoError(t, db.CreateScan(ctx, derived))
	got, err := db.GetScan(ctx, derived.ID)
	require.NoError(t, err)
	assert.Equal(t, src.ID, got.ReuseOf)
	assert.False(t, got.Listed)
	assert.Equal(t, testNow.Add(time.Hour), got.ExpiresAt)

	require.NoError(t, store.RawExec(db, `DELETE FROM scans WHERE id = ?`, src.ID))
	got, err = db.GetScan(ctx, derived.ID)
	require.NoError(t, err)
	assert.Empty(t, got.ReuseOf)
	assert.Equal(t, "0", count(t, db, "findings"), "findings cascade")
	assert.Equal(t, "0", count(t, db, "scan_certificates"), "chains cascade")
	assert.Equal(t, "2", count(t, db, "certificates"), "certificates are shared and stay")
}

func TestOutcomeChecks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	s := newScan()
	require.NoError(t, db.CreateScan(ctx, s))
	require.NoError(t, db.StartScan(ctx, s.ID, testNow))
	o := outcome(testNow)
	o.ResultJSON = nil
	require.Error(t, db.FinishScan(ctx, s.ID, o))
	o = outcome(time.Time{})
	require.Error(t, db.FinishScan(ctx, s.ID, o))
	o = outcome(testNow)
	o.ProbeJSON = nil
	require.NoError(t, db.FinishScan(ctx, s.ID, o))
	_, err := db.ProbeJSON(ctx, s.ID)
	require.ErrorIs(t, err, store.ErrNotFound, "no probe stored")

	require.Error(t, db.CreateScan(ctx, &store.Scan{Kind: "tls"}), "created_at required")
	require.Error(t, db.SaveDone(ctx, &store.Scan{Kind: "tls"}, outcome(testNow)), "created_at required")
	require.Error(t, db.SaveDone(ctx, newScan(), &store.Outcome{}))
	bad := newScan()
	bad.Kind = "nope"
	require.Error(t, db.CreateScan(ctx, bad), "CHECK constraint")
	dup := outcome(testNow)
	dup.Chains = append(dup.Chains, dup.Chains[0])
	before := count(t, db, "scans")
	require.Error(t, db.SaveDone(ctx, newScan(), dup), "duplicate chain position")
	assert.Equal(t, before, count(t, db, "scans"), "the failed SaveDone left nothing behind")
}

// Size caps (D-092): exactly at the cap is stored; one byte over is refused and stores nothing.
func TestSizeCaps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	cases := []struct {
		name          string
		result, probe int
		wantErr       bool
	}{
		{"result at cap", store.MaxResultJSON, 10, false},
		{"result over cap", store.MaxResultJSON + 1, 10, true},
		{"probe at cap", 10, store.MaxProbeJSON, false},
		{"probe over cap", 10, store.MaxProbeJSON + 1, true},
	}
	for _, tc := range cases {
		s := newScan()
		require.NoError(t, db.CreateScan(ctx, s))
		require.NoError(t, db.StartScan(ctx, s.ID, testNow))
		before := count(t, db, "findings")
		o := outcome(testNow)
		o.ResultJSON = bytes.Repeat([]byte("r"), tc.result)
		o.ProbeJSON = bytes.Repeat([]byte("p"), tc.probe)
		err := db.FinishScan(ctx, s.ID, o)
		got, gerr := db.GetScan(ctx, s.ID)
		require.NoError(t, gerr)
		if tc.wantErr {
			require.ErrorIs(t, err, store.ErrTooLarge, tc.name)
			assert.Equal(t, store.StatusRunning, got.Status, tc.name)
			assert.Equal(t, before, count(t, db, "findings"), tc.name)
			require.ErrorIs(t, db.SaveDone(ctx, newScan(), o), store.ErrTooLarge, tc.name)
			continue
		}
		require.NoError(t, err, tc.name)
		assert.Len(t, got.ResultJSON, tc.result, tc.name)
	}
}

// result_json round-trips into report.Report unchanged (plan §15).
func TestResultJSONRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	r := rules.MustLoad()
	re, err := rating.Default()
	require.NoError(t, err)
	ts, err := certs.NewTrustStore(r, certs.TrustOptions{})
	require.NoError(t, err)
	data, err := os.ReadFile(filepath.Join("..", "certs", "testdata", "certs", "mldsa87.pem"))
	require.NoError(t, err)
	b, err := certs.ParseBytes("mldsa87.pem", data, certs.ParseOptions{MaxBytes: certs.PortalMaxBytes, MaxCerts: certs.PortalMaxCerts})
	require.NoError(t, err)
	eng := &assess.Engine{Rules: r, Rating: re, Trust: ts}
	it, res := eng.GradeCert(ctx, "upload", b, rules.CNSA2, assess.Options{Now: func() time.Time { return testNow }})
	require.NotNil(t, res)
	rep := report.Report{Tool: "QuantumSSL", Generated: testNow, AssessedAsOf: testNow, Profile: rules.CNSA2, Items: []report.Item{it}}
	raw, err := json.Marshal(rep)
	require.NoError(t, err)

	db := openDB(t, t.TempDir(), store.Options{})
	s := newScan()
	s.Kind, s.Port, s.SNI = "cert", 0, ""
	o := outcome(testNow)
	o.ResultJSON, o.ProbeJSON = raw, nil
	require.NoError(t, db.SaveDone(ctx, s, o))
	got, err := db.GetScan(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, 0, got.Port)
	var back report.Report
	require.NoError(t, json.Unmarshal(got.ResultJSON, &back))
	again, err := json.Marshal(back)
	require.NoError(t, err)
	assert.JSONEq(t, string(raw), string(again))
	assert.Equal(t, res.Grade, back.Items[0].Result.Grade)
}

func TestTokensAndSessions(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	clk := &clock{testNow}
	db := openDB(t, t.TempDir(), store.Options{Now: clk.Now})
	tok := &store.Token{Name: "ci", Hash: []byte("hash-1"), Scopes: []string{"read", "scan"}, CreatedBy: "admin", CreatedAt: testNow}
	require.NoError(t, db.CreateToken(ctx, tok))
	require.Error(t, db.CreateToken(ctx, &store.Token{Name: "dup", Hash: []byte("hash-1"), CreatedBy: "admin", CreatedAt: testNow}), "hash is unique")

	got, err := db.TokenByHash(ctx, []byte("hash-1"))
	require.NoError(t, err)
	assert.Equal(t, []string{"read", "scan"}, got.Scopes)
	assert.True(t, got.LastUsedAt.IsZero())
	_, err = db.TokenByHash(ctx, []byte("other"))
	require.ErrorIs(t, err, store.ErrNotFound)

	// last_used_at moves at most once a minute.
	require.NoError(t, db.TouchToken(ctx, tok.ID, testNow))
	require.NoError(t, db.TouchToken(ctx, tok.ID, testNow.Add(30*time.Second)))
	got, _ = db.TokenByHash(ctx, []byte("hash-1"))
	assert.Equal(t, testNow, got.LastUsedAt)
	require.NoError(t, db.TouchToken(ctx, tok.ID, testNow.Add(time.Minute)))
	got, _ = db.TokenByHash(ctx, []byte("hash-1"))
	assert.Equal(t, testNow.Add(time.Minute), got.LastUsedAt)

	sess := &store.Session{IDHash: []byte("s1"), Actor: "token:ci", Scopes: []string{"read"}, TokenID: tok.ID, CSRF: "c", CreatedAt: testNow, ExpiresAt: testNow.Add(12 * time.Hour)}
	require.NoError(t, db.CreateSession(ctx, sess))
	require.NoError(t, db.CreateSession(ctx, &store.Session{IDHash: []byte("s2"), Actor: "admin", CSRF: "c", CreatedAt: testNow, ExpiresAt: testNow.Add(time.Hour)}))
	require.Error(t, db.CreateSession(ctx, &store.Session{IDHash: []byte("s3"), Actor: "anonymous", CSRF: "c", CreatedAt: testNow, ExpiresAt: testNow}), "G25")
	s, err := db.SessionByHash(ctx, []byte("s1"))
	require.NoError(t, err)
	assert.Equal(t, tok.ID, s.TokenID)
	assert.Equal(t, "c", s.CSRF)

	// Revoking deletes the token's sessions; revoking twice is a conflict.
	require.NoError(t, db.RevokeToken(ctx, tok.ID, testNow.Add(time.Hour)))
	_, err = db.SessionByHash(ctx, []byte("s1"))
	require.ErrorIs(t, err, store.ErrNotFound)
	require.ErrorIs(t, db.RevokeToken(ctx, tok.ID, testNow), store.ErrConflict)
	require.ErrorIs(t, db.RevokeToken(ctx, "nope", testNow), store.ErrNotFound)
	list, err := db.Tokens(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, testNow.Add(time.Hour), list[0].RevokedAt)

	// Expiry on the injected clock: the lookup deletes an expired session; the sweeper the rest.
	clk.t = testNow.Add(time.Hour)
	_, err = db.SessionByHash(ctx, []byte("s2"))
	require.ErrorIs(t, err, store.ErrNotFound)
	assert.Equal(t, "0", count(t, db, "sessions"))
	require.NoError(t, db.CreateSession(ctx, &store.Session{IDHash: []byte("s4"), Actor: "admin", CSRF: "c", CreatedAt: clk.t, ExpiresAt: clk.t.Add(time.Minute)}))
	n, err := db.DeleteExpiredSessions(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(0), n)
	clk.t = clk.t.Add(time.Minute)
	n, err = db.DeleteExpiredSessions(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	require.NoError(t, db.DeleteSession(ctx, []byte("missing")))
}

func TestAuditAndSettings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	for i := range 5 {
		require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow.Add(time.Duration(i) * time.Second), Actor: "anonymous",
			ClientIP: "203.0.113.0/24", Action: "scan.create", Detail: fmt.Sprintf("n=%d", i)}))
	}
	require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow, Actor: "admin", Action: "server.start"}))
	page, err := db.AuditPage(ctx, 0, 4)
	require.NoError(t, err)
	require.Len(t, page, 4)
	assert.Equal(t, "server.start", page[0].Action)
	assert.Empty(t, page[0].ClientIP)
	assert.Equal(t, "n=4", page[1].Detail)
	next, err := db.AuditPage(ctx, page[3].ID, 4)
	require.NoError(t, err)
	require.Len(t, next, 2)
	assert.Equal(t, "n=0", next[1].Detail)
	assert.Equal(t, testNow, next[1].At)

	_, ok, err := db.Setting(ctx, "k")
	require.NoError(t, err)
	assert.False(t, ok)
	require.NoError(t, db.SetSetting(ctx, "k", "1"))
	require.NoError(t, db.SetSetting(ctx, "k", "2"))
	v, ok, err := db.Setting(ctx, "k")
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "2", v)
}

// Pools (D-092): one writer connection, a query_only reader pool, WAL and foreign keys on.
func TestPools(t *testing.T) {
	t.Parallel()
	db := openDB(t, t.TempDir(), store.Options{})
	w, r := store.PoolLimits(db)
	assert.Equal(t, 1, w)
	assert.Equal(t, 4, r)
	err := store.ReaderExec(db, `INSERT INTO settings (key, value) VALUES ('x', 'y')`)
	require.Error(t, err, "the reader pool is query_only")
	mode, err := store.RawQuery(db, `PRAGMA journal_mode`)
	require.NoError(t, err)
	assert.Equal(t, []string{"wal"}, mode)
	fk, err := store.RawQuery(db, `PRAGMA foreign_keys`)
	require.NoError(t, err)
	assert.Equal(t, []string{"1"}, fk)
	err = store.RawExec(db, `INSERT INTO findings (scan_id, category, item, status) VALUES ('missing', 'c', 'i', 's')`)
	require.Error(t, err, "foreign keys are enforced on the writer")
}

// Sixteen writers and eight readers at once, with the portal's own settings: no error, nothing lost.
// TestPools and TestBusyTimeout check the two things behind it one by one.
func TestConcurrentWritersAndReaders(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	const workers, perWorker = 16, 20
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
		ids  = make(chan string, workers*perWorker)
	)
	fail := func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}
	for w := range workers {
		wg.Go(func() {
			for i := range perWorker {
				s := newScan()
				s.Target = fmt.Sprintf("w%d-%d.example.com", w, i)
				if err := db.CreateScan(ctx, s); err != nil {
					fail(fmt.Errorf("CreateScan: %w", err))
					return
				}
				ids <- s.ID
				if err := db.StartScan(ctx, s.ID, testNow); err != nil {
					fail(fmt.Errorf("StartScan: %w", err))
					return
				}
				if err := db.FinishScan(ctx, s.ID, outcome(testNow)); err != nil {
					fail(fmt.Errorf("FinishScan: %w", err))
					return
				}
				if err := db.Audit(ctx, store.AuditEntry{At: testNow, Actor: "anonymous", Action: "scan.done"}); err != nil {
					fail(fmt.Errorf("Audit: %w", err))
					return
				}
			}
		})
	}
	done := make(chan struct{})
	var rg sync.WaitGroup
	for range 8 {
		rg.Go(func() {
			for {
				select {
				case <-done:
					return
				case id := <-ids:
					if _, err := db.GetScan(ctx, id); err != nil {
						fail(fmt.Errorf("GetScan: %w", err))
					}
				default:
				}
				if _, err := db.RecentScans(ctx, 20); err != nil {
					fail(fmt.Errorf("RecentScans: %w", err))
				}
				if _, err := db.AuditPage(ctx, 0, 10); err != nil {
					fail(fmt.Errorf("AuditPage: %w", err))
				}
			}
		})
	}
	wg.Wait()
	close(done)
	rg.Wait()
	for _, err := range errs {
		assert.NoError(t, err)
	}
	assert.Equal(t, fmt.Sprint(workers*perWorker), count(t, db, "scans"))
}

func TestNewID(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for range 1000 {
		id := store.NewID()
		require.True(t, store.ValidID(id), id)
		require.False(t, seen[id])
		seen[id] = true
	}
	for _, bad := range []string{"", "short", strings.Repeat("A", 26), strings.Repeat("1", 26), strings.Repeat("a", 27)} {
		assert.False(t, store.ValidID(bad), bad)
	}
}

// An endpoint that could not be graded is done with no grade and no score (NULL, not "" and 0).
func TestFinishScan_Ungraded(t *testing.T) {
	t.Parallel()
	db := openDB(t, t.TempDir(), store.Options{})
	ctx := context.Background()
	s := newScan()
	require.NoError(t, db.CreateScan(ctx, s))
	require.NoError(t, db.StartScan(ctx, s.ID, testNow))
	o := outcome(testNow)
	o.Grade, o.Score, o.BaselineGrade, o.Findings = "", 0, "", nil
	require.NoError(t, db.FinishScan(ctx, s.ID, o))
	rows, err := store.RawQuery(db, "SELECT status, grade, score, baseline_grade FROM scans WHERE id = ?", s.ID)
	require.NoError(t, err)
	assert.Equal(t, []string{"done\tNULL\tNULL\tNULL"}, rows)
	got, err := db.GetScan(ctx, s.ID)
	require.NoError(t, err)
	assert.Empty(t, got.Grade)
	assert.Nil(t, got.Score)
}
