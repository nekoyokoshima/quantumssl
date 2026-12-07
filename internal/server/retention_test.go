package server

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// putScan stores a scan created at created and finished one minute later (or left queued or
// running), with one certificate in its chain.
func (ts *testServer) putScan(created time.Time, status string, mod func(*store.Scan)) *store.Scan {
	ts.t.Helper()
	ctx := context.Background()
	sc := &store.Scan{Kind: "tls", Target: "host.example", Port: 443, Profile: "cnsa2", Source: "portal", SubmittedBy: "anonymous",
		ToolVersion: "dev", RulesVersion: "r", RatingVersion: "g", CreatedAt: created, Listed: true}
	if mod != nil {
		mod(sc)
	}
	require.NoError(ts.t, ts.db.CreateScan(ctx, sc))
	if status == store.StatusQueued {
		return sc
	}
	require.NoError(ts.t, ts.db.StartScan(ctx, sc.ID, created))
	if status == store.StatusRunning {
		return sc
	}
	sha := "cert-" + sc.ID
	require.NoError(ts.t, ts.db.FinishScan(ctx, sc.ID, &store.Outcome{Grade: "A", Score: 900000, ResultJSON: []byte(`{}`), ProbeJSON: []byte(`{}`),
		Certificates: []store.Certificate{{SHA256: sha, PEM: "p", Subject: "CN=x", Issuer: "CN=x", NotAfter: created, KeyAlg: "k", SigAlg: "s"}},
		Chains:       []store.ChainCert{{ChainKind: "graded", SHA256: sha}}, FinishedAt: created.Add(time.Minute)}))
	return sc
}

func (ts *testServer) scanExists(id string) bool {
	ts.t.Helper()
	_, err := ts.db.GetScan(context.Background(), id)
	if err == store.ErrNotFound {
		return false
	}
	require.NoError(ts.t, err)
	return true
}

func (ts *testServer) hasProbe(id string) bool {
	ts.t.Helper()
	_, err := ts.db.ProbeJSON(context.Background(), id)
	return err == nil
}

// Each job one second either side of its boundary, on the injected clock.
func TestRetention_Boundaries(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t) // retention 365 days, IP retention 30, audit 90, TTL 1h, window 10m
	now := testNow
	old := ts.putScan(now.AddDate(0, 0, -365).Add(-time.Second), store.StatusDone, nil)
	edge := ts.putScan(now.AddDate(0, 0, -365), store.StatusDone, nil)
	oldQueued := ts.putScan(now.AddDate(-2, 0, 0), store.StatusQueued, nil)
	ts.s.q.active[oldQueued.ID] = true // it has a job; without one the sweep marks it failed (R8-M1)
	oldRunning := ts.putScan(now.AddDate(-2, 0, 0), store.StatusRunning, nil)
	expired := ts.putScan(now.Add(-2*time.Hour), store.StatusDone, func(s *store.Scan) { s.Listed, s.ExpiresAt = false, now })
	notYet := ts.putScan(now.Add(-2*time.Hour), store.StatusDone, func(s *store.Scan) { s.Listed, s.ExpiresAt = false, now.Add(time.Second) })
	probeOld := ts.putScan(now.Add(-time.Hour-time.Second), store.StatusDone, nil)
	probeEdge := ts.putScan(now.Add(-time.Hour), store.StatusDone, nil)
	ctx := context.Background()
	for _, e := range []store.AuditEntry{
		{At: now.AddDate(0, 0, -90).Add(-time.Second), Actor: "admin", Action: "old"},
		{At: now.AddDate(0, 0, -90), Actor: "admin", Action: "edge"},
		{At: now.AddDate(0, 0, -30).Add(-time.Second), Actor: "anonymous", ClientIP: "203.0.113.0/24", Action: "ip-old"},
		{At: now.AddDate(0, 0, -30), Actor: "anonymous", ClientIP: "198.51.100.0/24", Action: "ip-edge"},
		{At: now.AddDate(0, 0, -31), Actor: "token:ci", ClientIP: "192.0.2.7", Action: "ip-authenticated"},
	} {
		require.NoError(t, ts.db.Audit(ctx, e))
	}

	ts.s.Sweep(ctx)

	assert.False(t, ts.scanExists(old.ID), "older than the retention period")
	assert.True(t, ts.scanExists(edge.ID), "exactly at the boundary")
	assert.True(t, ts.scanExists(oldQueued.ID), "queued scans are never deleted")
	assert.True(t, ts.scanExists(oldRunning.ID), "running scans are never deleted")
	assert.False(t, ts.scanExists(expired.ID), "Do not keep: expired")
	assert.True(t, ts.scanExists(notYet.ID))
	assert.False(t, ts.hasProbe(probeOld.ID), "probe older than max(window, TTL)")
	assert.True(t, ts.hasProbe(probeEdge.ID))
	assert.True(t, ts.scanExists(probeOld.ID), "only the probe goes")

	es, err := ts.db.AuditPage(ctx, 0, 100)
	require.NoError(t, err)
	got := map[string]string{}
	for _, e := range es {
		got[e.Action] = e.ClientIP
	}
	assert.NotContains(t, got, "old")
	assert.Contains(t, got, "edge")
	assert.Equal(t, "", got["ip-old"], "anonymous IP cleared after 30 days")
	assert.Equal(t, "198.51.100.0/24", got["ip-edge"])
	assert.Equal(t, "192.0.2.7", got["ip-authenticated"], "authenticated actors keep their address")
	assert.Contains(t, got, "retention.run")
	assert.Equal(t, ts.count("scan_certificates"), ts.count("certificates"), "orphan certificates deleted, referenced ones kept")

	st := ts.s.Retention()
	assert.Equal(t, now, st.LastDaily)
	assert.Equal(t, now.Add(24*time.Hour), st.NextDaily)
	assert.Equal(t, int64(1), st.Counts["scans"])
	assert.Equal(t, int64(1), st.Counts["anonymous_ips"])
	assert.Empty(t, st.Err)
}

// The daily jobs run once a day; a restart (a new server on the same database) neither skips
// nor repeats the day.
func TestRetention_DailyAcrossRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ts := newTestServer(t)
	ts.s.Sweep(ctx)
	runs := func() int {
		n := 0
		for _, a := range ts.auditActions() {
			if a == "retention.run" {
				n++
			}
		}
		return n
	}
	require.Equal(t, 1, runs())

	ts.clock.advance(time.Hour)
	stale := ts.putScan(ts.clock.Now().AddDate(-2, 0, 0), store.StatusDone, nil)
	s2, err := New(ts.s.cfg, ts.db, Options{Now: ts.clock.Now, Logger: ts.s.log})
	require.NoError(t, err)
	s2.Sweep(ctx)
	assert.Equal(t, 1, runs(), "not repeated after a restart within the day")
	assert.True(t, ts.scanExists(stale.ID))
	assert.Equal(t, testNow.Add(24*time.Hour), s2.Retention().NextDaily)

	ts.clock.advance(23 * time.Hour)
	s2.Sweep(ctx)
	assert.Equal(t, 2, runs(), "due again 24 hours after the last run")
	assert.False(t, ts.scanExists(stale.ID))
}

// 2,500 old scans are deleted in batches; when the per-sweep budget runs out the run continues
// at the next sweep and is recorded once, with the counts of both sweeps.
func TestRetention_BatchesAndBudget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ts := newTestServer(t)
	for range 2500 {
		ts.putScan(testNow.AddDate(-2, 0, 0), store.StatusQueued, nil)
	}
	rows, _, err := ts.db.History(ctx, store.HistoryFilter{Visibility: store.Visibility{Now: testNow}, Status: store.StatusQueued, Limit: 10000})
	require.NoError(t, err)
	for _, sc := range rows {
		require.NoError(t, ts.db.FailScan(ctx, sc.ID, "x", testNow))
	}

	// A wall clock that moves 15 s at every look: with the 60 s budget a sweep runs the two
	// every-sweep jobs and one daily batch.
	wall := testNow
	ts.s.wall = func() time.Time { t := wall; wall = wall.Add(15 * time.Second); return t }

	ts.s.Sweep(ctx)
	assert.Equal(t, 2500-1000, ts.count("scans"), "first sweep: one batch of 1,000")
	assert.NotContains(t, ts.auditActions(), "retention.run")
	_, ok, err := ts.db.Setting(ctx, settingRetentionLastRun)
	require.NoError(t, err)
	assert.False(t, ok, "an unfinished run is not recorded")

	// The run resumes where it stopped: two more batches, then one job per sweep. Restarting from
	// the first job each time would never reach the last ones with this budget.
	for range 7 {
		ts.s.Sweep(ctx)
	}
	assert.Equal(t, 0, ts.count("scans"))
	es, err := ts.db.AuditPage(ctx, 0, 10)
	require.NoError(t, err)
	var detail string
	for _, e := range es {
		if e.Action == "retention.run" {
			detail = e.Detail
		}
	}
	assert.Contains(t, detail, "scans=2500", "the counts add up across sweeps")
	assert.Equal(t, int64(2500), ts.s.Retention().Counts["scans"])
}

// The audit row cap, and the admin's retention period overriding the environment's.
func TestRetention_AuditCapAndOverride(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ts := newTestServer(t)
	ts.s.cfg.AuditMaxRows = 5 // below the configurable minimum, to keep the test small
	for i := range 20 {
		require.NoError(t, ts.db.Audit(ctx, store.AuditEntry{At: testNow.Add(-time.Duration(i) * time.Minute), Actor: "admin", Action: "a" + strconv.Itoa(i)}))
	}
	recent := ts.putScan(testNow.AddDate(0, 0, -10), store.StatusDone, nil)
	require.NoError(t, ts.db.SetSetting(ctx, settingRetentionDays, "7"))
	assert.Equal(t, 7, ts.s.retentionDays(ctx))

	ts.s.Sweep(ctx)
	assert.Equal(t, 5+1, ts.count("audit_log"), "trimmed to the cap, then the retention.run entry")
	assert.False(t, ts.scanExists(recent.ID), "the admin's 7 days apply")

	for _, bad := range []string{"0", "3651", "x"} {
		require.NoError(t, ts.db.SetSetting(ctx, settingRetentionDays, bad))
		assert.Equal(t, 365, ts.s.retentionDays(ctx), "an invalid stored value falls back to the environment: %q", bad)
	}
}

// A failing job is logged and shown, and the next sweep tries again.
func TestRetention_Error(t *testing.T) {
	t.Parallel()
	ts := newTestServer(t)
	require.NoError(t, ts.db.Close())
	ts.s.Sweep(context.Background())
	assert.NotEmpty(t, ts.s.Retention().Err)
	assert.Contains(t, ts.logs.String(), `"msg":"retention"`)
}
