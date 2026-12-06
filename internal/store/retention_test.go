package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// drain calls a batched delete until it returns fewer rows than the batch, and returns the
// total and the number of calls.
func drain(t *testing.T, batch int, f func(batch int) (int64, error)) (total int64, calls int) {
	t.Helper()
	for {
		n, err := f(batch)
		require.NoError(t, err)
		total += n
		calls++
		if n < int64(batch) {
			return total, calls
		}
	}
}

func exists(t *testing.T, db *store.DB, id string) bool {
	t.Helper()
	_, err := db.GetScan(context.Background(), id)
	if err == store.ErrNotFound {
		return false
	}
	require.NoError(t, err)
	return true
}

func TestDeleteExpired(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	exp := testNow.Add(time.Hour)
	gone := put(t, db, store.StatusDone, func(s *store.Scan) { s.Listed, s.ExpiresAt = false, exp })
	later := put(t, db, store.StatusDone, func(s *store.Scan) { s.Listed, s.ExpiresAt = false, exp.Add(time.Second) })
	queued := put(t, db, store.StatusQueued, func(s *store.Scan) { s.Listed, s.ExpiresAt = false, exp.Add(-time.Hour) })
	kept := put(t, db, store.StatusDone, nil)

	n, err := db.DeleteExpired(ctx, exp.Add(-time.Second), 100)
	require.NoError(t, err)
	assert.Zero(t, n, "one second before")
	n, err = db.DeleteExpired(ctx, exp, 100)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n, "at the expiry")
	assert.False(t, exists(t, db, gone.ID))
	assert.True(t, exists(t, db, later.ID))
	assert.True(t, exists(t, db, queued.ID), "queued scans are never deleted")
	assert.True(t, exists(t, db, kept.ID))
}

func TestPruneProbes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	old := put(t, db, store.StatusDone, nil)
	fresh := put(t, db, store.StatusDone, func(s *store.Scan) { s.CreatedAt = testNow.Add(time.Hour) })
	n, err := db.PruneProbes(ctx, testNow, 100)
	require.NoError(t, err)
	assert.Zero(t, n, "created_at equal to the bound stays")
	n, err = db.PruneProbes(ctx, testNow.Add(time.Second), 100)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
	_, err = db.ProbeJSON(ctx, old.ID)
	require.ErrorIs(t, err, store.ErrNotFound)
	_, err = db.ProbeJSON(ctx, fresh.ID)
	require.NoError(t, err)
	got, err := db.GetScan(ctx, old.ID)
	require.NoError(t, err)
	assert.NotEmpty(t, got.ResultJSON, "only the probe goes")
}

// 2,500 old scans go in three batches of 1,000; queued and running scans and new ones stay; a
// derived scan survives its source.
func TestDeleteScansBefore_Batches(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	for range 2500 {
		s := newScan()
		require.NoError(t, db.CreateScan(ctx, s))
		require.NoError(t, db.FailScan(ctx, s.ID, "x", testNow))
	}
	queued := put(t, db, store.StatusQueued, nil)
	running := put(t, db, store.StatusRunning, nil)
	source := put(t, db, store.StatusDone, nil)
	derived := put(t, db, store.StatusDone, func(s *store.Scan) { s.ReuseOf, s.CreatedAt = source.ID, testNow.Add(time.Hour) })

	total, calls := drain(t, 1000, func(b int) (int64, error) { return db.DeleteScansBefore(ctx, testNow.Add(time.Second), b) })
	assert.Equal(t, int64(2501), total)
	assert.Equal(t, 3, calls)
	assert.True(t, exists(t, db, queued.ID))
	assert.True(t, exists(t, db, running.ID))
	assert.False(t, exists(t, db, source.ID))
	got, err := db.GetScan(ctx, derived.ID)
	require.NoError(t, err)
	assert.Empty(t, got.ReuseOf, "reuse_of is set to NULL")
}

func TestDeleteOrphanCertificates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	a := newScan()
	require.NoError(t, db.CreateScan(ctx, a))
	require.NoError(t, db.StartScan(ctx, a.ID, testNow))
	require.NoError(t, db.FinishScan(ctx, a.ID, outcome(testNow))) // certificates aa and bb
	b := newScan()
	require.NoError(t, db.CreateScan(ctx, b))
	require.NoError(t, db.StartScan(ctx, b.ID, testNow))
	o := outcome(testNow)
	o.Certificates, o.Chains = o.Certificates[:1], o.Chains[:1] // aa only
	require.NoError(t, db.FinishScan(ctx, b.ID, o))

	n, err := db.DeleteOrphanCertificates(ctx, 100)
	require.NoError(t, err)
	assert.Zero(t, n, "both referenced")
	_, err = db.DeleteScansBefore(ctx, testNow.Add(time.Second), 1)
	require.NoError(t, err)
	// One scan is gone; whichever it was, aa is still referenced by the other.
	n, err = db.DeleteOrphanCertificates(ctx, 100)
	require.NoError(t, err)
	rows, err := store.RawQuery(db, `SELECT sha256 FROM certificates ORDER BY sha256`)
	require.NoError(t, err)
	assert.Contains(t, rows, "aa")
	assert.Equal(t, int(2-n), len(rows))
	_, err = db.DeleteScansBefore(ctx, testNow.Add(time.Second), 100)
	require.NoError(t, err)
	_, err = db.DeleteOrphanCertificates(ctx, 100)
	require.NoError(t, err)
	assert.Equal(t, "0", count(t, db, "certificates"))
}

func TestClearAnonymousIPs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	cut := testNow.AddDate(0, 0, -30)
	for _, e := range []store.AuditEntry{
		{At: cut.Add(-time.Second), Actor: "anonymous", ClientIP: "203.0.113.0/24", Action: "scan.create"},
		{At: cut.Add(-time.Second), Actor: "-", ClientIP: "2001:db8:1::/48", Action: "login.failed"},
		{At: cut.Add(-time.Second), Actor: "token:ci", ClientIP: "203.0.113.7", Action: "scan.create"},
		{At: cut, Actor: "anonymous", ClientIP: "198.51.100.0/24", Action: "scan.create"},
	} {
		require.NoError(t, db.Audit(ctx, e))
	}
	n, err := db.ClearAnonymousIPs(ctx, cut, 100)
	require.NoError(t, err)
	assert.Equal(t, int64(2), n)
	page, err := db.AuditPage(ctx, 0, 10)
	require.NoError(t, err)
	got := map[string]string{}
	for _, e := range page {
		got[e.Actor+"@"+e.At.Format(time.RFC3339)] = e.ClientIP
	}
	assert.Equal(t, map[string]string{
		"anonymous@" + cut.Add(-time.Second).Format(time.RFC3339): "",
		"-@" + cut.Add(-time.Second).Format(time.RFC3339):         "",
		"token:ci@" + cut.Add(-time.Second).Format(time.RFC3339):  "203.0.113.7",
		"anonymous@" + cut.Format(time.RFC3339):                   "198.51.100.0/24",
	}, got)
	assert.Equal(t, "4", count(t, db, "audit_log"), "entries stay")
}

func TestAuditRetentionAndCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	for i := range 30 {
		require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow.Add(time.Duration(i) * time.Minute), Actor: "admin", Action: "x"}))
	}
	n, err := db.DeleteAuditBefore(ctx, testNow.Add(5*time.Minute), 100)
	require.NoError(t, err)
	assert.Equal(t, int64(5), n)

	total, calls := drain(t, 10, func(b int) (int64, error) { return db.TrimAudit(ctx, 3, b) })
	assert.Equal(t, int64(22), total)
	assert.Equal(t, 3, calls)
	page, err := db.AuditPage(ctx, 0, 10)
	require.NoError(t, err)
	require.Len(t, page, 3)
	assert.Equal(t, testNow.Add(29*time.Minute), page[0].At, "the newest stay")
	n, err = db.TrimAudit(ctx, 3, 10)
	require.NoError(t, err)
	assert.Zero(t, n)
}
