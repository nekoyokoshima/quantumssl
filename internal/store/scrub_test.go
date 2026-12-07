package store_test

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// onDisk counts marker in the database file and its WAL file.
func onDisk(t *testing.T, dir, marker string) (n int) {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, store.FileName+"*"))
	require.NoError(t, err)
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- a test's temporary folder
		require.NoError(t, err)
		n += bytes.Count(b, []byte(marker))
	}
	return n
}

// D-143: deleted data is gone from the files, not only from the tables: audit entries, cleared
// addresses, results (long values use overflow pages) and certificates.
func TestDeletedTextIsGoneFromTheFiles(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{})
	const host, ip, name = "marker-host.example", "198.51.177.0/24", "MARKER-PERSON"
	for i := range 300 {
		require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow.Add(time.Duration(i) * time.Second), Actor: "anonymous",
			ClientIP: ip, Action: "scan.create", Detail: "scan x " + host + ":443 nist"}))
	}
	sc := newScan()
	sc.Target, sc.SNI = host, host
	o := outcome(testNow)
	o.ResultJSON = []byte(`{"items":["` + strings.Repeat(name+" ", 3000) + `"]}`)
	o.Certificates[0].Subject = "CN=" + name
	require.NoError(t, db.SaveDone(ctx, sc, o))
	require.Positive(t, onDisk(t, dir, host))
	require.Positive(t, onDisk(t, dir, name))

	_, err := db.ClearAnonymousIPs(ctx, testNow.Add(time.Hour), 1000)
	require.NoError(t, err)
	_, err = db.DeleteResult(ctx, sc.ID)
	require.NoError(t, err)
	done, err := db.Scrub(ctx)
	require.NoError(t, err)
	require.True(t, done)
	assert.Zero(t, onDisk(t, dir, ip), "cleared addresses")
	assert.Zero(t, onDisk(t, dir, name), "the result and its certificate")
	assert.Positive(t, onDisk(t, dir, host), "the audit log still has the host")

	_, err = db.DeleteAuditBefore(ctx, testNow.Add(time.Hour), 1000)
	require.NoError(t, err)
	_, err = db.Scrub(ctx)
	require.NoError(t, err)
	assert.Zero(t, onDisk(t, dir, host))
}

// D-146: text that an earlier version deleted without overwriting it is cleared once, also when the
// temporary folder is useless, as the container's small one is for a large database.
func TestCompact(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "it's data") // the folder's name is quoted
	db := openDB(t, dir, store.Options{})
	require.NoError(t, store.RawExec(db, "PRAGMA secure_delete = 0")) // as versions before 0.2.0 wrote
	const marker = "marker-old.example"
	for range 500 {
		require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow, Actor: "anonymous", Action: "scan.create", Detail: marker}))
	}
	keep := newScan()
	require.NoError(t, db.SaveDone(ctx, keep, outcome(testNow)))
	_, err := db.DeleteAuditBefore(ctx, testNow.Add(time.Hour), 1000)
	require.NoError(t, err)
	_, err = db.Scrub(ctx)
	require.NoError(t, err)
	require.Positive(t, onDisk(t, dir, marker), "deleted, and still in the file")
	require.NoError(t, db.Close())

	db = openDB(t, dir, store.Options{})
	ran, err := db.Compact(ctx, 30*24*time.Hour)
	require.NoError(t, err)
	assert.True(t, ran)
	assert.Zero(t, onDisk(t, dir, marker))
	got, err := db.GetScan(ctx, keep.ID)
	require.NoError(t, err)
	assert.Equal(t, "A", got.Grade, "the data is the same")
	rows, err := store.RawQuery(db, "PRAGMA integrity_check")
	require.NoError(t, err)
	assert.Equal(t, []string{"ok"}, rows)
	require.NoError(t, db.Close())

	db = openDB(t, dir, store.Options{})
	ran, err = db.Compact(ctx, 30*24*time.Hour)
	require.NoError(t, err)
	assert.False(t, ran, "not again within the 30 days")
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, f := range files {
		assert.True(t, strings.HasPrefix(f.Name(), store.FileName), "no copy is left behind: %s", f.Name())
	}
}

// BenchmarkCleanup measures what secure_delete costs: go test ./internal/store -run '^$' -bench Cleanup -benchtime 1x
func BenchmarkCleanup(b *testing.B) {
	ctx := context.Background()
	for b.Loop() {
		dir := b.TempDir()
		db, err := store.Open(ctx, dir, store.Options{})
		require.NoError(b, err)
		result := []byte(`{"items":["` + strings.Repeat("0123456789abcdef", 3000) + `"]}`) // 48 kB
		t0 := time.Now()
		for i := range 5000 {
			sc := newScan()
			sc.Target, sc.CreatedAt = fmt.Sprintf("host%d.example", i), testNow.AddDate(0, 0, -i%400)
			o := outcome(testNow)
			o.ResultJSON = result
			require.NoError(b, db.SaveDone(ctx, sc, o))
		}
		b.ReportMetric(float64(time.Since(t0).Microseconds())/5000, "µs/stored-result")
		t0 = time.Now()
		for i := range 20000 {
			require.NoError(b, db.Audit(ctx, store.AuditEntry{At: testNow.Add(time.Duration(-i) * time.Minute), Actor: "anonymous",
				ClientIP: "198.51.100.0/24", Action: "scan.create", Detail: "scan x host.example:443 nist"}))
		}
		b.ReportMetric(float64(time.Since(t0).Microseconds())/20000, "µs/audit-entry")
		t0 = time.Now()
		n, err := db.DeleteScansBefore(ctx, testNow.AddDate(0, 0, -200), 1000)
		require.NoError(b, err)
		b.ReportMetric(float64(time.Since(t0).Milliseconds()), "ms/delete-1000-results")
		require.Equal(b, int64(1000), n)
		t0 = time.Now()
		_, err = db.ClearAnonymousIPs(ctx, testNow, 1000)
		require.NoError(b, err)
		b.ReportMetric(float64(time.Since(t0).Microseconds())/1000, "ms/clear-1000-addresses")
		t0 = time.Now()
		_, err = db.DeleteAuditBefore(ctx, testNow, 1000)
		require.NoError(b, err)
		b.ReportMetric(float64(time.Since(t0).Microseconds())/1000, "ms/delete-1000-audit-entries")
		require.NoError(b, db.Close())
	}
}
