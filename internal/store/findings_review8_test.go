package store_test

// Phase 6 security review (review 8): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// review8History stores n finished results of one host, ten minutes apart, all older than testNow.
func review8History(t *testing.T, db *store.DB, n int) {
	t.Helper()
	require.NoError(t, store.RawExec(db, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?)
  INSERT INTO scans (id, kind, target, port, profile, source, submitted_by, tool_version, rules_version, rating_version, created_at, started_at, status, result_json)
  SELECT printf('%026d', i), 'tls', 'www.example.com', 443, 'nist', 'portal', 'anonymous', 't', 't', 't', at, at, 'done', hex(zeroblob(5000))
  FROM (SELECT i, strftime('%Y-%m-%dT%H:%M:%f000Z', '2026-11-30', '-' || (i * 10) || ' minutes') AS at FROM c)`, n))
}

// R8-L4: HostScans has no lower bound on created_at that an index could use (OR started_at OR status),
// so it reads every stored result of the host, up to a year of them. It runs before the rate limit
// for every request, and once more while the queue's lock is held, which every worker and every other
// visitor needs. The query it replaced took the same time however long the history is.
func TestReview8_HostScansReadsTheWholeHistory(t *testing.T) {
	t.Skip("review 8: R8-L4, waiting for the owner's decision")
	ctx := context.Background()
	cost := func(n int) time.Duration {
		db := openDB(t, t.TempDir(), store.Options{})
		review8History(t, db, n)
		best := time.Hour
		for range 20 {
			start := time.Now()
			rows, err := db.HostScans(ctx, "www.example.com", testNow)
			require.NoError(t, err)
			require.Empty(t, rows)
			best = min(best, time.Since(start))
		}
		return best
	}
	few, many := cost(20), cost(10000)
	assert.Less(t, many, 20*few, fmt.Sprintf("20 old results: %s, 10,000 old results: %s", few, many))
}

// R8-I2: "Delete a result" also deletes "the results graded from the same scan". They are found
// through reuse_of, which is cleared when the scan that probed is deleted: after one hour if it was a
// "Do not keep" scan. A sibling with the same certificates then stays, and the page says "Deleted: 1 result".
func TestReview8_DeleteMissesSiblingsOfADeletedSource(t *testing.T) {
	t.Skip("review 8: R8-I2, waiting for the owner's decision")
	ctx := context.Background()
	db := openDB(t, t.TempDir(), store.Options{})
	src := newScan()
	src.Listed, src.ExpiresAt = false, testNow.Add(time.Hour)
	require.NoError(t, db.SaveDone(ctx, src, outcome(testNow)))
	var ids []string
	for _, profile := range []string{"cnsa2", "nist"} { // two visitors who asked within the window
		sc := newScan()
		sc.Profile, sc.ReuseOf = profile, src.ID
		require.NoError(t, db.SaveDone(ctx, sc, outcome(testNow)))
		ids = append(ids, sc.ID)
	}
	n, err := db.DeleteExpired(ctx, testNow.Add(2*time.Hour), 100)
	require.NoError(t, err)
	require.Equal(t, int64(1), n)
	_, err = db.DeleteResult(ctx, ids[0])
	require.NoError(t, err)
	_, err = db.GetScan(ctx, ids[1])
	require.ErrorIs(t, err, store.ErrNotFound, "graded from the same scan, with the same certificates")
}

// R8-L5: secure_delete overwrites a deleted cell, not the old copies that SQLite leaves in the unused
// part of a page when it splits a page and moves cells. About one in 1,000 deleted host names stays
// readable in an index page after the delete and the scrub, until that page is written anew. CompactOnce
// runs only once, so nothing clears it later.
func TestReview8_SplitPagesKeepDeletedHostNames(t *testing.T) {
	t.Skip("review 8: R8-L5, waiting for the owner's decision")
	ctx := context.Background()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{})
	rnd := rand.New(rand.NewPCG(1, 2)) // #nosec G404 -- a fixed sequence for a test
	var ids, hosts []string
	for i := range 1200 {
		sc := newScan()
		sc.Target, sc.SNI = fmt.Sprintf("q%08x-marker%d.example", rnd.Uint32(), i), ""
		o := outcome(testNow)
		o.Certificates, o.Chains = nil, nil
		require.NoError(t, db.SaveDone(ctx, sc, o))
		ids, hosts = append(ids, sc.ID), append(hosts, sc.Target)
	}
	for i := 0; i < len(ids); i += 2 {
		_, err := db.DeleteResult(ctx, ids[i])
		require.NoError(t, err)
	}
	done, err := db.Scrub(ctx)
	require.NoError(t, err)
	require.True(t, done)
	b, err := os.ReadFile(filepath.Join(dir, store.FileName)) // #nosec G304 -- a test's temporary folder
	require.NoError(t, err)
	for i := 0; i < len(hosts); i += 2 {
		assert.False(t, bytes.Contains(b, []byte(hosts[i])), "%s was deleted and is still in the file", hosts[i])
	}
}
