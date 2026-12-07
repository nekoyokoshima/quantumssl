package store_test

// Phase 6 security review (review 8): tests that prove findings. Each one failed before the
// fix (D-149).

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// R8-L4: HostScans had no lower bound on created_at that an index could use (OR started_at OR status),
// so it read every stored result of the host, up to a year of them. It runs before the rate limit for
// every request, and once more while the queue's lock is held, which every worker and every other visitor
// needs. Fixed: every part of the query goes through an index. The test looks at SQLite's plan and not
// at a clock, which is too coarse on Windows.
func TestReview8_HostScansReadsTheWholeHistory(t *testing.T) {
	db := openDB(t, t.TempDir(), store.Options{})
	for n := 1; n <= 2; n++ { // the host, and the host with another SNI
		args := make([]any, 2+2*n)
		for i := range args {
			args[i] = "x"
		}
		plan, err := store.RawQuery(db, "EXPLAIN QUERY PLAN "+store.HostScansSQL(n), args...)
		require.NoError(t, err)
		all := strings.Join(plan, "\n")
		assert.NotContains(t, all, "SCAN scans", "a part of the query reads the whole table or index")
		for _, want := range []string{"scans_created (created_at>?)", "scans_started (started_at>?)", "scans_status (status=?)", "(id=?)"} {
			assert.Contains(t, all, want)
		}
	}
}

// R8-I2: "Delete a result" also deletes "the results graded from the same scan". They are found
// through reuse_of, which is cleared when the scan that probed is deleted: after one hour if it was a
// "Do not keep" scan. A sibling with the same certificates then stays, and the page says "Deleted: 1 result".
func TestReview8_DeleteMissesSiblingsOfADeletedSource(t *testing.T) {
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
// readable in an index page after the delete and the scrub, until that page is written anew. Fixed: the
// file is rewritten every 30 days, not once.
func TestReview8_SplitPagesKeepDeletedHostNames(t *testing.T) {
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
	ran, err := db.Compact(ctx, 0) // the portal does it every 30 days
	require.NoError(t, err)
	require.True(t, ran)
	b, err := os.ReadFile(filepath.Join(dir, store.FileName)) // #nosec G304 -- a test's temporary folder
	require.NoError(t, err)
	for i := 0; i < len(hosts); i += 2 {
		assert.False(t, bytes.Contains(b, []byte(hosts[i])), "%s was deleted and is still in the file", hosts[i])
	}
}
