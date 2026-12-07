package store_test

// Phase 6 security review (review 8): properties that were attacked and hold, kept as tests so they
// stay true.

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

const (
	review8Dir    = "REVIEW8_COMPACT_DIR"
	review8Marker = "marker-review8.example"
)

// TestReview8_CompactHelper is the process that TestReview8_CompactKilled kills.
func TestReview8_CompactHelper(t *testing.T) {
	dir := os.Getenv(review8Dir)
	if dir == "" {
		t.Skip("only as a child process")
	}
	db := openDB(t, dir, store.Options{})
	fmt.Println("ready")
	_, err := db.Compact(context.Background(), time.Hour)
	require.NoError(t, err)
	fmt.Println("finished")
}

// review8OldDatabase is a database of about 25 MB as an earlier version left it: marker was deleted
// and is still in the file.
func review8OldDatabase(t *testing.T, dir string) {
	t.Helper()
	ctx := context.Background()
	db := openDB(t, dir, store.Options{})
	require.NoError(t, store.RawExec(db, "PRAGMA secure_delete = 0"))
	for range 300 {
		require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow, Actor: "anonymous", Action: "scan.create", Detail: review8Marker}))
	}
	review8History(t, db, 2500)
	_, err := db.DeleteAuditBefore(ctx, testNow.Add(time.Hour), 1000)
	require.NoError(t, err)
	_, err = db.Scrub(ctx)
	require.NoError(t, err)
	require.NoError(t, db.Close())
	require.Positive(t, onDisk(t, dir, review8Marker))
}

func review8CheckAfter(t *testing.T, dir, when string) {
	t.Helper()
	ctx := context.Background()
	db := openDB(t, dir, store.Options{})
	rows, err := store.RawQuery(db, "PRAGMA integrity_check")
	require.NoError(t, err)
	assert.Equal(t, []string{"ok"}, rows, when)
	assert.Equal(t, "2500", count(t, db, "scans"), when)
	_, err = db.Compact(ctx, time.Hour) // the next start
	require.NoError(t, err, when)
	assert.Zero(t, onDisk(t, dir, review8Marker), when)
	files, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, f := range files {
		assert.True(t, strings.HasPrefix(f.Name(), store.FileName), "%s: a copy of the data is left behind: %s", when, f.Name())
	}
	require.NoError(t, db.Close())
}

// The portal is killed at different moments of the one-time VACUUM: the data is complete, no copy of
// it stays in the data folder, and the next start finishes the work.
func TestReview8_CompactKilled(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("kills a child process")
	}
	t.Parallel()
	old := t.TempDir()
	review8OldDatabase(t, old)
	for _, wait := range []time.Duration{0, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond} {
		dir := t.TempDir()
		b, err := os.ReadFile(filepath.Join(old, store.FileName)) // #nosec G304 -- a test's temporary folder
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, store.FileName), b, 0o600))
		cmd := exec.Command(os.Args[0], "-test.run=^TestReview8_CompactHelper$", "-test.v") // #nosec G204 -- this test binary
		cmd.Env = append(os.Environ(), review8Dir+"="+dir)
		out, err := cmd.StdoutPipe()
		require.NoError(t, err)
		require.NoError(t, cmd.Start())
		seen := []byte{}
		for buf := make([]byte, 256); !bytes.Contains(seen, []byte("ready")); {
			n, err := out.Read(buf)
			require.NoError(t, err)
			seen = append(seen, buf[:n]...)
		}
		time.Sleep(wait)
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		review8CheckAfter(t, dir, fmt.Sprintf("killed after %s", wait))
	}
}

// The start is cancelled (SIGTERM) during the VACUUM: the same.
func TestReview8_CompactCancelled(t *testing.T) {
	t.Parallel()
	for _, wait := range []time.Duration{time.Millisecond, 10 * time.Millisecond, 30 * time.Millisecond} {
		dir := t.TempDir()
		review8OldDatabase(t, dir)
		db := openDB(t, dir, store.Options{})
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		_, _ = db.Compact(ctx, time.Hour)
		cancel()
		require.NoError(t, db.Audit(context.Background(), store.AuditEntry{At: testNow, Actor: "server", Action: "server.start"}), "the writer still works")
		require.NoError(t, db.Close())
		review8CheckAfter(t, dir, fmt.Sprintf("cancelled after %s", wait))
	}
}

// A reader that stays open delays the scrub by the busy timeout at most; it says so, writes go on, and
// the next one clears the log.
func TestReview8_ScrubWithABusyReader(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{BusyTimeout: 200 * time.Millisecond})
	write := func(detail string) {
		require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow, Actor: "anonymous", Action: "a", Detail: detail}))
	}
	write(review8Marker)
	r, err := sql.Open("sqlite", filepath.Join(dir, store.FileName)+"?_pragma=query_only(1)")
	require.NoError(t, err)
	defer r.Close()
	tx, err := r.BeginTx(ctx, nil)
	require.NoError(t, err)
	var n int
	require.NoError(t, tx.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&n))
	_, err = db.DeleteAuditBefore(ctx, testNow.Add(time.Hour), 10)
	require.NoError(t, err)
	start := time.Now()
	done, err := db.Scrub(ctx)
	require.NoError(t, err)
	assert.False(t, done)
	assert.Less(t, time.Since(start), 10*time.Second)
	write("after")
	require.NoError(t, tx.Rollback())
	done, err = db.Scrub(ctx)
	require.NoError(t, err)
	assert.True(t, done)
	assert.Zero(t, onDisk(t, dir, review8Marker))
}

// review8History stores n finished results of one host, ten minutes apart, all older than testNow.
func review8History(t *testing.T, db *store.DB, n int) {
	t.Helper()
	require.NoError(t, store.RawExec(db, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < ?)
  INSERT INTO scans (id, kind, target, port, profile, source, submitted_by, tool_version, rules_version, rating_version, created_at, started_at, status, result_json)
  SELECT printf('%026d', i), 'tls', 'www.example.com', 443, 'nist', 'portal', 'anonymous', 't', 't', 't', at, at, 'done', hex(zeroblob(5000))
  FROM (SELECT i, strftime('%Y-%m-%dT%H:%M:%f000Z', '2026-11-30', '-' || (i * 10) || ' minutes') AS at FROM c)`, n))
}
