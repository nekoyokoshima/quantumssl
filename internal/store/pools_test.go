package store

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// One connection writes, and the others can only read, so two writers never meet inside the portal.
// Every connection waits for a lock.
func TestPools(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db, err := Open(ctx, t.TempDir(), Options{})
	require.NoError(t, err)
	defer db.Close()
	assert.Equal(t, 1, db.w.Stats().MaxOpenConnections)
	assert.Equal(t, readerConns, db.r.Stats().MaxOpenConnections)
	_, err = db.r.ExecContext(ctx, "CREATE TABLE x (a)")
	assert.ErrorContains(t, err, "readonly", "a reader cannot write")
	var ms int
	require.NoError(t, db.w.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&ms))
	assert.Equal(t, 5000, ms)
	for range readerConns {
		c, err := db.r.Conn(ctx)
		require.NoError(t, err)
		defer c.Close()
		require.NoError(t, c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&ms))
		assert.Equal(t, 5000, ms)
	}
}

// Something else holds the write lock for a moment: a reader inside SQLite, a checkpoint, an
// operator's shell. The portal's writer waits; with a timeout shorter than the lock it is refused.
func TestBusyTimeout(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db, err := Open(ctx, dir, Options{})
	require.NoError(t, err)
	defer db.Close()
	impatient, err := Open(ctx, dir, Options{BusyTimeout: time.Millisecond})
	require.NoError(t, err)
	defer impatient.Close()
	other, err := Open(ctx, dir, Options{})
	require.NoError(t, err)
	defer other.Close()

	lock, err := other.w.BeginTx(ctx, nil) // BEGIN IMMEDIATE (_txlock)
	require.NoError(t, err)
	e := AuditEntry{At: time.Now(), Actor: "anonymous", Action: "scan.done"}
	assert.ErrorContains(t, impatient.Audit(ctx, e), "SQLITE_BUSY")
	done := make(chan error, 1)
	go func() { done <- db.Audit(ctx, e) }()
	select {
	case err := <-done:
		t.Fatalf("it did not wait for the lock: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	require.NoError(t, lock.Rollback())
	require.NoError(t, <-done)
}
