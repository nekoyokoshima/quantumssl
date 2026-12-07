package store_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// D-143: a result is deleted with the ones graded from the same probe and with the certificates
// nothing else uses, and other results keep theirs.
func TestDeleteResult(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, which := range []string{"source", "derived"} {
		db := openDB(t, t.TempDir(), store.Options{})
		src := newScan()
		require.NoError(t, db.SaveDone(ctx, src, outcome(testNow)))
		derived := newScan()
		derived.Profile, derived.ReuseOf = "nist", src.ID
		require.NoError(t, db.SaveDone(ctx, derived, outcome(testNow)))
		other := newScan()
		other.Target = "other.example"
		o := outcome(testNow)
		o.Certificates, o.Chains = o.Certificates[1:], o.Chains[1:2] // only "bb", the shared CA
		require.NoError(t, db.SaveDone(ctx, other, o))

		id := map[string]string{"source": src.ID, "derived": derived.ID}[which]
		n, err := db.DeleteResult(ctx, id)
		require.NoError(t, err, which)
		assert.Equal(t, int64(2), n, which)
		for _, gone := range []string{src.ID, derived.ID} {
			_, err = db.GetScan(ctx, gone)
			require.ErrorIs(t, err, store.ErrNotFound)
		}
		_, err = db.GetScan(ctx, other.ID)
		require.NoError(t, err)
		rows, err := store.RawQuery(db, "SELECT sha256 FROM certificates")
		require.NoError(t, err)
		assert.Equal(t, []string{"bb"}, rows, "the leaf is gone, the CA is still used")
		assert.Equal(t, "2", count(t, db, "findings"))
		_, err = db.DeleteResult(ctx, id)
		require.ErrorIs(t, err, store.ErrNotFound, "twice")
	}

	db := openDB(t, t.TempDir(), store.Options{})
	src := newScan()
	require.NoError(t, db.SaveDone(ctx, src, outcome(testNow)))
	queued := newScan()
	queued.Profile, queued.ReuseOf = "nist", src.ID
	require.NoError(t, db.CreateScan(ctx, queued))
	for _, id := range []string{src.ID, queued.ID} {
		_, err := db.DeleteResult(ctx, id)
		require.ErrorIs(t, err, store.ErrBusy)
	}
	assert.Equal(t, "2", count(t, db, "scans"), "nothing is deleted while one of them is open")
}
