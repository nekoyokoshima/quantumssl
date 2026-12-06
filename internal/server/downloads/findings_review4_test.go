package downloads_test

// Phase 3b security review (review 4): tests that prove findings. Each one failed before its
// t.Skip was added; remove the skip together with the fix.

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/server/downloads"
)

// R4-L3: a file over 1 GiB (MaxSize) was never hashed, so it is listed and served even when
// checksums.txt names it with another SHA-256 (G41: "a file whose SHA-256 does not match is
// neither listed nor served"). A sparse file keeps the test fast.
func TestReview4_OversizedFileServedDespiteChecksumLine(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := "quantumssl_1.2.3_linux_amd64.tar.gz"
	f, err := os.Create(filepath.Join(dir, name)) // #nosec G304 -- test folder
	require.NoError(t, err)
	require.NoError(t, f.Truncate(downloads.MaxSize+1))
	require.NoError(t, f.Close())
	write(t, dir, downloads.ChecksumsFile, strings.Repeat("0", 64)+"  "+name+"\n")

	c := &clock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	folder := downloads.New(dir, c.Now, slog.New(slog.DiscardHandler))
	got, ok := folder.List().Get(name)
	assert.False(t, ok, "listed with checksum state %q although checksums.txt gives another hash", got.Checksum)
	if file, _, ok := folder.Open(name); ok {
		_ = file.Close()
		t.Errorf("served without being checked against its checksums.txt line")
	}
}

// R4-I3: SHA-256 values are cached per (name, size, modification time). A file replaced by other
// bytes of the same size with its time kept (cp -p, rsync -t, tar -x, or anyone who can write the
// folder) is still "matches checksums.txt" and is served, after any number of re-listings.
func TestReview4_SameSizeAndTimeReplacementStillServed(t *testing.T) {
	t.Skip("review 4 R4-I3: accepted, not fixed (owner's decision, D-115): whoever can write the folder can rewrite checksums.txt, and Phase 4 bakes the folder into the image read-only")
	t.Parallel()
	dir := t.TempDir()
	name := "quantumssl_1.2.3_linux_amd64.tar.gz"
	good := "the real archive bytes"
	write(t, dir, name, good)
	write(t, dir, downloads.ChecksumsFile, sum([]byte(good))+"  "+name+"\n")
	path := filepath.Join(dir, name)
	st, err := os.Stat(path)
	require.NoError(t, err)

	c := &clock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	folder := downloads.New(dir, c.Now, slog.New(slog.DiscardHandler))
	_, ok := folder.List().Get(name)
	require.True(t, ok)

	evil := "the evil archive bytes"
	require.Len(t, evil, len(good))
	write(t, dir, name, evil)
	require.NoError(t, os.Chtimes(path, st.ModTime(), st.ModTime()))
	c.advance(time.Hour) // the listing cache is long gone

	file, info, ok := folder.Open(name)
	if ok {
		defer file.Close()
		b, err := io.ReadAll(file)
		require.NoError(t, err)
		t.Errorf("served %q as %s (%s) though its SHA-256 no longer matches checksums.txt", b, info.Name, info.Checksum)
	}
}
