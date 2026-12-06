package downloads_test

// Phase 3b security review (review 4): properties that hold today.

import (
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/server/downloads"
)

// A file that changes after it was hashed (another size) is checked again before it is served,
// and refused once it no longer matches checksums.txt, even inside the listing cache.
func TestReview4_ChangedFileRecheckedBeforeServing(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := "quantumssl_1.2.3_linux_amd64.tar.gz"
	write(t, dir, name, "good")
	write(t, dir, downloads.ChecksumsFile, sum([]byte("good"))+"  "+name+"\n")
	c := &clock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	folder := downloads.New(dir, c.Now, slog.New(slog.DiscardHandler))
	f, _, ok := folder.Open(name)
	require.True(t, ok)
	require.NoError(t, f.Close())

	write(t, dir, name, "tampered!") // the listing is still cached
	_, _, ok = folder.Open(name)
	assert.False(t, ok)
	assert.Contains(t, folder.List().Unavailable, name)
}

// Names are matched exactly against the listing: other spellings, separators, dotfiles, links
// and names that only os.Root would reject never open anything.
func TestReview4_OpenRefusesOtherSpellings(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "checksums.txt", "")
	write(t, dir, ".env", "SECRET=1")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o700))
	write(t, filepath.Join(dir, "sub"), "x.txt", "x")
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink("checksums.txt", filepath.Join(dir, "link.txt")))
		require.NoError(t, os.Symlink(filepath.Join(dir, "sub"), filepath.Join(dir, "subdir")))
	}
	c := &clock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	folder := downloads.New(dir, c.Now, slog.New(slog.DiscardHandler))
	for _, n := range []string{"CHECKSUMS.TXT", "checksums.txt.", "checksums.txt ", ".env", "sub", "sub/x.txt", "sub\\x.txt",
		"link.txt", "subdir/x.txt", "../" + filepath.Base(dir) + "/checksums.txt", "./checksums.txt", "checksums.txt\x00", "",
		strings.Repeat("a", 129)} {
		f, _, ok := folder.Open(n)
		if ok {
			_ = f.Close()
		}
		assert.False(t, ok, "%q", n)
	}
	f, _, ok := folder.Open("checksums.txt")
	require.True(t, ok)
	require.NoError(t, f.Close())
}
