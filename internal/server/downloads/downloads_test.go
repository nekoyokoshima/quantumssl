package downloads_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/server/downloads"
)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func write(t *testing.T, dir, name, data string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600))
}

// Fixture is the release folder of plan §10: six archives, checksums.txt with one wrong line, a
// signature and an SBOM, plus files that must never be listed.
func fixture(t *testing.T) (dir string, outside string) {
	t.Helper()
	dir = t.TempDir()
	var sums []string
	for _, osArch := range []string{"linux_amd64", "linux_arm64", "darwin_amd64", "darwin_arm64", "windows_amd64", "windows_arm64"} {
		ext := ".tar.gz"
		if strings.HasPrefix(osArch, "windows") {
			ext = ".zip"
		}
		name := "quantumssl_1.2.3_" + osArch + ext
		data := "archive " + osArch
		write(t, dir, name, data)
		if osArch == "darwin_arm64" {
			sums = append(sums, strings.Repeat("0", 64)+"  "+name) // the wrong line
		} else {
			sums = append(sums, sum([]byte(data))+"  "+name)
		}
	}
	write(t, dir, "checksums.txt.sig", "signature")
	sums = append(sums, sum([]byte("signature"))+" *checksums.txt.sig", "# a comment line", "not a checksum line")
	write(t, dir, "checksums.txt", strings.Join(sums, "\n")+"\n")
	write(t, dir, "quantumssl_1.2.3.sbom.json", `{"sbom":true}`)
	write(t, dir, "CHANGELOG.md", "# changes")
	write(t, dir, "notes.bin", "other")
	write(t, dir, ".hidden", "dotfile")
	write(t, dir, "with space.txt", "space")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o750))
	write(t, filepath.Join(dir, "sub"), "inner.txt", "inner")
	outside = filepath.Join(t.TempDir(), "secret.txt")
	require.NoError(t, os.WriteFile(outside, []byte("outside the folder"), 0o600))
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "link.txt")))
		require.NoError(t, os.Symlink(filepath.Join(dir, "notes.bin"), filepath.Join(dir, "inner-link.bin")))
	}
	return dir, outside
}

func names(fs []downloads.File) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Name)
	}
	return out
}

func TestList(t *testing.T) {
	t.Parallel()
	dir, _ := fixture(t)
	c := &clock{now: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	var logs strings.Builder
	f := downloads.New(dir, c.Now, slog.New(slog.NewTextHandler(&logs, nil)))
	require.NoError(t, f.Check())
	l := f.List()
	assert.False(t, l.Unreadable)
	assert.Equal(t, []string{"CHANGELOG.md", "checksums.txt", "checksums.txt.sig", "notes.bin", "quantumssl_1.2.3.sbom.json",
		"quantumssl_1.2.3_darwin_amd64.tar.gz", "quantumssl_1.2.3_linux_amd64.tar.gz", "quantumssl_1.2.3_linux_arm64.tar.gz",
		"quantumssl_1.2.3_windows_amd64.zip", "quantumssl_1.2.3_windows_arm64.zip"}, names(l.Files),
		"no dotfile, folder, symbolic link, odd name or mismatching file")
	assert.Equal(t, []string{"quantumssl_1.2.3_darwin_arm64.tar.gz"}, l.Unavailable, "G41: a mismatch is neither listed nor served")
	assert.Contains(t, logs.String(), "quantumssl_1.2.3_darwin_arm64.tar.gz", "the mismatch is logged with its name")
	assert.Equal(t, "1.2.3", l.Version())

	byName := map[string]downloads.File{}
	for _, x := range l.Files {
		byName[x.Name] = x
	}
	a := byName["quantumssl_1.2.3_linux_amd64.tar.gz"]
	assert.Equal(t, downloads.File{Name: a.Name, Size: int64(len("archive linux_amd64")), SHA256: sum([]byte("archive linux_amd64")),
		Checksum: downloads.Match, Kind: downloads.KindArchive, OS: "linux", Arch: "amd64", Version: "1.2.3", ModTime: a.ModTime}, a)
	assert.Equal(t, downloads.KindSignature, byName["checksums.txt.sig"].Kind)
	assert.Equal(t, downloads.Match, byName["checksums.txt.sig"].Checksum, "binary-mode line")
	assert.Equal(t, downloads.KindChecksums, byName["checksums.txt"].Kind)
	assert.Equal(t, downloads.Missing, byName["checksums.txt"].Checksum)
	assert.Equal(t, downloads.KindSBOM, byName["quantumssl_1.2.3.sbom.json"].Kind)
	assert.Equal(t, downloads.KindChangelog, byName["CHANGELOG.md"].Kind)
	assert.Equal(t, downloads.KindOther, byName["notes.bin"].Kind)
	assert.Equal(t, downloads.Missing, byName["notes.bin"].Checksum)

	// Cached for a minute on the injected clock, then read again.
	write(t, dir, "late.txt", "late")
	assert.NotContains(t, names(f.List().Files), "late.txt")
	c.advance(downloads.CacheFor)
	assert.Contains(t, names(f.List().Files), "late.txt")
}

func TestOpen(t *testing.T) {
	t.Parallel()
	dir, _ := fixture(t)
	c := &clock{now: time.Now()}
	f := downloads.New(dir, c.Now, slog.New(slog.DiscardHandler))
	file, info, ok := f.Open("quantumssl_1.2.3_linux_amd64.tar.gz")
	require.True(t, ok)
	b, err := io.ReadAll(file)
	require.NoError(t, err)
	require.NoError(t, file.Close())
	assert.Equal(t, "archive linux_amd64", string(b))
	assert.Equal(t, "application/gzip", downloads.ContentType(info.Name))
	for _, name := range []string{"../x", "..", "a/b", `a\b`, ".hidden", "with space.txt", "sub", "link.txt", "inner-link.bin",
		"quantumssl_1.2.3_darwin_arm64.tar.gz", "nope", "", "%2e%2e%2fx", strings.Repeat("a", 129)} {
		_, _, ok := f.Open(name)
		assert.False(t, ok, name)
	}
	// A file changed after it was hashed is checked again before it is served: once it no longer
	// matches checksums.txt it is withdrawn.
	write(t, dir, "quantumssl_1.2.3_linux_arm64.tar.gz", "replaced after hashing!")
	future := time.Now().Add(time.Hour)
	require.NoError(t, os.Chtimes(filepath.Join(dir, "quantumssl_1.2.3_linux_arm64.tar.gz"), future, future))
	_, _, ok = f.Open("quantumssl_1.2.3_linux_arm64.tar.gz")
	assert.False(t, ok, "re-checked and refused")
	assert.Contains(t, f.List().Unavailable, "quantumssl_1.2.3_linux_arm64.tar.gz")
}

func TestContentType(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{"a.tar.gz": "application/gzip", "a.zip": "application/zip", "checksums.txt": "text/plain; charset=utf-8",
		"CHANGELOG.md": "text/plain; charset=utf-8", "a.sbom.json": "application/json", "a.sig": "application/octet-stream", "x.html": "application/octet-stream"} {
		assert.Equal(t, want, downloads.ContentType(name), name)
	}
}

func TestFolders(t *testing.T) {
	t.Parallel()
	now := time.Now
	log := slog.New(slog.DiscardHandler)
	missing := downloads.New(filepath.Join(t.TempDir(), "missing"), now, log)
	assert.Error(t, missing.Check())
	assert.True(t, missing.List().Unreadable)
	assert.Error(t, downloads.New("", now, log).Check())

	empty := downloads.New(t.TempDir(), now, log)
	require.NoError(t, empty.Check())
	assert.Empty(t, empty.List().Files)

	many := t.TempDir()
	for i := range downloads.MaxFiles + 1 {
		write(t, many, fmt.Sprintf("file%03d.txt", i), "x")
	}
	l := downloads.New(many, now, log).List()
	assert.Len(t, l.Files, downloads.MaxFiles)
	assert.True(t, l.Truncated)

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Log("permission case skipped (Windows or root)")
		return
	}
	locked := t.TempDir()
	write(t, locked, "a.txt", "a")
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) }) // #nosec G302 -- restore the test folder for cleanup
	unreadable := downloads.New(locked, now, log)
	assert.Error(t, unreadable.Check())
	assert.True(t, unreadable.List().Unreadable)
}

// Files over 1 GiB are refused; checksums.txt over 1 MiB is not read.
func TestLimits(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write(t, dir, "data.bin", "data")
	big := strings.Repeat(sum([]byte("data"))+"  data.bin\n", downloads.MaxChecksums/75+1)
	write(t, dir, "checksums.txt", big)
	l := downloads.New(dir, time.Now, slog.New(slog.DiscardHandler)).List()
	f, ok := l.Get("data.bin")
	require.True(t, ok)
	assert.Equal(t, downloads.Missing, f.Checksum, "an oversized checksums.txt is ignored")
	_, ok = l.Get("nope")
	assert.False(t, ok)

	sparse := t.TempDir()
	fh, err := os.Create(filepath.Join(sparse, "huge.bin")) // #nosec G304 -- test folder
	require.NoError(t, err)
	require.NoError(t, fh.Truncate(downloads.MaxSize+1)) // sparse: no disk space used
	require.NoError(t, fh.Close())
	write(t, sparse, "small.bin", "small")
	l = downloads.New(sparse, time.Now, slog.New(slog.DiscardHandler)).List()
	_, ok = l.Get("huge.bin")
	assert.False(t, ok, "over 1 GiB: neither listed nor served (review 4, R4-L3)")
	f, ok = l.Get("small.bin")
	require.True(t, ok)
	assert.Equal(t, sum([]byte("small")), f.SHA256, "every other file is hashed")
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	f := downloads.File{Name: "quantumssl_v2.0.0-rc1_windows_arm64.zip"}
	require.True(t, downloads.Describe(&f))
	assert.Equal(t, [4]string{downloads.KindArchive, "v2.0.0-rc1", "windows", "arm64"}, [4]string{f.Kind, f.Version, f.OS, f.Arch})
	for _, n := range []string{"quantumssl_1.0_freebsd_amd64.tar.gz", "quantumssl_1.0_linux_386.tar.gz", "quantumssl__linux_amd64.tar.gz", "quantumssl_1.0_linux_amd64.tgz"} {
		f := downloads.File{Name: n}
		require.True(t, downloads.Describe(&f), n)
		assert.Equal(t, downloads.KindOther, f.Kind, n)
	}
	for n, kind := range map[string]string{"cosign.pub": downloads.KindSignature, "a.pem": downloads.KindSignature, "a.sigstore.json": downloads.KindSignature,
		"a.spdx.json": downloads.KindSBOM, "a.cdx.json": downloads.KindSBOM} {
		f := downloads.File{Name: n}
		require.True(t, downloads.Describe(&f))
		assert.Equal(t, kind, f.Kind, n)
	}
	assert.False(t, downloads.Describe(&downloads.File{Name: "../x"}))
}
