// Package downloads reads the portal's downloads folder (QUANTUMSSL_DOWNLOADS_DIR,
// docs/plans/phase-3b.md §10). Every file is opened through os.Root, so no name can leave the
// folder, symbolic links included. Only top-level regular files with plain names are listed, at
// most MaxFiles. Each file's SHA-256 is compared with checksums.txt: a file that does not match is
// neither listed nor served (G41).
package downloads

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxFiles is the most files listed.
	MaxFiles = 200
	// MaxSize is the largest file offered: anything larger is neither listed nor served
	// (review 4, R4-L3; release files are far smaller). Every listed file is hashed.
	MaxSize = 1 << 30
	// MaxChecksums is the largest checksums.txt read.
	MaxChecksums = 1 << 20
	// CacheFor is how long a listing is reused (on the injected clock).
	CacheFor = time.Minute
	// ChecksumsFile is the name of the checksum list.
	ChecksumsFile = "checksums.txt"
)

// Checksum states of a file.
const (
	Match    = "match"    // the SHA-256 matches checksums.txt
	Missing  = "missing"  // not in checksums.txt (or there is no checksums.txt)
	Mismatch = "mismatch" // does not match: neither listed nor served (G41)
)

// Kinds of file.
const (
	KindArchive   = "archive"
	KindChecksums = "checksums"
	KindSignature = "signature"
	KindSBOM      = "sbom"
	KindChangelog = "changelog"
	KindOther     = "other"
)

var (
	// nameRE: a plain top-level name, no dotfiles (plan §10).
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// archiveRE: quantumssl_<version>_<os>_<arch>.tar.gz or .zip.
	archiveRE  = regexp.MustCompile(`^quantumssl_(v?[0-9][A-Za-z0-9.+-]{0,40})_(darwin|linux|windows)_(amd64|arm64)\.(tar\.gz|zip)$`)
	checksumRE = regexp.MustCompile(`^([0-9a-fA-F]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._-]{0,127})$`)
)

// ValidName reports whether a name may be listed or served.
func ValidName(name string) bool { return nameRE.MatchString(name) }

// File is one listed file.
type File struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	SHA256   string    `json:"sha256,omitempty"`
	Checksum string    `json:"checksum"`
	Kind     string    `json:"kind"`
	OS       string    `json:"os,omitempty"`
	Arch     string    `json:"arch,omitempty"`
	Version  string    `json:"version,omitempty"`
	ModTime  time.Time `json:"-"`
}

// Listing is the folder as the Downloads page shows it.
type Listing struct {
	// Files are the files that may be downloaded, by name.
	Files []File
	// Unavailable are the names whose SHA-256 does not match checksums.txt (G41).
	Unavailable []string
	// Truncated is set when the folder holds more than MaxFiles listable files.
	Truncated bool
	// Unreadable is set when the folder is missing or cannot be read.
	Unreadable bool
}

// Get returns a listed file by name.
func (l *Listing) Get(name string) (File, bool) {
	i := slices.IndexFunc(l.Files, func(f File) bool { return f.Name == name })
	if i < 0 {
		return File{}, false
	}
	return l.Files[i], true
}

// Version is the version found in the archive names (the newest by name), or "".
func (l *Listing) Version() string {
	v := ""
	for _, f := range l.Files {
		if f.Kind == KindArchive && f.Version > v {
			v = f.Version
		}
	}
	return v
}

type hashKey struct {
	name string
	size int64
	mod  time.Time
}

// Folder is the downloads folder with its listing and hash caches.
type Folder struct {
	dir string
	now func() time.Time
	log *slog.Logger

	mu       sync.Mutex
	listedAt time.Time
	listing  *Listing
	hashes   map[hashKey]string
}

// New opens nothing yet: the folder is read on the first listing.
func New(dir string, now func() time.Time, log *slog.Logger) *Folder {
	return &Folder{dir: dir, now: now, log: log, hashes: map[hashKey]string{}}
}

// Check reports whether the folder can be read, for the startup warning (§3).
func (f *Folder) Check() error {
	if f.dir == "" {
		return errors.New("no downloads folder is set")
	}
	r, err := os.OpenRoot(f.dir)
	if err != nil {
		return err
	}
	defer r.Close()
	d, err := r.Open(".")
	if err != nil {
		return err
	}
	defer d.Close()
	_, err = d.ReadDir(1)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// List returns the listing, cached for CacheFor on the injected clock.
func (f *Folder) List() *Listing {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listing != nil && f.now().Sub(f.listedAt) < CacheFor {
		return f.listing
	}
	f.listing, f.listedAt = f.read(), f.now()
	return f.listing
}

// Invalidate drops the cached listing (a file changed under it).
func (f *Folder) Invalidate() {
	f.mu.Lock()
	f.listing = nil
	f.mu.Unlock()
}

// read lists the folder. Called with mu held.
func (f *Folder) read() *Listing {
	l := &Listing{}
	root, err := os.OpenRoot(f.dir)
	if err != nil {
		l.Unreadable = true
		return l
	}
	defer root.Close()
	d, err := root.Open(".")
	if err != nil {
		l.Unreadable = true
		return l
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		l.Unreadable = true
		return l
	}
	var infos []fs.FileInfo
	for _, e := range entries {
		if !ValidName(e.Name()) || !e.Type().IsRegular() {
			continue // dotfiles, odd names, folders, symbolic links, devices
		}
		info, err := root.Lstat(e.Name())
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		infos = append(infos, info)
	}
	slices.SortFunc(infos, func(a, b fs.FileInfo) int { return strings.Compare(a.Name(), b.Name()) })
	if len(infos) > MaxFiles {
		infos, l.Truncated = infos[:MaxFiles], true
	}
	sums := f.checksums(root, infos)
	keep := map[hashKey]string{}
	for _, info := range infos {
		file := File{Name: info.Name(), Size: info.Size(), ModTime: info.ModTime().UTC(), Checksum: Missing}
		classify(&file)
		want, listed := sums[file.Name]
		if info.Size() > MaxSize {
			f.log.Warn("downloads: the file is over 1 GiB; it is not listed or served", "file", file.Name)
			continue
		}
		k := hashKey{info.Name(), info.Size(), info.ModTime()}
		h, ok := f.hashes[k]
		if !ok {
			if h, err = hashFile(root, info.Name()); err != nil {
				continue // unreadable: not listed
			}
		}
		keep[k], file.SHA256 = h, h
		switch {
		case listed && h == want:
			file.Checksum = Match
		case listed:
			file.Checksum = Mismatch
		}
		if file.Checksum == Mismatch {
			l.Unavailable = append(l.Unavailable, file.Name)
			f.log.Warn("downloads: the file does not match checksums.txt; it is not listed or served", "file", file.Name)
			continue
		}
		l.Files = append(l.Files, file)
	}
	f.hashes = keep // forget files that are gone or changed
	return l
}

// checksums reads checksums.txt: "<64 hex>  <name>" lines (text or binary mode); other lines are
// ignored. A missing, oversized or unreadable file gives no checksums.
func (f *Folder) checksums(root *os.Root, infos []fs.FileInfo) map[string]string {
	out := map[string]string{}
	i := slices.IndexFunc(infos, func(fi fs.FileInfo) bool { return fi.Name() == ChecksumsFile })
	if i < 0 || infos[i].Size() > MaxChecksums {
		return out
	}
	r, err := root.Open(ChecksumsFile)
	if err != nil {
		return out
	}
	defer r.Close()
	sc := bufio.NewScanner(io.LimitReader(r, MaxChecksums))
	sc.Buffer(make([]byte, 0, 4096), 4096)
	for sc.Scan() {
		if m := checksumRE.FindStringSubmatch(strings.TrimRight(sc.Text(), "\r")); m != nil {
			out[m[2]] = strings.ToLower(m[1])
		}
	}
	return out
}

func hashFile(root *os.Root, name string) (string, error) {
	r, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer r.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(r, MaxSize+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Describe sets a file's kind (and for an archive its version, OS and architecture) from its
// name; it is false for a name that is never listed.
func Describe(f *File) bool {
	if !ValidName(f.Name) {
		return false
	}
	classify(f)
	return true
}

// classify sets a file's kind, and for an archive its version, OS and architecture.
func classify(f *File) {
	n := f.Name
	switch {
	case archiveRE.MatchString(n):
		m := archiveRE.FindStringSubmatch(n)
		f.Kind, f.Version, f.OS, f.Arch = KindArchive, m[1], m[2], m[3]
	case n == ChecksumsFile:
		f.Kind = KindChecksums
	case strings.HasSuffix(n, ".sig"), strings.HasSuffix(n, ".pem"), strings.HasSuffix(n, ".sigstore.json"), strings.HasSuffix(n, ".pub"):
		f.Kind = KindSignature
	case strings.HasSuffix(n, ".sbom.json"), strings.HasSuffix(n, ".spdx.json"), strings.HasSuffix(n, ".cdx.json"):
		f.Kind = KindSBOM
	case n == "CHANGELOG.md":
		f.Kind = KindChangelog
	default:
		f.Kind = KindOther
	}
}

// ContentType is a file's content type from a fixed table (plan §10).
func ContentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".tar.gz"):
		return "application/gzip"
	case strings.HasSuffix(name, ".zip"):
		return "application/zip"
	case strings.HasSuffix(name, ".txt"), strings.HasSuffix(name, ".md"):
		return "text/plain; charset=utf-8"
	case strings.HasSuffix(name, ".json"):
		return "application/json"
	}
	return "application/octet-stream"
}

// Open opens a listed, available file for serving. The file must still be the one that was
// hashed (same size and modification time); otherwise the listing is read again first. ok is
// false for anything not listed now.
func (f *Folder) Open(name string) (file *os.File, info File, ok bool) {
	if !ValidName(name) {
		return nil, File{}, false
	}
	for attempt := 0; attempt < 2; attempt++ {
		info, ok = f.List().Get(name)
		if !ok {
			return nil, File{}, false
		}
		root, err := os.OpenRoot(f.dir)
		if err != nil {
			return nil, File{}, false
		}
		file, err = root.Open(name)
		_ = root.Close()
		if err != nil {
			return nil, File{}, false
		}
		st, err := file.Stat()
		if err == nil && st.Mode().IsRegular() && st.Size() == info.Size && st.ModTime().UTC().Equal(info.ModTime) {
			return file, info, true
		}
		_ = file.Close()
		f.Invalidate() // changed since it was hashed: check it again
	}
	return nil, File{}, false
}
