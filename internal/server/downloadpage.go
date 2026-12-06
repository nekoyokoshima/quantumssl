package server

import (
	"net/http"
	"slices"
	"strings"

	"github.com/nekoyokoshima/quantumssl/internal/server/downloads"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
)

// The Downloads page (docs/plans/phase-3b.md §10): the files of QUANTUMSSL_DOWNLOADS_DIR, grouped,
// with their SHA-256 and checksum state. Anonymous in public mode, read in internal mode.

// The release workflow and the image it publishes. Releases are signed without a key (cosign with
// the workflow's GitHub identity), so these names are what a user checks a signature against
// (docs/plans/phase-4.md §8.3).
const (
	releaseWorkflow = "https://github.com/nekoyokoshima/quantumssl/.github/workflows/release.yml"
	releaseImage    = "ghcr.io/nekoyokoshima/quantumssl"
)

// downloadTargets are the six release targets in page order.
var downloadTargets = [][2]string{
	{"linux", "amd64"}, {"linux", "arm64"}, {"darwin", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"}, {"windows", "arm64"},
}

// downloadRow is one of the six targets: its archive, or none.
type downloadRow struct {
	OS, Arch  string
	File      *downloads.File
	Withdrawn bool // an archive is there but does not match checksums.txt (G41)
}

// downloadsData is the Downloads page.
type downloadsData struct {
	Empty       bool
	Truncated   bool
	Version     string
	Targets     []downloadRow
	Checksums   []downloads.File
	SBOMs       []downloads.File
	Changelog   []downloads.File
	Other       []downloads.File
	Unavailable []string
	Signed      bool   // checksums.txt has its signature bundle: show the verification commands
	SourceRef   string // this version's tag, as the provenance names it
	Identity    string // the release workflow on this version's tag, as the certificate names it
	ImageSigned bool   // DockerImage is our own image, so the same identity signed it
	HasLinux    bool
	HasMac      bool
	HasWindows  bool
	DockerImage string
}

func (s *Server) downloadsData() downloadsData {
	l := s.downloads.List()
	d := downloadsData{Empty: len(l.Files) == 0 && len(l.Unavailable) == 0, Truncated: l.Truncated, Version: l.Version(),
		Unavailable: l.Unavailable, DockerImage: s.cfg.DockerImage}
	for _, t := range downloadTargets {
		row := downloadRow{OS: t[0], Arch: t[1]}
		for i, f := range l.Files {
			if f.Kind == downloads.KindArchive && f.OS == t[0] && f.Arch == t[1] && f.Version == d.Version {
				row.File = &l.Files[i]
			}
		}
		if row.File == nil {
			row.Withdrawn = slices.ContainsFunc(l.Unavailable, func(n string) bool {
				return archiveFor(n, t[0], t[1])
			})
		} else {
			switch t[0] {
			case "linux":
				d.HasLinux = true
			case "darwin":
				d.HasMac = true
			case "windows":
				d.HasWindows = true
			}
		}
		d.Targets = append(d.Targets, row)
	}
	for _, f := range l.Files {
		switch f.Kind {
		case downloads.KindChecksums, downloads.KindSignature:
			d.Checksums = append(d.Checksums, f)
		case downloads.KindSBOM:
			d.SBOMs = append(d.SBOMs, f)
		case downloads.KindChangelog:
			d.Changelog = append(d.Changelog, f)
		case downloads.KindArchive:
			if f.Version != d.Version {
				d.Other = append(d.Other, f) // an older version's archive
			}
		default:
			d.Other = append(d.Other, f)
		}
	}
	if _, ok := l.Get(downloads.ChecksumsFile + ".sigstore.json"); ok && d.Version != "" {
		d.Signed = true
		d.SourceRef = "refs/tags/v" + strings.TrimPrefix(d.Version, "v")
		d.Identity = releaseWorkflow + "@" + d.SourceRef
		d.ImageSigned = strings.HasPrefix(d.DockerImage, releaseImage+":") || strings.HasPrefix(d.DockerImage, releaseImage+"@")
	}
	return d
}

// archiveFor reports whether a file name is the archive of one target.
func archiveFor(name, goos, arch string) bool {
	f := downloads.File{Name: name}
	return downloads.Describe(&f) && f.Kind == downloads.KindArchive && f.OS == goos && f.Arch == arch
}

// downloadsPage is GET /downloads.
func (s *Server) downloadsPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "downloads", pageData{Title: "Downloads", Data: s.downloadsData()})
}

// downloadFile is GET /downloads/{name}: a listed, available file, through os.Root, with Range and
// conditional requests (http.ServeContent), a content type from a fixed table and attachment.
func (s *Server) downloadFile(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	f, info, ok := s.downloads.Open(name)
	if !ok {
		s.notFound(w, r)
		return
	}
	defer f.Close()
	h := w.Header()
	h.Set("Content-Type", downloads.ContentType(info.Name))
	h.Set("Content-Disposition", `attachment; filename="`+info.Name+`"`) // name: [A-Za-z0-9._-] only
	if s.cfg.Mode == ssrf.Public {
		h.Set("Cache-Control", "public, max-age=3600")
	} else {
		h.Set("Cache-Control", "private, max-age=3600") // behind authentication: no shared caches
	}
	http.ServeContent(w, r, "", info.ModTime, f)
}

// apiDownloads is GET /api/v1/downloads: the listed files.
func (s *Server) apiDownloads(w http.ResponseWriter, r *http.Request) {
	l := s.downloads.List()
	files := l.Files
	if files == nil {
		files = []downloads.File{}
	}
	writeJSON(w, http.StatusOK, struct {
		Files []downloads.File `json:"files"`
	}{files})
}
