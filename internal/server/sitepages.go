package server

import (
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"unicode/utf8"
)

// The operator's own pages (SPEC §9.1, D-143): about, privacy, terms and opt-out. Their texts are the
// operator's and not the program's, so they come from QUANTUMSSL_PAGES_DIR: nobody who runs this
// program publishes somebody else's privacy policy. Each file is the HTML of the page's main part;
// the portal adds its header, footer and style, and its Content-Security-Policy applies. In public
// mode all four are required, and the portal does not start without them (D-144).

// maxSitePage bounds one file.
const maxSitePage = 256 << 10

// sitePage is one of the operator's pages. Link is its name in the footer.
type sitePage struct {
	Path, File, Title, Link string
	body                    template.HTML
}

var sitePageFiles = []sitePage{
	{Path: "/about", File: "about.html", Title: "About", Link: "About"},
	{Path: "/privacy", File: "privacy.html", Title: "Privacy policy", Link: "Privacy"},
	{Path: "/terms", File: "terms.html", Title: "Terms of use", Link: "Terms"},
	{Path: "/opt-out", File: "opt-out.html", Title: "Opt out of scanning", Link: "Opt out"},
}

// loadSitePages reads the pages in dir. With required every file must be there; without it a missing
// file is a missing page. A file that is there must be usable: a regular file inside dir (os.Root
// refuses a link that leads out of it), not empty, UTF-8 and at most maxSitePage.
func loadSitePages(dir string, required bool) ([]sitePage, error) {
	if dir == "" {
		if required {
			return nil, errors.New("QUANTUMSSL_PAGES_DIR is required in public mode: a folder with " +
				"about.html, privacy.html, terms.html and opt-out.html, your own texts for these pages (D-144)")
		}
		return nil, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("QUANTUMSSL_PAGES_DIR: %w", err)
	}
	defer func() { _ = root.Close() }()
	var out []sitePage
	for _, p := range sitePageFiles {
		b, err := readSitePage(root, p.File)
		if errors.Is(err, fs.ErrNotExist) && !required {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("QUANTUMSSL_PAGES_DIR, %s: %w", p.File, err)
		}
		// #nosec G203 -- the operator's own file, read at start; visitors cannot influence it
		p.body = template.HTML(b)
		out = append(out, p)
	}
	return out, nil
}

func readSitePage(root *os.Root, name string) (string, error) {
	st, err := root.Stat(name) // before opening: a pipe would block
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSitePage+1))
	switch {
	case err != nil:
		return "", err
	case len(b) > maxSitePage:
		return "", fmt.Errorf("larger than %d KiB", maxSitePage>>10)
	case !utf8.Valid(b):
		return "", errors.New("not UTF-8")
	case strings.TrimSpace(string(b)) == "":
		return "", errors.New("empty")
	}
	return string(b), nil
}

// hasSitePage reports whether the operator has a page at path.
func (s *Server) hasSitePage(path string) bool {
	for _, p := range s.cfg.sitePages {
		if p.Path == path {
			return true
		}
	}
	return false
}

func (s *Server) sitePage(p sitePage) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.render(w, r, http.StatusOK, "sitepage", pageData{Title: p.Title, Data: p.body})
	}
}

// indexable are the pages a search engine may list, in public mode: what the site is, never a result
// about somebody's server (D-143).
var indexable = map[string]bool{"/": true, "/about": true, "/privacy": true, "/terms": true, "/opt-out": true,
	"/downloads": true, "/robots.txt": true}

// robots is /robots.txt. It blocks nothing in public mode: a search engine has to be able to read the
// noindex of the other pages.
func (s *Server) robots(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if s.public() {
		_, _ = io.WriteString(w, "User-agent: *\nDisallow:\n")
		return
	}
	_, _ = io.WriteString(w, "User-agent: *\nDisallow: /\n")
}
