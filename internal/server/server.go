package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/downloads"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/web"
)

// Options are the server's dependencies. Zero values take the defaults.
type Options struct {
	// Now is the clock (sessions, rate limits, CSRF cookie age, audit times). Default time.Now.
	Now func() time.Time
	// Logger receives the access log and server events. Default: JSON to stderr.
	Logger *slog.Logger
	// Resolver and Dialer are the guard's (tests reach local servers through them; D-093).
	Resolver ssrf.Resolver
	Dialer   ssrf.Dialer
	// Rand is the source of session IDs, tokens and CSRF values. Default crypto/rand.
	Rand io.Reader
	// Trust adjusts the trust anchors (tests add the testenv roots; admin anchors are Phase 3b).
	Trust func(*certs.TrustOptions)
	// Probe adjusts the probe options of every scan (tests speed it up). The dialer and resolver
	// it receives are the guard's and must be kept.
	Probe func(*tlsprobe.Options)
	// TargetCheck is the opt-out hook (3b's opt-out list; nil in 3a). It runs right after parsing,
	// before the per-target window, the rate limits and vetting (plan §4, D-096).
	TargetCheck func(ctx context.Context, h ssrf.Host, port int) error
	// Challenge is the hook for a later CAPTCHA or proof-of-work on the scan, rescan and upload
	// forms (SPEC §9.7, plan 3b §14). Nil allows every submission.
	Challenge Challenge
}

// Server is the portal.
type Server struct {
	cfg   *Config
	db    *store.DB
	guard *ssrf.Guard
	now   func() time.Time
	log   *slog.Logger
	rand  io.Reader

	csrfKey   []byte
	pages     map[string]*template.Template
	fragments *template.Template

	login, user, ip, pubScan, pubUpload, pubLookup *limiter
	pubReport                                      *limiter // anonymous report downloads (G39)
	pubScan48, pubUpload48                         *limiter // the /48 buckets (D-101, M2)

	auditMu   sync.Mutex
	lastLimit map[string]time.Time // ratelimit.exceeded: at most one entry per key per minute

	draining   atomic.Bool
	recovering atomic.Bool // queued scans are being vetted again after a restart

	// engine is the rules, rating and trust store of new work. Swapped whole when the admin
	// trust anchors change (plan 3b §12), so a scan or upload uses one trust store throughout.
	engine    atomic.Pointer[assess.Engine]
	baseTrust certs.TrustOptions // the anchors before the admin's (environment and test hooks)
	// anchorMu runs admin anchor changes one at a time, each change followed by a rebuild from
	// the database, so a rebuild never works from a stale read (review 4).
	anchorMu  sync.Mutex
	probeOpts func(*tlsprobe.Options)
	q         *queue
	workers   sync.WaitGroup

	jobDone chan<- string // tests: receives each finished job's ID

	uploads       chan struct{} // at most maxUploadsAtOne parses and gradings at once
	uploadWaiters atomic.Int64  // requests waiting for a slot (at most maxUploadWaiters)
	uploadHook    func()        // tests: runs inside the upload's timed work

	pickCtx, jobCtx       context.Context
	stopPicking, stopJobs context.CancelFunc

	challenge Challenge

	// report downloads (plan 3b §7.6): PDF render slots, the wait for one, the render limit
	pdfSlots      chan struct{}
	pdfWait       time.Duration
	reportTimeout time.Duration

	// downloads is QUANTUMSSL_DOWNLOADS_DIR (plan 3b §10).
	downloads *downloads.Folder

	// retention jobs (plan 3b §13); wall is the wall clock that bounds one sweep's work (the
	// injected clock decides what is old), retBatch and retBudget are test seams.
	ret       retentionState
	wall      func() time.Time
	retBatch  int
	retBudget time.Duration
}

// New builds a server. The CSRF cookie key is generated here and kept in memory only (G25).
func New(cfg *Config, db *store.DB, o Options) (*Server, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.NewJSONHandler(stderr, nil))
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	s := &Server{
		cfg: cfg, db: db, now: o.Now, log: o.Logger, rand: o.Rand, challenge: o.Challenge,
		lastLimit: map[string]time.Time{},
		wall:      time.Now, retBatch: retentionBatch, retBudget: retentionBudget,
	}
	// The opt-out list always runs first; a test hook runs after it (plan 3b §6.5).
	s.guard = ssrf.New(cfg.Policy, ssrf.Options{Resolver: o.Resolver, Dialer: o.Dialer,
		TargetCheck: func(ctx context.Context, h ssrf.Host, port int) error {
			if err := s.optOutCheck(ctx, h, port); err != nil {
				return err
			}
			if o.TargetCheck != nil {
				return o.TargetCheck(ctx, h, port)
			}
			return nil
		}})
	s.csrfKey = make([]byte, 32)
	if _, err := io.ReadFull(s.rand, s.csrfKey); err != nil {
		return nil, fmt.Errorf("server: CSRF key: %w", err)
	}
	l := cfg.Limits
	s.login, s.user, s.ip = newLimiter(l.Login, o.Now), newLimiter(l.User, o.Now), newLimiter(l.IP, o.Now)
	s.pubScan, s.pubUpload, s.pubLookup = newStrictLimiter(l.PublicScan, o.Now), newLimiter(l.PublicUpload, o.Now), newLimiter(l.PublicLookup, o.Now)
	s.pubScan48, s.pubUpload48 = newLimiter(wider(l.PublicScan), o.Now), newLimiter(wider(l.PublicUpload), o.Now)
	s.pubReport = newLimiter(l.PublicReport, o.Now)
	s.pdfSlots, s.pdfWait, s.reportTimeout = make(chan struct{}, pdfRenders), pdfWait, reportTimeout
	s.downloads = downloads.New(cfg.DownloadsDir, o.Now, o.Logger)
	if err := s.downloads.Check(); err != nil {
		// A warning, not a refusal: the default /srv/downloads does not exist on a development
		// machine (plan §3). The page then says no downloads are available.
		s.log.Warn("QUANTUMSSL_DOWNLOADS_DIR cannot be read: the Downloads page lists no files", "err", err)
	}
	var err error
	if s.pages, s.fragments, err = parsePages(web.Templates); err != nil {
		return nil, err
	}
	r := rules.MustLoad()
	re, err := rating.Default()
	if err != nil {
		return nil, err
	}
	topts := certs.TrustOptions{Bundle: true, System: true}
	if o.Trust != nil {
		o.Trust(&topts)
	}
	s.baseTrust = topts
	s.engine.Store(&assess.Engine{Rules: r, Rating: re})
	if err := s.reloadTrust(context.Background()); err != nil {
		return nil, err
	}
	s.probeOpts, s.q = o.Probe, newQueue()
	s.uploads = make(chan struct{}, maxUploadsAtOne)
	if err := s.dropRotatedAdminSessions(context.Background()); err != nil {
		return nil, err
	}
	s.pickCtx, s.stopPicking = context.WithCancel(context.Background())
	s.jobCtx, s.stopJobs = context.WithCancel(context.Background())
	return s, nil
}

// templateFuncs are the helpers the templates use.
var templateFuncs = template.FuncMap{
	"profile": profileName,
	"when": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format("2 January 2006, 15:04 UTC")
	},
	"day":  func(t time.Time) string { return t.UTC().Format("2006-01-02") },
	"join": strings.Join,
	"lower": func(v any) string {
		return strings.ToLower(fmt.Sprint(v))
	},
	"rfc3339":    func(t time.Time) string { return t.UTC().Format(time.RFC3339) },
	"untrusted":  untrustedHTML,
	"gradeClass": gradeClass,
	"score":      scoreText,
	"hostLabel":  func(h string) string { return report.NewHostName(h).String() },
	"deltaClass": func(change string) string {
		switch {
		case strings.HasPrefix(change, "+"):
			return "delta-up"
		case strings.HasPrefix(change, "-"):
			return "delta-down"
		}
		return "delta-none"
	},
	"pathEscape": url.PathEscape,
	"osName": func(goos string) string {
		return map[string]string{"linux": "Linux", "darwin": "macOS", "windows": "Windows"}[goos]
	},
	"bytes": byteSize,
	"checksumText": func(c string) string {
		switch c {
		case downloads.Match:
			return "matches checksums.txt"
		}
		return "not in checksums.txt"
	},
	"group":      func(title, id string, files []downloads.File) fileGroup { return fileGroup{title, id, files} },
	"chipOf":     func(id, word string) chipData { return chipData{ID: id, Word: word} },
	"notice":     newNotice,
	"card":       func(id, title string) cardData { return cardData{ID: id, Title: title} },
	"fieldErr":   errorFor,
	"scanStatus": scanStatusWord,
	"formErrors": func(errs []fieldError, ids ...string) []fieldError {
		var out []fieldError
		for _, e := range errs {
			if slices.Contains(ids, e.ID) {
				out = append(out, e)
			}
		}
		return out
	},
	"has":          func(list []string, v string) bool { return slices.Contains(list, v) },
	"deadlineItem": func(d rating.DeadlineView, next bool) deadlineItem { return deadlineItem{D: d, Next: next} },
	"table":        func(caption string, cols ...string) tableData { return tableData{Caption: caption, Cols: cols} },
	"tableQuiet": func(caption string, cols ...string) tableData {
		return tableData{Caption: caption, Cols: cols, Quiet: true}
	},
	"jobName": func(job string) string {
		if n, ok := jobNames[job]; ok {
			return n
		}
		return job
	},
}

// jobNames are the daily retention jobs in words.
var jobNames = map[string]string{
	"scans": "Results past the retention period", "opted_out": "Results of opted-out hosts",
	"certificates": "Certificates no result uses", "anonymous_ips": "Anonymous visitors' IP addresses (cleared)",
	"audit_age": "Audit entries past their retention", "audit_rows": "Audit entries over the row limit",
}

// fileGroup is one list of files on the Downloads page.
type fileGroup struct {
	Title, ID string
	Files     []downloads.File
}

// byteSize is a file size in words: "512 bytes", "3.4 MB" (decimal units).
func byteSize(n int64) string {
	switch {
	case n < 1000:
		return strconv.FormatInt(n, 10) + " bytes"
	case n < 1000*1000:
		return strconv.FormatFloat(float64(n)/1000, 'f', 1, 64) + " kB"
	case n < 1000*1000*1000:
		return strconv.FormatFloat(float64(n)/(1000*1000), 'f', 1, 64) + " MB"
	}
	return strconv.FormatFloat(float64(n)/(1000*1000*1000), 'f', 2, 64) + " GB"
}

// untrustedHTML prints a value from a scanned server, a certificate or the store on a page (plan
// 3b §15): the untrusted-text rules (control and invisible characters shown as [U+XXXX], 1,024
// characters at most), HTML-escaped, in a <bdi> so right-to-left text cannot reorder the page.
func untrustedHTML(v string) template.HTML {
	// #nosec G203 -- the value is escaped with html.EscapeString; only the <bdi> tags are ours
	return template.HTML("<bdi>" + html.EscapeString(report.Clean(v)) + "</bdi>")
}

// chipData is a status chip (_chip.html): the code (for the class) and the word shown.
type chipData struct{ ID, Word string }

// noticeData is a notice (_notice.html): its kind (info, warning, error), ARIA role and optional
// chip label (the R15 "Browser warning").
type noticeData struct{ Kind, Role, Label string }

// newNotice is the template function notice kind role [label]. Kinds and roles are fixed words:
// anything else panics at render time in tests, never with visitor data.
func newNotice(kind, role string, label ...string) noticeData {
	switch kind {
	case "info", "warning", "error":
	default:
		panic("notice: unknown kind " + kind)
	}
	switch role {
	case "", "status", "alert", "note":
	default:
		panic("notice: unknown role " + role)
	}
	n := noticeData{Kind: kind, Role: role}
	if len(label) > 0 {
		n.Label = label[0]
	}
	return n
}

// fieldError is a form error shown next to its field (plan 3c §7): the field's element ID and
// the message.
type fieldError struct{ ID, Msg string }

// errorFor is the template function fieldErr: the error of one field, if any.
func errorFor(id string, errs []fieldError) fieldError {
	for _, e := range errs {
		if e.ID == id {
			return e
		}
	}
	return fieldError{ID: id}
}

// sentenceCase is an HTTP status text in sentence case, for error page titles ("Not found").
func sentenceCase(s string) string {
	if s == "" {
		return s
	}
	return s[:1] + strings.ToLower(s[1:])
}

// scanStatusWord is a scan's status in words (plan 3c §6.2).
func scanStatusWord(st string) string {
	switch st {
	case "queued":
		return "Queued"
	case "running":
		return "Running"
	case "done":
		return "Done"
	case "error":
		return "Failed"
	}
	return st
}

// option is a select option: the value sent and the name shown.
type option struct{ Value, Name string }

// startTLSOptions are the STARTTLS protocols of the scan form (tlsprobe.StartTLSPorts).
var startTLSOptions = []option{{"smtp", "SMTP"}, {"imap", "IMAP"}, {"pop3", "POP3"}, {"ftp", "FTP"}, {"ldap", "LDAP"}, {"postgres", "PostgreSQL"}}

// deadlineItem is one home-page deadline and whether it is the next one.
type deadlineItem struct {
	D    rating.DeadlineView
	Next bool
}

// cardData is a card (_card.html): the heading's ID and text.
type cardData struct{ ID, Title string }

// tableData is a table (_table.html): its caption, column headings, and whether the caption is
// only for screen readers.
type tableData struct {
	Caption string
	Cols    []string
	Quiet   bool
}

// gradeClass is the grade in a class name (plan 3b §15): "A+" is "Aplus", "A-" is "Aminus".
func gradeClass(g string) string {
	switch {
	case g == "":
		return "none"
	case strings.HasSuffix(g, "+"):
		return strings.TrimSuffix(g, "+") + "plus"
	case strings.HasSuffix(g, "-"):
		return strings.TrimSuffix(g, "-") + "minus"
	}
	return g
}

// parsePages parses layout.html and the fragments (_*.html) with each page file into its own
// template set, so that every page can define "content". The fragments are also kept on their
// own for htmx responses.
func parsePages(fsys fs.FS) (map[string]*template.Template, *template.Template, error) {
	names, err := fs.Glob(fsys, "templates/*.html")
	if err != nil {
		return nil, nil, err
	}
	frags, err := fs.Glob(fsys, "templates/_*.html")
	if err != nil {
		return nil, nil, err
	}
	layout, err := template.New("layout.html").Funcs(templateFuncs).ParseFS(fsys, append([]string{"templates/layout.html"}, frags...)...)
	if err != nil {
		return nil, nil, err
	}
	fragments, err := template.New("fragments").Funcs(templateFuncs).ParseFS(fsys, frags...)
	if err != nil {
		return nil, nil, err
	}
	pages := map[string]*template.Template{}
	for _, n := range names {
		base := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if base == "layout" || strings.HasPrefix(base, "_") {
			continue
		}
		t, err := template.Must(layout.Clone()).ParseFS(fsys, n)
		if err != nil {
			return nil, nil, err
		}
		pages[base] = t
	}
	return pages, fragments, nil
}

// apiRoute is one /api/v1 operation. The table is the only place API routes are registered, and
// the OpenAPI test checks it against the spec both ways (plan 3b §11).
type apiRoute struct {
	Method, Path string
	// Scope is checked by apiOnly; empty when the handler applies its own rules (apiLookup).
	Scope   string
	handler func(*Server) http.HandlerFunc
}

var apiRoutes = []apiRoute{
	{"POST", "/api/v1/scans/tls", scopeScan, func(s *Server) http.HandlerFunc { return s.apiCreateScan }},
	{"GET", "/api/v1/scans/{id}", "", func(s *Server) http.HandlerFunc { return s.apiLookup }},
	{"GET", "/api/v1/scans/{id}/report", scopeRead, func(s *Server) http.HandlerFunc { return s.scanReport }},
	{"POST", "/api/v1/certs", scopeScan, func(s *Server) http.HandlerFunc { return s.handleUpload(true) }},
	{"GET", "/api/v1/history", scopeRead, func(s *Server) http.HandlerFunc { return s.apiHistory }},
	{"GET", "/api/v1/history/{host}/trend", scopeRead, func(s *Server) http.HandlerFunc { return s.apiTrend }},
	{"GET", "/api/v1/compare", scopeRead, func(s *Server) http.HandlerFunc { return s.apiCompare }},
	{"GET", "/api/v1/compare/report", scopeRead, func(s *Server) http.HandlerFunc { return s.compareReport }},
	{"GET", "/api/v1/downloads", scopeRead, func(s *Server) http.HandlerFunc { return s.apiDownloads }},
}

// public reports whether the portal runs in public mode.
func (s *Server) public() bool { return s.cfg.Mode == ssrf.Public }

// eng is the current engine.
func (s *Server) eng() *assess.Engine { return s.engine.Load() }

// Guard is the SSRF guard (step 5 uses it for scans).
func (s *Server) Guard() *ssrf.Guard { return s.guard }

// SetDraining marks the server as shutting down: /readyz answers 503.
func (s *Server) SetDraining() { s.draining.Store(true) }

// Handler is the portal's HTTP handler with every middleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", s.readyz)
	static, _ := fs.Sub(web.Static, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", staticHandler(static)))
	mux.HandleFunc("GET /login", s.loginPage)
	mux.HandleFunc("POST /login", s.loginSubmit)
	mux.HandleFunc("POST /logout", s.logout)
	mux.HandleFunc("GET /admin", s.requireScope(scopeAdmin, s.adminPage))
	mux.HandleFunc("POST /admin/tokens", s.requireScope(scopeAdmin, s.adminCreateToken))
	mux.HandleFunc("POST /admin/tokens/{id}/revoke", s.requireScope(scopeAdmin, s.adminRevokeToken))
	mux.HandleFunc("GET /admin/audit", s.requireScope(scopeAdmin, s.auditPage))
	mux.HandleFunc("POST /admin/optout", s.requireScope(scopeAdmin, s.adminAddOptOut))
	mux.HandleFunc("POST /admin/optout/{suffix}/remove", s.requireScope(scopeAdmin, s.adminRemoveOptOut))
	mux.HandleFunc("POST /admin/results/delete", s.requireScope(scopeAdmin, s.adminDeleteResult))
	mux.HandleFunc("POST /admin/settings", s.requireScope(scopeAdmin, s.adminSettings))
	mux.HandleFunc("POST /admin/anchors", s.requireScope(scopeAdmin, s.adminAddAnchors))
	mux.HandleFunc("POST /admin/anchors/{sha256}/remove", s.requireScope(scopeAdmin, s.adminRemoveAnchor))
	mux.HandleFunc("GET /lookup", s.requireScope(scopeRead, s.lookup))
	mux.HandleFunc("GET /history", s.requireScope(scopeRead, s.historyPage(false)))
	mux.HandleFunc("GET /admin/history", s.requireScope(scopeAdmin, s.historyPage(true)))
	mux.HandleFunc("GET /history/{host}", s.requireScope(scopeRead, s.targetPage))
	mux.HandleFunc("GET /compare", s.requireScope(scopeRead, s.comparePage))
	mux.HandleFunc("GET /downloads", s.requireScope(scopeRead, s.downloadsPage))
	mux.HandleFunc("GET /downloads/{name}", s.requireScope(scopeRead, s.downloadFile))

	mux.HandleFunc("GET /robots.txt", s.robots)
	for _, p := range s.cfg.sitePages {
		mux.HandleFunc("GET "+p.Path, s.requireScope(scopeRead, s.sitePage(p)))
	}

	mux.HandleFunc("GET /{$}", s.requireScope(scopeRead, s.homePage))
	mux.HandleFunc("POST /scans", s.requireScope(scopeScan, s.scanForm))
	mux.HandleFunc("POST /scans/{id}/rescan", s.requireScope(scopeScan, s.scanForm))
	mux.HandleFunc("GET /scans/{id}", s.requireScope(scopeRead, s.scanPage))
	mux.HandleFunc("GET /scans/{id}/status", s.requireScope(scopeRead, s.scanStatus))
	mux.HandleFunc("GET /scans/{id}/result.json", s.requireScope(scopeRead, s.resultJSON))
	mux.HandleFunc("GET /scans/{id}/report", s.requireScope(scopeRead, s.scanReport))
	mux.HandleFunc("GET /compare/report", s.requireScope(scopeRead, s.compareReport))
	mux.HandleFunc("POST /certs", s.requireScope(scopeScan, s.handleUpload(false)))
	for _, rt := range apiRoutes {
		h := rt.handler(s)
		if rt.Scope != "" {
			h = s.apiOnly(rt.Scope, h)
		}
		mux.HandleFunc(rt.Method+" "+rt.Path, h)
	}
	mux.HandleFunc("GET /admin/api", s.requireScope(scopeAdmin, s.apiDocs))
	mux.HandleFunc("GET /admin/api/openapi.json", s.requireScope(scopeAdmin, s.openAPIJSON))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { s.notFound(w, r) })

	cop := http.NewCrossOriginProtection()
	cop.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fail(w, r, http.StatusForbidden, "Cross-site request refused.")
	}))
	var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r) // sets r.Pattern on this request
		if ri := infoFrom(r); ri != nil {
			ri.pattern = r.Pattern
		}
	})
	h = s.authenticate(h)
	h = cop.Handler(h)
	h = s.adminGate(h) // before authentication and the cross-origin check (G18)
	h = s.hostCheck(h) // before everything else that answers (D-101)
	h = s.securityHeaders(h)
	h = s.accessLog(h)
	return h
}

func (s *Server) readyz(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		http.Error(w, "draining", http.StatusServiceUnavailable)
		return
	}
	if s.recovering.Load() {
		http.Error(w, "recovering queued scans", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	_, _ = io.WriteString(w, "ready\n")
}

// staticTypes are the content types of the embedded assets whose extensions the Go mime table
// may not know, or knows only from the host's mime.types: responses are nosniff, so the type is
// set here and does not depend on the host (D-102).
var staticTypes = map[string]string{
	".ico":         "image/x-icon",
	".svg":         "image/svg+xml",
	".woff2":       "font/woff2",
	".txt":         "text/plain; charset=utf-8",
	".webmanifest": "application/manifest+json",
	".png":         "image/png",
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
}

// staticHandler serves the embedded assets with a one-hour public cache (plan §9).
func staticHandler(fsys fs.FS) http.Handler {
	fh := http.FileServerFS(fsys)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "" || strings.HasSuffix(r.URL.Path, "/") {
			http.NotFound(w, r)
			return
		}
		if ct, ok := staticTypes[path.Ext(r.URL.Path)]; ok {
			w.Header().Set("Content-Type", ct)
		}
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fh.ServeHTTP(w, r)
	})
}

// pageData is what every page template gets.
type pageData struct {
	Title     string
	Message   string
	CSRF      string
	AuthNone  bool
	LoggedIn  bool
	ShowLogin bool
	Actor     string
	PlainHTTP bool
	Public    bool
	Profile   string // the default profile for the forms
	Nav       string // the current main navigation item: scan, cert, history or empty
	ScanBox   bool   // the header shows the compact "Scan another host" form (TLS result pages)
	Errors    []fieldError
	SitePages []sitePage // the operator's own pages, linked in the footer
	Privacy   bool       // there is a privacy page to link to
	Data      any
}

// render writes a page. Page routes get a CSRF value for their forms: the session's token for a
// logged-in user, else the signed cookie's field (G25), renewing the cookie when needed.
func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, page string, d pageData) {
	t := s.pages[page]
	if t == nil {
		s.log.Error("missing template", "page", page)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	p := principalFrom(r)
	d.AuthNone = s.cfg.AuthMode == AuthNone
	d.Public = s.public()
	d.SitePages, d.Privacy = s.cfg.sitePages, s.hasSitePage("/privacy")
	d.LoggedIn = p != nil && p.session != nil
	// Public mode never links to the login page (D-099): admins go to /login directly.
	d.ShowLogin = s.cfg.AuthMode == AuthToken && !d.LoggedIn && s.adminAllowed(r) && s.cfg.Mode != ssrf.Public
	d.Profile = string(s.cfg.Profile)
	if d.Nav == "" {
		d.Nav = navFor(r.URL.Path)
	}
	if p != nil && p.actor != actorAnonymous {
		d.Actor = p.actor
	}
	if d.CSRF == "" {
		d.CSRF = s.formToken(w, r)
	}
	var b strings.Builder
	if err := t.ExecuteTemplate(&b, "layout.html", d); err != nil {
		s.log.Error("render", "page", page, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, b.String())
}

// navFor is the main navigation item of a page path (plan 3c §6.1).
func navFor(p string) string {
	switch {
	case p == "/":
		return "scan"
	case p == "/history" || strings.HasPrefix(p, "/history/"):
		return "history"
	}
	return ""
}

// fail answers with an error: JSON for the API, an HTML page otherwise. No stack traces.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSON(w, status, map[string]string{"error": msg})
		return
	}
	s.render(w, r, status, "error", pageData{Title: sentenceCase(http.StatusText(status)), Message: msg})
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	s.fail(w, r, http.StatusNotFound, "Page not found.")
}

// newID returns n random bytes as hex (request IDs).
func (s *Server) newID(n int) string {
	b := make([]byte, n)
	if _, err := io.ReadFull(s.rand, b); err != nil {
		panic(errors.Join(errors.New("server: random source failed"), err))
	}
	return hex.EncodeToString(b)
}

// Sweep runs the periodic jobs once (plan §2 "Sweeper"): expired sessions are deleted, idle
// rate-limit buckets pruned, and the retention jobs run (plan 3b §13).
func (s *Server) Sweep(ctx context.Context) {
	n, err := s.db.DeleteExpiredSessions(ctx)
	if err != nil {
		s.log.Error("sweep: expired sessions", "err", err)
	} else if n > 0 {
		s.log.Info("sweep: expired sessions deleted", "count", n)
	}
	for _, l := range []*limiter{s.login, s.user, s.ip, s.pubScan, s.pubUpload, s.pubLookup, s.pubScan48, s.pubUpload48, s.pubReport} {
		l.prune()
	}
	s.auditMu.Lock()
	for k, at := range s.lastLimit {
		if s.now().Sub(at) >= time.Minute {
			delete(s.lastLimit, k)
		}
	}
	s.auditMu.Unlock()
	s.failOrphans(ctx)
	s.retention(ctx)
	s.scrub(ctx)
}

// scrub empties the database's write-ahead log after deletes, so that deleted text is gone from the
// files too (D-143). A busy log is left for the next sweep.
func (s *Server) scrub(ctx context.Context) {
	if _, err := s.db.Scrub(ctx); err != nil {
		s.log.Error("scrub", "err", err)
	}
}

// RunSweeper calls Sweep every interval until ctx ends.
func (s *Server) RunSweeper(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Sweep(ctx)
		}
	}
}

// renderFragment writes one fragment (an htmx partial) without the layout.
func (s *Server) renderFragment(w http.ResponseWriter, r *http.Request, name string, data any) {
	var b strings.Builder
	if err := s.fragments.ExecuteTemplate(&b, name, data); err != nil {
		s.log.Error("render fragment", "name", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, b.String())
	_ = r
}

// dropRotatedAdminSessions deletes the sessions made with the bootstrap admin token when the
// token has changed since the last start (D-101, whole-server review L2).
func (s *Server) dropRotatedAdminSessions(ctx context.Context) error {
	fp := s.cfg.adminFingerprint()
	old, ok, err := s.db.Setting(ctx, "admin_token_fingerprint")
	if err != nil {
		return err
	}
	if ok && old == fp {
		return nil
	}
	n, err := s.db.DeleteBootstrapSessions(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		s.log.Info("admin token changed: its sessions were deleted", "count", n)
	}
	return s.db.SetSetting(ctx, "admin_token_fingerprint", fp)
}

// wider is the /48 bucket of an anonymous public limit: four times the /64 rate and burst.
func wider(r Rate) Rate { return Rate{Per: 4 * r.Per, Period: r.Period, Burst: 4 * r.Burst} }
