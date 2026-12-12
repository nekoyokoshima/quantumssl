package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// categoryView is one category bar: a <meter> with the number also as text (accessibility).
type categoryView struct {
	Name   string
	Weight int
	Points string // "90", "62.5"
	Value  int    // 0-100 for the meter
	Method string
}

// findingView is a finding with its next deadline and days remaining.
type findingView struct {
	rating.Finding
	Deadline *rating.DeadlineView
}

// servedView is an "Also served" chain.
type servedView struct {
	report.ServedChain
	KindText string
}

// resultView is everything a result page shows, built only from the stored report (plan §4
// step 9: the page always shows what was stored).
type resultView struct {
	Scan *store.Scan // nil for an unsaved upload
	Item report.Item
	// Sec is the report model of the result: the page prints its words, and its untrusted values
	// through the untrusted-text rules and in <bdi> (plan 3b §15).
	Sec          report.Section
	Res          *rating.Result
	AssessedAsOf time.Time
	Certificate  bool // certificate-only grade (rating guide §5)
	Warnings     []string
	Notes        []string
	Categories   []categoryView
	Findings     []findingView
	ChainKind    string
	AlsoServed   []servedView
	TLSLines     []string
	// RevocationNotChecked: no revocation result (off, public mode, or an upload).
	RevocationNotChecked bool
	// Record carries the data-* attributes recent.js keeps in the browser (public mode).
	Record bool

	// Plan 3c §5.2, §5.3: the findings to act on and the passing ones (shown in a disclosure),
	// the warnings (the Chrome one gets its chip), the leaf's name for a certificate result's
	// heading, the host a certificate result offers to scan, and the number of certificates.
	Act, Passing []report.FindingRow
	Alerts       []report.Text // other warnings, without their "Warning:" prefix
	// Chrome is the red "Browser warning" (owner's first-look review): only when R15 or
	// CI-CHROME-P256 changed the grade, worded from the browser-trust finding. Callouts are the
	// engine's "Note:" notes (the R15 private-anchor case), shown at the top in petrol-tint;
	// OtherNotes are the rest, in the Notes card.
	Chrome     report.Text
	Callouts   []report.Text
	OtherNotes []report.Text
	LeafName   string
	ScanHost   string
	CertCount  int
}

// resultExtras fills the plan 3c view fields from the section.
func resultExtras(v *resultView) {
	for _, f := range v.Sec.Findings {
		if f.StatusID == string(rules.Pass) {
			v.Passing = append(v.Passing, f)
		} else {
			v.Act = append(v.Act, f)
		}
	}
	for _, w := range v.Sec.Warnings {
		t := slices.Clone(w)
		if len(t) > 0 && !t[0].Untrusted {
			t[0].S = strings.TrimPrefix(t[0].S, "Warning: ")
			if t[0].S != "" {
				t[0].S = strings.ToUpper(t[0].S[:1]) + t[0].S[1:]
			}
		}
		v.Alerts = append(v.Alerts, t)
	}
	for _, r := range v.Sec.Rules {
		if r.ID == "R15" || r.ID == "CI-CHROME-P256" {
			v.Chrome = r.Reason
			for _, f := range v.Act {
				if f.Category == rules.CategoryName("browser_trust") {
					v.Chrome = f.Detail
					break
				}
			}
			break
		}
	}
	callout := map[string]bool{}
	if v.Res != nil {
		for _, n := range v.Res.Notes {
			if t, ok := strings.CutPrefix(n, "Note: "); ok && t != "" {
				callout[strings.ToUpper(t[:1])+t[1:]] = true
			}
		}
	}
	for _, n := range v.Sec.Notes {
		if callout[n.String()] {
			v.Callouts = append(v.Callouts, n)
		} else {
			v.OtherNotes = append(v.OtherNotes, n)
		}
	}
	v.CertCount = len(v.Sec.Chain) + len(v.Sec.OtherCerts)
	if len(v.Sec.Chain) == 0 {
		return
	}
	leaf := v.Sec.Chain[0]
	v.LeafName = string(leaf.Subject)
	for _, san := range leaf.SANs {
		if v.LeafName == string(leaf.Subject) {
			v.LeafName = san.String()
		}
		// The scan link is offered for a DNS name only (no wildcard, no address); the home
		// page validates it again before it fills in the form.
		if h, err := ssrf.ParseHost(san.ASCII); err == nil && !h.IsIP() && v.ScanHost == "" {
			v.ScanHost = h.Name
		}
	}
}

func (s *Server) buildResult(sc *store.Scan, raw []byte) (*resultView, error) {
	var rep report.Report
	if err := json.Unmarshal(raw, &rep); err != nil || len(rep.Items) != 1 {
		return nil, errors.New("server: stored result is not one report item")
	}
	it := rep.Items[0]
	doc, err := report.NewDoc(&rep, report.DocMeta{Origin: "portal", Generated: s.now()})
	if err != nil {
		return nil, err
	}
	v := &resultView{Scan: sc, Item: it, Sec: doc.Sections[0], Res: it.Result, AssessedAsOf: rep.AssessedAsOf, ChainKind: report.ChainKindText(it.ChainKind),
		RevocationNotChecked: it.Revocation == nil,
		// recent.js keeps saved results, never a "Do not keep" one (plan 3b §6.3)
		Record: sc != nil && s.cfg.Mode == ssrf.Public && sc.ExpiresAt.IsZero()}
	if it.ChainKind == "" {
		v.ChainKind = ""
	}
	if it.TLS != nil {
		v.TLSLines = report.TLSLines(it.TLS)
	}
	for _, sc := range it.AlsoServed {
		v.AlsoServed = append(v.AlsoServed, servedView{ServedChain: sc, KindText: report.ChainKindText(sc.Kind)})
	}
	notes := append([]string{}, it.InputNotes...)
	if r := it.Result; r != nil {
		v.Certificate = r.Kind == "certificate"
		notes = append(notes, r.Notes...)
		for _, c := range r.Categories {
			val := c.Score / 100
			v.Categories = append(v.Categories, categoryView{Name: rules.CategoryName(c.Name), Weight: c.Weight, Points: c.Points(),
				Value: min(max(val, 0), 100), Method: report.MethodText(c.Method)})
		}
		for _, f := range r.Findings {
			fv := findingView{Finding: f}
			if d, ok := r.NextDeadline(f); ok {
				fv.Deadline = &d
			}
			v.Findings = append(v.Findings, fv)
		}
	}
	resultExtras(v)
	for _, n := range notes {
		if strings.HasPrefix(n, "Warning:") {
			v.Warnings = append(v.Warnings, n) // R15 Chrome warning and similar
		} else {
			v.Notes = append(v.Notes, n)
		}
	}
	return v, nil
}

// scanPage is GET /scans/{id}: the result page, the waiting page, or the fixed error sentence.
func (s *Server) scanPage(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.loadScan(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	data := scanPageData{Scan: sc}
	if sc.Status == store.StatusDone {
		v, err := s.buildResult(sc, sc.ResultJSON)
		if err != nil {
			s.log.Error("result page", "id", sc.ID, "err", err)
			s.fail(w, r, http.StatusInternalServerError, "The result could not be shown.")
			return
		}
		data.Result, data.Age = v, age(s.now().Sub(sc.FinishedAt))
	}
	if !sc.ExpiresAt.IsZero() {
		data.Expires = age(sc.ExpiresAt.Sub(s.now()))
	}
	nav := "scan"
	if sc.Kind == "cert" {
		nav = "cert"
	}
	s.render(w, r, http.StatusOK, "scan", pageData{Title: report.Clean(sc.Target), Nav: nav, ScanBox: sc.Kind == "tls", Data: data})
}

// scanPageData is the result page: the scan, its result once done, how long ago it finished,
// and for a "Do not keep" result how long it stays.
type scanPageData struct {
	Scan    *store.Scan
	Result  *resultView
	Age     string
	Expires string
}

// age is a duration in words: "less than a minute", "1 minute", "23 minutes", "2 hours", "3 days".
func age(d time.Duration) string {
	unit := func(n int, one string) string {
		if n == 1 {
			return "1 " + one
		}
		return strconv.Itoa(n) + " " + one + "s"
	}
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return unit(int(d/time.Minute), "minute")
	case d < 48*time.Hour:
		return unit(int(d/time.Hour), "hour")
	default:
		return unit(int(d/(24*time.Hour)), "day")
	}
}

// scanStatus is GET /scans/{id}/status: the htmx polling fragment. It replaces itself until the
// scan is done or failed, then asks for a full refresh (HX-Refresh).
func (s *Server) scanStatus(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.loadScan(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	if sc.Status == store.StatusDone || sc.Status == store.StatusError {
		w.Header().Set("HX-Refresh", "true")
	}
	s.renderFragment(w, r, "status", sc)
}

// renderCertResult shows an unsaved upload's result inline, with no permalink (G14).
func (s *Server) renderCertResult(w http.ResponseWriter, r *http.Request, rep []byte) {
	v, err := s.buildResult(nil, rep)
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "The result could not be shown.")
		return
	}
	s.render(w, r, http.StatusOK, "certresult", pageData{Title: "Certificate result", Nav: "cert", Data: v})
}

// homeData is the home page (plan §13; plan 3c §5.1).
type homeData struct {
	Recent     []store.Scan // internal mode: the shared list
	Deadlines  []rating.DeadlineView
	Next       int // the index of the next deadline, or -1
	Today      string
	Disabled   bool
	Restricted bool
	Ports      []int
	StartTLS   []option              // the STARTTLS protocols that can be chosen; none: the field is not shown
	Port       int                   // the port selected in the form
	Weights    []weightRow           // the category weights of rating.yaml, largest first
	MaxWeight  int                   // the largest weight: its bar is full, the others in proportion
	Upcoming   []rating.DeadlineView // the next four deadlines; all of them are in a disclosure
	Grades     []string              // the grade scale: rating.yaml's order, then T and M
	CacheFor   string                // public mode: how long a result is reused, in words
	Form       homeForm              // the values in the forms (defaults, ?host=, or what was typed)
	// The errors of each form, shown with its summary and next to its fields (plan 3c §7).
	ScanErrors, LookupErrors, UploadErrors []fieldError
}

// homeDeadlines is how many upcoming deadlines the home page shows before "Show all"
// (owner's first-look review, 6 December 2026). Five, so that 15 March 2027 is among them (D-152).
const homeDeadlines = 5

// weightRow is one category weight on the home page.
type weightRow struct {
	Name    string
	Percent int
}

// homeWeights are the category weights of rating.yaml (rating guide §3), largest first, named as
// the reports name them.
func homeWeights(w rating.Weights) []weightRow {
	rows := []weightRow{{"Key exchange", w.KeyExchange}, {"Protocol", w.Protocol}, {"Cipher", w.Cipher}, {"Authentication", w.Authentication}}
	slices.SortStableFunc(rows, func(a, b weightRow) int { return b.Percent - a.Percent })
	return rows
}

// durationWords is a duration in whole hours or minutes, in words ("1 hour", "30 minutes").
func durationWords(d time.Duration) string {
	unit, n := "minute", int(d/time.Minute)
	if d%time.Hour == 0 {
		unit, n = "hour", int(d/time.Hour)
	}
	if n != 1 {
		unit += "s"
	}
	return strconv.Itoa(n) + " " + unit
}

func (s *Server) homePage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "home", pageData{Title: "Home", Data: s.homeView(r)})
}

// homeView builds the home page's data with the forms' defaults.
func (s *Server) homeView(r *http.Request) homeData {
	cfg := s.eng().Rating.Config()
	d := homeData{Disabled: s.cfg.Policy.Disabled(), Restricted: s.cfg.Policy.Restricted(), Ports: s.cfg.Policy.Ports(),
		Weights: homeWeights(cfg.Weights), Grades: append(slices.Clone(cfg.Grades.Order), "T", "M"), Next: -1,
		Today: s.now().UTC().Format("2 January 2006"), Form: s.defaultHomeForm()}
	d.StartTLS = s.startTLSChoices()
	if len(d.Ports) > 0 {
		d.Port = d.Ports[0]
		if slices.Contains(d.Ports, 443) {
			d.Port = 443
		}
	}
	if s.cfg.Mode == ssrf.Public {
		d.CacheFor = durationWords(s.cfg.CacheTTL)
	}
	// "Scan <host>" on a certificate result links here with the host filled in (plan 3c §9 item 7):
	// only a valid host name is used, never an address, and nothing is scanned until the visitor
	// presses Scan.
	if q := r.URL.Query().Get("host"); q != "" && len(q) <= 253 {
		if h, err := ssrf.ParseHost(q); err == nil && !h.IsIP() {
			d.Form.Host = h.Name
		}
	}
	for _, dl := range s.eng().Rules.Deadlines() {
		v := s.eng().Rating.DeadlineViewAt(dl, s.now())
		if s.cfg.Mode == ssrf.Public { // no internal references in public mode (D-099)
			v.Title, v.Note, v.Sources = report.PublicText(v.Title), report.PublicText(v.Note), report.PublicSources(v.Sources)
		}
		d.Deadlines = append(d.Deadlines, v)
	}
	slices.SortFunc(d.Deadlines, func(a, b rating.DeadlineView) int { return strings.Compare(a.Date, b.Date) })
	for i, dl := range d.Deadlines {
		if !dl.Passed {
			d.Next = i
			break
		}
	}
	if d.Next >= 0 {
		d.Upcoming = d.Deadlines[d.Next:min(d.Next+homeDeadlines, len(d.Deadlines))]
	}
	for _, w := range d.Weights {
		d.MaxWeight = max(d.MaxWeight, w.Percent)
	}
	// The shared list needs the read scope, as GET / does: a form error on POST /scans or
	// POST /certs (scan scope) re-renders this page too (review 5, R5-L2).
	if s.cfg.Mode != ssrf.Public && principalFrom(r).has(scopeRead) {
		recent, err := s.db.RecentScans(r.Context(), 20)
		if err != nil {
			s.log.Error("recent scans", "err", err)
		}
		d.Recent = recent
	}
	return d
}

// adminData is the admin page (plan §13): read-only settings, tokens, a new token once.
type adminData struct {
	Form           adminFormValues // what was typed, when a form is shown again with an error (plan 3c §7)
	Mode           string
	AuthMode       string
	AllowedTargets string
	Ports          []int
	AllowPrivate   bool
	DenyCIDRs      string
	Revocation     bool
	AdminCIDRs     string
	Tokens         []store.Token
	NewToken       string // shown once, right after creation
	NewTokenName   string
	Scopes         []string
	Queued         int
	OptOuts        []store.OptOut
	Public         bool
	// Retention period (G35): the effective value and whether the admin set it.
	RetentionDays int
	RetentionSet  bool
	RetentionEnv  int
	Anchors       []store.TrustAnchor // internal mode only (G36)
	Retention     RetentionStatus
	RetentionJobs []string // the daily jobs' names, in order
	Deleted       int64    // how many results the form has just deleted
}

func (s *Server) adminData(ctx context.Context) (adminData, error) {
	toks, err := s.db.Tokens(ctx)
	if err != nil {
		return adminData{}, err
	}
	optOuts, err := s.db.OptOuts(ctx)
	if err != nil {
		return adminData{}, err
	}
	var cidrs []string
	for _, p := range s.cfg.AdminCIDRs {
		cidrs = append(cidrs, p.String())
	}
	_, set, err := s.db.Setting(ctx, settingRetentionDays)
	if err != nil {
		return adminData{}, err
	}
	var anchors []store.TrustAnchor
	if s.cfg.Mode != ssrf.Public {
		if anchors, err = s.db.TrustAnchors(ctx); err != nil {
			return adminData{}, err
		}
	}
	var jobs []string
	for _, j := range s.daily(ctx, s.now()) {
		jobs = append(jobs, j.name)
	}
	return adminData{Mode: string(s.cfg.Mode), AuthMode: string(s.cfg.AuthMode), AllowedTargets: s.cfg.allowedTargets,
		Ports: s.cfg.Policy.Ports(), AllowPrivate: s.cfg.allowPrivate, DenyCIDRs: s.cfg.denyCIDRs,
		Revocation: s.cfg.Policy.CheckRevocation(), AdminCIDRs: strings.Join(cidrs, ", "), Tokens: toks,
		Scopes: AllScopes, Queued: s.q.size(), OptOuts: optOuts, Public: s.cfg.Mode == ssrf.Public,
		RetentionDays: s.retentionDays(ctx), RetentionSet: set, RetentionEnv: s.cfg.RetentionDays, Anchors: anchors,
		Retention: s.Retention(), RetentionJobs: jobs}, nil
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request) {
	d, err := s.adminData(r.Context())
	if err != nil {
		s.log.Error("admin page", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The administration data could not be read.")
		return
	}
	s.render(w, r, http.StatusOK, "admin", pageData{Title: "Administration", Data: d})
}

// adminCreateToken is POST /admin/tokens: a name of at most 64 printable characters and at least
// one scope. The token is shown once, on the response page (no-store), and stored only as its
// SHA-256 (plan §6).
func (s *Server) adminCreateToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "The form could not be read.")
		return
	}
	if !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	name := strings.TrimSpace(r.PostForm.Get("name"))
	var scopes []string
	for _, sc := range r.PostForm["scope"] {
		if !slices.Contains(AllScopes, sc) {
			s.fail(w, r, http.StatusBadRequest, "Unknown scope.")
			return
		}
		if !slices.Contains(scopes, sc) {
			scopes = append(scopes, sc)
		}
	}
	tokenErr := func(status int, field, msg string) {
		s.adminFormError(w, r, status, field, msg, adminFormValues{TokenName: clip(name, 64), TokenScopes: scopes})
	}
	switch {
	case name == "" || len(name) > 64 || !validUser(name):
		tokenErr(http.StatusBadRequest, "tname", "Give the token a name of at most 64 printable characters.")
		return
	case len(scopes) == 0:
		tokenErr(http.StatusBadRequest, "scopes", "Choose at least one scope.")
		return
	}
	tok, h := s.NewToken()
	p := principalFrom(r)
	st := &store.Token{ID: store.NewID(), Name: name, Hash: h, Scopes: scopes, CreatedBy: p.actor, CreatedAt: s.now()}
	if err := s.db.CreateToken(writeCtx(r), st); err != nil {
		s.log.Error("create token", "err", err)
		tokenErr(http.StatusConflict, "tname", "The token could not be created (is the name unique?).")
		return
	}
	s.audit(r, p.actor, "token.create", "name "+strconv.Quote(name)+" scopes "+strings.Join(scopes, " "))
	d, err := s.adminData(r.Context())
	if err != nil {
		s.log.Error("admin page", "err", err)
	}
	d.NewToken, d.NewTokenName = tok, name
	s.render(w, r, http.StatusOK, "admin", pageData{Title: "Administration", Data: d})
}

// adminRevokeToken is POST /admin/tokens/{id}/revoke: revokes the token and deletes its sessions.
func (s *Server) adminRevokeToken(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	id := r.PathValue("id")
	if !store.ValidID(id) {
		s.notFound(w, r)
		return
	}
	err := s.db.RevokeToken(writeCtx(r), id, s.now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case errors.Is(err, store.ErrConflict):
		s.fail(w, r, http.StatusConflict, "The token is already revoked.")
		return
	case err != nil:
		s.log.Error("revoke token", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The token could not be revoked.")
		return
	}
	s.audit(r, principalFrom(r).actor, "token.revoke", "token "+id)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

// auditPage is GET /admin/audit: newest first, 100 per page, ?before=<id>.
func (s *Server) auditPage(w http.ResponseWriter, r *http.Request) {
	var before int64
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			s.fail(w, r, http.StatusBadRequest, "before must be a positive entry number.")
			return
		}
		before = n
	}
	const page = 100
	es, err := s.db.AuditPage(r.Context(), before, page)
	if err != nil {
		s.log.Error("audit page", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The audit log could not be read.")
		return
	}
	var older int64
	if len(es) == page {
		older = es[len(es)-1].ID
	}
	s.render(w, r, http.StatusOK, "audit", pageData{Title: "Audit log", Data: struct {
		Entries []store.AuditEntry
		Older   int64
	}{es, older}})
}

// profileName is the profile as shown on pages.
func profileName(p string) string {
	if rules.Profile(p) == rules.NIST {
		return "NIST"
	}
	return "CNSA 2.0"
}
