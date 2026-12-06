package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// History, the per-target page with its trend, and compare (docs/plans/phase-3b.md §9). Public
// mode shows the full history to admins only (/admin/history, G40); everyone sees the per-target
// pages and comparisons of visible results (§5).

const (
	historyPageSize = 50    // rows per page (§9.1)
	historyAPIMax   = 200   // API limit (§9.1)
	exportMax       = 10000 // rows per export (§9.1)
	exportBatch     = 1000  // rows read per query while an export streams
	trendMax        = 500   // points on the trend chart
	cursorMax       = 128   // longest cursor accepted
	cursorTime      = "2006-01-02T15:04:05.000000Z"
)

var (
	historyKinds    = []string{"tls", "cert"}
	historyGrades   = []string{"A+", "A", "A-", "B", "C", "D", "E", "F", "T", "M"}
	historyProfiles = []string{string(rules.CNSA2), string(rules.NIST)}
	historyStatuses = []string{store.StatusQueued, store.StatusRunning, store.StatusDone, store.StatusError}
	historySources  = []string{"portal", "cli"}
)

// historyForm is the filter form as typed, to fill it in again and to build page links.
type historyForm struct {
	Target, Kind, Grade, Profile, Status, Source, From, To string
}

// query is the form as URL parameters (empty fields left out), with extra pairs appended.
func (f historyForm) query(extra ...string) string {
	v := url.Values{}
	for _, kv := range [][2]string{{"target", f.Target}, {"kind", f.Kind}, {"grade", f.Grade}, {"profile", f.Profile},
		{"status", f.Status}, {"source", f.Source}, {"from", f.From}, {"to", f.To}} {
		if kv[1] != "" {
			v.Set(kv[0], kv[1])
		}
	}
	for i := 0; i+1 < len(extra); i += 2 {
		if extra[i+1] != "" {
			v.Set(extra[i], extra[i+1])
		}
	}
	return v.Encode()
}

// ExportURL is the link that exports the filtered list in a format.
func (d historyData) ExportURL(format string) string {
	return d.Base + "?" + d.Form.query("format", format)
}

// encodeCursor is the keyset cursor of a row: base64url of "created_at|id".
func encodeCursor(c *store.Cursor) string {
	if c == nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(c.CreatedAt.UTC().Format(cursorTime) + "|" + c.ID))
}

// decodeCursor reads a cursor strictly: canonical base64url, a time in the store's layout and a
// valid scan ID, so a cursor can only point at a position, never inject anything.
func decodeCursor(s string) (*store.Cursor, error) {
	bad := errors.New("the cursor is not valid")
	if s == "" {
		return nil, nil
	}
	if len(s) > cursorMax {
		return nil, bad
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || base64.RawURLEncoding.EncodeToString(b) != s {
		return nil, bad
	}
	at, id, ok := strings.Cut(string(b), "|")
	if !ok || !store.ValidID(id) {
		return nil, bad
	}
	t, err := time.Parse(cursorTime, at)
	if err != nil || t.Format(cursorTime) != at {
		return nil, bad
	}
	return &store.Cursor{CreatedAt: t, ID: id}, nil
}

// oneOf checks an enumerated filter value.
func oneOf(name, v string, allowed []string) *httpError {
	if v == "" || slices.Contains(allowed, v) {
		return nil
	}
	return badRequest("Unknown %s %q.", name, v)
}

// parseDay reads a YYYY-MM-DD date.
func parseDay(name, v string) (time.Time, *httpError) {
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return time.Time{}, badRequest("The %s date must be YYYY-MM-DD.", name)
	}
	return t, nil
}

// parseHistoryFilter validates the history filters (plan §9.1): the target prefix (at most 253
// printable characters), the enumerations from fixed lists, the dates as YYYY-MM-DD (to is
// inclusive), and the cursor.
func parseHistoryFilter(q url.Values) (store.HistoryFilter, historyForm, *httpError) {
	g := func(k string) string { return strings.TrimSpace(q.Get(k)) }
	f := historyForm{Target: g("target"), Kind: g("kind"), Grade: g("grade"), Profile: g("profile"),
		Status: g("status"), Source: g("source"), From: g("from"), To: g("to")}
	var hf store.HistoryFilter
	if !utf8.ValidString(f.Target) || utf8.RuneCountInString(f.Target) > 253 ||
		strings.IndexFunc(f.Target, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return hf, f, badRequest("The target filter must be at most 253 printable characters.")
	}
	for _, c := range []struct {
		name, v string
		allowed []string
	}{{"kind", f.Kind, historyKinds}, {"grade", f.Grade, historyGrades}, {"profile", f.Profile, historyProfiles},
		{"status", f.Status, historyStatuses}, {"source", f.Source, historySources}} {
		if e := oneOf(c.name, c.v, c.allowed); e != nil {
			return hf, f, e
		}
	}
	from, e := parseDay("from", f.From)
	if e != nil {
		return hf, f, e
	}
	to, e := parseDay("to", f.To)
	if e != nil {
		return hf, f, e
	}
	if !to.IsZero() {
		to = to.AddDate(0, 0, 1) // the to date is inclusive
	}
	if !from.IsZero() && !to.IsZero() && !from.Before(to) {
		return hf, f, badRequest("The from date must not be after the to date.")
	}
	after, err := decodeCursor(q.Get("cursor"))
	if err != nil {
		return hf, f, badRequest("The cursor is not valid.")
	}
	hf = store.HistoryFilter{TargetPrefix: f.Target, Kind: f.Kind, Grade: f.Grade, Profile: f.Profile, Status: f.Status,
		Source: f.Source, From: from, To: to, After: after, Limit: historyPageSize}
	return hf, f, nil
}

// pagerView is the paging links of a list (the "pager" partial).
type pagerView struct {
	FirstURL, NextURL string
	Next              string
	First             bool
}

// newPager builds the paging links: base is the list's path with its query, without a cursor.
func newPager(base, next string, first bool) pagerView {
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	p := pagerView{FirstURL: base, Next: next, First: first}
	if next != "" {
		p.NextURL = base + sep + "cursor=" + url.QueryEscape(next)
	}
	return p
}

// historyRow is one row of the history list and its exports (plan §9.1 columns).
type historyRow struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"`
	Status        string     `json:"status"`
	Target        string     `json:"target"`
	Port          int        `json:"port,omitempty"`
	SNI           string     `json:"sni,omitempty"`
	StartTLS      string     `json:"starttls,omitempty"`
	Profile       string     `json:"profile"`
	Grade         string     `json:"grade,omitempty"`
	Score         string     `json:"score,omitempty"`
	BaselineGrade string     `json:"baseline_grade,omitempty"`
	Source        string     `json:"source"`
	CreatedAt     time.Time  `json:"created_at"`
	FinishedAt    *time.Time `json:"finished_at,omitempty"`
}

func newHistoryRow(sc store.Scan) historyRow {
	return historyRow{ID: sc.ID, Kind: sc.Kind, Status: sc.Status, Target: sc.Target, Port: sc.Port, SNI: sc.SNI,
		StartTLS: sc.StartTLS, Profile: sc.Profile, Grade: sc.Grade, Score: scoreText(sc.Score), BaselineGrade: sc.BaselineGrade,
		Source: sc.Source, CreatedAt: sc.CreatedAt.UTC(), FinishedAt: timePtr(sc.FinishedAt)}
}

// scoreText is a stored score (ten-thousandths) as text: "62.5".
func scoreText(p *int64) string {
	if p == nil {
		return ""
	}
	return rating.Score(*p).String()
}

// historyData is the history page.
type historyData struct {
	Base  string // "/history" or "/admin/history"
	Admin bool
	Form  historyForm
	Rows  []store.Scan
	Pager pagerView
	Opts  historyOptions
}

// historyOptions are the filter choices.
type historyOptions struct {
	Kinds, Grades, Profiles, Statuses, Sources []string
}

var filterOptions = historyOptions{historyKinds, historyGrades, historyProfiles, historyStatuses, historySources}

// ShowSNI reports whether any row has an SNI or STARTTLS: the column is left out otherwise (owner's
// final review, 6 December 2026).
func (d historyData) ShowSNI() bool {
	for _, r := range d.Rows {
		if r.SNI != "" || r.StartTLS != "" {
			return true
		}
	}
	return false
}

// historyPage is GET /history (internal mode, read) and GET /admin/history (admin, both modes).
// Public mode answers 404 at /history (G40). ?format=csv|json exports the filtered list.
func (s *Server) historyPage(admin bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !admin && s.cfg.Mode == ssrf.Public {
			s.notFound(w, r)
			return
		}
		hf, form, herr := parseHistoryFilter(r.URL.Query())
		if herr != nil {
			s.writeHTTPError(w, r, herr)
			return
		}
		// The full history is never limited to anonymous visibility; expired and opted-out
		// results stay hidden (plan §5).
		hf.Visibility = store.Visibility{Now: s.now()}
		switch format := r.URL.Query().Get("format"); format {
		case "":
		case "csv", "json":
			s.exportHistory(w, r, hf, format)
			return
		default:
			s.fail(w, r, http.StatusBadRequest, "The format must be csv or json.")
			return
		}
		rows, next, err := s.db.History(r.Context(), hf)
		if err != nil {
			s.log.Error("history", "err", err)
			s.fail(w, r, http.StatusInternalServerError, "The history could not be read.")
			return
		}
		base := "/history"
		if admin {
			base = "/admin/history"
		}
		list := base
		if q := form.query(); q != "" {
			list += "?" + q
		}
		s.render(w, r, http.StatusOK, "history", pageData{Title: "History", Data: historyData{Base: base, Admin: admin, Form: form,
			Rows: rows, Pager: newPager(list, encodeCursor(next), hf.After == nil), Opts: filterOptions}})
	}
}

// exportName is the export's file name: letters, digits, '.', '_' and '-' only.
func (s *Server) exportName(ext string) string {
	return "quantumssl_history_" + s.now().UTC().Format("20060102-150405") + "." + ext
}

// exportHistory streams the filtered list as CSV (formula-guarded cells, plan §7.2) or JSON, at
// most exportMax rows, read in batches so the writer connection is never held.
func (s *Server) exportHistory(w http.ResponseWriter, r *http.Request, hf store.HistoryFilter, format string) {
	hf.After = nil
	h := w.Header()
	if format == "csv" {
		h.Set("Content-Type", "text/csv; charset=utf-8")
	} else {
		h.Set("Content-Type", "application/json")
	}
	h.Set("Content-Disposition", `attachment; filename="`+s.exportName(format)+`"`)
	var cw *csv.Writer
	if format == "csv" {
		cw = csv.NewWriter(w)
		_ = cw.Write([]string{"id", "created_at", "finished_at", "kind", "target", "port", "sni", "starttls", "profile",
			"grade", "score", "baseline_grade", "source", "status"})
	} else {
		_, _ = w.Write([]byte(`{"scans":[`))
	}
	written := 0
	for written < exportMax {
		hf.Limit = min(exportBatch, exportMax-written)
		rows, next, err := s.db.History(r.Context(), hf)
		if err != nil {
			// The headers are sent: the error ends the body early and is logged.
			s.log.Error("history export", "err", err)
			return
		}
		for _, sc := range rows {
			row := newHistoryRow(sc)
			if cw != nil {
				fin := ""
				if row.FinishedAt != nil {
					fin = row.FinishedAt.Format(time.RFC3339)
				}
				port := ""
				if row.Port != 0 {
					port = strconv.Itoa(row.Port)
				}
				rec := []string{row.ID, row.CreatedAt.Format(time.RFC3339), fin, row.Kind, row.Target, port, row.SNI, row.StartTLS,
					row.Profile, row.Grade, row.Score, row.BaselineGrade, row.Source, row.Status}
				for i := range rec {
					rec[i] = report.CSVCell(rec[i])
				}
				_ = cw.Write(rec)
			} else {
				b, _ := json.Marshal(row)
				if written > 0 {
					_, _ = w.Write([]byte{','})
				}
				_, _ = w.Write(b)
			}
			written++
		}
		if next == nil {
			break
		}
		hf.After = next
	}
	if cw != nil {
		cw.Flush()
		return
	}
	_, _ = w.Write([]byte("]}\n"))
}

// apiHistory is GET /api/v1/history (SPEC §9.2, plan §9.1): read in internal mode, admin in
// public mode (G40). limit is 1-200 (default 50).
func (s *Server) apiHistory(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Mode == ssrf.Public && !principalFrom(r).has(scopeAdmin) {
		s.fail(w, r, http.StatusForbidden, "The token does not have the admin scope.")
		return
	}
	hf, _, herr := parseHistoryFilter(r.URL.Query())
	if herr != nil {
		s.writeHTTPError(w, r, herr)
		return
	}
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > historyAPIMax {
			s.fail(w, r, http.StatusBadRequest, "limit must be 1 to 200.")
			return
		}
		hf.Limit = n
	}
	hf.Visibility = store.Visibility{Now: s.now()}
	rows, next, err := s.db.History(r.Context(), hf)
	if err != nil {
		s.log.Error("history", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The history could not be read.")
		return
	}
	out := struct {
		Scans []historyRow `json:"scans"`
		Next  string       `json:"next,omitempty"`
	}{Scans: []historyRow{}, Next: encodeCursor(next)}
	for _, sc := range rows {
		out.Scans = append(out.Scans, newHistoryRow(sc))
	}
	writeJSON(w, http.StatusOK, out)
}

// targetRef is a per-target page's host and port, validated.
type targetRef struct {
	Host string // as stored: lowercase A-label or address
	Port int
}

// Label is the host as shown: the A-label, then the U-label in parentheses (G29).
func (t targetRef) Label() string { return report.NewHostName(t.Host).String() }

// parseTarget reads {host} and ?port= for the per-target page and the trend API. Public mode
// takes host names only (G20). ok is false after the response was written.
func (s *Server) parseTarget(w http.ResponseWriter, r *http.Request) (targetRef, bool) {
	h, err := ssrf.ParseHost(strings.TrimSpace(r.PathValue("host")))
	if err != nil || (h.IsIP() && s.cfg.Mode == ssrf.Public) {
		s.notFound(w, r)
		return targetRef{}, false
	}
	port := 443
	if v := strings.TrimSpace(r.URL.Query().Get("port")); v != "" {
		if port, err = strconv.Atoi(v); err != nil || port < 1 || port > 65535 {
			s.fail(w, r, http.StatusBadRequest, "The port must be from 1 to 65535.")
			return targetRef{}, false
		}
	}
	t := targetRef{Host: h.String(), Port: port}
	if !h.IsIP() {
		_, opted, err := s.db.OptedOut(r.Context(), t.Host)
		if err != nil {
			s.log.Error("per-target page", "err", err)
			s.fail(w, r, http.StatusInternalServerError, "The history could not be read.")
			return targetRef{}, false
		}
		if opted { // the same status and text as an unknown host (plan §6.5, review 4 R4-I1)
			s.noResult(w, r, t)
			return targetRef{}, false
		}
	}
	return t, true
}

// noResult is the per-target page's 404, the same for an unknown and an opted-out host.
func (s *Server) noResult(w http.ResponseWriter, r *http.Request, t targetRef) {
	s.fail(w, r, http.StatusNotFound, "No result is stored for "+t.Host+":"+strconv.Itoa(t.Port)+".")
}

// trendPoint is one point of the per-target trend (plan §9.2).
type trendPoint struct {
	ID         string    `json:"id"`
	Profile    string    `json:"profile"`
	FinishedAt time.Time `json:"finished_at"`
	Grade      string    `json:"grade"`
	Score      string    `json:"score"`
}

// trend reads the target's graded results, oldest first, at most trendMax.
func (s *Server) trend(ctx context.Context, t targetRef) ([]trendPoint, error) {
	rows, _, err := s.db.History(ctx, store.HistoryFilter{Visibility: s.visibility(), Target: t.Host, Port: t.Port,
		Kind: "tls", Status: store.StatusDone, Limit: trendMax})
	if err != nil {
		return nil, err
	}
	out := []trendPoint{}
	for _, sc := range slices.Backward(rows) {
		if sc.Grade == "" || sc.Score == nil {
			continue
		}
		out = append(out, trendPoint{ID: sc.ID, Profile: sc.Profile, FinishedAt: sc.FinishedAt.UTC(), Grade: sc.Grade, Score: scoreText(sc.Score)})
	}
	return out, nil
}

// visibility is what the requester may see in lists (plan §5): public mode shows visible results
// only, internal mode every result except expired and opted-out ones.
func (s *Server) visibility() store.Visibility {
	return store.Visibility{Public: s.cfg.Mode == ssrf.Public, Now: s.now()}
}

// targetData is the per-target page.
type targetData struct {
	Target  targetRef
	Latest  *store.Scan
	Trend   []trendPoint
	Rows    []store.Scan
	Pager   pagerView
	Compare bool // at least two graded results to compare
}

// ShowSNI reports whether any row has an SNI or STARTTLS (owner's final review, as on History).
func (d targetData) ShowSNI() bool { return historyData{Rows: d.Rows}.ShowSNI() }

// targetPage is GET /history/{host}?port= (plan §9.2): the latest result, the trend and the
// target's results. Anonymous public visitors spend the lookup bucket, as /lookup does, so the
// page cannot be used to enumerate stored hosts quickly (G26).
func (s *Server) targetPage(w http.ResponseWriter, r *http.Request) {
	if !s.allowLookup(w, r) {
		return
	}
	t, ok := s.parseTarget(w, r)
	if !ok {
		return
	}
	after, err := decodeCursor(r.URL.Query().Get("cursor"))
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "The cursor is not valid.")
		return
	}
	ctx := r.Context()
	rows, next, err := s.db.History(ctx, store.HistoryFilter{Visibility: s.visibility(), Target: t.Host, Port: t.Port,
		Kind: "tls", After: after, Limit: historyPageSize})
	if err != nil {
		s.log.Error("per-target page", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The history could not be read.")
		return
	}
	if len(rows) == 0 && after == nil {
		s.noResult(w, r, t)
		return
	}
	base := "/history/" + url.PathEscape(t.Host) + "?port=" + strconv.Itoa(t.Port)
	d := targetData{Target: t, Rows: rows, Pager: newPager(base, encodeCursor(next), after == nil)}
	latest, _, err := s.db.History(ctx, store.HistoryFilter{Visibility: s.visibility(), Target: t.Host, Port: t.Port,
		Kind: "tls", Status: store.StatusDone, Limit: 1})
	if err == nil && len(latest) == 1 {
		d.Latest = &latest[0]
	}
	if err == nil {
		d.Trend, err = s.trend(ctx, t)
	}
	if err != nil {
		s.log.Error("per-target page", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The history could not be read.")
		return
	}
	graded := 0
	for _, sc := range rows {
		if sc.Status == store.StatusDone && sc.Grade != "" {
			graded++
		}
	}
	d.Compare = graded >= 2
	s.render(w, r, http.StatusOK, "target", pageData{Title: report.Clean(t.Host) + ":" + strconv.Itoa(t.Port), Data: d})
}

// allowLookup takes a token from the public lookup bucket for anonymous visitors (G26).
func (s *Server) allowLookup(w http.ResponseWriter, r *http.Request) bool {
	p := principalFrom(r)
	if s.cfg.Mode != ssrf.Public || (p != nil && p.actor != actorAnonymous) {
		return true
	}
	return s.allowRate(w, r, s.pubLookup, "public.lookup", rateKey(s.clientIP(r)))
}

// apiTrend is GET /api/v1/history/{host}/trend?port= (plan §9.2).
func (s *Server) apiTrend(w http.ResponseWriter, r *http.Request) {
	t, ok := s.parseTarget(w, r)
	if !ok {
		return
	}
	points, err := s.trend(r.Context(), t)
	if err != nil {
		s.log.Error("trend", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The history could not be read.")
		return
	}
	if len(points) == 0 { // unknown and opted-out hosts alike (review 4, R4-I1)
		s.noResult(w, r, t)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Target string       `json:"target"`
		Port   int          `json:"port"`
		Points []trendPoint `json:"points"`
	}{t.Host, t.Port, points})
}

// compareData is the compare page.
type compareData struct {
	C             *report.Comparison
	Before, After *store.Scan
}

// comparePage is GET /compare?a=&b= (plan §9.4): both results done and visible to the requester,
// of the same kind and graded; the older one is "before".
func (s *Server) comparePage(w http.ResponseWriter, r *http.Request) {
	before, after, rb, ra, ok := s.comparePair(w, r)
	if !ok {
		return
	}
	c, err := report.Compare(rb, ra, report.DocMeta{Origin: "portal", Generated: s.now()})
	if err != nil {
		s.log.Error("compare", "err", err)
		s.fail(w, r, http.StatusBadRequest, "These results cannot be compared.")
		return
	}
	s.render(w, r, http.StatusOK, "compare", pageData{Title: "Compare", Data: compareData{C: c, Before: before, After: after}})
}

// apiCompare is GET /api/v1/compare?a=&b=: the comparison as JSON.
func (s *Server) apiCompare(w http.ResponseWriter, r *http.Request) {
	_, _, rb, ra, ok := s.comparePair(w, r)
	if !ok {
		return
	}
	c, err := report.Compare(rb, ra, report.DocMeta{Origin: "portal", Generated: s.now()})
	if err != nil {
		s.fail(w, r, http.StatusBadRequest, "These results cannot be compared.")
		return
	}
	var buf bytes.Buffer
	if err := report.WriteComparison(r.Context(), &buf, "json", c); err != nil {
		s.log.Error("compare", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The comparison could not be made.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(buf.Bytes())
}
