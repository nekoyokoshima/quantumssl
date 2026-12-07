package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

// maxFormBody bounds the scan form and the scan API's JSON body.
const maxFormBody = 4 << 10

// scanRequest is the scan form and POST /api/v1/scans/tls (plan §4 step 1).
type scanRequest struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	SNI      string `json:"sni"`
	StartTLS string `json:"starttls"`
	Profile  string `json:"profile"`
	// Keep false is "Do not keep this result" (public mode only, SPEC §9.7, G30).
	Keep *bool `json:"keep"`
}

// httpError is a refusal with its status, a user message without addresses, and Retry-After.
type httpError struct {
	status int
	msg    string
	retry  time.Duration
	field  string // the form field the refusal is about, if any (plan 3c §7)
}

// onField marks the error as being about one form field.
func (e *httpError) onField(f string) *httpError {
	e.field = f
	return e
}

func (e *httpError) Error() string { return e.msg }

func badRequest(format string, a ...any) *httpError {
	return &httpError{status: http.StatusBadRequest, msg: fmt.Sprintf(format, a...)}
}

// scanInput is a validated scanRequest.
type scanInput struct {
	host     ssrf.Host
	port     int
	sni      string
	starttls string
	profile  rules.Profile
	keep     bool
}

// names are the host names a scan is about: the host, and the server name that is sent, if it differs.
func (in *scanInput) names() []string {
	if in.sni == "" || in.sni == in.host.String() {
		return []string{in.host.String()}
	}
	return []string{in.host.String(), in.sni}
}

func (s *Server) parseScanRequest(q scanRequest) (*scanInput, *httpError) {
	h, err := ssrf.ParseHost(strings.TrimSpace(q.Host))
	if err != nil {
		return nil, (&httpError{status: http.StatusUnprocessableEntity, msg: err.Error()}).onField("host")
	}
	in := &scanInput{host: h, port: q.Port, starttls: strings.ToLower(strings.TrimSpace(q.StartTLS)), profile: s.cfg.Profile, keep: true}
	if q.Keep != nil && !*q.Keep {
		if s.cfg.Mode != ssrf.Public {
			return nil, badRequest("\"Do not keep this result\" is available only in public mode.").onField("donotkeep")
		}
		in.keep = false
	}
	if in.starttls != "" {
		def, ok := tlsprobe.StartTLSPorts[in.starttls]
		if !ok {
			return nil, badRequest("STARTTLS must be one of smtp, imap, pop3, ftp, ldap or postgres.").onField("starttls")
		}
		if in.port == 0 {
			in.port = def
		}
		// The scanner sends nothing but TLS handshakes to a port that starts with TLS (D-143).
		if s.cfg.Mode == ssrf.Public && in.port != def {
			return nil, badRequest("STARTTLS works only on the protocol's own port (%d for %s).", def, in.starttls).onField("starttls")
		}
	}
	if in.port == 0 {
		in.port = 443
	}
	if in.port < 1 || in.port > 65535 {
		return nil, badRequest("The port must be from 1 to 65535.").onField("port")
	}
	if sni := strings.TrimSpace(q.SNI); sni != "" {
		sh, err := ssrf.ParseHost(sni) // review 2: the same rules as the host, and no IP literal
		if err != nil || sh.IsIP() {
			return nil, badRequest("SNI must be a host name, not an IP address.").onField("sni")
		}
		in.sni = sh.Name
	}
	switch p := rules.Profile(strings.TrimSpace(q.Profile)); p {
	case "":
	case rules.CNSA2, rules.NIST:
		in.profile = p
	default:
		return nil, badRequest("The profile must be cnsa2 or nist.").onField("profile")
	}
	return in, nil
}

// startTLSChoices are the STARTTLS protocols the form offers: in public mode only those whose own
// port may be scanned (D-143), in internal mode all.
func (s *Server) startTLSChoices() []option {
	if s.cfg.Mode != ssrf.Public {
		return startTLSOptions
	}
	var out []option
	for _, o := range startTLSOptions {
		if slices.Contains(s.cfg.Policy.Ports(), tlsprobe.StartTLSPorts[o.Value]) {
			out = append(out, o)
		}
	}
	return out
}

// submitScan runs plan §4 steps 2-5 in the plan's order: the disabled check, the opt-out hook
// (TargetCheck), the result cache (public, plan 3b §6.2; skipped by "Scan again"), the
// per-target window (public, G16), the rate limits, SSRF vetting and the queue. An opted-out
// host never gets a stored result and never spends a rate-limit token. It returns the scan ID and
// whether it is an existing scan (a cache hit, or the same settings and profile inside the
// window).
func (s *Server) submitScan(w http.ResponseWriter, r *http.Request, in *scanInput, action string) (string, bool, *httpError) {
	if s.cfg.Policy.Disabled() {
		return "", false, &httpError{status: http.StatusForbidden,
			msg: "Portal scans are disabled until an administrator sets QUANTUMSSL_ALLOWED_TARGETS."}
	}
	p := principalFrom(r)
	target := in.host.String()
	if _, err := s.guard.CheckTarget(r.Context(), target, in.port); err != nil {
		var ref *ssrf.RefusedError
		if !errors.As(err, &ref) {
			s.log.Error("target check", "err", err)
			return "", false, &httpError{status: http.StatusServiceUnavailable, msg: "The target could not be checked; try again.", retry: 10 * time.Second}
		}
		s.audit(r, p.actor, "scan.refused_target", fmt.Sprintf("%s:%d %s: %s", target, in.port, ref.Reason, ref.Detail))
		return "", false, (&httpError{status: http.StatusUnprocessableEntity, msg: ref.Error()}).onField("host")
	}
	if suffix, opted, err := s.sniOptedOut(r.Context(), in.sni); err != nil {
		s.log.Error("target check", "err", err)
		return "", false, &httpError{status: http.StatusServiceUnavailable, msg: "The target could not be checked; try again.", retry: 10 * time.Second}
	} else if opted {
		s.audit(r, p.actor, "scan.refused_target", fmt.Sprintf("%s:%d sni %s: opt-out %s", target, in.port, in.sni, suffix))
		return "", false, (&httpError{status: http.StatusUnprocessableEntity, msg: optOutMessage}).onField("sni")
	}
	j := &job{target: target, port: in.port, sni: in.sni, starttls: in.starttls, profile: string(in.profile), submittedBy: p.actor}
	if p.actor == actorAnonymous && s.cfg.AuthMode != AuthNone { // M2: per-client caps for anonymous visitors
		ip := s.clientIP(r)
		j.client, j.client48 = rateKey(ip), rateKey48(ip)
	}
	if s.cfg.Mode == ssrf.Public {
		var derive string
		if action != "scan.rescan" {
			hit, d, err := s.cached(r.Context(), in)
			if err != nil {
				s.log.Error("cache", "err", err)
				return "", false, &httpError{status: http.StatusInternalServerError, msg: "The scan could not be queued."}
			}
			if hit != "" {
				return hit, true, nil
			}
			derive = d
		}
		id, existing, reuse, herr := s.window(r.Context(), in, derive)
		switch {
		case herr != nil:
			return "", false, herr
		case existing:
			return id, true, nil
		}
		j.reuseOf = reuse
	}
	if !s.allowSubmit(w, r, "scan") {
		return "", false, &httpError{status: http.StatusTooManyRequests} // the response is written
	}
	if j.reuseOf == "" {
		v, err := s.guard.Vet(r.Context(), target, in.port)
		if err != nil {
			var ref *ssrf.RefusedError
			if errors.As(err, &ref) {
				s.audit(r, p.actor, "scan.refused_ssrf", fmt.Sprintf("%s:%d %s: %s", target, in.port, ref.Reason, ref.Detail))
				return "", false, (&httpError{status: http.StatusUnprocessableEntity, msg: ref.Error()}).onField("host")
			}
			return "", false, &httpError{status: http.StatusServiceUnavailable, msg: "The target could not be checked; try again.", retry: 10 * time.Second}
		}
		j.vetted = v
	}
	sc := &store.Scan{Kind: "tls", Target: target, Port: in.port, SNI: in.sni, StartTLS: in.starttls,
		Profile: string(in.profile), Source: "portal", SubmittedBy: p.actor, ToolVersion: version.Get().Version,
		RulesVersion: s.eng().Rules.Version, RatingVersion: s.eng().Rating.Config().Version, CreatedAt: s.now(),
		ReuseOf: j.reuseOf, Listed: in.keep}
	if !in.keep {
		sc.ExpiresAt = sc.CreatedAt.Add(doNotKeepFor)
	}
	err := s.q.add(j, true, func() error {
		// Vetting takes a moment, in which others may have asked for the same host: look again under
		// the queue's lock, which every new scan takes (D-143).
		if s.cfg.Mode == ssrf.Public && j.reuseOf == "" {
			recent, err := s.db.HostScans(r.Context(), s.now().Add(-s.cfg.TargetInterval), in.names()...)
			if err != nil {
				return err
			}
			if len(recent) > 0 {
				return errWindowTaken
			}
		}
		if err := s.db.CreateScan(writeCtx(r), sc); err != nil {
			return err
		}
		j.id = sc.ID
		return nil
	})
	if errors.Is(err, errWindowTaken) {
		id, existing, reuse, herr := s.window(r.Context(), in, "")
		switch {
		case herr != nil:
			return "", false, herr
		case existing:
			return id, true, nil
		case reuse == "": // gone again in between (deleted)
			return "", false, &httpError{status: http.StatusTooManyRequests, retry: s.cfg.TargetInterval, msg: msgWindowBusy}
		}
		j.reuseOf, j.vetted, sc.ReuseOf = reuse, nil, reuse // graded from the other scan: no connection
		err = s.q.add(j, true, func() error {
			if err := s.db.CreateScan(writeCtx(r), sc); err != nil {
				return err
			}
			j.id = sc.ID
			return nil
		})
	}
	switch {
	case errors.Is(err, ErrQueueFull):
		return "", false, &httpError{status: http.StatusServiceUnavailable, msg: "The scan queue is full; try again shortly.", retry: 30 * time.Second}
	case errors.Is(err, ErrClientCap):
		return "", false, &httpError{status: http.StatusTooManyRequests, msg: "Too many of your scans are waiting; try again when they finish.", retry: time.Minute}
	case errors.Is(err, ErrDestCap):
		return "", false, &httpError{status: http.StatusTooManyRequests, msg: "Too many scans of this address are waiting; try again later.", retry: time.Minute}
	case err != nil:
		s.log.Error("create scan", "err", err)
		return "", false, &httpError{status: http.StatusInternalServerError, msg: "The scan could not be queued."}
	}
	detail := fmt.Sprintf("scan %s %s:%d %s", sc.ID, target, in.port, in.profile)
	if j.reuseOf != "" {
		detail += " derived from " + j.reuseOf
	}
	if !in.keep {
		detail += " not kept"
	}
	s.audit(r, p.actor, action, detail)
	return sc.ID, false, nil
}

// msgWindowBusy is the per-target window's refusal (G16, review 4 R4-L1).
const msgWindowBusy = "This host was scanned recently with other settings; try again later."

// errWindowTaken: another request stored a scan of the host while this one was being vetted.
var errWindowTaken = errors.New("server: the host was scanned a moment ago")

// window is the public per-host window (plan §4 step 2a, G16; per host and not per port since
// D-143). It applies to everyone. Inside QUANTUMSSL_TARGET_INTERVAL: the same port, settings and
// profile reuse that scan; the same with the other profile give a derived scan graded from the
// stored probe (or from derive, the cache's older probe); another port, SNI or STARTTLS give 429, and
// so does another name for the host when one of the two names was typed or sent as SNI (R8-M2). A "Do not keep" scan is never handed to another request: a request whose only recent scan
// with the same settings is one gets its own derived scan instead (G30).
func (s *Server) window(ctx context.Context, in *scanInput, derive string) (id string, existing bool, reuseOf string, herr *httpError) {
	since := s.now().Add(-s.cfg.TargetInterval)
	recent, err := s.db.HostScans(ctx, since, in.names()...)
	if err != nil {
		s.log.Error("target scans", "err", err)
		return "", false, "", &httpError{status: http.StatusInternalServerError, msg: "The scan could not be queued."}
	}
	other := false
	for _, sc := range recent { // newest first
		if sc.Port != in.port || sc.Target != in.host.String() {
			other = true
			continue
		}
		if sc.SNI != in.sni || sc.StartTLS != in.starttls {
			// The same answer whether the blocking scan is listed or "Do not keep", and a
			// Retry-After of the whole window, so it dates nothing (review 4, R4-L1).
			return "", false, "", &httpError{status: http.StatusTooManyRequests, retry: s.cfg.TargetInterval, msg: msgWindowBusy}
		}
		if sc.Profile == string(in.profile) && s.shareable(&sc) {
			return sc.ID, true, "", nil
		}
		if reuseOf == "" {
			// Never derive from a probe older than the cache TTL (review 4, R4-I2). With the
			// defaults a probe inside the window is always younger; if the window is set longer
			// than the TTL, the target is busy until the window has passed.
			if sc.Status == store.StatusDone {
				probed, err := s.probedAt(ctx, &sc)
				if err != nil {
					s.log.Error("target scans", "err", err)
					return "", false, "", &httpError{status: http.StatusInternalServerError, msg: "The scan could not be queued."}
				}
				if probed.Before(s.now().Add(-s.cfg.CacheTTL)) {
					return "", false, "", &httpError{status: http.StatusTooManyRequests, retry: s.cfg.TargetInterval, msg: msgWindowBusy}
				}
			}
			reuseOf = sc.ID
			if sc.ReuseOf != "" {
				reuseOf = sc.ReuseOf // always derive from the scan that probed
			}
		}
	}
	if reuseOf == "" {
		reuseOf = derive // another profile inside the cache TTL: graded from the stored probe
	}
	if reuseOf == "" && other {
		return "", false, "", &httpError{status: http.StatusTooManyRequests, retry: s.cfg.TargetInterval, msg: msgWindowBusy}
	}
	return "", false, reuseOf, nil
}

// scanForm handles POST /scans and POST /scans/{id}/rescan (form, CSRF).
func (s *Server) scanForm(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusRequestEntityTooLarge, "The form is too large.")
		return
	}
	if !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	if !s.passChallenge(w, r) {
		return
	}
	action := "scan.create"
	var q scanRequest
	if id := r.PathValue("id"); id != "" {
		sc, ok := s.loadScan(w, r, id)
		if !ok {
			return
		}
		if sc.Kind != "tls" {
			s.fail(w, r, http.StatusBadRequest, "Only TLS scans can be repeated.")
			return
		}
		q = scanRequest{Host: sc.Target, Port: sc.Port, SNI: sc.SNI, StartTLS: sc.StartTLS, Profile: sc.Profile}
		action = "scan.rescan"
	} else {
		port := 0
		if v := strings.TrimSpace(r.PostForm.Get("port")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil {
				s.homeFormError(w, r, scanFormKind, badRequest("The port must be a number.").onField("port"), scanFormValues(s, r))
				return
			}
			port = n
		}
		q = scanRequest{Host: r.PostForm.Get("host"), Port: port, SNI: r.PostForm.Get("sni"),
			StartTLS: r.PostForm.Get("starttls"), Profile: r.PostForm.Get("profile")}
		if r.PostForm.Get("donotkeep") == "on" {
			keep := false
			q.Keep = &keep
		}
	}
	in, herr := s.parseScanRequest(q)
	if herr == nil {
		var id string
		id, _, herr = s.submitScan(w, r, in, action)
		if herr == nil {
			http.Redirect(w, r, "/scans/"+id, http.StatusSeeOther)
			return
		}
	}
	if herr.field == "starttls" && len(s.startTLSChoices()) == 0 {
		herr.field = "" // the form has no such field to show it at
	}
	if herr.field != "" && r.PathValue("id") == "" {
		s.homeFormError(w, r, scanFormKind, herr, scanFormValues(s, r))
		return
	}
	s.writeHTTPError(w, r, herr)
}

func (s *Server) writeHTTPError(w http.ResponseWriter, r *http.Request, e *httpError) {
	if e.status == http.StatusTooManyRequests && e.msg == "" {
		return // allowRate has answered
	}
	if e.retry > 0 {
		w.Header().Set("Retry-After", retryAfter(e.retry))
	}
	s.fail(w, r, e.status, e.msg)
}

// apiOnly lets an API request through when it is authenticated for the API (plan §7 3): a
// Bearer token, a proxy user, or none mode. Session cookies are never accepted by the API.
func (s *Server) apiOnly(scope string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principalFrom(r)
		ok := p != nil && (p.bearer || strings.HasPrefix(p.actor, "proxy:") || s.cfg.AuthMode == AuthNone)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="QuantumSSL"`)
			s.fail(w, r, http.StatusUnauthorized, "A Bearer token is required.")
			return
		}
		if !p.has(scope) {
			s.fail(w, r, http.StatusForbidden, "The token does not have the "+scope+" scope.")
			return
		}
		h(w, r)
	}
}

// requireJSON refuses a body that is not application/json with 415 (plan §7 3: a cross-site
// HTML form cannot send it without a preflight).
func requireJSON(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}

// apiCreateScan handles POST /api/v1/scans/tls: 202 {"id"}, or 200 {"id"} for an existing scan
// inside the per-target window.
func (s *Server) apiCreateScan(w http.ResponseWriter, r *http.Request) {
	if !requireJSON(r) {
		s.fail(w, r, http.StatusUnsupportedMediaType, "Send application/json.")
		return
	}
	var q scanRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxFormBody))
	dec.DisallowUnknownFields()
	err := dec.Decode(&q)
	if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
		s.fail(w, r, http.StatusRequestEntityTooLarge, "The body is too large.")
		return
	}
	if err != nil || dec.Decode(&struct{}{}) != io.EOF {
		s.fail(w, r, http.StatusBadRequest, "The body must be one JSON object with host, port, sni, starttls, profile and keep.")
		return
	}
	in, herr := s.parseScanRequest(q)
	if herr == nil {
		id, existing, herr2 := s.submitScan(w, r, in, "scan.create")
		if herr2 == nil {
			if existing {
				writeJSON(w, http.StatusOK, map[string]any{"id": id, "cached": true})
				return
			}
			writeJSON(w, http.StatusAccepted, map[string]any{"id": id})
			return
		}
		herr = herr2
	}
	s.writeHTTPError(w, r, herr)
}

// loadScan reads a scan by its permalink ID; unknown and malformed IDs give 404.
func (s *Server) loadScan(w http.ResponseWriter, r *http.Request, id string) (*store.Scan, bool) {
	if !store.ValidID(id) {
		s.notFound(w, r)
		return nil, false
	}
	sc, err := s.db.GetScan(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil, false
	}
	if err != nil {
		s.log.Error("get scan", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The scan could not be read.")
		return nil, false
	}
	gone, err := s.hidden(r.Context(), sc)
	if err != nil {
		s.log.Error("get scan", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The scan could not be read.")
		return nil, false
	}
	if gone { // expired "Do not keep" result, or an opted-out host (plan 3b §5)
		s.notFound(w, r)
		return nil, false
	}
	return sc, true
}

// apiScanView is GET /api/v1/scans/{id} (plan §13).
type apiScanView struct {
	ID            string          `json:"id"`
	Kind          string          `json:"kind"`
	Status        string          `json:"status"`
	Error         string          `json:"error,omitempty"`
	Target        string          `json:"target"`
	Port          int             `json:"port,omitempty"`
	SNI           string          `json:"sni,omitempty"`
	StartTLS      string          `json:"starttls,omitempty"`
	Profile       string          `json:"profile"`
	Grade         string          `json:"grade,omitempty"`
	BaselineGrade string          `json:"baseline_grade,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	StartedAt     *time.Time      `json:"started_at,omitempty"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
	Result        json.RawMessage `json:"result,omitempty"`
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *Server) apiGetScan(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.loadScan(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	v := apiScanView{ID: sc.ID, Kind: sc.Kind, Status: sc.Status, Error: sc.Error, Target: sc.Target, Port: sc.Port,
		SNI: sc.SNI, StartTLS: sc.StartTLS, Profile: sc.Profile, Grade: sc.Grade, BaselineGrade: sc.BaselineGrade,
		CreatedAt: sc.CreatedAt.UTC(), StartedAt: timePtr(sc.StartedAt), FinishedAt: timePtr(sc.FinishedAt)}
	if sc.Status == store.StatusDone {
		v.Result = sc.ResultJSON
	}
	writeJSON(w, http.StatusOK, v)
}

// apiLookup is GET /api/v1/scans/{id}: a Bearer token with read, or anonymous in public mode
// with QUANTUMSSL_PUBLIC_API under the lookup limit (G26).
func (s *Server) apiLookup(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	if s.cfg.PublicAPI && (p == nil || p.actor == actorAnonymous) {
		if s.allowRate(w, r, s.pubLookup, "public.lookup", rateKey(s.clientIP(r))) {
			s.apiGetScan(w, r)
		}
		return
	}
	s.apiOnly(scopeRead, s.apiGetScan)(w, r)
}

// resultJSON is GET /scans/{id}/result.json, as an attachment (plan §9).
func (s *Server) resultJSON(w http.ResponseWriter, r *http.Request) {
	sc, ok := s.loadScan(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	if sc.Status != store.StatusDone {
		s.fail(w, r, http.StatusNotFound, "The scan has no result yet.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+downloadName(sc)+`"`)
	_, _ = w.Write(sc.ResultJSON)
}

// downloadName is "quantumssl-<target>-<id>.json" with only letters, digits, '.', '_' and '-'.
func downloadName(sc *store.Scan) string {
	clean := func(s string) string {
		var b strings.Builder
		for _, c := range s {
			if c == '.' || c == '_' || c == '-' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
				b.WriteRune(c)
			} else {
				b.WriteByte('_')
			}
		}
		return b.String()
	}
	t := clean(sc.Target)
	if len(t) > 64 {
		t = t[:64]
	}
	return "quantumssl-" + t + "-" + sc.ID + ".json"
}
