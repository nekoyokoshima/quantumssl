package server

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
)

// Public-mode result cache, "Do not keep", hostname lookup, the opt-out list and the challenge
// hook (docs/plans/phase-3b.md §6 and §14).

// doNotKeepFor is how long a "Do not keep" result stays reachable by its permalink (§9.7).
const doNotKeepFor = time.Hour

// optOutMessage is shown for an opted-out host (SPEC §9.7: neutral).
const optOutMessage = "This host has asked not to be scanned."

// Challenge decides whether a form submission may go on (SPEC §9.7: a hook for a later CAPTCHA
// or proof-of-work; none is built now). When it refuses, it writes the response itself.
type Challenge interface {
	Verify(w http.ResponseWriter, r *http.Request) bool
}

// passChallenge runs the challenge hook, if one is set, on a form POST after the CSRF check.
func (s *Server) passChallenge(w http.ResponseWriter, r *http.Request) bool {
	return s.challenge == nil || s.challenge.Verify(w, r)
}

// optOutCheck is the opt-out list as the guard's TargetCheck hook (G33): it runs before the
// cache, the window, the rate limits and vetting (plan §6.1).
func (s *Server) optOutCheck(ctx context.Context, h ssrf.Host, _ int) error {
	if h.IsIP() {
		return nil
	}
	suffix, opted, err := s.db.OptedOut(ctx, h.Name)
	if err != nil {
		return err
	}
	if opted {
		return ssrf.Refused(ssrf.ReasonTargetCheck, optOutMessage, "opt-out "+suffix)
	}
	return nil
}

// hidden reports whether a stored scan is gone for every visitor: a "Do not keep" result past its
// expiry, or a TLS result of an opted-out host (plan §5). Its permalink then answers 404.
func (s *Server) hidden(ctx context.Context, sc *store.Scan) (bool, error) {
	if !sc.ExpiresAt.IsZero() && !sc.ExpiresAt.After(s.now()) {
		return true, nil
	}
	if sc.Kind != "tls" {
		return false, nil
	}
	for _, name := range []string{sc.Target, sc.SNI} { // the SNI too (review 4, R4-M1)
		if name == "" {
			continue
		}
		if _, opted, err := s.db.OptedOut(ctx, name); err != nil || opted {
			return opted, err
		}
	}
	return false, nil
}

// probedAt is when a scan's probe was made: its own finish, or for a derived scan the finish of
// the scan it was graded from. A source that is gone gives the zero time: too old to use.
func (s *Server) probedAt(ctx context.Context, sc *store.Scan) (time.Time, error) {
	if sc.ReuseOf == "" {
		return sc.FinishedAt, nil
	}
	src, err := s.db.GetScan(ctx, sc.ReuseOf)
	if errors.Is(err, store.ErrNotFound) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	if src.FinishedAt.IsZero() {
		return s.now(), nil
	}
	return src.FinishedAt, nil
}

// sniOptedOut refuses an SNI under an opt-out suffix (review 4, R4-M1): the name would be sent
// in every ClientHello, so it is checked like the host, before anything else.
func (s *Server) sniOptedOut(ctx context.Context, sni string) (suffix string, opted bool, err error) {
	if sni == "" {
		return "", false, nil
	}
	return s.db.OptedOut(ctx, sni)
}

// leafNames are the DNS names of the leaf certificate of every chain the probe collected.
func leafNames(scan *tlsprobe.Result) []string {
	var out []string
	add := func(chain [][]byte) {
		if len(chain) == 0 {
			return
		}
		if c, err := x509.ParseCertificate(chain[0]); err == nil {
			out = append(out, c.DNSNames...)
		}
	}
	add(scan.Chain)
	for _, c := range scan.Chains {
		add(c.Chain)
	}
	return out
}

// shareable reports whether a scan may be handed to another request: listed and not expired.
// "Do not keep" results never are (G30).
func (s *Server) shareable(sc *store.Scan) bool {
	return sc.Listed && (sc.ExpiresAt.IsZero() || sc.ExpiresAt.After(s.now()))
}

// cached looks for a result to reuse (public mode, G31): hit is a shareable done scan with the
// same host, port, SNI, STARTTLS and profile that finished inside QUANTUMSSL_CACHE_TTL; derive
// is a scan with the same settings and another profile whose probe can be graded again.
func (s *Server) cached(ctx context.Context, in *scanInput) (hit, derive string, err error) {
	now := s.now()
	since := now.Add(-s.cfg.CacheTTL)
	recent, err := s.db.TargetScans(ctx, in.host.String(), in.port, since)
	if err != nil {
		return "", "", err
	}
	for _, sc := range recent { // newest first
		if sc.Kind != "tls" || sc.SNI != in.sni || sc.StartTLS != in.starttls || sc.Status != store.StatusDone ||
			!s.shareable(&sc) || sc.FinishedAt.Before(since) {
			continue
		}
		// A result is as old as its probe: a derived scan never extends the life of the probe it
		// was graded from (review 4, R4-I2).
		probed, err := s.probedAt(ctx, &sc)
		if err != nil {
			return "", "", err
		}
		if probed.Before(since) {
			continue
		}
		if sc.Profile == string(in.profile) {
			return sc.ID, "", nil
		}
		if derive != "" {
			continue
		}
		src := sc.ID
		if sc.ReuseOf != "" {
			src = sc.ReuseOf // always derive from the scan that probed
		}
		ok, err := s.db.HasProbe(ctx, src)
		if err != nil {
			return "", "", err
		}
		if ok {
			derive = src
		}
	}
	return "", derive, nil
}

// lookup is GET /lookup?host=&port=: it sends the visitor to the host's per-target page
// (/history/{host}?port=, plan §6.4). It reads the database only, for the opt-out list: no DNS
// query and no connection. Anonymous visitors use the lookup bucket.
func (s *Server) lookup(w http.ResponseWriter, r *http.Request) {
	if !s.allowLookup(w, r) {
		return
	}
	q := r.URL.Query()
	f := s.defaultHomeForm()
	f.LookupHost, f.LookupPort = clip(q.Get("host"), 253), clip(q.Get("port"), 5)
	refuse := func(status int, field, msg string) {
		s.homeFormError(w, r, lookupFormKind, &httpError{status: status, msg: msg, field: field}, f)
	}
	h, err := ssrf.ParseHost(strings.TrimSpace(q.Get("host")))
	if err != nil {
		refuse(http.StatusBadRequest, "lhost", err.Error())
		return
	}
	if h.IsIP() && s.cfg.Mode == ssrf.Public {
		refuse(http.StatusBadRequest, "lhost", "Enter a host name.")
		return
	}
	port := 443
	if v := strings.TrimSpace(q.Get("port")); v != "" {
		if port, err = strconv.Atoi(v); err != nil || port < 1 || port > 65535 {
			refuse(http.StatusBadRequest, "lport", "The port must be from 1 to 65535.")
			return
		}
	}
	target := h.String()
	if !h.IsIP() {
		_, opted, err := s.db.OptedOut(r.Context(), target)
		if err != nil {
			s.log.Error("lookup", "err", err)
			s.fail(w, r, http.StatusInternalServerError, "The lookup failed.")
			return
		}
		if opted {
			refuse(http.StatusNotFound, "lhost", optOutMessage)
			return
		}
	}
	http.Redirect(w, r, "/history/"+url.PathEscape(target)+"?port="+strconv.Itoa(port), http.StatusSeeOther)
}

// Opt-out list administration (G33).

// parseSuffix validates an opt-out suffix with the allowlist suffix rules (D-093): a lowercase
// host name of at least two labels, no wildcard, leading dot or address.
func parseSuffix(v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, ",/") {
		return "", errors.New("enter one domain suffix such as example.com")
	}
	suffixes, _, err := ssrf.ParseAllowlist(v, ssrf.Public)
	if err != nil || len(suffixes) != 1 {
		return "", errors.New("enter one domain suffix such as example.com: at least two labels, no wildcard, leading dot or address")
	}
	return suffixes[0], nil
}

// adminAddOptOut is POST /admin/optout: stores the suffix and deletes the existing results of
// every host it covers, in one transaction, audited with the count (G33).
func (s *Server) adminAddOptOut(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	optErr := func(status int, field, msg string) {
		s.adminFormError(w, r, status, field, msg, adminFormValues{Suffix: clip(r.PostForm.Get("suffix"), 253), Note: clip(r.PostForm.Get("note"), 200)})
	}
	suffix, err := parseSuffix(r.PostForm.Get("suffix"))
	if err != nil {
		optErr(http.StatusBadRequest, "osuffix", "The suffix is not valid: "+err.Error()+".")
		return
	}
	// The note gets the certificate display cleaning (review 4): no control, format or invisible
	// character is stored.
	note := strings.TrimSpace(certs.Display(r.PostForm.Get("note")))
	if utf8.RuneCountInString(note) > 200 {
		optErr(http.StatusBadRequest, "onote", "The note must be at most 200 printable characters.")
		return
	}
	p := principalFrom(r)
	n, err := s.db.AddOptOut(writeCtx(r), store.OptOut{Suffix: suffix, Note: note, CreatedBy: p.actor, CreatedAt: s.now()})
	switch {
	case errors.Is(err, store.ErrExists):
		optErr(http.StatusConflict, "osuffix", "That suffix is already on the opt-out list.")
		return
	case err != nil:
		s.log.Error("add opt-out", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The suffix could not be added.")
		return
	}
	// Results of other names that show a certificate of the domain, and the certificates that nothing uses
	// any more (R8-L3). After the suffix is stored, so a scan that finishes now is refused.
	m, err := s.db.DeleteOptedOutSANs(writeCtx(r), time.Time{})
	n += m
	if err == nil {
		_, err = s.runJobs(writeCtx(r), []retentionJob{{"certificates", s.db.DeleteOrphanCertificates}}, 0, s.wall().Add(s.retBudget), map[string]int64{})
	}
	s.scrub(writeCtx(r))
	if err != nil {
		s.audit(r, p.actor, "optout.add", fmt.Sprintf("suffix %s deleted %d results, then failed", suffix, n))
		s.log.Error("add opt-out: results with its certificates", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The suffix was added, but not every result that shows its certificates could be deleted. Remove the suffix and add it again.")
		return
	}
	s.audit(r, p.actor, "optout.add", fmt.Sprintf("suffix %s deleted %d results", suffix, n))
	http.Redirect(w, r, "/admin#optout", http.StatusSeeOther)
}

// adminRemoveOptOut is POST /admin/optout/{suffix}/remove.
func (s *Server) adminRemoveOptOut(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	suffix, err := parseSuffix(r.PathValue("suffix"))
	if err != nil {
		s.notFound(w, r)
		return
	}
	switch err := s.db.RemoveOptOut(writeCtx(r), suffix); {
	case errors.Is(err, store.ErrNotFound):
		s.notFound(w, r)
		return
	case err != nil:
		s.log.Error("remove opt-out", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The suffix could not be removed.")
		return
	}
	s.audit(r, principalFrom(r).actor, "optout.remove", "suffix "+suffix)
	http.Redirect(w, r, "/admin#optout", http.StatusSeeOther)
}
