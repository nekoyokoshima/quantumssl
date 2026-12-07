package server

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
)

// Form errors next to their fields (plan 3c §7, G58). A refusal that belongs to a field
// re-renders the page that holds the form, with the same status code as before, the typed
// values kept (escaped by html/template; never a file, a token or the CSRF value), an error
// summary that links to each field, and the message tied to its field. Refusals that are not
// about a field (rate limits, CSRF, the challenge, server errors) keep the error page.

// homeForm is what the visitor typed into the home page's forms.
type homeForm struct {
	Host, SNI, StartTLS, Profile string
	DoNotKeep                    bool
	LookupHost, LookupPort       string
	UploadHost, UploadProfile    string
	Save                         bool
}

// Open reports whether the scan form's "More options" starts open: a value or an error in it.
func (f homeForm) Open(errs []fieldError) bool {
	return f.SNI != "" || f.StartTLS != "" || f.DoNotKeep || hasField(errs, "sni", "starttls", "donotkeep")
}

// UploadOpen is the same for the upload form's "More options".
func (f homeForm) UploadOpen(errs []fieldError) bool {
	return f.UploadHost != "" || f.UploadProfile != "" && f.UploadProfile != f.Profile || hasField(errs, "hostname", "uprofile")
}

func hasField(errs []fieldError, ids ...string) bool {
	for _, e := range errs {
		for _, id := range ids {
			if e.ID == id {
				return true
			}
		}
	}
	return false
}

// defaultHomeForm is the forms as a first visit shows them.
func (s *Server) defaultHomeForm() homeForm {
	p := string(s.cfg.Profile)
	return homeForm{Profile: p, UploadProfile: p, Save: s.cfg.Mode != ssrf.Public}
}

// homeForms names the home page's three forms, so an error summary appears above the right one.
type homeFormKind int

const (
	scanFormKind homeFormKind = iota
	lookupFormKind
	uploadFormKind
)

// homeFormError re-renders the home page with a field error in one of its forms.
func (s *Server) homeFormError(w http.ResponseWriter, r *http.Request, kind homeFormKind, e *httpError, f homeForm) {
	d := s.homeView(r)
	d.Form = f
	if p, err := strconv.Atoi(r.PostForm.Get("port")); err == nil && slices.Contains(d.Ports, p) {
		d.Port = p // the port the visitor chose
	}
	errs := []fieldError{{ID: e.field, Msg: e.msg}}
	switch kind {
	case scanFormKind:
		d.ScanErrors = errs
	case lookupFormKind:
		d.LookupErrors = errs
	case uploadFormKind:
		d.UploadErrors = errs
	}
	if e.retry > 0 {
		w.Header().Set("Retry-After", retryAfter(e.retry))
	}
	s.render(w, r, e.status, "home", pageData{Title: "Home", Errors: errs, Data: d})
}

// scanFormValues are the scan form's values from a POST.
func scanFormValues(s *Server, r *http.Request) homeForm {
	f := s.defaultHomeForm()
	f.Host = clip(r.PostForm.Get("host"), 253)
	f.SNI = clip(r.PostForm.Get("sni"), 253)
	f.StartTLS = clip(r.PostForm.Get("starttls"), 16)
	if p := r.PostForm.Get("profile"); p == string(rules.CNSA2) || p == string(rules.NIST) {
		f.Profile = p
	}
	f.DoNotKeep = r.PostForm.Get("donotkeep") == "on"
	return f
}

// clip trims a typed value and cuts it to n bytes on a character boundary: what is shown back is
// never longer than the field allows.
func clip(v string, n int) string {
	v = strings.TrimSpace(v)
	if len(v) <= n {
		return v
	}
	for n > 0 && !utf8.RuneStart(v[n]) {
		n--
	}
	return v[:n]
}

// adminForm is what the administrator typed into the admin page's forms.
type adminFormValues struct {
	RetentionDays string
	TokenName     string
	TokenScopes   []string
	Suffix, Note  string
	Label         string
	Result        string
}

// adminFormError re-renders the administration page with a field error.
func (s *Server) adminFormError(w http.ResponseWriter, r *http.Request, status int, field, msg string, f adminFormValues) {
	d, err := s.adminData(r.Context())
	if err != nil {
		s.log.Error("admin page", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The administration data could not be read.")
		return
	}
	d.Form = f
	if f.RetentionDays == "" {
		d.Form.RetentionDays = strconv.Itoa(d.RetentionDays)
	}
	errs := []fieldError{{ID: field, Msg: msg}}
	s.render(w, r, status, "admin", pageData{Title: "Administration", Errors: errs, Data: d})
}
