package server

import (
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// The rest of the administration page (docs/plans/phase-3b.md §12): the retention period (the
// only setting a browser session may change, G35) and the admin trust anchors (internal mode
// only, G36). Every change uses CSRF and the admin gate and is audited.

const (
	// anchorLabelPrefix marks admin anchors in reports: "admin trust anchor: <label>".
	anchorLabelPrefix = "admin trust anchor: "
	maxAnchorsUpload  = 10
	maxAnchorLabel    = 64
)

// reloadTrust builds the trust store (callers that change anchors hold anchorMu) from the base anchors and, in internal mode, the admin
// anchors, and swaps the engine (plan §12). Results already stored are not regraded.
func (s *Server) reloadTrust(ctx context.Context) error {
	topts := s.baseTrust
	topts.Extra = append([]certs.ExtraAnchors(nil), topts.Extra...)
	if s.cfg.Mode != ssrf.Public {
		list, err := s.db.TrustAnchors(ctx)
		if err != nil {
			return err
		}
		for _, a := range list {
			topts.Extra = append(topts.Extra, certs.ExtraAnchors{Label: anchorLabelPrefix + a.Label, PEM: []byte(a.PEM)})
		}
	}
	old := s.eng()
	ts, err := certs.NewTrustStore(old.Rules, topts)
	if err != nil {
		return err
	}
	next := *old
	next.Trust = ts
	s.engine.Store(&next)
	return nil
}

// adminForm parses a small admin form and checks its CSRF value.
func (s *Server) adminForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return false
	}
	return true
}

// adminSettings is POST /admin/settings: the retention period, set (1-3650 days) or reset to the
// environment's QUANTUMSSL_RETENTION_DAYS.
func (s *Server) adminSettings(w http.ResponseWriter, r *http.Request) {
	if !s.adminForm(w, r) {
		return
	}
	ctx := r.Context()
	old := s.retentionDays(ctx)
	_, wasSet, err := s.db.Setting(ctx, settingRetentionDays)
	if err != nil {
		s.log.Error("admin settings", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The setting could not be read.")
		return
	}
	actor := principalFrom(r).actor
	if r.PostForm.Get("reset") != "" {
		if err := s.db.DeleteSetting(ctx, settingRetentionDays); err != nil {
			s.log.Error("admin settings", "err", err)
			s.fail(w, r, http.StatusInternalServerError, "The setting could not be changed.")
			return
		}
		if wasSet {
			s.audit(r, actor, "settings.change", fmt.Sprintf("retention_days %d -> %d (environment default)", old, s.cfg.RetentionDays))
		}
		http.Redirect(w, r, "/admin#settings", http.StatusSeeOther)
		return
	}
	n, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("retention_days")))
	if err != nil || n < 1 || n > 3650 {
		s.adminFormError(w, r, http.StatusBadRequest, "retention-days", "The retention period must be from 1 to 3650 days.",
			adminFormValues{RetentionDays: clip(r.PostForm.Get("retention_days"), 4)})
		return
	}
	if err := s.db.SetSetting(ctx, settingRetentionDays, strconv.Itoa(n)); err != nil {
		s.log.Error("admin settings", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The setting could not be changed.")
		return
	}
	if n != old || !wasSet {
		s.audit(r, actor, "settings.change", fmt.Sprintf("retention_days %d -> %d (set by admin)", old, n))
	}
	http.Redirect(w, r, "/admin#settings", http.StatusSeeOther)
}

// validLabel: 1-64 characters, none of them control characters.
func validLabel(l string) bool {
	return l != "" && utf8.ValidString(l) && utf8.RuneCountInString(l) <= maxAnchorLabel && validUser(l)
}

// adminAddAnchors is POST /admin/anchors (internal mode only): a PEM, DER or PKCS#7 file of CA
// certificates through the upload reader (1 MiB, private keys refused with 422 and audited
// without file details), at most 10, with a label. They are stored as public certificates
// re-encoded from the parsed DER, and the trust store is rebuilt.
func (s *Server) adminAddAnchors(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Mode == ssrf.Public {
		s.notFound(w, r)
		return
	}
	u, herr := s.readUploadAs(w, r, anchorFields, "anchor.rejected_private_key")
	if herr != nil {
		if id, ok := map[string]string{"file": "afile", "label": "alabel"}[herr.field]; ok {
			f := adminFormValues{}
			if u != nil {
				f.Label = clip(u.label, 64)
			}
			s.adminFormError(w, r, herr.status, id, herr.msg, f)
			return
		}
		s.writeHTTPError(w, r, herr)
		return
	}
	r.PostForm = map[string][]string{"csrf": {u.csrf}}
	if !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	u.label = strings.TrimSpace(certs.Display(u.label)) // the certificate display cleaning (review 4)
	anchorErr := func(status int, field, msg string) {
		s.adminFormError(w, r, status, field, msg, adminFormValues{Label: clip(u.label, 64)})
	}
	if !validLabel(u.label) {
		anchorErr(http.StatusBadRequest, "alabel", "Give the anchors a label of at most 64 characters.")
		return
	}
	b, err := certs.ParseBytes("anchors", u.file, certs.ParseOptions{MaxBytes: certs.PortalMaxBytes, MaxCerts: maxAnchorsUpload, RejectPrivateKeys: true})
	switch {
	case errors.Is(err, certs.ErrPrivateKey):
		s.audit(r, principalFrom(r).actor, "anchor.rejected_private_key", "")
		anchorErr(http.StatusUnprocessableEntity, "afile", msgPrivateKey)
		return
	case err != nil:
		anchorErr(http.StatusUnprocessableEntity, "afile", "The file could not be read as certificates (PEM, DER or PKCS#7, at most 10).")
		return
	case len(b.DER) == 0:
		anchorErr(http.StatusUnprocessableEntity, "afile", "The file holds no certificate.")
		return
	}
	actor := principalFrom(r).actor
	var list []store.TrustAnchor
	var shas []string
	for _, der := range b.DER {
		c, err := certs.Parse(der, s.eng().Rules)
		if err != nil || c.X509 == nil || !c.IsCA {
			anchorErr(http.StatusUnprocessableEntity, "afile", "Every certificate must be a CA certificate (basic constraints CA).")
			return
		}
		list = append(list, store.TrustAnchor{SHA256: c.SHA256, PEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
			Subject: c.Subject, Label: u.label, AddedBy: actor, AddedAt: s.now()})
		shas = append(shas, c.SHA256)
	}
	s.anchorMu.Lock()
	added, err := s.db.AddTrustAnchors(writeCtx(r), list)
	if err == nil {
		err = s.reloadTrust(r.Context())
	}
	s.anchorMu.Unlock()
	if err != nil {
		s.log.Error("add trust anchors", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The anchors could not be added.")
		return
	}
	s.audit(r, actor, "anchor.add", fmt.Sprintf("label %s: %d added of %d (sha256 %s)", strconv.Quote(u.label), added, len(list), strings.Join(shas, " ")))
	http.Redirect(w, r, "/admin#anchors", http.StatusSeeOther)
}

// adminRemoveAnchor is POST /admin/anchors/{sha256}/remove (internal mode only).
func (s *Server) adminRemoveAnchor(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Mode == ssrf.Public {
		s.notFound(w, r)
		return
	}
	if !s.adminForm(w, r) {
		return
	}
	sha := r.PathValue("sha256")
	if b, err := hex.DecodeString(sha); err != nil || len(b) != 32 || strings.ToLower(sha) != sha {
		s.notFound(w, r)
		return
	}
	s.anchorMu.Lock()
	err := s.db.RemoveTrustAnchor(writeCtx(r), sha)
	if err == nil {
		err = s.reloadTrust(r.Context())
	}
	s.anchorMu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.log.Error("remove trust anchor", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The anchor could not be removed.")
		return
	}
	s.audit(r, principalFrom(r).actor, "anchor.remove", "sha256 "+sha)
	http.Redirect(w, r, "/admin#anchors", http.StatusSeeOther)
}

// resultID is the scan ID in what the administrator pasted: the ID itself, or a link to the result
// or one of its files (/scans/{id}, /scans/{id}/report?...).
func resultID(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if _, after, ok := strings.Cut(v, "/scans/"); ok {
		v = after
		if i := strings.IndexAny(v, "/?#"); i >= 0 {
			v = v[:i]
		}
	}
	return v, store.ValidID(v)
}

// adminDeleteResult is POST /admin/results/delete: deletes one result, TLS or certificate, for good
// (D-143). The audit entry has its ID and the count, never the host or a certificate name.
func (s *Server) adminDeleteResult(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBody)
	if err := r.ParseForm(); err != nil || !s.checkCSRF(r) {
		s.fail(w, r, http.StatusForbidden, formExpired)
		return
	}
	typed := clip(r.PostForm.Get("result"), 512)
	refuse := func(status int, field, msg string) {
		s.adminFormError(w, r, status, field, msg, adminFormValues{Result: typed})
	}
	id, ok := resultID(typed)
	if !ok {
		refuse(http.StatusBadRequest, "result", "Enter the link of a result, or its ID of 26 letters and digits.")
		return
	}
	if r.PostForm.Get("confirm") != "on" {
		refuse(http.StatusBadRequest, "confirm", "Confirm that the result is to be deleted.")
		return
	}
	n, err := s.db.DeleteResult(writeCtx(r), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		refuse(http.StatusNotFound, "result", "There is no such result.")
		return
	case errors.Is(err, store.ErrBusy):
		refuse(http.StatusConflict, "result", "The scan has not finished; try again when it has.")
		return
	case err != nil:
		s.log.Error("delete result", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The result could not be deleted.")
		return
	}
	s.scrub(writeCtx(r))
	s.audit(r, principalFrom(r).actor, "result.delete", fmt.Sprintf("scan %s deleted %d results", id, n))
	d, err := s.adminData(r.Context())
	if err != nil {
		s.log.Error("admin page", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The administration data could not be read.")
		return
	}
	d.Deleted = n
	s.render(w, r, http.StatusOK, "admin", pageData{Title: "Administration", Data: d})
}
