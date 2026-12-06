package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

// Upload limits (SPEC §9.3, plan §5).
const (
	maxEnvelope      = 64 << 10 // multipart overhead and the small fields
	maxField         = 1 << 10
	uploadTimeout    = 5 * time.Second
	maxUploadsAtOne  = 4
	maxUploadWaiters = 16
)

// msgPrivateKey is the 422 message for any upload that contains a private key (plan §5 step 3).
const msgPrivateKey = "The file contains a private key. Export only the certificate (never upload or share private keys)."

// upload is a read multipart body: the file and the fields.
type upload struct {
	file     []byte
	hostname string
	profile  string
	save     string // "", or the field's value
	csrf     string
	label    string // trust anchor uploads only
}

// uploadFields are the fields of a certificate upload; anchorFields of a trust anchor upload.
var (
	uploadFields = []string{"hostname", "profile", "save", "csrf"}
	anchorFields = []string{"label", "csrf"}
)

// readUpload reads the multipart body with MultipartReader and LimitReader only (nothing goes to
// temporary files), checks every part for private keys before anything else, then the
// structure. Key refusals are audited with the actor and IP only: no file name, size or content.
func (s *Server) readUpload(w http.ResponseWriter, r *http.Request) (*upload, *httpError) {
	return s.readUploadAs(w, r, uploadFields, "upload.rejected_private_key")
}

// readUploadAs is readUpload with the allowed fields and the audit action of a key refusal.
func (s *Server) readUploadAs(w http.ResponseWriter, r *http.Request, fields []string, keyAction string) (*upload, *httpError) {
	r.Body = http.MaxBytesReader(w, r.Body, certs.PortalMaxBytes+maxEnvelope)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, &httpError{status: http.StatusBadRequest, msg: "Send the file as multipart/form-data."}
	}
	type part struct {
		name string
		file bool
		data []byte
	}
	refuseKey := func() *httpError {
		actor := actorAnonymous
		if pr := principalFrom(r); pr != nil {
			actor = pr.actor
		}
		s.audit(r, actor, keyAction, "")
		return (&httpError{status: http.StatusUnprocessableEntity, msg: msgPrivateKey}).onField("file")
	}
	// Private keys first (plan §5 step 3, G15): every part is checked as soon as it is read, even
	// when it is cut short, so a key gives 422 whatever else is wrong with the body.
	var parts []part
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, tooLargeOr(err, "The upload could not be read.").onField("file")
		}
		limit := int64(maxField)
		isFile := p.FormName() == "file" || p.FileName() != ""
		if isFile {
			limit = certs.PortalMaxBytes
		}
		data, err := io.ReadAll(io.LimitReader(p, limit+1))
		_ = p.Close()
		if certs.ContainsPrivateKey(data) {
			return nil, refuseKey()
		}
		if err != nil {
			return nil, tooLargeOr(err, "The upload could not be read.").onField("file")
		}
		parts = append(parts, part{name: p.FormName(), file: isFile, data: data})
	}
	u := &upload{}
	files := 0
	for _, p := range parts {
		if p.file {
			files++
			if p.name != "file" || files > 1 {
				return nil, badRequest("Upload exactly one file, in the field named file.").onField("file")
			}
			if len(p.data) > certs.PortalMaxBytes {
				return nil, (&httpError{status: http.StatusRequestEntityTooLarge, msg: "The file is larger than 1 MiB."}).onField("file")
			}
			u.file = p.data
			continue
		}
		if len(p.data) > maxField {
			return nil, badRequest("The field %s is too long.", p.name).onField(p.name)
		}
		v := strings.TrimSpace(string(p.data))
		if !slices.Contains(fields, p.name) {
			return nil, badRequest("Unknown field.")
		}
		switch p.name {
		case "hostname":
			u.hostname = v
		case "profile":
			u.profile = v
		case "save":
			u.save = v
		case "csrf":
			u.csrf = v
		case "label":
			u.label = v
		}
	}
	if files == 0 || len(u.file) == 0 {
		return u, badRequest("Choose a certificate file.").onField("file") // the other fields, to show them again
	}
	return u, nil
}

func tooLargeOr(err error, msg string) *httpError {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return &httpError{status: http.StatusRequestEntityTooLarge, msg: "The upload is larger than 1 MiB."}
	}
	return badRequest("%s", msg)
}

// gradeUpload parses and grades the certificates (certificate-only grade, rating guide §5) with
// a 5 s timeout under a semaphore of 4 (plan §5 step 4). Revocation is never checked for uploads
// (D-094, review 2 M2): an uploaded chain would point the portal at URLs of anyone's choice.
func (s *Server) gradeUpload(ctx context.Context, u *upload) (*store.Outcome, string, []byte, rules.Profile, *httpError) {
	profile := s.cfg.Profile
	switch p := rules.Profile(u.profile); p {
	case "":
	case rules.CNSA2, rules.NIST:
		profile = p
	default:
		return nil, "", nil, "", badRequest("The profile must be cnsa2 or nist.").onField("profile")
	}
	hostname := ""
	if u.hostname != "" {
		h, err := ssrf.ParseHost(u.hostname)
		if err != nil {
			return nil, "", nil, "", badRequest("The hostname is not valid.").onField("hostname")
		}
		hostname = h.String()
	}
	type result struct {
		o      *store.Outcome
		target string
		rep    []byte
		herr   *httpError
	}
	// The 5 s budget covers the wait for a slot too, and at most maxUploadWaiters requests wait
	// (D-101, whole-server review L4).
	busy := &httpError{status: http.StatusServiceUnavailable, msg: "The server is busy; try again.", retry: 5 * time.Second}
	tctx, cancel := context.WithTimeout(ctx, uploadTimeout)
	defer cancel()
	if s.uploadWaiters.Add(1) > maxUploadWaiters {
		s.uploadWaiters.Add(-1)
		return nil, "", nil, "", busy
	}
	select {
	case s.uploads <- struct{}{}:
		s.uploadWaiters.Add(-1)
	case <-tctx.Done():
		s.uploadWaiters.Add(-1)
		return nil, "", nil, "", busy
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-s.uploads }()
		if s.uploadHook != nil {
			s.uploadHook()
		}
		b, err := certs.ParseBytes("upload", u.file, certs.ParseOptions{MaxBytes: certs.PortalMaxBytes,
			MaxCerts: certs.PortalMaxCerts, RejectPrivateKeys: true})
		if errors.Is(err, certs.ErrPrivateKey) {
			done <- result{herr: (&httpError{status: http.StatusUnprocessableEntity, msg: msgPrivateKey}).onField("file")}
			return
		}
		if err != nil {
			done <- result{herr: (&httpError{status: http.StatusUnprocessableEntity, msg: uploadParseMessage(err)}).onField("file")}
			return
		}
		it, res := s.eng().GradeCert(tctx, "upload", b, profile, assess.Options{Hostname: hostname, Now: s.now})
		if res == nil {
			done <- result{herr: &httpError{status: http.StatusUnprocessableEntity, msg: "The certificates could not be graded."}}
			return
		}
		rep := s.newReport(profile)
		rep.Items = []report.Item{it}
		rb, err := json.Marshal(rep)
		if err == nil {
			rb, err = s.publicOutput(rb)
		}
		if err != nil {
			done <- result{herr: &httpError{status: http.StatusInternalServerError, msg: "The result could not be built."}}
			return
		}
		o := &store.Outcome{ResultJSON: rb, FinishedAt: s.now(), Grade: res.Grade, Score: int64(res.Score)}
		if res.Baseline != nil {
			o.BaselineGrade = res.Baseline.Grade
		}
		o.Findings = s.findingRows(res.Findings)
		target := "certificate"
		if len(it.Chain) > 0 {
			target = it.Chain[0].Subject
		}
		s.addUploadCertificates(o, b)
		done <- result{o: o, target: target, rep: rb}
	}()
	select {
	case r := <-done:
		return r.o, r.target, r.rep, profile, r.herr
	case <-tctx.Done():
		return nil, "", nil, "", &httpError{status: http.StatusServiceUnavailable, msg: "The certificates took too long to process.", retry: 5 * time.Second}
	}
}

// uploadParseMessage is the 422 message for input the parser refuses; it never echoes content.
func uploadParseMessage(err error) string {
	switch {
	case errors.Is(err, certs.ErrNoCertificates):
		return "The file contains no certificate. Upload PEM, DER or PKCS#7 (.p7b) certificates."
	case errors.Is(err, certs.ErrTooManyCertificates):
		return "The file contains more than 10 certificates."
	case errors.Is(err, certs.ErrInputTooLarge):
		return "The file is larger than 1 MiB."
	}
	return "The file could not be read as certificates (PEM, DER or PKCS#7)."
}

// addUploadCertificates stores the public certificates only, re-encoded as PEM from the parsed
// DER (never the uploaded bytes), in upload order (plan §5 step 6).
func (s *Server) addUploadCertificates(o *store.Outcome, b *certs.Bundle) {
	seen := map[string]bool{}
	for pos, der := range b.DER {
		c, err := certs.Parse(der, s.eng().Rules)
		if err != nil {
			continue
		}
		if !seen[c.SHA256] {
			seen[c.SHA256] = true
			o.Certificates = append(o.Certificates, store.Certificate{SHA256: c.SHA256,
				PEM:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
				Subject: c.Subject, Issuer: c.Issuer, NotAfter: c.NotAfter, KeyAlg: c.Key.String(), SigAlg: c.Signature.Name})
		}
		o.Chains = append(o.Chains, store.ChainCert{ChainKind: "graded", Position: pos, SHA256: c.SHA256})
	}
}

// wantSave decides "save to history" (plan §5 step 6, G14): public mode stores only when
// "Create a shareable link" is ticked (form) or save=true (API); internal mode stores by default
// in the API and when the form box (ticked by default) is sent.
func (s *Server) wantSave(u *upload, api bool) bool {
	switch strings.ToLower(u.save) {
	case "on", "true", "1", "yes":
		return true
	case "false", "0", "no", "off":
		return false
	}
	return api && s.cfg.Mode != ssrf.Public
}

// uploadFieldIDs are the upload form's element IDs for the fields an upload refusal names.
var uploadFieldIDs = map[string]string{"file": "file", "hostname": "hostname", "profile": "uprofile"}

// uploadError answers a refused upload: on the form's page next to its field (plan 3c §7), or
// as before for the API and for refusals that are not about a field.
func (s *Server) uploadError(w http.ResponseWriter, r *http.Request, api bool, herr *httpError, u *upload) {
	id, ok := uploadFieldIDs[herr.field]
	if api || !ok {
		s.writeHTTPError(w, r, herr)
		return
	}
	f := s.defaultHomeForm()
	if u != nil {
		f.UploadHost = clip(u.hostname, 253)
		if u.profile == string(rules.CNSA2) || u.profile == string(rules.NIST) {
			f.UploadProfile = u.profile
		}
		f.Save = strings.EqualFold(u.save, "on")
	}
	e := *herr
	e.field = id
	s.homeFormError(w, r, uploadFormKind, &e, f)
}

// handleUpload is POST /certs (form) and POST /api/v1/certs (API).
func (s *Server) handleUpload(api bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if api {
			if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "multipart/form-data" {
				s.fail(w, r, http.StatusUnsupportedMediaType, "Send multipart/form-data.")
				return
			}
		}
		if !s.allowSubmit(w, r, "upload") {
			return
		}
		u, herr := s.readUpload(w, r)
		if herr != nil {
			s.uploadError(w, r, api, herr, u)
			return
		}
		if !api {
			r.PostForm = map[string][]string{"csrf": {u.csrf}}
			if !s.checkCSRF(r) {
				s.fail(w, r, http.StatusForbidden, formExpired)
				return
			}
			if !s.passChallenge(w, r) {
				return
			}
		}
		o, target, rep, profile, herr := s.gradeUpload(r.Context(), u)
		if herr != nil {
			s.uploadError(w, r, api, herr, u)
			return
		}
		p := principalFrom(r)
		if !s.wantSave(u, api) {
			s.audit(r, p.actor, "upload.unsaved", "")
			w.Header().Set("Cache-Control", "no-store")
			if api {
				writeJSON(w, http.StatusOK, map[string]json.RawMessage{"result": rep})
				return
			}
			s.renderCertResult(w, r, rep)
			return
		}
		sc := &store.Scan{Kind: "cert", Target: target, Profile: string(profile),
			Source: "portal", SubmittedBy: p.actor, ToolVersion: version.Get().Version, RulesVersion: s.eng().Rules.Version,
			RatingVersion: s.eng().Rating.Config().Version, CreatedAt: s.now(),
			Listed: s.cfg.Mode != ssrf.Public} // public uploads are permalink-only (G32)
		if err := s.db.SaveDone(r.Context(), sc, o); err != nil {
			msg := msgNotStored
			if errors.Is(err, store.ErrTooLarge) {
				msg = msgTooLarge
			}
			s.log.Error("save upload", "err", err)
			s.fail(w, r, http.StatusInternalServerError, msg)
			return
		}
		s.audit(r, p.actor, "upload.saved", "scan "+sc.ID+" grade "+gradeOrNone(o.Grade))
		if api {
			writeJSON(w, http.StatusCreated, map[string]any{"id": sc.ID, "result": json.RawMessage(rep)})
			return
		}
		http.Redirect(w, r, "/scans/"+sc.ID, http.StatusSeeOther)
	}
}
