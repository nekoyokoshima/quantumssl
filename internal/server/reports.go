package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Report downloads (SPEC §9.6, docs/plans/phase-3b.md §7.9): the scan report and the comparison
// report in PDF, HTML, Markdown and JSON, for the result page, the compare view and the API. They
// are rendered from the stored result (in public mode already the filtered public report,
// D-099), so pages, downloads and the API agree.

const (
	// pdfRenders is how many PDFs render at once (G39); pdfWait how long a request waits for a slot.
	pdfRenders = 2
	pdfWait    = 5 * time.Second
	// reportTimeout bounds one rendering (SPEC §9.6).
	reportTimeout = 30 * time.Second
	// reportWriteTimeout bounds writing a rendered report to the client (review 4, R4-L4).
	reportWriteTimeout = 30 * time.Second
)

// reportTypes are the downloads' content types.
var reportTypes = map[string]string{
	"pdf":  "application/pdf",
	"html": "text/html; charset=utf-8",
	"md":   "text/markdown; charset=utf-8",
	"json": "application/json",
}

// reportParams reads format and paper; an unknown value is 400.
func reportParams(r *http.Request) (format string, paper report.Paper, herr *httpError) {
	q := r.URL.Query()
	format = strings.ToLower(strings.TrimSpace(q.Get("format")))
	if _, ok := reportTypes[format]; !ok {
		return "", "", badRequest("The format must be pdf, html, md or json.")
	}
	paper, err := report.ParsePaper(q.Get("paper"))
	if err != nil {
		return "", "", badRequest("The paper size must be a4 or letter.")
	}
	return format, paper, nil
}

// allowReport takes a token from the anonymous report bucket in public mode (G39).
func (s *Server) allowReport(w http.ResponseWriter, r *http.Request) bool {
	p := principalFrom(r)
	if s.cfg.Mode != ssrf.Public || (p != nil && p.actor != actorAnonymous) {
		return true
	}
	return s.allowRate(w, r, s.pubReport, "public.report", rateKey(s.clientIP(r)))
}

// renderSlot waits for one of the PDF render slots; release must be called when it is true.
func (s *Server) renderSlot(ctx context.Context) (release func(), ok bool) {
	t := time.NewTimer(s.pdfWait)
	defer t.Stop()
	select {
	case s.pdfSlots <- struct{}{}:
		return func() { <-s.pdfSlots }, true
	case <-t.C:
	case <-ctx.Done():
	}
	return nil, false
}

// sendReport writes a rendered report with the download headers, or the failure.
func (s *Server) sendReport(w http.ResponseWriter, r *http.Request, format, name string, paper report.Paper, write func(context.Context, *bytes.Buffer) error) {
	release := func() {}
	if format == "pdf" {
		var ok bool
		if release, ok = s.renderSlot(r.Context()); !ok {
			w.Header().Set("Retry-After", "10")
			s.fail(w, r, http.StatusServiceUnavailable, "Reports are busy; try again shortly.")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.reportTimeout)
	defer cancel()
	var buf bytes.Buffer
	err := write(ctx, &buf)
	// The slot covers rendering only: a client that reads slowly must not hold it (review 4,
	// R4-L4). The rendered report is in memory (its input is capped at 256 KiB).
	release()
	if err != nil {
		if errors.Is(err, report.ErrRenderTimeout) {
			w.Header().Set("Retry-After", "30")
			s.fail(w, r, http.StatusServiceUnavailable, "The report took too long to render.")
			return
		}
		s.log.Error("report", "format", format, "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The report could not be made.")
		return
	}
	h := w.Header()
	h.Set("Content-Type", reportTypes[format])
	h.Set("Content-Disposition", `attachment; filename="`+name+`"`) // name: [A-Za-z0-9._-] only (report.FileName)
	if format == "html" {
		// The HTML report's own policy replaces the page policy: only its stylesheet, and sandboxed
		// should a browser ever show it inline (plan §7.9).
		h.Set("Content-Security-Policy", report.HTMLReportCSP(paper)+"; frame-ancestors 'none'; sandbox")
	}
	// A slow reader gets reportWriteTimeout to take the report, on the wall clock.
	_ = http.NewResponseController(w).SetWriteDeadline(s.wall().Add(reportWriteTimeout))
	_, _ = w.Write(buf.Bytes())
}

// storedReport decodes a scan's stored result.
func storedReport(sc *store.Scan) (*report.Report, error) {
	var rep report.Report
	if err := json.Unmarshal(sc.ResultJSON, &rep); err != nil || len(rep.Items) != 1 {
		return nil, errors.New("server: stored result is not one report item")
	}
	return &rep, nil
}

// reportFileName is the SPEC §9.6 name of a scan's report.
func reportFileName(sc *store.Scan, rep *report.Report, ext string) string {
	target, leaf := sc.Target, ""
	if sc.Kind == "cert" {
		if it := rep.Items[0]; len(it.Chain) > 0 {
			leaf = it.Chain[0].SHA256
		} else {
			leaf = "0"
		}
	}
	return report.FileName(target, leaf, sc.FinishedAt, sc.Grade, ext)
}

// scanReport is GET /scans/{id}/report and GET /api/v1/scans/{id}/report: the same access as the
// result page (a "Do not keep" result has its downloads for its hour, plan §5).
func (s *Server) scanReport(w http.ResponseWriter, r *http.Request) {
	format, paper, herr := reportParams(r)
	if herr != nil {
		s.writeHTTPError(w, r, herr)
		return
	}
	sc, ok := s.loadScan(w, r, r.PathValue("id"))
	if !ok {
		return
	}
	if sc.Status != store.StatusDone {
		s.fail(w, r, http.StatusNotFound, "The scan has no result yet.")
		return
	}
	if !s.allowReport(w, r) {
		return
	}
	rep, err := storedReport(sc)
	if err != nil {
		s.log.Error("report", "id", sc.ID, "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The report could not be made.")
		return
	}
	name := reportFileName(sc, rep, format)
	s.sendReport(w, r, format, name, paper, func(ctx context.Context, b *bytes.Buffer) error {
		if format == "json" {
			_, err := b.Write(sc.ResultJSON)
			return err
		}
		return report.WriteContext(ctx, b, format, rep, report.Options{Origin: "portal", Paper: paper, Generated: s.now()})
	})
}

// comparePair loads two scans for a comparison (plan §9.4): both done, visible to the requester
// (public mode: listed, not expired, not opted out), of the same kind and graded. The older one
// is "before".
func (s *Server) comparePair(w http.ResponseWriter, r *http.Request) (before, after *store.Scan, rb, ra *report.Report, ok bool) {
	q := r.URL.Query()
	vis := store.Visibility{Public: s.cfg.Mode == ssrf.Public, Now: s.now()}
	var scans [2]*store.Scan
	for i, id := range []string{q.Get("a"), q.Get("b")} {
		if !store.ValidID(id) {
			s.notFound(w, r)
			return
		}
		visible, err := s.db.Visible(r.Context(), id, vis)
		if err != nil {
			s.log.Error("compare", "err", err)
			s.fail(w, r, http.StatusInternalServerError, "The comparison could not be made.")
			return
		}
		if !visible {
			s.notFound(w, r)
			return
		}
		sc, found := s.loadScan(w, r, id)
		if !found {
			return
		}
		if sc.Status != store.StatusDone {
			s.notFound(w, r)
			return
		}
		scans[i] = sc
	}
	if scans[0].ID == scans[1].ID {
		s.fail(w, r, http.StatusBadRequest, "Choose two different results.")
		return
	}
	if scans[0].Kind != scans[1].Kind {
		s.fail(w, r, http.StatusBadRequest, "Only results of the same kind can be compared: two TLS scans or two certificate results.")
		return
	}
	if scans[0].Grade == "" || scans[1].Grade == "" {
		s.fail(w, r, http.StatusBadRequest, "Both results must have a grade.")
		return
	}
	before, after = scans[0], scans[1]
	if after.CreatedAt.Before(before.CreatedAt) {
		before, after = after, before
	}
	var err error
	if rb, err = storedReport(before); err == nil {
		ra, err = storedReport(after)
	}
	if err != nil {
		s.log.Error("compare", "err", err)
		s.fail(w, r, http.StatusInternalServerError, "The comparison could not be made.")
		return
	}
	return before, after, rb, ra, true
}

// compareReport is GET /compare/report and GET /api/v1/compare/report.
func (s *Server) compareReport(w http.ResponseWriter, r *http.Request) {
	format, paper, herr := reportParams(r)
	if herr != nil {
		s.writeHTTPError(w, r, herr)
		return
	}
	before, after, rb, ra, ok := s.comparePair(w, r)
	if !ok {
		return
	}
	if !s.allowReport(w, r) {
		return
	}
	c, err := report.Compare(rb, ra, report.DocMeta{Origin: "portal", Generated: s.now(), Paper: paper})
	if err != nil {
		s.log.Error("compare", "err", err)
		s.fail(w, r, http.StatusBadRequest, "These results cannot be compared.")
		return
	}
	target := after.Target
	if after.Kind == "cert" {
		target = "certificates"
	}
	name := report.ComparisonFileName(target, before.FinishedAt, after.FinishedAt, format)
	s.sendReport(w, r, format, name, paper, func(ctx context.Context, b *bytes.Buffer) error {
		return report.WriteComparison(ctx, b, format, c)
	})
}
