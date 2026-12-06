package server

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/assess"
	"github.com/nekoyokoshima/quantumssl/internal/certs"
	"github.com/nekoyokoshima/quantumssl/internal/rating"
	"github.com/nekoyokoshima/quantumssl/internal/report"
	"github.com/nekoyokoshima/quantumssl/internal/rules"
	"github.com/nekoyokoshima/quantumssl/internal/server/ssrf"
	"github.com/nekoyokoshima/quantumssl/internal/store"
	"github.com/nekoyokoshima/quantumssl/internal/tlsprobe"
	"github.com/nekoyokoshima/quantumssl/internal/version"
)

// ScanTimeout is each scan's deadline (plan §4 step 6).
const ScanTimeout = 5 * time.Minute

// Messages stored for failed scans: fixed sentences, never an error's text (A2, review M3).
const (
	msgRestart     = "The scan was interrupted by a restart."
	msgShutdown    = "The scan was interrupted by a shutdown."
	msgTooLarge    = "The result is too large to store."
	msgNotStored   = "The result could not be stored."
	msgNoProbe     = "The stored scan data is not available; scan again later."
	msgFailed      = "The scan failed."
	msgPolicy      = "The connection was refused by the address policy."
	msgTimeout     = "The scan did not finish within its time limit."
	msgStartTLS    = "The STARTTLS exchange with the server failed."
	msgConnLimit   = "The scan stopped at the connection limit for this target."
	msgNetwork     = "A connection to the server failed during the scan."
	msgUngradeable = "The server's certificate chain could not be collected; the endpoint was not graded."
)

// probeMessage maps a probe error to the message stored and shown, by type (D-093, D-096). The
// target is the host as the user typed it, never the vetted address.
func probeMessage(err error, target string, port int) string {
	if ssrf.IsRefused(err) {
		return msgPolicy
	}
	switch tlsprobe.KindOf(err) {
	case tlsprobe.KindConnect:
		return "Could not connect to " + net.JoinHostPort(target, strconv.Itoa(port)) + "."
	case tlsprobe.KindStartTLS:
		return msgStartTLS
	case tlsprobe.KindConnectionLimit:
		return msgConnLimit
	case tlsprobe.KindCanceled:
		return msgTimeout
	case tlsprobe.KindNetwork:
		return msgNetwork
	}
	return msgFailed
}

// refusingResolver is the probe's resolver: the probe gets the vetted IP literal and must never
// resolve anything itself.
type refusingResolver struct{}

func (refusingResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("server: the probe must not resolve names")
}

// Start recovers from a restart (plan §4 step 10) and starts the workers and the sweeper. Running
// scans are marked failed at once. Queued scans go through the opt-out hook and are vetted again
// (the vetted address lived only in memory) in the background, 8 at a time within
// recoveryBudget, so slow DNS never keeps the portal from listening (D-101, whole-server review
// L5); /readyz answers 503 until that is done. A refusal marks the scan failed with its message,
// and scans the budget does not reach are marked interrupted.
func (s *Server) Start(ctx context.Context) error {
	if n, err := s.db.FailRunning(ctx, msgRestart, s.now()); err != nil {
		return err
	} else if n > 0 {
		s.log.Info("restart: running scans marked failed", "count", n)
	}
	queued, err := s.db.ScansByStatus(ctx, store.StatusQueued)
	if err != nil {
		return err
	}
	for range s.cfg.MaxConcurrent {
		s.workers.Add(1)
		go s.worker()
	}
	go s.RunSweeper(s.pickCtx, 10*time.Minute)
	if len(queued) > 0 {
		s.recovering.Store(true)
		go s.recover(queued)
	}
	return nil
}

// recoveryBudget bounds the background re-vetting of queued scans after a restart.
const recoveryBudget = 2 * time.Minute

func (s *Server) recover(queued []store.Scan) {
	defer s.recovering.Store(false)
	ctx, cancel := context.WithTimeout(s.pickCtx, recoveryBudget)
	defer cancel()
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, sc := range queued {
		if sc.Kind != "tls" {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(sc store.Scan) {
			defer func() { <-sem; wg.Done() }()
			s.recoverOne(ctx, sc)
		}(sc)
	}
	wg.Wait()
}

func (s *Server) recoverOne(ctx context.Context, sc store.Scan) {
	bg := context.Background() // database writes must survive the budget
	j := &job{id: sc.ID, target: sc.Target, port: sc.Port, sni: sc.SNI, starttls: sc.StartTLS, profile: sc.Profile,
		submittedBy: sc.SubmittedBy, reuseOf: sc.ReuseOf}
	_, err := s.guard.CheckTarget(ctx, sc.Target, sc.Port)
	if err == nil {
		var opted bool
		var suffix string
		if suffix, opted, err = s.sniOptedOut(ctx, sc.SNI); err == nil && opted { // review 4, R4-M1
			err = ssrf.Refused(ssrf.ReasonTargetCheck, optOutMessage, "opt-out "+suffix+" (SNI)")
		}
	}
	if err == nil && j.reuseOf == "" {
		j.vetted, err = s.guard.Vet(ctx, sc.Target, sc.Port)
	}
	if err != nil {
		msg := msgRestart
		var r *ssrf.RefusedError
		if errors.As(err, &r) {
			msg = r.Error()
			s.auditSystem("scan.refused_ssrf", fmt.Sprintf("%s:%d %s (restart): %s", sc.Target, sc.Port, r.Reason, r.Detail))
		}
		_ = s.db.FailScan(bg, sc.ID, msg, s.now())
		return
	}
	_ = s.q.add(j, false, func() error { return nil })
}

// Shutdown stops taking queued scans, gives running ones until ctx ends (30 s in serve), then
// cancels them; they are marked failed. Queued scans stay queued for the next start.
func (s *Server) Shutdown(ctx context.Context) {
	s.SetDraining()
	s.stopPicking()
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		s.stopJobs()
		<-done
	}
	s.stopJobs()
}

func (s *Server) worker() {
	defer s.workers.Done()
	for {
		j := s.q.next(s.pickCtx)
		if j == nil {
			return
		}
		s.run(j)
		s.q.done(j)
		if s.jobDone != nil {
			s.jobDone <- j.id
		}
	}
}

// run executes one job and stores its outcome.
func (s *Server) run(j *job) {
	ctx := context.Background() // database writes must survive the job's cancellation
	if err := s.db.StartScan(ctx, j.id, s.now()); err != nil {
		s.log.Error("start scan", "id", j.id, "err", err)
		return
	}
	jctx, cancel := context.WithTimeout(s.jobCtx, ScanTimeout)
	defer cancel()
	var mu sync.Mutex
	jctx = ssrf.WithRefusalSink(jctx, func(r *ssrf.RefusedError) {
		mu.Lock()
		defer mu.Unlock()
		s.auditJob(j, "revocation.refused_ssrf", string(r.Reason)+": "+r.Detail)
	})
	var scan *tlsprobe.Result
	var probeJSON []byte
	if j.vetted == nil {
		src, err := s.db.GetScan(ctx, j.reuseOf)
		switch {
		case err != nil:
			s.failJob(j, msgNoProbe, "source scan: "+err.Error())
			return
		case src.Status == store.StatusError:
			s.failJob(j, src.Error, "source scan failed")
			return
		}
		b, err := s.db.ProbeJSON(ctx, j.reuseOf)
		if err == nil && len(b) > 0 {
			scan, err = tlsprobe.DecodeProbe(b)
		}
		if scan == nil {
			s.failJob(j, msgNoProbe, fmt.Sprintf("source probe: %v", err))
			return
		}
	} else {
		opts := tlsprobe.Options{Rules: s.eng().Rules, Dialer: s.guard.Dialer(j.vetted), Resolver: refusingResolver{}}
		if s.probeOpts != nil {
			s.probeOpts(&opts)
		}
		res, err := assess.ProbeTLS(jctx, j.vetted.ProbeTarget(j.sni, j.starttls), opts)
		if err != nil {
			msg := probeMessage(err, j.target, j.port)
			if s.jobCtx.Err() != nil {
				msg = msgShutdown
			}
			s.failJob(j, msg, fmt.Sprintf("%s: %v", tlsprobe.KindOf(err), err))
			return
		}
		res.Target = net.JoinHostPort(j.target, strconv.Itoa(j.port)) // the name as typed, not the vetted IP literal
		scan = res
		if probeJSON, err = tlsprobe.EncodeProbe(scan); err != nil {
			s.log.Error("encode probe", "id", j.id, "err", err)
		}
	}
	// The leaf certificates' names (review 4, R4-M1): a server whose certificate covers an
	// opted-out host gets no stored result, whatever name reached it (a DNS alias, a shared
	// CDN certificate). The visitor sees the neutral opt-out message.
	if name, suffix, opted, err := s.db.OptedOutSAN(ctx, leafNames(scan)); err != nil {
		s.failJob(j, msgFailed, "opt-out check: "+err.Error())
		return
	} else if opted {
		s.auditJob(j, "scan.refused_target", "certificate name "+name+": opt-out "+suffix)
		s.failJob(j, optOutMessage, "opt-out "+suffix+" (certificate name "+name+")")
		return
	}
	o, err := s.grade(jctx, j, scan)
	if err != nil {
		s.failJob(j, msgFailed, "grade: "+err.Error())
		return
	}
	o.ProbeJSON = probeJSON
	if err := s.db.FinishScan(ctx, j.id, o); err != nil {
		msg := msgNotStored
		if errors.Is(err, store.ErrTooLarge) {
			msg = msgTooLarge
		}
		s.failJob(j, msg, "store: "+err.Error())
		return
	}
	s.auditJob(j, "scan.done", "grade "+gradeOrNone(o.Grade))
}

func gradeOrNone(g string) string {
	if g == "" {
		return "none"
	}
	return g
}

func (s *Server) failJob(j *job, msg, detail string) {
	if err := s.db.FailScan(context.Background(), j.id, msg, s.now()); err != nil {
		s.log.Error("fail scan", "id", j.id, "err", err)
	}
	s.auditJob(j, "scan.error", detail)
}

// auditJob writes an audit entry for a worker event, attributed to the scan's submitter.
func (s *Server) auditJob(j *job, action, detail string) {
	s.auditSystemAs(j.submittedBy, action, "scan "+j.id+" "+j.targetKey()+": "+detail)
}

func (s *Server) auditSystem(action, detail string) { s.auditSystemAs("server", action, detail) }

func (s *Server) auditSystemAs(actor, action, detail string) {
	if err := s.db.Audit(context.Background(), store.AuditEntry{At: s.now(), Actor: actor, Action: action, Detail: detail}); err != nil {
		s.log.Error("audit", "action", action, "err", err)
	}
}

// grade grades a probe result for the job's profile and builds the stored outcome: the same
// report JSON the CLI writes for one target, the findings and the certificates.
func (s *Server) grade(ctx context.Context, j *job, scan *tlsprobe.Result) (*store.Outcome, error) {
	profile := rules.Profile(j.profile)
	source := net.JoinHostPort(j.target, strconv.Itoa(j.port))
	opts := assess.Options{Hostname: assess.CheckName("", j.sni, j.target), Now: s.now, Revocation: s.guard.RevocationConfig()}
	it, res := s.eng().GradeTLS(ctx, source, scan, profile, opts)
	if it.Error != "" && res == nil && scan.ChainCollected() {
		// A grading error other than "not collected": never store its text (A2).
		it.Error = msgFailed
	}
	rep := s.newReport(profile)
	rep.Items = []report.Item{it}
	b, err := json.Marshal(rep)
	if err != nil {
		return nil, err
	}
	if b, err = s.publicOutput(b); err != nil {
		return nil, err
	}
	o := &store.Outcome{ResultJSON: b, FinishedAt: s.now()}
	if res != nil {
		o.Grade, o.Score = res.Grade, int64(res.Score)
		if res.Baseline != nil {
			o.BaselineGrade = res.Baseline.Grade
		}
		o.Findings = s.findingRows(res.Findings)
	}
	s.addCertificates(o, scan, profile, it.ChainKind)
	return o, nil
}

// addCertificates stores the graded chain and each distinct "Also served" chain (plan §14).
func (s *Server) addCertificates(o *store.Outcome, scan *tlsprobe.Result, profile rules.Profile, graded string) {
	seen := map[string]bool{}
	add := func(kind string, chain [][]byte) {
		for pos, der := range chain {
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
			o.Chains = append(o.Chains, store.ChainCert{ChainKind: kind, Position: pos, SHA256: c.SHA256})
		}
	}
	if !scan.ChainCollected() {
		return
	}
	pick, _, _ := scan.ChainFor(profile)
	add("graded", pick.Chain)
	for _, c := range scan.Chains {
		if c.Kind != graded && c.SameAs == "" {
			add(c.Kind, c.Chain)
		}
	}
}

// newReport is the report envelope, as the CLI writes it.
func (s *Server) newReport(profile rules.Profile) *report.Report {
	return &report.Report{
		Tool: "QuantumSSL", Build: version.Get(), Generated: s.now().UTC(), Profile: profile,
		AssessedAsOf: s.now().UTC(), RulesVersion: s.eng().Rules.Version, RatingVersion: s.eng().Rating.Config().Version,
		Disclaimer: report.Disclaimer,
	}
}

// AuditStart writes the server.start audit entry with the effective configuration, without
// secrets (plan §10).
func (s *Server) AuditStart() {
	s.auditSystem("server.start", s.cfg.Summary())
	if s.cfg.AdminAny { // D-101 (review L7): an explicit choice, recorded
		s.auditSystem("server.admin_cidrs_any", "QUANTUMSSL_ADMIN_CIDRS=any: admin pages reachable from every address")
	}
}

// publicOutput applies the public-mode filter to a stored report (D-099): no internal references
// in anything a visitor sees (pages, the API, the JSON download). Internal mode keeps them.
func (s *Server) publicOutput(b []byte) ([]byte, error) {
	if s.cfg.Mode != ssrf.Public {
		return b, nil
	}
	return report.PublicJSON(b)
}

// findingRows are the stored findings rows, filtered like the report in public mode.
func (s *Server) findingRows(fs []rating.Finding) []store.Finding {
	var out []store.Finding
	for _, f := range fs {
		detail, src := f.Detail, f.Sources
		if s.cfg.Mode == ssrf.Public {
			detail, src = report.PublicText(detail), report.PublicSources(src)
		}
		out = append(out, store.Finding{Action: f.Action, Category: f.Category, Item: f.Item, Status: string(f.Status),
			Detail: detail, SourceRef: strings.Join(src, ", ")})
	}
	return out
}
