package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

// Retention jobs (docs/plans/phase-3b.md §13). They run in the sweeper on the injected clock.
// Two run at every sweep (the "Do not keep" expiry and probe pruning); the others run once a
// day, recorded in settings so that a restart neither skips nor repeats a day. Every delete is
// batched on the single writer connection, and one sweep spends at most retentionBudget on wall
// time; a daily run that is cut short resumes at the same job at the next sweep.

const (
	retentionBatch  = 1000
	retentionBudget = 60 * time.Second
	retentionDaily  = 24 * time.Hour

	settingRetentionLastRun = "retention.last_run"
	// settingRetentionDays is the admin's override of QUANTUMSSL_RETENTION_DAYS (G35).
	settingRetentionDays = "retention_days"
)

// retentionJob is one batched delete.
type retentionJob struct {
	name string
	run  func(ctx context.Context, batch int) (int64, error)
}

// RetentionStatus is what the admin page shows about the jobs.
type RetentionStatus struct {
	LastDaily time.Time        // the last completed daily run
	NextDaily time.Time        // when the next daily run is due
	Counts    map[string]int64 // what the last completed daily run deleted or cleared
	Err       string           // the last error, cleared by a run without errors
}

type retentionState struct {
	mu      sync.Mutex
	status  RetentionStatus
	pending map[string]int64 // counts of a daily run that has not finished yet
	next    int              // the daily job that run resumes at
}

// retentionDays is the effective retention period: the admin's setting, else the environment.
func (s *Server) retentionDays(ctx context.Context) int {
	v, ok, err := s.db.Setting(ctx, settingRetentionDays)
	if err != nil || !ok {
		return s.cfg.RetentionDays
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 3650 {
		return s.cfg.RetentionDays
	}
	return n
}

// everySweep are the jobs of every sweep.
func (s *Server) everySweep(now time.Time) []retentionJob {
	probeAge := max(s.cfg.TargetInterval, s.cfg.CacheTTL)
	return []retentionJob{
		{"expired", func(ctx context.Context, b int) (int64, error) { return s.db.DeleteExpired(ctx, now, b) }},
		{"probes", func(ctx context.Context, b int) (int64, error) { return s.db.PruneProbes(ctx, now.Add(-probeAge), b) }},
	}
}

// daily are the once-a-day jobs, in order: orphan certificates after the scans that held them.
func (s *Server) daily(ctx context.Context, now time.Time) []retentionJob {
	days := s.retentionDays(ctx)
	return []retentionJob{
		{"scans", func(ctx context.Context, b int) (int64, error) {
			return s.db.DeleteScansBefore(ctx, now.AddDate(0, 0, -days), b)
		}},
		{"opted_out", func(ctx context.Context, b int) (int64, error) {
			n, err := s.db.DeleteOptedOut(ctx, b)
			if err != nil || n >= int64(b) {
				return n, err
			}
			// A scan that was finishing while the suffix was added, with its certificate (R8-L3).
			m, err := s.db.DeleteOptedOutSANs(ctx, now.Add(-2*retentionDaily))
			return n + m, err
		}},
		{"certificates", s.db.DeleteOrphanCertificates},
		{"anonymous_ips", func(ctx context.Context, b int) (int64, error) {
			return s.db.ClearAnonymousIPs(ctx, now.AddDate(0, 0, -s.cfg.IPRetentionDays), b)
		}},
		{"audit_age", func(ctx context.Context, b int) (int64, error) {
			return s.db.DeleteAuditBefore(ctx, now.AddDate(0, 0, -s.cfg.AuditRetentionDays), b)
		}},
		{"audit_rows", func(ctx context.Context, b int) (int64, error) { return s.db.TrimAudit(ctx, s.cfg.AuditMaxRows, b) }},
	}
}

// runJobs runs jobs[start:] in order, each until it returns less than a batch, until the budget
// is spent or a job fails. next is the job to resume at; it equals len(jobs) when all are done.
func (s *Server) runJobs(ctx context.Context, jobs []retentionJob, start int, deadline time.Time, counts map[string]int64) (next int, err error) {
	for i := start; i < len(jobs); i++ {
		j := jobs[i]
		for {
			if !s.wall().Before(deadline) {
				return i, nil
			}
			n, err := j.run(ctx, s.retBatch)
			if err != nil {
				return i, fmt.Errorf("%s: %w", j.name, err)
			}
			counts[j.name] += n
			if n < int64(s.retBatch) {
				break
			}
		}
	}
	return len(jobs), nil
}

// lastDaily is the stored time of the last completed daily run (zero: never).
func (s *Server) lastDaily(ctx context.Context) (time.Time, error) {
	v, ok, err := s.db.Setting(ctx, settingRetentionLastRun)
	if err != nil || !ok {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, v)
}

// retention runs the retention jobs once (called by Sweep).
func (s *Server) retention(ctx context.Context) {
	now := s.now()
	deadline := s.wall().Add(s.retBudget)
	st := &s.ret
	fail := func(err error) {
		s.log.Error("retention", "err", err)
		st.mu.Lock()
		st.status.Err = err.Error()
		st.mu.Unlock()
	}
	every := map[string]int64{}
	if _, err := s.runJobs(ctx, s.everySweep(now), 0, deadline, every); err != nil {
		fail(err)
		return
	}
	if every["expired"] > 0 {
		s.log.Info("retention: expired results deleted", "count", every["expired"])
		// Their certificates go with them, not with the next daily run (R8-L2).
		certs := []retentionJob{{"certificates", s.db.DeleteOrphanCertificates}}
		if _, err := s.runJobs(ctx, certs, 0, deadline, every); err != nil {
			fail(err)
			return
		}
	}
	last, err := s.lastDaily(ctx)
	if err != nil {
		fail(err)
		return
	}
	if !last.IsZero() && now.Sub(last) < retentionDaily {
		st.mu.Lock()
		st.status.LastDaily, st.status.NextDaily, st.status.Err = last, last.Add(retentionDaily), ""
		st.mu.Unlock()
		return
	}
	st.mu.Lock()
	if st.pending == nil {
		st.pending = map[string]int64{}
	}
	pending, start := st.pending, st.next
	st.mu.Unlock()
	jobs := s.daily(ctx, now)
	next, err := s.runJobs(ctx, jobs, start, deadline, pending)
	st.mu.Lock()
	st.next = next
	st.mu.Unlock()
	if err != nil {
		fail(err)
		return
	}
	if next < len(jobs) {
		s.log.Info("retention: daily run continues at the next sweep", "job", jobs[next].name)
		return
	}
	if err := s.db.SetSetting(ctx, settingRetentionLastRun, now.UTC().Format(time.RFC3339Nano)); err != nil {
		fail(err)
		return
	}
	s.auditSystem("retention.run", countsText(pending))
	s.log.Info("retention: daily run done", "counts", countsText(pending))
	st.mu.Lock()
	st.status = RetentionStatus{LastDaily: now, NextDaily: now.Add(retentionDaily), Counts: pending}
	st.pending, st.next = nil, 0
	st.mu.Unlock()
	if ran, err := s.db.Compact(ctx, CompactEvery); err != nil {
		s.log.Warn("the database file could not be compacted", "err", err)
	} else if ran {
		s.log.Info("database file compacted")
	}
}

// CompactEvery is how often the database file is rewritten, which clears what secure_delete does not
// reach (R8-L5).
const CompactEvery = 30 * 24 * time.Hour

// failOrphans marks queued scans failed that the queue does not know: nothing would ever run them, and
// the per-host window would count them for ever (R8-M1). Scans being queued again after a restart are
// left alone.
func (s *Server) failOrphans(ctx context.Context) {
	if s.recovering.Load() {
		return
	}
	queued, err := s.db.ScansByStatus(ctx, store.StatusQueued)
	if err != nil {
		s.log.Error("sweep: queued scans", "err", err)
		return
	}
	for _, sc := range queued {
		if s.q.knows(sc.ID) {
			continue
		}
		switch err := s.db.FailScan(ctx, sc.ID, msgFailed, s.now()); {
		case err == nil:
			s.log.Warn("sweep: a queued scan without a job was marked failed", "id", sc.ID)
		case !errors.Is(err, store.ErrConflict): // it ran in the meantime
			s.log.Error("sweep: queued scans", "err", err)
		}
	}
}

// Retention returns the jobs' status for the admin page.
func (s *Server) Retention() RetentionStatus {
	s.ret.mu.Lock()
	defer s.ret.mu.Unlock()
	st := s.ret.status
	st.Counts = map[string]int64{}
	for k, v := range s.ret.status.Counts {
		st.Counts[k] = v
	}
	return st
}

// countsText is "audit_age=0 scans=12 ..." in a fixed order.
func countsText(c map[string]int64) string {
	var b strings.Builder
	for i, k := range []string{"scans", "opted_out", "certificates", "anonymous_ips", "audit_age", "audit_rows"} {
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%s=%d", k, c[k])
	}
	return b.String()
}
