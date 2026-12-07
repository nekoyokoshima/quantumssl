package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Scan statuses.
const (
	StatusQueued  = "queued"
	StatusRunning = "running"
	StatusDone    = "done"
	StatusError   = "error"
)

// Scan is one row of scans. Empty strings, zero ports and zero times are stored as NULL.
type Scan struct {
	ID            string
	Kind          string // tls, cert (ssh, config, pcap from Phase 5)
	Target        string
	Port          int
	SNI           string
	StartTLS      string
	Profile       string
	Grade         string
	Score         *int64 // ten-thousandths of a point; nil until done
	BaselineGrade string
	Source        string // portal or cli
	SubmittedBy   string
	ToolVersion   string
	RulesVersion  string
	RatingVersion string
	CreatedAt     time.Time
	StartedAt     time.Time
	FinishedAt    time.Time
	Status        string
	Error         string
	// ResultJSON is filled by GetScan only; lists leave it empty.
	ResultJSON []byte
	ReuseOf    string
	Listed     bool
	ExpiresAt  time.Time
}

// Finding is one row of findings.
type Finding struct {
	Action    int // 0 is stored as NULL
	Category  string
	Item      string
	Status    string
	Detail    string
	SourceRef string
}

// Certificate is a public certificate (never a key): PEM re-encoded from the parsed DER.
type Certificate struct {
	SHA256   string
	PEM      string
	Subject  string
	Issuer   string
	NotAfter time.Time
	KeyAlg   string
	SigAlg   string
}

// ChainCert places a certificate in one of a scan's chains.
type ChainCert struct {
	ChainKind string // graded, or ml-dsa/browser/classical/any for "Also served"
	Position  int
	SHA256    string
}

// Outcome is what a finished scan stores, in one transaction.
type Outcome struct {
	Grade         string
	Score         int64
	BaselineGrade string
	ResultJSON    []byte
	// ProbeJSON is the TLS probe evidence (G16); empty stores NULL.
	ProbeJSON    []byte
	Findings     []Finding
	Certificates []Certificate
	Chains       []ChainCert
	FinishedAt   time.Time
}

func (o *Outcome) check() error {
	switch {
	case len(o.ResultJSON) == 0:
		return errors.New("store: outcome without result_json")
	case len(o.ResultJSON) > MaxResultJSON:
		return fmt.Errorf("%w: result_json is %d bytes, the cap is %d", ErrTooLarge, len(o.ResultJSON), MaxResultJSON)
	case len(o.ProbeJSON) > MaxProbeJSON:
		return fmt.Errorf("%w: probe_json is %d bytes, the cap is %d", ErrTooLarge, len(o.ProbeJSON), MaxProbeJSON)
	case o.FinishedAt.IsZero():
		return errors.New("store: outcome without finished_at")
	}
	return nil
}

const insertScan = `INSERT INTO scans (id, kind, target, port, sni, starttls, profile, source, submitted_by,
  tool_version, rules_version, rating_version, created_at, status, reuse_of, listed, expires_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

func scanArgs(s *Scan, status string) []any {
	return []any{s.ID, s.Kind, s.Target, nullPort(s.Port), nullString(s.SNI), nullString(s.StartTLS), s.Profile,
		s.Source, s.SubmittedBy, s.ToolVersion, s.RulesVersion, s.RatingVersion, fmtTime(s.CreatedAt), status,
		nullString(s.ReuseOf), s.Listed, nullTime(s.ExpiresAt)}
}

func nullPort(p int) any {
	if p == 0 {
		return nil
	}
	return p
}

// CreateScan inserts a queued scan. An empty ID gets NewID(); s.ID is set either way.
func (db *DB) CreateScan(ctx context.Context, s *Scan) error {
	if s.ID == "" {
		s.ID = NewID()
	}
	if s.CreatedAt.IsZero() {
		return errors.New("store: scan without created_at")
	}
	s.Status = StatusQueued
	_, err := db.w.ExecContext(ctx, insertScan, scanArgs(s, StatusQueued)...)
	return err
}

// SaveDone inserts a scan that is already finished (a saved certificate upload) together with
// its outcome, in one transaction.
func (db *DB) SaveDone(ctx context.Context, s *Scan, o *Outcome) error {
	if err := o.check(); err != nil {
		return err
	}
	if s.ID == "" {
		s.ID = NewID()
	}
	if s.CreatedAt.IsZero() {
		return errors.New("store: scan without created_at")
	}
	return db.writeTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, insertScan, scanArgs(s, StatusRunning)...); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE scans SET started_at = ? WHERE id = ?`, fmtTime(s.CreatedAt), s.ID); err != nil {
			return err
		}
		return db.finish(ctx, tx, s.ID, o)
	})
}

// StartScan moves a queued scan to running.
func (db *DB) StartScan(ctx context.Context, id string, at time.Time) error {
	return db.transition(ctx, `UPDATE scans SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued'`, fmtTime(at), id)
}

// FinishScan stores a running scan's outcome and marks it done, in one transaction. Values over
// the size caps give ErrTooLarge and store nothing (D-092).
func (db *DB) FinishScan(ctx context.Context, id string, o *Outcome) error {
	if err := o.check(); err != nil {
		return err
	}
	return db.writeTx(ctx, func(tx *sql.Tx) error { return db.finish(ctx, tx, id, o) })
}

func (db *DB) finish(ctx context.Context, tx *sql.Tx, id string, o *Outcome) error {
	var probe, grade, score any
	if len(o.ProbeJSON) > 0 {
		probe = string(o.ProbeJSON)
	}
	if o.Grade != "" { // an endpoint that could not be graded stores no grade and no score
		grade, score = o.Grade, o.Score
	}
	res, err := tx.ExecContext(ctx, `UPDATE scans SET status = 'done', grade = ?, score = ?, baseline_grade = ?,
  result_json = ?, probe_json = ?, finished_at = ?, error = NULL WHERE id = ? AND status = 'running'`,
		grade, score, nullString(o.BaselineGrade), string(o.ResultJSON), probe, fmtTime(o.FinishedAt), id)
	if err != nil {
		return err
	}
	if err := oneRow(res); err != nil {
		return err
	}
	for _, f := range o.Findings {
		var action any
		if f.Action != 0 {
			action = f.Action
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO findings (scan_id, action, category, item, status, detail, source_ref)
  VALUES (?, ?, ?, ?, ?, ?, ?)`, id, action, f.Category, f.Item, f.Status, nullString(f.Detail), nullString(f.SourceRef)); err != nil {
			return err
		}
	}
	seen := fmtTime(o.FinishedAt)
	for _, c := range o.Certificates {
		if _, err := tx.ExecContext(ctx, `INSERT INTO certificates (sha256, pem, subject, issuer, not_after, key_alg, sig_alg, first_seen, last_seen)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (sha256) DO UPDATE SET last_seen = excluded.last_seen WHERE excluded.last_seen > certificates.last_seen`,
			c.SHA256, c.PEM, c.Subject, c.Issuer, fmtTime(c.NotAfter), c.KeyAlg, c.SigAlg, seen, seen); err != nil {
			return err
		}
	}
	for _, cc := range o.Chains {
		if _, err := tx.ExecContext(ctx, `INSERT INTO scan_certificates (scan_id, cert_sha256, chain_kind, position) VALUES (?, ?, ?, ?)`,
			id, cc.SHA256, cc.ChainKind, cc.Position); err != nil {
			return err
		}
	}
	return nil
}

// FailScan marks a queued or running scan as failed. msg must not contain IP addresses (A2).
func (db *DB) FailScan(ctx context.Context, id, msg string, at time.Time) error {
	return db.transition(ctx, `UPDATE scans SET status = 'error', error = ?, finished_at = ?
  WHERE id = ? AND status IN ('queued', 'running')`, msg, fmtTime(at), id)
}

// FailRunning marks every running scan as failed (restart and shutdown, plan §4) and returns
// how many there were.
func (db *DB) FailRunning(ctx context.Context, msg string, at time.Time) (int64, error) {
	res, err := db.w.ExecContext(ctx, `UPDATE scans SET status = 'error', error = ?, finished_at = ? WHERE status = 'running'`, msg, fmtTime(at))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (db *DB) transition(ctx context.Context, q string, args ...any) error {
	res, err := db.w.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	return oneRow(res)
}

func oneRow(res sql.Result) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return nil
}

const scanCols = `id, kind, target, port, sni, starttls, profile, grade, score, baseline_grade, source, submitted_by,
  tool_version, rules_version, rating_version, created_at, started_at, finished_at, status, error, reuse_of, listed, expires_at`

type rowScanner interface{ Scan(dest ...any) error }

func scanRow(r rowScanner, extra ...any) (*Scan, error) {
	var (
		s                                             Scan
		port, score                                   sql.NullInt64
		sni, starttls, grade, baseline, errMsg, reuse sql.NullString
		created, started, finished, expires           sql.NullString
	)
	dest := []any{&s.ID, &s.Kind, &s.Target, &port, &sni, &starttls, &s.Profile, &grade, &score, &baseline,
		&s.Source, &s.SubmittedBy, &s.ToolVersion, &s.RulesVersion, &s.RatingVersion, &created, &started, &finished,
		&s.Status, &errMsg, &reuse, &s.Listed, &expires}
	if err := r.Scan(append(dest, extra...)...); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	s.Port, s.SNI, s.StartTLS, s.Grade = int(port.Int64), sni.String, starttls.String, grade.String
	s.BaselineGrade, s.Error, s.ReuseOf = baseline.String, errMsg.String, reuse.String
	if score.Valid {
		v := score.Int64
		s.Score = &v
	}
	var err error
	for _, t := range []struct {
		dst *time.Time
		src sql.NullString
	}{{&s.CreatedAt, created}, {&s.StartedAt, started}, {&s.FinishedAt, finished}, {&s.ExpiresAt, expires}} {
		if *t.dst, err = parseTime(t.src); err != nil {
			return nil, err
		}
	}
	return &s, nil
}

// GetScan returns one scan with its result_json (never the probe evidence).
func (db *DB) GetScan(ctx context.Context, id string) (*Scan, error) {
	var result sql.NullString
	s, err := scanRow(db.r.QueryRowContext(ctx, `SELECT `+scanCols+`, result_json FROM scans WHERE id = ?`, id), &result)
	if err != nil {
		return nil, err
	}
	if result.Valid {
		s.ResultJSON = []byte(result.String)
	}
	return s, nil
}

// ProbeJSON returns a scan's stored probe evidence (G16). It is for regrading only, never served.
func (db *DB) ProbeJSON(ctx context.Context, id string) ([]byte, error) {
	var p sql.NullString
	err := db.r.QueryRowContext(ctx, `SELECT probe_json FROM scans WHERE id = ?`, id).Scan(&p)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !p.Valid) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return []byte(p.String), nil
}

// HasProbe reports whether a scan still has its probe evidence (the cache derives other
// profiles from it; the sweeper prunes old probes).
func (db *DB) HasProbe(ctx context.Context, id string) (bool, error) {
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans WHERE id = ? AND probe_json IS NOT NULL`, id).Scan(&n)
	return n == 1, err
}

func (db *DB) listScans(ctx context.Context, q string, args ...any) ([]Scan, error) {
	rows, err := db.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Scan
	for rows.Next() {
		s, err := scanRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}

// ScansByStatus lists scans in one status, oldest first (restart recovery).
func (db *DB) ScansByStatus(ctx context.Context, status string) ([]Scan, error) {
	return db.listScans(ctx, `SELECT `+scanCols+` FROM scans WHERE status = ? ORDER BY created_at, id`, status)
}

// RecentScans lists the newest scans (internal mode home page).
func (db *DB) RecentScans(ctx context.Context, limit int) ([]Scan, error) {
	return db.listScans(ctx, `SELECT `+scanCols+` FROM scans ORDER BY created_at DESC, id LIMIT ?`, limit)
}

// TargetScans lists the scans of one TLS target created at or after since, newest first, for
// every profile (the per-target window, plan §4 step 2a; the 3b cache and lookup use it too).
func (db *DB) TargetScans(ctx context.Context, target string, port int, since time.Time) ([]Scan, error) {
	return db.listScans(ctx, `SELECT `+scanCols+` FROM scans
  WHERE kind = 'tls' AND target = ? AND port = ? AND created_at >= ? ORDER BY created_at DESC, id`,
		target, port, fmtTime(since))
}

// HostScans lists the TLS scans in which one of names was the host or the server name sent (SNI), on
// any port, that were asked for or started at or after since, or are still queued or running, newest
// first (the per-host window, D-143: a scan that waited in the queue counts from its start, and a
// server is the same one whichever field its name was typed into, R8-M2). It looks at everything that
// is recent through indexes and then at the names, so a long history costs nothing (R8-L4).
func (db *DB) HostScans(ctx context.Context, since time.Time, names ...string) ([]Scan, error) {
	if len(names) == 0 {
		return nil, nil
	}
	args := []any{fmtTime(since), fmtTime(since)}
	for range 2 {
		for _, n := range names {
			args = append(args, n)
		}
	}
	return db.listScans(ctx, hostScansSQL(len(names)), args...)
}

// hostScansSQL is the query of HostScans for n names. INDEXED BY: left to itself, SQLite reads every ID for
// the UNION. CROSS JOIN: it keeps this order, the recent scans first.
func hostScansSQL(n int) string {
	in := "(?" + strings.Repeat(", ?", n-1) + ")"
	// #nosec G202 -- only question marks are added
	return `SELECT ` + scanCols + ` FROM (SELECT id AS recent FROM scans INDEXED BY scans_created WHERE created_at >= ?
    UNION SELECT id FROM scans INDEXED BY scans_started WHERE started_at >= ?
    UNION SELECT id FROM scans INDEXED BY scans_status WHERE status IN ('queued', 'running'))
  CROSS JOIN scans ON id = recent
  WHERE kind = 'tls' AND (target IN ` + in + ` OR sni IN ` + in + `)
  ORDER BY created_at DESC, id`
}

// Findings lists a scan's findings in the order they were stored.
func (db *DB) Findings(ctx context.Context, scanID string) ([]Finding, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT action, category, item, status, detail, source_ref FROM findings WHERE scan_id = ? ORDER BY id`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Finding
	for rows.Next() {
		var (
			f              Finding
			action         sql.NullInt64
			detail, source sql.NullString
		)
		if err := rows.Scan(&action, &f.Category, &f.Item, &f.Status, &detail, &source); err != nil {
			return nil, err
		}
		f.Action, f.Detail, f.SourceRef = int(action.Int64), detail.String, source.String
		out = append(out, f)
	}
	return out, rows.Err()
}

// ScanChain is a certificate in one of a scan's chains.
type ScanChain struct {
	ChainCert
	Certificate
	FirstSeen, LastSeen time.Time
}

// ScanCertificates lists a scan's chains, by chain kind and position.
func (db *DB) ScanCertificates(ctx context.Context, scanID string) ([]ScanChain, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT sc.chain_kind, sc.position, c.sha256, c.pem, c.subject, c.issuer, c.not_after,
  c.key_alg, c.sig_alg, c.first_seen, c.last_seen
  FROM scan_certificates sc JOIN certificates c ON c.sha256 = sc.cert_sha256
  WHERE sc.scan_id = ? ORDER BY sc.chain_kind, sc.position`, scanID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScanChain
	for rows.Next() {
		var (
			c                     ScanChain
			notAfter, first, last sql.NullString
		)
		if err := rows.Scan(&c.ChainKind, &c.Position, &c.Certificate.SHA256, &c.PEM, &c.Subject, &c.Issuer, &notAfter,
			&c.KeyAlg, &c.SigAlg, &first, &last); err != nil {
			return nil, err
		}
		c.ChainCert.SHA256 = c.Certificate.SHA256
		var err error
		if c.NotAfter, err = parseTime(notAfter); err != nil {
			return nil, err
		}
		if c.FirstSeen, err = parseTime(first); err != nil {
			return nil, err
		}
		if c.LastSeen, err = parseTime(last); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
