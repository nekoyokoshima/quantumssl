package store

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Visibility is who may see a scan in a list, the per-target page, compare and reports
// (docs/plans/phase-3b.md §5). The permalink itself is checked by the server, not here.
type Visibility struct {
	// Public restricts to what anonymous visitors of a public portal may see: done and listed
	// scans only ("Do not keep" results and public uploads are permalink-only, G30, G32).
	Public bool
	// Now hides results whose expires_at has passed, before the sweeper deletes them.
	Now time.Time
}

// optedOut is true for a TLS scan whose target or SNI matches an opt-out suffix on a label
// boundary (G33; the SNI since review 4, R4-M1). It compares with substr, not LIKE, so no
// character in a suffix can act as a wildcard.
const optedOut = `(s.kind = 'tls' AND EXISTS (SELECT 1 FROM opt_out o WHERE s.target = o.suffix
  OR (length(s.target) > length(o.suffix) AND substr(s.target, -length(o.suffix) - 1) = '.' || o.suffix)
  OR s.sni = o.suffix
  OR (length(s.sni) > length(o.suffix) AND substr(s.sni, -length(o.suffix) - 1) = '.' || o.suffix)))`

// where returns the visibility conditions on scans aliased s, with their arguments.
func (v Visibility) where() (string, []any) {
	conds := []string{`NOT ` + optedOut, `(s.expires_at IS NULL OR s.expires_at > ?)`}
	args := []any{fmtTime(v.Now)}
	if v.Public {
		conds = append(conds, `s.status = 'done'`, `s.listed = 1`)
	}
	return strings.Join(conds, " AND "), args
}

// Visible reports whether one scan passes v (compare, reports, per-target links).
func (db *DB) Visible(ctx context.Context, id string, v Visibility) (bool, error) {
	w, args := v.where()
	var n int
	err := db.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans s WHERE s.id = ? AND `+w, append([]any{id}, args...)...).Scan(&n)
	return n == 1, err
}

// Cursor is a keyset position in a newest-first list: the last row of the previous page.
type Cursor struct {
	CreatedAt time.Time
	ID        string
}

// HistoryFilter selects scans for the history list, the per-target page and exports (§9).
// Empty fields do not filter.
type HistoryFilter struct {
	Visibility
	// TargetPrefix matches the start of the stored target (LIKE with the wildcards escaped).
	TargetPrefix string
	// Target and Port match one TLS target exactly (the per-target page); Port 0 is any port.
	Target string
	Port   int
	Kind   string
	Grade  string
	// Profile, Status and Source are exact matches.
	Profile string
	Status  string
	Source  string
	// From and To bound created_at: From inclusive, To exclusive.
	From, To time.Time
	// After continues a list after this row.
	After *Cursor
	// Limit is the page size; it must be 1 to 10000.
	Limit int
}

// ErrBadLimit is returned for a page size outside 1-10000.
var ErrBadLimit = errors.New("store: limit must be 1 to 10000")

// likePrefix escapes LIKE's wildcards and the escape character, then appends %.
func likePrefix(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s) + "%"
}

// History lists scans newest first (created_at, then id, both descending). next is the cursor
// for the following page, or nil after the last one.
func (db *DB) History(ctx context.Context, f HistoryFilter) (scans []Scan, next *Cursor, err error) {
	if f.Limit < 1 || f.Limit > 10000 {
		return nil, nil, ErrBadLimit
	}
	w, args := f.where()
	conds := []string{w}
	add := func(cond string, a ...any) {
		conds = append(conds, cond)
		args = append(args, a...)
	}
	if f.TargetPrefix != "" {
		add(`s.target LIKE ? ESCAPE '\'`, likePrefix(f.TargetPrefix))
	}
	if f.Target != "" {
		add(`s.target = ?`, f.Target)
	}
	if f.Port != 0 {
		add(`s.port = ?`, f.Port)
	}
	for _, eq := range []struct{ col, val string }{
		{"s.kind", f.Kind}, {"s.grade", f.Grade}, {"s.profile", f.Profile}, {"s.status", f.Status}, {"s.source", f.Source},
	} {
		if eq.val != "" {
			add(eq.col+` = ?`, eq.val)
		}
	}
	if !f.From.IsZero() {
		add(`s.created_at >= ?`, fmtTime(f.From))
	}
	if !f.To.IsZero() {
		add(`s.created_at < ?`, fmtTime(f.To))
	}
	if f.After != nil {
		at := fmtTime(f.After.CreatedAt)
		add(`(s.created_at < ? OR (s.created_at = ? AND s.id < ?))`, at, at, f.After.ID)
	}
	args = append(args, f.Limit+1)
	scans, err = db.listScans(ctx, `SELECT `+scanColsAs("s")+` FROM scans s WHERE `+strings.Join(conds, " AND ")+
		` ORDER BY s.created_at DESC, s.id DESC LIMIT ?`, args...)
	if err != nil {
		return nil, nil, err
	}
	if len(scans) > f.Limit {
		scans = scans[:f.Limit]
		last := scans[len(scans)-1]
		next = &Cursor{CreatedAt: last.CreatedAt, ID: last.ID}
	}
	return scans, next, nil
}

// scanColsAs is scanCols with every column qualified by alias.
func scanColsAs(alias string) string {
	parts := strings.Split(scanCols, ",")
	for i, p := range parts {
		parts[i] = alias + "." + strings.TrimSpace(p)
	}
	return strings.Join(parts, ", ")
}
