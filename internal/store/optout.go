package store

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"time"
)

// OptOut is one opt-out suffix (SPEC §9.7, plan §6.5).
type OptOut struct {
	Suffix    string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

// ErrExists is returned when a row with the same key already exists.
var ErrExists = errors.New("store: already exists")

// AddOptOut stores a suffix and, in the same transaction, deletes the finished results of every
// TLS target it covers (G33). It returns how many scans were deleted. Queued and running scans
// are left to finish: every view hides them, and the retention job deletes them later.
// The caller validates the suffix (allowlist suffix rules, D-093).
func (db *DB) AddOptOut(ctx context.Context, o OptOut) (deleted int64, err error) {
	err = db.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `INSERT INTO opt_out (suffix, note, created_by, created_at) VALUES (?, ?, ?, ?)
  ON CONFLICT (suffix) DO NOTHING`, o.Suffix, nullString(o.Note), o.CreatedBy, fmtTime(o.CreatedAt))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrExists
		}
		res, err = tx.ExecContext(ctx, `DELETE FROM scans AS s WHERE s.status IN ('done', 'error') AND `+optedOut)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	return deleted, err
}

// DeleteOptedOutSANs deletes the finished TLS results that show a server certificate with a name under
// an opt-out suffix, whatever host was scanned. Only certificates seen at or after since are looked at.
func (db *DB) DeleteOptedOutSANs(ctx context.Context, since time.Time) (deleted int64, err error) {
	list, err := db.OptOuts(ctx)
	if err != nil || len(list) == 0 {
		return 0, err
	}
	shas, err := db.leavesUnder(ctx, list, since)
	if err != nil {
		return 0, err
	}
	for _, sha := range shas {
		n, err := db.exec(ctx, `DELETE FROM scans WHERE kind = 'tls' AND status IN ('done', 'error') AND id IN
  (SELECT scan_id FROM scan_certificates WHERE cert_sha256 = ? AND position = 0)`, sha)
		if err != nil {
			return deleted, err
		}
		deleted += n
	}
	return deleted, nil
}

// leavesUnder are the server certificates (position 0 of a TLS result's chains) with a DNS name under
// one of the suffixes.
func (db *DB) leavesUnder(ctx context.Context, list []OptOut, since time.Time) ([]string, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT c.sha256, c.pem FROM certificates c WHERE c.last_seen >= ? AND EXISTS
  (SELECT 1 FROM scan_certificates sc JOIN scans s ON s.id = sc.scan_id
   WHERE sc.cert_sha256 = c.sha256 AND sc.position = 0 AND s.kind = 'tls')`, fmtTime(since))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sha, text string
		if err := rows.Scan(&sha, &text); err != nil {
			return nil, err
		}
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue // as when the scan finished: its names could not be read either
		}
		if slices.ContainsFunc(c.DNSNames, func(san string) bool {
			return slices.ContainsFunc(list, func(o OptOut) bool { return MatchSAN(san, o.Suffix) })
		}) {
			out = append(out, sha)
		}
	}
	return out, rows.Err()
}

// RemoveOptOut deletes a suffix.
func (db *DB) RemoveOptOut(ctx context.Context, suffix string) error {
	res, err := db.w.ExecContext(ctx, `DELETE FROM opt_out WHERE suffix = ?`, suffix)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// OptOuts lists every suffix, sorted.
func (db *DB) OptOuts(ctx context.Context) ([]OptOut, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT suffix, note, created_by, created_at FROM opt_out ORDER BY suffix`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OptOut
	for rows.Next() {
		var (
			o       OptOut
			note, c sql.NullString
		)
		if err := rows.Scan(&o.Suffix, &note, &o.CreatedBy, &c); err != nil {
			return nil, err
		}
		o.Note = note.String
		if o.CreatedAt, err = parseTime(c); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// OptedOut reports whether host (lowercase, no trailing dot) matches a suffix on a label
// boundary, and which suffix.
func (db *DB) OptedOut(ctx context.Context, host string) (string, bool, error) {
	list, err := db.OptOuts(ctx)
	if err != nil {
		return "", false, err
	}
	for _, o := range list {
		if MatchSuffix(host, o.Suffix) {
			return o.Suffix, true, nil
		}
	}
	return "", false, nil
}

// MatchSuffix reports whether host equals suffix or ends with "." + suffix. It is the Go form of
// the SQL used by every view, and the two are tested against each other.
func MatchSuffix(host, suffix string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

// MatchSAN reports whether a certificate's DNS name covers a host under an opt-out suffix
// (review 4, R4-M1): "www.example.com" and "*.example.com" are under "example.com", and a
// wildcard "*.com" covers "example.com" itself.
func MatchSAN(san, suffix string) bool {
	san = strings.TrimSuffix(strings.ToLower(san), ".")
	d, wildcard := strings.CutPrefix(san, "*.")
	if !wildcard {
		return MatchSuffix(san, suffix)
	}
	if MatchSuffix(d, suffix) {
		return true
	}
	label, rest, ok := strings.Cut(suffix, ".")
	return ok && label != "" && rest == d
}

// OptedOutSAN returns the first DNS name (and the suffix it falls under) that an opt-out
// covers, or ok false.
func (db *DB) OptedOutSAN(ctx context.Context, names []string) (name, suffix string, ok bool, err error) {
	if len(names) == 0 {
		return "", "", false, nil
	}
	list, err := db.OptOuts(ctx)
	if err != nil {
		return "", "", false, err
	}
	for _, n := range names {
		for _, o := range list {
			if MatchSAN(n, o.Suffix) {
				return n, o.Suffix, true, nil
			}
		}
	}
	return "", "", false, nil
}
