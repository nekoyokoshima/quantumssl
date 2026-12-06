package store

import (
	"context"
	"database/sql"
	"time"
)

// TrustAnchor is an admin trust anchor (internal mode only, G36): a public CA certificate.
type TrustAnchor struct {
	SHA256  string
	PEM     string
	Subject string
	Label   string
	AddedBy string
	AddedAt time.Time
}

// AddTrustAnchors stores anchors in one transaction. An anchor already stored is left as it is;
// added counts the new ones.
func (db *DB) AddTrustAnchors(ctx context.Context, list []TrustAnchor) (added int64, err error) {
	err = db.writeTx(ctx, func(tx *sql.Tx) error {
		for _, a := range list {
			res, err := tx.ExecContext(ctx, `INSERT INTO trust_anchors (sha256, pem, subject, label, added_by, added_at)
  VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (sha256) DO NOTHING`, a.SHA256, a.PEM, a.Subject, a.Label, a.AddedBy, fmtTime(a.AddedAt))
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			added += n
		}
		return nil
	})
	return added, err
}

// RemoveTrustAnchor deletes one anchor.
func (db *DB) RemoveTrustAnchor(ctx context.Context, sha256 string) error {
	res, err := db.w.ExecContext(ctx, `DELETE FROM trust_anchors WHERE sha256 = ?`, sha256)
	if err != nil {
		return err
	}
	return oneRowOr(res, ErrNotFound)
}

// TrustAnchors lists the anchors, oldest first.
func (db *DB) TrustAnchors(ctx context.Context) ([]TrustAnchor, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT sha256, pem, subject, label, added_by, added_at FROM trust_anchors ORDER BY added_at, sha256`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TrustAnchor
	for rows.Next() {
		var (
			a  TrustAnchor
			at sql.NullString
		)
		if err := rows.Scan(&a.SHA256, &a.PEM, &a.Subject, &a.Label, &a.AddedBy, &at); err != nil {
			return nil, err
		}
		if a.AddedAt, err = parseTime(at); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// oneRowOr is oneRow with another error for "no row".
func oneRowOr(res sql.Result, none error) error {
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return none
	}
	return nil
}
