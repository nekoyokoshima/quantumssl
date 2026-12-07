package store

import (
	"context"
	"database/sql"
	"errors"
)

// ErrBusy is returned when a scan is still queued or running.
var ErrBusy = errors.New("store: the scan has not finished")

// DeleteResult deletes a finished result by its ID (D-143: "we will remove it"). Results graded from
// the same probe (the other profile) show the same certificates, so they go with it, and so do the
// certificates that no other result uses. It returns how many results were deleted. Nothing is
// deleted if one of them is still queued or running (ErrBusy), or if there is no such result.
func (db *DB) DeleteResult(ctx context.Context, id string) (deleted int64, err error) {
	err = db.writeTx(ctx, func(tx *sql.Tx) error {
		var root string
		err := tx.QueryRowContext(ctx, `SELECT COALESCE(reuse_of, id) FROM scans WHERE id = ?`, id).Scan(&root)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		const family = ` (id = ? OR id = ? OR reuse_of = ?)`
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans WHERE status IN ('queued', 'running') AND`+family,
			id, root, root).Scan(&open); err != nil {
			return err
		}
		if open > 0 {
			return ErrBusy
		}
		shas, err := familyCertificates(ctx, tx, id, root)
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM scans WHERE`+family, id, root, root)
		if err != nil {
			return err
		}
		if deleted, err = res.RowsAffected(); err != nil {
			return err
		}
		for _, sha := range shas {
			if _, err := tx.ExecContext(ctx, `DELETE FROM certificates WHERE sha256 = ?
  AND NOT EXISTS (SELECT 1 FROM scan_certificates WHERE cert_sha256 = ?)`, sha, sha); err != nil {
				return err
			}
		}
		return nil
	})
	return deleted, err
}

func familyCertificates(ctx context.Context, tx *sql.Tx, id, root string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT cert_sha256 FROM scan_certificates
  WHERE scan_id IN (SELECT id FROM scans WHERE id = ? OR id = ? OR reuse_of = ?)`, id, root, root)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, err
		}
		out = append(out, sha)
	}
	return out, rows.Err()
}
