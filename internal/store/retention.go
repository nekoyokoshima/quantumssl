package store

import (
	"context"
	"time"
)

// Retention deletes (docs/plans/phase-3b.md §13). Each call changes at most batch rows in one
// short statement on the writer, so the single writer connection (D-092) is never held for
// long; the sweeper calls them again until they return fewer than batch.

// DeleteExpired deletes scans whose "Do not keep" expiry has passed (G30), with their findings
// and chain rows (cascade).
func (db *DB) DeleteExpired(ctx context.Context, now time.Time, batch int) (int64, error) {
	return db.exec(ctx, `DELETE FROM scans WHERE id IN (SELECT id FROM scans
  WHERE expires_at IS NOT NULL AND expires_at <= ? AND status NOT IN ('queued', 'running') LIMIT ?)`, fmtTime(now), batch)
}

// PruneProbes clears the stored probe evidence of scans created before before (§6.2): it is
// needed only for derived scans inside the window and the cache TTL, and it holds addresses.
func (db *DB) PruneProbes(ctx context.Context, before time.Time, batch int) (int64, error) {
	return db.exec(ctx, `UPDATE scans SET probe_json = NULL WHERE id IN (SELECT id FROM scans
  WHERE probe_json IS NOT NULL AND created_at < ? AND status NOT IN ('queued', 'running') LIMIT ?)`, fmtTime(before), batch)
}

// DeleteScansBefore deletes scans created before before, except queued and running ones.
// Derived scans keep working: reuse_of is ON DELETE SET NULL.
func (db *DB) DeleteScansBefore(ctx context.Context, before time.Time, batch int) (int64, error) {
	return db.exec(ctx, `DELETE FROM scans WHERE id IN (SELECT id FROM scans
  WHERE created_at < ? AND status NOT IN ('queued', 'running') LIMIT ?)`, fmtTime(before), batch)
}

// DeleteOptedOut deletes finished scans of opted-out hosts: those that were still queued or
// running when the suffix was added (G33).
func (db *DB) DeleteOptedOut(ctx context.Context, batch int) (int64, error) {
	return db.exec(ctx, `DELETE FROM scans WHERE id IN (SELECT s.id FROM scans s
  WHERE s.status IN ('done', 'error') AND `+optedOut+` LIMIT ?)`, batch)
}

// DeleteOrphanCertificates deletes certificates that no scan refers to.
func (db *DB) DeleteOrphanCertificates(ctx context.Context, batch int) (int64, error) {
	return db.exec(ctx, deleteOrphans+` LIMIT ?)`, batch)
}

const deleteOrphans = `DELETE FROM certificates WHERE sha256 IN (SELECT c.sha256 FROM certificates c
  WHERE NOT EXISTS (SELECT 1 FROM scan_certificates sc WHERE sc.cert_sha256 = c.sha256)`

// ClearAnonymousIPs removes the client address from audit entries older than before whose
// address was stored truncated: actor "anonymous" or "-" (SPEC §9.7, D-095). The entries stay.
func (db *DB) ClearAnonymousIPs(ctx context.Context, before time.Time, batch int) (int64, error) {
	return db.exec(ctx, `UPDATE audit_log SET client_ip = NULL WHERE id IN (SELECT id FROM audit_log
  WHERE client_ip IS NOT NULL AND actor IN ('anonymous', '-') AND at < ? LIMIT ?)`, fmtTime(before), batch)
}

// DeleteAuditBefore deletes audit entries older than before (G34).
func (db *DB) DeleteAuditBefore(ctx context.Context, before time.Time, batch int) (int64, error) {
	return db.exec(ctx, `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log WHERE at < ? ORDER BY id LIMIT ?)`,
		fmtTime(before), batch)
}

// TrimAudit deletes the oldest audit entries beyond maxRows (G34), at most batch of them.
func (db *DB) TrimAudit(ctx context.Context, maxRows, batch int) (int64, error) {
	var n int
	if err := db.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_log`).Scan(&n); err != nil {
		return 0, err
	}
	over := min(n-maxRows, batch)
	if over <= 0 {
		return 0, nil
	}
	return db.exec(ctx, `DELETE FROM audit_log WHERE id IN (SELECT id FROM audit_log ORDER BY id LIMIT ?)`, over)
}

// Scrub moves the write-ahead log into the database file and empties it: the log still holds earlier
// versions of changed pages, and with them deleted text. A reader that is busy for longer than the
// busy timeout leaves it for the next time (done is then false).
func (db *DB) Scrub(ctx context.Context) (done bool, err error) {
	var busy, log, moved int
	if err := db.w.QueryRowContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &log, &moved); err != nil {
		return false, err
	}
	return busy == 0, nil
}

func (db *DB) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := db.w.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
