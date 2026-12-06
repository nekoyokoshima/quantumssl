package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// AuditEntry is one row of audit_log (plan §10). ClientIP is stored as given: the server
// truncates anonymous visitors' addresses before calling Audit (SPEC §9.7).
type AuditEntry struct {
	ID       int64
	At       time.Time
	Actor    string
	ClientIP string
	Action   string
	Detail   string
}

// Audit appends an entry.
func (db *DB) Audit(ctx context.Context, e AuditEntry) error {
	_, err := db.w.ExecContext(ctx, `INSERT INTO audit_log (at, actor, client_ip, action, detail) VALUES (?, ?, ?, ?, ?)`,
		fmtTime(e.At), e.Actor, nullString(e.ClientIP), e.Action, nullString(e.Detail))
	return err
}

// AuditPage lists entries newest first, with id below before (0: from the newest).
func (db *DB) AuditPage(ctx context.Context, before int64, limit int) ([]AuditEntry, error) {
	q := `SELECT id, at, actor, client_ip, action, detail FROM audit_log ORDER BY id DESC LIMIT ?`
	args := []any{limit}
	if before > 0 {
		q = `SELECT id, at, actor, client_ip, action, detail FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?`
		args = []any{before, limit}
	}
	rows, err := db.r.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var (
			e          AuditEntry
			at         sql.NullString
			ip, detail sql.NullString
		)
		if err := rows.Scan(&e.ID, &at, &e.Actor, &ip, &e.Action, &detail); err != nil {
			return nil, err
		}
		if e.At, err = parseTime(at); err != nil {
			return nil, err
		}
		e.ClientIP, e.Detail = ip.String, detail.String
		out = append(out, e)
	}
	return out, rows.Err()
}

// Setting returns a setting; ok is false when it is not set.
func (db *DB) Setting(ctx context.Context, key string) (value string, ok bool, err error) {
	err = db.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return value, err == nil, err
}

// SetSetting stores a setting.
func (db *DB) SetSetting(ctx context.Context, key, value string) error {
	_, err := db.w.ExecContext(ctx, `INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// DeleteSetting removes a setting (a reset to the environment's value).
func (db *DB) DeleteSetting(ctx context.Context, key string) error {
	_, err := db.w.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key)
	return err
}
