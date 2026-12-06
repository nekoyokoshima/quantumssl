package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// Token is an API token. Only the SHA-256 of its value is stored (plan §6).
type Token struct {
	ID         string
	Name       string
	Hash       []byte
	Scopes     []string
	CreatedBy  string
	CreatedAt  time.Time
	LastUsedAt time.Time
	RevokedAt  time.Time
}

// touchInterval limits last_used_at updates to one a minute per token (plan §6).
const touchInterval = time.Minute

// CreateToken inserts a token. An empty ID gets NewID(); t.ID is set either way.
func (db *DB) CreateToken(ctx context.Context, t *Token) error {
	if t.ID == "" {
		t.ID = NewID()
	}
	_, err := db.w.ExecContext(ctx, `INSERT INTO tokens (id, name, hash, scopes, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?)`,
		t.ID, t.Name, t.Hash, strings.Join(t.Scopes, " "), t.CreatedBy, fmtTime(t.CreatedAt))
	return err
}

const tokenCols = `id, name, hash, scopes, created_by, created_at, last_used_at, revoked_at` // #nosec G101 -- column names, not a credential

func scanToken(r rowScanner) (*Token, error) {
	var (
		t                      Token
		scopes                 string
		created, used, revoked sql.NullString
	)
	if err := r.Scan(&t.ID, &t.Name, &t.Hash, &scopes, &t.CreatedBy, &created, &used, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	t.Scopes = strings.Fields(scopes)
	var err error
	if t.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if t.LastUsedAt, err = parseTime(used); err != nil {
		return nil, err
	}
	if t.RevokedAt, err = parseTime(revoked); err != nil {
		return nil, err
	}
	return &t, nil
}

// TokenByHash looks a token up by the SHA-256 of its value, revoked or not: the caller refuses
// revoked tokens.
func (db *DB) TokenByHash(ctx context.Context, hash []byte) (*Token, error) {
	return scanToken(db.r.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM tokens WHERE hash = ?`, hash))
}

// Tokens lists every token, newest first.
func (db *DB) Tokens(ctx context.Context) ([]Token, error) {
	rows, err := db.r.QueryContext(ctx, `SELECT `+tokenCols+` FROM tokens ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Token
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// TouchToken records a use, at most once a minute.
func (db *DB) TouchToken(ctx context.Context, id string, at time.Time) error {
	_, err := db.w.ExecContext(ctx, `UPDATE tokens SET last_used_at = ?
  WHERE id = ? AND (last_used_at IS NULL OR last_used_at <= ?)`, fmtTime(at), id, fmtTime(at.Add(-touchInterval)))
	return err
}

// RevokeToken revokes a token and deletes the sessions created from it, in one transaction.
// A missing or already revoked token gives ErrNotFound or ErrConflict.
func (db *DB) RevokeToken(ctx context.Context, id string, at time.Time) error {
	return db.writeTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`, fmtTime(at), id)
		if err != nil {
			return err
		}
		if err := oneRow(res); err != nil {
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM tokens WHERE id = ?`, id).Scan(&n); err != nil {
				return err
			}
			if n == 0 {
				return ErrNotFound
			}
			return ErrConflict
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_id = ?`, id)
		return err
	})
}

// Session is an authenticated browser session (plan §6, §8). Anonymous visitors never have one
// (G25). Only the SHA-256 of the cookie value is stored.
type Session struct {
	IDHash    []byte
	Actor     string
	Scopes    []string
	TokenID   string
	CSRF      string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// CreateSession inserts a session.
func (db *DB) CreateSession(ctx context.Context, s *Session) error {
	if s.Actor == "" || s.Actor == "anonymous" {
		return errors.New("store: sessions are for authenticated actors only (G25, G27)")
	}
	_, err := db.w.ExecContext(ctx, `INSERT INTO sessions (id_hash, actor, scopes, token_id, csrf, created_at, expires_at)
  VALUES (?, ?, ?, ?, ?, ?, ?)`, s.IDHash, s.Actor, strings.Join(s.Scopes, " "), nullString(s.TokenID), s.CSRF,
		fmtTime(s.CreatedAt), fmtTime(s.ExpiresAt))
	return err
}

// SessionByHash returns a live session. An expired one is deleted and gives ErrNotFound.
func (db *DB) SessionByHash(ctx context.Context, hash []byte) (*Session, error) {
	var (
		s                Session
		scopes           string
		token            sql.NullString
		created, expires sql.NullString
	)
	err := db.r.QueryRowContext(ctx, `SELECT id_hash, actor, scopes, token_id, csrf, created_at, expires_at FROM sessions WHERE id_hash = ?`, hash).
		Scan(&s.IDHash, &s.Actor, &scopes, &token, &s.CSRF, &created, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	s.Scopes, s.TokenID = strings.Fields(scopes), token.String
	if s.CreatedAt, err = parseTime(created); err != nil {
		return nil, err
	}
	if s.ExpiresAt, err = parseTime(expires); err != nil {
		return nil, err
	}
	if !db.now().Before(s.ExpiresAt) {
		if err := db.DeleteSession(ctx, hash); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	return &s, nil
}

// DeleteSession deletes a session (logout, expiry).
func (db *DB) DeleteSession(ctx context.Context, hash []byte) error {
	_, err := db.w.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, hash)
	return err
}

// DeleteExpiredSessions is the sweeper's session job.
func (db *DB) DeleteExpiredSessions(ctx context.Context) (int64, error) {
	res, err := db.w.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, fmtTime(db.now()))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// DeleteBootstrapSessions deletes the sessions created with the bootstrap admin token (actor
// admin, no token row): the server calls it when QUANTUMSSL_ADMIN_TOKEN changes (D-101).
func (db *DB) DeleteBootstrapSessions(ctx context.Context) (int64, error) {
	res, err := db.w.ExecContext(ctx, `DELETE FROM sessions WHERE actor = 'admin' AND token_id IS NULL`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
