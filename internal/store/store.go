// Package store is the portal's SQLite storage (SPEC §9.4, docs/plans/phase-3a.md §2 and §14).
//
// Two connection pools share one database file (D-092):
//   - the writer has exactly one connection, so every write in the process is serialized and
//     concurrent workers never contend for SQLite's write lock; its transactions begin
//     IMMEDIATE, so a write never has to upgrade a read lock;
//   - the readers are query_only and run alongside the writer thanks to WAL.
//
// busy_timeout is set on both for what the pools cannot prevent (a reader that takes the write lock
// for a moment, checkpoints, an operator's sqlite3 shell); it is not the main defence. Every statement is parameterized.
package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/base32"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver (CGO disabled; D-091)
)

// FileName is the database file inside the data directory.
const FileName = "quantumssl.db"

// Size caps per scan (D-092). Larger values are refused with ErrTooLarge, never truncated.
const (
	MaxResultJSON = 256 << 10 // 256 KiB
	MaxProbeJSON  = 1 << 20   // 1 MiB
)

// readerConns is the size of the read pool.
const readerConns = 4

var (
	// ErrNotFound is returned when a row does not exist.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict is returned when a row is not in the state an update expects.
	ErrConflict = errors.New("store: conflict")
	// ErrTooLarge is returned when a value exceeds its size cap (D-092).
	ErrTooLarge = errors.New("store: value exceeds the size cap")
	// ErrSchemaTooNew is returned when the database was migrated by a newer binary.
	ErrSchemaTooNew = errors.New("store: database schema is newer than this binary")
)

//go:embed migrations/*.sql
var embedded embed.FS

// Migrations returns the embedded migrations.
func Migrations() fs.FS {
	sub, err := fs.Sub(embedded, "migrations")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory
	}
	return sub
}

// Options configure Open.
type Options struct {
	// Now is the clock (migration and certificate times, session expiry). Defaults to time.Now.
	Now func() time.Time
	// Migrations overrides the embedded migrations (tests).
	Migrations fs.FS
	// BusyTimeout is SQLite's busy_timeout; the default is 5 s. It cannot be turned off: a reader that
	// meets a half-written WAL index takes the write lock for a moment (walIndexReadHdr), so even the
	// only writer can find it taken.
	BusyTimeout time.Duration
}

// DB is the portal database.
type DB struct {
	w, r *sql.DB
	now  func() time.Time
	path string
}

// Open creates the data directory (0700) and the database file (0600) when missing, opens the
// writer and reader pools and applies the migrations.
func Open(ctx context.Context, dir string, o Options) (*DB, error) {
	if strings.ContainsAny(dir, "?#") {
		return nil, fmt.Errorf("store: data directory %q must not contain '?' or '#'", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("store: data directory: %w", err)
	}
	path := filepath.Join(dir, FileName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- operator-configured data directory
	if err != nil {
		return nil, fmt.Errorf("store: database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Migrations == nil {
		o.Migrations = Migrations()
	}
	busy := 5 * time.Second
	if o.BusyTimeout > 0 {
		busy = o.BusyTimeout
	}
	common := fmt.Sprintf("_pragma=busy_timeout(%d)&_pragma=foreign_keys(1)", busy.Milliseconds())
	w, err := sql.Open("sqlite", path+"?"+common+"&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=secure_delete(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	// secure_delete (D-143): deleted rows are overwritten with zeros. Without it their text stays
	// readable in the file until the space is used again. Scrub does the same for the WAL file.
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	db := &DB{w: w, now: o.Now, path: path}
	if err := db.migrate(ctx, o.Migrations); err != nil {
		_ = w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", path+"?"+common+"&_pragma=query_only(1)")
	if err != nil {
		_ = w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(readerConns)
	r.SetMaxIdleConns(readerConns)
	db.r = r
	if err := r.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	// SQLite creates -wal and -shm with the process umask; keep them private like the database.
	for _, sfx := range []string{"", "-wal", "-shm"} {
		if err := os.Chmod(path+sfx, 0o600); err != nil && !errors.Is(err, fs.ErrNotExist) {
			_ = db.Close()
			return nil, err
		}
	}
	return db, nil
}

// Close closes both pools.
func (db *DB) Close() error {
	var errs []error
	if db.r != nil {
		errs = append(errs, db.r.Close())
	}
	errs = append(errs, db.w.Close())
	return errors.Join(errs...)
}

// Path is the database file.
func (db *DB) Path() string { return db.path }

// Ping checks that both pools answer (/readyz).
func (db *DB) Ping(ctx context.Context) error {
	if err := db.w.PingContext(ctx); err != nil {
		return err
	}
	return db.r.PingContext(ctx)
}

// writeTx runs fn in one IMMEDIATE transaction on the writer. fn must not call other DB methods:
// the writer has one connection, so a nested write would wait for itself.
func (db *DB) writeTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := db.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// timeLayout is fixed-width, so stored times sort as strings.
const timeLayout = "2006-01-02T15:04:05.000000Z"

func fmtTime(t time.Time) string { return t.UTC().Format(timeLayout) }

// nullTime stores the zero time as NULL.
func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return fmtTime(t)
}

func parseTime(s sql.NullString) (time.Time, error) {
	if !s.Valid {
		return time.Time{}, nil
	}
	return time.Parse(timeLayout, s.String)
}

// nullString stores the empty string as NULL.
func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// NewID returns 128 random bits as lowercase unpadded base32 (26 characters): scan, token and
// other public identifiers are unguessable and not sequential.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
}

// ValidID reports whether s has the form NewID produces.
func ValidID(s string) bool {
	if len(s) != 26 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}
