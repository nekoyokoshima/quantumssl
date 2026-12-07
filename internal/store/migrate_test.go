package store_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nekoyokoshima/quantumssl/internal/store"
)

var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

// clock is a settable test clock.
type clock struct{ t time.Time }

func (c *clock) Now() time.Time { return c.t }

func openDB(t *testing.T, dir string, o store.Options) *store.DB {
	t.Helper()
	if o.Now == nil {
		o.Now = (&clock{testNow}).Now
	}
	db, err := store.Open(context.Background(), dir, o)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// firstN is a migration FS with the first n embedded migrations, plus extra test files.
func firstN(t *testing.T, n int, extra map[string]string) fs.FS {
	t.Helper()
	m := fstest.MapFS{}
	entries, err := fs.ReadDir(store.Migrations(), ".")
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(entries), n)
	for _, e := range entries[:n] {
		b, err := fs.ReadFile(store.Migrations(), e.Name())
		require.NoError(t, err)
		m[e.Name()] = &fstest.MapFile{Data: b}
	}
	for name, body := range extra {
		m[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return m
}

// schema is every table, index and trigger definition, for comparing databases.
func schema(t *testing.T, db *store.DB) string {
	t.Helper()
	rows, err := store.RawQuery(db, `SELECT type, name, COALESCE(sql, '') FROM sqlite_master ORDER BY type, name`)
	require.NoError(t, err)
	return strings.Join(rows, "\n")
}

func version(t *testing.T, db *store.DB) int {
	t.Helper()
	v, err := db.SchemaVersion(context.Background())
	require.NoError(t, err)
	return v
}

func TestMigrate_Fresh(t *testing.T) {
	t.Parallel()
	db := openDB(t, t.TempDir(), store.Options{})
	assert.Equal(t, store.LatestVersion(), version(t, db))
	s := schema(t, db)
	for _, tbl := range []string{"schema_migrations", "scans", "findings", "certificates", "scan_certificates", "tokens", "sessions", "audit_log", "settings", "opt_out", "trust_anchors"} {
		assert.Contains(t, s, "table\t"+tbl+"\t", tbl)
	}
}

// emptyMigration is the test-only 0002 that proves the upgrade mechanism (owner's addition).
const emptyMigration = "-- intentionally empty: proves the upgrade path\n"

// TestMigrate_UpgradeToEmpty0002: a database at 0001 with data is upgraded to an empty 0002;
// the data survives and the schema equals a fresh database at 0002.
func TestMigrate_UpgradeToEmpty0002(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	v1 := firstN(t, 1, nil)
	v2 := firstN(t, 1, map[string]string{"0002_empty.sql": emptyMigration})

	db := openDB(t, dir, store.Options{Migrations: v1})
	require.Equal(t, 1, version(t, db))
	s := newScan()
	require.NoError(t, db.CreateScan(ctx, s))
	require.NoError(t, db.Close())

	db = openDB(t, dir, store.Options{Migrations: v2})
	assert.Equal(t, 2, version(t, db))
	got, err := db.GetScan(ctx, s.ID)
	require.NoError(t, err)
	assert.Equal(t, s.Target, got.Target)

	fresh := openDB(t, t.TempDir(), store.Options{Migrations: v2})
	assert.Empty(t, cmp.Diff(schema(t, fresh), schema(t, db)))
}

// TestMigrate_UpgradeEachStep upgrades from every embedded version to the next and compares
// the schema with a fresh database at that version. It covers 3b's migrations when they land.
func TestMigrate_UpgradeEachStep(t *testing.T) {
	t.Parallel()
	for n := 2; n <= store.LatestVersion(); n++ {
		dir := t.TempDir()
		db := openDB(t, dir, store.Options{Migrations: firstN(t, n-1, nil)})
		require.NoError(t, db.Close())
		db = openDB(t, dir, store.Options{Migrations: firstN(t, n, nil)})
		assert.Equal(t, n, version(t, db))
		fresh := openDB(t, t.TempDir(), store.Options{Migrations: firstN(t, n, nil)})
		assert.Empty(t, cmp.Diff(schema(t, fresh), schema(t, db)), "version %d", n)
	}
}

func TestMigrate_ReopenIsIdempotent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{})
	before := schema(t, db)
	require.NoError(t, db.Close())
	db = openDB(t, dir, store.Options{})
	assert.Equal(t, before, schema(t, db))
	rows, err := store.RawQuery(db, `SELECT COUNT(*) FROM schema_migrations`)
	require.NoError(t, err)
	assert.Equal(t, []string{strconv.Itoa(store.LatestVersion())}, rows)
}

// TestMigrate_0002KeepsData upgrades a 0001 database holding a row from every 3a code path
// (scan with outcome, failed scan, token, session, audit entry, setting) to 0002: the data
// survives, the new tables are empty and usable, and the schema equals a fresh database.
func TestMigrate_0002KeepsData(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{Migrations: firstN(t, 1, nil)})
	done := newScan()
	require.NoError(t, db.CreateScan(ctx, done))
	require.NoError(t, db.StartScan(ctx, done.ID, testNow))
	require.NoError(t, db.FinishScan(ctx, done.ID, outcome(testNow)))
	failed := newScan()
	require.NoError(t, db.CreateScan(ctx, failed))
	require.NoError(t, db.FailScan(ctx, failed.ID, "x", testNow))
	tok := &store.Token{Name: "ci", Hash: []byte("h"), Scopes: []string{"read"}, CreatedBy: "admin", CreatedAt: testNow}
	require.NoError(t, db.CreateToken(ctx, tok))
	require.NoError(t, db.CreateSession(ctx, &store.Session{IDHash: []byte("s"), Actor: "token:ci", Scopes: []string{"read"},
		TokenID: tok.ID, CSRF: "c", CreatedAt: testNow, ExpiresAt: testNow.Add(time.Hour)}))
	require.NoError(t, db.Audit(ctx, store.AuditEntry{At: testNow, Actor: "anonymous", ClientIP: "203.0.113.0/24", Action: "scan.create"}))
	require.NoError(t, db.SetSetting(ctx, "k", "v"))
	require.NoError(t, db.Close())

	db = openDB(t, dir, store.Options{Migrations: firstN(t, 2, nil)})
	assert.Equal(t, 2, version(t, db))
	for table, want := range map[string]string{"scans": "2", "findings": "2", "certificates": "2", "scan_certificates": "3",
		"tokens": "1", "sessions": "1", "audit_log": "1", "settings": "1", "opt_out": "0", "trust_anchors": "0"} {
		assert.Equal(t, want, count(t, db, table), table)
	}
	got, err := db.GetScan(ctx, done.ID)
	require.NoError(t, err)
	assert.Equal(t, "A", got.Grade)
	page, _, err := db.History(ctx, store.HistoryFilter{Visibility: store.Visibility{Now: testNow}, Limit: 10})
	require.NoError(t, err)
	assert.Len(t, page, 2)
	fresh := openDB(t, t.TempDir(), store.Options{Migrations: firstN(t, 2, nil)})
	assert.Empty(t, cmp.Diff(schema(t, fresh), schema(t, db)))
}

// TestMigrate_0003 adds the index that deletes need, to a database that has results with and without
// a source; the data survives and SQLite uses the index.
func TestMigrate_0003(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{Migrations: firstN(t, 2, nil)})
	src := newScan()
	require.NoError(t, db.SaveDone(ctx, src, outcome(testNow)))
	derived := newScan()
	derived.Profile, derived.ReuseOf = "nist", src.ID
	require.NoError(t, db.SaveDone(ctx, derived, outcome(testNow)))
	require.NoError(t, db.Close())

	db = openDB(t, dir, store.Options{Migrations: firstN(t, 3, nil)})
	assert.Equal(t, 3, version(t, db))
	got, err := db.GetScan(ctx, derived.ID)
	require.NoError(t, err)
	assert.Equal(t, src.ID, got.ReuseOf)
	assert.Contains(t, schema(t, db), "scans_reuse")
	fresh := openDB(t, t.TempDir(), store.Options{Migrations: firstN(t, 3, nil)})
	assert.Empty(t, cmp.Diff(schema(t, fresh), schema(t, db)))
}

// TestMigrate_0004 gives every stored result its origin: the scan that probed, or itself.
func TestMigrate_0004(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{Migrations: firstN(t, 3, nil)})
	for _, v := range [][2]string{{"'a'", "NULL"}, {"'b'", "'a'"}} {
		require.NoError(t, store.RawExec(db, `INSERT INTO scans (id, kind, target, profile, source, submitted_by, tool_version, rules_version, rating_version, created_at, status, reuse_of)
  VALUES (`+v[0]+`, 'tls', 'h', 'nist', 'portal', 'x', 't', 't', 't', '2026-12-01', 'done', `+v[1]+`)`)) // #nosec G202 -- fixed test values
	}
	require.NoError(t, db.Close())
	db = openDB(t, dir, store.Options{Migrations: firstN(t, 4, nil)})
	assert.Equal(t, 4, version(t, db))
	rows, err := store.RawQuery(db, `SELECT id, origin FROM scans ORDER BY id`)
	require.NoError(t, err)
	assert.Equal(t, []string{"a\ta", "b\ta"}, rows)
	fresh := openDB(t, t.TempDir(), store.Options{Migrations: firstN(t, 4, nil)})
	assert.Empty(t, cmp.Diff(schema(t, fresh), schema(t, db)))
}

func TestMigrate_RefusesNewerSchema(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	db := openDB(t, dir, store.Options{Migrations: firstN(t, 1, map[string]string{"0002_empty.sql": emptyMigration})})
	require.NoError(t, db.Close())
	_, err := store.Open(context.Background(), dir, store.Options{Migrations: firstN(t, 1, nil)})
	require.ErrorIs(t, err, store.ErrSchemaTooNew)
}

// A failing migration rolls back completely: the table it created is gone and the version stays.
func TestMigrate_FailureRollsBack(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	bad := firstN(t, 1, map[string]string{"0002_bad.sql": "CREATE TABLE half_done (a INTEGER);\nINSERT INTO no_such_table VALUES (1);\n"})
	_, err := store.Open(context.Background(), dir, store.Options{Migrations: bad})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "0002_bad.sql")

	db := openDB(t, dir, store.Options{Migrations: firstN(t, 1, nil)})
	assert.Equal(t, 1, version(t, db))
	assert.NotContains(t, schema(t, db), "half_done")
}

func TestMigrate_InvalidSets(t *testing.T) {
	t.Parallel()
	one := "CREATE TABLE t1 (a INTEGER);"
	cases := []struct {
		name string
		fs   fstest.MapFS
		want string
	}{
		{"gap", fstest.MapFS{"0001_a.sql": {Data: []byte(one)}, "0003_c.sql": {Data: []byte(one)}}, "without gaps"},
		{"duplicate", fstest.MapFS{"0001_a.sql": {Data: []byte(one)}, "0001_b.sql": {Data: []byte(one)}}, "without gaps"},
		{"not from 1", fstest.MapFS{"0002_a.sql": {Data: []byte(one)}}, "without gaps"},
		{"bad name", fstest.MapFS{"1_a.sql": {Data: []byte(one)}}, "NNNN_name.sql"},
		{"empty", fstest.MapFS{}, "no migrations"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := store.Open(context.Background(), t.TempDir(), store.Options{Migrations: tc.fs})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestOpen_FileModes(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes")
	}
	dir := filepath.Join(t.TempDir(), "data")
	db := openDB(t, dir, store.Options{})
	st, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o700), st.Mode().Perm())
	for _, sfx := range []string{"", "-wal", "-shm"} {
		st, err := os.Stat(db.Path() + sfx)
		if sfx != "" && os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), sfx)
	}
}

func TestOpen_Errors(t *testing.T) {
	t.Parallel()
	_, err := store.Open(context.Background(), filepath.Join(t.TempDir(), "a?b"), store.Options{})
	require.Error(t, err)

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	_, err = store.Open(context.Background(), file, store.Options{})
	require.Error(t, err)
}

func TestPing(t *testing.T) {
	t.Parallel()
	db := openDB(t, t.TempDir(), store.Options{})
	require.NoError(t, db.Ping(context.Background()))
	require.NoError(t, db.Close())
	require.Error(t, db.Ping(context.Background()))
}

func TestLatestVersion(t *testing.T) {
	t.Parallel()
	assert.GreaterOrEqual(t, store.LatestVersion(), 1)
}
