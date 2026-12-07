package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// settingCompacted is when the database file was last rewritten.
const settingCompacted = "secure_delete.compacted"

// Compact rewrites the database file when that has not happened for maxAge. It ran reports whether it did.
// Two things leave deleted text in the file that secure_delete does not reach (D-146, R8-L5): versions
// before 0.2.0 did not overwrite what they deleted, and SQLite leaves old copies in unused parts of a
// page when it splits one (about one deleted host name in 1,000). It needs about the size of the database
// as free space in the data folder, and nothing can be written meanwhile: seconds, for a large one.
// After an error the database is as it was.
func (db *DB) Compact(ctx context.Context, maxAge time.Duration) (ran bool, err error) {
	v, ok, err := db.Setting(ctx, settingCompacted)
	if err != nil {
		return false, err
	}
	if at, perr := time.Parse(time.RFC3339, v); ok && perr == nil && db.now().Sub(at) < maxAge {
		return false, nil
	}
	// SQLite writes the copy to its temporary folder, which in the container is a few megabytes of
	// memory. PRAGMA has no parameters: the folder is the operator's own setting, quoted for SQL.
	dir := strings.ReplaceAll(filepath.Dir(db.path), "'", "''")
	if _, err := db.w.ExecContext(ctx, `PRAGMA temp_store_directory = '`+dir+`'`); err != nil {
		return false, fmt.Errorf("store: compact: temporary folder: %w", err)
	}
	_, err = db.w.ExecContext(ctx, `VACUUM`)
	if _, rerr := db.w.ExecContext(context.WithoutCancel(ctx), `PRAGMA temp_store_directory = ''`); err == nil {
		err = rerr
	}
	if err != nil {
		return false, fmt.Errorf("store: compact: %w", err)
	}
	if err := db.SetSetting(ctx, settingCompacted, db.now().UTC().Format(time.RFC3339)); err != nil {
		return true, err
	}
	_, err = db.Scrub(ctx) // a busy log is emptied by the next sweep
	return true, err
}
