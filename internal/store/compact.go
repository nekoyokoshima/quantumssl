package store

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// settingCompacted records that CompactOnce has run on this database.
const settingCompacted = "secure_delete.compacted"

// CompactOnce rewrites the database file once in its life (D-146). Versions before 0.2.0 deleted rows
// without overwriting them, so their text can still be in unused parts of the file; secure_delete only
// helps from now on. It runs at the first start after the update, before the portal answers, and needs
// about the size of the database as free space in the data folder. ran is false when it was done before.
// After an error the database is as it was, and the next start tries again.
func (db *DB) CompactOnce(ctx context.Context) (ran bool, err error) {
	if _, done, err := db.Setting(ctx, settingCompacted); err != nil || done {
		return false, err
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
	if done, err := db.Scrub(ctx); err != nil || !done {
		return false, fmt.Errorf("store: compact: the write-ahead log is busy (%v)", err)
	}
	return true, db.SetSetting(ctx, settingCompacted, db.now().UTC().Format(time.RFC3339))
}
