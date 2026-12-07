package store

import (
	"fmt"
	"strings"
)

// RawQuery runs a read-only query on the reader pool and returns each row's columns joined by
// tabs (tests only).
func RawQuery(db *DB, q string, args ...any) ([]string, error) {
	rows, err := db.r.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []string
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		parts := make([]string, len(cols))
		for i, v := range vals {
			switch x := v.(type) {
			case nil:
				parts[i] = "NULL"
			case []byte:
				parts[i] = string(x)
			default:
				parts[i] = strings.TrimSpace(strings.ReplaceAll(fmt.Sprint(x), "\n", " "))
			}
		}
		out = append(out, strings.Join(parts, "\t"))
	}
	return out, rows.Err()
}

// RawExec runs a statement on the writer pool (tests only).
func RawExec(db *DB, q string, args ...any) error {
	_, err := db.w.Exec(q, args...)
	return err
}

// ReaderExec tries a statement on the reader pool (tests only: it must refuse writes).
func ReaderExec(db *DB, q string, args ...any) error {
	_, err := db.r.Exec(q, args...)
	return err
}

// PoolLimits reports the pools' maximum open connections (tests only).
func PoolLimits(db *DB) (writer, reader int) {
	return db.w.Stats().MaxOpenConnections, db.r.Stats().MaxOpenConnections
}

// HostScansSQL is the query of HostScans (tests look at its plan).
var HostScansSQL = hostScansSQL
