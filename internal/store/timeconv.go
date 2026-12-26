package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Canonical SQLite timestamp layout: UTC without zone suffix or monotonic-clock tag.
// All canonical strings share the fixed "YYYY-MM-DD HH:MM:SS" prefix (same as SQLite's
// CURRENT_TIMESTAMP), so lexicographic string comparison matches chronological order.
const sqlTimeLayout = "2006-01-02 15:04:05.999999999"

// dbTime converts t to a canonical UTC string for storage/comparison in SQLite TEXT/DATETIME
// columns. Passing raw time.Time to modernc.org/sqlite stores time.Time.String() ("... +0800 CST m=...")
// which breaks lexicographic comparisons against UTC CURRENT_TIMESTAMP values and SQLite date funcs.
func dbTime(t time.Time) string {
	return t.UTC().Format(sqlTimeLayout)
}

func dbTimeOrNow(t time.Time) string {
	if t.IsZero() {
		return dbTime(time.Now())
	}
	return dbTime(t)
}

func dbTimePtr(t *time.Time) any {
	if t == nil || t.IsZero() {
		return nil
	}
	return dbTime(*t)
}

// parseLegacyDBTime parses historical timestamp strings stored by older versions:
//   - Go time.String(): "2026-12-25 16:33:42.7067676 +0800 CST m=+116.43"
//   - RFC3339 / ISO with offset: "2026-12-25T16:33:42+08:00"
//   - naive UTC strings (CURRENT_TIMESTAMP or canonical): treated as UTC
func parseLegacyDBTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if i := strings.Index(s, " m="); i > 0 {
		s = s[:i]
	}
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999 -0700 MST",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	// Naive formats without timezone are UTC (SQLite CURRENT_TIMESTAMP and canonical storage).
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04",
		"2006-01-02",
	} {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// normalizeStoredTimestamps converts legacy mixed-format timestamp text columns once per DB
// into canonical UTC strings (dbTime layout) so SQL range filters & ORDER BY are exact and index-friendly.
func (s *Store) normalizeStoredTimestamps() error {
	const markerKey = "time_format_normalized_v1"
	if s.GetSetting(markerKey) == "1" {
		return nil
	}
	columns := []struct{ table, col string }{
		{"assets", "first_seen_at"},
		{"assets", "last_seen_at"},
		{"assets", "last_resolved_at"},
		{"assets", "cert_not_after"},
		{"asset_events", "created_at"},
		{"targets", "last_scan_at"},
		{"targets", "created_at"},
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	for _, c := range columns {
		exists, err := tableHasColumnTx(tx, c.table, c.col)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		if err := normalizeColumnTx(tx, c.table, c.col); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES (?, '1') ON CONFLICT(key) DO UPDATE SET value = '1'`, markerKey); err != nil {
		return err
	}
	return tx.Commit()
}

func tableHasColumnTx(tx *sql.Tx, table, col string) (bool, error) {
	rows, err := tx.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, typ string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &typ, &notNull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, col) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func normalizeColumnTx(tx *sql.Tx, table, col string) error {
	rows, err := tx.Query(fmt.Sprintf(`SELECT rowid, CAST(%s AS TEXT) FROM %s WHERE %s IS NOT NULL`, col, table, col))
	if err != nil {
		return err
	}
	type upd struct {
		rowid int64
		val   string
	}
	var updates []upd
	for rows.Next() {
		var rowid int64
		var raw string
		if err := rows.Scan(&rowid, &raw); err != nil {
			rows.Close()
			return err
		}
		t, ok := parseLegacyDBTime(raw)
		if !ok {
			continue
		}
		canon := dbTime(t)
		if raw != canon {
			updates = append(updates, upd{rowid, canon})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(updates) == 0 {
		return nil
	}
	stmt, err := tx.Prepare(fmt.Sprintf(`UPDATE %s SET %s = ? WHERE rowid = ?`, table, col))
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, u := range updates {
		if _, err := stmt.Exec(u.val, u.rowid); err != nil {
			return err
		}
	}
	return nil
}
