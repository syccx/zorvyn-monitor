package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"time"
	"zorvyn-monitor/internal/model"
)

func (s *Store) CleanupOldEvents(days int) (int64, error) {
	if days <= 0 {
		days = 30
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	res, err := s.wdb.Exec(`DELETE FROM asset_events WHERE created_at < ?`, dbTime(cutoff))
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	if deleted > 0 {
		_, _ = s.wdb.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	}
	return deleted, nil
}

// Vacuum checkpoints the WAL and runs VACUUM to reclaim freed SQLite pages.
func (s *Store) Vacuum() error {
	_, _ = s.wdb.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	_, err := s.wdb.Exec(`VACUUM`)
	return err
}

// ExportHotBackup writes a consistent single-file SQLite snapshot to dstPath using VACUUM INTO.
func (s *Store) ExportHotBackup(dstPath string) error {
	_, _ = s.wdb.Exec(`PRAGMA wal_checkpoint(PASSIVE)`)
	_, err := s.wdb.Exec(`VACUUM INTO ?`, dstPath)
	return err
}

// CleanupOrphanScreenshots deletes *.png and *.jpg files in dir that are not referenced by any asset
// screenshot column and whose mtime is older than 1 hour.
func (s *Store) CleanupOrphanScreenshots(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	rows, err := s.db.Query(`SELECT COALESCE(screenshot, ''), COALESCE(prev_screenshot, '') FROM assets WHERE screenshot != '' OR prev_screenshot != ''`)
	if err != nil {
		return 0, err
	}
	referenced := make(map[string]struct{})
	for rows.Next() {
		var s1, s2 string
		if rows.Scan(&s1, &s2) == nil {
			if s1 != "" {
				referenced[filepath.Base(s1)] = struct{}{}
			}
			if s2 != "" {
				referenced[filepath.Base(s2)] = struct{}{}
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	cutoff := time.Now().Add(-1 * time.Hour)
	deleted := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		lowName := strings.ToLower(name)
		if !strings.HasSuffix(lowName, ".png") && !strings.HasSuffix(lowName, ".jpg") {
			continue
		}
		if _, ok := referenced[name]; ok {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err == nil {
			deleted++
		}
	}
	return deleted, nil
}

// DeleteEventsByIDs deletes specific change-timeline rows by primary key.
// It only touches asset_events and never modifies the asset inventory itself.
func (s *Store) DeleteEventsByIDs(ids []int64) (int64, error) {
	seen := make(map[int64]struct{}, len(ids))
	clean := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return 0, nil
	}

	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var total int64
	// Chunk to stay well below SQLite variable limits.
	const chunkSize = 500
	for start := 0; start < len(clean); start += chunkSize {
		end := start + chunkSize
		if end > len(clean) {
			end = len(clean)
		}
		chunk := clean[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			placeholders[i] = "?"
			args[i] = id
		}
		res, err := tx.Exec(`DELETE FROM asset_events WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return total, nil
}

// DeleteEventsByFilter deletes asset_events matching the same filter (including target scope,
// event type, severity, query and non-ignored visibility) used by the timeline list API.
func (s *Store) DeleteEventsByFilter(f EventFilter) (int64, error) {
	conds, args := buildEventWhere(f)
	where := strings.Join(conds, " AND ")
	res, err := s.wdb.Exec(`DELETE FROM asset_events WHERE `+where, args...)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (s *Store) InsertEvent(e *model.AssetEvent) error {
	res, err := s.wdb.Exec(
		`INSERT INTO asset_events (target_id, host, event_type, severity, old_value, new_value, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TargetID, e.Host, string(e.EventType), e.Severity, e.OldValue, e.NewValue, e.Summary, dbTimeOrNow(e.CreatedAt),
	)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

const notIgnoredEventCond = `NOT EXISTS (SELECT 1 FROM assets a WHERE a.target_id = asset_events.target_id AND a.host = asset_events.host AND a.ignored = 1)`

func (s *Store) ListEvents(targetID int64, limit int) ([]model.AssetEvent, error) {
	evs, _, err := s.ListEventsFiltered(EventFilter{TargetID: targetID, Limit: limit})
	return evs, err
}

// EventFilter specifies optional server-side filtering and keyset pagination for asset_events.
type EventFilter struct {
	TargetID  int64
	Limit     int   // page size (default 300, max 2000)
	BeforeID  int64 // keyset cursor: only return events with id < BeforeID (0 = from newest)
	EventType string
	Severity  string
	HideNoise bool   // filter out 404/0-status churn and 301/302 title flaps
	Query     string // matches host or summary substring
}

const eventNoiseFilterSQL = `NOT (event_type IN ('ASSET_ONLINE','ASSET_OFFLINE','NEW_ASSET') AND (summary LIKE '%状态码: 404%' OR summary LIKE '%状态码 404%' OR summary LIKE '%HTTP 404%' OR summary LIKE '%状态码: 0%' OR summary LIKE '%状态码 0%')) AND NOT (event_type = 'TITLE_CHANGE' AND LOWER(TRIM(COALESCE(new_value,''))) IN ('301 moved permanently','302 found','404 not found','403 forbidden','502 bad gateway','503 service unavailable',''))`

// GetEventQuickStats returns per-category counts for the Events Timeline quick-filter pills.
func (s *Store) GetEventQuickStats(targetID int64, hideNoise bool) (map[string]int, error) {
	conds := []string{notIgnoredEventCond}
	var args []any
	if targetID > 0 {
		conds = append(conds, "target_id = ?")
		args = append(args, targetID)
	}
	if hideNoise {
		conds = append(conds, eventNoiseFilterSQL)
	}
	where := strings.Join(conds, " AND ")
	var all, critical, watchlist, online, changes, risks, newAsset int
	q := `SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN COALESCE(severity,'info') = 'critical' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN event_type = 'WATCHLIST_MATCH' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN event_type = 'ASSET_ONLINE' THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN event_type IN ('TITLE_CHANGE','DOM_CHANGE','STATUS_CHANGE','IP_CHANGE') THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN event_type IN ('ASSET_OFFLINE','CERT_EXPIRING','DANGLING_CNAME','EXPOSURE_RISK','WILDCARD_ZONE') THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN event_type = 'NEW_ASSET' THEN 1 ELSE 0 END), 0)
	FROM asset_events WHERE ` + where
	if err := s.db.QueryRow(q, args...).Scan(&all, &critical, &watchlist, &online, &changes, &risks, &newAsset); err != nil {
		return nil, err
	}
	return map[string]int{
		"all":       all,
		"critical":  critical,
		"watchlist": watchlist,
		"online":    online,
		"changes":   changes,
		"risks":     risks,
		"new_asset": newAsset,
	}, nil
}

// ListEventsFiltered returns one page of events plus total count matching the filters (ignoring cursor).
func (s *Store) ListEventsFiltered(f EventFilter) ([]model.AssetEvent, int, error) {
	if f.Limit <= 0 {
		f.Limit = 300
	}
	if f.Limit > 2000 {
		f.Limit = 2000
	}
	conds, args := buildEventWhere(f)
	where := strings.Join(conds, " AND ")

	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	pageConds := append([]string{}, conds...)
	pageArgs := append([]any{}, args...)
	if f.BeforeID > 0 {
		pageConds = append(pageConds, "id < ?")
		pageArgs = append(pageArgs, f.BeforeID)
	}
	wherePage := strings.Join(pageConds, " AND ")
	pageArgs = append(pageArgs, f.Limit)
	rows, err := s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE `+wherePage+` ORDER BY id DESC LIMIT ?`, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	list, err := scanEvents(rows)
	return list, total, err
}

// ListEventsPage returns one offset-based page of filtered events plus total matching rows.
func (s *Store) ListEventsPage(f EventFilter, offset, pageSize int) ([]model.AssetEvent, int, error) {
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 24
	}
	if offset < 0 {
		offset = 0
	}
	conds, args := buildEventWhere(f)
	where := strings.Join(conds, " AND ")
	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	qargs := append(append([]any{}, args...), pageSize, offset)
	rows, err := s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, qargs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	list, err := scanEvents(rows)
	return list, total, err
}

func buildEventWhere(f EventFilter) ([]string, []any) {
	conds := []string{notIgnoredEventCond}
	var args []any
	if f.TargetID > 0 {
		conds = append(conds, "target_id = ?")
		args = append(args, f.TargetID)
	}
	if t := strings.TrimSpace(f.EventType); t != "" {
		parts := strings.Split(t, ",")
		var types []string
		for _, p := range parts {
			if pt := strings.TrimSpace(p); pt != "" {
				types = append(types, pt)
			}
		}
		if len(types) == 1 {
			conds = append(conds, "event_type = ?")
			args = append(args, types[0])
		} else if len(types) > 1 {
			ph := strings.Repeat("?,", len(types))
			conds = append(conds, "event_type IN ("+ph[:len(ph)-1]+")")
			for _, pt := range types {
				args = append(args, pt)
			}
		}
	}
	if sev := strings.ToLower(strings.TrimSpace(f.Severity)); sev != "" {
		conds = append(conds, "COALESCE(severity, 'info') = ?")
		args = append(args, sev)
	}
	if f.HideNoise {
		conds = append(conds, eventNoiseFilterSQL)
	}
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + escapeLike(q) + "%"
		conds = append(conds, `(host LIKE ? ESCAPE '\' OR summary LIKE ? ESCAPE '\')`)
		args = append(args, like, like)
	}
	return conds, args
}

func escapeLike(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

// ListEventsSince returns events created at or after the given time (newest first).
// Used by the AI digest so a busy day is aggregated in full instead of being cut off by a row limit.
func (s *Store) ListEventsSince(targetID int64, since time.Time, limit int) ([]model.AssetEvent, error) {
	if limit <= 0 {
		limit = 2000
	}
	query := `SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE created_at >= ? AND ` + notIgnoredEventCond
	args := []any{dbTime(since)}
	if targetID > 0 {
		query += ` AND target_id = ?`
		args = append(args, targetID)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

// HasEventSince reports whether a matching event exists within the given window.
// Used to keep repeated environment-level notices (e.g. wildcard DNS zones)
// from flooding the change timeline.
func (s *Store) HasEventSince(targetID int64, host string, et model.EventType, within time.Duration) (bool, error) {
	cutoff := time.Now().Add(-within)
	var exists bool
	err := s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM asset_events WHERE target_id = ? AND host = ? AND event_type = ? AND created_at >= ?)`,
		targetID, host, string(et), dbTime(cutoff)).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists, nil
}

// ListEventsByHost returns the most recent events of one host.
func (s *Store) ListEventsByHost(targetID int64, host string) ([]model.AssetEvent, error) {
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		rows, err = s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE target_id = ? AND host = ? ORDER BY created_at DESC LIMIT 100`, targetID, host)
	} else {
		rows, err = s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE host = ? ORDER BY created_at DESC LIMIT 100`, host)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

func scanEvents(rows *sql.Rows) ([]model.AssetEvent, error) {
	var list []model.AssetEvent
	for rows.Next() {
		var e model.AssetEvent
		var et string
		if err := rows.Scan(&e.ID, &e.TargetID, &e.Host, &et, &e.Severity, &e.OldValue, &e.NewValue, &e.Summary, &e.CreatedAt); err != nil {
			return nil, err
		}
		e.EventType = model.EventType(et)
		list = append(list, e)
	}
	return list, nil
}
