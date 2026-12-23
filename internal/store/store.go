package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

type Store struct {
	db *sql.DB
}

func New(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	_, _ = db.Exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;`)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
	CREATE TABLE IF NOT EXISTS targets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		root_domain TEXT NOT NULL UNIQUE,
		exclude_list TEXT DEFAULT '',
		interval_hours INTEGER DEFAULT 24,
		webhook_url TEXT DEFAULT '',
		enabled INTEGER DEFAULT 1,
		last_scan_at DATETIME,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS assets (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		ips TEXT DEFAULT '',
		cname TEXT DEFAULT '',
		txt_records TEXT DEFAULT '',
		is_cdn INTEGER DEFAULT 0,
		scheme TEXT DEFAULT '',
		status_code INTEGER DEFAULT 0,
		title TEXT DEFAULT '',
		server TEXT DEFAULT '',
		tech_stack TEXT DEFAULT '',
		content_length INTEGER DEFAULT 0,
		dom_hash TEXT DEFAULT '',
		cert_issuer TEXT DEFAULT '',
		cert_sans TEXT DEFAULT '',
		cert_not_after DATETIME,
		online INTEGER DEFAULT 0,
		first_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		last_seen_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		UNIQUE(target_id, host)
	);

	CREATE TABLE IF NOT EXISTS asset_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		event_type TEXT NOT NULL,
		severity TEXT DEFAULT 'info',
		old_value TEXT DEFAULT '',
		new_value TEXT DEFAULT '',
		summary TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS settings (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL
	);

	CREATE TABLE IF NOT EXISTS custom_schools (
		name TEXT PRIMARY KEY,
		edu_type TEXT DEFAULT '',
		province TEXT DEFAULT '',
		domain TEXT DEFAULT ''
	);

	CREATE INDEX IF NOT EXISTS idx_assets_target ON assets(target_id);
	CREATE INDEX IF NOT EXISTS idx_events_target_time ON asset_events(target_id, created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_events_host ON asset_events(host, created_at DESC);
	`
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Safe column upgrades for existing DBs
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN txt_records TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN tech_stack TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN cert_sans TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN starred INTEGER DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN dangling_cname TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN screenshot TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN favicon_hash TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN cert_issues TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN ignored INTEGER DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN test_status TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE assets ADD COLUMN notes TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE targets ADD COLUMN category TEXT DEFAULT 'general'`)
	_, _ = s.db.Exec(`ALTER TABLE targets ADD COLUMN edu_type TEXT DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE targets ADD COLUMN edu_vulns INTEGER DEFAULT 0`)
	return nil
}

func (s *Store) GetPluginConfig() plugin.Config {
	var raw string
	cfg := plugin.Config{
		EnableExtraPorts: true,
		AutoScreenshot:   true,
		DailyDigestHour:  9,
	}
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'plugin_config'`).Scan(&raw); err == nil {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return cfg
}

func (s *Store) SavePluginConfig(cfg plugin.Config) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO settings (key, value) VALUES ('plugin_config', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(b))
	return err
}

func (s *Store) CreateTarget(t *model.Target) error {
	if t.IntervalHours <= 0 {
		t.IntervalHours = 24
	}
	if t.Category == "" {
		t.Category = "general"
	}
	res, err := s.db.Exec(
		`INSERT INTO targets (name, root_domain, category, edu_type, edu_vulns, exclude_list, interval_hours, webhook_url, enabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Name, t.RootDomain, t.Category, t.EduType, t.EduVulns, t.ExcludeList, t.IntervalHours, t.WebhookURL, boolToInt(t.Enabled),
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	t.ID = id
	t.CreatedAt = time.Now()
	return nil
}

func (s *Store) ListTargets() ([]model.Target, error) {
	rows, err := s.db.Query(`SELECT id, name, root_domain, category, edu_type, edu_vulns, exclude_list, interval_hours, webhook_url, enabled, last_scan_at, created_at FROM targets ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.Target
	for rows.Next() {
		var t model.Target
		var enabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.RootDomain, &t.Category, &t.EduType, &t.EduVulns, &t.ExcludeList, &t.IntervalHours, &t.WebhookURL, &enabled, &t.LastScanAt, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.Enabled = enabled == 1
		list = append(list, t)
	}
	return list, nil
}

func (s *Store) GetTarget(id int64) (*model.Target, error) {
	var t model.Target
	var enabled int
	err := s.db.QueryRow(
		`SELECT id, name, root_domain, category, edu_type, edu_vulns, exclude_list, interval_hours, webhook_url, enabled, last_scan_at, created_at FROM targets WHERE id = ?`, id,
	).Scan(&t.ID, &t.Name, &t.RootDomain, &t.Category, &t.EduType, &t.EduVulns, &t.ExcludeList, &t.IntervalHours, &t.WebhookURL, &enabled, &t.LastScanAt, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	t.Enabled = enabled == 1
	return &t, nil
}

func (s *Store) UpdateTarget(t *model.Target) error {
	if t.IntervalHours <= 0 {
		t.IntervalHours = 24
	}
	_, err := s.db.Exec(
		`UPDATE targets SET name = ?, exclude_list = ?, interval_hours = ?, webhook_url = ?, enabled = ? WHERE id = ?`,
		t.Name, t.ExcludeList, t.IntervalHours, t.WebhookURL, boolToInt(t.Enabled), t.ID,
	)
	return err
}

func (s *Store) DeleteTarget(id int64) error {
	_, _ = s.db.Exec(`DELETE FROM asset_events WHERE target_id = ?`, id)
	_, _ = s.db.Exec(`DELETE FROM assets WHERE target_id = ?`, id)
	_, err := s.db.Exec(`DELETE FROM targets WHERE id = ?`, id)
	return err
}

func (s *Store) UpdateTargetScanTime(id int64, t time.Time) error {
	_, err := s.db.Exec(`UPDATE targets SET last_scan_at = ? WHERE id = ?`, t, id)
	return err
}

func (s *Store) GetAssetsByTarget(targetID int64) ([]model.Asset, error) {
	query := `SELECT id, target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, starred, ignored, test_status, notes, dangling_cname, screenshot, first_seen_at, last_seen_at FROM assets`
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		rows, err = s.db.Query(query+` WHERE target_id = ? ORDER BY starred DESC, online DESC, host ASC`, targetID)
	} else {
		rows, err = s.db.Query(query + ` ORDER BY starred DESC, online DESC, last_seen_at DESC LIMIT 5000`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.Asset
	for rows.Next() {
		var a model.Asset
		var isCDN, online, starred, ignored int
		if err := rows.Scan(&a.ID, &a.TargetID, &a.Host, &a.IPs, &a.CNAME, &a.TXTRecords, &isCDN, &a.Scheme, &a.StatusCode, &a.Title, &a.Server, &a.TechStack, &a.ContentLength, &a.DOMHash, &a.FaviconHash, &a.CertIssuer, &a.CertSANs, &a.CertIssues, &a.CertNotAfter, &online, &starred, &ignored, &a.TestStatus, &a.Notes, &a.DanglingCNAME, &a.Screenshot, &a.FirstSeenAt, &a.LastSeenAt); err != nil {
			return nil, err
		}
		a.IsCDN = isCDN == 1
		a.Online = online == 1
		a.Starred = starred == 1
		a.Ignored = ignored == 1
		list = append(list, a)
	}
	return list, nil
}

func (s *Store) GetAssetByID(id int64) (*model.Asset, error) {
	var a model.Asset
	var isCDN, online, starred, ignored int
	err := s.db.QueryRow(`SELECT id, target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, starred, ignored, test_status, notes, dangling_cname, screenshot, first_seen_at, last_seen_at FROM assets WHERE id = ?`, id).
		Scan(&a.ID, &a.TargetID, &a.Host, &a.IPs, &a.CNAME, &a.TXTRecords, &isCDN, &a.Scheme, &a.StatusCode, &a.Title, &a.Server, &a.TechStack, &a.ContentLength, &a.DOMHash, &a.FaviconHash, &a.CertIssuer, &a.CertSANs, &a.CertIssues, &a.CertNotAfter, &online, &starred, &ignored, &a.TestStatus, &a.Notes, &a.DanglingCNAME, &a.Screenshot, &a.FirstSeenAt, &a.LastSeenAt)
	if err != nil {
		return nil, err
	}
	a.IsCDN = isCDN == 1
	a.Online = online == 1
	a.Starred = starred == 1
	a.Ignored = ignored == 1
	return &a, nil
}

func (s *Store) ToggleAssetIgnore(id int64) (bool, error) {
	var cur int
	if err := s.db.QueryRow(`SELECT ignored FROM assets WHERE id = ?`, id).Scan(&cur); err != nil {
		return false, err
	}
	next := 1
	if cur == 1 {
		next = 0
	}
	_, err := s.db.Exec(`UPDATE assets SET ignored = ? WHERE id = ?`, next, id)
	return next == 1, err
}

func (s *Store) UpdateAssetNotes(id int64, notes string) error {
	_, err := s.db.Exec(`UPDATE assets SET notes = ? WHERE id = ?`, notes, id)
	return err
}

func (s *Store) UpdateAssetTestStatus(id int64, testStatus string, notes *string) error {
	if notes != nil {
		_, err := s.db.Exec(`UPDATE assets SET test_status = ?, notes = ? WHERE id = ?`, testStatus, *notes, id)
		return err
	}
	_, err := s.db.Exec(`UPDATE assets SET test_status = ? WHERE id = ?`, testStatus, id)
	return err
}

func (s *Store) GlobalSearchAssets(q string, limit int) ([]model.Asset, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	like := "%" + q + "%"
	rows, err := s.db.Query(`
		SELECT id, target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, starred, ignored, test_status, notes, dangling_cname, screenshot, first_seen_at, last_seen_at
		FROM assets
		WHERE host LIKE ? OR title LIKE ? OR ips LIKE ? OR notes LIKE ?
		ORDER BY CASE WHEN host = ? THEN 0 WHEN host LIKE ? THEN 1 ELSE 2 END, online DESC, starred DESC, host ASC
		LIMIT ?
	`, like, like, like, like, q, q+"%", limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []model.Asset
	for rows.Next() {
		var a model.Asset
		var isCDN, online, starred, ignored int
		if err := rows.Scan(&a.ID, &a.TargetID, &a.Host, &a.IPs, &a.CNAME, &a.TXTRecords, &isCDN, &a.Scheme, &a.StatusCode, &a.Title, &a.Server, &a.TechStack, &a.ContentLength, &a.DOMHash, &a.FaviconHash, &a.CertIssuer, &a.CertSANs, &a.CertIssues, &a.CertNotAfter, &online, &starred, &ignored, &a.TestStatus, &a.Notes, &a.DanglingCNAME, &a.Screenshot, &a.FirstSeenAt, &a.LastSeenAt); err != nil {
			return nil, err
		}
		a.IsCDN = isCDN == 1
		a.Online = online == 1
		a.Starred = starred == 1
		a.Ignored = ignored == 1
		list = append(list, a)
	}
	return list, nil
}

func (s *Store) CleanupOldEvents(days int) (int64, error) {
	if days <= 0 {
		days = 30
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	res, err := s.db.Exec(`DELETE FROM asset_events WHERE created_at < ?`, cutoff)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	_, _ = s.db.Exec(`VACUUM`)
	return deleted, nil
}

func (s *Store) ToggleAssetStar(id int64) (bool, error) {
	var cur int
	if err := s.db.QueryRow(`SELECT starred FROM assets WHERE id = ?`, id).Scan(&cur); err != nil {
		return false, err
	}
	next := 1
	if cur == 1 {
		next = 0
	}
	_, err := s.db.Exec(`UPDATE assets SET starred = ? WHERE id = ?`, next, id)
	return next == 1, err
}

func (s *Store) UpdateAssetScreenshot(id int64, path string) error {
	_, err := s.db.Exec(`UPDATE assets SET screenshot = ? WHERE id = ?`, path, id)
	return err
}

func (s *Store) UpdateAssetScreenshotByHost(targetID int64, host, path string) error {
	_, err := s.db.Exec(`UPDATE assets SET screenshot = ? WHERE target_id = ? AND host = ?`, path, targetID, host)
	return err
}

func (s *Store) UpsertAsset(a *model.Asset) error {
	_, err := s.db.Exec(`
		INSERT INTO assets (target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, dangling_cname, first_seen_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, host) DO UPDATE SET
			ips = excluded.ips,
			cname = excluded.cname,
			txt_records = excluded.txt_records,
			is_cdn = excluded.is_cdn,
			scheme = excluded.scheme,
			status_code = excluded.status_code,
			title = excluded.title,
			server = excluded.server,
			tech_stack = excluded.tech_stack,
			content_length = excluded.content_length,
			dom_hash = excluded.dom_hash,
			favicon_hash = excluded.favicon_hash,
			cert_issuer = excluded.cert_issuer,
			cert_sans = excluded.cert_sans,
			cert_issues = excluded.cert_issues,
			cert_not_after = excluded.cert_not_after,
			online = excluded.online,
			dangling_cname = excluded.dangling_cname,
			last_seen_at = excluded.last_seen_at
	`, a.TargetID, a.Host, a.IPs, a.CNAME, a.TXTRecords, boolToInt(a.IsCDN), a.Scheme, a.StatusCode, a.Title, a.Server, a.TechStack, a.ContentLength, a.DOMHash, a.FaviconHash, a.CertIssuer, a.CertSANs, a.CertIssues, a.CertNotAfter, boolToInt(a.Online), a.DanglingCNAME, a.FirstSeenAt, a.LastSeenAt)
	return err
}

func (s *Store) InsertEvent(e *model.AssetEvent) error {
	res, err := s.db.Exec(
		`INSERT INTO asset_events (target_id, host, event_type, severity, old_value, new_value, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		e.TargetID, e.Host, string(e.EventType), e.Severity, e.OldValue, e.NewValue, e.Summary, e.CreatedAt,
	)
	if err != nil {
		return err
	}
	e.ID, _ = res.LastInsertId()
	return nil
}

// SaveScanBatch persists all probed assets and diff events in a single SQLite transaction.
func (s *Store) SaveScanBatch(targetID int64, assets []model.Asset, events []model.AssetEvent, scanTime time.Time) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	assetStmt, err := tx.Prepare(`
		INSERT INTO assets (target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, dangling_cname, first_seen_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, host) DO UPDATE SET
			ips = excluded.ips, cname = excluded.cname, txt_records = excluded.txt_records,
			is_cdn = excluded.is_cdn, scheme = excluded.scheme, status_code = excluded.status_code,
			title = excluded.title, server = excluded.server, tech_stack = excluded.tech_stack,
			content_length = excluded.content_length, dom_hash = excluded.dom_hash, favicon_hash = excluded.favicon_hash,
			cert_issuer = excluded.cert_issuer, cert_sans = excluded.cert_sans, cert_issues = excluded.cert_issues,
			cert_not_after = excluded.cert_not_after, online = excluded.online, dangling_cname = excluded.dangling_cname,
			last_seen_at = excluded.last_seen_at
	`)
	if err != nil {
		return err
	}
	defer assetStmt.Close()

	for i := range assets {
		a := &assets[i]
		if _, err := assetStmt.Exec(a.TargetID, a.Host, a.IPs, a.CNAME, a.TXTRecords, boolToInt(a.IsCDN), a.Scheme, a.StatusCode, a.Title, a.Server, a.TechStack, a.ContentLength, a.DOMHash, a.FaviconHash, a.CertIssuer, a.CertSANs, a.CertIssues, a.CertNotAfter, boolToInt(a.Online), a.DanglingCNAME, a.FirstSeenAt, a.LastSeenAt); err != nil {
			return err
		}
	}

	if len(events) > 0 {
		evStmt, err := tx.Prepare(`INSERT INTO asset_events (target_id, host, event_type, severity, old_value, new_value, summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer evStmt.Close()
		for i := range events {
			e := &events[i]
			if _, err := evStmt.Exec(e.TargetID, e.Host, string(e.EventType), e.Severity, e.OldValue, e.NewValue, e.Summary, e.CreatedAt); err != nil {
				return err
			}
		}
	}

	if _, err := tx.Exec(`UPDATE targets SET last_scan_at = ? WHERE id = ?`, scanTime, targetID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ListEvents(targetID int64, limit int) ([]model.AssetEvent, error) {
	if limit <= 0 {
		limit = 150
	}
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		rows, err = s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE target_id = ? ORDER BY created_at DESC LIMIT ?`, targetID, limit)
	} else {
		rows, err = s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events ORDER BY created_at DESC LIMIT ?`, limit)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEvents(rows)
}

func (s *Store) ListEventsByHost(host string) ([]model.AssetEvent, error) {
	rows, err := s.db.Query(`SELECT id, target_id, host, event_type, severity, old_value, new_value, summary, created_at FROM asset_events WHERE host = ? ORDER BY created_at DESC LIMIT 100`, host)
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

func (s *Store) GetStats() (*model.DashboardStats, error) {
	st := &model.DashboardStats{}
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM targets`).Scan(&st.TotalTargets)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM assets`).Scan(&st.TotalAssets)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM assets WHERE online = 1`).Scan(&st.OnlineAssets)
	since := time.Now().Add(-24 * time.Hour)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE created_at >= ?`, since).Scan(&st.EventsLast24h)
	return st, nil
}

func (s *Store) CountTargetEvents24h(targetID int64) int {
	var c int
	since := time.Now().Add(-24 * time.Hour)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE target_id = ? AND created_at >= ?`, targetID, since).Scan(&c)
	return c
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (s *Store) ListCustomSchools() ([]edu.SchoolEntry, error) {
	rows, err := s.db.Query(`SELECT name, edu_type, province, domain FROM custom_schools`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []edu.SchoolEntry
	for rows.Next() {
		var e edu.SchoolEntry
		if err := rows.Scan(&e.Name, &e.EduType, &e.Province, &e.Domain); err != nil {
			return nil, err
		}
		e.Custom = true
		list = append(list, e)
	}
	return list, nil
}

func (s *Store) SaveCustomSchools(entries []edu.SchoolEntry) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`INSERT INTO custom_schools (name, edu_type, province, domain) VALUES (?, ?, ?, ?)
		ON CONFLICT(name) DO UPDATE SET
			edu_type = COALESCE(NULLIF(excluded.edu_type, ''), custom_schools.edu_type),
			province = COALESCE(NULLIF(excluded.province, ''), custom_schools.province),
			domain = COALESCE(NULLIF(excluded.domain, ''), custom_schools.domain)`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.Exec(e.Name, e.EduType, e.Province, e.Domain); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CleanupFakeIPAssets removes offline ghost assets that were falsely recorded due to TUN Fake-IP (127.255.x.x / 198.18.x.x).
func (s *Store) CleanupFakeIPAssets() (int64, error) {
	res, err := s.db.Exec(`DELETE FROM assets WHERE online = 0 AND (ips LIKE '127.255.%' OR ips LIKE '198.18.%' OR ips LIKE '198.19.%')`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
