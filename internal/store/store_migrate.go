package store

import (
	"fmt"
	_ "modernc.org/sqlite"
	"net/url"
	"strings"
)

func buildSQLiteDSN(dbPath string, extraPragmas ...string) string {

	base := dbPath
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	q := url.Values{}
	q.Add("_pragma", "busy_timeout(15000)")
	q.Add("_pragma", "journal_mode(WAL)")
	q.Add("_pragma", "synchronous(NORMAL)")
	for _, p := range extraPragmas {
		q.Add("_pragma", p)
	}
	return base + sep + q.Encode()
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

	CREATE TABLE IF NOT EXISTS seen_hosts (
		target_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		first_seen_at DATETIME NOT NULL,
		PRIMARY KEY (target_id, host)
	);

	CREATE TABLE IF NOT EXISTS watchlist_rules (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		builtin_key TEXT UNIQUE,
		name TEXT NOT NULL,
		category TEXT DEFAULT '通用组件',
		description TEXT DEFAULT '',
		severity TEXT DEFAULT 'warning',
		enabled INTEGER DEFAULT 1,
		alert_on_match INTEGER DEFAULT 1,
		builtin INTEGER DEFAULT 0,
		match_mode TEXT DEFAULT 'any',
		tech_keywords TEXT DEFAULT '',
		title_keywords TEXT DEFAULT '',
		favicon_hashes TEXT DEFAULT '',
		server_keywords TEXT DEFAULT '',
		banner_keywords TEXT DEFAULT '',
		host_keywords TEXT DEFAULT '',
		ports TEXT DEFAULT '',
		probe_path TEXT DEFAULT '',
		probe_status_codes TEXT DEFAULT '',
		probe_body_keywords TEXT DEFAULT '',
		probe_header_keywords TEXT DEFAULT '',
		probe_match_mode TEXT DEFAULT 'any',
		probe_content_types TEXT DEFAULT '',
		probe_request_headers TEXT DEFAULT '',
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE TABLE IF NOT EXISTS watchlist_hits (
		rule_id INTEGER NOT NULL,
		target_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		match_source TEXT DEFAULT 'probe',
		evidence TEXT DEFAULT '',
		evidence_detail TEXT DEFAULT '',
		suppressed INTEGER DEFAULT 0,
		matched_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (rule_id, target_id, host)
	);
	CREATE INDEX IF NOT EXISTS idx_watchlist_hits_target ON watchlist_hits(target_id, host);

	CREATE TABLE IF NOT EXISTS watchlist_probe_log (
		rule_id INTEGER NOT NULL,
		target_id INTEGER NOT NULL,
		host TEXT NOT NULL,
		probed_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (rule_id, target_id, host)
	);

	CREATE INDEX IF NOT EXISTS idx_events_target_time ON asset_events(target_id, created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_events_target_id ON asset_events(target_id, id DESC);
	CREATE INDEX IF NOT EXISTS idx_events_dedup ON asset_events(target_id, host, event_type, created_at DESC);
	CREATE INDEX IF NOT EXISTS idx_events_host ON asset_events(host, created_at DESC);
	`
	if _, err := s.wdb.Exec(schema); err != nil {
		return err
	}

	colsByTable := map[string][]string{
		"assets": {
			`txt_records TEXT DEFAULT ''`,
			`tech_stack TEXT DEFAULT ''`,
			`cert_sans TEXT DEFAULT ''`,
			`starred INTEGER DEFAULT 0`,
			`dangling_cname TEXT DEFAULT ''`,
			`screenshot TEXT DEFAULT ''`,
			`favicon_hash TEXT DEFAULT ''`,
			`cert_issues TEXT DEFAULT ''`,
			`ignored INTEGER DEFAULT 0`,
			`test_status TEXT DEFAULT ''`,
			`notes TEXT DEFAULT ''`,
			`miss_count INTEGER DEFAULT 0`,
			`dormant INTEGER DEFAULT 0`,
			`last_resolved_at DATETIME`,
			`pending_title TEXT DEFAULT ''`,
			`pending_dom_hash TEXT DEFAULT ''`,
			`asset_tier TEXT DEFAULT ''`,
			`edge_category TEXT DEFAULT ''`,
			`edge_score INTEGER DEFAULT 0`,
			`edge_reason TEXT DEFAULT ''`,
			`service_state TEXT DEFAULT ''`,
			`risk_tags TEXT DEFAULT ''`,
			`is_external_vpn INTEGER DEFAULT 0`,
			`gateway_host TEXT DEFAULT ''`,
			`has_password INTEGER DEFAULT 0`,
			`banner TEXT DEFAULT ''`,
			`manual_category TEXT DEFAULT ''`,
			`manual_tier TEXT DEFAULT ''`,
			`proxy_default INTEGER DEFAULT 0`,
			`effective_online INTEGER DEFAULT 0`,
			`sources TEXT DEFAULT ''`,
			`page_clues TEXT DEFAULT ''`,
			`text_digest TEXT DEFAULT ''`,
			`prev_screenshot TEXT DEFAULT ''`,
			`updated_by TEXT DEFAULT ''`,
		},
		"targets": {
			`category TEXT DEFAULT 'general'`,
			`group_name TEXT DEFAULT ''`,
			`edu_type TEXT DEFAULT ''`,
			`edu_vulns INTEGER DEFAULT 0`,
			`webhook_secret TEXT DEFAULT ''`,
			`scan_seq INTEGER DEFAULT 0`,
		},
		"watchlist_rules": {
			`exclude_keywords TEXT DEFAULT ''`,
			`probe_match_mode TEXT DEFAULT 'any'`,
			`probe_content_types TEXT DEFAULT ''`,
			`probe_request_headers TEXT DEFAULT ''`,
		},
		"watchlist_hits": {
			`evidence_detail TEXT DEFAULT ''`,
			`suppressed INTEGER DEFAULT 0`,
		},
	}
	for tbl, defs := range colsByTable {
		existing, err := s.tableColumns(tbl)
		if err != nil {
			return err
		}
		for _, def := range defs {
			name := strings.Fields(def)[0]
			if existing[strings.ToLower(name)] {
				continue
			}
			if _, err := s.wdb.Exec(`ALTER TABLE ` + tbl + ` ADD COLUMN ` + def); err != nil {
				return fmt.Errorf("migrate %s add column %s: %w", tbl, name, err)
			}
		}
	}

	extraIndexes := []string{
		`CREATE INDEX IF NOT EXISTS idx_assets_target_state ON assets(target_id, service_state)`,
		`CREATE INDEX IF NOT EXISTS idx_assets_ignored ON assets(target_id, host) WHERE ignored = 1`,
		`CREATE INDEX IF NOT EXISTS idx_events_created ON asset_events(created_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_events_type ON asset_events(event_type)`,
	}
	for _, idx := range extraIndexes {
		if _, err := s.wdb.Exec(idx); err != nil {
			return fmt.Errorf("create index: %w", err)
		}
	}

	if err := s.normalizeStoredTimestamps(); err != nil {
		return fmt.Errorf("normalize timestamps: %w", err)
	}
	s.initAssetsFTS()
	if err := s.seedBuiltinWatchlistRules(); err != nil {
		return fmt.Errorf("seed watchlist rules: %w", err)
	}
	return nil
}

// initAssetsFTS creates a best-effort SQLite FTS5 trigram index synced via triggers.
// Failure (e.g. build without FTS5) degrades gracefully to escaped LIKE search.
func (s *Store) initAssetsFTS() {
	ftsSQL := `
	CREATE VIRTUAL TABLE IF NOT EXISTS assets_fts USING fts5(
		host, title, ips, notes,
		content='assets',
		content_rowid='id',
		tokenize='trigram'
	);
	CREATE TRIGGER IF NOT EXISTS assets_fts_ai AFTER INSERT ON assets BEGIN
		INSERT INTO assets_fts(rowid, host, title, ips, notes)
		VALUES (new.id, COALESCE(new.host,''), COALESCE(new.title,''), COALESCE(new.ips,''), COALESCE(new.notes,''));
	END;
	CREATE TRIGGER IF NOT EXISTS assets_fts_ad AFTER DELETE ON assets BEGIN
		INSERT INTO assets_fts(assets_fts, rowid, host, title, ips, notes)
		VALUES ('delete', old.id, COALESCE(old.host,''), COALESCE(old.title,''), COALESCE(old.ips,''), COALESCE(old.notes,''));
	END;
	CREATE TRIGGER IF NOT EXISTS assets_fts_au AFTER UPDATE OF host, title, ips, notes ON assets BEGIN
		INSERT INTO assets_fts(assets_fts, rowid, host, title, ips, notes)
		VALUES ('delete', old.id, COALESCE(old.host,''), COALESCE(old.title,''), COALESCE(old.ips,''), COALESCE(old.notes,''));
		INSERT INTO assets_fts(rowid, host, title, ips, notes)
		VALUES (new.id, COALESCE(new.host,''), COALESCE(new.title,''), COALESCE(new.ips,''), COALESCE(new.notes,''));
	END;
	`
	if _, err := s.wdb.Exec(ftsSQL); err != nil {
		s.hasFTS5 = false
		return
	}
	if s.GetSetting("assets_fts_v1_done") != "1" {
		if _, err := s.wdb.Exec(`INSERT INTO assets_fts(assets_fts) VALUES('rebuild')`); err != nil {
			s.hasFTS5 = false
			return
		}
		_ = s.SetSetting("assets_fts_v1_done", "1")
	}
	s.hasFTS5 = true
}

func (s *Store) tableColumns(table string) (map[string]bool, error) {

	rows, err := s.db.Query(`PRAGMA table_info(` + table + `)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var cid int
		var name, ctype string
		var notNull, pk int
		var dflt any
		if err := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); err != nil {
			return nil, err
		}
		out[strings.ToLower(name)] = true
	}
	return out, rows.Err()
}
