package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
	"zorvyn-monitor/internal/model"
)

// ErrTargetNotFound is returned when attempting to persist a scan batch for a target
// that has already been deleted.
var ErrTargetNotFound = errors.New("target not found")

type Store struct {
	db      *sql.DB // read pool (WAL readers do not block on a writer)
	wdb     *sql.DB // single-connection writer pool (all Exec/Begin go here)
	hasFTS5 bool
}

func New(dbPath string) (*Store, error) {
	isMem := dbPath == ":memory:" || strings.Contains(dbPath, "mode=memory")
	s := &Store{}
	if isMem {
		db, err := sql.Open("sqlite", dbPath)
		if err != nil {
			return nil, fmt.Errorf("open sqlite: %w", err)
		}
		db.SetMaxOpenConns(1)
		_, _ = db.Exec(`PRAGMA journal_mode=MEMORY; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=15000;`)
		s.db = db
		s.wdb = db
		if err := s.migrate(); err != nil {
			_ = db.Close()
			return nil, err
		}
		return s, nil
	}

	wdb, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite writer: %w", err)
	}
	wdb.SetMaxOpenConns(1)
	wdb.SetMaxIdleConns(1)
	if err := wdb.Ping(); err != nil {
		_ = wdb.Close()
		return nil, fmt.Errorf("ping sqlite writer: %w", err)
	}

	rdb, err := sql.Open("sqlite", buildSQLiteDSN(dbPath))
	if err != nil {
		_ = wdb.Close()
		return nil, fmt.Errorf("open sqlite reader: %w", err)
	}
	rdb.SetMaxOpenConns(8)
	rdb.SetMaxIdleConns(4)
	if err := rdb.Ping(); err != nil {
		_ = rdb.Close()
		_ = wdb.Close()
		return nil, fmt.Errorf("ping sqlite reader: %w", err)
	}

	s.db = rdb
	s.wdb = wdb
	if err := s.migrate(); err != nil {
		_ = rdb.Close()
		_ = wdb.Close()
		return nil, err
	}
	return s, nil
}

// Close closes both pools (for :memory: stores where db == wdb it closes only once).
func (s *Store) Close() error {
	err := s.db.Close()
	if s.wdb != nil && s.wdb != s.db {
		if werr := s.wdb.Close(); err == nil {
			err = werr
		}
	}
	return err
}

const assetColumns = `id, target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, starred, ignored, test_status, notes, dangling_cname, screenshot, COALESCE(prev_screenshot,''), COALESCE(page_clues,''), COALESCE(text_digest,''), COALESCE(updated_by,''), first_seen_at, last_seen_at, miss_count, dormant, last_resolved_at, pending_title, pending_dom_hash, asset_tier, edge_category, edge_score, edge_reason, service_state, risk_tags, is_external_vpn, gateway_host, has_password, banner, manual_category, manual_tier, proxy_default, effective_online, sources`

func scanAssetRow(scanner interface{ Scan(dest ...any) error }) (model.Asset, error) {
	var a model.Asset
	var isCDN, online, starred, ignored, dormant, isExternalVPN, hasPassword, proxyDefault, effectiveOnline int
	err := scanner.Scan(&a.ID, &a.TargetID, &a.Host, &a.IPs, &a.CNAME, &a.TXTRecords, &isCDN, &a.Scheme, &a.StatusCode, &a.Title, &a.Server, &a.TechStack, &a.ContentLength, &a.DOMHash, &a.FaviconHash, &a.CertIssuer, &a.CertSANs, &a.CertIssues, &a.CertNotAfter, &online, &starred, &ignored, &a.TestStatus, &a.Notes, &a.DanglingCNAME, &a.Screenshot, &a.PrevScreenshot, &a.PageClues, &a.TextDigest, &a.UpdatedBy, &a.FirstSeenAt, &a.LastSeenAt, &a.MissCount, &dormant, &a.LastResolvedAt, &a.PendingTitle, &a.PendingDOMHash, &a.AssetTier, &a.EdgeCategory, &a.EdgeScore, &a.EdgeReason, &a.ServiceState, &a.RiskTags, &isExternalVPN, &a.GatewayHost, &hasPassword, &a.Banner, &a.ManualCategory, &a.ManualTier, &proxyDefault, &effectiveOnline, &a.Sources)
	a.IsCDN = isCDN == 1
	a.Online = online == 1
	a.Starred = starred == 1
	a.Ignored = ignored == 1
	a.Dormant = dormant == 1
	a.IsExternalVPN = isExternalVPN == 1
	a.HasPassword = hasPassword == 1
	a.ProxyDefault = proxyDefault == 1
	a.EffectiveOnline = effectiveOnline == 1
	return a, err
}

func (s *Store) GetAssetsByTarget(targetID int64) ([]model.Asset, error) {
	query := `SELECT ` + assetColumns + ` FROM assets`
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		rows, err = s.db.Query(query+` WHERE target_id = ? ORDER BY starred DESC, online DESC, host ASC`, targetID)
	} else {
		rows, err = s.db.Query(query + ` ORDER BY starred DESC, online DESC, last_seen_at DESC`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.Asset
	for rows.Next() {
		a, err := scanAssetRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, nil
}

func (s *Store) GetAssetByID(id int64) (*model.Asset, error) {
	row := s.db.QueryRow(`SELECT `+assetColumns+` FROM assets WHERE id = ?`, id)
	a, err := scanAssetRow(row)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Store) ToggleAssetIgnore(id int64) (bool, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var cur int
	if err := tx.QueryRow(`SELECT ignored FROM assets WHERE id = ?`, id).Scan(&cur); err != nil {
		return false, err
	}
	if cur == 0 {
		if _, err := tx.Exec(`UPDATE assets SET ignored = 1, effective_online = 0 WHERE id = ?`, id); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}
	if _, err := tx.Exec(`UPDATE assets SET ignored = 0, effective_online = CASE WHEN online = 1 AND COALESCE(service_state,'') IN ('live','auth','banner') AND COALESCE(is_external_vpn, 0) = 0 THEN 1 ELSE 0 END WHERE id = ?`, id); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

func (s *Store) UpdateAssetNotes(id int64, notes string) error {
	res, err := s.wdb.Exec(`UPDATE assets SET notes = ? WHERE id = ?`, notes, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// UpdateAssetPageClues persists deep JS clues and optional updated risk tags on an asset.
func (s *Store) UpdateAssetPageClues(id int64, pageClues, riskTags string) error {
	res, err := s.wdb.Exec(`UPDATE assets SET page_clues = ?, risk_tags = ? WHERE id = ?`, pageClues, riskTags, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) UpdateAssetTestStatus(id int64, testStatus string, notes *string) error {
	var (
		res sql.Result
		err error
	)
	if notes != nil {
		res, err = s.wdb.Exec(`UPDATE assets SET test_status = ?, notes = ? WHERE id = ?`, testStatus, *notes, id)
	} else {
		res, err = s.wdb.Exec(`UPDATE assets SET test_status = ? WHERE id = ?`, testStatus, id)
	}
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// MarkHostsRetest transitions tested_safe assets to retest when substantive changes occur.
func (s *Store) MarkHostsRetest(targetID int64, hosts []string) (int64, error) {
	if len(hosts) == 0 {
		return 0, nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`UPDATE assets SET test_status = 'retest' WHERE target_id = ? AND host = ? AND test_status = 'tested_safe'`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	var total int64
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		res, err := stmt.Exec(targetID, h)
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

// BatchAssetUpdate defines an atomic multi-asset metadata update applied inside one transaction.
type BatchAssetUpdate struct {
	TestStatus *string `json:"test_status"`
	Notes      *string `json:"notes"`
	NotesMode  string  `json:"notes_mode"` // "replace" (default) | "append" | "clear"
	Starred    *bool   `json:"starred"`
	Ignored    *bool   `json:"ignored"`
	Operator   string  `json:"-"`
}

// SetAssetUpdatedBy records who last mutated an asset's metadata (lightweight collaborator marker).
func (s *Store) SetAssetUpdatedBy(id int64, operator string) {
	op := strings.TrimSpace(operator)
	if op == "" {
		return
	}
	_, _ = s.wdb.Exec(`UPDATE assets SET updated_by = ? WHERE id = ?`, op, id)
}

// PivotAssets finds assets across all targets sharing an IP, CNAME, Favicon Hash, or TLS SAN.
func (s *Store) PivotAssets(field, value string, limit int) ([]model.Asset, map[int64]string, error) {
	val := strings.TrimSpace(value)
	if val == "" {
		return []model.Asset{}, map[int64]string{}, nil
	}
	if limit <= 0 || limit > 100 {
		limit = 60
	}
	var rows *sql.Rows
	var err error
	likeVal := "%" + escapeLike(val) + "%"
	switch field {
	case "favicon":
		rows, err = s.db.Query(`SELECT `+assetColumns+` FROM assets WHERE favicon_hash = ? ORDER BY effective_online DESC, starred DESC, host ASC LIMIT ?`, val, limit)
	case "ip":
		rows, err = s.db.Query(`SELECT `+assetColumns+` FROM assets WHERE ips = ? OR ips LIKE ? ESCAPE '\' ORDER BY effective_online DESC, starred DESC, host ASC LIMIT ?`, val, likeVal, limit)
	case "cname":
		rows, err = s.db.Query(`SELECT `+assetColumns+` FROM assets WHERE LOWER(cname) = LOWER(?) OR LOWER(cname) LIKE LOWER(?) ESCAPE '\' ORDER BY effective_online DESC, starred DESC, host ASC LIMIT ?`, val, likeVal, limit)
	case "san":
		rows, err = s.db.Query(`SELECT `+assetColumns+` FROM assets WHERE LOWER(cert_sans) LIKE LOWER(?) ESCAPE '\' ORDER BY effective_online DESC, starred DESC, host ASC LIMIT ?`, likeVal, limit)
	default:
		return nil, nil, fmt.Errorf("不支持的关联字段: %s", field)
	}
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	list := make([]model.Asset, 0)
	for rows.Next() {
		a, scanErr := scanAssetRow(rows)
		if scanErr != nil {
			return nil, nil, scanErr
		}
		list = append(list, a)
	}
	targetNames := map[int64]string{}
	if ts, tErr := s.ListTargets(); tErr == nil {
		for _, t := range ts {
			targetNames[t.ID] = t.Name
		}
	}
	return list, targetNames, rows.Err()
}

// BatchUpdateAssets applies metadata updates to up to 2,000 deduplicated asset IDs in a single transaction.
func (s *Store) BatchUpdateAssets(ids []int64, req BatchAssetUpdate) (int64, error) {
	seen := make(map[int64]struct{}, len(ids))
	clean := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
		if len(clean) >= 2000 {
			break
		}
	}
	if len(clean) == 0 {
		return 0, nil
	}
	setClauses := make([]string, 0, 5)
	args := make([]any, 0, 6)
	if req.TestStatus != nil {
		setClauses = append(setClauses, `test_status = ?`)
		args = append(args, *req.TestStatus)
	}
	if req.Starred != nil {
		setClauses = append(setClauses, `starred = ?`)
		args = append(args, boolToInt(*req.Starred))
	}
	if req.Ignored != nil {
		if *req.Ignored {
			setClauses = append(setClauses, `ignored = 1`, `effective_online = 0`)
		} else {
			setClauses = append(setClauses, `ignored = 0`, `effective_online = CASE WHEN online = 1 AND service_state IN ('live','auth','banner') THEN 1 ELSE 0 END`)
		}
	}
	switch req.NotesMode {
	case "clear":
		setClauses = append(setClauses, `notes = ''`)
	case "append":
		if req.Notes != nil && strings.TrimSpace(*req.Notes) != "" {
			n := strings.TrimSpace(*req.Notes)
			setClauses = append(setClauses, `notes = CASE WHEN TRIM(COALESCE(notes,'')) = '' THEN ? ELSE notes || char(10) || ? END`)
			args = append(args, n, n)
		}
	case "", "replace":
		if req.Notes != nil {
			setClauses = append(setClauses, `notes = ?`)
			args = append(args, strings.TrimSpace(*req.Notes))
		}
	}
	if op := strings.TrimSpace(req.Operator); op != "" {
		setClauses = append(setClauses, `updated_by = ?`)
		args = append(args, op)
	}
	if len(setClauses) == 0 {
		return 0, nil
	}

	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var total int64
	const chunkSize = 400
	for start := 0; start < len(clean); start += chunkSize {
		end := start + chunkSize
		if end > len(clean) {
			end = len(clean)
		}
		chunk := clean[start:end]
		ph := make([]string, len(chunk))
		qArgs := make([]any, 0, len(args)+len(chunk))
		qArgs = append(qArgs, args...)
		for i, id := range chunk {
			ph[i] = "?"
			qArgs = append(qArgs, id)
		}
		query := `UPDATE assets SET ` + strings.Join(setClauses, ", ") + ` WHERE id IN (` + strings.Join(ph, ",") + `)`
		res, err := tx.Exec(query, qArgs...)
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

func (s *Store) GlobalSearchAssets(q string, limit int) ([]model.Asset, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	q = strings.TrimSpace(q)
	if q == "" {
		return []model.Asset{}, nil
	}

	if whereSQL, whereArgs, ok := buildStructuredAssetSearch(q); ok {
		querySQL := `SELECT ` + assetColumns + ` FROM assets a WHERE ` + whereSQL + ` ORDER BY a.online DESC, a.starred DESC, a.edge_score DESC, a.host ASC LIMIT ?`
		whereArgs = append(whereArgs, limit)
		rows, err := s.db.Query(querySQL, whereArgs...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var list []model.Asset
		for rows.Next() {
			a, scanErr := scanAssetRow(rows)
			if scanErr != nil {
				return nil, scanErr
			}
			list = append(list, a)
		}
		return list, rows.Err()
	}

	prefixLike := escapeLike(q) + "%"

	if s.hasFTS5 && len([]rune(q)) >= 3 {
		ftsQuery := `"` + strings.ReplaceAll(q, `"`, `""`) + `"`
		rows, err := s.db.Query(`
			SELECT `+assetColumns+`
			FROM assets
			WHERE id IN (SELECT rowid FROM assets_fts WHERE assets_fts MATCH ?)
			ORDER BY CASE WHEN host = ? THEN 0 WHEN host LIKE ? ESCAPE '\' THEN 1 ELSE 2 END, online DESC, starred DESC, host ASC
			LIMIT ?
		`, ftsQuery, q, prefixLike, limit)
		if err == nil {
			defer rows.Close()
			var list []model.Asset
			for rows.Next() {
				a, scanErr := scanAssetRow(rows)
				if scanErr != nil {
					return nil, scanErr
				}
				list = append(list, a)
			}
			if rows.Err() == nil {
				return list, nil
			}
		}
	}

	like := "%" + escapeLike(q) + "%"
	rows, err := s.db.Query(`
		SELECT `+assetColumns+`
		FROM assets
		WHERE host LIKE ? ESCAPE '\' OR title LIKE ? ESCAPE '\' OR ips LIKE ? ESCAPE '\' OR notes LIKE ? ESCAPE '\'
		ORDER BY CASE WHEN host = ? THEN 0 WHEN host LIKE ? ESCAPE '\' THEN 1 ELSE 2 END, online DESC, starred DESC, host ASC
		LIMIT ?
	`, like, like, like, like, q, prefixLike, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []model.Asset
	for rows.Next() {
		a, err := scanAssetRow(rows)
		if err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, nil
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
	_, err := s.wdb.Exec(`UPDATE assets SET starred = ? WHERE id = ?`, next, id)
	return next == 1, err
}

func (s *Store) UpdateAssetScreenshot(id int64, path string) error {
	_, err := s.wdb.Exec(`
		UPDATE assets SET
			prev_screenshot = CASE WHEN screenshot != '' AND screenshot != ? THEN screenshot ELSE prev_screenshot END,
			screenshot = ?
		WHERE id = ?`, path, path, id)
	return err
}

// UpdateAssetScreenshotWithPrev updates screenshot and explicitly records prevPath when rotated.
func (s *Store) UpdateAssetScreenshotWithPrev(id int64, path, prevPath string) error {
	if prevPath != "" {
		_, err := s.wdb.Exec(`UPDATE assets SET prev_screenshot = ?, screenshot = ? WHERE id = ?`, prevPath, path, id)
		return err
	}
	return s.UpdateAssetScreenshot(id, path)
}

func (s *Store) UpdateAssetScreenshotByHost(targetID int64, host, path string) error {
	_, err := s.wdb.Exec(`
		UPDATE assets SET
			prev_screenshot = CASE WHEN screenshot != '' AND screenshot != ? THEN screenshot ELSE prev_screenshot END,
			screenshot = ?
		WHERE target_id = ? AND host = ?`, path, path, targetID, host)
	return err
}

func (s *Store) UpdateAssetScreenshotByHostWithPrev(targetID int64, host, path, prevPath string) error {
	if prevPath != "" {
		_, err := s.wdb.Exec(`UPDATE assets SET prev_screenshot = ?, screenshot = ? WHERE target_id = ? AND host = ?`, prevPath, path, targetID, host)
		return err
	}
	return s.UpdateAssetScreenshotByHost(targetID, host, path)
}

func (s *Store) UpsertAsset(a *model.Asset) error {
	// Invariant: never lose manual classification; recompute derived tier/category consistently.
	var mc, mt string
	_ = s.db.QueryRow(`SELECT COALESCE(manual_category,''), COALESCE(manual_tier,'') FROM assets WHERE target_id = ? AND host = ?`, a.TargetID, a.Host).Scan(&mc, &mt)
	if mc != "" && a.ManualCategory == "" {
		a.ManualCategory = mc
	}
	if mt != "" && a.ManualTier == "" {
		a.ManualTier = mt
	}
	if edgeBatchClassifier != nil || edgeClassifier != nil {
		l := []model.Asset{*a}
		applyBatchClassifier(l)
		*a = l[0]
	}
	_, err := s.wdb.Exec(`
		INSERT INTO assets (target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, dangling_cname, first_seen_at, last_seen_at, asset_tier, edge_category, edge_score, edge_reason, service_state, risk_tags, is_external_vpn, gateway_host, has_password, banner, manual_category, manual_tier, proxy_default, effective_online, sources, page_clues, text_digest)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, host) DO UPDATE SET
			ips = CASE WHEN excluded.ips != '' THEN excluded.ips ELSE assets.ips END,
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
			last_seen_at = CASE WHEN excluded.online = 1 THEN excluded.last_seen_at ELSE COALESCE(assets.last_seen_at, excluded.last_seen_at) END,
			asset_tier = excluded.asset_tier,
			edge_category = excluded.edge_category,
			edge_score = excluded.edge_score,
			edge_reason = excluded.edge_reason,
			service_state = excluded.service_state,
			risk_tags = excluded.risk_tags,
			is_external_vpn = excluded.is_external_vpn,
			gateway_host = excluded.gateway_host,
			has_password = excluded.has_password,
			banner = excluded.banner,
			proxy_default = excluded.proxy_default,
			effective_online = CASE WHEN assets.ignored = 1 THEN 0 ELSE excluded.effective_online END,
			manual_category = CASE WHEN excluded.manual_category != '' OR assets.manual_category = '' THEN excluded.manual_category ELSE assets.manual_category END,
			manual_tier = CASE WHEN excluded.manual_tier != '' OR assets.manual_tier = '' THEN excluded.manual_tier ELSE assets.manual_tier END,
			sources = CASE WHEN excluded.sources != '' THEN excluded.sources ELSE assets.sources END,
			page_clues = CASE WHEN excluded.page_clues != '' THEN excluded.page_clues ELSE assets.page_clues END,
			text_digest = CASE WHEN excluded.text_digest != '' THEN excluded.text_digest ELSE assets.text_digest END
	`, assetInsertArgs(a)...)
	return err
}

// SaveScanBatch persists all probed assets and diff events in a single SQLite transaction.
func (s *Store) SaveScanBatch(targetID int64, assets []model.Asset, events []model.AssetEvent, scanTime time.Time) error {
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var targetExists int
	if err := tx.QueryRow(`SELECT 1 FROM targets WHERE id = ?`, targetID).Scan(&targetExists); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTargetNotFound
		}
		return err
	}

	manualMap := make(map[string][2]string)
	srcMap := make(map[string]string)
	if mrows, mErr := tx.Query(`SELECT host, COALESCE(manual_category,''), COALESCE(manual_tier,''), COALESCE(sources,'') FROM assets WHERE target_id = ?`, targetID); mErr == nil {
		for mrows.Next() {
			var h, mc, mt, src string
			if mrows.Scan(&h, &mc, &mt, &src) == nil {
				if mc != "" || mt != "" {
					manualMap[h] = [2]string{mc, mt}
				}
				if src != "" {
					srcMap[h] = src
				}
			}
		}
		mrows.Close()
	}
	for i := range assets {
		a := &assets[i]
		if mm, ok := manualMap[a.Host]; ok {
			if a.ManualCategory == "" && mm[0] != "" {
				a.ManualCategory = mm[0]
			}
			if a.ManualTier == "" && mm[1] != "" {
				a.ManualTier = mm[1]
			}
		}
		a.Sources = MergeSources(a.Sources, srcMap[a.Host])
	}

	for i := range assets {
		a := &assets[i]
		if a.WildcardZone == "" && a.ServiceState != model.ServiceStateWildcard {
			continue
		}
		if _, err := tx.Exec(`UPDATE assets SET service_state = ?, effective_online = 0, is_external_vpn = 0 WHERE target_id = ? AND host = ?`,
			model.ServiceStateWildcard, targetID, a.Host); err != nil {
			return err
		}
	}

	upsertList := make([]model.Asset, 0, len(assets))
	for i := range assets {
		if assets[i].WildcardZone == "" && assets[i].ServiceState != model.ServiceStateWildcard {
			upsertList = append(upsertList, assets[i])
		}
	}
	if len(upsertList) > 0 {
		applyBatchClassifier(upsertList)
	}

	assetStmt, err := tx.Prepare(`
		INSERT INTO assets (target_id, host, ips, cname, txt_records, is_cdn, scheme, status_code, title, server, tech_stack, content_length, dom_hash, favicon_hash, cert_issuer, cert_sans, cert_issues, cert_not_after, online, dangling_cname, first_seen_at, last_seen_at, asset_tier, edge_category, edge_score, edge_reason, service_state, risk_tags, is_external_vpn, gateway_host, has_password, banner, manual_category, manual_tier, proxy_default, effective_online, sources, page_clues, text_digest, miss_count, dormant, last_resolved_at, pending_title, pending_dom_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_id, host) DO UPDATE SET
			ips = CASE WHEN excluded.ips != '' THEN excluded.ips ELSE assets.ips END, cname = excluded.cname, txt_records = excluded.txt_records,
			is_cdn = excluded.is_cdn, scheme = excluded.scheme, status_code = excluded.status_code,
			title = excluded.title, server = excluded.server, tech_stack = excluded.tech_stack,
			content_length = excluded.content_length, dom_hash = excluded.dom_hash, favicon_hash = excluded.favicon_hash,
			cert_issuer = excluded.cert_issuer, cert_sans = excluded.cert_sans, cert_issues = excluded.cert_issues,
			cert_not_after = excluded.cert_not_after, online = excluded.online, dangling_cname = excluded.dangling_cname,
			last_seen_at = CASE WHEN excluded.online = 1 THEN excluded.last_seen_at ELSE COALESCE(assets.last_seen_at, excluded.last_seen_at) END,
			asset_tier = excluded.asset_tier, edge_category = excluded.edge_category,
			edge_score = excluded.edge_score, edge_reason = excluded.edge_reason,
			service_state = excluded.service_state, risk_tags = excluded.risk_tags,
			is_external_vpn = excluded.is_external_vpn, gateway_host = excluded.gateway_host,
			has_password = excluded.has_password, banner = excluded.banner,
			proxy_default = excluded.proxy_default, effective_online = CASE WHEN assets.ignored = 1 THEN 0 ELSE excluded.effective_online END,
			manual_category = CASE WHEN excluded.manual_category != '' OR assets.manual_category = '' THEN excluded.manual_category ELSE assets.manual_category END,
			manual_tier = CASE WHEN excluded.manual_tier != '' OR assets.manual_tier = '' THEN excluded.manual_tier ELSE assets.manual_tier END,
			miss_count = CASE WHEN excluded.miss_count < 0 THEN assets.miss_count ELSE excluded.miss_count END,
			dormant = excluded.dormant,
			last_resolved_at = COALESCE(excluded.last_resolved_at, assets.last_resolved_at),
			pending_title = excluded.pending_title,
			pending_dom_hash = excluded.pending_dom_hash,
			sources = CASE WHEN excluded.sources != '' THEN excluded.sources ELSE assets.sources END,
			page_clues = CASE WHEN excluded.page_clues != '' THEN excluded.page_clues ELSE assets.page_clues END,
			text_digest = CASE WHEN excluded.text_digest != '' THEN excluded.text_digest ELSE assets.text_digest END
	`)
	if err != nil {
		return err
	}
	defer assetStmt.Close()

	for i := range upsertList {
		a := &upsertList[i]
		missCount := a.MissCount
		if a.SkipProbe {
			missCount = -1
		}
		args := append(assetInsertArgs(a), missCount, boolToInt(a.Dormant), dbTimePtr(a.LastResolvedAt), a.PendingTitle, a.PendingDOMHash)
		if _, err := assetStmt.Exec(args...); err != nil {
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
			if _, err := evStmt.Exec(e.TargetID, e.Host, string(e.EventType), e.Severity, e.OldValue, e.NewValue, e.Summary, dbTimeOrNow(e.CreatedAt)); err != nil {
				return err
			}
		}
	}

	if _, err := tx.Exec(`UPDATE targets SET last_scan_at = ? WHERE id = ?`, dbTimeOrNow(scanTime), targetID); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetTargetBaseline clears change history and marks target for a fresh baseline scan
// on the next run while preserving assets' starred/notes/test_status/ignored metadata.
func (s *Store) ResetTargetBaseline(targetID int64) (int64, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM asset_events WHERE target_id = ?`, targetID)
	if err != nil {
		return 0, err
	}
	deleted, _ := res.RowsAffected()
	if _, err := tx.Exec(`UPDATE targets SET last_scan_at = NULL, scan_seq = 0 WHERE id = ?`, targetID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`UPDATE assets SET pending_title = '', pending_dom_hash = '', miss_count = 0 WHERE target_id = ?`, targetID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM seen_hosts WHERE target_id = ?`, targetID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM watchlist_hits WHERE target_id = ?`, targetID); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM watchlist_probe_log WHERE target_id = ?`, targetID); err != nil {
		return 0, err
	}
	return deleted, tx.Commit()
}

// PurgeLegacyOfflineEvents removes the ASSET_OFFLINE events written by the
// pre-fix binary (summary wording "原状态码 N") together with the legacy
// restore events ("HTTP ..." NewValue format) that directly answer them.
// Modern recovery events ("https [200] ...") are never deleted by this purge.
func (s *Store) PurgeLegacyOfflineEvents() (int64, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	legacyOffTimes := map[string][]time.Time{}
	orows, err := tx.Query(`SELECT host, created_at FROM asset_events WHERE event_type='ASSET_OFFLINE' AND summary LIKE '%原状态码%'`)
	if err != nil {
		return 0, err
	}
	for orows.Next() {
		var h string
		var t time.Time
		if err := orows.Scan(&h, &t); err != nil {
			orows.Close()
			return 0, err
		}
		legacyOffTimes[h] = append(legacyOffTimes[h], t)
	}
	orows.Close()

	nrows, err := tx.Query(`SELECT id, host, created_at, COALESCE(new_value,'') FROM asset_events WHERE event_type='ASSET_ONLINE'`)
	if err != nil {
		return 0, err
	}
	var onlineIDs []int64
	for nrows.Next() {
		var id int64
		var h, newValue string
		var t time.Time
		if err := nrows.Scan(&id, &h, &t, &newValue); err != nil {
			nrows.Close()
			return 0, err
		}

		if !strings.HasPrefix(newValue, "HTTP ") {
			continue
		}

		for _, ot := range legacyOffTimes[h] {
			if !ot.After(t) && t.Sub(ot) <= 72*time.Hour {
				onlineIDs = append(onlineIDs, id)
				break
			}
		}
	}
	nrows.Close()

	delOnline := 0
	for _, id := range onlineIDs {
		res, err := tx.Exec(`DELETE FROM asset_events WHERE id = ?`, id)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err == nil {
			delOnline += int(n)
		}
	}

	res, err := tx.Exec(`DELETE FROM asset_events WHERE event_type='ASSET_OFFLINE' AND summary LIKE '%原状态码%'`)
	if err != nil {
		return 0, err
	}
	offline, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return int64(delOnline) + offline, nil
}

// CleanupOfflineAssets removes offline (and non-starred, non-ignored) assets whose last time
// they were actually seen online (last_seen_at) is before the cutoff. last_resolved_at is NOT
// used here because DNS can keep resolving to an unreachable placeholder IP for months.
// If days <= 0 it removes all confirmed-offline (online = 0 AND service_state != 'wildcard') non-starred non-ignored assets.
func (s *Store) CleanupOfflineAssets(targetID int64, days int) (int64, error) {

	cond := `online = 0 AND starred = 0 AND ignored = 0 AND COALESCE(service_state, '') NOT IN ('wildcard')`
	var args []any
	if targetID > 0 {
		cond += ` AND target_id = ?`
		args = append(args, targetID)
	}
	if days > 0 {
		cutoff := time.Now().AddDate(0, 0, -days)
		cond += ` AND last_seen_at < ?`
		args = append(args, dbTime(cutoff))
	}

	res, err := s.wdb.Exec(`DELETE FROM assets WHERE `+cond, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CleanupHistoricalNoise purges historical Fake-IP IP_CHANGE events and ghost Fake-IP assets once.
func (s *Store) CleanupHistoricalNoise() (int64, int64) {
	evRes, _ := s.wdb.Exec(`
		DELETE FROM asset_events WHERE event_type = 'IP_CHANGE' AND (
			old_value LIKE '127.%' OR new_value LIKE '127.%' OR
			old_value LIKE '198.18.%' OR new_value LIKE '198.18.%' OR
			old_value LIKE '198.19.%' OR new_value LIKE '198.19.%'
		)
	`)

	_, _ = s.wdb.Exec(`DELETE FROM asset_events WHERE (event_type = 'ASSET_OFFLINE' OR event_type = 'ASSET_ONLINE') AND host IN (SELECT host FROM assets WHERE ips LIKE '127.%')`)
	var evDeleted int64
	if evRes != nil {
		evDeleted, _ = evRes.RowsAffected()
	}
	assetRes, _ := s.wdb.Exec(`DELETE FROM assets WHERE ips != '' AND (ips LIKE '127.%' OR ips LIKE '198.18.%' OR ips LIKE '198.19.%')`)
	var assetDeleted int64
	if assetRes != nil {
		assetDeleted, _ = assetRes.RowsAffected()
	}
	return evDeleted, assetDeleted
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func assetInsertArgs(a *model.Asset) []any {
	return []any{
		a.TargetID, a.Host, a.IPs, a.CNAME, a.TXTRecords, boolToInt(a.IsCDN), a.Scheme, a.StatusCode,
		a.Title, a.Server, a.TechStack, a.ContentLength, a.DOMHash, a.FaviconHash,
		a.CertIssuer, a.CertSANs, a.CertIssues, dbTimePtr(a.CertNotAfter), boolToInt(a.Online), a.DanglingCNAME,
		dbTimeOrNow(a.FirstSeenAt), dbTimeOrNow(a.LastSeenAt),
		a.AssetTier, a.EdgeCategory, a.EdgeScore, a.EdgeReason,
		a.ServiceState, a.RiskTags, boolToInt(a.IsExternalVPN), a.GatewayHost, boolToInt(a.HasPassword),
		a.Banner, a.ManualCategory, a.ManualTier, boolToInt(a.ProxyDefault), boolToInt(a.EffectiveOnline), a.Sources, a.PageClues, a.TextDigest,
	}
}

// CleanupFakeIPAssets removes offline ghost assets that were falsely recorded due to TUN Fake-IP (127.255.x.x / 198.18.x.x).
func (s *Store) CleanupFakeIPAssets() (int64, error) {
	res, err := s.wdb.Exec(`DELETE FROM assets WHERE ips LIKE '127.%' OR ips LIKE '198.18.%' OR ips LIKE '198.19.%'`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// MergeSources returns a sorted, deduplicated comma-joined union of two source lists.
func MergeSources(a, b string) string {
	seen := map[string]bool{}
	var out []string
	for _, part := range []string{a, b} {
		for _, s := range strings.Split(part, ",") {
			s = strings.TrimSpace(s)
			if s != "" && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	if len(out) == 0 {
		return ""
	}
	// Keep deterministic order without importing sort at call sites repeatedly
	sortStrings(out)
	return strings.Join(out, ",")
}

func sortStrings(in []string) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && in[j] < in[j-1]; j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

// CleanupOrphanAssets deletes assets whose target_id no longer exists in targets
// (historical legacy bug wrote target_id=0 rows that are never rescanned or owned).
func (s *Store) CleanupOrphanAssets() (int64, error) {
	_, _ = s.wdb.Exec(`DELETE FROM seen_hosts WHERE target_id NOT IN (SELECT id FROM targets)`)
	res, err := s.wdb.Exec(`DELETE FROM assets WHERE target_id NOT IN (SELECT id FROM targets)`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CleanupDomainParkingAssets removes historical domain-parking mirror placeholder rows
// whose title marks a domain-for-sale page and which share one page signature across >= 8 hosts.
func (s *Store) CleanupDomainParkingAssets() (int64, error) {
	// Remove only non-starred, non-annotated parking rows on targets with wildcard parking
	res, err := s.wdb.Exec(`
		DELETE FROM assets WHERE starred = 0 AND COALESCE(notes,'') = '' AND COALESCE(manual_category,'') = '' AND (
			LOWER(title) LIKE '%域名可以转让%' OR LOWER(title) LIKE '%domain for sale%' OR
			LOWER(title) LIKE '%buy this domain%'
		) AND target_id IN (
			SELECT target_id FROM assets GROUP BY target_id, title HAVING COUNT(*) >= 8
		)`)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
