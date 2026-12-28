package store

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

func (s *Store) GetPluginConfig() plugin.Config {
	return NormalizePluginConfig(s.loadPluginConfigRaw())
}

func (s *Store) loadPluginConfigRaw() (string, plugin.Config) {
	var raw string
	cfg := plugin.Config{
		EnableExtraPorts:    true,
		PortScanLevel:       "standard",
		PortScanHostLimit:   120,
		PortVhostLimit:      24,
		EnableUARecheck:     true,
		AutoScreenshot:      true,
		DailyDigestHour:     9,
		QuietHoursStart:     -1,
		QuietHoursEnd:       8,
		WebhookMinSeverity:  "info",
		DormantAfterMisses:  6,
		AIScanSummary:       true,
		PassiveTimeoutSec:   30,
		SubfinderTimeoutSec: 90,
		FofaMaxPages:        6,
		PortDiscoveryLimit:  500,
		PermutationLimit:    600,
	}
	if err := s.db.QueryRow(`SELECT value FROM settings WHERE key = 'plugin_config'`).Scan(&raw); err == nil {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	return raw, cfg
}

// NormalizePluginConfig clamps and fills defaults for plugin settings (used by store and API).
func NormalizePluginConfig(raw string, cfg plugin.Config) plugin.Config {
	_ = raw
	if cfg.PortScanLevel != "extended" {
		cfg.PortScanLevel = "standard"
	}
	if cfg.PortScanHostLimit <= 0 {
		cfg.PortScanHostLimit = 120
	}
	if cfg.PortVhostLimit <= 0 {
		cfg.PortVhostLimit = 24
	}
	if cfg.PortVhostLimit > 32 {
		cfg.PortVhostLimit = 32
	}
	if cfg.DormantAfterMisses <= 0 {
		cfg.DormantAfterMisses = 6
	}
	if cfg.WebhookMinSeverity == "" {
		cfg.WebhookMinSeverity = "info"
	}
	if cfg.QuietHoursStart < -1 || cfg.QuietHoursStart > 23 {
		cfg.QuietHoursStart = -1
	}
	if cfg.QuietHoursEnd < 0 || cfg.QuietHoursEnd > 23 {
		cfg.QuietHoursEnd = 8
	}
	if cfg.PassiveTimeoutSec <= 0 {
		cfg.PassiveTimeoutSec = 30
	}
	if cfg.SubfinderTimeoutSec <= 0 {
		cfg.SubfinderTimeoutSec = 90
	}
	if cfg.SubfinderTimeoutSec < 30 {
		cfg.SubfinderTimeoutSec = 30
	}
	if cfg.FofaMaxPages <= 0 {
		cfg.FofaMaxPages = 6
	}
	if cfg.FofaMaxPages > 20 {
		cfg.FofaMaxPages = 20
	}
	if cfg.PortDiscoveryLimit <= 0 {
		cfg.PortDiscoveryLimit = 500
	}
	if cfg.PermutationLimit <= 0 {
		cfg.PermutationLimit = 600
	}
	if cfg.PermutationLimit > 3000 {
		cfg.PermutationLimit = 3000
	}
	if cfg.PortDiscoveryLimit > 2000 {
		cfg.PortDiscoveryLimit = 2000
	}
	return cfg
}

func (s *Store) GetSetting(key string) string {
	var val string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&val)
	return val
}

func (s *Store) SetSetting(key, value string) error {
	_, err := s.wdb.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// GetScanSeq atomically increments and returns the target's scan sequence number.
func (s *Store) GetScanSeq(targetID int64) int {
	var seq int
	if err := s.wdb.QueryRow(`UPDATE targets SET scan_seq = COALESCE(scan_seq, 0) + 1 WHERE id = ? RETURNING scan_seq`, targetID).Scan(&seq); err != nil {
		return 1
	}
	return seq
}

// MaskedSecretPlaceholder is returned by GET /api/settings instead of real secret
// values. Sending it back (or empty string) in PUT /api/settings keeps the saved secret.
const MaskedSecretPlaceholder = "__ZORVYN_SECRET_KEPT__"

// RedactPluginConfig returns a redacted map of cfg for API responses:
// secret values are returned as "" while boolean "<field>_configured" flags tell
// the UI whether a secret is already stored (send "" or placeholder to keep it).
func RedactPluginConfig(cfg plugin.Config) map[string]any {
	raw, _ := json.Marshal(cfg)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	mark := func(key string, val string) {
		has := strings.TrimSpace(val) != ""
		m[key] = ""
		m[key+"_configured"] = has
	}
	mark("fofa_key", cfg.FofaKey)
	mark("hunter_key", cfg.HunterKey)
	mark("quake_key", cfg.QuakeKey)
	mark("otx_key", cfg.OTXKey)
	mark("ai_api_key", cfg.AIAPIKey)
	mark("digest_webhook_secret", cfg.DigestWebhookSecret)
	if sp := strings.TrimSpace(cfg.SourceProxy); sp != "" {
		rawProxy := sp
		if !strings.Contains(rawProxy, "://") {
			rawProxy = "http://" + rawProxy
		}
		if u, err := url.Parse(rawProxy); err == nil && u.User != nil {
			if _, hasPass := u.User.Password(); hasPass {
				u.User = url.UserPassword(u.User.Username(), "***")
				m["source_proxy"] = u.String()
				m["source_proxy_pass_configured"] = true
			}
		}
	}
	return m
}

// MergePluginConfigSecrets overlays user-submitted cfg onto existing saved config,
// preserving stored secrets when the caller sent empty or the redacted placeholder.
func MergePluginConfigSecrets(saved *plugin.Config, incoming *plugin.Config) {
	keep := func(in *string, old string) {
		v := strings.TrimSpace(*in)
		if v == "" || v == MaskedSecretPlaceholder {
			*in = old
		}
	}
	keep(&incoming.FofaKey, saved.FofaKey)
	keep(&incoming.HunterKey, saved.HunterKey)
	keep(&incoming.QuakeKey, saved.QuakeKey)
	keep(&incoming.OTXKey, saved.OTXKey)
	keep(&incoming.AIAPIKey, saved.AIAPIKey)
	keep(&incoming.DigestWebhookSecret, saved.DigestWebhookSecret)
	// Preserve embedded source_proxy password if the client sent back the redacted placeholder "***".
	if sp := strings.TrimSpace(incoming.SourceProxy); sp != "" && strings.Contains(sp, ":***@") && strings.TrimSpace(saved.SourceProxy) != "" {
		inRaw, svRaw := sp, strings.TrimSpace(saved.SourceProxy)
		if !strings.Contains(inRaw, "://") {
			inRaw = "http://" + inRaw
		}
		if !strings.Contains(svRaw, "://") {
			svRaw = "http://" + svRaw
		}
		if iu, err1 := url.Parse(inRaw); err1 == nil && iu.User != nil {
			if p, ok := iu.User.Password(); ok && p == "***" {
				if su, err2 := url.Parse(svRaw); err2 == nil && su.User != nil && strings.EqualFold(iu.Host, su.Host) && iu.User.Username() == su.User.Username() {
					if spass, ok2 := su.User.Password(); ok2 {
						iu.User = url.UserPassword(iu.User.Username(), spass)
						incoming.SourceProxy = iu.String()
					}
				}
			}
		}
	}
}

func (s *Store) SavePluginConfig(cfg plugin.Config) error {
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	_, err = s.wdb.Exec(`INSERT INTO settings (key, value) VALUES ('plugin_config', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, string(b))
	return err
}

// ValidateRootDomain validates and normalizes a target root domain.
// Only bare DNS names (e.g. "example.edu.cn", "sub.example.org") are accepted:
// no URL scheme, no path/port, no IP address, at least one dot, valid label chars.
func ValidateRootDomain(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", fmt.Errorf("根域名不能为空")
	}
	if strings.Contains(s, "://") || strings.ContainsAny(s, "/@: \t\r\n?#") {
		return "", fmt.Errorf("根域名必须是纯域名（如 example.edu.cn），不能包含协议头、端口、路径或空格")
	}
	if ip := parseIPLiteral(s); ip {
		return "", fmt.Errorf("根域名不能是 IP 地址，请填写域名")
	}
	if len(s) > 253 || !strings.Contains(s, ".") {
		return "", fmt.Errorf("根域名格式不正确（需形如 example.edu.cn 的域名）")
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("根域名标签 %q 不合法", label)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", fmt.Errorf("根域名包含非法字符 %q", string(c))
			}
		}
	}
	return s, nil
}

func parseIPLiteral(s string) bool {

	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		n := 0
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
			n = n*10 + int(p[i]-'0')
		}
		if n > 255 {
			return false
		}
	}
	return true
}

func (s *Store) CreateTarget(t *model.Target) error {
	dom, err := ValidateRootDomain(t.RootDomain)
	if err != nil {
		return err
	}
	t.RootDomain = dom
	if t.IntervalHours <= 0 {
		t.IntervalHours = 24
	}
	if t.Category == "" {
		t.Category = "general"
	}
	now := time.Now()
	res, err := s.wdb.Exec(
		`INSERT INTO targets (name, root_domain, group_name, category, edu_type, edu_vulns, exclude_list, interval_hours, webhook_url, webhook_secret, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		t.Name, t.RootDomain, strings.TrimSpace(t.GroupName), t.Category, t.EduType, t.EduVulns, t.ExcludeList, t.IntervalHours, t.WebhookURL, t.WebhookSecret, boolToInt(t.Enabled), dbTime(now),
	)
	if err != nil {
		return err
	}
	id, _ := res.LastInsertId()
	t.ID = id
	t.CreatedAt = now
	return nil
}

func (s *Store) ListTargets() ([]model.Target, error) {
	rows, err := s.db.Query(`SELECT id, name, root_domain, COALESCE(group_name,''), category, edu_type, edu_vulns, exclude_list, interval_hours, webhook_url, webhook_secret, enabled, last_scan_at, created_at FROM targets ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []model.Target
	for rows.Next() {
		var t model.Target
		var enabled int
		if err := rows.Scan(&t.ID, &t.Name, &t.RootDomain, &t.GroupName, &t.Category, &t.EduType, &t.EduVulns, &t.ExcludeList, &t.IntervalHours, &t.WebhookURL, &t.WebhookSecret, &enabled, &t.LastScanAt, &t.CreatedAt); err != nil {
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
		`SELECT id, name, root_domain, COALESCE(group_name,''), category, edu_type, edu_vulns, exclude_list, interval_hours, webhook_url, webhook_secret, enabled, last_scan_at, created_at FROM targets WHERE id = ?`, id,
	).Scan(&t.ID, &t.Name, &t.RootDomain, &t.GroupName, &t.Category, &t.EduType, &t.EduVulns, &t.ExcludeList, &t.IntervalHours, &t.WebhookURL, &t.WebhookSecret, &enabled, &t.LastScanAt, &t.CreatedAt)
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
	_, err := s.wdb.Exec(
		`UPDATE targets SET name = ?, group_name = ?, exclude_list = ?, interval_hours = ?, webhook_url = ?, webhook_secret = ?, enabled = ? WHERE id = ?`,
		t.Name, strings.TrimSpace(t.GroupName), t.ExcludeList, t.IntervalHours, t.WebhookURL, t.WebhookSecret, boolToInt(t.Enabled), t.ID,
	)
	return err
}

func (s *Store) DeleteTarget(id int64) error {
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, q := range []string{
		`DELETE FROM asset_events WHERE target_id = ?`,
		`DELETE FROM assets WHERE target_id = ?`,
		`DELETE FROM seen_hosts WHERE target_id = ?`,
		`DELETE FROM watchlist_hits WHERE target_id = ?`,
		`DELETE FROM watchlist_probe_log WHERE target_id = ?`,
		`DELETE FROM targets WHERE id = ?`,
	} {
		if _, err := tx.Exec(q, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) UpdateTargetScanTime(id int64, t time.Time) error {
	_, err := s.wdb.Exec(`UPDATE targets SET last_scan_at = ? WHERE id = ?`, dbTimeOrNow(t), id)
	return err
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
	tx, err := s.wdb.Begin()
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
