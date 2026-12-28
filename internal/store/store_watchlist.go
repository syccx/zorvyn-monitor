package store

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

// WatchlistHitRecord stores a persisted match (from active read-only probe or continuous scan alert).
type WatchlistHitRecord struct {
	RuleID      int64
	TargetID    int64
	Host        string
	MatchSource string // passive | probe | both
	Evidence    string
	MatchedAt   time.Time
}

func builtinWatchlistRules() []model.WatchlistRule {
	return []model.WatchlistRule{
		{
			BuiltinKey:        "weaver_oa",
			Name:              "泛微 OA (e-cology / e-Bridge / e-Mobile)",
			Category:          "OA办公",
			Description:       "覆盖泛微 e-cology、e-Bridge 云桥与 e-Mobile 移动管理平台",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "泛微,weaver,e-cology,e-bridge,emobile,ecology",
			TitleKeywords:     "泛微,e-cology,weaver,协同办公,e-mobile",
			ExcludeKeywords:   "404 Not Found,访问出错",
			ProbePath:         "/wui/index.html\n/weaver/weaver.common.Ctrl",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "ecology,weaver,泛微,wui/common",
		},
		{
			BuiltinKey:        "seeyon_oa",
			Name:              "致远 OA (A6 / A8 / G6 / M3)",
			Category:          "OA办公",
			Description:       "覆盖致远互联 A6/A8/G6/M3 及分析云常见办公入口",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "致远,seeyon",
			TitleKeywords:     "致远,seeyon,a8+,a6+,g6",
			ExcludeKeywords:   "404 Not Found,访问出错",
			ProbePath:         "/seeyon/index.jsp\n/seeyon/main.do",
			ProbeStatusCodes:  "200,302",
			ProbeBodyKeywords: "seeyon,致远,main.do,ctpMain",
		},
		{
			BuiltinKey:        "yonyou_nc",
			Name:              "用友 NC / BIP / GRP-U8 / 畅捷通",
			Category:          "ERP与财务",
			Description:       "高校与政企高发用友财务/ERP 平台及其 NC Cloud / U8 变体",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "用友,yonyou,ufida,nc cloud,grp-u8,畅捷通,t+",
			TitleKeywords:     "用友,yonyou,ufida,nccloud,grp-u8,畅捷通",
			ProbePath:         "/uapjs/jsinvoke/",
			ProbeStatusCodes:  "200,400,405,500",
			ProbeBodyKeywords: "ufida,yonyou,uapjs,nccloud,jsinvoke",
		},
		{
			BuiltinKey:        "ruoyi",
			Name:              "若依 (RuoYi) 管理系统",
			Category:          "开发框架",
			Description:       "常见 Spring Boot / Vue 前后端分离若依后台脚手架",
			Severity:          "warning",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "若依,ruoyi",
			TitleKeywords:     "若依,ruoyi",
			ExcludeKeywords:   "404 Not Found,访问出错",
			ProbePath:         "/login\n/prod-api/captchaImage",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "ruoyi,若依,/captchaImage,ry-ui",
		},
		{
			BuiltinKey:        "jeecgboot",
			Name:              "JeecgBoot 低代码平台",
			Category:          "开发框架",
			Description:       "Jeecg / JeecgBoot 快速开发低代码后台",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "jeecg,jeecgboot",
			TitleKeywords:     "jeecg,jeecgboot,jeecg-boot",
			ProbePath:         "/jeecg-boot/sys/randomImage/1234",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: `"result","success":true,"data:image`,
		},
		{
			BuiltinKey:          "shiro",
			Name:                "Apache Shiro 认证框架",
			Category:            "开发框架",
			Description:         "通过指纹或只读响应头 rememberMe=deleteMe 识别 Shiro 应用",
			Severity:            "warning",
			Enabled:             true,
			AlertOnMatch:        true,
			Builtin:             true,
			MatchMode:           "any",
			TechKeywords:        "shiro",
			ProbePath:           "/",
			ProbeStatusCodes:    "200,302,401,403",
			ProbeHeaderKeywords: "rememberMe=deleteMe",
		},
		{
			BuiltinKey:        "nacos",
			Name:              "Nacos 配置与注册中心",
			Category:          "中间件与DevOps",
			Description:       "微服务配置中心控制台（常见 8848 端口）",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "nacos",
			TitleKeywords:     "nacos",
			Ports:             "8848",
			ProbePath:         "/nacos/",
			ProbeStatusCodes:  "200,302",
			ProbeBodyKeywords: "Nacos,nacos-console,console-ui",
		},
		{
			BuiltinKey:        "springboot_swagger",
			Name:              "Spring Boot Actuator / Swagger 接口文档",
			Category:          "开发框架",
			Description:       "暴露的 OpenAPI / Swagger / Knife4j 接口文档入口",
			Severity:          "warning",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "swagger,knife4j,actuator",
			TitleKeywords:     "swagger,knife4j,api文档,接口文档",
			ExcludeKeywords:   "404 Not Found,访问出错",
			ProbePath:         "/swagger-ui/index.html\n/swagger-ui.html\n/doc.html\n/v3/api-docs",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "swagger-ui,SwaggerUIBundle,swagger-ui-bundle,knife4j,openapi",
		},
		{
			BuiltinKey:        "hikvision_dahua",
			Name:              "海康威视 / 大华安防平台",
			Category:          "安全与设备",
			Description:       "校园与园区综合安防管理平台、流媒体网关与视频监控",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "海康,hikvision,大华,dahua,ivms",
			TitleKeywords:     "海康,hikvision,大华,综合安防,视频监控平台,流媒体管理",
			ProbePath:         "/portal/ui/login",
			ProbeStatusCodes:  "200,302",
			ProbeBodyKeywords: "hikvision,海康,portal/ui,dahua",
		},
		{
			BuiltinKey:        "landray_tongda",
			Name:              "蓝凌 / 通达 / 金和 OA",
			Category:          "OA办公",
			Description:       "覆盖蓝凌 EKP、通达 OA 与金和 C6 等常见办公系统",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "蓝凌,landray,通达,tongda,金和,jhoa,c6",
			TitleKeywords:     "蓝凌,landray,ekp,通达oa,金和oa,jhoa",
			ProbePath:         "/sys/ui/extend/theme/default/style/icon.css",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "lui_icon,landray,ekp",
		},
		{
			BuiltinKey:        "weblogic_tomcat",
			Name:              "WebLogic / Tomcat / JBoss 控制台",
			Category:          "中间件与DevOps",
			Description:       "Java 中间件管理控制台与默认暴露端口（7001/7002）",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "weblogic,jboss,wildfly,tomcat管理",
			TitleKeywords:     "weblogic,oracle weblogic,jboss,wildfly,tomcat manager",
			Ports:             "7001,7002",
			ProbePath:         "/console/login/LoginForm.jsp",
			ProbeStatusCodes:  "200,302",
			ProbeBodyKeywords: "WebLogic,Oracle WebLogic,j_security_check",
		},
		{
			BuiltinKey:        "edu_jwxt",
			Name:              "高校教务 / 正方 / 强智 / 青果 / 一卡通",
			Category:          "高校业务",
			Description:       "高校核心教学教务、选课、学工与校园一卡通系统",
			Severity:          "warning",
			Enabled:           true,
			AlertOnMatch:      false,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "正方,强智,青果,金智,树维,新开普,zfsoft",
			TitleKeywords:     "教务系统,教务管理,正方教务,强智,青果,一卡通,校园卡",
			HostKeywords:      "jwxt,jwgl,jwc,ecard,ykt",
			ProbePath:         "/jwglxt/xtgl/login_slogin.html",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "jwglxt,正方,xtgl/login_slogin,csrftoken",
		},
		{
			BuiltinKey:        "devops_platforms",
			Name:              "GitLab / Jenkins / Harbor / 禅道",
			Category:          "中间件与DevOps",
			Description:       "代码仓库、镜像仓库、CI/CD 与项目缺陷管理平台",
			Severity:          "warning",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "gitlab,jenkins,harbor,zentao,禅道,gitea,gogs,nexus",
			TitleKeywords:     "gitlab,jenkins,harbor,禅道,zentao,gitea,nexus repository",
			ProbePath:         "/users/sign_in",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "GitLab,gitlab-logo,Sign in · GitLab",
		},
		{
			BuiltinKey:        "ops_panels",
			Name:              "宝塔 / 1Panel / phpMyAdmin / MinIO / Druid",
			Category:          "中间件与DevOps",
			Description:       "主机运维面板、数据库管理、对象存储与 Druid 监控页",
			Severity:          "critical",
			Enabled:           true,
			AlertOnMatch:      true,
			Builtin:           true,
			MatchMode:         "any",
			TechKeywords:      "宝塔,bt.cn,1panel,phpmyadmin,minio,druid,grafana,kibana,zabbix",
			TitleKeywords:     "宝塔,1panel,phpmyadmin,minio console,druid stat,grafana,kibana,zabbix",
			ProbePath:         "/druid/login.html",
			ProbeStatusCodes:  "200",
			ProbeBodyKeywords: "Druid Stat,druid/js/common.js,loginUsername",
		},
	}
}

func (s *Store) seedBuiltinWatchlistRules() error {
	stmt, err := s.wdb.Prepare(`
		INSERT OR IGNORE INTO watchlist_rules (
			builtin_key, name, category, description, severity, enabled, alert_on_match, builtin, match_mode,
			tech_keywords, title_keywords, favicon_hashes, server_keywords, banner_keywords, host_keywords, ports, exclude_keywords,
			probe_path, probe_status_codes, probe_body_keywords, probe_header_keywords
		) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, r := range builtinWatchlistRules() {
		if _, err := stmt.Exec(
			r.BuiltinKey, r.Name, r.Category, r.Description, r.Severity, boolToInt(r.Enabled), boolToInt(r.AlertOnMatch), r.MatchMode,
			r.TechKeywords, r.TitleKeywords, r.FaviconHashes, r.ServerKeywords, r.BannerKeywords, r.HostKeywords, r.Ports, r.ExcludeKeywords,
			r.ProbePath, r.ProbeStatusCodes, r.ProbeBodyKeywords, r.ProbeHeaderKeywords,
		); err != nil {
			return err
		}
	}
	return nil
}

// ResetBuiltinWatchlistRules restores all built-in rules to factory defaults while keeping custom rules intact.
func (s *Store) ResetBuiltinWatchlistRules() (int, error) {
	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := dbTime(time.Now())
	updStmt, err := tx.Prepare(`
		UPDATE watchlist_rules SET
			name = ?, category = ?, description = ?, severity = ?, enabled = ?, alert_on_match = ?, match_mode = ?,
			tech_keywords = ?, title_keywords = ?, favicon_hashes = ?, server_keywords = ?, banner_keywords = ?, host_keywords = ?, ports = ?, exclude_keywords = ?,
			probe_path = ?, probe_status_codes = ?, probe_body_keywords = ?, probe_header_keywords = ?, updated_at = ?
		WHERE builtin_key = ?
	`)
	if err != nil {
		return 0, err
	}
	defer updStmt.Close()
	insStmt, err := tx.Prepare(`
		INSERT OR IGNORE INTO watchlist_rules (
			builtin_key, name, category, description, severity, enabled, alert_on_match, builtin, match_mode,
			tech_keywords, title_keywords, favicon_hashes, server_keywords, banner_keywords, host_keywords, ports, exclude_keywords,
			probe_path, probe_status_codes, probe_body_keywords, probe_header_keywords, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return 0, err
	}
	defer insStmt.Close()
	restored := 0
	for _, r := range builtinWatchlistRules() {
		res, err := updStmt.Exec(
			r.Name, r.Category, r.Description, r.Severity, boolToInt(r.Enabled), boolToInt(r.AlertOnMatch), r.MatchMode,
			r.TechKeywords, r.TitleKeywords, r.FaviconHashes, r.ServerKeywords, r.BannerKeywords, r.HostKeywords, r.Ports, r.ExcludeKeywords,
			r.ProbePath, r.ProbeStatusCodes, r.ProbeBodyKeywords, r.ProbeHeaderKeywords, now, r.BuiltinKey,
		)
		if err != nil {
			return 0, err
		}
		n, _ := res.RowsAffected()
		if n == 0 {
			if _, err := insStmt.Exec(
				r.BuiltinKey, r.Name, r.Category, r.Description, r.Severity, boolToInt(r.Enabled), boolToInt(r.AlertOnMatch), r.MatchMode,
				r.TechKeywords, r.TitleKeywords, r.FaviconHashes, r.ServerKeywords, r.BannerKeywords, r.HostKeywords, r.Ports, r.ExcludeKeywords,
				r.ProbePath, r.ProbeStatusCodes, r.ProbeBodyKeywords, r.ProbeHeaderKeywords, now, now,
			); err != nil {
				return 0, err
			}
		}
		restored++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return restored, nil
}

const watchlistRuleColumns = `id, COALESCE(builtin_key,''), name, COALESCE(category,'通用组件'), COALESCE(description,''), COALESCE(severity,'warning'), enabled, alert_on_match, builtin, COALESCE(match_mode,'any'), COALESCE(tech_keywords,''), COALESCE(title_keywords,''), COALESCE(favicon_hashes,''), COALESCE(server_keywords,''), COALESCE(banner_keywords,''), COALESCE(host_keywords,''), COALESCE(ports,''), COALESCE(exclude_keywords,''), COALESCE(probe_path,''), COALESCE(probe_status_codes,''), COALESCE(probe_body_keywords,''), COALESCE(probe_header_keywords,''), created_at, updated_at`

func parseWatchlistTime(s string) time.Time {
	if t, ok := parseLegacyDBTime(s); ok {
		return t
	}
	return time.Time{}
}

func scanWatchlistRule(scanner interface{ Scan(...any) error }) (model.WatchlistRule, error) {
	var r model.WatchlistRule
	var enabled, alert, builtin int
	var createdRaw, updatedRaw sql.NullString
	err := scanner.Scan(
		&r.ID, &r.BuiltinKey, &r.Name, &r.Category, &r.Description, &r.Severity,
		&enabled, &alert, &builtin, &r.MatchMode,
		&r.TechKeywords, &r.TitleKeywords, &r.FaviconHashes, &r.ServerKeywords, &r.BannerKeywords, &r.HostKeywords, &r.Ports, &r.ExcludeKeywords,
		&r.ProbePath, &r.ProbeStatusCodes, &r.ProbeBodyKeywords, &r.ProbeHeaderKeywords,
		&createdRaw, &updatedRaw,
	)
	if err != nil {
		return r, err
	}
	r.Enabled = enabled == 1
	r.AlertOnMatch = alert == 1
	r.Builtin = builtin == 1
	if r.MatchMode != "all" {
		r.MatchMode = "any"
	}
	if createdRaw.Valid {
		r.CreatedAt = parseWatchlistTime(createdRaw.String)
	}
	if updatedRaw.Valid {
		r.UpdatedAt = parseWatchlistTime(updatedRaw.String)
	}
	return r, nil
}

func (s *Store) ListWatchlistRules() ([]model.WatchlistRule, error) {
	rows, err := s.db.Query(`SELECT ` + watchlistRuleColumns + ` FROM watchlist_rules ORDER BY builtin DESC, CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]model.WatchlistRule, 0)
	for rows.Next() {
		r, err := scanWatchlistRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetWatchlistRule(id int64) (*model.WatchlistRule, error) {
	row := s.db.QueryRow(`SELECT `+watchlistRuleColumns+` FROM watchlist_rules WHERE id = ?`, id)
	r, err := scanWatchlistRule(row)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func (s *Store) CreateWatchlistRule(r *model.WatchlistRule) error {
	now := dbTime(time.Now())
	if r.Category == "" {
		r.Category = "通用组件"
	}
	if r.Severity != "critical" && r.Severity != "warning" && r.Severity != "info" {
		r.Severity = "warning"
	}
	if r.MatchMode != "all" {
		r.MatchMode = "any"
	}
	res, err := s.wdb.Exec(`
		INSERT INTO watchlist_rules (
			name, category, description, severity, enabled, alert_on_match, builtin, match_mode,
			tech_keywords, title_keywords, favicon_hashes, server_keywords, banner_keywords, host_keywords, ports, exclude_keywords,
			probe_path, probe_status_codes, probe_body_keywords, probe_header_keywords, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		strings.TrimSpace(r.Name), strings.TrimSpace(r.Category), strings.TrimSpace(r.Description), r.Severity,
		boolToInt(r.Enabled), boolToInt(r.AlertOnMatch), r.MatchMode,
		strings.TrimSpace(r.TechKeywords), strings.TrimSpace(r.TitleKeywords), strings.TrimSpace(r.FaviconHashes),
		strings.TrimSpace(r.ServerKeywords), strings.TrimSpace(r.BannerKeywords), strings.TrimSpace(r.HostKeywords), strings.TrimSpace(r.Ports), strings.TrimSpace(r.ExcludeKeywords),
		strings.TrimSpace(r.ProbePath), strings.TrimSpace(r.ProbeStatusCodes), strings.TrimSpace(r.ProbeBodyKeywords), strings.TrimSpace(r.ProbeHeaderKeywords),
		now, now,
	)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	r.Builtin = false
	r.CreatedAt = time.Now().UTC()
	r.UpdatedAt = r.CreatedAt
	return nil
}

func (s *Store) UpdateWatchlistRule(r *model.WatchlistRule) error {
	if r.Category == "" {
		r.Category = "通用组件"
	}
	if r.Severity != "critical" && r.Severity != "warning" && r.Severity != "info" {
		r.Severity = "warning"
	}
	if r.MatchMode != "all" {
		r.MatchMode = "any"
	}
	res, err := s.wdb.Exec(`
		UPDATE watchlist_rules SET
			name = ?, category = ?, description = ?, severity = ?, enabled = ?, alert_on_match = ?, match_mode = ?,
			tech_keywords = ?, title_keywords = ?, favicon_hashes = ?, server_keywords = ?, banner_keywords = ?, host_keywords = ?, ports = ?, exclude_keywords = ?,
			probe_path = ?, probe_status_codes = ?, probe_body_keywords = ?, probe_header_keywords = ?, updated_at = ?
		WHERE id = ?
	`,
		strings.TrimSpace(r.Name), strings.TrimSpace(r.Category), strings.TrimSpace(r.Description), r.Severity,
		boolToInt(r.Enabled), boolToInt(r.AlertOnMatch), r.MatchMode,
		strings.TrimSpace(r.TechKeywords), strings.TrimSpace(r.TitleKeywords), strings.TrimSpace(r.FaviconHashes),
		strings.TrimSpace(r.ServerKeywords), strings.TrimSpace(r.BannerKeywords), strings.TrimSpace(r.HostKeywords), strings.TrimSpace(r.Ports), strings.TrimSpace(r.ExcludeKeywords),
		strings.TrimSpace(r.ProbePath), strings.TrimSpace(r.ProbeStatusCodes), strings.TrimSpace(r.ProbeBodyKeywords), strings.TrimSpace(r.ProbeHeaderKeywords),
		dbTime(time.Now()), r.ID,
	)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) DeleteWatchlistRule(id int64) error {
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM watchlist_hits WHERE rule_id = ?`, id); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM watchlist_probe_log WHERE rule_id = ?`, id); err != nil {
		return err
	}
	res, err := tx.Exec(`DELETE FROM watchlist_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return tx.Commit()
}

// DeleteWatchlistHit removes a single persisted hit (e.g., marking a probe result as false positive).
func (s *Store) DeleteWatchlistHit(ruleID, targetID int64, host string) error {
	_, err := s.wdb.Exec(`DELETE FROM watchlist_hits WHERE rule_id = ? AND target_id = ? AND host = ?`, ruleID, targetID, strings.TrimSpace(host))
	return err
}

// RecordWatchlistProbed records hosts probed for a rule to support incremental deduplication.
func (s *Store) RecordWatchlistProbed(ruleID, targetID int64, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := dbTime(time.Now())
	stmt, err := tx.Prepare(`
		INSERT INTO watchlist_probe_log (rule_id, target_id, host, probed_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(rule_id, target_id, host) DO UPDATE SET probed_at = excluded.probed_at
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, err := stmt.Exec(ruleID, targetID, h, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListRecentlyProbedHosts returns hosts probed for ruleID after since.
func (s *Store) ListRecentlyProbedHosts(ruleID, targetID int64, since time.Time) (map[string]bool, error) {
	var rows *sql.Rows
	var err error
	if targetID > 0 {
		rows, err = s.db.Query(`SELECT target_id, host FROM watchlist_probe_log WHERE rule_id = ? AND target_id = ? AND probed_at >= ?`, ruleID, targetID, dbTime(since))
	} else {
		rows, err = s.db.Query(`SELECT target_id, host FROM watchlist_probe_log WHERE rule_id = ? AND probed_at >= ?`, ruleID, dbTime(since))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]bool)
	for rows.Next() {
		var tid int64
		var h string
		if rows.Scan(&tid, &h) == nil {
			out[fmt.Sprintf("%d|%s", tid, h)] = true
		}
	}
	return out, rows.Err()
}

// ImportWatchlistRules merges an imported JSON rule set by builtin_key or name.
func (s *Store) ImportWatchlistRules(rules []model.WatchlistRule) (added, updated int, err error) {
	existing, err := s.ListWatchlistRules()
	if err != nil {
		return 0, 0, err
	}
	byKey := map[string]model.WatchlistRule{}
	byName := map[string]model.WatchlistRule{}
	for _, r := range existing {
		if r.BuiltinKey != "" {
			byKey[r.BuiltinKey] = r
		}
		byName[strings.ToLower(strings.TrimSpace(r.Name))] = r
	}
	for i := range rules {
		r := rules[i]
		r.Name = strings.TrimSpace(r.Name)
		if r.Name == "" {
			continue
		}
		if r.BuiltinKey != "" {
			if ex, ok := byKey[r.BuiltinKey]; ok {
				r.ID = ex.ID
				r.Builtin = ex.Builtin
				if err := s.UpdateWatchlistRule(&r); err != nil {
					return added, updated, err
				}
				updated++
				continue
			}
		}
		if ex, ok := byName[strings.ToLower(r.Name)]; ok {
			r.ID = ex.ID
			r.Builtin = ex.Builtin
			r.BuiltinKey = ex.BuiltinKey
			if err := s.UpdateWatchlistRule(&r); err != nil {
				return added, updated, err
			}
			updated++
			continue
		}
		if err := s.CreateWatchlistRule(&r); err != nil {
			return added, updated, err
		}
		added++
	}
	return added, updated, nil
}

func (s *Store) UpsertWatchlistHits(hits []WatchlistHitRecord) error {
	if len(hits) == 0 {
		return nil
	}
	tx, err := s.wdb.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`
		INSERT INTO watchlist_hits (rule_id, target_id, host, match_source, evidence, matched_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(rule_id, target_id, host) DO UPDATE SET
			match_source = CASE
				WHEN watchlist_hits.match_source = excluded.match_source THEN excluded.match_source
				WHEN watchlist_hits.match_source = 'both' OR excluded.match_source = 'both' THEN 'both'
				ELSE 'both'
			END,
			evidence = CASE WHEN excluded.evidence != '' THEN excluded.evidence ELSE watchlist_hits.evidence END,
			matched_at = excluded.matched_at
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, h := range hits {
		src := h.MatchSource
		if src == "" {
			src = "probe"
		}
		if _, err := stmt.Exec(h.RuleID, h.TargetID, h.Host, src, h.Evidence, dbTimeOrNow(h.MatchedAt)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) ListWatchlistHits(ruleID, targetID int64) (map[string]WatchlistHitRecord, error) {
	var conds []string
	var args []any
	if ruleID > 0 {
		conds = append(conds, "rule_id = ?")
		args = append(args, ruleID)
	}
	if targetID > 0 {
		conds = append(conds, "target_id = ?")
		args = append(args, targetID)
	}
	q := `SELECT rule_id, target_id, host, COALESCE(match_source,'probe'), COALESCE(evidence,''), matched_at FROM watchlist_hits`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, " AND ")
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]WatchlistHitRecord)
	for rows.Next() {
		var h WatchlistHitRecord
		var ts sql.NullString
		if err := rows.Scan(&h.RuleID, &h.TargetID, &h.Host, &h.MatchSource, &h.Evidence, &ts); err != nil {
			return nil, err
		}
		if ts.Valid {
			h.MatchedAt = parseWatchlistTime(ts.String)
		}
		key := fmt.Sprintf("%d|%d|%s", h.RuleID, h.TargetID, h.Host)
		out[key] = h
	}
	return out, rows.Err()
}

func splitWatchlistTokens(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '\n' || r == ';' || r == '；'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func assetPortOf(a model.Asset) string {
	host := strings.TrimSpace(a.Host)
	if idx := strings.LastIndexByte(host, ':'); idx > 0 && idx < len(host)-1 {
		p := host[idx+1:]
		allDigits := true
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return p
		}
	}
	if strings.EqualFold(a.Scheme, "http") {
		return "80"
	}
	if strings.EqualFold(a.Scheme, "https") {
		return "443"
	}
	return ""
}

// EvaluateWatchlistRule tests passive asset attributes against a rule's configured matchers.
// Returns (matched, evidence). An empty rule (no passive matchers) never matches passively.
func EvaluateWatchlistRule(rule model.WatchlistRule, a model.Asset) (bool, string) {
	type check struct {
		label string
		hit   bool
		detail string
	}
	var checks []check
	matchSubstr := func(label, haystack, rawTokens string) {
		tokens := splitWatchlistTokens(rawTokens)
		if len(tokens) == 0 {
			return
		}
		lowHay := strings.ToLower(haystack)
		for _, tok := range tokens {
			if lowHay != "" && strings.Contains(lowHay, strings.ToLower(tok)) {
				checks = append(checks, check{label: label, hit: true, detail: label + ": " + tok})
				return
			}
		}
		checks = append(checks, check{label: label, hit: false})
	}

	matchSubstr("指纹", a.TechStack, rule.TechKeywords)
	matchSubstr("标题", a.Title, rule.TitleKeywords)
	matchSubstr("Server", a.Server, rule.ServerKeywords)
	matchSubstr("Banner", a.Banner, rule.BannerKeywords)
	matchSubstr("域名", a.Host, rule.HostKeywords)

	if favTokens := splitWatchlistTokens(rule.FaviconHashes); len(favTokens) > 0 {
		hit := false
		detail := ""
		fav := strings.TrimSpace(a.FaviconHash)
		if fav != "" {
			for _, tok := range favTokens {
				if strings.EqualFold(fav, tok) {
					hit = true
					detail = "Favicon: " + fav
					break
				}
			}
		}
		checks = append(checks, check{label: "Favicon", hit: hit, detail: detail})
	}

	if portTokens := splitWatchlistTokens(rule.Ports); len(portTokens) > 0 {
		hit := false
		detail := ""
		p := assetPortOf(a)
		if p != "" {
			for _, tok := range portTokens {
				if p == tok {
					hit = true
					detail = "端口: " + p
					break
				}
			}
		}
		checks = append(checks, check{label: "端口", hit: hit, detail: detail})
	}

	if len(checks) == 0 {
		return false, ""
	}
	if exclTokens := splitWatchlistTokens(rule.ExcludeKeywords); len(exclTokens) > 0 {
		blob := strings.ToLower(a.Title + " " + a.TechStack + " " + a.Banner + " " + a.Host)
		for _, ex := range exclTokens {
			if strings.Contains(blob, strings.ToLower(ex)) {
				return false, ""
			}
		}
	}
	var evidences []string
	hitCount := 0
	for _, c := range checks {
		if c.hit {
			hitCount++
			evidences = append(evidences, c.detail)
		}
	}
	if rule.MatchMode == "all" {
		if hitCount == len(checks) {
			return true, strings.Join(evidences, "；")
		}
		return false, ""
	}
	if hitCount > 0 {
		return true, strings.Join(evidences, "；")
	}
	return false, ""
}

func severityRank(sev string) int {
	switch sev {
	case "critical":
		return 0
	case "warning":
		return 1
	default:
		return 2
	}
}

// ScreenWatchlist screens stored assets across target(s) against one or all enabled watchlist rules,
// merging persisted active-probe hits with instant passive attribute matches.
func (s *Store) ScreenWatchlist(ruleID, targetID int64, onlineOnly, hideIgnored bool, testStatus, q string) ([]model.WatchlistMatch, map[int64]int, error) {
	allRules, err := s.ListWatchlistRules()
	if err != nil {
		return nil, nil, err
	}
	var activeRules []model.WatchlistRule
	for _, r := range allRules {
		if ruleID > 0 {
			if r.ID == ruleID {
				activeRules = append(activeRules, r)
			}
		} else if r.Enabled {
			activeRules = append(activeRules, r)
		}
	}

	targets, err := s.ListTargets()
	if err != nil {
		return nil, nil, err
	}
	targetNames := make(map[int64]string, len(targets))
	for _, t := range targets {
		targetNames[t.ID] = t.Name
	}

	assets, err := s.GetAssetsByTarget(targetID)
	if err != nil {
		return nil, nil, err
	}
	hitsMap, err := s.ListWatchlistHits(0, targetID)
	if err != nil {
		return nil, nil, err
	}

	lowQ := strings.ToLower(strings.TrimSpace(q))
	counts := make(map[int64]int, len(allRules))
	matches := make([]model.WatchlistMatch, 0)

	// Evaluate per-rule counts across all rules (filtered by targetID, onlineOnly, hideIgnored).
	for _, r := range allRules {
		for _, a := range assets {
			if a.IsExternalVPN || a.ServiceState == model.ServiceStateWildcard {
				continue
			}
			if onlineOnly && !a.EffectiveOnline {
				continue
			}
			if hideIgnored && a.Ignored {
				continue
			}
			pHit, pEv := EvaluateWatchlistRule(r, a)
			hKey := fmt.Sprintf("%d|%d|%s", r.ID, a.TargetID, a.Host)
			rec, hasProbe := hitsMap[hKey]
			if !pHit && !hasProbe {
				continue
			}
			if testStatus != "" && testStatus != "all" {
				if testStatus == "untested" && a.TestStatus != "" {
					continue
				} else if testStatus != "untested" && a.TestStatus != testStatus {
					continue
				}
			}
			if lowQ != "" {
				blob := strings.ToLower(a.Host + " " + a.Title + " " + a.TechStack + " " + a.FaviconHash + " " + targetNames[a.TargetID] + " " + r.Name + " " + pEv + " " + rec.Evidence)
				if !strings.Contains(blob, lowQ) {
					continue
				}
			}
			counts[r.ID]++

			// Only emit detailed rows for the selected rule (or all enabled rules when ruleID==0).
			emit := false
			for _, ar := range activeRules {
				if ar.ID == r.ID {
					emit = true
					break
				}
			}
			if !emit {
				continue
			}
			src := "passive"
			ev := pEv
			matchedAt := ""
			if hasProbe && pHit {
				src = "both"
				if rec.Evidence != "" && pEv != "" && !strings.Contains(rec.Evidence, pEv) {
					ev = pEv + " ｜ " + rec.Evidence
				} else if rec.Evidence != "" {
					ev = rec.Evidence
				}
				if !rec.MatchedAt.IsZero() {
					matchedAt = rec.MatchedAt.UTC().Format(time.RFC3339)
				}
			} else if hasProbe {
				src = rec.MatchSource
				if src == "" {
					src = "probe"
				}
				ev = rec.Evidence
				if !rec.MatchedAt.IsZero() {
					matchedAt = rec.MatchedAt.UTC().Format(time.RFC3339)
				}
			}
			matches = append(matches, model.WatchlistMatch{
				RuleID:      r.ID,
				RuleName:    r.Name,
				Category:    r.Category,
				Severity:    r.Severity,
				TargetName:  targetNames[a.TargetID],
				MatchSource: src,
				Evidence:    ev,
				MatchedAt:   matchedAt,
				Asset:       a,
			})
		}
	}

	sort.Slice(matches, func(i, j int) bool {
		si, sj := severityRank(matches[i].Severity), severityRank(matches[j].Severity)
		if si != sj {
			return si < sj
		}
		if matches[i].Asset.EffectiveOnline != matches[j].Asset.EffectiveOnline {
			return matches[i].Asset.EffectiveOnline
		}
		if matches[i].Asset.Host != matches[j].Asset.Host {
			return matches[i].Asset.Host < matches[j].Asset.Host
		}
		return matches[i].RuleName < matches[j].RuleName
	})
	return matches, counts, nil
}

// ScreenAdHocWatchlist evaluates an unsaved temporary rule against stored assets in memory.
func (s *Store) ScreenAdHocWatchlist(rule model.WatchlistRule, targetID int64, onlineOnly, hideIgnored bool, testStatus, q string) ([]model.WatchlistMatch, error) {
	if rule.Name == "" {
		rule.Name = "临时试跑条件"
	}
	if rule.Severity == "" {
		rule.Severity = "info"
	}
	targets, err := s.ListTargets()
	if err != nil {
		return nil, err
	}
	targetNames := make(map[int64]string, len(targets))
	for _, t := range targets {
		targetNames[t.ID] = t.Name
	}
	assets, err := s.GetAssetsByTarget(targetID)
	if err != nil {
		return nil, err
	}
	lowQ := strings.ToLower(strings.TrimSpace(q))
	matches := make([]model.WatchlistMatch, 0)
	for _, a := range assets {
		if a.IsExternalVPN || a.ServiceState == model.ServiceStateWildcard {
			continue
		}
		if onlineOnly && !a.EffectiveOnline {
			continue
		}
		if hideIgnored && a.Ignored {
			continue
		}
		ok, ev := EvaluateWatchlistRule(rule, a)
		if !ok {
			continue
		}
		if testStatus != "" && testStatus != "all" {
			if testStatus == "untested" && a.TestStatus != "" {
				continue
			} else if testStatus != "untested" && a.TestStatus != testStatus {
				continue
			}
		}
		if lowQ != "" && !strings.Contains(strings.ToLower(a.Host+" "+a.Title+" "+a.TechStack+" "+a.FaviconHash+" "+ev), lowQ) {
			continue
		}
		matches = append(matches, model.WatchlistMatch{
			RuleID:      0,
			RuleName:    rule.Name,
			Category:    rule.Category,
			Severity:    rule.Severity,
			TargetName:  targetNames[a.TargetID],
			MatchSource: "passive",
			Evidence:    ev,
			Asset:       a,
		})
	}
	return matches, nil
}
