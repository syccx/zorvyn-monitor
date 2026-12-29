package model

import (
	"strings"
	"time"
)

// ServiceState 描述资产当前响应的真实业务性质，与仅表示“TCP/HTTP 有响应”的 Online 字段解耦。
const (
	ServiceStateLive              = "live"               // 200 真实业务页面
	ServiceStateAuth              = "auth"               // 401 / 认证网关跳转（真实存在的受保护系统）
	ServiceStateIntranetPublished = "intranet_published" // 内网应用被反向代理发布，但提示仅限内网/VPN 访问
	ServiceStateBlock             = "block"              // WAF / 安全设备拦截页（403 等）
	ServiceStateProxyDefault      = "proxy_default"      // 共享代理默认页 / Squid 代理错误（与随机 Host 基线一致）
	ServiceStateSoft404           = "soft_404"           // 404 / 软 404 / 空白默认页（IIS/Nginx/Tomcat 默认页等）
	ServiceStateUnconfigured      = "unconfigured"       // 网关未配置该域名（非法域名 / 默认拒绝）
	ServiceStateError             = "error"              // 5xx 服务端异常（可能伴随报错堆栈泄露）
	ServiceStateBanner            = "banner"             // 非 HTTP 协议服务（SSH/MySQL/Redis/RDP 等 Banner）
	ServiceStateWebVPN            = "webvpn_external"    // WebVPN 编码的外部互联网网站映射（非自有资产）
	ServiceStateOffline           = "offline"            // 无有效网络响应
	ServiceStateWildcard          = "wildcard"           // 命中泛解析通配符（同一台服务器对任意子域作答，非真实资产）
)

// IsEffectiveWebState 判断是否为真实可用的 Web 业务/认证入口（适合自动截图与业务在线口径）。
func IsEffectiveWebState(s string) bool {
	return s == ServiceStateLive || s == ServiceStateAuth
}

// HasRiskTag 判断逗号分隔的标签串中是否包含指定标签。
func HasTag(tags, tag string) bool {
	for _, t := range strings.Split(tags, ",") {
		if strings.TrimSpace(t) == tag {
			return true
		}
	}
	return false
}

// AddTag 向逗号分隔的标签串追加标签（去重、保持顺序）。
func AddTag(tags, tag string) string {
	if tag == "" || HasTag(tags, tag) {
		return tags
	}
	if strings.TrimSpace(tags) == "" {
		return tag
	}
	return tags + "," + tag
}

// Target represents an authorized root domain to monitor.
type Target struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	RootDomain    string     `json:"root_domain"`
	GroupName     string     `json:"group_name"`
	Category      string     `json:"category"`  // general | edu
	EduType       string     `json:"edu_type"`  // 大学/高校 | 中学 | 小学 | 幼儿园 | 教育厅/教育局 | 其他教育单位
	EduVulns      int        `json:"edu_vulns"` // EDUSRC 参考记录数
	ExcludeList   string     `json:"exclude_list"`
	IntervalHours int        `json:"interval_hours"`
	WebhookURL    string     `json:"webhook_url"`
	WebhookSecret string     `json:"webhook_secret"`
	Enabled       bool       `json:"enabled"`
	LastScanAt    *time.Time `json:"last_scan_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

// Asset represents the multi-dimensional state of a discovered subdomain/web asset (open-asm style).
type Asset struct {
	ID             int64      `json:"id"`
	TargetID       int64      `json:"target_id"`
	Host           string     `json:"host"`
	IPs            string     `json:"ips"`
	CNAME          string     `json:"cname"`
	TXTRecords     string     `json:"txt_records"`
	IsCDN          bool       `json:"is_cdn"`
	Scheme         string     `json:"scheme"`
	StatusCode     int        `json:"status_code"`
	Title          string     `json:"title"`
	Server         string     `json:"server"`
	TechStack      string     `json:"tech_stack"`
	ContentLength  int64      `json:"content_length"`
	DOMHash        string     `json:"dom_hash"`
	FaviconHash    string     `json:"favicon_hash"`
	CertIssuer     string     `json:"cert_issuer"`
	CertSANs       string     `json:"cert_sans"`
	CertIssues     string     `json:"cert_issues"`
	CertNotAfter   *time.Time `json:"cert_not_after"`
	Online         bool       `json:"online"`
	Starred        bool       `json:"starred"`
	Ignored        bool       `json:"ignored"`
	TestStatus     string     `json:"test_status"` // "" | tested_safe | tested_vuln | retest
	Notes          string     `json:"notes"`
	DanglingCNAME  string     `json:"dangling_cname"`
	Screenshot     string     `json:"screenshot"`
	PrevScreenshot string     `json:"prev_screenshot"`
	PageClues      string     `json:"page_clues"`
	TextDigest     string     `json:"text_digest,omitempty"`
	UpdatedBy      string     `json:"updated_by"`
	AssetTier      string     `json:"asset_tier"`    // core | edge
	EdgeCategory   string     `json:"edge_category"` // 边缘资产分类
	EdgeScore      int        `json:"edge_score"`    // 0-100 边缘关注度评分
	EdgeReason     string     `json:"edge_reason"`   // 命中依据
	FirstSeenAt    time.Time  `json:"first_seen_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	MissCount      int        `json:"miss_count"`       // 连续未解析轮数
	Dormant        bool       `json:"dormant"`          // 是否已进入休眠（低频复探）
	LastResolvedAt *time.Time `json:"last_resolved_at"` // 最近一次 DNS 成功解析时间

	// Edge exposure & lifecycle fields (persisted)
	EffectiveOnline bool `json:"effective_online"` // 有效在线（真实业务/认证/Banner 服务，非代理默认页或拦截噪声）

	ServiceState   string `json:"service_state"`   // 见下方 ServiceState* 常量
	RiskTags       string `json:"risk_tags"`       // 逗号分隔的风险/特征标签
	IsExternalVPN  bool   `json:"is_external_vpn"` // WebVPN 编码的外部互联网网站映射（非自有资产）
	GatewayHost    string `json:"gateway_host"`    // 接入的反向代理/VPN 网关标识
	HasPassword    bool   `json:"has_password"`    // 页面包含密码输入框
	Banner         string `json:"banner"`          // 非 HTTP 服务 TCP banner / 协议信息
	ManualCategory string `json:"manual_category"` // 人工指定类别（非空优先）
	ManualTier     string `json:"manual_tier"`     // 人工指定层级（core | edge | ""）
	ProxyDefault   bool   `json:"proxy_default"`   // 与共享代理随机 Host 对照响应一致
	Sources        string `json:"sources"`         // 逗号分隔的发现来源（FOFA / IP138 / Subfinder-CLI / DNS前缀 / 变体推演 / 深度扩展 / 历史 / 端口探测 等）

	// Runtime-only probe hints (not persisted directly)
	Location       string `json:"-"` // 首跳 3xx Location 头（仅探测期用于评分，不入库）
	PendingTitle   string `json:"-"`
	PendingDOMHash string `json:"-"`
	SkipProbe      bool   `json:"-"` // 本轮跳过重探，沿用库内状态
	DNSUncertain   bool   `json:"-"` // DNS 查询超时/异常（区别于权威 NXDOMAIN）
	WildcardZone   string `json:"-"` // 命中的泛解析通配符区域名（非空表示该主机名并非真实资产）
}

type EventType string

const (
	EventNewAsset      EventType = "NEW_ASSET"
	EventStatusChange  EventType = "STATUS_CHANGE"
	EventTitleChange   EventType = "TITLE_CHANGE"
	EventIPChange      EventType = "IP_CHANGE"
	EventDOMChange     EventType = "DOM_CHANGE"
	EventCertExpiring  EventType = "CERT_EXPIRING"
	EventAssetOffline  EventType = "ASSET_OFFLINE"
	EventAssetOnline   EventType = "ASSET_ONLINE"
	EventDanglingCNAME EventType = "DANGLING_CNAME"
	EventExposureRisk   EventType = "EXPOSURE_RISK"   // 新出现的高危暴露（如非 Web 高危服务暴露、边缘高危入口突增）
	EventWildcardZone   EventType = "WILDCARD_ZONE"   // 检测到泛解析通配符区域，随机子域均为占位主机（已剔除）
	EventWatchlistMatch EventType = "WATCHLIST_MATCH" // 命中通杀组件检测规则
)

type AssetEvent struct {
	ID        int64     `json:"id"`
	TargetID  int64     `json:"target_id"`
	Host      string    `json:"host"`
	EventType EventType `json:"event_type"`
	Severity  string    `json:"severity"`
	OldValue  string    `json:"old_value"`
	NewValue  string    `json:"new_value"`
	Summary   string    `json:"summary"`
	CreatedAt time.Time `json:"created_at"`
}

type DashboardStats struct {
	TotalTargets  int `json:"total_targets"`
	TotalAssets   int `json:"total_assets"`
	OnlineAssets  int `json:"online_assets"`
	EventsLast24h int `json:"events_last_24h"`
}

type ScanSummary struct {
	TargetID       int64  `json:"target_id"`
	RootDomain     string `json:"root_domain"`
	HostsFound     int    `json:"hosts_found"`
	EventsCount    int    `json:"events_count"`
	PluginSummary  string `json:"plugin_summary"`
	FinishedAt     string `json:"finished_at"`
	DurationSec    int64  `json:"duration_sec,omitempty"`
	StartedAtLabel string `json:"started_at,omitempty"`
}

// WatchlistRule defines a reusable rule for cross-target universal component detection.
type WatchlistRule struct {
	ID                  int64     `json:"id"`
	BuiltinKey          string    `json:"builtin_key,omitempty"`
	Name                string    `json:"name"`
	Category            string    `json:"category"`
	Description         string    `json:"description"`
	Severity            string    `json:"severity"` // critical | warning | info
	Enabled             bool      `json:"enabled"`
	AlertOnMatch        bool      `json:"alert_on_match"`
	Builtin             bool      `json:"builtin"`
	MatchMode           string    `json:"match_mode"` // any | all
	TechKeywords        string    `json:"tech_keywords"`
	TitleKeywords       string    `json:"title_keywords"`
	FaviconHashes       string    `json:"favicon_hashes"`
	ServerKeywords      string    `json:"server_keywords"`
	BannerKeywords      string    `json:"banner_keywords"`
	HostKeywords        string    `json:"host_keywords"`
	Ports               string    `json:"ports"`
	ExcludeKeywords     string    `json:"exclude_keywords"`
	ProbePath           string    `json:"probe_path"`
	ProbeStatusCodes    string    `json:"probe_status_codes"`
	ProbeBodyKeywords   string    `json:"probe_body_keywords"`
	ProbeHeaderKeywords string    `json:"probe_header_keywords"`
	ProbeMatchMode      string    `json:"probe_match_mode"`      // any | all
	ProbeContentTypes   string    `json:"probe_content_types"`   // optional CSV e.g. application/json
	ProbeRequestHeaders string    `json:"probe_request_headers"` // optional read-only Key: Value lines
	HitCount            int       `json:"hit_count"`
	LintWarnings        []string  `json:"lint_warnings,omitempty"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// WatchlistMatch represents an asset matched by a watchlist rule (passive, probe, or both).
type WatchlistMatch struct {
	RuleID         int64  `json:"rule_id"`
	RuleName       string `json:"rule_name"`
	Category       string `json:"category"`
	Severity       string `json:"severity"`
	TargetName     string `json:"target_name"`
	MatchSource    string `json:"match_source"` // passive | probe | both
	Confidence     string `json:"confidence"`   // high | medium | low
	Evidence       string `json:"evidence"`
	EvidenceDetail string `json:"evidence_detail,omitempty"`
	Suppressed     bool   `json:"suppressed,omitempty"`
	MatchedAt      string `json:"matched_at,omitempty"`
	Asset          Asset  `json:"asset"`
}
