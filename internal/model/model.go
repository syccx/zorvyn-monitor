package model

import "time"

// Target represents an authorized root domain to monitor.
type Target struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	RootDomain    string     `json:"root_domain"`
	Category      string     `json:"category"`       // general | edu
	EduType       string     `json:"edu_type"`       // 大学/高校 | 中学 | 小学 | 幼儿园 | 教育厅/教育局 | 其他教育单位
	EduVulns      int        `json:"edu_vulns"`      // EDUSRC 参考记录数
	ExcludeList   string     `json:"exclude_list"`
	IntervalHours int        `json:"interval_hours"`
	WebhookURL    string     `json:"webhook_url"`
	Enabled       bool       `json:"enabled"`
	LastScanAt    *time.Time `json:"last_scan_at"`
	CreatedAt     time.Time  `json:"created_at"`
}

// Asset represents the multi-dimensional state of a discovered subdomain/web asset (open-asm style).
type Asset struct {
	ID            int64      `json:"id"`
	TargetID      int64      `json:"target_id"`
	Host          string     `json:"host"`
	IPs           string     `json:"ips"`
	CNAME         string     `json:"cname"`
	TXTRecords    string     `json:"txt_records"`
	IsCDN         bool       `json:"is_cdn"`
	Scheme        string     `json:"scheme"`
	StatusCode    int        `json:"status_code"`
	Title         string     `json:"title"`
	Server        string     `json:"server"`
	TechStack     string     `json:"tech_stack"`
	ContentLength int64      `json:"content_length"`
	DOMHash       string     `json:"dom_hash"`
	FaviconHash   string     `json:"favicon_hash"`
	CertIssuer    string     `json:"cert_issuer"`
	CertSANs      string     `json:"cert_sans"`
	CertIssues    string     `json:"cert_issues"`
	CertNotAfter  *time.Time `json:"cert_not_after"`
	Online        bool       `json:"online"`
	Starred       bool       `json:"starred"`
	Ignored       bool       `json:"ignored"`
	TestStatus    string     `json:"test_status"`    // "" | tested_safe | tested_vuln | retest
	Notes         string     `json:"notes"`
	DanglingCNAME string     `json:"dangling_cname"`
	Screenshot    string     `json:"screenshot"`
	AssetTier     string     `json:"asset_tier"`     // core | edge
	EdgeCategory  string     `json:"edge_category"`  // 边缘资产分类
	EdgeScore     int        `json:"edge_score"`     // 0-100 边缘关注度评分
	EdgeReason    string     `json:"edge_reason"`    // 命中依据
	FirstSeenAt   time.Time  `json:"first_seen_at"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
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
	TargetID      int64  `json:"target_id"`
	RootDomain    string `json:"root_domain"`
	HostsFound    int    `json:"hosts_found"`
	EventsCount   int    `json:"events_count"`
	PluginSummary string `json:"plugin_summary"`
	FinishedAt    string `json:"finished_at"`
}
