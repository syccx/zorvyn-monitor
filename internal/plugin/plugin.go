package plugin

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Config holds optional API credentials and advanced scan/digest settings.
type Config struct {
	FofaEmail           string   `json:"fofa_email"`
	FofaKey             string   `json:"fofa_key"`
	FofaURL             string   `json:"fofa_url"`       // FOFA 接口地址（可选，默认 https://fofa.info，可填第三方兼容站点）
	FofaMaxPages        int      `json:"fofa_max_pages"` // FOFA 最大拉取页数（每页 500 条，默认 6 页 = 3000 条）
	HunterKey           string   `json:"hunter_key"`
	QuakeKey            string   `json:"quake_key"`
	OTXKey              string   `json:"otx_key"`               // AlienVault OTX API Key（填写后启用 OTX 被动 DNS）
	EnableLegacyPassive bool     `json:"enable_legacy_passive"` // 启用易被墙/限流的旧被动源（Anubis / HackerTarget），默认关闭降噪提速
	PassiveTimeoutSec   int      `json:"passive_timeout_sec"`   // 常规被动源超时秒数（默认 30）
	SubfinderTimeoutSec int      `json:"subfinder_timeout_sec"` // Subfinder 专属超时秒数（默认 90，超时前已发现的域名全部保留）
	EnableExtraPorts    bool     `json:"enable_extra_ports"`    // 探测常见非标 Web 端口（按 PortScanLevel 档位）
	PortScanLevel       string   `json:"port_scan_level"`       // standard | extended（扩展端口档位）
	PortScanHostLimit   int      `json:"port_scan_host_limit"`  // 单目标每轮端口扫描主机上限（默认 120，按优先级确定性排序）
	PortVhostLimit      int      `json:"port_vhost_limit"`      // 每个开放 IP:port 最多探测的域名(vhost)数（默认 24，覆盖同 IP 多站）
	DisablePortHistory  bool     `json:"disable_port_history"`  // 关闭「历史存活非标端口自动并入端口扫描」（默认开启）
	EnableBannerProbe   bool     `json:"enable_banner_probe"`   // 非 HTTP Banner 识别（Redis/MySQL/SSH/FTP/RDP，仅限已授权目标）
	EnableUARecheck     bool     `json:"enable_ua_recheck"`     // 非 200/疑似拦截响应使用浏览器 UA 自动复检一次（默认开启）
	AutoScreenshot      bool     `json:"auto_screenshot"`       // 巡检后自动后台截取重点/高关注在线资产快照
	DailyDigestHour     int      `json:"daily_digest_hour"`     // 0-23，-1 表示关闭
	DigestWebhookURL    string   `json:"digest_webhook_url"`    // 每日汇总日报 Webhook（企微群机器人 / 飞书 / 钉钉 / 通用）
	DigestWebhookSecret string   `json:"digest_webhook_secret"` // 飞书/钉钉加签密钥（可选）
	SourceProxy         string   `json:"source_proxy"`          // 海外被动源独立代理，如 http://127.0.0.1:7890（留空时海外源回退系统环境代理）
	WebhookEventTypes   []string `json:"webhook_event_types"`   // 为空表示订阅全部事件类型
	WebhookMinSeverity  string   `json:"webhook_min_severity"`  // info | warning | critical
	OfflineCleanupDays  int      `json:"offline_cleanup_days"`  // 自动清理超过 N 天未在线资产（0=关闭）
	DormantAfterMisses  int      `json:"dormant_after_misses"`  // 连续 N 轮无解析进入休眠（默认 6）
	AIEnabled           bool     `json:"ai_enabled"`            // 启用 AI 智能分析：巡检结束后按学校生成人性化总结
	AIBaseURL           string   `json:"ai_base_url"`           // OpenAI 兼容接口地址，如 https://api.deepseek.com/v1
	AIAPIKey            string   `json:"ai_api_key"`            // AI 接口 Key
	AIModel             string   `json:"ai_model"`              // 模型名，如 deepseek-chat
	AIExtraPrompt       string   `json:"ai_extra_prompt"`       // 追加的自定义分析要求（可选）
	AIScanSummary       bool     `json:"ai_scan_summary"`       // 巡检完成后按学校自动推送总结（默认开启）

	// PortDiscoveryLimit caps how many non-standard host:port entries a single FOFA/Hunter/Quake
	// discovery injects into direct port probing (bare hosts are never capped here).
	// Default 500.
	PortDiscoveryLimit int    `json:"port_discovery_limit"`
	ExtraPortsCSV      string `json:"extra_ports_csv"`      // 额外追加探测的非标 TCP 端口（逗号分隔，如 801,3400,10443）
	PrefixWordlistFile string `json:"prefix_wordlist_file"` // 可选：外部子域前缀字典文件路径（每行一个词）
	PermutationLimit   int    `json:"permutation_limit"`    // 单轮变体推演最大候选数（默认 600，最大 3000）

	// PluginOverrides holds per-plugin on/off overrides keyed by plugin Name().
	// Missing entries fall back to the plugin's built-in Enabled(cfg) rule, so
	// existing configs (and EnableLegacyPassive) keep their exact behavior.
	PluginOverrides map[string]bool `json:"plugin_overrides"`
}

// CatalogItem describes a passive/mapping source for the plugin management UI.
type CatalogItem struct {
	Key           string `json:"key"`
	Name          string `json:"name"`
	Group         string `json:"group"` // free | legacy | keyed | cli | paid
	Desc          string `json:"desc"`
	DefaultOn     bool   `json:"default_on"`
	Enabled       bool   `json:"enabled"`
	Overridden    bool   `json:"overridden"`
	NeedsKey      string `json:"needs_key,omitempty"`
	KeyConfigured bool   `json:"key_configured"`
	Available     bool   `json:"available"`
	Note          string `json:"note,omitempty"`
}

// SourcePlugin is the unified plugin interface for passive subdomain discovery.
type SourcePlugin interface {
	Name() string
	Enabled(cfg Config) bool
	Discover(ctx context.Context, rootDomain string, cfg Config) ([]string, error)
}

// PluginResult records how many unique in-scope hosts each plugin contributed.
type PluginResult struct {
	Name    string `json:"name"`
	Count   int    `json:"count"`             // unique valid hosts from this source (deduplicated!)
	Partial bool   `json:"partial,omitempty"` // true when source hit timeout/error after already returning partial results
	Error   string `json:"error,omitempty"`   // short human-readable error reason
}

// DiscoverResult is the rich result of passive discovery.
type DiscoverResult struct {
	Hosts       []string            // all in-scope bare hostnames (host:80/443 normalized to bare host too)
	PortHosts   []string            // host:port non-standard endpoints discovered by FOFA/Hunter/Quake
	HostSources map[string][]string // bare hostname -> sources that found it (e.g. ["IP138", "Subfinder-CLI"])
	Results     []PluginResult
}

// Manager orchestrates all registered passive discovery plugins concurrently.
type Manager struct {
	plugins []SourcePlugin
}

func NewManager() *Manager {
	return &Manager{
		plugins: []SourcePlugin{
			&crtshPlugin{},
			&hackerTargetPlugin{},
			&anubisPlugin{},
			&alienVaultPlugin{},
			&certSpotterPlugin{},
			&rapidDNSPlugin{},
			&waybackPlugin{},
			&subdomainCenterPlugin{},
			&hackerTargetNativePlugin{},
			&thcPlugin{},
			&scanMalwarePlugin{},
			&shodanCTPlugin{},
			&ip138Plugin{},
			&urlscanPlugin{},
			&fofaPlugin{},
			&hunterPlugin{},
			&quakePlugin{},
			&subfinderPlugin{},
		},
	}
}

// pluginPrereq reports whether external prerequisites (binary in PATH, API key)
// are satisfied for a source. Sources with unmet prerequisites never run.
func pluginPrereq(name string, cfg Config) bool {
	switch name {
	case "Subfinder-CLI":
		_, err := exec.LookPath("subfinder")
		return err == nil
	case "FOFA":
		return strings.TrimSpace(cfg.FofaKey) != ""
	case "Hunter":
		return strings.TrimSpace(cfg.HunterKey) != ""
	case "Quake":
		return strings.TrimSpace(cfg.QuakeKey) != ""
	case "AlienVault-OTX":
		return strings.TrimSpace(cfg.OTXKey) != ""
	}
	return true
}

// pluginActive resolves whether a plugin runs under cfg, honoring explicit
// per-plugin overrides before falling back to its built-in Enabled(cfg) rule.
// Sources with unmet prerequisites (missing binary or API key) never run.
func pluginActive(p SourcePlugin, cfg Config) bool {
	if !pluginPrereq(p.Name(), cfg) {
		return false
	}
	if cfg.PluginOverrides != nil {
		if v, ok := cfg.PluginOverrides[p.Name()]; ok {
			return v
		}
	}
	return p.Enabled(cfg)
}

// Catalog returns the metadata and effective enablement state of all registered sources.
func (m *Manager) Catalog(cfg Config) []CatalogItem {
	out := make([]CatalogItem, 0, len(m.plugins))
	for _, p := range m.plugins {
		name := p.Name()
		item := CatalogItem{
			Key:       name,
			Name:      name,
			Group:     "free",
			DefaultOn: p.Enabled(Config{}),
			Enabled:   pluginActive(p, cfg),
			Available: true,
		}
		if cfg.PluginOverrides != nil {
			if _, ok := cfg.PluginOverrides[name]; ok {
				item.Overridden = true
			}
		}
		switch name {
		case "crt.sh":
			item.Desc = "证书透明度日志"
			item.Group = "legacy"
			item.Note = "历史易超时源，默认随「旧被动源总开关」关闭，可单独开启"
		case "HackerTarget":
			item.Desc = "HackerTarget 旧版插件"
			item.Group = "legacy"
			item.Note = "旧版实现，与默认开启的 HackerTarget-API 同源；建议优先用后者"
		case "Anubis":
			item.Desc = "Anubis 子域数据库"
			item.Group = "legacy"
			item.Note = "易被墙/限流，默认关闭，可单独开启"
		case "Wayback":
			item.Desc = "互联网档案馆历史快照"
			item.Group = "legacy"
			item.Note = "返回历史旧域名较多，默认随「旧被动源总开关」关闭"
		case "AlienVault-OTX":
			item.Desc = "OTX 威胁情报被动 DNS"
			item.Group = "keyed"
			item.NeedsKey = "otx_key"
			item.KeyConfigured = strings.TrimSpace(cfg.OTXKey) != ""
			item.DefaultOn = false
		case "Subfinder-CLI":
			item.Desc = "本机 Subfinder 多源聚合 CLI"
			item.Group = "cli"
			item.Available = pluginPrereq(name, cfg)
			item.DefaultOn = item.Available
			if !item.Available {
				item.Note = "未在服务器 PATH 中找到 subfinder，安装后自动生效"
			}
		case "FOFA":
			item.Desc = "FOFA 空间测绘（支持自定义接口）"
			item.Group = "paid"
			item.NeedsKey = "fofa_key"
			item.KeyConfigured = strings.TrimSpace(cfg.FofaKey) != ""
			item.DefaultOn = false
		case "Hunter":
			item.Desc = "奇安信 Hunter 空间测绘"
			item.Group = "paid"
			item.NeedsKey = "hunter_key"
			item.KeyConfigured = strings.TrimSpace(cfg.HunterKey) != ""
			item.DefaultOn = false
		case "Quake":
			item.Desc = "360 Quake 空间测绘"
			item.Group = "paid"
			item.NeedsKey = "quake_key"
			item.KeyConfigured = strings.TrimSpace(cfg.QuakeKey) != ""
			item.DefaultOn = false
		case "HackerTarget-API":
			item.Desc = "HackerTarget 原生接口（全局限速退避）"
		case "TH-C":
			item.Desc = "ip.thc.org 子域情报"
		case "ScanMalware":
			item.Desc = "ScanMalware 被动 DNS"
		case "ShodanCT":
			item.Desc = "Shodan 证书透明度主机名库"
		case "CertSpotter":
			item.Desc = "CertSpotter 证书日志（免费额度有限）"
		case "RapidDNS":
			item.Desc = "RapidDNS 历史 DNS 记录"
		case "SubdomainCenter":
			item.Desc = "Subdomain Center 聚合源"
		case "IP138":
			item.Desc = "IP138 域名反查"
		case "URLScan":
			item.Desc = "URLScan 公开扫描索引"
		}
		item.Available = pluginPrereq(name, cfg)
		if !item.Available {
			item.Enabled = false
		}
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		rank := func(g string) int {
			switch g {
			case "free":
				return 0
			case "keyed", "cli":
				return 1
			case "paid":
				return 2
			default:
				return 3
			}
		}
		if rank(out[i].Group) != rank(out[j].Group) {
			return rank(out[i].Group) < rank(out[j].Group)
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// DiscoverAll is the legacy-compatible wrapper returning merged in-scope hosts and plugin stats.
func (m *Manager) DiscoverAll(ctx context.Context, rootDomain string, cfg Config) ([]string, []PluginResult) {
	dr := m.DiscoverDetailed(ctx, rootDomain, cfg)
	return dr.Hosts, dr.Results
}

// DiscoverDetailed runs all enabled plugins concurrently with per-plugin timeouts.
// Crucial rules:
//   - Partial results are NEVER discarded on timeout/error: any hosts returned alongside err are merged.
//   - Count reflects unique in-scope bare hostnames contributed by that plugin.
//   - Source attribution is recorded per host so the ledger knows where every asset came from.
//   - Non-standard port endpoints (host:port) from FOFA/Hunter/Quake are routed to PortHosts
//     AND their bare hostnames are also added to Hosts so base 80/443 probing never misses them.
func (m *Manager) DiscoverDetailed(ctx context.Context, rootDomain string, cfg Config) DiscoverResult {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	defaultTimeout := time.Duration(cfg.PassiveTimeoutSec) * time.Second
	if defaultTimeout <= 0 {
		defaultTimeout = 30 * time.Second
	}
	subfinderTimeout := time.Duration(cfg.SubfinderTimeoutSec) * time.Second
	if subfinderTimeout <= 0 {
		subfinderTimeout = 90 * time.Second
	}

	var (
		wg          sync.WaitGroup
		mu          sync.Mutex
		bareSet     = map[string]struct{}{root: {}}
		portSet     = map[string]struct{}{}
		hostSources = map[string]map[string]bool{root: {"系统": true}}
		results     []PluginResult
	)

	for _, p := range m.plugins {
		if !pluginActive(p, cfg) {
			continue
		}
		wg.Add(1)
		go func(pl SourcePlugin) {
			defer wg.Done()
			timeout := defaultTimeout
			if pl.Name() == "Subfinder-CLI" {
				timeout = subfinderTimeout
			}
			pCtx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()

			raw, err := pl.Discover(pCtx, root, cfg)
			res := PluginResult{Name: pl.Name()}
			localBare := map[string]struct{}{}
			localPorts := map[string]struct{}{}

			for _, h := range raw {
				h = cleanHost(h)
				if h == "" {
					continue
				}
				if idx := strings.LastIndexByte(h, ':'); idx > 0 {
					bare, port := h[:idx], h[idx+1:]
					if bare != root && !strings.HasSuffix(bare, "."+root) {
						continue
					}
					if port == "80" || port == "443" {
						localBare[bare] = struct{}{}
					} else {
						localPorts[bare+":"+port] = struct{}{}
						localBare[bare] = struct{}{}
					}
				} else if h == root || strings.HasSuffix(h, "."+root) {
					localBare[h] = struct{}{}
				}
			}

			mu.Lock()
			for b := range localBare {
				bareSet[b] = struct{}{}
				if hostSources[b] == nil {
					hostSources[b] = map[string]bool{}
				}
				hostSources[b][pl.Name()] = true
			}
			for hp := range localPorts {
				portSet[hp] = struct{}{}
			}
			res.Count = len(localBare)
			if err != nil {
				short := sanitizeErrReason(err, cfg)
				if len(localBare) > 0 {
					res.Partial = true
					res.Error = short
				} else {
					res.Error = short
				}
			}
			results = append(results, res)
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	// Deterministic ordering
	dr := DiscoverResult{
		HostSources: make(map[string][]string, len(hostSources)),
		Results:     results,
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	for h := range bareSet {
		dr.Hosts = append(dr.Hosts, h)
		sources := make([]string, 0, len(hostSources[h]))
		for s := range hostSources[h] {
			sources = append(sources, s)
		}
		sort.Strings(sources)
		dr.HostSources[h] = sources
	}
	for hp := range portSet {
		dr.PortHosts = append(dr.PortHosts, hp)
	}
	sort.Strings(dr.Hosts)
	sort.Strings(dr.PortHosts)
	return dr
}

func sanitizeErrReason(err error, cfg Config) string {
	s := err.Error()
	// Never leak API keys into logs / plugin summaries
	for _, secret := range []string{cfg.FofaKey, cfg.HunterKey, cfg.QuakeKey, cfg.OTXKey} {
		if strings.TrimSpace(secret) != "" {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	s = strings.ReplaceAll(s, "\n", " ")
	if strings.Contains(s, "context deadline exceeded") {
		s = "超时"
	} else if strings.HasPrefix(s, "HTTP 429") {
		s = "HTTP 429 限流"
	} else if strings.HasPrefix(s, "HTTP 503") {
		s = "HTTP 503 服务繁忙"
	}
	if len([]rune(s)) > 60 {
		s = string([]rune(s)[:60]) + "…"
	}
	return s
}

func cleanHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if at := strings.LastIndexByte(h, '@'); at >= 0 {
		h = h[at+1:]
	}
	if idx := strings.IndexAny(h, "/?#"); idx >= 0 {
		h = h[:idx]
	}
	h = strings.TrimPrefix(h, "*.")
	if colon := strings.LastIndexByte(h, ':'); colon > 0 {
		hostPart := strings.TrimSuffix(h[:colon], ".")
		portPart := h[colon+1:]
		isDigits := portPart != ""
		for _, c := range portPart {
			if c < '0' || c > '9' {
				isDigits = false
				break
			}
		}
		if !isDigits {
			return ""
		}
		h = hostPart + ":" + portPart
	} else {
		h = strings.TrimSuffix(h, ".")
	}
	if h == "" || strings.ContainsAny(h, " \t\n\r*") {
		return ""
	}
	return h
}

func joinHostPort(host, port string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" || port == "" || port == "0" {
		return host
	}
	if strings.Contains(host, ":") {
		return host
	}
	return host + ":" + port
}

// httpGet fetches rawURL with optional explicit proxy. For overseas passive sources
// (explicit proxy empty and useEnvProxy=true) it falls back to system environment proxy settings.
func httpGet(ctx context.Context, rawURL string, headers map[string]string, proxyURL string) ([]byte, error) {
	return httpGetEx(ctx, rawURL, headers, proxyURL, 18*time.Second, true)
}

func httpGetDirect(ctx context.Context, rawURL string, headers map[string]string, timeout time.Duration) ([]byte, error) {
	return httpGetEx(ctx, rawURL, headers, "", timeout, false)
}

func httpGetEx(ctx context.Context, rawURL string, headers map[string]string, proxyURL string, timeout time.Duration, useEnvProxy bool) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	if strings.Contains(rawURL, "fofa") || strings.Contains(rawURL, "/api/v1/") {
		ua = "Zorvyn-Monitor/4.2 (Authorized Asset Monitoring)"
	}
	req.Header.Set("User-Agent", ua)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DisableKeepAlives:     true,
	}
	if strings.TrimSpace(proxyURL) != "" {
		if pu, err := url.Parse(strings.TrimSpace(proxyURL)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	} else if useEnvProxy {
		tr.Proxy = http.ProxyFromEnvironment
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 120))
		msg := strings.TrimSpace(strings.ReplaceAll(string(snippet), "\n", " "))
		if len(msg) > 60 {
			msg = msg[:60]
		}
		if strings.Contains(msg, "<") && strings.Contains(msg, "html") {
			msg = "blocked/html"
		}
		if msg != "" {
			return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 6*1024*1024))
}

// --- 1. crt.sh ---
type crtshPlugin struct{}

func (p *crtshPlugin) Name() string            { return "crt.sh" }
func (p *crtshPlugin) Enabled(cfg Config) bool { return cfg.EnableLegacyPassive }
func (p *crtshPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	u := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", root)
	body, err := httpGet(ctx, u, nil, cfg.SourceProxy)
	if err != nil {
		// crt.sh frequently 502s transiently: retry once
		time.Sleep(1200 * time.Millisecond)
		if ctx.Err() == nil {
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			body, err = httpGet(cctx, u, nil, cfg.SourceProxy)
			cancel()
		}
	}
	if err != nil {
		return nil, err
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		out = append(out, strings.Split(e.NameValue, "\n")...)
	}
	return out, nil
}

// --- 2. HackerTarget (anonymous quota easily exhausted; opt-in) ---
type hackerTargetPlugin struct{}

func (p *hackerTargetPlugin) Name() string            { return "HackerTarget" }
func (p *hackerTargetPlugin) Enabled(cfg Config) bool { return cfg.EnableLegacyPassive }
func (p *hackerTargetPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", root), nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	text := string(body)
	low := strings.ToLower(strings.TrimSpace(text))
	if strings.Contains(text, "API count exceeded") || strings.HasPrefix(low, "error") {
		return nil, fmt.Errorf("限流额度用尽")
	}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		parts := strings.Split(line, ",")
		if len(parts) > 0 && parts[0] != "" {
			out = append(out, parts[0])
		}
	}
	return out, nil
}

// --- 3. Anubis (jldc.me, Cloudflare-blocked from many IPs; opt-in) ---
type anubisPlugin struct{}

func (p *anubisPlugin) Name() string            { return "Anubis" }
func (p *anubisPlugin) Enabled(cfg Config) bool { return cfg.EnableLegacyPassive }
func (p *anubisPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://jldc.me/anubis/subdomains/%s", root), nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var out []string
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- 4. AlienVault OTX (passive_dns now requires API key) ---
type alienVaultPlugin struct{}

func (p *alienVaultPlugin) Name() string            { return "AlienVault-OTX" }
func (p *alienVaultPlugin) Enabled(cfg Config) bool { return strings.TrimSpace(cfg.OTXKey) != "" }
func (p *alienVaultPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	hdrs := map[string]string{"X-OTX-API-KEY": strings.TrimSpace(cfg.OTXKey)}
	body, err := httpGet(ctx, fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", root), hdrs, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var resp struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, item := range resp.PassiveDNS {
		out = append(out, item.Hostname)
	}
	return out, nil
}

// --- 5. CertSpotter (with forward pagination & graceful 429 partial retention) ---
type certSpotterPlugin struct{}

func (p *certSpotterPlugin) Name() string          { return "CertSpotter" }
func (p *certSpotterPlugin) Enabled(_ Config) bool { return true }
func (p *certSpotterPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	// Unauthenticated CertSpotter allows only 10 requests PER HOUR per egress IP
	// (X-Ratelimit-Limit: 10, Retry-After: 3600). Never retry 429 (Retry-After is an hour,
	// retrying only burns more of the hourly budget) and fetch page 0 only (page 0 already
	// contains the active hostnames for typical org domains; 4 targets x 2 rounds = 8 req/h
	// fits inside the 10/h budget).
	u := fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", url.QueryEscape(root))
	if err := certSpotterGate.acquire(ctx); err != nil {
		return nil, err
	}
	body, err := httpGetEx(ctx, u, nil, cfg.SourceProxy, 15*time.Second, false)
	certSpotterGate.release()
	if err != nil {
		if strings.HasPrefix(err.Error(), "HTTP 429") {
			return nil, fmt.Errorf("HTTP 429 限流")
		}
		return nil, err
	}
	var resp []struct {
		ID       string   `json:"id"`
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, item := range resp {
		out = append(out, item.DNSNames...)
	}
	return dedupInScopeHosts(out, root), nil
}

// --- 6. FOFA (paginated, partial-tolerant, returns bare + non-standard port endpoints) ---
const defaultFofaBaseURL = "https://fofa.info"

type fofaPlugin struct{}

func (p *fofaPlugin) Name() string { return "FOFA" }
func (p *fofaPlugin) Enabled(cfg Config) bool {
	return strings.TrimSpace(cfg.FofaKey) != ""
}

func fofaBaseURL(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultFofaBaseURL, nil
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("无效的 FOFA 接口地址: %s", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("FOFA 接口地址仅支持 http/https 协议")
	}
	p := strings.TrimRight(u.Path, "/")
	if idx := strings.Index(strings.ToLower(p), "/api/v1"); idx >= 0 {
		p = p[:idx]
	}
	p = strings.TrimRight(p, "/")
	u.Path = p
	u.RawQuery = ""
	u.Fragment = ""
	return strings.TrimRight(u.String(), "/"), nil
}

func (p *fofaPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	base, err := fofaBaseURL(cfg.FofaURL)
	if err != nil {
		return nil, err
	}
	maxPages := cfg.FofaMaxPages
	if maxPages <= 0 {
		maxPages = 6 // 6 * 500 = 3000 records
	}
	if maxPages > 20 {
		maxPages = 20
	}
	qbase64 := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`domain="%s"`, root)))
	seen := map[string]struct{}{}
	var out []string

	for page := 1; page <= maxPages; page++ {
		params := url.Values{}
		params.Set("key", strings.TrimSpace(cfg.FofaKey))
		if email := strings.TrimSpace(cfg.FofaEmail); email != "" {
			params.Set("email", email)
		}
		params.Set("qbase64", qbase64)
		params.Set("size", "500")
		params.Set("page", fmt.Sprintf("%d", page))
		params.Set("fields", "host,ip,port")
		reqURL := base + "/api/v1/search/all?" + params.Encode()

		// Use a shorter per-page context so a hung page cannot eat the entire plugin budget
		pCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
		body, err := httpGet(pCtx, reqURL, nil, "")
		cancel()

		// Retry once on transient upstream failure (mirrors often return 上游服务暂时不可用)
		if err != nil || isFofaUpstreamErr(body) {
			if page == 1 && ctx.Err() != nil {
				if err == nil {
					err = ctx.Err()
				}
				return out, err
			}
			select {
			case <-ctx.Done():
				if len(out) > 0 {
					return out, nil
				}
				return nil, ctx.Err()
			case <-time.After(1200 * time.Millisecond):
			}
			pCtx2, cancel2 := context.WithTimeout(ctx, 18*time.Second)
			body, err = httpGet(pCtx2, reqURL, nil, "")
			cancel2()
		}

		if err != nil {
			if len(out) > 0 {
				return out, nil // keep partial pages!
			}
			return nil, err
		}
		var resp struct {
			Size    int             `json:"size"`
			Error   bool            `json:"error"`
			ErrMsg  string          `json:"errmsg"`
			Results [][]interface{} `json:"results"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		if resp.Error {
			if len(out) > 0 {
				return out, nil
			}
			return nil, fmt.Errorf("%s", resp.ErrMsg)
		}
		for _, row := range resp.Results {
			if len(row) == 0 {
				continue
			}
			hostStr, _ := row[0].(string)
			cleaned := cleanHost(hostStr)
			if cleaned == "" {
				continue
			}
			if strings.Contains(cleaned, ":") {
				// host already contains port (possibly host:80 from FOFA): emit as-is and bare handled by Manager
				if _, ok := seen[cleaned]; !ok {
					seen[cleaned] = struct{}{}
					out = append(out, cleaned)
				}
				continue
			}
			portStr := ""
			if len(row) > 2 {
				switch v := row[2].(type) {
				case float64:
					if v > 0 {
						portStr = fmt.Sprintf("%.0f", v)
					}
				case string:
					portStr = v
				}
			}
			// Always include bare hostname so 80/443 probing sees it too
			if _, ok := seen[cleaned]; !ok {
				seen[cleaned] = struct{}{}
				out = append(out, cleaned)
			}
			if portStr != "80" && portStr != "443" && portStr != "" && portStr != "0" {
				hp := joinHostPort(cleaned, portStr)
				if _, ok := seen[hp]; !ok {
					seen[hp] = struct{}{}
					out = append(out, hp)
				}
			}
		}
		// Stop when all reported results fetched, page returned nothing new, or short last page
		if len(resp.Results) == 0 || len(resp.Results) < 500 || (resp.Size > 0 && page*500 >= resp.Size) {
			break
		}
	}
	return out, nil
}

func isFofaUpstreamErr(body []byte) bool {
	if len(body) == 0 {
		return false
	}
	var m struct {
		Error  bool   `json:"error"`
		ErrMsg string `json:"errmsg"`
	}
	if json.Unmarshal(body, &m) == nil && m.Error {
		return strings.Contains(m.ErrMsg, "暂时不可用") || strings.Contains(strings.ToLower(m.ErrMsg), "timeout") || strings.Contains(m.ErrMsg, "稍后")
	}
	return false
}

// FofaAccountInfo is the account/quota summary returned by FOFA /api/v1/info/my.
type FofaAccountInfo struct {
	BaseURL        string `json:"base_url"`
	Email          string `json:"email"`
	Username       string `json:"username"`
	IsVIP          bool   `json:"isvip"`
	VIPLevel       int    `json:"vip_level"`
	RemainAPIQuery int64  `json:"remain_api_query"`
	RemainAPIData  int64  `json:"remain_api_data"`
	Expiration     string `json:"expiration"`
}

// TestFofa validates a FOFA base URL + key by querying /api/v1/info/my.
func TestFofa(ctx context.Context, baseURL, key string) (*FofaAccountInfo, error) {
	base, err := fofaBaseURL(baseURL)
	if err != nil {
		return nil, err
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, fmt.Errorf("请填写 FOFA API Key")
	}
	params := url.Values{}
	params.Set("key", key)
	reqURL := base + "/api/v1/info/my?" + params.Encode()
	body, err := httpGetDirect(ctx, reqURL, nil, 18*time.Second)
	if err != nil {
		msg := err.Error()
		msg = strings.ReplaceAll(msg, key, "***")
		msg = strings.ReplaceAll(msg, url.QueryEscape(key), "***")
		return nil, fmt.Errorf("%s", msg)
	}
	var resp struct {
		Error          bool   `json:"error"`
		ErrMsg         string `json:"errmsg"`
		Email          string `json:"email"`
		Username       string `json:"username"`
		IsVIP          bool   `json:"isvip"`
		VIPLevel       int    `json:"vip_level"`
		RemainAPIQuery int64  `json:"remain_api_query"`
		RemainAPIData  int64  `json:"remain_api_data"`
		Expiration     string `json:"expiration"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("响应不是有效的 FOFA JSON（请确认接口地址正确）")
	}
	if resp.Error {
		msg := strings.TrimSpace(resp.ErrMsg)
		if msg == "" {
			msg = "接口返回错误"
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return &FofaAccountInfo{
		BaseURL:        base,
		Email:          resp.Email,
		Username:       resp.Username,
		IsVIP:          resp.IsVIP,
		VIPLevel:       resp.VIPLevel,
		RemainAPIQuery: resp.RemainAPIQuery,
		RemainAPIData:  resp.RemainAPIData,
		Expiration:     resp.Expiration,
	}, nil
}

// --- 7. Hunter (鹰图) ---
type hunterPlugin struct{}

func (p *hunterPlugin) Name() string { return "Hunter" }
func (p *hunterPlugin) Enabled(cfg Config) bool {
	return strings.TrimSpace(cfg.HunterKey) != ""
}
func (p *hunterPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	q := base64.URLEncoding.EncodeToString([]byte(fmt.Sprintf(`domain.suffix="%s"`, root)))
	seen := map[string]struct{}{}
	var out []string
	for page := 1; page <= 3; page++ {
		u := fmt.Sprintf("https://hunter.qianxin.com/openApi/search?api-key=%s&search=%s&page=%d&page_size=100", url.QueryEscape(cfg.HunterKey), q, page)
		body, err := httpGetDirect(ctx, u, nil, 18*time.Second)
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		var resp struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Total int `json:"total"`
				Arr   []struct {
					Domain string      `json:"domain"`
					Port   interface{} `json:"port"`
				} `json:"arr"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		if resp.Code != 200 {
			if len(out) > 0 {
				return out, nil
			}
			msg := resp.Message
			if msg == "" {
				msg = fmt.Sprintf("code %d", resp.Code)
			}
			return nil, fmt.Errorf("Hunter %s", msg)
		}
		for _, a := range resp.Data.Arr {
			h := cleanHost(a.Domain)
			if h == "" {
				continue
			}
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				out = append(out, h)
			}
			portStr := ""
			switch v := a.Port.(type) {
			case float64:
				if v > 0 {
					portStr = fmt.Sprintf("%.0f", v)
				}
			case string:
				portStr = v
			}
			if portStr != "" && portStr != "80" && portStr != "443" {
				hp := joinHostPort(h, portStr)
				if _, ok := seen[hp]; !ok {
					seen[hp] = struct{}{}
					out = append(out, hp)
				}
			}
		}
		if len(resp.Data.Arr) == 0 || page*100 >= resp.Data.Total {
			break
		}
	}
	return out, nil
}

// --- 8. Quake (360) ---
type quakePlugin struct{}

func (p *quakePlugin) Name() string { return "Quake" }
func (p *quakePlugin) Enabled(cfg Config) bool {
	return strings.TrimSpace(cfg.QuakeKey) != ""
}
func (p *quakePlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	payload := fmt.Sprintf(`{"query":"domain: %s","size":500,"include":["service.http.host","port"]}`, root)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://quake.360.net/api/v3/search/quake_service", strings.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-QuakeToken", cfg.QuakeKey)
	req.Header.Set("Content-Type", "application/json")
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
	client := &http.Client{Transport: tr, Timeout: 18 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var data struct {
		Code interface{} `json:"code"`
		Data []struct {
			Port    int `json:"port"`
			Service struct {
				HTTP struct {
					Host string `json:"host"`
				} `json:"http"`
			} `json:"service"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	if data.Code != nil {
		cs := fmt.Sprint(data.Code)
		if cs != "0" && cs != "<nil>" {
			return nil, fmt.Errorf("Quake code %s", cs)
		}
	}
	var out []string
	for _, d := range data.Data {
		h := cleanHost(d.Service.HTTP.Host)
		if h == "" {
			continue
		}
		out = append(out, h)
		if d.Port != 80 && d.Port != 443 && d.Port != 0 {
			out = append(out, joinHostPort(h, fmt.Sprintf("%d", d.Port)))
		}
	}
	return out, nil
}

// --- 9. Subfinder CLI Plugin (streaming harvest: NEVER discards results found before timeout) ---
type subfinderPlugin struct{}

func (p *subfinderPlugin) Name() string { return "Subfinder-CLI" }
func (p *subfinderPlugin) Enabled(_ Config) bool {
	_, err := exec.LookPath("subfinder")
	return err == nil
}
func (p *subfinderPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	// Supplemental subfinder source: hudsonrock (not queried by our native plugins).
	// TH-C, ScanMalware, SubdomainCenter and ShodanCT are queried natively with global rate
	// gates and backoff (far more stable and complete than concurrent subfinder runs).
	cmd := exec.Command("subfinder",
		"-d", root, "-silent", "-duc", "-max-time", "2",
		"-s", "hudsonrock",
		"-timeout", "10")
	cmd.Env = os.Environ()
	if strings.TrimSpace(cfg.SourceProxy) != "" {
		cmd.Env = append(cmd.Env, "HTTP_PROXY="+cfg.SourceProxy, "HTTPS_PROXY="+cfg.SourceProxy, "http_proxy="+cfg.SourceProxy, "https_proxy="+cfg.SourceProxy)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = io.Discard
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	var (
		mu    sync.Mutex
		lines []string
	)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			s := strings.TrimSpace(sc.Text())
			if s != "" {
				mu.Lock()
				lines = append(lines, s)
				mu.Unlock()
			}
		}
	}()

	waitDone := make(chan error, 1)
	go func() { waitDone <- cmd.Wait() }()

	timedOut := false
	select {
	case err = <-waitDone:
		<-readDone
	case <-ctx.Done():
		timedOut = true
		_ = cmd.Process.Kill()
		select {
		case <-waitDone:
		case <-time.After(3 * time.Second):
		}
		select {
		case <-readDone:
		case <-time.After(1 * time.Second):
		}
	}

	mu.Lock()
	out := append([]string(nil), lines...)
	mu.Unlock()

	if timedOut {
		if len(out) > 0 {
			return out, fmt.Errorf("超时截断(保留已发现结果)")
		}
		return nil, ctx.Err()
	}
	if err != nil && len(out) == 0 {
		return nil, err
	}
	return out, nil
}

// --- 10. RapidDNS (domestic-friendly, filters <td> to valid subdomains only) ---
var rapidDNSRe = regexp.MustCompile(`(?i)<td>\s*([a-z0-9_][a-z0-9._-]*\.[a-z]{2,})\s*</td>`)

type rapidDNSPlugin struct{}

func (p *rapidDNSPlugin) Name() string          { return "RapidDNS" }
func (p *rapidDNSPlugin) Enabled(_ Config) bool { return true }
func (p *rapidDNSPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	hdrs := map[string]string{
		"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
		"Referer":         "https://rapiddns.io/subdomain",
	}
	body, err := httpGet(ctx, fmt.Sprintf("https://rapiddns.io/subdomain/%s?full=1", root), hdrs, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	matches := rapidDNSRe.FindAllStringSubmatch(string(body), -1)
	seen := map[string]struct{}{}
	var out []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if h == root || strings.HasSuffix(h, "."+root) {
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// --- 11. WaybackArchive (collapse=host to maximize distinct subdomains per page) ---
type waybackPlugin struct{}

func (p *waybackPlugin) Name() string            { return "Wayback" }
func (p *waybackPlugin) Enabled(cfg Config) bool { return cfg.EnableLegacyPassive }
func (p *waybackPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	u := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original&collapse=host&limit=10000", root)
	pCtx, cancel := context.WithTimeout(ctx, 22*time.Second)
	defer cancel()
	body, err := httpGet(pCtx, u, nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var out []string
	for i, r := range rows {
		if i == 0 || len(r) == 0 {
			continue
		}
		h := cleanHost(r[0])
		if h != "" {
			if _, ok := seen[h]; !ok {
				seen[h] = struct{}{}
				out = append(out, h)
			}
		}
	}
	return out, nil
}

// --- 12. SubdomainCenter ---
type subdomainCenterPlugin struct{}

func (p *subdomainCenterPlugin) Name() string          { return "SubdomainCenter" }
func (p *subdomainCenterPlugin) Enabled(_ Config) bool { return true }
func (p *subdomainCenterPlugin) Discover(ctx context.Context, root string, _ Config) ([]string, error) {
	u := fmt.Sprintf("https://api.subdomain.center/?domain=%s", root)
	// Global per-source rate gate (2 concurrent, >=1.5s spacing) + exponential backoff on 429/503
	// eliminates source flaps across rounds when multiple targets scan concurrently.
	body, err := nativeDoWithBackoff(ctx, subCenterGate, 5, func() ([]byte, error) {
		return nativeHTTPRequest(ctx, http.MethodGet, u, nil, map[string]string{"Accept": "application/json,*/*"})
	})
	if err != nil {
		return nil, err
	}
	var raw []string
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, s := range raw {
		h := cleanHost(s)
		if h != "" && (h == root || strings.HasSuffix(h, "."+root)) && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	return out, nil
}

// --- 13. IP138 (domestic free passive source, direct connection, always direct) ---
type ip138Plugin struct{}

func (p *ip138Plugin) Name() string          { return "IP138" }
func (p *ip138Plugin) Enabled(_ Config) bool { return true }
func (p *ip138Plugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	// Direct connection with CDN edge-IP failover + proxy fallback when direct egress is WAF-blocked.
	body, err := fetchIP138URL(ctx, "/"+url.PathEscape(root)+"/domain.htm", cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`(?i)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*\.` + regexp.QuoteMeta(root) + `)`)
	seen := map[string]struct{}{}
	var out []string
	for _, m := range re.FindAllString(string(body), -1) {
		h := strings.ToLower(m)
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out, nil
}

// --- 14. URLScan.io (also inspects task.domain which carries the queried subdomains) ---
type urlscanPlugin struct{}

func (p *urlscanPlugin) Name() string          { return "URLScan" }
func (p *urlscanPlugin) Enabled(_ Config) bool { return true }
func (p *urlscanPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://urlscan.io/api/v1/search/?q=domain:%s&size=200", root), nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Results []struct {
			Page struct {
				Domain string `json:"domain"`
			} `json:"page"`
			Task struct {
				Domain string `json:"domain"`
				URL    string `json:"url"`
			} `json:"task"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range resp.Results {
		for _, d := range []string{r.Page.Domain, r.Task.Domain, cleanHost(r.Task.URL)} {
			h := strings.ToLower(strings.TrimSpace(d))
			if h != "" {
				out = append(out, h)
			}
		}
	}
	return out, nil
}
