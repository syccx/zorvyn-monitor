package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Config holds optional API credentials and advanced scan/digest settings.
type Config struct {
	FofaEmail        string `json:"fofa_email"`
	FofaKey          string `json:"fofa_key"`
	HunterKey        string `json:"hunter_key"`
	QuakeKey         string `json:"quake_key"`
	EnableExtraPorts bool   `json:"enable_extra_ports"` // 探测 8080/8443/8000/8888/9000
	AutoScreenshot   bool   `json:"auto_screenshot"`    // 巡检后自动后台截取重点/高关注在线资产快照
	DailyDigestHour  int    `json:"daily_digest_hour"`  // 0-23，-1 表示关闭
	DigestWebhookURL string `json:"digest_webhook_url"` // 每日汇总日报 Webhook
	SourceProxy      string `json:"source_proxy"`       // 海外被动源独立代理，如 http://127.0.0.1:7890
}

// SourcePlugin is the unified plugin interface for passive subdomain discovery (ScopeSentry style).
type SourcePlugin interface {
	Name() string
	Enabled(cfg Config) bool
	Discover(ctx context.Context, rootDomain string, cfg Config) ([]string, error)
}

// PluginResult records how many hosts each plugin returned.
type PluginResult struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Error string `json:"error,omitempty"`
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
			&ip138Plugin{},
			&urlscanPlugin{},
			&fofaPlugin{},
			&hunterPlugin{},
			&quakePlugin{},
			&subfinderPlugin{},
		},
	}
}

func (m *Manager) DiscoverAll(ctx context.Context, rootDomain string, cfg Config) ([]string, []PluginResult) {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		hostSet = map[string]struct{}{root: {}}
		results []PluginResult
	)

	for _, p := range m.plugins {
		if !p.Enabled(cfg) {
			continue
		}
		wg.Add(1)
		go func(pl SourcePlugin) {
			defer wg.Done()
			pCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()

			hosts, err := pl.Discover(pCtx, root, cfg)
			res := PluginResult{Name: pl.Name()}
			if err != nil {
				res.Error = err.Error()
			} else {
				validCount := 0
				mu.Lock()
				for _, h := range hosts {
					h = cleanHost(h)
					if h != "" && (h == root || strings.HasSuffix(h, "."+root)) {
						hostSet[h] = struct{}{}
						validCount++
					}
				}
				mu.Unlock()
				res.Count = validCount
			}
			mu.Lock()
			results = append(results, res)
			mu.Unlock()
		}(p)
	}
	wg.Wait()

	all := make([]string, 0, len(hostSet))
	for h := range hostSet {
		all = append(all, h)
	}
	return all, results
}

func cleanHost(raw string) string {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	if idx := strings.IndexAny(h, ":/?"); idx >= 0 {
		h = h[:idx]
	}
	h = strings.TrimPrefix(h, "*.")
	h = strings.TrimSuffix(h, ".")
	if h == "" || strings.ContainsAny(h, " \t\n\r*") {
		return ""
	}
	return h
}

func httpGet(ctx context.Context, rawURL string, headers map[string]string, proxyURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Zorvyn-Monitor/4.1 (Authorized Asset Monitoring)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	tr := &http.Transport{}
	if strings.TrimSpace(proxyURL) != "" {
		if pu, err := url.Parse(strings.TrimSpace(proxyURL)); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	client := &http.Client{Transport: tr, Timeout: 18 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
}

// --- 1. crt.sh ---
type crtshPlugin struct{}

func (p *crtshPlugin) Name() string          { return "crt.sh" }
func (p *crtshPlugin) Enabled(_ Config) bool { return true }
func (p *crtshPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", root), nil, cfg.SourceProxy)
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

// --- 2. HackerTarget ---
type hackerTargetPlugin struct{}

func (p *hackerTargetPlugin) Name() string          { return "HackerTarget" }
func (p *hackerTargetPlugin) Enabled(_ Config) bool { return true }
func (p *hackerTargetPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", root), nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	text := string(body)
	if strings.Contains(text, "API count exceeded") || strings.Contains(text, "error") {
		return nil, fmt.Errorf("rate limited or error")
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

// --- 3. Anubis (jldc.me) ---
type anubisPlugin struct{}

func (p *anubisPlugin) Name() string          { return "Anubis" }
func (p *anubisPlugin) Enabled(_ Config) bool { return true }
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

// --- 4. AlienVault OTX ---
type alienVaultPlugin struct{}

func (p *alienVaultPlugin) Name() string          { return "AlienVault-OTX" }
func (p *alienVaultPlugin) Enabled(_ Config) bool { return true }
func (p *alienVaultPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://otx.alienvault.com/api/v1/indicators/domain/%s/passive_dns", root), nil, cfg.SourceProxy)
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

// --- 5. CertSpotter ---
type certSpotterPlugin struct{}

func (p *certSpotterPlugin) Name() string          { return "CertSpotter" }
func (p *certSpotterPlugin) Enabled(_ Config) bool { return true }
func (p *certSpotterPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names", root), nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var resp []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, item := range resp {
		out = append(out, item.DNSNames...)
	}
	return out, nil
}

// --- 6. FOFA (Nemo_go style) ---
type fofaPlugin struct{}

func (p *fofaPlugin) Name() string { return "FOFA" }
func (p *fofaPlugin) Enabled(cfg Config) bool {
	return strings.TrimSpace(cfg.FofaEmail) != "" && strings.TrimSpace(cfg.FofaKey) != ""
}
func (p *fofaPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	qbase64 := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`domain="%s"`, root)))
	url := fmt.Sprintf("https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&size=500&fields=host", cfg.FofaEmail, cfg.FofaKey, qbase64)
	body, err := httpGet(ctx, url, nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Error   bool     `json:"error"`
		ErrMsg  string   `json:"errmsg"`
		Results []string `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	if resp.Error {
		return nil, fmt.Errorf("%s", resp.ErrMsg)
	}
	return resp.Results, nil
}

// --- 7. Hunter (鹰图) ---
type hunterPlugin struct{}

func (p *hunterPlugin) Name() string { return "Hunter" }
func (p *hunterPlugin) Enabled(cfg Config) bool {
	return strings.TrimSpace(cfg.HunterKey) != ""
}
func (p *hunterPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	q := base64.URLEncoding.EncodeToString([]byte(fmt.Sprintf(`domain.suffix="%s"`, root)))
	url := fmt.Sprintf("https://hunter.qianxin.com/openApi/search?api-key=%s&search=%s&page=1&page_size=100", cfg.HunterKey, q)
	body, err := httpGet(ctx, url, nil, "")
	if err != nil {
		return nil, err
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Arr []struct {
				Domain string `json:"domain"`
			} `json:"arr"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, a := range resp.Data.Arr {
		out = append(out, a.Domain)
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
	payload := fmt.Sprintf(`{"query":"domain: %s","size":200,"include":["service.http.host"]}`, root)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://quake.360.net/api/v3/search/quake_service", strings.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-QuakeToken", cfg.QuakeKey)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 18 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var data struct {
		Data []struct {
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
	var out []string
	for _, d := range data.Data {
		if d.Service.HTTP.Host != "" {
			out = append(out, d.Service.HTTP.Host)
		}
	}
	return out, nil
}

// --- 9. Subfinder CLI Plugin (EasyEASM style: auto-enabled if subfinder is in PATH) ---
type subfinderPlugin struct{}

func (p *subfinderPlugin) Name() string { return "Subfinder-CLI" }
func (p *subfinderPlugin) Enabled(_ Config) bool {
	_, err := exec.LookPath("subfinder")
	return err == nil
}
func (p *subfinderPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	cmd := exec.CommandContext(ctx, "subfinder", "-d", root, "-silent")
	if strings.TrimSpace(cfg.SourceProxy) != "" {
		cmd.Env = append(os.Environ(), "HTTP_PROXY="+cfg.SourceProxy, "HTTPS_PROXY="+cfg.SourceProxy)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	return strings.Split(string(out), "\n"), nil
}

// --- 10. RapidDNS (from subfinder free sources) ---
var rapidDNSRe = regexp.MustCompile(`(?i)<td>([a-z0-9._-]+\.[a-z]{2,})</td>`)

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
	var out []string
	for _, m := range matches {
		if len(m) >= 2 {
			out = append(out, m[1])
		}
	}
	return out, nil
}

// --- 11. WaybackArchive (from subfinder free sources) ---
type waybackPlugin struct{}

func (p *waybackPlugin) Name() string          { return "Wayback" }
func (p *waybackPlugin) Enabled(_ Config) bool { return true }
func (p *waybackPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	url := fmt.Sprintf("https://web.archive.org/cdx/search/cdx?url=*.%s/*&output=json&fl=original&collapse=urlkey&limit=500", root)
	body, err := httpGet(ctx, url, nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var rows [][]string
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	var out []string
	for i, r := range rows {
		if i == 0 || len(r) == 0 {
			continue
		}
		out = append(out, r[0])
	}
	return out, nil
}

// --- 12. SubdomainCenter (free fast aggregator) ---
type subdomainCenterPlugin struct{}

func (p *subdomainCenterPlugin) Name() string          { return "SubdomainCenter" }
func (p *subdomainCenterPlugin) Enabled(_ Config) bool { return true }
func (p *subdomainCenterPlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	body, err := httpGet(ctx, fmt.Sprintf("https://api.subdomain.center/?domain=%s", root), nil, cfg.SourceProxy)
	if err != nil {
		return nil, err
	}
	var out []string
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// --- 13. IP138 (OneForAll domestic free passive source, direct connection) ---
type ip138Plugin struct{}

func (p *ip138Plugin) Name() string          { return "IP138" }
func (p *ip138Plugin) Enabled(_ Config) bool { return true }
func (p *ip138Plugin) Discover(ctx context.Context, root string, _ Config) ([]string, error) {
	hdrs := map[string]string{
		"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "zh-CN,zh;q=0.9",
		"Referer":         "https://site.ip138.com/",
	}
	body, err := httpGet(ctx, fmt.Sprintf("https://site.ip138.com/%s/domain.htm", root), hdrs, "")
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.` + regexp.QuoteMeta(root) + `)`)
	return re.FindAllString(string(body), -1), nil
}

// --- 14. URLScan.io (from tomnomnom/assetfinder) ---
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
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var out []string
	for _, r := range resp.Results {
		if r.Page.Domain != "" {
			out = append(out, r.Page.Domain)
		}
	}
	return out, nil
}
