package edu

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

//go:embed schools_db.csv
var schoolsDBCSV []byte

type SchoolEntry struct {
	Name     string `json:"name"`
	EduType  string `json:"edu_type"`
	Province string `json:"province,omitempty"`
	Domain   string `json:"domain,omitempty"`
	Vulns    int    `json:"vulns"`
	Custom   bool   `json:"custom,omitempty"`
}

type ResolveResult struct {
	Name       string            `json:"name"`
	EduType    string            `json:"edu_type"`
	EduVulns   int               `json:"edu_vulns"`
	Candidates []string          `json:"candidates"`
	Titles     map[string]string `json:"titles,omitempty"`
	Warning    string            `json:"warning,omitempty"`
}

var (
	schoolsMu sync.RWMutex
	schools   []SchoolEntry
	schoolIdx = make(map[string]int)
)

func init() {
	r := csv.NewReader(bytes.NewReader(schoolsDBCSV))
	records, err := r.ReadAll()
	if err != nil {
		return
	}
	for i, rec := range records {
		if i == 0 || len(rec) < 1 {
			continue
		}
		name := strings.TrimSpace(rec[0])
		if name == "" {
			continue
		}
		et := ClassifyEduType(name)
		if len(rec) >= 2 && strings.TrimSpace(rec[1]) != "" {
			et = strings.TrimSpace(rec[1])
		}
		prov := ""
		if len(rec) >= 3 {
			prov = strings.TrimSpace(rec[2])
		}
		dom := ""
		if len(rec) >= 4 {
			dom = strings.TrimSpace(rec[3])
		}
		vulns := 0
		if len(rec) >= 5 {
			vulns, _ = strconv.Atoi(strings.TrimSpace(rec[4]))
		}
		schoolIdx[name] = len(schools)
		schools = append(schools, SchoolEntry{
			Name:     name,
			EduType:  et,
			Province: prov,
			Domain:   dom,
			Vulns:    vulns,
		})
	}
}

// AddCustomSchools merges user-imported schools into the in-memory directory in O(N+M).
func AddCustomSchools(entries []SchoolEntry) int {
	schoolsMu.Lock()
	defer schoolsMu.Unlock()
	var newEntries []SchoolEntry
	seenNew := make(map[string]struct{})
	for _, e := range entries {
		e.Name = strings.TrimSpace(e.Name)
		if e.Name == "" {
			continue
		}
		if e.EduType == "" {
			e.EduType = ClassifyEduType(e.Name)
		}
		e.Custom = true
		if idx, exists := schoolIdx[e.Name]; exists {
			if e.EduType != "" {
				schools[idx].EduType = e.EduType
			}
			if e.Province != "" {
				schools[idx].Province = e.Province
			}
			if e.Domain != "" {
				schools[idx].Domain = e.Domain
			}
			schools[idx].Custom = true
		} else if _, dup := seenNew[e.Name]; !dup {
			seenNew[e.Name] = struct{}{}
			newEntries = append(newEntries, e)
		}
	}
	if len(newEntries) > 0 {
		// Prepend custom schools once so users see their newly imported list immediately
		schools = append(newEntries, schools...)
		schoolIdx = make(map[string]int, len(schools))
		for i, s := range schools {
			schoolIdx[s.Name] = i
		}
	}
	return len(newEntries)
}

func TotalCount() int {
	schoolsMu.RLock()
	defer schoolsMu.RUnlock()
	return len(schools)
}

// ClassifyEduType categorizes an education institution into 6 clear types.
func ClassifyEduType(name string) string {
	switch {
	case strings.Contains(name, "幼儿园") || strings.Contains(name, "幼教") || strings.Contains(name, "托幼"):
		return "幼儿园"
	case strings.Contains(name, "小学") || strings.Contains(name, "附小"):
		return "小学"
	case strings.Contains(name, "中学") || strings.Contains(name, "高中") || strings.Contains(name, "初中") ||
		strings.Contains(name, "一中") || strings.Contains(name, "二中") || strings.Contains(name, "三中") ||
		strings.Contains(name, "职高") || strings.Contains(name, "中专") || strings.Contains(name, "技校") ||
		strings.Contains(name, "职业学校") || strings.Contains(name, "外国语学校") || strings.Contains(name, "实验学校"):
		return "中学"
	case strings.Contains(name, "教育厅") || strings.Contains(name, "教育局") || strings.Contains(name, "教委") ||
		strings.Contains(name, "考试院") || strings.Contains(name, "电教馆") || strings.Contains(name, "教科院") ||
		strings.Contains(name, "信息中心") || strings.Contains(name, "通报中心") || strings.Contains(name, "教育部"):
		return "教育厅/教育局"
	case strings.Contains(name, "大学") || strings.Contains(name, "学院") || strings.Contains(name, "专科") ||
		strings.Contains(name, "党校") || strings.Contains(name, "研究生") || strings.Contains(name, "职业技术"):
		return "大学/高校"
	default:
		return "其他教育单位"
	}
}

// SearchSchools performs fast fuzzy search over the embedded + custom institutions.
func SearchSchools(query string, eduType string, limit int) []SchoolEntry {
	if limit <= 0 {
		limit = 20
	}
	q := strings.ToLower(strings.TrimSpace(query))
	schoolsMu.RLock()
	defer schoolsMu.RUnlock()

	var out []SchoolEntry
	for _, s := range schools {
		if eduType != "" && eduType != "all" && s.EduType != eduType {
			continue
		}
		if q == "" || strings.Contains(strings.ToLower(s.Name), q) {
			out = append(out, s)
			if len(out) >= limit {
				break
			}
		}
	}
	return out
}

type DirectoryPage struct {
	Items      []SchoolEntry `json:"items"`
	Total      int           `json:"total"`
	LibraryAll int           `json:"library_all"`
	Page       int           `json:"page"`
	Size       int           `json:"size"`
}

// BrowseDirectory filters the 31,500+ schools by category, province, domain presence, and query.
func BrowseDirectory(query, eduType, province string, hasDomainOnly bool, page, size int) DirectoryPage {
	if page <= 0 {
		page = 1
	}
	if size <= 0 || size > 100 {
		size = 24
	}
	q := strings.ToLower(strings.TrimSpace(query))
	prov := strings.TrimSpace(province)

	schoolsMu.RLock()
	defer schoolsMu.RUnlock()
	libAll := len(schools)

	start := (page - 1) * size
	pageItems := make([]SchoolEntry, 0, size)
	total := 0
	for _, s := range schools {
		if eduType != "" && eduType != "all" && s.EduType != eduType {
			continue
		}
		if prov != "" && prov != "all" {
			if s.Province != prov && !strings.Contains(s.Name, prov) {
				continue
			}
		}
		if hasDomainOnly && s.Domain == "" {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(s.Name), q) && !strings.Contains(s.Domain, q) {
			continue
		}
		if total >= start && len(pageItems) < size {
			pageItems = append(pageItems, s)
		}
		total++
	}

	return DirectoryPage{Items: pageItems, Total: total, LibraryAll: libAll, Page: page, Size: size}
}

func LookupSchool(name string) (SchoolEntry, bool) {
	n := strings.TrimSpace(name)
	schoolsMu.RLock()
	defer schoolsMu.RUnlock()
	if idx, ok := schoolIdx[n]; ok {
		return schools[idx], true
	}
	return SchoolEntry{Name: n, EduType: ClassifyEduType(n)}, false
}

var (
	eduDomainRe  = regexp.MustCompile(`(?i)\b(?:www\.)?([a-z0-9-]+\.edu\.cn)\b`)
	genDomainRe  = regexp.MustCompile(`(?i)https?://(?:www\.)?([a-z0-9-]+\.(?:edu\.cn|cn|com\.cn|org\.cn|net\.cn|com|org))\b`)
	noiseDomains = map[string]bool{
		"bing.com": true, "baidu.com": true, "zhihu.com": true, "weibo.com": true,
		"qq.com": true, "163.com": true, "sina.com.cn": true, "sohu.com": true,
		"gov.cn": true, "moe.gov.cn": true, "gaokao.cn": true, "eol.cn": true,
		"chsi.com.cn": true, "w3.org": true, "microsoft.com": true, "github.com": true,
		"wikipedia.org": true, "baike.com": true, "douyin.com": true, "bilibili.com": true,
		"cnki.net": true, "360.cn": true, "sogou.com": true, "toutiao.com": true,
		"chinaz.com": true, "aizhan.com": true, "gx211.cn": true, "dxsbb.com": true,
		"51sxue.com": true, "xuexila.com": true, "12377.cn": true, "miit.gov.cn": true,
	}
)

// ResolveDomain uses built-in domain first, then queries public search results for missing domains.
func ResolveDomain(ctx context.Context, schoolName string, proxyURL string) ResolveResult {
	entry, _ := LookupSchool(schoolName)
	res := ResolveResult{
		Name:     entry.Name,
		EduType:  entry.EduType,
		EduVulns: entry.Vulns,
	}

	if entry.Domain != "" {
		res.Candidates = []string{entry.Domain}
		return res
	}

	dialer := &net.Dialer{Timeout: 4 * time.Second}
	isBlockedEduIP := func(ip net.IP) bool {
		return ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
	}
	tr := &http.Transport{
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 6 * time.Second,
		DisableKeepAlives:     true,
		DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(dctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("DNS lookup failed for %s", host)
			}
			for _, ip := range ips {
				if isBlockedEduIP(ip.IP) {
					return nil, fmt.Errorf("blocked non-public address: %s", ip.IP.String())
				}
			}
			return dialer.DialContext(dctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
	}
	if strings.TrimSpace(proxyURL) != "" {
		rawProxy := strings.TrimSpace(proxyURL)
		if pu, err := url.Parse(rawProxy); err == nil && (pu.Scheme == "http" || pu.Scheme == "https" || pu.Scheme == "socks5") && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || (req.URL.Scheme != "http" && req.URL.Scheme != "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	counts := make(map[string]int)
	queries := []string{
		"https://cn.bing.com/search?q=" + url.QueryEscape(entry.Name+" 官网 edu.cn"),
		"https://cn.bing.com/search?q=" + url.QueryEscape(entry.Name+" 官方网站"),
	}

	for _, qURL := range queries {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, qURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
		resp.Body.Close()
		body := string(bodyBytes)

		for _, m := range eduDomainRe.FindAllStringSubmatch(body, -1) {
			if len(m) >= 2 {
				d := strings.ToLower(m[1])
				if !noiseDomains[d] {
					counts[d] += 5
				}
			}
		}
		for _, m := range genDomainRe.FindAllStringSubmatch(body, -1) {
			if len(m) >= 2 {
				d := strings.ToLower(m[1])
				if !noiseDomains[d] && !strings.HasSuffix(d, ".bing.com") && !strings.HasSuffix(d, ".baidu.com") {
					counts[d] += 1
				}
			}
		}
	}

	type kv struct {
		d string
		c int
	}
	var ranked []kv
	for d, c := range counts {
		ranked = append(ranked, kv{d: d, c: c})
	}
	sort.Slice(ranked, func(i, j int) bool { return ranked[i].c > ranked[j].c })

	// Verify top candidates concurrently by fetching their homepage <title> (with GBK->UTF8 decoding)
	limit := min(8, len(ranked))
	titles := make(map[string]string)
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		matchedAny bool
	)
	for i := 0; i < limit; i++ {
		wg.Add(1)
		go func(idx int, domain string) {
			defer wg.Done()
			title := fetchHomepageTitle(ctx, client, domain)
			if title == "" {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			titles[domain] = title
			if titleMatchesSchool(title, entry.Name) {
				ranked[idx].c += 100
				matchedAny = true
			} else if entry.EduType != "教育厅/教育局" && (strings.Contains(title, "招生考试") || strings.Contains(title, "教育厅") || strings.Contains(title, "教育局")) {
				ranked[idx].c -= 50
			}
		}(i, ranked[i].d)
	}
	wg.Wait()
	sort.Slice(ranked, func(i, j int) bool { return ranked[i].c > ranked[j].c })

	res.Titles = make(map[string]string)
	for i, item := range ranked {
		if i >= 5 || item.c < 0 {
			break
		}
		res.Candidates = append(res.Candidates, item.d)
		if t, ok := titles[item.d]; ok {
			res.Titles[item.d] = t
		}
	}
	if !matchedAny && len(res.Candidates) > 0 {
		res.Warning = "未在候选官网首页标题中匹配到「" + entry.Name + "」，请核对括号内网站标题后再建档"
	}
	return res
}

var htmlTitleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func fetchHomepageTitle(ctx context.Context, client *http.Client, domain string) string {
	for _, u := range []string{"https://www." + domain, "https://" + domain, "http://www." + domain, "http://" + domain} {
		reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
		resp.Body.Close()
		cancel()
		if resp.StatusCode >= 400 {
			continue
		}
		if m := htmlTitleRe.FindSubmatch(raw); len(m) >= 2 {
			t := decodeTitleUTF8(m[1])
			if t != "" {
				return t
			}
		}
	}
	return ""
}

func decodeTitleUTF8(raw []byte) string {
	s := string(raw)
	if !utf8.Valid(raw) {
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw); err == nil {
			s = string(decoded)
		}
	}
	return strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
}

func titleMatchesSchool(title, schoolName string) bool {
	if strings.Contains(title, schoolName) {
		return true
	}
	clean := schoolName
	for _, p := range []string{"省", "市", "自治区", "特别行政区"} {
		if idx := strings.Index(clean, p); idx > 0 && idx < 12 {
			clean = clean[idx+len(p):]
			break
		}
	}
	runes := []rune(clean)
	if len(runes) >= 4 && strings.Contains(title, string(runes[:4])) {
		return true
	}
	return false
}
