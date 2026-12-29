package collector

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

var (
	scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	hrefRe      = regexp.MustCompile(`(?i)href=["']([^"'#]+)["']`)

	// Curated high-value university, research & enterprise prefixes (deduplicated, ~480 words).
	commonPrefixes = dedupStrings([]string{
		// Core web & identity
		"www", "www1", "www2", "www3", "m", "wap", "wap2", "en", "english", "enroll",
		"mail", "webmail", "mail2", "smtp", "pop", "imap", "mx", "exmail",
		"vpn", "vpn1", "vpn2", "vpn3", "sslvpn", "webvpn", "webvpn1", "webvpn2", "easyconnect", "anyconnect",
		"oa", "oa2", "oa3", "eoffice", "office", "ehall", "portal", "my", "i", "home", "hall", "ywtb", "zwfw", "zw",
		"sso", "cas", "auth", "authserver", "ids", "id", "idp", "am", "login", "passport", "account", "accounts", "uc", "ucenter", "unified",
		"one", "1", "2", "3", "a", "b", "c", "d", "e", "eportal", "portal2",

		// Academic / teaching / research
		"jw", "jwxt", "jwc", "jwgl", "jwglxt", "jwweb", "xjgl", "xk", "xkgl", "xuanke", "bkjw", "bk", "zkyj",
		"yjs", "yjsy", "yjszs", "grad", "gs", "graduate", "pg", "bss", "ss", "boshi", "shuoshi", "xwb", "xw",
		"lib", "library", "lib2", "opac", "book", "books", "tsg", "libsys", "reserve", "seat", "zuowei",
		"zs", "zsb", "zjc", "zhaosheng", "zsw", "zsj", "jy", "jyb", "jyw", "job", "jobs", "career", "careers", "jiuye", "jobfair",
		"mooc", "mooc1", "mooc2", "icourse", "icourses", "eol", "lms", "learn", "learning", "e-learning", "elearn", "study", "course", "courses",
		"exam", "exams", "ks", "ksxt", "test", "testing", "kaoshi", "cet", "ncre", "evaluate", "pinggu", "supervision",
		"xg", "xgb", "xuegong", "xsc", "stu", "student", "students", "youth", "tw", "gqt", "xy", "xyh", "alumni",
		"ky", "kyc", "kjc", "kyc2", "kygl", "research", "sci", "sc", "keyan", "lab", "labs", "sys", "national", "skl", "gjs",
		"xk", "xkb", "xkgl", "pgrs", "degree", "thesis", "lunwen", "bylw", "bkcx", "cxcy", "innovation",
		"finance", "cw", "cwc", "pay", "pay2", "jf", "jfw", "jfgl", "sfb", "sf", "sfz", "charge", "paycenter",
		"ecard", "card", "ykt", "yktfw", "campuscard", "hq", "hqc", "hqgl", "bwc", "bwb", "gh", "jj", "jjc",
		"rs", "rsc", "hr", "renshi", "rczp", "zp", "zhaopin", "recruit", "hr2", "teacher", "faculty", "szdw",
		"zzb", "zuzhibu", "xcb", "xuanchuan", "dzb", "office2", "xb", "bgs", "dangban", "xiaoban", "archives", "dag", "da",
		"gjc", "fao", "oic", "wsb", "intl", "international", "foreign", "sie", "gjxy", "hww", "hw",
		"sbc", "zcc", "zc", "gzc", "zcgl", "zcxt", "asset", "assets2", "purchase", "cg", "cgzx", "zfcg", "procurement", "bidding", "bid",
		"hqfw", "wy", "logistics", "wuye", "repair", "baoxiu", "bx", "repair2", "energy", "nengyuan", "ny",
		"it", "its", "nic", "xxb", "xxzx", "wlzx", "net", "netcenter", "network", "info", "xxh", "xxgl", "bigdata", "data", "datahub", "sj",
		"news", "notice", "notices", "announce", "bulletin", "bbs", "forum", "blog", "article", "cms", "cms2", "webplus", "vsb", "wp",
		"video", "v", "vod", "live", "tv", "media", "meeting", "meeting2", "conf", "conference", "zoom", "txhy", "huiyi",
		"weixin", "wx", "mp", "wxmp", "wechat", "mini", "miniapp", "h5", "h5s", "app", "apps", "mobile", "appstore",
		"cloud", "pan", "yun", "drive", "file", "files", "docs", "doc", "doc2", "wenku", "wiki", "kb", "help", "support",
		"download", "dl", "ftp", "ftp2", "static", "cdn", "cdn1", "cdn2", "img", "imgs", "image", "images", "pic", "pics",
		"api", "apis", "open", "openapi", "api2", "gateway", "gw", "gateway2", "proxy", "proxy2", "reverse", "rproxy", "waf",
		"admin", "admin1", "manage", "manager", "console", "dashboard", "monitor", "zabbix", "grafana", "nagios", "ops", "devops",
		"git", "gitlab", "gitea", "gogs", "svn", "jenkins", "ci", "cd", "harbor", "nexus", "maven", "npm", "registry", "docker", "sonar",
		"dev", "dev1", "dev2", "development", "uat", "sit", "pre", "staging", "stage", "prod", "beta", "alpha", "demo", "sandbox",
		"old", "old2", "new", "new2", "new1", "bak", "backup", "temp", "tmp", "test1", "test2", "test3", "ceshi", "cs",
		"mailgate", "spam", "antispam", "gateway1", "ns1", "ns2", "dns", "dns1", "dns2", "ldap", "radius", "ntp", "ntp1",
		"ad", "dc", "dc1", "dc2", "adfs", "adfs2", "kerberos", "sso2", "cas2", "auth2", "oauth", "oauth2", "openid",
		"wiki2", "faq", "ticket", "itsm", "servicedesk", "desk", "feedback", "suggest", "survey", "wjx", "vote", "tp",
		"library2", "libproxy", "librarian", "reader", "read", "ebook", "ebooks", "cnki", "wanfang", "vip", "scholar", "discovery",
		"calis", "cashl", "carsi", "edugain", "shibboleth", "sp", "idp2", "meta",
		"af", "security", "sec", "anquan", "safe", "cert", "ca", "pki", "sm2", "gm", "guomi", "encrypt",
		"room", "classroom", "jiaoshi", "js", "jszy", "attendance", "kq", "kaoqin", "signin", "sign",
		"dorm", "sushe", "ssgl", "meng", "access", "enter", "door", "menjin", "mj",
		"bus", "shuttle", "vehicle", "cheliang", "car", "park", "parking", "tingche", "tc",
		"campus", "xiaoyuan", "main", "index", "default", "front", "web", "site", "sites", "page",
		"sports", "sport", "tyb", "tiyu", "gym", "stadium", "pe", "health", "hospital", "xyy", "yiyuan", "clinic", "med",
		"psych", "psy", "xinli", "xlzx", "care", "mental", "aid", "zizhu", "zzzx", "studentaid",
		"jjh", "foundation", "jijin", "donate", "donation", "gift", "fund",
		"publish", "press", "xuebao", "xb2", "journal", "journals", "qk", "qikan", "periodical", "mag",
		"museum", "bowuguan", "bwg", "history", "archive", "heritage", "exhibition", "zhanlan",
		"school", "college", "dept", "department", "xy2", "xueyuan", "xi", "faculty2", "institute", "inst",
		"soft", "software", "rj", "cs2", "computer", "jsj", "ee", "ee2", "elec", "dz", "dzxx", "auto", "zdh", "mech", "jd", "jx",
		"math", "sx", "phys", "wl", "physics", "chem", "hx", "bio", "sw", "env", "hj", "civil", "tm", "tj",
		"art", "ys", "yishu", "music", "yy", "design", "sjxy", "law", "fx", "fxy", "marx", "my", "mks",
		"econ", "jjxy", "jgxy", "glxy", "mgmt", "manage2", "business", "swxy", "sxy", "fin", "jr", "jrx",
		"fl", "wyxy", "wgy", "foreign2", "lang", "language", "chinese", "zw2", "hwxy",
		"web1", "web2", "web3", "http", "https", "srv", "server", "host", "node1", "node2",
		// Extended generic Chinese edu / enterprise abbreviations (not domain-specific full hostnames)
		"aigc", "ai", "ai2", "gpt", "llm", "mdp", "mdm", "moa", "mss", "omp", "bpm", "bpm2", "esb", "soa", "esc",
		"oj", "acm", "judge", "code", "coding", "smp", "tem", "iem", "mep", "lms2", "elearn2", "fanya", "yuketang",
		"zhjx", "zj", "jpkc", "jpk", "kc", "kcsb", "kcpt", "kcgl", "zhcourse", "course2", "mooc3", "icourse2",
		"bh", "bhw", "wh", "whpt", "whgl", "sjjx", "sjpt", "shijian", "cxcy2", "cy", "chuangye", "dc", "ds", "dsj",
		"zx", "zxpt", "zxb", "zxs", "zxy", "zxyb", "zxyw", "zxyy", "zhxg", "xshx", "xszx", "xsc2", "xs", "xszy",
		"syjx", "syzx", "sygl", "sys", "sysgl", "lab2", "labgl", "labsys", "gxs", "gxpt", "gxgl", "dj", "djgl",
		"dangjian", "dzb2", "dw", "dwb", "zz", "zzb2", "gonghui", "gh2", "ltx", "ltxzx", "lgb", "retire", "laoshi",
		"gz", "gzz", "jxjy", "jxjy2", "cjc", "cj", "cjgl", "chengjiao", "cr", "crjy", "wljy", "zk", "zikao",
		"cggl", "cgpt", "zbcg", "zb", "zbxt", "zslq", "lq", "lqcx", "lqgl", "xklq", "zsxx", "zszx",
		"rczp2", "rsc2", "rsxt", "rsgl", "hr3", "hrss", "ssb", "sbs", "tijian", "tj2", "jktj", "jk", "jkw",
		"yq", "yqgl", "yqzc", "yqzcqc", "rzyk", "wzj", "wj", "wjb", "wjw", "jcb", "jc", "jcc", "jcy",
		"portal3", "portal4", "myportal", "ihall", "iportal", "ustc", "ipass", "euniversity", "ecampus",
		"mobile2", "mobileopac", "mopac", "ehallapp", "app3", "app4", "m1", "m3", "m4", "h52", "mini2",
		"pan1", "pan2", "pan-yz", "cloudpan", "educloud", "yunpan", "eyun", "storage", "nas",
		"managereserve", "reserve2", "booking", "booking2", "yy", "yuyue", "yuyue2", "order", "appoint", "appointment",
		"bapuu", "bms", "bms2", "bap", "bi", "bi2", "dwpt", "datav", "databoard", "bigscreen", "screen",
		"cgtb", "kxpz", "kx", "kxp", "xufang", "xf", "xf2", "xufang2", "visit", "visitor", "fk", "fangke",
		"cnc", "iac", "sdcnc", "3dcnc", "jdcnc", "bysdcnc", "jiac", "siac", "eportal2", "drcom",
		"jumpserver", "bastion", "fortress", "relay", "vpn4", "atrust", "sangfor", "ssl",
		"reim", "nlib", "nlib2", "ir", "ir2", "scholar2", "irs", "researchdata", "rdm", "repository",
		"mailsso", "sso3", "sso4", "cas3", "idp3", "eticket", "ticket2", "tickets", "itsm2", "hd", "helpdesk2",
		"dss", "dfcw", "nygc", "scx", "zhcy", "yls", "kle", "lxs", "xmx", "ecolab", "klpcg", "ddw", "xgzx",
		"hub", "pass", "ecard2", "epay", "pay3", "payment", "bill", "invoice", "fp", "fapiao",
		// Generic campus portal / governance / service abbreviations
		"passport2", "passport1", "search", "websearch", "so", "soso", "msg", "message", "messages", "msgcenter",
		"base", "base2", "baseinfo", "mba", "mpa", "mpacc", "mem", "emba", "bim", "gl", "vr",
		"cgxt", "cwcx", "ddh", "bxpt", "skxb", "cma", "jxpj", "lxxt", "yqgx", "yzgl",
		"zsxt", "zsxt2", "sdc", "sdc2", "gx", "gy", "yx", "xczx", "jwjc", "hqjjc",
		"jsfz", "jsfzzx", "tzb", "sjc", "rwb", "skc", "sky", "flc", "dhr", "erc", "sunservice",
		"chaxin", "gis", "fuwu", "zwgl", "zyjx", "peixun", "px", "pxpt", "cxzx", "glzx",
		"znbm", "xysz", "bmsz", "zzjg", "jgsz", "jgsz2", "jg", "bm", "depts", "orgs",
		"wb", "wbxt", "wbx", "wxy", "xxb2", "xxgl2", "xsgl", "xsglxt", "xsxx", "xsxxxt",
		"sz", "szb", "szpt", "szxt", "szkj", "dmt", "dmtjx", "jpk", "jpkc2", "yxpt",
	})

	// Words excluded from permutation token generation (noise or infrastructure)
	permSkipLabels = map[string]bool{
		"www": true, "mail": true, "smtp": true, "pop": true, "imap": true, "mx": true,
	}
)

func isWebVPNExternalLabel(label string) bool {
	l := strings.ToLower(label)
	if !strings.Contains(l, "-") {
		return false
	}
	// Patterns like app-cadmoremedia-com-s-111 or www-refworks-com-111
	for _, tld := range []string{"-com-", "-net-", "-org-", "-cn-", "-edu-", "-gov-", "-io-", "-cc-", "-me-", "-info-", "-edu.cn-", "-com.cn-"} {
		if strings.Contains(l, tld) {
			return true
		}
	}
	return false
}

func (c *Collector) prefixWords() []string {
	words := append([]string(nil), commonPrefixes...)
	if c.prefixWordlistFile != "" {
		if f, err := os.Open(c.prefixWordlistFile); err == nil {
			defer f.Close()
			sc := bufio.NewScanner(f)
			seen := map[string]bool{}
			for _, w := range words {
				seen[w] = true
			}
			count := len(words)
			for sc.Scan() && count < 2500 {
				w := strings.ToLower(strings.TrimSpace(sc.Text()))
				if w == "" || strings.Contains(w, ".") || len(w) > 40 || strings.HasPrefix(w, "#") {
					continue
				}
				valid := true
				for i := 0; i < len(w); i++ {
					ch := w[i]
					if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
						valid = false
						break
					}
				}
				if valid && !seen[w] {
					seen[w] = true
					words = append(words, w)
					count++
				}
			}
		}
	}
	return words
}

// resolveDiscoveryAddrs resolves candidate names during brute-force discovery. Unlike
// a bare ResolveRealIPs call, it retries ONCE on transient DNS uncertainty (timeout /
// DoH queue saturation) so a momentary resolver hiccup never silently drops a real
// subdomain. Confirmed NXDOMAIN (uncertain=false, len==0) is never retried.
func resolveDiscoveryAddrs(ctx context.Context, host string) []string {
	addrs, uncertain := ResolveRealIPsDetailed(ctx, host)
	if len(addrs) == 0 && uncertain && ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(250 * time.Millisecond):
		}
		// The 8s uncertain negative-cache entry would otherwise short-circuit this retry
		// with the exact same cached failure without issuing a fresh DNS query. Evict ONLY
		// uncertain entries (never NXDOMAIN or positive answers) so the singleflight layer
		// coalesces concurrent retries into one fresh lookup.
		key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		dnsCacheStore.Lock()
		if e, ok := dnsCacheStore.items[key]; ok && e.uncertain {
			delete(dnsCacheStore.items, key)
		}
		dnsCacheStore.Unlock()
		addrs, _ = ResolveRealIPsDetailed(ctx, host)
	}
	return addrs
}

// DiscoverByCommonPrefixes performs polite, wildcard-filtered DNS resolution on curated business prefixes.
func (c *Collector) DiscoverByCommonPrefixes(ctx context.Context, rootDomain string, wc *WildcardSet) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	words := c.prefixWords()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found []string
		sem   = make(chan struct{}, 48)
	)

	for _, pre := range words {
		host := pre + "." + root
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if addrs := resolveDiscoveryAddrs(ctx, h); len(addrs) > 0 {
				if isWildcardDNSMatch(wc, h, addrs) {
					return
				}
				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()
	sort.Strings(found)
	return found
}

func buildRootSubdomainRe(root string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*\.` + regexp.QuoteMeta(root) + `)`)
}

var urlEscapeRe = regexp.MustCompile(`%[0-9a-fA-F]{2}`)

// stripURLEscapes removes percent-encoded octets (like %2f before "www") so URL-encoded
// strings never turn into fake labels such as "2fwww.example.edu.cn".
func stripURLEscapes(text string) string {
	if !strings.Contains(text, "%") {
		return text
	}
	return urlEscapeRe.ReplaceAllString(text, " ")
}

// IsDiscoveryNoiseHost is the exported form of isDiscoveryNoiseHost for scheduler filtering.
func IsDiscoveryNoiseHost(h, rootDomain string) bool {
	return isDiscoveryNoiseHost(h, rootDomain)
}

// isDiscoveryNoiseHost filters candidate names that are never independent assets of rootDomain:
// WebVPN-encoded external sites, high-entropy random tokens, and DNS sinkhole canary names.
func isDiscoveryNoiseHost(h, rootDomain string) bool {
	h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	if h == "" {
		return true
	}
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	if IsWebVPNExternalHost(h, root) || IsWebVPNExternalHost(h, "") {
		return true
	}
	if strings.Contains(h, "nonexistant") || strings.Contains(h, "nonexistent") {
		return true
	}
	if root != "" && hasRandomTokenUnderRoot(h, root) {
		return true
	}
	return false
}

// isWildcardDNSMatch reports whether resolved IPs belong to a known DNS wildcard zone
// (exact set or rotating /24 pool), preventing parking pools from emitting thousands of
// bogus prefix/permutation hosts into HTTP probing.
func isWildcardDNSMatch(wc *WildcardSet, host string, addrs []string) bool {
	if wc == nil || len(addrs) == 0 {
		return false
	}
	if wc.Hit(host, addrs) || wc.MatchZone(host, addrs) != "" {
		return true
	}
	for _, z := range wc.AncestorZones(host) {
		if set := wc.ZoneIPs(z); len(set) > 0 && zoneIPIntersect(z, addrs, set) {
			return true
		}
	}
	return false
}

func cleanDiscoveredCandidate(m, root string, excludes []string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m), "."))
	if h == "" || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return ""
	}
	if !validHostnameLabels(h) {
		return ""
	}
	if h != root && !strings.HasSuffix(h, "."+root) {
		return ""
	}
	if isDiscoveryNoiseHost(h, root) || isExcluded(h, excludes) {
		return ""
	}
	return h
}

// ExtractRecursiveSubdomains distills JSFinder + LinkFinder + TLS SAN + robots.txt/sitemap.xml logic
// to discover additional authorized subdomains from already-found online assets.
func (c *Collector) ExtractRecursiveSubdomains(ctx context.Context, rootDomain string, assets []model.Asset, existing map[string]struct{}, excludeCSV ...string) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	subRe := buildRootSubdomainRe(root)
	exCSV := ""
	if len(excludeCSV) > 0 {
		exCSV = excludeCSV[0]
	}
	excludes := parseExcludes(exCSV)

	var (
		mu       sync.Mutex
		newHosts = make(map[string]struct{})
	)

	addMatch := func(text string) {
		for _, m := range subRe.FindAllString(stripURLEscapes(text), -1) {
			h := cleanDiscoveredCandidate(m, root, excludes)
			if h == "" {
				continue
			}
			mu.Lock()
			if _, seen := existing[h]; !seen {
				newHosts[h] = struct{}{}
			}
			mu.Unlock()
		}
	}

	// 1. Zero-packet expansion from already-captured TLS SANs, redirect Location headers, and inline PageClues.
	for _, a := range assets {
		if a.CertSANs != "" {
			addMatch(a.CertSANs)
		}
		if a.Location != "" {
			addMatch(a.Location)
		}
		if a.PageClues != "" {
			addMatch(a.PageClues)
		}
	}

	// 2. Prioritize rich portal / portal-like online assets (up to 160 distinct sites).
	// CRITICAL: Deduplicate by page signature (status + title + DOMHash + size bucket) and skip
	// parking/catch-all mirror pages ("官网首页" repeated across 1000 names) so a wildcard
	// parking domain can never trigger 120 * 15 = 1800 slow JS/robots fetches.
	var online []model.Asset
	seenSig := map[string]int{}
	titleCount := map[string]int{}
	for _, a := range assets {
		if a.Online && a.Scheme != "" && a.WildcardZone == "" && !isExcluded(a.Host, excludes) {
			titleCount[a.Title]++
		}
	}
	for _, a := range assets {
		if !a.Online || a.Scheme == "" || a.WildcardZone != "" || isExcluded(a.Host, excludes) {
			continue
		}
		if a.StatusCode >= 400 {
			continue
		}
		// A title shared by >= 8 distinct hosts on the same root is a catch-all parking/default shell
		if a.Title != "" && titleCount[a.Title] >= 8 {
			continue
		}
		sig := fmt.Sprintf("%d|%s|%s|%d", a.StatusCode, a.Title, a.DOMHash, a.ContentLength/256)
		seenSig[sig]++
		if seenSig[sig] > 2 {
			continue // at most 2 examples per identical page template
		}
		online = append(online, a)
	}
	sort.Slice(online, func(i, j int) bool {
		pi, pj := sitePriority(online[i]), sitePriority(online[j])
		if pi != pj {
			return pi > pj
		}
		return online[i].Host < online[j].Host
	})
	if len(online) > 160 {
		online = online[:160]
	}

	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, 12)
	)
	for idx, a := range online {
		wg.Add(1)
		go func(asset model.Asset, seedIdx int) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			baseURL := asset.Scheme + "://" + asset.Host
			pctx := withDialPin(ctx, asset.Scheme, strings.Split(asset.IPs, ","))
			htmlBody := c.fetchSmallTextBudget(pctx, baseURL, 5*time.Second)
			if htmlBody == "" && asset.IPs != "" {
				// Pinned IP may have transiently dropped; retry unpinned (DoH-aware inside fetchSmallTextBudget).
				htmlBody = c.fetchSmallTextBudget(ctx, baseURL, 4*time.Second)
			}
			if htmlBody != "" {
				addMatch(htmlBody)
				jsMatches := scriptSrcRe.FindAllStringSubmatch(htmlBody, 16)
				jsSeen := map[string]bool{}
				jsCount := 0
				for _, jm := range jsMatches {
					if len(jm) < 2 || jsCount >= 6 {
						break
					}
					jsURL := resolveRef(baseURL, jm[1])
					lowJS := strings.ToLower(jsURL)
					if jsURL == "" || jsSeen[lowJS] || !(strings.HasSuffix(lowJS, ".js") || strings.Contains(lowJS, ".js?")) {
						continue
					}
					// Allow same-host or same-registrable-domain JS (not only URLs containing root string)
					u, err := url.Parse(jsURL)
					if err != nil {
						continue
					}
					uHost := strings.ToLower(u.Hostname())
					if uHost != strings.ToLower(strings.Split(asset.Host, ":")[0]) && uHost != root && !strings.HasSuffix(uHost, "."+root) {
						continue
					}
					jsSeen[lowJS] = true
					jsCount++
					jctx := pctx
					if uHost != strings.ToLower(strings.Split(asset.Host, ":")[0]) {
						jctx = ctx
					}
					if jsBody := c.fetchSmallText(jctx, jsURL); jsBody != "" {
						addMatch(jsBody)
					}
				}
			}

			// Standard read-only robots.txt & sitemap.xml: only on sites whose homepage actually loaded,
			// and robots on top 30 portals, sitemap on top 15 portals (polite, fast).
			if htmlBody != "" {
				if seedIdx < 30 {
					if txt := c.fetchSmallText(pctx, baseURL+"/robots.txt"); txt != "" {
						addMatch(txt)
					}
				}
				if seedIdx < 15 {
					if txt := c.fetchSmallText(pctx, baseURL+"/sitemap.xml"); txt != "" {
						addMatch(txt)
					}
				}
			}
		}(a, idx)
	}
	wg.Wait()

	out := make([]string, 0, len(newHosts))
	for h := range newHosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func sitePriority(a model.Asset) int {
	score := 0
	if a.ServiceState == model.ServiceStateLive {
		score += 50
	} else if a.ServiceState == model.ServiceStateAuth || a.StatusCode == 401 {
		score += 25
	} else if a.StatusCode == 200 || a.StatusCode == 302 || a.StatusCode == 301 {
		score += 20
	}
	h := strings.ToLower(a.Host)
	for _, kw := range []string{"www.", "portal", "ehall", "main", "i.", "my.", "ywtb"} {
		if strings.HasPrefix(h, kw) || strings.Contains(h, "."+strings.TrimSuffix(kw, ".")) {
			score += 15
		}
	}
	if a.Title != "" {
		for _, kw := range []string{"门户", "首页", "官网", "大学", "学院", "系统", "平台", "办事大厅"} {
			if strings.Contains(a.Title, kw) {
				score += 10
			}
		}
	}
	if strings.Contains(a.Host, ":") {
		score -= 10
	}
	return score
}

func (c *Collector) fetchSmallText(ctx context.Context, rawURL string) string {
	return c.fetchSmallTextBudget(ctx, rawURL, 6*time.Second)
}

func (c *Collector) fetchSmallTextBudget(ctx context.Context, rawURL string, budget time.Duration) string {
	reqCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", chromeUA)
	req.Header.Set("Connection", "close")
	if _, hasPin := pinFromContext(ctx); !hasPin {
		if u, err := url.Parse(rawURL); err == nil && net.ParseIP(u.Hostname()) == nil {
			ripCtx, rcancel := context.WithTimeout(ctx, 2*time.Second)
			ips := ResolveRealIPs(ripCtx, strings.ToLower(u.Hostname()))
			rcancel()
			reqCtx2 := withDialPin(reqCtx, u.Scheme, ips)
			return c.doSmallTextBudget(reqCtx2, req, budget)
		}
	}
	return c.doSmallTextBudget(reqCtx, req, budget)
}

func (c *Collector) doSmallText(ctx context.Context, baseReq *http.Request) string {
	return c.doSmallTextBudget(ctx, baseReq, 3500*time.Millisecond)
}

func (c *Collector) doSmallTextBudget(ctx context.Context, baseReq *http.Request, budget time.Duration) string {
	req := baseReq.WithContext(ctx)
	client := &http.Client{
		Transport: c.httpClient.Transport,
		Timeout:   budget,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	return decodeHTMLToUTF8(resp.Header.Get("Content-Type"), b)
}

func resolveRef(baseStr, ref string) string {
	base, err := url.Parse(baseStr)
	if err != nil {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return ""
	}
	return base.ResolveReference(u).String()
}

// DiscoverByPermutations generates smart, deterministic subdomain permutations (alterx style).
func (c *Collector) DiscoverByPermutations(ctx context.Context, rootDomain string, existing map[string]struct{}, wc *WildcardSet) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	suffix := "." + root

	// Deterministic sorted seed list, prioritized by useful labels (letters first)
	seeds := make([]string, 0, len(existing))
	for h := range existing {
		if !strings.HasSuffix(h, suffix) || strings.Contains(h, ":") {
			continue
		}
		label := strings.TrimSuffix(h, suffix)
		if strings.Contains(label, ".") || len(label) > 24 || len(label) < 2 {
			continue
		}
		if permSkipLabels[label] || isWebVPNExternalLabel(label) || isRandomTokenLabel(label) {
			continue
		}
		seeds = append(seeds, label)
	}
	sort.Slice(seeds, func(i, j int) bool {
		li, lj := labelSeedScore(seeds[i]), labelSeedScore(seeds[j])
		if li != lj {
			return li > lj
		}
		return seeds[i] < seeds[j]
	})

	limit := c.permutationLimit
	if limit < 1150 {
		limit = 1150
	}
	if limit > 3000 {
		limit = 3000
	}

	candSet := make(map[string]struct{})
	addCand := func(lbl string) {
		if len(candSet) >= limit || lbl == "" {
			return
		}
		cand := lbl + suffix
		if _, ok := existing[cand]; ok {
			return
		}
		candSet[cand] = struct{}{}
	}

	// Pass 1 (highest yield, reserved budget before generic env suffixes):
	// Sibling role permutations on <role><num>-<service> seeds such as rating5-sams /
	// admin5-sams -> teacher5-sams, guard5-sams, parent5-sams, etc. Campus portals deploy
	// role-specific portals following a single naming convention.
	roleRe := regexp.MustCompile(`^([a-z]{2,12})([0-9]{1,2})-([a-z0-9][a-z0-9-]{0,20})$`)
	roles := []string{"admin", "teacher", "student", "parent", "guard", "rating", "user", "manage"}
	nums := []string{"1", "2", "3", "4", "5", "6"}
	for _, label := range seeds {
		m := roleRe.FindStringSubmatch(label)
		if m == nil {
			continue
		}
		for _, r := range roles {
			if r == m[1] {
				continue
			}
			addCand(r + m[2] + "-" + m[3])
		}
		for _, n := range nums {
			if n != m[2] {
				addCand(m[1] + n + "-" + m[3])
			}
		}
	}

	// Pass 1b (reserved budget before env-suffix flood): campus role/tenant sibling conventions.
	// - nc <-> self swaps (campus network-center gateways: jdcnc <-> jdcself, 3dcnc <-> 3dcself)
	// - numbered role instances: jf -> jf1, oa -> oa1 (applies to every seed, cheap and high-signal)
	for _, label := range seeds {
		if strings.HasSuffix(label, "nc") && len(label) > 2 {
			addCand(strings.TrimSuffix(label, "nc") + "self")
		} else if strings.HasSuffix(label, "self") && len(label) > 4 {
			addCand(strings.TrimSuffix(label, "self") + "nc")
		}
		lastCh := label[len(label)-1]
		if lastCh < '0' || lastCh > '9' {
			addCand(label + "1")
		}
	}

	// Pass 1c (bounded, reserved before generic env suffixes): mobile client naming
	// conventions (m_jxjy, m-jxjy) and pinyin management/platform affixes on short
	// letter seeds (xczx -> xczxgl, ykt -> yktgl). Capped to the top 80 seeds so the
	// candidate pool never crowds out existing permutation passes.
	mobileBudget := 0
	affixBudget := 0
	for _, label := range seeds {
		if mobileBudget >= 80 && affixBudget >= 40 {
			break
		}
		if mobileBudget < 80 {
			addCand("m_" + label)
			addCand("m-" + label)
			mobileBudget++
		}
		if affixBudget < 40 && len(label) >= 3 && len(label) <= 7 {
			alpha := true
			for i := 0; i < len(label); i++ {
				if label[i] < 'a' || label[i] > 'z' {
					alpha = false
					break
				}
			}
			if alpha {
				addCand(label + "gl")
				addCand(label + "pt")
				affixBudget++
			}
		}
	}

	envSuffix := []string{"test", "dev", "uat", "new", "pre", "2"}
	for _, label := range seeds {
		if len(candSet) >= limit {
			break
		}
		// Numbered variant: vpn1 -> vpn2, vpn3, vpn4, vpn5
		lastCh := label[len(label)-1]
		if lastCh >= '0' && lastCh <= '9' {
			base := strings.TrimRight(label, "0123456789")
			if base != "" {
				for _, d := range []string{"1", "2", "3", "4", "5", "6", "8"} {
					addCand(base + d)
				}
			}
		} else {
			for _, w := range envSuffix {
				addCand(label + "-" + w)
				addCand(label + w)
			}
			for _, w := range []string{"dev", "test", "new"} {
				addCand(w + "-" + label)
			}
		}
	}

	// Reserved curated affix pass (separate from `limit` so it NEVER crowds out env
	// suffixes or seed permutations above): generic commonPrefixes alpha stems combined
	// with institutional naming conventions (-lab research/teaching labs, +gl management
	// systems on 4-6 char stems). All generic dictionary words — no target-specific names.
	affixSet := map[string]struct{}{}
	alphaWord := func(w string) bool {
		if len(w) < 2 || len(w) > 6 {
			return false
		}
		for i := 0; i < len(w); i++ {
			if w[i] < 'a' || w[i] > 'z' {
				return false
			}
		}
		return true
	}
	addAffix := func(lbl string) {
		cand := lbl + suffix
		if _, ok := existing[cand]; ok {
			return
		}
		if _, ok := candSet[cand]; ok {
			return
		}
		affixSet[cand] = struct{}{}
	}
	for _, w := range commonPrefixes {
		if alphaWord(w) && len(w) <= 4 {
			addAffix(w + "-lab")
		}
		if alphaWord(w) && len(w) >= 4 && len(w) <= 6 && !strings.HasSuffix(w, "gl") {
			addAffix(w + "gl")
		}
	}
	affixCands := make([]string, 0, len(affixSet))
	for c := range affixSet {
		affixCands = append(affixCands, c)
	}
	sort.Strings(affixCands)

	candidates := make([]string, 0, len(candSet)+len(affixCands))
	for c := range candSet {
		candidates = append(candidates, c)
	}
	sort.Strings(candidates)
	candidates = append(candidates, affixCands...)

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found []string
		sem   = make(chan struct{}, 48)
	)
	for _, cand := range candidates {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if addrs := resolveDiscoveryAddrs(ctx, h); len(addrs) > 0 {
				if isWildcardDNSMatch(wc, h, addrs) {
					return
				}
				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}(cand)
	}
	wg.Wait()
	sort.Strings(found)
	return found
}

func labelSeedScore(label string) int {
	score := 0
	for _, r := range label {
		if r >= 'a' && r <= 'z' {
			score += 2
		} else if r == '-' {
			score++
		}
	}
	if len(label) <= 8 {
		score += 10
	}
	return score
}

// CrawlPortalDepth2 crawls main portal & rich portal-like assets up to depth 2 to catch
// pinyin-abbreviation subdomains that no wordlist can guess.
func (c *Collector) CrawlPortalDepth2(ctx context.Context, rootDomain string, existing map[string]struct{}, assets ...model.Asset) []string {
	return c.crawlPortalDepth2(ctx, rootDomain, existing, "", assets...)
}

func (c *Collector) crawlPortalDepth2(ctx context.Context, rootDomain string, existing map[string]struct{}, excludeCSV string, assets ...model.Asset) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	subRe := buildRootSubdomainRe(root)
	excludes := parseExcludes(excludeCSV)

	var (
		mu       sync.Mutex
		newHosts = make(map[string]struct{})
	)

	addSub := func(text string) {
		for _, m := range subRe.FindAllString(stripURLEscapes(text), -1) {
			h := cleanDiscoveredCandidate(m, root, excludes)
			if h == "" {
				continue
			}
			mu.Lock()
			if _, ok := existing[h]; !ok {
				newHosts[h] = struct{}{}
			}
			mu.Unlock()
		}
	}

	// Seed working portal base URLs (homepages first, then depth-2 nav links)
	seedMap := map[string]int{}
	seeds := []string{"https://www." + root, "http://www." + root, "https://" + root, "http://" + root}
	if len(assets) > 0 {
		sorted := append([]model.Asset(nil), assets...)
		titleCnt := map[string]int{}
		for _, a := range sorted {
			if a.Online {
				titleCnt[a.Title]++
			}
		}
		sort.Slice(sorted, func(i, j int) bool {
			pi, pj := sitePriority(sorted[i]), sitePriority(sorted[j])
			if pi != pj {
				return pi > pj
			}
			return sorted[i].Host < sorted[j].Host
		})
		seenSeedSig := map[string]bool{}
		cnt := 0
		for _, a := range sorted {
			if !a.Online || a.Scheme == "" || strings.Contains(a.Host, ":") || a.WildcardZone != "" {
				continue
			}
			if a.Title != "" && titleCnt[a.Title] >= 8 {
				continue
			}
			sig := a.Title + "|" + a.DOMHash
			if seenSeedSig[sig] {
				continue
			}
			seenSeedSig[sig] = true
			seeds = append(seeds, a.Scheme+"://"+a.Host)
			cnt++
			if cnt >= 40 {
				break
			}
		}
	}

	var staticExt = map[string]bool{
		".css": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true,
		".svg": true, ".woff": true, ".woff2": true, ".ttf": true, ".pdf": true, ".zip": true,
		".mp4": true, ".mp3": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true,
	}

	anchorRe := regexp.MustCompile(`(?is)<a\b[^>]*href=["']([^"']+)["'][^>]*>(.*?)</a>`)
	innerTagRe := regexp.MustCompile(`(?is)<[^>]+>`)
	isOrgAnchorText := func(s string) bool {
		for _, kw := range []string{"机构设置", "组织机构", "院系设置", "部门设置", "教学机构", "管理机构", "教学院系", "院系部门", "学校机构", "机构概况", "院部设置"} {
			if strings.Contains(s, kw) {
				return true
			}
		}
		return false
	}

	addDepthLinks := func(pageURL, html string, perPageCap int) {
		orgBoost := map[string]bool{}
		for _, m := range anchorRe.FindAllStringSubmatch(html, 600) {
			if len(m) < 3 {
				continue
			}
			txt := strings.TrimSpace(innerTagRe.ReplaceAllString(m[2], ""))
			if isOrgAnchorText(txt) {
				orgBoost[strings.TrimSpace(m[1])] = true
			}
		}
		for _, m := range hrefRe.FindAllStringSubmatch(html, 160) {
			if len(m) < 2 {
				continue
			}
			u := resolveRef(pageURL, m[1])
			if u == "" {
				continue
			}
			pu, err := url.Parse(u)
			if err != nil || pu.Host == "" {
				continue
			}
			uh := strings.ToLower(pu.Hostname())
			if uh != root && !strings.HasSuffix(uh, "."+root) {
				continue // Stay strictly within authorized root domain
			}
			lowPath := strings.ToLower(pu.Path)
			dot := strings.LastIndexByte(lowPath, '.')
			if dot >= 0 && staticExt[lowPath[dot:]] {
				continue
			}
			// Strip fragment & volatile query for dedup
			cleanU := pu.Scheme + "://" + pu.Host + pu.Path
			if len(pu.Query()) > 0 {
				q := pu.Query()
				for k := range q {
					lk := strings.ToLower(k)
					if strings.Contains(lk, "token") || strings.Contains(lk, "session") || strings.Contains(lk, "ticket") {
						q.Del(k)
					}
				}
				if enc := q.Encode(); enc != "" {
					cleanU += "?" + enc
				}
			}
			score := linkPriority(u)
			if orgBoost[strings.TrimSpace(m[1])] {
				score += 100
			}
			mu.Lock()
			if old, ok := seedMap[cleanU]; !ok || score > old {
				seedMap[cleanU] = score
			}
			mu.Unlock()
			_ = perPageCap
		}
	}

	// Depth 1: fetch working portal homepages concurrently (up to 44 homepages with a 5s budget).
	// Sequential fetching previously stalled after ~6 homepages on slow campus servers and
	// never reached college/graduate-school homepages that link sibling portals (like yciap).
	var homeWg sync.WaitGroup
	homeSem := make(chan struct{}, 12)
	for _, seed := range seeds {
		homeWg.Add(1)
		go func(seedURL string) {
			defer homeWg.Done()
			select {
			case homeSem <- struct{}{}:
				defer func() { <-homeSem }()
			case <-ctx.Done():
				return
			}
			html := c.fetchSmallTextBudget(ctx, seedURL, 5*time.Second)
			if html == "" {
				return
			}
			addSub(html)
			addDepthLinks(seedURL, html, 40)
		}(seed)
	}
	homeWg.Wait()

	// Sort depth-1 URLs by priority (colleges / org / departments first, cap 60 pages)
	type kv struct {
		u string
		s int
	}
	var links []kv
	for u, s := range seedMap {
		links = append(links, kv{u, s})
	}
	sort.Slice(links, func(i, j int) bool {
		if links[i].s != links[j].s {
			return links[i].s > links[j].s
		}
		return links[i].u < links[j].u
	})
	const maxDepth2Pages = 160
	if len(links) > maxDepth2Pages {
		links = links[:maxDepth2Pages]
	}

	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, 12)
	)
	for _, l := range links {
		wg.Add(1)
		go func(targetURL string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if body := c.fetchSmallTextBudget(ctx, targetURL, 5*time.Second); body != "" {
				addSub(body)
			}
		}(l.u)
	}
	wg.Wait()

	out := make([]string, 0, len(newHosts))
	for h := range newHosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func linkPriority(u string) int {
	s := 0
	low := strings.ToLower(u)
	for _, kw := range []string{"college", "xueyuan", "xy/", "jgsz", "znbm", "xysz", "bmsz", "zzjg", "jg/", "jg.htm", "department", "dept", "jigou", "szdw", "zjjg", "xkzy"} {
		if strings.Contains(low, kw) {
			s += 20
		}
	}
	// Strong boost for institutional directory landing pages (/jgsz/, /jgsz/znbm.htm etc.)
	// where university org/college homepages actually link each other.
	for _, kw := range []string{"jgsz", "xysz", "znbm", "zsdw", "zzjg", "bmsz"} {
		if strings.Contains(low, kw) {
			s += 45
		}
	}
	for _, kw := range []string{"jg", "bm", "list", "channel", "column"} {
		if strings.Contains(low, kw) {
			s += 6
		}
	}
	if strings.Contains(low, "/info/") || strings.Contains(low, "/content/") || (strings.Contains(low, "info/") && !strings.HasSuffix(low, "info/")) {
		// Individual news articles (/info/1024/12345.htm) are deep content, not org directories.
		if strings.Count(low[strings.Index(low, "/info/")+1:], "/") >= 2 {
			s -= 40
		}
	}
	if !strings.Contains(low, "?") {
		s += 5
	}
	return s
}

// ExpandByIPCerts connects directly to non-CDN server IPs on 443 (and discovered 8443) to extract
// TLS certificate SANs (default cert without SNI exposes co-hosted vhosts, plus PTR records).
func (c *Collector) ExpandByIPCerts(ctx context.Context, rootDomain string, assets []model.Asset, existing map[string]struct{}, excludeCSV ...string) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	exCSV := ""
	if len(excludeCSV) > 0 {
		exCSV = excludeCSV[0]
	}
	excludes := parseExcludes(exCSV)
	ipSet := make(map[string]struct{})
	port8443IPs := make(map[string]bool)
	// Deterministic IP order: prioritize non-wildcard, online assets first
	sortedAssets := append([]model.Asset(nil), assets...)
	sort.Slice(sortedAssets, func(i, j int) bool {
		if (sortedAssets[i].WildcardZone == "") != (sortedAssets[j].WildcardZone == "") {
			return sortedAssets[i].WildcardZone == ""
		}
		return sortedAssets[i].Host < sortedAssets[j].Host
	})
	for _, a := range sortedAssets {
		if a.IsCDN || a.IPs == "" {
			continue
		}
		for _, ip := range strings.Split(a.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" && !strings.Contains(ip, ":") && !IsFakeIP(ip) {
				if len(ipSet) < 40 {
					ipSet[ip] = struct{}{}
				}
				if strings.HasSuffix(a.Host, ":8443") {
					port8443IPs[ip] = true
				}
			}
		}
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		newHosts = make(map[string]struct{})
		sem      = make(chan struct{}, 32)
	)

	addHost := func(raw string) {
		h := strings.ToLower(strings.TrimSpace(raw))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimSuffix(h, ".")
		if h == "" || strings.ContainsAny(h, " *\t\n") {
			return
		}
		if h != root && !strings.HasSuffix(h, "."+root) {
			return
		}
		if isDiscoveryNoiseHost(h, root) || isExcluded(h, excludes) {
			return
		}
		mu.Lock()
		if _, ok := existing[h]; !ok {
			newHosts[h] = struct{}{}
		}
		mu.Unlock()
	}

	grabCert := func(addr, port, sni string) {
		tctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 3 * time.Second},
			Config:    &tls.Config{InsecureSkipVerify: true, ServerName: sni},
		}
		rawConn, err := dialer.DialContext(tctx, "tcp", net.JoinHostPort(addr, port))
		if err != nil {
			return
		}
		conn, ok := rawConn.(*tls.Conn)
		if !ok {
			_ = rawConn.Close()
			return
		}
		state := conn.ConnectionState()
		_ = conn.Close()
		for _, cert := range state.PeerCertificates {
			addHost(cert.Subject.CommonName)
			for _, san := range cert.DNSNames {
				addHost(san)
			}
		}
	}

	ips := make([]string, 0, len(ipSet))
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	for _, ip := range ips {
		wg.Add(1)
		go func(addr string, do8443 bool) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			// 1. Reverse DNS (PTR)
			ptrCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			if names, err := net.DefaultResolver.LookupAddr(ptrCtx, addr); err == nil {
				for _, n := range names {
					addHost(n)
				}
			}
			cancel()

			// 2. Direct TLS 443 Cert SAN extraction (no SNI first to get server default cert; then root SNI)
			grabCert(addr, "443", "")
			grabCert(addr, "443", root)
			if do8443 {
				grabCert(addr, "8443", "")
			}
		}(ip, port8443IPs[ip])
	}
	wg.Wait()

	out := make([]string, 0, len(newHosts))
	for h := range newHosts {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// ExtractCrawlPortal is the exclude-aware wrapper for portal depth-2 crawling.
func (c *Collector) ExtractCrawlPortal(ctx context.Context, rootDomain string, existing map[string]struct{}, excludeCSV string, assets []model.Asset) []string {
	return c.crawlPortalDepth2(ctx, rootDomain, existing, excludeCSV, assets...)
}

// DiscoverByReverseIP performs polite reverse-IP (site.ip138.com/{ip}/) enrichment on the most
// shared non-CDN, non-wildcard public IPs of already discovered hosts. Shared campus gateways
// often host dozens of real vhosts that appear in neither CT logs nor prefix lists.
func (c *Collector) DiscoverByReverseIP(ctx context.Context, rootDomain string, seedHosts []string, existing map[string]struct{}, wc *WildcardSet, sourceProxy ...string) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	if root == "" || len(seedHosts) == 0 {
		return nil
	}

	// 1. Resolve seed bare hosts concurrently (cache shared with Stage 3 probing)
	uniqSeeds := make([]string, 0, len(seedHosts))
	seenSeed := map[string]bool{}
	for _, h := range seedHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || strings.Contains(h, ":") || seenSeed[h] || isDiscoveryNoiseHost(h, root) {
			continue
		}
		seenSeed[h] = true
		uniqSeeds = append(uniqSeeds, h)
	}
	sort.Strings(uniqSeeds)
	if len(uniqSeeds) > 600 {
		uniqSeeds = uniqSeeds[:600]
	}

	var mu sync.Mutex
	ipHosts := map[string]map[string]bool{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for _, h := range uniqSeeds {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ips := ResolveRealIPs(ctx, host)
			mu.Lock()
			for _, ip := range ips {
				if isPrivateOrLANIP(ip) || IsFakeIP(ip) || strings.Contains(ip, ":") {
					continue
				}
				if wc != nil {
					inWC := false
					for _, z := range wc.AncestorZones(host) {
						if set := wc.ZoneIPs(z); len(set) > 0 && zoneIPIntersect(z, []string{ip}, set) {
							inWC = true
							break
						}
					}
					if inWC {
						continue
					}
				}
				if ipHosts[ip] == nil {
					ipHosts[ip] = map[string]bool{}
				}
				ipHosts[ip][host] = true
			}
			mu.Unlock()
		}(h)
	}
	wg.Wait()

	// 2. Select top shared IPs (fanout >= 3 preferred; top up with fanout 2 up to 16 total)
	type ipFan struct {
		ip string
		n  int
	}
	var fans []ipFan
	for ip, hs := range ipHosts {
		if len(hs) >= 2 {
			fans = append(fans, ipFan{ip, len(hs)})
		}
	}
	sort.Slice(fans, func(i, j int) bool {
		if fans[i].n != fans[j].n {
			return fans[i].n > fans[j].n
		}
		return fans[i].ip < fans[j].ip
	})
	const maxReverseIPs = 14
	if len(fans) > maxReverseIPs {
		fans = fans[:maxReverseIPs]
	}
	if len(fans) == 0 {
		return nil
	}

	subRe := buildRootSubdomainRe(root)
	outSet := map[string]bool{}
	var outMu sync.Mutex
	// Parallel fetch: plugin.FetchIP138ReverseIP internally enforces the global
	// ip138Gate (2 concurrent / 1200ms spacing), so parallel workers overlap HTTP
	// transfer latency with gate pacing instead of serializing both.
	sp := ""
	if len(sourceProxy) > 0 {
		sp = sourceProxy[0]
	}
	var revWg sync.WaitGroup
	revSem := make(chan struct{}, 3)
	for _, f := range fans {
		revWg.Add(1)
		go func(ip string) {
			defer revWg.Done()
			select {
			case revSem <- struct{}{}:
				defer func() { <-revSem }()
			case <-ctx.Done():
				return
			}
			body, err := plugin.FetchIP138ReverseIP(ctx, ip, sp)
			if err != nil || len(body) < 50 {
				return
			}
			text := decodeHTMLToUTF8("text/html", body)
			outMu.Lock()
			defer outMu.Unlock()
			for _, m := range subRe.FindAllString(stripURLEscapes(text), -1) {
				h := strings.ToLower(strings.TrimSuffix(m, "."))
				if h != root && !strings.HasSuffix(h, "."+root) {
					continue
				}
				// Enforce label boundary (strip any non-label char glued to front)
				if !validHostnameLabels(h) || isDiscoveryNoiseHost(h, root) {
					continue
				}
				if _, ok := existing[h]; ok {
					continue
				}
				outSet[h] = true
			}
		}(f.ip)
	}
	revWg.Wait()

	out := make([]string, 0, len(outSet))
	for h := range outSet {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func validHostnameLabels(h string) bool {
	for _, lbl := range strings.Split(h, ".") {
		if lbl == "" || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' || lbl[0] == '_' || lbl[len(lbl)-1] == '_' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// DiscoverByNestedPrefixes finds subdomains of non-root sub-zones (e.g. fanya.<root>) that already
// have multiple distinct children and do NOT have wildcard DNS. Bounded to top 4 zones x 150 words.
func (c *Collector) DiscoverByNestedPrefixes(ctx context.Context, rootDomain string, existing map[string]struct{}, wc *WildcardSet) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	suffix := "." + root
	zoneChildren := map[string]map[string]bool{}
	for h := range existing {
		if strings.Contains(h, ":") || !strings.HasSuffix(h, suffix) {
			continue
		}
		rel := strings.TrimSuffix(h, suffix)
		parts := strings.Split(rel, ".")
		if len(parts) < 2 {
			continue
		}
		// Immediate parent zone = last 1 label of rel + root
		z := parts[len(parts)-1] + suffix
		if zoneChildren[z] == nil {
			zoneChildren[z] = map[string]bool{}
		}
		zoneChildren[z][h] = true
	}
	var candZones []string
	for z, ch := range zoneChildren {
		_, apexKnown := existing[z]
		if (len(ch) < 2 && !apexKnown) || isDiscoveryNoiseHost("x."+z, root) {
			continue
		}
		if wc != nil {
			if set := wc.ZoneIPs(z); len(set) > 0 {
				continue
			}
		}
		candZones = append(candZones, z)
	}
	sort.Slice(candZones, func(i, j int) bool {
		if len(zoneChildren[candZones[i]]) != len(zoneChildren[candZones[j]]) {
			return len(zoneChildren[candZones[i]]) > len(zoneChildren[candZones[j]])
		}
		return candZones[i] < candZones[j]
	})
	var zones []string
	for _, z := range candZones {
		if len(zones) >= 8 || ctx.Err() != nil {
			break
		}
		rprobe := fmt.Sprintf("zorvyn-nc-%d.%s", time.Now().UnixNano()%1000000000+100000000, z)
		// Only skip when the random probe actually resolves (wildcard DNS).
		if ips, _ := ResolveRealIPsDetailed(ctx, rprobe); len(ips) > 0 {
			continue
		}
		zones = append(zones, z)
	}

	// Priority nested teaching-platform pairs: Chinese universities routinely mount course
	// platforms one level below a teaching zone (course.fanya.<root>, mooc.icourse.<root>,
	// study.eol.<root>, m.jxjy.<root>) where the second-level parent (fanya/jxjy) exists.
	// Probe these directly even when the parent zone does not yet have >=2 known children.
	type task struct{ h, z string }
	seenTask := map[string]bool{}
	var tasks []task
	addTask := func(h, z string) {
		if h == "" || seenTask[h] {
			return
		}
		if _, ok := existing[h]; ok {
			return
		}
		seenTask[h] = true
		tasks = append(tasks, task{h, z})
	}
	prioOuter := []string{"course", "www", "m", "study", "mooc", "learn", "video", "exam", "icourse"}
	prioInner := []string{"fanya", "mooc", "icourse", "eol", "lms", "study", "course", "jxjy", "sce", "cjc", "jwc", "open"}
	// Probe the fixed teaching-platform hierarchy pairs directly (9x12 = 108 names per
	// root). Do NOT gate on the parent zone having an A record or existing children:
	// parents like fanya.<root> often have no A record of their own (or only a CNAME to
	// a vendor platform) while course.fanya.<root> is a live service.
	for _, pairHost := range prioNestedPairHosts(root, existing, prioInner, prioOuter) {
		zone := pairHost[strings.IndexByte(pairHost, '.')+1:]
		addTask(pairHost, zone)
	}

	if len(zones) > 0 {
		words := c.prefixWords()
		if len(words) > 200 {
			words = words[:200]
		}
		// Also derive labels of known children in those zones as candidate siblings (e.g. mooc -> course)
		extraWords := map[string]bool{}
		for _, z := range zones {
			for h := range zoneChildren[z] {
				lbl := strings.TrimSuffix(h, "."+z)
				if !strings.Contains(lbl, ".") && len(lbl) >= 2 && len(lbl) <= 16 {
					extraWords[lbl] = true
				}
			}
		}
		extraList := make([]string, 0, len(extraWords))
		for w := range extraWords {
			extraList = append(extraList, w)
		}
		sort.Strings(extraList)

		const maxNestedTasks = 3000
		for _, z := range zones {
			for _, w := range words {
				if len(tasks) >= maxNestedTasks {
					break
				}
				addTask(w+"."+z, z)
			}
			for _, w := range extraList {
				if len(tasks) >= maxNestedTasks {
					break
				}
				addTask(w+"."+z, z)
			}
		}
	}
	if len(tasks) == 0 {
		return nil
	}

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found []string
		sem   = make(chan struct{}, 48)
	)
	for _, tk := range tasks {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if addrs := resolveDiscoveryAddrs(ctx, h); len(addrs) > 0 {
				if isWildcardDNSMatch(wc, h, addrs) {
					return
				}
				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}(tk.h)
	}
	wg.Wait()
	sort.Strings(found)
	return found
}

// prioNestedPairHosts returns bounded outer.inner.<root> teaching-hierarchy names,
// skipping names already present in existing.
func prioNestedPairHosts(root string, existing map[string]struct{}, prioInner, prioOuter []string) []string {
	suffix := "." + root
	seen := map[string]bool{}
	var out []string
	for _, inner := range prioInner {
		zone := inner + suffix
		for _, outer := range prioOuter {
			h := outer + "." + zone
			if seen[h] {
				continue
			}
			if _, ok := existing[h]; ok {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	return out
}
