package collector

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/model"
)

var (
	scriptSrcRe = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"']+)["']`)
	// Curated high-value university & enterprise business prefixes (polite DNS discovery)
	commonPrefixes = []string{
		"www", "m", "wap", "mail", "webmail", "smtp", "pop", "imap", "mx",
		"vpn", "webvpn", "sslvpn", "oa", "ehall", "portal", "my", "i", "home",
		"sso", "cas", "auth", "id", "ids", "login", "passport", "account", "uc",
		"jw", "jwxt", "jwc", "jwgl", "xk", "bkjw", "yjs", "yjsy", "grad", "gs",
		"lib", "library", "opac", "book", "vpn1", "vpn2", "en", "english",
		"zs", "zsb", "zjc", "jy", "jyb", "career", "job", "xgb", "xg", "xuegong",
		"cw", "cwc", "pay", "jf", "rs", "rsc", "hr", "ky", "kyc", "kjc", "sbc",
		"xxb", "nic", "its", "it", "net", "wlzx", "xxzx", "info", "data", "bigdata",
		"news", "notice", "www2", "old", "new", "v", "video", "live", "tv", "media",
		"mooc", "eol", "lms", "learn", "course", "study", "exam", "test", "dev", "uat", "stage",
		"api", "gateway", "admin", "manage", "manager", "console", "dashboard", "monitor",
		"git", "gitlab", "gitea", "svn", "jenkins", "ci", "harbor", "nexus", "sonar",
		"wiki", "docs", "doc", "help", "support", "service", "fw", "bs", "app", "apps",
		"cloud", "pan", "drive", "file", "files", "ftp", "download", "dl", "static", "cdn", "img", "assets",
		"bbs", "forum", "blog", "weixin", "wx", "mp", "mini", "h5", "pay", "shop",
		"hq", "hqc", "bwc", "xcb", "zzb", "jwb", "gh", "tw", "xyh", "alumni", "gjc", "fao",
		"labs", "lab", "sys", "oa2", "e", "e-learning", "ecard", "card", "one", "a", "b", "c",
	}
)

// DiscoverByCommonPrefixes performs polite, wildcard-filtered DNS resolution on curated business prefixes.
func (c *Collector) DiscoverByCommonPrefixes(ctx context.Context, rootDomain string, wildcardIPs map[string]bool) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found []string
		sem   = make(chan struct{}, 24)
	)

	for _, pre := range commonPrefixes {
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
			if addrs := ResolveRealIPs(ctx, h); len(addrs) > 0 {
				if len(wildcardIPs) > 0 && allInSet(addrs, wildcardIPs) {
					return
				}
				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}(host)
	}
	wg.Wait()
	return found
}

// ExtractRecursiveSubdomains distills JSFinder + LinkFinder + TLS SAN + robots.txt/sitemap.xml logic
// to discover additional authorized subdomains from already-found online assets.
func (c *Collector) ExtractRecursiveSubdomains(ctx context.Context, rootDomain string, assets []model.Asset, existing map[string]struct{}) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	subRe := regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.` + regexp.QuoteMeta(root) + `)`)

	var (
		mu       sync.Mutex
		newHosts = make(map[string]struct{})
	)

	addMatch := func(text string) {
		for _, m := range subRe.FindAllString(text, -1) {
			h := strings.ToLower(strings.TrimSpace(m))
			if h == "" || strings.HasPrefix(h, ".") {
				continue
			}
			mu.Lock()
			if _, seen := existing[h]; !seen {
				newHosts[h] = struct{}{}
			}
			mu.Unlock()
		}
	}

	// 1. TLS Certificate SAN expansion (self-hosted cert="xxx" effect)
	for _, a := range assets {
		if a.CertSANs != "" {
			addMatch(a.CertSANs)
		}
	}

	// 2. Polite HTML + <script src> JS + robots.txt + sitemap.xml extraction (JSFinder logic)
	var online []model.Asset
	for _, a := range assets {
		if a.Online && a.Scheme != "" {
			online = append(online, a)
		}
	}
	if len(online) > 35 {
		online = online[:35] // Cap politely to keep scan fast
	}

	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, 10)
	)
	for _, a := range online {
		wg.Add(1)
		go func(asset model.Asset) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			baseURL := asset.Scheme + "://" + asset.Host

			// Fetch main page HTML & linked JS files
			if htmlBody := c.fetchSmallText(ctx, baseURL); htmlBody != "" {
				addMatch(htmlBody)
				jsMatches := scriptSrcRe.FindAllStringSubmatch(htmlBody, 8)
				for _, jm := range jsMatches {
					if len(jm) < 2 {
						continue
					}
					jsURL := resolveRef(baseURL, jm[1])
					if jsURL != "" && strings.Contains(strings.ToLower(jsURL), root) {
						if jsBody := c.fetchSmallText(ctx, jsURL); jsBody != "" {
							addMatch(jsBody)
						}
					}
				}
			}

			// Standard read-only robots.txt & sitemap.xml
			for _, p := range []string{"/robots.txt", "/sitemap.xml"} {
				if txt := c.fetchSmallText(ctx, baseURL+p); txt != "" {
					addMatch(txt)
				}
			}
		}(a)
	}
	wg.Wait()

	out := make([]string, 0, len(newHosts))
	for h := range newHosts {
		out = append(out, h)
	}
	return out
}

func (c *Collector) fetchSmallText(ctx context.Context, rawURL string) string {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", "Zorvyn-Monitor/3.1 (Authorized Asset Monitoring)")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	return string(b)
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

// DiscoverByPermutations generates smart subdomain permutations (alterx style) from discovered hosts
// and resolves them politely with wildcard filtering.
func (c *Collector) DiscoverByPermutations(ctx context.Context, rootDomain string, existing map[string]struct{}, wildcardIPs map[string]bool) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	suffix := "." + root
	envWords := []string{"test", "dev", "uat", "new", "old", "v2", "2", "1"}

	candidates := make(map[string]struct{})
	for h := range existing {
		if !strings.HasSuffix(h, suffix) || strings.Contains(h, ":") {
			continue
		}
		label := strings.TrimSuffix(h, suffix)
		if strings.Contains(label, ".") || len(label) > 20 {
			continue
		}
		// Numbered variant: vpn1 -> vpn2, vpn3
		if len(label) >= 2 && label[len(label)-1] >= '0' && label[len(label)-1] <= '9' {
			base := label[:len(label)-1]
			for _, d := range []string{"1", "2", "3", "4"} {
				cand := base + d + suffix
				if _, ok := existing[cand]; !ok {
					candidates[cand] = struct{}{}
				}
			}
		} else {
			for _, w := range envWords {
				for _, cand := range []string{label + "-" + w + suffix, label + w + suffix} {
					if _, ok := existing[cand]; !ok {
						candidates[cand] = struct{}{}
					}
				}
			}
		}
		if len(candidates) >= 240 {
			break
		}
	}

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found []string
		sem   = make(chan struct{}, 24)
	)
	for cand := range candidates {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if addrs := ResolveRealIPs(ctx, h); len(addrs) > 0 {
				if len(wildcardIPs) > 0 && allInSet(addrs, wildcardIPs) {
					return
				}
				mu.Lock()
				found = append(found, h)
				mu.Unlock()
			}
		}(cand)
	}
	wg.Wait()
	return found
}

var hrefRe = regexp.MustCompile(`(?i)href=["']([^"'#]+)["']`)

// CrawlPortalDepth2 crawls the main portal (www.root & root) up to depth 2 (navigation / org / department pages)
// to catch university/enterprise pinyin-abbreviation subdomains that no wordlist can guess.
func (c *Collector) CrawlPortalDepth2(ctx context.Context, rootDomain string, existing map[string]struct{}) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	subRe := regexp.MustCompile(`(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.` + regexp.QuoteMeta(root) + `)`)

	var (
		mu       sync.Mutex
		newHosts = make(map[string]struct{})
		pageURLs = make(map[string]struct{})
	)

	addSub := func(text string) {
		for _, m := range subRe.FindAllString(text, -1) {
			h := strings.ToLower(strings.TrimSpace(m))
			if h == "" || strings.HasPrefix(h, ".") {
				continue
			}
			mu.Lock()
			if _, ok := existing[h]; !ok {
				newHosts[h] = struct{}{}
			}
			mu.Unlock()
		}
	}

	// Depth 1: Fetch main portal homepages
	seeds := []string{"https://www." + root, "http://www." + root, "https://" + root, "http://" + root}
	for _, seed := range seeds {
		html := c.fetchSmallText(ctx, seed)
		if html == "" {
			continue
		}
		addSub(html)
		for _, m := range hrefRe.FindAllStringSubmatch(html, 80) {
			if len(m) < 2 {
				continue
			}
			u := resolveRef(seed, m[1])
			low := strings.ToLower(u)
			if u != "" && strings.Contains(low, root) && !strings.HasSuffix(low, ".css") && !strings.HasSuffix(low, ".png") && !strings.HasSuffix(low, ".jpg") && !strings.HasSuffix(low, ".pdf") {
				pageURLs[u] = struct{}{}
				if len(pageURLs) >= 25 {
					break
				}
			}
		}
		if len(pageURLs) > 0 {
			break // One working homepage is enough to seed depth-2 navigation pages
		}
	}

	// Depth 2: Fetch up to 25 internal navigation/org/college pages concurrently
	var (
		wg  sync.WaitGroup
		sem = make(chan struct{}, 8)
	)
	for u := range pageURLs {
		wg.Add(1)
		go func(targetURL string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			if body := c.fetchSmallText(ctx, targetURL); body != "" {
				addSub(body)
			}
		}(u)
	}
	wg.Wait()

	out := make([]string, 0, len(newHosts))
	for h := range newHosts {
		out = append(out, h)
	}
	return out
}

// ExpandByIPCerts connects directly to port 443 on discovered non-CDN IPs to extract TLS SANs and PTR records
// (self-hosted equivalent of FOFA cert="root" & reverse IP lookup).
func (c *Collector) ExpandByIPCerts(ctx context.Context, rootDomain string, assets []model.Asset, existing map[string]struct{}) []string {
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	ipSet := make(map[string]struct{})
	for _, a := range assets {
		if a.IsCDN || a.IPs == "" {
			continue
		}
		for _, ip := range strings.Split(a.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" && !strings.Contains(ip, ":") { // IPv4 direct probe
				ipSet[ip] = struct{}{}
				if len(ipSet) >= 60 {
					break
				}
			}
		}
		if len(ipSet) >= 60 {
			break
		}
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		newHosts = make(map[string]struct{})
		sem      = make(chan struct{}, 16)
	)

	addHost := func(raw string) {
		h := strings.ToLower(strings.TrimSpace(raw))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimSuffix(h, ".")
		if h == "" || strings.Contains(h, " ") {
			return
		}
		if h == root || strings.HasSuffix(h, "."+root) {
			mu.Lock()
			if _, ok := existing[h]; !ok {
				newHosts[h] = struct{}{}
			}
			mu.Unlock()
		}
	}

	for ip := range ipSet {
		wg.Add(1)
		go func(addr string) {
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

			// 2. Direct TLS 443 Cert SAN extraction
			dialer := &net.Dialer{Timeout: 3 * time.Second}
			conn, err := tls.DialWithDialer(dialer, "tcp", addr+":443", &tls.Config{InsecureSkipVerify: true})
			if err == nil {
				state := conn.ConnectionState()
				for _, cert := range state.PeerCertificates {
					addHost(cert.Subject.CommonName)
					for _, san := range cert.DNSNames {
						addHost(san)
					}
				}
				conn.Close()
			}
		}(ip)
	}
	wg.Wait()

	out := make([]string, 0, len(newHosts))
	for h := range newHosts {
		out = append(out, h)
	}
	return out
}
