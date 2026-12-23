package collector

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

var (
	titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	tagRe   = regexp.MustCompile(`<([a-zA-Z0-9]+)[^>]*>`)
)

type Collector struct {
	httpClient  *http.Client
	pluginMgr   *plugin.Manager
	concurrency int
}

func New(concurrency int) *Collector {
	if concurrency <= 0 {
		concurrency = 12
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout: 5 * time.Second,
		}).DialContext,
		MaxIdleConns:        64,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &Collector{
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   8 * time.Second,
		},
		pluginMgr:   plugin.NewManager(),
		concurrency: concurrency,
	}
}

// DiscoverSubdomains runs all enabled passive plugins concurrently and applies exclude filters.
func (c *Collector) DiscoverSubdomains(ctx context.Context, rootDomain string, excludeCSV string, cfg plugin.Config) ([]string, []plugin.PluginResult) {
	rawHosts, results := c.pluginMgr.DiscoverAll(ctx, rootDomain, cfg)
	excludes := parseExcludes(excludeCSV)

	var filtered []string
	for _, h := range rawHosts {
		if !isExcluded(h, excludes) {
			filtered = append(filtered, h)
		}
	}
	sort.Strings(filtered)
	return filtered, results
}

// DetectWildcardIPs probes 3 random non-existent subdomains concurrently to detect single or round-robin wildcard DNS records.
func (c *Collector) DetectWildcardIPs(ctx context.Context, rootDomain string) map[string]bool {
	wild := make(map[string]bool)
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	probes := []string{
		"zorvyn-wc1-9x7q2." + root,
		"zorvyn-wc2-4k8m1." + root,
		"zorvyn-wc3-7p5n3." + root,
	}
	var (
		wg sync.WaitGroup
		mu sync.Mutex
	)
	for _, p := range probes {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			ips := ResolveRealIPs(ctx, host)
			if len(ips) > 0 {
				mu.Lock()
				for _, ip := range ips {
					wild[ip] = true
				}
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	return wild
}

// ProbeHosts probes DNS (A/CNAME/TXT), HTTP/HTTPS metadata, Tech Stack, DOM skeleton hash, and TLS cert/SANs.
func (c *Collector) ProbeHosts(ctx context.Context, targetID int64, hosts []string, wildcardIPs map[string]bool) []model.Asset {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make([]model.Asset, 0, len(hosts))
		sem     = make(chan struct{}, c.concurrency)
	)

	now := time.Now()
	for _, host := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			asset := c.probeOne(ctx, targetID, h, wildcardIPs, now)
			mu.Lock()
			results = append(results, asset)
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	return results
}

func (c *Collector) probeOne(ctx context.Context, targetID int64, host string, wildcardIPs map[string]bool, now time.Time) model.Asset {
	a := model.Asset{
		TargetID:    targetID,
		Host:        host,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}

	resolver := net.DefaultResolver
	dnsCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	if cname, err := resolver.LookupCNAME(dnsCtx, host); err == nil {
		cname = strings.TrimSuffix(strings.ToLower(cname), ".")
		if cname != host {
			a.CNAME = cname
			a.IsCDN = detectCDN(cname)
		}
	}
	if addrs := ResolveRealIPs(ctx, host); len(addrs) > 0 {
		// Wildcard DNS anti-noise filter
		if len(wildcardIPs) > 0 && allInSet(addrs, wildcardIPs) {
			return a
		}
		uniqueAddrs := dedupStrings(addrs)
		sort.Strings(uniqueAddrs)
		a.IPs = strings.Join(uniqueAddrs, ",")
		if !a.IsCDN {
			a.IsCDN = IsCDNMatch(a.CNAME, uniqueAddrs)
		}
	} else {
		a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, false, 0, "")
		return a
	}

	if txts, err := resolver.LookupTXT(dnsCtx, host); err == nil && len(txts) > 0 {
		if len(txts) > 3 {
			txts = txts[:3]
		}
		a.TXTRecords = strings.Join(txts, " | ")
	}

	for _, scheme := range []string{"https", "http"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+host, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Zorvyn-Monitor/2.0 (Authorized Asset Monitoring)")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()

		bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), bodyBytes)
		a.Online = true
		a.Scheme = scheme
		a.StatusCode = resp.StatusCode
		a.Server = resp.Header.Get("Server")
		a.ContentLength = int64(len(bodyBytes))
		a.Title = extractTitle(bodyStr)
		a.DOMHash = computeDOMHash(bodyStr)
		a.FaviconHash = c.FetchFaviconHash(ctx, scheme, host)
		a.TechStack = detectTechStack(resp.Header, bodyStr)
		if favCMS := MatchEHoleFavicon(a.FaviconHash); favCMS != "" && !strings.Contains(a.TechStack, favCMS) {
			if a.TechStack == "" {
				a.TechStack = favCMS
			} else {
				a.TechStack += ", " + favCMS
			}
		}
		a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, true, resp.StatusCode, bodyStr)
		populateTLS(&a, resp, host)
		break
	}

	return a
}

// ProbeExtraPorts probes common non-standard web ports (8080, 8443, 8000, 8888, 9000) on resolved hosts.
func (c *Collector) ProbeExtraPorts(ctx context.Context, targetID int64, baseAssets []model.Asset) []model.Asset {
	extraPorts := []struct {
		port   string
		scheme string
	}{
		{"8080", "http"},
		{"8443", "https"},
		{"8000", "http"},
		{"8888", "http"},
		{"9000", "http"},
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []model.Asset
		sem     = make(chan struct{}, c.concurrency)
		now     = time.Now()
	)

	// Cap politely to avoid excessive port probing on huge domains
	limit := len(baseAssets)
	if limit > 80 {
		limit = 80
	}

	for i := 0; i < limit; i++ {
		base := baseAssets[i]
		if base.IPs == "" || strings.Contains(base.Host, ":") {
			continue
		}
		for _, ep := range extraPorts {
			wg.Add(1)
			go func(b model.Asset, port, scheme string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				hostPort := b.Host + ":" + port
				reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, scheme+"://"+hostPort, nil)
				if err != nil {
					return
				}
				req.Header.Set("User-Agent", "Zorvyn-Monitor/3.2 (Authorized Asset Monitoring)")
				resp, err := c.httpClient.Do(req)
				if err != nil {
					return
				}
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
				resp.Body.Close()

				bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), bodyBytes)
				a := model.Asset{
					TargetID:      targetID,
					Host:          hostPort,
					IPs:           b.IPs,
					CNAME:         b.CNAME,
					IsCDN:         b.IsCDN,
					Scheme:        scheme,
					StatusCode:    resp.StatusCode,
					Title:         extractTitle(bodyStr),
					Server:        resp.Header.Get("Server"),
					TechStack:     detectTechStack(resp.Header, bodyStr),
					ContentLength: int64(len(bodyBytes)),
					DOMHash:       computeDOMHash(bodyStr),
					Online:        true,
					FirstSeenAt:   now,
					LastSeenAt:    now,
				}
				populateTLS(&a, resp, b.Host)
				mu.Lock()
				results = append(results, a)
				mu.Unlock()
			}(base, ep.port, ep.scheme)
		}
	}
	wg.Wait()
	return results
}

// ProbePortAssets re-probes previously known host:port assets directly via HTTP/HTTPS without DNS lookup on host:port.
func (c *Collector) ProbePortAssets(ctx context.Context, targetID int64, prevPorts []model.Asset) []model.Asset {
	if len(prevPorts) == 0 {
		return nil
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make([]model.Asset, 0, len(prevPorts))
		sem     = make(chan struct{}, c.concurrency)
		now     = time.Now()
	)
	for _, prev := range prevPorts {
		wg.Add(1)
		go func(p model.Asset) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			a := model.Asset{
				TargetID:    targetID,
				Host:        p.Host,
				IPs:         p.IPs,
				CNAME:       p.CNAME,
				IsCDN:       p.IsCDN,
				FirstSeenAt: now,
				LastSeenAt:  now,
			}
			schemes := []string{"http", "https"}
			if p.Scheme == "https" {
				schemes = []string{"https", "http"}
			}
			for _, sc := range schemes {
				reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, sc+"://"+p.Host, nil)
				if err != nil {
					cancel()
					continue
				}
				req.Header.Set("User-Agent", "Zorvyn-Monitor/7.2 (Authorized Asset Monitoring)")
				resp, err := c.httpClient.Do(req)
				cancel()
				if err != nil {
					continue
				}
				bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
				resp.Body.Close()

				bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), bodyBytes)
				a.Online = true
				a.Scheme = sc
				a.StatusCode = resp.StatusCode
				a.Title = extractTitle(bodyStr)
				a.Server = resp.Header.Get("Server")
				a.TechStack = detectTechStack(resp.Header, bodyStr)
				a.ContentLength = int64(len(bodyBytes))
				a.DOMHash = computeDOMHash(bodyStr)
				baseHost := p.Host
				if hOnly, _, ok := strings.Cut(p.Host, ":"); ok {
					baseHost = hOnly
				}
				populateTLS(&a, resp, baseHost)
				break
			}
			mu.Lock()
			results = append(results, a)
			mu.Unlock()
		}(prev)
	}
	wg.Wait()
	return results
}

func decodeHTMLToUTF8(contentType string, raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	lowCT := strings.ToLower(contentType)
	headLimit := len(raw)
	if headLimit > 2048 {
		headLimit = 2048
	}
	lowHead := strings.ToLower(string(raw[:headLimit]))

	isGB := strings.Contains(lowCT, "gbk") || strings.Contains(lowCT, "gb2312") || strings.Contains(lowCT, "gb18030") ||
		strings.Contains(lowHead, "charset=gbk") || strings.Contains(lowHead, "charset=gb2312") || strings.Contains(lowHead, "charset=\"gbk\"") || strings.Contains(lowHead, "charset=\"gb2312\"") || strings.Contains(lowHead, "charset=gb18030")

	if isGB || !utf8.Valid(raw) {
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw); err == nil && utf8.Valid(decoded) {
			return string(decoded)
		}
	}
	return string(raw)
}

func populateTLS(a *model.Asset, resp *http.Response, verifyHost string) {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return
	}
	cert := resp.TLS.PeerCertificates[0]
	a.CertIssuer = cert.Issuer.CommonName
	exp := cert.NotAfter
	a.CertNotAfter = &exp
	if len(cert.DNSNames) > 0 {
		sans := cert.DNSNames
		if len(sans) > 10 {
			sans = sans[:10]
		}
		a.CertSANs = strings.Join(sans, ", ")
	}
	var issues []string
	if time.Now().After(cert.NotAfter) {
		issues = append(issues, "已过期")
	}
	if cert.Issuer.String() == cert.Subject.String() {
		issues = append(issues, "自签名")
	}
	if verifyHost != "" {
		if err := cert.VerifyHostname(verifyHost); err != nil {
			issues = append(issues, "域名不匹配")
		}
	}
	a.CertIssues = strings.Join(issues, ",")
}

func detectTechStack(h http.Header, body string) string {
	var techs []string
	add := func(name string) {
		for _, t := range techs {
			if t == name {
				return
			}
		}
		techs = append(techs, name)
	}

	srv := strings.ToLower(h.Get("Server"))
	xpb := strings.ToLower(h.Get("X-Powered-By"))
	low := strings.ToLower(body)

	if strings.Contains(srv, "nginx") {
		add("Nginx")
	}
	if strings.Contains(srv, "apache") {
		add("Apache")
	}
	if strings.Contains(srv, "iis") {
		add("IIS")
	}
	if strings.Contains(srv, "cloudflare") {
		add("Cloudflare")
	}
	if strings.Contains(srv, "openresty") {
		add("OpenResty")
	}
	if strings.Contains(srv, "tomcat") {
		add("Tomcat")
	}
	if strings.Contains(xpb, "php") {
		add("PHP")
	}
	if strings.Contains(xpb, "asp.net") {
		add("ASP.NET")
	}
	if strings.Contains(xpb, "express") {
		add("Express")
	}
	if strings.Contains(low, "wp-content") || strings.Contains(low, "wordpress") {
		add("WordPress")
	}
	if strings.Contains(low, "__next") || strings.Contains(low, "_next/static") {
		add("Next.js")
	}
	if strings.Contains(low, "vue") || strings.Contains(low, "data-v-") {
		add("Vue")
	}
	if strings.Contains(low, "react") || strings.Contains(low, "data-reactroot") {
		add("React")
	}
	if strings.Contains(low, "shiro") || strings.Contains(strings.ToLower(h.Get("Set-Cookie")), "rememberme") {
		add("Shiro")
	}
	if strings.Contains(low, "cas/login") {
		add("CAS-SSO")
	}
	// Merge embedded EHole 750+ enterprise/university fingerprints
	for _, cms := range MatchEHoleFingerprints(h, extractTitle(body), body) {
		add(cms)
	}
	return strings.Join(techs, ", ")
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func allInSet(items []string, set map[string]bool) bool {
	for _, it := range items {
		if !set[it] {
			return false
		}
	}
	return true
}

func detectCDN(cname string) bool {
	return IsCDNMatch(cname, nil)
}

func extractTitle(html string) string {
	m := titleRe.FindStringSubmatch(html)
	if len(m) < 2 {
		return ""
	}
	t := strings.TrimSpace(m[1])
	t = strings.Join(strings.Fields(t), " ")
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func computeDOMHash(html string) string {
	matches := tagRe.FindAllStringSubmatch(html, 500)
	if len(matches) == 0 {
		return ""
	}
	var b strings.Builder
	for _, m := range matches {
		b.WriteString(strings.ToLower(m[1]))
		b.WriteByte('>')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

func parseExcludes(csv string) []string {
	var out []string
	for _, s := range strings.Split(csv, ",") {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func isExcluded(host string, excludes []string) bool {
	for _, ex := range excludes {
		if host == ex || strings.Contains(host, ex) {
			return true
		}
	}
	return false
}
