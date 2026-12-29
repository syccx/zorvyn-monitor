package collector

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"html"
	"io"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

const (
	chromeUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

var (
	titleRe     = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	tagRe       = regexp.MustCompile(`<([a-zA-Z0-9]+)[^>]*>`)
	wsCleanRe   = regexp.MustCompile(`[\s\x{00a0}\x{3000}]+`)
	serverVerRe     = regexp.MustCompile(`(?i)(?:Microsoft-IIS/|Apache/|nginx/|PHP/)([0-9]+(?:\.[0-9]+)?)`)
	serverVerPairRe = regexp.MustCompile(`(?i)(?:microsoft-)?(iis|apache|nginx|php)/([0-9]+(?:\.[0-9]+)?)`)
)

type Collector struct {
	httpClient         *http.Client
	pluginMgr          *plugin.Manager
	concurrency        int
	uaRecheck          bool
	portScanLevel      string
	portScanHostLimit  int
	portVhostLimit     int
	extraPorts         []string
	permutationLimit   int
	prefixWordlistFile string
	bannerProbe        bool
}

func New(concurrency int) *Collector {
	if concurrency <= 0 {
		concurrency = 12
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: makePinnedDialer((&net.Dialer{
			Timeout:   4 * time.Second,
			KeepAlive: -1, // never reuse persistent keepalive; probes use Connection: close
		}).DialContext),
		DisableKeepAlives:   true, // stale keep-alive sockets cause cross-service garbage banners (POP3 greeting on HTTP probe)
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     15 * time.Second,
		TLSHandshakeTimeout: 4 * time.Second,
	}
	return &Collector{
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   8 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 3 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		},
		pluginMgr:         plugin.NewManager(),
		concurrency:       concurrency,
		uaRecheck:         true,
		portScanLevel:     "standard",
		portScanHostLimit: 200,
		portVhostLimit:    32,
		permutationLimit:  900,
	}
}

// ForConfig returns a shallow copy of Collector configured with the given settings.
// Scans MUST use the returned per-scan copy rather than mutating a shared Collector,
// so concurrent target scans never race on configuration fields.
func (c *Collector) ForConfig(cfg plugin.Config) *Collector {
	clone := *c
	clone.uaRecheck = cfg.EnableUARecheck
	if cfg.PortScanLevel == "extended" {
		clone.portScanLevel = "extended"
	} else {
		clone.portScanLevel = "standard"
	}
	if cfg.PortScanHostLimit > 0 {
		clone.portScanHostLimit = cfg.PortScanHostLimit
	}
	if cfg.PortVhostLimit > 0 {
		clone.portVhostLimit = cfg.PortVhostLimit
	} else {
		clone.portVhostLimit = 32
	}
	clone.extraPorts = parseExtraPorts(cfg.ExtraPortsCSV)
	clone.permutationLimit = cfg.PermutationLimit
	if clone.permutationLimit <= 0 {
		clone.permutationLimit = 900
	}
	if clone.permutationLimit > 3000 {
		clone.permutationLimit = 3000
	}
	clone.prefixWordlistFile = strings.TrimSpace(cfg.PrefixWordlistFile)
	clone.bannerProbe = cfg.EnableBannerProbe
	return &clone
}

// ConfigureScan applies plugin settings to this Collector. Prefer ForConfig in concurrent scans.
func (c *Collector) ConfigureScan(cfg plugin.Config) {
	*c = *c.ForConfig(cfg)
}

// DiscoverSubdomains runs all enabled passive plugins concurrently and applies exclude filters.
func (c *Collector) DiscoverSubdomains(ctx context.Context, rootDomain string, excludeCSV string, cfg plugin.Config) ([]string, []plugin.PluginResult) {
	dr := c.DiscoverDetailed(ctx, rootDomain, excludeCSV, cfg)
	return dr.Hosts, dr.Results
}

// DiscoverDetailed runs passive plugins and preserves host->sources attribution and
// non-standard port discoveries, applying ExcludeList to every output list.
func (c *Collector) DiscoverDetailed(ctx context.Context, rootDomain string, excludeCSV string, cfg plugin.Config) plugin.DiscoverResult {
	dr := c.pluginMgr.DiscoverDetailed(ctx, rootDomain, cfg)
	excludes := parseExcludes(excludeCSV)

	var filtered []string
	hostSources := make(map[string][]string, len(dr.HostSources))
	for _, h := range dr.Hosts {
		if isExcluded(h, excludes) || isDiscoveryNoiseHost(h, rootDomain) {
			continue
		}
		filtered = append(filtered, h)
		hostSources[h] = dr.HostSources[h]
	}
	sort.Strings(filtered)

	var fPorts []string
	for _, hp := range dr.PortHosts {
		bh := hp
		if h, _, err := net.SplitHostPort(hp); err == nil {
			bh = h
		}
		if !isExcluded(hp, excludes) && !isDiscoveryNoiseHost(bh, rootDomain) {
			fPorts = append(fPorts, hp)
		}
	}
	sort.Strings(fPorts)
	return plugin.DiscoverResult{
		Hosts:       filtered,
		PortHosts:   fPorts,
		HostSources: hostSources,
		Results:     dr.Results,
	}
}

func parseExtraPorts(csv string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range strings.Split(csv, ",") {
		s = strings.TrimSpace(s)
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 || n > 65535 {
			continue
		}
		p := strconv.Itoa(n)
		if p == "80" || p == "443" || IsBannerPort(p) || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// DetectWildcardIPs probes 3 random non-existent subdomains concurrently to detect single or round-robin wildcard DNS records.
func (c *Collector) DetectWildcardIPs(ctx context.Context, rootDomain string) map[string]bool {
	wild := make(map[string]bool)
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	probes := []string{
		"zorvyn-wc1-9x7q2." + root,
		"zorvyn-wc2-4k8m1." + root,
		"zorvyn-wc3-7p5n3." + root,
		"zorvyn-wc4-6h2v8." + root,
		"zorvyn-wc5-5t9c4." + root,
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

// BuildWildcardSet creates a zone-aware wildcard tracker. The root domain zone
// is seeded with the classic random-sibling probes; nested zones (for example
// "*.tsgvpn2.example.edu.cn") are detected lazily by WildcardSet.Detect.
func (c *Collector) BuildWildcardSet(ctx context.Context, rootDomain string) *WildcardSet {
	wc := NewWildcardSet(rootDomain)
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	if root == "" {
		return wc
	}
	probes := []string{
		"zorvyn-wc1-9x7q2." + root,
		"zorvyn-wc2-4k8m1." + root,
		"zorvyn-wc3-7p5n3." + root,
		"zorvyn-wc4-6h2v8." + root,
		"zorvyn-wc5-5t9c4." + root,
	}
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		ips []string
	)
	for _, p := range probes {
		wg.Add(1)
		go func(host string) {
			defer wg.Done()
			got, _ := ResolveRealIPsDetailed(ctx, host)
			if len(got) == 0 {
				return
			}
			mu.Lock()
			ips = append(ips, got...)
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	wc.AddZone(root, ips)
	if len(ips) > 0 {
		// Warm HTTP baselines for the root wildcard zone up-front so probeOne can
		// compare responses concurrently without a thundering herd on first host.
		go func() {
			wc.ensureHTTPBaseline(ctx, c, root, "https")
		}()
	}
	return wc
}

// ProbeHosts probes DNS (A/CNAME/TXT), HTTP/HTTPS metadata, Tech Stack, DOM skeleton hash, and TLS cert/SANs.
// Optional prevHint carries previously persisted bare assets (host -> asset) for scheme stickiness.
func (c *Collector) ProbeHosts(ctx context.Context, targetID int64, hosts []string, wc *WildcardSet, prevHint ...map[string]model.Asset) []model.Asset {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make([]model.Asset, 0, len(hosts))
		sem     = make(chan struct{}, c.concurrency)
	)
	var prevMap map[string]model.Asset
	if len(prevHint) > 0 {
		prevMap = prevHint[0]
	}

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
			var asset model.Asset
			if strings.Contains(h, ":") {
				prevScheme := ""
				if prevMap != nil {
					if pv, ok := prevMap[h]; ok && pv.Online && pv.WildcardZone == "" && pv.ServiceState != model.ServiceStateWildcard {
						prevScheme = pv.Scheme
					}
				}
				asset = c.probeSingleHostPort(ctx, targetID, model.Asset{TargetID: targetID, Host: h, Scheme: prevScheme}, true)
				if asset.FirstSeenAt.IsZero() {
					asset.FirstSeenAt = now
				}
			} else {
				prevScheme := ""
				if prevMap != nil {
					if pv, ok := prevMap[h]; ok && pv.Online && pv.WildcardZone == "" && pv.ServiceState != model.ServiceStateWildcard {
						prevScheme = pv.Scheme
					}
				}
				asset = c.probeOneWithHint(ctx, targetID, h, wc, now, prevScheme)
			}
			mu.Lock()
			results = append(results, asset)
			mu.Unlock()
		}(host)
	}
	wg.Wait()
	results = c.secondChanceProbeHosts(ctx, targetID, results, prevMap)
	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
	return results
}

// secondChanceProbeHosts runs a calm, low-concurrency sweep AFTER the main ProbeHosts
// worker pool has drained, re-probing bare hosts that:
//  1. resolved to IPs in pass 1 but failed every HTTP attempt (!Online with IPs set and
//     !DNSUncertain) — the classic signature of burst SYN drops rather than a closed port
//     (closed ports RST immediately; all 4 scheme attempts timing out means packets were
//     dropped in flight); or
//  2. returned a weak gateway answer (proxy_default / unconfigured / soft_404) where a
//     previous baseline is known (prevMap) or IP rotation may help.
//
// Adopts a retry ONLY when it is Online and strictly beats the pass-1 score, and NEVER
// mutates canonical a.IPs. Bounded to 240 candidates at concurrency 10 within 45s.
func (c *Collector) secondChanceProbeHosts(ctx context.Context, targetID int64, results []model.Asset, prevMap map[string]model.Asset) []model.Asset {
	if ctx.Err() != nil || len(results) == 0 {
		return results
	}
	var dnsMiss, hardMiss, softWeak []int
	for i := range results {
		a := &results[i]
		if strings.Contains(a.Host, ":") || a.WildcardZone != "" || a.ServiceState == model.ServiceStateWildcard {
			continue
		}
		if !a.Online && a.DNSUncertain {
			dnsMiss = append(dnsMiss, i)
			continue
		}
		if !a.Online && a.IPs != "" && !a.DNSUncertain {
			hardMiss = append(hardMiss, i)
			continue
		}
		if a.Online && (a.ServiceState == model.ServiceStateProxyDefault || a.ServiceState == model.ServiceStateUnconfigured || a.ServiceState == model.ServiceStateSoft404) {
			if _, ok := prevMap[a.Host]; ok || strings.Contains(a.IPs, ",") {
				softWeak = append(softWeak, i)
			}
		}
	}
	sort.Slice(dnsMiss, func(i, j int) bool { return results[dnsMiss[i]].Host < results[dnsMiss[j]].Host })
	sort.Slice(hardMiss, func(i, j int) bool { return results[hardMiss[i]].Host < results[hardMiss[j]].Host })
	sort.Slice(softWeak, func(i, j int) bool { return results[softWeak[i]].Host < results[softWeak[j]].Host })
	const maxDNSRetry = 120
	if len(dnsMiss) > maxDNSRetry {
		dnsMiss = dnsMiss[:maxDNSRetry]
	}
	order := append(dnsMiss, append(hardMiss, softWeak...)...)
	const maxRetry = 240
	if len(order) > maxRetry {
		order = order[:maxRetry]
	}
	if len(order) == 0 {
		return results
	}

	rctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	var (
		rwg     sync.WaitGroup
		rmu     sync.Mutex
		updated = make(map[int]model.Asset, len(order))
		sem     = make(chan struct{}, 10)
	)
	for _, idx := range order {
		idx := idx
		rwg.Add(1)
		go func() {
			defer rwg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-rctx.Done():
				return
			}
			orig := results[idx]
			prevScheme := ""
			if pv, ok := prevMap[orig.Host]; ok && pv.Online && pv.WildcardZone == "" && pv.ServiceState != model.ServiceStateWildcard {
				prevScheme = pv.Scheme
			}
			ips := orig.IPs
			if orig.DNSUncertain {
				// Evict the 8s uncertain negative-cache entry so the calm retry actually queries DNS.
				key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(orig.Host), "."))
				dnsCacheStore.Lock()
				if e, ok := dnsCacheStore.items[key]; ok && e.uncertain {
					delete(dnsCacheStore.items, key)
				}
				dnsCacheStore.Unlock()
			}
			fresh, _ := ResolveRealIPsDetailed(rctx, orig.Host)
			if len(fresh) > 0 {
				ips = strings.Join(fresh, ",")
			}
			if len(ips) == 0 {
				return
			}
			base := model.Asset{
				TargetID: targetID, Host: orig.Host, IPs: ips, CNAME: orig.CNAME, IsCDN: orig.IsCDN,
				FirstSeenAt: orig.FirstSeenAt, LastSeenAt: time.Now(),
			}
			ra, _ := c.resolveURLVariant(rctx, &base, orig.Host, []string{"https", "http"}, 5*time.Second, 256*1024, prevScheme)
			if !ra.Online {
				return
			}
			if schemeScoreWithPref(&ra, prevScheme) <= schemeScoreWithPref(&orig, prevScheme) {
				return
			}
			if orig.IPs != "" {
				ra.IPs = orig.IPs
			} else {
				ra.IPs = ips
			}
			if ra.CNAME == "" {
				ra.CNAME = orig.CNAME
			}
			if orig.IsCDN {
				ra.IsCDN = true
			}
			if orig.LastResolvedAt != nil {
				ra.LastResolvedAt = orig.LastResolvedAt
			} else if len(fresh) > 0 {
				now := time.Now()
				ra.LastResolvedAt = &now
			}
			rmu.Lock()
			updated[idx] = ra
			rmu.Unlock()
		}()
	}
	rwg.Wait()
	for idx, a := range updated {
		results[idx] = a
	}
	return results
}

func setBrowserHeaders(req *http.Request, fullBrowser bool) {
	req.Header.Set("User-Agent", chromeUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	if fullBrowser {
		req.Header.Set("Upgrade-Insecure-Requests", "1")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Sec-Fetch-User", "?1")
	}
}

// shouldUARecheck returns true when response looks like a UA-filtered block or challenge page.
func shouldUARecheck(status int, title, body string) bool {
	lowT := strings.ToLower(title)
	lowB := strings.ToLower(body)
	if len(lowB) > 16384 {
		lowB = lowB[:16384]
	}
	switch status {
	case 412, 418, 429:
		return true
	case 403, 503:
		for _, kw := range []string{"waf", "拦截", "安全验证", "访问验证", "just a moment", "checking your browser", "challenge", "forbidden", "访问受限", "denied"} {
			if strings.Contains(lowT, kw) || strings.Contains(lowB, kw) {
				return true
			}
		}
	}
	for _, kw := range []string{"安全验证", "访问验证", "just a moment", "checking your browser", "ddos防护", "网站防火墙"} {
		if strings.Contains(lowT, kw) {
			return true
		}
	}
	return false
}

func (c *Collector) requestOnce(ctx context.Context, scheme, hostPort, reqHostOverride string, timeout time.Duration, bodyLimit int64, fullBrowser bool) (*http.Response, string, int64, bool) {
	return c.requestOnceEx(ctx, scheme, hostPort, reqHostOverride, timeout, bodyLimit, fullBrowser, true)
}

// requestOnceEx performs one HTTP GET. When follow is false, 3xx responses are returned
// directly instead of being followed (essential so a real vhost's "302 -> https://self" is
// not lost by following into an https 483 intranet notice, 404, or timeout).
func (c *Collector) requestOnceEx(ctx context.Context, scheme, hostPort, reqHostOverride string, timeout time.Duration, bodyLimit int64, fullBrowser, follow bool) (*http.Response, string, int64, bool) {
	resp, body, clen, ok, _ := c.requestOnceExErr(ctx, scheme, hostPort, reqHostOverride, timeout, bodyLimit, fullBrowser, follow)
	return resp, body, clen, ok
}

// requestOnceExErr is requestOnceEx with the underlying error text so callers can
// distinguish deterministic protocol mismatches (e.g. plain HTTP on a TLS port) from
// transient transport failures (timeouts, RST, EOF mid-handshake).
func (c *Collector) requestOnceExErr(ctx context.Context, scheme, hostPort, reqHostOverride string, timeout time.Duration, bodyLimit int64, fullBrowser, follow bool) (*http.Response, string, int64, bool, error) {
	dialHostPort := hostPort
	if testDialMapper != nil {
		if mapped, ok := testDialMapper(scheme, hostPort); ok {
			dialHostPort = mapped
		}
	}
	// Per-destination-IP concurrency governor (keyed on pinned DoH IP when available).
	// Acquire slot BEFORE starting WithTimeout: on shared gateways 48 workers may queue
	// for one IP's 6 slots; queue wait must not consume the HTTP request's own timeout.
	pinIPs := []string(nil)
	if pin, ok := pinFromContext(ctx); ok {
		pinIPs = pin.ips
	}
	if len(pinIPs) == 0 {
		hOnly, _, err := net.SplitHostPort(hostPort)
		if err != nil {
			hOnly = hostPort
		}
		if net.ParseIP(hOnly) != nil {
			pinIPs = []string{hOnly}
		}
	}
	release := func() {}
	if len(pinIPs) > 0 {
		release = acquireIPSlot(ctx, pinIPs[0])
	}
	defer release()
	if ctx.Err() != nil {
		return nil, "", 0, false, ctx.Err()
	}

	urlStr := scheme + "://" + dialHostPort
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, urlStr, nil)
	if err != nil {
		return nil, "", 0, false, err
	}
	setBrowserHeaders(req, fullBrowser)
	req.Header.Set("Connection", "close")
	if reqHostOverride != "" {
		req.Host = reqHostOverride
	} else {
		req.Host = hostPort
	}

	client := c.httpClient
	if !follow {
		client = &http.Client{
			Transport: c.httpClient.Transport,
			Timeout:   c.httpClient.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, false, err
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
	resp.Body.Close()
	bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), bodyBytes)
	return resp, bodyStr, int64(len(bodyBytes)), true, nil
}

// fillHTTPAsset populates common HTTP response fields from a completed response + decoded body.
// hostHeader is the Host (without port) for TLS verification & favicon fallback base.
func (c *Collector) fillHTTPAsset(ctx context.Context, a *model.Asset, resp *http.Response, bodyStr string, contentLen int64, hostHeader, baseURL string, allowFavicon bool) {
	a.Online = true
	a.StatusCode = resp.StatusCode
	a.Server = resp.Header.Get("Server")
	a.ContentLength = contentLen
	a.Title = extractTitle(bodyStr)
	a.DOMHash = computeDOMHash(bodyStr)
	a.TechStack = detectTechStack(resp.Header, bodyStr)
	applyWappalyzerVersions(a, resp.Header, bodyStr)
	a.HasPassword = hasPasswordField(strings.ToLower(bodyStr))

	lowBody := strings.ToLower(bodyStr)
	if looksLikeStackLeak(lowBody) {
		a.RiskTags = model.AddTag(a.RiskTags, "stack_leak")
	}
	if isLegacyServer(a.Server) || isLegacyPoweredBy(resp.Header.Get("X-Powered-By")) {
		a.RiskTags = model.AddTag(a.RiskTags, "legacy_stack")
	}
	if isSquidResponse(resp.Header, lowBody) {
		a.RiskTags = model.AddTag(a.RiskTags, "squid_proxy")
	}
	if a.CNAME != "" || isSharedHost(a.Host) {
		a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, true, resp.StatusCode, bodyStr)
		if strings.Contains(a.DanglingCNAME, "疑似未认领资源") {
			a.RiskTags = model.AddTag(a.RiskTags, "takeover_verified")
		}
	}
	a.PageClues = ExtractPageClues(bodyStr)
	if strings.Contains(a.PageClues, "secret: ") {
		a.RiskTags = model.AddTag(a.RiskTags, "secret_leak")
	}
	a.TextDigest = ExtractPageTextDigest(bodyStr)
	populateTLS(a, resp, hostHeader)

	// Favicon: extract from HTML <link rel=...icon> or inline data URI before /favicon.ico fallback.
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	isHTMLish := ct == "" || strings.Contains(ct, "html") || strings.Contains(ct, "xml") || strings.HasPrefix(strings.TrimSpace(bodyStr), "<")
	if allowFavicon && isHTMLish {
		scheme := "http"
		if strings.HasPrefix(baseURL, "https://") {
			scheme = "https"
		}
		a.FaviconHash = c.FetchFaviconFromHTML(ctx, scheme, hostHeader, baseURL, bodyStr)
	}
	applyFaviconTech(a)
}

func isLegacyServer(srv string) bool {
	if srv == "" {
		return false
	}
	matches := serverVerPairRe.FindAllStringSubmatch(strings.ToLower(srv), -1)
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		prod, v := m[1], m[2]
		major, _ := strconv.Atoi(strings.Split(v, ".")[0])
		switch prod {
		case "iis":
			if major <= 7 {
				return true
			}
		case "apache":
			if major < 2 || v == "2.0" || strings.HasPrefix(v, "2.2") {
				return true
			}
		case "php":
			if major < 7 || strings.HasPrefix(v, "7.0") || strings.HasPrefix(v, "7.1") {
				return true
			}
		case "nginx":
			if v == "1.4" || v == "1.6" || v == "1.8" {
				return true
			}
		}
	}
	return false
}

func isLegacyPoweredBy(xpb string) bool {
	xpb = strings.ToLower(xpb)
	if strings.Contains(xpb, "php/5.") || strings.Contains(xpb, "php/7.0") || strings.Contains(xpb, "php/7.1") {
		return true
	}
	if strings.Contains(xpb, "asp.net") {
		for _, old := range []string{"2.0.", "1.1."} {
			if strings.Contains(xpb, old) {
				return true
			}
		}
	}
	return false
}

func isSharedHost(host string) bool {
	_, port, err := net.SplitHostPort(host)
	return err == nil && port != "80" && port != "443"
}

func (c *Collector) probeOne(ctx context.Context, targetID int64, host string, wc *WildcardSet, now time.Time) model.Asset {
	return c.probeOneWithHint(ctx, targetID, host, wc, now, "")
}

func schemeScoreWithPref(a *model.Asset, prefScheme string) int {
	sc := schemeResponseScore(a)
	if prefScheme != "" && a != nil && a.Online && a.Scheme == prefScheme {
		sc += 12
	}
	return sc
}

func (c *Collector) probeOneWithHint(ctx context.Context, targetID int64, host string, wc *WildcardSet, now time.Time, prevScheme string) model.Asset {
	a := model.Asset{
		TargetID:    targetID,
		Host:        host,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}

	// Resolve A and CNAME concurrently. Crucially, NEVER block the worker goroutine waiting
	// up to 2.2s for LookupCNAME before starting HTTP: LookupCNAME uses the OS resolver
	// (UDP/53), which stalls during Stage-2 DNS bursts and was holding 96 worker slots for
	// 2.2s each — stretching ProbeHosts from ~40s to ~90s and colliding with other targets'
	// Stage-2/Stage-4 traffic. CNAME arrives on a buffered channel and is drained non-blockingly
	// after HTTP probing (by then HTTP has taken seconds, so CNAME has long finished).
	type cnameRes struct {
		cname string
	}
	cnameCh := make(chan cnameRes, 1)
	go func() {
		dnsCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		cn, err := dnsResolver.LookupCNAME(dnsCtx, host)
		cn = strings.TrimSuffix(strings.ToLower(cn), ".")
		if err != nil || cn == host {
			cn = ""
		}
		cnameCh <- cnameRes{cname: cn}
	}()

	applyCNAME := func(cn string) {
		if cn == "" {
			return
		}
		a.CNAME = cn
		if detectCDN(cn) {
			a.IsCDN = true
		}
	}
	drainCNAME := func(maxWait time.Duration) {
		select {
		case r := <-cnameCh:
			applyCNAME(r.cname)
			return
		default:
		}
		if maxWait <= 0 {
			return
		}
		t := time.NewTimer(maxWait)
		defer t.Stop()
		select {
		case r := <-cnameCh:
			applyCNAME(r.cname)
		case <-t.C:
		}
	}

	addrs, uncertain := ResolveRealIPsDetailed(ctx, host)
	drainCNAME(0)

	if len(addrs) == 0 {
		drainCNAME(200 * time.Millisecond)
		a.DNSUncertain = uncertain
		a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, false, 0, "")
		if a.DanglingCNAME != "" {
			a.RiskTags = model.AddTag(a.RiskTags, "dangling_cname")
		}
		// Unresolved NXDOMAIN names under a DNS wildcard zone are wildcard placeholders,
		// never independent vhosts (even if the wildcard IP pool is private like 10.10.99.145).
		if !uncertain && wc != nil {
			for _, z := range wc.AncestorZones(host) {
				if len(wc.ZoneIPs(z)) > 0 {
					a.WildcardZone = z
					a.ServiceState = model.ServiceStateWildcard
					return a
				}
			}
		}
		return a
	}

	uniqueAddrs := dedupStrings(addrs)
	sortPublicFirstOrders(uniqueAddrs)
	a.IPs = strings.Join(uniqueAddrs, ",")
	resolvedAt := now
	a.LastResolvedAt = &resolvedAt
	if !a.IsCDN {
		a.IsCDN = IsCDNMatch(a.CNAME, uniqueAddrs)
	}

	// HTTP(S) probing with scheme comparison (https preferred, http fallback when https
	// serves a gateway 488/502/404/default page), plus tiny JS login redirect following.
	// Requests dial the DoH-verified IPs (uniqueAddrs) rather than OS DNS sinkholes.
	a, okBody := c.resolveURLVariant(ctx, &a, host, []string{"https", "http"}, 6*time.Second, 256*1024, prevScheme)
	drainCNAME(150 * time.Millisecond)
	if a.CNAME != "" && !a.IsCDN {
		a.IsCDN = IsCDNMatch(a.CNAME, uniqueAddrs)
	}
	// Intranet-only 483 notices are sometimes served on HTTPS while plain HTTP serves the real
	// app (or vice versa). plain_http_to_https is already handled inside resolveURLVariant
	// via its https fallback, so re-running full resolveURLVariant on it only doubles load.
	needCrossRetry := a.ServiceState == model.ServiceStateIntranetPublished && len(uniqueAddrs) > 1
	// Multi-A hosts (e.g. pan-yz on 10 x 192.0.20.x) can have some CDN/front nodes serving
	// a 403 block while sibling nodes serve the real 302 SSO bounce; rotate IPs on 403 too.
	need403Rotate := a.StatusCode == 403 && len(uniqueAddrs) > 1
	// Some multi-A gateways return 488/483 "非法域名" proxy-default on one edge IP and the real
	// vhost on another (e.g. DoH IP order vs campus WAF pool). Rotate on proxy_default too.
	needProxyDefaultRetry := (a.ServiceState == model.ServiceStateProxyDefault || a.StatusCode == 488 || a.StatusCode == 483) && len(uniqueAddrs) > 1
	// Note: when !a.Online, tryScheme inside resolveURLVariant has ALREADY attempted each scheme
	// twice (with rotated pinned IPs). Re-running the whole resolveURLVariant on !a.Online doubled
	// dead-host stall time to ~50s per host without adding recall. Outer retry is reserved for
	// multi-IP hosts where a different edge IP may serve the correct vhost; single-IP unconfigured
	// pages are deterministic on that server and never improve by re-querying the same IP.
	needUnconfiguredRetry := a.ServiceState == model.ServiceStateUnconfigured && a.Online && len(uniqueAddrs) > 1
	canonicalIPs := strings.Join(uniqueAddrs, ",")
	if needUnconfiguredRetry || needCrossRetry || need403Rotate || needProxyDefaultRetry {
		// Retry once after a short pause: shared campus gateways drop bursts and return
		// transient "非法域名"/timeouts on real vhosts. Rotate IP order on the retry copy
		// only — NEVER mutate a.IPs on a discarded retry (that emits fake IP_CHANGE events).
		select {
		case <-ctx.Done():
		case <-time.After(350 * time.Millisecond):
			retryIPs := canonicalIPs
			if len(uniqueAddrs) > 1 {
				rotated := append(append([]string{}, uniqueAddrs[1:]...), uniqueAddrs[0])
				retryIPs = strings.Join(rotated, ",")
			}
			retryBase := a
			retryBase.IPs = retryIPs
			retryBase.Online = false
			retryBase.StatusCode = 0
			retryBase.ServiceState = ""
			retryBase.ProxyDefault = false
			ra, rb := c.resolveURLVariant(ctx, &retryBase, host, []string{"https", "http"}, 6*time.Second, 256*1024, prevScheme)
			// Only replace when strictly better (or different non-intranet outcome); equal-score
			// swaps would flip non-deterministically between gateway pages on alternate rounds.
			if schemeScoreWithPref(&ra, prevScheme) > schemeScoreWithPref(&a, prevScheme) {
				a, okBody = ra, rb
			}
			a.IPs = canonicalIPs
		}
	}
	a.IPs = canonicalIPs

	// HTTP-aware wildcard baseline check BEFORE expensive favicon / UA-recheck / TXT lookups
	if zone := wc.MatchZoneHTTP(ctx, c, &a); zone != "" {
		a.WildcardZone = zone
		a.ServiceState = model.ServiceStateWildcard
		a.EffectiveOnline = false
		return a
	}

	if !a.Online {
		// DNS resolved here (len(addrs) > 0), so do NOT run NXDomain dangling-CNAME detection.
		return a
	}
	// Evaluate provisional service state so UA recheck sees fresh tags (cleared below on non-match).
	pinCtx := withDialPin(ctx, a.Scheme, strings.Split(a.IPs, ","))

	// Confirmed non-wildcard online asset: enrich with favicon, UA recheck (on WAF pages), dangling check
	if a.Scheme != "tcp" && a.Scheme != "" {
		baseURL := a.Scheme + "://" + host
		bodyForFav := okBody
		if bodyForFav == "" {
			if r, b, _, ok := c.requestOnce(pinCtx, a.Scheme, host, "", 4*time.Second, 256*1024, false); ok && r != nil {
				bodyForFav = b
			}
		}
		lowB := strings.ToLower(bodyForFav)
		if strings.Contains(lowB, "<html") || strings.Contains(lowB, "<!doctype") || a.Title != "" {
			a.FaviconHash = c.FetchFaviconFromHTML(pinCtx, a.Scheme, host, baseURL, bodyForFav)
		}
		applyFaviconTech(&a)
	}
	// Login redirect tag (tiny JS/meta jump to SSO login) marks a real authentication entry, not a soft_404
	if model.HasTag(a.RiskTags, "login_redirect") && a.StatusCode == 200 {
		a.RiskTags = model.AddTag(a.RiskTags, "sso_login_jump")
	}
	if c.uaRecheck && shouldUARecheck(a.StatusCode, a.Title, okBody) {
		if r2, b2, l2, ok2 := c.requestOnce(pinCtx, a.Scheme, host, "", 6*time.Second, 256*1024, true); ok2 {
			if r2.StatusCode != a.StatusCode || !strings.Contains(b2, "拦截") {
				a.StatusCode = r2.StatusCode
				a.Title = extractTitle(b2)
				a.DOMHash = computeDOMHash(b2)
				a.TechStack = detectTechStack(r2.Header, b2)
				applyWappalyzerVersions(&a, r2.Header, b2)
				a.ContentLength = l2
				a.HasPassword = hasPasswordField(strings.ToLower(b2))
				a.Server = r2.Header.Get("Server")
				a.RiskTags = model.AddTag(a.RiskTags, "ua_rechecked")
				applyFaviconTech(&a)
			}
		}
	}
	if a.CNAME != "" {
		if a.DanglingCNAME == "" {
			a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, true, a.StatusCode, okBody)
		}
		if a.DanglingCNAME != "" {
			a.RiskTags = model.AddTag(a.RiskTags, "dangling_cname")
		}
	}
	return a
}

// fillCoreHTTPAsset populates HTTP metadata without doing extra favicon network requests.
func fillCoreHTTPAsset(a *model.Asset, resp *http.Response, bodyStr string, contentLen int64) {
	a.Online = true
	a.StatusCode = resp.StatusCode
	a.Server = resp.Header.Get("Server")
	a.ContentLength = contentLen
	a.Title = extractTitle(bodyStr)
	a.DOMHash = computeDOMHash(bodyStr)
	a.TechStack = detectTechStack(resp.Header, bodyStr)
	applyWappalyzerVersions(a, resp.Header, bodyStr)
	a.HasPassword = hasPasswordField(strings.ToLower(bodyStr))
	lowBody := strings.ToLower(bodyStr)
	if looksLikeStackLeak(lowBody) {
		a.RiskTags = model.AddTag(a.RiskTags, "stack_leak")
	}
	if isLegacyServer(a.Server) || isLegacyPoweredBy(resp.Header.Get("X-Powered-By")) {
		a.RiskTags = model.AddTag(a.RiskTags, "legacy_stack")
	}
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
		if len(sans) > 100 {
			sans = sans[:100]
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
		lowName := strings.ToLower(name)
		for _, t := range techs {
			if strings.ToLower(t) == lowName {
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
	if strings.Contains(srv, "squid") {
		add("Squid")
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
	if strings.Contains(low, "springframework") || strings.Contains(low, "whitelabel error page") {
		add("Spring-Boot")
	}
	for _, cms := range MatchEHoleFingerprints(h, extractTitle(body), body) {
		add(cms)
	}
	for _, name := range MatchWappalyzer(h, body) {
		add(name)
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

// extractTitle extracts <title>, unescapes HTML entities, strips nested tags, collapses whitespace,
// drops empty/nbsp-only titles and truncates by runes (never splitting UTF-8 multibyte sequences).
func extractTitle(htmlBody string) string {
	m := titleRe.FindStringSubmatch(htmlBody)
	if len(m) < 2 {
		return ""
	}
	raw := html.UnescapeString(m[1])
	raw = titleTagStripRe.ReplaceAllString(raw, " ")
	raw = html.UnescapeString(raw)
	t := strings.TrimSpace(wsCleanRe.ReplaceAllString(raw, " "))
	if t == "" {
		return ""
	}
	runes := []rune(t)
	if len(runes) > 120 {
		t = string(runes[:120])
	}
	return t
}

func computeDOMHash(html string) string {
	// Strip volatile inline scripts, styles, HTML comments, and hidden CSRF/nonce inputs before
	// hashing the structural skeleton (changedetection.io style) to suppress noisy DOM_CHANGE alerts.
	cleaned := reStripComment.ReplaceAllString(html, "")
	cleaned = reStripScript.ReplaceAllString(cleaned, "")
	cleaned = reStripStyle.ReplaceAllString(cleaned, "")
	cleaned = reStripHiddenInp.ReplaceAllString(cleaned, "")
	matches := tagRe.FindAllStringSubmatch(cleaned, 500)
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
		s = strings.TrimPrefix(s, "*.")
		s = strings.TrimSuffix(s, ".")
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// IsExcluded reports whether host (or host:port) matches any ExcludeList entry.
// Entries containing a dot (e.g. "oa.example.edu.cn" or ".example.edu.cn") match
// exact domain or domain-suffix on label boundaries; plain keywords ("static",
// "cdn", "test") match as label substrings for backward compatibility with UI hints.
func IsExcluded(host, excludeCSV string) bool {
	return isExcluded(host, parseExcludes(excludeCSV))
}

func isExcluded(host string, excludes []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(h, "[") {
		if i := strings.IndexByte(h, ']'); i > 0 {
			h = h[1:i]
		}
	} else if idx := strings.LastIndexByte(h, ':'); idx > 0 && strings.Count(h, ":") == 1 {
		h = h[:idx]
	}
	h = strings.TrimSuffix(h, ".")
	for _, ex := range excludes {
		ex = strings.TrimSpace(ex)
		if ex == "" {
			continue
		}
		if strings.Contains(ex, ".") {
			exClean := strings.TrimSuffix(strings.TrimPrefix(ex, "."), ".")
			if h == exClean || strings.HasSuffix(h, "."+exClean) {
				return true
			}
		} else if h == ex || strings.Contains(h, ex) {
			return true
		}
	}
	return false
}

var dnsResolver = net.DefaultResolver

// testDialMapper (nil in production) lets unit tests redirect virtual hostnames to
// a local httptest server while preserving original Host headers & SNI verification.
var testDialMapper func(scheme, hostPort string) (string, bool)
