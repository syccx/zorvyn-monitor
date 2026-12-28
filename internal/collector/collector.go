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
	}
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

// PortScanPorts returns non-standard web ports for the given scan level in deterministic order.
func PortScanPorts(level string) []string {
	// standard: 30 high-yield web/management ports (includes 9001, 9002, 81 and 10100-10107
	// frequently seen on campus lab/teaching systems)
	base := []string{"8080", "8443", "8000", "8888", "9000", "8081", "8088", "8848", "9090", "9443",
		"801", "8001", "8090", "10080", "10443", "7001", "9080", "81", "9001", "9002", "9030", "8180", "8880", "8008",
		"10100", "10103", "10104", "10105", "10106", "10107"}
	if level == "extended" {
		ext := append(append([]string{}, base...),
			"7002", "8009", "8161", "9091", "10000", "5601", "9200", "4443", "8020", "8181", "8280", "8889",
			"9999", "18080", "8168", "8083", "9003", "10013")
		return dedupStrings(ext)
	}
	return dedupStrings(base)
}

// ProbeExtraPorts probes configured + extra non-standard web ports on resolved non-wildcard hosts.
// Uses deterministic host prioritization + high-concurrency TCP precheck, then HTTP(S) probes with
// proper vhost Host headers on open IP:port pairs (up to portVhostLimit vhosts per IP:port).
func (c *Collector) ProbeExtraPorts(ctx context.Context, targetID int64, baseAssets []model.Asset, extraPorts ...string) []model.Asset {
	return c.ProbeExtraPortsWithSeen(ctx, targetID, baseAssets, nil, extraPorts...)
}

// ProbeExtraPortsWithSeen behaves like ProbeExtraPorts and, when seenOut is non-nil,
// records every host:port task it attempted into seenOut (regardless of whether the
// HTTP probe came online). Persisting attempted tasks into seen_hosts prevents Round 2
// from emitting false NEW_ASSET backfills for ports that were probed in Round 1 but
// merely timed out or failed classification under load.
func (c *Collector) ProbeExtraPortsWithSeen(ctx context.Context, targetID int64, baseAssets []model.Asset, seenOut map[string]bool, extraPorts ...string) []model.Asset {
	portSet := map[string]bool{}
	var ports []string
	for _, p := range PortScanPorts(c.portScanLevel) {
		if !portSet[p] {
			portSet[p] = true
			ports = append(ports, p)
		}
	}
	for _, p := range append(append([]string{}, c.extraPorts...), extraPorts...) {
		for _, ep := range parseExtraPorts(p) {
			if !portSet[ep] {
				portSet[ep] = true
				ports = append(ports, ep)
			}
		}
	}
	// Keep curated port order (high-yield ports first) rather than lexicographic sort
	// ("10080" before "81"); openPairs below are ordered by this same priority index.
	limit := c.portScanHostLimit
	if limit <= 0 {
		limit = 120
	}
	var nonWC []model.Asset
	for _, b := range baseAssets {
		if b.WildcardZone == "" && b.ServiceState != model.ServiceStateWildcard {
			nonWC = append(nonWC, b)
		}
	}
	candidates := prioritizePortHosts(nonWC, limit)

	// Map public IP -> ordered candidate base assets. Skip private / LAN / Fake-IP / CDN addresses:
	// probing internal VPN VIPs on 30 ports per host floods unrelated internal services and wastes
	// the TCP budget on unreachable 10.x endpoints.
	hostsByIP := make(map[string][]model.Asset)
	var uniqueIPs []string
	seenIP := map[string]bool{}
	for _, b := range candidates {
		if b.WildcardZone != "" || b.IsCDN {
			continue
		}
		perHost := 0
		seenLocal := map[string]bool{}
		for _, ip := range strings.Split(b.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if !isUsablePublicIPv4(ip) || seenLocal[ip] {
				continue
			}
			seenLocal[ip] = true
			perHost++
			hostsByIP[ip] = append(hostsByIP[ip], b)
			if !seenIP[ip] {
				seenIP[ip] = true
				uniqueIPs = append(uniqueIPs, ip)
			}
			if perHost >= 2 {
				break
			}
		}
	}
	// Cap unique public IPs so large gateways cannot blow up the IP x port matrix.
	// Low-fanout independent server IPs already lead `uniqueIPs` via prioritizePortHosts.
	const maxPortPrecheckIPs = 80
	if len(uniqueIPs) > maxPortPrecheckIPs {
		uniqueIPs = uniqueIPs[:maxPortPrecheckIPs]
	}

	type pair = extraPortPair
	var openPairs []pair
	var mu sync.Mutex
	// Per-target worker pool of 32 PLUS a process-global TCP precheck semaphore (cap 40).
	// Empirically on campus networks / Windows + TUN stacks, bursting >=96 concurrent SYNs
	// silently drops real open ports (13/15 known-open CP ports timed out at 96 workers, 0/15
	// missed at <=48). A global semaphore keeps total concurrent SYNs across ALL concurrently
	// scanning targets within the safe envelope instead of multiplying per-target limits.
	type tcpJob struct{ ip, port string }
	jobs := make(chan tcpJob, 256)
	var tcpWg sync.WaitGroup
	const tcpWorkers = 32
	for w := 0; w < tcpWorkers; w++ {
		tcpWg.Add(1)
		go func() {
			defer tcpWg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue
				}
				select {
				case globalPortPrecheckSem <- struct{}{}:
				case <-ctx.Done():
					continue
				}
				ok := tcpReachable(ctx, j.ip, j.port, 1150*time.Millisecond)
				<-globalPortPrecheckSem
				if ok {
					mu.Lock()
					openPairs = append(openPairs, pair{j.ip, j.port})
					mu.Unlock()
				}
			}
		}()
	}
feedLoop:
	for _, ip := range uniqueIPs {
		for _, port := range ports {
			select {
			case jobs <- tcpJob{ip, port}:
			case <-ctx.Done():
				break feedLoop
			}
		}
	}
	close(jobs)
	tcpWg.Wait()

	// Second-chance TCP precheck for failed pairs: a single 1150ms SYN timeout during burst
	// drops otherwise-open ports for the whole round (and only recovers in Round 2, causing
	// port-service backfill churn). Re-check failed pairs once at a slightly longer timeout,
	// bounded to 1200 pairs, reusing the same global semaphore.
	{
		foundPair := make(map[extraPortPair]bool, len(openPairs))
		for _, op := range openPairs {
			foundPair[op] = true
		}
		var retryJobs []tcpJob
		for _, ip := range uniqueIPs {
			for _, p := range ports {
				if !foundPair[extraPortPair{ip, p}] {
					retryJobs = append(retryJobs, tcpJob{ip, p})
				}
			}
		}
		const maxRetryPairs = 1200
		if len(retryJobs) > maxRetryPairs {
			retryJobs = retryJobs[:maxRetryPairs]
		}
		rjobs := make(chan tcpJob, len(retryJobs))
		for _, j := range retryJobs {
			rjobs <- j
		}
		close(rjobs)
		var rtwg sync.WaitGroup
		for w := 0; w < 24; w++ {
			rtwg.Add(1)
			go func() {
				defer rtwg.Done()
				for j := range rjobs {
					if ctx.Err() != nil {
						continue
					}
					select {
					case globalPortPrecheckSem <- struct{}{}:
					case <-ctx.Done():
						continue
					}
					ok := tcpReachable(ctx, j.ip, j.port, 1600*time.Millisecond)
					<-globalPortPrecheckSem
					if ok {
						mu.Lock()
						openPairs = append(openPairs, extraPortPair{j.ip, j.port})
						mu.Unlock()
					}
				}
			}()
		}
		rtwg.Wait()
	}

	portRank := make(map[string]int, len(ports))
	for i, p := range ports {
		portRank[p] = i
	}
	ipRank := make(map[string]int, len(uniqueIPs))
	for i, ip := range uniqueIPs {
		ipRank[ip] = i
	}
	sort.Slice(openPairs, func(i, j int) bool {
		if portRank[openPairs[i].port] != portRank[openPairs[j].port] {
			return portRank[openPairs[i].port] < portRank[openPairs[j].port]
		}
		return ipRank[openPairs[i].ip] < ipRank[openPairs[j].ip]
	})

	vhostLimit := c.portVhostLimit
	if vhostLimit < 64 {
		vhostLimit = 64
	}
	// Deterministic vhost order per IP (independent of pass-1 HTTP biz classification, which
	// changes from R1 to R2 when a vhost times out once). Without this, a vhost that was live
	// in R1 and timed out in R2 drops in `biz` priority and lets 32+ new neighbours into the
	// per-IP:port vhostLimit window -> fake NEW_ASSET port backfill storms in Round 2.
	for ip := range hostsByIP {
		hs := hostsByIP[ip]
		sort.SliceStable(hs, func(i, j int) bool {
			if hs[i].Starred != hs[j].Starred {
				return hs[i].Starred
			}
			return hs[i].Host < hs[j].Host
		})
	}

	// Build probe tasks: up to vhostLimit distinct vhost domains per open IP:port.
	// Pin the task's primary IP to op.ip (the specific IP that passed TCP precheck on this
	// port), because hosts with multiple A records often have per-IP port bindings.
	tasks := buildExtraPortTasks(openPairs, hostsByIP, portRank, ipRank, vhostLimit, 6000, targetID)
	if seenOut != nil {
		for _, t := range tasks {
			seenOut[t.Host] = true
		}
	}

	var (
		wg2     sync.WaitGroup
		res     []model.Asset
		rmu     sync.Mutex
		httpSem = make(chan struct{}, maxInt(16, c.concurrency))
	)
	for _, t := range tasks {
		wg2.Add(1)
		go func(t model.Asset) {
			defer wg2.Done()
			select {
			case httpSem <- struct{}{}:
				defer func() { <-httpSem }()
			case <-ctx.Done():
				return
			}
			a := c.probeSingleHostPort(ctx, targetID, t, true)
			if a.Online {
				rmu.Lock()
				res = append(res, a)
				rmu.Unlock()
			}
		}(t)
	}
	wg2.Wait()
	sort.Slice(res, func(i, j int) bool { return res[i].Host < res[j].Host })
	return res
}

type extraPortPair struct{ ip, port string }

// buildExtraPortTasks converts open IP:port pairs into vhost probe tasks. Open pairs are
// ordered round-robin across IPs (interleaved) rather than exhausting all :8080 ports on
// every IP before touching :801/:10105 — spreading load across gateways and preventing
// single high-fanout IP groups from monopolizing the maxTasks budget.
func buildExtraPortTasks(openPairs []extraPortPair, hostsByIP map[string][]model.Asset, portRank, ipRank map[string]int, vhostLimit, maxTasks int, targetID int64) []model.Asset {
	byIPSet := make(map[string]map[string]bool)
	for _, op := range openPairs {
		if byIPSet[op.ip] == nil {
			byIPSet[op.ip] = map[string]bool{}
		}
		byIPSet[op.ip][op.port] = true
	}
	ips := make([]string, 0, len(byIPSet))
	for ip := range byIPSet {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		ri, iok := ipRank[ips[i]]
		rj, jok := ipRank[ips[j]]
		if iok && jok && ri != rj {
			return ri < rj
		}
		return ips[i] < ips[j]
	})
	portsForIP := make(map[string][]string, len(ips))
	maxPorts := 0
	for _, ip := range ips {
		ps := make([]string, 0, len(byIPSet[ip]))
		for p := range byIPSet[ip] {
			ps = append(ps, p)
		}
		sort.Slice(ps, func(i, j int) bool {
			ri, iok := portRank[ps[i]]
			rj, jok := portRank[ps[j]]
			if iok && jok && ri != rj {
				return ri < rj
			}
			return ps[i] < ps[j]
		})
		portsForIP[ip] = ps
		if len(ps) > maxPorts {
			maxPorts = len(ps)
		}
	}

	var tasks []model.Asset
	seenHP := map[string]bool{}
	now := time.Now()
	for idx := 0; idx < maxPorts; idx++ {
		for _, ip := range ips {
			if idx >= len(portsForIP[ip]) || len(tasks) >= maxTasks {
				continue
			}
			port := portsForIP[ip][idx]
			hs := hostsByIP[ip]
			picked := 0
			for _, b := range hs {
				hp := net.JoinHostPort(b.Host, port)
				if seenHP[hp] {
					continue
				}
				seenHP[hp] = true
				tasks = append(tasks, model.Asset{
					TargetID: targetID, Host: hp, IPs: ip, CNAME: b.CNAME, IsCDN: b.IsCDN,
					FirstSeenAt: now, LastSeenAt: now,
				})
				picked++
				if picked >= vhostLimit || len(tasks) >= maxTasks {
					break
				}
			}
		}
	}
	return tasks
}

var globalPortPrecheckSem = make(chan struct{}, 40)

func isUsablePublicIPv4(ip string) bool {
	if ip == "" || strings.Contains(ip, ":") || IsFakeIP(ip) || isPrivateOrLANIP(ip) {
		return false
	}
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() != nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func tryHTTPSOnce(ctx context.Context, hostOnly, hostPort string, fetchFavicon bool) (model.Asset, bool) {
	resp, bodyStr, clen, ok := (&Collector{httpClient: sharedFallbackClient}).requestOnce(ctx, "https", hostPort, "", 3*time.Second, 192*1024, false)
	if !ok {
		return model.Asset{}, false
	}
	c := &Collector{httpClient: sharedFallbackClient}
	a := model.Asset{Host: hostPort, Scheme: "https", FirstSeenAt: time.Now(), LastSeenAt: time.Now()}
	c.fillHTTPAsset(ctx, &a, resp, bodyStr, clen, hostOnly, "https://"+hostPort, fetchFavicon)
	return a, true
}

var sharedFallbackClient = func() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}, Timeout: 4 * time.Second}
}()

func isSquidResponse(h http.Header, lowBody string) bool {
	srv := strings.ToLower(h.Get("Server"))
	via := strings.ToLower(h.Get("Via"))
	if strings.Contains(srv, "squid") || strings.Contains(via, "squid") {
		return true
	}
	return strings.Contains(lowBody, "the requested url could not be retrieved") ||
		(strings.Contains(lowBody, "squid") && strings.Contains(lowBody, "cache") && strings.Contains(lowBody, "err_"))
}

func tcpReachable(ctx context.Context, ip, port string, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func preferredSchemesForPort(port, prevScheme string) []string {
	if prevScheme == "https" || port == "8443" || port == "9443" || port == "4443" || port == "10443" {
		return []string{"https", "http"}
	}
	return []string{"http", "https"}
}

// probeSingleHostPort probes a host:port (HTTP/HTTPS with vhost Host header, or non-HTTP banner for known service ports).
func (c *Collector) probeSingleHostPort(ctx context.Context, targetID int64, p model.Asset, fetchFavicon bool) model.Asset {
	now := time.Now()
	a := model.Asset{
		TargetID:    targetID,
		Host:        p.Host,
		IPs:         p.IPs,
		CNAME:       p.CNAME,
		IsCDN:       p.IsCDN,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if p.ManualCategory != "" || p.ManualTier != "" {
		a.ManualCategory = p.ManualCategory
		a.ManualTier = p.ManualTier
	}
	hostOnly, port, err := net.SplitHostPort(p.Host)
	if err != nil {
		hostOnly = p.Host
		idx := strings.LastIndex(p.Host, ":")
		if idx > 0 {
			port = p.Host[idx+1:]
		}
	}

	// Always resolve base hostname so host:port rows carry IPs on HTTP success too
	// (previously only failure path set IPs, causing ips='' wipes and suppressed IP_CHANGE).
	// When the caller already verified an open IP for this port (ProbeExtraPorts precheck),
	// keep that open IP FIRST so round-robin DNS rotation never pins a :10100-only IP port to
	// a sibling address that does not listen on :10100.
	knownIPs := []string(nil)
	for _, ip := range strings.Split(p.IPs, ",") {
		if ip = strings.TrimSpace(ip); ip != "" && net.ParseIP(ip) != nil && !IsFakeIP(ip) {
			knownIPs = append(knownIPs, ip)
		}
	}
	if addrs, uncertain := ResolveRealIPsDetailed(ctx, hostOnly); len(addrs) > 0 || len(knownIPs) > 0 {
		ordered := append(append([]string{}, knownIPs...), addrs...)
		uniqueAddrs := dedupStrings(ordered)
		if len(knownIPs) == 0 {
			sort.Strings(uniqueAddrs)
		}
		a.IPs = strings.Join(uniqueAddrs, ",")
		resolvedAt := now
		a.LastResolvedAt = &resolvedAt
		if a.CNAME == "" {
			// Best-effort short CNAME lookup: never hold a port-scan worker slot for 2s per
			// host:port on OS UDP resolver timeouts during concurrent multi-target scans.
			ch := make(chan string, 1)
			go func() {
				rctx, rcancel := context.WithTimeout(ctx, 1200*time.Millisecond)
				defer rcancel()
				cn, _ := dnsResolver.LookupCNAME(rctx, hostOnly)
				ch <- strings.TrimSuffix(strings.ToLower(cn), ".")
			}()
			t := time.NewTimer(200 * time.Millisecond)
			select {
			case cs := <-ch:
				if cs != "" && cs != hostOnly {
					a.CNAME = cs
					a.IsCDN = detectCDN(cs) || a.IsCDN
				}
				t.Stop()
			case <-t.C:
			}
		}
	} else {
		a.DNSUncertain = uncertain
		if a.IPs == "" {
			return a
		}
	}

	// Non-HTTP banner ports: use protocol handshake (never send HTTP GET to Redis/MySQL/RDP).
	if IsBannerPort(port) && (c.bannerProbe || p.ServiceState == model.ServiceStateBanner || p.Scheme == "tcp") {
		bannerTxt, tech, unauth, open := probeBanner(ctx, hostOnly, port)
		if open {
			a.Online = true
			a.Scheme = "tcp"
			a.ServiceState = model.ServiceStateBanner
			a.EffectiveOnline = true
			a.Banner = bannerTxt
			a.TechStack = tech
			a.Title = bannerServiceTitle(port, tech)
			resolvedAt := now
			a.LastResolvedAt = &resolvedAt
			if unauth {
				a.RiskTags = model.AddTag(a.RiskTags, "unauth_risk")
			}
			if port == "3306" || port == "6379" || port == "3389" {
				a.RiskTags = model.AddTag(a.RiskTags, "sensitive_service")
			}
			return a
		}
	}

	// Never send HTTP GET to known non-HTTP service ports (SMTP/POP3/IMAP/MySQL/MSSQL/SSH etc.) even
	// when banner probing is disabled: it produces garbage "unsolicited response" banners and false HTTP data.
	if isNonHTTPServicePort(port) {
		if p.Banner != "" && p.ServiceState == model.ServiceStateBanner {
			a.Online = p.Online
			a.Banner = p.Banner
			a.ServiceState = model.ServiceStateBanner
			return a
		}
		return a
	}

	schemes := preferredSchemesForPort(port, p.Scheme)
	prefScheme := ""
	if p.Scheme == "http" || p.Scheme == "https" {
		prefScheme = p.Scheme
	}
	// Some non-standard ports speak HTTPS (e.g. 10104/10106/9002 on campus networks).
	// resolveURLVariant compares both and picks the better response, retrying transient failures.
	// Do NOT wrap the whole call in a single 16s budget: per-IP governor queue waits inside
	// requestOnceEx would consume the request budget before the socket is even dialed. Each
	// attempt applies its own 6s timeout AFTER acquiring its governor slot.
	resolved, bodyStr := c.resolveURLVariant(ctx, &a, p.Host, schemes, 5*time.Second, 192*1024, prefScheme)
	a = resolved
	needPortProxyDefault := (a.ServiceState == model.ServiceStateProxyDefault || a.StatusCode == 488 || a.StatusCode == 483) && len(strings.Split(a.IPs, ",")) > 1
	// Note: plain_http_to_https means resolveURLVariant ALREADY probed https twice, got a 400
	// on http, and ran its own extra https fallback. Re-running full resolveURLVariant here
	// multiplied that into 6+ serial TLS timeouts (~36s) on misconfigured 8443 endpoints.
	needPlainHTTPRetry := (a.StatusCode == 400 || model.HasTag(a.RiskTags, "plain_http_to_https")) && a.Online
	if needPlainHTTPRetry ||
		(a.Online && evaluateServiceStateBase(&a, 0, false) == model.ServiceStateIntranetPublished) || needPortProxyDefault {
		// Retry transient failures and plain-HTTP-to-HTTPS 400 hints. When the server explicitly
		// told us the port speaks TLS ("plain HTTP request was sent to https port"), only retry
		// https (never re-probe http against a known TLS port).
		retrySchemes := schemes
		if needPlainHTTPRetry {
			retrySchemes = []string{"https"}
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
			canonicalPortIPs := a.IPs
			retryA := a
			if needPortProxyDefault {
				ips := strings.Split(a.IPs, ",")
				if len(ips) > 1 {
					ips = append(append([]string{}, ips[1:]...), ips[0])
					retryA.IPs = strings.Join(ips, ",")
				}
			}
			retryA.Online = false
			retryA.StatusCode = 0
			retryA.ServiceState = ""
			retryA.ProxyDefault = false
			retryA.RiskTags = p.RiskTags
			ra, rb := c.resolveURLVariant(ctx, &retryA, p.Host, retrySchemes, 5*time.Second, 192*1024, "https")
			if schemeScoreWithPref(&ra, prefScheme) > schemeScoreWithPref(&a, prefScheme) {
				a, bodyStr = ra, rb
			}
			a.IPs = canonicalPortIPs
		}
	}

	if a.Online {
		urlStr := a.Scheme + "://" + p.Host
		if a.CNAME != "" || isSharedHost(a.Host) {
			a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, true, a.StatusCode, bodyStr)
		}
		// Favicon for HTML responses on port services (bounded)
		ctHTML := strings.Contains(strings.ToLower(bodyStr), "<html") || strings.Contains(strings.ToLower(bodyStr), "<!doctype") || a.Title != ""
		if fetchFavicon && ctHTML {
			pinCtx := withDialPin(ctx, a.Scheme, strings.Split(a.IPs, ","))
			// Pass host:port so /favicon.ico fallback fetches THIS port's icon, not port 80/443's.
			a.FaviconHash = c.FetchFaviconFromHTML(pinCtx, a.Scheme, p.Host, urlStr, bodyStr)
		}
		applyFaviconTech(&a)
		if c.uaRecheck && shouldUARecheck(a.StatusCode, a.Title, bodyStr) {
			pinCtx := withDialPin(ctx, a.Scheme, strings.Split(a.IPs, ","))
			if r2, b2, l2, ok2 := c.requestOnce(pinCtx, a.Scheme, p.Host, "", 5*time.Second, 192*1024, true); ok2 {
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
		if model.HasTag(a.RiskTags, "login_redirect") {
			// recognized login redirect entry -> evaluated as auth by edge_state
		}
	}

	if a.DanglingCNAME != "" {
		a.RiskTags = model.AddTag(a.RiskTags, "dangling_cname")
	}
	resolvedAt := now
	a.LastResolvedAt = &resolvedAt
	return a
}

var nonHTTPSvcPorts = map[string]bool{
	"21": true, "22": true, "23": true, "25": true, "110": true, "143": true,
	"465": true, "587": true, "993": true, "995": true, "1433": true, "1521": true,
	"3306": true, "3389": true, "5432": true, "5900": true, "6379": true, "27017": true,
}

func isNonHTTPServicePort(port string) bool {
	return nonHTTPSvcPorts[port]
}

// ProbePortAssets re-probes known or discovered host:port assets directly without re-discovering DNS names on host:port.
func (c *Collector) ProbePortAssets(ctx context.Context, targetID int64, prevPorts []model.Asset) []model.Asset {
	if len(prevPorts) == 0 {
		return nil
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make([]model.Asset, 0, len(prevPorts))
		sem     = make(chan struct{}, c.concurrency)
	)
	for _, prev := range prevPorts {
		if prev.SkipProbe {
			mu.Lock()
			results = append(results, prev)
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(p model.Asset) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			a := c.probeSingleHostPort(ctx, targetID, p, true)
			mu.Lock()
			results = append(results, a)
			mu.Unlock()
		}(prev)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
	return results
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
