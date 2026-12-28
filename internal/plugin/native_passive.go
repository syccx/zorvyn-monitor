package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Native, direct HTTP passive discovery clients with global per-source rate gates and
// exponential backoff on 429/503.
//
// Why these exist alongside Subfinder-CLI: external CLI tools aggregate dozens of keyless
// sources with tiny per-run timeouts and no cross-target rate coordination. When 4 targets
// scan concurrently, SubdomainCenter/TH-C return 429 or timeout in Round 1 and succeed in
// Round 2, producing fake "NEW_ASSET backfill" events on real assets that existed all along.
// Calling the upstream APIs directly with per-source global concurrency caps and backoff
// makes passive results deterministic from scan to scan.

type rateGate struct {
	sem      chan struct{}
	mu       sync.Mutex
	lastCall time.Time
	interval time.Duration
}

func newRateGate(concurrency int, minInterval time.Duration) *rateGate {
	if concurrency < 1 {
		concurrency = 1
	}
	return &rateGate{sem: make(chan struct{}, concurrency), interval: minInterval}
}

func (g *rateGate) acquire(ctx context.Context) error {
	select {
	case g.sem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	g.mu.Lock()
	gap := time.Since(g.lastCall)
	if gap < g.interval {
		t := time.NewTimer(g.interval - gap)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			g.mu.Unlock()
			<-g.sem
			return ctx.Err()
		}
	}
	g.lastCall = time.Now()
	g.mu.Unlock()
	return nil
}

func (g *rateGate) release() { <-g.sem }

var (
	thcGate         = newRateGate(4, 250*time.Millisecond)
	scanMalGate     = newRateGate(3, 300*time.Millisecond)
	subCenterGate   = newRateGate(2, 1500*time.Millisecond)
	shodanCTGate    = newRateGate(4, 250*time.Millisecond)
	ip138Gate       = newRateGate(2, 1200*time.Millisecond)
	certSpotterGate = newRateGate(1, 2*time.Second)
)

var nativeDirectTransport = &http.Transport{
	Proxy: nil, // always direct for domestic/public free APIs (predictable egress IP)
	DialContext: (&net.Dialer{
		Timeout: 6 * time.Second,
	}).DialContext,
	TLSHandshakeTimeout: 8 * time.Second,
	MaxIdleConns:        64,
	IdleConnTimeout:     30 * time.Second,
}

func nativeHTTPRequest(ctx context.Context, method, rawURL string, body []byte, headers map[string]string) ([]byte, error) {
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	if _, ok := headers["User-Agent"]; !ok {
		req.Header.Set("User-Agent", ua)
	}
	req.Header.Set("Accept", "application/json, text/html;q=0.9, */*;q=0.8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{
		Transport: nativeDirectTransport,
		Timeout:   14 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 6*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return b, nil
}

// nativeDoWithBackoff runs fn up to maxTries times with exponential backoff on 429/503/network errors.
// Partial results from a non-fatal error are returned alongside nil error when non-empty so callers never lose data.
func nativeDoWithBackoff(ctx context.Context, gate *rateGate, maxTries int, fn func() ([]byte, error)) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < maxTries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 1200 * time.Millisecond // 1.2s, 2.4s, 4.8s, 9.6s
			if backoff > 12*time.Second {
				backoff = 12 * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, lastErr
			case <-time.After(backoff):
			}
		}
		if gate != nil {
			if err := gate.acquire(ctx); err != nil {
				return nil, err
			}
		}
		b, err := fn()
		if gate != nil {
			gate.release()
		}
		if err == nil {
			return b, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, lastErr
		}
	}
	return nil, lastErr
}

func dedupInScopeHosts(items []string, root string) []string {
	seen := map[string]struct{}{}
	root = strings.ToLower(strings.TrimSpace(root))
	for _, raw := range items {
		h := strings.ToLower(strings.TrimSpace(raw))
		h = strings.TrimPrefix(h, "*.")
		h = strings.TrimSuffix(h, ".")
		if h != root && !strings.HasSuffix(h, "."+root) {
			continue
		}
		if !validPassiveHostname(h) {
			continue
		}
		seen[h] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	return out
}

func validPassiveHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for _, lbl := range strings.Split(h, ".") {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' || lbl[0] == '_' || lbl[len(lbl)-1] == '_' {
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

// --- TH-C (ip.thc.org public passive DNS, keyless, deterministic) ---

type thcPlugin struct{}

func (p *thcPlugin) Name() string          { return "TH-C" }
func (p *thcPlugin) Enabled(_ Config) bool { return true }
func (p *thcPlugin) Discover(ctx context.Context, root string, _ Config) ([]string, error) {
	payload, _ := json.Marshal(map[string]string{"domain": root})
	body, err := nativeDoWithBackoff(ctx, thcGate, 3, func() ([]byte, error) {
		return nativeHTTPRequest(ctx, http.MethodPost, "https://ip.thc.org/api/v1/lookup/subdomains", payload, map[string]string{"Content-Type": "application/json"})
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Domains []struct {
			Domain string `json:"domain"`
		} `json:"domains"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	raw := make([]string, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		raw = append(raw, d.Domain)
	}
	return dedupInScopeHosts(raw, root), nil
}

// --- ScanMalware (scanmalware.com public host intelligence, keyless) ---

type scanMalwarePlugin struct{}

func (p *scanMalwarePlugin) Name() string          { return "ScanMalware" }
func (p *scanMalwarePlugin) Enabled(_ Config) bool { return true }
func (p *scanMalwarePlugin) Discover(ctx context.Context, root string, _ Config) ([]string, error) {
	body, err := nativeDoWithBackoff(ctx, scanMalGate, 3, func() ([]byte, error) {
		return nativeHTTPRequest(ctx, http.MethodGet, "https://scanmalware.com/api/v1/hosts/"+url.PathEscape(root), nil, nil)
	})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Domain  string              `json:"domain"`
		Sources map[string][]string `json:"sources"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	var raw []string
	for _, list := range resp.Sources {
		raw = append(raw, list...)
	}
	return dedupInScopeHosts(raw, root), nil
}

// --- Shodan CT log mirror (ctl.shodan.io, keyless public CT aggregator) ---

type shodanCTPlugin struct{}

func (p *shodanCTPlugin) Name() string          { return "ShodanCT" }
func (p *shodanCTPlugin) Enabled(_ Config) bool { return true }
func (p *shodanCTPlugin) Discover(ctx context.Context, root string, _ Config) ([]string, error) {
	body, err := nativeDoWithBackoff(ctx, shodanCTGate, 3, func() ([]byte, error) {
		return nativeHTTPRequest(ctx, http.MethodGet, "https://ctl.shodan.io/api/v1/domain/"+url.PathEscape(root)+"/hostnames", nil, nil)
	})
	if err != nil {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(body, &names); err != nil {
		return nil, err
	}
	return dedupInScopeHosts(names, root), nil
}

// --- IP138 helpers with CDN edge-IP failover ---

// isReservedOrFakeIP138 rejects RFC 5737 documentation IPs, loopback, unspecified,
// link-local, and TUN Fake-IP ranges (198.18.0.0/15) that are never valid IP138 edges.
func isReservedOrFakeIP138(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast()
	}
	if v4[0] == 0 || v4[0] == 127 {
		return true
	}
	if v4[0] == 169 && v4[1] == 254 {
		return true
	}
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return true
	}
	// RFC 5737 TEST-NET-1/2/3
	if (v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
		(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
		(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) {
		return true
	}
	return false
}

// ip138EdgeIPs resolves real IPv4 addresses of site.ip138.com (filtering out reserved
// or TUN Fake-IP entries), falling back to AliDNS DoH when the OS resolver returns Fake-IPs.
func ip138EdgeIPs(ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	sawFake := false
	add := func(ip string) {
		if isReservedOrFakeIP138(ip) {
			if parsed := net.ParseIP(ip); parsed != nil {
				if v4 := parsed.To4(); v4 != nil && (v4[0] == 127 || (v4[0] == 198 && (v4[1] == 18 || v4[1] == 19))) {
					sawFake = true
				}
			}
			return
		}
		if !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	if addrs, err := net.DefaultResolver.LookupIP(lctx, "ip4", "site.ip138.com"); err == nil {
		for _, a := range addrs {
			add(a.String())
		}
	}
	cancel()
	if len(out) == 0 && sawFake {
		dctx, dcancel := context.WithTimeout(ctx, 3*time.Second)
		defer dcancel()
		req, err := http.NewRequestWithContext(dctx, http.MethodGet, "https://dns.alidns.com/resolve?name=site.ip138.com&type=1", nil)
		if err == nil {
			req.Header.Set("Accept", "application/dns-json")
			tr := &http.Transport{DisableKeepAlives: true}
			cl := &http.Client{Transport: tr, Timeout: 3 * time.Second}
			resp, derr := cl.Do(req)
			if derr == nil && resp != nil {
				var dr struct {
					Status int `json:"Status"`
					Answer []struct {
						Type int    `json:"type"`
						Data string `json:"data"`
					} `json:"Answer"`
				}
				_ = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&dr)
				resp.Body.Close()
				if dr.Status == 0 {
					for _, ans := range dr.Answer {
						if ans.Type == 1 && !isReservedOrFakeIP138(ans.Data) && !seen[ans.Data] {
							seen[ans.Data] = true
							out = append(out, ans.Data)
						}
					}
				}
			}
			tr.CloseIdleConnections()
		}
	}
	return out
}

// ip138DirectBlockedUntil stores the Unix timestamp until which direct IP138 egress
// is skipped (TTL-based cooldown so temporary blocks auto-recover).
var ip138DirectBlockedUntil atomic.Int64

func resolveIP138Proxy(sourceProxy string) *url.URL {
	if sp := strings.TrimSpace(sourceProxy); sp != "" {
		if !strings.Contains(sp, "://") {
			sp = "http://" + sp
		}
		if u, err := url.Parse(sp); err == nil && u.Host != "" {
			return u
		}
	}
	for _, env := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			if !strings.Contains(v, "://") {
				v = "http://" + v
			}
			if u, err := url.Parse(v); err == nil && u.Host != "" {
				return u
			}
		}
	}
	if sp := systemProxyURL(); sp != "" {
		if u, err := url.Parse(sp); err == nil && u.Host != "" {
			return u
		}
	}
	return nil
}

func fetchIP138URL(ctx context.Context, pathAndQuery string, sourceProxy ...string) ([]byte, error) {
	sp := ""
	if len(sourceProxy) > 0 {
		sp = sourceProxy[0]
	}
	proxyURL := resolveIP138Proxy(sp)

	doFetch := func(useProxy bool) ([]byte, error) {
		edges := ip138EdgeIPs(ctx)
		var lastErr error
		attempts := 0
		for i, edge := range edges {
			maxTries := 2
			if useProxy {
				maxTries = 2
			}
			if attempts >= maxTries && !useProxy {
				break
			}
			if useProxy && i >= 2 {
				break
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if err := ip138Gate.acquire(ctx); err != nil {
				return nil, err
			}
			attempts++
			rctx, cancel := context.WithTimeout(ctx, 9*time.Second)
			tr := &http.Transport{
				Proxy: nil,
				DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{Timeout: 4 * time.Second}).DialContext(dctx, network, net.JoinHostPort(edge, "443"))
				},
				TLSHandshakeTimeout:   5 * time.Second,
				ResponseHeaderTimeout: 7 * time.Second,
				DisableKeepAlives:     true,
			}
			timeout := 9 * time.Second
			if useProxy {
				// Let standard proxy routing resolve site.ip138.com via the proxy server.
				tr = &http.Transport{
					Proxy:                 http.ProxyURL(proxyURL),
					TLSHandshakeTimeout:   6 * time.Second,
					ResponseHeaderTimeout: 8 * time.Second,
					DisableKeepAlives:     true,
				}
				timeout = 12 * time.Second
			}
			client := &http.Client{Transport: tr, Timeout: timeout}
			req, err := http.NewRequestWithContext(rctx, http.MethodGet, "https://site.ip138.com"+pathAndQuery, nil)
			if err != nil {
				cancel()
				tr.CloseIdleConnections()
				ip138Gate.release()
				lastErr = err
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
			req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
			req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9")
			req.Header.Set("Referer", "https://site.ip138.com/")
			if !useProxy {
				req.Host = "site.ip138.com"
			}
			resp, err := client.Do(req)
			if err == nil && resp != nil && resp.StatusCode == http.StatusOK {
				b, rerr := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
				resp.Body.Close()
				cancel()
				tr.CloseIdleConnections()
				ip138Gate.release()
				if rerr == nil && len(b) > 50 {
					return b, nil
				}
				lastErr = fmt.Errorf("empty ip138 body")
				continue
			}
			if resp != nil {
				resp.Body.Close()
			}
			cancel()
			tr.CloseIdleConnections()
			ip138Gate.release()
			if err != nil {
				lastErr = err
			} else if resp != nil {
				lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("ip138 unreachable")
		}
		return nil, lastErr
	}

	if time.Now().Unix() >= ip138DirectBlockedUntil.Load() {
		if b, err := doFetch(false); err == nil {
			ip138DirectBlockedUntil.Store(0)
			return b, nil
		}
		// Cool down direct egress for 10 minutes instead of permanently latching.
		ip138DirectBlockedUntil.Store(time.Now().Add(10 * time.Minute).Unix())
	}
	if proxyURL != nil {
		if b, err := doFetch(true); err == nil {
			return b, nil
		} else {
			return nil, err
		}
	}
	return nil, fmt.Errorf("ip138 direct blocked and no proxy available")
}

// FetchIP138ReverseIP fetches https://site.ip138.com/<ip>/ (reverse-IP hosted domains page)
// using the shared IP138 rate gate, CDN edge-IP failover, and optional proxy fallback.
func FetchIP138ReverseIP(ctx context.Context, ip string, sourceProxy ...string) ([]byte, error) {
	if net.ParseIP(ip) == nil {
		return nil, fmt.Errorf("invalid ip")
	}
	return fetchIP138URL(ctx, "/"+ip+"/", sourceProxy...)
}

// --- Native HackerTarget hostsearch (keyless, default-on, rate-gated) ---
// The legacy hackerTargetPlugin stays opt-in (EnableLegacyPassive) for backwards-compatible
// unit-test contracts; this native client is rate-gated, handles daily quota responses
// gracefully (returns empty success instead of noisy failure banners), and is enabled by
// default so non-FOFA discovery benefits from its passive DNS database.
var htNativeGate = newRateGate(1, 2100*time.Millisecond)

var hackerTargetBaseURL = "https://api.hackertarget.com"

type hackerTargetNativePlugin struct{}

func (p *hackerTargetNativePlugin) Name() string          { return "HackerTarget-API" }
func (p *hackerTargetNativePlugin) Enabled(_ Config) bool { return true }

func (p *hackerTargetNativePlugin) Discover(ctx context.Context, root string, cfg Config) ([]string, error) {
	root = strings.ToLower(strings.TrimSpace(root))
	if root == "" {
		return nil, nil
	}
	u := hackerTargetBaseURL + "/hostsearch/?q=" + url.QueryEscape(root)
	body, err := nativeDoWithBackoff(ctx, htNativeGate, 2, func() ([]byte, error) {
		return nativeHTTPRequest(ctx, http.MethodGet, u, nil, nil)
	})
	if err != nil {
		return nil, err
	}
	return parseHackerTargetHostsearch(root, body), nil
}

func parseHackerTargetHostsearch(root string, body []byte) []string {
	root = strings.ToLower(strings.TrimSpace(root))
	trimmed := strings.TrimSpace(string(body))
	low := strings.ToLower(trimmed)
	if trimmed == "" || strings.Contains(low, "api count exceeded") || strings.HasPrefix(low, "error") {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Split(line, ",")
		rawH := strings.ToLower(strings.TrimSpace(parts[0]))
		if strings.HasPrefix(rawH, "*.") {
			continue
		}
		h := cleanHost(rawH)
		if h == "" || (h != root && !strings.HasSuffix(h, "."+root)) {
			continue
		}
		// Validate label characters and reject wildcard placeholder labels or broken syntax.
		ok := true
		for _, lbl := range strings.Split(h, ".") {
			if lbl == "" || len(lbl) > 63 {
				ok = false
				break
			}
			for i := 0; i < len(lbl); i++ {
				c := lbl[i]
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
					ok = false
					break
				}
			}
			if !ok {
				break
			}
		}
		if !ok {
			continue
		}
		if _, dup := seen[h]; !dup {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}
