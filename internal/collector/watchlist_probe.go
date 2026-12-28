package collector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

// allowLoopbackForTest is strictly for package-level httptest unit tests; always false in production.
var allowLoopbackForTest = false

// ValidateWatchlistProbePath checks that a single read-only probe path is safe and well-formed.
func ValidateWatchlistProbePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if len(p) > 256 {
		return "", fmt.Errorf("探测路径长度不能超过 256 字符")
	}
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("探测路径必须以 / 开头")
	}
	if strings.Contains(p, "://") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n") {
		return "", fmt.Errorf("探测路径包含非法字符（禁止协议头、.. 或空白字符）")
	}
	return p, nil
}

// ParseWatchlistProbePaths splits comma/newline-separated paths (max 5) and validates each one.
func ParseWatchlistProbePaths(raw string) ([]string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '\n' || r == ';' || r == '；'
	})
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		vp, err := ValidateWatchlistProbePath(p)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[vp]; dup {
			continue
		}
		seen[vp] = struct{}{}
		out = append(out, vp)
		if len(out) > 5 {
			return nil, fmt.Errorf("每条规则最多支持 5 个只读探测路径")
		}
	}
	return out, nil
}

func splitCSVTokens(raw string) []string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '\n' || r == ';' || r == '；'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func statusCodeAllowed(code int, spec string) bool {
	tokens := splitCSVTokens(spec)
	if len(tokens) == 0 {
		return (code >= 200 && code < 400) || code == 401 || code == 403
	}
	for _, tok := range tokens {
		if n, err := strconv.Atoi(tok); err == nil && n == code {
			return true
		}
	}
	return false
}

func isBinaryContentType(ct string) bool {
	l := strings.ToLower(strings.TrimSpace(ct))
	if l == "" {
		return false
	}
	for _, pfx := range []string{"image/", "video/", "audio/", "font/", "application/octet-stream", "application/pdf", "application/zip", "application/gzip"} {
		if strings.HasPrefix(l, pfx) {
			return true
		}
	}
	return false
}

// WatchlistBaseline stores a host's random non-existent path response so multiple rules can reuse it.
type WatchlistBaseline struct {
	StatusCode int
	FinalURL   string
	CleanBody  string
	CleanLen   int
}

func randomNonExistentPath() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "/__zorvyn_nonexist_" + hex.EncodeToString(b[:])
}

func normalizeFinalURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	return strings.ToLower(u.Scheme + "://" + u.Host + u.Path)
}

func stripReflectedPath(lowBody, reqPath string) string {
	if lowBody == "" || reqPath == "" {
		return lowBody
	}
	lp := strings.ToLower(reqPath)
	out := strings.ReplaceAll(lowBody, lp, "")
	if trimmed := strings.TrimRight(lp, "/"); trimmed != "" && trimmed != lp {
		out = strings.ReplaceAll(out, trimmed, "")
	}
	if esc := strings.ToLower(url.PathEscape(reqPath)); esc != "" && esc != lp {
		out = strings.ReplaceAll(out, esc, "")
	}
	if escTrim := strings.ToLower(url.PathEscape(strings.TrimRight(reqPath, "/"))); escTrim != "" && escTrim != lp {
		out = strings.ReplaceAll(out, escTrim, "")
	}
	return out
}

func isGenericErrorPage(cleanBody, contentType string) bool {
	if cleanBody == "" {
		return false
	}
	// Spring Boot JSON error payload: {"timestamp":...,"status":...,"error":...}
	if strings.Contains(cleanBody, `"timestamp"`) && strings.Contains(cleanBody, `"status"`) && strings.Contains(cleanBody, `"error"`) {
		return true
	}
	// Common framework / server / WAF generic error signatures.
	for _, sig := range []string{
		"whitelabel error page",
		"apache tomcat",
		"http status 404",
		"http status 500",
		"http status 403",
		"404 not found",
		"500 internal server error",
		"502 bad gateway",
		"503 service unavailable",
		"safeline",
		"aliyundun",
		"cloudflare",
		"访问被拦截",
		"安全拦截",
		"请求被拦截",
		"网站防火墙",
		"errortype",
	} {
		if strings.Contains(cleanBody, sig) {
			// Avoid rejecting real JSON API responses that mention unrelated errorType unless HTML/error wrapper.
			if sig == "errortype" && strings.Contains(strings.ToLower(contentType), "json") && !strings.Contains(cleanBody, `"status"`) {
				continue
			}
			return true
		}
	}
	return false
}

func parseSafeProbeHeaders(raw string) [][2]string {
	var out [][2]string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.ContainsAny(line, "\r\n") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:idx])
		v := strings.TrimSpace(line[idx+1:])
		if k == "" || v == "" {
			continue
		}
		lowK := strings.ToLower(k)
		if lowK == "host" || lowK == "content-length" || lowK == "transfer-encoding" || lowK == "connection" || lowK == "proxy-authorization" {
			continue
		}
		out = append(out, [2]string{k, v})
		if len(out) >= 8 {
			break
		}
	}
	return out
}

func contentTypeAllowed(ct, spec string) bool {
	tokens := splitCSVTokens(spec)
	if len(tokens) == 0 {
		return true
	}
	lowCT := strings.ToLower(strings.TrimSpace(ct))
	for _, tok := range tokens {
		if strings.Contains(lowCT, strings.ToLower(tok)) {
			return true
		}
	}
	return false
}

func extractBodyExcerpt(rawBody, keyword string, radius int) string {
	if rawBody == "" {
		return ""
	}
	collapsed := strings.Join(strings.Fields(rawBody), " ")
	runes := []rune(collapsed)
	if len(runes) == 0 {
		return ""
	}
	if keyword == "" {
		if len(runes) > radius*2 {
			return string(runes[:radius*2]) + "…"
		}
		return string(runes)
	}
	lowCollapsed := strings.ToLower(collapsed)
	lowKW := strings.ToLower(keyword)
	byteIdx := strings.Index(lowCollapsed, lowKW)
	if byteIdx < 0 {
		if len(runes) > radius*2 {
			return string(runes[:radius*2]) + "…"
		}
		return string(runes)
	}
	startRune := len([]rune(collapsed[:byteIdx]))
	kwRunes := len([]rune(keyword))
	lo := startRune - radius
	if lo < 0 {
		lo = 0
	}
	hi := startRune + kwRunes + radius
	if hi > len(runes) {
		hi = len(runes)
	}
	prefix := ""
	suffix := ""
	if lo > 0 {
		prefix = "…"
	}
	if hi < len(runes) {
		suffix = "…"
	}
	return prefix + string(runes[lo:hi]) + suffix
}

func formatRespHeaderSummary(h http.Header) string {
	var parts []string
	for _, k := range []string{"Content-Type", "Server", "Location", "X-Powered-By"} {
		if v := strings.TrimSpace(h.Get(k)); v != "" {
			parts = append(parts, k+": "+v)
		}
	}
	for _, c := range h.Values("Set-Cookie") {
		if len(c) > 96 {
			c = c[:96] + "…"
		}
		parts = append(parts, "Set-Cookie: "+c)
		if len(parts) >= 7 {
			break
		}
	}
	return strings.Join(parts, " | ")
}

func (c *Collector) doWatchlistGET(ctx context.Context, targetURL string, rctx context.Context, customHeaders [][2]string) (*http.Response, string, int, string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, "", 0, "", err
	}
	reqCtx, cancel := context.WithTimeout(rctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", 0, "", err
	}
	setBrowserHeaders(req, false)
	for _, kv := range customHeaders {
		if strings.EqualFold(kv[0], "Cookie") {
			if prev := req.Header.Get("Cookie"); prev != "" {
				req.Header.Set("Cookie", prev+"; "+kv[1])
			} else {
				req.Header.Set("Cookie", kv[1])
			}
		} else {
			req.Header.Set(kv[0], kv[1])
		}
	}
	req.Header.Set("Connection", "close")
	req.Host = u.Host

	client := &http.Client{
		Transport: c.httpClient.Transport,
		Timeout:   6 * time.Second,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			if !strings.EqualFold(nextReq.URL.Host, u.Host) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, "", err
	}
	defer resp.Body.Close()
	finalURL := normalizeFinalURL(resp.Request.URL)
	if isBinaryContentType(resp.Header.Get("Content-Type")) {
		return resp, "", 0, finalURL, nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), b)
	return resp, bodyStr, len(b), finalURL, nil
}

func (c *Collector) prepareWatchlistConn(ctx context.Context, a model.Asset) (string, string, context.Context, func(), error) {
	scheme := strings.ToLower(strings.TrimSpace(a.Scheme))
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	baseHost := strings.TrimSpace(a.Host)
	baseURL := scheme + "://" + baseHost
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return "", "", ctx, func() {}, fmt.Errorf("无效的目标 URL: %s", baseURL)
	}
	rctx := ctx
	release := func() {}
	if !allowLoopbackForTest {
		hostOnly := u.Hostname()
		if strings.EqualFold(hostOnly, "localhost") {
			return "", "", ctx, release, fmt.Errorf("禁止探测本机回环地址")
		}
		isBlocked := func(ip net.IP) bool {
			return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
		}
		if ipObj := net.ParseIP(hostOnly); ipObj != nil {
			if isBlocked(ipObj) {
				return "", "", ctx, release, fmt.Errorf("禁止探测回环或链路本地地址: %s", hostOnly)
			}
			rctx = withDialPin(ctx, scheme, []string{ipObj.String()})
		} else {
			ripCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			realIPs := ResolveRealIPs(ripCtx, hostOnly)
			cancel()
			if len(realIPs) == 0 {
				return "", "", ctx, release, fmt.Errorf("无法解析真实 IP: %s", hostOnly)
			}
			for _, rawIP := range realIPs {
				if ipObj := net.ParseIP(rawIP); ipObj != nil && isBlocked(ipObj) {
					return "", "", ctx, release, fmt.Errorf("禁止探测回环或链路本地地址: %s (%s)", hostOnly, rawIP)
				}
			}
			rctx = withDialPin(ctx, scheme, realIPs)
			release = acquireIPSlot(ctx, realIPs[0])
		}
	}
	return scheme, baseURL, rctx, release, nil
}

// FetchWatchlistBaseline fetches a single random non-existent path response for host-level soft-404 & SSO redirect deduplication.
func (c *Collector) FetchWatchlistBaseline(ctx context.Context, a model.Asset) (*WatchlistBaseline, error) {
	_, baseURL, rctx, release, err := c.prepareWatchlistConn(ctx, a)
	if err != nil {
		return nil, err
	}
	defer release()
	randPath := randomNonExistentPath()
	resp, bodyStr, _, finalURL, bErr := c.doWatchlistGET(ctx, baseURL+randPath, rctx, nil)
	if bErr != nil || resp == nil {
		return &WatchlistBaseline{}, bErr
	}
	clean := stripReflectedPath(strings.ToLower(bodyStr), randPath)
	return &WatchlistBaseline{
		StatusCode: resp.StatusCode,
		FinalURL:   finalURL,
		CleanBody:  clean,
		CleanLen:   len(clean),
	}, nil
}

// ProbeWatchlistAsset is kept for backwards compatibility; delegates to ProbeWatchlistAssetWithBaseline.
func (c *Collector) ProbeWatchlistAsset(ctx context.Context, a model.Asset, rule model.WatchlistRule) (bool, string, error) {
	ok, ev, _, err := c.ProbeWatchlistAssetWithBaseline(ctx, a, rule, nil)
	return ok, ev, err
}

// ProbeWatchlistAssetWithBaseline performs polite, strictly read-only HTTP GET checks with four-gate false-positive suppression:
// (1) reflected path stripping, (2) generic 4xx/5xx/WAF error page filtering, (3) AND/OR + Content-Type matching,
// and (4) reusable host-level random-path baseline + SSO redirect-landing comparison.
func (c *Collector) ProbeWatchlistAssetWithBaseline(ctx context.Context, a model.Asset, rule model.WatchlistRule, cachedBaseline *WatchlistBaseline) (bool, string, string, error) {
	paths, err := ParseWatchlistProbePaths(rule.ProbePath)
	if err != nil || len(paths) == 0 {
		return false, "", "", err
	}
	bodyTokens := splitCSVTokens(rule.ProbeBodyKeywords)
	headerTokens := splitCSVTokens(rule.ProbeHeaderKeywords)
	excludeTokens := splitCSVTokens(rule.ExcludeKeywords)
	if len(bodyTokens) == 0 && len(headerTokens) == 0 {
		return false, "", "", fmt.Errorf("规则未配置正文或响应头特征词，已跳过主动探测以防误报")
	}
	customHeaders := parseSafeProbeHeaders(rule.ProbeRequestHeaders)
	matchAll := rule.ProbeMatchMode == "all"

	_, baseURL, rctx, release, err := c.prepareWatchlistConn(ctx, a)
	if err != nil {
		return false, "", "", err
	}
	defer release()

	baseline := cachedBaseline
	ensureBaseline := func() {
		if baseline != nil {
			return
		}
		randPath := randomNonExistentPath()
		resp, bodyStr, _, finalURL, bErr := c.doWatchlistGET(ctx, baseURL+randPath, rctx, nil)
		if bErr == nil && resp != nil {
			clean := stripReflectedPath(strings.ToLower(bodyStr), randPath)
			baseline = &WatchlistBaseline{
				StatusCode: resp.StatusCode,
				FinalURL:   finalURL,
				CleanBody:  clean,
				CleanLen:   len(clean),
			}
		} else {
			baseline = &WatchlistBaseline{}
		}
	}

	for _, probePath := range paths {
		if ctx.Err() != nil {
			return false, "", "", ctx.Err()
		}
		reqURL := baseURL + probePath
		resp, bodyStr, _, finalURL, gErr := c.doWatchlistGET(ctx, reqURL, rctx, customHeaders)
		if gErr != nil || resp == nil {
			continue
		}
		if !statusCodeAllowed(resp.StatusCode, rule.ProbeStatusCodes) {
			continue
		}
		ct := resp.Header.Get("Content-Type")
		if !contentTypeAllowed(ct, rule.ProbeContentTypes) {
			continue
		}

		// Header match (immune to soft-404 body catch-all).
		if len(headerTokens) > 0 {
			var hdrBuilder strings.Builder
			for k, vals := range resp.Header {
				for _, v := range vals {
					hdrBuilder.WriteString(k)
					hdrBuilder.WriteString(": ")
					hdrBuilder.WriteString(v)
					hdrBuilder.WriteByte('\n')
				}
			}
			lowHdr := strings.ToLower(hdrBuilder.String())
			var matchedHdr []string
			for _, tok := range headerTokens {
				if strings.Contains(lowHdr, strings.ToLower(tok)) {
					matchedHdr = append(matchedHdr, tok)
				}
			}
			hdrOK := (matchAll && len(matchedHdr) == len(headerTokens)) || (!matchAll && len(matchedHdr) > 0)
			if hdrOK {
				summary := fmt.Sprintf("路径 %s [%d] 命中响应头: %s", probePath, resp.StatusCode, strings.Join(matchedHdr, ", "))
				detail := buildProbeEvidenceDetail(reqURL, finalURL, resp.StatusCode, resp.Header, "")
				return true, summary, detail, nil
			}
		}

		if len(bodyTokens) == 0 || bodyStr == "" {
			continue
		}

		// Gate 1: strip reflected request path to prevent error pages from self-matching.
		cleanBody := stripReflectedPath(strings.ToLower(bodyStr), probePath)
		// Also strip from raw excerpt source so highlighted snippet isn't just the echoed URL.
		cleanLen := len(cleanBody)

		// Gate 2: reject excluded keywords and generic framework/WAF error pages on 4xx/5xx.
		excluded := false
		for _, ex := range excludeTokens {
			if strings.Contains(cleanBody, strings.ToLower(ex)) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		if resp.StatusCode >= 400 && isGenericErrorPage(cleanBody, ct) {
			continue
		}

		// Gate 3: match body keywords (AND when probe_match_mode == "all", otherwise OR).
		var matchedToks []string
		for _, tok := range bodyTokens {
			if strings.Contains(cleanBody, strings.ToLower(tok)) {
				matchedToks = append(matchedToks, tok)
			}
		}
		bodyOK := (matchAll && len(matchedToks) == len(bodyTokens)) || (!matchAll && len(matchedToks) > 0)
		if !bodyOK {
			continue
		}

		// Gate 4: host-level baseline + uniform redirect (SSO/CAS) verification (skip for root "/").
		if probePath != "/" {
			ensureBaseline()
			if baseline != nil && baseline.StatusCode > 0 {
				// Reject if both probe and random non-existent path land on the exact same redirected URL (e.g. CAS login).
				if baseline.FinalURL != "" && finalURL != "" && finalURL == baseline.FinalURL && finalURL != strings.ToLower(reqURL) {
					continue
				}
				// Reject if both are 4xx/5xx generic error pages.
				if baseline.StatusCode >= 400 && resp.StatusCode >= 400 && isGenericErrorPage(baseline.CleanBody, "") && isGenericErrorPage(cleanBody, ct) {
					continue
				}
				if baseline.StatusCode == resp.StatusCode {
					allInBaseline := true
					for _, tok := range matchedToks {
						if !strings.Contains(baseline.CleanBody, strings.ToLower(tok)) {
							allInBaseline = false
							break
						}
					}
					similarLen := false
					if baseline.CleanLen > 0 && cleanLen > 0 {
						diff := math.Abs(float64(baseline.CleanLen - cleanLen))
						if diff/float64(max(baseline.CleanLen, cleanLen)) <= 0.15 {
							similarLen = true
						}
					}
					if allInBaseline || similarLen {
						continue
					}
				}
			}
		}

		summary := fmt.Sprintf("路径 %s [%d] 命中正文: %s", probePath, resp.StatusCode, strings.Join(matchedToks, " + "))
		excerpt := extractBodyExcerpt(bodyStr, matchedToks[0], 120)
		detail := buildProbeEvidenceDetail(reqURL, finalURL, resp.StatusCode, resp.Header, excerpt)
		return true, summary, detail, nil
	}
	return false, "", "", nil
}

func buildProbeEvidenceDetail(reqURL, finalURL string, status int, h http.Header, excerpt string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "请求: GET %s\n状态码: %d", reqURL, status)
	if finalURL != "" && !strings.EqualFold(strings.TrimRight(finalURL, "/"), strings.TrimRight(reqURL, "/")) {
		fmt.Fprintf(&b, "\n最终URL: %s (已跳转)", finalURL)
	}
	if hs := formatRespHeaderSummary(h); hs != "" {
		fmt.Fprintf(&b, "\n响应头: %s", hs)
	}
	if excerpt != "" {
		fmt.Fprintf(&b, "\n正文摘录: %s", excerpt)
	}
	return b.String()
}
