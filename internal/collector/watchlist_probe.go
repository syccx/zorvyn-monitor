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

func randomNonExistentPath() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "/__zorvyn_nonexist_" + hex.EncodeToString(b[:])
}

func (c *Collector) doWatchlistGET(ctx context.Context, targetURL string, rctx context.Context) (*http.Response, string, int, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return nil, "", 0, err
	}
	reqCtx, cancel := context.WithTimeout(rctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", 0, err
	}
	setBrowserHeaders(req, false)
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
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	if isBinaryContentType(resp.Header.Get("Content-Type")) {
		return resp, "", 0, nil
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), b)
	return resp, bodyStr, len(b), nil
}

// ProbeWatchlistAsset performs polite, strictly read-only HTTP GET checks across rule.ProbePath
// (up to 5 paths, short-circuiting on first verified hit). Enforces SSRF protection, binary
// Content-Type filtering, exclude_keywords rejection, and soft-404 random-path baseline comparison.
func (c *Collector) ProbeWatchlistAsset(ctx context.Context, a model.Asset, rule model.WatchlistRule) (bool, string, error) {
	paths, err := ParseWatchlistProbePaths(rule.ProbePath)
	if err != nil || len(paths) == 0 {
		return false, "", err
	}
	bodyTokens := splitCSVTokens(rule.ProbeBodyKeywords)
	headerTokens := splitCSVTokens(rule.ProbeHeaderKeywords)
	excludeTokens := splitCSVTokens(rule.ExcludeKeywords)
	if len(bodyTokens) == 0 && len(headerTokens) == 0 {
		return false, "", fmt.Errorf("规则未配置正文或响应头特征词，已跳过主动探测以防误报")
	}

	scheme := strings.ToLower(strings.TrimSpace(a.Scheme))
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	baseHost := strings.TrimSpace(a.Host)
	baseURL := scheme + "://" + baseHost
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return false, "", fmt.Errorf("无效的目标 URL: %s", baseURL)
	}

	rctx := ctx
	if !allowLoopbackForTest {
		hostOnly := u.Hostname()
		if strings.EqualFold(hostOnly, "localhost") {
			return false, "", fmt.Errorf("禁止探测本机回环地址")
		}
		isBlocked := func(ip net.IP) bool {
			return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
		}
		if ipObj := net.ParseIP(hostOnly); ipObj != nil {
			if isBlocked(ipObj) {
				return false, "", fmt.Errorf("禁止探测回环或链路本地地址: %s", hostOnly)
			}
			rctx = withDialPin(ctx, scheme, []string{ipObj.String()})
		} else {
			ripCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			realIPs := ResolveRealIPs(ripCtx, hostOnly)
			cancel()
			if len(realIPs) == 0 {
				return false, "", fmt.Errorf("无法解析真实 IP: %s", hostOnly)
			}
			for _, rawIP := range realIPs {
				if ipObj := net.ParseIP(rawIP); ipObj != nil && isBlocked(ipObj) {
					return false, "", fmt.Errorf("禁止探测回环或链路本地地址: %s (%s)", hostOnly, rawIP)
				}
			}
			rctx = withDialPin(ctx, scheme, realIPs)
			release := acquireIPSlot(ctx, realIPs[0])
			defer release()
		}
	}

	// Lazy soft-404 baseline fetched at most once per host when a body hit needs confirmation.
	baselineFetched := false
	baselineStatus := 0
	baselineBody := ""
	baselineLen := 0
	fetchBaseline := func() {
		if baselineFetched {
			return
		}
		baselineFetched = true
		resp, bodyStr, bodyLen, bErr := c.doWatchlistGET(ctx, baseURL+randomNonExistentPath(), rctx)
		if bErr == nil && resp != nil {
			baselineStatus = resp.StatusCode
			baselineBody = strings.ToLower(bodyStr)
			baselineLen = bodyLen
		}
	}

	for _, probePath := range paths {
		if ctx.Err() != nil {
			return false, "", ctx.Err()
		}
		resp, bodyStr, bodyLen, gErr := c.doWatchlistGET(ctx, baseURL+probePath, rctx)
		if gErr != nil || resp == nil {
			continue
		}
		if !statusCodeAllowed(resp.StatusCode, rule.ProbeStatusCodes) {
			continue
		}

		// Header match (immune to soft-404 body catch-all).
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
		for _, tok := range headerTokens {
			if strings.Contains(lowHdr, strings.ToLower(tok)) {
				return true, fmt.Sprintf("路径 %s [%d] 命中响应头: %s", probePath, resp.StatusCode, tok), nil
			}
		}

		if len(bodyTokens) == 0 || bodyStr == "" {
			continue
		}
		lowBody := strings.ToLower(bodyStr)
		// Reject excluded noise pages.
		excluded := false
		for _, ex := range excludeTokens {
			if strings.Contains(lowBody, strings.ToLower(ex)) {
				excluded = true
				break
			}
		}
		if excluded {
			continue
		}
		matchedTok := ""
		for _, tok := range bodyTokens {
			if strings.Contains(lowBody, strings.ToLower(tok)) {
				matchedTok = tok
				break
			}
		}
		if matchedTok == "" {
			continue
		}

		// Soft-404 catch-all verification (skip for root "/").
		if probePath != "/" {
			fetchBaseline()
			if baselineStatus == resp.StatusCode {
				sameKeyword := strings.Contains(baselineBody, strings.ToLower(matchedTok))
				similarLen := false
				if baselineLen > 0 && bodyLen > 0 {
					diff := math.Abs(float64(baselineLen - bodyLen))
					if diff/float64(max(baselineLen, bodyLen)) <= 0.15 {
						similarLen = true
					}
				}
				if sameKeyword || similarLen {
					continue
				}
			}
		}
		return true, fmt.Sprintf("路径 %s [%d] 命中正文: %s", probePath, resp.StatusCode, matchedTok), nil
	}
	return false, "", nil
}
