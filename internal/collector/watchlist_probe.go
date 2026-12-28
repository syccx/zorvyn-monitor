package collector

import (
	"context"
	"fmt"
	"io"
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

// ValidateWatchlistProbePath checks that a read-only probe path is safe and well-formed.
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

// ProbeWatchlistAsset performs a single polite, strictly read-only HTTP GET against rule.ProbePath
// on the asset. It enforces SSRF protection and requires at least one positive body or header signal
// (never matching on HTTP status code alone).
func (c *Collector) ProbeWatchlistAsset(ctx context.Context, a model.Asset, rule model.WatchlistRule) (bool, string, error) {
	probePath, err := ValidateWatchlistProbePath(rule.ProbePath)
	if err != nil || probePath == "" {
		return false, "", err
	}
	bodyTokens := splitCSVTokens(rule.ProbeBodyKeywords)
	headerTokens := splitCSVTokens(rule.ProbeHeaderKeywords)
	if len(bodyTokens) == 0 && len(headerTokens) == 0 {
		return false, "", fmt.Errorf("规则未配置正文或响应头特征词，已跳过主动探测以防误报")
	}

	scheme := strings.ToLower(strings.TrimSpace(a.Scheme))
	if scheme != "http" && scheme != "https" {
		scheme = "https"
	}
	targetURL := scheme + "://" + strings.TrimSpace(a.Host) + probePath
	u, err := url.Parse(targetURL)
	if err != nil || u.Hostname() == "" {
		return false, "", fmt.Errorf("无效的目标 URL: %s", targetURL)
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

	reqCtx, cancel := context.WithTimeout(rctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, "", err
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
		return false, "", err
	}
	defer resp.Body.Close()

	if !statusCodeAllowed(resp.StatusCode, rule.ProbeStatusCodes) {
		return false, "", nil
	}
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

	if len(bodyTokens) > 0 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), b)
		lowBody := strings.ToLower(bodyStr)
		for _, tok := range bodyTokens {
			if strings.Contains(lowBody, strings.ToLower(tok)) {
				return true, fmt.Sprintf("路径 %s [%d] 命中正文: %s", probePath, resp.StatusCode, tok), nil
			}
		}
	}
	return false, "", nil
}
