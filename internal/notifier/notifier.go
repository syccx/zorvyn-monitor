package notifier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"zorvyn-monitor/internal/model"
)

// SendWebhook dispatches formatted Markdown/Card alerts to Feishu, DingTalk, WeCom group bot, or a generic webhook.
// Without secret it behaves identically to before (uses global config for secret fallback via target.WebhookSecret).
func SendWebhook(webhookURL string, target model.Target, events []model.AssetEvent) error {
	return SendWebhookWithOptions(webhookURL, target.WebhookSecret, target, events)
}

// FilterEvents applies event type subscription and minimum severity filter from plugin config.
func FilterEvents(events []model.AssetEvent, eventTypes []string, minSeverity string) []model.AssetEvent {
	if len(eventTypes) == 0 && (minSeverity == "" || minSeverity == "info") {
		return events
	}
	typeSet := make(map[string]bool, len(eventTypes))
	for _, t := range eventTypes {
		t = strings.ToUpper(strings.TrimSpace(t))
		if t != "" {
			typeSet[t] = true
		}
	}
	rank := func(s string) int {
		switch strings.ToLower(s) {
		case "critical":
			return 3
		case "warning":
			return 2
		default:
			return 1
		}
	}
	minR := rank(minSeverity)
	var out []model.AssetEvent
	for _, ev := range events {
		if len(typeSet) > 0 && !typeSet[strings.ToUpper(string(ev.EventType))] {
			continue
		}
		if rank(ev.Severity) < minR {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// Channel kind helpers match on URL hostname only (never a substring in path/query),
// so an attacker URL like https://evil.example/dingtalk.com is treated as generic.
func isDingTalkURL(rawURL string) bool {
	return hostMatches(rawURL, "dingtalk.com")
}

func isFeishuURL(rawURL string) bool {
	return hostMatches(rawURL, "feishu.cn") || hostMatches(rawURL, "larksuite.com")
}

func isWeComURL(rawURL string) bool {
	return hostMatches(rawURL, "qyapi.weixin.qq.com")
}

func hostMatches(rawURL, domain string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return false
	}
	h := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	d := strings.ToLower(domain)
	return h == d || strings.HasSuffix(h, "."+d)
}

// feishuSign computes the official Feishu/Lark custom-bot signature:
// string_to_sign = timestamp + "\n" + secret is the HMAC-SHA256 KEY over an empty
// message, base64-encoded (NOT url-escaped, since it travels inside JSON body).
func feishuSign(tsSec, secret string) string {
	stringToSign := tsSec + "\n" + strings.TrimSpace(secret)
	mac := hmac.New(sha256.New, []byte(stringToSign))
	mac.Write([]byte{})
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// dingTalkSign computes DingTalk's signature: base64(HMAC-SHA256(secret, tsMs + "\n" + secret)).
func dingTalkSign(tsMs, secret string) string {
	stringToSign := tsMs + "\n" + strings.TrimSpace(secret)
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// SignTargetURL appends HMAC-SHA256 signature params for DingTalk (timestamp&sign in URL query).
// Feishu requires timestamp & sign inside the JSON body (handled by buildSignedPayload); calling
// SignTargetURL on a Feishu URL returns it unchanged.
func SignTargetURL(rawURL, secret string, now time.Time) string {
	secret = strings.TrimSpace(secret)
	if secret == "" || !isDingTalkURL(rawURL) {
		return rawURL
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return rawURL
	}
	tsMs := strconv.FormatInt(now.UnixMilli(), 10)
	q := u.Query()
	q.Set("timestamp", tsMs)
	q.Set("sign", dingTalkSign(tsMs, secret))
	u.RawQuery = q.Encode()
	return u.String()
}

// buildWebhookContent returns the shared title and Markdown-ish body lines used by all channels.
func buildWebhookContent(target model.Target, events []model.AssetEvent) (string, string) {
	title := fmt.Sprintf("【Zorvyn 监控助手】%s (%s) 发现 %d 条资产变动", target.Name, target.RootDomain, len(events))
	var mdLines []string
	maxShow := 15
	for i, ev := range events {
		if i >= maxShow {
			mdLines = append(mdLines, fmt.Sprintf("> ... 其余 %d 条请在 Web 看板查看", len(events)-maxShow))
			break
		}
		mdLines = append(mdLines, fmt.Sprintf("- **%s** `%s`: %s", ev.EventType, ev.Host, ev.Summary))
	}
	return title, strings.Join(mdLines, "\n")
}

// wecomGroupMarkdownMaxBytes is the WeCom group-bot markdown content limit (4096 bytes) minus a small safety margin.
const wecomGroupMarkdownMaxBytes = 4000

// buildWeComGroupMarkdown renders the shared title + body as WeCom group-bot markdown, truncating safely at the byte limit.
func buildWeComGroupMarkdown(title, mdBody string) string {
	return truncateUTF8Bytes("### "+title+"\n"+mdBody, wecomGroupMarkdownMaxBytes)
}

// SendWebhookWithOptions dispatches with optional HMAC secret for Feishu/DingTalk signing.
func SendWebhookWithOptions(webhookURL, secret string, target model.Target, events []model.AssetEvent) error {
	if strings.TrimSpace(webhookURL) == "" || len(events) == 0 {
		return nil
	}
	if err := validWebhookURL(webhookURL); err != nil {
		return err
	}
	if strings.TrimSpace(secret) == "" {
		secret = target.WebhookSecret
	}

	title, mdBody := buildWebhookContent(target, events)
	return postWithRetry(context.Background(), webhookURL, func(now time.Time) (string, any) {
		return buildSignedPayload(webhookURL, secret, title, mdBody, events, now)
	})
}

// validWebhookURL rejects non-http(s) endpoints or missing hostnames before any request is attempted.
func validWebhookURL(webhookURL string) error {
	raw := strings.TrimSpace(webhookURL)
	if raw == "" {
		return fmt.Errorf("未配置 Webhook 地址")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("Webhook 地址格式不正确（需为有效的 http:// 或 https:// 地址）")
	}
	return nil
}

// SendRendered pushes an already rendered summary (AI generated or rule based) to any
// supported channel. Unlike SendWebhookWithOptions it never lays out raw events, so the
// message stays short and readable regardless of how many changes happened.
func SendRendered(webhookURL, secret string, title, body string) error {
	return SendRenderedContext(context.Background(), webhookURL, secret, title, body)
}

// SendRenderedContext is the context-aware variant of SendRendered.
func SendRenderedContext(ctx context.Context, webhookURL, secret string, title, body string) error {
	if strings.TrimSpace(webhookURL) == "" || strings.TrimSpace(body) == "" {
		return nil
	}
	if err := validWebhookURL(webhookURL); err != nil {
		return err
	}
	return postWithRetry(ctx, webhookURL, func(now time.Time) (string, any) {
		return buildSignedPayload(webhookURL, secret, title, body, nil, now)
	})
}

// buildChannelPayload builds the channel specific JSON payload for a title + markdown body (unsigned).
func buildChannelPayload(webhookURL, title, mdBody string, events []model.AssetEvent) any {
	_, p := buildSignedPayload(webhookURL, "", title, mdBody, events, time.Unix(0, 0))
	return p
}

// buildSignedPayload builds the channel payload plus provider signature fields, returning
// (finalURL, payload): Feishu puts timestamp & sign in JSON body, DingTalk in URL query.
func buildSignedPayload(webhookURL, secret, title, mdBody string, events []model.AssetEvent, now time.Time) (string, any) {
	switch {
	case isFeishuURL(webhookURL):
		payload := map[string]any{
			"msg_type": "interactive",
			"card": map[string]any{
				"header": map[string]any{
					"title":    map[string]string{"tag": "plain_text", "content": title},
					"template": "blue",
				},
				"elements": []any{
					map[string]any{
						"tag": "div",
						"text": map[string]string{
							"tag":     "lark_md",
							"content": mdBody,
						},
					},
				},
			},
		}
		if strings.TrimSpace(secret) != "" {
			tsSec := strconv.FormatInt(now.Unix(), 10)
			payload["timestamp"] = tsSec
			payload["sign"] = feishuSign(tsSec, secret)
		}
		return webhookURL, payload
	case isDingTalkURL(webhookURL):
		return SignTargetURL(webhookURL, secret, now), map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"title": title,
				"text":  "### " + title + "\n\n" + mdBody,
			},
		}
	case isWeComURL(webhookURL):
		return webhookURL, map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]string{
				"content": buildWeComGroupMarkdown(title, mdBody),
			},
		}
	default:
		return webhookURL, map[string]any{
			"title":   title,
			"message": mdBody,
			"events":  events,
		}
	}
}

var disallowedWebhookPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",          // "This network"
		"100.64.0.0/10",      // CGNAT / Tailscale
		"169.254.0.0/16",     // Link-local / Cloud Metadata
		"192.0.2.0/24",       // TEST-NET-1
		"198.18.0.0/15",      // Benchmarking / TUN Fake-IP
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"224.0.0.0/4",        // Multicast
		"240.0.0.0/4",        // Reserved
		"100::/64",           // IPv6 Discard
		"2001:db8::/32",      // IPv6 Documentation
		"fc00::/7",           // IPv6 ULA
		"fe80::/10",          // IPv6 Link-local
		"ff00::/8",           // IPv6 Multicast
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func isDisallowedWebhookIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	for _, pfx := range disallowedWebhookPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

var (
	reRedactQuerySecret = regexp.MustCompile(`(?i)([?&](?:access_token|key|token|secret|sign|password)=)[^&\s"']+`)
	reRedactFeishuHook  = regexp.MustCompile(`(?i)(/open-apis/bot/v2/hook/)[^\s"'?&]+`)
	reRedactTelegramBot = regexp.MustCompile(`(?i)(/bot)[0-9]{5,}:[A-Za-z0-9_-]{10,}`)
)

// RedactSensitiveText masks webhook tokens, signing secrets, and bot tokens in error/log strings.
func RedactSensitiveText(s string) string {
	if s == "" {
		return s
	}
	s = reRedactQuerySecret.ReplaceAllString(s, "${1}[REDACTED]")
	s = reRedactFeishuHook.ReplaceAllString(s, "${1}[REDACTED]")
	s = reRedactTelegramBot.ReplaceAllString(s, "${1}[REDACTED]")
	return s
}

func redactErr(err error) error {
	if err == nil {
		return nil
	}
	orig := err.Error()
	clean := RedactSensitiveText(orig)
	if clean == orig {
		return err
	}
	return errors.New(clean)
}

var (
	notifyDialer     = &net.Dialer{Timeout: 8 * time.Second}
	notifyHTTPClient = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			IdleConnTimeout:       30 * time.Second,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				host, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
				if err != nil || len(ips) == 0 {
					return nil, fmt.Errorf("webhook host lookup failed: %s", host)
				}
				for _, ip := range ips {
					if isDisallowedWebhookIP(ip.IP) {
						return nil, fmt.Errorf("webhook endpoint resolved to disallowed address: %s", ip.IP.String())
					}
				}
				return notifyDialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	retryBackoff = 600 * time.Millisecond
)

type retryableError struct {
	err   error
	retry bool
}

func (e *retryableError) Error() string { return e.err.Error() }
func (e *retryableError) Unwrap() error { return e.err }

// postWithRetry posts a payload with signature freshness on every attempt, retrying once
// on network errors, HTTP 429 or HTTP 5xx (never on 4xx or provider-side message rejection).
func postWithRetry(ctx context.Context, webhookURL string, build func(time.Time) (string, any)) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(retryBackoff):
			}
		}
		finalURL, payload := build(time.Now())
		err := sendPayload(ctx, webhookURL, finalURL, payload)
		if err == nil {
			return nil
		}
		lastErr = err
		var re *retryableError
		if !errors.As(err, &re) || !re.retry {
			return err
		}
	}
	return lastErr
}

// sendPayload posts a pre-built channel payload to finalURL and validates the provider response.
func sendPayload(ctx context.Context, webhookURL, finalURL string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, finalURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := notifyHTTPClient.Do(req)
	if err != nil {
		return &retryableError{err: redactErr(err), retry: ctx.Err() == nil}
	}
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if readErr != nil {
		return &retryableError{err: fmt.Errorf("failed reading webhook response: %w", readErr), retry: true}
	}
	if resp.StatusCode >= 300 {
		retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
		return &retryableError{err: fmt.Errorf("webhook returned status %d", resp.StatusCode), retry: retry}
	}
	// Feishu / DingTalk / WeCom group bots often answer HTTP 200 even when they reject the
	// message (keyword mismatch, bad signature, IP whitelist) and put the error in the JSON body.
	if err := checkWebhookResponse(webhookURL, respBody); err != nil {
		return err
	}
	return nil
}

// checkWebhookResponse inspects the JSON body returned by Feishu / DingTalk / WeCom group bots.
func checkWebhookResponse(webhookURL string, body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}
	var r struct {
		Code       *int   `json:"code"`
		Msg        string `json:"msg"`
		StatusCode *int   `json:"StatusCode"`
		StatusMsg  string `json:"StatusMessage"`
		ErrCode    *int   `json:"errcode"`
		ErrMsg     string `json:"errmsg"`
	}
	if err := json.Unmarshal(trimmed, &r); err != nil {
		return nil // unexpected shape: treat HTTP 2xx as success
	}
	switch {
	case isFeishuURL(webhookURL):
		if r.Code != nil && *r.Code != 0 {
			return fmt.Errorf("飞书机器人拒收消息: code=%d %s%s", *r.Code, r.Msg, feishuHint(*r.Code))
		}
		if r.StatusCode != nil && *r.StatusCode != 0 {
			return fmt.Errorf("飞书机器人拒收消息: StatusCode=%d %s%s", *r.StatusCode, r.StatusMsg, feishuHint(*r.StatusCode))
		}
	case isDingTalkURL(webhookURL):
		if r.ErrCode != nil && *r.ErrCode != 0 {
			hint := ""
			if *r.ErrCode == 310000 {
				hint = "（安全设置校验未通过：请检查自定义关键词是否为 Zorvyn/监控，或加签密钥是否正确）"
			}
			return fmt.Errorf("钉钉机器人拒收消息: errcode=%d %s%s", *r.ErrCode, r.ErrMsg, hint)
		}
	case isWeComURL(webhookURL):
		if r.ErrCode != nil && *r.ErrCode != 0 {
			hint := ""
			if *r.ErrCode == 93000 {
				hint = "（Webhook key 无效，请重新复制群机器人地址）"
			}
			return fmt.Errorf("企业微信机器人拒收消息: errcode=%d %s%s", *r.ErrCode, r.ErrMsg, hint)
		}
	}
	return nil
}

func feishuHint(code int) string {
	switch code {
	case 19024:
		return "（自定义关键词不匹配：请把机器人关键词设为 Zorvyn 或 监控，或改用加签）"
	case 19021:
		return "（签名校验失败：请检查加签密钥是否正确）"
	case 19022:
		return "（IP 白名单校验失败：请把本机公网出口 IP 加入机器人 IP 白名单）"
	}
	return ""
}

// truncateUTF8Bytes cuts s so the result fits in maxBytes without splitting a multi-byte rune,
// appending a short notice when truncated.
func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	const suffix = "\n…（内容过长已截断，完整内容请到 Web 看板查看）"
	limit := maxBytes - len(suffix)
	if limit < 0 {
		limit = 0
	}
	b := []byte(s)
	cut := limit
	for cut > 0 && cut < len(b) && !utf8.RuneStart(b[cut]) {
		cut--
	}
	return string(b[:cut]) + suffix
}
