package collector

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

// JSCluesResult holds read-only static clues extracted from an asset's HTML and same-origin app JS bundles.
type JSCluesResult struct {
	Secrets      []string `json:"secrets"`
	APIs         []string `json:"apis"`
	Buckets      []string `json:"buckets"`
	SourceMaps   []string `json:"source_maps"`
	Subdomains   []string `json:"subdomains"`
	IntranetURLs []string `json:"intranet_urls"`
	ScannedFiles []string `json:"scanned_files"`
	MergedClues  string   `json:"merged_clues"`
}

var (
	reScriptSrc       = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["']`)
	reAliyunAK        = regexp.MustCompile(`\b(LTAI[A-Za-z0-9]{16,22})\b`)
	reTencentAK       = regexp.MustCompile(`\b(AKID[A-Za-z0-9]{20,40})\b`)
	reAWSAK           = regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`)
	rePrivateKeyHdr   = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----`)
	reWebhookURL      = regexp.MustCompile(`(?i)https?://(?:oapi\.dingtalk\.com/robot/send|qyapi\.weixin\.qq\.com/cgi-bin/webhook/send|open\.feishu\.cn/open-apis/bot/v2/hook)[/?][^\s"'<>]+`)
	reJDBCConn        = regexp.MustCompile(`(?i)jdbc:(?:mysql|postgresql|oracle|sqlserver|mariadb)://[^\s"'<>]{6,120}`)
	reHardcodedPass   = regexp.MustCompile(`(?i)(?:password|passwd|pwd|secret_key|app_secret|access_secret)\s*[:=]\s*["']([^"'\s]{6,36})["']`)
	reIntranetURL     = regexp.MustCompile(`(?i)https?://(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d{2,5})?(?:/[a-zA-Z0-9_.\-/]{0,40})?`)
	reJSAPIEndpoint   = regexp.MustCompile(`(?i)["'\x60](/(?:api|v[123]|graphql|swagger|actuator|druid|upload|admin|manage|system|auth|oauth|user|export|download|file|internal)(?:/[a-zA-Z0-9_.\-{}]{1,40}){1,5})["'\x60]`)
	reStripStyle      = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reStripScript     = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reStripComment    = regexp.MustCompile(`(?s)<!--.*?-->`)
	reStripHiddenInp  = regexp.MustCompile(`(?is)<input\b[^>]*type\s*=\s*["']?hidden["']?[^>]*>`)
	reHeadingOrLink   = regexp.MustCompile(`(?is)<(?:h[1-3]|title|button|a)\b[^>]*>([^<]{2,90})</(?:h[1-3]|title|button|a)>`)
	reFormAction      = regexp.MustCompile(`(?is)<form\b[^>]*\baction\s*=\s*["']([^"']{1,100})["']`)
	reDigestVolatile  = regexp.MustCompile(`(?:\b[0-9a-fA-F]{16,}\b|\b\d{4}[-/年]\d{1,2}[-/月]\d{1,2}(?:[ T]\d{1,2}:\d{2}(?::\d{2})?)?|\b\d{5,}\b)`)
)

func maskSecret(s string) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= 10 {
		return string(r)
	}
	return string(r[:5]) + "****" + string(r[len(r)-4:])
}

func isPlaceholderPassword(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	if low == "" || strings.Contains(low, "****") || strings.HasPrefix(low, "${") || strings.HasPrefix(low, "{{") {
		return true
	}
	for _, p := range []string{"password", "passwd", "123456", "12345678", "your_password", "example", "placeholder", "请输入", "必填", "required", "string", "boolean", "number", "undefined", "null", "false", "true"} {
		if low == p || strings.Contains(low, "please enter") || strings.Contains(low, "input ") {
			return true
		}
	}
	return false
}

// ExtractSensitiveSecrets detects high-signal leaked credentials/keys/webhooks/JDBC strings
// from HTML or JS text, masking sensitive middle characters for safe display.
func ExtractSensitiveSecrets(text string) []string {
	if len(text) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(label, val string) {
		item := label + ": " + val
		if _, ok := seen[item]; ok || len(out) >= 8 {
			return
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	for _, m := range reAliyunAK.FindAllStringSubmatch(text, 4) {
		add("AliyunAK", maskSecret(m[1]))
	}
	for _, m := range reTencentAK.FindAllStringSubmatch(text, 4) {
		add("TencentAK", maskSecret(m[1]))
	}
	for _, m := range reAWSAK.FindAllStringSubmatch(text, 4) {
		add("AWSAK", maskSecret(m[1]))
	}
	if rePrivateKeyHdr.MatchString(text) {
		add("PrivateKey", "PEM Private Key Header")
	}
	for _, m := range reWebhookURL.FindAllString(text, 4) {
		add("Webhook", maskSecret(m))
	}
	for _, m := range reJDBCConn.FindAllString(text, 4) {
		add("JDBC", maskSecret(m))
	}
	for _, m := range reHardcodedPass.FindAllStringSubmatch(text, 6) {
		if len(m) >= 2 && !isPlaceholderPassword(m[1]) {
			add("HardcodedSecret", maskSecret(m[1]))
		}
	}
	return out
}

// ExtractIntranetURLs finds hardcoded RFC1918 intranet URLs embedded in HTML/JS.
func ExtractIntranetURLs(text string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, m := range reIntranetURL.FindAllString(text, 12) {
		low := strings.ToLower(strings.TrimRight(m, "/"))
		if _, ok := seen[low]; ok || len(out) >= 6 {
			continue
		}
		seen[low] = struct{}{}
		out = append(out, m)
	}
	return out
}

// isVendorJSFile returns true for common third-party library bundles unlikely to hold target-specific secrets/APIs.
func isVendorJSFile(p string) bool {
	low := strings.ToLower(p)
	for _, keep := range []string{"app.", "main.", "index.", "config", "env", "api", "router", "route", "setting", "auth", "login"} {
		if strings.Contains(low, keep) {
			return false
		}
	}
	for _, v := range []string{"jquery", "vue.", "vue-", "react", "chunk-vendors", "vendors.", "vendor.", "element-ui", "element-plus", "antd", "echarts", "bootstrap", "lodash", "axios", "polyfill", "swiper", "laydate", "layui", "moment", "dayjs", "font-awesome", "tailwindcss", "hm.js", "analytics", "gtag"} {
		if strings.Contains(low, v) {
			return true
		}
	}
	return false
}

// ExtractJSLinksFromHTML extracts up to maxFiles same-origin application JS URLs from HTML <script src>.
func ExtractJSLinksFromHTML(html, baseURL string, maxFiles int) []string {
	if maxFiles <= 0 {
		maxFiles = 4
	}
	base, err := url.Parse(baseURL)
	if err != nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, m := range reScriptSrc.FindAllStringSubmatch(html, 40) {
		if len(m) < 2 {
			continue
		}
		raw := strings.TrimSpace(m[1])
		if raw == "" || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "javascript:") {
			continue
		}
		ref, err := url.Parse(raw)
		if err != nil {
			continue
		}
		resolved := base.ResolveReference(ref)
		if !strings.EqualFold(resolved.Host, base.Host) {
			continue
		}
		if isVendorJSFile(resolved.Path) {
			continue
		}
		uStr := resolved.String()
		if _, ok := seen[uStr]; ok {
			continue
		}
		seen[uStr] = struct{}{}
		out = append(out, uStr)
		if len(out) >= maxFiles {
			break
		}
	}
	return out
}

// ExtractDeepJSClues fetches an asset's homepage + up to 4 same-origin app JS bundles (strictly read-only,
// SSRF-protected) and extracts secrets, API endpoints, cloud buckets, sourcemaps, intranet URLs, and same-root subdomains.
func (c *Collector) ExtractDeepJSClues(ctx context.Context, a model.Asset, rootDomain string) (*JSCluesResult, error) {
	_, baseURL, rctx, release, err := c.prepareWatchlistConn(ctx, a)
	if err != nil {
		return nil, err
	}
	defer release()

	fetchText := func(targetURL string, maxBytes int64) (string, error) {
		reqCtx, cancel := context.WithTimeout(rctx, 6*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
		if err != nil {
			return "", err
		}
		setBrowserHeaders(req, false)
		req.Header.Set("Connection", "close")
		client := &http.Client{
			Transport: c.httpClient.Transport,
			Timeout:   6 * time.Second,
			CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
				if len(via) >= 2 {
					return http.ErrUseLastResponse
				}
				return nil
			},
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 || isBinaryContentType(resp.Header.Get("Content-Type")) {
			return "", fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		return decodeHTMLToUTF8(resp.Header.Get("Content-Type"), b), nil
	}

	homeHTML, err := fetchText(baseURL+"/", 256<<10)
	if err != nil {
		return nil, fmt.Errorf("拉取首页失败: %w", err)
	}

	res := &JSCluesResult{}
	jsURLs := ExtractJSLinksFromHTML(homeHTML, baseURL+"/", 4)
	texts := []string{homeHTML}
	for _, ju := range jsURLs {
		if ctx.Err() != nil {
			break
		}
		body, jErr := fetchText(ju, 512<<10)
		if jErr == nil && len(body) > 0 {
			if pu, e := url.Parse(ju); e == nil {
				res.ScannedFiles = append(res.ScannedFiles, pu.Path)
			} else {
				res.ScannedFiles = append(res.ScannedFiles, ju)
			}
			texts = append(texts, body)
		}
	}

	secSet, apiSet, bktSet, mapSet, subSet, intraSet := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	var subRe *regexp.Regexp
	root := strings.ToLower(strings.TrimSpace(rootDomain))
	if root != "" {
		subRe = buildRootSubdomainRe(root)
	}

	for _, txt := range texts {
		for _, s := range ExtractSensitiveSecrets(txt) {
			if _, ok := secSet[s]; !ok && len(res.Secrets) < 8 {
				secSet[s] = struct{}{}
				res.Secrets = append(res.Secrets, s)
			}
		}
		for _, iu := range ExtractIntranetURLs(txt) {
			if _, ok := intraSet[iu]; !ok && len(res.IntranetURLs) < 6 {
				intraSet[iu] = struct{}{}
				res.IntranetURLs = append(res.IntranetURLs, iu)
			}
		}
		for _, m := range reClueBucket.FindAllStringSubmatch(txt, 15) {
			if len(m) >= 2 {
				v := strings.ToLower(m[1])
				if _, ok := bktSet[v]; !ok && len(res.Buckets) < 6 {
					bktSet[v] = struct{}{}
					res.Buckets = append(res.Buckets, v)
				}
			}
		}
		for _, m := range reClueSourceMap.FindAllStringSubmatch(txt, 10) {
			if len(m) >= 2 {
				v := m[1]
				if _, ok := mapSet[v]; !ok && len(res.SourceMaps) < 6 {
					mapSet[v] = struct{}{}
					res.SourceMaps = append(res.SourceMaps, v)
				}
			}
		}
		for _, re := range []*regexp.Regexp{reClueAPI, reJSAPIEndpoint} {
			for _, m := range re.FindAllStringSubmatch(txt, 40) {
				if len(m) < 2 {
					continue
				}
				p := strings.TrimSpace(m[1])
				low := strings.ToLower(p)
				if strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".jpg") || strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".ico") || strings.HasSuffix(low, ".svg") || strings.HasSuffix(low, ".woff2") {
					continue
				}
				if _, ok := apiSet[p]; !ok && len(res.APIs) < 12 {
					apiSet[p] = struct{}{}
					res.APIs = append(res.APIs, p)
				}
			}
		}
		if subRe != nil {
			for _, m := range subRe.FindAllString(stripURLEscapes(txt), 30) {
				h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m), "."))
				if h == "" || strings.EqualFold(h, strings.Split(a.Host, ":")[0]) {
					continue
				}
				if _, ok := subSet[h]; !ok && len(res.Subdomains) < 10 {
					subSet[h] = struct{}{}
					res.Subdomains = append(res.Subdomains, h)
				}
			}
		}
	}

	var merged []string
	for _, s := range res.Secrets {
		merged = append(merged, "secret: "+s)
	}
	for _, b := range res.Buckets {
		merged = append(merged, "bucket: "+b)
	}
	for _, iu := range res.IntranetURLs {
		merged = append(merged, "intranet: "+iu)
	}
	for _, mp := range res.SourceMaps {
		merged = append(merged, "map: "+mp)
	}
	for _, ap := range res.APIs {
		merged = append(merged, "api: "+ap)
	}
	for _, sb := range res.Subdomains {
		merged = append(merged, "sub: "+sb)
	}
	if len(merged) > 25 {
		merged = merged[:25]
	}
	res.MergedClues = strings.Join(merged, "\n")
	return res, nil
}

// ExtractPageTextDigest extracts a compact, noise-stripped semantic digest (headings, form actions,
// key nav labels) from HTML so DOM_CHANGE events can show real human-readable text diffs.
func ExtractPageTextDigest(html string) string {
	if len(html) == 0 {
		return ""
	}
	if len(html) > 128<<10 {
		html = html[:128<<10]
	}
	clean := reStripComment.ReplaceAllString(html, " ")
	clean = reStripScript.ReplaceAllString(clean, " ")
	clean = reStripStyle.ReplaceAllString(clean, " ")

	seen := map[string]struct{}{}
	var lines []string
	add := func(s string) {
		s = strings.Join(strings.Fields(s), " ")
		s = reDigestVolatile.ReplaceAllString(s, "")
		s = strings.TrimSpace(s)
		if len([]rune(s)) < 2 || len(lines) >= 16 {
			return
		}
		if len([]rune(s)) > 60 {
			s = string([]rune(s)[:60])
		}
		low := strings.ToLower(s)
		if _, ok := seen[low]; ok {
			return
		}
		seen[low] = struct{}{}
		lines = append(lines, s)
	}
	for _, m := range reFormAction.FindAllStringSubmatch(clean, 8) {
		if len(m) >= 2 {
			add("form:" + m[1])
		}
	}
	for _, m := range reHeadingOrLink.FindAllStringSubmatch(clean, 40) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	out := strings.Join(lines, "\n")
	if len(out) > 1000 {
		out = out[:1000]
	}
	return out
}
