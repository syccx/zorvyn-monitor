package collector

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

// SafePreviewResult holds a sanitized, script-free HTML snapshot ready for sandboxed <iframe srcdoc>.
type SafePreviewResult struct {
	HTML            string `json:"html"`
	FinalURL        string `json:"final_url"`
	StatusCode      int    `json:"status_code"`
	ContentType     string `json:"content_type"`
	StrippedScripts int    `json:"stripped_scripts"`
	XFrameBlocked   bool   `json:"x_frame_blocked"`
}

var (
	rePrevScript      = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>|<script\b[^>]*/?>`)
	rePrevEmbeds      = regexp.MustCompile(`(?is)<(?:iframe|object|embed|applet|frame|frameset)\b[^>]*>.*?</(?:iframe|object|embed|applet|frame|frameset)>|<(?:iframe|object|embed|applet|frame)\b[^>]*/?>`)
	rePrevMetaRefresh = regexp.MustCompile(`(?is)<meta\b[^>]*http-equiv\s*=\s*["']?refresh["']?[^>]*>`)
	rePrevBaseTag     = regexp.MustCompile(`(?is)<base\b[^>]*>`)
	rePrevEventAttr   = regexp.MustCompile(`(?is)\s+on[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)`)
	rePrevJSProto     = regexp.MustCompile(`(?is)(href|src|action)\s*=\s*(["'])\s*javascript:[^"']*["']`)
	rePrevHeadOpen    = regexp.MustCompile(`(?is)<head\b[^>]*>`)
)

// SanitizePreviewHTML strips executable scripts, nested frames, meta refreshes, inline event handlers,
// and javascript: URLs, then injects <base href> + no-referrer meta for clean static sandbox rendering.
func SanitizePreviewHTML(rawHTML, baseHref string) (string, int) {
	stripped := 0
	out := rePrevScript.ReplaceAllStringFunc(rawHTML, func(_ string) string {
		stripped++
		return ""
	})
	out = rePrevEmbeds.ReplaceAllString(out, "")
	out = rePrevMetaRefresh.ReplaceAllString(out, "")
	out = rePrevBaseTag.ReplaceAllString(out, "")
	out = rePrevEventAttr.ReplaceAllString(out, "")
	out = rePrevJSProto.ReplaceAllString(out, `$1=$2#$2`)

	inject := fmt.Sprintf(`<base href="%s" target="_blank"><meta name="referrer" content="no-referrer">`, html.EscapeString(baseHref))
	if loc := rePrevHeadOpen.FindStringIndex(out); loc != nil {
		out = out[:loc[1]] + inject + out[loc[1]:]
	} else {
		out = "<!DOCTYPE html><html><head><meta charset=\"utf-8\">" + inject + "</head><body>" + out + "</body></html>"
	}
	return out, stripped
}

// FetchSafeStaticPreview performs a strictly read-only, SSRF-protected GET to the asset's homepage,
// strips all scripts/events/frame-busters, and returns sanitized HTML for <iframe sandbox="" srcdoc>.
func (c *Collector) FetchSafeStaticPreview(ctx context.Context, a model.Asset) (*SafePreviewResult, error) {
	_, baseURL, rctx, release, err := c.prepareWatchlistConn(ctx, a)
	if err != nil {
		return nil, err
	}
	defer release()

	reqCtx, cancel := context.WithTimeout(rctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/", nil)
	if err != nil {
		return nil, err
	}
	setBrowserHeaders(req, false)
	req.Header.Set("Connection", "close")

	client := &http.Client{
		Transport: c.httpClient.Transport,
		Timeout:   8 * time.Second,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("拉取预览页面失败: %w", err)
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if isBinaryContentType(ct) {
		return nil, fmt.Errorf("目标返回非网页内容 (%s)", ct)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	decoded := decodeHTMLToUTF8(ct, b)
	finalURL := baseURL + "/"
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	xfo := strings.TrimSpace(resp.Header.Get("X-Frame-Options"))
	csp := strings.ToLower(resp.Header.Get("Content-Security-Policy"))
	xFrameBlocked := xfo != "" || strings.Contains(csp, "frame-ancestors")

	sanitized, stripped := SanitizePreviewHTML(decoded, finalURL)
	return &SafePreviewResult{
		HTML:            sanitized,
		FinalURL:        finalURL,
		StatusCode:      resp.StatusCode,
		ContentType:     ct,
		StrippedScripts: stripped,
		XFrameBlocked:   xFrameBlocked,
	}, nil
}
