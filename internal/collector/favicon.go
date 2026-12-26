package collector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	linkTagRe  = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	hrefAttrRe = regexp.MustCompile(`(?is)\bhref\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	relAttrRe  = regexp.MustCompile(`(?is)\brel\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
)

func extractAttr(tag, name string) string {
	var re *regexp.Regexp
	switch strings.ToLower(name) {
	case "href":
		re = hrefAttrRe
	case "rel":
		re = relAttrRe
	default:
		re = regexp.MustCompile(`(?is)\b` + regexp.QuoteMeta(name) + `\s*=\s*("([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
	}
	m := re.FindStringSubmatch(tag)
	if len(m) == 0 {
		return ""
	}
	s := m[1]
	s = strings.TrimPrefix(s, `"`)
	s = strings.TrimSuffix(s, `"`)
	s = strings.TrimPrefix(s, `'`)
	s = strings.TrimSuffix(s, `'`)
	return s
}

// extractIconHref finds the best favicon href from HTML <link> tags (attribute order independent).
func extractIconHref(htmlBody string) string {
	if htmlBody == "" {
		return ""
	}
	type cand struct {
		href  string
		score int
	}
	var best cand
	for _, tag := range linkTagRe.FindAllString(htmlBody, 40) {
		rel := strings.ToLower(extractAttr(tag, "rel"))
		href := strings.TrimSpace(extractAttr(tag, "href"))
		if href == "" || !strings.Contains(rel, "icon") {
			continue
		}
		if strings.Contains(rel, "mask-icon") {
			continue
		}
		score := 10
		if strings.Contains(rel, "apple-touch-icon") {
			score = 3
		} else if rel == "icon" || rel == "shortcut icon" || strings.HasSuffix(rel, " shortcut icon") {
			score = 20
		}
		if strings.HasPrefix(strings.ToLower(href), "data:image/") {
			score += 5 // inline icons never 404
		}
		if score > best.score || best.href == "" {
			best = cand{href: href, score: score}
		}
	}
	return best.href
}

func isValidIconPayload(ct string, data []byte) bool {
	if len(data) == 0 || len(data) > 256*1024 {
		return false
	}
	lct := strings.ToLower(ct)
	if strings.Contains(lct, "text/html") || strings.Contains(lct, "application/json") || strings.Contains(lct, "text/plain") {
		return false
	}
	trim := bytes.TrimSpace(data)
	if len(trim) == 0 {
		return false
	}
	if trim[0] == '<' {
		low := strings.ToLower(string(trim[:minInt(len(trim), 64)]))
		if strings.HasPrefix(low, "<!doctype") || strings.HasPrefix(low, "<html") || strings.HasPrefix(low, "<head") || strings.HasPrefix(low, "<?xml") || strings.HasPrefix(low, "<svg") {
			// <svg> can be a legitimate vector favicon if served as image/svg+xml
			if strings.HasPrefix(low, "<svg") && strings.Contains(lct, "svg") {
				return true
			}
			return false
		}
	}
	return true
}

func decodeDataURI(raw string) []byte {
	idx := strings.Index(raw, ";base64,")
	if idx < 0 || !strings.HasPrefix(strings.ToLower(raw[:idx]), "data:image/") {
		return nil
	}
	b64 := strings.TrimSpace(raw[idx+8:])
	data, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(b64, "="))
	}
	if err != nil || len(data) == 0 || len(data) > 256*1024 {
		return nil
	}
	return data
}

func (c *Collector) fetchIconURL(ctx context.Context, iconURL string) string {
	if iconURL == "" || !strings.HasPrefix(iconURL, "http://") && !strings.HasPrefix(iconURL, "https://") {
		return ""
	}
	// Govern per-destination IP and do not follow cross-host redirects on icon fetches:
	// parking/default pages frequently redirect /favicon.ico to external trackers or
	// loops, multiplying unpinned outbound requests under load.
	relIP := ""
	u, err := url.Parse(iconURL)
	if err == nil {
		if net.ParseIP(u.Hostname()) != nil {
			relIP = u.Hostname()
		} else if pin, ok := pinFromContext(ctx); ok && len(pin.ips) > 0 {
			relIP = pin.ips[0]
		}
	}
	release := acquireIPSlot(ctx, relIP)
	defer release()
	if ctx.Err() != nil {
		return ""
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, iconURL, nil)
	if err != nil {
		return ""
	}
	setBrowserHeaders(req, false)
	noFollow := &http.Client{
		Transport: c.httpClient.Transport,
		Timeout:   4 * time.Second,
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) < 2 && r.URL.Host == via[0].URL.Host {
				return nil
			}
			return http.ErrUseLastResponse
		},
	}
	resp, err := noFollow.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil || !isValidIconPayload(resp.Header.Get("Content-Type"), data) {
		return ""
	}
	return mmh3Favicon(data)
}

// FetchFaviconFromHTML discovers favicons via HTML <link rel="icon"> (or inline data: URI)
// before falling back to /favicon.ico. baseURL should be the full URL of the page.
func (c *Collector) FetchFaviconFromHTML(ctx context.Context, scheme, host, baseURL, htmlBody string) string {
	href := extractIconHref(htmlBody)
	if href != "" {
		if strings.HasPrefix(strings.ToLower(href), "data:") {
			if data := decodeDataURI(href); data != nil && isValidIconPayload("image/x-icon", data) {
				return mmh3Favicon(data)
			}
		} else if iconURL := resolveRef(baseURL, href); iconURL != "" {
			if h := c.fetchIconURL(ctx, iconURL); h != "" {
				return h
			}
		}
	}
	return c.FetchFaviconHash(ctx, scheme, host)
}

// FetchFaviconHash fetches /favicon.ico and computes the Shodan/FOFA/httpx-compatible MMH3 hash.
func (c *Collector) FetchFaviconHash(ctx context.Context, scheme, host string) string {
	if h := c.fetchIconURL(ctx, scheme+"://"+host+"/favicon.ico"); h != "" {
		return h
	}
	return ""
}

// stdBase64 mirrors httpx/common/hashes/hashes.go (76-char RFC2045 line wrap + trailing newline).
func stdBase64(braw []byte) []byte {
	bckd := base64.StdEncoding.EncodeToString(braw)
	var buffer bytes.Buffer
	for i := 0; i < len(bckd); i++ {
		buffer.WriteByte(bckd[i])
		if (i+1)%76 == 0 {
			buffer.WriteByte('\n')
		}
	}
	if len(bckd)%76 != 0 || len(bckd) == 0 {
		buffer.WriteByte('\n')
	}
	return buffer.Bytes()
}

func mmh3Favicon(data []byte) string {
	return fmt.Sprintf("%d", int32(murmur3Sum32(stdBase64(data), 0)))
}

// Pure-Go MurmurHash3 32-bit (zero external dependencies).
func murmur3Sum32(data []byte, seed uint32) uint32 {
	const (
		c1 = 0xcc9e2d51
		c2 = 0x1b873593
	)
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4:])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return h1
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
