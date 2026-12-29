package collector

import (
	"regexp"
	"strings"
)

var (
	reClueAPI = regexp.MustCompile(`(?i)(?:["'\x60(]|^)(/(?:api|v[123]|graphql|swagger|actuator|druid|upload|admin/api)(?:/[a-zA-Z0-9_.\-{}]+){0,5})`)
	reClueBucket = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9.\-]{2,60}\.(?:oss-[a-z0-9\-]+\.aliyuncs\.com|cos\.[a-z0-9\-]+\.myqcloud\.com|s3[a-z0-9.\-]*\.amazonaws\.com|obs\.[a-z0-9\-]+\.myhuaweicloud\.com))\b`)
	reClueSourceMap = regexp.MustCompile(`(?i)(?://[#@]\s*sourceMappingURL=|["'])([a-zA-Z0-9_./\-]+\.js\.map)`)
)

// ExtractPageClues collects read-only static clues (API paths, cloud bucket hostnames,
// sourcemap references) from an already-fetched HTML body without sending extra requests.
// Returns a deduplicated newline-separated string capped at 15 clues.
func ExtractPageClues(body string) string {
	if len(body) == 0 {
		return ""
	}
	if len(body) > 256<<10 {
		body = body[:256<<10]
	}
	seen := make(map[string]struct{}, 16)
	out := make([]string, 0, 15)
	add := func(prefix, val string) {
		val = strings.TrimSpace(val)
		if val == "" || len(out) >= 15 {
			return
		}
		item := prefix + val
		low := strings.ToLower(item)
		if _, dup := seen[low]; dup {
			return
		}
		seen[low] = struct{}{}
		out = append(out, item)
	}
	for _, s := range ExtractSensitiveSecrets(body) {
		add("secret: ", s)
	}
	for _, m := range reClueBucket.FindAllStringSubmatch(body, 20) {
		if len(m) >= 2 {
			add("bucket: ", m[1])
		}
	}
	for _, iu := range ExtractIntranetURLs(body) {
		add("intranet: ", iu)
	}
	for _, m := range reClueSourceMap.FindAllStringSubmatch(body, 10) {
		if len(m) >= 2 {
			add("map: ", m[1])
		}
	}
	for _, m := range reClueAPI.FindAllStringSubmatch(body, 30) {
		if len(m) >= 2 {
			p := m[1]
			low := strings.ToLower(p)
			if strings.HasSuffix(low, ".png") || strings.HasSuffix(low, ".jpg") || strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".ico") || strings.HasSuffix(low, ".svg") {
				continue
			}
			add("api: ", p)
		}
	}
	return strings.Join(out, "\n")
}
