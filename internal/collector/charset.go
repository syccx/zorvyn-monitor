package collector

import (
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/transform"
)

var (
	metaCharsetRe   = regexp.MustCompile(`(?is)<meta[^>]+charset\s*=\s*["']?\s*([a-z0-9\-_]+)`)
	ctCharsetRe     = regexp.MustCompile(`(?i)charset\s*=\s*"?([a-z0-9\-_]+)`)
	titleTagStripRe = regexp.MustCompile(`(?is)<[^>]*>`)
	passwordInputRe = regexp.MustCompile(`(?is)<input\b[^>]*>`)
)

func detectCharsetName(contentType string, raw []byte) string {
	if m := ctCharsetRe.FindStringSubmatch(contentType); len(m) > 1 {
		return strings.ToLower(strings.TrimSpace(m[1]))
	}
	head := raw
	if len(head) > 4096 {
		head = head[:4096]
	}
	if m := metaCharsetRe.FindSubmatch(head); len(m) > 1 {
		return strings.ToLower(strings.TrimSpace(string(m[1])))
	}
	return ""
}

func decodeWith(r transform.Transformer, raw []byte) string {
	out, _, err := transform.Bytes(r, raw)
	if err != nil || len(out) == 0 {
		return ""
	}
	return string(out)
}

// decodeHTMLToUTF8 converts HTTP HTML bytes into guaranteed-valid UTF-8.
func decodeHTMLToUTF8(contentType string, raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	// BOM detection first
	if len(raw) >= 2 {
		if raw[0] == 0xFF && raw[1] == 0xFE {
			if out := decodeWith(unicode.UTF16(unicode.LittleEndian, unicode.ExpectBOM).NewDecoder(), raw); out != "" {
				return strings.ToValidUTF8(out, "")
			}
		}
		if raw[0] == 0xFE && raw[1] == 0xFF {
			if out := decodeWith(unicode.UTF16(unicode.BigEndian, unicode.ExpectBOM).NewDecoder(), raw); out != "" {
				return strings.ToValidUTF8(out, "")
			}
		}
	}

	cs := detectCharsetName(contentType, raw)
	switch cs {
	case "utf-16", "utf-16le", "unicode":
		if out := decodeWith(unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder(), raw); out != "" {
			return strings.ToValidUTF8(out, "")
		}
	case "utf-16be":
		if out := decodeWith(unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewDecoder(), raw); out != "" {
			return strings.ToValidUTF8(out, "")
		}
	case "gbk", "gb2312", "gb18030", "cp936", "x-gbk":
		if out := decodeWith(simplifiedchinese.GB18030.NewDecoder(), raw); out != "" {
			return strings.ToValidUTF8(out, "")
		}
	case "big5", "big5-hkscs", "cp950":
		if out := decodeWith(traditionalchinese.Big5.NewDecoder(), raw); out != "" {
			return strings.ToValidUTF8(out, "")
		}
	case "windows-1252", "cp1252", "latin1", "iso-8859-1", "iso8859-1":
		if out := decodeWith(charmap.Windows1252.NewDecoder(), raw); out != "" {
			return strings.ToValidUTF8(out, "")
		}
	}

	if utf8.Valid(raw) {
		return strings.ToValidUTF8(string(raw), "")
	}
	// Undeclared Chinese HTML without BOM is most commonly GBK/GB18030 in campus environments.
	// Validate round-trip plausibility by checking no NUL bytes and valid UTF-8 output.
	if out := decodeWith(simplifiedchinese.GB18030.NewDecoder(), raw); out != "" && !strings.ContainsRune(out, 0) {
		return strings.ToValidUTF8(out, "")
	}
	return strings.ToValidUTF8(string(raw), "")
}

// looksLikeStackLeak detects exposed framework stack traces, internal filesystem paths or SQL errors.
func looksLikeStackLeak(lowBody string) bool {
	if lowBody == "" {
		return false
	}
	kws := []string{
		"system.web.", "system.exception", "at java.", "java.lang.", "java.sql.sqlexception",
		"stack trace:", "stacktrace", "traceback (most recent call last)", "sqlstate[",
		"unhandled exception", "fatal error:", "think\\exception", "thinkphp/library",
		"/var/www/", "/home/wwwroot/", "c:\\inetpub\\", "d:\\wwwroot", "d:\\phpstudy",
		"whitelabel error page", "nested exception is", "org.springframework.",
		"nl2br", // rarely alone; guarded below
	}
	for _, kw := range kws {
		if kw == "nl2br" {
			continue
		}
		if strings.Contains(lowBody, kw) {
			return true
		}
	}
	return false
}

func hasPasswordField(lowBody string) bool {
	if lowBody == "" || !strings.Contains(lowBody, "password") {
		return false
	}
	for _, tag := range passwordInputRe.FindAllString(lowBody, 40) {
		if strings.Contains(tag, "password") {
			return true
		}
	}
	return false
}
