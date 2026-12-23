package collector

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"strings"
)

//go:embed finger.json
var eholeFingerJSON []byte

type eholeRule struct {
	CMS      string   `json:"cms"`
	Method   string   `json:"method"`
	Location string   `json:"location"`
	Keyword  []string `json:"keyword"`
}

type eholeDB struct {
	Fingerprint []eholeRule `json:"fingerprint"`
}

var (
	eholeRules    []eholeRule
	eholeFavRules map[string]string
)

func init() {
	eholeFavRules = make(map[string]string)
	var db eholeDB
	if err := json.Unmarshal(eholeFingerJSON, &db); err == nil {
		for _, r := range db.Fingerprint {
			if r.CMS == "" || len(r.Keyword) == 0 {
				continue
			}
			if r.Method == "faviconhash" {
				for _, kw := range r.Keyword {
					eholeFavRules[strings.TrimSpace(kw)] = r.CMS
				}
				continue
			}
			if r.Method == "keyword" {
				lowKws := make([]string, len(r.Keyword))
				for i, kw := range r.Keyword {
					lowKws[i] = strings.ToLower(kw)
				}
				r.Keyword = lowKws
				eholeRules = append(eholeRules, r)
			}
		}
	}
}

// MatchEHoleFavicon matches a computed MMH3 favicon hash against EHole's faviconhash rules.
func MatchEHoleFavicon(favHash string) string {
	if favHash == "" {
		return ""
	}
	return eholeFavRules[favHash]
}

// MatchEHoleFingerprints runs the embedded 750+ EHole keyword rules against title, headers, and body.
func MatchEHoleFingerprints(h http.Header, title, body string) []string {
	lowTitle := strings.ToLower(title)
	lowBody := strings.ToLower(body)

	var headerBuf strings.Builder
	for k, vals := range h {
		headerBuf.WriteString(strings.ToLower(k))
		headerBuf.WriteByte(':')
		headerBuf.WriteString(strings.ToLower(strings.Join(vals, " ")))
		headerBuf.WriteByte('\n')
	}
	lowHeader := headerBuf.String()

	seen := make(map[string]struct{})
	var matched []string

	for _, r := range eholeRules {
		if _, ok := seen[r.CMS]; ok {
			continue
		}
		var target string
		switch r.Location {
		case "title":
			target = lowTitle
		case "header":
			target = lowHeader
		default:
			target = lowBody
		}
		if target == "" {
			continue
		}
		allHit := true
		for _, kw := range r.Keyword {
			if !strings.Contains(target, kw) {
				allHit = false
				break
			}
		}
		if allHit {
			seen[r.CMS] = struct{}{}
			matched = append(matched, r.CMS)
			if len(matched) >= 6 {
				break
			}
		}
	}
	return matched
}
