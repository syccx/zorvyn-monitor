package collector

import (
	_ "embed"
	"encoding/json"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"

	wappalyzergo "github.com/projectdiscovery/wappalyzergo"
	"zorvyn-monitor/internal/model"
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

// MatchEHoleFingerprints runs the embedded EHole keyword rules against title, headers, and body.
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
			if len(matched) >= 12 {
				break
			}
		}
	}
	return matched
}

// mergeTechLabels appends extra technology labels to a comma-separated list with case-insensitive deduplication.
func mergeTechLabels(existing string, names ...string) string {
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.Split(existing, ",") {
		p := strings.TrimSpace(part)
		if p == "" || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		out = append(out, p)
	}
	for _, name := range names {
		name = strings.TrimSpace(name)
		if name == "" || seen[strings.ToLower(name)] {
			continue
		}
		seen[strings.ToLower(name)] = true
		out = append(out, name)
	}
	return strings.Join(out, ", ")
}

// applyFaviconTech positively matches a.FaviconHash against EHole favicon rules and merges
// the identified product into TechStack. Generic/shared icons are cleaned up later by the
// batch classifier (genericFav filter), so common placeholder icons do not pollute stacks.
func applyFaviconTech(a *model.Asset) {
	if a == nil || a.FaviconHash == "" {
		return
	}
	if cms := MatchEHoleFavicon(a.FaviconHash); cms != "" {
		a.TechStack = mergeTechLabels(a.TechStack, cms)
	}
}

var (
	wpClientOnce sync.Once
	wpClient     *wappalyzergo.Wappalyze
)

// MatchWappalyzer returns clean product names (without version suffix) for TechStack grouping.
func MatchWappalyzer(h http.Header, body string) []string {
	names, _ := MatchWappalyzerWithVersions(h, body)
	return names
}

// MatchWappalyzerWithVersions uses ProjectDiscovery's official wappalyzergo parser (shared
// client, initialized once). wappalyzergo formats versioned matches as "App:1.2.3"; we split
// those so TechStack only carries clean product names while "ver:App=1.2.3" tags carry versions.
func MatchWappalyzerWithVersions(h http.Header, body string) ([]string, []string) {
	if len(h) == 0 && strings.TrimSpace(body) == "" {
		return nil, nil
	}
	wpClientOnce.Do(func() {
		c, err := wappalyzergo.New()
		if err != nil {
			log.Printf("wappalyzergo init failed: %v", err)
			return
		}
		wpClient = c
	})
	if wpClient == nil {
		return nil, nil
	}
	found := wpClient.Fingerprint(h, []byte(body))
	all := make([]string, 0, len(found))
	for name := range found {
		all = append(all, name)
	}
	sort.Strings(all)

	const maxLabels = 20
	out := make([]string, 0, min(len(all), maxLabels))
	var vtags []string
	seenBase := map[string]bool{}
	for _, raw := range all {
		base, ver := splitAppVersionLabel(raw)
		key := strings.ToLower(base)
		if base == "" || seenBase[key] {
			continue
		}
		seenBase[key] = true
		if ver != "" {
			vtags = append(vtags, "ver:"+base+"="+ver)
		}
		if len(out) < maxLabels {
			out = append(out, base)
		}
	}
	return out, vtags
}

// splitAppVersionLabel separates wappalyzergo's "Name:1.2.3" suffix from natural colons in app names.
func splitAppVersionLabel(label string) (string, string) {
	idx := strings.LastIndexByte(label, ':')
	if idx <= 0 || idx >= len(label)-1 {
		return label, ""
	}
	suffix := label[idx+1:]
	if suffix[0] < '0' || suffix[0] > '9' {
		return label, ""
	}
	return label[:idx], suffix
}

// applyWappalyzerVersions stores "ver:Product=Version" tags on the asset, replacing any
// stale version tag for the same product so upgrades do not accumulate conflicting tags.
func applyWappalyzerVersions(a *model.Asset, h http.Header, body string) {
	if a == nil {
		return
	}
	_, vtags := MatchWappalyzerWithVersions(h, body)
	for _, vt := range vtags {
		prefix := vt[:strings.LastIndexByte(vt, '=')+1]
		var kept []string
		for _, t := range strings.Split(a.RiskTags, ",") {
			t = strings.TrimSpace(t)
			if t == "" || strings.HasPrefix(t, prefix) {
				continue
			}
			kept = append(kept, t)
		}
		a.RiskTags = model.AddTag(strings.Join(kept, ","), vt)
	}
}
