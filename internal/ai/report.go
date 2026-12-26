package ai

import (
	"fmt"
	"sort"
	"strings"

	"zorvyn-monitor/internal/model"
)

// EventLabels maps asset event types to the Chinese wording used in summaries.
var EventLabels = map[model.EventType]string{
	model.EventNewAsset:      "新增资产",
	model.EventStatusChange:  "状态码变更",
	model.EventTitleChange:   "网页标题变更",
	model.EventIPChange:      "解析 IP 变更",
	model.EventDOMChange:     "页面结构变更",
	model.EventCertExpiring:  "证书临期",
	model.EventAssetOffline:  "资产下线",
	model.EventAssetOnline:   "资产恢复上线",
	model.EventDanglingCNAME: "悬空 CNAME 风险",
	model.EventExposureRisk:  "高危暴露",
}

// EventLabel returns the Chinese label for an event type.
func EventLabel(t model.EventType) string {
	if l, ok := EventLabels[t]; ok {
		return l
	}
	return string(t)
}

// TargetStats carries the asset inventory numbers of one target (from the dashboard rollup).
type TargetStats struct {
	TotalAssets  int
	OnlineAssets int
	EdgeAssets   int
}

// Highlight is one notable change kept from the raw event stream.
type Highlight struct {
	Kind     string `json:"kind"`
	Host     string `json:"host"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

// Report is the per-school fact sheet that is handed to the model (and used by the
// rule based fallback renderer). It never contains the full raw event list — only
// counters plus a handful of representative highlights.
type Report struct {
	School       string         `json:"school"`
	Domain       string         `json:"domain"`
	Category     string         `json:"category,omitempty"`
	EduType      string         `json:"edu_type,omitempty"`
	Window       string         `json:"window"`
	TotalAssets  int            `json:"total_assets"`
	OnlineAssets int            `json:"online_assets"`
	EdgeAssets   int            `json:"edge_assets"`
	TotalEvents  int            `json:"total_events"`
	Counts       map[string]int `json:"counts"`
	Highlights   []Highlight    `json:"highlights"`
}

// highlightLimits caps how many samples of each kind are kept, so the payload
// stays small no matter how noisy a day was.
var highlightLimits = []struct {
	types []model.EventType
	max   int
}{
	{[]model.EventType{model.EventExposureRisk, model.EventDanglingCNAME, model.EventCertExpiring}, 6},
	{[]model.EventType{model.EventNewAsset}, 4},
	{[]model.EventType{model.EventAssetOffline}, 3},
	{[]model.EventType{model.EventIPChange}, 2},
	{[]model.EventType{model.EventTitleChange, model.EventStatusChange, model.EventDOMChange, model.EventAssetOnline}, 2},
}

// BuildReport aggregates the events of a single target into a compact fact sheet.
func BuildReport(target model.Target, stats TargetStats, events []model.AssetEvent, window string) Report {
	r := Report{
		School:       target.Name,
		Domain:       target.RootDomain,
		Category:     target.Category,
		EduType:      target.EduType,
		Window:       window,
		TotalAssets:  stats.TotalAssets,
		OnlineAssets: stats.OnlineAssets,
		EdgeAssets:   stats.EdgeAssets,
		TotalEvents:  len(events),
		Counts:       map[string]int{},
	}
	if r.School == "" {
		r.School = target.RootDomain
	}
	for _, ev := range events {
		r.Counts[EventLabel(ev.EventType)]++
	}
	used := map[model.EventType]int{}
	for _, group := range highlightLimits {
		for _, ev := range events {
			if used[ev.EventType] >= group.max {
				continue
			}
			if !containsType(group.types, ev.EventType) {
				continue
			}
			used[ev.EventType]++
			r.Highlights = append(r.Highlights, Highlight{
				Kind:     EventLabel(ev.EventType),
				Host:     ev.Host,
				Detail:   strings.TrimSpace(ev.Summary),
				Severity: ev.Severity,
			})
		}
	}
	return r
}

// CountLines renders the counters as "新增资产 12、资产下线 3" style text.
func (r Report) CountLines() string {
	if len(r.Counts) == 0 {
		return ""
	}
	type kv struct {
		Label string
		N     int
	}
	items := make([]kv, 0, len(r.Counts))
	for k, v := range r.Counts {
		items = append(items, kv{Label: k, N: v})
	}
	// Keep a stable, human-friendly order: bigger buckets first, ties by label.
	sort.Slice(items, func(i, j int) bool {
		if items[i].N != items[j].N {
			return items[i].N > items[j].N
		}
		return items[i].Label < items[j].Label
	})
	parts := make([]string, 0, len(items))
	for _, it := range items {
		parts = append(parts, fmt.Sprintf("%s %d", it.Label, it.N))
	}
	return strings.Join(parts, "、")
}

// HostsByKind groups the highlight hosts by highlight kind.
func (r Report) HostsByKind(kind string) []string {
	var out []string
	for _, h := range r.Highlights {
		if h.Kind == kind {
			out = append(out, h.Host)
		}
	}
	return out
}

func containsType(list []model.EventType, t model.EventType) bool {
	for _, v := range list {
		if v == t {
			return true
		}
	}
	return false
}
