package scheduler

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/store"
)

// WatchlistProbeStatus tracks the live state of a background read-only path probe task.
type WatchlistProbeStatus struct {
	Running    bool   `json:"running"`
	RuleID     int64  `json:"rule_id"`
	RuleName   string `json:"rule_name"`
	TargetID   int64  `json:"target_id"`
	Total      int    `json:"total"`
	Checked    int    `json:"checked"`
	Matched    int    `json:"matched"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
	Error      string `json:"error,omitempty"`
}

func (s *Scheduler) GetWatchlistProbeStatus() WatchlistProbeStatus {
	s.wlMu.Lock()
	defer s.wlMu.Unlock()
	return s.wlStatus
}

func (s *Scheduler) CancelWatchlistProbe() bool {
	s.wlMu.Lock()
	cancel := s.wlCancel
	running := s.wlStatus.Running
	s.wlMu.Unlock()
	if running && cancel != nil {
		cancel()
		return true
	}
	return false
}

// StartWatchlistProbe runs a polite, read-only GET path verification across online non-ignored assets
// (capped at 300 targets, concurrency 6) for the given watchlist rule.
func (s *Scheduler) StartWatchlistProbe(ruleID, targetID int64, limit int) error {
	rule, err := s.store.GetWatchlistRule(ruleID)
	if err != nil {
		return fmt.Errorf("规则不存在")
	}
	if strings.TrimSpace(rule.ProbePath) == "" {
		return fmt.Errorf("该规则未配置只读探测路径")
	}
	if _, err := collector.ValidateWatchlistProbePath(rule.ProbePath); err != nil {
		return err
	}
	if strings.TrimSpace(rule.ProbeBodyKeywords) == "" && strings.TrimSpace(rule.ProbeHeaderKeywords) == "" {
		return fmt.Errorf("该规则未配置正文或响应头特征词")
	}
	if limit <= 0 || limit > 300 {
		limit = 200
	}

	assets, err := s.store.GetAssetsByTarget(targetID)
	if err != nil {
		return err
	}
	candidates := make([]model.Asset, 0, len(assets))
	for _, a := range assets {
		if !a.Online || !a.EffectiveOnline || a.Ignored || a.IsExternalVPN || a.ServiceState == model.ServiceStateWildcard || a.ServiceState == model.ServiceStateBanner {
			continue
		}
		candidates = append(candidates, a)
	}
	sort.Slice(candidates, func(i, j int) bool {
		if candidates[i].Starred != candidates[j].Starred {
			return candidates[i].Starred
		}
		if candidates[i].AssetTier != candidates[j].AssetTier {
			return candidates[i].AssetTier == "edge"
		}
		if candidates[i].EdgeScore != candidates[j].EdgeScore {
			return candidates[i].EdgeScore > candidates[j].EdgeScore
		}
		return candidates[i].Host < candidates[j].Host
	})
	if len(candidates) > limit {
		candidates = candidates[:limit]
	}

	s.wlMu.Lock()
	if s.wlStatus.Running {
		s.wlMu.Unlock()
		return fmt.Errorf("已有通杀路径核验任务正在运行，请等待完成或先点击停止")
	}
	parentCtx := s.rootCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithCancel(parentCtx)
	s.wlCancel = cancel
	s.wlStatus = WatchlistProbeStatus{
		Running:   true,
		RuleID:    rule.ID,
		RuleName:  rule.Name,
		TargetID:  targetID,
		Total:     len(candidates),
		StartedAt: time.Now().Format("15:04:05"),
	}
	s.wlMu.Unlock()

	pluginCfg := s.store.GetPluginConfig()
	col := s.collector.ForConfig(pluginCfg)

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer cancel()
		var checked, matched atomic.Int32
		sem := make(chan struct{}, 6)
		var wg sync.WaitGroup
		var hitMu sync.Mutex
		var hits []store.WatchlistHitRecord

	loop:
		for _, item := range candidates {
			select {
			case <-ctx.Done():
				break loop
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(a model.Asset) {
				defer wg.Done()
				defer func() { <-sem }()
				ok, ev, pErr := col.ProbeWatchlistAsset(ctx, a, *rule)
				cVal := checked.Add(1)
				if pErr == nil && ok {
					matched.Add(1)
					hitMu.Lock()
					hits = append(hits, store.WatchlistHitRecord{
						RuleID:      rule.ID,
						TargetID:    a.TargetID,
						Host:        a.Host,
						MatchSource: "probe",
						Evidence:    ev,
						MatchedAt:   time.Now().UTC(),
					})
					hitMu.Unlock()
				}
				s.wlMu.Lock()
				s.wlStatus.Checked = int(cVal)
				s.wlStatus.Matched = int(matched.Load())
				s.wlMu.Unlock()
			}(item)
		}
		wg.Wait()

		var saveErr string
		if len(hits) > 0 {
			if err := s.store.UpsertWatchlistHits(hits); err != nil {
				saveErr = err.Error()
				log.Printf("[watchlist] upsert probe hits failed: %v", err)
			}
		}
		s.wlMu.Lock()
		s.wlStatus.Running = false
		s.wlStatus.Checked = int(checked.Load())
		s.wlStatus.Matched = int(matched.Load())
		s.wlStatus.FinishedAt = time.Now().Format("15:04:05")
		s.wlStatus.Error = saveErr
		s.wlCancel = nil
		s.wlMu.Unlock()
		log.Printf("[watchlist] probe done rule=%q checked=%d/%d matched=%d", rule.Name, checked.Load(), len(candidates), matched.Load())
	}()
	return nil
}

// evaluateWatchlistForScan checks effective online assets against enabled AlertOnMatch rules.
// Newly matched (rule, target, host) tuples emit WATCHLIST_MATCH events once and persist hits.
func (s *Scheduler) evaluateWatchlistForScan(targetID int64, currAssets []model.Asset) ([]model.AssetEvent, []store.WatchlistHitRecord) {
	rules, err := s.store.ListWatchlistRules()
	if err != nil || len(rules) == 0 {
		return nil, nil
	}
	var alertRules []model.WatchlistRule
	for _, r := range rules {
		if r.Enabled && r.AlertOnMatch {
			alertRules = append(alertRules, r)
		}
	}
	if len(alertRules) == 0 {
		return nil, nil
	}
	existing, _ := s.store.ListWatchlistHits(0, targetID)
	now := time.Now().UTC()
	var events []model.AssetEvent
	var hits []store.WatchlistHitRecord
	for _, r := range alertRules {
		for _, a := range currAssets {
			if !a.EffectiveOnline || a.Ignored || a.IsExternalVPN || a.ServiceState == model.ServiceStateWildcard {
				continue
			}
			ok, ev := store.EvaluateWatchlistRule(r, a)
			if !ok {
				continue
			}
			key := fmt.Sprintf("%d|%d|%s", r.ID, targetID, a.Host)
			hits = append(hits, store.WatchlistHitRecord{
				RuleID:      r.ID,
				TargetID:    targetID,
				Host:        a.Host,
				MatchSource: "passive",
				Evidence:    ev,
				MatchedAt:   now,
			})
			if _, seen := existing[key]; seen {
				continue
			}
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      a.Host,
				EventType: model.EventWatchlistMatch,
				Severity:  r.Severity,
				NewValue:  r.Name,
				Summary:   fmt.Sprintf("命中通杀组件规则「%s」：%s", r.Name, ev),
				CreatedAt: now,
			})
		}
	}
	return events, hits
}
