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
	Skipped    int    `json:"skipped"`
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

// StartWatchlistProbe runs a polite, read-only GET path verification across online non-ignored assets.
// When ruleID == 0, it audits ALL enabled rules that have probe_path (optionally filtered by severityFilter).
// Already-probed (rule, target, host) pairs within 12h are skipped unless force == true.
func (s *Scheduler) StartWatchlistProbe(ruleID, targetID int64, limit int, severityFilter string, force bool) error {
	var selectedRules []model.WatchlistRule
	labelName := ""
	if ruleID > 0 {
		rule, err := s.store.GetWatchlistRule(ruleID)
		if err != nil {
			return fmt.Errorf("规则不存在")
		}
		if strings.TrimSpace(rule.ProbePath) == "" {
			return fmt.Errorf("该规则未配置只读探测路径")
		}
		if _, err := collector.ParseWatchlistProbePaths(rule.ProbePath); err != nil {
			return err
		}
		if strings.TrimSpace(rule.ProbeBodyKeywords) == "" && strings.TrimSpace(rule.ProbeHeaderKeywords) == "" {
			return fmt.Errorf("该规则未配置正文或响应头特征词")
		}
		selectedRules = append(selectedRules, *rule)
		labelName = rule.Name
	} else {
		all, err := s.store.ListWatchlistRules()
		if err != nil {
			return err
		}
		for _, r := range all {
			if !r.Enabled || strings.TrimSpace(r.ProbePath) == "" {
				continue
			}
			if severityFilter != "" && severityFilter != "all" && r.Severity != severityFilter {
				continue
			}
			if strings.TrimSpace(r.ProbeBodyKeywords) == "" && strings.TrimSpace(r.ProbeHeaderKeywords) == "" {
				continue
			}
			if _, err := collector.ParseWatchlistProbePaths(r.ProbePath); err != nil {
				continue
			}
			selectedRules = append(selectedRules, r)
		}
		if len(selectedRules) == 0 {
			return fmt.Errorf("没有符合条件的可探测通杀规则")
		}
		if severityFilter == "critical" {
			labelName = fmt.Sprintf("全套高危规则体检 (%d 条)", len(selectedRules))
		} else {
			labelName = fmt.Sprintf("全套启用规则体检 (%d 条)", len(selectedRules))
		}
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
		if !a.Online || !a.EffectiveOnline || a.Ignored || a.IsExternalVPN {
			continue
		}
		switch a.ServiceState {
		case model.ServiceStateWildcard, model.ServiceStateBanner, model.ServiceStateBlock,
			model.ServiceStateSoft404, model.ServiceStateProxyDefault, model.ServiceStateUnconfigured, model.ServiceStateError:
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

	existingHits, _ := s.store.ListWatchlistHits(0, targetID)
	type probeTask struct {
		rule  model.WatchlistRule
		asset model.Asset
	}
	var tasks []probeTask
	skipped := 0
	since := time.Now().Add(-12 * time.Hour)
	for _, r := range selectedRules {
		var recent map[string]bool
		if !force {
			recent, _ = s.store.ListRecentlyProbedHosts(r.ID, targetID, since)
		}
		for _, a := range candidates {
			hKey := fmt.Sprintf("%d|%d|%s", r.ID, a.TargetID, a.Host)
			if rec, ok := existingHits[hKey]; ok && rec.Suppressed {
				skipped++
				continue
			}
			if !force && recent != nil && recent[fmt.Sprintf("%d|%s", a.TargetID, a.Host)] {
				skipped++
				continue
			}
			tasks = append(tasks, probeTask{rule: r, asset: a})
		}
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
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Minute)
	s.wlCancel = cancel
	s.wlStatus = WatchlistProbeStatus{
		Running:   true,
		RuleID:    ruleID,
		RuleName:  labelName,
		TargetID:  targetID,
		Total:     len(tasks),
		Skipped:   skipped,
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
		probedByRuleTarget := make(map[string][]string)

		// Per-run host-level baseline cache so multiple rules share a single random-path probe per host.
		type baselineEntry struct {
			once sync.Once
			bl   *collector.WatchlistBaseline
		}
		var blMu sync.Mutex
		blCache := make(map[string]*baselineEntry)
		getBaseline := func(a model.Asset) *collector.WatchlistBaseline {
			key := strings.ToLower(a.Scheme) + "://" + strings.ToLower(a.Host)
			blMu.Lock()
			entry, ok := blCache[key]
			if !ok {
				entry = &baselineEntry{}
				blCache[key] = entry
			}
			blMu.Unlock()
			entry.once.Do(func() {
				bl, _ := col.FetchWatchlistBaseline(ctx, a)
				if bl == nil {
					bl = &collector.WatchlistBaseline{}
				}
				entry.bl = bl
			})
			return entry.bl
		}

	loop:
		for _, tk := range tasks {
			select {
			case <-ctx.Done():
				break loop
			case sem <- struct{}{}:
			}
			wg.Add(1)
			go func(task probeTask) {
				defer wg.Done()
				defer func() { <-sem }()
				bl := getBaseline(task.asset)
				ok, ev, detail, pErr := col.ProbeWatchlistAssetWithBaseline(ctx, task.asset, task.rule, bl)
				cVal := checked.Add(1)
				hitMu.Lock()
				pk := fmt.Sprintf("%d|%d", task.rule.ID, task.asset.TargetID)
				probedByRuleTarget[pk] = append(probedByRuleTarget[pk], task.asset.Host)
				if pErr == nil && ok {
					matched.Add(1)
					hits = append(hits, store.WatchlistHitRecord{
						RuleID:         task.rule.ID,
						TargetID:       task.asset.TargetID,
						Host:           task.asset.Host,
						MatchSource:    "probe",
						Evidence:       ev,
						EvidenceDetail: detail,
						MatchedAt:      time.Now().UTC(),
					})
				}
				hitMu.Unlock()
				s.wlMu.Lock()
				s.wlStatus.Checked = int(cVal)
				s.wlStatus.Matched = int(matched.Load())
				s.wlMu.Unlock()
			}(tk)
		}
		wg.Wait()

		var saveErr string
		if len(hits) > 0 {
			if err := s.store.UpsertWatchlistHits(hits); err != nil {
				saveErr = err.Error()
				log.Printf("[watchlist] upsert probe hits failed: %v", err)
			}
		}
		for pk, hosts := range probedByRuleTarget {
			var rid, tid int64
			_, _ = fmt.Sscanf(pk, "%d|%d", &rid, &tid)
			if rid > 0 {
				_ = s.store.RecordWatchlistProbed(rid, tid, hosts)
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
		log.Printf("[watchlist] probe done %q checked=%d/%d skipped=%d matched=%d", labelName, checked.Load(), len(tasks), skipped, matched.Load())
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
			ok, ev, conf := store.EvaluateWatchlistRuleWithConfidence(r, a)
			if !ok {
				continue
			}
			key := fmt.Sprintf("%d|%d|%s", r.ID, targetID, a.Host)
			if prev, seen := existing[key]; seen && prev.Suppressed {
				continue
			}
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
			// Suppress noisy push alerts on low-confidence guesses (e.g. bare hostname/port only).
			if conf == "low" {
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
