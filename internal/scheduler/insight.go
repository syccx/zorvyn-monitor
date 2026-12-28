package scheduler

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"zorvyn-monitor/internal/ai"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/notifier"
	"zorvyn-monitor/internal/plugin"
	"zorvyn-monitor/internal/store"
)

// aiConfigFromPlugin maps the saved plugin settings onto the AI client config.
func aiConfigFromPlugin(cfg plugin.Config) ai.Config {
	return ai.Config{
		BaseURL: strings.TrimSpace(cfg.AIBaseURL),
		APIKey:  strings.TrimSpace(cfg.AIAPIKey),
		Model:   strings.TrimSpace(cfg.AIModel),
	}
}

// renderInsight renders one school's summary: AI written when configured and
// reachable, rule based aggregation otherwise. The fallback never lists raw
// events one by one — it stays a per-school briefing.
func renderInsight(ctx context.Context, cfg plugin.Config, report ai.Report) string {
	aiCfg := aiConfigFromPlugin(cfg)
	if cfg.AIEnabled && aiCfg.Enabled() {
		client := ai.New(aiCfg)
		text, err := ai.Summarize(ctx, client, report, cfg.AIExtraPrompt)
		if err == nil && strings.TrimSpace(text) != "" {
			return text
		}
		log.Printf("[insight] AI 摘要失败（%s），改用规则化汇总: %v", report.School, err)
	}
	return ai.RenderFallback(report)
}

// targetStatsOf pulls the inventory counters of one target from the rollup.
func targetStatsOf(summaries map[int64]store.TargetSummary, targetID int64) ai.TargetStats {
	ts := summaries[targetID]
	return ai.TargetStats{
		TotalAssets:  ts.AssetCount,
		OnlineAssets: ts.OnlineCount,
		EdgeAssets:   ts.EdgeCount,
	}
}

// pushSchoolInsight pushes one school's summary to its channel: the target's own
// webhook when set, otherwise the global digest webhook. It reports whether a push
// actually happened (no channel configured means nothing to send).
func (s *Scheduler) pushSchoolInsight(ctx context.Context, cfg plugin.Config, target model.Target, report ai.Report) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	webhookURL := strings.TrimSpace(target.WebhookURL)
	secret := strings.TrimSpace(target.WebhookSecret)
	if webhookURL == "" {
		webhookURL = strings.TrimSpace(cfg.DigestWebhookURL)
		secret = strings.TrimSpace(cfg.DigestWebhookSecret)
	}
	if webhookURL == "" {
		return false, nil
	}
	body := renderInsight(ctx, cfg, report)
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	title := fmt.Sprintf("【Zorvyn 监控助手】%s 资产变动分析", report.School)
	if err := notifier.SendRenderedContext(ctx, webhookURL, secret, title, body); err != nil {
		return false, err
	}
	return true, nil
}

// TargetBriefing is an on-demand per-school/target inspection summary.
type TargetBriefing struct {
	TargetID    int64  `json:"target_id"`
	TargetName  string `json:"target_name"`
	RootDomain  string `json:"root_domain"`
	Window      string `json:"window"`
	EventCount  int    `json:"event_count"`
	AIUsed      bool   `json:"ai_used"`
	Content     string `json:"content"`
	GeneratedAt string `json:"generated_at"`
}

// GenerateTargetBriefing summarizes the last 7 days of activity for a single target,
// using the configured AI endpoint when available and falling back to rule aggregation.
func (s *Scheduler) GenerateTargetBriefing(parent context.Context, targetID int64) (*TargetBriefing, error) {
	target, err := s.store.GetTarget(targetID)
	if err != nil {
		return nil, store.ErrTargetNotFound
	}
	since := time.Now().AddDate(0, 0, -7)
	events, err := s.store.ListEventsSince(targetID, since, 500)
	if err != nil {
		return nil, err
	}
	summaries, err := s.store.GetTargetSummaries()
	if err != nil {
		log.Printf("[briefing] target summaries error: %v", err)
	}
	cfg := s.store.GetPluginConfig()
	windowLabel := "近 7 天"
	report := ai.BuildReport(*target, targetStatsOf(summaries, targetID), events, windowLabel)

	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()

	var content string
	aiUsed := false
	aiCfg := aiConfigFromPlugin(cfg)
	if cfg.AIEnabled && aiCfg.Enabled() {
		client := ai.New(aiCfg)
		if text, err := ai.Summarize(ctx, client, report, cfg.AIExtraPrompt); err == nil && strings.TrimSpace(text) != "" {
			content = text
			aiUsed = true
		} else if err != nil {
			log.Printf("[briefing] AI 简报失败（%s），改用规则化汇总: %v", report.School, err)
		}
	}
	if content == "" {
		content = ai.RenderFallback(report)
	}
	return &TargetBriefing{
		TargetID:    target.ID,
		TargetName:  target.Name,
		RootDomain:  target.RootDomain,
		Window:      windowLabel,
		EventCount:  len(events),
		AIUsed:      aiUsed,
		Content:     content,
		GeneratedAt: time.Now().Format("2006-01-02 15:04:05"),
	}, nil
}

// pushScanInsight is called after a scan finished: it summarizes what changed
// for that school and pushes it as a single humanized message.
func (s *Scheduler) pushScanInsight(parent context.Context, targetID int64, events []model.AssetEvent, cfg plugin.Config) {
	target, err := s.store.GetTarget(targetID)
	if err != nil {
		log.Printf("[insight] load target %d error: %v", targetID, err)
		return
	}
	filtered := notifier.FilterEvents(events, cfg.WebhookEventTypes, cfg.WebhookMinSeverity)
	if len(filtered) == 0 {
		return
	}
	summaries, err := s.store.GetTargetSummaries()
	if err != nil {
		log.Printf("[insight] target summaries error: %v", err)
	}
	report := ai.BuildReport(*target, targetStatsOf(summaries, targetID), filtered, "本次巡检")
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	pushed, err := s.pushSchoolInsight(ctx, cfg, *target, report)
	if err != nil {
		log.Printf("[insight] push error for %s: %v", target.RootDomain, err)
		return
	}
	if pushed {
		log.Printf("[insight] pushed summary for %s (%d events)", target.RootDomain, len(filtered))
	}
}

// schoolDigest is one school's slice of the daily digest.
type schoolDigest struct {
	target model.Target
	events []model.AssetEvent
}

// buildDailyDigests groups the last 24h events per school and applies the
// subscription filters. The returned bool reports that every event was filtered
// out by the subscription rules (so the push should be skipped).
func (s *Scheduler) buildDailyDigests(cfg plugin.Config, since time.Time) ([]schoolDigest, bool, error) {
	events, err := s.store.ListEventsSince(0, since, 3000)
	if err != nil {
		return nil, false, err
	}
	targets, err := s.store.ListTargets()
	if err != nil {
		return nil, false, err
	}
	byTarget := map[int64][]model.AssetEvent{}
	for _, ev := range events {
		byTarget[ev.TargetID] = append(byTarget[ev.TargetID], ev)
	}
	targetByID := map[int64]model.Target{}
	for _, t := range targets {
		targetByID[t.ID] = t
	}
	// Events of targets that were deleted meanwhile still deserve a mention.
	for id := range byTarget {
		if _, ok := targetByID[id]; !ok {
			targetByID[id] = model.Target{ID: id, Name: fmt.Sprintf("已删除目标 #%d", id)}
		}
	}

	var digests []schoolDigest
	filteredOut := 0
	for id, evs := range byTarget {
		keep := notifier.FilterEvents(evs, cfg.WebhookEventTypes, cfg.WebhookMinSeverity)
		if len(keep) == 0 {
			filteredOut += len(evs)
			continue
		}
		digests = append(digests, schoolDigest{target: targetByID[id], events: keep})
	}
	// Busiest school first: the most important summaries arrive early.
	sort.Slice(digests, func(i, j int) bool {
		if len(digests[i].events) != len(digests[j].events) {
			return len(digests[i].events) > len(digests[j].events)
		}
		return digests[i].target.Name < digests[j].target.Name
	})
	return digests, filteredOut > 0 && filteredOut == len(events), nil
}

// maxDigestSchools caps how many school summaries a single digest push sends, so a
// large fleet cannot flood the chat robot (企业微信群机器人限 20 条/分钟).
const maxDigestSchools = 18

// digestPushInterval paces the pushes so the robot rate limit is respected.
var digestPushInterval = 3200 * time.Millisecond

// sendSchoolDigests pushes one message per school.
func (s *Scheduler) sendSchoolDigests(ctx context.Context, cfg plugin.Config, digests []schoolDigest) error {
	summaries, err := s.store.GetTargetSummaries()
	if err != nil {
		log.Printf("[digest] target summaries error: %v", err)
	}
	if len(digests) > maxDigestSchools {
		log.Printf("[digest] %d 个学校有变动，本次只推送前 %d 个（聊天机器人限流）", len(digests), maxDigestSchools)
		digests = digests[:maxDigestSchools]
	}
	var firstErr error
	for i, d := range digests {
		if ctx.Err() != nil {
			if firstErr == nil {
				firstErr = ctx.Err()
			}
			break
		}
		if i > 0 && digestPushInterval > 0 {
			// Pace the pushes while honoring shutdown cancellation.
			select {
			case <-ctx.Done():
				if firstErr == nil {
					firstErr = ctx.Err()
				}
				return firstErr
			case <-time.After(digestPushInterval):
			}
		}
		report := ai.BuildReport(d.target, targetStatsOf(summaries, d.target.ID), d.events, "过去 24 小时")
		pushed, err := s.pushSchoolInsight(ctx, cfg, d.target, report)
		if err != nil {
			log.Printf("[digest] push error for %s: %v", d.target.Name, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if pushed {
			log.Printf("[digest] pushed summary for %s (%d events)", d.target.Name, len(d.events))
		}
	}
	return firstErr
}
