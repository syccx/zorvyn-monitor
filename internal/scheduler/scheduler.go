package scheduler

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/diff"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/notifier"
	"zorvyn-monitor/internal/store"
)

type ScanProgress struct {
	Percent int    `json:"percent"`
	Stage   string `json:"stage"`
}

type Scheduler struct {
	store          *store.Store
	collector      *collector.Collector
	mu             sync.Mutex
	running        map[int64]bool
	progress       map[int64]ScanProgress
	lastScans      []model.ScanSummary
	lastDigestDate string
}

func New(st *store.Store, col *collector.Collector) *Scheduler {
	return &Scheduler{
		store:     st,
		collector: col,
		running:   make(map[int64]bool),
		progress:  make(map[int64]ScanProgress),
	}
}

func (s *Scheduler) GetProgress(targetID int64) *ScanProgress {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.progress[targetID]; ok {
		return &p
	}
	return nil
}

func (s *Scheduler) setProgress(targetID int64, pct int, stage string) {
	s.mu.Lock()
	s.progress[targetID] = ScanProgress{Percent: pct, Stage: stage}
	s.mu.Unlock()
}

func (s *Scheduler) Start(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Minute)
	go func() {
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.checkDueTargets(ctx)
			}
		}
	}()
}

func (s *Scheduler) checkDueTargets(ctx context.Context) {
	s.checkDailyDigest()
	targets, err := s.store.ListTargets()
	if err != nil {
		log.Printf("[scheduler] list targets error: %v", err)
		return
	}
	now := time.Now()
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		if t.LastScanAt == nil || now.Sub(*t.LastScanAt) >= time.Duration(t.IntervalHours)*time.Hour {
			go s.RunTarget(ctx, t.ID)
		}
	}
}

func (s *Scheduler) IsRunning(targetID int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running[targetID]
}

func (s *Scheduler) RecentScans() []model.ScanSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]model.ScanSummary, len(s.lastScans))
	copy(out, s.lastScans)
	return out
}

func (s *Scheduler) RunTarget(ctx context.Context, targetID int64) error {
	s.mu.Lock()
	if s.running[targetID] {
		s.mu.Unlock()
		return nil
	}
	s.running[targetID] = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.running, targetID)
		delete(s.progress, targetID)
		s.mu.Unlock()
	}()

	s.setProgress(targetID, 15, "Stage 1/4: 12 源被动采集中...")

	target, err := s.store.GetTarget(targetID)
	if err != nil {
		return err
	}
	log.Printf("[scan] start target=%s (%s)", target.Name, target.RootDomain)

	prevAssets, err := s.store.GetAssetsByTarget(targetID)
	if err != nil {
		return err
	}

	pluginCfg := s.store.GetPluginConfig()
	hosts, pluginResults := s.collector.DiscoverSubdomains(ctx, target.RootDomain, target.ExcludeList, pluginCfg)

	var pParts []string
	for _, pr := range pluginResults {
		if pr.Error != "" {
			pParts = append(pParts, fmt.Sprintf("%s(失败)", pr.Name))
		} else {
			pParts = append(pParts, fmt.Sprintf("%s:%d", pr.Name, pr.Count))
		}
	}
	pluginSummary := strings.Join(pParts, " | ")
	log.Printf("[scan] plugins for %s => %s", target.RootDomain, pluginSummary)

	hostSet := make(map[string]struct{}, len(hosts)+len(prevAssets))
	for _, h := range hosts {
		if !strings.Contains(h, ":") {
			hostSet[h] = struct{}{}
		}
	}
	var prevPortAssets []model.Asset
	for _, a := range prevAssets {
		if strings.Contains(a.Host, ":") {
			prevPortAssets = append(prevPortAssets, a)
			if base, _, ok := strings.Cut(a.Host, ":"); ok && base != "" {
				hostSet[base] = struct{}{}
			}
		} else {
			hostSet[a.Host] = struct{}{}
		}
	}
	s.setProgress(targetID, 40, "Stage 2/4: 泛解析检测与 DNS 前缀/变体推演...")
	wildcardIPs := s.collector.DetectWildcardIPs(ctx, target.RootDomain)

	// Stage 2: Curated business prefix DNS discovery + smart permutation discovery (alterx style)
	prefixHosts := s.collector.DiscoverByCommonPrefixes(ctx, target.RootDomain, wildcardIPs)
	for _, h := range prefixHosts {
		hostSet[h] = struct{}{}
	}
	if len(prefixHosts) > 0 {
		pluginSummary += fmt.Sprintf(" | DNS前缀:%d", len(prefixHosts))
	}
	permHosts := s.collector.DiscoverByPermutations(ctx, target.RootDomain, hostSet, wildcardIPs)
	for _, h := range permHosts {
		hostSet[h] = struct{}{}
	}
	if len(permHosts) > 0 {
		pluginSummary += fmt.Sprintf(" | 变体推演:+%d", len(permHosts))
	}

	allHosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		allHosts = append(allHosts, h)
	}

	s.setProgress(targetID, 65, fmt.Sprintf("Stage 3/4: 探测 %d 个资产与 JS/SAN 递归挖掘...", len(allHosts)))
	currAssets := s.collector.ProbeHosts(ctx, targetID, allHosts, wildcardIPs)

	// Stage 3: Recursive HTML/JS + Portal Depth-2 Crawl + IP TLS/PTR Expansion
	recursiveHosts := s.collector.ExtractRecursiveSubdomains(ctx, target.RootDomain, currAssets, hostSet)
	portalHosts := s.collector.CrawlPortalDepth2(ctx, target.RootDomain, hostSet)
	ipCertHosts := s.collector.ExpandByIPCerts(ctx, target.RootDomain, currAssets, hostSet)

	extraSet := make(map[string]struct{})
	for _, h := range recursiveHosts {
		extraSet[h] = struct{}{}
	}
	for _, h := range portalHosts {
		extraSet[h] = struct{}{}
	}
	for _, h := range ipCertHosts {
		extraSet[h] = struct{}{}
	}
	if len(extraSet) > 0 {
		pluginSummary += fmt.Sprintf(" | 深度扩展:+%d(JS:%d/官网2层:%d/IP证书:%d)", len(extraSet), len(recursiveHosts), len(portalHosts), len(ipCertHosts))
		extraList := make([]string, 0, len(extraSet))
		for h := range extraSet {
			extraList = append(extraList, h)
		}
		extraAssets := s.collector.ProbeHosts(ctx, targetID, extraList, wildcardIPs)
		currAssets = append(currAssets, extraAssets...)
	}

	// Stage 4: Optional common non-standard web ports (8080/8443/8000/8888/9000) + re-probe existing port assets
	portCovered := make(map[string]bool)
	if pluginCfg.EnableExtraPorts {
		portAssets := s.collector.ProbeExtraPorts(ctx, targetID, currAssets)
		if len(portAssets) > 0 {
			pluginSummary += fmt.Sprintf(" | 非标Web端口:+%d", len(portAssets))
			for _, pa := range portAssets {
				portCovered[pa.Host] = true
			}
			currAssets = append(currAssets, portAssets...)
		}
	}
	var missingPrevPorts []model.Asset
	for _, pa := range prevPortAssets {
		if !portCovered[pa.Host] {
			missingPrevPorts = append(missingPrevPorts, pa)
		}
	}
	if len(missingPrevPorts) > 0 {
		currAssets = append(currAssets, s.collector.ProbePortAssets(ctx, targetID, missingPrevPorts)...)
	}

	// Deduplicate currAssets by Host before Diff & DB persistence
	deduped := make([]model.Asset, 0, len(currAssets))
	seenAsset := make(map[string]int, len(currAssets))
	for _, a := range currAssets {
		if idx, ok := seenAsset[a.Host]; ok {
			if a.Online && !deduped[idx].Online {
				deduped[idx] = a
			}
			continue
		}
		seenAsset[a.Host] = len(deduped)
		deduped = append(deduped, a)
	}
	currAssets = deduped

	s.setProgress(targetID, 90, "Stage 4/4: 智能降噪 Diff 与持久化入库...")
	events := diff.Compare(targetID, prevAssets, currAssets)

	now := time.Now()
	if err := s.store.SaveScanBatch(targetID, currAssets, events, now); err != nil {
		log.Printf("[scan] save batch error for %s: %v", target.RootDomain, err)
	}

	if len(events) > 0 && target.WebhookURL != "" {
		if err := notifier.SendWebhook(target.WebhookURL, *target, events); err != nil {
			log.Printf("[scan] webhook error for %s: %v", target.RootDomain, err)
		}
	}

	summary := model.ScanSummary{
		TargetID:      targetID,
		RootDomain:    target.RootDomain,
		HostsFound:    len(currAssets),
		EventsCount:   len(events),
		PluginSummary: pluginSummary,
		FinishedAt:    now.Format("15:04:05"),
	}
	s.mu.Lock()
	s.lastScans = append([]model.ScanSummary{summary}, s.lastScans...)
	if len(s.lastScans) > 20 {
		s.lastScans = s.lastScans[:20]
	}
	s.mu.Unlock()

	log.Printf("[scan] done target=%s hosts=%d events=%d", target.RootDomain, len(currAssets), len(events))

	if pluginCfg.AutoScreenshot {
		go s.autoCaptureSnapshots(targetID, events)
	}
	return nil
}

// autoCaptureSnapshots asynchronously captures screenshots for starred, changed, or high-score edge online assets (capped at 25 per scan).
func (s *Scheduler) autoCaptureSnapshots(targetID int64, events []model.AssetEvent) {
	assets, err := s.store.GetAssetsByTarget(targetID)
	if err != nil || len(assets) == 0 {
		return
	}
	changedHosts := make(map[string]bool)
	for _, ev := range events {
		if ev.EventType == model.EventNewAsset || ev.EventType == model.EventTitleChange || ev.EventType == model.EventDOMChange || ev.EventType == model.EventAssetOnline {
			changedHosts[ev.Host] = true
		}
	}

	var queue []model.Asset
	for i := range assets {
		a := &assets[i]
		if !a.Online || a.Ignored {
			continue
		}
		collector.ClassifyEdgeAsset(a)
		needShot := a.Screenshot == "" && (a.Starred || (a.AssetTier == "edge" && a.EdgeScore >= 40) || changedHosts[a.Host])
		refreshShot := a.Screenshot != "" && changedHosts[a.Host] && (a.Starred || a.AssetTier == "edge")
		if needShot || refreshShot {
			queue = append(queue, *a)
			if len(queue) >= 25 {
				break
			}
		}
	}
	if len(queue) == 0 {
		return
	}

	log.Printf("[screenshot] auto capturing %d priority assets for target %d...", len(queue), targetID)
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, item := range queue {
		wg.Add(1)
		go func(a model.Asset) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			scheme := a.Scheme
			if scheme == "" {
				scheme = "https"
			}
			ctx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
			defer cancel()
			if shotPath, err := collector.CaptureScreenshot(ctx, scheme+"://"+a.Host, "screenshots", a.Host); err == nil {
				_ = s.store.UpdateAssetScreenshotByHost(targetID, a.Host, shotPath)
			}
		}(item)
	}
	wg.Wait()
	log.Printf("[screenshot] auto capture done for target %d", targetID)
}

func (s *Scheduler) checkDailyDigest() {
	cfg := s.store.GetPluginConfig()
	if cfg.DigestWebhookURL == "" || cfg.DailyDigestHour < 0 || cfg.DailyDigestHour > 23 {
		return
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	if now.Hour() != cfg.DailyDigestHour || s.lastDigestDate == today {
		return
	}
	s.lastDigestDate = today
	if err := s.SendDailyDigestNow(); err != nil {
		log.Printf("[digest] send error: %v", err)
	}
}

// SendDailyDigestNow summarizes all events from the last 24h and pushes to the configured DigestWebhookURL.
func (s *Scheduler) SendDailyDigestNow() error {
	cfg := s.store.GetPluginConfig()
	if strings.TrimSpace(cfg.DigestWebhookURL) == "" {
		return fmt.Errorf("未配置每日日报 Webhook 地址")
	}
	allEvents, err := s.store.ListEvents(0, 200)
	if err != nil {
		return err
	}
	cutoff := time.Now().Add(-24 * time.Hour)
	var recent []model.AssetEvent
	for _, ev := range allEvents {
		if ev.CreatedAt.After(cutoff) {
			recent = append(recent, ev)
		}
	}
	if len(recent) == 0 {
		recent = []model.AssetEvent{{
			EventType: "DAILY_DIGEST",
			Host:      "ALL",
			Summary:   "过去 24 小时所有授权监控目标无新增资产或异常变动。",
			CreatedAt: time.Now(),
		}}
	}
	digestTarget := model.Target{
		Name:       "每日资产变动汇总日报",
		RootDomain: time.Now().Format("2006-01-02"),
	}
	return notifier.SendWebhook(cfg.DigestWebhookURL, digestTarget, recent)
}
