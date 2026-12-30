package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/ai"
	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/diff"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/notifier"
	"zorvyn-monitor/internal/plugin"
	"zorvyn-monitor/internal/store"
)

type ScanProgress struct {
	Percent int    `json:"percent"`
	Stage   string `json:"stage"`
}

// ErrScanAlreadyRunning is returned by TriggerScan when the target is already being scanned.
var ErrScanAlreadyRunning = errors.New("该目标正在巡检中，请勿重复触发")

const maxConcurrentScans = 3

type Scheduler struct {
	store             *store.Store
	collector         *collector.Collector
	mu                sync.Mutex
	running           map[int64]bool
	cancels           map[int64]context.CancelFunc
	progress          map[int64]ScanProgress
	scanSem           chan struct{}
	lastScans         []model.ScanSummary
	lastDigestDate    string
	lastRetentionDate string
	rootCtx           context.Context
	stopping          bool
	wg                sync.WaitGroup
	// flapRounds counts consecutive rounds in which a previously healthy business asset
	// returned a gateway-noise state (proxy_default / unconfigured / soft_404). Key is
	// targetID + "|" + host; bounded in memory, used only to debounce transient flaps.
	flapRounds map[string]int
	wlMu       sync.Mutex
	wlStatus   WatchlistProbeStatus
	wlCancel   context.CancelFunc
}

const (
	maxRecentScans    = 30
	recentScansDBKey  = "recent_scan_runs_json"
)

func New(st *store.Store, col *collector.Collector) *Scheduler {
	s := &Scheduler{
		store:      st,
		collector:  col,
		running:    make(map[int64]bool),
		cancels:    make(map[int64]context.CancelFunc),
		progress:   make(map[int64]ScanProgress),
		scanSem:    make(chan struct{}, maxConcurrentScans),
		flapRounds: make(map[string]int),
	}
	if st != nil {
		if raw := strings.TrimSpace(st.GetSetting(recentScansDBKey)); raw != "" {
			var loaded []model.ScanSummary
			if err := json.Unmarshal([]byte(raw), &loaded); err == nil {
				if len(loaded) > maxRecentScans {
					loaded = loaded[:maxRecentScans]
				}
				s.lastScans = loaded
			}
		}
	}
	return s
}

// CancelTarget cancels any active or queued scan for targetID.
func (s *Scheduler) CancelTarget(targetID int64) {
	s.mu.Lock()
	cancel := s.cancels[targetID]
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// PurgeTargetState removes in-memory flap tracking state belonging to a deleted target.
func (s *Scheduler) PurgeTargetState(targetID int64) {
	prefix := fmt.Sprintf("%d|", targetID)
	s.mu.Lock()
	for k := range s.flapRounds {
		if strings.HasPrefix(k, prefix) {
			delete(s.flapRounds, k)
		}
	}
	s.mu.Unlock()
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

// Start sets the lifecycle context for background and API-triggered scans and starts
// the periodic scheduler loop. Pass a cancelable context and cancel it on shutdown.
func (s *Scheduler) Start(ctx context.Context) {
	s.mu.Lock()
	s.rootCtx = ctx
	s.mu.Unlock()
	ticker := time.NewTicker(1 * time.Minute)
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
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

// Shutdown waits up to timeout for the scheduler loop and in-flight scans to finish.
// Cancel the context passed to Start first to signal scans to stop early.
func (s *Scheduler) Shutdown(timeout time.Duration) {
	s.mu.Lock()
	s.stopping = true
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		log.Printf("[scheduler] shutdown wait timed out after %s; %d scan(s) still running", timeout, s.RunningCount())
	}
}

// RunningCount returns the number of targets currently scanning.
func (s *Scheduler) RunningCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.running)
}

// TriggerScan atomically reserves and starts a background scan for targetID under the
// scheduler's lifecycle context. Returns ErrScanAlreadyRunning if already in progress.
func (s *Scheduler) TriggerScan(targetID int64) error {
	s.mu.Lock()
	if s.stopping {
		s.mu.Unlock()
		return context.Canceled
	}
	if s.running[targetID] {
		s.mu.Unlock()
		return ErrScanAlreadyRunning
	}
	ctx := s.rootCtx
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		s.mu.Unlock()
		return ctx.Err()
	}
	s.running[targetID] = true
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		if err := s.runTargetReserved(ctx, targetID); err != nil && !errors.Is(err, context.Canceled) {
			log.Printf("[scan] manual scan failed target=%d: %v", targetID, err)
		}
	}()
	return nil
}

func (s *Scheduler) checkDueTargets(ctx context.Context) {
	s.checkDailyDigest(ctx)
	s.checkDailyRetention(ctx)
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
		interval := t.IntervalHours
		if interval <= 0 {
			interval = 24
		}
		if t.LastScanAt == nil || now.Sub(*t.LastScanAt) >= time.Duration(interval)*time.Hour {
			_ = s.TriggerScan(t.ID)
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
		return ErrScanAlreadyRunning
	}
	s.running[targetID] = true
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	return s.runTargetReserved(ctx, targetID)
}

// runTargetReserved executes a scan for a target whose running[targetID] slot is already true.
// It always clears the running/progress/cancels entries on return.
func (s *Scheduler) runTargetReserved(parentCtx context.Context, targetID int64) (retErr error) {
	ctx, cancel := context.WithCancel(parentCtx)
	s.mu.Lock()
	s.cancels[targetID] = cancel
	s.mu.Unlock()

	scanStarted := time.Now()
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[scan] panic recovered target=%d: %v\n%s", targetID, r, debug.Stack())
			retErr = fmt.Errorf("scan panic: %v", r)
		}
		cancel()
		s.mu.Lock()
		delete(s.cancels, targetID)
		delete(s.running, targetID)
		delete(s.progress, targetID)
		s.mu.Unlock()
	}()

	// Global concurrency queue: limit simultaneous scans to avoid exhausting sockets/CPU.
	if s.scanSem != nil {
		select {
		case s.scanSem <- struct{}{}:
		default:
			s.setProgress(targetID, 5, "排队等待并发巡检槽位...")
			select {
			case s.scanSem <- struct{}{}:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		defer func() { <-s.scanSem }()
	}

	s.setProgress(targetID, 15, "Stage 1/4: 被动源与历史采集中...")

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
	// Per-scan collector copy: never mutate shared c fields (avoids cross-scan data races).
	col := s.collector.ForConfig(pluginCfg)
	dr := col.DiscoverDetailed(ctx, target.RootDomain, target.ExcludeList, pluginCfg)

	// Source attribution tracker: host -> set of discovery channels
	sourcesByHost := map[string]map[string]bool{}
	prevSourcesByHost := map[string]string{}
	addSource := func(host, src string) {
		if host == "" || src == "" {
			return
		}
		if sourcesByHost[host] == nil {
			sourcesByHost[host] = map[string]bool{}
		}
		sourcesByHost[host][src] = true
	}
	for h, srcs := range dr.HostSources {
		for _, sName := range srcs {
			addSource(h, sName)
		}
	}

	var pParts []string
	for _, pr := range dr.Results {
		if pr.Partial {
			pParts = append(pParts, fmt.Sprintf("%s:%d(部分:%s)", pr.Name, pr.Count, shortRunes(pr.Error, 16)))
		} else if pr.Error != "" {
			pParts = append(pParts, fmt.Sprintf("%s(失败:%s)", pr.Name, shortRunes(pr.Error, 16)))
		} else {
			pParts = append(pParts, fmt.Sprintf("%s:%d", pr.Name, pr.Count))
		}
	}
	pluginSummary := strings.Join(pParts, " | ")
	log.Printf("[scan] plugins for %s => %s", target.RootDomain, pluginSummary)

	excluded := func(h string) bool {
		return collector.IsExcluded(h, target.ExcludeList)
	}

	hostSet := make(map[string]struct{}, len(dr.Hosts)+len(prevAssets))
	portDiscoverSet := make(map[string]struct{})
	for _, h := range dr.Hosts {
		if excluded(h) {
			continue
		}
		hostSet[h] = struct{}{}
	}
	for _, hp := range dr.PortHosts {
		if excluded(hp) {
			continue
		}
		_, port, _ := strings.Cut(hp, ":")
		if port == "80" || port == "443" {
			if baseHost, _, ok := strings.Cut(hp, ":"); ok && baseHost != "" && !excluded(baseHost) {
				// Normalize host:80/443 into base bare host for regular 80/443 probing
				hostSet[baseHost] = struct{}{}
				for _, src := range dr.HostSources[baseHost] {
					addSource(baseHost, src)
				}
			}
			continue
		}
		portDiscoverSet[hp] = struct{}{}
	}
	scanSeq := s.store.GetScanSeq(targetID)
	var prevPortAssets []model.Asset
	dormantThreshold := pluginCfg.DormantAfterMisses
	if dormantThreshold <= 0 {
		dormantThreshold = 6
	}
	skippedDormantCount := 0
	skippedDormantSet := make(map[string]bool)
	// Historical sources fallback (only added if host wasn't rediscovered by any live channel)
	for _, a := range prevAssets {
		if a.Sources != "" {
			prevSourcesByHost[a.Host] = a.Sources
		}
		if excluded(a.Host) {
			continue
		}
		// Dormant offline assets are re-probed only once every 6 scans to avoid wasting time.
		isDormant := (a.Dormant || a.MissCount >= dormantThreshold) && !a.Online && !a.Starred
		if isDormant && scanSeq%dormantAfterCycle(6) != 0 {
			skippedDormantCount++ // Leave existing row untouched in DB (not included in upsert batch)
			skippedDormantSet[strings.ToLower(a.Host)] = true
			continue
		}
		if a.Dormant {
			a.Dormant = false
		}
		if strings.Contains(a.Host, ":") {
			prevPortAssets = append(prevPortAssets, a)
			if base, _, ok := strings.Cut(a.Host, ":"); ok && base != "" {
				hostSet[base] = struct{}{}
			}
		} else {
			hostSet[a.Host] = struct{}{}
		}
	}
	if skippedDormantCount > 0 {
		pluginSummary += fmt.Sprintf(" | 休眠跳过:%d", skippedDormantCount)
	}
	// Cross-scan candidate feedback: carry forward bare candidate hostnames observed in
	// previous scans (persisted in seen_hosts) so a passive source flapping/missing in this
	// round does not silently drop a real business asset out of pass-1 probing (which
	// otherwise makes R2 CB recall lower than R1). Wildcard zones, exclusions, discovery
	// noise labels and pre-persist filtering still apply normally.
	{
		rootLower := strings.ToLower(target.RootDomain)
		rootSuffix := "." + rootLower
		if knownSeen, err := s.store.GetSeenHosts(targetID); err == nil {
			fedBack := 0
			for h := range knownSeen {
				h = strings.ToLower(strings.TrimSpace(h))
				if h == "" || strings.Contains(h, ":") || skippedDormantSet[h] || excluded(h) || collector.IsDiscoveryNoiseHost(h, target.RootDomain) {
					continue
				}
				if h != rootLower && !strings.HasSuffix(h, rootSuffix) {
					continue
				}
				if _, ok := hostSet[h]; !ok {
					hostSet[h] = struct{}{}
					addSource(h, "历史候选")
					fedBack++
				}
			}
			if fedBack > 0 {
				pluginSummary += fmt.Sprintf(" | 历史候选回补:%d", fedBack)
			}
		}
	}

	s.setProgress(targetID, 40, "Stage 2/4: 泛解析检测与 DNS 前缀/反查/变体推演...")
	wc := col.BuildWildcardSet(ctx, target.RootDomain)

	// Drop WebVPN external mappings / random session tokens inherited from historical DB rows
	// so they are never re-probed (their existing rows are simply left untouched).
	for h := range hostSet {
		if collector.IsDiscoveryNoiseHost(h, target.RootDomain) {
			delete(hostSet, h)
		}
	}

	// Stage 2a: Curated business prefix DNS discovery runs FIRST so shared gateway IPs
	// uncovered by prefixes (e.g. ehall/authserver on 203.0.96.26) are already present in
	// hostSet and feed reverse-IP lookups, which in turn feed permutations.
	prefixHosts := col.DiscoverByCommonPrefixes(ctx, target.RootDomain, wc)
	prefixNew := 0
	for _, h := range prefixHosts {
		if excluded(h) {
			continue
		}
		addSource(h, "DNS前缀")
		if _, ok := hostSet[h]; !ok {
			prefixNew++
		}
		hostSet[h] = struct{}{}
	}
	if len(prefixHosts) > 0 {
		pluginSummary += fmt.Sprintf(" | DNS前缀:%d(新%d)", len(prefixHosts), prefixNew)
	}

	// Stage 2b: Reverse-IP enrichment on shared non-wildcard campus gateways.
	revSeed := make([]string, 0, len(hostSet))
	for h := range hostSet {
		revSeed = append(revSeed, h)
	}
	sort.Strings(revSeed)
	revHosts := col.DiscoverByReverseIP(ctx, target.RootDomain, revSeed, hostSet, wc, pluginCfg.SourceProxy)
	if len(revHosts) > 0 {
		revNew := 0
		for _, h := range revHosts {
			if excluded(h) {
				continue
			}
			addSource(h, "IP反查")
			if _, ok := hostSet[h]; !ok {
				revNew++
			}
			hostSet[h] = struct{}{}
		}
		if revNew > 0 {
			pluginSummary += fmt.Sprintf(" | IP反查:+%d", revNew)
		}
	}

	// Stage 2c: Smart permutation + nested-zone prefix discovery (alterx style)
	permHosts := col.DiscoverByPermutations(ctx, target.RootDomain, hostSet, wc)
	for _, h := range permHosts {
		if excluded(h) {
			continue
		}
		addSource(h, "变体推演")
		hostSet[h] = struct{}{}
	}
	if len(permHosts) > 0 {
		pluginSummary += fmt.Sprintf(" | 变体推演:+%d", len(permHosts))
	}
	nestedHosts := col.DiscoverByNestedPrefixes(ctx, target.RootDomain, hostSet, wc)
	if len(nestedHosts) > 0 {
		nNew := 0
		for _, h := range nestedHosts {
			if excluded(h) {
				continue
			}
			addSource(h, "嵌套前缀")
			if _, ok := hostSet[h]; !ok {
				nNew++
			}
			hostSet[h] = struct{}{}
		}
		if nNew > 0 {
			pluginSummary += fmt.Sprintf(" | 嵌套前缀:+%d", nNew)
		}
	}
	// Mark any host that was ONLY in prevAssets (not rediscovered live) with 历史
	for h := range hostSet {
		if len(sourcesByHost[h]) == 0 {
			addSource(h, "历史")
		}
	}

	allHosts := make([]string, 0, len(hostSet))
	for h := range hostSet {
		allHosts = append(allHosts, h)
	}
	sort.Strings(allHosts)

	s.setProgress(targetID, 65, fmt.Sprintf("Stage 3/4: 探测 %d 个资产与 JS/SAN 递归挖掘...", len(allHosts)))
	// Detect nested wildcard zones (e.g. "*.tsgvpn2.example.edu.cn") before probing
	if zones := wc.Detect(ctx, allHosts); zones > 0 {
		pluginSummary += fmt.Sprintf(" | 泛解析区:%d", zones)
	}
	prevBareHint := make(map[string]model.Asset, len(prevAssets))
	for _, pa := range prevAssets {
		if !strings.Contains(pa.Host, ":") {
			prevBareHint[pa.Host] = pa
		}
	}
	currAssets := col.ProbeHosts(ctx, targetID, allHosts, wc, prevBareHint)

	// Stage 3: Recursive HTML/JS + Portal Depth-2 Crawl + IP TLS/PTR Expansion (run concurrently!)
	type deepRes struct {
		kind  string
		hosts []string
	}
	deepCh := make(chan deepRes, 3)
	var dwg sync.WaitGroup
	dwg.Add(3)
	go func() {
		defer dwg.Done()
		deepCh <- deepRes{"JS/SAN", col.ExtractRecursiveSubdomains(ctx, target.RootDomain, currAssets, hostSet, target.ExcludeList)}
	}()
	go func() {
		defer dwg.Done()
		deepCh <- deepRes{"官网2层", col.ExtractCrawlPortal(ctx, target.RootDomain, hostSet, target.ExcludeList, currAssets)}
	}()
	go func() {
		defer dwg.Done()
		deepCh <- deepRes{"IP证书", col.ExpandByIPCerts(ctx, target.RootDomain, currAssets, hostSet, target.ExcludeList)}
	}()
	dwg.Wait()
	close(deepCh)

	extraSet := make(map[string]struct{})
	extraCounts := map[string]int{}
	for dr := range deepCh {
		extraCounts[dr.kind] = len(dr.hosts)
		for _, h := range dr.hosts {
			if excluded(h) {
				continue
			}
			addSource(h, dr.kind)
			extraSet[h] = struct{}{}
		}
	}
	if len(extraSet) > 0 {
		pluginSummary += fmt.Sprintf(" | 深度扩展:+%d(JS/SAN:%d/官网:%d/证书:%d)", len(extraSet), extraCounts["JS/SAN"], extraCounts["官网2层"], extraCounts["IP证书"])
		extraList := make([]string, 0, len(extraSet))
		for h := range extraSet {
			extraList = append(extraList, h)
		}
		sort.Strings(extraList)
		if zones := wc.Detect(ctx, extraList); zones > 0 {
			pluginSummary += fmt.Sprintf(" | 泛解析区:%d", zones)
		}
		extraAssets := col.ProbeHosts(ctx, targetID, extraList, wc, prevBareHint)
		currAssets = append(currAssets, extraAssets...)
	}

	// Stage 4: Optional non-standard web ports (IP-dedup TCP precheck + prioritized hosts) + re-probe existing port assets
	portCovered := make(map[string]bool)
	portTriedSet := make(map[string]bool)
	learnedExtraPorts := ""
	if !pluginCfg.DisablePortHistory {
		learnedExtraPorts = learnHistoricalPorts(prevPortAssets)
	}
	if pluginCfg.EnableExtraPorts {
		portAssets := col.ProbeExtraPortsWithSeen(ctx, targetID, currAssets, portTriedSet, learnedExtraPorts)
		if len(portAssets) > 0 {
			pluginSummary += fmt.Sprintf(" | 非标Web端口:+%d", len(portAssets))
			for _, pa := range portAssets {
				portCovered[pa.Host] = true
				addSource(pa.Host, "端口扫描")
			}
			currAssets = append(currAssets, portAssets...)
		}
	}
	if pluginCfg.EnableBannerProbe {
		bannerAssets := col.ProbeBanners(ctx, targetID, currAssets, 100)
		if len(bannerAssets) > 0 {
			pluginSummary += fmt.Sprintf(" | 非Web服务Banner:+%d", len(bannerAssets))
			for _, ba := range bannerAssets {
				portCovered[ba.Host] = true
				addSource(ba.Host, "Banner探测")
			}
			currAssets = append(currAssets, bannerAssets...)
		}
	}
	// Re-probe all previously known custom-port assets not already covered (now deterministic and includes banner ports)
	var missingPrevPorts []model.Asset
	for _, pa := range prevPortAssets {
		if portCovered[pa.Host] || excluded(pa.Host) {
			continue
		}
		_, port, ok := strings.Cut(pa.Host, ":")
		if ok && collector.IsBannerPort(port) && !pluginCfg.EnableBannerProbe && pa.ServiceState != model.ServiceStateBanner {
			continue
		}
		if pa.Dormant || (pa.MissCount >= dormantThreshold && !pa.Online && !pa.Starred && scanSeq%6 != 0) {
			continue
		}
		missingPrevPorts = append(missingPrevPorts, pa)
	}
	if len(missingPrevPorts) > 0 {
		sort.Slice(missingPrevPorts, func(i, j int) bool { return missingPrevPorts[i].Host < missingPrevPorts[j].Host })
		// Cap re-probes per scan to protect scan duration (sorted by priority: online/starred first)
		const maxPrevPortReprobe = 500
		if len(missingPrevPorts) > maxPrevPortReprobe {
			missingPrevPorts = prioritizePortSlice(missingPrevPorts, maxPrevPortReprobe)
		}
		reprobed := col.ProbePortAssets(ctx, targetID, missingPrevPorts)
		for _, pa := range reprobed {
			portCovered[pa.Host] = true
			if prevSrc := prevSourcesByHost[pa.Host]; prevSrc != "" {
				for _, sName := range strings.Split(prevSrc, ",") {
					addSource(pa.Host, strings.TrimSpace(sName))
				}
			}
		}
		currAssets = append(currAssets, reprobed...)
	}
	// Probe non-standard host:port targets discovered directly from FOFA/Hunter/Quake.
	// Filter out default web ports (80/443) so they merge naturally into base host assets.
	portDiscLimit := pluginCfg.PortDiscoveryLimit
	if portDiscLimit <= 0 {
		portDiscLimit = 500
	}
	hpKeys := make([]string, 0, len(portDiscoverSet))
	for hp := range portDiscoverSet {
		hpKeys = append(hpKeys, hp)
	}
	sort.Strings(hpKeys)
	if len(hpKeys) > portDiscLimit {
		hpKeys = hpKeys[:portDiscLimit]
	}
	var discoveredPorts []model.Asset
	for _, hp := range hpKeys {
		if portCovered[hp] {
			continue
		}
		discoveredPorts = append(discoveredPorts, model.Asset{TargetID: targetID, Host: hp})
	}
	if len(discoveredPorts) > 0 {
		portFound := col.ProbePortAssets(ctx, targetID, discoveredPorts)
		if len(portFound) > 0 {
			pluginSummary += fmt.Sprintf(" | 测绘非标端口:+%d", len(portFound))
			for _, pa := range portFound {
				portCovered[pa.Host] = true
				addSource(pa.Host, "测绘端口")
				if bh, _, ok := strings.Cut(pa.Host, ":"); ok {
					for src := range sourcesByHost[bh] {
						addSource(pa.Host, src)
					}
				}
			}
			currAssets = append(currAssets, portFound...)
		}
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
	for i := range currAssets {
		a := &currAssets[i]
		srcs := make([]string, 0, len(sourcesByHost[a.Host]))
		for sName := range sourcesByHost[a.Host] {
			srcs = append(srcs, sName)
		}
		if len(srcs) == 0 {
			srcs = append(srcs, "端口探测")
		}
		sort.Strings(srcs)
		a.Sources = strings.Join(srcs, ",")
	}

	s.setProgress(targetID, 88, "Stage 4/4: 代理基线对照与边缘精准分类...")
	// Proxy baseline probing marks ProxyDefault states before classification & diff
	col.ApplyGatewayBaselines(ctx, currAssets, prevAssets)
	collector.ClassifyEdgeAssets(currAssets)

	// Pre-persist precision filter:
	// 1. Wildcard rows are never inserted as ledger assets (existing DB rows with the same host are
	//    muted to wildcard inside SaveScanBatch); they are still passed to buildWildcardZoneEvents.
	// 2. Brand-new hosts that are NOT effective business services (and not intranet_published, a
	//    distinct KPI category) are NOT written to the DB: storing proxy_default / soft_404 / block /
	//    unconfigured / offline NXDOMAIN / dead port rows bloats the ledger and causes them to be
	//    re-probed forever and flap later. Existing tracked non-wildcard rows are always kept so
	//    debounce/offline recovery semantics remain intact.
	prevByHost := make(map[string]model.Asset, len(prevAssets))
	for _, pa := range prevAssets {
		prevByHost[pa.Host] = pa
	}
	// Snapshot ALL probed/discovered candidate names BEFORE pre-persist filtering drops
	// non-effective rows: seen_hosts records what we have already looked at so a later
	// round where a flapping passive source or relaxed filter suddenly admits one of
	// these names does NOT fire a false "NEW_ASSET" backfill alert.
	seenSnapshotSet := make(map[string]bool, len(hostSet)+len(currAssets)+len(prevAssets))
	addSeenCandidate := func(h string) {
		if h == "" || excluded(h) {
			return
		}
		seenSnapshotSet[h] = true
		// Port tasks discovered/tried in Round 1 also mark their bare hostname as seen so
		// later rounds cannot emit backfill NEW_ASSET on the base domain of an attempted port.
		if idx := strings.LastIndexByte(h, ':'); idx > 0 {
			if b := h[:idx]; b != "" && !excluded(b) {
				seenSnapshotSet[b] = true
			}
		}
	}
	for h := range hostSet {
		addSeenCandidate(h)
	}
	for h := range portDiscoverSet {
		addSeenCandidate(h)
	}
	for h := range portTriedSet {
		addSeenCandidate(h)
	}
	for _, a := range currAssets {
		if a.Host != "" && a.WildcardZone == "" {
			seenSnapshotSet[a.Host] = true
		}
	}
	for _, a := range prevAssets {
		if a.Host != "" {
			seenSnapshotSet[a.Host] = true
		}
	}
	keptAssets := make([]model.Asset, 0, len(currAssets))
	suppressedRows := 0
	for i := range currAssets {
		a := &currAssets[i]
		if a.WildcardZone != "" || a.ServiceState == model.ServiceStateWildcard {
			a.ServiceState = model.ServiceStateWildcard
			a.EffectiveOnline = false
			keptAssets = append(keptAssets, *a) // SaveScanBatch mutes existing rows & skips inserting
			continue
		}
		prev, tracked := prevByHost[a.Host]
		isTrackedNormal := tracked && prev.ServiceState != model.ServiceStateWildcard
		if !isTrackedNormal {
			if collector.IsDiscoveryNoiseHost(a.Host, target.RootDomain) {
				suppressedRows++
				continue
			}
			st := a.ServiceState
			if !a.EffectiveOnline && st != model.ServiceStateIntranetPublished {
				suppressedRows++
				continue
			}
		}
		keptAssets = append(keptAssets, *a)
	}
	if suppressedRows > 0 {
		pluginSummary += fmt.Sprintf(" | 入库降噪:%d", suppressedRows)
	}
	currAssets = keptAssets

	s.setProgress(targetID, 94, "Stage 4/4: 智能降噪 Diff 与持久化入库...")
	// 首次扫描仅建立资产基线，不生成资产变动事件；后续巡检才执行 Diff 告警。
	isFirstScan := target.LastScanAt == nil
	var events []model.AssetEvent
	var retestHosts []string
	var wlHits []store.WatchlistHitRecord
	if !isFirstScan {
		// Debounce single-round gateway-noise state flaps on previously effective business
		// assets BEFORE diffing so neither fake STATUS_CHANGE/TITLE_CHANGE events nor DB
		// service_state/effective_online flapping occur (keeps good baseline 1 extra round;
		// accepts persistent changes on the 2nd consecutive noisy round).
		currAssets = s.applyServiceFlapGuard(targetID, prevAssets, currAssets)
		events = diff.Compare(targetID, prevAssets, currAssets)
		knownSeen, _ := s.store.GetSeenHosts(targetID)
		if knownSeen == nil {
			knownSeen = make(map[string]bool)
		}
		for h := range prevByHost {
			knownSeen[h] = true
		}
		events = diff.FilterPreviouslySeenEvents(events, knownSeen)
		// Auto-retest closed loop: substantive changes on tested_safe assets flip them to retest.
		const retestNote = "【已测资产变更·已自动标为待复测】"
		retestSet := make(map[string]struct{})
		for i := range events {
			ev := &events[i]
			switch ev.EventType {
			case model.EventTitleChange, model.EventDOMChange, model.EventStatusChange, model.EventAssetOnline, model.EventExposureRisk:
			default:
				continue
			}
			if prev, ok := prevByHost[ev.Host]; ok && prev.TestStatus == "tested_safe" {
				retestSet[ev.Host] = struct{}{}
				if !strings.Contains(ev.Summary, retestNote) {
					ev.Summary = strings.TrimSpace(ev.Summary) + " " + retestNote
				}
			}
		}
		if len(retestSet) > 0 {
			retestHosts = make([]string, 0, len(retestSet))
			for h := range retestSet {
				retestHosts = append(retestHosts, h)
			}
		}
		// Wildcard DNS zones are reported only on subsequent inspection rounds (never on
		// the first baseline scan, where every zone would look like a "new" finding).
		events = append(events, s.buildWildcardZoneEvents(targetID, currAssets)...)
		wlEvents, newWlHits := s.evaluateWatchlistForScan(targetID, currAssets)
		if len(wlEvents) > 0 {
			events = append(events, wlEvents...)
		}
		wlHits = newWlHits
	}

	// Mark dormant state on consecutive unresolved assets so future scans re-probe them less frequently.
	for i := range currAssets {
		c := &currAssets[i]
		if strings.Contains(c.Host, ":") {
			continue
		}
		if aAssetMissed(c) && c.MissCount >= dormantThreshold {
			c.Dormant = true
		} else if c.Online || c.IPs != "" {
			c.Dormant = false
		}
	}

	if ctx.Err() != nil {
		// Scan was cancelled mid-flight (e.g. shutdown): abort without persisting partial
		// results, which would falsely mark unprobed hosts offline or bump miss counters.
		log.Printf("[scan] aborted before persistence for %s (%v)", target.RootDomain, ctx.Err())
		return ctx.Err()
	}
	now := time.Now()
	if err := s.store.SaveScanBatch(targetID, currAssets, events, now); err != nil {
		log.Printf("[scan] save batch error for %s: %v", target.RootDomain, err)
		return err
	}
	if len(wlHits) > 0 {
		if err := s.store.UpsertWatchlistHits(wlHits); err != nil {
			log.Printf("[watchlist] save scan hits error for %s: %v", target.RootDomain, err)
		}
	}
	if len(retestHosts) > 0 {
		if flipped, err := s.store.MarkHostsRetest(targetID, retestHosts); err != nil {
			log.Printf("[scan] mark retest error for %s: %v", target.RootDomain, err)
		} else if flipped > 0 {
			log.Printf("[scan] 已将 %d 个发生变更的「已测·无漏洞」资产自动标为待复测 (%s)", flipped, target.RootDomain)
		}
	}
	seenSlice := make([]string, 0, len(seenSnapshotSet))
	for h := range seenSnapshotSet {
		seenSlice = append(seenSlice, h)
	}
	if err := s.store.MarkHostsSeen(targetID, seenSlice, now); err != nil {
		log.Printf("[scan] mark seen hosts error for %s: %v", target.RootDomain, err)
	}
	// Auto-clean stale offline non-starred assets after N days if configured (runs post-upsert
	// so cutoff is evaluated against authoritative DB first_seen_at / last_resolved_at).
	if pluginCfg.OfflineCleanupDays > 0 && !isFirstScan {
		if cleaned, err := s.store.CleanupOfflineAssets(targetID, pluginCfg.OfflineCleanupDays); err == nil && cleaned > 0 {
			log.Printf("[scan] auto-cleaned %d stale offline assets for %s", cleaned, target.RootDomain)
		}
	}

	if len(events) > 0 {
		quietDeferred := isInQuietHours(pluginCfg, now) && !hasCriticalEvent(events)
		if quietDeferred {
			log.Printf("[notify] 处于免打扰时段 (%02d:00-%02d:00)，%s 的 %d 条非高危变动已延迟至每日简报", pluginCfg.QuietHoursStart, pluginCfg.QuietHoursEnd, target.RootDomain, len(events))
		} else if pluginCfg.AIScanSummary {
			// After the scan the school gets one humanized summary (AI written when configured,
			// rule based otherwise) instead of a flat list of raw events.
			// Use parentCtx (scheduler lifecycle) so defer cancel() of this scan does not abort it.
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				s.pushScanInsight(parentCtx, targetID, events, pluginCfg)
			}()
		} else if target.WebhookURL != "" {
			notifyEvents := notifier.FilterEvents(events, pluginCfg.WebhookEventTypes, pluginCfg.WebhookMinSeverity)
			if len(notifyEvents) > 0 {
				if err := notifier.SendWebhookWithOptions(target.WebhookURL, target.WebhookSecret, *target, notifyEvents); err != nil {
					log.Printf("[scan] webhook error for %s: %v", target.RootDomain, err)
				}
			}
		}
	}

	summary := model.ScanSummary{
		TargetID:       targetID,
		RootDomain:     target.RootDomain,
		HostsFound:     len(currAssets),
		EventsCount:    len(events),
		PluginSummary:  pluginSummary,
		FinishedAt:     now.Format("15:04:05"),
		DurationSec:    int64(time.Since(scanStarted).Seconds()),
		StartedAtLabel: scanStarted.Format("2006-01-02 15:04:05"),
	}
	s.mu.Lock()
	s.lastScans = append([]model.ScanSummary{summary}, s.lastScans...)
	if len(s.lastScans) > maxRecentScans {
		s.lastScans = s.lastScans[:maxRecentScans]
	}
	scansSnapshot, marshalErr := json.Marshal(s.lastScans)
	s.mu.Unlock()
	if marshalErr == nil {
		_ = s.store.SetSetting(recentScansDBKey, string(scansSnapshot))
	}

	log.Printf("[scan] done target=%s hosts=%d events=%d", target.RootDomain, len(currAssets), len(events))

	if pluginCfg.AutoScreenshot {
		// Use parentCtx (scheduler lifecycle) so defer cancel() of this scan does not abort screenshots.
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.autoCaptureSnapshots(parentCtx, targetID, events, isFirstScan)
		}()
	}
	return nil
}

// screenshotTemplateKey builds a visual-equivalence key so identical pages
// (e.g. 20 subdomains landing on the same CAS SSO or default Nginx page) only need one capture.
func screenshotTemplateKey(a *model.Asset) string {
	dom := strings.TrimSpace(a.DOMHash)
	if dom == "" {
		return ""
	}
	return fmt.Sprintf("%s|%d|%s", dom, a.StatusCode, strings.TrimSpace(a.Title))
}

// autoCaptureSnapshots asynchronously captures screenshots for starred, changed, or high-score edge online assets (capped at 25 per scan),
// deduplicating identical page templates (DOMHash+StatusCode+Title) to avoid redundant captures.
func (s *Scheduler) autoCaptureSnapshots(ctx context.Context, targetID int64, events []model.AssetEvent, firstScan bool) {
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

	// Index already-captured templates on disk for instant zero-cost reuse.
	existingByTpl := make(map[string]string)
	for i := range assets {
		a := &assets[i]
		if a.Screenshot == "" || !a.Online {
			continue
		}
		if key := screenshotTemplateKey(a); key != "" {
			if _, exists := existingByTpl[key]; !exists {
				existingByTpl[key] = a.Screenshot
			}
		}
	}

	type captureJob struct {
		rep       model.Asset
		followers []model.Asset
	}
	var jobs []captureJob
	jobByTpl := make(map[string]int)
	reusedCount := 0
	dedupCount := 0
	queuedTotal := 0

	for i := range assets {
		a := &assets[i]
		// Only capture real usable web services (skip WAF blocks, proxy defaults, WebVPN external mappings, banners)
		if !a.Online || a.Ignored || a.IsExternalVPN || !model.IsEffectiveWebState(a.ServiceState) {
			continue
		}
		needShot := a.Screenshot == "" && (firstScan || a.Starred || (a.AssetTier == "edge" && a.EdgeScore >= 40) || changedHosts[a.Host])
		refreshShot := a.Screenshot != "" && changedHosts[a.Host] && (a.Starred || a.AssetTier == "edge")
		if !needShot && !refreshShot {
			continue
		}

		tplKey := screenshotTemplateKey(a)
		// Starred or freshly changed assets always get their own fresh capture;
		// unstarred identical-template assets reuse existing or representative snapshots.
		if tplKey != "" && !a.Starred && !changedHosts[a.Host] {
			if cachedShot, ok := existingByTpl[tplKey]; ok {
				_ = s.store.UpdateAssetScreenshotByHostWithPrev(targetID, a.Host, cachedShot, "")
				reusedCount++
				continue
			}
			if idx, ok := jobByTpl[tplKey]; ok {
				jobs[idx].followers = append(jobs[idx].followers, *a)
				dedupCount++
				continue
			}
		}

		if queuedTotal >= 25 {
			break
		}
		idx := len(jobs)
		jobs = append(jobs, captureJob{rep: *a})
		queuedTotal++
		if tplKey != "" && !a.Starred {
			jobByTpl[tplKey] = idx
		}
	}
	if len(jobs) == 0 {
		if reusedCount > 0 {
			log.Printf("[screenshot] target %d reused %d cached template snapshots (0 browser captures needed)", targetID, reusedCount)
		}
		return
	}

	log.Printf("[screenshot] auto capturing %d representative assets (reused %d cached, deduped %d duplicates) for target %d...", len(jobs), reusedCount, dedupCount, targetID)
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for _, job := range jobs {
		wg.Add(1)
		go func(j captureJob) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			a := j.rep
			scheme := a.Scheme
			if scheme == "" {
				scheme = "https"
			}
			shotCtx, cancel := context.WithTimeout(ctx, 22*time.Second)
			defer cancel()
			if shotPath, err := collector.CaptureScreenshot(shotCtx, scheme+"://"+a.Host, "screenshots", a.Host); err == nil {
				prevPath := collector.PrevScreenshotPath("screenshots", a.Host)
				_ = s.store.UpdateAssetScreenshotByHostWithPrev(targetID, a.Host, shotPath, prevPath)
				for _, f := range j.followers {
					_ = s.store.UpdateAssetScreenshotByHostWithPrev(targetID, f.Host, shotPath, "")
				}
			}
		}(job)
	}
	wg.Wait()
	log.Printf("[screenshot] auto capture done for target %d", targetID)
}

func (s *Scheduler) checkDailyDigest(ctx context.Context) {
	cfg := s.store.GetPluginConfig()
	if cfg.DigestWebhookURL == "" || cfg.DailyDigestHour < 0 || cfg.DailyDigestHour > 23 {
		return
	}
	now := time.Now()
	today := now.Format("2006-01-02")
	if now.Hour() != cfg.DailyDigestHour {
		return
	}
	s.mu.Lock()
	if s.lastDigestDate == "" {
		s.lastDigestDate = s.store.GetSetting("last_daily_digest_date")
	}
	if s.lastDigestDate == today {
		s.mu.Unlock()
		return
	}
	s.lastDigestDate = today
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if _, _, err := s.sendDailyDigestWithCtx(ctx, nil); err != nil {
			if ctx.Err() != nil {
				// Restore pending marker so a restart inside the hour can still deliver today's digest.
				s.mu.Lock()
				s.lastDigestDate = ""
				s.mu.Unlock()
				_ = s.store.SetSetting("last_daily_digest_date", "")
				return
			}
			log.Printf("[digest] send error: %v", err)
		} else {
			_ = s.store.SetSetting("last_daily_digest_date", today)
		}
	}()
}

// checkDailyRetention runs once per calendar day to prune expired timeline events
// (older than 90 days) and orphaned screenshot PNGs (unreferenced and >1h old).
func (s *Scheduler) checkDailyRetention(ctx context.Context) {
	today := time.Now().Format("2006-01-02")
	s.mu.Lock()
	if s.lastRetentionDate == "" {
		s.lastRetentionDate = s.store.GetSetting("last_retention_date")
	}
	if s.lastRetentionDate == today {
		s.mu.Unlock()
		return
	}
	s.lastRetentionDate = today
	s.mu.Unlock()

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if ctx.Err() != nil {
			return
		}
		evDel, evErr := s.store.CleanupOldEvents(90)
		if evErr != nil {
			log.Printf("[retention] cleanup old events failed: %v", evErr)
		}
		ssDel, ssErr := s.store.CleanupOrphanScreenshots("screenshots")
		if ssErr != nil {
			log.Printf("[retention] cleanup orphan screenshots failed: %v", ssErr)
		}
		if evErr == nil && ssErr == nil {
			_ = s.store.SetSetting("last_retention_date", today)
			if evDel > 0 || ssDel > 0 {
				log.Printf("[retention] 自动清理完成：过期事件 %d 条、孤立快照 %d 张", evDel, ssDel)
			}
		} else {
			s.mu.Lock()
			s.lastRetentionDate = ""
			s.mu.Unlock()
		}
	}()
}

// SendDailyDigestNow summarizes all events from the last 24h and pushes to the configured DigestWebhookURL.
func (s *Scheduler) SendDailyDigestNow() error {
	_, _, err := s.SendDailyDigestWith(nil)
	return err
}

// SendDailyDigestWith pushes the daily digest. Every school gets its own humanized
// summary (AI written when configured, rule based otherwise) instead of one long list
// of raw events. When override is non-nil, its digest-related fields (Webhook URL/secret,
// AI settings, subscription filters) are used instead of the saved settings, so the UI
// can test values that have not been saved yet. The returned bool reports that the push
// was skipped because every 24h event was filtered out by the subscription rules; the
// int counts the pushed school summaries.
func (s *Scheduler) SendDailyDigestWith(override *plugin.Config) (int, bool, error) {
	return s.sendDailyDigestWithCtx(context.Background(), override)
}

func (s *Scheduler) sendDailyDigestWithCtx(parent context.Context, override *plugin.Config) (int, bool, error) {
	cfg := s.store.GetPluginConfig()
	if override != nil {
		cfg.DigestWebhookURL = strings.TrimSpace(override.DigestWebhookURL)
		cfg.DigestWebhookSecret = override.DigestWebhookSecret
		cfg.WebhookEventTypes = override.WebhookEventTypes
		cfg.WebhookMinSeverity = override.WebhookMinSeverity
		cfg.AIEnabled = override.AIEnabled
		cfg.AIBaseURL = strings.TrimSpace(override.AIBaseURL)
		cfg.AIAPIKey = strings.TrimSpace(override.AIAPIKey)
		cfg.AIModel = strings.TrimSpace(override.AIModel)
		cfg.AIExtraPrompt = override.AIExtraPrompt
	}
	if strings.TrimSpace(cfg.DigestWebhookURL) == "" {
		return 0, false, fmt.Errorf("未配置每日日报 Webhook 地址")
	}

	cutoff := time.Now().Add(-24 * time.Hour)
	digests, allFiltered, err := s.buildDailyDigests(cfg, cutoff)
	if err != nil {
		return 0, false, err
	}
	if len(digests) == 0 {
		if allFiltered {
			return 0, true, nil // All 24h events filtered out by subscription rules; skip push
		}
		// Nothing happened at all: one short "all clear" note instead of silence.
		quiet := model.Target{Name: "全部授权监控目标", RootDomain: time.Now().Format("2006-01-02")}
		report := ai.Report{School: quiet.Name, Domain: quiet.RootDomain, Window: "过去 24 小时"}
		body := "过去 24 小时所有授权监控目标无新增资产或异常变动，一切正常。"
		if err := notifier.SendRendered(cfg.DigestWebhookURL, cfg.DigestWebhookSecret,
			fmt.Sprintf("【Zorvyn 监控助手】%s 资产变动分析", report.School), body); err != nil {
			return 0, false, err
		}
		return 1, false, nil
	}

	ctx, cancel := context.WithTimeout(parent, 10*time.Minute)
	defer cancel()
	if err := s.sendSchoolDigests(ctx, cfg, digests); err != nil {
		return len(digests), false, err
	}
	return len(digests), false, nil
}

// applyServiceFlapGuard holds the last-known-good business fingerprint for ONE round when
// a previously effective (live/auth) asset returns a gateway-noise classification while
// still answering HTTP (proxy_default 488 / unconfigured 404 / soft_404). Persistent real
// changes are accepted on the 2nd consecutive noisy round. Wildcard, ignored, external-VPN,
// offline (!Online — handled by diff's 2-miss debounce) and non-tracked assets are untouched.
func (s *Scheduler) applyServiceFlapGuard(targetID int64, prevAssets, currAssets []model.Asset) []model.Asset {
	prevByHost := make(map[string]model.Asset, len(prevAssets))
	for _, pa := range prevAssets {
		prevByHost[pa.Host] = pa
	}
	s.mu.Lock()
	if s.flapRounds == nil {
		s.flapRounds = make(map[string]int)
	}
	defer s.mu.Unlock()

	for i := range currAssets {
		c := &currAssets[i]
		p, ok := prevByHost[c.Host]
		key := fmt.Sprintf("%d|%s", targetID, c.Host)
		noisyNow := c.Online && !c.Ignored && !c.IsExternalVPN && c.WildcardZone == "" && c.ServiceState != model.ServiceStateWildcard &&
			(c.ServiceState == model.ServiceStateProxyDefault || c.ServiceState == model.ServiceStateUnconfigured || c.ServiceState == model.ServiceStateSoft404)
		prevGood := ok && p.Online && p.EffectiveOnline && !p.Ignored && p.WildcardZone == "" &&
			(p.ServiceState == model.ServiceStateLive || p.ServiceState == model.ServiceStateAuth)
		if noisyNow && prevGood {
			if s.flapRounds[key] == 0 {
				s.flapRounds[key] = 1
				// Restore last-known-good fingerprint (keep current IP resolution & LastResolvedAt).
				c.Scheme = p.Scheme
				c.StatusCode = p.StatusCode
				c.Title = p.Title
				c.Server = p.Server
				c.TechStack = p.TechStack
				c.ContentLength = p.ContentLength
				c.DOMHash = p.DOMHash
				c.FaviconHash = p.FaviconHash
				c.CertIssuer = p.CertIssuer
				c.CertIssues = p.CertIssues
				c.CertNotAfter = p.CertNotAfter
				c.HasPassword = p.HasPassword
				c.Banner = p.Banner
				c.RiskTags = p.RiskTags
				c.ServiceState = p.ServiceState
				c.EffectiveOnline = p.EffectiveOnline
				c.ProxyDefault = false
				c.IsExternalVPN = false
				c.LastSeenAt = p.LastSeenAt
				c.MissCount = p.MissCount
				c.PendingTitle = ""
				c.PendingDOMHash = ""
			} else {
				// 2nd consecutive noisy round: accept the real state and reset so a future
				// isolated flap later can be held once again.
				s.flapRounds[key] = 0
			}
			continue
		}
		if _, exists := s.flapRounds[key]; exists {
			delete(s.flapRounds, key)
		}
	}
	return currAssets
}

func aAssetMissed(a *model.Asset) bool {
	return !a.Online && a.IPs == ""
}

// isInQuietHours reports whether now falls inside the configured notification quiet hours.
// Supports overnight ranges (e.g. 23 -> 8) and daytime ranges (e.g. 12 -> 14); start < 0 disables it.
func isInQuietHours(cfg plugin.Config, now time.Time) bool {
	start, end := cfg.QuietHoursStart, cfg.QuietHoursEnd
	if start < 0 || start > 23 || end < 0 || end > 23 || start == end {
		return false
	}
	h := now.Hour()
	if start < end {
		return h >= start && h < end
	}
	return h >= start || h < end
}

func hasCriticalEvent(events []model.AssetEvent) bool {
	for _, ev := range events {
		if ev.Severity == "critical" {
			return true
		}
	}
	return false
}

// buildWildcardZoneEvents reports the wildcard DNS zones seen in this round.
// A zone whose catch-all record answers arbitrary names with one IP produces
// placeholder names, not separate hosts. New placeholder names are kept out
// of the ledger, existing names are muted (never deleted), and the zone is
// announced once per week.
func (s *Scheduler) buildWildcardZoneEvents(targetID int64, assets []model.Asset) []model.AssetEvent {
	counts := map[string]int{}
	total := 0
	for i := range assets {
		if z := assets[i].WildcardZone; z != "" {
			counts[z]++
			total++
		}
	}
	if len(counts) == 0 {
		return nil
	}
	// Aggregate into at most ONE weekly notice per target (keyed on a reserved non-asset
	// summary key so nested wildcard zones on WebVPN gateways never flood the timeline
	// with 30-50 separate WILDCARD_ZONE rows every week).
	summaryKey := "__wildcard_summary__"
	recent, err := s.store.HasEventSince(targetID, summaryKey, model.EventWildcardZone, 7*24*time.Hour)
	if err != nil || recent {
		return nil
	}
	zones := make([]string, 0, len(counts))
	for z := range counts {
		zones = append(zones, z)
	}
	sort.Strings(zones)
	sample := zones
	if len(sample) > 5 {
		sample = sample[:5]
	}
	now := time.Now()
	return []model.AssetEvent{{
		TargetID:  targetID,
		Host:      summaryKey,
		EventType: model.EventWildcardZone,
		Severity:  "info",
		NewValue:  fmt.Sprintf("%d 个泛解析应答主机（%d 个泛解析区域）", total, len(zones)),
		Summary: fmt.Sprintf("检测到 %d 个泛解析区域（如 %s）共 %d 个泛解析应答主机（对任意名字均作答）。泛解析名字不作为独立资产告警；台账中已有同名资产仅标记为「泛解析占位」状态折叠降噪，不删除任何资产行与历史记录（每周汇总一次）",
			len(zones), strings.Join(sample, ", "), total),
		CreatedAt: now,
	}}
}

func dormantAfterCycle(n int) int {
	if n <= 0 {
		return 6
	}
	return n
}

func shortRunes(s string, n int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// learnHistoricalPorts extracts non-standard TCP ports that responded previously on this target
// and are not already covered by the standard/extended port list (capped at 32 ports).
func learnHistoricalPorts(prevPortAssets []model.Asset) string {
	stdSet := map[string]bool{}
	for _, p := range collector.PortScanPorts("extended") {
		stdSet[p] = true
	}
	portCount := map[string]int{}
	for _, pa := range prevPortAssets {
		if !pa.Online || pa.StatusCode == 0 {
			continue
		}
		_, port, ok := strings.Cut(pa.Host, ":")
		if !ok || stdSet[port] || collector.IsBannerPort(port) {
			continue
		}
		portCount[port]++
	}
	type kv struct {
		p string
		c int
	}
	var list []kv
	for p, c := range portCount {
		list = append(list, kv{p, c})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].c != list[j].c {
			return list[i].c > list[j].c
		}
		return list[i].p < list[j].p
	})
	if len(list) > 32 {
		list = list[:32]
	}
	ports := make([]string, 0, len(list))
	for _, kv := range list {
		ports = append(ports, kv.p)
	}
	sort.Strings(ports)
	return strings.Join(ports, ",")
}

func prioritizePortSlice(in []model.Asset, limit int) []model.Asset {
	out := append([]model.Asset(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		si := portAssetPriority(out[i])
		sj := portAssetPriority(out[j])
		if si != sj {
			return si > sj
		}
		return out[i].Host < out[j].Host
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func portAssetPriority(a model.Asset) int {
	s := 0
	if a.Starred {
		s += 1000
	}
	if a.Online {
		s += 200
	}
	if a.ServiceState == model.ServiceStateLive || a.ServiceState == model.ServiceStateAuth {
		s += 100
	}
	s -= a.MissCount * 5
	return s
}
