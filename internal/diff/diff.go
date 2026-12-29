package diff

import (
	"fmt"
	"math"
	"net"
	"regexp"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

var (
	reHexToken  = regexp.MustCompile(`(?i)\b[0-9a-f]{16,}\b`)
	reUUID      = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	reLongDigit = regexp.MustCompile(`\d{6,}`)
	reSpaces    = regexp.MustCompile(`\s+`)
)

// NormalizeTitle strips volatile session tickets, CSRF tokens, UUIDs and timestamps
// so dynamic title fragments don't produce false TITLE_CHANGE events.
func NormalizeTitle(title string) string {
	t := strings.TrimSpace(title)
	t = reUUID.ReplaceAllString(t, "<uuid>")
	t = reHexToken.ReplaceAllString(t, "<hex>")
	t = reLongDigit.ReplaceAllString(t, "<num>")
	return reSpaces.ReplaceAllString(t, " ")
}

// isRedirectStubTitle reports bare RFC redirect boilerplate titles ("302 Found", etc.).
func isRedirectStubTitle(title string) bool {
	switch strings.ToLower(strings.TrimSpace(title)) {
	case "301 moved permanently", "302 found", "303 see other", "307 temporary redirect", "308 permanent redirect", "300 multiple choices":
		return true
	}
	return false
}

// HasFakeIP reports whether any comma-separated IP belongs to loopback or TUN Fake-IP ranges.
func HasFakeIP(ips string) bool {
	for _, part := range strings.Split(ips, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		ip := net.ParseIP(p)
		if ip == nil {
			continue
		}
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
		v4 := ip.To4()
		if v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return true
		}
	}
	return false
}

// Compare evaluates changes between previous known assets and the newly probed snapshot.
// Anti-noise rules:
//   - ignored assets never emit events;
//   - CDN-backed or Fake-IP contaminated hosts never emit IP_CHANGE;
//   - offline transitions require 2 consecutive resolution misses (never on DNS timeout);
//   - title/DOM changes require 2 consecutive identical observations and title normalization.
func isNoisyState(a *model.Asset) bool {
	return a.IsExternalVPN ||
		a.ServiceState == model.ServiceStateProxyDefault ||
		a.ServiceState == model.ServiceStateWebVPN ||
		a.ServiceState == model.ServiceStateUnconfigured ||
		a.ServiceState == model.ServiceStateWildcard ||
		a.ServiceState == model.ServiceStateIntranetPublished
}

// isNonBusinessNewState reports states that should never emit a NEW_ASSET alert
// for a newly seen name (404/soft_404, bare 403 block, proxy default, unconfigured,
// WebVPN external mapping, wildcard). Legacy callers leaving ServiceState=="" keep
// their original reachability-based behavior.
func isNonBusinessNewState(a *model.Asset) bool {
	if isNoisyState(a) {
		return true
	}
	switch a.ServiceState {
	case model.ServiceStateSoft404, model.ServiceStateBlock:
		return true
	}
	return false
}

func isNonBusinessServiceState(st string) bool {
	switch st {
	case model.ServiceStateProxyDefault, model.ServiceStateWebVPN, model.ServiceStateUnconfigured,
		model.ServiceStateWildcard, model.ServiceStateSoft404, model.ServiceStateBlock,
		model.ServiceStateIntranetPublished:
		return true
	}
	return false
}

func isNoisyTransition(prev, curr *model.Asset) bool {
	if isNoisyState(curr) {
		return true
	}
	// Transitions between non-business states (404 -> block, proxy_default -> 404, block -> 403) carry no asset intelligence
	if prev != nil && isNonBusinessServiceState(prev.ServiceState) {
		if isNonBusinessServiceState(curr.ServiceState) {
			return true
		}
		// Also suppress noisy -> transient non-live error (e.g. 502 from dead gateway upstream)
		if curr.ServiceState == model.ServiceStateError {
			return true
		}
	}
	// Transitioning from a proxy default page / unconfigured / intranet-notice page to real
	// content or block is noisy on shared gateways (alternating 200<->483 or default->403).
	if prev != nil && (prev.ServiceState == model.ServiceStateProxyDefault || prev.IsExternalVPN || prev.ServiceState == model.ServiceStateWebVPN || prev.ServiceState == model.ServiceStateIntranetPublished) {
		return true
	}
	// Silent proxy/WAF block or empty 404 transitions without title don't need title/status churn alerts
	if curr.ServiceState == model.ServiceStateBlock || (curr.ServiceState == model.ServiceStateSoft404 && curr.Title == "") {
		return true
	}
	// Transitions between live/auth and transient gateway error/proxy-default/soft-404 states
	// (e.g. 200 <-> 488 "访问出错", 302 <-> 502, 200 <-> default vhost) are gateway/WAF jitter,
	// not real service changes. Genuine persistent changes (offline after 2 misses, migration
	// to a different live application with 2-round title/DOM confirmation) still fire.
	if prev != nil && curr.Online && prev.Online {
		prevBiz := prev.ServiceState == model.ServiceStateLive || prev.ServiceState == model.ServiceStateAuth || prev.ServiceState == ""
		currBiz := curr.ServiceState == model.ServiceStateLive || curr.ServiceState == model.ServiceStateAuth || curr.ServiceState == ""
		prevGatewayErr := prev.ServiceState == model.ServiceStateProxyDefault || prev.ServiceState == model.ServiceStateUnconfigured ||
			prev.ServiceState == model.ServiceStateSoft404
		currGatewayErr := curr.ServiceState == model.ServiceStateProxyDefault || curr.ServiceState == model.ServiceStateUnconfigured ||
			curr.ServiceState == model.ServiceStateSoft404
		if (prevBiz && currGatewayErr) || (prevGatewayErr && currBiz) {
			return true
		}
	}
	return false
}

func describeAsset(a *model.Asset) string {
	if a.Banner != "" || a.ServiceState == model.ServiceStateBanner || a.Scheme == "tcp" {
		info := a.TechStack
		if info == "" {
			info = "非Web服务"
		}
		if a.Banner != "" {
			return fmt.Sprintf("%s (%s)", info, a.Banner)
		}
		return info
	}
	return fmt.Sprintf("状态码 %d, 标题: %s", a.StatusCode, emptyFallback(a.Title, "无"))
}

func describeNewValue(a *model.Asset) string {
	if a.Banner != "" || a.ServiceState == model.ServiceStateBanner || a.Scheme == "tcp" {
		return strings.TrimSpace(a.TechStack + " " + a.Banner)
	}
	return fmt.Sprintf("%s [%d] %s", a.Scheme, a.StatusCode, a.Title)
}

// maxOfflineBurst is the number of simultaneous ASSET_OFFLINE transitions in a single
// round above which per-asset alerts are collapsed into one aggregate notice.
// Rationale: a broken/half-reachable authoritative DNS server makes dozens of hosts
// "unresolvable" within one round; that is an environment problem, not dozens of
// independent service outages, and must not flood the change timeline.
const maxOfflineBurst = 20

// Compare evaluates changes between previous known assets and the newly probed snapshot.
// Anti-noise rules:
//   - ignored assets never emit events;
//   - proxy default pages, unconfigured gateway vhosts and WebVPN external mappings never emit asset churn;
//   - CDN-backed or Fake-IP contaminated hosts never emit IP_CHANGE;
//   - offline transitions require 2 consecutive resolution misses (never on DNS timeout);
//   - title/DOM changes require 2 consecutive identical observations and title normalization;
//   - a burst of simultaneous offline transitions is reported as one aggregate event.
func Compare(targetID int64, prevList []model.Asset, currList []model.Asset) []model.AssetEvent {
	prevMap := make(map[string]model.Asset, len(prevList))
	for _, a := range prevList {
		prevMap[a.Host] = a
	}

	now := time.Now()
	var events []model.AssetEvent
	var offlineEvents []model.AssetEvent
	offlineCurrIndex := make(map[string]int)
	offlinePrevSnap := make(map[string]model.Asset)

	for i := range currList {
		curr := &currList[i]
		if curr.WildcardZone != "" {
			// Wildcard placeholder: matched a catch-all DNS answer, so it is not
			// confirmed as an independent asset and must not produce any event.
			// The zone itself is reported once per week by the scheduler as WILDCARD_ZONE.
			continue
		}
		if curr.Ignored {
			continue
		}
		prev, exists := prevMap[curr.Host]
		if exists && prev.Ignored {
			continue
		}

		if !exists {
			if isNonBusinessNewState(curr) {
				continue
			}
			// A "new asset" alert should mean a reachable service, not merely a
			// bare hostname that resolved to an IP where TCP 80/443 closed the
			// connection (status_code == 0, no banner). Explicit port services
			// (host:port non-Web banner probes or FOFA host:port discoveries that
			// answered on their port) carry their own endpoint evidence.
			isEndpointService := strings.Contains(curr.Host, ":") && (curr.StatusCode != 0 || curr.Banner != "" || curr.Online)
			isReachableWeb := (curr.Online || curr.StatusCode != 0) && curr.IPs != "" && !HasFakeIP(curr.IPs)
			if isEndpointService || isReachableWeb {
				sev := "info"
				evType := model.EventNewAsset
				summary := fmt.Sprintf("发现新资产 %s (%s)", curr.Host, describeAsset(curr))
				if model.HasTag(curr.RiskTags, "unauth_risk") {
					sev = "critical"
					evType = model.EventExposureRisk
					summary = fmt.Sprintf("高危暴露预警：新发现未授权服务 %s (%s)", curr.Host, describeAsset(curr))
				} else if curr.ServiceState == model.ServiceStateBanner && model.HasTag(curr.RiskTags, "sensitive_service") {
					sev = "warning"
					evType = model.EventExposureRisk
					summary = fmt.Sprintf("敏感服务暴露预警：新发现非 Web 服务 %s (%s)", curr.Host, describeAsset(curr))
				}
				events = append(events, model.AssetEvent{
					TargetID:  targetID,
					Host:      curr.Host,
					EventType: evType,
					Severity:  sev,
					NewValue:  describeNewValue(curr),
					Summary:   summary,
					CreatedAt: now,
				})
			}
			continue
		}

		pendingTitle := prev.PendingTitle
		pendingDOM := prev.PendingDOMHash
		prevTitle := prev.Title
		prevDOM := prev.DOMHash

		// 1. Online <-> Offline transition (with DNS-uncertainty & 2-round debounce)
		if !curr.Online {
			if curr.DNSUncertain {
				// Transient resolver timeout: preserve full previous online snapshot and fields.
				savedSources := curr.Sources
				savedLastResolved := curr.LastResolvedAt
				*curr = prev
				curr.DNSUncertain = true
				if savedSources != "" {
					curr.Sources = savedSources
				}
				if savedLastResolved != nil {
					curr.LastResolvedAt = savedLastResolved
				}
			} else {
				curr.MissCount = prev.MissCount + 1
				if prev.Online && curr.MissCount < 2 {
					// First consecutive miss: grace period, keep full previous snapshot logically online.
					miss := curr.MissCount
					savedSources := curr.Sources
					*curr = prev
					curr.MissCount = miss
					curr.Online = true
					if savedSources != "" {
						curr.Sources = savedSources
					}
				} else {
					curr.ServiceState = model.ServiceStateOffline
					curr.EffectiveOnline = false
					if prev.StatusCode != 0 {
						curr.StatusCode = prev.StatusCode
					}
					if prev.Title != "" {
						curr.Title = prev.Title
					}
					if curr.Scheme == "" {
						curr.Scheme = prev.Scheme
					}
					if curr.Server == "" {
						curr.Server = prev.Server
					}
					if prev.Online && !isNonBusinessNewState(&prev) {
						oldDesc := fmt.Sprintf("HTTP %d", prev.StatusCode)
						if prev.Banner != "" || prev.Scheme == "tcp" {
							oldDesc = prev.TechStack
						}
						offlineCurrIndex[curr.Host] = i
						offlinePrevSnap[curr.Host] = prev
						offlineEvents = append(offlineEvents, model.AssetEvent{
							TargetID:  targetID,
							Host:      curr.Host,
							EventType: model.EventAssetOffline,
							Severity:  "warning",
							OldValue:  oldDesc,
							NewValue:  "offline",
							Summary:   fmt.Sprintf("资产离线: %s (连续 %d 轮不可达，原: %s)", curr.Host, max(2, curr.MissCount), oldDesc),
							CreatedAt: now,
						})
					}
				}
			}
		} else {
			curr.MissCount = 0
			if !prev.Online && !isNonBusinessNewState(curr) && !isNonBusinessServiceState(prev.ServiceState) {
				events = append(events, model.AssetEvent{
					TargetID:  targetID,
					Host:      curr.Host,
					EventType: model.EventAssetOnline,
					Severity:  "info",
					OldValue:  "offline",
					NewValue:  describeNewValue(curr),
					Summary:   fmt.Sprintf("资产恢复上线: %s (%s)", curr.Host, describeAsset(curr)),
					CreatedAt: now,
				})
			}
		}

		// 2. HTTP Status change (only when both sides confirmed online and not proxy noise;
		// 301 <-> 302 are treated as equivalent redirect codes on gateways that alternate them)
		sameRedirectClass := (prev.StatusCode == 301 || prev.StatusCode == 302 || prev.StatusCode == 307 || prev.StatusCode == 308) &&
			(curr.StatusCode == 301 || curr.StatusCode == 302 || curr.StatusCode == 307 || curr.StatusCode == 308)
		// Probe-hop selection differences: one round recorded the first-hop "http 302" bounce and
		// another recorded its "https 200" landing (or vice versa). The site itself did not change
		// status code — do not emit STATUS_CHANGE for cross-scheme 2xx<->3xx hop shifts.
		prevHop3xx := prev.StatusCode >= 300 && prev.StatusCode < 400
		currHop3xx := curr.StatusCode >= 300 && curr.StatusCode < 400
		crossSchemeHopShift := prev.Scheme != curr.Scheme && prev.Scheme != "" && curr.Scheme != "" &&
			((prevHop3xx && curr.StatusCode >= 200 && curr.StatusCode < 300) || (currHop3xx && prev.StatusCode >= 200 && prev.StatusCode < 300))
		// 3xx-to-3xx (301/302/303/307/308) changes are bounce-chain variations on gateways, not status events.
		allRedirectCodes := prevHop3xx && currHop3xx
		if prev.Online && curr.Online && prev.StatusCode != curr.StatusCode && prev.StatusCode != 0 && curr.StatusCode != 0 &&
			!sameRedirectClass && !allRedirectCodes && !crossSchemeHopShift && !isNoisyTransition(&prev, curr) {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventStatusChange,
				Severity:  "warning",
				OldValue:  fmt.Sprintf("%d", prev.StatusCode),
				NewValue:  fmt.Sprintf("%d", curr.StatusCode),
				Summary:   fmt.Sprintf("状态码变更: %s (%d -> %d)", curr.Host, prev.StatusCode, curr.StatusCode),
				CreatedAt: now,
			})
		}

		// Switching which hop of a redirect chain was recorded (e.g. http 302 -> https 200, or reverse)
		// must not debounce the other hop's "302 Found" title onto the new 2xx page, nor emit a
		// TITLE_CHANGE between the redirect stub and its destination. Also self-heal legacy rows
		// that stored status=200 with a redirect-stub title.
		if crossSchemeHopShift || (prev.StatusCode >= 200 && prev.StatusCode < 300 && isRedirectStubTitle(prevTitle) && curr.StatusCode >= 200 && curr.StatusCode < 300) {
			prevTitle = curr.Title
			prev.Title = curr.Title
			prev.DOMHash = curr.DOMHash
			prevDOM = curr.DOMHash
			pendingTitle = ""
			pendingDOM = ""
		}

		// 3. Title change (normalized + two consecutive identical observations)
		if prev.Online && curr.Online && curr.Title != "" && prev.Title != curr.Title && !isNoisyTransition(&prev, curr) {
			if NormalizeTitle(prevTitle) == NormalizeTitle(curr.Title) {
				curr.Title = prevTitle
				pendingTitle = ""
			} else if pendingTitle != "" && NormalizeTitle(pendingTitle) == NormalizeTitle(curr.Title) {
				events = append(events, model.AssetEvent{
					TargetID:  targetID,
					Host:      curr.Host,
					EventType: model.EventTitleChange,
					Severity:  "warning",
					OldValue:  prevTitle,
					NewValue:  curr.Title,
					Summary:   fmt.Sprintf("网页标题变更: %s (\"%s\" -> \"%s\")", curr.Host, prevTitle, curr.Title),
					CreatedAt: now,
				})
				pendingTitle = ""
			} else {
				pendingTitle = curr.Title
				curr.Title = prevTitle
			}
		} else if prev.Online && curr.Online {
			pendingTitle = ""
		}

		// 4. Non-CDN IP change (also skip Fake-IP, identical set, or high-overlap rotation
		// within a multi-IP pool: e.g. a 20-IP pool returning a different subset each query
		// where 90% of the addresses overlap).
		if !curr.IsCDN && !isNoisyState(curr) && !isNoisyTransition(&prev, curr) && prev.IPs != "" && curr.IPs != "" && prev.IPs != curr.IPs &&
			!HasFakeIP(prev.IPs) && !HasFakeIP(curr.IPs) && !sameIPSet(prev.IPs, curr.IPs) &&
			ipOverlapRatio(prev.IPs, curr.IPs) < 0.5 {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventIPChange,
				Severity:  "info",
				OldValue:  prev.IPs,
				NewValue:  curr.IPs,
				Summary:   fmt.Sprintf("解析 IP 变更: %s (%s -> %s)", curr.Host, prev.IPs, curr.IPs),
				CreatedAt: now,
			})
		}

		// 5. DOM skeleton change (two consecutive identical observations on 2xx pages only;
		// error/WAF/redirect templates vary per edge node and carry no asset intelligence)
		if prev.Online && curr.Online && prev.StatusCode >= 200 && prev.StatusCode < 300 && curr.StatusCode >= 200 && curr.StatusCode < 300 && prevDOM != "" && curr.DOMHash != "" && prevDOM != curr.DOMHash && prev.Title == curr.Title && !isNoisyTransition(&prev, curr) {
			if pendingDOM == curr.DOMHash {
				oldVal := prevDOM
				newVal := curr.DOMHash
				summary := fmt.Sprintf("页面结构变化: %s (DOM 指纹 %s -> %s)", curr.Host, prevDOM, curr.DOMHash)
				if prev.TextDigest != "" && curr.TextDigest != "" && prev.TextDigest != curr.TextDigest {
					added, removed := computeTextDigestDiff(prev.TextDigest, curr.TextDigest)
					if len(added) > 0 || len(removed) > 0 {
						oldVal = strings.Join(removed, " / ")
						newVal = strings.Join(added, " / ")
						var parts []string
						if len(added) > 0 {
							parts = append(parts, "新增: "+strings.Join(added, "、"))
						}
						if len(removed) > 0 {
							parts = append(parts, "移除: "+strings.Join(removed, "、"))
						}
						summary = fmt.Sprintf("页面内容变化 (+%d/-%d): %s", len(added), len(removed), strings.Join(parts, "；"))
					}
				}
				events = append(events, model.AssetEvent{
					TargetID:  targetID,
					Host:      curr.Host,
					EventType: model.EventDOMChange,
					Severity:  "info",
					OldValue:  oldVal,
					NewValue:  newVal,
					Summary:   summary,
					CreatedAt: now,
				})
				pendingDOM = ""
			} else {
				pendingDOM = curr.DOMHash
				curr.DOMHash = prevDOM
			}
		} else if prev.Online && curr.Online {
			pendingDOM = ""
		}

		curr.PendingTitle = pendingTitle
		curr.PendingDOMHash = pendingDOM

		// 6. Dangling CNAME / subdomain takeover risk (read-only alert)
		if curr.DanglingCNAME != "" && prev.DanglingCNAME != curr.DanglingCNAME {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventDanglingCNAME,
				Severity:  "critical",
				NewValue:  curr.CNAME + " -> " + curr.DanglingCNAME,
				Summary:   fmt.Sprintf("悬空 CNAME 风险预警: %s (%s)", curr.Host, curr.DanglingCNAME),
				CreatedAt: now,
			})
		}

		// 6b. Newly appeared unauthenticated service exposure (e.g. Redis now answers +PONG without auth)
		if model.HasTag(curr.RiskTags, "unauth_risk") && !model.HasTag(prev.RiskTags, "unauth_risk") {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventExposureRisk,
				Severity:  "critical",
				OldValue:  "none",
				NewValue:  curr.Banner,
				Summary:   fmt.Sprintf("未授权访问风险预警: %s 可无认证执行命令 (%s)", curr.Host, curr.Banner),
				CreatedAt: now,
			})
		}

		// 7. TLS Certificate expiring within 14 days (alert only on bucket crossing against prev.LastSeenAt)
		if curr.CertNotAfter != nil {
			daysLeft := int(math.Floor(curr.CertNotAfter.Sub(now).Hours() / 24))
			prevDaysLeft := 999
			if prev.CertNotAfter != nil {
				ref := prev.LastSeenAt
				if ref.IsZero() {
					ref = now
				}
				prevDaysLeft = int(math.Floor(prev.CertNotAfter.Sub(ref).Hours() / 24))
			}
			crossedBucket := (prevDaysLeft > 14 && daysLeft <= 14) ||
				(prevDaysLeft > 7 && daysLeft <= 7) ||
				(prevDaysLeft > 3 && daysLeft <= 3) ||
				(prevDaysLeft > 1 && daysLeft <= 1)
			if daysLeft >= 0 && daysLeft <= 14 && crossedBucket {
				events = append(events, model.AssetEvent{
					TargetID:  targetID,
					Host:      curr.Host,
					EventType: model.EventCertExpiring,
					Severity:  "critical",
					NewValue:  curr.CertNotAfter.Format("2006-01-02"),
					Summary:   fmt.Sprintf("TLS 证书即将过期: %s (剩余 %d 天，到期日 %s)", curr.Host, daysLeft, curr.CertNotAfter.Format("2006-01-02")),
					CreatedAt: now,
				})
			}
		}
	}

	// Merge offline transitions: a large simultaneous burst is an environment-level
	// anomaly (e.g. one unreachable authoritative DNS server) rather than dozens of
	// independent outages, so it is reported as a single aggregate notice.
	if len(offlineEvents) >= maxOfflineBurst {
		hosts := make([]string, 0, len(offlineEvents))
		for _, e := range offlineEvents {
			hosts = append(hosts, e.Host)
			// Roll back burst hosts to previous online snapshot so DNS recovery doesn't emit a 20+ ASSET_ONLINE storm.
			if idx, ok := offlineCurrIndex[e.Host]; ok {
				if prevSnap, ok2 := offlinePrevSnap[e.Host]; ok2 {
					currList[idx] = prevSnap
				}
			}
		}
		events = append(events, model.AssetEvent{
			TargetID:  targetID,
			Host:      "(本轮批量不可达)",
			EventType: model.EventAssetOffline,
			Severity:  "warning",
			NewValue:  fmt.Sprintf("%d 个资产不可达", len(offlineEvents)),
			Summary: fmt.Sprintf("本轮有 %d 个资产同时不可达（%s 等），疑似权威 DNS/网络解析异常而非真实下线；已抑制逐条离线告警，请优先核查目标域的 NS 服务器可用性",
				len(offlineEvents), strings.Join(hosts[:min(3, len(hosts))], ", ")),
			CreatedAt: now,
		})
	} else {
		events = append(events, offlineEvents...)
	}

	return events
}

func sameIPSet(a, b string) bool {
	split := func(s string) map[string]bool {
		m := make(map[string]bool)
		for _, p := range strings.Split(s, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				m[p] = true
			}
		}
		return m
	}
	ma, mb := split(a), split(b)
	if len(ma) != len(mb) {
		return false
	}
	for k := range ma {
		if !mb[k] {
			return false
		}
	}
	return true
}

// ipOverlapRatio returns |intersection| / |union| of two comma-separated IP sets.
func ipOverlapRatio(a, b string) float64 {
	set := func(s string) map[string]struct{} {
		m := make(map[string]struct{})
		for _, p := range strings.Split(s, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				m[p] = struct{}{}
			}
		}
		return m
	}
	ma, mb := set(a), set(b)
	if len(ma) == 0 || len(mb) == 0 {
		return 0
	}
	inter := 0
	for k := range ma {
		if _, ok := mb[k]; ok {
			inter++
		}
	}
	union := len(ma) + len(mb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

// computeTextDigestDiff returns up to 3 added and 3 removed semantic lines between two digests.
func computeTextDigestDiff(oldDigest, newDigest string) (added []string, removed []string) {
	oldSet := map[string]struct{}{}
	newSet := map[string]struct{}{}
	var oldLines, newLines []string
	for _, l := range strings.Split(oldDigest, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			oldSet[l] = struct{}{}
			oldLines = append(oldLines, l)
		}
	}
	for _, l := range strings.Split(newDigest, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			newSet[l] = struct{}{}
			newLines = append(newLines, l)
		}
	}
	for _, l := range newLines {
		if _, ok := oldSet[l]; !ok && len(added) < 3 {
			added = append(added, l)
		}
	}
	for _, l := range oldLines {
		if _, ok := newSet[l]; !ok && len(removed) < 3 {
			removed = append(removed, l)
		}
	}
	return added, removed
}

func emptyFallback(s, fb string) string {
	if s == "" {
		return fb
	}
	return s
}

// FilterPreviouslySeenEvents drops NEW_ASSET (and brand-new-host EXPOSURE_RISK)
// events for hosts that have already been observed in earlier scans (present in seen).
// Rule 6b risk escalations on existing tracked assets and newly discovered exposed
// non-standard ports (host:port) are never suppressed.
func FilterPreviouslySeenEvents(events []model.AssetEvent, seen map[string]bool) []model.AssetEvent {
	if len(events) == 0 || len(seen) == 0 {
		return events
	}
	out := events[:0]
	for _, e := range events {
		switch e.EventType {
		case model.EventNewAsset:
			alreadySeen := seen[e.Host]
			if !alreadySeen {
				eh := e.Host
				if idx := strings.LastIndexByte(eh, ':'); idx > 0 && strings.Contains(eh[:idx], ".") {
					if seen[eh[:idx]] {
						alreadySeen = true
					}
				}
			}
			if alreadySeen {
				continue
			}
		case model.EventExposureRisk:
			// Never suppress Rule 6b risk escalations on existing assets.
			if e.OldValue == "none" || strings.HasPrefix(e.Summary, "未授权访问风险预警:") {
				break
			}
			// Do not inherit bare-host seen status for newly opened exposed ports (host:port).
			if seen[e.Host] {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}
