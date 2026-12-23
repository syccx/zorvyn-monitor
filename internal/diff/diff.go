package diff

import (
	"fmt"
	"time"

	"zorvyn-monitor/internal/model"
)

// Compare evaluates changes between previous known assets and the newly probed snapshot.
// Implements anti-noise rules: ignores IP jitter for CDN-backed hosts and uses DOM skeleton hash.
func Compare(targetID int64, prevList []model.Asset, currList []model.Asset) []model.AssetEvent {
	prevMap := make(map[string]model.Asset, len(prevList))
	for _, a := range prevList {
		prevMap[a.Host] = a
	}

	now := time.Now()
	var events []model.AssetEvent

	for _, curr := range currList {
		prev, exists := prevMap[curr.Host]
		if !exists {
			if curr.Online || curr.IPs != "" {
				events = append(events, model.AssetEvent{
					TargetID:  targetID,
					Host:      curr.Host,
					EventType: model.EventNewAsset,
					Severity:  "info",
					NewValue:  fmt.Sprintf("%s [%d] %s", curr.Scheme, curr.StatusCode, curr.Title),
					Summary:   fmt.Sprintf("发现新资产 %s (状态码: %d, 标题: %s)", curr.Host, curr.StatusCode, emptyFallback(curr.Title, "无")),
					CreatedAt: now,
				})
			}
			continue
		}

		// Online <-> Offline transition
		if prev.Online && !curr.Online {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventAssetOffline,
				Severity:  "warning",
				OldValue:  fmt.Sprintf("HTTP %d", prev.StatusCode),
				NewValue:  "offline",
				Summary:   fmt.Sprintf("资产离线: %s (原状态码 %d)", curr.Host, prev.StatusCode),
				CreatedAt: now,
			})
			continue
		}
		if !prev.Online && curr.Online {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventAssetOnline,
				Severity:  "info",
				OldValue:  "offline",
				NewValue:  fmt.Sprintf("HTTP %d %s", curr.StatusCode, curr.Title),
				Summary:   fmt.Sprintf("资产恢复上线: %s (状态码 %d, 标题: %s)", curr.Host, curr.StatusCode, emptyFallback(curr.Title, "无")),
				CreatedAt: now,
			})
		}

		// HTTP Status change
		if prev.Online && curr.Online && prev.StatusCode != curr.StatusCode {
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

		// Title change
		if prev.Online && curr.Online && prev.Title != curr.Title {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventTitleChange,
				Severity:  "warning",
				OldValue:  prev.Title,
				NewValue:  curr.Title,
				Summary:   fmt.Sprintf("网页标题变更: %s (\"%s\" -> \"%s\")", curr.Host, prev.Title, curr.Title),
				CreatedAt: now,
			})
		}

		// Non-CDN IP change (Anti-noise: skip IP rotation behind CDN)
		if !curr.IsCDN && prev.IPs != "" && curr.IPs != "" && prev.IPs != curr.IPs {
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

		// DOM skeleton change (only when title didn't already change, to reduce duplicate noise)
		if prev.Online && curr.Online && prev.DOMHash != "" && curr.DOMHash != "" && prev.DOMHash != curr.DOMHash && prev.Title == curr.Title {
			events = append(events, model.AssetEvent{
				TargetID:  targetID,
				Host:      curr.Host,
				EventType: model.EventDOMChange,
				Severity:  "info",
				OldValue:  prev.DOMHash,
				NewValue:  curr.DOMHash,
				Summary:   fmt.Sprintf("页面结构变化: %s (DOM 指纹 %s -> %s)", curr.Host, prev.DOMHash, curr.DOMHash),
				CreatedAt: now,
			})
		}

		// Dangling CNAME / subdomain takeover risk (read-only alert)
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

		// TLS Certificate expiring within 14 days (alert only when newly entering <=14d or at key thresholds)
		if curr.CertNotAfter != nil {
			daysLeft := int(time.Until(*curr.CertNotAfter).Hours() / 24)
			wasSafe := !exists || prev.CertNotAfter == nil || int(time.Until(*prev.CertNotAfter).Hours()/24) > 14
			isThreshold := daysLeft == 14 || daysLeft == 7 || daysLeft == 3 || daysLeft <= 1
			if daysLeft >= 0 && daysLeft <= 14 && (wasSafe || isThreshold) {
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

	return events
}

func emptyFallback(s, fb string) string {
	if s == "" {
		return fb
	}
	return s
}
