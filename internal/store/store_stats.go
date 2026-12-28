package store

import (
	"time"
	"zorvyn-monitor/internal/model"
)

// onlineEffectiveSQL is the single source of truth for "有效在线" across GetStats,
// GetTargetSummaries, cleanup and UI KPIs (same predicate as model effective online:
// Online AND live/auth/banner AND not WebVPN external, ignoring user 'ignored' flag
// only where explicitly handled — asset cards count effective_online which excludes ignored).
const onlineEffectiveSQL = `COALESCE(effective_online, 0) = 1`

func (s *Store) GetStats() (*model.DashboardStats, error) {
	st := &model.DashboardStats{}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM targets`).Scan(&st.TotalTargets); err != nil {
		return nil, err
	}
	if err := s.db.QueryRow(`SELECT COALESCE(SUM(CASE WHEN COALESCE(is_external_vpn, 0) = 0 AND COALESCE(service_state, '') != 'webvpn_external' THEN 1 ELSE 0 END), 0), COALESCE(SUM(CASE WHEN `+onlineEffectiveSQL+` THEN 1 ELSE 0 END), 0) FROM assets`).Scan(&st.TotalAssets, &st.OnlineAssets); err != nil {
		return nil, err
	}
	since := time.Now().Add(-24 * time.Hour)
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE created_at >= ? AND `+notIgnoredEventCond, dbTime(since)).Scan(&st.EventsLast24h); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *Store) CountTargetEvents24h(targetID int64) int {
	var c int
	since := time.Now().Add(-24 * time.Hour)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM asset_events WHERE target_id = ? AND created_at >= ? AND `+notIgnoredEventCond, targetID, dbTime(since)).Scan(&c)
	return c
}

// TargetSummary aggregates target counts in lightweight SQL GROUP BY passes (using persisted classification),
// avoiding N+1 full-row queries. Counts exclude WebVPN external mappings and pure proxy/WAF noise.
type TargetSummary struct {
	AssetCount      int
	OnlineCount     int // 有效在线（真实 Web/认证/Banner 服务）
	RawOnlineCount  int // HTTP 有响应（含拦截/代理默认页）
	EdgeCount       int
	DormantCount    int
	Events24h       int
	IntranetCount   int
	WebVPNCount     int
	ProxyNoiseCount int
}

// GetTargetSummaries aggregates per-target counts in pure SQL using persisted classification
// fields (no full-table scan into Go structs and no re-classification per request).
func (s *Store) GetTargetSummaries() (map[int64]TargetSummary, error) {
	out := make(map[int64]TargetSummary)
	since := time.Now().Add(-24 * time.Hour)
	rows, err := s.db.Query(`
		SELECT target_id,
			COALESCE(SUM(CASE WHEN COALESCE(online,0)=1 THEN 1 ELSE 0 END), 0) AS raw_online,
			COALESCE(SUM(CASE WHEN COALESCE(is_external_vpn,0)=1 OR COALESCE(service_state,'')='webvpn_external' THEN 1 ELSE 0 END), 0) AS webvpn_cnt,
			COALESCE(SUM(CASE WHEN NOT (COALESCE(is_external_vpn,0)=1 OR COALESCE(service_state,'')='webvpn_external') THEN 1 ELSE 0 END), 0) AS asset_cnt,
			COALESCE(SUM(CASE WHEN NOT (COALESCE(is_external_vpn,0)=1 OR COALESCE(service_state,'')='webvpn_external') AND ` + onlineEffectiveSQL + ` THEN 1 ELSE 0 END), 0) AS online_cnt,
			COALESCE(SUM(CASE WHEN COALESCE(service_state,'')='intranet_published' AND NOT (COALESCE(is_external_vpn,0)=1 OR COALESCE(service_state,'')='webvpn_external') THEN 1 ELSE 0 END), 0) AS intranet_cnt,
			COALESCE(SUM(CASE WHEN COALESCE(service_state,'') IN ('block','proxy_default','unconfigured','soft_404') AND NOT (COALESCE(is_external_vpn,0)=1 OR COALESCE(service_state,'')='webvpn_external') THEN 1 ELSE 0 END), 0) AS proxy_noise_cnt,
			COALESCE(SUM(CASE WHEN COALESCE(asset_tier,'')='edge' AND COALESCE(ignored,0)=0 AND NOT (COALESCE(is_external_vpn,0)=1 OR COALESCE(service_state,'')='webvpn_external') THEN 1 ELSE 0 END), 0) AS edge_cnt,
			COALESCE(SUM(CASE WHEN COALESCE(dormant,0)=1 THEN 1 ELSE 0 END), 0) AS dormant_cnt
		FROM assets GROUP BY target_id
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var tid int64
		var ts TargetSummary
		if err := rows.Scan(&tid, &ts.RawOnlineCount, &ts.WebVPNCount, &ts.AssetCount, &ts.OnlineCount, &ts.IntranetCount, &ts.ProxyNoiseCount, &ts.EdgeCount, &ts.DormantCount); err != nil {
			return nil, err
		}
		out[tid] = ts
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	erows, err := s.db.Query(`SELECT target_id, COUNT(*) FROM asset_events WHERE created_at >= ? AND `+notIgnoredEventCond+` GROUP BY target_id`, dbTime(since))
	if err != nil {
		return nil, err
	}
	defer erows.Close()
	for erows.Next() {
		var tid int64
		var cnt int
		if erows.Scan(&tid, &cnt) == nil {
			ts := out[tid]
			ts.Events24h = cnt
			out[tid] = ts
		}
	}
	return out, erows.Err()
}
