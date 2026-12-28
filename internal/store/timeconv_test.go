package store

import (
	"path/filepath"
	"testing"
	"time"
	"zorvyn-monitor/internal/model"
)

// TestTimestampCanonicalizationAndMixedFormats verifies that legacy Go time.String() values
// (with "+0800 CST m=..." monotonic suffix) and UTC CURRENT_TIMESTAMP strings do not corrupt
// 24h event windows or last_seen_at comparisons, and that startup migration normalizes them.
func TestTimestampCanonicalizationAndMixedFormats(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ts.db")
	st, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Simulate legacy rows written before normalization marker:
	// Event A: 2 hours ago, stored in legacy local Go String() format (+0800 CST m=...)
	// Event B: 2 hours ago, stored as UTC CURRENT_TIMESTAMP-like naive string
	// Event C: 30 days ago, stored in legacy format
	tnow := time.Now()
	cst := time.FixedZone("CST", 8*3600)
	legacyLocal := tnow.In(cst).Add(-2*time.Hour).Format("2006-01-02 15:04:05.999999999") + " +0800 CST m=+116.439042901"
	naiveUTC := tnow.UTC().Add(-2 * time.Hour).Format("2006-01-02 15:04:05")
	veryOld := tnow.In(cst).AddDate(0, 0, -30).Format("2006-01-02 15:04:05") + " +0800 CST"

	tgt := &model.Target{Name: "t", RootDomain: "ts-test.example.com", Enabled: true}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}
	_, err = st.wdb.Exec(`INSERT INTO asset_events (target_id, host, event_type, severity, summary, created_at) VALUES
		(?, 'a.example.com', 'NEW_ASSET', 'info', 'legacy local', ?),
		(?, 'b.example.com', 'NEW_ASSET', 'info', 'naive utc', ?),
		(?, 'c.example.com', 'NEW_ASSET', 'info', 'very old', ?)`,
		tgt.ID, legacyLocal, tgt.ID, naiveUTC, tgt.ID, veryOld)
	if err != nil {
		t.Fatal(err)
	}
	// Reset marker to simulate a DB that predates normalization, then re-open store (runs migrate).
	if err := st.SetSetting("time_format_normalized_v1", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	st2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	// EventsLast24h must include BOTH 2h-ago events (not drop legacy +0800 or misread timezone offset).
	stats, err := st2.GetStats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.EventsLast24h != 2 {
		t.Fatalf("EventsLast24h = %d, want 2 (legacy local + UTC naive within 24h, 30d-old excluded)", stats.EventsLast24h)
	}

	// CleanupOldEvents(7) must delete ONLY the 30-day-old event, never the 2h-ago ones.
	n, err := st2.CleanupOldEvents(7)
	if err != nil || n != 1 {
		t.Fatalf("CleanupOldEvents(7) removed %d (err=%v), want exactly 1", n, err)
	}

	// Timestamp order: ORDER BY created_at DESC must put 2h-ago events above 30d-ago event (chronological, not lexical).
	since := tnow.Add(-time.Hour)
	recent, err := st2.ListEventsSince(tgt.ID, since, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(recent) != 0 {
		// Both 2h-ago events are older than 1h ago -> must NOT appear in last 1h window.
		t.Fatalf("ListEventsSince(1h ago) returned %d old events — timestamp comparison wrong", len(recent))
	}
	since3h := tnow.Add(-3 * time.Hour)
	recent3h, err := st2.ListEventsSince(tgt.ID, since3h, 100)
	if err != nil || len(recent3h) != 2 {
		t.Fatalf("ListEventsSince(3h ago) expected 2 events, got %d (err=%v)", len(recent3h), err)
	}
	for _, e := range recent3h {
		if d := time.Since(e.CreatedAt); d < 90*time.Minute || d > 150*time.Minute {
			t.Fatalf("event created_at mis-parsed after normalization: %v (delta %v)", e.CreatedAt, d)
		}
	}
}

func TestEventsHideNoiseAndQuickStats(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "evstats.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tgt := &model.Target{Name: "统计学校", RootDomain: "evstats.edu.cn", Enabled: true}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	evs := []model.AssetEvent{
		{TargetID: tgt.ID, Host: "n1.evstats.edu.cn", EventType: model.EventAssetOnline, Severity: "info", Summary: "资产恢复上线: n1.evstats.edu.cn (状态码 404, 标题: 无)", CreatedAt: now},
		{TargetID: tgt.ID, Host: "n2.evstats.edu.cn", EventType: model.EventTitleChange, Severity: "warning", OldValue: "首页", NewValue: "302 Found", Summary: `网页标题变更: ("首页" → "302 Found")`, CreatedAt: now},
		{TargetID: tgt.ID, Host: "ok.evstats.edu.cn", EventType: model.EventAssetOnline, Severity: "info", Summary: "资产恢复上线: ok.evstats.edu.cn (状态码 200, 标题: 教务处)", CreatedAt: now},
		{TargetID: tgt.ID, Host: "wl.evstats.edu.cn", EventType: model.EventWatchlistMatch, Severity: "critical", Summary: "命中通杀组件规则", CreatedAt: now},
		{TargetID: tgt.ID, Host: "ip.evstats.edu.cn", EventType: model.EventIPChange, Severity: "warning", OldValue: "1.1.1.1", NewValue: "2.2.2.2", Summary: "IP 变更", CreatedAt: now},
	}
	for i := range evs {
		if err := st.InsertEvent(&evs[i]); err != nil {
			t.Fatal(err)
		}
	}

	rawStats, err := st.GetEventQuickStats(tgt.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if rawStats["all"] != 5 || rawStats["online"] != 2 || rawStats["changes"] != 2 || rawStats["watchlist"] != 1 || rawStats["critical"] != 1 {
		t.Fatalf("unexpected raw stats: %+v", rawStats)
	}
	cleanStats, err := st.GetEventQuickStats(tgt.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if cleanStats["all"] != 3 || cleanStats["online"] != 1 || cleanStats["changes"] != 1 {
		t.Fatalf("unexpected clean stats (404 & 302 noise should be dropped): %+v", cleanStats)
	}

	// Comma-separated EventType filter.
	filtered, total, err := st.ListEventsPage(EventFilter{TargetID: tgt.ID, EventType: "TITLE_CHANGE,IP_CHANGE", HideNoise: true}, 0, 20)
	if err != nil || total != 1 || len(filtered) != 1 || filtered[0].Host != "ip.evstats.edu.cn" {
		t.Fatalf("expected only ip.evstats.edu.cn, got total=%d len=%d err=%v", total, len(filtered), err)
	}
}
