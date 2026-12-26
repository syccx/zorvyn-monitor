package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

// TestPurgeLegacyOfflineEvents verifies that the offline alerts written by the
// pre-fix binary (which could not tell a DNS failure from a real outage) are
// removed together with their restore events, while events written by the
// current binary are kept.
func TestPurgeLegacyOfflineEvents(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(target); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	now := time.Now()
	events := []model.AssetEvent{
		{TargetID: target.ID, Host: "a.example.edu.cn", EventType: model.EventAssetOffline, Severity: "warning",
			Summary: "资产离线: a.example.edu.cn (原状态码 200)", CreatedAt: now.Add(-2 * time.Hour)},
		{TargetID: target.ID, Host: "a.example.edu.cn", EventType: model.EventAssetOnline, Severity: "info",
			NewValue: "HTTP 200 ok", Summary: "资产恢复上线: a.example.edu.cn (状态码 200, 标题: ok)", CreatedAt: now.Add(-time.Hour)},
		{TargetID: target.ID, Host: "b.example.edu.cn", EventType: model.EventAssetOffline, Severity: "warning",
			Summary: "资产离线: b.example.edu.cn (连续 2 轮不可达，原: HTTP 200)", CreatedAt: now.Add(-time.Hour)},
		// Modern online event for the SAME host as a legacy offline event: must survive.
		{TargetID: target.ID, Host: "a.example.edu.cn", EventType: model.EventAssetOnline, Severity: "info",
			NewValue: "https [200] ok", Summary: "资产恢复上线: a.example.edu.cn (状态码 200, 标题: ok)", CreatedAt: now.Add(-30 * time.Minute)},
		// Legacy-format online event whose preceding offline event is older than 72h: must survive.
		{TargetID: target.ID, Host: "c.example.edu.cn", EventType: model.EventAssetOnline, Severity: "info",
			NewValue: "HTTP 200 old", Summary: "资产恢复上线: c.example.edu.cn (状态码 200, 标题: old)", CreatedAt: now.Add(-80 * time.Hour)},
	}
	if err := st.SaveScanBatch(target.ID, nil, events, now); err != nil {
		t.Fatalf("SaveScanBatch: %v", err)
	}

	deleted, err := st.PurgeLegacyOfflineEvents()
	if err != nil {
		t.Fatalf("PurgeLegacyOfflineEvents: %v", err)
	}
	if deleted != 2 {
		t.Fatalf("expected 2 legacy events purged, got %d", deleted)
	}

	list, err := st.ListEvents(target.ID, 50)
	if err != nil {
		t.Fatalf("ListEvents: %v", err)
	}
	// Remaining: b's modern offline + a's modern online + c's unpaired legacy online.
	got := map[string]int{}
	for _, e := range list {
		got[e.Host]++
	}
	if len(list) != 3 || got["b.example.edu.cn"] != 1 || got["a.example.edu.cn"] != 1 || got["c.example.edu.cn"] != 1 {
		t.Fatalf("expected modern offline(b) + modern online(a) + unpaired(c) to remain, got %+v", list)
	}
}
