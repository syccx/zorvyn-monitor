package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

func TestEventManualDeletionOverHTTP(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "event_del.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	t1 := &model.Target{Name: "目标一", RootDomain: "one.edu.cn", Enabled: true, IntervalHours: 24}
	t2 := &model.Target{Name: "目标二", RootDomain: "two.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(t1); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTarget(t2); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	// Seed baseline assets via SaveScanBatch so we can verify asset inventory stays intact.
	assets1 := []model.Asset{
		{TargetID: t1.ID, Host: "a.one.edu.cn", Online: true, StatusCode: 200, Title: "A"},
		{TargetID: t1.ID, Host: "b.one.edu.cn", Online: true, StatusCode: 200, Title: "B"},
	}
	if err := st.SaveScanBatch(t1.ID, assets1, nil, now); err != nil {
		t.Fatal(err)
	}
	assets2 := []model.Asset{{TargetID: t2.ID, Host: "c.two.edu.cn", Online: true, StatusCode: 200, Title: "C"}}
	if err := st.SaveScanBatch(t2.ID, assets2, nil, now); err != nil {
		t.Fatal(err)
	}

	evs := []model.AssetEvent{
		{TargetID: t1.ID, Host: "a.one.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产 a", CreatedAt: now},
		{TargetID: t1.ID, Host: "b.one.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产 b", CreatedAt: now},
		{TargetID: t1.ID, Host: "a.one.edu.cn", EventType: model.EventTitleChange, Severity: "warning", Summary: "标题变更", CreatedAt: now},
		{TargetID: t2.ID, Host: "c.two.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产 c", CreatedAt: now},
	}
	for i := range evs {
		if err := st.InsertEvent(&evs[i]); err != nil {
			t.Fatal(err)
		}
	}

	srv := NewServer(st, scheduler.New(st, collector.New(2)), fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	doReq := func(method, path string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	totalEvents := func() int {
		_, out := doReq("GET", "/api/events?paged=1&page_size=50", nil)
		return int(out["total"].(float64))
	}

	if totalEvents() != 4 {
		t.Fatalf("expected 4 events initially, got %d", totalEvents())
	}

	// Invalid ID -> 400
	if code, _ := doReq("DELETE", "/api/events/abc", nil); code != 400 {
		t.Fatalf("expected 400 for invalid event id, got %d", code)
	}

	// Empty body must never wipe events
	if code, _ := doReq("POST", "/api/events/batch-delete", map[string]any{}); code != 400 {
		t.Fatalf("expected 400 for empty batch-delete body, got %d", code)
	}

	// Single delete by ID (dedup tested separately) removes only the event row, keeps asset row.
	code, out := doReq("DELETE", "/api/events/"+itoa(evs[0].ID), nil)
	if code != 200 || out["deleted"].(float64) != 1 {
		t.Fatalf("single delete failed: code=%d out=%v", code, out)
	}
	if totalEvents() != 3 {
		t.Fatalf("expected 3 events after single delete, got %d", totalEvents())
	}
	remaining1, _ := st.GetAssetsByTarget(t1.ID)
	if len(remaining1) != 2 {
		t.Fatalf("asset inventory must not be modified by event deletion, got %d rows", len(remaining1))
	}

	// Batch delete by IDs with duplicate entries
	code, out = doReq("POST", "/api/events/batch-delete", map[string]any{"ids": []int64{evs[1].ID, evs[1].ID}})
	if code != 200 || out["deleted"].(float64) != 1 {
		t.Fatalf("batch delete by ids failed: code=%d out=%v", code, out)
	}
	if totalEvents() != 2 {
		t.Fatalf("expected 2 events after batch id delete, got %d", totalEvents())
	}

	// Filter delete scoped to target 1 and event_type NEW_ASSET must not touch TITLE_CHANGE or target 2.
	fresh := &model.AssetEvent{TargetID: t1.ID, Host: "a.one.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "残留首扫事件", CreatedAt: now}
	if err := st.InsertEvent(fresh); err != nil {
		t.Fatal(err)
	}
	code, out = doReq("POST", "/api/events/batch-delete", map[string]any{
		"all_filtered": true, "event_type": "NEW_ASSET", "target_id": t1.ID,
	})
	if code != 200 || out["deleted"].(float64) != 1 {
		t.Fatalf("filter delete NEW_ASSET on target1 failed: code=%d out=%v", code, out)
	}
	if totalEvents() != 2 {
		t.Fatalf("expected 2 events left (TITLE_CHANGE of t1 + NEW_ASSET of t2), got %d", totalEvents())
	}
	left, _ := st.GetAssetsByTarget(t1.ID)
	if len(left) != 2 {
		t.Fatalf("expected target1 asset inventory unchanged (2), got %d", len(left))
	}
}
