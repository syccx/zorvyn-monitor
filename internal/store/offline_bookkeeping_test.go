package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/diff"
	"zorvyn-monitor/internal/model"
)

func nowForTest() time.Time { return time.Now() }

// TestOfflineMissCountPersistence verifies that the consecutive-miss counter produced by
// the diff engine survives into SQLite. The counter drives both the "连续 N 轮不可达"
// wording and the dormancy scheduler (assets sleep after N unresolved rounds).
func TestOfflineMissCountPersistence(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "misscount.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(target); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}

	prev := []model.Asset{
		{TargetID: target.ID, Host: "a.example.edu.cn", Scheme: "https", Online: true, StatusCode: 200, Title: "ok", IPs: "1.2.3.4"},
	}
	if err := st.SaveScanBatch(target.ID, prev, nil, nowForTest()); err != nil {
		t.Fatalf("SaveScanBatch(round1): %v", err)
	}

	// Round 1 of the failure: grace period, asset must stay logically online.
	curr := []model.Asset{
		{TargetID: target.ID, Host: "a.example.edu.cn", Scheme: "https", Online: false, IPs: ""},
	}
	events := diff.Compare(target.ID, prev, curr)
	for _, ev := range events {
		if ev.EventType == model.EventAssetOffline {
			t.Fatalf("first miss must not raise an offline event: %+v", ev)
		}
	}
	if err := st.SaveScanBatch(target.ID, curr, events, nowForTest()); err != nil {
		t.Fatalf("SaveScanBatch(round2): %v", err)
	}
	row := getByHost(t, st, target.ID, "a.example.edu.cn")
	if row.MissCount != 1 {
		t.Fatalf("expected miss_count=1 after first miss, got %d", row.MissCount)
	}
	if !row.Online {
		t.Fatalf("grace round must keep the asset logically online")
	}

	// Round 2 of the failure: confirmed offline, event raised, counter advanced.
	round2 := []model.Asset{
		{TargetID: target.ID, Host: "a.example.edu.cn", Scheme: "https", Online: false, IPs: ""},
	}
	events = diff.Compare(target.ID, []model.Asset{row}, round2)
	found := false
	for _, ev := range events {
		if ev.EventType == model.EventAssetOffline {
			found = true
		}
	}
	if !found {
		t.Fatalf("second consecutive miss must raise an offline event: %+v", events)
	}
	if err := st.SaveScanBatch(target.ID, round2, events, nowForTest()); err != nil {
		t.Fatalf("SaveScanBatch(round3): %v", err)
	}
	row2 := getByHost(t, st, target.ID, "a.example.edu.cn")
	if row2.MissCount != 2 {
		t.Fatalf("expected miss_count=2 after second miss, got %d", row2.MissCount)
	}
	if row2.Online {
		t.Fatalf("asset must be offline after the confirmed second miss")
	}
}

func getByHost(t *testing.T, st *Store, targetID int64, host string) model.Asset {
	t.Helper()
	list, err := st.GetAssetsByTarget(targetID)
	if err != nil {
		t.Fatalf("GetAssetsByTarget: %v", err)
	}
	for _, a := range list {
		if a.Host == host {
			return a
		}
	}
	t.Fatalf("asset %s not found", host)
	return model.Asset{}
}
