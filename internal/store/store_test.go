package store

import (
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestStoreLifecycleAndBaseline(t *testing.T) {
	st, err := New(":memory:")
	if err != nil {
		t.Fatalf("open memory db: %v", err)
	}
	defer st.Close()

	tg := &model.Target{Name: "T", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(tg); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	assets := make([]model.Asset, 0, 6000)
	for i := 0; i < 6000; i++ {
		assets = append(assets, model.Asset{
			TargetID: tg.ID, Host: "h" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + string(rune('a'+i/676)),
			Online: i%2 == 0, FirstSeenAt: now, LastSeenAt: now,
		})
	}
	if err := st.SaveScanBatch(tg.ID, assets, []model.AssetEvent{
		{TargetID: tg.ID, Host: assets[0].Host, EventType: model.EventNewAsset, Severity: "info", Summary: "s", CreatedAt: now},
	}, now); err != nil {
		t.Fatal(err)
	}

	// Verify no 5000 limit when listing all assets
	all, err := st.GetAssetsByTarget(0)
	if err != nil || len(all) != 6000 {
		t.Fatalf("expected 6000 assets, got %d (err=%v)", len(all), err)
	}

	// Ignored asset must not count in 24h stats or ListEvents
	got, err := st.GetAssetsByTarget(tg.ID)
	if err != nil {
		t.Fatal(err)
	}
	id0 := got[0].ID
	_, _ = st.ToggleAssetIgnore(id0)
	got0, _ := st.GetAssetByID(id0)
	evs, err := st.ListEvents(tg.ID, 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Host == got0.Host {
			t.Fatalf("ignored host %s should not appear in ListEvents", got0.Host)
		}
	}

	// Reset baseline clears events and last_scan_at, keeps asset metadata
	if _, err := st.ResetTargetBaseline(tg.ID); err != nil {
		t.Fatal(err)
	}
	tAfter, _ := st.GetTarget(tg.ID)
	if tAfter.LastScanAt != nil {
		t.Fatal("expected LastScanAt nil after baseline reset")
	}
	stIgnored, _ := st.GetAssetByID(got0.ID)
	if !stIgnored.Ignored {
		t.Fatal("expected ignored flag to be preserved after baseline reset")
	}
}
