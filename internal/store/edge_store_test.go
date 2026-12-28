package store

import (
	"strings"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestEdgeStorePersistenceAndManualOverride(t *testing.T) {
	st, err := New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Install deterministic test classifiers mimicking production contract
	SetEdgeBatchClassifier(func(list []model.Asset) {
		for i := range list {
			a := &list[i]
			a.IsExternalVPN = strings.Contains(a.Host, "webvpn-map")
			if a.IsExternalVPN {
				a.ServiceState = model.ServiceStateWebVPN
				a.AssetTier = "core"
				a.EdgeCategory = "常规业务与主页"
				a.EdgeScore = 0
				a.EffectiveOnline = false
				continue
			}
			if a.ManualCategory != "" {
				if a.ManualCategory == "core" {
					a.AssetTier = "core"
					a.EdgeCategory = "常规业务与主页"
				} else {
					a.AssetTier = "edge"
					a.EdgeCategory = a.ManualCategory
					if a.EdgeScore < 50 {
						a.EdgeScore = 50
					}
				}
			} else if a.Online && a.StatusCode == 200 {
				a.AssetTier = "edge"
				a.EdgeCategory = "关键业务入口"
				a.EdgeScore = 75
				a.ServiceState = model.ServiceStateLive
				a.EffectiveOnline = true
			} else if a.Online {
				a.ServiceState = model.ServiceStateBlock
				a.AssetTier = "core"
				a.EffectiveOnline = false
			}
			if a.ManualTier == "core" {
				a.AssetTier = "core"
				a.EdgeCategory = "常规业务与主页"
			}
		}
	})
	SetEdgeClassifier(func(a *model.Asset) {
		l := []model.Asset{*a}
		if edgeBatchClassifier != nil {
			edgeBatchClassifier(l)
		}
		*a = l[0]
	})

	tg := &model.Target{Name: "T", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(tg); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	initial := []model.Asset{
		{TargetID: tg.ID, Host: "admin.example.edu.cn", Online: true, StatusCode: 200, Title: "后台", FirstSeenAt: now, LastSeenAt: now},
		{TargetID: tg.ID, Host: "waf.example.edu.cn", Online: true, StatusCode: 403, Title: "WAF拦截页面", FirstSeenAt: now, LastSeenAt: now},
		{TargetID: tg.ID, Host: "webvpn-map.example.edu.cn", Online: true, StatusCode: 200, Title: "外部站", FirstSeenAt: now, LastSeenAt: now},
	}
	if err := st.SaveScanBatch(tg.ID, initial, nil, now); err != nil {
		t.Fatal(err)
	}

	sums, err := st.GetTargetSummaries()
	if err != nil {
		t.Fatal(err)
	}
	sum := sums[tg.ID]
	if sum.AssetCount != 2 {
		t.Fatalf("WebVPN external must be excluded from AssetCount: %+v", sum)
	}
	if sum.OnlineCount != 1 || sum.RawOnlineCount != 3 {
		t.Fatalf("expected OnlineCount(effective)=1, RawOnlineCount=3: %+v", sum)
	}
	if sum.WebVPNCount != 1 {
		t.Fatalf("expected WebVPNCount=1: %+v", sum)
	}

	// Manual classification on the waf asset -> edge 运维与DevOps
	got, _ := st.GetAssetsByTarget(tg.ID)
	var wafID int64
	for _, a := range got {
		if a.Host == "waf.example.edu.cn" {
			wafID = a.ID
		}
	}
	updated, err := st.UpdateAssetManualCategory(wafID, "edge", "运维与DevOps")
	if err != nil {
		t.Fatal(err)
	}
	if updated.AssetTier != "edge" || updated.EdgeCategory != "运维与DevOps" || updated.ManualCategory != "运维与DevOps" {
		t.Fatalf("manual override not applied in store: %+v", updated)
	}

	// Subsequent scan upsert must not wipe manual_category / manual_tier
	rescan := []model.Asset{
		{TargetID: tg.ID, Host: "waf.example.edu.cn", Online: true, StatusCode: 403, Title: "WAF拦截页面", FirstSeenAt: now, LastSeenAt: now},
	}
	// Simulate classifier run on rescan without manual fields (as if fresh struct)
	applyBatchClassifier(rescan)
	if err := st.SaveScanBatch(tg.ID, rescan, nil, now); err != nil {
		t.Fatal(err)
	}
	after, err := st.GetAssetByID(wafID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ManualCategory != "运维与DevOps" || after.AssetTier != "edge" || after.EdgeCategory != "运维与DevOps" {
		t.Fatalf("manual category lost after subsequent scan upsert: %+v", after)
	}

	// ReclassifyAll respects manual override and cleans stored title
	if _, err := st.ReclassifyAll(); err != nil {
		t.Fatal(err)
	}
	after2, _ := st.GetAssetByID(wafID)
	if after2.AssetTier != "edge" || after2.EdgeCategory != "运维与DevOps" {
		t.Fatalf("ReclassifyAll lost manual override: %+v", after2)
	}

	// Batch ignore by whitelisted field
	n, err := st.BatchIgnoreSimilar(tg.ID, "title", "WAF拦截页面", "exact", true)
	if err != nil || n != 1 {
		t.Fatalf("expected 1 row ignored by title, got n=%d err=%v", n, err)
	}
	if _, err := st.BatchIgnoreSimilar(tg.ID, "title; DROP TABLE assets", "x", "exact", true); err == nil {
		t.Fatal("expected non-whitelisted field to be rejected")
	}
	ignored, _ := st.GetAssetByID(wafID)
	if !ignored.Ignored {
		t.Fatal("expected ignored flag set")
	}
	if ignored.EffectiveOnline {
		t.Fatal("expected BatchIgnoreSimilar to clear effective_online")
	}
	// ToggleAssetIgnore must return the NEW ignored state (false when un-ignoring, true when ignoring)
	nextState, err := st.ToggleAssetIgnore(wafID)
	if err != nil || nextState {
		t.Fatalf("expected ToggleAssetIgnore to return false when un-ignoring, got %v err=%v", nextState, err)
	}
	nextState, err = st.ToggleAssetIgnore(wafID)
	if err != nil || !nextState {
		t.Fatalf("expected ToggleAssetIgnore to return true when ignoring, got %v err=%v", nextState, err)
	}
}
