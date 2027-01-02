package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestGlobalSearchAssets_FOFASyntaxAndFallback(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "search_test.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	t1 := &model.Target{Name: "湖南农业大学", RootDomain: "hunau.edu.cn", Category: "edu", Enabled: true, IntervalHours: 24}
	t2 := &model.Target{Name: "长沙理工大学", RootDomain: "csust.edu.cn", Category: "edu", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(t1); err != nil {
		t.Fatalf("CreateTarget t1: %v", err)
	}
	if err := st.CreateTarget(t2); err != nil {
		t.Fatalf("CreateTarget t2: %v", err)
	}

	if err := st.SaveScanBatch(t1.ID, []model.Asset{
		{
			TargetID: t1.ID, Host: "oa.hunau.edu.cn:8080", Scheme: "http", StatusCode: 200,
			Title: "农大办公后台", TechStack: "SpringBoot,Vue", IPs: "202.112.1.10",
			Online: true, AssetTier: "edge", EdgeScore: 80, ServiceState: model.ServiceStateLive,
		},
		{
			TargetID: t1.ID, Host: "www.hunau.edu.cn", Scheme: "https", StatusCode: 200,
			Title: "湖南农业大学官网", TechStack: "Nginx", IPs: "202.112.1.20",
			Online: true, AssetTier: "main", EdgeScore: 10, ServiceState: model.ServiceStateLive,
		},
	}, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch t1: %v", err)
	}
	if list, err := st.GetAssetsByTarget(t1.ID); err == nil {
		for _, a := range list {
			if a.Host == "www.hunau.edu.cn" {
				_ = st.UpdateAssetTestStatus(a.ID, "tested_safe", nil)
			}
		}
	}
	if err := st.SaveScanBatch(t2.ID, []model.Asset{
		{
			TargetID: t2.ID, Host: "vpn.csust.edu.cn", Scheme: "https", StatusCode: 403,
			Title: "禁止访问", TechStack: "Nginx", IPs: "202.112.2.30",
			Online: true, AssetTier: "edge", EdgeScore: 50, ServiceState: model.ServiceStateBlock,
		},
	}, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch t2: %v", err)
	}

	// 1. FOFA AND query: status:200 && title:后台
	res, err := st.GlobalSearchAssets(`status:200 && title:后台`, 30)
	if err != nil || len(res) != 1 || res[0].Host != "oa.hunau.edu.cn:8080" {
		t.Fatalf("expected oa.hunau.edu.cn:8080, got len=%d err=%v res=%+v", len(res), err, res)
	}

	// 2. FOFA OR query: port:8080 || status:403
	res, err = st.GlobalSearchAssets(`port:8080 || status:403`, 30)
	if err != nil || len(res) != 2 {
		t.Fatalf("expected 2 matches for port:8080 || status:403, got len=%d err=%v", len(res), err)
	}

	// 3. School + tier + untested filter
	res, err = st.GlobalSearchAssets(`school:农业 && tier:edge && tested:0`, 30)
	if err != nil || len(res) != 1 || res[0].Host != "oa.hunau.edu.cn:8080" {
		t.Fatalf("expected 1 match for school+tier+tested, got len=%d err=%v", len(res), err)
	}

	// 4. Negation: status!=403 && tested:0
	res, err = st.GlobalSearchAssets(`status!=403 && tested:0`, 30)
	if err != nil || len(res) != 1 || res[0].Host != "oa.hunau.edu.cn:8080" {
		t.Fatalf("expected 1 match for negation, got len=%d err=%v", len(res), err)
	}

	// 5. Plain URL containing colon must NOT trigger syntax error (falls back cleanly)
	if _, _, structured := buildStructuredAssetSearch("https://oa.hunau.edu.cn:8080"); structured {
		t.Fatalf("URL should not be treated as structured field query")
	}

	// 6. Plain Chinese keyword still works cleanly
	res, err = st.GlobalSearchAssets("办公后台", 30)
	if err != nil || len(res) != 1 || res[0].Host != "oa.hunau.edu.cn:8080" {
		t.Fatalf("expected plain Chinese keyword fallback to work, got len=%d err=%v", len(res), err)
	}
}
