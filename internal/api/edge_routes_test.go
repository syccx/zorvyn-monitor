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

func TestEdgePrecisionRoutesOverHTTP(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "api_test.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	target := &model.Target{Name: "测试高校", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(target); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}

	assets := []model.Asset{
		{TargetID: target.ID, Host: "devops.example.edu.cn", Scheme: "http", StatusCode: 200, Online: true, Title: "Jenkins 登录", TechStack: "Jenkins", HasPassword: true},
		{TargetID: target.ID, Host: "squid1.example.edu.cn", Scheme: "http", StatusCode: 400, Online: true, Title: "ERROR: The requested URL could not be retrieved", Server: "squid/4.15"},
		{TargetID: target.ID, Host: "vpn映射.example.edu.cn", Scheme: "https", StatusCode: 483, Online: true, Title: "内网资源访问提示"},
	}
	// Replace non-ASCII hostname with valid DNS name for testing
	assets[2].Host = "oa-intranet.example.edu.cn"
	collector.ClassifyEdgeAssets(assets)
	if err := st.SaveScanBatch(target.ID, assets, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch: %v", err)
	}

	srv := NewServer(st, scheduler.New(st, collector.New(2)), fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	getJSON := func(method, path string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req, _ := http.NewRequest(method, ts.URL+path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}

	// 1. edge/meta
	code, meta := getJSON("GET", "/api/edge/meta", nil)
	if code != 200 {
		t.Fatalf("GET /api/edge/meta = %d", code)
	}
	if cats, ok := meta["edge_categories"].([]any); !ok || len(cats) != len(collector.EdgeCategories) {
		t.Fatalf("unexpected edge_categories: %v", meta["edge_categories"])
	}

	// 2. manual classification
	stored, err := st.GetAssetsByTarget(target.ID)
	if err != nil || len(stored) == 0 {
		t.Fatalf("GetAssetsByTarget: %v len=%d", err, len(stored))
	}
	var devopsID int64
	for _, a := range stored {
		if a.Host == "devops.example.edu.cn" {
			devopsID = a.ID
		}
	}
	if devopsID == 0 {
		t.Fatal("devops asset not found")
	}
	code, upd := getJSON("PUT", "/api/assets/"+itoa(devopsID)+"/classification", map[string]string{"manual_category": "数据库与中间件", "manual_tier": "edge"})
	if code != 200 || upd["edge_category"] != "数据库与中间件" || upd["asset_tier"] != "edge" {
		t.Fatalf("PUT classification failed: %d %v", code, upd)
	}

	// Invalid category -> 400
	code, _ = getJSON("PUT", "/api/assets/"+itoa(devopsID)+"/classification", map[string]string{"manual_category": "不存在分类", "manual_tier": "edge"})
	if code != 400 {
		t.Fatalf("expected 400 for invalid manual category, got %d", code)
	}

	// 3. offline reclassify -> manual override must survive
	code, rc := getJSON("POST", "/api/maintenance/reclassify", nil)
	if code != 200 {
		t.Fatalf("POST /api/maintenance/reclassify = %d %v", code, rc)
	}
	after, _ := st.GetAssetByID(devopsID)
	if after == nil || after.EdgeCategory != "数据库与中间件" || after.AssetTier != "edge" || after.ManualCategory != "数据库与中间件" {
		t.Fatalf("manual override lost after reclassify: %+v", after)
	}

	// 4. batch ignore with whitelist
	code, bi := getJSON("POST", "/api/assets/batch-ignore", map[string]any{
		"target_id": target.ID, "field": "service_state", "value": "proxy_default", "match_mode": "exact", "exclude_ignored": true,
	})
	if code != 200 {
		t.Fatalf("POST batch-ignore failed: %d %v", code, bi)
	}
	if n, _ := bi["ignored_count"].(float64); n < 1 {
		t.Fatalf("expected >=1 proxy_default ignored, got %v", bi)
	}
	code, _ = getJSON("POST", "/api/assets/batch-ignore", map[string]any{
		"target_id": target.ID, "field": "host; DROP TABLE assets", "value": "x",
	})
	if code != 400 {
		t.Fatalf("expected 400 for unsafe batch-ignore field, got %d", code)
	}

	// 5. intranet exposed list
	code, _ = getJSON("GET", "/api/assets/intranet-exposed?target_id="+itoa(target.ID), nil)
	if code != 200 {
		t.Fatalf("GET /api/assets/intranet-exposed = %d", code)
	}
	resp, err := http.Get(ts.URL + "/api/assets/intranet-exposed?target_id=" + itoa(target.ID))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var intr []model.Asset
	if err := json.NewDecoder(resp.Body).Decode(&intr); err != nil {
		t.Fatalf("decode intranet list: %v", err)
	}
	for _, a := range intr {
		if a.ServiceState != model.ServiceStateIntranetPublished {
			t.Fatalf("non-intranet asset in intranet-exposed endpoint: %s state=%s", a.Host, a.ServiceState)
		}
	}

	// 6. non-web TCP screenshot rejected before invoking chromedp
	_ = st.UpsertAsset(&model.Asset{TargetID: target.ID, Host: "redis.example.edu.cn:6379", Scheme: "tcp", ServiceState: model.ServiceStateBanner, Online: true, EffectiveOnline: true, Banner: "Redis +PONG"})
	all, _ := st.GetAssetsByTarget(target.ID)
	for _, a := range all {
		if a.Scheme == "tcp" {
			code, body := getJSON("POST", "/api/assets/"+itoa(a.ID)+"/screenshot", nil)
			if code != 400 {
				t.Fatalf("expected 400 for tcp screenshot, got %d %v", code, body)
			}
		}
	}
}

func itoa(v int64) string {
	b, _ := json.Marshal(v)
	return string(b)
}
