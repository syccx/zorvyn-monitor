package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/store"
)

func TestAssetGraphEndpoint_TargetAndAssetRoot(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "graph_test.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	tgt := &model.Target{
		Name:          "图谱测试大学",
		RootDomain:    "graph.edu.cn",
		Category:      "edu",
		EduType:       "大学/高校",
		Enabled:       true,
		IntervalHours: 24,
	}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	if err := st.SaveScanBatch(tgt.ID, []model.Asset{
		{
			TargetID: tgt.ID, Host: "oa.graph.edu.cn", Scheme: "https", StatusCode: 200,
			Title: "OA 系统", IPs: "202.112.1.10", Online: true, AssetTier: "edge", EdgeScore: 80, ServiceState: model.ServiceStateLive,
		},
		{
			TargetID: tgt.ID, Host: "www.graph.edu.cn", Scheme: "https", StatusCode: 200,
			Title: "图谱测试大学官网", IPs: "202.112.1.10", Online: true, AssetTier: "main", EdgeScore: 10, ServiceState: model.ServiceStateLive,
		},
	}, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch: %v", err)
	}

	srv := NewServer(st, nil, fstest.MapFS{"web/index.html": {Data: []byte("ok")}})
	h := srv.Handler()

	// 1. Rooted at target
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/assets/graph?target_id=%d&depth=2", tgt.ID), nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("graph target status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp graphResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode graph response: %v", err)
	}
	if resp.Stats["assets"] != 2 || resp.Stats["ips"] != 1 || resp.Stats["edge"] < 1 {
		t.Fatalf("unexpected target graph stats: %+v", resp.Stats)
	}
	if len(resp.Nodes) < 4 || len(resp.Links) < 4 || len(resp.Tree.Children) != 2 {
		t.Fatalf("unexpected graph structure: nodes=%d links=%d tree=%d", len(resp.Nodes), len(resp.Links), len(resp.Tree.Children))
	}

	// 2. Rooted at specific asset (should discover co-hosted sibling hr.graph.edu.cn via shared IP 202.112.1.10)
	assets, _ := st.GetAssetsByTarget(tgt.ID)
	var oaID int64
	for _, a := range assets {
		if a.Host == "oa.graph.edu.cn" {
			oaID = a.ID
		}
	}
	req2 := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/assets/graph?asset_id=%d&depth=2", oaID), nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 {
		t.Fatalf("graph asset status=%d body=%s", rec2.Code, rec2.Body.String())
	}
	var resp2 graphResponse
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode asset graph response: %v", err)
	}
	foundSibling := false
	for _, n := range resp2.Nodes {
		if n.Name == "www.graph.edu.cn" {
			foundSibling = true
		}
	}
	if !foundSibling {
		t.Fatalf("expected co-hosted sibling www.graph.edu.cn in asset-rooted graph, got nodes: %+v", resp2.Nodes)
	}
}
