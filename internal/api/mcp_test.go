package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/store"
)

func TestMCPEndpoint_ListAndCallTools(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "mcp_test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	tgt := &model.Target{
		Name:          "测试大学",
		RootDomain:    "test-edu.edu.cn",
		Category:      "edu",
		EduType:       "大学/高校",
		Enabled:       true,
		IntervalHours: 24,
	}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatalf("create target: %v", err)
	}
	if err := st.SaveScanBatch(tgt.ID, []model.Asset{{
		TargetID:     tgt.ID,
		Host:         "oa.test-edu.edu.cn",
		Scheme:       "https",
		StatusCode:   200,
		Title:        "测试大学 OA 后台",
		TechStack:    "SpringBoot",
		Online:       true,
		AssetTier:    "edge",
		EdgeScore:    75,
		EdgeCategory: "业务应用系统",
		ServiceState: model.ServiceStateLive,
	}}, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch: %v", err)
	}

	srv := NewServer(st, nil, fstest.MapFS{"web/index.html": {Data: []byte("ok")}})
	h := srv.Handler()

	postMCP := func(payload map[string]any) map[string]any {
		t.Helper()
		body, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /mcp status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode MCP response: %v (body=%s)", err, rec.Body.String())
		}
		return out
	}

	// 1. tools/list should expose our 6 Zorvyn tools
	listResp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/list",
	})
	rawJSON, _ := json.Marshal(listResp)
	for _, toolName := range []string{
		"zorvyn_status",
		"zorvyn_list_targets",
		"zorvyn_search_assets",
		"zorvyn_watchlist_matches",
		"zorvyn_recent_events",
		"zorvyn_trigger_scan",
	} {
		if !strings.Contains(string(rawJSON), toolName) {
			t.Fatalf("tools/list missing %q: %s", toolName, string(rawJSON))
		}
	}

	// 2. Call zorvyn_search_assets with tier=edge (brief view)
	callResp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "zorvyn_search_assets",
			"arguments": map[string]any{
				"query": "OA",
				"tier":  "edge",
			},
		},
	})
	callRaw, _ := json.Marshal(callResp)
	if !strings.Contains(string(callRaw), "oa.test-edu.edu.cn") || !strings.Contains(string(callRaw), "brief") {
		t.Fatalf("unexpected zorvyn_search_assets response: %s", string(callRaw))
	}

	// 3. Call zorvyn_status
	statusResp := postMCP(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "zorvyn_status",
		},
	})
	statusRaw, _ := json.Marshal(statusResp)
	if !strings.Contains(string(statusRaw), AppVersion) {
		t.Fatalf("zorvyn_status missing AppVersion %q: %s", AppVersion, string(statusRaw))
	}
}
