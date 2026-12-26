package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

// TestDigestRoutesAndSettings checks that the daily digest test endpoint uses the
// unsaved form values sent by the UI, that a non-http webhook is rejected with a
// clear message, and that configuration errors surface without any outbound request.
func TestDigestRoutesAndSettings(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "digest_test.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	srv := NewServer(st, scheduler.New(st, collector.New(2)), fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	post := func(path string, body any) (int, map[string]any) {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		resp, err := http.Post(ts.URL+path, "application/json", &buf)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	errText := func(m map[string]any) string {
		s, _ := m["error"].(string)
		return s
	}

	// 1. No saved digest URL and no override -> clear config error.
	if code, m := post("/api/digest/send", nil); code != 400 || !strings.Contains(errText(m), "未配置每日日报 Webhook 地址") {
		t.Fatalf("empty digest: got %d %v", code, m)
	}

	// 2. The removed wecom://app scheme is rejected with a clear message (no request sent).
	code, m := post("/api/digest/send", map[string]any{"digest_webhook_url": "wecom://app"})
	if code != 400 || !strings.Contains(errText(m), "Webhook 地址格式不正确") {
		t.Fatalf("wecom://app should be rejected: got %d %v", code, m)
	}

	// 3. Unsaved override is used and reaches the given endpoint.
	var hits atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer hook.Close()
	code, m = post("/api/digest/send", map[string]any{"digest_webhook_url": hook.URL + "/hook"})
	if code != 200 {
		t.Fatalf("digest push failed: got %d %v", code, m)
	}
	if hits.Load() == 0 {
		t.Fatal("override webhook did not receive the digest")
	}

	// 4. /api/webhook/test rejects an empty URL and a non-http scheme.
	if code, m := post("/api/webhook/test", map[string]any{"webhook_url": ""}); code != 400 || !strings.Contains(errText(m), "请输入有效的 Webhook 地址") {
		t.Fatalf("webhook test empty url: got %d %v", code, m)
	}
	if code, m := post("/api/webhook/test", map[string]any{"webhook_url": "wecom://app"}); code != 400 || !strings.Contains(errText(m), "Webhook 地址格式不正确") {
		t.Fatalf("webhook test non-http url: got %d %v", code, m)
	}

	// 5. Digest settings persist through /api/settings.
	putReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/settings", strings.NewReader(`{
		"digest_webhook_url": "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc",
		"digest_webhook_secret": "sec",
		"ai_enabled": true,
		"ai_base_url": "https://api.deepseek.com/v1",
		"ai_model": "deepseek-chat"
	}`))
	putReq.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("PUT /api/settings: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != 200 {
		t.Fatalf("PUT /api/settings status = %d", putResp.StatusCode)
	}
	getResp, err := http.Get(ts.URL + "/api/settings")
	if err != nil {
		t.Fatalf("GET /api/settings: %v", err)
	}
	defer getResp.Body.Close()
	var saved map[string]any
	_ = json.NewDecoder(getResp.Body).Decode(&saved)
	if saved["digest_webhook_url"] != "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc" {
		t.Fatalf("digest url not persisted: %v", saved)
	}
	if saved["digest_webhook_secret"] != "" || saved["digest_webhook_secret_configured"] != true {
		t.Fatalf("digest_webhook_secret must be masked in API response, got %v", saved["digest_webhook_secret"])
	}
	if got := st.GetPluginConfig().DigestWebhookSecret; got != "sec" {
		t.Fatalf("digest_webhook_secret not persisted in DB: %q", got)
	}
	if saved["ai_enabled"] != true || saved["ai_model"] != "deepseek-chat" {
		t.Fatalf("ai settings not persisted: %v", saved)
	}
	// The removed WeCom app credentials must no longer be part of the settings payload.
	for _, gone := range []string{"wecom_corp_id", "wecom_corp_secret", "wecom_agent_id"} {
		if _, ok := saved[gone]; ok {
			t.Fatalf("settings still expose %s: %v", gone, saved)
		}
	}
}
