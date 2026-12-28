package notifier

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"zorvyn-monitor/internal/model"
)

func TestFilterEvents(t *testing.T) {
	evs := []model.AssetEvent{
		{EventType: model.EventIPChange, Severity: "info"},
		{EventType: model.EventStatusChange, Severity: "warning"},
		{EventType: model.EventDanglingCNAME, Severity: "critical"},
	}
	out := FilterEvents(evs, []string{"STATUS_CHANGE", "DANGLING_CNAME"}, "warning")
	if len(out) != 2 {
		t.Fatalf("expected 2 events, got %d", len(out))
	}
	out = FilterEvents(evs, nil, "critical")
	if len(out) != 1 || out[0].EventType != model.EventDanglingCNAME {
		t.Fatalf("expected only critical event, got %+v", out)
	}
}

func TestSignTargetURL(t *testing.T) {
	// Reference values computed independently with Python stdlib hmac/hashlib/base64.
	ding := SignTargetURL("https://oapi.dingtalk.com/robot/send?access_token=abc", "SECtest123456", time.Unix(1700000000, 0))
	if !strings.Contains(ding, "timestamp=1700000000000") || !strings.Contains(ding, "sign=DGCrCyel%2BvJXsQFHz6oivEGeQN6NWHfyyHaWvn15ckE%3D") {
		t.Errorf("dingtalk sign URL does not match official HMAC: %s", ding)
	}
	// Feishu must NOT put signature in query string; it belongs in the JSON body.
	feishu := SignTargetURL("https://open.feishu.cn/open-apis/bot/v2/hook/xyz", "SECtest123456", time.Unix(1700000000, 0))
	if feishu != "https://open.feishu.cn/open-apis/bot/v2/hook/xyz" {
		t.Errorf("feishu SignTargetURL must leave URL unchanged, got %s", feishu)
	}
	finalURL, payload := buildSignedPayload(feishu, "SECtest123456", "标题", "正文", nil, time.Unix(1700000000, 0))
	if finalURL != feishu {
		t.Errorf("feishu final URL changed: %s", finalURL)
	}
	m, ok := payload.(map[string]any)
	if !ok {
		t.Fatalf("feishu payload type = %T", payload)
	}
	if m["timestamp"] != "1700000000" || m["sign"] != "euO9Fidi+CcsGZfgiQUMkzm7Nz0DehN5SH2RS/DL6Oo=" {
		t.Errorf("feishu body signature mismatch: ts=%v sign=%v", m["timestamp"], m["sign"])
	}
	// Without secret, no signature fields should be added.
	_, unsigned := buildSignedPayload(feishu, "", "标题", "正文", nil, time.Unix(1700000000, 0))
	if _, hasSign := unsigned.(map[string]any)["sign"]; hasSign {
		t.Error("unsigned feishu payload must not contain sign")
	}
}

func TestChannelHostMatchingAndEndToEndSigning(t *testing.T) {
	// Path/query spoofing must not trigger third-party signing semantics.
	if isDingTalkURL("https://evil.example.com/dingtalk.com/hook") || isFeishuURL("https://evil.example.com/?u=feishu.cn") {
		t.Fatal("channel detection must match URL hostname only")
	}

	origBackoff := retryBackoff
	retryBackoff = 10 * time.Millisecond
	defer func() { retryBackoff = origBackoff }()

	// 1. Full Feishu HTTP roundtrip: verify signature arrives in JSON body and passes HMAC verify.
	var gotBody map[string]any
	fsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer fsServer.Close()
	// Point a custom-hostname server at feishu payload builder via buildSignedPayload+sendPayload path:
	// SendWebhookWithOptions dispatches by URL hostname, so verify via postWithRetry using feishu builder.
	err := postWithRetry(context.Background(), fsServer.URL, func(now time.Time) (string, any) {
		_, p := buildSignedPayload("https://open.feishu.cn/open-apis/bot/v2/hook/test", "SECtest123456", "t", "b", nil, now)
		// Deliver to local test server while keeping Feishu's exact body fields.
		return fsServer.URL, p
	})
	if err != nil {
		t.Fatalf("feishu signed push failed: %v", err)
	}
	tsStr, _ := gotBody["timestamp"].(string)
	sign, _ := gotBody["sign"].(string)
	if tsStr == "" || sign == "" {
		t.Fatalf("timestamp/sign missing in Feishu JSON body: %v", gotBody)
	}
	if feishuSign(tsStr, "SECtest123456") != sign {
		t.Fatalf("Feishu signature in body failed HMAC verification: %s", sign)
	}

	// 2. Retry on HTTP 429 then succeed; do not retry on 400.
	var calls atomic.Int32
	var mode atomic.Int32
	mode.Store(429)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if mode.Load() == 429 && n == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if mode.Load() == 400 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()
	target := model.Target{Name: "T", RootDomain: "example.edu.cn"}
	evs := []model.AssetEvent{{EventType: "NEW_ASSET", Host: "a.example.edu.cn", Summary: "新资产"}}
	if err := SendWebhookWithOptions(ts.URL+"/hook", "", target, evs); err != nil {
		t.Fatalf("expected 429 retry to succeed: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 attempts on 429, got %d", calls.Load())
	}
	mode.Store(400)
	calls.Store(0)
	if err := SendWebhookWithOptions(ts.URL+"/hook", "", target, evs); err == nil {
		t.Fatal("expected error on 400")
	}
	if calls.Load() != 1 {
		t.Fatalf("400 must not be retried, got %d attempts", calls.Load())
	}
}

func TestCheckWebhookResponse(t *testing.T) {
	feishu := "https://open.feishu.cn/open-apis/bot/v2/hook/abc"
	ding := "https://oapi.dingtalk.com/robot/send?access_token=abc"
	wecom := "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"

	// Success shapes must not error.
	for _, body := range []string{`{"code":0,"msg":"success"}`, `{"StatusCode":0,"StatusMessage":"success"}`, `{"ok":true}`, `not json`, ``} {
		if err := checkWebhookResponse(feishu, []byte(body)); err != nil {
			t.Errorf("feishu success body %q returned error: %v", body, err)
		}
	}
	if err := checkWebhookResponse(ding, []byte(`{"errcode":0,"errmsg":"ok"}`)); err != nil {
		t.Errorf("dingtalk ok returned error: %v", err)
	}
	if err := checkWebhookResponse(wecom, []byte(`{"errcode":0,"errmsg":"ok"}`)); err != nil {
		t.Errorf("wecom ok returned error: %v", err)
	}

	// HTTP-200 error bodies must surface as errors.
	if err := checkWebhookResponse(feishu, []byte(`{"code":19024,"msg":"Key Words Not Found"}`)); err == nil || !strings.Contains(err.Error(), "19024") || !strings.Contains(err.Error(), "Zorvyn") {
		t.Errorf("expected feishu keyword error with hint, got %v", err)
	}
	if err := checkWebhookResponse(feishu, []byte(`{"StatusCode":19021,"StatusMessage":"sign match fail"}`)); err == nil || !strings.Contains(err.Error(), "签名") {
		t.Errorf("expected feishu legacy sign error, got %v", err)
	}
	if err := checkWebhookResponse(ding, []byte(`{"errcode":310000,"errmsg":"keywords not in content"}`)); err == nil || !strings.Contains(err.Error(), "310000") {
		t.Errorf("expected dingtalk error, got %v", err)
	}
	if err := checkWebhookResponse(wecom, []byte(`{"errcode":93000,"errmsg":"invalid webhook url"}`)); err == nil || !strings.Contains(err.Error(), "93000") {
		t.Errorf("expected wecom bot error, got %v", err)
	}
	// Generic webhooks: arbitrary JSON must be ignored.
	if err := checkWebhookResponse("https://example.com/hook", []byte(`{"errcode":5,"code":9}`)); err != nil {
		t.Errorf("generic webhook body should be ignored, got %v", err)
	}
}

func TestSendWebhookGenericStatus(t *testing.T) {
	var status atomic.Int32
	status.Store(200)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer ts.Close()

	target := model.Target{Name: "T", RootDomain: "example.edu.cn"}
	evs := []model.AssetEvent{{EventType: "NEW_ASSET", Host: "a.example.edu.cn", Summary: "新资产"}}
	if err := SendWebhookWithOptions(ts.URL+"/hook", "", target, evs); err != nil {
		t.Fatalf("200 should succeed: %v", err)
	}
	status.Store(500)
	if err := SendWebhookWithOptions(ts.URL+"/hook", "", target, evs); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}

func TestBuildWeComGroupMarkdown(t *testing.T) {
	short := buildWeComGroupMarkdown("【Zorvyn 监控助手】测试", "- **NEW_ASSET** `a.example.edu.cn`: 新资产")
	if short != "### 【Zorvyn 监控助手】测试\n- **NEW_ASSET** `a.example.edu.cn`: 新资产" {
		t.Fatalf("unexpected short markdown: %q", short)
	}
	// WeCom group-bot markdown content must stay within 4096 bytes; 15 long events can exceed it.
	long := strings.Repeat("很长的标题与摘要内容", 600) // 10800 bytes
	out := buildWeComGroupMarkdown("标题", long)
	if len(out) > wecomGroupMarkdownMaxBytes {
		t.Fatalf("truncated content %d bytes exceeds limit %d", len(out), wecomGroupMarkdownMaxBytes)
	}
	if len(out) > 4096 {
		t.Fatalf("truncated content %d bytes exceeds WeCom 4096-byte limit", len(out))
	}
	if !utf8.ValidString(out) {
		t.Fatal("truncated markdown is not valid UTF-8")
	}
	if !strings.Contains(out, "已截断") {
		t.Errorf("truncated output should carry notice: %q", out[len(out)-40:])
	}
}

func TestValidWebhookURL(t *testing.T) {
	if err := validWebhookURL("https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=abc"); err != nil {
		t.Errorf("valid https URL rejected: %v", err)
	}
	if err := validWebhookURL("http://127.0.0.1:9/hook"); err != nil {
		t.Errorf("valid http URL rejected: %v", err)
	}
	// The removed wecom://app scheme must not be attempted as a request.
	if err := validWebhookURL("wecom://app"); err == nil {
		t.Error("wecom://app should be rejected")
	}
	if err := validWebhookURL(""); err == nil {
		t.Error("empty URL should be rejected")
	}
}

// TestSendRenderedPushesPrefixedSummary verifies the pre-rendered push keeps the humanized
// text intact and does not fall back to a raw event list.
func TestSendRenderedPushesPrefixedSummary(t *testing.T) {
	var got map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer ts.Close()

	body := "示例大学：过去 24 小时共 12 条资产变动。\n· 新增资产 12 个"
	if err := SendRendered(ts.URL+"/hook", "", "【Zorvyn 监控助手】示例大学 资产变动分析", body); err != nil {
		t.Fatalf("SendRendered: %v", err)
	}
	if got["title"] != "【Zorvyn 监控助手】示例大学 资产变动分析" {
		t.Errorf("unexpected title: %#v", got["title"])
	}
	msg, _ := got["message"].(string)
	if !strings.Contains(msg, "新增资产 12 个") {
		t.Errorf("message not forwarded: %#v", got["message"])
	}
	if strings.Contains(msg, "请在 Web 看板查看") {
		t.Errorf("message must not contain the raw event truncation notice")
	}
	// Invalid scheme must fail before any request.
	if err := SendRendered("wecom://app", "", "t", "b"); err == nil {
		t.Error("wecom://app should be rejected by SendRendered")
	}
}

func TestTruncateUTF8Bytes(t *testing.T) {
	if got := truncateUTF8Bytes("短消息", 2048); got != "短消息" {
		t.Errorf("short string should be untouched, got %q", got)
	}
	long := strings.Repeat("中文测试", 400) // 4800 bytes
	out := truncateUTF8Bytes(long, 2048)
	if len(out) > 2048 {
		t.Fatalf("truncated length %d exceeds %d", len(out), 2048)
	}
	if !utf8.ValidString(out) {
		t.Fatal("truncated output is not valid UTF-8")
	}
	if !strings.Contains(out, "已截断") {
		t.Errorf("truncated output should carry notice: %q", out[len(out)-40:])
	}
}
