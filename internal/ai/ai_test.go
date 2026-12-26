package ai

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestConfigEndpoint(t *testing.T) {
	cases := map[string]string{
		"https://api.deepseek.com/v1":     "https://api.deepseek.com/v1/chat/completions",
		"https://api.deepseek.com":        "https://api.deepseek.com/chat/completions",
		"https://api.deepseek.com/v1/":    "https://api.deepseek.com/v1/chat/completions",
		"https://x.test/v1/chat/completi": "https://x.test/v1/chat/completi/chat/completions",
	}
	for in, want := range cases {
		if got := (Config{BaseURL: in}).Endpoint(); got != want {
			t.Fatalf("Endpoint(%q) = %q, want %q", in, got, want)
		}
	}
	if got := (Config{BaseURL: "https://x.test/v1/chat/completions"}).Endpoint(); got != "https://x.test/v1/chat/completions" {
		t.Fatalf("full endpoint rewritten: %q", got)
	}
}

// TestClientChat verifies the request shape (model + messages + bearer auth) and the reply parsing.
func TestClientChat(t *testing.T) {
	var gotPath, gotAuth, gotModel, gotUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		var req struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		gotModel = req.Model
		if len(req.Messages) == 2 {
			gotUser = req.Messages[1].Content
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"· 一切正常"}}]}`))
	}))
	defer srv.Close()

	client := New(Config{BaseURL: srv.URL + "/v1", APIKey: "sk-test", Model: "deepseek-chat"})
	reply, err := client.Chat(context.Background(), "sys", "user payload")
	if err != nil {
		t.Fatalf("Chat: %v", err)
	}
	if reply != "· 一切正常" {
		t.Fatalf("reply = %q", reply)
	}
	if gotPath != "/v1/chat/completions" {
		t.Fatalf("path = %q", gotPath)
	}
	if gotAuth != "Bearer sk-test" {
		t.Fatalf("auth = %q", gotAuth)
	}
	if gotModel != "deepseek-chat" {
		t.Fatalf("model = %q", gotModel)
	}
	if gotUser != "user payload" {
		t.Fatalf("user payload = %q", gotUser)
	}
}

// TestChatErrors verifies that provider failures are surfaced instead of silently ignored.
func TestChatErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"message":"invalid api key"}}`))
	}))
	defer srv.Close()

	client := New(Config{BaseURL: srv.URL, APIKey: "bad", Model: "m"})
	if _, err := client.Chat(context.Background(), "s", "u"); err == nil {
		t.Fatal("expected error for HTTP 401")
	}

	missing := New(Config{BaseURL: srv.URL, APIKey: "", Model: "m"})
	if _, err := missing.Chat(context.Background(), "s", "u"); err == nil {
		t.Fatal("expected error for missing api key")
	}
}

func sampleEvents() []model.AssetEvent {
	now := time.Now()
	evs := []model.AssetEvent{
		{EventType: model.EventNewAsset, Severity: "info", Host: "a.edu.cn", Summary: "发现新资产 a.edu.cn"},
		{EventType: model.EventNewAsset, Severity: "info", Host: "b.edu.cn", Summary: "发现新资产 b.edu.cn"},
		{EventType: model.EventExposureRisk, Severity: "critical", Host: "redis.test.edu.cn", Summary: "未授权访问风险预警"},
		{EventType: model.EventAssetOffline, Severity: "warning", Host: "old.edu.cn", Summary: "资产离线"},
		{EventType: model.EventIPChange, Severity: "info", Host: "c.edu.cn", Summary: "解析 IP 变更"},
	}
	for i := range evs {
		evs[i].CreatedAt = now
	}
	return evs
}

// TestBuildReport verifies counters and that highlights stay capped (no raw event dump).
func TestBuildReport(t *testing.T) {
	target := model.Target{ID: 7, Name: "示例大学", RootDomain: "target-b.edu.cn", Category: "edu", EduType: "大学/高校"}
	r := BuildReport(target, TargetStats{TotalAssets: 1200, OnlineAssets: 860, EdgeAssets: 12}, sampleEvents(), "本次巡检")
	if r.School != "示例大学" || r.Domain != "target-b.edu.cn" {
		t.Fatalf("report header wrong: %+v", r)
	}
	if r.TotalEvents != 5 {
		t.Fatalf("total events = %d", r.TotalEvents)
	}
	if r.Counts["新增资产"] != 2 || r.Counts["高危暴露"] != 1 {
		t.Fatalf("counts = %v", r.Counts)
	}
	if len(r.Highlights) == 0 {
		t.Fatal("expected highlights")
	}
	for _, h := range r.Highlights {
		if h.Host == "" || h.Detail == "" {
			t.Fatalf("incomplete highlight: %+v", h)
		}
	}
	if r.TotalAssets != 1200 || r.OnlineAssets != 860 || r.EdgeAssets != 12 {
		t.Fatalf("stats lost: %+v", r)
	}
}

// TestRenderFallback verifies the rule based summary reads like a briefing instead of a raw list.
func TestRenderFallback(t *testing.T) {
	target := model.Target{Name: "示例大学", RootDomain: "target-b.edu.cn"}
	r := BuildReport(target, TargetStats{TotalAssets: 1200, OnlineAssets: 860, EdgeAssets: 12}, sampleEvents(), "过去 24 小时")
	out := RenderFallback(r)
	if !strings.Contains(out, "示例大学") {
		t.Fatalf("school missing: %s", out)
	}
	if !strings.Contains(out, "高危暴露 1 项") {
		t.Fatalf("risk not surfaced: %s", out)
	}
	if !strings.Contains(out, "· ") {
		t.Fatalf("no bullets: %s", out)
	}
	if strings.Contains(out, "其余") || strings.Contains(out, "请在 Web 看板查看") {
		t.Fatalf("still truncated like the old digest: %s", out)
	}
	if len(out) > maxFallbackBytes {
		t.Fatalf("fallback too long: %d bytes", len(out))
	}
}

// TestRenderFallbackAllClear verifies the "nothing happened" wording.
func TestRenderFallbackAllClear(t *testing.T) {
	r := Report{School: "某大学", Window: "过去 24 小时"}
	out := RenderFallback(r)
	if !strings.Contains(out, "未发现资产变动") {
		t.Fatalf("unexpected all-clear text: %s", out)
	}
}

// TestSanitize verifies markdown scaffolding is removed and the size is capped.
func TestSanitize(t *testing.T) {
	in := "# 标题\n\n```\ncode\n```\n**结论**：新增资产 3 个\n· 要点一\n· 要点二"
	out := Sanitize(in)
	if strings.Contains(out, "#") || strings.Contains(out, "```") {
		t.Fatalf("markdown not stripped: %q", out)
	}
	if strings.Contains(out, "**") {
		t.Fatalf("bold not stripped: %q", out)
	}
	if !strings.Contains(out, "结论") || !strings.Contains(out, "· 要点一") {
		t.Fatalf("content lost: %q", out)
	}
	long := strings.Repeat("很长的中文内容", 500)
	if got := Sanitize(long); len(got) > maxSummaryBytes+8 {
		t.Fatalf("sanitized output too long: %d", len(got))
	}
}

// TestSummarizeUsesReport checks the model receives the school fact sheet and its answer is used.
func TestSummarizeUsesReport(t *testing.T) {
	var prompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		for _, m := range req.Messages {
			if m.Role == "user" {
				prompt = m.Content
			}
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"本次巡检新增资产 2 个，其中 1 个为高危暴露，建议优先复核 redis.test.edu.cn。"}}]}`))
	}))
	defer srv.Close()

	target := model.Target{Name: "示例大学", RootDomain: "target-b.edu.cn"}
	r := BuildReport(target, TargetStats{TotalAssets: 10, OnlineAssets: 8}, sampleEvents(), "本次巡检")
	out, err := Summarize(context.Background(), New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m"}), r, "用一句话")
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if !strings.Contains(out, "高危暴露") {
		t.Fatalf("model answer not used: %q", out)
	}
	if !strings.Contains(prompt, "示例大学") || !strings.Contains(prompt, "redis.test.edu.cn") {
		t.Fatalf("prompt missing facts: %s", prompt)
	}
	if !strings.Contains(prompt, "用一句话") {
		t.Fatalf("extra prompt missing: %s", prompt)
	}
}

// TestSummarizePropagatesError makes sure a broken provider is reported (so callers can fall back).
func TestSummarizePropagatesError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`boom`))
	}))
	defer srv.Close()

	target := model.Target{Name: "某大学"}
	r := BuildReport(target, TargetStats{}, sampleEvents(), "本次巡检")
	if _, err := Summarize(context.Background(), New(Config{BaseURL: srv.URL, APIKey: "k", Model: "m"}), r, ""); err == nil {
		t.Fatal("expected error from failing provider")
	}
}
