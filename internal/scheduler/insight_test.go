package scheduler

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
	"zorvyn-monitor/internal/store"
)

type capturedPush struct {
	Title   string `json:"title"`
	Message string `json:"message"`
}

type pushRecorder struct {
	mu     sync.Mutex
	items  []capturedPush
	server *httptest.Server
}

func newPushRecorder(t *testing.T) *pushRecorder {
	t.Helper()
	rec := &pushRecorder{}
	rec.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p capturedPush
		_ = json.Unmarshal(body, &p)
		rec.mu.Lock()
		rec.items = append(rec.items, p)
		rec.mu.Unlock()
		w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	t.Cleanup(rec.server.Close)
	return rec
}

func (r *pushRecorder) all() []capturedPush {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]capturedPush, len(r.items))
	copy(out, r.items)
	return out
}

// TestDailyDigestPushesOneSummaryPerSchool verifies the digest is split per school and
// that each message is a readable briefing instead of a dump of raw events.
func TestDailyDigestPushesOneSummaryPerSchool(t *testing.T) {
	oldInterval := digestPushInterval
	digestPushInterval = 0
	defer func() { digestPushInterval = oldInterval }()

	st, err := store.New(filepath.Join(t.TempDir(), "digest.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	schools := []struct {
		name   string
		domain string
	}{
		{"示例大学", "target-b.edu.cn"},
		{"示范大学", "target-d.edu.cn"},
	}
	for _, sc := range schools {
		tgt := &model.Target{Name: sc.name, RootDomain: sc.domain, Enabled: true, IntervalHours: 24}
		if err := st.CreateTarget(tgt); err != nil {
			t.Fatalf("CreateTarget: %v", err)
		}
	}
	targets, err := st.ListTargets()
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	now := time.Now()
	for _, tgt := range targets {
		events := []model.AssetEvent{
			{TargetID: tgt.ID, Host: "a." + tgt.RootDomain, EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产 a." + tgt.RootDomain, CreatedAt: now},
			{TargetID: tgt.ID, Host: "b." + tgt.RootDomain, EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产 b." + tgt.RootDomain, CreatedAt: now},
			{TargetID: tgt.ID, Host: "r." + tgt.RootDomain, EventType: model.EventExposureRisk, Severity: "critical", Summary: "未授权访问风险预警", CreatedAt: now},
		}
		if err := st.SaveScanBatch(tgt.ID, nil, events, now); err != nil {
			t.Fatalf("SaveScanBatch: %v", err)
		}
	}

	rec := newPushRecorder(t)
	sched := New(st, collector.New(2))
	schoolsCount, skipped, err := sched.SendDailyDigestWith(&plugin.Config{DigestWebhookURL: rec.server.URL})
	if err != nil {
		t.Fatalf("SendDailyDigestWith: %v", err)
	}
	if skipped {
		t.Fatal("digest was skipped unexpectedly")
	}
	if schoolsCount != 2 {
		t.Fatalf("schools = %d, want 2", schoolsCount)
	}
	pushes := rec.all()
	if len(pushes) != 2 {
		t.Fatalf("pushes = %d, want one per school", len(pushes))
	}
	seen := map[string]bool{}
	for _, p := range pushes {
		if !strings.Contains(p.Title, "资产变动分析") {
			t.Fatalf("unexpected title: %q", p.Title)
		}
		if strings.Contains(p.Message, "请在 Web 看板查看") || strings.Contains(p.Message, "其余") {
			t.Fatalf("message still truncates raw events: %q", p.Message)
		}
		if !strings.Contains(p.Message, "·") {
			t.Fatalf("message is not a briefing: %q", p.Message)
		}
		if !strings.Contains(p.Title, "示例大学") && !strings.Contains(p.Title, "示范大学") {
			t.Fatalf("title missing school: %q", p.Title)
		}
		seen[p.Title] = true
	}
	if len(seen) != 2 {
		t.Fatalf("expected two distinct school titles, got %v", seen)
	}
}

// TestDailyDigestSkippedWhenFiltered verifies the subscription filter still suppresses the push.
func TestDailyDigestSkippedWhenFiltered(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "digest_filter.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	tgt := &model.Target{Name: "某大学", RootDomain: "some.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	targets, _ := st.ListTargets()
	now := time.Now()
	events := []model.AssetEvent{
		{TargetID: targets[0].ID, Host: "a.some.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产", CreatedAt: now},
	}
	if err := st.SaveScanBatch(targets[0].ID, nil, events, now); err != nil {
		t.Fatalf("SaveScanBatch: %v", err)
	}

	rec := newPushRecorder(t)
	sched := New(st, collector.New(2))
	_, skipped, err := sched.SendDailyDigestWith(&plugin.Config{
		DigestWebhookURL:   rec.server.URL,
		WebhookMinSeverity: "critical",
	})
	if err != nil {
		t.Fatalf("SendDailyDigestWith: %v", err)
	}
	if !skipped {
		t.Fatal("expected the digest to be skipped by the severity filter")
	}
	if len(rec.all()) != 0 {
		t.Fatalf("nothing should have been pushed, got %d", len(rec.all()))
	}
}

// TestScanInsightUsesDigestWebhook verifies the post-scan summary falls back to the global
// digest webhook when the target itself has no webhook configured.
func TestScanInsightUsesDigestWebhook(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "scan.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	tgt := &model.Target{Name: "某大学", RootDomain: "some.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	targets, _ := st.ListTargets()

	rec := newPushRecorder(t)
	sched := New(st, collector.New(2))
	cfg := plugin.Config{DigestWebhookURL: rec.server.URL, AIScanSummary: true}
	events := []model.AssetEvent{
		{TargetID: targets[0].ID, Host: "a.some.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "发现新资产 a.some.edu.cn", CreatedAt: time.Now()},
	}
	sched.pushScanInsight(context.Background(), targets[0].ID, events, cfg)

	pushes := rec.all()
	if len(pushes) != 1 {
		t.Fatalf("pushes = %d, want 1", len(pushes))
	}
	if !strings.Contains(pushes[0].Title, "某大学") {
		t.Fatalf("title missing school: %q", pushes[0].Title)
	}
	if !strings.Contains(pushes[0].Message, "新增资产") {
		t.Fatalf("message missing the change summary: %q", pushes[0].Message)
	}
}
