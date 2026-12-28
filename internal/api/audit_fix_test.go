package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

func newTestAPIServer(t *testing.T) (*store.Store, *httptest.Server) {
	t.Helper()
	st, err := store.New(fmt.Sprintf("file:%s?mode=rwc", filepathSlash(t.TempDir()+"/audit_api.db")))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	srv := NewServer(st, scheduler.New(st, collector.New(2)), fstest.MapFS{"index.html": {Data: []byte("<html>ok</html>")}})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(func() {
		ts.Close()
		st.Close()
	})
	return st, ts
}

func filepathSlash(p string) string { return strings.ReplaceAll(p, "\\", "/") }

func nowTime() time.Time { return time.Now() }

func apiDo(t *testing.T, method, urlStr string, body any, hdr map[string]string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, urlStr, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, urlStr, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}

func TestSettingsSecretMaskingAndPreservationAPI(t *testing.T) {
	st, ts := newTestAPIServer(t)
	cfg := st.GetPluginConfig()
	cfg.FofaKey = "super-secret-fofa"
	cfg.HunterKey = ""
	cfg.AIAPIKey = "super-secret-ai"
	cfg.AIBaseURL = "https://api.example-llm.test/v1"
	cfg.DigestWebhookSecret = "ding-secret"
	if err := st.SavePluginConfig(cfg); err != nil {
		t.Fatal(err)
	}

	code, body := apiDo(t, "GET", ts.URL+"/api/settings", nil, nil)
	if code != 200 {
		t.Fatalf("GET /api/settings = %d", code)
	}
	var got map[string]any
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "super-secret-fofa") || strings.Contains(string(body), "super-secret-ai") || strings.Contains(string(body), "ding-secret") {
		t.Fatalf("GET /api/settings leaked secret values: %s", body)
	}
	if got["fofa_key"] != "" || got["fofa_key_configured"] != true || got["hunter_key_configured"] != false || got["ai_api_key_configured"] != true {
		t.Fatalf("unexpected settings redaction map: %+v", got)
	}

	// PUT with empty/placeholder secrets must preserve stored values; rotating one secret updates only it.
	code, _ = apiDo(t, "PUT", ts.URL+"/api/settings", map[string]any{
		"fofa_key":              "",
		"ai_api_key":            store.MaskedSecretPlaceholder,
		"digest_webhook_secret": "rotated-secret",
		"webhook_min_severity":  "critical",
	}, nil)
	if code != 200 {
		t.Fatalf("PUT /api/settings = %d", code)
	}
	after := st.GetPluginConfig()
	if after.FofaKey != "super-secret-fofa" || after.AIAPIKey != "super-secret-ai" || after.DigestWebhookSecret != "rotated-secret" || after.WebhookMinSeverity != "critical" {
		t.Fatalf("secrets not merged properly: fofa=%q ai=%q hook=%q", maskStr(after.FofaKey), maskStr(after.AIAPIKey), maskStr(after.DigestWebhookSecret))
	}
}

func maskStr(s string) string {
	if s == "" {
		return "(empty)"
	}
	return "***len=" + fmt.Sprint(len(s))
}

func TestTestEndpointsRejectSavedKeyExfiltration(t *testing.T) {
	st, ts := newTestAPIServer(t)
	var evilHits atomic.Int32
	var evilSawSavedKey atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		evilHits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(r.URL.String(), "super-secret-fofa") || strings.Contains(string(raw), "super-secret-fofa") ||
			strings.Contains(r.Header.Get("Authorization"), "super-secret-ai") || strings.Contains(string(raw), "super-secret-ai") {
			evilSawSavedKey.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"size":0,"results":[]}`))
	}))
	defer evil.Close()

	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":false,"size":0,"results":[],"account":"test"}`))
	}))
	defer good.Close()

	cfg := st.GetPluginConfig()
	cfg.FofaKey = "super-secret-fofa"
	cfg.FofaURL = good.URL
	cfg.AIAPIKey = "super-secret-ai"
	cfg.AIBaseURL = good.URL + "/v1"
	cfg.AIModel = "test-model"
	if err := st.SavePluginConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// Using saved key (empty or placeholder) with evil base_url -> 400 and zero requests to evil.
	for _, keyVal := range []string{"", store.MaskedSecretPlaceholder} {
		code, body := apiDo(t, "POST", ts.URL+"/api/fofa/test", map[string]string{"base_url": evil.URL, "key": keyVal}, nil)
		if code != 400 {
			t.Fatalf("fofa/test with evil base_url and saved key: got %d (%s), want 400", code, body)
		}
		code, body = apiDo(t, "POST", ts.URL+"/api/ai/test", map[string]string{"ai_base_url": evil.URL + "/v1", "ai_api_key": keyVal}, nil)
		if code != 400 {
			t.Fatalf("ai/test with evil base_url and saved key: got %d (%s), want 400", code, body)
		}
	}
	// Sneaky origin change (same string prefix, different port or path? path allowed, different port NOT).
	sepURL, _ := url.Parse(good.URL)
	evilPortDiff := sepURL.Scheme + "://" + strings.Split(sepURL.Host, ":")[0] + ":1"
	code, _ := apiDo(t, "POST", ts.URL+"/api/fofa/test", map[string]string{"base_url": evilPortDiff, "key": ""}, nil)
	if code != 400 {
		t.Fatalf("fofa/test with different-port base_url should be rejected, got %d", code)
	}

	if evilHits.Load() != 0 || evilSawSavedKey.Load() {
		t.Fatalf("evil server received %d requests (sawKey=%v) — key exfiltration not blocked!", evilHits.Load(), evilSawSavedKey.Load())
	}

	// Explicit fresh key with evil base_url is allowed (user supplied the key for that endpoint explicitly).
	code, _ = apiDo(t, "POST", ts.URL+"/api/fofa/test", map[string]string{"base_url": evil.URL, "key": "fresh-user-typed-key"}, nil)
	if evilHits.Load() == 0 {
		t.Fatalf("expected explicit fresh-key request to reach target URL, got HTTP %d with 0 hits", code)
	}
	if evilSawSavedKey.Load() {
		t.Fatal("evil server saw saved key on explicit-key request!")
	}
}

func TestTargetDomainValidationAndScan404(t *testing.T) {
	_, ts := newTestAPIServer(t)
	for _, bad := range []string{"https://example.edu.cn", "10.0.0.1", "notadomain", "foo.com:8080/x"} {
		code, _ := apiDo(t, "POST", ts.URL+"/api/targets", map[string]any{"name": "bad", "root_domain": bad}, nil)
		if code != 400 {
			t.Errorf("POST /api/targets root_domain=%q got %d, want 400", bad, code)
		}
	}
	code, body := apiDo(t, "POST", ts.URL+"/api/targets", map[string]any{"name": "ok", "root_domain": "WWW.Example.EDU.CN."}, nil)
	if code != 201 {
		t.Fatalf("valid target rejected: %d %s", code, body)
	}
	var created model.Target
	_ = json.Unmarshal(body, &created)
	if created.RootDomain != "www.example.edu.cn" {
		t.Fatalf("root_domain not normalized: %q", created.RootDomain)
	}

	// Unknown target scan returns 404 (never starts background work).
	code, _ = apiDo(t, "POST", ts.URL+"/api/targets/999999/scan", nil, nil)
	if code != 404 {
		t.Fatalf("POST /api/targets/999999/scan = %d, want 404", code)
	}
}

func TestEventsPaginationAndLegacyShape(t *testing.T) {
	st, ts := newTestAPIServer(t)
	tgt := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}
	now := nowTime()
	var evs []model.AssetEvent
	for i := 0; i < 50; i++ {
		et := model.EventNewAsset
		sev := "info"
		if i < 20 {
			et = model.EventAssetOffline
			sev = "critical"
		}
		evs = append(evs, model.AssetEvent{TargetID: tgt.ID, Host: fmt.Sprintf("h%02d.example.edu.cn", i), EventType: et, Severity: sev, Summary: fmt.Sprintf("ev-%d", i), CreatedAt: now})
	}
	if err := st.SaveScanBatch(tgt.ID, nil, evs, now); err != nil {
		t.Fatal(err)
	}

	// Legacy shape: bare JSON array.
	code, body := apiDo(t, "GET", ts.URL+"/api/events?limit=5", nil, nil)
	if code != 200 {
		t.Fatalf("legacy /api/events = %d", code)
	}
	var arr []model.AssetEvent
	if err := json.Unmarshal(body, &arr); err != nil || len(arr) != 5 {
		t.Fatalf("legacy /api/events must return JSON array of 5, got %s (%v)", body, err)
	}

	// Paged shape with filters + total + offset.
	code, body = apiDo(t, "GET", ts.URL+"/api/events?paged=1&event_type=ASSET_OFFLINE&page_size=8&offset=16&target_id="+fmt.Sprint(tgt.ID), nil, nil)
	if code != 200 {
		t.Fatalf("paged /api/events = %d: %s", code, body)
	}
	var page struct {
		Events []model.AssetEvent `json:"events"`
		Total  int                `json:"total"`
	}
	if err := json.Unmarshal(body, &page); err != nil {
		t.Fatal(err)
	}
	if page.Total != 20 || len(page.Events) != 4 {
		t.Fatalf("expected total=20 len=4 (offset 16 of 20), got total=%d len=%d", page.Total, len(page.Events))
	}
	for _, e := range page.Events {
		if e.EventType != model.EventAssetOffline {
			t.Fatalf("filter leaked non-matching event type: %s", e.EventType)
		}
	}

	// q filter.
	_, body = apiDo(t, "GET", ts.URL+"/api/events?paged=1&q=h07.example.edu.cn", nil, nil)
	_ = json.Unmarshal(body, &page)
	if page.Total != 1 {
		t.Fatalf("q=h07.example.edu.cn expected total=1, got %d", page.Total)
	}
}

func TestCSRFGuardBlocksCrossSiteWrites(t *testing.T) {
	_, ts := newTestAPIServer(t)
	// Cross-site Origin blocked.
	code, _ := apiDo(t, "POST", ts.URL+"/api/targets", map[string]any{"root_domain": "csrf.example.com"}, map[string]string{"Origin": "https://evil.example"})
	if code != 403 {
		t.Fatalf("cross-site Origin POST should be 403, got %d", code)
	}
	// Sec-Fetch-Site: cross-site blocked.
	code, _ = apiDo(t, "POST", ts.URL+"/api/targets", map[string]any{"root_domain": "csrf.example.com"}, map[string]string{"Sec-Fetch-Site": "cross-site"})
	if code != 403 {
		t.Fatalf("Sec-Fetch-Site cross-site POST should be 403, got %d", code)
	}
	// Same-origin Origin allowed; no Origin (curl) allowed; GET with Origin allowed.
	u, _ := url.Parse(ts.URL)
	for i, h := range []map[string]string{
		{"Origin": "http://" + u.Host},
		nil,
	} {
		code, body := apiDo(t, "POST", ts.URL+"/api/targets", map[string]any{"root_domain": fmt.Sprintf("ok-origin-%d.example.com", i)}, h)
		if code != 201 {
			t.Fatalf("legitimate write rejected (%v): %d %s", h, code, body)
		}
	}
	code, _ = apiDo(t, "GET", ts.URL+"/api/stats", nil, map[string]string{"Origin": "https://evil.example"})
	if code != 200 {
		t.Fatalf("GET with foreign Origin must not be blocked (safe method), got %d", code)
	}
}

func TestDigestOverrideMergesSavedFilters(t *testing.T) {
	st, ts := newTestAPIServer(t)
	// Count any outbound webhook requests with a local receiver.
	hookHits := 0
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hookHits++
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer hookSrv.Close()

	tgt := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}
	// Only an info-level event in last 24h.
	if err := st.SaveScanBatch(tgt.ID, nil, []model.AssetEvent{{
		TargetID: tgt.ID, Host: "info.example.edu.cn", EventType: model.EventNewAsset, Severity: "info", Summary: "minor", CreatedAt: nowTime(),
	}}, nowTime()); err != nil {
		t.Fatal(err)
	}

	cfg := st.GetPluginConfig()
	cfg.DigestWebhookURL = hookSrv.URL
	cfg.WebhookMinSeverity = "critical"
	cfg.WebhookEventTypes = nil
	if err := st.SavePluginConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// UI only supplies digest_webhook_url in override; saved webhook_min_severity=critical must still apply.
	code, body := apiDo(t, "POST", ts.URL+"/api/digest/send", map[string]any{"digest_webhook_url": hookSrv.URL}, nil)
	if code != 200 || !strings.Contains(string(body), `"skipped"`) {
		t.Fatalf("expected skipped digest (saved critical filter preserved), got %d %s", code, body)
	}
	if hookHits != 0 {
		t.Fatalf("webhook received %d requests despite severity filter skipping digest", hookHits)
	}
}

func TestGzipMiddleware(t *testing.T) {
	wantBody := strings.Repeat(`{"status":"ok","msg":"zorvyn"}`, 8)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/test", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(wantBody))
	})
	mux.HandleFunc("/api/304", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotModified)
	})
	mux.HandleFunc("/api/204", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/fonts/test.woff2", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("raw-woff2-bytes"))
	})
	h := gzipMiddleware(mux)

	// 1. 200 OK with Accept-Encoding: gzip -> valid gzip stream decoding to exact body.
	req := httptest.NewRequest(http.MethodGet, "/api/test", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("200 GET expected gzip, got code=%d enc=%q", rec.Code, rec.Header().Get("Content-Encoding"))
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatalf("gzip.NewReader: %v", err)
	}
	got, err := io.ReadAll(zr)
	_ = zr.Close()
	if err != nil || string(got) != wantBody {
		t.Fatalf("decoded gzip mismatch: err=%v len=%d", err, len(got))
	}

	// 2. 304 Not Modified and 204 No Content -> no Content-Encoding header, 0 body bytes.
	for _, tc := range []struct {
		path string
		code int
	}{
		{"/api/304", http.StatusNotModified},
		{"/api/204", http.StatusNoContent},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Fatalf("%s expected code %d, got %d", tc.path, tc.code, rec.Code)
		}
		if enc := rec.Header().Get("Content-Encoding"); enc != "" {
			t.Fatalf("%s must not set Content-Encoding, got %q", tc.path, enc)
		}
		if rec.Body.Len() != 0 {
			t.Fatalf("%s must have 0 body bytes, got %d", tc.path, rec.Body.Len())
		}
	}

	// 3. HEAD request and .woff2 asset bypass gzip.
	req = httptest.NewRequest(http.MethodHead, "/api/test", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if enc := rec.Header().Get("Content-Encoding"); enc != "" {
		t.Fatalf("HEAD must bypass gzip, got Content-Encoding=%q", enc)
	}

	req = httptest.NewRequest(http.MethodGet, "/fonts/test.woff2", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if enc := rec.Header().Get("Content-Encoding"); enc != "" || rec.Body.String() != "raw-woff2-bytes" {
		t.Fatalf(".woff2 must bypass gzip, got enc=%q body=%q", enc, rec.Body.String())
	}
}
