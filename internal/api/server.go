package api

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/notifier"
	"zorvyn-monitor/internal/plugin"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

type Server struct {
	store     *store.Store
	scheduler *scheduler.Scheduler
	webFS     fs.FS
}

func NewServer(st *store.Store, sched *scheduler.Scheduler, webFS fs.FS) *Server {
	return &Server{
		store:     st,
		scheduler: sched,
		webFS:     webFS,
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/targets", s.handleListTargets)
	mux.HandleFunc("POST /api/targets", s.handleCreateTarget)
	mux.HandleFunc("PUT /api/targets/{id}", s.handleUpdateTarget)
	mux.HandleFunc("DELETE /api/targets/{id}", s.handleDeleteTarget)
	mux.HandleFunc("POST /api/targets/{id}/scan", s.handleTriggerScan)
	mux.HandleFunc("POST /api/webhook/test", s.handleTestWebhook)
	mux.HandleFunc("GET /api/assets", s.handleListAssets)
	mux.HandleFunc("GET /api/search", s.handleGlobalSearch)
	mux.HandleFunc("POST /api/assets/{id}/star", s.handleToggleStar)
	mux.HandleFunc("POST /api/assets/{id}/ignore", s.handleToggleIgnore)
	mux.HandleFunc("POST /api/assets/{id}/test-status", s.handleUpdateTestStatus)
	mux.HandleFunc("PUT /api/assets/{id}/notes", s.handleUpdateNotes)
	mux.HandleFunc("POST /api/assets/{id}/screenshot", s.handleCaptureScreenshot)
	mux.HandleFunc("GET /api/assets/{host}/events", s.handleAssetEvents)
	mux.HandleFunc("GET /api/events", s.handleListEvents)
	mux.HandleFunc("GET /api/scans", s.handleRecentScans)
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handleSaveSettings)
	mux.HandleFunc("POST /api/digest/send", s.handleSendDigest)
	mux.HandleFunc("POST /api/maintenance/cleanup", s.handleCleanup)
	mux.HandleFunc("GET /api/edu/search", s.handleEduSearch)
	mux.HandleFunc("GET /api/edu/directory", s.handleEduDirectory)
	mux.HandleFunc("POST /api/edu/resolve", s.handleEduResolve)
	mux.HandleFunc("POST /api/edu/import", s.handleEduImport)

	mux.Handle("/screenshots/", http.StripPrefix("/screenshots/", http.FileServer(http.Dir("screenshots"))))
	fileServer := http.FileServer(http.FS(s.webFS))
	mux.Handle("/", fileServer)

	return mux
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, stats)
}

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListTargets()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []model.Target{}
	}
	type targetView struct {
		model.Target
		Scanning    bool                    `json:"scanning"`
		Progress    *scheduler.ScanProgress `json:"progress,omitempty"`
		AssetCount  int                     `json:"asset_count"`
		OnlineCount int                     `json:"online_count"`
		EdgeCount   int                     `json:"edge_count"`
		Events24h   int                     `json:"events_24h"`
	}
	out := make([]targetView, 0, len(list))
	for _, t := range list {
		// Auto-classify existing .edu.cn targets into EDU module seamlessly
		if t.Category != "edu" && strings.HasSuffix(strings.ToLower(t.RootDomain), ".edu.cn") {
			t.Category = "edu"
		}
		if t.Category == "edu" && t.EduType == "" {
			t.EduType = edu.ClassifyEduType(t.Name)
		}
		tv := targetView{Target: t, Scanning: s.scheduler.IsRunning(t.ID), Progress: s.scheduler.GetProgress(t.ID)}
		if assets, err := s.store.GetAssetsByTarget(t.ID); err == nil {
			tv.AssetCount = len(assets)
			for i := range assets {
				if assets[i].Online {
					tv.OnlineCount++
				}
				collector.ClassifyEdgeAsset(&assets[i])
				if assets[i].AssetTier == "edge" {
					tv.EdgeCount++
				}
			}
		}
		tv.Events24h = s.store.CountTargetEvents24h(t.ID)
		out = append(out, tv)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var t model.Target
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	t.RootDomain = strings.ToLower(strings.TrimSpace(t.RootDomain))
	t.Name = strings.TrimSpace(t.Name)
	if t.RootDomain == "" {
		writeErr(w, 400, "root_domain is required")
		return
	}
	if t.Name == "" {
		t.Name = t.RootDomain
	}
	t.Enabled = true
	if err := s.store.CreateTarget(&t); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 201, t)
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var req model.Target
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	req.ID = id
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		if existing, err := s.store.GetTarget(id); err == nil {
			req.Name = existing.Name
		}
	}
	if err := s.store.UpdateTarget(&req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, req)
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WebhookURL string `json:"webhook_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.WebhookURL) == "" {
		writeErr(w, 400, "请输入有效的 Webhook 地址")
		return
	}
	testTarget := model.Target{Name: "Zorvyn 连通性测试", RootDomain: "test.local"}
	testEvents := []model.AssetEvent{{
		EventType: "WEBHOOK_TEST",
		Host:      "monitor.zorvyn.local",
		Summary:   "恭喜！Zorvyn 监控助手 Webhook 推送通道测试成功。",
		CreatedAt: time.Now(),
	}}
	if err := notifier.SendWebhook(body.WebhookURL, testTarget, testEvents); err != nil {
		writeErr(w, 400, "推送失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "sent"})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteTarget(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	go s.scheduler.RunTarget(context.Background(), id)
	writeJSON(w, 202, map[string]string{"status": "scan started"})
}

func (s *Server) handleListAssets(w http.ResponseWriter, r *http.Request) {
	targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
	list, err := s.store.GetAssetsByTarget(targetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []model.Asset{}
	}
	for i := range list {
		collector.ClassifyEdgeAsset(&list[i])
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleAssetEvents(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("host")
	list, err := s.store.ListEventsByHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []model.AssetEvent{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
	list, err := s.store.ListEvents(targetID, 150)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []model.AssetEvent{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleRecentScans(w http.ResponseWriter, r *http.Request) {
	list := s.scheduler.RecentScans()
	if list == nil {
		list = []model.ScanSummary{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.store.GetPluginConfig())
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	var cfg plugin.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if err := s.store.SavePluginConfig(cfg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "saved"})
}

func (s *Server) handleSendDigest(w http.ResponseWriter, r *http.Request) {
	if err := s.scheduler.SendDailyDigestNow(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "sent"})
}

func (s *Server) handleToggleStar(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	starred, err := s.store.ToggleAssetStar(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"starred": starred})
}

func (s *Server) handleToggleIgnore(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	ignored, err := s.store.ToggleAssetIgnore(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]bool{"ignored": ignored})
}

func (s *Server) handleUpdateNotes(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var body struct {
		Notes string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if err := s.store.UpdateAssetNotes(id, strings.TrimSpace(body.Notes)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "saved"})
}

func (s *Server) handleUpdateTestStatus(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var body struct {
		TestStatus string  `json:"test_status"`
		Notes      *string `json:"notes"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	switch body.TestStatus {
	case "", "tested_safe", "tested_vuln", "retest":
	default:
		writeErr(w, 400, "invalid test_status")
		return
	}
	if body.Notes != nil {
		trimmed := strings.TrimSpace(*body.Notes)
		body.Notes = &trimmed
	}
	if err := s.store.UpdateAssetTestStatus(id, body.TestStatus, body.Notes); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"test_status": body.TestStatus})
}

func (s *Server) handleGlobalSearch(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeJSON(w, 200, map[string]any{"assets": []model.Asset{}})
		return
	}
	list, err := s.store.GlobalSearchAssets(q, 30)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for i := range list {
		collector.ClassifyEdgeAsset(&list[i])
	}
	if list == nil {
		list = []model.Asset{}
	}
	writeJSON(w, 200, map[string]any{"assets": list})
}

func (s *Server) handleCleanup(w http.ResponseWriter, r *http.Request) {
	days, _ := strconv.Atoi(r.URL.Query().Get("days"))
	if days <= 0 {
		days = 30
	}
	deleted, err := s.store.CleanupOldEvents(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted, "days": days})
}

func (s *Server) handleEduSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	et := r.URL.Query().Get("edu_type")
	list := edu.SearchSchools(q, et, 25)
	if list == nil {
		list = []edu.SchoolEntry{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleEduResolve(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Name) == "" {
		writeErr(w, 400, "school name is required")
		return
	}
	cfg := s.store.GetPluginConfig()
	res := edu.ResolveDomain(r.Context(), body.Name, cfg.SourceProxy)
	writeJSON(w, 200, res)
}

func (s *Server) handleEduDirectory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	et := r.URL.Query().Get("edu_type")
	prov := r.URL.Query().Get("province")
	hasDomain := r.URL.Query().Get("has_domain") == "1" || r.URL.Query().Get("has_domain") == "true"
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	size, _ := strconv.Atoi(r.URL.Query().Get("size"))
	res := edu.BrowseDirectory(q, et, prov, hasDomain, page, size)
	writeJSON(w, 200, res)
}

func (s *Server) handleEduImport(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || strings.TrimSpace(body.Text) == "" {
		writeErr(w, 400, "school list text is required")
		return
	}
	var entries []edu.SchoolEntry
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(body.Text, "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(rawLine, "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var parts []string
		if strings.Contains(line, ",") {
			parts = strings.Split(line, ",")
		} else if strings.Contains(line, "\t") {
			parts = strings.Split(line, "\t")
		} else {
			parts = []string{line}
		}
		name := strings.TrimSpace(parts[0])
		if name == "" || name == "学校名称" || name == "name" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		entry := edu.SchoolEntry{
			Name:   name,
			Custom: true,
		}
		if len(parts) > 1 {
			entry.EduType = strings.TrimSpace(parts[1])
		}
		if entry.EduType == "" {
			entry.EduType = edu.ClassifyEduType(name)
		}
		if len(parts) > 2 {
			entry.Province = strings.TrimSpace(parts[2])
		}
		if len(parts) > 3 {
			dom := strings.ToLower(strings.TrimSpace(parts[3]))
			dom = strings.TrimPrefix(dom, "https://")
			dom = strings.TrimPrefix(dom, "http://")
			dom = strings.TrimPrefix(dom, "www.")
			dom = strings.Split(dom, "/")[0]
			entry.Domain = dom
		}
		entries = append(entries, entry)
	}
	if len(entries) == 0 {
		writeErr(w, 400, "no valid school entries parsed")
		return
	}
	if err := s.store.SaveCustomSchools(entries); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	added := edu.AddCustomSchools(entries)
	writeJSON(w, 200, map[string]any{
		"parsed": len(entries),
		"added":  added,
		"total":  edu.TotalCount(),
	})
}

func (s *Server) handleCaptureScreenshot(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	asset, err := s.store.GetAssetByID(id)
	if err != nil {
		writeErr(w, 404, "asset not found")
		return
	}
	scheme := asset.Scheme
	if scheme == "" {
		scheme = "https"
	}
	shotPath, err := collector.CaptureScreenshot(r.Context(), scheme+"://"+asset.Host, "screenshots", asset.Host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_ = s.store.UpdateAssetScreenshot(id, shotPath)
	writeJSON(w, 200, map[string]string{"screenshot": shotPath})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
