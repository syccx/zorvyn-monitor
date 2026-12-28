package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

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
		WebhookSecretConfigured bool                    `json:"webhook_secret_configured"`
		Scanning                bool                    `json:"scanning"`
		Progress                *scheduler.ScanProgress `json:"progress,omitempty"`
		AssetCount              int                     `json:"asset_count"`
		OnlineCount             int                     `json:"online_count"`
		RawOnlineCount          int                     `json:"raw_online_count"`
		EdgeCount               int                     `json:"edge_count"`
		Events24h               int                     `json:"events_24h"`
		IntranetCount           int                     `json:"intranet_count"`
		WebVPNCount             int                     `json:"webvpn_count"`
		ProxyNoiseCount         int                     `json:"proxy_noise_count"`
	}
	summaries, err := s.store.GetTargetSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]targetView, 0, len(list))
	for _, t := range list {

		if t.Category != "edu" && strings.HasSuffix(strings.ToLower(t.RootDomain), ".edu.cn") {
			t.Category = "edu"
		}
		if t.Category == "edu" && t.EduType == "" {
			t.EduType = edu.ClassifyEduType(t.Name)
		}
		hasSecret := strings.TrimSpace(t.WebhookSecret) != ""
		t.WebhookSecret = ""
		tv := targetView{Target: t, WebhookSecretConfigured: hasSecret, Scanning: s.scheduler.IsRunning(t.ID), Progress: s.scheduler.GetProgress(t.ID)}
		if sum, ok := summaries[t.ID]; ok {
			tv.AssetCount = sum.AssetCount
			tv.OnlineCount = sum.OnlineCount
			tv.RawOnlineCount = sum.RawOnlineCount
			tv.EdgeCount = sum.EdgeCount
			tv.Events24h = sum.Events24h
			tv.IntranetCount = sum.IntranetCount
			tv.WebVPNCount = sum.WebVPNCount
			tv.ProxyNoiseCount = sum.ProxyNoiseCount
		}
		out = append(out, tv)
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	var body struct {
		model.Target
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	t := body.Target
	dom, err := store.ValidateRootDomain(t.RootDomain)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	t.RootDomain = dom
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" {
		t.Name = t.RootDomain
	}
	if body.Enabled != nil {
		t.Enabled = *body.Enabled
	} else {
		t.Enabled = true
	}
	if err := s.store.CreateTarget(&t); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Auto-persist newly verified EDU school domain into custom_schools so future lookups reuse it.
	if (t.Category == "edu" || strings.HasSuffix(t.RootDomain, ".edu.cn")) && t.Name != "" && !strings.EqualFold(t.Name, t.RootDomain) {
		entry := edu.SchoolEntry{
			Name:    t.Name,
			EduType: t.EduType,
			Domain:  t.RootDomain,
			Vulns:   t.EduVulns,
			Custom:  true,
		}
		if err := s.store.SaveCustomSchools([]edu.SchoolEntry{entry}); err == nil {
			edu.AddCustomSchools([]edu.SchoolEntry{entry})
		}
	}
	hasSecret := strings.TrimSpace(t.WebhookSecret) != ""
	t.WebhookSecret = ""
	writeJSON(w, 201, struct {
		model.Target
		WebhookSecretConfigured bool `json:"webhook_secret_configured"`
	}{Target: t, WebhookSecretConfigured: hasSecret})
}

func (s *Server) handleBatchCreateTargets(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Text          string `json:"text"`
		IntervalHours int    `json:"interval_hours"`
		ExcludeList   string `json:"exclude_list"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	interval := body.IntervalHours
	if interval <= 0 {
		interval = 24
	}
	created := 0
	skipped := 0
	var errs []string
	lines := strings.Split(body.Text, "\n")
	if len(lines) > 200 {
		lines = lines[:200]
	}
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == '，' || r == '\t' })
		var name, domainRaw, group string
		if len(parts) == 1 {
			domainRaw = strings.TrimSpace(parts[0])
			name = domainRaw
		} else {
			name = strings.TrimSpace(parts[0])
			domainRaw = strings.TrimSpace(parts[1])
			if len(parts) >= 3 {
				group = strings.TrimSpace(parts[2])
			}
		}
		dom, err := store.ValidateRootDomain(domainRaw)
		if err != nil {
			errs = append(errs, domainRaw+": "+err.Error())
			continue
		}
		if name == "" {
			name = dom
		}
		cat := "general"
		if strings.HasSuffix(dom, ".edu.cn") {
			cat = "edu"
		}
		t := model.Target{
			Name:          name,
			RootDomain:    dom,
			GroupName:     group,
			Category:      cat,
			ExcludeList:   strings.TrimSpace(body.ExcludeList),
			IntervalHours: interval,
			Enabled:       true,
		}
		if err := s.store.CreateTarget(&t); err != nil {
			skipped++
			continue
		}
		created++
	}
	writeJSON(w, 200, map[string]any{"created": created, "skipped": skipped, "errors": errs})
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
	existing, err := s.store.GetTarget(id)
	if err != nil {
		writeErr(w, 404, "target not found")
		return
	}
	req.ID = id
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = existing.Name
	}
	req.RootDomain = existing.RootDomain
	req.Category = existing.Category
	req.EduType = existing.EduType
	req.EduVulns = existing.EduVulns
	req.LastScanAt = existing.LastScanAt
	req.CreatedAt = existing.CreatedAt
	inSecret := strings.TrimSpace(req.WebhookSecret)
	if inSecret == "" || inSecret == store.MaskedSecretPlaceholder {
		if strings.TrimSpace(req.WebhookURL) == strings.TrimSpace(existing.WebhookURL) {
			req.WebhookSecret = existing.WebhookSecret
		} else {
			req.WebhookSecret = ""
		}
	}
	if err := s.store.UpdateTarget(&req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	hasSecret := strings.TrimSpace(req.WebhookSecret) != ""
	req.WebhookSecret = ""
	writeJSON(w, 200, struct {
		model.Target
		WebhookSecretConfigured bool `json:"webhook_secret_configured"`
	}{Target: req, WebhookSecretConfigured: hasSecret})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	s.scheduler.CancelTarget(id)
	s.scheduler.PurgeTargetState(id)
	if err := s.store.DeleteTarget(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) handleResetBaseline(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	s.scheduler.CancelTarget(id)
	deleted, err := s.store.ResetTargetBaseline(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var scanStatus string
	switch err := s.scheduler.TriggerScan(id); {
	case err == nil:
		scanStatus = "started"
	case errors.Is(err, scheduler.ErrScanAlreadyRunning):
		scanStatus = "already_running"
	default:
		scanStatus = "not_started"
	}
	writeJSON(w, 200, map[string]any{"status": "baseline reset", "deleted_events": deleted, "scan": scanStatus})
}

func (s *Server) handleTriggerScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if _, err := s.store.GetTarget(id); err != nil {
		writeErr(w, 404, "目标不存在")
		return
	}
	err = s.scheduler.TriggerScan(id)
	if errors.Is(err, scheduler.ErrScanAlreadyRunning) {
		writeErr(w, 409, "该目标正在巡检中，请等待本轮完成后再触发")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 202, map[string]string{"status": "scan started"})
}

func (s *Server) handleCancelScan(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if !s.scheduler.IsRunning(id) {
		writeJSON(w, 200, map[string]string{"status": "not_running"})
		return
	}
	s.scheduler.CancelTarget(id)
	writeJSON(w, 200, map[string]string{"status": "cancelled"})
}

func (s *Server) handleTargetBriefing(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	briefing, err := s.scheduler.GenerateTargetBriefing(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrTargetNotFound) {
			writeErr(w, 404, "目标不存在")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, briefing)
}

func (s *Server) handleRecentScans(w http.ResponseWriter, r *http.Request) {
	list := s.scheduler.RecentScans()
	if list == nil {
		list = []model.ScanSummary{}
	}
	writeJSON(w, 200, list)
}
