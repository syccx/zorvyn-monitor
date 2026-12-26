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
		Scanning        bool                    `json:"scanning"`
		Progress        *scheduler.ScanProgress `json:"progress,omitempty"`
		AssetCount      int                     `json:"asset_count"`
		OnlineCount     int                     `json:"online_count"`
		RawOnlineCount  int                     `json:"raw_online_count"`
		EdgeCount       int                     `json:"edge_count"`
		Events24h       int                     `json:"events_24h"`
		IntranetCount   int                     `json:"intranet_count"`
		WebVPNCount     int                     `json:"webvpn_count"`
		ProxyNoiseCount int                     `json:"proxy_noise_count"`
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
		tv := targetView{Target: t, Scanning: s.scheduler.IsRunning(t.ID), Progress: s.scheduler.GetProgress(t.ID)}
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
	var t model.Target
	if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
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
	if existing, err := s.store.GetTarget(id); err == nil {
		req.RootDomain = existing.RootDomain
	}
	if err := s.store.UpdateTarget(&req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, req)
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

func (s *Server) handleResetBaseline(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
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

func (s *Server) handleRecentScans(w http.ResponseWriter, r *http.Request) {
	list := s.scheduler.RecentScans()
	if list == nil {
		list = []model.ScanSummary{}
	}
	writeJSON(w, 200, list)
}
