package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
)

func (s *Server) handleListWatchlistRules(w http.ResponseWriter, r *http.Request) {
	targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
	rules, err := s.store.ListWatchlistRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	_, counts, err := s.store.ScreenWatchlist(0, targetID, true, true, "all", "")
	if err == nil {
		for i := range rules {
			rules[i].HitCount = counts[rules[i].ID]
		}
	}
	writeJSON(w, 200, rules)
}

func normalizeAndValidateRule(r *model.WatchlistRule) error {
	r.Name = strings.TrimSpace(r.Name)
	if r.Name == "" {
		return errors.New("规则名称不能为空")
	}
	if r.Severity == "" {
		r.Severity = "warning"
	}
	switch r.Severity {
	case "critical", "warning", "info":
	default:
		return errors.New("severity 仅支持 critical / warning / info")
	}
	if r.MatchMode == "" {
		r.MatchMode = "any"
	}
	if r.MatchMode != "any" && r.MatchMode != "all" {
		return errors.New("match_mode 仅支持 any / all")
	}
	if p := strings.TrimSpace(r.ProbePath); p != "" {
		vp, err := collector.ValidateWatchlistProbePath(p)
		if err != nil {
			return err
		}
		r.ProbePath = vp
	}
	return nil
}

func (s *Server) handleCreateWatchlistRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		model.WatchlistRule
		Enabled      *bool `json:"enabled"`
		AlertOnMatch *bool `json:"alert_on_match"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	rule := body.WatchlistRule
	rule.Enabled = true
	if body.Enabled != nil {
		rule.Enabled = *body.Enabled
	}
	rule.AlertOnMatch = true
	if body.AlertOnMatch != nil {
		rule.AlertOnMatch = *body.AlertOnMatch
	}
	if err := normalizeAndValidateRule(&rule); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.store.CreateWatchlistRule(&rule); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, rule)
}

func (s *Server) handleUpdateWatchlistRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	existing, err := s.store.GetWatchlistRule(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	var req model.WatchlistRule
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	req.ID = id
	req.Builtin = existing.Builtin
	req.BuiltinKey = existing.BuiltinKey
	if err := normalizeAndValidateRule(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.store.UpdateWatchlistRule(&req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, req)
}

func (s *Server) handleDeleteWatchlistRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteWatchlistRule(id); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "rule not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) handleWatchlistScan(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ruleID, _ := strconv.ParseInt(q.Get("rule_id"), 10, 64)
	targetID, _ := strconv.ParseInt(q.Get("target_id"), 10, 64)
	onlineOnly := q.Get("online_only") != "0" && q.Get("online_only") != "false"
	hideIgnored := q.Get("hide_ignored") != "0" && q.Get("hide_ignored") != "false"
	testStatus := strings.TrimSpace(q.Get("test_status"))
	keyword := strings.TrimSpace(q.Get("q"))

	matches, counts, err := s.store.ScreenWatchlist(ruleID, targetID, onlineOnly, hideIgnored, testStatus, keyword)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if matches == nil {
		matches = []model.WatchlistMatch{}
	}
	writeJSON(w, 200, map[string]any{
		"matches": matches,
		"counts":  counts,
	})
}

func (s *Server) handleWatchlistProbeStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RuleID   int64 `json:"rule_id"`
		TargetID int64 `json:"target_id"`
		Limit    int   `json:"limit"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if body.RuleID <= 0 {
		writeErr(w, 400, "rule_id is required")
		return
	}
	if err := s.scheduler.StartWatchlistProbe(body.RuleID, body.TargetID, body.Limit); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 202, s.scheduler.GetWatchlistProbeStatus())
}

func (s *Server) handleWatchlistProbeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.scheduler.GetWatchlistProbeStatus())
}

func (s *Server) handleWatchlistProbeCancel(w http.ResponseWriter, r *http.Request) {
	cancelled := s.scheduler.CancelWatchlistProbe()
	writeJSON(w, 200, map[string]any{"cancelled": cancelled})
}
