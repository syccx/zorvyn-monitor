package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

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
		paths, err := collector.ParseWatchlistProbePaths(p)
		if err != nil {
			return err
		}
		r.ProbePath = strings.Join(paths, "\n")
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

func (s *Server) handleDeleteWatchlistHit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ruleID, err1 := strconv.ParseInt(q.Get("rule_id"), 10, 64)
	targetID, err2 := strconv.ParseInt(q.Get("target_id"), 10, 64)
	host := strings.TrimSpace(q.Get("host"))
	if err1 != nil || err2 != nil || ruleID <= 0 || targetID <= 0 || host == "" {
		writeErr(w, 400, "rule_id, target_id and host are required")
		return
	}
	if err := s.store.DeleteWatchlistHit(ruleID, targetID, host); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) handleExportWatchlistRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListWatchlistRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	filename := "zorvyn-watchlist-rules-" + time.Now().Format("20060102") + ".json"
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	_ = json.NewEncoder(w).Encode(rules)
}

func (s *Server) handleImportWatchlistRules(w http.ResponseWriter, r *http.Request) {
	var rules []model.WatchlistRule
	if err := json.NewDecoder(r.Body).Decode(&rules); err != nil {
		writeErr(w, 400, "JSON 格式无效，需要规则数组")
		return
	}
	if len(rules) == 0 || len(rules) > 200 {
		writeErr(w, 400, "单次导入规则数量需在 1~200 条之间")
		return
	}
	for i := range rules {
		if err := normalizeAndValidateRule(&rules[i]); err != nil {
			writeErr(w, 400, "第 "+strconv.Itoa(i+1)+" 条规则无效: "+err.Error())
			return
		}
	}
	added, updated, err := s.store.ImportWatchlistRules(rules)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"added": added, "updated": updated})
}

func (s *Server) handleResetBuiltinWatchlistRules(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.ResetBuiltinWatchlistRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]int{"restored": n})
}

func (s *Server) handleWatchlistAdHoc(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rule        model.WatchlistRule `json:"rule"`
		TargetID    int64               `json:"target_id"`
		OnlineOnly  *bool               `json:"online_only"`
		HideIgnored *bool               `json:"hide_ignored"`
		TestStatus  string              `json:"test_status"`
		Query       string              `json:"q"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	onlineOnly := true
	if body.OnlineOnly != nil {
		onlineOnly = *body.OnlineOnly
	}
	hideIgnored := true
	if body.HideIgnored != nil {
		hideIgnored = *body.HideIgnored
	}
	matches, err := s.store.ScreenAdHocWatchlist(body.Rule, body.TargetID, onlineOnly, hideIgnored, body.TestStatus, body.Query)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"matches": matches})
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
		RuleID         int64  `json:"rule_id"`
		TargetID       int64  `json:"target_id"`
		Limit          int    `json:"limit"`
		SeverityFilter string `json:"severity_filter"`
		Force          bool   `json:"force"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if err := s.scheduler.StartWatchlistProbe(body.RuleID, body.TargetID, body.Limit, body.SeverityFilter, body.Force); err != nil {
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
