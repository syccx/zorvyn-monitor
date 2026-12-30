package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/store"
)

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
	writeJSON(w, 200, list)
}

func (s *Server) handleAssetEvents(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("host")
	targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
	list, err := s.store.ListEventsByHost(targetID, host)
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
	q := r.URL.Query()
	targetID, _ := strconv.ParseInt(q.Get("target_id"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 2000 {
		limit = 300
	}
	paged := q.Get("paged") == "1" || q.Get("paged") == "true"
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	hideNoise := q.Get("hide_noise") == "1" || q.Get("hide_noise") == "true"
	if paged {

		pageSize, _ := strconv.Atoi(q.Get("page_size"))
		if pageSize <= 0 {
			pageSize = limit
		}
		if pageSize <= 0 || pageSize > 200 {
			pageSize = 40
		}
		evs, total, err := s.store.ListEventsPage(store.EventFilter{
			TargetID:  targetID,
			EventType: q.Get("event_type"),
			Severity:  q.Get("severity"),
			HideNoise: hideNoise,
			Query:     q.Get("q"),
		}, offset, pageSize)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if evs == nil {
			evs = []model.AssetEvent{}
		}
		stats, _ := s.store.GetEventQuickStats(targetID, hideNoise)
		writeJSON(w, 200, map[string]any{"events": evs, "total": total, "stats": stats})
		return
	}

	list, _, err := s.store.ListEventsFiltered(store.EventFilter{
		TargetID:  targetID,
		Limit:     limit,
		BeforeID:  parseInt64Default(q.Get("before_id"), 0),
		EventType: q.Get("event_type"),
		Severity:  q.Get("severity"),
		HideNoise: hideNoise,
		Query:     q.Get("q"),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []model.AssetEvent{}
	}
	writeJSON(w, 200, list)
}

func (s *Server) handleDeleteEvent(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid event id")
		return
	}
	n, err := s.store.DeleteEventsByIDs([]int64{id})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

func (s *Server) handleBatchDeleteEvents(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs         []int64 `json:"ids"`
		TargetID    int64   `json:"target_id"`
		EventType   string  `json:"event_type"`
		Severity    string  `json:"severity"`
		Query       string  `json:"q"`
		AllFiltered bool    `json:"all_filtered"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}

	var n int64
	var err error
	switch {
	case len(body.IDs) > 0:
		if len(body.IDs) > 20000 {
			writeErr(w, 400, "单次删除数量过多（上限 20000）")
			return
		}
		n, err = s.store.DeleteEventsByIDs(body.IDs)
	case body.AllFiltered || strings.TrimSpace(body.EventType) != "":
		// Require explicit scope/filter intent so an empty body never clears the whole table silently.
		n, err = s.store.DeleteEventsByFilter(store.EventFilter{
			TargetID:  body.TargetID,
			EventType: strings.TrimSpace(body.EventType),
			Severity:  strings.TrimSpace(body.Severity),
			Query:     body.Query,
		})
	default:
		writeErr(w, 400, "请提供要删除的事件 ids 或筛选条件（如 event_type）")
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

func parseInt64Default(s string, def int64) int64 {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return def
	}
	return v
}

func operatorFromRequest(r *http.Request) string {
	op := strings.TrimSpace(r.Header.Get("X-Zorvyn-Operator"))
	runes := []rune(op)
	if len(runes) > 32 {
		op = string(runes[:32])
	}
	return op
}

func (s *Server) handlePivotAssets(w http.ResponseWriter, r *http.Request) {
	field := strings.TrimSpace(r.URL.Query().Get("field"))
	value := strings.TrimSpace(r.URL.Query().Get("value"))
	if field == "" || value == "" {
		writeErr(w, 400, "field and value are required")
		return
	}
	list, names, err := s.store.PivotAssets(field, value, 100)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"assets": list, "target_names": names})
}

func (s *Server) handleToggleStar(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	starred, err := s.store.ToggleAssetStar(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, "internal database error")
		return
	}
	s.store.SetAssetUpdatedBy(id, operatorFromRequest(r))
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
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, "internal database error")
		return
	}
	s.store.SetAssetUpdatedBy(id, operatorFromRequest(r))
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
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, "internal database error")
		return
	}
	s.store.SetAssetUpdatedBy(id, operatorFromRequest(r))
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
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, "internal database error")
		return
	}
	s.store.SetAssetUpdatedBy(id, operatorFromRequest(r))
	writeJSON(w, 200, map[string]string{"test_status": body.TestStatus})
}

func (s *Server) handleBatchUpdateAssets(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs        []int64 `json:"ids"`
		TestStatus *string `json:"test_status"`
		Notes      *string `json:"notes"`
		NotesMode  string  `json:"notes_mode"`
		Starred    *bool   `json:"starred"`
		Ignored    *bool   `json:"ignored"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	if len(body.IDs) == 0 {
		writeErr(w, 400, "ids is required")
		return
	}
	if body.TestStatus != nil {
		switch *body.TestStatus {
		case "", "tested_safe", "tested_vuln", "retest":
		default:
			writeErr(w, 400, "invalid test_status")
			return
		}
	}
	switch body.NotesMode {
	case "", "replace", "append", "clear":
	default:
		writeErr(w, 400, "invalid notes_mode")
		return
	}
	updated, err := s.store.BatchUpdateAssets(body.IDs, store.BatchAssetUpdate{
		TestStatus: body.TestStatus,
		Notes:      body.Notes,
		NotesMode:  body.NotesMode,
		Starred:    body.Starred,
		Ignored:    body.Ignored,
		Operator:   operatorFromRequest(r),
	})
	if err != nil {
		writeErr(w, 500, "internal database error")
		return
	}
	writeJSON(w, 200, map[string]any{"updated": updated})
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
	if list == nil {
		list = []model.Asset{}
	}
	writeJSON(w, 200, map[string]any{"assets": list})
}

func (s *Server) handleCleanup(w http.ResponseWriter, r *http.Request) {
	days := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v <= 0 {
			writeErr(w, 400, "invalid days parameter")
			return
		}
		days = v
	}
	deleted, err := s.store.CleanupOldEvents(days)
	if err != nil {
		writeErr(w, 500, "internal database error")
		return
	}
	vacuumed := false
	vacParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("vacuum")))
	if vacParam == "1" || vacParam == "true" {
		if err := s.store.Vacuum(); err == nil {
			vacuumed = true
		}
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted, "days": days, "vacuumed": vacuumed})
}

func (s *Server) handleBackupDB(w http.ResponseWriter, r *http.Request) {
	f, err := os.CreateTemp("", "zorvyn-backup-*.db")
	if err != nil {
		writeErr(w, 500, "无法创建临时备份文件")
		return
	}
	tmpPath := f.Name()
	_ = f.Close()
	_ = os.Remove(tmpPath)
	defer os.Remove(tmpPath)

	if err := s.store.ExportHotBackup(tmpPath); err != nil {
		writeErr(w, 500, "热备导出失败: "+err.Error())
		return
	}
	filename := "zorvyn-monitor-backup-" + time.Now().Format("20060102-150405") + ".db"
	w.Header().Set("Content-Type", "application/x-sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	http.ServeFile(w, r, tmpPath)
}

func (s *Server) handleCleanupOffline(w http.ResponseWriter, r *http.Request) {
	var targetID int64
	if raw := strings.TrimSpace(r.URL.Query().Get("target_id")); raw != "" {
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || v < 0 {
			writeErr(w, 400, "invalid target_id parameter")
			return
		}
		targetID = v
	}
	var days int
	if raw := strings.TrimSpace(r.URL.Query().Get("days")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeErr(w, 400, "invalid days parameter")
			return
		}
		days = v
	}
	deleted, err := s.store.CleanupOfflineAssets(targetID, days)
	if err != nil {
		writeErr(w, 500, "internal database error")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted_offline": deleted, "days": days, "target_id": targetID})
}

func (s *Server) handleReclassify(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.ReclassifyAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"reclassified": n})
}

func (s *Server) handleUpdateClassification(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid id")
		return
	}
	var body struct {
		ManualCategory string `json:"manual_category"`
		ManualTier     string `json:"manual_tier"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	body.ManualCategory = strings.TrimSpace(body.ManualCategory)
	body.ManualTier = strings.TrimSpace(body.ManualTier)
	if body.ManualCategory != "" && !collector.IsValidManualCategory(body.ManualCategory) {
		writeErr(w, 400, "不支持的边缘分类名称")
		return
	}
	switch body.ManualTier {
	case "", "core", "edge":
	default:
		writeErr(w, 400, "manual_tier 只能是 core、edge 或留空")
		return
	}
	a, err := s.store.UpdateAssetManualCategory(id, body.ManualTier, body.ManualCategory)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, "internal database error")
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) handleBatchIgnore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		TargetID       int64  `json:"target_id"`
		Field          string `json:"field"`
		Value          string `json:"value"`
		MatchMode      string `json:"match_mode"`
		ExcludeIgnored bool   `json:"exclude_ignored"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	n, err := s.store.BatchIgnoreSimilar(body.TargetID, strings.TrimSpace(body.Field), strings.TrimSpace(body.Value), body.MatchMode, body.ExcludeIgnored)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ignored_count": n})
}

func (s *Server) handleIntranetExposed(w http.ResponseWriter, r *http.Request) {
	targetID, _ := strconv.ParseInt(r.URL.Query().Get("target_id"), 10, 64)
	list, err := s.store.GetAssetsByTarget(targetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]model.Asset, 0)
	for _, a := range list {
		if a.ServiceState == model.ServiceStateIntranetPublished || model.HasTag(a.RiskTags, "intranet_exposed") {
			if !a.Ignored {
				out = append(out, a)
			}
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleEdgeMeta(w http.ResponseWriter, r *http.Request) {
	type stateItem struct {
		Key   string `json:"key"`
		Label string `json:"label"`
	}
	states := []string{
		model.ServiceStateLive, model.ServiceStateAuth, model.ServiceStateIntranetPublished,
		model.ServiceStateBlock, model.ServiceStateProxyDefault, model.ServiceStateSoft404,
		model.ServiceStateUnconfigured, model.ServiceStateError, model.ServiceStateBanner,
		model.ServiceStateWebVPN, model.ServiceStateWildcard, model.ServiceStateOffline,
	}
	sList := make([]stateItem, 0, len(states))
	for _, st := range states {
		sList = append(sList, stateItem{Key: st, Label: collector.ServiceStateLabel(st)})
	}
	writeJSON(w, 200, map[string]any{
		"categories":      append([]string{collector.CoreCategory}, collector.EdgeCategories...),
		"edge_categories": collector.EdgeCategories,
		"service_states":  sList,
	})
}

func (s *Server) handleSafeAssetPreview(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid asset id")
		return
	}
	asset, err := s.store.GetAssetByID(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	col := collector.New(4).ForConfig(s.store.GetPluginConfig())
	res, err := col.FetchSafeStaticPreview(r.Context(), *asset)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) handleExtractAssetJSClues(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid asset id")
		return
	}
	asset, err := s.store.GetAssetByID(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "asset not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	rootDomain := ""
	if tgt, err := s.store.GetTarget(asset.TargetID); err == nil && tgt != nil {
		rootDomain = tgt.RootDomain
	}
	col := collector.New(4).ForConfig(s.store.GetPluginConfig())
	res, err := col.ExtractDeepJSClues(r.Context(), *asset, rootDomain)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	riskTags := asset.RiskTags
	if len(res.Secrets) > 0 {
		riskTags = model.AddTag(riskTags, "secret_leak")
	}
	cluesToSave := res.MergedClues
	if cluesToSave == "" {
		cluesToSave = asset.PageClues
	}
	if err := s.store.UpdateAssetPageClues(asset.ID, cluesToSave, riskTags); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"asset_id":      asset.ID,
		"page_clues":    cluesToSave,
		"risk_tags":     riskTags,
		"secrets":       res.Secrets,
		"apis":          res.APIs,
		"buckets":       res.Buckets,
		"source_maps":   res.SourceMaps,
		"subdomains":    res.Subdomains,
		"intranet_urls": res.IntranetURLs,
		"scanned_files": res.ScannedFiles,
	})
}
