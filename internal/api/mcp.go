package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

// newMCPHandler builds an embedded Streamable HTTP MCP Server powered by mark3labs/mcp-go
// (reused pattern from nemo_go/v3 + compact brief projection inspired by TestNet).
// Mounted directly on /mcp so it shares the same port and ZORVYN_AUTH_TOKEN auth layer.
func (s *Server) newMCPHandler() http.Handler {
	srv := mcpserver.NewMCPServer(
		"Zorvyn 监控助手 MCP Server",
		AppVersion,
		mcpserver.WithToolCapabilities(false),
	)

	srv.AddTool(mcp.NewTool("zorvyn_status",
		mcp.WithDescription("获取 Zorvyn 监控助手运行状态、版本号与全局资产/边缘资产/通杀命中统计"),
	), s.mcpHandleStatus)

	srv.AddTool(mcp.NewTool("zorvyn_list_targets",
		mcp.WithDescription("列出所有监控中的学校/授权目标及其资产、在线数、边缘数和最近巡检时间"),
		mcp.WithString("keyword", mcp.Description("可选：按学校名称或根域名关键字模糊筛选")),
	), s.mcpHandleListTargets)

	srv.AddTool(mcp.NewTool("zorvyn_search_assets",
		mcp.WithDescription("按关键词、学校/目标 ID、资产分层（edge/main）、在线状态或测试状态检索资产，默认返回 brief 紧凑视图以节省上下文"),
		mcp.WithString("query", mcp.Description("可选：域名、IP、标题、指纹、备注关键词")),
		mcp.WithNumber("target_id", mcp.Description("可选：限定学校/目标 ID（0 表示全部）")),
		mcp.WithString("tier", mcp.Description("可选：all（默认）| edge（仅边缘资产）| main（仅主干资产）")),
		mcp.WithBoolean("online_only", mcp.Description("可选：是否仅返回在线资产，默认 true")),
		mcp.WithBoolean("untested_only", mcp.Description("可选：是否仅返回未测试资产，默认 false")),
		mcp.WithString("view", mcp.Description("可选：brief（默认紧凑字段）| full（完整详情）")),
		mcp.WithNumber("limit", mcp.Description("可选：最大返回条数，默认 30，上限 100")),
	), s.mcpHandleSearchAssets)

	srv.AddTool(mcp.NewTool("zorvyn_watchlist_matches",
		mcp.WithDescription("查询「通杀检测」命中结果（支持按规则 ID、学校/目标 ID、置信度和关键词筛选）"),
		mcp.WithNumber("rule_id", mcp.Description("可选：通杀规则 ID（0 表示全部启用规则）")),
		mcp.WithNumber("target_id", mcp.Description("可选：限定学校/目标 ID（0 表示全部）")),
		mcp.WithString("confidence", mcp.Description("可选：high | medium | low")),
		mcp.WithString("query", mcp.Description("可选：Host/标题/命中依据关键词")),
		mcp.WithNumber("limit", mcp.Description("可选：最大返回条数，默认 30，上限 100")),
	), s.mcpHandleWatchlistMatches)

	srv.AddTool(mcp.NewTool("zorvyn_recent_events",
		mcp.WithDescription("查询资产变动时间线（新增资产、标题变更、DOM 变更、通杀命中、上下线等）"),
		mcp.WithNumber("target_id", mcp.Description("可选：限定学校/目标 ID（0 表示全部）")),
		mcp.WithString("event_type", mcp.Description("可选：逗号分隔变动类型，如 NEW_ASSET,TITLE_CHANGE,DOM_CHANGE,WATCHLIST_MATCH")),
		mcp.WithBoolean("hide_noise", mcp.Description("可选：是否隐藏无效噪音变动，默认 true")),
		mcp.WithNumber("limit", mcp.Description("可选：最大返回条数，默认 30，上限 100")),
	), s.mcpHandleRecentEvents)

	srv.AddTool(mcp.NewTool("zorvyn_trigger_scan",
		mcp.WithDescription("为指定目标/学校触发一次即时异步巡检（需传入已存在的 target_id，可先调用 zorvyn_list_targets 查询）"),
		mcp.WithNumber("target_id", mcp.Required(), mcp.Description("目标/学校 ID")),
	), s.mcpHandleTriggerScan)

	return mcpserver.NewStreamableHTTPServer(
		srv,
		mcpserver.WithStateLess(true),
	)
}

func mcpJSONResult(v any) (*mcp.CallToolResult, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return mcp.NewToolResultError("序列化结果失败: " + err.Error()), nil
	}
	return mcp.NewToolResultText(string(b)), nil
}

func (s *Server) mcpHandleStatus(_ context.Context, _ mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	stats, err := s.store.GetStats()
	if err != nil {
		return mcp.NewToolResultError("读取系统统计失败: " + err.Error()), nil
	}
	return mcpJSONResult(map[string]any{
		"version": AppVersion,
		"stats":   stats,
	})
}

func (s *Server) mcpHandleListTargets(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	kw := strings.ToLower(strings.TrimSpace(req.GetString("keyword", "")))
	targets, err := s.store.ListTargets()
	if err != nil {
		return mcp.NewToolResultError("读取目标列表失败: " + err.Error()), nil
	}
	summaries, _ := s.store.GetTargetSummaries()
	type item struct {
		ID          int64  `json:"id"`
		Name        string `json:"name"`
		RootDomain  string `json:"root_domain"`
		Category    string `json:"category,omitempty"`
		AssetCount  int    `json:"asset_count"`
		OnlineCount int    `json:"online_count"`
		EdgeCount   int    `json:"edge_count"`
		Events24h   int    `json:"events_24h"`
		Scanning    bool   `json:"scanning"`
		LastScanAt  string `json:"last_scan_at,omitempty"`
	}
	out := make([]item, 0, len(targets))
	for _, t := range targets {
		if kw != "" && !strings.Contains(strings.ToLower(t.Name), kw) && !strings.Contains(strings.ToLower(t.RootDomain), kw) {
			continue
		}
		lastScan := ""
		if t.LastScanAt != nil && !t.LastScanAt.IsZero() {
			lastScan = t.LastScanAt.Format("2006-01-02 15:04:05")
		}
		scanning := false
		if s.scheduler != nil {
			scanning = s.scheduler.IsRunning(t.ID)
		}
		it := item{
			ID:         t.ID,
			Name:       t.Name,
			RootDomain: t.RootDomain,
			Category:   t.EduType,
			Scanning:   scanning,
			LastScanAt: lastScan,
		}
		if sum, ok := summaries[t.ID]; ok {
			it.AssetCount = sum.AssetCount
			it.OnlineCount = sum.OnlineCount
			it.EdgeCount = sum.EdgeCount
			it.Events24h = sum.Events24h
		}
		out = append(out, it)
	}
	return mcpJSONResult(map[string]any{
		"total":   len(out),
		"targets": out,
	})
}

func (s *Server) mcpHandleSearchAssets(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	query := strings.TrimSpace(req.GetString("query", ""))
	targetID := int64(req.GetInt("target_id", 0))
	tier := strings.ToLower(strings.TrimSpace(req.GetString("tier", "all")))
	onlineOnly := req.GetBool("online_only", true)
	untestedOnly := req.GetBool("untested_only", false)
	view := strings.ToLower(strings.TrimSpace(req.GetString("view", "brief")))
	limit := req.GetInt("limit", 30)
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}

	var raw []model.Asset
	var err error
	if targetID == 0 && query != "" {
		raw, err = s.store.GlobalSearchAssets(query, limit*3)
	} else {
		raw, err = s.store.GetAssetsByTarget(targetID)
	}
	if err != nil {
		return mcp.NewToolResultError("查询资产失败: " + err.Error()), nil
	}

	kw := strings.ToLower(query)
	filtered := make([]model.Asset, 0, limit)
	for _, a := range raw {
		if a.Ignored {
			continue
		}
		if onlineOnly && !a.Online {
			continue
		}
		if tier == "edge" && a.AssetTier != "edge" {
			continue
		}
		if tier == "main" && a.AssetTier != "main" {
			continue
		}
		if untestedOnly && a.TestStatus != "" && a.TestStatus != "untested" {
			continue
		}
		if kw != "" {
			hay := strings.ToLower(a.Host + " " + a.Title + " " + a.TechStack + " " + a.IPs + " " + a.Notes + " " + a.RiskTags)
			if !strings.Contains(hay, kw) {
				continue
			}
		}
		filtered = append(filtered, a)
		if len(filtered) >= limit {
			break
		}
	}

	if view == "full" {
		return mcpJSONResult(map[string]any{
			"count":  len(filtered),
			"view":   "full",
			"assets": filtered,
		})
	}

	type briefAsset struct {
		ID           int64  `json:"id"`
		TargetID     int64  `json:"target_id"`
		Host         string `json:"host"`
		Scheme       string `json:"scheme,omitempty"`
		StatusCode   int    `json:"status_code"`
		Title        string `json:"title,omitempty"`
		TechStack    string `json:"tech_stack,omitempty"`
		IPs          string `json:"ips,omitempty"`
		AssetTier    string `json:"asset_tier,omitempty"`
		EdgeScore    int    `json:"edge_score,omitempty"`
		EdgeCategory string `json:"edge_category,omitempty"`
		TestStatus   string `json:"test_status,omitempty"`
		RiskTags     string `json:"risk_tags,omitempty"`
		Notes        string `json:"notes,omitempty"`
	}
	briefs := make([]briefAsset, 0, len(filtered))
	for _, a := range filtered {
		briefs = append(briefs, briefAsset{
			ID:           a.ID,
			TargetID:     a.TargetID,
			Host:         a.Host,
			Scheme:       a.Scheme,
			StatusCode:   a.StatusCode,
			Title:        a.Title,
			TechStack:    a.TechStack,
			IPs:          a.IPs,
			AssetTier:    a.AssetTier,
			EdgeScore:    a.EdgeScore,
			EdgeCategory: a.EdgeCategory,
			TestStatus:   a.TestStatus,
			RiskTags:     a.RiskTags,
			Notes:        a.Notes,
		})
	}
	return mcpJSONResult(map[string]any{
		"count":  len(briefs),
		"view":   "brief",
		"assets": briefs,
	})
}

func (s *Server) mcpHandleWatchlistMatches(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	ruleID := int64(req.GetInt("rule_id", 0))
	targetID := int64(req.GetInt("target_id", 0))
	confidence := strings.TrimSpace(req.GetString("confidence", ""))
	query := strings.TrimSpace(req.GetString("query", ""))
	limit := req.GetInt("limit", 30)
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}

	matches, counts, suppressedCount, err := s.store.ScreenWatchlist(ruleID, targetID, true, true, "", confidence, false, query)
	if err != nil {
		return mcp.NewToolResultError("查询通杀命中失败: " + err.Error()), nil
	}
	if len(matches) > limit {
		matches = matches[:limit]
	}
	return mcpJSONResult(map[string]any{
		"total_returned":   len(matches),
		"counts_by_rule":   counts,
		"suppressed_count": suppressedCount,
		"matches":          matches,
	})
}

func (s *Server) mcpHandleRecentEvents(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetID := int64(req.GetInt("target_id", 0))
	eventType := strings.TrimSpace(req.GetString("event_type", ""))
	hideNoise := req.GetBool("hide_noise", true)
	limit := req.GetInt("limit", 30)
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}

	evs, total, err := s.store.ListEventsPage(store.EventFilter{
		TargetID:  targetID,
		EventType: eventType,
		HideNoise: hideNoise,
	}, 0, limit)
	if err != nil {
		return mcp.NewToolResultError("查询变动事件失败: " + err.Error()), nil
	}
	return mcpJSONResult(map[string]any{
		"total":  total,
		"count":  len(evs),
		"events": evs,
	})
}

func (s *Server) mcpHandleTriggerScan(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	targetID := int64(req.GetInt("target_id", 0))
	if targetID <= 0 {
		return mcp.NewToolResultError(`参数 target_id 无效。修复建议：请先调用 zorvyn_list_targets 获取有效的正整数 target_id`), nil
	}
	target, err := s.store.GetTarget(targetID)
	if err != nil {
		return mcp.NewToolResultError(fmt.Sprintf("目标 ID %d 不存在。修复建议：请先调用 zorvyn_list_targets 查看当前已建档目标", targetID)), nil
	}
	if s.scheduler == nil {
		return mcp.NewToolResultError("调度器未就绪，无法触发巡检"), nil
	}
	err = s.scheduler.TriggerScan(targetID)
	if errors.Is(err, scheduler.ErrScanAlreadyRunning) {
		return mcpJSONResult(map[string]any{
			"status":      "already_running",
			"target_id":   target.ID,
			"target_name": target.Name,
			"message":     "该目标正在巡检中，已复用在途任务",
		})
	}
	if err != nil {
		return mcp.NewToolResultError("触发巡检失败: " + err.Error()), nil
	}
	return mcpJSONResult(map[string]any{
		"status":      "scan_started",
		"target_id":   target.ID,
		"target_name": target.Name,
		"root_domain": target.RootDomain,
	})
}
