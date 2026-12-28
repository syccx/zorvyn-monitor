package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"zorvyn-monitor/internal/ai"
	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/notifier"
	"zorvyn-monitor/internal/plugin"
	"zorvyn-monitor/internal/store"
)

// normalizeBaseOrigin returns scheme://host[:port] plus cleaned base path for API endpoint comparison.
func normalizeBaseOrigin(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimRight(s, "/"))
	}
	p := strings.TrimRight(u.Path, "/")
	p = strings.TrimSuffix(p, "/api/v1")
	p = strings.TrimRight(p, "/")
	p = strings.TrimSuffix(p, "/v1")
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + p
}

func sameOriginOrEmpty(requested, saved string) bool {
	r := normalizeBaseOrigin(requested)
	if r == "" {
		return true
	}
	return r == normalizeBaseOrigin(saved)
}

func (s *Server) handleTestFofa(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BaseURL string `json:"base_url"`
		Key     string `json:"key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	cfg := s.store.GetPluginConfig()
	baseURL := strings.TrimSpace(body.BaseURL)
	if baseURL == "" {
		baseURL = cfg.FofaURL
	}
	key := strings.TrimSpace(body.Key)
	usingSavedKey := key == "" || key == store.MaskedSecretPlaceholder
	if usingSavedKey {
		key = cfg.FofaKey
		savedBase := cfg.FofaURL
		if strings.TrimSpace(savedBase) == "" {
			savedBase = "https://fofa.info"
		}
		if !sameOriginOrEmpty(body.BaseURL, savedBase) {
			writeErr(w, 400, "为防止已保存的密钥泄露，使用已保存 Key 测试时接口地址须与当前已保存地址一致（或先输入新 Key / 先保存设置）")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	info, err := plugin.TestFofa(ctx, baseURL, key)
	if err != nil {
		writeErr(w, 400, "连接失败: "+err.Error())
		return
	}
	writeJSON(w, 200, info)
}

func (s *Server) handleTestWebhook(w http.ResponseWriter, r *http.Request) {
	var body struct {
		WebhookURL    string `json:"webhook_url"`
		WebhookSecret string `json:"webhook_secret"`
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
	secret := body.WebhookSecret
	if strings.TrimSpace(secret) == "" || strings.TrimSpace(secret) == store.MaskedSecretPlaceholder {
		// Never echo a saved secret to the browser; when testing the saved digest or target URL
		// whose signing secret is configured, use it server-side so signing passes.
		secret = ""
		reqURL := strings.TrimSpace(body.WebhookURL)
		saved := s.store.GetPluginConfig()
		if reqURL == strings.TrimSpace(saved.DigestWebhookURL) && saved.DigestWebhookSecret != "" {
			secret = saved.DigestWebhookSecret
		} else if targets, err := s.store.ListTargets(); err == nil {
			for _, t := range targets {
				if reqURL == strings.TrimSpace(t.WebhookURL) && t.WebhookSecret != "" {
					secret = t.WebhookSecret
					break
				}
			}
		}
	}
	if err := notifier.SendWebhookWithOptions(body.WebhookURL, secret, testTarget, testEvents); err != nil {
		writeErr(w, 400, "推送失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "sent"})
}

func (s *Server) handleTestAI(w http.ResponseWriter, r *http.Request) {
	var body struct {
		BaseURL string `json:"ai_base_url"`
		APIKey  string `json:"ai_api_key"`
		Model   string `json:"ai_model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	saved := s.store.GetPluginConfig()
	baseURL := strings.TrimSpace(body.BaseURL)
	if baseURL == "" {
		baseURL = saved.AIBaseURL
	}
	apiKey := strings.TrimSpace(body.APIKey)
	usingSavedKey := apiKey == "" || apiKey == store.MaskedSecretPlaceholder
	if usingSavedKey {
		apiKey = saved.AIAPIKey
		if !sameOriginOrEmpty(body.BaseURL, saved.AIBaseURL) {
			writeErr(w, 400, "为防止已保存的密钥泄露，使用已保存 Key 测试时接口地址须与当前已保存地址一致（或先输入新 Key / 先保存设置）")
			return
		}
	}
	modelName := strings.TrimSpace(body.Model)
	if modelName == "" {
		modelName = saved.AIModel
	}
	cfg := ai.Config{BaseURL: baseURL, APIKey: apiKey, Model: modelName}
	if !cfg.Enabled() {
		writeErr(w, 400, "请填写 AI 接口地址、API Key 与模型名")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	reply, err := ai.Test(ctx, cfg)
	if err != nil {
		writeErr(w, 400, "AI 连接失败: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "ok", "reply": reply})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, store.RedactPluginConfig(s.store.GetPluginConfig()))
}

func (s *Server) handleListPlugins(w http.ResponseWriter, r *http.Request) {
	mgr := plugin.NewManager()
	writeJSON(w, 200, mgr.Catalog(s.store.GetPluginConfig()))
}

func (s *Server) handleSaveSettings(w http.ResponseWriter, r *http.Request) {
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	saved := s.store.GetPluginConfig()
	cfg := saved
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	inFofaKey := strings.TrimSpace(cfg.FofaKey)
	inAIKey := strings.TrimSpace(cfg.AIAPIKey)
	inDigestSecret := strings.TrimSpace(cfg.DigestWebhookSecret)
	store.MergePluginConfigSecrets(&saved, &cfg)
	// Prevent origin-swap secret exfiltration via PUT /api/settings: if the endpoint origin
	// changes without supplying a fresh secret, clear the inherited saved secret.
	savedFofa := strings.TrimSpace(saved.FofaURL)
	if savedFofa == "" {
		savedFofa = "https://fofa.info"
	}
	newFofa := strings.TrimSpace(cfg.FofaURL)
	if newFofa == "" {
		newFofa = "https://fofa.info"
	}
	if (inFofaKey == "" || inFofaKey == store.MaskedSecretPlaceholder) && normalizeBaseOrigin(newFofa) != normalizeBaseOrigin(savedFofa) {
		cfg.FofaKey = ""
	}
	if (inAIKey == "" || inAIKey == store.MaskedSecretPlaceholder) && !sameOriginOrEmpty(cfg.AIBaseURL, saved.AIBaseURL) {
		cfg.AIAPIKey = ""
	}
	if (inDigestSecret == "" || inDigestSecret == store.MaskedSecretPlaceholder) && strings.TrimSpace(cfg.DigestWebhookURL) != strings.TrimSpace(saved.DigestWebhookURL) {
		cfg.DigestWebhookSecret = ""
	}
	cfg = store.NormalizePluginConfig("", cfg)
	if wf := strings.TrimSpace(cfg.PrefixWordlistFile); wf != "" {
		clean := filepath.Clean(wf)
		if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") || !strings.HasPrefix(filepath.ToSlash(clean), "wordlists/") {
			writeErr(w, 400, "自定义词典文件仅允许存放在 wordlists/ 目录下（禁止绝对路径或 .. 穿越）")
			return
		}
		cfg.PrefixWordlistFile = clean
	}
	if cfg.PortScanHostLimit < 10 {
		cfg.PortScanHostLimit = 10
	} else if cfg.PortScanHostLimit > 500 {
		cfg.PortScanHostLimit = 500
	}
	if err := s.store.SavePluginConfig(cfg); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "saved"})
}

func (s *Server) handleSendDigest(w http.ResponseWriter, r *http.Request) {
	// The UI sends the current (possibly unsaved) form values as an optional override so
	// "立即测试推送日报" tests what is in the inputs instead of the previously saved config.
	var override *plugin.Config
	if r.Body != nil {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if len(strings.TrimSpace(string(raw))) > 0 {
			var keys map[string]json.RawMessage
			if err := json.Unmarshal(raw, &keys); err != nil {
				writeErr(w, 400, "invalid JSON")
				return
			}
			if _, hasURL := keys["digest_webhook_url"]; hasURL {
				saved := s.store.GetPluginConfig()
				merged := saved
				if err := json.Unmarshal(raw, &merged); err != nil {
					writeErr(w, 400, "invalid JSON")
					return
				}
				if merged.AIAPIKey == "" || merged.AIAPIKey == store.MaskedSecretPlaceholder {
					if saved.AIAPIKey != "" && !sameOriginOrEmpty(merged.AIBaseURL, saved.AIBaseURL) {
						writeErr(w, 400, "为防止已保存的 AI 密钥泄露，使用已保存 Key 发送日报时接口地址须与当前已保存地址一致")
						return
					}
					merged.AIAPIKey = saved.AIAPIKey
				}
				if merged.DigestWebhookSecret == "" || merged.DigestWebhookSecret == store.MaskedSecretPlaceholder {
					if saved.DigestWebhookSecret != "" && strings.TrimSpace(merged.DigestWebhookURL) != strings.TrimSpace(saved.DigestWebhookURL) {
						writeErr(w, 400, "为防止已保存的 Webhook 加签密钥泄露，更换推送地址时请重新填写签名密钥")
						return
					}
					merged.DigestWebhookSecret = saved.DigestWebhookSecret
				}
				override = &merged
			}
		}
	}
	schools, skipped, err := s.scheduler.SendDailyDigestWith(override)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if skipped {
		writeJSON(w, 200, map[string]string{"status": "skipped", "message": "过去 24 小时事件均被「Webhook 告警降噪订阅」过滤，未发送日报"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "sent", "schools": schools})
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
	const maxImportRows = 5000
	var entries []edu.SchoolEntry
	seen := make(map[string]struct{})
	for _, rawLine := range strings.Split(body.Text, "\n") {
		if len(entries) >= maxImportRows {
			break
		}
		line := strings.TrimSpace(strings.TrimPrefix(rawLine, "\uFEFF"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var parts []string
		if strings.Contains(line, ",") {
			if rec, err := csv.NewReader(strings.NewReader(line)).Read(); err == nil {
				parts = rec
			} else {
				parts = strings.Split(line, ",")
			}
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
			dom = strings.Split(dom, "?")[0]
			if dom != "" {
				if validDom, err := store.ValidateRootDomain(dom); err == nil {
					entry.Domain = validDom
				}
			}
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
	if scheme == "tcp" || asset.ServiceState == model.ServiceStateBanner {
		writeErr(w, 400, "非 Web TCP 服务不支持网页截图")
		return
	}
	if scheme == "" {
		scheme = "https"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	targetURL := scheme + "://" + asset.Host
	shotPath, err := collector.CaptureScreenshot(ctx, targetURL, "screenshots", asset.Host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	prevPath := collector.PrevScreenshotPath("screenshots", asset.Host)
	_ = s.store.UpdateAssetScreenshotWithPrev(id, shotPath, prevPath)
	writeJSON(w, 200, map[string]string{"screenshot": shotPath, "prev_screenshot": prevPath})
}
