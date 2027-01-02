const { createApp, ref, computed, watch, nextTick, onMounted, onBeforeUnmount } = Vue;
createApp({
  setup() {
    const validTabs = ['overview', 'triage', 'edu', 'events', 'assets', 'edge', 'watchlist', 'plugins'];
    // Restore view state from URL query so refresh / share links keep context
    const initParams = new URLSearchParams(window.location.search);
    const initTab = initParams.get('tab');

    const activeTab = ref(validTabs.includes(initTab) ? initTab : 'overview');
    const selectedTargetId = ref(Math.max(0, Number(initParams.get('target_id')) || 0));
    const lastRefreshed = ref('');
    const toastMsg = ref('');
    const loading = ref(false);
    const autoRefreshOn = ref(initParams.get('auto') === '1');
    const mobileNavOpen = ref(false);
    const sidebarCollapsed = ref(typeof localStorage !== 'undefined' && localStorage.getItem('zorvyn_sidebar_collapsed') === '1');
    const wlRulePanelCollapsed = ref(typeof localStorage !== 'undefined' && localStorage.getItem('zorvyn_wl_panel_collapsed') === '1');
    const headerToolsOpen = ref(false);
    const wlMoreMenuOpen = ref(false);
    const wlRuleSearch = ref('');
    function toggleSidebarCollapse() {
      sidebarCollapsed.value = !sidebarCollapsed.value;
      try { localStorage.setItem('zorvyn_sidebar_collapsed', sidebarCollapsed.value ? '1' : '0'); } catch (_) {}
    }
    function toggleWlRulePanel() {
      wlRulePanelCollapsed.value = !wlRulePanelCollapsed.value;
      try { localStorage.setItem('zorvyn_wl_panel_collapsed', wlRulePanelCollapsed.value ? '1' : '0'); } catch (_) {}
    }
    const targets = ref([]);
    const events = ref([]);
    const assets = ref([]);
    const scans = ref([]);
    const eventsLoadingMore = ref(false);
    const eventServerTotal = ref(0);

    const pluginCfg = ref({ fofa_url: '', fofa_email: '', fofa_key: '', fofa_max_pages: 6, otx_key: '', enable_legacy_passive: false, passive_timeout_sec: 30, subfinder_timeout_sec: 90, port_vhost_limit: 24, disable_port_history: false, extra_ports_csv: '', prefix_wordlist_file: '', hunter_key: '', quake_key: '', enable_extra_ports: true, auto_screenshot: true, daily_digest_hour: 9, digest_webhook_url: '', source_proxy: '', port_scan_level: 'standard', port_scan_host_limit: 120, enable_banner_probe: false, enable_ua_recheck: true, ai_enabled: false, ai_base_url: '', ai_api_key: '', ai_model: '', ai_extra_prompt: '', ai_scan_summary: true });
    const defaultEdgeCategories = ['设备与物联网', '数据库与中间件', '运维与DevOps', '测试与旧系统', 'VPN与远程接入', '关键业务入口', '非标端口服务', '云托管与存储', '业务应用系统', '二级单位与附属', '内网映射暴露'];
    const defaultServiceStates = [
      { key: 'live', label: '正常业务' }, { key: 'auth', label: '认证保护' }, { key: 'intranet_published', label: '内网映射受限' },
      { key: 'block', label: 'WAF/设备拦截' }, { key: 'proxy_default', label: '代理默认响应' }, { key: 'soft_404', label: '404/默认页' },
      { key: 'unconfigured', label: '网关未绑定' }, { key: 'error', label: '服务端异常' }, { key: 'banner', label: '非Web服务' },
      { key: 'webvpn_external', label: 'WebVPN外部映射' }, { key: 'offline', label: '不可达' },
    ];
    const edgeMeta = ref({ categories: ['常规业务与主页', ...defaultEdgeCategories], edge_categories: defaultEdgeCategories, service_states: defaultServiceStates });
    const serviceStateLabelMap = computed(() => {
      const m = {};
      for (const s of (edgeMeta.value.service_states || defaultServiceStates)) m[s.key] = s.label;
      return m;
    });
    const riskTagOptions = [
      { k: 'secret_leak', l: 'JS敏感泄露' },
      { k: 'honeypot_suspect', l: '疑似蜜罐/全开' },
      { k: 'unauth_risk', l: '未授权风险' },
      { k: 'login_form', l: '密码登录框' },
      { k: 'intranet_exposed', l: '内网映射暴露' },
      { k: 'outlier', l: '站群异类' },
      { k: 'stack_leak', l: '报错/堆栈泄露' },
      { k: 'legacy_stack', l: '老旧组件' },
      { k: 'sensitive_service', l: '敏感端口服务' },
      { k: 'cert_high_risk', l: '高危证书异常' },
      { k: 'cert_risk', l: '证书异常' },
      { k: 'dangling_cname', l: '悬空CNAME' },
      { k: 'shared_favicon', l: '通用Favicon' },
      { k: 'non_web_service', l: '非Web服务' },
      { k: 'squid_proxy', l: 'Squid代理特征' },
      { k: 'ua_rechecked', l: '已UA复测' },
    ];
    const tagLabelMap = Object.fromEntries(riskTagOptions.map(t => [t.k, t.l]));
    const extraTagLabels = { gateway_orphan: '网关孤立', shared_gateway: '共享网关', cert_risk: '证书异常' };

    const digestEnabled = ref(true);
    const digestHourInput = ref(9);
    const quietHoursEnabled = ref(false);
    const quietStartInput = ref(23);
    const quietEndInput = ref(8);
    const operatorName = ref((typeof localStorage !== 'undefined' && localStorage.getItem('zorvyn_operator')) || '');
    const overviewGroupFilter = ref('all');
    const batchTargetModalOpen = ref(false);
    const batchTargetText = ref('');
    const batchTargetInterval = ref(24);
    const batchTargetExclude = ref('mail,smtp,pop,imap,static,img,cdn');
    const batchTargetWorking = ref(false);
    const detailComparePrevShot = ref(false);
    const pivotModalOpen = ref(false);
    const pivotLoading = ref(false);
    const pivotField = ref('');
    const pivotValue = ref('');
    const pivotResults = ref([]);
    const pivotTargetNames = ref({});
    const showModal = ref(false);
    const editingTargetId = ref(0);
    const form = ref({ name: '', root_domain: '', group_name: '', exclude_list: '', interval_hours: 24, webhook_url: '', webhook_secret: '', enabled: true });
    const selectedAsset = ref(null);
    const selectedAssetEvents = ref([]);
    const assetEventsLoading = ref(false);
    const lightboxShot = ref('');
    const lightboxActualSize = ref(false);
    const shotBust = ref(Date.now());
    const capturingAssetIds = ref([]);

    const EVENT_PAGE_SIZE = 40;
    const eventSearch = ref(initParams.get('q_ev') || '');
    const eventTypeFilter = ref(initParams.get('ev_type') || '');
    const eventSeverityFilter = ref(initParams.get('ev_sev') || '');
    const eventPage = ref(1);
    const selectedEventIds = ref([]);
    const eventViewMode = ref((typeof localStorage !== 'undefined' && localStorage.getItem('zorvyn_event_view')) || 'timeline');
    const eventHideNoise = ref(false);
    const eventFoldBatch = ref(true);
    const eventQuickPreset = ref('all');
    const eventQuickStats = ref({ all: 0, critical: 0, watchlist: 0, online: 0, changes: 0, risks: 0, new_asset: 0 });
    const expandedEventBatches = ref([]);

    const assetView = ref(['host', 'ip', 'tech'].includes(initParams.get('view')) ? initParams.get('view') : 'host');
    const assetSearch = ref(initParams.get('q') || '');
    const assetStatusFilter = ref(initParams.get('status') || 'all');
    const assetServiceStateFilter = ref(initParams.get('state') || 'all');
    const assetTagFilter = ref(initParams.get('tag') || 'all');
    const assetHideNoise = ref(initParams.get('hide_noise') !== '0');
    const assetShowIgnored = ref(initParams.get('show_ign') === '1');
    const assetStarOnly = ref(initParams.get('star') === '1');
    const assetCertExpiring = ref(initParams.get('cert_exp') === '1');
    const assetTestFilter = ref(initParams.get('test') || 'all');
    const assetSortBy = ref(initParams.get('sort') || 'default');
    const assetSortDesc = ref(initParams.get('desc') === '1');
    const assetPageSize = ref([24, 50, 100].includes(Number(initParams.get('ps'))) ? Number(initParams.get('ps')) : 24);
    const assetPage = ref(Math.max(1, Number(initParams.get('p')) || 1));
    const foldDuplicates = ref(initParams.get('fold') !== '0');
    const expandedFoldKeys = ref([]);
    const groupSearch = ref('');
    const groupPage = ref(1);
    const groupExpandLimit = ref({});
    const selectedAssetIds = ref([]);
    const batchTestDraft = ref('tested_safe');
    const batchWorking = ref(false);
    const selectedAssetPreset = ref('');
    const briefingModalOpen = ref(false);
    const briefingLoading = ref(false);
    const briefingData = ref(null);
    const briefingError = ref('');
    const graphModalOpen = ref(false);
    const graphLoading = ref(false);
    const graphError = ref('');
    const graphData = ref(null);
    const graphViewMode = ref('force');
    const graphDepth = ref(2);
    const graphEdgeOnly = ref(false);
    const graphSelectedNode = ref(null);
    const graphRootParams = ref({ targetId: 0, assetId: 0 });
    const graphCanvasEl = ref(null);
    let graphChart = null;
    const batchNotesModalOpen = ref(false);
    const batchNotesDraft = ref('');
    const batchNotesMode = ref('replace');

    // Watchlist (Universal Component Detection) state
    const watchlistRules = ref([]);
    const watchlistMatches = ref([]);
    const watchlistCounts = ref({});
    const watchlistLoading = ref(false);
    const watchlistSelectedRuleId = ref(0);
    const watchlistCategoryFilter = ref('all');
    const watchlistOnlineOnly = ref(true);
    const watchlistHideIgnored = ref(true);
    const watchlistTestFilter = ref('all');
    const watchlistConfidenceFilter = ref('all');
    const watchlistShowSuppressed = ref(false);
    const watchlistSuppressedCount = ref(0);
    const wlEvidenceModalItem = ref(null);
    const watchlistQuery = ref('');
    const watchlistProbeStatus = ref({ running: false, total: 0, checked: 0, matched: 0 });
    const watchlistRuleModalOpen = ref(false);
    const watchlistEditingId = ref(0);
    const watchlistForm = ref({
      name: '', category: '通用组件', description: '', severity: 'warning',
      enabled: true, alert_on_match: true, match_mode: 'any',
      tech_keywords: '', title_keywords: '', favicon_hashes: '',
      server_keywords: '', banner_keywords: '', host_keywords: '', ports: '', exclude_keywords: '',
      probe_path: '', probe_status_codes: '200', probe_body_keywords: '', probe_header_keywords: '',
      probe_match_mode: 'any', probe_content_types: '', probe_request_headers: ''
    });
    const watchlistViewMode = ref('list'); // list | school
    const expandedWlSchools = ref([]);
    const wlAdHocOpen = ref(false);
    const wlAdHocForm = ref({ tech_keywords: '', title_keywords: '', favicon_hashes: '', ports: '', exclude_keywords: '' });
    const wlAdHocMatches = ref(null);
    const wlAdHocLoading = ref(false);
    const wlAllMatchesCache = ref([]);
    const triageSelectedIdx = ref(0);
    const triageNoteDraft = ref('');
    const triageComparePrev = ref(false);
    const triageWorking = ref(false);
    const triageFoldSimilar = ref(true);
    const jsCluesLoadingId = ref(0);
    const safePreviewAssetId = ref(0);
    const safePreviewLoading = ref(false);
    const safePreviewData = ref(null);
    const safePreviewError = ref('');
    let wlPollTimer = null;

    const watchlistCategories = computed(() => {
      const s = new Set(['all']);
      for (const r of watchlistRules.value) if (r.category) s.add(r.category);
      return [...s];
    });
    const filteredWatchlistRules = computed(() => {
      const cat = watchlistCategoryFilter.value;
      const q = wlRuleSearch.value.trim().toLowerCase();
      return watchlistRules.value.filter(r => {
        if (cat !== 'all' && r.category !== cat) return false;
        if (!q) return true;
        return [r.name, r.category, r.description, r.probe_path].some(v => String(v || '').toLowerCase().includes(q));
      });
    });
    const selectedWatchlistRule = computed(() => {
      if (!watchlistSelectedRuleId.value) return null;
      return watchlistRules.value.find(r => r.id === watchlistSelectedRuleId.value) || null;
    });
    const watchlistTotalHits = computed(() => {
      const uniq = new Set();
      for (const m of watchlistMatches.value) uniq.add(m.asset.id);
      if (uniq.size > 0) return uniq.size;
      let sum = 0;
      for (const r of watchlistRules.value) sum += (watchlistCounts.value[r.id] ?? r.hit_count ?? 0);
      return sum;
    });
    const watchlistMatchAssetIds = computed(() => watchlistMatches.value.map(m => m.asset.id));
    const isWatchlistAllSelected = computed(() =>
      watchlistMatches.value.length > 0 && watchlistMatches.value.every(m => selectedAssetIds.value.includes(m.asset.id))
    );

    function toggleWatchlistSelectAll(checked) {
      const set = new Set(selectedAssetIds.value);
      for (const m of watchlistMatches.value) {
        if (checked) set.add(m.asset.id); else set.delete(m.asset.id);
      }
      selectedAssetIds.value = [...set];
    }

    async function loadWatchlistRules() {
      try {
        const tid = selectedTargetId.value;
        const qs = tid > 0 ? `?target_id=${tid}` : '';
        const list = await apiJSON('/api/watchlist/rules' + qs);
        watchlistRules.value = Array.isArray(list) ? list : [];
      } catch (e) {
        showToast('加载通杀规则失败：' + e.message, true);
      }
    }

    async function loadWatchlistScan() {
      watchlistLoading.value = true;
      try {
        const p = new URLSearchParams();
        if (watchlistSelectedRuleId.value > 0) p.set('rule_id', watchlistSelectedRuleId.value);
        if (selectedTargetId.value > 0) p.set('target_id', selectedTargetId.value);
        p.set('online_only', watchlistOnlineOnly.value ? '1' : '0');
        p.set('hide_ignored', watchlistHideIgnored.value ? '1' : '0');
        if (watchlistTestFilter.value && watchlistTestFilter.value !== 'all') p.set('test_status', watchlistTestFilter.value);
        if (watchlistConfidenceFilter.value && watchlistConfidenceFilter.value !== 'all') p.set('confidence', watchlistConfidenceFilter.value);
        if (watchlistShowSuppressed.value) p.set('show_suppressed', '1');
        if (watchlistQuery.value.trim()) p.set('q', watchlistQuery.value.trim());
        const res = await apiJSON('/api/watchlist/scan?' + p.toString());
        watchlistMatches.value = Array.isArray(res.matches) ? res.matches : [];
        watchlistCounts.value = (res.counts && typeof res.counts === 'object') ? res.counts : {};
        watchlistSuppressedCount.value = Number(res.suppressed_count) || 0;
        if (!watchlistSelectedRuleId.value && !watchlistQuery.value.trim() && watchlistOnlineOnly.value && watchlistHideIgnored.value && !watchlistShowSuppressed.value && watchlistConfidenceFilter.value === 'all') {
          wlAllMatchesCache.value = watchlistMatches.value;
        }
      } catch (e) {
        showToast('筛选通杀资产失败：' + e.message, true);
      } finally {
        watchlistLoading.value = false;
      }
    }

    async function loadWatchlistAll() {
      await Promise.all([loadWatchlistRules(), loadWatchlistScan(), pollWatchlistProbeStatus()]);
    }

    function selectWatchlistRule(id) {
      watchlistSelectedRuleId.value = id;
      selectedAssetIds.value = [];
      loadWatchlistScan();
    }

    function openCreateWatchlistRule() {
      watchlistEditingId.value = 0;
      watchlistForm.value = {
        name: '', category: '通用组件', description: '', severity: 'warning',
        enabled: true, alert_on_match: true, match_mode: 'any',
        tech_keywords: '', title_keywords: '', favicon_hashes: '',
        server_keywords: '', banner_keywords: '', host_keywords: '', ports: '', exclude_keywords: '',
        probe_path: '', probe_status_codes: '200', probe_body_keywords: '', probe_header_keywords: '',
        probe_match_mode: 'any', probe_content_types: '', probe_request_headers: ''
      };
      watchlistRuleModalOpen.value = true;
    }

    function openEditWatchlistRule(r) {
      watchlistEditingId.value = r.id;
      watchlistForm.value = {
        name: r.name || '', category: r.category || '通用组件', description: r.description || '',
        severity: r.severity || 'warning', enabled: !!r.enabled, alert_on_match: !!r.alert_on_match,
        match_mode: r.match_mode || 'any',
        tech_keywords: r.tech_keywords || '', title_keywords: r.title_keywords || '',
        favicon_hashes: r.favicon_hashes || '', server_keywords: r.server_keywords || '',
        banner_keywords: r.banner_keywords || '', host_keywords: r.host_keywords || '', ports: r.ports || '', exclude_keywords: r.exclude_keywords || '',
        probe_path: r.probe_path || '', probe_status_codes: r.probe_status_codes || '',
        probe_body_keywords: r.probe_body_keywords || '', probe_header_keywords: r.probe_header_keywords || '',
        probe_match_mode: r.probe_match_mode || 'any', probe_content_types: r.probe_content_types || '',
        probe_request_headers: r.probe_request_headers || ''
      };
      watchlistRuleModalOpen.value = true;
    }

    async function saveWatchlistRule() {
      if (!watchlistForm.value.name.trim()) return showToast('请填写规则名称', true);
      try {
        if (watchlistEditingId.value > 0) {
          await apiJSON(`/api/watchlist/rules/${watchlistEditingId.value}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(watchlistForm.value),
          });
          showToast('通杀规则已更新');
        } else {
          await apiJSON('/api/watchlist/rules', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(watchlistForm.value),
          });
          showToast('通杀规则已创建');
        }
        watchlistRuleModalOpen.value = false;
        await loadWatchlistAll();
      } catch (e) {
        showToast('保存规则失败：' + e.message, true);
      }
    }

    async function toggleWatchlistRuleFlag(r, field) {
      const updated = { ...r, [field]: !r[field] };
      try {
        await apiJSON(`/api/watchlist/rules/${r.id}`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(updated),
        });
        await loadWatchlistAll();
      } catch (e) {
        showToast('更新规则失败：' + e.message, true);
      }
    }

    async function deleteWatchlistRule(r) {
      if (!confirm(`确认删除通杀规则「${r.name}」及其路径核验记录？`)) return;
      try {
        await apiJSON(`/api/watchlist/rules/${r.id}`, { method: 'DELETE' });
        if (watchlistSelectedRuleId.value === r.id) watchlistSelectedRuleId.value = 0;
        showToast('通杀规则已删除');
        await loadWatchlistAll();
      } catch (e) {
        showToast('删除规则失败：' + e.message, true);
      }
    }

    async function pollWatchlistProbeStatus() {
      try {
        const st = await apiJSON('/api/watchlist/probe/status');
        watchlistProbeStatus.value = st || { running: false };
        if (st && st.running) {
          if (!wlPollTimer) {
            wlPollTimer = setInterval(async () => {
              try {
                const s = await apiJSON('/api/watchlist/probe/status');
                watchlistProbeStatus.value = s || { running: false };
                if (!s || !s.running) {
                  clearInterval(wlPollTimer);
                  wlPollTimer = null;
                  await loadWatchlistAll();
                  showToast(`路径核验完成：共核验 ${s.checked || 0} 个，命中 ${s.matched || 0} 个`);
                }
              } catch (_) {}
            }, 1500);
          }
        } else if (wlPollTimer) {
          clearInterval(wlPollTimer);
          wlPollTimer = null;
        }
      } catch (_) {}
    }

    async function startWatchlistProbe(rule) {
      const r = rule || selectedWatchlistRule.value;
      if (!r) return showToast('请先选择一条配置了探测路径的规则', true);
      const scope = selectedTargetId.value > 0 ? `当前目标「${scopeLabel.value}」` : '全部已监控目标';
      if (!confirm(`确认对${scope}的有效在线 Web 资产发起轻量只读 GET 路径核验？\n\n规则：${r.name}\n路径：${r.probe_path}\n（仅只读探测，上限 200 资产，不发送任何攻击载荷）`)) return;
      try {
        const st = await apiJSON('/api/watchlist/probe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rule_id: r.id, target_id: selectedTargetId.value, limit: 200 }),
        });
        watchlistProbeStatus.value = st;
        showToast(`已启动只读路径核验（待核验 ${st.total || 0} 个）`);
        await pollWatchlistProbeStatus();
      } catch (e) {
        showToast('启动路径核验失败：' + e.message, true);
      }
    }

    async function cancelWatchlistProbe() {
      try {
        await apiJSON('/api/watchlist/probe/cancel', { method: 'POST' });
        showToast('已发送停止路径核验信号');
        setTimeout(() => pollWatchlistProbeStatus(), 500);
      } catch (e) {
        showToast('停止失败：' + e.message, true);
      }
    }

    function exportWatchlistCSV() {
      if (!watchlistMatches.value.length) return showToast('当前没有可导出的命中资产', true);
      const csvSafe = (val) => {
        let s = String(val == null ? '' : val);
        if (/^[=+\-@]/.test(s)) s = "'" + s;
        return '"' + s.replace(/"/g, '""') + '"';
      };
      const header = ['Rule', 'Severity', 'Source', 'Target', 'Host', 'Status', 'Title', 'TechStack', 'FaviconHash', 'Evidence', 'TestStatus', 'Notes'];
      const rows = watchlistMatches.value.map(m => [
        csvSafe(m.rule_name), csvSafe(m.severity), csvSafe(m.match_source),
        csvSafe(m.target_name), csvSafe(m.asset.host), m.asset.status_code || 0,
        csvSafe(cleanTitle(m.asset.title)), csvSafe(m.asset.tech_stack || ''),
        csvSafe(m.asset.favicon_hash || ''), csvSafe(m.evidence || ''),
        csvSafe(m.asset.test_status || ''), csvSafe(m.asset.notes || '')
      ].join(','));
      downloadFile(new Blob(['\ufeff' + [header.join(','), ...rows].join('\n')], { type: 'text/csv;charset=utf-8;' }), `zorvyn-watchlist-${new Date().toISOString().slice(0, 10)}.csv`);
      showToast(`已导出 ${watchlistMatches.value.length} 条通杀命中记录`);
    }

    const watchlistFormLintWarnings = computed(() => {
      const f = watchlistForm.value || {};
      const splitToks = (raw) => String(raw || '').split(/[,，\n;；]/).map(s => s.trim()).filter(Boolean);
      const warns = [];
      for (const tok of splitToks(f.tech_keywords)) {
        if ([...tok].length <= 2) warns.push(`指纹词「${tok}」过短（≤2字符），易误报`);
      }
      for (const tok of splitToks(f.title_keywords)) {
        if ([...tok].length <= 2) warns.push(`标题词「${tok}」过短（≤2字符），易误报`);
      }
      const p = String(f.probe_path || '').toLowerCase();
      if (p) {
        for (const tok of splitToks(f.probe_body_keywords)) {
          const lt = tok.toLowerCase();
          if ([...tok].length <= 2) warns.push(`正文特征词「${tok}」过短（≤2字符），易误报`);
          if ([...tok].length >= 3 && p.includes(lt)) warns.push(`正文特征词「${tok}」包含在探测路径中，错误页回显可能引发误报`);
          if (f.probe_match_mode !== 'all' && ['"result"', 'csrftoken', 'loginusername', 'error'].includes(lt)) {
            warns.push(`正文特征词「${tok}」在 OR 模式下过于宽泛，建议切为 AND 组合`);
          }
        }
        for (const sc of splitToks(f.probe_status_codes)) {
          if (sc === '500' || sc === '404') warns.push(`允许状态码包含 ${sc}，容易把通用框架错误页当成命中`);
        }
      }
      return warns;
    });

    function wlConfidenceLabel(c) {
      if (c === 'high') return '高置信';
      if (c === 'medium') return '中置信';
      return '低置信';
    }
    function wlConfidenceBadge(c) {
      if (c === 'high') return 'bg-emerald-500/15 text-emerald-200 border-emerald-500/35';
      if (c === 'medium') return 'bg-amber-500/15 text-amber-200 border-amber-500/30';
      return 'bg-zinc-500/15 text-zinc-400 border-zinc-500/30';
    }

    function wlSourceLabel(src) {
      if (src === 'both') return '双重命中';
      if (src === 'probe') return '路径核验';
      return '存量特征';
    }
    function wlSourceBadge(src) {
      if (src === 'both') return 'bg-fuchsia-500/20 text-fuchsia-200 border-fuchsia-500/35';
      if (src === 'probe') return 'bg-sky-500/20 text-sky-200 border-sky-500/35';
      return 'bg-emerald-500/15 text-emerald-200 border-emerald-500/30';
    }

    const watchlistHitMapByAsset = computed(() => {
      const m = {};
      const src = wlAllMatchesCache.value.length ? wlAllMatchesCache.value : watchlistMatches.value;
      for (const hit of src) {
        const id = hit.asset && hit.asset.id;
        if (!id) continue;
        if (!m[id]) m[id] = [];
        if (!m[id].some(x => x.rule_id === hit.rule_id)) {
          m[id].push({ rule_id: hit.rule_id, rule_name: hit.rule_name, severity: hit.severity });
        }
      }
      return m;
    });
    function watchlistHitsForAsset(a) {
      if (!a || !a.id) return [];
      return watchlistHitMapByAsset.value[a.id] || [];
    }

    const watchlistSchoolGroups = computed(() => {
      const groups = {};
      for (const m of watchlistMatches.value) {
        const tid = m.asset.target_id;
        if (!groups[tid]) {
          groups[tid] = { target_id: tid, target_name: m.target_name || ('#' + tid), total: 0, critical: 0, tested: 0, items: [] };
        }
        groups[tid].total++;
        if (m.severity === 'critical') groups[tid].critical++;
        if (m.asset.test_status) groups[tid].tested++;
        groups[tid].items.push(m);
      }
      return Object.values(groups).sort((a, b) => (b.critical - a.critical) || (b.total - a.total));
    });
    function toggleWlSchool(tid) {
      const s = new Set(expandedWlSchools.value);
      if (s.has(tid)) s.delete(tid); else s.add(tid);
      expandedWlSchools.value = [...s];
    }

    async function suppressWatchlistHit(m, suppressed = true) {
      if (!m || !m.rule_id) return;
      if (suppressed && !confirm(`确认将「${m.asset.host}」在规则「${m.rule_name}」下永久标为误报？\n（后续体检和定时巡检将不再重复报出，可随时在「误报库」中恢复）`)) return;
      try {
        await apiJSON('/api/watchlist/hits/suppress', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rule_id: m.rule_id, target_id: m.asset.target_id, host: m.asset.host, suppressed }),
        });
        showToast(suppressed ? '已永久屏蔽该条误报' : '已恢复该条命中');
        await loadWatchlistAll();
      } catch (e) {
        showToast('操作失败：' + e.message, true);
      }
    }

    function deleteWatchlistHit(m) {
      return suppressWatchlistHit(m, true);
    }

    async function runWatchlistAdHoc() {
      wlAdHocLoading.value = true;
      try {
        const res = await apiJSON('/api/watchlist/ad-hoc', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            rule: { ...wlAdHocForm.value, match_mode: 'any', name: '临时试跑' },
            target_id: selectedTargetId.value,
            online_only: watchlistOnlineOnly.value,
            hide_ignored: watchlistHideIgnored.value,
            test_status: watchlistTestFilter.value,
          }),
        });
        wlAdHocMatches.value = Array.isArray(res.matches) ? res.matches : [];
        showToast(`临时试跑完成：命中 ${wlAdHocMatches.value.length} 条`);
      } catch (e) {
        showToast('临时试跑失败：' + e.message, true);
      } finally {
        wlAdHocLoading.value = false;
      }
    }

    function saveAdHocAsRule() {
      watchlistEditingId.value = 0;
      watchlistForm.value = {
        name: '', category: '自定义', description: '由临时试跑条件保存', severity: 'warning',
        enabled: true, alert_on_match: true, match_mode: 'any',
        tech_keywords: wlAdHocForm.value.tech_keywords || '',
        title_keywords: wlAdHocForm.value.title_keywords || '',
        favicon_hashes: wlAdHocForm.value.favicon_hashes || '',
        server_keywords: '', banner_keywords: '', host_keywords: '',
        ports: wlAdHocForm.value.ports || '',
        exclude_keywords: wlAdHocForm.value.exclude_keywords || '',
        probe_path: '', probe_status_codes: '200', probe_body_keywords: '', probe_header_keywords: '',
        probe_match_mode: 'any', probe_content_types: '', probe_request_headers: ''
      };
      watchlistRuleModalOpen.value = true;
    }

    function exportWatchlistRulesJSON() {
      window.location.href = '/api/watchlist/rules/export';
      showToast('正在导出通杀规则 JSON...');
    }

    async function importWatchlistRulesFile(ev) {
      const f = ev && ev.target && ev.target.files && ev.target.files[0];
      if (!f) return;
      try {
        const text = await f.text();
        const parsed = JSON.parse(text);
        const res = await apiJSON('/api/watchlist/rules/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(parsed),
        });
        showToast(`规则导入成功：新增 ${res.added} 条，更新 ${res.updated} 条`);
        await loadWatchlistAll();
      } catch (e) {
        showToast('导入失败：' + e.message, true);
      } finally {
        if (ev && ev.target) ev.target.value = '';
      }
    }

    async function resetBuiltinWatchlistRules() {
      if (!confirm('确认将所有内置通杀规则恢复为默认配置？（自定义规则不受影响）')) return;
      try {
        const res = await apiJSON('/api/watchlist/rules/reset-builtin', { method: 'POST' });
        showToast(`已恢复 ${res.restored} 条内置规则`);
        await loadWatchlistAll();
      } catch (e) {
        showToast('恢复失败：' + e.message, true);
      }
    }

    async function startWatchlistSuiteProbe(severityFilter = 'critical') {
      const scope = selectedTargetId.value > 0 ? `当前目标「${scopeLabel.value}」` : '全部已监控目标';
      if (!confirm(`确认对${scope}启动「全套${severityFilter === 'critical' ? '高危' : '启用'}规则」增量只读路径核验？\n（12 小时内已核验主机自动跳过，仅 GET 请求，上限 200 资产/规则，总超时 5 分钟）`)) return;
      try {
        const st = await apiJSON('/api/watchlist/probe', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ rule_id: 0, target_id: selectedTargetId.value, limit: 200, severity_filter: severityFilter, force: false }),
        });
        watchlistProbeStatus.value = st;
        showToast(`已启动全套体检：待测 ${st.total || 0} 项（已跳过近期已测 ${st.skipped || 0} 项）`);
        await pollWatchlistProbeStatus();
      } catch (e) {
        showToast('启动全套体检失败：' + e.message, true);
      }
    }

    function editOperatorName() {
      const next = prompt('请输入操作人昵称（用于协作防撞车标记，留空清除）：', operatorName.value || '');
      if (next === null) return;
      const clean = next.trim().slice(0, 32);
      operatorName.value = clean;
      try {
        if (clean) localStorage.setItem('zorvyn_operator', clean);
        else localStorage.removeItem('zorvyn_operator');
      } catch (_) {}
      showToast(clean ? `操作人已设为：${clean}` : '已清除操作人标记');
    }

    function assetFullURL(a) {
      if (!a) return '';
      if (a.scheme === 'tcp' || a.service_state === 'banner') return a.host;
      return `${a.scheme || 'https'}://${a.host}`;
    }
    function copySelectedURLs() {
      const list = getSelectedAssets();
      if (!list.length) return showToast('请先勾选资产', true);
      const text = [...new Set(list.map(assetFullURL).filter(Boolean))].join('\n');
      copyText(text, `已复制 ${list.length} 条 URL`);
    }
    function exportSelectedURLsTxt() {
      const list = getSelectedAssets();
      if (!list.length) return showToast('请先勾选资产', true);
      const text = [...new Set(list.map(assetFullURL).filter(Boolean))].join('\n');
      downloadFile(new Blob([text], { type: 'text/plain;charset=utf-8;' }), `zorvyn-urls-${new Date().toISOString().slice(0, 10)}.txt`);
      showToast(`已导出 ${list.length} 条 URL (.txt)`);
    }

    async function openPivot(field, value) {
      const val = String(value || '').trim();
      if (!val) return;
      pivotField.value = field;
      pivotValue.value = val;
      pivotModalOpen.value = true;
      pivotLoading.value = true;
      pivotResults.value = [];
      try {
        const res = await apiJSON(`/api/assets/pivot?field=${encodeURIComponent(field)}&value=${encodeURIComponent(val)}`);
        pivotResults.value = Array.isArray(res.assets) ? res.assets : [];
        pivotTargetNames.value = res.target_names || {};
      } catch (e) {
        showToast('关联查询失败：' + e.message, true);
      } finally {
        pivotLoading.value = false;
      }
    }

    function findSameInWatchlist(a) {
      if (!a) return;
      selectedAsset.value = null;
      wlAdHocOpen.value = true;
      wlAdHocForm.value = {
        tech_keywords: a.tech_stack || '',
        title_keywords: a.favicon_hash ? '' : cleanTitle(a.title),
        favicon_hashes: a.favicon_hash || '',
        ports: '',
        exclude_keywords: '',
      };
      activeTab.value = 'watchlist';
      loadWatchlistRules().then(() => runWatchlistAdHoc());
    }

    function saveAssetAsWatchlistRule(a) {
      if (!a) return;
      watchlistEditingId.value = 0;
      watchlistForm.value = {
        name: cleanTitle(a.title) || a.host,
        category: a.edge_category || '自定义',
        description: `基于资产 ${a.host} 特征快速生成`,
        severity: 'warning',
        enabled: true, alert_on_match: true, match_mode: 'any',
        tech_keywords: a.tech_stack || '',
        title_keywords: cleanTitle(a.title) || '',
        favicon_hashes: a.favicon_hash || '',
        server_keywords: '', banner_keywords: '', host_keywords: '', ports: '', exclude_keywords: '',
        probe_path: '', probe_status_codes: '200', probe_body_keywords: '', probe_header_keywords: '',
        probe_match_mode: 'any', probe_content_types: '', probe_request_headers: ''
      };
      watchlistRuleModalOpen.value = true;
    }

    function parsePageClues(raw) {
      if (!raw) return [];
      return String(raw).split('\n').map(x => x.trim()).filter(Boolean);
    }

    function clueBadgeClass(clue) {
      const s = String(clue || '').toLowerCase();
      if (s.startsWith('secret:')) return 'bg-rose-500/20 border-rose-500/45 text-rose-200 font-semibold';
      if (s.startsWith('bucket:') || s.startsWith('intranet:')) return 'bg-amber-500/15 border-amber-500/35 text-amber-200';
      if (s.startsWith('map:')) return 'bg-fuchsia-500/15 border-fuchsia-500/35 text-fuchsia-200';
      if (s.startsWith('sub:')) return 'bg-sky-500/15 border-sky-500/35 text-sky-200';
      return 'bg-black/40 border-white/[0.08] text-zinc-300';
    }

    function closeSafePreview() {
      safePreviewAssetId.value = 0;
      safePreviewData.value = null;
      safePreviewError.value = '';
    }

    async function loadSafePreview(a) {
      if (!a || !a.id) return;
      if (safePreviewAssetId.value === a.id && safePreviewData.value) {
        closeSafePreview();
        return;
      }
      safePreviewAssetId.value = a.id;
      safePreviewLoading.value = true;
      safePreviewError.value = '';
      safePreviewData.value = null;
      try {
        const res = await apiJSON(`/api/assets/${a.id}/preview`);
        if (safePreviewAssetId.value !== a.id) return;
        safePreviewData.value = res;
      } catch (e) {
        if (safePreviewAssetId.value !== a.id) return;
        safePreviewError.value = e.message || '拉取预览失败';
      } finally {
        safePreviewLoading.value = false;
      }
    }

    async function extractJSClues(a) {
      if (!a || !a.id || jsCluesLoadingId.value === a.id) return;
      jsCluesLoadingId.value = a.id;
      try {
        const res = await apiJSON(`/api/assets/${a.id}/js-clues`, { method: 'POST' });
        syncAssetInList({ id: a.id, page_clues: res.page_clues || '', risk_tags: res.risk_tags || a.risk_tags });
        const secN = (res.secrets || []).length;
        const apiN = (res.apis || []).length;
        const subN = (res.subdomains || []).length;
        const filesN = (res.scanned_files || []).length;
        showToast(`JS 线索提取完成（分析 ${filesN} 个同源 JS）：敏感 ${secN} · 接口 ${apiN} · 子域 ${subN}`, secN > 0);
      } catch (e) {
        showToast('提取 JS 线索失败：' + e.message, true);
      } finally {
        jsCluesLoadingId.value = 0;
      }
    }

    const targetGroups = computed(() => {
      const s = new Set(['all']);
      for (const t of targets.value) if (t.group_name) s.add(t.group_name);
      return [...s];
    });
    const filteredOverviewTargets = computed(() => {
      if (overviewGroupFilter.value === 'all') return targets.value;
      return targets.value.filter(t => t.group_name === overviewGroupFilter.value);
    });
    function applyExcludeTemplate() {
      form.value.exclude_list = 'mail,smtp,pop,imap,static,img,cdn,assets';
    }
    function setIntervalPreset(h) {
      form.value.interval_hours = h;
    }
    async function submitBatchTargets() {
      if (!batchTargetText.value.trim() || batchTargetWorking.value) return;
      batchTargetWorking.value = true;
      try {
        const res = await apiJSON('/api/targets/batch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            text: batchTargetText.value,
            interval_hours: Number(batchTargetInterval.value) || 24,
            exclude_list: batchTargetExclude.value,
          }),
        });
        batchTargetModalOpen.value = false;
        batchTargetText.value = '';
        await refreshAll({ silent: true });
        showToast(`批量导入完成：新增 ${res.created} 个，跳过重复 ${res.skipped} 个${(res.errors && res.errors.length) ? '，异常 ' + res.errors.length + ' 条' : ''}`);
      } catch (e) {
        showToast('批量导入失败：' + e.message, true);
      } finally {
        batchTargetWorking.value = false;
      }
    }

    const capturingShot = computed(() => capturingAssetIds.value.length > 0);
    const reclassifying = ref(false);
    const savingManualCat = ref(false);
    const manualCatDraft = ref('');

    const edgeCatFilter = ref(initParams.get('ecat') || 'all');
    const edgeSearch = ref(initParams.get('eq') || '');
    const edgeTestFilter = ref('all');
    const edgeStateFilter = ref('all');
    const edgePage = ref(1);
    const edgeView = ref('table');
    const edgeOnlineOnly = ref(initParams.get('eonline') !== '0');
    const edgeHideIgnored = ref(true);
    const edgeOnlyIgnored = ref(false);
    const edgeStarOnly = ref(false);
    const edgeSortBy = ref('score');
    const edgeSortDesc = ref(true);
    const edgePageSize = ref(24);
    const expandedScans = ref({});
    const catalogItems = ref([]);
    const catalogLoaded = ref(false);
    const initPsub = initParams.get('psub') || 'runs';
    const pluginSubTab = ref(['runs', 'plugins', 'keys', 'probe', 'notify', 'ops'].includes(initPsub) ? initPsub : 'runs');
    const pluginGroupFilter = ref('all');
    const pluginQuery = ref('');
    const sourceViewFilter = ref('all');
    const settingsDirty = ref(false);
    const savingSettings = ref(false);
    let settingsWatchArmed = false;

    const globalQuery = ref('');
    const globalResults = ref([]);
    const globalSearchOpen = ref(false);
    const globalSearching = ref(false);
    const globalActiveIndex = ref(0);
    const globalSearchInput = ref(null);

    const eduQuery = ref('');
    const eduSuggestions = ref([]);
    const eduResolving = ref(false);
    const eduResolved = ref(null);
    const eduSelectedDomain = ref('');
    const eduTypeFilter = ref('all');
    const eduSubView = ref('monitored');
    const eduDirType = ref('all');
    const eduDirProvince = ref('all');
    const eduDirQuery = ref('');
    const eduDirHasDomainOnly = ref(false);
    const eduDirPage = ref(1);
    const eduDirItems = ref([]);
    const eduDirTotal = ref(0);
    const eduDirLibraryAll = ref(31531);
    const showEduImportModal = ref(false);
    const eduImportText = ref('');
    const eduImporting = ref(false);

    const sourceGroupLabels = {
      free: '免 Key 默认源',
      cli: '本机工具',
      keyed: '免费 Key 源',
      legacy: '旧被动源（默认关）',
      paid: '空间测绘（需 Key）',
    };
    const pluginSubTabs = [
      { key: 'runs', label: '运行与巡检', short: '运行监控', desc: '各采集源最近一次真实产出、健康状态与历史巡检记录' },
      { key: 'plugins', label: '插件管理', short: '插件', desc: '按源单独启用或停用子域采集插件（覆盖默认规则）' },
      { key: 'keys', label: '测绘与密钥', short: '测绘密钥', desc: 'FOFA、Hunter、Quake、OTX 接口与 Key 配置' },
      { key: 'probe', label: '探测与发现', short: '探测参数', desc: '非标端口、Web 指纹、被动源超时与自主发现参数' },
      { key: 'notify', label: '告警与日报', short: '告警日报', desc: 'Webhook 订阅、每日日报推送与 AI 智能总结' },
      { key: 'ops', label: '生命周期与维护', short: '维护', desc: '休眠与离线资产管理、数据库维护' },
    ];

    async function loadPluginsCatalog() {
      try {
        const list = await apiJSON('/api/plugins');
        catalogItems.value = Array.isArray(list) ? list : [];
        catalogLoaded.value = true;
      } catch (_) {
        // Keep existing catalog on transient failure; never wipe known rows.
      }
    }

    function pluginKeyConfigured(needsKey) {
      if (!needsKey) return true;
      const c = pluginCfg.value || {};
      if (needsKey === 'fofa_key') return !!(String(c.fofa_key || '').trim() || c.fofa_key_configured);
      if (needsKey === 'hunter_key') return !!(String(c.hunter_key || '').trim() || c.hunter_key_configured);
      if (needsKey === 'quake_key') return !!(String(c.quake_key || '').trim() || c.quake_key_configured);
      if (needsKey === 'otx_key') return !!(String(c.otx_key || '').trim() || c.otx_key_configured);
      return true;
    }
    function effectivePluginOn(item) {
      if (!item) return false;
      if (!pluginKeyConfigured(item.needs_key)) return false;
      if (item.group === 'cli' && item.available === false) return false;
      const ov = pluginCfg.value.plugin_overrides || {};
      if (Object.prototype.hasOwnProperty.call(ov, item.key)) return !!ov[item.key];
      if (item.group === 'legacy') return !!pluginCfg.value.enable_legacy_passive;
      return !!item.enabled;
    }
    function isPluginOverridden(item) {
      const ov = (pluginCfg.value && pluginCfg.value.plugin_overrides) || {};
      return !!(item && Object.prototype.hasOwnProperty.call(ov, item.key));
    }
    function togglePluginItem(item) {
      if (!item) return;
      if (!pluginKeyConfigured(item.needs_key)) {
        showToast(`「${item.name}」需先在「测绘与密钥」中填写对应 API Key`, true);
        switchPluginSubTab('keys');
        return;
      }
      if (item.group === 'cli' && item.available === false) {
        showToast('未在服务器 PATH 中检测到 subfinder，请先安装该 CLI 工具', true);
        return;
      }
      const ov = { ...(pluginCfg.value.plugin_overrides || {}) };
      ov[item.key] = !effectivePluginOn(item);
      pluginCfg.value.plugin_overrides = ov;
    }
    function resetPluginItem(item) {
      if (!item || !pluginCfg.value.plugin_overrides) return;
      const ov = { ...pluginCfg.value.plugin_overrides };
      delete ov[item.key];
      pluginCfg.value.plugin_overrides = ov;
    }
    function resetAllPluginOverrides() {
      pluginCfg.value.plugin_overrides = {};
      showToast('已清除全部单独开关覆盖，恢复默认规则（点击保存后生效）');
    }
    function markSettingsClean() {
      settingsWatchArmed = false;
      settingsDirty.value = false;
      clearTimeout(markSettingsClean._t);
      markSettingsClean._t = setTimeout(() => { settingsWatchArmed = true; }, 60);
    }
    function switchPluginSubTab(key) {
      if (!pluginSubTabs.some(t => t.key === key)) return;
      pluginSubTab.value = key;
      if (key === 'runs' || key === 'plugins') refreshTargetsAndScans();
      if (key === 'runs') loadPluginsCatalog();
    }

    function showToast(msg, isErr = false) {
      toastMsg.value = msg;
      toastIsError.value = !!isErr;
      clearTimeout(showToast._t);
      showToast._t = setTimeout(() => { if (toastMsg.value === msg) toastMsg.value = ''; }, isErr ? 4200 : 2800);
    }
    const toastIsError = ref(false);

    async function apiJSON(url, options = {}) {
      const headers = new Headers(options.headers || {});
      if (operatorName.value) headers.set('X-Zorvyn-Operator', operatorName.value);
      const res = await fetch(url, { ...options, headers });
      let data = null;
      try { data = await res.json(); } catch (_) {}
      if (!res.ok) {
        const msg = (data && data.error) ? data.error : `请求失败 (${res.status})`;
        throw new Error(msg);
      }
      return data;
    }

    function dedupIPs(raw) {
      if (!raw) return '';
      return [...new Set(String(raw).split(',').map(x => x.trim()).filter(Boolean))].join(', ');
    }

    function cleanTitle(raw) {
      if (!raw) return '';
      const cleaned = String(raw).replace(/&nbsp;/gi, ' ').replace(/&amp;/gi, '&').replace(/&lt;/gi, '<').replace(/&gt;/gi, '>').replace(/\s+/g, ' ').trim();
      const badCount = (cleaned.match(/�/g) || []).length;
      if (badCount >= 2) return '[非 UTF-8 编码标题]';
      return cleaned;
    }

    function copyText(txt) {
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(txt).then(() => showToast('已复制：' + txt)).catch(() => fallbackCopy(txt));
      } else {
        fallbackCopy(txt);
      }
    }
    function fallbackCopy(txt) {
      try {
        const ta = document.createElement('textarea');
        ta.value = txt;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
        showToast('已复制：' + txt);
      } catch (_) {
        showToast('复制失败，请手动复制：' + txt, true);
      }
    }

    const targetNameMap = computed(() => {
      const m = {};
      for (const t of targets.value) m[t.id] = t.name;
      return m;
    });

    const isAnyScanning = computed(() => targets.value.some(t => t.scanning));
    const scopeLabel = computed(() => selectedTargetId.value === 0 ? '全部目标' : (targetNameMap.value[selectedTargetId.value] || '当前目标'));

    function isExternalVPNAsset(a) {
      return !!(a.is_external_vpn || a.service_state === 'webvpn_external');
    }
    function isEffectiveOnline(a) {
      if (typeof a.effective_online === 'boolean') return a.effective_online;
      return a.service_state ? ['live', 'auth', 'banner'].includes(a.service_state) : !!a.online;
    }

    const scopedAssets = computed(() =>
      selectedTargetId.value === 0 ? assets.value : assets.value.filter(a => a.target_id === selectedTargetId.value)
    );
    const scopedEvents = computed(() =>
      selectedTargetId.value === 0 ? events.value : events.value.filter(e => e.target_id === selectedTargetId.value)
    );
    const scopedScans = computed(() =>
      selectedTargetId.value === 0 ? scans.value : scans.value.filter(s => s.target_id === selectedTargetId.value)
    );

    const kpiTotalAssets = computed(() => scopedAssets.value.filter(a => !isExternalVPNAsset(a) && a.service_state !== 'proxy_default').length);
    const kpiOnlineAssets = computed(() => scopedAssets.value.filter(a => !isExternalVPNAsset(a) && a.service_state !== 'proxy_default' && isEffectiveOnline(a)).length);
    const kpiRawOnlineAssets = computed(() => scopedAssets.value.filter(a => !isExternalVPNAsset(a) && a.service_state !== 'proxy_default' && a.online).length);
    const kpiWebVPNCount = computed(() => scopedAssets.value.filter(a => isExternalVPNAsset(a)).length);
    const kpiIntranetCount = computed(() => scopedAssets.value.filter(a => !a.ignored && (a.service_state === 'intranet_published' || a.edge_category === '内网映射暴露')).length);
    const kpiLoginFormCount = computed(() => scopedAssets.value.filter(a => !a.ignored && a.has_password && isEffectiveOnline(a)).length);
    const kpiEdgeAssets = computed(() => scopedAssets.value.filter(a => a.asset_tier === 'edge' && !a.ignored && a.edge_category !== '内网映射暴露' && !isExternalVPNAsset(a)).length);
    const scopedEvents24h = computed(() => {
      if (selectedTargetId.value === 0) return targets.value.reduce((s, t) => s + (t.events_24h || 0), 0);
      const t = targets.value.find(x => x.id === selectedTargetId.value);
      return t ? (t.events_24h || 0) : 0;
    });

    // Edge assets (respects ignore-view mode, not online-only so counts stay honest)
    const edgeAssets = computed(() => {
      return scopedAssets.value
        .filter(a => a.asset_tier === 'edge' && (edgeOnlyIgnored.value ? a.ignored : (!edgeHideIgnored.value || !a.ignored)))
        .slice()
        .sort((a, b) => {
          const ea = isEffectiveOnline(a) ? 1 : 0, eb = isEffectiveOnline(b) ? 1 : 0;
          if (ea !== eb) return eb - ea;
          return (b.edge_score || 0) - (a.edge_score || 0);
        });
    });

    const ignoredEdgeCount = computed(() =>
      scopedAssets.value.filter(a => a.asset_tier === 'edge' && a.ignored).length
    );

    const overviewTopEdge = computed(() =>
      scopedAssets.value
        .filter(a => a.asset_tier === 'edge' && !a.ignored && a.edge_category !== '内网映射暴露' && !isExternalVPNAsset(a) && isEffectiveOnline(a))
        .sort((a, b) => (b.edge_score || 0) - (a.edge_score || 0))
        .slice(0, 5)
    );

    const triageQueue = computed(() => {
      const wlMap = watchlistHitMapByAsset.value;
      const items = [];
      for (const a of scopedAssets.value) {
        if (a.ignored || isExternalVPNAsset(a) || a.service_state === 'wildcard') continue;
        if (a.test_status === 'tested_safe' || a.test_status === 'tested_vuln') continue;
        const wlHits = wlMap[a.id] || [];
        let priority = 0;
        let reason = '';
        let tagCls = '';
        if (wlHits.length > 0 && a.test_status === '') {
          priority = 100 + wlHits.length;
          reason = '通杀命中 · ' + wlHits[0].rule_name;
          tagCls = 'bg-fuchsia-500/20 text-fuchsia-200 border-fuchsia-500/35';
        } else if (a.test_status === 'retest') {
          priority = 90;
          reason = '已测资产变更 · 待复测';
          tagCls = 'bg-amber-500/20 text-amber-200 border-amber-500/35';
        } else if (isEffectiveOnline(a) && (a.asset_tier === 'edge' || a.has_password || (a.host || '').includes(':'))) {
          priority = 65 + Math.round((a.edge_score || 0) / 5);
          reason = a.edge_category || '高关注边缘资产';
          tagCls = 'bg-orange-500/20 text-orange-200 border-orange-500/35';
        } else if (a.dangling_cname || a.cert_issues) {
          priority = 55;
          reason = a.dangling_cname ? '悬空 CNAME 风险' : 'TLS 证书异常';
          tagCls = 'bg-rose-500/20 text-rose-200 border-rose-500/35';
        }
        if (priority > 0) {
          items.push({ asset: a, priority, reason, tagCls, wlHits });
        }
      }
      items.sort((x, y) => (y.priority - x.priority) || ((y.asset.edge_score || 0) - (x.asset.edge_score || 0)) || x.asset.host.localeCompare(y.asset.host));
      return items.slice(0, 200);
    });
    const triageDisplayQueue = computed(() => {
      const base = triageQueue.value;
      if (!triageFoldSimilar.value) {
        return base.map(item => ({ ...item, similarCount: 1, similarAssets: [item.asset] }));
      }
      const map = new Map();
      const out = [];
      for (const item of base) {
        const a = item.asset;
        const normTitle = cleanTitle(a.title).toLowerCase().replace(/\s+/g, ' ').slice(0, 60);
        const sig = (a.dom_hash || normTitle)
          ? `${a.target_id}|${normTitle}|${a.dom_hash || a.status_code}`
          : `solo|${a.id}`;
        if (map.has(sig)) {
          const rep = map.get(sig);
          rep.similarAssets.push(a);
          rep.similarCount = rep.similarAssets.length;
        } else {
          const rep = { ...item, similarCount: 1, similarAssets: [a] };
          map.set(sig, rep);
          out.push(rep);
        }
      }
      return out;
    });
    const triageActive = computed(() => {
      if (!triageDisplayQueue.value.length) return null;
      const idx = Math.min(Math.max(0, triageSelectedIdx.value), triageDisplayQueue.value.length - 1);
      return triageDisplayQueue.value[idx];
    });
    watch(triageActive, (item) => {
      triageNoteDraft.value = item ? (item.asset.notes || '') : '';
      triageComparePrev.value = false;
      if (!item || item.asset.id !== safePreviewAssetId.value) closeSafePreview();
    });
    function triageStep(delta) {
      if (!triageDisplayQueue.value.length) return;
      const n = triageDisplayQueue.value.length;
      triageSelectedIdx.value = (triageSelectedIdx.value + delta + n) % n;
    }
    async function triageActCluster(action) {
      const cur = triageActive.value;
      if (!cur || triageWorking.value || !cur.similarAssets || cur.similarAssets.length < 2) return;
      const ids = cur.similarAssets.map(x => x.id);
      const label = action === 'ignore' ? '忽略' : (action === 'tested_safe' ? '无漏洞' : '待复测');
      if (!confirm(`确认将这 ${ids.length} 个同质页面批量标记为「${label}」？`)) return;
      triageWorking.value = true;
      try {
        const body = { ids };
        if (action === 'ignore') body.ignored = true;
        else body.test_status = action;
        if (triageNoteDraft.value.trim()) body.notes = triageNoteDraft.value.trim();
        await apiJSON('/api/assets/batch-update', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });
        for (const a of cur.similarAssets) {
          syncAssetInList({
            id: a.id,
            ...(action === 'ignore' ? { ignored: true } : { test_status: action }),
            ...(body.notes ? { notes: body.notes } : {}),
            updated_by: operatorName.value || a.updated_by,
          });
        }
        showToast(`已批量将 ${ids.length} 个同类资产标为「${label}」`);
        if (triageSelectedIdx.value >= triageDisplayQueue.value.length && triageDisplayQueue.value.length > 0) {
          triageSelectedIdx.value = triageDisplayQueue.value.length - 1;
        }
      } catch (e) {
        showToast('批量操作失败：' + e.message, true);
      } finally {
        triageWorking.value = false;
      }
    }
    async function triageAct(action) {
      const cur = triageActive.value;
      if (!cur || triageWorking.value) return;
      const a = cur.asset;
      triageWorking.value = true;
      try {
        if (action === 'ignore') {
          await toggleIgnore(a);
        } else {
          const payload = { test_status: action };
          if (triageNoteDraft.value.trim() !== (a.notes || '').trim()) {
            payload.notes = triageNoteDraft.value.trim();
          }
          await apiJSON(`/api/assets/${a.id}/test-status`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          syncAssetInList({ id: a.id, test_status: action, ...(payload.notes !== undefined ? { notes: payload.notes } : {}), updated_by: operatorName.value || a.updated_by });
          const label = action === 'tested_safe' ? '已标无漏洞' : (action === 'tested_vuln' ? '已标有发现' : '已标待复测');
          showToast(`${a.host} ${label}`);
        }
        if (triageSelectedIdx.value >= triageQueue.value.length && triageQueue.value.length > 0) {
          triageSelectedIdx.value = triageQueue.value.length - 1;
        }
      } catch (e) {
        showToast('操作失败：' + e.message, true);
      } finally {
        triageWorking.value = false;
      }
    }

    const edgeCategoryLabels = {
      '设备与物联网': '设备与 IoT', '数据库与中间件': '数据库/中间件', '运维与DevOps': '运维/DevOps',
      '测试与旧系统': '测试与旧系统', 'VPN与远程接入': 'VPN/远程接入', '关键业务入口': '关键业务入口',
      '非标端口服务': '非标端口', '云托管与存储': '云托管/存储', '业务应用系统': '业务应用系统',
      '二级单位与附属': '二级/附属', '内网映射暴露': '内网映射暴露',
    };

    const edgeCategories = computed(() => {
      const list = edgeAssets.value;
      const countOf = (name) => list.filter(a => a.edge_category === name).length;
      // 'all' count matches exactly what 'all' shows in the list below (all edge categories incl. intranet topic)
      const cats = [{ key: 'all', label: '全部边缘', fullLabel: '全部边缘(含内网)', count: list.length }];
      for (const name of (edgeMeta.value.edge_categories || defaultEdgeCategories)) {
        cats.push({ key: name, label: edgeCategoryLabels[name] || name, fullLabel: name, count: countOf(name) });
      }
      return cats;
    });

    function isCertUrgent(a) {
      if (!a || !a.cert_not_after) return false;
      const t = new Date(a.cert_not_after).getTime();
      if (!Number.isFinite(t)) return false;
      const diffDays = (t - Date.now()) / 86400000;
      return diffDays <= 30;
    }

    const filteredEdgeAssets = computed(() => {
      const q = edgeSearch.value.trim().toLowerCase();
      const list = edgeAssets.value.filter(a => {
        if (edgeCatFilter.value !== 'all' && a.edge_category !== edgeCatFilter.value) return false;
        if (edgeOnlineOnly.value && edgeCatFilter.value !== '内网映射暴露' && edgeStateFilter.value === 'all' && !isEffectiveOnline(a)) return false;
        if (edgeStateFilter.value !== 'all' && a.service_state !== edgeStateFilter.value) return false;
        if (edgeOnlyIgnored.value ? !a.ignored : (edgeHideIgnored.value && a.ignored)) return false;
        if (edgeStarOnly.value && !a.starred) return false;
        if (edgeTestFilter.value === 'untested' && a.test_status) return false;
        if (edgeTestFilter.value !== 'all' && edgeTestFilter.value !== 'untested' && a.test_status !== edgeTestFilter.value) return false;
        if (q && !`${a.host} ${a.title} ${a.banner || ''} ${a.edge_reason} ${a.notes || ''} ${a.risk_tags || ''} ${a.ips || ''}`.toLowerCase().includes(q)) return false;
        return true;
      });
      if (edgeSortBy.value !== 'score') {
        const dir = edgeSortDesc.value ? -1 : 1;
        list.sort((a, b) => {
          if (edgeSortBy.value === 'host') return dir * String(a.host).localeCompare(String(b.host));
          if (edgeSortBy.value === 'status') return dir * ((a.online ? (a.status_code || 0) : 0) - (b.online ? (b.status_code || 0) : 0));
          if (edgeSortBy.value === 'cert') {
            const ta = a.cert_not_after ? new Date(a.cert_not_after).getTime() : Number.MAX_SAFE_INTEGER;
            const tb = b.cert_not_after ? new Date(b.cert_not_after).getTime() : Number.MAX_SAFE_INTEGER;
            return dir * (ta - tb);
          }
          return 0;
        });
      }
      return list;
    });
    const edgeTotalPages = computed(() => Math.max(1, Math.ceil(filteredEdgeAssets.value.length / edgePageSize.value)));
    const pagedEdgeAssets = computed(() => filteredEdgeAssets.value.slice((edgePage.value - 1) * edgePageSize.value, edgePage.value * edgePageSize.value));

    // Scan / source observability
    // Plugin summaries look like:
    //   Name:12 | Name:8(部分:超时) | Name(失败:HTTP 429 限流) | DNS前缀:12(新3) | 入库降噪:4 | 历史候选回补:20 | 变体推演:+15
    function parsePluginSummary(raw) {
      const items = [];
      const extra = [];
      let failedCount = 0;
      let partialCount = 0;
      const knownPluginNames = new Set(catalogItems.value.map(c => c.key));
      if (raw) {
        for (const seg of String(raw).split('|')) {
          const s = seg.trim();
          if (!s) continue;
          let m = s.match(/^([^:()]+)\(失败(?::(.*))?\)$/);
          if (m) {
            const name = m[1].trim();
            items.push({ name, failed: true, partial: false, count: 0, reason: m[2] || '', isPlugin: knownPluginNames.size ? knownPluginNames.has(name) : true });
            failedCount++;
            continue;
          }
          m = s.match(/^([^:()]+):(\d+)\(部分:(.*)\)$/);
          if (m) {
            const name = m[1].trim();
            items.push({ name, failed: false, partial: true, count: Number(m[2]), reason: m[3] || '', isPlugin: knownPluginNames.size ? knownPluginNames.has(name) : true });
            partialCount++;
            continue;
          }
          m = s.match(/^([^:()]+):(\d+)$/);
          if (m) {
            const name = m[1].trim();
            // Non-plugin internal pipeline counters (入库降噪, 深度扩展 has parens -> extra, etc.)
            const internalStages = ['入库降噪'];
            const isPlugin = internalStages.includes(name) ? false : (knownPluginNames.size ? knownPluginNames.has(name) : true);
            items.push({ name, failed: false, partial: false, count: Number(m[2]), reason: '', isPlugin });
          } else {
            extra.push(s);
          }
        }
      }
      return { items, extra, failedCount, partialCount };
    }

    const scopedLatestSourceStats = computed(() => {
      const sc = scopedScans.value[0];
      if (!sc) return [];
      return parsePluginSummary(sc.plugin_summary).items
        .filter(it => it.isPlugin !== false)
        .map(it => ({ ...it, error: it.failed, zero: !it.failed && it.count === 0 }));
    });

    const latestSourceMap = computed(() => {
      const m = {};
      for (const st of scopedLatestSourceStats.value) m[st.name] = st;
      return m;
    });

    // Unified catalog + live enablement + latest scan outcome for every source.
    const sourceRows = computed(() => {
      const latestSc = scopedScans.value[0];
      const m = latestSourceMap.value;
      return catalogItems.value.map(c => {
        const enabled = effectivePluginOn(c);
        const hit = enabled ? m[c.key] : undefined;
        return {
          key: c.key,
          name: c.name,
          desc: c.desc || '',
          group: c.group || 'free',
          groupLabel: sourceGroupLabels[c.group] || c.group,
          note: c.note || '',
          needsKey: c.needs_key || '',
          keyConfigured: pluginKeyConfigured(c.needs_key),
          available: c.available !== false,
          defaultOn: !!c.default_on,
          overridden: isPluginOverridden(c),
          enabled,
          ran: !!(latestSc && enabled && hit),
          count: hit ? hit.count : 0,
          error: !!(hit && hit.failed),
          partial: !!(hit && hit.partial),
          reason: hit ? (hit.reason || '') : '',
          zero: !!(hit && !hit.failed && !hit.partial && hit.count === 0),
        };
      });
    });
    const freeSourceRows = computed(() => sourceRows.value.filter(r => r.group === 'free' || r.group === 'cli'));

    const filteredSourceRows = computed(() => {
      const q = pluginQuery.value.trim().toLowerCase();
      return sourceRows.value.filter(r => {
        if (pluginGroupFilter.value !== 'all' && r.group !== pluginGroupFilter.value) return false;
        if (q && !`${r.name} ${r.desc} ${r.groupLabel}`.toLowerCase().includes(q)) return false;
        return true;
      });
    });

    const filteredHealthRows = computed(() => {
      return sourceRows.value.filter(r => {
        if (sourceViewFilter.value === 'enabled') return r.enabled;
        if (sourceViewFilter.value === 'issue') return r.enabled && (r.error || r.partial || r.zero);
        return true;
      });
    });

    const sourceSummaryStats = computed(() => {
      const rows = sourceRows.value;
      return {
        total: rows.length,
        enabled: rows.filter(r => r.enabled).length,
        custom: rows.filter(r => r.overridden).length,
        failed: rows.filter(r => r.enabled && r.error).length,
        partial: rows.filter(r => r.enabled && r.partial).length,
        zero: rows.filter(r => r.enabled && r.zero).length,
      };
    });

    const sourceHealth = computed(() => {
      const latest = scopedLatestSourceStats.value;
      const sc = scopedScans.value[0];
      const freeRows = freeSourceRows.value;
      const paidEnabled = sourceRows.value.filter(r => r.group === 'paid' && r.enabled);
      const freeOk = freeRows.filter(r => r.ran && !r.error).length;
      const freeFailed = freeRows.filter(r => r.ran && r.error).length;
      const freeText = freeSourceRows.value.some(r => r.ran) ? `${freeOk}/${freeRows.filter(r => r.enabled).length || freeRows.length} 可用` : `${freeRows.filter(r => r.enabled).length} 个启用`;
      const paidText = paidEnabled.length > 0 ? `已启用 ${paidEnabled.length}/3` : '未配置 Key';
      const scTime = sc && sc.finished_at ? formatShortTime(sc.finished_at) : '';
      return {
        ran: latest.length > 0,
        failed: latest.filter(s => s.error).length,
        partial: latest.filter(s => s.partial).length,
        freeText,
        freeFailed,
        paidOn: paidEnabled.length,
        paidText,
        lastRunShort: scTime,
        lastRunText: sc ? `${sc.finished_at} · ${sc.root_domain}` : '',
      };
    });

    // Structured recent scan runs with parsed plugin + stage chips.
    const scanRunCards = computed(() => scopedScans.value.map((sc, idx) => {
      const parsed = parsePluginSummary(sc.plugin_summary);
      const srcItems = parsed.items.filter(i => i.isPlugin !== false);
      const stageItems = parsed.items.filter(i => i.isPlugin === false);
      const okCount = srcItems.filter(i => !i.failed).length;
      return {
        ...sc,
        idx,
        parsed,
        srcItems,
        stageItems,
        okCount,
        srcTotal: srcItems.length,
        durationText: sc.duration_sec > 0 ? (sc.duration_sec >= 60 ? `${Math.floor(sc.duration_sec / 60)}分${sc.duration_sec % 60}秒` : `${sc.duration_sec}秒`) : '',
        timeLabel: sc.started_at ? `${sc.started_at.slice(5, 16)} ~ ${sc.finished_at}` : sc.finished_at,
      };
    }));

    function toggleScanExpand(idx) {
      expandedScans.value = { ...expandedScans.value, [idx]: !expandedScans.value[idx] };
    }

    // Expand recent scans by default in the compact run view? Keep collapsed to stay scannable.
    function sourceStatusMeta(row) {
      if (!row.keyConfigured) return { label: '未配置 Key', cls: 'bg-zinc-800/60 text-zinc-400 border-white/[0.08]', dot: 'bg-zinc-500' };
      if (!row.available) return { label: '环境缺失', cls: 'bg-zinc-800/70 text-zinc-400 border-white/10', dot: 'bg-zinc-500' };
      if (!row.enabled) return { label: '未启用', cls: 'bg-zinc-800/60 text-zinc-400 border-white/[0.08]', dot: 'bg-zinc-500' };
      if (row.error) return { label: '失败', cls: 'bg-rose-500/12 text-rose-300 border-rose-500/25', dot: 'bg-rose-400' };
      if (row.partial) return { label: '部分成功', cls: 'bg-amber-500/12 text-amber-200 border-amber-500/25', dot: 'bg-amber-400' };
      if (row.zero) return { label: '0 产出', cls: 'bg-amber-500/10 text-amber-200/90 border-amber-500/20', dot: 'bg-amber-400/80' };
      if (row.ran) return { label: '正常', cls: 'bg-emerald-500/12 text-emerald-300 border-emerald-500/20', dot: 'bg-emerald-400' };
      return { label: '待下次巡检', cls: 'bg-sky-500/10 text-sky-300/90 border-sky-500/20', dot: 'bg-sky-400/80' };
    }

    const showSecrets = ref({});
    function toggleSecretVis(k) {
      showSecrets.value = { ...showSecrets.value, [k]: !showSecrets.value[k] };
    }
    function secretInputType(k) {
      return showSecrets.value[k] ? 'text' : 'password';
    }
    const portHistoryEnabled = computed({
      get: () => !pluginCfg.value.disable_port_history,
      set: (v) => { pluginCfg.value.disable_port_history = !v; },
    });
    async function discardSettingsChanges() {
      try {
        const cfg = await apiJSON('/api/settings');
        if (cfg) {
          pluginCfg.value = { ...cfg };
          if (!Array.isArray(pluginCfg.value.webhook_event_types)) pluginCfg.value.webhook_event_types = [];
          if (!pluginCfg.value.plugin_overrides || typeof pluginCfg.value.plugin_overrides !== 'object') pluginCfg.value.plugin_overrides = {};
          digestEnabled.value = cfg.daily_digest_hour >= 0;
          digestHourInput.value = cfg.daily_digest_hour >= 0 ? cfg.daily_digest_hour : 9;
        }
        markSettingsClean();
        showToast('已放弃未保存的更改，恢复为服务端已保存配置');
      } catch (e) { showToast(e.message || '恢复失败', true); }
    }
    function selectAllWebhookTypes() {
      pluginCfg.value.webhook_event_types = [];
      showToast('已恢复接收全部事件类型');
    }
    const enabledSourceGroupSections = computed(() => {
      const order = ['free', 'cli', 'keyed', 'paid', 'legacy'];
      const rows = filteredSourceRows.value;
      return order.map(g => ({
        group: g,
        label: sourceGroupLabels[g],
        items: rows.filter(r => r.group === g),
      })).filter(s => s.items.length > 0);
    });

    const enabledPluginCountLabel = computed(() => `${sourceSummaryStats.value.enabled}/${sourceSummaryStats.value.total} 源启用`);
    const notifyChannelSummary = computed(() => {
      const c = pluginCfg.value;
      const targetsHook = targets.value.filter(t => t.webhook_url).length;
      return {
        digest: digestEnabled.value ? `${digestHourInput.value} 点` : '已关闭',
        webhookOk: !!(c.digest_webhook_url || '').trim(),
        aiOn: !!c.ai_enabled,
        targetsWithHook: targetsHook,
      };
    });

    // EDU
    const eduTargets = computed(() => targets.value.filter(t => t.category === 'edu'));
    const monitoredSchoolNames = computed(() => new Set(eduTargets.value.map(t => t.name)));

    async function loadEduDirectory() {
      try {
        const params = new URLSearchParams({
          q: eduDirQuery.value.trim(),
          edu_type: eduDirType.value === 'all' ? '' : eduDirType.value,
          province: eduDirProvince.value === 'all' ? '' : eduDirProvince.value,
          has_domain: eduDirHasDomainOnly.value ? '1' : '0',
          page: String(eduDirPage.value),
          size: '24',
        });
        const data = await apiJSON('/api/edu/directory?' + params.toString());
        eduDirItems.value = data.items || [];
        eduDirTotal.value = data.total || 0;
        if (data.library_all) eduDirLibraryAll.value = data.library_all;
      } catch (e) {
        showToast(e.message, true);
      }
    }

    function handleEduImportFile(e) {
      const file = e.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => { eduImportText.value = String(reader.result || ''); };
      reader.readAsText(file, 'utf-8');
    }

    async function submitEduImport() {
      if (!eduImportText.value.trim()) return showToast('请先选择文件或粘贴学校名单', true);
      eduImporting.value = true;
      try {
        const data = await apiJSON('/api/edu/import', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: eduImportText.value }),
        });
        eduDirLibraryAll.value = data.total || eduDirLibraryAll.value;
        showEduImportModal.value = false;
        eduImportText.value = '';
        showToast(`已导入 ${data.parsed} 条（新增 ${data.added} 所），当前学校库共 ${eduDirLibraryAll.value.toLocaleString()} 所`);
        eduSubView.value = 'directory';
        eduDirPage.value = 1;
        await loadEduDirectory();
      } catch (e) {
        showToast(e.message || '导入失败', true);
      } finally {
        eduImporting.value = false;
      }
    }

    const eduTypeCards = computed(() => {
      const list = eduTargets.value;
      const cnt = (tp) => list.filter(t => (t.edu_type || '大学/高校') === tp).length;
      return [
        { key: 'all', label: '全部教育单位', count: list.length },
        { key: '大学/高校', label: '大学 / 高校', count: cnt('大学/高校') },
        { key: '中学', label: '中学', count: cnt('中学') },
        { key: '小学', label: '小学', count: cnt('小学') },
        { key: '幼儿园', label: '幼儿园', count: cnt('幼儿园') },
        { key: '教育厅/教育局', label: '教育厅 / 局', count: cnt('教育厅/教育局') },
        { key: '其他教育单位', label: '其他教育单位', count: cnt('其他教育单位') },
      ];
    });
    const filteredEduTargets = computed(() =>
      eduTypeFilter.value === 'all' ? eduTargets.value : eduTargets.value.filter(t => (t.edu_type || '大学/高校') === eduTypeFilter.value)
    );

    let eduSearchTimer = null;
    function searchEduSchools() {
      clearTimeout(eduSearchTimer);
      const q = eduQuery.value.trim();
      if (!q) { eduSuggestions.value = []; return; }
      eduSearchTimer = setTimeout(async () => {
        try {
          eduSuggestions.value = await apiJSON(`/api/edu/search?q=${encodeURIComponent(q)}`);
        } catch (_) {}
      }, 180);
    }

    function pickEduSuggestion(s) {
      eduQuery.value = s.name;
      eduSuggestions.value = [];
      if (s.domain) {
        eduResolved.value = {
          name: s.name,
          edu_type: s.edu_type || '大学/高校',
          edu_vulns: s.vulns || 0,
          candidates: [s.domain],
          titles: {},
          verified: false,
          warning: '正在实时抓取官网标题核验…',
        };
        eduSelectedDomain.value = s.domain;
      }
      resolveEduSchool();
    }

    async function resolveEduSchool() {
      const name = eduQuery.value.trim();
      if (!name) return showToast('请先输入学校名称', true);
      eduSuggestions.value = [];
      eduResolving.value = true;
      try {
        const data = await apiJSON('/api/edu/resolve', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ name }),
        });
        eduResolved.value = data;
        eduSelectedDomain.value = (data.candidates && data.candidates.length > 0) ? data.candidates[0] : '';
      } catch (e) {
        showToast(e.message || '识别失败', true);
      } finally {
        eduResolving.value = false;
      }
    }

    async function createEduTarget() {
      const dom = eduSelectedDomain.value.trim();
      if (!dom) return showToast('请确认或填写学校根域名', true);
      try {
        const data = await apiJSON('/api/targets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            name: eduResolved.value.name,
            root_domain: dom,
            category: 'edu',
            edu_type: eduResolved.value.edu_type,
            edu_vulns: eduResolved.value.edu_vulns || 0,
            interval_hours: 24,
          }),
        });
        eduResolved.value = null;
        eduQuery.value = '';
        eduSelectedDomain.value = '';
        await apiJSON(`/api/targets/${data.id}/scan`, { method: 'POST' });
        await refreshAll({ silent: true });
        showToast(`已为「${data.name}」建档并启动全量巡检`);
      } catch (e) {
        showToast(e.message || '建档失败（可能已存在）', true);
      }
    }

    const navItems = computed(() => [
      { key: 'overview', label: '监控总览', badge: targets.value.length, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect width="7" height="7" x="3" y="3" rx="1"/><rect width="7" height="7" x="14" y="3" rx="1"/><rect width="7" height="7" x="14" y="14" rx="1"/><rect width="7" height="7" x="3" y="14" rx="1"/></svg>' },
      { key: 'triage', label: '待测工作台', badge: triageQueue.value.length, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 11l3 3L22 4"/><path d="M21 12v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11"/></svg>' },
      { key: 'edu', label: 'EDU 教育资产', badge: eduTargets.value.length, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M22 10v6M2 10l10-5 10 5-10 5z"/><path d="M6 12v5c3 3 9 3 12 0v-5"/></svg>' },
      { key: 'events', label: '变动时间线', badge: scopedEvents24h.value, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M13 2 3 14h9l-1 8 10-12h-9l1-8z"/></svg>' },
      { key: 'assets', label: '多维资产台账', badge: kpiTotalAssets.value, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20"/></svg>' },
      { key: 'edge', label: '边缘资产区分', badge: kpiEdgeAssets.value, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polygon points="3 11 22 2 13 21 11 13 3 11"/></svg>' },
      { key: 'watchlist', label: '通杀检测', badge: watchlistTotalHits.value, svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="9"/><path d="M12 3v3m0 12v3M3 12h3m12 0h3"/><circle cx="12" cy="12" r="3"/></svg>' },
      { key: 'plugins', label: '插件与设置', svg: '<svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>' },
    ]);

    const currentHeaderTitle = computed(() => {
      const item = navItems.value.find(n => n.key === activeTab.value);
      return item ? item.label : 'Zorvyn';
    });

    function switchTab(key) {
      if (!validTabs.includes(key)) return;
      activeTab.value = key;
      mobileNavOpen.value = false;
      if (key === 'edu' && eduSubView.value === 'directory') loadEduDirectory();
      if (key === 'watchlist') loadWatchlistAll();
      if (key === 'plugins') { refreshTargetsAndScans(); loadPluginsCatalog(); }
      if (key === 'events') loadEventsPage();
      else if (activeTab.value !== 'events' && (eventSearch.value || eventTypeFilter.value || eventSeverityFilter.value || eventPage.value !== 1)) {
        // Leaving events tab: refresh overview's unfiltered latest events once.
        const eq = selectedTargetId.value > 0 ? `?target_id=${selectedTargetId.value}&limit=100` : '?limit=100';
        apiJSON('/api/events' + eq).then(e => { if (activeTab.value !== 'events') events.value = Array.isArray(e) ? e : []; }).catch(() => {});
      }
    }

    function drillIntoTarget(id, tab) {
      selectedTargetId.value = id;
      activeTab.value = tab;
      resetAssetFilters(false);
      assetPage.value = 1;
      edgePage.value = 1;
      eventPage.value = 1;
    }

    function drillKpi(kind) {
      if (kind === 'edge') {
        edgeCatFilter.value = 'all';
        edgeOnlineOnly.value = false;
        edgeOnlyIgnored.value = false;
        edgeHideIgnored.value = true;
        switchTab('edge');
        return;
      }
      resetAssetFilters(false);
      if (kind === 'online') assetStatusFilter.value = 'online';
      switchTab('assets');
    }

    // Keep URL query in sync (replaceState avoids polluting browser history on every keystroke)
    let urlSyncReady = false;
    function syncUrlQuery() {
      if (!urlSyncReady) return;
      try {
        const p = new URLSearchParams();
        if (activeTab.value !== 'overview') p.set('tab', activeTab.value);
        if (selectedTargetId.value) p.set('target_id', String(selectedTargetId.value));
        if (activeTab.value === 'plugins') {
          if (pluginSubTab.value !== 'runs') p.set('psub', pluginSubTab.value);
        }
        if (activeTab.value === 'assets') {
          if (assetView.value !== 'host') p.set('view', assetView.value);
          if (assetSearch.value.trim()) p.set('q', assetSearch.value.trim());
          if (assetStatusFilter.value !== 'all') p.set('status', assetStatusFilter.value);
          if (assetServiceStateFilter.value !== 'all') p.set('state', assetServiceStateFilter.value);
          if (assetTagFilter.value !== 'all') p.set('tag', assetTagFilter.value);
          if (assetTestFilter.value !== 'all') p.set('test', assetTestFilter.value);
          if (!assetHideNoise.value) p.set('hide_noise', '0');
          if (assetShowIgnored.value) p.set('show_ign', '1');
          if (assetStarOnly.value) p.set('star', '1');
          if (assetCertExpiring.value) p.set('cert_exp', '1');
          if (!foldDuplicates.value) p.set('fold', '0');
          if (assetSortBy.value !== 'default') p.set('sort', assetSortBy.value);
          if (assetSortDesc.value) p.set('desc', '1');
          if (assetPageSize.value !== 24) p.set('ps', String(assetPageSize.value));
          if (assetPage.value > 1) p.set('p', String(assetPage.value));
        } else if (activeTab.value === 'events') {
          if (eventSearch.value.trim()) p.set('q_ev', eventSearch.value.trim());
          if (eventTypeFilter.value) p.set('ev_type', eventTypeFilter.value);
          if (eventSeverityFilter.value) p.set('ev_sev', eventSeverityFilter.value);
        } else if (activeTab.value === 'edge') {
          if (edgeCatFilter.value !== 'all') p.set('ecat', edgeCatFilter.value);
          if (edgeSearch.value.trim()) p.set('eq', edgeSearch.value.trim());
          if (!edgeOnlineOnly.value) p.set('eonline', '0');
        }
        if (autoRefreshOn.value) p.set('auto', '1');
        const qs = p.toString();
        const next = window.location.pathname + (qs ? '?' + qs : '') + window.location.hash;
        window.history.replaceState(null, '', next);
      } catch (_) {}
    }

    watch(pluginSubTab, () => syncUrlQuery());
    watch(pluginCfg, () => { if (settingsWatchArmed) settingsDirty.value = true; }, { deep: true });
    watch([digestEnabled, digestHourInput], () => { if (settingsWatchArmed) settingsDirty.value = true; });

    watch(
      [activeTab, selectedTargetId, assetView, assetSearch, assetStatusFilter, assetServiceStateFilter, assetTagFilter, assetTestFilter, assetHideNoise, assetShowIgnored, assetStarOnly, assetCertExpiring, foldDuplicates, assetSortBy, assetSortDesc, assetPageSize, assetPage, eventSearch, eventTypeFilter, eventSeverityFilter, edgeCatFilter, edgeSearch, edgeOnlineOnly, autoRefreshOn],
      () => syncUrlQuery(),
      { flush: 'post' }
    );

    // Target-scoped re-fetch with seq guard
    let scopeReqSeq = 0;
    let eventsReqSeq = 0;
    function buildEventQueryParams(offset, limit) {
      const params = new URLSearchParams();
      if (selectedTargetId.value > 0) params.set('target_id', String(selectedTargetId.value));
      params.set('limit', String(limit));
      if (eventSearch.value.trim()) params.set('q', eventSearch.value.trim());
      if (eventTypeFilter.value) params.set('event_type', eventTypeFilter.value);
      if (eventSeverityFilter.value) params.set('severity', eventSeverityFilter.value);
      if (eventHideNoise.value) params.set('hide_noise', '1');
      if (offset > 0) params.set('offset', String(offset));
      return params;
    }

    async function loadEventsPage() {
      const mySeq = ++eventsReqSeq;
      eventsLoadingMore.value = true;
      try {
        const offset = Math.max(0, (eventPage.value - 1) * EVENT_PAGE_SIZE);
        const p = buildEventQueryParams(offset, EVENT_PAGE_SIZE);
        p.set('page_size', String(EVENT_PAGE_SIZE));
        p.set('paged', '1');
        const res = await apiJSON('/api/events?' + p.toString());
        if (mySeq !== eventsReqSeq) return;
        events.value = Array.isArray(res.events) ? res.events : [];
        eventServerTotal.value = Number(res.total) || 0;
        if (res.stats && typeof res.stats === 'object') {
          eventQuickStats.value = {
            all: Number(res.stats.all) || 0,
            critical: Number(res.stats.critical) || 0,
            watchlist: Number(res.stats.watchlist) || 0,
            online: Number(res.stats.online) || 0,
            changes: Number(res.stats.changes) || 0,
            risks: Number(res.stats.risks) || 0,
            new_asset: Number(res.stats.new_asset) || 0,
          };
        }
        selectedEventIds.value = [];
        expandedEventBatches.value = [];
        if (eventPage.value > Math.max(1, Math.ceil(eventServerTotal.value / EVENT_PAGE_SIZE))) {
          eventPage.value = Math.max(1, Math.ceil(eventServerTotal.value / EVENT_PAGE_SIZE));
        }
      } catch (e) {
        if (mySeq === eventsReqSeq) showToast('事件加载失败：' + e.message, true);
      } finally {
        if (mySeq === eventsReqSeq) eventsLoadingMore.value = false;
      }
    }

    let eventFilterDebounce = null;
    watch([eventSearch, eventTypeFilter, eventSeverityFilter, eventHideNoise], () => {
      if (activeTab.value !== 'events') return;
      if (eventPage.value !== 1) { eventPage.value = 1; return; }
      if (eventFilterDebounce) clearTimeout(eventFilterDebounce);
      eventFilterDebounce = setTimeout(() => loadEventsPage(), 200);
    });
    watch(eventPage, () => {
      if (activeTab.value === 'events') loadEventsPage();
    });
    watch(selectedTargetId, () => {
      if (activeTab.value === 'events') {
        selectedEventIds.value = [];
        if (eventPage.value !== 1) eventPage.value = 1;
        else loadEventsPage();
      }
    });

    const allPageEventsSelected = computed(() => {
      const list = pagedEvents.value;
      if (!list.length) return false;
      return list.every(ev => selectedEventIds.value.includes(ev.id));
    });

    function toggleEventSelect(id) {
      const set = new Set(selectedEventIds.value);
      if (set.has(id)) set.delete(id); else set.add(id);
      selectedEventIds.value = [...set];
    }

    function toggleSelectAllPageEvents() {
      const set = new Set(selectedEventIds.value);
      const pageIds = pagedEvents.value.map(ev => ev.id);
      if (allPageEventsSelected.value) {
        for (const id of pageIds) set.delete(id);
      } else {
        for (const id of pageIds) set.add(id);
      }
      selectedEventIds.value = [...set];
    }

    async function reloadAfterEventDelete() {
      selectedEventIds.value = [];
      if (activeTab.value !== 'events') return;
      await loadEventsPage();
      if (eventPage.value > eventTotalPages.value) eventPage.value = eventTotalPages.value;
    }

    async function deleteEvent(ev) {
      if (!ev || !ev.id) return;
      if (!confirm(`确认删除这条变动记录（${ev.host || ''}）？\n\n只删除时间线记录，不影响资产台账本身。`)) return;
      try {
        await apiJSON('/api/events/' + ev.id, { method: 'DELETE' });
        showToast('已删除该条变动记录');
        await reloadAfterEventDelete();
      } catch (e) { showToast('删除失败：' + e.message, true); }
    }

    async function deleteSelectedEvents() {
      const ids = selectedEventIds.value.slice();
      if (!ids.length) { showToast('请先勾选要删除的变动记录', true); return; }
      if (!confirm(`确认删除选中的 ${ids.length} 条变动记录？\n\n只删除时间线记录，不影响资产台账本身。`)) return;
      try {
        const data = await apiJSON('/api/events/batch-delete', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ids }),
        });
        showToast(`已删除 ${data.deleted || 0} 条变动记录`);
        await reloadAfterEventDelete();
      } catch (e) { showToast('批量删除失败：' + e.message, true); }
    }

    async function purgeNewAssetEvents() {
      const t = targets.value.find(x => x.id === selectedTargetId.value);
      const scopeText = selectedTargetId.value > 0 && t ? `目标「${t.name}」` : '全部目标';
      if (!confirm(`确认清理${scopeText}下所有 NEW_ASSET（新资产）类型的变动记录？\n\n适用于清理早期版本首扫残留的新增事件；只删除时间线里的 NEW_ASSET 记录，不会删除任何资产，也不会改变后续巡检对比基线。`)) return;
      try {
        const data = await apiJSON('/api/events/batch-delete', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ all_filtered: true, event_type: 'NEW_ASSET', target_id: selectedTargetId.value }),
        });
        showToast(`已清理 ${data.deleted || 0} 条 NEW_ASSET 变动记录`);
        await reloadAfterEventDelete();
      } catch (e) { showToast('清理失败：' + e.message, true); }
    }

    watch(selectedTargetId, async (tid) => {
      selectedAssetIds.value = [];
      const mySeq = ++scopeReqSeq;
      try {
        const aq = tid > 0 ? `?target_id=${tid}` : '';
        const [a, sc] = await Promise.all([
          apiJSON('/api/assets' + aq),
          apiJSON('/api/scans').catch(() => []),
        ]);
        if (mySeq !== scopeReqSeq) return;
        assets.value = Array.isArray(a) ? a : [];
        scans.value = Array.isArray(sc) ? sc : [];
        assetPage.value = 1;
        edgePage.value = 1;
      } catch (err) {
        showToast('视角数据加载失败：' + err.message, true);
      }
    });

    const webhookEventOptions = [
      { k: 'NEW_ASSET', l: '新资产发现' },
      { k: 'ASSET_OFFLINE', l: '资产离线' },
      { k: 'ASSET_ONLINE', l: '资产上线' },
      { k: 'STATUS_CHANGE', l: '状态码变化' },
      { k: 'TITLE_CHANGE', l: '标题变化' },
      { k: 'IP_CHANGE', l: 'IP 变化' },
      { k: 'DOM_CHANGE', l: '页面结构变化' },
      { k: 'DANGLING_CNAME', l: '悬空 CNAME' },
      { k: 'CERT_EXPIRING', l: '证书到期' },
      { k: 'EXPOSURE_RISK', l: '高危暴露风险' },
      { k: 'WATCHLIST_MATCH', l: '通杀组件命中' },
      { k: 'WILDCARD_ZONE', l: '泛解析区域（占位主机已剔除）' },
    ];
    const webhookTypeList = computed({
      get: () => {
        const all = webhookEventOptions.map(o => o.k);
        const arr = pluginCfg.value.webhook_event_types || [];
        return arr.length === 0 ? all : arr;
      },
      set: (val) => {
        const all = webhookEventOptions.map(o => o.k);
        pluginCfg.value.webhook_event_types = (val.length === all.length || val.length === 0) ? [] : val;
      }
    });

    // Server-side filtered/paged events when on the events tab; full loaded slice for overview/export fallback.
    const filteredEvents = computed(() => {
      if (activeTab.value === 'events') return events.value;
      const q = eventSearch.value.trim().toLowerCase();
      return scopedEvents.value.filter(ev => {
        if (eventTypeFilter.value && ev.event_type !== eventTypeFilter.value) return false;
        if (eventSeverityFilter.value && (ev.severity || 'info') !== eventSeverityFilter.value) return false;
        if (q && !ev.host.toLowerCase().includes(q) && !String(ev.summary || '').toLowerCase().includes(q)) return false;
        return true;
      });
    });
    const eventTotalPages = computed(() => Math.max(1, Math.ceil((activeTab.value === 'events' ? eventServerTotal.value : filteredEvents.value.length) / EVENT_PAGE_SIZE)));
    const pagedEvents = computed(() => activeTab.value === 'events' ? events.value : filteredEvents.value.slice((eventPage.value - 1) * EVENT_PAGE_SIZE, eventPage.value * EVENT_PAGE_SIZE));

    function setEventViewMode(mode) {
      eventViewMode.value = mode === 'table' ? 'table' : 'timeline';
      try { localStorage.setItem('zorvyn_event_view', eventViewMode.value); } catch (_) {}
    }

    function applyEventPreset(preset) {
      eventQuickPreset.value = preset;
      eventSeverityFilter.value = '';
      if (preset === 'all') { eventTypeFilter.value = ''; }
      else if (preset === 'critical') { eventTypeFilter.value = ''; eventSeverityFilter.value = 'critical'; }
      else if (preset === 'watchlist') { eventTypeFilter.value = 'WATCHLIST_MATCH'; }
      else if (preset === 'online') { eventTypeFilter.value = 'ASSET_ONLINE'; }
      else if (preset === 'changes') { eventTypeFilter.value = 'TITLE_CHANGE,DOM_CHANGE,STATUS_CHANGE,IP_CHANGE'; }
      else if (preset === 'risks') { eventTypeFilter.value = 'ASSET_OFFLINE,CERT_EXPIRING,DANGLING_CNAME,EXPOSURE_RISK,WILDCARD_ZONE'; }
      else if (preset === 'new_asset') { eventTypeFilter.value = 'NEW_ASSET'; }
      eventPage.value = 1;
    }

    function toggleEventBatch(key) {
      const s = new Set(expandedEventBatches.value);
      if (s.has(key)) s.delete(key); else s.add(key);
      expandedEventBatches.value = [...s];
    }

    function isBatchAllSelected(items) {
      if (!items || !items.length) return false;
      return items.every(ev => selectedEventIds.value.includes(ev.id));
    }

    function toggleBatchSelect(items) {
      const set = new Set(selectedEventIds.value);
      const all = isBatchAllSelected(items);
      for (const ev of items) {
        if (all) set.delete(ev.id); else set.add(ev.id);
      }
      selectedEventIds.value = [...set];
    }

    function eventTypeMeta(type, sev) {
      const map = {
        NEW_ASSET:       { label: '新资产',   cls: 'bg-emerald-500/15 text-emerald-200 border border-emerald-500/30', dot: 'bg-emerald-400' },
        ASSET_ONLINE:    { label: '恢复上线', cls: 'bg-teal-500/15 text-teal-200 border border-teal-500/30',          dot: 'bg-teal-400' },
        ASSET_OFFLINE:   { label: '资产离线', cls: 'bg-amber-500/15 text-amber-200 border border-amber-500/30',       dot: 'bg-amber-400' },
        TITLE_CHANGE:    { label: '标题变更', cls: 'bg-indigo-500/15 text-indigo-200 border border-indigo-500/30',    dot: 'bg-indigo-400' },
        STATUS_CHANGE:   { label: '状态变更', cls: 'bg-sky-500/15 text-sky-200 border border-sky-500/30',             dot: 'bg-sky-400' },
        DOM_CHANGE:      { label: '页面变动', cls: 'bg-violet-500/15 text-violet-200 border border-violet-500/30',    dot: 'bg-violet-400' },
        IP_CHANGE:       { label: 'IP 变更',  cls: 'bg-amber-500/15 text-amber-200 border border-amber-500/30',       dot: 'bg-amber-400' },
        CERT_EXPIRING:   { label: '证书告警', cls: 'bg-rose-500/15 text-rose-200 border border-rose-500/30',          dot: 'bg-rose-400' },
        DANGLING_CNAME:  { label: '悬空接管', cls: 'bg-rose-500/20 text-rose-200 border border-rose-500/40',          dot: 'bg-rose-400' },
        EXPOSURE_RISK:   { label: '暴露风险', cls: 'bg-rose-500/20 text-rose-200 border border-rose-500/40',          dot: 'bg-rose-400' },
        WATCHLIST_MATCH: { label: '通杀命中', cls: 'bg-fuchsia-500/20 text-fuchsia-200 border border-fuchsia-500/40', dot: 'bg-fuchsia-400' },
        WILDCARD_ZONE:   { label: '泛解析',   cls: 'bg-zinc-500/15 text-zinc-300 border border-zinc-500/30',          dot: 'bg-zinc-400' },
      };
      if (map[type]) return map[type];
      return { label: type || '变动', cls: badgeClass(sev), dot: 'bg-zinc-400' };
    }

    function parseEventDiff(ev) {
      if (!ev) return { kind: 'text', text: '' };
      const t = ev.event_type;
      const sum = String(ev.summary || '').trim();
      if (t === 'IP_CHANGE') {
        const oldV = ev.old_value ? dedupIPs(ev.old_value) : '';
        const newV = ev.new_value ? dedupIPs(ev.new_value) : '';
        if (oldV || newV) return { kind: 'diff', oldVal: oldV || '空', newVal: newV || '空' };
      }
      if (t === 'TITLE_CHANGE' || t === 'STATUS_CHANGE' || t === 'DOM_CHANGE') {
        if (ev.old_value || ev.new_value) {
          return { kind: 'diff', oldVal: cleanTitle(ev.old_value) || '空', newVal: cleanTitle(ev.new_value) || '空' };
        }
        const m = sum.match(/\(([^→]+)→([^)]+)\)/);
        if (m) {
          return {
            kind: 'diff',
            oldVal: m[1].trim().replace(/^["']|["']$/g, '') || '空',
            newVal: m[2].trim().replace(/^["']|["']$/g, '') || '空',
          };
        }
      }
      if (t === 'ASSET_ONLINE' || t === 'NEW_ASSET' || t === 'ASSET_OFFLINE') {
        const codeMatch = sum.match(/(?:状态码[:：\s]*|HTTP\s*)(\d{1,3})/i);
        const code = codeMatch ? Number(codeMatch[1]) : 0;
        let title = '';
        const tm = sum.match(/标题[:：]\s*([^)）]+)/);
        if (tm) {
          const raw = tm[1].trim();
          title = (raw === '无' || raw === '-') ? '' : cleanTitle(raw);
        }
        let note = '';
        if (t === 'ASSET_OFFLINE') {
          const nm = sum.match(/[(（]([^)）]+)[)）]/);
          note = nm ? nm[1].trim() : '';
        }
        return { kind: 'status', code, title, note };
      }
      let clean = cleanTitle(sum);
      if (ev.host && clean.includes(ev.host)) {
        clean = clean.replace(new RegExp('^[^:：]*[:：]\\s*' + ev.host.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '\\s*'), '').trim();
      }
      return { kind: 'text', text: clean || formatEventSummary(ev) };
    }

    function eventDateParts(ts) {
      if (!ts) return { key: 'unknown', label: '未知日期', clock: '' };
      const d = new Date(ts);
      if (isNaN(d.getTime())) return { key: 'unknown', label: String(ts).slice(0, 10), clock: '' };
      const pad = (n) => String(n).padStart(2, '0');
      const key = `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
      const mmdd = `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
      const clock = `${pad(d.getHours())}:${pad(d.getMinutes())}`;
      const now = new Date();
      const todayKey = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}`;
      const y = new Date(now.getTime() - 86400000);
      const yKey = `${y.getFullYear()}-${pad(y.getMonth() + 1)}-${pad(y.getDate())}`;
      let label = mmdd;
      if (key === todayKey) label = `今天 · ${mmdd}`;
      else if (key === yKey) label = `昨天 · ${mmdd}`;
      return { key, label, clock };
    }

    function eventAssetTestStatus(ev) {
      const a = findAssetForEvent(ev);
      return a ? (a.test_status || '') : '';
    }

    const eventTimelineGroups = computed(() => {
      const list = pagedEvents.value || [];
      const dayMap = new Map();
      for (const ev of list) {
        const dp = eventDateParts(ev.created_at);
        if (!dayMap.has(dp.key)) {
          dayMap.set(dp.key, { dateKey: dp.key, dateLabel: dp.label, total: 0, entries: [] });
        }
        const grp = dayMap.get(dp.key);
        grp.total++;
        const minuteKey = `${dp.key} ${dp.clock}`;
        const prev = grp.entries[grp.entries.length - 1];
        if (eventFoldBatch.value && prev && prev.minuteKey === minuteKey && prev.target_id === ev.target_id && prev.event_type === ev.event_type) {
          prev.items.push(ev);
        } else {
          grp.entries.push({
            minuteKey,
            clock: dp.clock,
            target_id: ev.target_id,
            event_type: ev.event_type,
            severity: ev.severity,
            items: [ev],
          });
        }
      }
      const out = [];
      for (const grp of dayMap.values()) {
        const entries = grp.entries.map(e => {
          const isBatch = eventFoldBatch.value && e.items.length >= 2;
          const key = `${e.minuteKey}|${e.target_id}|${e.event_type}`;
          const previewHosts = e.items.slice(0, 3).map(x => String(x.host || '').split('.')[0] || x.host);
          return { ...e, isBatch, key, ev: e.items[0], previewHosts };
        });
        out.push({ dateKey: grp.dateKey, dateLabel: grp.dateLabel, total: grp.total, entries });
      }
      return out;
    });

    function resetEventFilters() {
      eventSearch.value = '';
      eventTypeFilter.value = '';
      eventSeverityFilter.value = '';
      eventQuickPreset.value = 'all';
      eventHideNoise.value = false;
      eventPage.value = 1;
      if (activeTab.value === 'events') loadEventsPage();
    }

    function findAssetForEvent(ev) {
      return assets.value.find(a => a.host === ev.host && (ev.target_id === 0 || a.target_id === ev.target_id)) ||
        assets.value.find(a => a.host === ev.host);
    }

    function evUrl(ev) {
      const a = findAssetForEvent(ev);
      if (!a || a.scheme === 'tcp') return '';
      return (a.scheme || 'https') + '://' + a.host;
    }

    async function openEventAsset(ev) {
      const local = findAssetForEvent(ev);
      if (local) return openAssetDetail(local);
      // Asset may be offline & cleaned up or outside current target scope: look it up via global search
      try {
        const data = await apiJSON(`/api/search?q=${encodeURIComponent(ev.host)}`);
        const found = (data.assets || []).find(x => x.host === ev.host && (x.target_id === ev.target_id || !ev.target_id)) ||
          (data.assets || []).find(x => x.host === ev.host);
        if (found) return openAssetDetail(found);
      } catch (_) {}
      // Fallback: synthetic minimal asset object from event so user still sees full event history
      openAssetDetail({ id: 0, target_id: ev.target_id || selectedTargetId.value, host: ev.host, online: false, title: '', service_state: 'offline', notes: '', scheme: 'https' });
    }

    function locateAssetInLedger(ev) {
      if (ev.target_id) selectedTargetId.value = ev.target_id;
      resetAssetFilters(false);
      assetSearch.value = ev.host;
      assetHideNoise.value = false;
      assetShowIgnored.value = true;
      assetFoldOffTemp();
      switchTab('assets');
    }

    function assetFoldOffTemp() {
      foldDuplicates.value = false;
    }

    function isNoiseAsset(a) {
      return a.service_state === 'proxy_default' || a.service_state === 'wildcard' || isExternalVPNAsset(a);
    }
    // Foldable "intercept/default page" states only — never fold real business (live/auth/banner) or intranet mapping
    function isFoldablePage(a) {
      if (!a.online || isExternalVPNAsset(a)) return false;
      return ['proxy_default', 'soft_404', 'block', 'unconfigured'].includes(a.service_state);
    }

    function serviceStateCount(key) {
      return scopedAssets.value.filter(a => a.service_state === key).length;
    }

    const filteredAssets = computed(() => {
      const q = assetSearch.value.trim().toLowerCase();
      const specificState = assetServiceStateFilter.value !== 'all';
      const list = scopedAssets.value.filter(a => {
        if (assetStatusFilter.value === 'ignored' && !a.ignored) return false;
        if (assetStatusFilter.value !== 'ignored' && !assetShowIgnored.value && a.ignored) return false;
        if (assetHideNoise.value && !specificState && isNoiseAsset(a)) return false;
        if (assetStarOnly.value && !a.starred) return false;
        if (assetCertExpiring.value && !isCertUrgent(a)) return false;
        if (assetStatusFilter.value === 'online' && !isEffectiveOnline(a)) return false;
        if (assetStatusFilter.value === 'raw_online' && !a.online) return false;
        if (assetStatusFilter.value === 'offline' && a.online) return false;
        if (assetStatusFilter.value === 'cdn' && !a.is_cdn) return false;
        if (assetStatusFilter.value === '2xx' && (a.status_code < 200 || a.status_code >= 300)) return false;
        if (assetStatusFilter.value === '3xx' && (a.status_code < 300 || a.status_code >= 400)) return false;
        if (assetStatusFilter.value === '4xx' && (a.status_code < 400 || a.status_code >= 500)) return false;
        if (assetStatusFilter.value === '5xx' && (a.status_code < 500 || a.status_code >= 600)) return false;
        if (specificState && a.service_state !== assetServiceStateFilter.value) return false;
        if (assetTagFilter.value !== 'all' && !(a.risk_tags || '').split(',').map(x => x.trim()).includes(assetTagFilter.value)) return false;
        if (assetTestFilter.value === 'untested' && a.test_status) return false;
        if (assetTestFilter.value !== 'all' && assetTestFilter.value !== 'untested' && a.test_status !== assetTestFilter.value) return false;
        if (q) {
          const hay = `${a.host} ${a.title || ''} ${a.banner || ''} ${a.ips || ''} ${a.tech_stack || ''} ${a.notes || ''} ${a.risk_tags || ''} ${a.edge_category || ''} ${targetNameMap.value[a.target_id] || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      if (assetSortBy.value !== 'default') {
        const dir = assetSortDesc.value ? -1 : 1;
        list.sort((a, b) => {
          if (a.starred !== b.starred) return a.starred ? -1 : 1;
          if (assetSortBy.value === 'host') return dir * String(a.host).localeCompare(String(b.host));
          if (assetSortBy.value === 'status') return dir * ((a.online ? (a.status_code || 0) : 0) - (b.online ? (b.status_code || 0) : 0));
          if (assetSortBy.value === 'cert') {
            const ta = a.cert_not_after ? new Date(a.cert_not_after).getTime() : Number.MAX_SAFE_INTEGER;
            const tb = b.cert_not_after ? new Date(b.cert_not_after).getTime() : Number.MAX_SAFE_INTEGER;
            return dir * (ta - tb);
          }
          if (assetSortBy.value === 'edge') return dir * ((a.edge_score || 0) - (b.edge_score || 0));
          if (assetSortBy.value === 'title') return dir * cleanTitle(a.title || '').localeCompare(cleanTitle(b.title || ''), 'zh-CN');
          return 0;
        });
      }
      return list;
    });

    const foldedSummary = computed(() => {
      if (!foldDuplicates.value) return [];
      const counts = {};
      for (const a of filteredAssets.value) {
        if (!isFoldablePage(a) || a.starred) continue;
        const key = `${a.service_state || ''}|${a.status_code}|${cleanTitle(a.title || '')}`;
        if (!counts[key]) counts[key] = { key, status: a.status_code, title: cleanTitle(a.title || ''), count: 0 };
        counts[key].count++;
      }
      return Object.values(counts)
        .filter(f => f.count >= 5)
        .sort((a, b) => b.count - a.count);
    });

    function isFoldExpanded(key) {
      return expandedFoldKeys.value.includes(key);
    }
    function toggleFoldGroup(key) {
      if (isFoldExpanded(key)) expandedFoldKeys.value = expandedFoldKeys.value.filter(k => k !== key);
      else expandedFoldKeys.value = [...expandedFoldKeys.value, key];
    }

    const displayedAssets = computed(() => {
      if (!foldDuplicates.value || foldedSummary.value.length === 0) return filteredAssets.value;
      const dupKeys = new Set(foldedSummary.value.map(f => f.key));
      const seenDup = new Set();
      return filteredAssets.value.filter(a => {
        if (!isFoldablePage(a) || a.starred) return true;
        const key = `${a.service_state || ''}|${a.status_code}|${cleanTitle(a.title || '')}`;
        if (!dupKeys.has(key) || isFoldExpanded(key)) return true;
        if (seenDup.has(key)) return false;
        seenDup.add(key);
        return true;
      });
    });
    const assetTotalPages = computed(() => Math.max(1, Math.ceil(displayedAssets.value.length / assetPageSize.value)));
    const pagedAssets = computed(() => {
      if (assetPage.value > assetTotalPages.value) assetPage.value = assetTotalPages.value;
      return displayedAssets.value.slice((assetPage.value - 1) * assetPageSize.value, assetPage.value * assetPageSize.value);
    });
    const assetPageInput = ref(assetPage.value);
    watch(assetPage, v => { assetPageInput.value = v; });
    function jumpAssetPage() {
      const v = Math.min(assetTotalPages.value, Math.max(1, Number(assetPageInput.value) || 1));
      assetPage.value = v;
      assetPageInput.value = v;
    }

    const hasActiveAssetFilters = computed(() => {
      return !!(assetSearch.value || assetStatusFilter.value !== 'all' || assetServiceStateFilter.value !== 'all' ||
        assetTagFilter.value !== 'all' || assetTestFilter.value !== 'all' || assetStarOnly.value || assetCertExpiring.value ||
        assetShowIgnored.value || !assetHideNoise.value);
    });

    function resetAssetFilters(showMsg = true) {
      assetSearch.value = '';
      assetStatusFilter.value = 'all';
      assetServiceStateFilter.value = 'all';
      assetTagFilter.value = 'all';
      assetTestFilter.value = 'all';
      assetStarOnly.value = false;
      assetCertExpiring.value = false;
      assetShowIgnored.value = false;
      assetHideNoise.value = true;
      assetSortBy.value = 'default';
      assetSortDesc.value = false;
      assetPage.value = 1;
      selectedAssetPreset.value = '';
      expandedFoldKeys.value = [];
      if (showMsg) showToast('已重置全部筛选条件');
    }

    function applyAssetPreset() {
      const p = selectedAssetPreset.value;
      selectedAssetPreset.value = '';
      if (!p) return;
      if (p === 'reset') return resetAssetFilters();
      resetAssetFilters(false);
      if (p === 'login') { assetTagFilter.value = 'login_form'; assetStatusFilter.value = 'online'; }
      if (p === 'unauth') { assetTagFilter.value = 'unauth_risk'; assetShowIgnored.value = true; }
      if (p === 'cert_risk') { assetTagFilter.value = 'cert_risk'; assetStatusFilter.value = 'all'; }
      if (p === 'outlier') { assetTagFilter.value = 'outlier'; }
      if (p === 'starred') { assetStarOnly.value = true; assetShowIgnored.value = true; }
      if (p === 'untested_edge') {
        switchTab('edge');
        edgeTestFilter.value = 'untested';
        edgeOnlineOnly.value = false;
        return;
      }
      assetPage.value = 1;
    }

    function toggleSort(key) {
      if (assetSortBy.value === key) {
        assetSortDesc.value = !assetSortDesc.value;
      } else {
        assetSortBy.value = key;
        assetSortDesc.value = (key === 'edge' || key === 'status');
      }
      assetPage.value = 1;
    }
    function sortIndicator(key) {
      if (assetSortBy.value !== key) return '↕';
      return assetSortDesc.value ? '↓' : '↑';
    }

    // Grouping
    const ipGroups = computed(() => {
      const map = {};
      for (const a of filteredAssets.value) {
        if (!a.ips || isNoiseAsset(a)) continue;
        for (const ip of dedupIPs(a.ips).split(', ')) {
          if (!ip) continue;
          if (!map[ip]) map[ip] = new Set();
          map[ip].add(a.host);
        }
      }
      return Object.entries(map).map(([ip, set]) => ({ key: 'ip:' + ip, label: ip, value: ip, type: 'ip', hosts: [...set].sort() })).sort((a, b) => b.hosts.length - a.hosts.length);
    });

    const techGroups = computed(() => {
      const map = {};
      for (const a of filteredAssets.value) {
        if (!a.tech_stack || isNoiseAsset(a)) continue;
        for (const tech of a.tech_stack.split(', ').filter(Boolean)) {
          if (!map[tech]) map[tech] = new Set();
          map[tech].add(a.host);
        }
      }
      return Object.entries(map).map(([tech, set]) => ({ key: 'tech:' + tech, label: tech, value: tech, type: 'tech', hosts: [...set].sort() })).sort((a, b) => b.hosts.length - a.hosts.length);
    });

    const activeGroups = computed(() => {
      const src = assetView.value === 'ip' ? ipGroups.value : techGroups.value;
      const q = groupSearch.value.trim().toLowerCase();
      return q ? src.filter(g => g.label.toLowerCase().includes(q) || g.hosts.some(h => h.toLowerCase().includes(q))) : src;
    });
    const groupTotalPages = computed(() => Math.max(1, Math.ceil(activeGroups.value.length / 24)));
    const pagedGroups = computed(() => {
      if (groupPage.value > groupTotalPages.value) groupPage.value = groupTotalPages.value;
      return activeGroups.value.slice((groupPage.value - 1) * 24, groupPage.value * 24);
    });

    watch([assetView, groupSearch], () => { groupPage.value = 1; });

    function toggleGroupExpand(key) {
      groupExpandLimit.value = { ...groupExpandLimit.value, [key]: !groupExpandLimit.value[key] };
    }

    function filterByGroup(grp) {
      selectedAsset.value = null;
      const kind = grp.type || assetView.value;
      resetAssetFilters(false);
      assetView.value = 'host';
      if (kind === 'ip') {
        assetSearch.value = grp.value || grp.key.replace(/^ip:/, '');
      } else {
        assetSearch.value = grp.value || grp.key.replace(/^tech:/, '');
      }
      switchTab('assets');
    }

    async function openAssetByHost(host) {
      const a = assets.value.find(x => x.host === host) || scopedAssets.value.find(x => x.host === host);
      if (a) return openAssetDetail(a);
      try {
        const data = await apiJSON(`/api/search?q=${encodeURIComponent(host)}`);
        const found = (data.assets || []).find(x => x.host === host);
        if (found) openAssetDetail(found);
      } catch (_) {}
    }

    // Row selection & batch actions
    const lastClickedRowIndex = ref(null);
    function isSelected(id) { return selectedAssetIds.value.includes(id); }

    function toggleRowSelect(id, idx, ev) {
      const set = new Set(selectedAssetIds.value);
      const checked = ev.target.checked;
      if (checked) {
        if (ev.shiftKey && lastClickedRowIndex.value !== null) {
          const list = activeTab.value === 'edge' ? pagedEdgeAssets.value : pagedAssets.value;
          const from = Math.min(lastClickedRowIndex.value, idx);
          const to = Math.max(lastClickedRowIndex.value, idx);
          for (let i = from; i <= to; i++) {
            if (list[i]) set.add(list[i].id);
          }
        }
        set.add(id);
      } else {
        set.delete(id);
      }
      lastClickedRowIndex.value = idx;
      selectedAssetIds.value = [...set];
    }

    const lastFocusedAssetId = ref(null);
    function onAssetRowClick(a, ev) {
      lastFocusedAssetId.value = a.id;
      if (ev.ctrlKey || ev.metaKey) {
        const set = new Set(selectedAssetIds.value);
        if (set.has(a.id)) set.delete(a.id); else set.add(a.id);
        selectedAssetIds.value = [...set];
        return;
      }
      openAssetDetail(a);
    }
    function onEdgeRowClick(a, ev) {
      if (ev.ctrlKey || ev.metaKey) {
        const set = new Set(selectedAssetIds.value);
        if (set.has(a.id)) set.delete(a.id); else set.add(a.id);
        selectedAssetIds.value = [...set];
        return;
      }
      openAssetDetail(a);
    }

    const isPageAllSelected = computed(() => pagedAssets.value.length > 0 && pagedAssets.value.every(a => selectedAssetIds.value.includes(a.id)));
    const isEdgePageAllSelected = computed(() => pagedEdgeAssets.value.length > 0 && pagedEdgeAssets.value.every(a => selectedAssetIds.value.includes(a.id)));

    function selectPageAssets(checked) {
      const set = new Set(selectedAssetIds.value);
      for (const a of pagedAssets.value) { if (checked) set.add(a.id); else set.delete(a.id); }
      selectedAssetIds.value = [...set];
    }
    function selectEdgePage(checked) {
      const set = new Set(selectedAssetIds.value);
      for (const a of pagedEdgeAssets.value) { if (checked) set.add(a.id); else set.delete(a.id); }
      selectedAssetIds.value = [...set];
    }
    function selectAllFiltered() {
      selectedAssetIds.value = [...new Set(filteredAssets.value.map(a => a.id))];
      showToast(`已选中全部 ${selectedAssetIds.value.length} 条筛选结果`);
    }

    function getSelectedAssets() {
      const set = new Set(selectedAssetIds.value);
      const map = new Map(assets.value.map(a => [a.id, a]));
      return [...set].map(id => map.get(id)).filter(Boolean);
    }

    async function runBatch(items, fn, concurrency = 8) {
      let done = 0, ok = 0;
      const queue = [...items];
      const workers = Array.from({ length: Math.min(concurrency, queue.length) }, async () => {
        while (queue.length) {
          const item = queue.shift();
          try { await fn(item); ok++; } catch (_) {}
          done++;
        }
      });
      await Promise.all(workers);
      return { total: items.length, ok };
    }

    async function applyBatchTestStatus() {
      const list = getSelectedAssets();
      if (!list.length || batchWorking.value) return;
      batchWorking.value = true;
      try {
        const st = batchTestDraft.value;
        const ids = list.map(a => a.id);
        const res = await apiJSON('/api/assets/batch-update', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ids, test_status: st }),
        });
        for (const a of list) {
          a.test_status = st;
          syncAssetInList({ ...a, test_status: st });
        }
        selectedAssetIds.value = [];
        showToast(`批量测试状态完成：${res.updated ?? ids.length}/${ids.length} 条已更新`);
      } catch (e) {
        showToast('批量测试状态失败：' + e.message, true);
      } finally {
        batchWorking.value = false;
      }
    }

    async function batchSetTestStatus(status) {
      batchTestDraft.value = status;
      await applyBatchTestStatus();
    }

    function batchAddNotes() {
      const list = getSelectedAssets();
      if (!list.length || batchWorking.value) return;
      batchNotesDraft.value = '';
      batchNotesMode.value = 'replace';
      batchNotesModalOpen.value = true;
    }

    async function submitBatchNotes() {
      const list = getSelectedAssets();
      if (!list.length || batchWorking.value) return;
      const mode = batchNotesMode.value || 'replace';
      const note = batchNotesDraft.value.trim();
      if (mode !== 'clear' && !note) {
        return showToast('请输入备注内容，或切换为「清空备注」', true);
      }
      batchWorking.value = true;
      try {
        const ids = list.map(a => a.id);
        const res = await apiJSON('/api/assets/batch-update', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ids, notes: note, notes_mode: mode }),
        });
        for (const a of list) {
          const next = mode === 'clear' ? '' : (mode === 'append' ? (a.notes ? a.notes + '\n' + note : note) : note);
          a.notes = next;
          syncAssetInList({ ...a, notes: next });
        }
        batchNotesModalOpen.value = false;
        selectedAssetIds.value = [];
        const label = mode === 'clear' ? '清空' : (mode === 'append' ? '追加' : '覆盖');
        showToast(`批量${label}备注完成：${res.updated ?? ids.length}/${ids.length} 条已保存`);
      } catch (e) {
        showToast('批量备注失败：' + e.message, true);
      } finally {
        batchWorking.value = false;
      }
    }

    async function openTargetBriefing(t) {
      if (!t || !t.id) return;
      briefingModalOpen.value = true;
      briefingLoading.value = true;
      briefingError.value = '';
      briefingData.value = { target_name: t.name, root_domain: t.root_domain, window: '近 7 天', content: '' };
      try {
        const res = await apiJSON(`/api/targets/${t.id}/briefing`, { method: 'POST' });
        briefingData.value = res;
      } catch (e) {
        briefingError.value = e.message || '生成简报失败';
      } finally {
        briefingLoading.value = false;
      }
    }

    function copyBriefing() {
      if (!briefingData.value || !briefingData.value.content) return;
      copyText(briefingData.value.content, '简报已复制到剪贴板');
    }

    async function batchSetStar(starred) {
      const list = getSelectedAssets().filter(a => !!a.starred !== starred);
      if (!list.length) return showToast(starred ? '选中项均已是星标' : '选中项均无星标');
      if (batchWorking.value) return;
      batchWorking.value = true;
      try {
        const ids = list.map(a => a.id);
        const res = await apiJSON('/api/assets/batch-update', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ids, starred }),
        });
        for (const a of list) syncAssetInList({ id: a.id, starred });
        showToast(`已${starred ? '加星' : '取消星标'} ${res.updated ?? ids.length}/${ids.length} 条`);
        await refreshTargetsOnly();
      } catch (e) {
        showToast('批量星标更新失败：' + e.message, true);
      } finally {
        batchWorking.value = false;
      }
    }

    async function batchSetIgnore(ignore) {
      const list = getSelectedAssets().filter(a => !!a.ignored !== ignore);
      if (!list.length) return showToast(ignore ? '选中项均已被忽略' : '选中项均未被忽略');
      if (!confirm(`确认将选中的 ${list.length} 条未${ignore ? '忽略' : '恢复'}资产批量${ignore ? '标记为忽略（不再告警）' : '恢复告警'}？`)) return;
      if (batchWorking.value) return;
      batchWorking.value = true;
      try {
        const ids = list.map(a => a.id);
        const res = await apiJSON('/api/assets/batch-update', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ids, ignored: ignore }),
        });
        for (const a of list) {
          if (ignore) {
            syncAssetInList({ id: a.id, ignored: true, effective_online: false });
          } else {
            syncAssetInList({ id: a.id, ignored: false });
          }
        }
        showToast(`批量操作完成：${res.updated ?? ids.length}/${ids.length} 条已${ignore ? '忽略' : '恢复告警'}`);
        selectedAssetIds.value = [];
        if (!ignore) {
          await refreshAll({ silent: true });
        } else {
          await refreshTargetsOnly();
        }
      } catch (e) {
        showToast('批量操作失败：' + e.message, true);
      } finally {
        batchWorking.value = false;
      }
    }

    async function toggleStar(asset) {
      try {
        const res = await apiJSON(`/api/assets/${asset.id}/star`, { method: 'POST' });
        syncAssetInList({ id: asset.id, starred: res.starred });
      } catch (e) {
        showToast('星标更新失败：' + e.message, true);
      }
    }

    async function toggleIgnore(asset) {
      try {
        const res = await apiJSON(`/api/assets/${asset.id}/ignore`, { method: 'POST' });
        syncAssetInList({ id: asset.id, ignored: res.ignored, ...(res.ignored ? { effective_online: false } : {}) });
        showToast(res.ignored ? '已标记为确认/忽略：不再产生该资产变动告警' : '已取消忽略：恢复该资产变动告警');
            if (!res.ignored && typeof refreshAll === 'function') refreshAll({ silent: true });
        refreshTargetsOnly();
      } catch (e) {
        showToast('忽略状态更新失败：' + e.message, true);
      }
    }

    function onEdgeHideIgnoredChange(ev) {
      const checked = !!(ev && ev.target && ev.target.checked);
      edgeHideIgnored.value = checked;
      if (checked && edgeOnlyIgnored.value) edgeOnlyIgnored.value = false;
      edgePage.value = 1;
      selectedAssetIds.value = [];
    }

    function onEdgeOnlyIgnoredChange(ev) {
      const checked = !!(ev && ev.target && ev.target.checked);
      edgeOnlyIgnored.value = checked;
      if (checked) {
        edgeHideIgnored.value = false;
        // When inspecting ignored items, include offline ones too so none are hidden unexpectedly.
        edgeOnlineOnly.value = false;
      } else {
        edgeHideIgnored.value = true;
      }
      edgePage.value = 1;
      selectedAssetIds.value = [];
    }

    async function saveNotes(asset) {
      try {
        await apiJSON(`/api/assets/${asset.id}/notes`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ notes: asset.notes || '' }),
        });
        syncAssetInList({ id: asset.id, notes: asset.notes });
        showToast('资产备注已保存');
      } catch (e) {
        showToast('备注保存失败：' + e.message, true);
      }
    }

    function testStatusMeta(st) {
      if (st === 'tested_safe') return { label: '✓ 已测·无漏洞', cls: 'bg-emerald-500/20 text-emerald-300' };
      if (st === 'tested_vuln') return { label: '! 已测·有发现', cls: 'bg-rose-500/20 text-rose-300' };
      if (st === 'retest') return { label: '↻ 待复测', cls: 'bg-amber-500/20 text-amber-300' };
      return { label: '', cls: '' };
    }

    async function setTestStatus(asset, status) {
      try {
        await apiJSON(`/api/assets/${asset.id}/test-status`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ test_status: status }),
        });
        syncAssetInList({ id: asset.id, test_status: status });
        const meta = testStatusMeta(status);
        showToast(status ? `已标记：${meta.label}` : '已重置为未测试');
      } catch (e) {
        showToast('标记失败：' + e.message, true);
      }
    }

    // Global search with keyboard navigation & seq guard
    let globalSearchTimer = null;
    let globalReqSeq = 0;
    function runGlobalSearch() {
      clearTimeout(globalSearchTimer);
      const q = globalQuery.value.trim();
      if (!q) {
        globalResults.value = [];
        globalSearching.value = false;
        return;
      }
      globalSearchOpen.value = true;
      globalSearching.value = true;
      globalSearchTimer = setTimeout(async () => {
        const mySeq = ++globalReqSeq;
        try {
          const data = await apiJSON(`/api/search?q=${encodeURIComponent(q)}`);
          if (mySeq !== globalReqSeq) return;
          globalResults.value = data.assets || [];
          globalActiveIndex.value = 0;
        } catch (_) {
          if (mySeq === globalReqSeq) globalResults.value = [];
        } finally {
          if (mySeq === globalReqSeq) globalSearching.value = false;
        }
      }, 160);
    }

    function onGlobalSearchKeydown(e) {
      const n = globalResults.value.length;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        if (!globalSearchOpen.value) { globalSearchOpen.value = true; return; }
        if (n) globalActiveIndex.value = (globalActiveIndex.value + 1) % n;
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        if (n) globalActiveIndex.value = (globalActiveIndex.value - 1 + n) % n;
      } else if (e.key === 'Enter') {
        e.preventDefault();
        const a = globalResults.value[globalActiveIndex.value] || globalResults.value[0];
        if (a && globalSearchOpen.value) pickGlobalResult(a);
      } else if (e.key === 'Escape') {
        globalSearchOpen.value = false;
      }
    }

    function pickGlobalResult(a) {
      globalSearchOpen.value = false;
      const wasDiffTarget = selectedTargetId.value !== a.target_id;
      selectedTargetId.value = a.target_id || 0;
      activeTab.value = 'assets';
      openAssetDetail(a, { fromSearch: wasDiffTarget });
    }

    async function cleanupDB() {
      if (!confirm('确认清理 30 天前的历史变动事件并执行 VACUUM 压缩 SQLite 数据库？')) return;
      try {
        const data = await apiJSON('/api/maintenance/cleanup?days=30&vacuum=1', { method: 'POST' });
        showToast(`清理完成：已移除 ${data.deleted} 条旧事件${data.vacuumed ? '并完成 VACUUM 压缩' : ''}`);
        await refreshAll({ silent: true });
      } catch (e) { showToast(e.message, true); }
    }

    function downloadBackup() {
      window.location.href = '/api/maintenance/backup';
      showToast('正在导出 SQLite 一致性热备文件...');
    }

    async function cleanupOfflineAssets() {
      const scopeText = selectedTargetId.value === 0 ? '全部目标' : `目标「${scopeLabel.value}」`;
      if (!confirm(`确认清理${scopeText}下所有已离线且未星标/未忽略的资产？（星标与已确认标注资产会保留）`)) return;
      try {
        const data = await apiJSON(`/api/maintenance/cleanup-offline?target_id=${selectedTargetId.value}&days=0`, { method: 'POST' });
        showToast(`已清理 ${data.deleted_offline} 个离线资产`);
        await refreshAll({ silent: true });
      } catch (e) { showToast(e.message || '清理失败', true); }
    }

    async function resetBaseline(id) {
      const name = targetNameMap.value[id] || '';
      if (!confirm(`确认以「${name}」当前资产重新建立基线？\n\n- 清空该目标历史变动事件\n- 下次扫描不再产生基线变动事件\n- 保留所有星标、备注、测试状态和忽略标记\n- 确认后立即开始一次基线巡检`)) return;
      try {
        const data = await apiJSON(`/api/targets/${id}/reset-baseline?scan=1`, { method: 'POST' });
        showToast(`已清除 ${data.deleted_events} 条旧事件并启动基线巡检`);
        await refreshAll({ silent: true });
      } catch (e) { showToast(e.message || '重建基线失败', true); }
    }

    async function captureShot(asset, silent = false) {
      if (!asset || !asset.id) return;
      const id = asset.id;
      if (capturingAssetIds.value.includes(id)) return;
      capturingAssetIds.value = [...capturingAssetIds.value, id];
      try {
        const data = await apiJSON(`/api/assets/${id}/screenshot`, { method: 'POST' });
        // Always sync into global list; only touch drawer if drawer still points to this asset
        syncAssetInList({ id, screenshot: data.screenshot });
        shotBust.value = Date.now();
        if (!silent) showToast('快照已更新');
      } catch (e) {
        if (!silent) showToast(e.message || '截图失败', true);
      } finally {
        capturingAssetIds.value = capturingAssetIds.value.filter(x => x !== id);
      }
    }

    function downloadFile(blob, filename) {
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function exportHTMLReport() {
      try {
        const esc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        const dateStr = new Date().toLocaleString('zh-CN', { hour12: false });
        const inScope = (a) => selectedTargetId.value === 0 || a.target_id === selectedTargetId.value;
        const riskAssets = scopedAssets.value.filter(a => !a.ignored && (a.dangling_cname || a.cert_issues || (a.risk_tags || '').includes('unauth_risk')));
        const topEdge = scopedAssets.value.filter(a => a.asset_tier === 'edge' && a.edge_category !== '内网映射暴露' && !a.ignored).sort((a, b) => (b.edge_score || 0) - (a.edge_score || 0)).slice(0, 30);
        const intranetAssets = scopedAssets.value.filter(a => !a.ignored && a.service_state === 'intranet_published');
        const recentEvs = scopedEvents.value.slice(0, 50);
        const html = `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8"><title>Zorvyn 资产变动巡检报告 - ${esc(scopeLabel.value)}</title>
<style>body{font-family:"PingFang SC","Hiragino Sans GB","Microsoft YaHei","Noto Sans CJK SC",-apple-system,BlinkMacSystemFont,sans-serif;background:#f6f8fb;color:#0f172a;max-width:1120px;margin:36px auto;padding:0 24px;line-height:1.6;-webkit-font-smoothing:antialiased}
h1{font-size:24px;letter-spacing:-0.02em;margin-bottom:4px}h2{font-size:15px;margin-top:32px;border-left:3px solid #10b981;padding-left:10px;letter-spacing:-0.01em}
.meta{color:#64748b;font-size:12.5px;margin-bottom:24px}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:24px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px;box-shadow:0 1px 2px rgba(15,23,42,.04)}.card .k{font-size:12px;color:#64748b}.card .v{font-size:30px;font-weight:600;font-variant-numeric:tabular-nums;letter-spacing:-0.02em;margin-top:4px}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;border-radius:10px;overflow:hidden;font-size:12.5px;margin-top:10px}
th,td{padding:9px 12px;border-bottom:1px solid #f1f5f9;text-align:left;word-break:break-word}th{background:#f8fafc;font-weight:600;font-size:11.5px;color:#475569}
td.mono,.mono{font-family:"JetBrains Mono","Cascadia Mono","Consolas","Liberation Mono",monospace;font-variant-numeric:tabular-nums;word-break:break-all}
.tag{display:inline-block;padding:1px 6px;border-radius:4px;font-size:11px;font-family:"JetBrains Mono","Cascadia Mono",Consolas,monospace;background:#fef3c7;color:#92400e}.risk{background:#fee2e2;color:#991b1b}</style></head><body>
<h1>Zorvyn 监控助手 · 授权资产变动巡检报告</h1>
<div class="meta">巡检视角：<b>${esc(scopeLabel.value)}</b> ｜ 生成时间：${esc(dateStr)} ｜ 仅用于已授权资产安全自查</div>
<div class="grid">
  <div class="card"><div class="k">自有独立资产</div><div class="v">${kpiTotalAssets.value}</div></div>
  <div class="card"><div class="k">有效在线</div><div class="v" style="color:#059669">${kpiOnlineAssets.value}</div></div>
  <div class="card"><div class="k">高关注边缘资产</div><div class="v" style="color:#ea580c">${kpiEdgeAssets.value}</div></div>
  <div class="card"><div class="k">近 24h 变动事件</div><div class="v" style="color:#d97706">${scopedEvents24h.value}</div></div>
</div>
<h2>一、证书异常、未授权与悬空 CNAME 风险清单 (${riskAssets.length})</h2>
<table><thead><tr><th>Host</th><th>风险类型</th><th>状态</th><th>证书到期</th></tr></thead><tbody>
${riskAssets.length ? riskAssets.map(a => `<tr><td class="mono">${esc(a.host)}</td><td><span class="tag risk">${esc(a.dangling_cname || ((a.risk_tags || '').includes('unauth_risk') ? '未授权服务风险' : ('TLS: ' + a.cert_issues)))}</span></td><td class="mono">${a.online ? (a.status_code || 'TCP') : '离线'}</td><td class="mono">${esc(a.cert_not_after ? String(a.cert_not_after).slice(0, 10) : '-')}</td></tr>`).join('') : '<tr><td colspan="4">无异常风险</td></tr>'}
</tbody></table>
<h2>二、高关注边缘资产 Top 30</h2>
<table><thead><tr><th>评分</th><th>分类</th><th>服务状态</th><th>Host</th><th>状态 / 标题</th><th>风险标签</th><th>区分依据</th></tr></thead><tbody>
${topEdge.map(a => `<tr><td class="mono"><b>${a.edge_score}</b></td><td><span class="tag">${esc(a.edge_category)}</span></td><td>${esc(serviceStateLabel(a.service_state))}</td><td class="mono">${esc(a.host)}</td><td>[${a.online ? (a.status_code || 'TCP') : '离线'}] ${esc(cleanTitle(a.title) || a.banner || '-')}</td><td>${esc((a.risk_tags || '').split(',').filter(Boolean).map(tagLabel).join('、'))}</td><td>${esc(a.edge_reason)}</td></tr>`).join('')}
</tbody></table>
<h2>三、内网映射暴露专题 (${intranetAssets.length})</h2>
<table><thead><tr><th>Host</th><th>HTTP 状态</th><th>标题</th><th>IP / 网关</th></tr></thead><tbody>
${intranetAssets.length ? intranetAssets.map(a => `<tr><td class="mono">${esc(a.host)}</td><td class="mono">${a.status_code || '-'}</td><td>${esc(cleanTitle(a.title) || '-')}</td><td class="mono">${esc(dedupIPs(a.ips) || a.gateway_host || '-')}</td></tr>`).join('') : '<tr><td colspan="4">未发现内网映射提示页</td></tr>'}
</tbody></table>
<h2>四、最新资产变动时间线 (Top 50，当前已加载 ${events.value.length} 条)</h2>
<table><thead><tr><th>时间</th><th>类型</th><th>Host</th><th>变动详情</th></tr></thead><tbody>
${recentEvs.length ? recentEvs.map(ev => `<tr><td class="mono">${esc(formatShortTime(ev.created_at))}</td><td><span class="tag">${esc(ev.event_type)}</span></td><td class="mono">${esc(ev.host)}</td><td>${esc(formatEventSummary(ev))}</td></tr>`).join('') : '<tr><td colspan="4">暂无变动记录</td></tr>'}
</tbody></table></body></html>`;
        const blob = new Blob([html], { type: 'text/html;charset=utf-8;' });
        downloadFile(blob, `zorvyn-report-${new Date().toISOString().slice(0, 10)}.html`);
        showToast(`HTML 巡检报告已导出（含 ${recentEvs.length} 条变动、${riskAssets.length} 条风险）`);
      } catch (e) {
        showToast('导出报告失败：' + e.message, true);
      }
    }

    function buildAssetsCSV(list) {
      const csvSafe = (val) => {
        let s = String(val == null ? '' : val);
        if (/^[=+\-@]/.test(s)) s = "'" + s;
        return '"' + s.replace(/"/g, '""') + '"';
      };
      const header = ['Target', 'Host', 'Tier', 'EdgeCategory', 'EdgeScore', 'ServiceState', 'EffectiveOnline', 'Online', 'StatusCode', 'Title', 'RiskTags', 'TestStatus', 'Starred', 'Ignored', 'ManualCategory', 'GatewayHost', 'HasPassword', 'Banner', 'IPs', 'IsCDN', 'TechStack', 'CertNotAfter', 'Notes'];
      const rows = list.map(a => [
        csvSafe(targetNameMap.value[a.target_id] || ''), csvSafe(a.host), csvSafe(a.asset_tier), csvSafe(a.edge_category), a.edge_score,
        csvSafe(a.service_state || ''), isEffectiveOnline(a), a.online, a.status_code,
        csvSafe(cleanTitle(a.title)), csvSafe(a.risk_tags || ''), csvSafe(a.test_status || ''), !!a.starred, !!a.ignored, csvSafe(a.manual_category || ''), csvSafe(a.gateway_host || ''), !!a.has_password, csvSafe(a.banner || ''),
        csvSafe(dedupIPs(a.ips)), !!a.is_cdn, csvSafe(a.tech_stack), csvSafe(a.cert_not_after || ''), csvSafe(a.notes || '')
      ].join(','));
      return '﻿' + [header.join(','), ...rows].join('\n');
    }

    function exportCSV() {
      const list = selectedAssetIds.value.length ? getSelectedAssets() : filteredAssets.value;
      if (!list.length) return showToast('当前筛选下没有可导出的资产', true);
      downloadFile(new Blob([buildAssetsCSV(list)], { type: 'text/csv;charset=utf-8;' }), `zorvyn-assets-${new Date().toISOString().slice(0, 10)}.csv`);
      showToast(`CSV 资产台账已导出（${list.length} 条）`);
    }

    function exportSelectedCSV() {
      const list = getSelectedAssets();
      if (!list.length) return showToast('请先勾选要导出的资产', true);
      downloadFile(new Blob([buildAssetsCSV(list)], { type: 'text/csv;charset=utf-8;' }), `zorvyn-selected-${new Date().toISOString().slice(0, 10)}.csv`);
      showToast(`已导出选中的 ${list.length} 条资产`);
    }

    async function refreshAll(opts = {}) {
      if (loading.value) return;
      loading.value = true;
      const tid = selectedTargetId.value;
      try {
        const eq = tid > 0 ? `?target_id=${tid}&limit=100` : `?limit=100`;
        const aq = tid > 0 ? `?target_id=${tid}` : '';
        const onEventsTab = activeTab.value === 'events';
        const skipAssets = opts.silent && (activeTab.value === 'plugins' || activeTab.value === 'events');
        const needMeta = !(edgeMeta.value && Array.isArray(edgeMeta.value.edge_categories) && edgeMeta.value.edge_categories.length > 0);
        const [t, e, a, sc, cfg, meta] = await Promise.all([
          apiJSON('/api/targets'),
          onEventsTab ? Promise.resolve(null) : apiJSON('/api/events' + eq),
          skipAssets ? Promise.resolve(null) : apiJSON('/api/assets' + aq),
          apiJSON('/api/scans').catch(() => scans.value),
          settingsDirty.value ? Promise.resolve(null) : apiJSON('/api/settings').catch(() => null),
          needMeta ? apiJSON('/api/edge/meta').catch(() => null) : Promise.resolve(null),
        ]);
        targets.value = Array.isArray(t) ? t : [];
        if (onEventsTab) {
          await loadEventsPage();
        } else {
          events.value = Array.isArray(e) ? e : [];
        }
        if (a !== null) {
          assets.value = Array.isArray(a) ? a : [];
        }
        scans.value = Array.isArray(sc) ? sc : [];
        if (cfg && !settingsDirty.value) {
          pluginCfg.value = { fofa_max_pages: 6, passive_timeout_sec: 30, subfinder_timeout_sec: 90, port_vhost_limit: 24, port_scan_level: 'standard', port_scan_host_limit: 120, enable_ua_recheck: true, ai_enabled: false, ai_base_url: '', ai_api_key: '', ai_model: '', ai_extra_prompt: '', ai_scan_summary: true, ...cfg };
          if (!Array.isArray(pluginCfg.value.webhook_event_types)) pluginCfg.value.webhook_event_types = [];
          if (!pluginCfg.value.plugin_overrides || typeof pluginCfg.value.plugin_overrides !== 'object') pluginCfg.value.plugin_overrides = {};
          digestEnabled.value = cfg.daily_digest_hour >= 0;
          digestHourInput.value = cfg.daily_digest_hour >= 0 ? cfg.daily_digest_hour : 9;
          quietHoursEnabled.value = (cfg.quiet_hours_start !== undefined && cfg.quiet_hours_start >= 0);
          quietStartInput.value = quietHoursEnabled.value ? cfg.quiet_hours_start : 23;
          quietEndInput.value = (cfg.quiet_hours_end !== undefined && cfg.quiet_hours_end >= 0) ? cfg.quiet_hours_end : 8;
          markSettingsClean();
        }
        loadPluginsCatalog();
        if (activeTab.value === 'watchlist') loadWatchlistAll();
        else if (watchlistRules.value.length === 0) loadWatchlistRules();
        if (meta && Array.isArray(meta.edge_categories)) edgeMeta.value = meta;
        lastRefreshed.value = new Date().toLocaleTimeString('zh-CN', { hour12: false });
        ensurePolling();
        urlSyncReady = true;
        syncUrlQuery();
        if (!opts.silent) showToast('数据已刷新');
      } catch (err) {
        if (!opts.silent) showToast('刷新失败：' + err.message, true);
      } finally {
        loading.value = false;
      }
    }

    function manualRefresh() { refreshAll({ silent: false }); }

    function toggleAutoRefresh() {
      autoRefreshOn.value = !autoRefreshOn.value;
      showToast(autoRefreshOn.value ? '已开启 15 秒自动刷新' : '已关闭自动刷新（巡检中仍会 2 秒刷新进度）');
    }

    async function refreshTargetsAndScans() {
      loadPluginsCatalog();
      try {
        const [t, sc] = await Promise.all([apiJSON('/api/targets'), apiJSON('/api/scans')]);
        targets.value = Array.isArray(t) ? t : [];
        scans.value = Array.isArray(sc) ? sc : [];
        lastRefreshed.value = new Date().toLocaleTimeString('zh-CN', { hour12: false });
      } catch (e) { showToast(e.message, true); }
    }

    function serviceStateLabel(s) {
      return serviceStateLabelMap.value[s] || (s || '未分类');
    }

    function serviceStateBadge(s) {
      switch (s) {
        case 'live': return 'bg-emerald-500/15 text-emerald-300';
        case 'auth': return 'bg-sky-500/15 text-sky-300';
        case 'banner': return 'bg-purple-500/15 text-purple-300';
        case 'intranet_published': return 'bg-amber-500/20 text-amber-300';
        case 'block': return 'bg-rose-500/15 text-rose-300';
        case 'proxy_default': return 'bg-zinc-700/30 text-zinc-400';
        case 'soft_404': return 'bg-zinc-700/20 text-zinc-400';
        case 'unconfigured': return 'bg-yellow-500/15 text-yellow-300';
        case 'error': return 'bg-rose-500/15 text-rose-300';
        case 'webvpn_external': return 'bg-sky-500/10 text-sky-300';
        case 'wildcard': return 'bg-zinc-700/30 text-zinc-400';
        default: return 'bg-zinc-700/25 text-zinc-400';
      }
    }

    function tagLabel(t) {
      if (t.startsWith('ver:')) {
        const rest = t.slice(4), eq = rest.lastIndexOf('=');
        if (eq > 0 && eq < rest.length - 1) return rest.slice(0, eq) + ' ' + rest.slice(eq + 1);
      }
      return tagLabelMap[t] || extraTagLabels[t] || t;
    }

    function displayTags(a) {
      if (!a) return [];
      const list = (a.risk_tags || '').split(',').map(x => x.trim()).filter(Boolean);
      const prio = ['unauth_risk', 'intranet_exposed', 'outlier', 'stack_leak', 'legacy_stack', 'login_form', 'cert_high_risk', 'cert_risk', 'sensitive_service', 'dangling_cname', 'shared_favicon'];
      return list.sort((x, y) => {
        const ix = prio.indexOf(x), iy = prio.indexOf(y);
        return (ix < 0 ? 99 : ix) - (iy < 0 ? 99 : iy);
      });
    }

    function syncAssetInList(updated) {
      if (!updated) return;
      const idx = assets.value.findIndex(x => x.id === updated.id);
      if (idx >= 0) {
        assets.value[idx] = { ...assets.value[idx], ...updated };
      }
      if (selectedAsset.value && selectedAsset.value.id === updated.id) {
        selectedAsset.value = { ...selectedAsset.value, ...updated };
      }
    }

    async function saveManualCategory() {
      if (!selectedAsset.value || !selectedAsset.value.id) return;
      savingManualCat.value = true;
      try {
        let manualCategory = '', manualTier = '';
        if (manualCatDraft.value === '__core__') {
          manualCategory = '常规业务与主页';
          manualTier = 'core';
        } else if (manualCatDraft.value) {
          manualCategory = manualCatDraft.value;
          manualTier = 'edge';
        }
        const data = await apiJSON(`/api/assets/${selectedAsset.value.id}/classification`, {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ manual_category: manualCategory, manual_tier: manualTier }),
        });
        syncAssetInList(data);
        showToast(manualCategory ? `已指定为「${manualCategory}」，后续巡检保持` : '已恢复自动分类');
        refreshTargetsOnly();
      } catch (e) {
        showToast(e.message || '保存分类失败', true);
      } finally {
        savingManualCat.value = false;
      }
    }

    async function ignoreSimilar(field, value, matchMode) {
      if (!selectedAsset.value || !value) return;
      const labelMap = { title: '标题', cname: 'CNAME', service_state: '服务状态', edge_category: '边缘分类' };
      const displayVal = field === 'service_state' ? serviceStateLabel(value) : value;
      if (!confirm(`确认将当前目标下所有「${labelMap[field] || field}」为「${displayVal}」的资产批量标记为已忽略（不再产生变动告警）？`)) return;
      try {
        const data = await apiJSON('/api/assets/batch-ignore', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target_id: selectedAsset.value.target_id || 0,
            field, value, match_mode: matchMode || 'exact', exclude_ignored: true,
          }),
        });
        showToast(`已批量忽略 ${data.ignored_count} 条相似资产`);
        await refreshAll({ silent: true });
        if (selectedAsset.value) {
          // Re-find fresh object after refresh
          const fresh = assets.value.find(x => x.id === selectedAsset.value.id);
          if (fresh) selectedAsset.value = fresh;
        }
      } catch (e) { showToast(e.message || '批量忽略失败', true); }
    }

    async function reclassifyAssets() {
      if (reclassifying.value) return;
      reclassifying.value = true;
      try {
        const data = await apiJSON('/api/maintenance/reclassify', { method: 'POST' });
        await refreshAll({ silent: true });
        showToast(`已离线重算 ${data.reclassified} 条资产的服务状态与边缘分类`);
      } catch (e) {
        showToast(e.message || '重算失败', true);
      } finally {
        reclassifying.value = false;
      }
    }

    async function refreshTargetsOnly() {
      try {
        const t = await apiJSON('/api/targets');
        if (Array.isArray(t)) targets.value = t;
      } catch (_) {}
    }

    let assetDetailSeq = 0;
    async function openAssetDetail(asset, opts = {}) {
      const mySeq = ++assetDetailSeq;
      // Use canonical object from assets.value when available to avoid detached mutations
      const canonical = assets.value.find(x => x.id === asset.id && asset.id) || asset;
      selectedAsset.value = { ...canonical };
      if (canonical.manual_category === '常规业务与主页' || canonical.manual_tier === 'core') {
        manualCatDraft.value = '__core__';
      } else if (canonical.manual_category) {
        manualCatDraft.value = canonical.manual_category;
      } else if (canonical.manual_tier === 'edge') {
        manualCatDraft.value = canonical.edge_category || '';
      } else {
        manualCatDraft.value = '';
      }
      selectedAssetEvents.value = [];
      assetEventsLoading.value = true;
      try {
        const evs = await apiJSON(`/api/assets/${encodeURIComponent(asset.host)}/events?target_id=${asset.target_id || 0}`);
        if (mySeq !== assetDetailSeq || !selectedAsset.value || selectedAsset.value.host !== asset.host) return;
        selectedAssetEvents.value = Array.isArray(evs) ? evs : [];
      } catch (_) {
        if (mySeq === assetDetailSeq) selectedAssetEvents.value = [];
      } finally {
        if (mySeq === assetDetailSeq) assetEventsLoading.value = false;
      }

      // Auto screenshot (only syncs to drawer if still viewing this asset; syncAssetInList guards by id)
      if (asset.effective_online && asset.scheme !== 'tcp' && asset.service_state !== 'webvpn_external' && !asset.screenshot) {
        captureShot(asset, true);
      }
    }

    // Drawer list context for prev/next navigation
    const detailListContext = computed(() => {
      if (activeTab.value === 'edge') return filteredEdgeAssets.value;
      if (activeTab.value === 'assets') return filteredAssets.value;
      return scopedAssets.value.filter(a => !a.ignored);
    });
    const canStepAsset = computed(() => detailListContext.value.length > 1);
    function stepAsset(delta) {
      if (!selectedAsset.value) return;
      const list = detailListContext.value;
      if (!list.length) return;
      const idx = list.findIndex(a => a.id === selectedAsset.value.id || a.host === selectedAsset.value.host);
      const nextIdx = idx < 0 ? 0 : (idx + delta + list.length) % list.length;
      openAssetDetail(list[nextIdx]);
    }

    async function saveSettings() {
      if (savingSettings.value) return;
      savingSettings.value = true;
      try {
        pluginCfg.value.daily_digest_hour = digestEnabled.value ? Math.min(23, Math.max(0, Number(digestHourInput.value) || 0)) : -1;
        pluginCfg.value.quiet_hours_start = quietHoursEnabled.value ? Math.min(23, Math.max(0, Number(quietStartInput.value) || 0)) : -1;
        pluginCfg.value.quiet_hours_end = Math.min(23, Math.max(0, Number(quietEndInput.value) || 0));
        if (!pluginCfg.value.port_scan_level) pluginCfg.value.port_scan_level = 'standard';
        pluginCfg.value.port_scan_host_limit = Math.min(500, Math.max(10, Number(pluginCfg.value.port_scan_host_limit) || 120));
        pluginCfg.value.fofa_max_pages = Math.min(20, Math.max(1, Number(pluginCfg.value.fofa_max_pages) || 6));
        pluginCfg.value.passive_timeout_sec = Math.min(90, Math.max(10, Number(pluginCfg.value.passive_timeout_sec) || 30));
        pluginCfg.value.subfinder_timeout_sec = Math.min(300, Math.max(30, Number(pluginCfg.value.subfinder_timeout_sec) || 90));
        pluginCfg.value.port_vhost_limit = Math.min(32, Math.max(1, Number(pluginCfg.value.port_vhost_limit) || 24));
        pluginCfg.value.digest_webhook_url = String(pluginCfg.value.digest_webhook_url || '').trim();
        pluginCfg.value.ai_base_url = String(pluginCfg.value.ai_base_url || '').trim();
        pluginCfg.value.ai_api_key = String(pluginCfg.value.ai_api_key || '').trim();
        pluginCfg.value.ai_model = String(pluginCfg.value.ai_model || '').trim();
        pluginCfg.value.ai_extra_prompt = String(pluginCfg.value.ai_extra_prompt || '').trim();
        await apiJSON('/api/settings', {
          method: 'PUT',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(pluginCfg.value),
        });
        markSettingsClean();
        showToast('全部设置已保存（下一轮巡检生效）');
        // Refresh redacted config + catalog so newly saved keys flip *_configured immediately and secrets leave inputs.
        apiJSON('/api/settings').then(cfg => {
          if (!cfg) return;
          pluginCfg.value = { ...cfg, fofa_key: '', hunter_key: '', quake_key: '', otx_key: '', ai_api_key: '', digest_webhook_secret: '' };
          if (!Array.isArray(pluginCfg.value.webhook_event_types)) pluginCfg.value.webhook_event_types = [];
          if (!pluginCfg.value.plugin_overrides || typeof pluginCfg.value.plugin_overrides !== 'object') pluginCfg.value.plugin_overrides = {};
          digestEnabled.value = cfg.daily_digest_hour >= 0;
          digestHourInput.value = cfg.daily_digest_hour >= 0 ? cfg.daily_digest_hour : 9;
          markSettingsClean();
        }).catch(() => {});
        loadPluginsCatalog();
      } catch (e) {
        showToast(e.message || '保存失败', true);
      } finally {
        savingSettings.value = false;
      }
    }

    async function sendDigestNow() {
      try {
        // Send the current (possibly unsaved) form values so testing works without saving first.
        const payload = { ...pluginCfg.value };
        payload.daily_digest_hour = digestEnabled.value ? Math.min(23, Math.max(0, Number(digestHourInput.value) || 0)) : -1;
        payload.digest_webhook_url = String(payload.digest_webhook_url || '').trim();
        payload.ai_base_url = String(payload.ai_base_url || '').trim();
        payload.ai_api_key = String(payload.ai_api_key || '').trim();
        payload.ai_model = String(payload.ai_model || '').trim();
        payload.ai_extra_prompt = String(payload.ai_extra_prompt || '').trim();
        const res = await apiJSON('/api/digest/send', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        if (res && res.status === 'skipped') {
          showToast(res.message || '过去 24 小时事件均被降噪订阅过滤，未发送日报', true);
          return;
        }
        showToast(res && res.schools ? `已按学校推送 ${res.schools} 份总结，请查收` : '汇总日报已推送，请查收');
      } catch (e) {
        showToast(e.message || '发送失败', true);
      }
    }

    function openCreateModal() {
      editingTargetId.value = 0;
      form.value = { name: '', root_domain: '', group_name: '', exclude_list: '', interval_hours: 24, webhook_url: '', webhook_secret: '', webhook_secret_configured: false, enabled: true };
      showModal.value = true;
    }

    function openEditModal(t) {
      editingTargetId.value = t.id;
      form.value = {
        name: t.name,
        root_domain: t.root_domain,
        group_name: t.group_name || '',
        exclude_list: t.exclude_list || '',
        interval_hours: t.interval_hours || 24,
        webhook_url: t.webhook_url || '',
        webhook_secret: '',
        webhook_secret_configured: !!t.webhook_secret_configured,
        enabled: t.enabled !== false,
      };
      showModal.value = true;
    }

    async function testWebhook(url, secret) {
      if (!url || !url.trim()) return showToast('请先填写 Webhook 地址', true);
      try {
        await apiJSON('/api/webhook/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            webhook_url: url,
            webhook_secret: secret || '',
          }),
        });
        showToast('测试消息已发送，请查收群通知');
      } catch (e) { showToast(e.message || '推送失败', true); }
    }

    const testingAI = ref(false);
    const aiTestResult = ref(null);
    watch(() => [pluginCfg.value.ai_base_url, pluginCfg.value.ai_api_key, pluginCfg.value.ai_model], () => { aiTestResult.value = null; });
    async function testAI() {
      if (testingAI.value) return;
      testingAI.value = true;
      aiTestResult.value = null;
      try {
        const res = await apiJSON('/api/ai/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ai_base_url: String(pluginCfg.value.ai_base_url || '').trim(),
            ai_api_key: String(pluginCfg.value.ai_api_key || '').trim(),
            ai_model: String(pluginCfg.value.ai_model || '').trim(),
          }),
        });
        aiTestResult.value = { ok: true, msg: 'AI 连接正常：' + ((res && res.reply) || 'ok') };
        showToast('AI 连接正常');
      } catch (e) {
        aiTestResult.value = { ok: false, msg: e.message || 'AI 连接失败' };
        showToast(e.message || 'AI 连接失败', true);
      } finally { testingAI.value = false; }
    }

    const testingFofa = ref(false);
    const fofaTestResult = ref(null);
    watch(() => [pluginCfg.value.fofa_url, pluginCfg.value.fofa_key], () => { fofaTestResult.value = null; });
    function formatQuota(n) {
      const num = Number(n);
      if (!isFinite(num) || num < 0) return '不限量';
      return num.toLocaleString('en-US');
    }
    async function testFofa() {
      if (testingFofa.value) return;
      testingFofa.value = true;
      fofaTestResult.value = null;
      try {
        const info = await apiJSON('/api/fofa/test', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            base_url: String(pluginCfg.value.fofa_url || '').trim(),
            key: String(pluginCfg.value.fofa_key || '').trim(),
          }),
        });
        fofaTestResult.value = { ok: true, info };
        showToast('FOFA 连接测试通过');
      } catch (e) {
        fofaTestResult.value = { ok: false, message: e.message || '连接失败' };
        showToast(e.message || 'FOFA 连接失败', true);
      } finally {
        testingFofa.value = false;
      }
    }

    async function saveTarget() {
      try {
        if (editingTargetId.value > 0) {
          await apiJSON(`/api/targets/${editingTargetId.value}`, {
            method: 'PUT',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(form.value),
          });
          showModal.value = false;
          await refreshAll({ silent: true });
          showToast('目标配置已更新');
          return;
        }
        if (!form.value.root_domain.trim()) return showToast('请填写授权根域名', true);
        await apiJSON('/api/targets', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(form.value),
        });
        showModal.value = false;
        form.value = { name: '', root_domain: '', exclude_list: '', interval_hours: 24, webhook_url: '', webhook_secret: '', enabled: true };
        await refreshAll({ silent: true });
        showToast('授权目标已添加');
      } catch (e) { showToast(e.message || '保存目标失败', true); }
    }

    // Polling: 2s while scanning, 15s when autoRefreshOn is enabled
    let pollTimer = null;
    let autoTimer = null;
    function ensurePolling() {
      if (targets.value.some(t => t.scanning) && !pollTimer) {
        pollTimer = setInterval(async () => {
          try {
            const t = await apiJSON('/api/targets');
            targets.value = Array.isArray(t) ? t : [];
            lastRefreshed.value = new Date().toLocaleTimeString('zh-CN', { hour12: false });
            if (!targets.value.some(x => x.scanning)) {
              clearInterval(pollTimer);
              pollTimer = null;
              await refreshAll({ silent: true });
            }
          } catch (_) {}
        }, 2000);
      }
      if (!autoTimer) {
        autoTimer = setInterval(() => {
          if (!autoRefreshOn.value || document.hidden || isAnyScanning.value || loading.value) return;
          if (selectedAsset.value || showModal.value || globalSearchOpen.value || briefingModalOpen.value || batchNotesModalOpen.value || watchlistRuleModalOpen.value || pivotModalOpen.value || batchTargetModalOpen.value) return;
          refreshAll({ silent: true });
        }, 15000);
      }
    }

    async function triggerScan(id) {
      try {
        await apiJSON(`/api/targets/${id}/scan`, { method: 'POST' });
        await refreshAll({ silent: true });
        showToast('已启动后台巡检');
      } catch (e) { showToast(e.message || '启动巡检失败', true); }
    }

    async function cancelScan(id) {
      try {
        const res = await apiJSON(`/api/targets/${id}/cancel`, { method: 'POST' });
        await refreshTargetsOnly();
        showToast(res.status === 'cancelled' ? '已发送停止信号，巡检将在当前阶段中止' : '该目标当前未在巡检中');
      } catch (e) { showToast(e.message || '停止巡检失败', true); }
    }

    async function scanAllTargets() {
      if (!confirm(`确认对全部 ${targets.value.length} 个授权目标同时启动全量巡检？`)) return;
      let started = 0, skipped = 0;
      for (const t of targets.value) {
        if (t.scanning) { skipped++; continue; }
        try {
          await apiJSON(`/api/targets/${t.id}/scan`, { method: 'POST' });
          started++;
        } catch (e) {
          skipped++;
        }
      }
      await refreshAll({ silent: true });
      showToast(skipped > 0 ? `已启动 ${started} 个目标巡检（跳过 ${skipped} 个运行中/失败目标）` : `已启动全量巡检（${started} 个目标）`);
    }

    async function deleteTarget(id) {
      const name = targetNameMap.value[id] || '';
      if (!confirm(`确认永久删除目标「${name}」及其所有历史资产和变动记录？`)) return;
      try {
        await apiJSON(`/api/targets/${id}`, { method: 'DELETE' });
        if (selectedTargetId.value === id) selectedTargetId.value = 0;
        await refreshAll({ silent: true });
        showToast('目标已删除');
      } catch (e) { showToast(e.message || '删除失败', true); }
    }

    function formatEventSummary(ev) {
      if (ev.event_type === 'IP_CHANGE' && ev.old_value && ev.new_value) {
        return `IP 变更：${dedupIPs(ev.old_value)} → ${dedupIPs(ev.new_value)}`;
      }
      return cleanTitle(ev.summary);
    }

    function pad2(n) { return String(n).padStart(2, '0'); }
    function formatShortTime(iso) {
      if (!iso) return '-';
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso).slice(0, 16);
      return `${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
    }
    function formatFullTime(iso) {
      if (!iso) return '-';
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
    }

    function badgeClass(sev) {
      if (sev === 'critical') return 'bg-rose-500/20 text-rose-300';
      if (sev === 'warning') return 'bg-amber-500/20 text-amber-300';
      return 'bg-sky-500/20 text-sky-300';
    }

    function statusClass(code) {
      if (code >= 200 && code < 300) return 'bg-emerald-500/15 text-emerald-400';
      if (code >= 300 && code < 400) return 'bg-sky-500/15 text-sky-400';
      if (code >= 400 && code < 500) return 'bg-amber-500/15 text-amber-400';
      return 'bg-rose-500/15 text-rose-400';
    }

    function openLightbox(src) {
      lightboxActualSize.value = false;
      lightboxShot.value = src;
    }

    function toggleEdgeSort(key) {
      if (edgeSortBy.value === key) edgeSortDesc.value = !edgeSortDesc.value;
      else { edgeSortBy.value = key; edgeSortDesc.value = key !== 'host'; }
      edgePage.value = 1;
    }
    function edgeSortIndicator(key) {
      if (edgeSortBy.value !== key) return '↕';
      return edgeSortDesc.value ? '↓' : '↑';
    }

    function isTypingTarget(el) {
      if (!el) return false;
      const tag = (el.tagName || '').toLowerCase();
      return tag === 'input' || tag === 'textarea' || tag === 'select' || el.isContentEditable;
    }

    function onGlobalKeydown(e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        globalSearchInput.value?.focus();
        globalSearchInput.value?.select();
        globalSearchOpen.value = true;
        return;
      }
      if (e.key === 'Escape') {
        if (wlEvidenceModalItem.value) { wlEvidenceModalItem.value = null; return; }
        if (headerToolsOpen.value || wlMoreMenuOpen.value) { headerToolsOpen.value = false; wlMoreMenuOpen.value = false; return; }
        if (globalSearchOpen.value) { globalSearchOpen.value = false; return; }
        if (eduSuggestions.value.length) { eduSuggestions.value = []; return; }
        if (lightboxShot.value) { lightboxShot.value = ''; return; }
        if (briefingModalOpen.value) { briefingModalOpen.value = false; return; }
        if (batchNotesModalOpen.value) { batchNotesModalOpen.value = false; return; }
        if (watchlistRuleModalOpen.value) { watchlistRuleModalOpen.value = false; return; }
        if (pivotModalOpen.value) { pivotModalOpen.value = false; return; }
        if (batchTargetModalOpen.value) { batchTargetModalOpen.value = false; return; }
        if (selectedAsset.value) { selectedAsset.value = null; return; }
        if (showModal.value) { showModal.value = false; return; }
        if (showEduImportModal.value) { showEduImportModal.value = false; return; }
        return;
      }
      if (isTypingTarget(e.target) || e.ctrlKey || e.metaKey || e.altKey) return;
      if (activeTab.value === 'triage' && !selectedAsset.value && !showModal.value && !lightboxShot.value && !watchlistRuleModalOpen.value && !pivotModalOpen.value) {
        const lk = e.key.toLowerCase();
        if (lk === 'j' || e.key === 'ArrowDown') { e.preventDefault(); triageStep(1); return; }
        if (lk === 'k' || e.key === 'ArrowUp') { e.preventDefault(); triageStep(-1); return; }
        if (lk === 's') { e.preventDefault(); triageAct('tested_safe'); return; }
        if (lk === 'v') { e.preventDefault(); triageAct('tested_vuln'); return; }
        if (lk === 'r') { e.preventDefault(); triageAct('retest'); return; }
        if (lk === 'i') { e.preventDefault(); triageAct('ignore'); return; }
      }
      if (selectedAsset.value && !showModal.value && !lightboxShot.value) {
        if (e.key === 'ArrowRight') { e.preventDefault(); stepAsset(1); }
        if (e.key === 'ArrowLeft') { e.preventDefault(); stepAsset(-1); }
        return;
      }
      // Number keys 1-8 switch tabs quickly when not typing
      const num = Number(e.key);
      if (num >= 1 && num <= 8 && !e.shiftKey) {
        switchTab(validTabs[num - 1]);
      }
    }

    // Support browser Back/Forward when query params change externally
    function onPopState() {
      const p = new URLSearchParams(window.location.search);
      const t = p.get('tab');
      activeTab.value = validTabs.includes(t) ? t : 'overview';
    }

    function onBeforeUnload(e) {
      if (settingsDirty.value && activeTab.value === 'plugins') {
        e.preventDefault();
        e.returnValue = '';
      }
    }

    function onDocClick() {
      headerToolsOpen.value = false;
      wlMoreMenuOpen.value = false;
    }

    onMounted(() => {
      refreshAll({ silent: true });
      window.addEventListener('keydown', onGlobalKeydown);
      window.addEventListener('beforeunload', onBeforeUnload);
      window.addEventListener('popstate', onPopState);
      document.addEventListener('click', onDocClick);
      setTimeout(() => { urlSyncReady = true; syncUrlQuery(); }, 300);
    });

    async function openAssetGraph(opts = {}) {
      graphRootParams.value = { targetId: opts.targetId || 0, assetId: opts.assetId || 0 };
      graphSelectedNode.value = null;
      graphModalOpen.value = true;
      await loadAssetGraph();
    }

    async function loadAssetGraph() {
      graphLoading.value = true;
      graphError.value = '';
      try {
        const params = new URLSearchParams();
        if (graphRootParams.value.assetId) params.set('asset_id', String(graphRootParams.value.assetId));
        else if (graphRootParams.value.targetId) params.set('target_id', String(graphRootParams.value.targetId));
        params.set('depth', String(graphDepth.value || 2));
        if (graphEdgeOnly.value && !graphRootParams.value.assetId) params.set('edge_only', '1');
        const data = await apiJSON('/api/assets/graph?' + params.toString());
        graphData.value = data;
        await nextTick();
        renderAssetGraph();
      } catch (e) {
        graphError.value = e.message || '图谱加载失败';
      } finally {
        graphLoading.value = false;
      }
    }

    function setGraphViewMode(mode) {
      if (graphViewMode.value === mode) return;
      graphViewMode.value = mode;
      nextTick(() => renderAssetGraph());
    }

    function renderAssetGraph() {
      const el = graphCanvasEl.value;
      const data = graphData.value;
      if (!el || !data || !window.echarts) return;
      if (graphChart) {
        graphChart.dispose();
        graphChart = null;
      }
      graphChart = window.echarts.init(el);
      const colorMap = {
        target: '#22d3ee',
        edge: '#f59e0b',
        web: '#34d399',
        ip: '#fb923c',
        watchlist: '#f43f5e',
      };
      const categories = [
        { name: 'target', itemStyle: { color: colorMap.target } },
        { name: 'edge', itemStyle: { color: colorMap.edge } },
        { name: 'web', itemStyle: { color: colorMap.web } },
        { name: 'ip', itemStyle: { color: colorMap.ip } },
        { name: 'watchlist', itemStyle: { color: colorMap.watchlist } },
      ];
      if (graphViewMode.value === 'tree') {
        const decorateTree = (node) => ({
          ...node,
          itemStyle: { color: colorMap[node.category] || '#94a3b8', borderColor: '#0b0d12', borderWidth: 1.5 },
          children: Array.isArray(node.children) ? node.children.map(decorateTree) : undefined,
        });
        graphChart.setOption({
          backgroundColor: '#0B0D12',
          tooltip: {
            trigger: 'item',
            backgroundColor: '#11151D',
            borderColor: 'rgba(255,255,255,0.12)',
            textStyle: { color: '#e4e4e7', fontSize: 12 },
            formatter: (p) => `<b>${p.data.name || ''}</b>${p.data.value ? '<br/><span style="color:#a1a1aa">' + p.data.value + '</span>' : ''}`,
          },
          series: [{
            type: 'tree',
            data: [decorateTree(data.tree)],
            top: '5%', left: '12%', bottom: '5%', right: '22%',
            roam: true,
            symbolSize: 10,
            initialTreeDepth: 2,
            expandAndCollapse: true,
            lineStyle: { color: 'rgba(148,163,184,0.35)', width: 1.2 },
            label: { position: 'left', verticalAlign: 'middle', align: 'right', color: '#e4e4e7', fontSize: 11 },
            leaves: { label: { position: 'right', verticalAlign: 'middle', align: 'left', color: '#d4d4d8', fontSize: 11 } },
          }],
        });
      } else {
        const nodes = (data.nodes || []).map((n) => ({
          ...n,
          itemStyle: { color: colorMap[n.category] || '#94a3b8', borderColor: '#0b0d12', borderWidth: 1.5 },
          label: {
            show: n.category === 'target' || n.category === 'watchlist' || n.symbolSize >= 22,
            color: '#e4e4e7',
            fontSize: 11,
            position: 'right',
          },
        }));
        const links = (data.links || []).map((l) => ({
          ...l,
          lineStyle: l.relation === 'WATCHLIST_HIT'
            ? { color: '#f43f5e', width: 1.8, type: 'dashed', curveness: 0.08 }
            : { color: 'rgba(148,163,184,0.32)', width: 1.1, curveness: 0.06 },
        }));
        graphChart.setOption({
          backgroundColor: '#0B0D12',
          tooltip: {
            trigger: 'item',
            backgroundColor: '#11151D',
            borderColor: 'rgba(255,255,255,0.12)',
            textStyle: { color: '#e4e4e7', fontSize: 12 },
            formatter: (p) => {
              if (p.dataType === 'edge') return `<span style="color:#a1a1aa">${p.data.relation || ''}</span>`;
              return `<b>${p.data.name || ''}</b>${p.data.value ? '<br/><span style="color:#a1a1aa">' + p.data.value + '</span>' : ''}`;
            },
          },
          series: [{
            type: 'graph',
            layout: 'force',
            roam: true,
            draggable: true,
            categories,
            data: nodes,
            links,
            emphasis: { focus: 'adjacency', lineStyle: { width: 2.5 } },
            force: { repulsion: 190, edgeLength: [55, 130], gravity: 0.08 },
          }],
        });
      }
      graphChart.on('click', (params) => {
        if (params && params.data && params.dataType !== 'edge') {
          graphSelectedNode.value = params.data;
        }
      });
    }

    function openGraphNodeDetail(node) {
      if (!node || !node.asset_id) return;
      const found = assets.value.find((a) => a.id === node.asset_id);
      if (found) {
        closeAssetGraph();
        openAssetDetail(found);
      } else if (node.name) {
        closeAssetGraph();
        openAssetByHost(node.name);
      }
    }

    function exportGraphPNG() {
      if (!graphChart) return;
      const url = graphChart.getDataURL({ type: 'png', pixelRatio: 2, backgroundColor: '#0B0D12' });
      const a = document.createElement('a');
      a.href = url;
      a.download = `zorvyn-graph-${Date.now()}.png`;
      a.click();
    }

    function closeAssetGraph() {
      graphModalOpen.value = false;
      graphSelectedNode.value = null;
      if (graphChart) {
        graphChart.dispose();
        graphChart = null;
      }
    }

    onBeforeUnmount(() => {
      window.removeEventListener('keydown', onGlobalKeydown);
      window.removeEventListener('beforeunload', onBeforeUnload);
      window.removeEventListener('popstate', onPopState);
      document.removeEventListener('click', onDocClick);
      if (pollTimer) clearInterval(pollTimer);
      if (autoTimer) clearInterval(autoTimer);
      if (wlPollTimer) clearInterval(wlPollTimer);
      if (graphChart) { graphChart.dispose(); graphChart = null; }
    });

    return {
      activeTab, selectedTargetId, lastRefreshed, toastMsg, toastIsError, loading, autoRefreshOn, mobileNavOpen,
      sidebarCollapsed, wlRulePanelCollapsed, headerToolsOpen, wlMoreMenuOpen, wlRuleSearch, toggleSidebarCollapse, toggleWlRulePanel,
      isAnyScanning, scopeLabel, navItems, currentHeaderTitle, switchTab, drillIntoTarget, drillKpi,
      targets, targetNameMap, scans, scopedScans,
      kpiTotalAssets, kpiOnlineAssets, kpiRawOnlineAssets, kpiWebVPNCount, kpiIntranetCount, kpiLoginFormCount, kpiEdgeAssets,
      scopedAssets, scopedEvents, scopedEvents24h, overviewTopEdge,
      pluginCfg, digestEnabled, digestHourInput, quietHoursEnabled, quietStartInput, quietEndInput,
      operatorName, editOperatorName, copySelectedURLs, exportSelectedURLsTxt,
      overviewGroupFilter, targetGroups, filteredOverviewTargets, applyExcludeTemplate, setIntervalPreset,
      batchTargetModalOpen, batchTargetText, batchTargetInterval, batchTargetExclude, batchTargetWorking, submitBatchTargets,
      detailComparePrevShot, parsePageClues, clueBadgeClass, jsCluesLoadingId, extractJSClues,
      safePreviewAssetId, safePreviewLoading, safePreviewData, safePreviewError, loadSafePreview, closeSafePreview,
      pivotModalOpen, pivotLoading, pivotField, pivotValue, pivotResults, pivotTargetNames, openPivot,
      findSameInWatchlist, saveAssetAsWatchlistRule,
      triageQueue, triageDisplayQueue, triageFoldSimilar, triageSelectedIdx, triageActive, triageNoteDraft, triageComparePrev, triageWorking, triageStep, triageAct, triageActCluster,
      webhookEventOptions, webhookTypeList,
      edgeMeta, riskTagOptions, serviceStateLabel, serviceStateBadge, serviceStateCount, tagLabel, displayTags,
      sourceRows, freeSourceRows, filteredSourceRows, filteredHealthRows, sourceSummaryStats, sourceStatusMeta, enabledPluginCountLabel, notifyChannelSummary,
      sourceHealth, scopedLatestSourceStats, parsePluginSummary, expandedScans, toggleScanExpand, refreshTargetsAndScans,
      catalogItems, catalogLoaded, sourceGroupLabels, pluginSubTabs, pluginSubTab, switchPluginSubTab, pluginGroupFilter, pluginQuery, sourceViewFilter,
      showSecrets, toggleSecretVis, secretInputType, portHistoryEnabled, discardSettingsChanges, selectAllWebhookTypes, enabledSourceGroupSections,
      effectivePluginOn, isPluginOverridden, togglePluginItem, resetPluginItem, resetAllPluginOverrides, settingsDirty, savingSettings, scanRunCards,
      pluginKeyConfigured,
      showModal, editingTargetId, form, selectedAsset, selectedAssetEvents, assetEventsLoading, lightboxShot, lightboxActualSize, shotBust, openLightbox,
      openCreateModal, openEditModal, saveTarget, testWebhook, testingFofa, fofaTestResult, testFofa, formatQuota, canStepAsset, stepAsset,
      testAI, testingAI, aiTestResult,
      eventSearch, eventTypeFilter, eventSeverityFilter, eventPage, eventTotalPages, filteredEvents, pagedEvents,
      eventViewMode, eventHideNoise, eventFoldBatch, eventQuickPreset, eventQuickStats, expandedEventBatches, eventTimelineGroups,
      setEventViewMode, applyEventPreset, toggleEventBatch, isBatchAllSelected, toggleBatchSelect,
      eventTypeMeta, parseEventDiff, eventDateParts, eventAssetTestStatus,
      eventServerTotal, eventsLoadingMore, resetEventFilters, loadEventsPage, openEventAsset, locateAssetInLedger, evUrl,
      selectedEventIds, allPageEventsSelected, toggleEventSelect, toggleSelectAllPageEvents,
      deleteEvent, deleteSelectedEvents, purgeNewAssetEvents,
      assetView, assetSearch, assetStatusFilter, assetServiceStateFilter, assetTagFilter, assetHideNoise, assetShowIgnored,
      assetStarOnly, assetCertExpiring, assetTestFilter, assetPage, assetPageSize, assetTotalPages, assetPageInput, jumpAssetPage,
      foldDuplicates, foldedSummary, isFoldExpanded, toggleFoldGroup, expandedFoldKeys,
      capturingShot, capturingAssetIds, filteredAssets, displayedAssets, pagedAssets, hasActiveAssetFilters, resetAssetFilters,
      selectedAssetPreset, applyAssetPreset, assetSortBy, assetSortDesc, toggleSort, sortIndicator, isCertUrgent, isSelected,
      selectedAssetIds, batchTestDraft, batchWorking, lastFocusedAssetId, toggleRowSelect, onAssetRowClick, onEdgeRowClick,
      isPageAllSelected, isEdgePageAllSelected, selectPageAssets, selectEdgePage, selectAllFiltered,
      applyBatchTestStatus, batchSetTestStatus, batchAddNotes, submitBatchNotes, batchSetStar, batchSetIgnore, exportSelectedCSV,
      batchNotesModalOpen, batchNotesDraft, batchNotesMode,
      watchlistRules, watchlistMatches, watchlistCounts, watchlistLoading, watchlistSelectedRuleId, watchlistCategoryFilter,
      watchlistOnlineOnly, watchlistHideIgnored, watchlistTestFilter, watchlistConfidenceFilter, watchlistShowSuppressed, watchlistSuppressedCount, wlEvidenceModalItem, watchlistQuery, watchlistProbeStatus,
      watchlistFormLintWarnings, wlConfidenceLabel, wlConfidenceBadge, suppressWatchlistHit,
      watchlistRuleModalOpen, watchlistEditingId, watchlistForm, watchlistCategories, filteredWatchlistRules,
      selectedWatchlistRule, watchlistTotalHits, watchlistMatchAssetIds, isWatchlistAllSelected,
      toggleWatchlistSelectAll, loadWatchlistRules, loadWatchlistScan, loadWatchlistAll, selectWatchlistRule,
      openCreateWatchlistRule, openEditWatchlistRule, saveWatchlistRule, toggleWatchlistRuleFlag, deleteWatchlistRule,
      watchlistViewMode, expandedWlSchools, toggleWlSchool, watchlistSchoolGroups, watchlistHitsForAsset,
      wlAdHocOpen, wlAdHocForm, wlAdHocMatches, wlAdHocLoading, runWatchlistAdHoc, saveAdHocAsRule,
      deleteWatchlistHit, exportWatchlistRulesJSON, importWatchlistRulesFile, resetBuiltinWatchlistRules, startWatchlistSuiteProbe,
      startWatchlistProbe, cancelWatchlistProbe, exportWatchlistCSV, wlSourceLabel, wlSourceBadge,
      briefingModalOpen, briefingLoading, briefingData, briefingError, openTargetBriefing, copyBriefing,
      graphModalOpen, graphLoading, graphError, graphData, graphViewMode, graphDepth, graphEdgeOnly, graphSelectedNode, graphRootParams, graphCanvasEl,
      openAssetGraph, loadAssetGraph, setGraphViewMode, openGraphNodeDetail, exportGraphPNG, closeAssetGraph,
      ipGroups, techGroups, groupSearch, groupPage, groupTotalPages, activeGroups, pagedGroups, groupExpandLimit,
      toggleGroupExpand, filterByGroup, openAssetByHost,
      edgeAssets, edgeCatFilter, edgeSearch, edgeTestFilter, edgeStateFilter, edgePage, edgeView, edgeOnlineOnly, edgeHideIgnored,
      edgeOnlyIgnored, ignoredEdgeCount, onEdgeHideIgnoredChange, onEdgeOnlyIgnoredChange,
      edgeStarOnly, edgeSortBy, edgePageSize, edgeTotalPages, edgeCategories, filteredEdgeAssets, pagedEdgeAssets,
      toggleEdgeSort, edgeSortIndicator,
      manualCatDraft, savingManualCat, reclassifying, saveManualCategory, ignoreSimilar, reclassifyAssets,
      globalQuery, globalResults, globalSearchOpen, globalSearching, globalActiveIndex, globalSearchInput, runGlobalSearch, onGlobalSearchKeydown, pickGlobalResult,
      testStatusMeta, setTestStatus,
      eduTargets, eduQuery, eduSuggestions, eduResolving, eduResolved, eduSelectedDomain, eduTypeFilter, eduTypeCards, filteredEduTargets, searchEduSchools, pickEduSuggestion, resolveEduSchool, createEduTarget,
      eduSubView, eduDirType, eduDirProvince, eduDirQuery, eduDirHasDomainOnly, eduDirPage, eduDirItems, eduDirTotal, eduDirLibraryAll, monitoredSchoolNames, loadEduDirectory,
      showEduImportModal, eduImportText, eduImporting, handleEduImportFile, submitEduImport,
      resetBaseline, cleanupOfflineAssets, cleanupDB, downloadBackup, toggleAutoRefresh, manualRefresh,
      dedupIPs, cleanTitle, copyText,
      mcpConfigJSON: JSON.stringify({ mcpServers: { 'zorvyn-monitor': { url: window.location.origin + '/mcp' } } }, null, 2),
      scanAllTargets, cancelScan, toggleStar, toggleIgnore, saveNotes, captureShot, exportCSV, exportHTMLReport,
      refreshAll, openAssetDetail, saveSettings, sendDigestNow, triggerScan, deleteTarget,
      formatEventSummary, formatShortTime, formatFullTime, badgeClass, statusClass
    };
  }
}).mount('#app');
