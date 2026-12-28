package store

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

func TestValidateRootDomain(t *testing.T) {
	valid := map[string]string{
		"Example.EDU.CN":    "example.edu.cn",
		" sub.example.org ": "sub.example.org",
		"foo-bar.cn.":       "foo-bar.cn",
		"a1-b2.com.cn":      "a1-b2.com.cn",
	}
	for in, want := range valid {
		got, err := ValidateRootDomain(in)
		if err != nil || got != want {
			t.Errorf("ValidateRootDomain(%q) = (%q, %v), want (%q, nil)", in, got, err, want)
		}
	}
	invalid := []string{
		"", "localhost", "127.0.0.1", "192.168.1.1", "::1",
		"https://example.edu.cn", "http://example.edu.cn/path", "example.edu.cn:8080",
		"example.edu.cn/path", "user@example.edu.cn", "-bad.com", "bad-.com", "a..com",
		"例子.cn", "a b.com", "*.example.com",
	}
	for _, in := range invalid {
		if got, err := ValidateRootDomain(in); err == nil {
			t.Errorf("ValidateRootDomain(%q) unexpectedly accepted %q", in, got)
		}
	}
}

func TestRedactAndMergePluginConfigSecrets(t *testing.T) {
	saved := plugin.Config{
		FofaKey:             "fofa-secret",
		HunterKey:           "",
		QuakeKey:            "quake-secret",
		AIAPIKey:            "ai-secret",
		DigestWebhookSecret: "hook-secret",
		WebhookMinSeverity:  "critical",
	}
	m := RedactPluginConfig(saved)
	for _, key := range []string{"fofa_key", "hunter_key", "quake_key", "ai_api_key", "digest_webhook_secret"} {
		if m[key] != "" {
			t.Fatalf("expected %s masked to empty string, got %v", key, m[key])
		}
	}
	if m["fofa_key_configured"] != true || m["hunter_key_configured"] != false || m["ai_api_key_configured"] != true {
		t.Fatalf("unexpected *_configured flags: %+v", m)
	}

	// Incoming form sends empty strings / placeholder for untouched secrets, new value for rotated one.
	incoming := plugin.Config{
		FofaKey:             MaskedSecretPlaceholder,
		QuakeKey:            "",
		AIAPIKey:            "  ",
		DigestWebhookSecret: "new-hook-secret",
		FofaURL:             "https://fofa.example",
	}
	MergePluginConfigSecrets(&saved, &incoming)
	if incoming.FofaKey != "fofa-secret" || incoming.QuakeKey != "quake-secret" || incoming.AIAPIKey != "ai-secret" {
		t.Fatalf("kept secrets were not preserved: %+v", incoming)
	}
	if incoming.DigestWebhookSecret != "new-hook-secret" {
		t.Fatalf("explicitly rotated secret should take effect, got %q", incoming.DigestWebhookSecret)
	}
}

func TestLastSeenAtSemanticsAndCleanup(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "lastseen.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}

	seen1 := time.Now().AddDate(0, 0, -10)
	resolvedNow := time.Now()
	initial := []model.Asset{
		{TargetID: target.ID, Host: "dead.example.edu.cn", Online: false, LastSeenAt: seen1, LastResolvedAt: &resolvedNow, StatusCode: 0},
		{TargetID: target.ID, Host: "live.example.edu.cn", Online: true, LastSeenAt: time.Now(), StatusCode: 200, Scheme: "https"},
		{TargetID: target.ID, Host: "starred-dead.example.edu.cn", Online: false, LastSeenAt: seen1, Starred: true},
		{TargetID: target.ID, Host: "wildcard-old.example.edu.cn", Online: true, StatusCode: 200, Scheme: "https", LastSeenAt: time.Now(), IsExternalVPN: true},
	}
	// First insert via SaveScanBatch: offline row with explicit old LastSeenAt is inserted.
	if err := st.SaveScanBatch(target.ID, initial, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Starred flag isn't in batch upsert; set via direct DB flag + ignored to verify protection.
	if _, err := st.wdb.Exec(`UPDATE assets SET starred = 1 WHERE host = 'starred-dead.example.edu.cn'`); err != nil {
		t.Fatal(err)
	}

	// Round 2: failed probe carries a fresh LastResolvedAt but still offline.
	// last_seen_at must NOT advance when online=0.
	r2 := []model.Asset{
		{TargetID: target.ID, Host: "dead.example.edu.cn", Online: false, LastSeenAt: time.Now(), LastResolvedAt: &resolvedNow},
	}
	if err := st.SaveScanBatch(target.ID, r2, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := st.GetAssetsByTarget(target.ID)
	if err != nil {
		t.Fatal(err)
	}
	byHost := map[string]model.Asset{}
	for _, r := range rows {
		byHost[r.Host] = r
	}
	dead := byHost["dead.example.edu.cn"]
	if time.Since(dead.LastSeenAt) < 9*24*time.Hour {
		t.Fatalf("last_seen_at advanced on failed probe: got %v", dead.LastSeenAt)
	}

	// Wildcard zone in batch: existing rows tagged service_state='wildcard', effective_online=0, is_external_vpn=0;
	// brand-new wildcard hosts are NOT inserted; wildcard rows never cleaned even if offline & old.
	if err := st.SaveScanBatch(target.ID, []model.Asset{
		{TargetID: target.ID, Host: "wildcard-old.example.edu.cn", WildcardZone: "example.edu.cn", Online: true, StatusCode: 200, IsExternalVPN: true, LastSeenAt: time.Now()},
		{TargetID: target.ID, Host: "brand-new-wild.example.edu.cn", WildcardZone: "example.edu.cn", Online: true, StatusCode: 200},
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.wdb.Exec(`UPDATE assets SET last_seen_at = ?, online = 0 WHERE host = 'wildcard-old.example.edu.cn'`, seen1); err != nil {
		t.Fatal(err)
	}

	removed, err := st.CleanupOfflineAssets(target.ID, 7)
	if err != nil {
		t.Fatal(err)
	}
	// dead.example.edu.cn last_seen 10d ago < 7d cutoff -> removed; starred stays; wildcard stays; online stays.
	if removed != 1 {
		t.Fatalf("expected exactly 1 removed offline asset, got %d", removed)
	}
	remaining, _ := st.GetAssetsByTarget(target.ID)
	remHosts := map[string]model.Asset{}
	for _, r := range remaining {
		remHosts[r.Host] = r
	}
	if _, ok := remHosts["dead.example.edu.cn"]; ok {
		t.Fatal("dead asset older than cutoff should have been cleaned")
	}
	if _, ok := remHosts["starred-dead.example.edu.cn"]; !ok {
		t.Fatal("starred offline asset must never be cleaned")
	}
	if _, ok := remHosts["brand-new-wild.example.edu.cn"]; ok {
		t.Fatal("brand-new wildcard host must not be inserted")
	}
	wc, ok := remHosts["wildcard-old.example.edu.cn"]
	if !ok {
		t.Fatal("wildcard asset must never be cleaned even when offline")
	}
	if wc.ServiceState != model.ServiceStateWildcard || wc.EffectiveOnline || wc.IsExternalVPN {
		t.Fatalf("wildcard row flags not normalized: %+v", wc)
	}
}

func TestOfflineClassificationKeepsStatusCode200Offline(t *testing.T) {
	prevSingle, prevBatch := edgeClassifier, edgeBatchClassifier
	defer func() {
		edgeClassifier, edgeBatchClassifier = prevSingle, prevBatch
	}()

	SetEdgeClassifier(func(a *model.Asset) {
		if !a.Online {
			a.ServiceState = model.ServiceStateOffline
		} else {
			a.ServiceState = model.ServiceStateLive
		}
		a.EffectiveOnline = a.Online && a.ServiceState == model.ServiceStateLive
	})
	SetEdgeBatchClassifier(func(list []model.Asset) {
		for i := range list {
			if !list[i].Online {
				list[i].ServiceState = model.ServiceStateOffline
				list[i].EffectiveOnline = false
			} else {
				list[i].ServiceState = model.ServiceStateLive
				list[i].EffectiveOnline = true
			}
		}
	})

	st, err := New(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}

	// Offline asset retaining last-known StatusCode=200 must stay offline and EffectiveOnline=false.
	batch := []model.Asset{{TargetID: target.ID, Host: "old200.example.edu.cn", Online: false, StatusCode: 200, Scheme: "https"}}
	if err := st.SaveScanBatch(target.ID, batch, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	rows, err := st.GetAssetsByTarget(target.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ServiceState != model.ServiceStateOffline || rows[0].EffectiveOnline {
		t.Fatalf("offline asset with stale status_code=200 misclassified: %+v", rows[0])
	}
}

func TestEventFilteringPaginationAndEscaping(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "ev.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t1 := &model.Target{Name: "t1", RootDomain: "t1.edu.cn", Enabled: true}
	t2 := &model.Target{Name: "t2", RootDomain: "t2.edu.cn", Enabled: true}
	if err := st.CreateTarget(t1); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTarget(t2); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	var evs []model.AssetEvent
	for i := 0; i < 30; i++ {
		sev := "info"
		et := model.EventNewAsset
		if i%3 == 0 {
			sev = "critical"
			et = model.EventAssetOffline
		}
		evs = append(evs, model.AssetEvent{
			TargetID: t1.ID, Host: "h" + string(rune('a'+i%26)) + ".t1.edu.cn",
			EventType: et, Severity: sev, Summary: "summary-100%-item", CreatedAt: now,
		})
	}
	// Special % and _ literal host event.
	evs = append(evs, model.AssetEvent{TargetID: t1.ID, Host: "a%b_x.t1.edu.cn", EventType: model.EventNewAsset, Severity: "warning", Summary: "literal wildcard chars", CreatedAt: now})
	evs = append(evs, model.AssetEvent{TargetID: t2.ID, Host: "other.t2.edu.cn", EventType: model.EventNewAsset, Severity: "critical", Summary: "other target", CreatedAt: now})
	if err := st.SaveScanBatch(t1.ID, nil, evs[:31], now); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanBatch(t2.ID, nil, evs[31:], now); err != nil {
		t.Fatal(err)
	}

	// Filter by target + severity.
	page1, total, err := st.ListEventsPage(EventFilter{TargetID: t1.ID, Severity: "critical"}, 0, 5)
	if err != nil || total != 10 || len(page1) != 5 {
		t.Fatalf("critical page1 got len=%d total=%d err=%v, want 5/10", len(page1), total, err)
	}
	// IDs strictly descending and unique across pages.
	page2, total2, err := st.ListEventsPage(EventFilter{TargetID: t1.ID, Severity: "critical"}, 5, 5)
	if err != nil || total2 != 10 || len(page2) != 5 {
		t.Fatalf("critical page2 mismatch: %d/%d", len(page2), total2)
	}
	if page1[4].ID <= page2[0].ID {
		t.Fatalf("page ordering not DESC by id: %d vs %d", page1[4].ID, page2[0].ID)
	}

	// Event type filter.
	_, totalOff, err := st.ListEventsPage(EventFilter{TargetID: t1.ID, EventType: string(model.EventAssetOffline)}, 0, 10)
	if err != nil || totalOff != 10 {
		t.Fatalf("EventAssetOffline total = %d, want 10", totalOff)
	}

	// Literal '%' query must NOT act as a wildcard matching all summaries.
	likeAll, _, err := st.ListEventsFiltered(EventFilter{TargetID: t1.ID, Query: "summary-100%-item", Limit: 100})
	if err != nil || len(likeAll) != 30 {
		t.Fatalf("expected 30 matches for summary-100%%-item, got %d (err=%v)", len(likeAll), err)
	}
	pctOnly, _, err := st.ListEventsFiltered(EventFilter{TargetID: t1.ID, Query: "%", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(pctOnly) != 31 {
		t.Fatalf("query '%%' returned %d rows, expected 31 (only literal %% rows), indicating unescaped wildcard", len(pctOnly))
	}

	// Keyset cursor (BeforeID) consistency.
	all, totalAll, err := st.ListEventsFiltered(EventFilter{TargetID: t1.ID, Limit: 100})
	if err != nil || totalAll != 31 || len(all) != 31 {
		t.Fatalf("expected all 31 target t1 events, got %d/%d", len(all), totalAll)
	}
	next, totalNext, err := st.ListEventsFiltered(EventFilter{TargetID: t1.ID, Limit: 100, BeforeID: all[9].ID})
	if err != nil || totalNext != 31 || len(next) != 21 {
		t.Fatalf("BeforeID keyset expected 21 remaining, got %d (err=%v)", len(next), err)
	}
	for _, e := range next {
		if e.ID >= all[9].ID {
			t.Fatalf("keyset returned id %d >= cursor %d", e.ID, all[9].ID)
		}
	}
}

func TestConcurrentReadsDuringWritesOnFileDB(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "rw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	// Readers hammer stats + assets while a writer runs transactions.
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-done:
					return
				default:
					if _, err := st.GetStats(); err != nil {
						select {
						case errs <- err:
						default:
						}
						return
					}
					if _, err := st.ListTargets(); err != nil {
						select {
						case errs <- err:
						default:
						}
						return
					}
				}
			}
		}()
	}
	for round := 0; round < 20; round++ {
		batch := make([]model.Asset, 10)
		for j := range batch {
			batch[j] = model.Asset{TargetID: target.ID, Host: string(rune('a'+j)) + ".example.edu.cn", Online: true, StatusCode: 200, LastSeenAt: time.Now()}
		}
		if err := st.SaveScanBatch(target.ID, batch, nil, time.Now()); err != nil {
			t.Errorf("writer SaveScanBatch failed: %v", err)
			break
		}
	}
	close(done)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent reader error: %v", err)
	}
}

func TestGlobalSearchFTS5AndShortQuery(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "fts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	target := &model.Target{Name: "测试高校", RootDomain: "ftstest.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}
	assets := []model.Asset{
		{TargetID: target.ID, Host: "jwxt.ftstest.edu.cn", Title: "教务管理系统", IPs: "203.0.113.55", Online: true, StatusCode: 200},
		{TargetID: target.ID, Host: "oa.ftstest.edu.cn", Title: "协同办公平台", IPs: "203.0.113.56", Online: true, StatusCode: 200},
		{TargetID: target.ID, Host: "pct_test.ftstest.edu.cn", Title: "100%测试站点", IPs: "203.0.113.57", Online: true, StatusCode: 200},
	}
	if err := st.SaveScanBatch(target.ID, assets, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	list, err := st.GetAssetsByTarget(target.ID)
	if err != nil {
		t.Fatal(err)
	}
	var oaID int64
	for _, a := range list {
		if a.Host == "oa.ftstest.edu.cn" {
			oaID = a.ID
		}
	}
	if err := st.UpdateAssetNotes(oaID, "已复测无弱口令"); err != nil {
		t.Fatal(err)
	}

	// >=3 char queries (uses FTS5 trigram when supported).
	resHost, err := st.GlobalSearchAssets("jwxt.fts", 10)
	if err != nil || len(resHost) != 1 || resHost[0].Host != "jwxt.ftstest.edu.cn" {
		t.Fatalf("host search = %+v, err=%v", resHost, err)
	}
	resNotes, err := st.GlobalSearchAssets("无弱口令", 10)
	if err != nil || len(resNotes) != 1 || resNotes[0].Host != "oa.ftstest.edu.cn" {
		t.Fatalf("notes search = %+v, err=%v", resNotes, err)
	}

	// <3 char query falls back to escaped LIKE.
	resShort, err := st.GlobalSearchAssets("oa", 10)
	if err != nil || len(resShort) != 1 || resShort[0].Host != "oa.ftstest.edu.cn" {
		t.Fatalf("short query search = %+v, err=%v", resShort, err)
	}

	// Special LIKE wildcard characters should match literally, not match everything.
	resPct, err := st.GlobalSearchAssets("%", 10)
	if err != nil || len(resPct) != 1 || resPct[0].Host != "pct_test.ftstest.edu.cn" {
		t.Fatalf("percent literal search = %+v, err=%v", resPct, err)
	}
}

func TestMarkHostsRetest(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "retest.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "retest.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanBatch(target.ID, []model.Asset{
		{TargetID: target.ID, Host: "safe.retest.edu.cn", Online: true, StatusCode: 200},
		{TargetID: target.ID, Host: "vuln.retest.edu.cn", Online: true, StatusCode: 200},
		{TargetID: target.ID, Host: "none.retest.edu.cn", Online: true, StatusCode: 200},
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	list, err := st.GetAssetsByTarget(target.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		switch a.Host {
		case "safe.retest.edu.cn":
			_ = st.UpdateAssetTestStatus(a.ID, "tested_safe", nil)
		case "vuln.retest.edu.cn":
			_ = st.UpdateAssetTestStatus(a.ID, "tested_vuln", nil)
		}
	}
	flipped, err := st.MarkHostsRetest(target.ID, []string{"safe.retest.edu.cn", "vuln.retest.edu.cn", "none.retest.edu.cn"})
	if err != nil || flipped != 1 {
		t.Fatalf("MarkHostsRetest flipped=%d err=%v, want 1", flipped, err)
	}
	after, _ := st.GetAssetsByTarget(target.ID)
	statusByHost := map[string]string{}
	for _, a := range after {
		statusByHost[a.Host] = a.TestStatus
	}
	if statusByHost["safe.retest.edu.cn"] != "retest" || statusByHost["vuln.retest.edu.cn"] != "tested_vuln" || statusByHost["none.retest.edu.cn"] != "" {
		t.Fatalf("unexpected statuses after MarkHostsRetest: %+v", statusByHost)
	}
}

func TestBatchUpdateAssetsAndHotBackup(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "batch.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "batch.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveScanBatch(target.ID, []model.Asset{
		{TargetID: target.ID, Host: "a.batch.edu.cn", Online: true, StatusCode: 200, ServiceState: model.ServiceStateLive, EffectiveOnline: true},
		{TargetID: target.ID, Host: "b.batch.edu.cn", Online: true, StatusCode: 200, ServiceState: model.ServiceStateLive, EffectiveOnline: true},
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	list, _ := st.GetAssetsByTarget(target.ID)
	ids := []int64{list[0].ID, list[1].ID, list[0].ID}

	safe := "tested_safe"
	note1 := "第一轮备注"
	star := true
	ign := true
	n, err := st.BatchUpdateAssets(ids, BatchAssetUpdate{TestStatus: &safe, Notes: &note1, NotesMode: "replace", Starred: &star, Ignored: &ign})
	if err != nil || n != 2 {
		t.Fatalf("BatchUpdateAssets replace got n=%d err=%v", n, err)
	}
	note2 := "追加复测"
	_, err = st.BatchUpdateAssets([]int64{list[0].ID}, BatchAssetUpdate{Notes: &note2, NotesMode: "append"})
	if err != nil {
		t.Fatal(err)
	}
	ignOff := false
	_, err = st.BatchUpdateAssets([]int64{list[0].ID}, BatchAssetUpdate{Ignored: &ignOff})
	if err != nil {
		t.Fatal(err)
	}
	after, _ := st.GetAssetsByTarget(target.ID)
	byHost := map[string]model.Asset{}
	for _, a := range after {
		byHost[a.Host] = a
	}
	aRow := byHost["a.batch.edu.cn"]
	bRow := byHost["b.batch.edu.cn"]
	if aRow.Notes != "第一轮备注\n追加复测" || !aRow.Starred || aRow.Ignored || !aRow.EffectiveOnline || aRow.TestStatus != "tested_safe" {
		t.Fatalf("unexpected row a: %+v", aRow)
	}
	if !bRow.Ignored || bRow.EffectiveOnline {
		t.Fatalf("row b should stay ignored with effective_online=false: %+v", bRow)
	}
	_, err = st.BatchUpdateAssets([]int64{list[0].ID}, BatchAssetUpdate{NotesMode: "clear"})
	if err != nil {
		t.Fatal(err)
	}
	after2, _ := st.GetAssetsByTarget(target.ID)
	for _, a := range after2 {
		if a.Host == "a.batch.edu.cn" && a.Notes != "" {
			t.Fatalf("expected notes cleared, got %q", a.Notes)
		}
	}

	backupPath := filepath.Join(t.TempDir(), "hot-backup.db")
	if err := st.ExportHotBackup(backupPath); err != nil {
		t.Fatalf("ExportHotBackup failed: %v", err)
	}
	data, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup failed: %v", err)
	}
	const sqliteHeader = "SQLite format 3\x00"
	if len(data) < len(sqliteHeader) || string(data[:len(sqliteHeader)]) != sqliteHeader {
		t.Fatalf("backup file missing SQLite header")
	}
}

func TestPivotPrevScreenshotOperatorAndGroup(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "pivot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	t1 := &model.Target{Name: "甲校", RootDomain: "alpha.edu.cn", GroupName: "重点组", Enabled: true}
	t2 := &model.Target{Name: "乙校", RootDomain: "beta.edu.cn", GroupName: "重点组", Enabled: true}
	if err := st.CreateTarget(t1); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateTarget(t2); err != nil {
		t.Fatal(err)
	}
	gotT1, _ := st.GetTarget(t1.ID)
	if gotT1.GroupName != "重点组" {
		t.Fatalf("GroupName not persisted: %+v", gotT1)
	}
	_ = st.SaveScanBatch(t1.ID, []model.Asset{
		{TargetID: t1.ID, Host: "a.alpha.edu.cn", IPs: "203.0.113.5", FaviconHash: "-777666", Online: true, EffectiveOnline: true, ServiceState: model.ServiceStateLive, PageClues: "api: /api/v1/login"},
	}, nil, time.Now())
	_ = st.SaveScanBatch(t2.ID, []model.Asset{
		{TargetID: t2.ID, Host: "b.beta.edu.cn", IPs: "203.0.113.5", FaviconHash: "-777666", Online: true, EffectiveOnline: true, ServiceState: model.ServiceStateLive},
	}, nil, time.Now())

	pivoted, names, err := st.PivotAssets("favicon", "-777666", 20)
	if err != nil || len(pivoted) != 2 || names[t1.ID] != "甲校" || names[t2.ID] != "乙校" {
		t.Fatalf("PivotAssets favicon failed: len=%d names=%+v err=%v", len(pivoted), names, err)
	}
	if pivoted[0].PageClues != "api: /api/v1/login" && pivoted[1].PageClues != "api: /api/v1/login" {
		t.Fatalf("PageClues not persisted: %+v", pivoted)
	}

	aid := pivoted[0].ID
	_ = st.UpdateAssetScreenshot(aid, "/screenshots/old.jpg")
	_ = st.UpdateAssetScreenshot(aid, "/screenshots/new.jpg")
	st.SetAssetUpdatedBy(aid, "syccx")
	aAfter, _ := st.GetAssetByID(aid)
	if aAfter.Screenshot != "/screenshots/new.jpg" || aAfter.PrevScreenshot != "/screenshots/old.jpg" || aAfter.UpdatedBy != "syccx" {
		t.Fatalf("unexpected screenshot/operator state: %+v", aAfter)
	}
}
