package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestWatchlistRulesAndScreening(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wl.db")
	st, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	rules, err := st.ListWatchlistRules()
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) < 12 {
		t.Fatalf("expected >=12 builtin watchlist rules, got %d", len(rules))
	}

	// Idempotent re-migration should preserve rule count and edits.
	first := rules[0]
	first.Description = "custom-desc"
	if err := st.UpdateWatchlistRule(&first); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	st2, err := New(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()

	rules2, _ := st2.ListWatchlistRules()
	if len(rules2) != len(rules) {
		t.Fatalf("re-migration duplicated builtin rules: %d vs %d", len(rules2), len(rules))
	}
	gotFirst, err := st2.GetWatchlistRule(first.ID)
	if err != nil || gotFirst.Description != "custom-desc" {
		t.Fatalf("builtin rule edit lost on re-migrate: %+v err=%v", gotFirst, err)
	}

	// Custom rule CRUD + EvaluateWatchlistRule any vs all.
	custom := &model.WatchlistRule{
		Name:          "测试自定义规则",
		Category:      "自定义",
		Severity:      "critical",
		Enabled:       true,
		AlertOnMatch:  true,
		MatchMode:     "all",
		TechKeywords:  "Spring-Boot",
		FaviconHashes: "-999888",
		Ports:         "8848",
	}
	if err := st2.CreateWatchlistRule(custom); err != nil {
		t.Fatal(err)
	}
	aMiss := model.Asset{Host: "a.demo.edu.cn:8848", TechStack: "Spring-Boot", FaviconHash: "111"}
	if ok, _ := EvaluateWatchlistRule(*custom, aMiss); ok {
		t.Fatalf("match_mode=all should not match when favicon differs")
	}
	aHit := model.Asset{Host: "b.demo.edu.cn:8848", TechStack: "Spring-Boot,Nginx", FaviconHash: "-999888"}
	if ok, ev := EvaluateWatchlistRule(*custom, aHit); !ok || ev == "" {
		t.Fatalf("match_mode=all expected hit with evidence, got ok=%v ev=%q", ok, ev)
	}

	// ScreenWatchlist merges passive and active probe hits + DeleteTarget cleans up hits.
	tgt := &model.Target{Name: "测试大学", RootDomain: "wltest.edu.cn", Enabled: true}
	if err := st2.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}
	if err := st2.SaveScanBatch(tgt.ID, []model.Asset{
		{TargetID: tgt.ID, Host: "b.wltest.edu.cn:8848", Scheme: "http", Online: true, StatusCode: 200, ServiceState: model.ServiceStateLive, EffectiveOnline: true, TechStack: "Spring-Boot", FaviconHash: "-999888"},
		{TargetID: tgt.ID, Host: "c.wltest.edu.cn", Scheme: "https", Online: true, StatusCode: 200, ServiceState: model.ServiceStateLive, EffectiveOnline: true, Title: "普通主页"},
	}, nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := st2.UpsertWatchlistHits([]WatchlistHitRecord{
		{RuleID: custom.ID, TargetID: tgt.ID, Host: "b.wltest.edu.cn:8848", MatchSource: "probe", Evidence: "路径 /nacos/ [200]"},
		{RuleID: custom.ID, TargetID: tgt.ID, Host: "c.wltest.edu.cn", MatchSource: "probe", Evidence: "路径 /custom [200]"},
	}); err != nil {
		t.Fatal(err)
	}
	matches, counts, err := st2.ScreenWatchlist(custom.ID, tgt.ID, true, true, "all", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 2 || counts[custom.ID] != 2 {
		t.Fatalf("expected 2 merged matches, got len=%d count=%d", len(matches), counts[custom.ID])
	}
	srcByHost := map[string]string{}
	for _, m := range matches {
		srcByHost[m.Asset.Host] = m.MatchSource
	}
	if srcByHost["b.wltest.edu.cn:8848"] != "both" || srcByHost["c.wltest.edu.cn"] != "probe" {
		t.Fatalf("unexpected match sources: %+v", srcByHost)
	}

	if err := st2.DeleteTarget(tgt.ID); err != nil {
		t.Fatal(err)
	}
	hitsAfter, _ := st2.ListWatchlistHits(0, tgt.ID)
	if len(hitsAfter) != 0 {
		t.Fatalf("expected watchlist_hits cleaned on DeleteTarget, got %d", len(hitsAfter))
	}

	// V2 checks: exclude_keywords, ad-hoc screening, import/export, reset builtin, single-hit delete.
	custom.ExcludeKeywords = "维护中"
	if ok, _ := EvaluateWatchlistRule(*custom, model.Asset{Host: "b.demo.edu.cn:8848", Title: "系统维护中", TechStack: "Spring-Boot,Nginx", FaviconHash: "-999888"}); ok {
		t.Fatalf("expected exclude_keywords to suppress match")
	}
	added, updated, err := st2.ImportWatchlistRules([]model.WatchlistRule{
		{Name: "测试自定义规则", Severity: "info", Enabled: true, TechKeywords: "spring"},
		{Name: "导入的新规则", Severity: "warning", Enabled: true, TitleKeywords: "测试导入"},
	})
	if err != nil || added != 1 || updated != 1 {
		t.Fatalf("ImportWatchlistRules got added=%d updated=%d err=%v", added, updated, err)
	}
	if _, err := st2.ResetBuiltinWatchlistRules(); err != nil {
		t.Fatalf("ResetBuiltinWatchlistRules failed: %v", err)
	}
	gotReset, _ := st2.GetWatchlistRule(first.ID)
	if gotReset.Description == "custom-desc" {
		t.Fatalf("expected builtin rule description restored to default")
	}
	if err := st2.DeleteWatchlistRule(custom.ID); err != nil {
		t.Fatal(err)
	}
}
