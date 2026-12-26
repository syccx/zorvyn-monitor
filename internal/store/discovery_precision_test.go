package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestSourcesUnionAndIPPersistence(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "src.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tg := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(tg); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r1 := []model.Asset{
		{TargetID: tg.ID, Host: "www.example.edu.cn", Online: true, StatusCode: 200, IPs: "1.2.3.4", Sources: "IP138,Subfinder-CLI"},
		{TargetID: tg.ID, Host: "app.example.edu.cn:8080", Online: true, StatusCode: 200, IPs: "1.2.3.5", Sources: "端口扫描"},
	}
	if err := st.SaveScanBatch(tg.ID, r1, nil, now); err != nil {
		t.Fatal(err)
	}
	// Round 2: Sources union with FOFA, and transient empty IPs must NOT wipe stored IPs
	r2 := []model.Asset{
		{TargetID: tg.ID, Host: "www.example.edu.cn", Online: true, StatusCode: 200, IPs: "1.2.3.4", Sources: "FOFA,IP138"},
		{TargetID: tg.ID, Host: "app.example.edu.cn:8080", Online: false, StatusCode: 0, IPs: "", Sources: "端口扫描"},
	}
	if err := st.SaveScanBatch(tg.ID, r2, nil, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	rows, err := st.GetAssetsByTarget(tg.ID)
	if err != nil || len(rows) != 2 {
		t.Fatalf("expected 2 rows, got %d err=%v", len(rows), err)
	}
	byHost := map[string]model.Asset{}
	for _, a := range rows {
		byHost[a.Host] = a
	}
	gotSrc := byHost["www.example.edu.cn"].Sources
	if gotSrc != "FOFA,IP138,Subfinder-CLI" {
		t.Fatalf("expected sorted union sources, got %q", gotSrc)
	}
	if ip := byHost["app.example.edu.cn:8080"].IPs; ip != "1.2.3.5" {
		t.Fatalf("transient empty IP must not wipe previous IPs, got %q", ip)
	}
}

func TestCleanupOrphanAssetsRemovesOnlyOrphans(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "orphan.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tg := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	_ = st.CreateTarget(tg)
	if err := st.UpsertAsset(&model.Asset{TargetID: tg.ID, Host: "www.example.edu.cn", Online: true}); err != nil {
		t.Fatal(err)
	}
	// Simulate legacy target_id=0 orphan row
	if _, err := st.wdb.Exec(`INSERT INTO assets (target_id, host, online, first_seen_at, last_seen_at) VALUES (0, 'legacy:8080', 1, ?, ?)`, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	n, err := st.CleanupOrphanAssets()
	if err != nil || n != 1 {
		t.Fatalf("expected 1 orphan deleted, got n=%d err=%v", n, err)
	}
	rows, _ := st.GetAssetsByTarget(tg.ID)
	if len(rows) != 1 || rows[0].Host != "www.example.edu.cn" {
		t.Fatalf("valid target asset must survive orphan cleanup: %+v", rows)
	}
}
