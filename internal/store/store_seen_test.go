package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestSeenHostsLifecycle(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "seen.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tg := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(tg); err != nil {
		t.Fatal(err)
	}
	tg2 := &model.Target{Name: "t2", RootDomain: "other.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(tg2); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 26, 8, 30, 0, 123456789, time.FixedZone("CST", 8*3600))
	if err := st.MarkHostsSeen(tg.ID, []string{"a.example.edu.cn", "b.example.edu.cn:8080", "a.example.edu.cn", ""}, now); err != nil {
		t.Fatal(err)
	}
	got, err := st.GetSeenHosts(tg.ID)
	if err != nil || len(got) != 2 || !got["a.example.edu.cn"] || !got["b.example.edu.cn:8080"] {
		t.Fatalf("unexpected seen hosts: %v err=%v", got, err)
	}
	// Verify canonical dbTime UTC string format (CAST AS TEXT bypasses DATETIME time.Time parsing)
	var raw string
	if err := st.db.QueryRow(`SELECT CAST(first_seen_at AS TEXT) FROM seen_hosts WHERE target_id = ? AND host = ?`, tg.ID, "a.example.edu.cn").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != dbTime(now) {
		t.Fatalf("expected dbTime format %q, got %q", dbTime(now), raw)
	}

	// Marking again with a later timestamp must not overwrite first_seen_at
	if err := st.MarkHostsSeen(tg.ID, []string{"a.example.edu.cn", "c.example.edu.cn"}, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.db.QueryRow(`SELECT CAST(first_seen_at AS TEXT) FROM seen_hosts WHERE target_id = ? AND host = ?`, tg.ID, "a.example.edu.cn").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if raw != dbTime(now) {
		t.Fatalf("first_seen_at should be immutable, got %q", raw)
	}

	// Orphan cleanup removes seen_hosts of non-existent targets only
	if _, err := st.wdb.Exec(`INSERT INTO seen_hosts (target_id, host, first_seen_at) VALUES (0, 'orphan:8080', ?)`, dbTime(now)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CleanupOrphanAssets(); err != nil {
		t.Fatal(err)
	}
	got, _ = st.GetSeenHosts(tg.ID)
	if len(got) != 3 {
		t.Fatalf("valid target seen_hosts must survive orphan cleanup, got %v", got)
	}
	var orphanCount int
	_ = st.db.QueryRow(`SELECT COUNT(1) FROM seen_hosts WHERE target_id = 0`).Scan(&orphanCount)
	if orphanCount != 0 {
		t.Fatalf("expected orphan seen_hosts cleaned, got %d", orphanCount)
	}

	// ResetTargetBaseline clears seen_hosts
	if _, err := st.ResetTargetBaseline(tg.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetSeenHosts(tg.ID); len(got) != 0 {
		t.Fatalf("expected seen_hosts cleared on baseline reset, got %v", got)
	}

	// DeleteTarget cleans up seen_hosts
	_ = st.MarkHostsSeen(tg2.ID, []string{"x.other.edu.cn"}, time.Now())
	if err := st.DeleteTarget(tg2.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetSeenHosts(tg2.ID); len(got) != 0 {
		t.Fatalf("expected seen_hosts cleared on DeleteTarget, got %v", got)
	}
}
