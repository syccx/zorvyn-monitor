package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
	"zorvyn-monitor/internal/store"
)

func TestTriggerScanDuplicateAndShutdownWaits(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "sched.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	// Non-existent target id: runTargetReserved exits almost immediately, which is fine for
	// testing the reservation gate under concurrent TriggerScan calls.
	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}

	sched := New(st, collector.New(2))
	ctx, cancel := context.WithCancel(context.Background())
	sched.Start(ctx)

	// Hold the target slot manually to simulate an in-flight scan deterministically.
	sched.mu.Lock()
	sched.running[target.ID] = true
	sched.mu.Unlock()

	if err := sched.TriggerScan(target.ID); err != ErrScanAlreadyRunning {
		t.Fatalf("TriggerScan while running = %v, want ErrScanAlreadyRunning", err)
	}
	if err := sched.RunTarget(ctx, target.ID); err != ErrScanAlreadyRunning {
		t.Fatalf("RunTarget while running = %v, want ErrScanAlreadyRunning", err)
	}
	sched.mu.Lock()
	delete(sched.running, target.ID)
	sched.mu.Unlock()

	// Concurrent burst on the same target: exactly one caller wins reservation while blocked.
	// Use a slow DNS resolver domain? Simpler: race 32 callers and count winners vs ErrScanAlreadyRunning;
	// at least 1 must succeed (or if scan finishes ultra fast, each success must not overlap via IsRunning check).
	var okCount atomic.Int32
	var dupCount atomic.Int32
	var unexpected []error
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := sched.TriggerScan(target.ID)
			switch err {
			case nil:
				okCount.Add(1)
			case ErrScanAlreadyRunning:
				dupCount.Add(1)
			default:
				mu.Lock()
				unexpected = append(unexpected, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	sched.Shutdown(5 * time.Second)
	if len(unexpected) > 0 {
		t.Fatalf("unexpected TriggerScan errors: %v", unexpected)
	}
	if okCount.Load() == 0 || okCount.Load()+dupCount.Load() != 32 {
		t.Fatalf("expected some successes and rest ErrScanAlreadyRunning, got ok=%d dup=%d", okCount.Load(), dupCount.Load())
	}
	cancel()
	sched.Shutdown(5 * time.Second)
	if sched.RunningCount() != 0 {
		t.Fatalf("expected RunningCount()==0 after Shutdown, got %d", sched.RunningCount())
	}
}

func TestDailyDigestDatePersistedAcrossRestart(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "digest_persist.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var pushes atomic.Int32
	hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pushes.Add(1)
		_, _ = w.Write([]byte(`{"errcode":0}`))
	}))
	defer hookSrv.Close()

	hour := time.Now().Hour()
	cfg := plugin.Config{DigestWebhookURL: hookSrv.URL, DailyDigestHour: hour}
	if err := st.SavePluginConfig(cfg); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Simulate an earlier successful send today having persisted the date in settings.
	today := time.Now().Format("2006-01-02")
	if err := st.SetSetting("last_daily_digest_date", today); err != nil {
		t.Fatal(err)
	}

	// Fresh Scheduler instance (simulating process restart) seeds lastDigestDate from DB.
	sched1 := New(st, collector.New(2))
	sched1.checkDailyDigest(ctx)
	sched1.Shutdown(3 * time.Second)
	time.Sleep(100 * time.Millisecond)
	if got := pushes.Load(); got != 0 {
		t.Fatalf("fresh scheduler re-sent digest after restart on same day: %d pushes", got)
	}

	// Clear the date (or use different hour context is not mockable) -> checkDailyDigest triggers one push and persists date.
	if err := st.SetSetting("last_daily_digest_date", "2000-01-01"); err != nil {
		t.Fatal(err)
	}
	sched2 := New(st, collector.New(2))
	sched2.checkDailyDigest(ctx)
	sched2.Shutdown(5 * time.Second)
	if got := pushes.Load(); got != 1 {
		t.Fatalf("expected exactly 1 digest push when date marker is stale, got %d", got)
	}
	if got := st.GetSetting("last_daily_digest_date"); got != today {
		t.Fatalf("last_daily_digest_date not persisted to settings: got %q, want %q", got, today)
	}
}

func TestCancelTargetAndSaveScanBatchDeletedTarget(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "cancel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	sched := New(st, collector.New(2))
	// Fill scan semaphore so a new target scan stays queued waiting for a slot.
	for i := 0; i < cap(sched.scanSem); i++ {
		sched.scanSem <- struct{}{}
	}
	defer func() {
		for i := 0; i < cap(sched.scanSem); i++ {
			<-sched.scanSem
		}
	}()

	target := &model.Target{Name: "queued", RootDomain: "queued.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}

	errCh := make(chan error, 1)
	sched.mu.Lock()
	sched.running[target.ID] = true
	sched.mu.Unlock()
	go func() {
		errCh <- sched.runTargetReserved(context.Background(), target.ID)
	}()

	// Wait until queued cancel func is registered.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sched.mu.Lock()
		_, hasCancel := sched.cancels[target.ID]
		sched.mu.Unlock()
		if hasCancel {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	sched.CancelTarget(target.ID)

	select {
	case err := <-errCh:
		if err != context.Canceled {
			t.Fatalf("CancelTarget on queued scan returned %v, want context.Canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("queued scan did not exit after CancelTarget")
	}

	// SaveScanBatch must refuse to write orphaned rows for a deleted target.
	if err := st.DeleteTarget(target.ID); err != nil {
		t.Fatal(err)
	}
	err = st.SaveScanBatch(target.ID, []model.Asset{
		{TargetID: target.ID, Host: "ghost.queued.edu.cn", Online: true, StatusCode: 200},
	}, nil, time.Now())
	if err != store.ErrTargetNotFound {
		t.Fatalf("SaveScanBatch for deleted target = %v, want ErrTargetNotFound", err)
	}
}

func TestLastScansPersistedAndPurgeTargetState(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "persist_scans.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.SetSetting(recentScansDBKey, `[{"target_id":7,"root_domain":"demo.edu.cn","hosts_found":42,"events_count":3,"finished_at":"12:00:00"}]`); err != nil {
		t.Fatal(err)
	}
	sched := New(st, collector.New(2))
	scans := sched.RecentScans()
	if len(scans) != 1 || scans[0].RootDomain != "demo.edu.cn" || scans[0].HostsFound != 42 {
		t.Fatalf("expected hydrated recent scan, got %+v", scans)
	}

	sched.mu.Lock()
	sched.flapRounds["7|a.demo.edu.cn"] = 1
	sched.flapRounds["8|b.other.edu.cn"] = 1
	sched.mu.Unlock()
	sched.PurgeTargetState(7)
	sched.mu.Lock()
	_, has7 := sched.flapRounds["7|a.demo.edu.cn"]
	_, has8 := sched.flapRounds["8|b.other.edu.cn"]
	sched.mu.Unlock()
	if has7 || !has8 {
		t.Fatalf("PurgeTargetState failed: has7=%v has8=%v", has7, has8)
	}
}

func TestEvaluateWatchlistForScanDedup(t *testing.T) {
	st, err := store.New(filepath.Join(t.TempDir(), "wl_sched.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "wlsched.edu.cn", Enabled: true}
	if err := st.CreateTarget(target); err != nil {
		t.Fatal(err)
	}
	sched := New(st, collector.New(2))
	assets := []model.Asset{
		{TargetID: target.ID, Host: "nacos.wlsched.edu.cn:8848", Online: true, EffectiveOnline: true, Title: "Nacos", TechStack: "Nacos"},
	}

	evs1, hits1 := sched.evaluateWatchlistForScan(target.ID, assets)
	if len(evs1) == 0 || len(hits1) == 0 {
		t.Fatalf("expected WATCHLIST_MATCH on first sighting, got evs=%d hits=%d", len(evs1), len(hits1))
	}
	if evs1[0].EventType != model.EventWatchlistMatch {
		t.Fatalf("unexpected event type: %s", evs1[0].EventType)
	}
	if err := st.UpsertWatchlistHits(hits1); err != nil {
		t.Fatal(err)
	}

	// Second scan must not emit duplicate WATCHLIST_MATCH alert for the same (rule, target, host).
	evs2, _ := sched.evaluateWatchlistForScan(target.ID, assets)
	if len(evs2) != 0 {
		t.Fatalf("expected 0 duplicate WATCHLIST_MATCH events on second scan, got %d", len(evs2))
	}
}

func TestIsInQuietHours(t *testing.T) {
	overnight := plugin.Config{QuietHoursStart: 23, QuietHoursEnd: 8}
	if !isInQuietHours(overnight, time.Date(2026, 12, 28, 23, 30, 0, 0, time.Local)) {
		t.Fatalf("23:30 should be in quiet hours 23..8")
	}
	if !isInQuietHours(overnight, time.Date(2026, 12, 28, 3, 0, 0, 0, time.Local)) {
		t.Fatalf("03:00 should be in quiet hours 23..8")
	}
	if isInQuietHours(overnight, time.Date(2026, 12, 28, 10, 0, 0, 0, time.Local)) {
		t.Fatalf("10:00 should not be in quiet hours 23..8")
	}
	off := plugin.Config{QuietHoursStart: -1, QuietHoursEnd: 8}
	if isInQuietHours(off, time.Date(2026, 12, 28, 2, 0, 0, 0, time.Local)) {
		t.Fatalf("disabled quiet hours must return false")
	}
}
