package scheduler

import (
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestR6ServiceFlapGuardHoldsOneRoundThenAccepts(t *testing.T) {
	s := &Scheduler{flapRounds: make(map[string]int)}
	prev := []model.Asset{{
		Host: "dss.example.edu.cn", Online: true, EffectiveOnline: true, Scheme: "http",
		StatusCode: 200, Title: "数据服务", ContentLength: 421, ServiceState: model.ServiceStateLive,
		IPs: "192.0.2.107", LastSeenAt: dbTestNow(),
	}}
	noisy := []model.Asset{{
		Host: "dss.example.edu.cn", Online: true, Scheme: "http", StatusCode: 488,
		Title: "访问出错 - 488", ServiceState: model.ServiceStateProxyDefault, ProxyDefault: true,
		IPs: "192.0.2.107",
	}}

	// Round 2: transient noisy response -> previous live state held, EffectiveOnline preserved.
	out1 := s.applyServiceFlapGuard(1, prev, cloneAssets(noisy))
	if len(out1) != 1 || out1[0].ServiceState != model.ServiceStateLive || !out1[0].EffectiveOnline || out1[0].StatusCode != 200 {
		t.Fatalf("round 2 transient flap should hold prior live state, got %+v", out1)
	}
	if out1[0].ProxyDefault {
		t.Fatalf("ProxyDefault must be cleared while holding prior good fingerprint")
	}

	// Simulate DB round-trip of held state feeding back as prev for Round 3.
	persisted1 := out1[0]
	out2 := s.applyServiceFlapGuard(1, []model.Asset{persisted1}, cloneAssets(noisy))
	if out2[0].ServiceState != model.ServiceStateProxyDefault || out2[0].StatusCode != 488 {
		t.Fatalf("2nd consecutive noisy round must accept persistent change, got %+v", out2)
	}

	// A recovery back to live resets the hold counter so a later isolated flap is held again.
	goodAgain := out1[0]
	goodAgain.ServiceState = model.ServiceStateLive
	out3 := s.applyServiceFlapGuard(1, []model.Asset{goodAgain}, cloneAssets(noisy))
	if out3[0].ServiceState != model.ServiceStateLive {
		t.Fatalf("isolated flap after recovery should be held again, got %+v", out3[0].ServiceState)
	}
}

func TestR6ServiceFlapGuardNeverMasksOfflineOrUnmanaged(t *testing.T) {
	s := &Scheduler{flapRounds: make(map[string]int)}
	prev := []model.Asset{{
		Host: "off.example.edu.cn", Online: true, EffectiveOnline: true, Scheme: "https",
		StatusCode: 200, Title: "门户", ServiceState: model.ServiceStateLive, IPs: "1.2.3.4",
	}}
	// Real offline probe (!Online) must NOT be masked by service flap guard (diff handles 2-miss debounce).
	offlineNow := []model.Asset{{
		Host: "off.example.edu.cn", Online: false, Scheme: "", StatusCode: 0, ServiceState: model.ServiceStateOffline, IPs: "1.2.3.4",
	}}
	out := s.applyServiceFlapGuard(1, prev, cloneAssets(offlineNow))
	if out[0].Online || out[0].StatusCode != 0 {
		t.Fatalf("offline probe must stay offline in flap guard: %+v", out[0])
	}
	// Brand-new untracked host must not be altered.
	newHost := []model.Asset{{
		Host: "brand.example.edu.cn", Online: true, StatusCode: 404, Title: "非法域名", ServiceState: model.ServiceStateUnconfigured,
	}}
	out2 := s.applyServiceFlapGuard(1, prev, newHost)
	if out2[0].StatusCode != 404 || out2[0].ServiceState != model.ServiceStateUnconfigured {
		t.Fatalf("untracked noisy host must not be rewritten: %+v", out2[0])
	}
}

func cloneAssets(in []model.Asset) []model.Asset {
	out := make([]model.Asset, len(in))
	copy(out, in)
	return out
}

func dbTestNow() time.Time { return time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC) }
