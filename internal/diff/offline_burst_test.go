package diff

import (
	"fmt"
	"strings"
	"testing"

	"zorvyn-monitor/internal/model"
)

// TestOfflineBurstCollapsesIntoAggregateEvent verifies that a large simultaneous
// offline transition (typical symptom of one unreachable authoritative DNS server)
// is reported as ONE aggregate notice instead of flooding the change timeline.
func TestOfflineBurstCollapsesIntoAggregateEvent(t *testing.T) {
	const n = 25
	prev := make([]model.Asset, 0, n)
	curr := make([]model.Asset, 0, n)
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("h%02d.example.edu.cn", i)
		prev = append(prev, model.Asset{Host: host, Online: true, StatusCode: 200, Title: "ok", IPs: "1.2.3.4", MissCount: 1})
		curr = append(curr, model.Asset{Host: host, Online: false, MissCount: 0})
	}
	events := Compare(1, prev, curr)
	if len(events) != 1 {
		t.Fatalf("expected exactly 1 aggregate event, got %d: %+v", len(events), events)
	}
	ev := events[0]
	if ev.EventType != model.EventAssetOffline {
		t.Fatalf("expected ASSET_OFFLINE, got %s", ev.EventType)
	}
	if !strings.Contains(ev.Summary, "疑似权威 DNS") {
		t.Fatalf("aggregate event must explain the DNS hypothesis, got %q", ev.Summary)
	}
	if ev.Host == "" {
		t.Fatalf("aggregate event needs a host marker")
	}
}

// TestSmallOfflineBurstKeepsPerAssetEvents ensures normal-sized outages still produce
// individual alerts (the anti-noise guard must not silence genuine findings).
func TestSmallOfflineBurstKeepsPerAssetEvents(t *testing.T) {
	const n = 4
	prev := make([]model.Asset, 0, n)
	curr := make([]model.Asset, 0, n)
	for i := 0; i < n; i++ {
		host := fmt.Sprintf("s%02d.example.edu.cn", i)
		prev = append(prev, model.Asset{Host: host, Online: true, StatusCode: 200, Title: "ok", IPs: "1.2.3.4", MissCount: 1})
		curr = append(curr, model.Asset{Host: host, Online: false, MissCount: 0})
	}
	events := Compare(1, prev, curr)
	if len(events) != n {
		t.Fatalf("expected %d individual offline events, got %d", n, len(events))
	}
	for _, ev := range events {
		if ev.Host == "(本轮批量不可达)" {
			t.Fatalf("small burst must not be aggregated")
		}
	}
}

// TestDNSUncertainNeverEmitsOffline proves that a transient resolver failure keeps the
// previous online state and never produces an offline alert.
// TestConfirmedOfflineKeepsLastKnownFingerprint verifies that a confirmed
// offline asset still shows what it used to run (status code / title) instead
// of an empty "0 / " row.
func TestConfirmedOfflineKeepsLastKnownFingerprint(t *testing.T) {
	prev := []model.Asset{{
		Host: "baolei.example.edu.cn", Scheme: "https", Online: true,
		StatusCode: 200, Title: "NSFOCUS OSMS", Server: "nginx", IPs: "203.0.96.28",
	}}
	// First miss: grace round keeps online.
	r1 := []model.Asset{{Host: "baolei.example.edu.cn", Online: false}}
	Compare(1, prev, r1)
	r1[0].MissCount = 1
	// Second miss: confirmed offline.
	r2 := []model.Asset{{Host: "baolei.example.edu.cn", Online: false}}
	events := Compare(1, r1, r2)
	if len(events) != 1 {
		t.Fatalf("expected 1 offline event, got %d", len(events))
	}
	if r2[0].Online || r2[0].ServiceState != model.ServiceStateOffline {
		t.Fatalf("expected offline state, got online=%v state=%q", r2[0].Online, r2[0].ServiceState)
	}
	if r2[0].StatusCode != 200 || r2[0].Title != "NSFOCUS OSMS" || r2[0].Server != "nginx" {
		t.Fatalf("expected last-known fingerprint to be retained, got status=%d title=%q server=%q",
			r2[0].StatusCode, r2[0].Title, r2[0].Server)
	}
}

// TestDNSUncertainNeverEmitsOffline proves that a transient resolver failure keeps the
// previous online state and never produces an offline alert.
func TestDNSUncertainNeverEmitsOffline(t *testing.T) {
	prev := []model.Asset{
		{Host: "flaky.example.edu.cn", Online: true, StatusCode: 200, Title: "ok", IPs: "1.2.3.4", ServiceState: model.ServiceStateLive},
	}
	curr := []model.Asset{
		{Host: "flaky.example.edu.cn", Online: false, IPs: "", DNSUncertain: true, ServiceState: model.ServiceStateLive},
	}
	events := Compare(1, prev, curr)
	for _, ev := range events {
		if ev.EventType == model.EventAssetOffline {
			t.Fatalf("DNS-uncertain host must not emit offline event: %+v", ev)
		}
	}
	if !curr[0].Online {
		t.Fatalf("DNS-uncertain round must preserve the previous online state")
	}
	if curr[0].IPs != "1.2.3.4" {
		t.Fatalf("DNS-uncertain round must preserve previous IPs, got %q", curr[0].IPs)
	}
}
