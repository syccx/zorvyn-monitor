package diff

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

// TestUnreachableNewNameIsNotANewAssetAlert verifies that a hostname which only
// resolves to an IP (TCP 80/443 unreachable, status_code == 0) is not announced
// as a new asset, while a genuinely reachable new Web service is.
func TestUnreachableNewNameIsNotANewAssetAlert(t *testing.T) {
	curr := []model.Asset{
		{Host: "dns.example.edu.cn", Online: false, StatusCode: 0, IPs: "192.0.192.8"},
		{Host: "web.example.edu.cn", Online: true, StatusCode: 200, Title: "门户", IPs: "1.2.3.4"},
	}
	events := Compare(1, nil, curr)
	got := map[string]int{}
	for _, ev := range events {
		if ev.EventType == model.EventNewAsset {
			got[ev.Host]++
		}
	}
	if got["dns.example.edu.cn"] != 0 {
		t.Fatalf("unreachable host (status 0) must not produce NEW_ASSET, got %+v", events)
	}
	if got["web.example.edu.cn"] != 1 {
		t.Fatalf("reachable host must produce exactly 1 NEW_ASSET, got %+v", events)
	}
}

// TestIPPoolOverlapSuppressesRotation verifies that a multi-IP pool returning a
// slightly different subset (high overlap) does not trigger IP_CHANGE, whereas a
// genuine migration to a completely different IP set still does.
func TestIPPoolOverlapSuppressesRotation(t *testing.T) {
	prev := []model.Asset{
		{Host: "mooc2.example.edu.cn", Online: true, StatusCode: 200, IPs: "1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,1.1.1.9,1.1.1.10"},
		{Host: "migrated.example.edu.cn", Online: true, StatusCode: 200, IPs: "1.1.1.1,1.1.1.2"},
	}
	curr := []model.Asset{
		{Host: "mooc2.example.edu.cn", Online: true, StatusCode: 200, IPs: "1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,1.1.1.9,1.1.1.10,1.1.1.11"},
		{Host: "migrated.example.edu.cn", Online: true, StatusCode: 200, IPs: "9.9.9.1,9.9.9.2"},
	}
	events := Compare(1, prev, curr)
	ipChanges := map[string]bool{}
	for _, ev := range events {
		if ev.EventType == model.EventIPChange {
			ipChanges[ev.Host] = true
		}
	}
	if ipChanges["mooc2.example.edu.cn"] {
		t.Fatalf("high-overlap IP pool rotation must not emit IP_CHANGE")
	}
	if !ipChanges["migrated.example.edu.cn"] {
		t.Fatalf("real IP migration to a disjoint set must still emit IP_CHANGE")
	}
}
