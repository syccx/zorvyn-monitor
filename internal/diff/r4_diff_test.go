package diff

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestR4CrossSchemeHopShiftNoFalseStatusOrTitle(t *testing.T) {
	prev := []model.Asset{{
		Host: "buc.example.edu.cn", Online: true, EffectiveOnline: true, Scheme: "http",
		StatusCode: 302, Title: "302 Found", Location: "https://buc.example.edu.cn/", IPs: "192.0.2.107",
		ServiceState: model.ServiceStateLive,
	}}
	// Round 2: https now succeeds -> status 200, real college title
	curr := []model.Asset{{
		Host: "buc.example.edu.cn", Online: true, EffectiveOnline: true, Scheme: "https",
		StatusCode: 200, Title: "示例大学-商学院", IPs: "192.0.2.107",
		ServiceState: model.ServiceStateLive,
	}}
	evs := Compare(1, prev, curr)
	for _, e := range evs {
		if e.EventType == model.EventStatusChange || e.EventType == model.EventTitleChange {
			t.Fatalf("unexpected hop-shift event: %+v", e)
		}
	}
	if curr[0].Title != "示例大学-商学院" {
		t.Fatalf("expected real https title kept on asset, got %q", curr[0].Title)
	}
}

func TestR4SelfHeal200RowWith302Title(t *testing.T) {
	// Legacy DB row from before R4: status=200 but title="302 Found" (left behind by old debounce).
	prev := []model.Asset{{
		Host: "buc.example.edu.cn", Online: true, EffectiveOnline: true, Scheme: "https",
		StatusCode: 200, Title: "302 Found", DOMHash: "old302", IPs: "192.0.2.107",
		ServiceState: model.ServiceStateLive,
	}}
	curr := []model.Asset{{
		Host: "buc.example.edu.cn", Online: true, EffectiveOnline: true, Scheme: "https",
		StatusCode: 200, Title: "示例大学-商学院", DOMHash: "realdom", IPs: "192.0.2.107",
		ServiceState: model.ServiceStateLive,
	}}
	evs := Compare(1, prev, curr)
	for _, e := range evs {
		if e.EventType == model.EventTitleChange || e.EventType == model.EventDOMChange {
			t.Fatalf("unexpected self-heal noise event: %+v", e)
		}
	}
	if curr[0].Title != "示例大学-商学院" {
		t.Fatalf("expected healed title stored, got %q", curr[0].Title)
	}
}

func TestR4RealStatusChangeStillReported(t *testing.T) {
	prev := []model.Asset{{
		Host: "a.example.edu.cn", Online: true, Scheme: "https", StatusCode: 200, Title: "OA",
		IPs: "1.2.3.4", ServiceState: model.ServiceStateLive,
	}}
	curr := []model.Asset{{
		Host: "a.example.edu.cn", Online: true, Scheme: "https", StatusCode: 503, Title: "503 Service Unavailable",
		IPs: "1.2.3.4", ServiceState: model.ServiceStateError,
	}}
	found := false
	for _, e := range Compare(1, prev, curr) {
		if e.EventType == model.EventStatusChange && e.OldValue == "200" && e.NewValue == "503" {
			found = true
		}
	}
	if !found {
		t.Fatal("genuine 200 -> 503 status change must still emit STATUS_CHANGE")
	}
}
