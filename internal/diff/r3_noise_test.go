package diff

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestR3IntranetAndRedirectNoiseSuppression(t *testing.T) {
	prev := []model.Asset{
		{Host: "ydkp.example.edu.cn", Online: true, StatusCode: 483, ServiceState: model.ServiceStateIntranetPublished, IPs: "1.2.3.4"},
		{Host: "redir.example.edu.cn", Online: true, StatusCode: 301, ServiceState: model.ServiceStateLive, IPs: "1.2.3.5"},
		{Host: "real.example.edu.cn", Online: true, StatusCode: 200, ServiceState: model.ServiceStateLive, IPs: "1.2.3.6"},
	}
	curr := []model.Asset{
		{Host: "ydkp.example.edu.cn", Online: true, StatusCode: 200, Title: "内网系统", ServiceState: model.ServiceStateLive, IPs: "1.2.3.4"},
		{Host: "redir.example.edu.cn", Online: true, StatusCode: 302, ServiceState: model.ServiceStateLive, IPs: "1.2.3.5"},
		{Host: "real.example.edu.cn", Online: true, StatusCode: 403, ServiceState: "", IPs: "1.2.3.6"},
		{Host: "new483.example.edu.cn", Online: true, StatusCode: 483, ServiceState: model.ServiceStateIntranetPublished, IPs: "1.2.3.7"},
	}
	events := Compare(1, prev, curr)
	for _, e := range events {
		switch e.Host {
		case "ydkp.example.edu.cn", "new483.example.edu.cn":
			t.Errorf("unexpected intranet_published event: %+v", e)
		case "redir.example.edu.cn":
			if e.EventType == model.EventStatusChange {
				t.Errorf("unexpected 301<->302 STATUS_CHANGE: %+v", e)
			}
		}
	}
	found403 := false
	for _, e := range events {
		if e.Host == "real.example.edu.cn" && e.EventType == model.EventStatusChange {
			found403 = true
		}
	}
	if !found403 {
		t.Fatalf("expected real 200->403 STATUS_CHANGE to still fire, got %+v", events)
	}
}

func TestFilterPreviouslySeenEvents(t *testing.T) {
	events := []model.AssetEvent{
		{Host: "a.example.edu.cn", EventType: model.EventNewAsset},
		{Host: "b.example.edu.cn", EventType: model.EventExposureRisk},
		{Host: "c.example.edu.cn", EventType: model.EventNewAsset},
		{Host: "a.example.edu.cn", EventType: model.EventStatusChange},
	}
	seen := map[string]bool{"a.example.edu.cn": true, "b.example.edu.cn": true}
	got := FilterPreviouslySeenEvents(events, seen)
	if len(got) != 2 {
		t.Fatalf("expected 2 surviving events, got %+v", got)
	}
	for _, e := range got {
		if (e.EventType == model.EventNewAsset || e.EventType == model.EventExposureRisk) && seen[e.Host] {
			t.Errorf("previously seen %s event not filtered: %+v", e.EventType, e)
		}
	}
}
