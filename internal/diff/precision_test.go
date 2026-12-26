package diff

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestNoiseStatesNeverEmitNewAsset(t *testing.T) {
	curr := []model.Asset{
		{Host: "nf404.example.edu.cn", Online: true, StatusCode: 404, Title: "Not Found", IPs: "1.1.1.1", ServiceState: model.ServiceStateSoft404},
		{Host: "nf403.example.edu.cn", Online: true, StatusCode: 403, Title: "403 Forbidden", IPs: "1.1.1.2", ServiceState: model.ServiceStateBlock},
		{Host: "real.example.edu.cn", Online: true, StatusCode: 200, Title: "校园门户", IPs: "1.1.1.3", ServiceState: model.ServiceStateLive},
		{Host: "auth.example.edu.cn", Online: true, StatusCode: 401, Title: "登录", IPs: "1.1.1.4", ServiceState: model.ServiceStateAuth},
	}
	events := Compare(1, nil, curr)
	got := map[string]int{}
	for _, ev := range events {
		if ev.EventType == model.EventNewAsset {
			got[ev.Host]++
		}
	}
	if got["nf404.example.edu.cn"] != 0 || got["nf403.example.edu.cn"] != 0 {
		t.Fatalf("soft_404 / bare 403 must never emit NEW_ASSET, got %+v", got)
	}
	if got["real.example.edu.cn"] != 1 || got["auth.example.edu.cn"] != 1 {
		t.Fatalf("real live/auth services must emit NEW_ASSET, got %+v", got)
	}
}

func TestNonBusinessToNonBusinessChurnSuppressed(t *testing.T) {
	prev := []model.Asset{
		{Host: "a.example.edu.cn", Online: true, StatusCode: 404, Title: "404 Not Found", IPs: "1.2.3.4", ServiceState: model.ServiceStateSoft404},
	}
	curr := []model.Asset{
		{Host: "a.example.edu.cn", Online: true, StatusCode: 403, Title: "Forbidden", IPs: "1.2.3.9", ServiceState: model.ServiceStateBlock},
	}
	events := Compare(1, prev, curr)
	if len(events) != 0 {
		t.Fatalf("soft_404 -> block churn (status/title/IP) should be suppressed, got %+v", events)
	}
}
