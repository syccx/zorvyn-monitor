package diff

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestR6FilterPreviouslySeenEventsPortInheritsBareHost(t *testing.T) {
	events := []model.AssetEvent{
		{Host: "www.example.edu.cn:8080", EventType: model.EventNewAsset},
		{Host: "newlab.example.edu.cn:8443", EventType: model.EventNewAsset},
		{Host: "newbiz.example.edu.cn", EventType: model.EventNewAsset},
		{Host: "www.example.edu.cn:8443", EventType: model.EventStatusChange},
	}
	seen := map[string]bool{"www.example.edu.cn": true}
	got := FilterPreviouslySeenEvents(events, seen)
	if len(got) != 3 {
		t.Fatalf("expected 3 surviving events, got %d: %+v", len(got), got)
	}
	for _, e := range got {
		if e.Host == "www.example.edu.cn:8080" && (e.EventType == model.EventNewAsset || e.EventType == model.EventExposureRisk) {
			t.Fatalf("port NEW_ASSET on already-seen bare host must be suppressed: %+v", e)
		}
	}
}

func TestFilterPreviouslySeenEventsKeepsExposureRiskEscalationsAndNewPorts(t *testing.T) {
	events := []model.AssetEvent{
		{Host: "redis.example.edu.cn", EventType: model.EventExposureRisk, OldValue: "none", Summary: "未授权访问风险预警: redis.example.edu.cn"},
		{Host: "www.example.edu.cn:6379", EventType: model.EventExposureRisk, Summary: "高危暴露预警：新发现未授权服务 www.example.edu.cn:6379"},
		{Host: "old.example.edu.cn", EventType: model.EventExposureRisk, Summary: "高危暴露预警：新发现未授权服务 old.example.edu.cn"},
	}
	seen := map[string]bool{"redis.example.edu.cn": true, "www.example.edu.cn": true, "old.example.edu.cn": true}
	got := FilterPreviouslySeenEvents(events, seen)
	if len(got) != 2 {
		t.Fatalf("expected 2 surviving exposure risk events, got %d: %+v", len(got), got)
	}
}

func TestR6LiveToGatewayDefaultFlapIsNoisyBut503StillFires(t *testing.T) {
	prev := []model.Asset{
		{Host: "gw.example.edu.cn", Online: true, StatusCode: 200, Title: "系统首页", ServiceState: model.ServiceStateLive, IPs: "1.2.3.4"},
		{Host: "err.example.edu.cn", Online: true, StatusCode: 200, Title: "系统首页", ServiceState: model.ServiceStateLive, IPs: "1.2.3.5"},
	}
	curr := []model.Asset{
		{Host: "gw.example.edu.cn", Online: true, StatusCode: 488, Title: "访问出错 - 488", ServiceState: model.ServiceStateProxyDefault, ProxyDefault: true, IPs: "1.2.3.4"},
		{Host: "err.example.edu.cn", Online: true, StatusCode: 503, Title: "Service Unavailable", ServiceState: model.ServiceStateError, IPs: "1.2.3.5"},
	}
	events := Compare(1, prev, curr)
	for _, e := range events {
		if e.Host == "gw.example.edu.cn" {
			t.Fatalf("live -> proxy_default flap must not emit event: %+v", e)
		}
	}
	found503 := false
	for _, e := range events {
		if e.Host == "err.example.edu.cn" && e.EventType == model.EventStatusChange {
			found503 = true
		}
	}
	if !found503 {
		t.Fatalf("live -> 503 STATUS_CHANGE must still fire, got %+v", events)
	}
}
