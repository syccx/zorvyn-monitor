package diff

import (
	"strings"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestCompareSmartDiff(t *testing.T) {
	soon := time.Now().Add(5 * 24 * time.Hour)
	prev := []model.Asset{
		{Host: "cdn.example.edu.cn", Online: true, StatusCode: 200, Title: "Portal", IPs: "1.1.1.1", IsCDN: true, DOMHash: "aaa"},
		{Host: "oa.example.edu.cn", Online: true, StatusCode: 200, Title: "Old OA", IPs: "2.2.2.2", IsCDN: false, DOMHash: "bbb"},
		{Host: "old.example.edu.cn", Online: true, StatusCode: 200, Title: "Legacy", IPs: "3.3.3.3"},
	}
	curr := []model.Asset{
		// CDN IP rotated -> should NOT trigger IP_CHANGE
		{Host: "cdn.example.edu.cn", Online: true, StatusCode: 200, Title: "Portal", IPs: "1.1.1.9", IsCDN: true, DOMHash: "aaa"},
		// Title + Status + Non-CDN IP + Cert expiring + Dangling CNAME
		{Host: "oa.example.edu.cn", Online: true, StatusCode: 403, Title: "New OA", IPs: "2.2.2.9", IsCDN: false, DOMHash: "ccc", CertNotAfter: &soon, CNAME: "x.github.io", DanglingCNAME: "GitHub Pages (疑似未认领资源)"},
		// Went offline
		{Host: "old.example.edu.cn", Online: false},
		// Brand new asset
		{Host: "test.example.edu.cn", Online: true, StatusCode: 200, Title: "Test Env", IPs: "4.4.4.4"},
	}

	// Simulate round 1: offline/title/DOM candidates enter pending confirmation.
	round1 := append([]model.Asset(nil), curr...)
	events1 := Compare(1, prev, round1)
	// Simulate round 2: fresh probe observations identical to round 1 candidates.
	round2 := append([]model.Asset(nil), curr...)
	events := Compare(1, round1, round2)
	events = append(events, events1...)
	got := make(map[model.EventType]int)
	for _, ev := range events {
		got[ev.EventType]++
		if ev.Host == "cdn.example.edu.cn" && ev.EventType == model.EventIPChange {
			t.Fatalf("expected CDN IP jitter to be ignored, but got IP_CHANGE")
		}
	}

	expected := []model.EventType{
		model.EventNewAsset,
		model.EventAssetOffline,
		model.EventStatusChange,
		model.EventTitleChange,
		model.EventIPChange,
		model.EventCertExpiring,
		model.EventDanglingCNAME,
	}
	for _, et := range expected {
		if got[et] != 1 {
			t.Errorf("expected 1 event of type %s, got %d", et, got[et])
		}
	}
}

func TestIgnoreAndAntiNoise(t *testing.T) {
	prev := []model.Asset{
		{Host: "ignored.example.edu.cn", Online: true, StatusCode: 200, Title: "Portal", IPs: "1.1.1.1", Ignored: true},
		{Host: "title.example.edu.cn", Online: true, StatusCode: 200, Title: "统一身份认证", IPs: "2.2.2.2", DOMHash: "d1"},
		{Host: "fakeip.example.edu.cn", Online: true, StatusCode: 200, Title: "Portal", IPs: "127.255.1.5"},
	}
	curr := []model.Asset{
		{Host: "ignored.example.edu.cn", Online: false, Title: "Down", IPs: ""},
		// Dynamic ticket/timestamp should be normalized and suppressed
		{Host: "title.example.edu.cn", Online: true, StatusCode: 200, Title: "统一身份认证 123456789012", IPs: "2.2.2.2", DOMHash: "d2"},
		// Fake-IP resolution change must never alert
		{Host: "fakeip.example.edu.cn", Online: true, StatusCode: 200, Title: "Portal", IPs: "198.51.100.38"},
	}
	events := Compare(1, prev, curr)
	if len(events) != 0 {
		t.Fatalf("expected 0 noise events, got %+v", events)
	}
}

func TestEdgeNoiseSuppressionAndBannerSummary(t *testing.T) {
	prev := []model.Asset{
		{Host: "proxy.example.edu.cn:8000", Online: true, StatusCode: 400, Title: "Bad Request", ServiceState: model.ServiceStateProxyDefault},
	}
	curr := []model.Asset{
		// New WebVPN external mapping -> no NEW_ASSET event
		{Host: "app-x-com-111.webvpn.example.edu.cn", Online: true, StatusCode: 200, Title: "External", ServiceState: model.ServiceStateWebVPN, IsExternalVPN: true},
		// New proxy default response -> no NEW_ASSET event
		{Host: "newproxy.example.edu.cn:8000", Online: true, StatusCode: 400, Title: "", ServiceState: model.ServiceStateProxyDefault},
		// Proxy default page changing title -> no TITLE_CHANGE
		{Host: "proxy.example.edu.cn:8000", Online: true, StatusCode: 503, Title: "ERROR: The requested URL could not be retrieved", ServiceState: model.ServiceStateProxyDefault},
		// New Redis unauth service -> EXPOSURE_RISK with banner text, never "状态码: 0"
		{Host: "redis.example.edu.cn:6379", Online: true, Scheme: "tcp", ServiceState: model.ServiceStateBanner, TechStack: "Redis", Banner: "Redis +PONG (无需认证即可执行命令)", RiskTags: "unauth_risk"},
	}
	events := Compare(1, prev, curr)
	var gotExposure bool
	for _, ev := range events {
		if ev.Host == "app-x-com-111.webvpn.example.edu.cn" || ev.Host == "newproxy.example.edu.cn:8000" || ev.Host == "proxy.example.edu.cn:8000" {
			t.Errorf("unexpected noise event for %s: %+v", ev.Host, ev)
		}
		if ev.Host == "redis.example.edu.cn:6379" {
			if ev.EventType != model.EventExposureRisk || ev.Severity != "critical" {
				t.Errorf("expected EXPOSURE_RISK critical for Redis unauth, got %+v", ev)
			}
			if strings.Contains(ev.Summary, "状态码: 0") || strings.Contains(ev.Summary, "状态码 0") {
				t.Errorf("banner summary must not show status code 0: %s", ev.Summary)
			}
			gotExposure = true
		}
	}
	if !gotExposure {
		t.Fatal("expected EXPOSURE_RISK event for new unauth Redis service")
	}
}
