package diff

import (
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

	events := Compare(1, prev, curr)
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
