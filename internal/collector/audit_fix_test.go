package collector

import (
	"context"
	"strings"
	"testing"

	"zorvyn-monitor/internal/model"
	"zorvyn-monitor/internal/plugin"
)

func TestForConfigReturnsIsolatedCopies(t *testing.T) {
	base := New(8)
	base.bannerProbe = false
	base.uaRecheck = true
	base.portScanLevel = "standard"

	cloneA := base.ForConfig(plugin.Config{EnableBannerProbe: true, EnableUARecheck: false, PortScanLevel: "extended"})
	cloneB := base.ForConfig(plugin.Config{EnableBannerProbe: false, EnableUARecheck: true, PortScanLevel: "off"})

	if !cloneA.bannerProbe || cloneA.uaRecheck || cloneA.portScanLevel != "extended" {
		t.Fatalf("cloneA not configured from cfg: %+v", cloneA)
	}
	if cloneB.bannerProbe || !cloneB.uaRecheck || cloneB.portScanLevel != "standard" {
		t.Fatalf("cloneB not configured independently from cfg: %+v", cloneB)
	}
	if base.bannerProbe || !base.uaRecheck || base.portScanLevel != "standard" {
		t.Fatalf("base collector mutated by ForConfig: %+v", base)
	}
}

func TestClassifyOfflineAndWildcardEffectiveOnline(t *testing.T) {
	assets := []model.Asset{
		{Host: "off200.example.edu.cn", Online: false, StatusCode: 200, Scheme: "https", Title: "cached title", EffectiveOnline: true},
		{Host: "wild.example.edu.cn", Online: true, StatusCode: 200, Scheme: "https", ServiceState: model.ServiceStateWildcard, EffectiveOnline: true, IsExternalVPN: true},
	}
	ClassifyEdgeAssets(assets)
	for i, a := range assets {
		if a.EffectiveOnline {
			t.Fatalf("asset %d (%s) must not be EffectiveOnline: %+v", i, a.Host, a)
		}
	}
	if assets[0].ServiceState != model.ServiceStateOffline {
		t.Fatalf("offline asset with cached 200 status must be offline, got %s", assets[0].ServiceState)
	}
	if assets[1].ServiceState != model.ServiceStateWildcard || assets[1].IsExternalVPN {
		t.Fatalf("wildcard asset state flags wrong: %+v", assets[1])
	}
}

func TestScreenshotFileNameCollisionFree(t *testing.T) {
	n1 := screenshotFileName("a:b.example.edu.cn")
	n2 := screenshotFileName("a_b.example.edu.cn")
	if n1 == n2 {
		t.Fatalf("screenshotFileName collision for 'a:b' vs 'a_b': %s", n1)
	}
	if !strings.HasSuffix(n1, ".png") || strings.Contains(n1, ":") {
		t.Fatalf("invalid screenshot filename: %s", n1)
	}
}

func TestValidateScreenshotTargetBlocksLoopbackAndMetadata(t *testing.T) {
	ctx := context.Background()
	blocked := []string{
		"http://127.0.0.1:8088/",
		"http://localhost/",
		"http://[::1]:8088/",
		"http://169.254.169.254/latest/meta-data/",
		"file:///etc/passwd",
		"ftp://example.com/a",
		"",
	}
	for _, u := range blocked {
		if err := ValidateScreenshotTarget(ctx, u); err == nil {
			t.Errorf("expected screenshot URL rejected: %s", u)
		}
	}
}
