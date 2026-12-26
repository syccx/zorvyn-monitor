package collector

import (
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
	"zorvyn-monitor/internal/model"
)

func TestIsCDNMatch(t *testing.T) {
	if !IsCDNMatch("www.example.com.w.kunlunca.com", nil) {
		t.Error("expected kunlunca.com CNAME to be detected as CDN")
	}
	if !IsCDNMatch("", []string{"104.16.10.5"}) {
		t.Error("expected Cloudflare CIDR IP to be detected as CDN")
	}
	if IsCDNMatch("web.internal.edu.cn", []string{"192.0.2.132"}) {
		t.Error("expected normal university IP/CNAME not to be detected as CDN")
	}
}

func TestClassifyEdgeAsset(t *testing.T) {
	a := &model.Asset{
		Host:       "vpn-test.example.edu.cn:8443",
		Online:     true,
		StatusCode: 200,
		Title:      "测试环境登录",
		CertIssues: "自签名",
	}
	ClassifyEdgeAsset(a)
	if a.AssetTier != "edge" {
		t.Fatalf("expected edge tier, got %s", a.AssetTier)
	}
	if a.EdgeScore < 80 {
		t.Errorf("expected high online edge score >= 80, got %d", a.EdgeScore)
	}
	if a.EdgeCategory != "测试与旧系统" {
		t.Errorf("expected 测试与旧系统, got %s", a.EdgeCategory)
	}

	// Anti-false-positive regression tests
	falsePositives := []string{
		"board.example.edu.cn",  // contains "oa"
		"proxy.example.edu.cn",  // contains "xy"
		"press.example.edu.cn",  // contains "pre"
		"three.example.edu.cn",  // contains "hr"
		"global.example.edu.cn", // contains "oa"
	}
	for _, h := range falsePositives {
		fp := &model.Asset{Host: h, Online: true, StatusCode: 200, Title: "Official Page"}
		ClassifyEdgeAsset(fp)
		if fp.AssetTier != "core" {
			t.Errorf("false positive: %s was classified as %s (%s)", h, fp.EdgeCategory, fp.EdgeReason)
		}
	}
}

func TestMMH3FaviconDeterministic(t *testing.T) {
	h1 := mmh3Favicon([]byte("zorvyn-favicon-test"))
	h2 := mmh3Favicon([]byte("zorvyn-favicon-test"))
	if h1 == "" || h1 != h2 {
		t.Fatalf("expected deterministic non-empty MMH3 hash, got %q vs %q", h1, h2)
	}
}

func TestDecodeHTMLToUTF8_GBK(t *testing.T) {
	want := "<title>示例大学财务处</title>"
	gbkBytes, err := simplifiedchinese.GBK.NewEncoder().Bytes([]byte(want))
	if err != nil {
		t.Fatalf("encode gbk failed: %v", err)
	}
	got := decodeHTMLToUTF8("text/html; charset=gbk", gbkBytes)
	if got != want {
		t.Errorf("expected %q, got %q", want, got)
	}
}

func TestExtractSubTokensPublicSuffixes(t *testing.T) {
	toks := extractSubTokens("test.ac.cn")
	if len(toks) != 0 {
		t.Errorf("expected test.ac.cn root labels stripped, got %v", toks)
	}
	toks = extractSubTokens("vpn.test.co.uk")
	if len(toks) != 1 || toks[0] != "vpn" {
		t.Errorf("expected only [vpn] token for vpn.test.co.uk, got %v", toks)
	}
}
