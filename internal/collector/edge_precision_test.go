package collector

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"zorvyn-monitor/internal/model"
)

func TestExtractTitleSanitization(t *testing.T) {
	if got := extractTitle(`<html><title> NSFOCUS&nbsp;&nbsp;OSMS </title></html>`); got != "NSFOCUS OSMS" {
		t.Fatalf("expected unescaped OSMS title, got %q", got)
	}
	if got := extractTitle(`<title>&nbsp;</title>`); got != "" {
		t.Fatalf("expected nbsp-only title to become empty, got %q", got)
	}
	// Multibyte rune-safe truncation (must remain valid UTF-8 at boundary)
	long := strings.Repeat("中", 150)
	got := extractTitle("<title>" + long + "</title>")
	if !utf8.ValidString(got) || len([]rune(got)) != 120 {
		t.Fatalf("expected 120 valid runes, got runes=%d valid=%v", len([]rune(got)), utf8.ValidString(got))
	}
	// Boundary split test: string of ASCII + Chinese where byte 120 lands mid-rune
	mix := strings.Repeat("a", 119) + "中文标题"
	g2 := extractTitle("<title>" + mix + "</title>")
	if !utf8.ValidString(g2) || len([]rune(g2)) != 120 {
		t.Fatalf("byte-split UTF-8 detected: %q (valid=%v)", g2, utf8.ValidString(g2))
	}
	// Nested tags inside <title>
	if got := extractTitle(`<title>Welcome <b>Admin</b></title>`); got != "Welcome Admin" {
		t.Fatalf("expected nested tags stripped, got %q", got)
	}
}

func TestDecodeHTMLToUTF8Charsets(t *testing.T) {
	// Big5
	wantBig5 := "<title>資產管理系統登入</title>"
	b5, err := traditionalchinese.Big5.NewEncoder().Bytes([]byte(wantBig5))
	if err != nil {
		t.Fatal(err)
	}
	if got := decodeHTMLToUTF8("text/html; charset=big5", b5); got != wantBig5 {
		t.Fatalf("big5 mismatch: %q", got)
	}
	// Meta-only charset detection (Content-Type has no charset)
	gb := []byte("<html><head><meta charset=\"gb2312\"><title>教务管理系统</title></head></html>")
	gbkBytes, _ := simplifiedchinese.GBK.NewEncoder().Bytes(gb)
	got := decodeHTMLToUTF8("text/html", gbkBytes)
	if !utf8.ValidString(got) || !strings.Contains(got, "教务管理系统") {
		t.Fatalf("meta charset gb2312 failed: %q", got)
	}
	// Garbage invalid bytes must never yield invalid UTF-8
	dirty := append([]byte("<title>"), 0xe6, 0xb9, 0x96, 0xe5, 0x8c)
	dirty = append(dirty, []byte("</title>")...)
	if out := decodeHTMLToUTF8("", dirty); !utf8.ValidString(out) {
		t.Fatalf("output must be valid UTF-8, got %q", out)
	}
}

func TestHasPasswordAndStackLeak(t *testing.T) {
	if !hasPasswordField(strings.ToLower(`<input class="x" name="pwd" type='password'/>`)) {
		t.Fatal("expected password input detected")
	}
	if hasPasswordField(strings.ToLower(`<script>var passwordPolicy = "strong";</script>`)) {
		t.Fatal("password mentioned in JS variable must not count as password input")
	}
	if !looksLikeStackLeak(strings.ToLower(`nested exception is java.lang.NullPointerException at com.foo.Bar`)) {
		t.Fatal("expected java stack leak detected")
	}
}

func TestServiceStateClassification(t *testing.T) {
	cases := []struct {
		name string
		a    model.Asset
		want string
	}{
		{"squid 400", model.Asset{Host: "a.example.edu.cn:8000", Online: true, StatusCode: 400, Server: "squid", Title: "ERROR: The requested URL could not be retrieved"}, model.ServiceStateProxyDefault},
		{"tiny empty 400 custom port", model.Asset{Host: "sso-1.example.edu.cn:8000", Online: true, StatusCode: 400, ContentLength: 62}, model.ServiceStateProxyDefault},
		{"waf block", model.Asset{Host: "waf.example.edu.cn", Online: true, StatusCode: 403, Title: "WAF拦截页面"}, model.ServiceStateBlock},
		{"bare nginx 403", model.Asset{Host: "img.example.edu.cn", Online: true, StatusCode: 403, Title: "403 Forbidden", ContentLength: 153}, model.ServiceStateBlock},
		{"401 auth required", model.Asset{Host: "tsgvpn2.example.edu.cn", Online: true, StatusCode: 401, Server: "nginx", ContentLength: 190}, model.ServiceStateAuth},
		{"jwc 404 custom port", model.Asset{Host: "jwc.example.edu.cn:8080", Online: true, StatusCode: 404}, model.ServiceStateSoft404},
		{"intranet 483", model.Asset{Host: "tv.example.edu.cn", Online: true, StatusCode: 483, Title: "学校内网资源访问提示-XX大学"}, model.ServiceStateIntranetPublished},
		{"illegal domain", model.Asset{Host: "student.example.edu.cn", Online: true, StatusCode: 404, Title: "非法域名"}, model.ServiceStateUnconfigured},
		{"500 stack leak", model.Asset{Host: "old.example.edu.cn", Online: true, StatusCode: 500, Title: "未找到视图 Index"}, model.ServiceStateError},
		{"200 normal", model.Asset{Host: "www.example.edu.cn", Online: true, StatusCode: 200, Title: "首页"}, model.ServiceStateLive},
		{"banner", model.Asset{Host: "db.example.edu.cn:3306", Scheme: "tcp", Online: true, Banner: "MySQL Handshake"}, model.ServiceStateBanner},
	}
	for _, tc := range cases {
		got := EvaluateServiceState(&tc.a)
		if got != tc.want {
			t.Errorf("%s: expected state %s, got %s", tc.name, tc.want, got)
		}
	}
}

func TestEdgeClassificationPrecision(t *testing.T) {
	// High-value real entries
	pos := []struct {
		a   model.Asset
		cat string
	}{
		{model.Asset{Host: "admin5-sams.example.edu.cn:8080", Online: true, StatusCode: 200, Title: "省实验中学系统后台"}, "关键业务入口"},
		{model.Asset{Host: "baolei.example.edu.cn", Online: true, StatusCode: 200, Title: "NSFOCUS&nbsp;OSMS"}, "运维与DevOps"},
		{model.Asset{Host: "nacos.example.edu.cn:8848", Online: true, StatusCode: 200, Title: "Nacos"}, "数据库与中间件"},
		{model.Asset{Host: "tijian.example.edu.cn", Online: true, StatusCode: 200, Title: "DICOM数字影像", TechStack: "React"}, "业务应用系统"},
		{model.Asset{Host: "cs2020-test.example.edu.cn:8080", Online: true, StatusCode: 200, Title: "旧版实验管理系统", TechStack: "Apache Tomcat"}, "测试与旧系统"},
		{model.Asset{Host: "music.example.edu.cn", Online: true, StatusCode: 200, Title: "音乐学院", Server: "Apache/2.2.15"}, "二级单位与附属"},
	}
	for _, p := range pos {
		a := p.a
		ClassifyEdgeAsset(&a)
		if a.AssetTier != "edge" || a.EdgeCategory != p.cat {
			t.Errorf("%s: expected edge category %s, got %s/%s (score=%d, reason=%s)", a.Host, p.cat, a.AssetTier, a.EdgeCategory, a.EdgeScore, a.EdgeReason)
		}
	}

	// Noise and ordinary college publicity pages must be core
	neg := []model.Asset{
		{Host: "cma.example.edu.cn", Online: true, StatusCode: 200, Title: "示例大学商学院"},
		{Host: "xy.example.edu.cn", Online: true, StatusCode: 200, Title: "经济管理学院—正德至善 为学至精"},
		{Host: "waf.example.edu.cn", Online: true, StatusCode: 403, Title: "WAF拦截页面", TechStack: "深信服"},
		{Host: "404.example.edu.cn:8080", Online: true, StatusCode: 404, Title: ""},
		{Host: "proxy.example.edu.cn:8000", Online: true, StatusCode: 400, Server: "squid", Title: "ERROR: The requested URL could not be retrieved"},
		{Host: "vpn-news.example.edu.cn", Online: true, StatusCode: 200, Title: "校园VPN使用指南与常见问题"},
		{Host: "sso.hunau.edu.cn", Online: true, StatusCode: 200, Title: "统一身份认证平台", TechStack: "CAS, Nginx", HasPassword: true},
		{Host: "portal.hunau.edu.cn", Online: true, StatusCode: 200, Title: "信息门户"},
		{Host: "webvpn.hunau.edu.cn", Online: true, StatusCode: 200, Title: "WebVPN登录", HasPassword: true},
		{Host: "vpn.example.edu.cn", Online: true, StatusCode: 200, Title: "SSL VPN登录", HasPassword: true},
		{Host: "passport.example.edu.cn", Online: true, StatusCode: 200, Title: "用户登录", HasPassword: true},
		{Host: "login.example.edu.cn", Online: true, StatusCode: 200, Title: "用户登录", HasPassword: true},
	}
	for i := range neg {
		ClassifyEdgeAsset(&neg[i])
		if neg[i].AssetTier != "core" || neg[i].EdgeScore >= 40 {
			t.Errorf("expected %s to stay core with score<40, got %s/%s (score %d)", neg[i].Host, neg[i].AssetTier, neg[i].EdgeCategory, neg[i].EdgeScore)
		}
	}

	// Cert issues alone should NOT push a publicity homepage into 关键业务入口
	certHome := model.Asset{Host: "jwc.example.edu.cn", Online: true, StatusCode: 200, Title: "教务处—服务师生", CertIssues: "域名不匹配"}
	ClassifyEdgeAsset(&certHome)
	if certHome.EdgeCategory == "关键业务入口" {
		t.Fatalf("cert issue must not override category to 关键业务入口")
	}
	if !model.HasTag(certHome.RiskTags, "cert_risk") {
		t.Fatal("expected cert_risk tag")
	}
}

func TestWebVPNExternalDetection(t *testing.T) {
	external := []string{
		"app-cadmoremedia-com-s-111.tsgvpn2.target-a.edu.cn",
		"www-refworks-com-111.tsgvpn2.target-a.edu.cn",
		"cnki-net.webvpn.target-b.edu.cn",
		"example-com.webvpn.example.edu.cn",
	}
	for _, h := range external {
		if !IsWebVPNExternalHost(h, "target-a.edu.cn") && !IsWebVPNExternalHost(h, "target-b.edu.cn") && !IsWebVPNExternalHost(h, "example.edu.cn") {
			t.Errorf("expected %s to be detected as WebVPN external", h)
		}
	}
	normal := []string{
		"tsgvpn2.target-a.edu.cn",
		"www.tsgvpn2.target-a.edu.cn",
		"vpn-test.example.edu.cn",
		"vpn.target-a.edu.cn",
		"webvpn.target-b.edu.cn",
		"sso-1.school-g.edu.cn",
		"app.news-demo.cn",
		"jsessionid-ums-tsgvpn2.target-a.edu.cn",
	}
	for _, h := range normal {
		if IsWebVPNExternalHost(h, "target-a.edu.cn") || IsWebVPNExternalHost(h, "example.edu.cn") || IsWebVPNExternalHost(h, "") {
			t.Errorf("false positive WebVPN external: %s", h)
		}
	}

	// External VPN excluded from asset tier and effective online
	a := model.Asset{Host: "app-cadmoremedia-com-s-111.tsgvpn2.target-a.edu.cn", Online: true, StatusCode: 200}
	ClassifyEdgeAsset(&a)
	if !a.IsExternalVPN || a.ServiceState != model.ServiceStateWebVPN || a.AssetTier != "core" || a.EffectiveOnline {
		t.Fatalf("unexpected WebVPN asset classification: %+v", a)
	}
}

func TestFaviconHTMLDiscovery(t *testing.T) {
	pngBytes := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<html><head><link href="/static/custom-icon.png" type="image/png" rel="icon"></head><body>ok</body></html>`))
		case "/static/custom-icon.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(pngBytes)
		default:
			// SPA fallback returning 200 HTML for /favicon.ico must NOT be hashed as icon
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>SPA fallback</body></html>"))
		}
	}))
	defer srv.Close()

	c := New(2)
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	got := c.FetchFaviconFromHTML(t.Context(), "http", hostPort, srv.URL+"/", `<link href="/static/custom-icon.png" rel="shortcut icon">`)
	want := mmh3Favicon(pngBytes)
	if got != want {
		t.Fatalf("expected custom link icon hash %s, got %s", want, got)
	}

	// Attribute order reversed + relative path
	href := extractIconHref(`<link rel="shortcut icon" type="image/x-icon" href="../fav.png">`)
	if href != "../fav.png" {
		t.Fatalf("expected relative icon href, got %q", href)
	}

	// Inline data URI
	b64 := base64.StdEncoding.EncodeToString(pngBytes)
	gotInline := c.FetchFaviconFromHTML(t.Context(), "http", hostPort, srv.URL+"/", `<link rel="icon" href="data:image/png;base64,`+b64+`">`)
	if gotInline != want {
		t.Fatalf("expected inline data URI icon hash %s, got %s", want, gotInline)
	}

	// Fake 200 HTML /favicon.ico must return empty
	gotFallback := c.FetchFaviconHash(t.Context(), "http", hostPort)
	if gotFallback != "" {
		t.Fatalf("expected SPA HTML fallback not to be hashed as favicon, got %s", gotFallback)
	}
}

func TestPortScanLevelsAndPrioritization(t *testing.T) {
	std := PortScanPorts("standard")
	ext := PortScanPorts("extended")
	if len(std) < 10 || len(ext) <= len(std) {
		t.Fatalf("expected extended ports to include standard + more, got std=%d ext=%d", len(std), len(ext))
	}

	// Build 100 hosts behind 1 big NAT gateway IP and 5 hosts on independent IPs; host limit 10
	var bases []model.Asset
	for i := 0; i < 100; i++ {
		bases = append(bases, model.Asset{Host: strings.Repeat("s", i%5+1) + string(rune('a'+i%26)) + ".example.edu.cn", IPs: "10.0.0.1", Online: true})
	}
	for i := 0; i < 5; i++ {
		bases = append(bases, model.Asset{Host: strings.TrimSpace(string(rune('z'-i))) + ".example.edu.cn", IPs: strings.Repeat("10.0.1.", 1) + string(rune('1'+i)), Online: true, Starred: i == 4})
	}
	picked := prioritizePortHosts(bases, 10)
	if len(picked) != 10 {
		t.Fatalf("expected 10 prioritized hosts, got %d", len(picked))
	}
	if !picked[0].Starred {
		t.Fatal("starred host must be prioritized first")
	}
	// Second pass must yield identical deterministic order
	picked2 := prioritizePortHosts(bases, 10)
	for i := range picked {
		if picked[i].Host != picked2[i].Host {
			t.Fatal("prioritizePortHosts is not deterministic")
		}
	}
}

func TestGenericFaviconAndOutlier(t *testing.T) {
	// Template favicon shared across many distinct titles
	var list []model.Asset
	titles := []string{"甲学院", "乙学院", "丙学院", "丁学院", "戊学院", "己学院"}
	for i, tt := range titles {
		list = append(list, model.Asset{
			Host:   strings.TrimSpace(strings.Join([]string{"dept", string(rune('1' + i))}, "")) + ".example.edu.cn",
			Online: true, StatusCode: 200, Title: tt, FaviconHash: "948310932", TechStack: "Nginx",
		})
	}
	// One gateway-based independent system (non-school login page) should get outlier tag
	gwCNAME := "nginx.example.edu.cn"
	for i := range list {
		list[i].CNAME = gwCNAME
	}
	list = append(list,
		model.Asset{Host: "a1.example.edu.cn", CNAME: gwCNAME, Online: true, StatusCode: 200, Title: "宿舍水电缴费平台", TechStack: "Nginx, ThinkPHP"},
		model.Asset{Host: "a2.example.edu.cn", CNAME: gwCNAME, Online: true, StatusCode: 200, Title: "理学院", TechStack: "Nginx"},
		model.Asset{Host: "a3.example.edu.cn", CNAME: gwCNAME, Online: true, StatusCode: 200, Title: "工学院", TechStack: "Nginx"},
	)
	ClassifyEdgeAssets(list)
	for _, a := range list {
		if a.FaviconHash == "948310932" && !model.HasTag(a.RiskTags, "shared_favicon") {
			t.Fatalf("expected generic favicon marked on %s", a.Host)
		}
	}
	foundOutlier := false
	for _, a := range list {
		if a.Host == "a1.example.edu.cn" && model.HasTag(a.RiskTags, "outlier") {
			foundOutlier = true
		}
	}
	if !foundOutlier {
		t.Fatal("expected divergent ThinkPHP system behind site-group gateway to be tagged outlier")
	}
}

func TestManualCategoryOverride(t *testing.T) {
	a := model.Asset{Host: "special.example.edu.cn", Online: true, StatusCode: 200, Title: "普通门户", ManualCategory: "运维与DevOps", ManualTier: "edge"}
	ClassifyEdgeAsset(&a)
	if a.AssetTier != "edge" || a.EdgeCategory != "运维与DevOps" || a.ManualCategory != "运维与DevOps" {
		t.Fatalf("manual category override not applied: %+v", a)
	}

	// Manual force to core suppresses automatic test edge classification
	b := model.Asset{Host: "test-admin.example.edu.cn", Online: true, StatusCode: 200, Title: "测试系统登录", HasPassword: true, ManualCategory: "core"}
	ClassifyEdgeAsset(&b)
	if b.AssetTier != "core" {
		t.Fatalf("expected manual core override, got %s/%s", b.AssetTier, b.EdgeCategory)
	}
}
