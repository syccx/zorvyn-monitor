package collector

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestZoneIPIntersectSlash16Pools(t *testing.T) {
	poolSet := map[string]bool{"198.51.40.224": true, "198.51.43.98": true}
	if !zoneIPIntersect("school-b.test", []string{"198.51.41.15"}, poolSet) {
		t.Fatal("multi-/24 wildcard pool in 198.51/16 must match another /24 in 198.51/16")
	}
	if zoneIPIntersect("school-b.test", []string{"198.52.40.15"}, poolSet) {
		t.Fatal("different /16 must not match")
	}
	single24 := map[string]bool{"203.0.96.26": true, "203.0.96.99": true}
	if zoneIPIntersect("target-a.test", []string{"203.0.95.10"}, single24) {
		t.Fatal("single-/24 gateway pool must NOT trigger /16 matching")
	}
	if !zoneIPIntersect("target-a.test", []string{"203.0.96.200"}, single24) {
		t.Fatal("exact /24 overlap must match")
	}
}

func TestLooksLikeMirrorHomepageTitleCases(t *testing.T) {
	cases := []struct {
		host, title string
		want        bool
	}{
		{"omp.school-b.net", "www.school-b.net-官网首页", true},
		{"computer-test.school-b.net", "www.school-b.net-官网首页", true},
		{"www.school-b.net", "www.school-b.net-官网首页", false},
		{"omp.school-b.net:8080", "www.school-b.net-官网首页", true},
		{"oa.school-b.net", "办公自动化系统", false},
	}
	for _, tc := range cases {
		if got := looksLikeMirrorHomepageTitle(tc.host, tc.title); got != tc.want {
			t.Errorf("looksLikeMirrorHomepageTitle(%q, %q) = %v, want %v", tc.host, tc.title, got, tc.want)
		}
	}
}

func TestMatchZoneHTTPOfflinePublicIPNotWildcard(t *testing.T) {
	wc := NewWildcardSet("target-a.test")
	wc.AddZone("target-a.test", []string{"10.10.99.145"})
	ctx := context.Background()
	c := New(2)

	// Public non-wildcard IP that merely failed HTTP must NOT be marked wildcard.
	a := model.Asset{Host: "dept1.target-a.test", IPs: "198.51.101.232", Online: false}
	if z := wc.MatchZoneHTTP(ctx, c, &a); z != "" {
		t.Fatalf("public non-wildcard IP host must not be marked wildcard on HTTP failure, got zone=%s", z)
	}
	// Mixed IPs including a non-wildcard public IP must also NOT be marked wildcard.
	a.IPs = "10.10.99.145,198.51.101.232"
	if z := wc.MatchZoneHTTP(ctx, c, &a); z != "" {
		t.Fatalf("mixed public + wildcard pool IP host must not be marked wildcard on HTTP failure, got zone=%s", z)
	}
	// Pure wildcard-pool IP that failed HTTP IS a wildcard placeholder.
	a.IPs = "10.10.99.145"
	if z := wc.MatchZoneHTTP(ctx, c, &a); z != "target-a.test" {
		t.Fatalf("wildcard pool IP failure should match zone target-a.test, got %q", z)
	}
	// Empty IPs (NXDOMAIN) under a wildcard zone IS a wildcard placeholder.
	a.IPs = ""
	if z := wc.MatchZoneHTTP(ctx, c, &a); z != "target-a.test" {
		t.Fatalf("NXDOMAIN under wildcard zone should match zone target-a.test, got %q", z)
	}
	// DNS-uncertain hosts are never marked.
	a.IPs = "10.10.99.145"
	a.DNSUncertain = true
	if z := wc.MatchZoneHTTP(ctx, c, &a); z != "" {
		t.Fatalf("DNSUncertain host must never be marked wildcard, got %q", z)
	}
}

func TestResolveURLVariantFirstHop3xxIdentityAndNoFollow(t *testing.T) {
	landingSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		fmt.Fprint(w, `<html><head><title>统一身份认证平台</title></head><body>`+strings.Repeat("login form ", 200)+`</body></html>`)
	}))
	defer landingSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", landingSrv.URL+"/cas/login")
		w.WriteHeader(302)
	}))
	defer httpSrv.Close()

	col := New(4)
	col.uaRecheck = false
	tr := http.DefaultTransport.(*http.Transport).Clone()
	origDial := (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	httpHP := strings.TrimPrefix(httpSrv.URL, "http://")
	landingHP := strings.TrimPrefix(landingSrv.URL, "http://")
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		if p == "80" {
			return origDial(ctx, network, httpHP)
		}
		_ = landingHP
		return origDial(ctx, network, addr)
	}
	col.httpClient.Transport = tr

	base := model.Asset{TargetID: 42, Host: "zsxt.example.edu.cn", IPs: "127.0.0.1"}
	out, _ := col.resolveURLVariant(context.Background(), &base, base.Host, []string{"http"}, 4*time.Second, 256*1024)
	if out.Host != base.Host || out.IPs != base.IPs || out.TargetID != base.TargetID {
		t.Fatalf("identity fields mutated: host=%q ips=%q tid=%d", out.Host, out.IPs, out.TargetID)
	}
	if out.StatusCode != 302 || out.Scheme != "http" {
		t.Fatalf("expected deterministic first-hop 302 preserved, got %d (%s)", out.StatusCode, out.Scheme)
	}
}

func TestGatewayBaselineKeepsTitled200SPAShell(t *testing.T) {
	// Server returns the exact same branded campus SPA shell (titled 200) for EVERY Host
	// header, including random unknown Hosts — same pattern as 203.0.74.100 ("省实验中学").
	body := `<html><head><title>省实验中学</title></head><body><div id="app"></div><script src="/static/js/app.js"></script></body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	srvHP := strings.TrimPrefix(srv.URL, "http://")

	oldMapper := testDialMapper
	testDialMapper = func(scheme, hostPort string) (string, bool) {
		if scheme == "http" {
			return srvHP, true
		}
		return "", false
	}
	defer func() { testDialMapper = oldMapper }()

	col := New(4)
	assets := make([]model.Asset, 0, 6)
	for _, h := range []string{"admin1-sams.example.edu.cn", "guard1-sams.example.edu.cn", "teacher1-sams.example.edu.cn", "parent1-sams.example.edu.cn", "rating1-sams.example.edu.cn", "sdc.example.edu.cn"} {
		assets = append(assets, model.Asset{
			Host: h, IPs: "192.0.2.10", Scheme: "http", Online: true, StatusCode: 200,
			Title: "省实验中学", ContentLength: int64(len(body)), DOMHash: computeDOMHash(body), Server: "nginx",
		})
	}
	col.ApplyGatewayBaselines(context.Background(), assets, nil)
	for _, a := range assets {
		if a.ProxyDefault || a.ServiceState == model.ServiceStateProxyDefault {
			t.Errorf("titled business 200 SPA host %s wrongly flagged proxy_default (state=%s)", a.Host, a.ServiceState)
		}
	}
}

func TestGatewayBaselineStillFlagsDefaultServerPage(t *testing.T) {
	body := `<html><head><title>Welcome to nginx!</title></head><body>` + strings.Repeat("<p>Welcome to nginx default page</p>", 20) + `</body></html>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	srvHP := strings.TrimPrefix(srv.URL, "http://")

	oldMapper := testDialMapper
	testDialMapper = func(scheme, hostPort string) (string, bool) {
		if scheme == "http" {
			return srvHP, true
		}
		return "", false
	}
	defer func() { testDialMapper = oldMapper }()

	col := New(4)
	assets := make([]model.Asset, 0, 6)
	for _, h := range []string{"dead1.example.edu.cn", "dead2.example.edu.cn", "dead3.example.edu.cn", "dead4.example.edu.cn", "dead5.example.edu.cn", "dead6.example.edu.cn"} {
		assets = append(assets, model.Asset{
			Host: h, IPs: "192.0.2.10", Scheme: "http", Online: true, StatusCode: 200,
			Title: "Welcome to nginx!", ContentLength: int64(len(body)), DOMHash: computeDOMHash(body), Server: "nginx",
		})
	}
	col.ApplyGatewayBaselines(context.Background(), assets, nil)
	flagged := 0
	for _, a := range assets {
		if a.ProxyDefault || a.ServiceState == model.ServiceStateProxyDefault {
			flagged++
		}
	}
	if flagged != len(assets) {
		t.Fatalf("expected all %d default-page hosts flagged proxy_default, got %d", len(assets), flagged)
	}
}

func TestPrioritizePortHostsPrefersBusinessOverSoft404(t *testing.T) {
	base := []model.Asset{
		{Host: "soft.example.edu.cn", IPs: "203.0.113.10", Online: true, StatusCode: 404, ServiceState: model.ServiceStateSoft404},
		{Host: "biz.example.edu.cn", IPs: "203.0.113.20,203.0.113.21", Online: true, StatusCode: 200, ServiceState: model.ServiceStateLive},
		{Host: "soft2.example.edu.cn", IPs: "203.0.113.11", Online: true, StatusCode: 404, ServiceState: model.ServiceStateSoft404},
		{Host: "soft3.example.edu.cn", IPs: "203.0.113.12", Online: true, StatusCode: 404, ServiceState: model.ServiceStateSoft404},
	}
	got := prioritizePortHosts(base, 1)
	if len(got) != 1 || got[0].Host != "biz.example.edu.cn" {
		t.Fatalf("expected live business host prioritized first, got %+v", got)
	}
}
