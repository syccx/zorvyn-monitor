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

func TestHTTPBaselineWildcardRescuesVPNAppsAndDropsMirrors(t *testing.T) {
	// Two local TLS servers behind one virtual IP (simulated via testDialMapper):
	// zone is *.wc.example.edu.cn -> 203.0.113.50
	// Gateway behavior:
	//   - Random Host under *.wc.example.edu.cn -> 401 {"msg":"请先登录"} (190-ish bytes) OR a uniform parking page
	//   - Real app vhosts (portal.wc..., jw.wc...) -> distinct login page with password input
	// Also root *.parkexample.test -> rotating pool 198.51.100.1/198.51.100.2 all returning identical parking page.

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		switch {
		case strings.HasSuffix(host, ".parkexample.test"):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			fmt.Fprintf(w, `<html><head><title>www.parkexample.test-官网首页</title></head><body><p>您正在访问的域名可以转让!</p></body></html>`)
		case strings.HasPrefix(host, "portal.wc.example.edu.cn") || strings.HasPrefix(host, "jw.wc.example.edu.cn"):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			fmt.Fprintf(w, `<html><head><title>%s - 统一身份认证</title></head><body><form><input type="password" name="pwd"/></form></body></html>`, host)
		default:
			// wildcard catch-all JSON bounce
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			fmt.Fprintf(w, `{"msg":"请先登录","code":401,"loginUrl":"https://sso.example.edu.cn/login"}`)
		}
	}))
	defer httpSrv.Close()
	srvHostPort := strings.TrimPrefix(httpSrv.URL, "http://")

	// Wire test DNS
	oldLookup := lookupHostFn
	lookupHostFn = func(ctx context.Context, host string) ([]string, error) {
		switch {
		case host == "wc.example.edu.cn" || host == "example.edu.cn":
			return []string{"203.0.113.1"}, nil
		case strings.HasSuffix(host, ".wc.example.edu.cn") || host == "portal.wc.example.edu.cn":
			return []string{"203.0.113.50"}, nil
		case strings.HasSuffix(host, ".parkexample.test"):
			// round-robin pool: return a deterministic rotating-looking subset based on label length
			if len(host)%2 == 0 {
				return []string{"198.51.100.1"}, nil
			}
			return []string{"198.51.100.2"}, nil
		}
		return nil, fmt.Errorf("no such host")
	}
	defer func() { lookupHostFn = oldLookup }()

	// DNS cache must not bleed between tests
	dnsCacheStore.Lock()
	dnsCacheStore.items = map[string]dnsCacheEntry{}
	dnsCacheStore.pools = map[string]dnsPoolEntry{}
	dnsCacheStore.Unlock()

	// Route HTTP and HTTPS via dial mapper: for https we cannot easily use httptest TLS IP with custom SNI unless
	// transport dials tlsHostPort. requestOnce uses c.httpClient.Transport DialContext — override c.httpClient for test.
	// Test the pure HTTP port via custom httpClient with plain http for parkexample, and https client for wc
	httpCli := httpSrv.Client()

	cHTTP := New(8)
	cHTTP.httpClient = httpCli
	cHTTP.uaRecheck = false

	// Wildcard set for parkexample.test with pool IPs {198.51.100.1, 198.51.100.2}
	wcPark := NewWildcardSet("parkexample.test")
	wcPark.AddZone("parkexample.test", []string{"198.51.100.1", "198.51.100.2"})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// Make requestOnce hit httpSrv for parkexample via testDialMapper
	oldMapper := testDialMapper
	testDialMapper = func(scheme, hostPort string) (string, bool) {
		if strings.HasSuffix(strings.Split(hostPort, ":")[0], ".parkexample.test") || hostPort == "parkexample.test" {
			return srvHostPort, true
		}
		return "", false
	}
	defer func() { testDialMapper = oldMapper }()

	// probeOne via HTTP path only: patch https port dial fails so it falls to http
	// Use httpSrv directly by overriding transport DialContext for non-mapped https addresses -> redirect to httpSrv port with scheme http?
	// Simpler: test MatchZoneHTTP directly on probed assets from requestOnce over http.
	for _, h := range []string{"a.parkexample.test", "b.parkexample.test", "c.parkexample.test"} {
		resp, body, clen, ok := cHTTP.requestOnce(ctx, "http", h, h, 4*time.Second, 128*1024, false)
		if !ok {
			t.Fatalf("requestOnce failed for %s", h)
		}
		a := model.Asset{Host: h, IPs: "198.51.100.2", Online: true, Scheme: "http"}
		cHTTP.fillHTTPAsset(ctx, &a, resp, body, clen, h, "http://"+h, false)
		if z := wcPark.MatchZoneHTTP(ctx, cHTTP, &a); z == "" {
			t.Fatalf("round-robin wildcard parking mirror %s (IP .2 not in exact sample or .1) must be caught by HTTP baseline, got z=%q", h, z)
		}
	}

	// Token label check under DNS wildcard zone
	if !isRandomTokenLabel("2ua0d1i5h7vtynp1phzt6h39ab09hr") {
		t.Fatal("expected 32-char mixed hex token label to be detected as random token")
	}
	if isRandomTokenLabel("demo-online-2026") {
		t.Fatal("normal hyphenated label must not be flagged as random token")
	}
}

func TestExcludeListExactAndKeywordSemantics(t *testing.T) {
	ex := parseExcludes("*.test.target-a.edu.cn,static,cdn.example.com")
	cases := map[string]bool{
		"a.test.target-a.edu.cn":       true,
		"deep.a.test.target-a.edu.cn":  true,
		"test.target-a.edu.cn":         true,
		"mytest.target-a.edu.cn":       false, // must not substring-match domain ex
		"cdn.example.com":              true,
		"img.cdn.example.com":          true,
		"notcdn.example.com.evil":      false,
		"static.target-a.edu.cn":       true, // keyword match
		"static2.target-a.edu.cn:8080": true, // host:port keyword match
		"www.target-a.edu.cn":          false,
	}
	for h, want := range cases {
		if got := isExcluded(h, ex); got != want {
			t.Errorf("isExcluded(%q) = %v, want %v", h, got, want)
		}
	}
}

func TestPortScanExpandedAndStable(t *testing.T) {
	std := PortScanPorts("standard")
	ext := PortScanPorts("extended")
	has801, has10443 := false, false
	for _, p := range std {
		if p == "801" {
			has801 = true
		}
		if p == "10443" {
			has10443 = true
		}
	}
	if !has801 || !has10443 {
		t.Fatalf("standard ports missing 801/10443: %v", std)
	}
	if len(ext) <= len(std) {
		t.Fatalf("extended must have more ports than standard: std=%d ext=%d", len(std), len(ext))
	}
	// dedup check
	seen := map[string]bool{}
	for _, p := range ext {
		if seen[p] {
			t.Fatalf("duplicate port %s", p)
		}
		seen[p] = true
	}
}

func TestProbeSingleHostPortFillsIPsOnHTTPSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(200)
		fmt.Fprint(w, `<html><head><title>Test Port App</title></head><body>ok</body></html>`)
	}))
	defer srv.Close()
	hp := strings.TrimPrefix(srv.URL, "http://")
	_, port, _ := strings.Cut(hp, ":")

	oldLookup := lookupHostFn
	lookupHostFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"203.0.113.77"}, nil
	}
	defer func() { lookupHostFn = oldLookup }()
	dnsCacheStore.Lock()
	dnsCacheStore.items = map[string]dnsCacheEntry{}
	dnsCacheStore.Unlock()

	// Force DNS to 127.0.0.1 for actual TCP dial via custom transport
	c := New(4)
	tr := c.httpClient.Transport.(*http.Transport).Clone()
	origDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, p, _ := strings.Cut(addr, ":")
		if h == "portapp.example.edu.cn" {
			addr = "127.0.0.1:" + p
		}
		return origDial(ctx, network, addr)
	}
	c.httpClient.Transport = tr
	c.uaRecheck = false

	a := c.probeSingleHostPort(context.Background(), 1, model.Asset{
		TargetID: 1, Host: "portapp.example.edu.cn:" + port,
	}, false)
	if !a.Online || a.StatusCode != 200 {
		t.Fatalf("expected online 200, got online=%v status=%d", a.Online, a.StatusCode)
	}
	if a.IPs == "" {
		t.Fatalf("host:port HTTP success must populate IPs (was empty before fix)")
	}
	if a.LastResolvedAt == nil {
		t.Fatal("LastResolvedAt must be populated")
	}
}

func TestProbeOneWildcardTLSRescueAndSuppress(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		switch {
		case strings.HasPrefix(host, "portal.wc.example.edu.cn"):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			fmt.Fprint(w, `<html><head><title>统一身份认证平台</title></head><body><form><input type="password" name="password"/></form></body></html>`)
		case strings.HasPrefix(host, "jw.wc.example.edu.cn"):
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(200)
			fmt.Fprint(w, `<html><head><title>教务管理系统</title></head><body><form><input type="password"/></form></body></html>`)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			fmt.Fprint(w, `{"msg":"请先登录","code":401,"loginUrl":"https://authserver.example.edu.cn/login?service=http%3A%2F%2Fwc.example.edu.cn"}`)
		}
	}))
	defer srv.Close()
	srvHP := strings.TrimPrefix(srv.URL, "https://")

	oldLookup := lookupHostFn
	lookupHostFn = func(ctx context.Context, host string) ([]string, error) {
		return []string{"203.0.113.50"}, nil
	}
	defer func() { lookupHostFn = oldLookup }()
	dnsCacheStore.Lock()
	dnsCacheStore.items = map[string]dnsCacheEntry{}
	dnsCacheStore.pools = map[string]dnsPoolEntry{}
	dnsCacheStore.Unlock()

	col := New(8)
	col.uaRecheck = false
	baseTr := srv.Client().Transport.(*http.Transport).Clone()
	baseTr.TLSClientConfig.InsecureSkipVerify = true
	origDial := baseTr.DialContext
	baseTr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Route all 443 traffic to our local TLS server regardless of SNI
		_, p, _ := net.SplitHostPort(addr)
		if p == "443" {
			addr = srvHP
		}
		return origDial(ctx, network, addr)
	}
	col.httpClient.Transport = baseTr
	col.httpClient.Timeout = 6 * time.Second

	wc := NewWildcardSet("example.edu.cn")
	wc.AddZone("wc.example.edu.cn", []string{"203.0.113.50"})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cases := map[string]bool{
		"portal.wc.example.edu.cn":             true,  // real app differing from random baseline -> NOT wildcard
		"jw.wc.example.edu.cn":                 true,  // real app differing from random baseline -> NOT wildcard
		"a1b2c3.wc.example.edu.cn":             false, // matches random baseline 401 -> wildcard
		"totally-random-xyz.wc.example.edu.cn": false,
	}
	for h, wantKeep := range cases {
		a := col.probeOne(ctx, 1, h, wc, time.Now())
		isWild := a.WildcardZone != ""
		if wantKeep && isWild {
			t.Errorf("%s: real VPN app was wrongly marked wildcard (%s)! online=%v status=%d title=%q", h, a.WildcardZone, a.Online, a.StatusCode, a.Title)
		}
		if !wantKeep && !isWild {
			t.Errorf("%s: wildcard catch-all response must be marked wildcard, got online=%v status=%d", h, a.Online, a.StatusCode)
		}
	}
}
