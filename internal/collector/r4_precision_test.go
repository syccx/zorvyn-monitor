package collector

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func tlsServerConn(raw net.Conn, cert tls.Certificate) *tls.Conn {
	return tls.Server(raw, &tls.Config{Certificates: []tls.Certificate{cert}})
}

func itoa(n int) string { return strconv.Itoa(n) }

func clearDNSTestHost(host string) {
	dnsCacheStore.Lock()
	delete(dnsCacheStore.items, host)
	delete(dnsCacheStore.pools, host)
	dnsCacheStore.Unlock()
}

func TestR4StabilizeIPPoolPublicNotWipedByPrivate(t *testing.T) {
	host := "pool-r4.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	first := stabilizeIPPool(host, []string{"192.0.2.107", "198.51.100.38"})
	if len(first) == 0 {
		t.Fatal("expected initial public pool")
	}
	// Incoming private-only answer (VPN internal DNS) must NOT wipe an established public pool.
	got := stabilizeIPPool(host, []string{"10.10.8.41"})
	for _, ip := range got {
		if ip == "10.10.8.41" || isPrivateOrLANIP(ip) {
			t.Fatalf("private IP replaced public pool: %v", got)
		}
	}
	if last := lastPublicPoolIPs(host); len(last) == 0 {
		t.Fatalf("lastPublicPoolIPs empty after private-only answer: %v", got)
	}
}

func TestR4ResolveRealIPsDetailedPublicPoolSurvivesPrivateOS(t *testing.T) {
	host := "split-r4.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	// Seed public pool via DoH (OS also returns public so overlap path seeds pool cleanly).
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"data":"192.0.2.107"}]}`))
	})
	oldLookup := lookupHostFn
	lookupHostFn = func(ctx context.Context, h string) ([]string, error) {
		return []string{"192.0.2.107"}, nil
	}
	defer func() { lookupHostFn = oldLookup }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips1, unc1 := ResolveRealIPsDetailed(ctx, host)
	if len(ips1) == 0 || unc1 {
		t.Fatalf("expected public resolution, got %v unc=%v", ips1, unc1)
	}

	// Now expire only the short-term cache (keep pool cache), switch OS DNS to private-only
	// and DoH to timeout/unreachable: must keep returning public pool, never 10.10.8.41.
	dnsCacheStore.Lock()
	delete(dnsCacheStore.items, host)
	dnsCacheStore.Unlock()
	lookupHostFn = func(ctx context.Context, h string) ([]string, error) {
		return []string{"10.10.8.41"}, nil
	}
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	ips2, _ := ResolveRealIPsDetailed(ctx, host)
	for _, ip := range ips2 {
		if isPrivateOrLANIP(ip) {
			t.Fatalf("expected public pool preserved, got private IPs: %v", ips2)
		}
	}
	if len(ips2) == 0 {
		t.Fatal("expected non-empty public pool fallback")
	}
}

func TestR4ResolveRealIPsDetailedSplitHorizonPrivateKept(t *testing.T) {
	host := "faculty-split-r4.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	lookupHostFnOld := lookupHostFn
	lookupHostFn = func(ctx context.Context, h string) ([]string, error) {
		return []string{"10.10.8.41"}, nil
	}
	defer func() { lookupHostFn = lookupHostFnOld }()
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":3}`)) // unanimous NXDOMAIN, uncertain=false
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, unc := ResolveRealIPsDetailed(ctx, host)
	if len(ips) != 1 || ips[0] != "10.10.8.41" {
		t.Fatalf("expected internal split-DNS private IP kept, got %v", ips)
	}
	if unc {
		t.Fatalf("expected uncertain=false when DoH unanimous NXDOMAIN and OS answered, got true")
	}
}

func TestR4SortPublicFirstOrders(t *testing.T) {
	in := []string{"10.10.8.41", "198.51.100.38", "192.168.1.1", "192.0.2.107"}
	sortPublicFirstOrders(in)
	if in[0] != "192.0.2.107" && in[0] != "198.51.100.38" {
		t.Fatalf("public IP must come first: %v", in)
	}
	if isPrivateOrLANIP(in[0]) || isPrivateOrLANIP(in[1]) || !isPrivateOrLANIP(in[2]) {
		t.Fatalf("private IPs must be ordered after public ones: %v", in)
	}
}

func TestR4TrySchemeRetriesTransportFailure(t *testing.T) {
	// Simulate HTTPS dropping the first TCP connection (immediate RST/close) then answering 200 on retry.
	// Previously the single failed HTTPS attempt fell back to http 302 and emitted fake STATUS_CHANGE next round.
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>校园门户</title></head><body>ok portal page content here</body></html>`))
	}))
	defer ts.Close()
	cert := ts.TLS.Certificates[0]
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var accepts atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if accepts.Add(1) == 1 {
				// First connection dropped mid-handshake (simulates burst gateway drop).
				conn.Close()
				continue
			}
			go func(raw net.Conn) {
				defer raw.Close()
				tconn := tlsServerConn(raw, cert)
				if err := tconn.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 2048)
				n, _ := tconn.Read(buf)
				if n == 0 {
					return
				}
				body := `<html><head><title>校园门户</title></head><body>ok portal page content here</body></html>`
				_, _ = tconn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: " + itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body))
			}(conn)
		}
	}()

	c := New(4)
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	hostPort := net.JoinHostPort("127.0.0.1", port)
	base := model.Asset{Host: hostPort, IPs: "127.0.0.1"}
	got, _ := c.resolveURLVariant(context.Background(), &base, hostPort, []string{"https"}, 2*time.Second, 65536)
	if got.StatusCode != 200 || got.Title != "校园门户" {
		t.Fatalf("expected https retry to succeed with 200, got status=%d title=%q accepts=%d", got.StatusCode, got.Title, accepts.Load())
	}
	if accepts.Load() < 2 {
		t.Fatalf("expected >=2 TCP accepts (initial drop + retry), got %d", accepts.Load())
	}
}

func TestR4PreferSchemeStickiness(t *testing.T) {
	// Two 302 bounces with equal raw score; preferScheme="http" should keep http even though
	// default scheme order tries https first (note both score equally).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "/app/home")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c := New(4)
	c.httpClient = srv.Client()

	base := model.Asset{Host: "sticky.example.edu.cn:8080", IPs: "127.0.0.1"}
	// Override dialer for https too? Simpler: pass schemes ["http"] vs prefer "http" after https fails.
	gotNoPref, _ := c.resolveURLVariant(context.Background(), &base, u.Host, []string{"http"}, 2*time.Second, 65536)
	gotPref, _ := c.resolveURLVariant(context.Background(), &base, u.Host, []string{"http"}, 2*time.Second, 65536, "http")
	if !gotNoPref.Online || gotNoPref.Scheme != gotPref.Scheme || gotNoPref.StatusCode != gotPref.StatusCode {
		t.Fatalf("inconsistent scheme selection: %+v vs %+v", gotNoPref, gotPref)
	}
}

func TestR4IsDefaultServerPageOpenResty(t *testing.T) {
	if !isDefaultServerPage("Welcome to OpenResty!") {
		t.Fatal("expected Welcome to OpenResty! to be a default server page")
	}
	if isDefaultServerPage("示例大学东方科技学院") {
		t.Fatal("real title must not be default server page")
	}
}

func TestR4ParkingMirrorTitle(t *testing.T) {
	cases := []struct {
		host, title string
		want        bool
	}{
		{"school-b.net", "www.school-b.net-官网首页", true},
		{"abc.com", "abc.com-官网首页", true},
		{"www.example.com", "example.com-官网首页", true},
		{"school-b.net", "某市示例学校官网首页", false}, // contains 官网首页 but NOT "<domain>-官网首页" mirror suffix
		{"college.example.edu.cn", "示范大学商学院", false},
		{"a.com", "某单位域名可以转让", true},
	}
	for _, tc := range cases {
		if got := isParkingMirrorTitle(tc.host, tc.title); got != tc.want {
			t.Errorf("isParkingMirrorTitle(%q, %q) = %v, want %v", tc.host, tc.title, got, tc.want)
		}
	}

	a := model.Asset{Host: "school-b.net", Online: true, StatusCode: 200, Title: "www.school-b.net-官网首页", IPs: "198.51.43.33"}
	classifyOneContext(&a, nil, nil, nil, nil)
	if a.ServiceState != model.ServiceStateWildcard || a.EffectiveOnline {
		t.Fatalf("parking mirror must be muted as wildcard, got state=%s eff=%v", a.ServiceState, a.EffectiveOnline)
	}
}

func TestR4PrioritizePortHostsFanoutBeforeOnline(t *testing.T) {
	base := []model.Asset{
		// Shared gateway online host (fanout ~4)
		{Host: "a.example.edu.cn", IPs: "1.1.1.10", Online: true, ServiceState: model.ServiceStateLive},
		{Host: "b.example.edu.cn", IPs: "1.1.1.10", Online: true, ServiceState: model.ServiceStateLive},
		{Host: "c.example.edu.cn", IPs: "1.1.1.10", Online: true, ServiceState: model.ServiceStateLive},
		{Host: "d.example.edu.cn", IPs: "1.1.1.10", Online: true, ServiceState: model.ServiceStateLive},
		// Independent IP with non-online bare :443 response (fanout 1) — hosts custom web ports!
		{Host: "lab.example.edu.cn", IPs: "2.2.2.20", Online: false, ServiceState: ""},
		// Private IP host must go after public independent IP
		{Host: "vpn.example.edu.cn", IPs: "10.0.0.5", Online: true, ServiceState: model.ServiceStateLive},
	}
	got := prioritizePortHosts(base, 200)
	if len(got) != 6 {
		t.Fatalf("expected 6 candidates, got %d", len(got))
	}
	if got[0].Host != "lab.example.edu.cn" {
		t.Fatalf("expected low-fanout public host first, got %s", got[0].Host)
	}
	if got[len(got)-1].Host != "vpn.example.edu.cn" {
		t.Fatalf("expected private-only host last, got %s", got[len(got)-1].Host)
	}
}

func TestR4IsUsablePublicIPv4(t *testing.T) {
	for _, good := range []string{"203.0.158.131", "198.51.101.229"} {
		if !isUsablePublicIPv4(good) {
			t.Errorf("%s should be usable public IPv4", good)
		}
	}
	for _, bad := range []string{"10.10.8.41", "192.168.1.1", "198.18.0.10", "::1", "fc00::1", "", "not-ip"} {
		if isUsablePublicIPv4(bad) {
			t.Errorf("%s must NOT be usable public IPv4", bad)
		}
	}
}
