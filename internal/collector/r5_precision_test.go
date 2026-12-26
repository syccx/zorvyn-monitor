package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestR5StabilizeIPPoolNeverCollapsesRotatingPool(t *testing.T) {
	host := "pool-r5-rotate.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	var seed []string
	for i := 1; i <= 24; i++ {
		seed = append(seed, fmt.Sprintf("192.0.20.%d", i))
	}
	got := stabilizeIPPool(host, seed)
	if len(got) != 24 {
		t.Fatalf("expected 24 seed IPs, got %d", len(got))
	}
	// A subsequent 1-IP disjoint round-robin answer (e.g. .254) must NOT wipe the pool.
	got = stabilizeIPPool(host, []string{"192.0.20.254"})
	if len(got) < 24 {
		t.Fatalf("pool collapsed to %d IPs on disjoint rotating answer: %v", len(got), got)
	}
	has254 := false
	for _, ip := range got {
		if ip == "192.0.20.254" {
			has254 = true
		}
	}
	if !has254 {
		t.Fatalf("incoming .254 must be included in pool: %v", got)
	}
	// Two consecutive disjoint answers on a small pool confirm a clean migration.
	host2 := "pool-r5-migrate.example.edu.cn"
	clearDNSTestHost(host2)
	defer clearDNSTestHost(host2)
	stabilizeIPPool(host2, []string{"192.0.20.1", "192.0.20.2", "192.0.20.3", "192.0.20.4"})
	mig := []string{"203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13"}
	got = stabilizeIPPool(host2, mig)
	if len(got) != 8 {
		t.Fatalf("first disjoint answer should merge, got %v", got)
	}
	got = stabilizeIPPool(host2, mig)
	if len(got) != 4 {
		t.Fatalf("expected confirmed clean 4-IP migration to replace pool, got %v", got)
	}
}

func TestR5StabilizeIPPoolNumericTrimKeepsTail(t *testing.T) {
	host := "pool-r5-trim.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)
	var seed []string
	for i := 2; i <= 55; i++ {
		seed = append(seed, fmt.Sprintf("10.0.0.%d", i))
	}
	got := stabilizeIPPool(host, seed)
	if len(got) != 48 {
		t.Fatalf("expected cap at 48, got %d", len(got))
	}
	if got[0] != "10.0.0.2" {
		t.Fatalf("expected numeric IP sort (.2 first), got %v", got[0])
	}
}

func TestR5QueryDoHStrictNXDOMAINQuorum(t *testing.T) {
	// 2 endpoints: one NXDOMAIN, one HTTP 502 -> uncertain=true (not authoritative absence).
	srvNX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":3}`))
	}))
	defer srvNX.Close()
	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvErr.Close()

	old := dohEndpoints
	dohEndpoints = []string{srvNX.URL + "/r?name=%s", srvErr.URL + "/r?name=%s"}
	defer func() { dohEndpoints = old }()

	_, uncertain := queryDoHA(context.Background(), "partial-nx.example.edu.cn")
	if !uncertain {
		t.Fatal("partial NXDOMAIN with failing sibling resolver must be uncertain, not cached NXDOMAIN")
	}

	// All configured endpoints NXDOMAIN -> definitive uncertain=false.
	dohEndpoints = []string{srvNX.URL + "/r?name=%s", srvNX.URL + "/r?name=%s"}
	_, uncertain = queryDoHA(context.Background(), "all-nx.example.edu.cn")
	if uncertain {
		t.Fatal("unanimous NXDOMAIN from all configured endpoints must be definitive")
	}
}

func TestR5ResolveRealIPsSingleflightCoalesces(t *testing.T) {
	host := "singleflight-r5.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		// Delay DoH slightly so OS lookup is the winner and all goroutines overlap on it.
		time.Sleep(80 * time.Millisecond)
		w.Header().Set("Content-Type", "application/dns-json")
		_ = json.NewEncoder(w).Encode(map[string]any{"Status": 0, "Answer": []map[string]any{{"type": 1, "data": "203.0.113.88"}}})
	})
	oldLookup := lookupHostFn
	var calls atomic.Int32
	lookupHostFn = func(ctx context.Context, h string) ([]string, error) {
		calls.Add(1)
		time.Sleep(150 * time.Millisecond)
		return []string{"203.0.113.88"}, nil
	}
	defer func() { lookupHostFn = oldLookup }()

	var wg sync.WaitGroup
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ips, unc := ResolveRealIPsDetailed(context.Background(), host)
			if len(ips) != 1 || ips[0] != "203.0.113.88" || unc {
				t.Errorf("unexpected singleflight result: %v unc=%v", ips, unc)
			}
		}()
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("expected exactly 1 coalesced OS lookup, got %d", n)
	}
}

func TestR5MakePinnedDialerPerIPSubBudget(t *testing.T) {
	d := makePinnedDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		h, _, _ := net.SplitHostPort(addr)
		if h == "192.0.2.1" {
			// Simulate blackholed first IP: block until sub-context deadline.
			<-ctx.Done()
			return nil, ctx.Err()
		}
		// Second IP healthy: return a fake conn via local pipe.
		c1, _ := net.Pipe()
		return c1, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	ctx = withDialPin(ctx, "https", []string{"192.0.2.1", "192.0.2.2"})
	t0 := time.Now()
	conn, err := d(ctx, "tcp", "example.edu.cn:443")
	if err != nil {
		t.Fatalf("expected dial to succeed on second IP, got err=%v", err)
	}
	_ = conn.Close()
	if elapsed := time.Since(t0); elapsed > 4*time.Second {
		t.Fatalf("blackholed IP1 consumed too much budget (%s) and starved IP2", elapsed)
	}
}

func TestR5ResolveURLVariantSkipsHTTPSOnStrongHTTPAndTLSProtocolMismatch(t *testing.T) {
	// Plain-HTTP server counting how many connections receive TLS ClientHello bytes.
	var tlsAttempts atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, `<html><head><title>业务系统门户平台</title></head><body>业务内容管理平台 home page content</body></html>`)
	})}
	lnWrap := &countingListener{Listener: ln, onTLS: func() { tlsAttempts.Add(1) }}
	go srv.Serve(lnWrap)
	defer srv.Close()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	hp := net.JoinHostPort("127.0.0.1", port)
	c := New(4)
	// Use standard transport without TLS InsecureSkipVerify so TLS against plain HTTP yields protocol mismatch.
	base := model.Asset{Host: hp, IPs: "127.0.0.1"}
	out, _ := c.resolveURLVariant(context.Background(), &base, hp, []string{"http", "https"}, 3*time.Second, 65536)
	if out.Scheme != "http" || out.StatusCode != 200 {
		t.Fatalf("expected http 200 on strong plain HTTP server, got scheme=%s status=%d", out.Scheme, out.StatusCode)
	}
	if n := tlsAttempts.Load(); n != 0 {
		t.Fatalf("expected 0 TLS handshakes when http is preferred and strong, got %d", n)
	}

	// Now force https-first: https must NOT retry twice on protocol mismatch.
	tlsAttempts.Store(0)
	out2, _ := c.resolveURLVariant(context.Background(), &base, hp, []string{"https", "http"}, 3*time.Second, 65536)
	if out2.Scheme != "http" || out2.StatusCode != 200 {
		t.Fatalf("expected http 200 fallback after https protocol mismatch, got scheme=%s status=%d", out2.Scheme, out2.StatusCode)
	}
	if n := tlsAttempts.Load(); n != 1 {
		t.Fatalf("expected exactly 1 TLS attempt on deterministic protocol mismatch (no retry), got %d", n)
	}
}

type countingListener struct {
	net.Listener
	onTLS func()
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &peekConn{Conn: c, onTLS: l.onTLS}, nil
}

type peekConn struct {
	net.Conn
	once  sync.Once
	onTLS func()
}

func (p *peekConn) Read(b []byte) (int, error) {
	n, err := p.Conn.Read(b)
	if n > 0 {
		p.once.Do(func() {
			if b[0] == 0x16 { // TLS handshake record
				p.onTLS()
			}
		})
	}
	return n, err
}

func TestR5BuildExtraPortTasksInterleavesAndCovers(t *testing.T) {
	open := []extraPortPair{
		{ip: "203.0.113.1", port: "8080"}, {ip: "203.0.113.2", port: "8080"},
		{ip: "203.0.113.1", port: "801"}, {ip: "203.0.113.2", port: "801"},
	}
	hostsByIP := map[string][]model.Asset{
		"203.0.113.1": {{Host: "a.example.edu.cn"}},
		"203.0.113.2": {{Host: "b.example.edu.cn"}},
	}
	portRank := map[string]int{"8080": 0, "801": 1}
	ipRank := map[string]int{"203.0.113.1": 0, "203.0.113.2": 1}
	tasks := buildExtraPortTasks(open, hostsByIP, portRank, ipRank, 32, 3000, 1)
	if len(tasks) != 4 {
		t.Fatalf("expected 4 tasks, got %d", len(tasks))
	}
	// First two tasks should be the two distinct IPs on 8080, next two on 801 (interleaved).
	if !strings.Contains(tasks[0].Host, "a.example.edu.cn:8080") || !strings.Contains(tasks[1].Host, "b.example.edu.cn:8080") {
		t.Fatalf("expected interleaved first wave across IPs, got %+v", tasks)
	}
	if !strings.Contains(tasks[2].Host, "a.example.edu.cn:801") || !strings.Contains(tasks[3].Host, "b.example.edu.cn:801") {
		t.Fatalf("expected second wave ports 801, got %+v", tasks)
	}
}

func TestR5PrioNestedPairHostsIncludesUnparentedZones(t *testing.T) {
	existing := map[string]struct{}{} // fanya.<root> does NOT exist
	inner := []string{"fanya", "jxjy"}
	outer := []string{"course", "m"}
	got := prioNestedPairHosts("example.edu.cn", existing, inner, outer)
	want := map[string]bool{
		"course.fanya.example.edu.cn": false,
		"m.fanya.example.edu.cn":      false,
		"course.jxjy.example.edu.cn":  false,
		"m.jxjy.example.edu.cn":       false,
	}
	for _, h := range got {
		if _, ok := want[h]; ok {
			want[h] = true
		}
	}
	for h, seen := range want {
		if !seen {
			t.Fatalf("expected %s generated even when parent zone has no A record; got %v", h, got)
		}
	}
	// Already-known names are excluded.
	existing["course.fanya.example.edu.cn"] = struct{}{}
	for _, h := range prioNestedPairHosts("example.edu.cn", existing, inner, outer) {
		if h == "course.fanya.example.edu.cn" {
			t.Fatal("existing host should not be re-emitted by prioNestedPairHosts")
		}
	}
}

func TestR5WildcardPrivateZoneSkipsBaselineForPublicIP(t *testing.T) {
	wc := NewWildcardSet("vpnlab.example.edu.cn")
	wc.AddZone("vpnlab.example.edu.cn", []string{"10.10.99.145"})
	c := New(4)
	// Public asset on public IP: must not stall probing private 10.10.99.145 baselines.
	a := model.Asset{Host: "dept1.vpnlab.example.edu.cn", IPs: "198.51.101.232", Online: true, StatusCode: 200, Scheme: "http", Title: "某业务系统"}
	t0 := time.Now()
	z := wc.MatchZoneHTTP(context.Background(), c, &a)
	if z != "" {
		t.Fatalf("public IP asset must not be marked wildcard from private sinkhole zone, got %q", z)
	}
	if time.Since(t0) > time.Second {
		t.Fatalf("MatchZoneHTTP stalled on unreachable private zone baseline (%s)", time.Since(t0))
	}
	// Asset on the private wildcard pool IP itself still matches zone via IP intersection.
	a2 := model.Asset{Host: "rand.vpnlab.example.edu.cn", IPs: "10.10.99.145", Online: false}
	if z := wc.MatchZoneHTTP(context.Background(), c, &a2); z != "vpnlab.example.edu.cn" {
		t.Fatalf("offline private pool IP host should still match wildcard zone, got %q", z)
	}
}
