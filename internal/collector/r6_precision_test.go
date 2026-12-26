package collector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

func TestR6StabilizeIPPoolSmallRRPoolNeverCollapses(t *testing.T) {
	host := "sltm-pool-r6.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	// Two-IP RR pool answering one A record at a time across cache expiry.
	first := stabilizeIPPool(host, []string{"192.0.2.107"})
	if len(first) != 1 {
		t.Fatalf("expected seed of 1 IP, got %v", first)
	}
	// 30 rapid alternating single-IP disjoint answers (cache-busting lookups within minutes).
	stabilizeIPPool(host, []string{"198.51.100.38"})
	ips := []string{"192.0.2.107", "198.51.100.38"}
	for i := 0; i < 30; i++ {
		got := stabilizeIPPool(host, []string{ips[i%2]})
		seenBoth := false
		hasAnyOld := false
		for _, ip := range got {
			if ip == "192.0.2.107" || ip == "198.51.100.38" {
				hasAnyOld = true
			}
		}
		if len(got) >= 2 {
			seenBoth = true
		}
		if !hasAnyOld || !seenBoth {
			t.Fatalf("iteration %d collapsed small RR pool: %v", i, got)
		}
	}
	// Forced time-separated disjoint observations on a 3-IP pool must also not wipe immediately.
	host2 := "small3-pool-r6.example.edu.cn"
	clearDNSTestHost(host2)
	defer clearDNSTestHost(host2)
	stabilizeIPPool(host2, []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"})
	dnsCacheStore.Lock()
	p := dnsCacheStore.pools[host2]
	p.disjointCount = 1
	p.disjointLast = time.Now().Add(-5 * time.Minute)
	dnsCacheStore.pools[host2] = p
	dnsCacheStore.Unlock()
	got := stabilizeIPPool(host2, []string{"198.51.100.9", "198.51.100.10"})
	if len(got) < 4 {
		t.Fatalf("small pool must union disjoint substantial answer rather than wipe: %v", got)
	}
}

func TestR6ResolveDiscoveryAddrsRetriesPastUncertainCache(t *testing.T) {
	host := "uncertain-retry-r6.example.edu.cn"
	clearDNSTestHost(host)
	defer clearDNSTestHost(host)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_ = json.NewEncoder(w).Encode(map[string]any{"Status": 0, "Answer": []map[string]any{{"type": 1, "data": "203.0.113.77"}}})
	}))
	defer srv.Close()

	oldEps := dohEndpoints
	oldLookup := lookupHostFn
	dohEndpoints = []string{srv.URL + "/?name=%s"}
	var lookups atomic.Int32
	lookupHostFn = func(ctx context.Context, h string) ([]string, error) {
		if lookups.Add(1) == 1 {
			// First lookup fails -> uncertain; DoH also forced to error on first round via flag below.
			return nil, context.DeadlineExceeded
		}
		return []string{"203.0.113.77"}, nil
	}
	defer func() { dohEndpoints = oldEps; lookupHostFn = oldLookup }()

	// Pre-seed an uncertain cache entry (TTL 8s) that would normally short-circuit for 8s.
	putCachedDNS(host, nil, true)
	ips := resolveDiscoveryAddrs(context.Background(), host)
	if len(ips) == 0 || ips[0] != "203.0.113.77" {
		t.Fatalf("resolveDiscoveryAddrs did not bypass uncertain cache on retry: %v", ips)
	}
}

func TestR6ResolveURLVariantSkipsHTTPOnStrongHTTPS(t *testing.T) {
	var httpHits atomic.Int32
	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>302 Found</title></head><body>redirect</body></html>`))
	}))
	defer srvHTTP.Close()

	srvTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>统一身份认证登录平台</title></head><body><form><input type="password" name="pwd"></form>` + strings.Repeat(" ", 1100) + `</body></html>`))
	}))
	defer srvTLS.Close()

	httpsHP := strings.TrimPrefix(srvTLS.URL, "https://")
	httpHP := strings.TrimPrefix(srvHTTP.URL, "http://")
	_, httpPort, _ := strings.Cut(httpHP, ":")

	c := New(4)
	c.uaRecheck = false
	c.httpClient.Transport = &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{}
			if strings.HasSuffix(addr, ":443") {
				return d.DialContext(ctx, network, httpsHP)
			}
			return d.DialContext(ctx, network, "127.0.0.1:"+httpPort)
		},
	}

	base := model.Asset{Host: "strong.example.test", IPs: "127.0.0.1", Scheme: "https"}
	out, _ := c.resolveURLVariant(context.Background(), &base, "strong.example.test", []string{"https", "http"}, 4*time.Second, 64*1024)
	if !out.Online || out.Scheme != "https" || out.StatusCode != 200 {
		t.Fatalf("expected strong HTTPS 200, got scheme=%s status=%d online=%v", out.Scheme, out.StatusCode, out.Online)
	}
	if httpHits.Load() != 0 {
		t.Fatalf("strong HTTPS login page must not trigger redundant plain HTTP probe, got %d http hits", httpHits.Load())
	}
}
