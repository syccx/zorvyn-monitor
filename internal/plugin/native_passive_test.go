package plugin

import (
	"context"
	"testing"
	"time"
)

func TestDedupInScopeHosts(t *testing.T) {
	in := []string{
		"*.Example.Edu.CN.",
		"oa.example.edu.cn",
		"oa.example.edu.cn.",
		"deep.sub.example.edu.cn",
		"evil-other.edu.cn",
		"example.edu.cn.evil.com",
		"not a host",
		"m_jxjy.example.edu.cn",
		"_dmarc.example.edu.cn",
		"-bad.example.edu.cn",
		"bad..host.example.edu.cn",
		"",
	}
	got := dedupInScopeHosts(in, "example.edu.cn")
	want := map[string]bool{
		"example.edu.cn":          true,
		"oa.example.edu.cn":       true,
		"deep.sub.example.edu.cn": true,
		"m_jxjy.example.edu.cn":   true,
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d hosts, got %v", len(want), got)
	}
	for _, h := range got {
		if !want[h] {
			t.Errorf("unexpected host %q in %v", h, got)
		}
	}
}

func TestRateGateSpacingAndCancellation(t *testing.T) {
	g := newRateGate(1, 40*time.Millisecond)
	ctx := context.Background()
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := g.acquire(ctx); err != nil {
			t.Fatal(err)
		}
		g.release()
	}
	if elapsed := time.Since(start); elapsed < 75*time.Millisecond {
		t.Fatalf("expected >= 2 intervals (~80ms) of spacing, got %v", elapsed)
	}

	// Saturate the single slot, then verify acquire respects context cancellation.
	if err := g.acquire(ctx); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Millisecond)
	defer cancel()
	err := g.acquire(cctx)
	g.release()
	if err == nil {
		t.Fatal("expected context deadline error when gate saturated")
	}
}

func TestIP138EdgeIPsExcludesReservedAndDuplicates(t *testing.T) {
	edges := ip138EdgeIPs(context.Background())
	seen := make(map[string]bool)
	for _, ip := range edges {
		if isReservedOrFakeIP138(ip) {
			t.Fatalf("reserved/fake IP %s must not be in edge list: %v", ip, edges)
		}
		if seen[ip] {
			t.Fatalf("duplicate edge %s in %v", ip, edges)
		}
		seen[ip] = true
	}
}
