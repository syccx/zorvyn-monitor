package collector

import (
	"net/http"
	"strings"
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestWappalyzerOfficialIntegration(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "Apache")
	body := `<html><head><title>My Blog</title><meta name="generator" content="WordPress 6.5" /><link rel="stylesheet" href="/wp-content/themes/theme/style.css"></head><body>hello</body></html>`
	tech := detectTechStack(h, body)
	if !strings.Contains(tech, "WordPress") {
		t.Fatalf("expected WordPress in TechStack, got %q", tech)
	}
	if !strings.Contains(tech, "Apache") {
		t.Fatalf("expected Apache preserved in TechStack, got %q", tech)
	}

	// Deterministic output across runs
	for i := 0; i < 3; i++ {
		if got := detectTechStack(h, body); got != tech {
			t.Fatalf("non-deterministic TechStack: %q vs %q", got, tech)
		}
	}
}

func TestWappalyzerCookieMatch(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "bitrix_sm_guest_id=abc123; Path=/")
	got := MatchWappalyzer(h, "<html></html>")
	found := false
	for _, name := range got {
		if strings.Contains(name, "Bitrix") || strings.Contains(name, "bitrix") {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected Bitrix cookie rule matched, got %v", got)
	}
}

func TestFaviconPositiveMatch(t *testing.T) {
	hash := "-505448917" // Discuz! in EHole faviconhash DB
	cms := MatchEHoleFavicon(hash)
	if cms == "" {
		t.Fatalf("expected EHole favicon hash %s present", hash)
	}
	a := &model.Asset{Host: "bbs.example.edu.cn", FaviconHash: hash, TechStack: "Nginx"}
	applyFaviconTech(a)
	if !strings.Contains(a.TechStack, cms) {
		t.Fatalf("expected favicon product %q merged into TechStack, got %q", cms, a.TechStack)
	}
	// Re-apply is idempotent (no duplicate label)
	applyFaviconTech(a)
	if strings.Count(a.TechStack, cms) != 1 {
		t.Fatalf("duplicate favicon label after second apply: %q", a.TechStack)
	}

	empty := &model.Asset{TechStack: "Nginx"}
	applyFaviconTech(empty)
	if empty.TechStack != "Nginx" {
		t.Fatalf("empty favicon hash must not modify TechStack, got %q", empty.TechStack)
	}
}

func BenchmarkWappalyzerDetectTechStack(b *testing.B) {
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("X-Powered-By", "PHP/7.4.33")
	h.Add("Set-Cookie", "PHPSESSID=abcdef123456; path=/; HttpOnly")
	body := strings.Repeat(`<div class="content"><p>sample page paragraph with typical html markup</p></div>`+"\n", 1500) +
		`<meta name="generator" content="WordPress 6.5" /><script src="/wp-content/plugins/woocommerce/assets/js/jquery.js"></script>`
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = detectTechStack(h, body)
	}
}
