package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestValidateWatchlistProbePath(t *testing.T) {
	valid := []string{"", "/", "/nacos/", "/wui/index.html", "/jeecg-boot/sys/randomImage/1234"}
	for _, p := range valid {
		if _, err := ValidateWatchlistProbePath(p); err != nil {
			t.Errorf("expected valid path %q, got err=%v", p, err)
		}
	}
	invalid := []string{"nacos/", "/a/../etc/passwd", "http://evil.com/a", "/bad path", "/a\r\nHeader: x"}
	for _, p := range invalid {
		if _, err := ValidateWatchlistProbePath(p); err == nil {
			t.Errorf("expected invalid path %q to be rejected", p)
		}
	}
	multi, err := ParseWatchlistProbePaths("/a\n/b, /c")
	if err != nil || len(multi) != 3 {
		t.Fatalf("expected 3 parsed paths, got %v err=%v", multi, err)
	}
	if _, err := ParseWatchlistProbePaths("/1,/2,/3,/4,/5,/6"); err == nil {
		t.Fatalf("expected >5 paths rejected")
	}
}

func TestProbeWatchlistAsset(t *testing.T) {
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = false }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nacos/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>Nacos</title><body>nacos-console</body></html>"))
		case "/img.png":
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("nacos-console binary fake"))
		case "/excl":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>404 Not Found nacos-console</html>"))
		case "/shiro":
			http.SetCookie(w, &http.Cookie{Name: "rememberMe", Value: "deleteMe"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()

	// Soft-404 server returning 200 and same keyword for any path.
	soft404Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>universal catch-all swagger-ui</body></html>"))
	}))
	defer soft404Srv.Close()

	u, _ := url.Parse(srv.URL)
	c := New(2)
	asset := model.Asset{Host: u.Host, Scheme: "http"}

	// Multi-path short-circuits on /nacos/
	ruleBody := model.WatchlistRule{ProbePath: "/missing\n/nacos/", ProbeStatusCodes: "200", ProbeBodyKeywords: "nacos-console"}
	ok, ev, err := c.ProbeWatchlistAsset(context.Background(), asset, ruleBody)
	if err != nil || !ok || ev == "" {
		t.Fatalf("expected multi-path body hit, got ok=%v ev=%q err=%v", ok, ev, err)
	}

	// Binary Content-Type skipped
	ruleBin := model.WatchlistRule{ProbePath: "/img.png", ProbeStatusCodes: "200", ProbeBodyKeywords: "nacos-console"}
	if ok, _, _ := c.ProbeWatchlistAsset(context.Background(), asset, ruleBin); ok {
		t.Fatalf("expected binary response skipped")
	}

	// exclude_keywords rejected
	ruleExcl := model.WatchlistRule{ProbePath: "/excl", ProbeStatusCodes: "200", ProbeBodyKeywords: "nacos-console", ExcludeKeywords: "404 Not Found"}
	if ok, _, _ := c.ProbeWatchlistAsset(context.Background(), asset, ruleExcl); ok {
		t.Fatalf("expected excluded keyword rejected")
	}

	// Header match
	ruleHdr := model.WatchlistRule{ProbePath: "/shiro", ProbeStatusCodes: "200", ProbeHeaderKeywords: "rememberMe=deleteMe"}
	ok, ev, err = c.ProbeWatchlistAsset(context.Background(), asset, ruleHdr)
	if err != nil || !ok || ev == "" {
		t.Fatalf("expected header hit, got ok=%v ev=%q err=%v", ok, ev, err)
	}

	// Soft-404 random-path baseline suppresses false positive
	uSoft, _ := url.Parse(soft404Srv.URL)
	softAsset := model.Asset{Host: uSoft.Host, Scheme: "http"}
	ruleSoft := model.WatchlistRule{ProbePath: "/swagger-ui.html", ProbeStatusCodes: "200", ProbeBodyKeywords: "swagger-ui"}
	if ok, ev, err := c.ProbeWatchlistAsset(context.Background(), softAsset, ruleSoft); err != nil || ok {
		t.Fatalf("expected soft-404 suppressed, got ok=%v ev=%q err=%v", ok, ev, err)
	}
}
