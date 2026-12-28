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
}

func TestProbeWatchlistAsset(t *testing.T) {
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = false }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nacos/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>Nacos</title><body>nacos-console</body></html>"))
		case "/shiro":
			http.SetCookie(w, &http.Cookie{Name: "rememberMe", Value: "deleteMe"})
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		default:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ordinary page"))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	c := New(2)
	asset := model.Asset{Host: u.Host, Scheme: "http"}

	ruleBody := model.WatchlistRule{ProbePath: "/nacos/", ProbeStatusCodes: "200", ProbeBodyKeywords: "nacos-console"}
	ok, ev, err := c.ProbeWatchlistAsset(context.Background(), asset, ruleBody)
	if err != nil || !ok || ev == "" {
		t.Fatalf("expected body hit, got ok=%v ev=%q err=%v", ok, ev, err)
	}

	ruleMiss := model.WatchlistRule{ProbePath: "/other", ProbeStatusCodes: "200", ProbeBodyKeywords: "nacos-console"}
	ok, _, err = c.ProbeWatchlistAsset(context.Background(), asset, ruleMiss)
	if err != nil || ok {
		t.Fatalf("expected miss on ordinary page, got ok=%v err=%v", ok, err)
	}

	ruleHdr := model.WatchlistRule{ProbePath: "/shiro", ProbeStatusCodes: "200", ProbeHeaderKeywords: "rememberMe=deleteMe"}
	ok, ev, err = c.ProbeWatchlistAsset(context.Background(), asset, ruleHdr)
	if err != nil || !ok || ev == "" {
		t.Fatalf("expected header hit, got ok=%v ev=%q err=%v", ok, ev, err)
	}
}
