package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
			if strings.Contains(r.Header.Get("Cookie"), "rememberMe=1") {
				http.SetCookie(w, &http.Cookie{Name: "rememberMe", Value: "deleteMe"})
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		case "/uapjs/jsinvoke/":
			// Simulate Nacos/Spring Boot 500 JSON echoing requested path
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"timestamp":"2026-12-28T06:30:00Z","status":500,"error":"Internal Server Error","path":"/uapjs/jsinvoke/"}`))
		case "/jeecg-ok":
			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			_, _ = w.Write([]byte(`{"success":true,"message":"ok","result":"data:image/png;base64,abc"}`))
		case "/jeecg-bad-ct":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`{"success":true,"result":"data:image/png;base64,abc"}`))
		case "/jeecg-partial":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"result":"something"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("not found"))
		}
	}))
	defer srv.Close()

	// SSO catch-all server redirecting every unknown path to /cas/login.
	ssoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cas/login" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><title>CAS</title><body>unified login nacos-console</body></html>"))
			return
		}
		http.Redirect(w, r, "/cas/login", http.StatusFound)
	}))
	defer ssoSrv.Close()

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

	// Header match with custom read-only request header (Shiro rememberMe=1)
	ruleHdr := model.WatchlistRule{ProbePath: "/shiro", ProbeStatusCodes: "200", ProbeRequestHeaders: "Cookie: rememberMe=1", ProbeHeaderKeywords: "rememberMe=deleteMe"}
	ok, ev, detail, err := c.ProbeWatchlistAssetWithBaseline(context.Background(), asset, ruleHdr, nil)
	if err != nil || !ok || ev == "" || !strings.Contains(detail, "Set-Cookie") {
		t.Fatalf("expected header hit with Set-Cookie detail, got ok=%v ev=%q detail=%q err=%v", ok, ev, detail, err)
	}
	// Without Cookie: rememberMe=1, /shiro should not emit rememberMe=deleteMe
	ruleNoHdr := model.WatchlistRule{ProbePath: "/shiro", ProbeStatusCodes: "200", ProbeHeaderKeywords: "rememberMe=deleteMe"}
	if ok, _, _, _ := c.ProbeWatchlistAssetWithBaseline(context.Background(), asset, ruleNoHdr, nil); ok {
		t.Fatalf("expected no Shiro header hit without custom request header")
	}

	// Gate 1 & 2: Spring Boot 500 JSON echoing /uapjs/jsinvoke/ must NOT self-match as Yonyou
	ruleRefl := model.WatchlistRule{ProbePath: "/uapjs/jsinvoke/", ProbeStatusCodes: "200,500", ProbeBodyKeywords: "uapjs,jsinvoke"}
	if ok, ev, _, err := c.ProbeWatchlistAssetWithBaseline(context.Background(), asset, ruleRefl, nil); err != nil || ok {
		t.Fatalf("expected reflected 500 error rejected, got ok=%v ev=%q err=%v", ok, ev, err)
	}

	// Gate 3: probe_match_mode=all + probe_content_types=json
	ruleAll := model.WatchlistRule{
		ProbePath:         "/jeecg-bad-ct\n/jeecg-partial\n/jeecg-ok",
		ProbeStatusCodes:  "200",
		ProbeMatchMode:    "all",
		ProbeContentTypes: "json",
		ProbeBodyKeywords: `"success":true,data:image`,
	}
	ok, ev, detail, err = c.ProbeWatchlistAssetWithBaseline(context.Background(), asset, ruleAll, nil)
	if err != nil || !ok || !strings.Contains(ev, "/jeecg-ok") || !strings.Contains(detail, "正文摘录:") {
		t.Fatalf("expected /jeecg-ok hit with excerpt, got ok=%v ev=%q detail=%q err=%v", ok, ev, detail, err)
	}

	// Gate 4: SSO/CAS uniform redirect landing rejected
	uSSO, _ := url.Parse(ssoSrv.URL)
	ssoAsset := model.Asset{Host: uSSO.Host, Scheme: "http"}
	ruleSSO := model.WatchlistRule{ProbePath: "/nacos/", ProbeStatusCodes: "200", ProbeBodyKeywords: "nacos-console"}
	if ok, ev, _, err := c.ProbeWatchlistAssetWithBaseline(context.Background(), ssoAsset, ruleSSO, nil); err != nil || ok {
		t.Fatalf("expected uniform SSO redirect rejected, got ok=%v ev=%q err=%v", ok, ev, err)
	}

	// Soft-404 random-path baseline suppresses false positive
	uSoft, _ := url.Parse(soft404Srv.URL)
	softAsset := model.Asset{Host: uSoft.Host, Scheme: "http"}
	ruleSoft := model.WatchlistRule{ProbePath: "/swagger-ui.html", ProbeStatusCodes: "200", ProbeBodyKeywords: "swagger-ui"}
	if ok, ev, err := c.ProbeWatchlistAsset(context.Background(), softAsset, ruleSoft); err != nil || ok {
		t.Fatalf("expected soft-404 suppressed, got ok=%v ev=%q err=%v", ok, ev, err)
	}
}
