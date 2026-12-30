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

func TestFetchSafeStaticPreview(t *testing.T) {
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = false }()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(`<html><head><title>高校门户</title><meta http-equiv="refresh" content="0;url=https://evil.test"><script>top.location='https://evil.test'</script></head><body onload="alert(1)"><a href="javascript:alert(2)">x</a><img src="/logo.png"><h1>欢迎</h1></body></html>`))
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	c := New(2)
	res, err := c.FetchSafeStaticPreview(context.Background(), model.Asset{Host: u.Host, Scheme: "http"})
	if err != nil {
		t.Fatalf("FetchSafeStaticPreview: %v", err)
	}
	if !res.XFrameBlocked || res.StrippedScripts < 1 {
		t.Fatalf("expected XFrameBlocked=true and >=1 stripped script, got %+v", res)
	}
	low := strings.ToLower(res.HTML)
	if strings.Contains(low, "<script") || strings.Contains(low, "onload=") || strings.Contains(low, "javascript:") || strings.Contains(low, "http-equiv=\"refresh\"") {
		t.Fatalf("sanitized HTML still contains unsafe constructs: %s", res.HTML)
	}
	if !strings.Contains(low, `<base href="`) || !strings.Contains(low, `name="referrer" content="no-referrer"`) || !strings.Contains(res.HTML, "欢迎") {
		t.Fatalf("missing injected base/referrer or page content: %s", res.HTML)
	}
}
