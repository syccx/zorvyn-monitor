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

func TestExtractScriptRedirectVariants(t *testing.T) {
	cases := map[string]string{
		`<meta http-equiv="refresh" content="1;URL='/index'"/>`:                            "/index",
		`<meta http-equiv="refresh" content="0; url=/schoolg_zsxt/zsxtWeb/">`:              "/schoolg_zsxt/zsxtWeb/",
		`<script>window.location.href="https://sso-1.school-g.edu.cn/sso/login";</script>`: "https://sso-1.school-g.edu.cn/sso/login",
		`<meta http-equiv="refresh" content="0;URL='/portal/index'">`:                      "/portal/index",
	}
	for in, want := range cases {
		got := extractScriptRedirect(in)
		if got != want {
			t.Errorf("extractScriptRedirect(%q) = %q, want %q", in, got, want)
		}
	}
	if got := extractScriptRedirect(`<script>window.location="javascript:void(0)";</script>`); got != "" {
		t.Errorf("javascript: pseudo protocol must not be followed, got %q", got)
	}
}

func TestIsWebVPNExternalHostExtended(t *testing.T) {
	positives := []string{
		"play-cadmore-media-s-111.tsgvpn2.target-a.edu.cn",
		"stream-cadmore-media-s-111.tsgvpn2.target-a.edu.cn",
		"www.play-cadmore-media-s-111.tsgvpn2.target-a.edu.cn",
		"fbwnweasod.www.play-cadmore-media-s-111.tsgvpn2.target-a.edu.cn",
		"api-plu-mx-s-54.tsgvpn2.target-a.edu.cn",
		"www.id-elsevier-com-s-54.tsgvpn2.target-a.edu.cn",
		"nvnvhttp-www-portal-edu-cn--p.vpn.target-a.edu.cn",
	}
	for _, h := range positives {
		if !IsWebVPNExternalHost(h, "target-a.edu.cn") {
			t.Errorf("expected external WebVPN mapping: %s", h)
		}
	}
	negatives := []string{
		"tsgvpn2.target-a.edu.cn",
		"www.tsgvpn2.target-a.edu.cn",
		"jsessionid-ums-tsgvpn2.target-a.edu.cn",
		"vpn.target-a.edu.cn",
		"vpn-test.target-a.edu.cn",
		"sso-1.school-g.edu.cn",
		"webvpn.target-b.edu.cn",
		"course.fanya.target-a.edu.cn",
	}
	for _, h := range negatives {
		if IsWebVPNExternalHost(h, "target-a.edu.cn") {
			t.Errorf("internal host wrongly flagged as WebVPN external: %s", h)
		}
	}
}

func TestMakePinnedDialerUsesPinAndNoOSFallback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	baseDial := (&net.Dialer{Timeout: 2 * time.Second}).DialContext
	d := makePinnedDialer(baseDial)
	ctx := withDialPin(context.Background(), "http", []string{"127.0.0.1"})
	conn, err := d(ctx, "tcp", net.JoinHostPort("nonexistent-zorvyn-pin.invalid", port))
	if err != nil {
		t.Fatalf("pinned dial failed: %v", err)
	}
	conn.Close()

	// Unroutable pinned IP must return an error (not silently fall back to OS DNS).
	ctxBad := withDialPin(context.Background(), "http", []string{"127.0.0.2"})
	cctx, cancel := context.WithTimeout(ctxBad, 800*time.Millisecond)
	defer cancel()
	conn2, err2 := d(cctx, "tcp", net.JoinHostPort("nonexistent-zorvyn-pin.invalid", port))
	if err2 == nil {
		conn2.Close()
		t.Fatal("expected dial failure on closed port, got success")
	}
}

func TestResolveURLVariantPrefersHTTPBusinessOverHTTPSDefault(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		padding := strings.Repeat(" ", 1080)
		fmt.Fprintf(w, `<html><head><title>省实验中学</title></head><body>%s</body></html>`, padding)
	}))
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		padding := strings.Repeat("<div>campus backend panel</div>", 250)
		fmt.Fprintf(w, `<html><head><title>省实验中学系统后台</title></head><body><form><input type="password" name="pwd"/></form>%s</body></html>`, padding)
	}))
	defer httpSrv.Close()

	col := New(4)
	col.uaRecheck = false
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	origDial := (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	httpsHP := strings.TrimPrefix(httpsSrv.URL, "https://")
	httpHP := strings.TrimPrefix(httpSrv.URL, "http://")
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		if p == "443" {
			return origDial(ctx, network, httpsHP)
		}
		return origDial(ctx, network, httpHP)
	}
	col.httpClient.Transport = tr

	base := model.Asset{Host: "admin1-sams.example.edu.cn", IPs: "127.0.0.1"}
	out, _ := col.resolveURLVariant(context.Background(), &base, base.Host, []string{"https", "http"}, 4*time.Second, 256*1024)
	if out.Scheme != "http" || out.Title != "省实验中学系统后台" || !out.Online {
		t.Fatalf("expected http real backend page, got scheme=%s title=%q online=%v", out.Scheme, out.Title, out.Online)
	}
}

func TestResolveURLVariantKeepsVhost302NotFollowedIntoIntranet(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(483)
		fmt.Fprint(w, `<html><head><title>学校内网资源访问提示-XX大学</title></head><body>仅限内网访问</body></html>`)
	}))
	defer httpsSrv.Close()

	// One HTTP server whose behavior depends on Host header so test uses realistic vhost bounce
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://"+strings.Split(r.Host, ":")[0]+"/")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(302)
		fmt.Fprint(w, `<html><head><title>302 Found</title></head><body>302 Found</body></html>`)
	}))
	defer httpSrv.Close()

	col := New(4)
	col.uaRecheck = false
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	origDial := (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	httpsHP := strings.TrimPrefix(httpsSrv.URL, "https://")
	httpHP := strings.TrimPrefix(httpSrv.URL, "http://")
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		if p == "443" {
			return origDial(ctx, network, httpsHP)
		}
		return origDial(ctx, network, httpHP)
	}
	col.httpClient.Transport = tr

	base := model.Asset{Host: "kc.example.edu.cn", IPs: "127.0.0.1"}
	out, _ := col.resolveURLVariant(context.Background(), &base, base.Host, []string{"https", "http"}, 4*time.Second, 256*1024)
	if !out.Online || out.StatusCode != 302 || out.Scheme != "http" {
		t.Fatalf("expected http 302 vhost bounce preserved, got online=%v status=%d scheme=%s", out.Online, out.StatusCode, out.Scheme)
	}
	if st := evaluateServiceStateBase(&out, 0, false); st != model.ServiceStateLive {
		t.Fatalf("expected live for vhost 302, got %s", st)
	}
}

func TestResolveURLVariantFollowsJSToSSOLogin(t *testing.T) {
	httpsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if r.URL.Path == "/sso/login" {
			w.WriteHeader(200)
			fmt.Fprint(w, `<html><head><title>统一身份认证</title></head><body><form action="/sso/login"><input type="text" name="u"/><input type="password" name="p"/></form>`+strings.Repeat("x", 1200)+`</body></html>`)
			return
		}
		w.WriteHeader(404)
		fmt.Fprint(w, `<html><head><title>404 Not Found</title></head></html>`)
	}))
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(200)
		fmt.Fprint(w, `<script>window.location.href="`+"https://sso.example.edu.cn"+`/sso/login";</script>`)
	}))
	defer httpSrv.Close()

	col := New(4)
	col.uaRecheck = false
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	origDial := (&net.Dialer{Timeout: 3 * time.Second}).DialContext
	httpsHP := strings.TrimPrefix(httpsSrv.URL, "https://")
	httpHP := strings.TrimPrefix(httpSrv.URL, "http://")
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, p, _ := net.SplitHostPort(addr)
		if p == "443" {
			return origDial(ctx, network, httpsHP)
		}
		return origDial(ctx, network, httpHP)
	}
	col.httpClient.Transport = tr

	base := model.Asset{Host: "zsxt.example.edu.cn", IPs: "127.0.0.1"}
	out, _ := col.resolveURLVariant(context.Background(), &base, base.Host, []string{"https", "http"}, 4*time.Second, 256*1024)
	if !model.HasTag(out.RiskTags, "login_redirect") {
		t.Fatalf("expected login_redirect tag, got scheme=%s status=%d tags=%s title=%q", out.Scheme, out.StatusCode, out.RiskTags, out.Title)
	}
	if st := evaluateServiceStateBase(&out, 0, false); st != model.ServiceStateAuth {
		t.Fatalf("expected auth state, got %s", st)
	}
}
