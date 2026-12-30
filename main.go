package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"flag"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"zorvyn-monitor/internal/api"
	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

//go:embed web/*
var embeddedWeb embed.FS

func main() {
	addr := flag.String("addr", "127.0.0.1:8088", "HTTP listen address (默认仅监听本机回环 127.0.0.1；如需局域网访问请显式指定 -addr :8088 并配置 -password)")
	dbPath := flag.String("db", "zorvyn-monitor.db", "SQLite database file path")
	concurrency := flag.Int("concurrency", 8, "Max concurrent polite HTTP/DNS probes")
	password := flag.String("password", "", "Optional Basic Auth password for public VPS deployment (or set ZORVYN_PASSWORD env var)")
	trustProxy := flag.Bool("trust-proxy", false, "Trust X-Real-IP / X-Forwarded-For from loopback reverse proxy for rate limiting (or set ZORVYN_TRUST_PROXY=1)")
	healthcheck := flag.String("healthcheck", "", "Issue an HTTP GET healthcheck to the given URL and exit 0 on 2xx (for container HEALTHCHECK)")
	flag.Parse()
	if *healthcheck != "" {
		hcClient := &http.Client{Timeout: 3 * time.Second}
		resp, err := hcClient.Get(*healthcheck)
		if err != nil {
			log.Printf("healthcheck failed: %v", err)
			os.Exit(1)
		}
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			log.Printf("healthcheck returned status %d", resp.StatusCode)
			os.Exit(1)
		}
		os.Exit(0)
	}
	effectiveTrustProxy := *trustProxy || os.Getenv("ZORVYN_TRUST_PROXY") == "1"
	effectivePassword := *password
	if effectivePassword == "" {
		effectivePassword = os.Getenv("ZORVYN_PASSWORD")
	}

	// Register classifiers before any startup backfill / store operation so persisted
	// classification is always up to date (api.NewServer also sets these idempotently).
	store.SetEdgeClassifier(collector.ClassifyEdgeAsset)
	store.SetEdgeBatchClassifier(collector.ClassifyEdgeAssets)
	store.SetTitleSanitizer(collector.CleanStoredTitle)

	st, err := store.New(*dbPath)
	if err != nil {
		log.Fatalf("init store failed: %v", err)
	}
	defer st.Close()

	if customSchools, err := st.ListCustomSchools(); err == nil && len(customSchools) > 0 {
		added := edu.AddCustomSchools(customSchools)
		log.Printf("已加载自定义学校名单: %d 所 (新增 %d 所，学校库总计 %d 所)", len(customSchools), added, edu.TotalCount())
	}
	if purged, err := st.CleanupFakeIPAssets(); err == nil && purged > 0 {
		log.Printf("已自动清理 %d 条 TUN Fake-IP 幽灵资产", purged)
	}
	// One-time purge of historical Fake-IP IP_CHANGE noise events.
	if st.GetSetting("noise_cleanup_v1_done") != "1" {
		evDel, assetDel := st.CleanupHistoricalNoise()
		_ = st.SetSetting("noise_cleanup_v1_done", "1")
		log.Printf("历史噪声清理完成：删除 %d 条 Fake-IP 变动事件、%d 条残留幽灵资产", evDel, assetDel)
	}
	// One-time purge of the offline alerts written by the old binary, which
	// treated any DNS resolution failure as a genuine shutdown.
	if st.GetSetting("legacy_offline_purge_v1_done") != "1" {
		if n, err := st.PurgeLegacyOfflineEvents(); err == nil {
			_ = st.SetSetting("legacy_offline_purge_v1_done", "1")
			log.Printf("已清理 %d 条旧版误判的资产离线/恢复事件（DNS 解析失败曾被误判为真实下线）", n)
		}
	}

	col := collector.New(*concurrency)
	sched := scheduler.New(st, col)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	webFS, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("embed web fs failed: %v", err)
	}

	// Register store classifiers & run one-time backfills BEFORE starting the scheduler
	// so the first scan never writes partially classified batches.
	srv := api.NewServer(st, sched, webFS)
	// One-time offline backfill: re-classify existing stored assets with new edge precision rules (no network requests)
	if st.GetSetting("edge_precision_v3_done") != "1" {
		if n, err := st.ReclassifyAll(); err == nil {
			_ = st.SetSetting("edge_precision_v3_done", "1")
			log.Printf("边缘精准分类离线回填完成：已重算 %d 条存量资产的服务状态与分类", n)
		} else {
			log.Printf("边缘精准分类离线回填失败: %v", err)
		}
	}
	// Clean historical invalid-UTF-8 / entity-corrupted titles in place
	if st.GetSetting("title_sanitize_v1_done") != "1" {
		if n, err := st.SanitizeStoredTitles(collector.CleanStoredTitle); err == nil {
			if n > 0 {
				log.Printf("已清洗 %d 条历史乱码/实体未转义标题", n)
			}
			_ = st.SetSetting("title_sanitize_v1_done", "1")
		} else {
			log.Printf("清洗历史乱码标题失败（下次启动重试）: %v", err)
		}
	}
	// One-time offline backfill for discovery & wildcard-baseline precision v4 (classifies 488/squid/baseline as proxy_default etc.)
	if st.GetSetting("edge_precision_v4_done") != "1" {
		if n, err := st.ReclassifyAll(); err == nil {
			_ = st.SetSetting("edge_precision_v4_done", "1")
			log.Printf("资产精准分类 v4 离线回填完成：已重算 %d 条存量资产", n)
		}
	}
	// One-time offline backfill v5: exclude SSO/portal/VPN core gateways from default edge tier and prioritize weak/legacy signals
	if st.GetSetting("edge_precision_v5_done") != "1" {
		if n, err := st.ReclassifyAll(); err == nil {
			_ = st.SetSetting("edge_precision_v5_done", "1")
			log.Printf("边缘分类规则纠偏 v5 离线回填完成：已重算 %d 条存量资产", n)
		} else {
			log.Printf("边缘分类规则纠偏 v5 离线回填失败: %v", err)
		}
	}
	// One-time cleanup of legacy orphan assets (target_id not in targets, e.g. target_id=0 rows) and domain-parking mirror placeholders.
	if st.GetSetting("discovery_noise_v1_done") != "1" {
		orphanDel, err1 := st.CleanupOrphanAssets()
		parkDel, err2 := st.CleanupDomainParkingAssets()
		if err1 == nil && err2 == nil {
			_ = st.SetSetting("discovery_noise_v1_done", "1")
		}
		if orphanDel > 0 || parkDel > 0 {
			log.Printf("资产噪声一次性清理完成：清理孤儿资产 %d 条、域名停放镜像占位资产 %d 条", orphanDel, parkDel)
		}
	}
	// Start scheduler AFTER store callbacks and startup backfills are ready.
	sched.Start(ctx)

	handler := srv.Handler()
	if !isNonLoopbackListen(*addr) && effectivePassword == "" {
		handler = loopbackHostGuardMiddleware(handler)
	}
	if effectivePassword != "" {
		handler = basicAuthMiddlewareWithOptions(effectivePassword, newAuthRateLimiter(), effectiveTrustProxy, handler)
		log.Println("已启用 Web Basic Auth 访问保护 (用户名任意，密码为 -password 参数或 ZORVYN_PASSWORD 环境变量)")
	}
	if isNonLoopbackListen(*addr) {
		if effectivePassword == "" {
			log.Println("⚠️  安全警告：当前监听非本机回环地址且未设置 -password / ZORVYN_PASSWORD！局域网内任何人均可查看/修改设置与触发扫描，建议立即设置密码或改回 127.0.0.1:8088")
		} else {
			log.Println("提示：监听非回环地址，已通过 Basic Auth 保护；跨公网访问请额外置于 HTTPS 反向代理之后")
		}
	}
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	shutdownDone := make(chan struct{})
	go func() {
		<-ctx.Done()
		log.Println("shutting down Zorvyn 监控助手（停止接收新请求并取消在途巡检）...")
		// Signal scans to stop early via ctx cancellation, drain HTTP connections, then
		// give in-flight batches a bounded grace window to commit before closing SQLite.
		shCtx, shCancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = httpSrv.Shutdown(shCtx)
		shCancel()
		sched.Shutdown(20 * time.Second)
		collector.CloseScreenshotPool()
		close(shutdownDone)
	}()

	defer func() {
		cancel()
		select {
		case <-shutdownDone:
		case <-time.After(35 * time.Second):
		}
	}()

	displayHost, displayPort, err := net.SplitHostPort(*addr)
	if err != nil {
		displayHost, displayPort = *addr, "8088"
	}
	if displayHost == "" || displayHost == "0.0.0.0" || displayHost == "::" {
		displayHost = "127.0.0.1"
	}
	log.Printf("Zorvyn 监控助手 %s 已启动: http://%s (DB: %s)", api.AppVersion, net.JoinHostPort(displayHost, displayPort), *dbPath)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Printf("server error: %v", err)
	}
}

// loopbackHostGuardMiddleware prevents DNS rebinding attacks against an unauthenticated loopback server.
func loopbackHostGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]"))
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			http.Error(w, "Forbidden: invalid Host header", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isNonLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return true
	}
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || strings.EqualFold(host, "[::]") {
		return true
	}
	if strings.EqualFold(host, "localhost") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback()
	}
	return true
}

const (
	authFailMax       = 10
	authFailWindow    = 10 * time.Minute
	authLockDuration  = 5 * time.Minute
	authLimiterMaxIPs = 4096
)

type authFailRecord struct {
	fails       int
	windowStart time.Time
	lockedUntil time.Time
}

type authRateLimiter struct {
	mu      sync.Mutex
	entries map[string]*authFailRecord
	now     func() time.Time
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{
		entries: make(map[string]*authFailRecord),
		now:     time.Now,
	}
}

func (l *authRateLimiter) isBlocked(ip string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.entries[ip]
	if !ok {
		return false, 0
	}
	now := l.now()
	if !rec.lockedUntil.IsZero() && now.Before(rec.lockedUntil) {
		return true, rec.lockedUntil.Sub(now)
	}
	return false, 0
}

func (l *authRateLimiter) recordFail(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.entries) > authLimiterMaxIPs {
		for k, v := range l.entries {
			if (v.lockedUntil.IsZero() || !now.Before(v.lockedUntil)) && now.Sub(v.windowStart) > authFailWindow {
				delete(l.entries, k)
			}
		}
		if len(l.entries) > authLimiterMaxIPs {
			l.entries = make(map[string]*authFailRecord)
		}
	}
	rec, ok := l.entries[ip]
	if !ok || now.Sub(rec.windowStart) > authFailWindow {
		l.entries[ip] = &authFailRecord{fails: 1, windowStart: now}
		return false
	}
	rec.fails++
	if rec.fails >= authFailMax {
		rec.lockedUntil = now.Add(authLockDuration)
		rec.fails = 0
		rec.windowStart = now
		return true
	}
	return false
}

func (l *authRateLimiter) reset(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}

func clientIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

func clientIPFromRequest(r *http.Request, trustProxy bool) string {
	remoteIP := clientIPFromRemoteAddr(r.RemoteAddr)
	if trustProxy {
		if parsed := net.ParseIP(remoteIP); parsed != nil && parsed.IsLoopback() {
			if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); realIP != "" {
				if p := net.ParseIP(realIP); p != nil {
					return p.String()
				}
			}
			if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
				for _, part := range strings.Split(xff, ",") {
					candidate := strings.TrimSpace(part)
					if p := net.ParseIP(candidate); p != nil {
						return p.String()
					}
				}
			}
		}
	}
	return remoteIP
}

func basicAuthMiddleware(password string, next http.Handler) http.Handler {
	return basicAuthMiddlewareWithOptions(password, newAuthRateLimiter(), false, next)
}

func basicAuthMiddlewareWithLimiter(password string, limiter *authRateLimiter, next http.Handler) http.Handler {
	return basicAuthMiddlewareWithOptions(password, limiter, false, next)
}

func basicAuthMiddlewareWithOptions(password string, limiter *authRateLimiter, trustProxy bool, next http.Handler) http.Handler {
	want := sha256.Sum256([]byte(password))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := clientIPFromRequest(r, trustProxy)
		if blocked, _ := limiter.isBlocked(ip); blocked {
			w.Header().Set("Retry-After", "300")
			http.Error(w, "Too Many Requests: temporarily locked due to repeated authentication failures", http.StatusTooManyRequests)
			return
		}
		_, pass, ok := r.BasicAuth()
		got := sha256.Sum256([]byte(pass))
		if !ok || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			if limiter.recordFail(ip) {
				w.Header().Set("Retry-After", "300")
				http.Error(w, "Too Many Requests: temporarily locked due to repeated authentication failures", http.StatusTooManyRequests)
				return
			}
			w.Header().Set("WWW-Authenticate", `Basic realm="Zorvyn Monitor"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		limiter.reset(ip)
		next.ServeHTTP(w, r)
	})
}
