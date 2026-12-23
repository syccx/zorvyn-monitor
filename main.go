package main

import (
	"context"
	"crypto/subtle"
	"embed"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"zorvyn-monitor/internal/api"
	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/edu"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

//go:embed web/*
var embeddedWeb embed.FS

func main() {
	addr := flag.String("addr", ":8088", "HTTP listen address")
	dbPath := flag.String("db", "zorvyn-monitor.db", "SQLite database file path")
	concurrency := flag.Int("concurrency", 8, "Max concurrent polite HTTP/DNS probes")
	password := flag.String("password", "", "Optional Basic Auth password for public VPS deployment")
	flag.Parse()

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
		log.Printf("已自动清理 %d 条 TUN Fake-IP 离线幽灵资产", purged)
	}

	col := collector.New(*concurrency)
	sched := scheduler.New(st, col)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	sched.Start(ctx)

	webFS, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("embed web fs failed: %v", err)
	}

	srv := api.NewServer(st, sched, webFS)
	handler := srv.Handler()
	if *password != "" {
		handler = basicAuthMiddleware(*password, handler)
		log.Println("已启用 Web Basic Auth 访问保护 (用户名任意，密码为 -password 参数)")
	}
	httpSrv := &http.Server{
		Addr:    *addr,
		Handler: handler,
	}

	go func() {
		<-ctx.Done()
		log.Println("shutting down Zorvyn 监控助手...")
		_ = httpSrv.Close()
	}()

	log.Printf("Zorvyn 监控助手已启动: http://127.0.0.1%s (DB: %s)", *addr, *dbPath)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}

func basicAuthMiddleware(password string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, ok := r.BasicAuth()
		if !ok || subtle.ConstantTimeCompare([]byte(pass), []byte(password)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="Zorvyn Monitor"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}
