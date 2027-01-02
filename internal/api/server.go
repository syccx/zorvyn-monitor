package api

import (
	"compress/gzip"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"zorvyn-monitor/internal/collector"
	"zorvyn-monitor/internal/scheduler"
	"zorvyn-monitor/internal/store"
)

type Server struct {
	store      *store.Store
	scheduler  *scheduler.Scheduler
	webFS      fs.FS
	settingsMu sync.Mutex
}

func NewServer(st *store.Store, sched *scheduler.Scheduler, webFS fs.FS) *Server {
	store.SetEdgeClassifier(collector.ClassifyEdgeAsset)
	store.SetEdgeBatchClassifier(collector.ClassifyEdgeAssets)
	store.SetTitleSanitizer(collector.CleanStoredTitle)
	return &Server{
		store:     st,
		scheduler: sched,
		webFS:     webFS,
	}
}

// AppVersion uses CalVer MMDD naming (e.g. "1230", inspired by DeepSeek-1214).
// Can be overridden at build time via: -ldflags "-X zorvyn-monitor/internal/api.AppVersion=MMDD"
var AppVersion = "1230"

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok", "version": AppVersion})
	})
	mux.HandleFunc("GET /api/stats", s.handleStats)
	mux.HandleFunc("GET /api/targets", s.handleListTargets)
	mux.HandleFunc("POST /api/targets", s.handleCreateTarget)
	mux.HandleFunc("POST /api/targets/batch", s.handleBatchCreateTargets)
	mux.HandleFunc("PUT /api/targets/{id}", s.handleUpdateTarget)
	mux.HandleFunc("DELETE /api/targets/{id}", s.handleDeleteTarget)
	mux.HandleFunc("POST /api/targets/{id}/reset-baseline", s.handleResetBaseline)
	mux.HandleFunc("POST /api/targets/{id}/scan", s.handleTriggerScan)
	mux.HandleFunc("POST /api/targets/{id}/cancel", s.handleCancelScan)
	mux.HandleFunc("POST /api/targets/{id}/briefing", s.handleTargetBriefing)
	mux.HandleFunc("POST /api/webhook/test", s.handleTestWebhook)
	mux.HandleFunc("POST /api/ai/test", s.handleTestAI)
	mux.HandleFunc("POST /api/fofa/test", s.handleTestFofa)
	mux.HandleFunc("GET /api/assets", s.handleListAssets)
	mux.HandleFunc("GET /api/assets/graph", s.handleAssetGraph)
	mux.HandleFunc("GET /api/assets/intranet-exposed", s.handleIntranetExposed)
	mux.HandleFunc("POST /api/assets/batch-ignore", s.handleBatchIgnore)
	mux.HandleFunc("POST /api/assets/batch-update", s.handleBatchUpdateAssets)
	mux.HandleFunc("GET /api/assets/pivot", s.handlePivotAssets)
	mux.HandleFunc("PUT /api/assets/{id}/classification", s.handleUpdateClassification)
	mux.HandleFunc("GET /api/edge/meta", s.handleEdgeMeta)
	mux.HandleFunc("POST /api/maintenance/reclassify", s.handleReclassify)
	mux.HandleFunc("GET /api/search", s.handleGlobalSearch)
	mux.HandleFunc("POST /api/assets/{id}/star", s.handleToggleStar)
	mux.HandleFunc("POST /api/assets/{id}/ignore", s.handleToggleIgnore)
	mux.HandleFunc("POST /api/assets/{id}/test-status", s.handleUpdateTestStatus)
	mux.HandleFunc("PUT /api/assets/{id}/notes", s.handleUpdateNotes)
	mux.HandleFunc("POST /api/assets/{id}/screenshot", s.handleCaptureScreenshot)
	mux.HandleFunc("GET /api/assets/{id}/preview", s.handleSafeAssetPreview)
	mux.HandleFunc("POST /api/assets/{id}/js-clues", s.handleExtractAssetJSClues)
	mux.HandleFunc("GET /api/assets/{host}/events", s.handleAssetEvents)
	mux.HandleFunc("GET /api/events", s.handleListEvents)
	mux.HandleFunc("DELETE /api/events/{id}", s.handleDeleteEvent)
	mux.HandleFunc("POST /api/events/batch-delete", s.handleBatchDeleteEvents)
	mux.HandleFunc("GET /api/scans", s.handleRecentScans)
	mux.HandleFunc("GET /api/plugins", s.handleListPlugins)
	mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	mux.HandleFunc("PUT /api/settings", s.handleSaveSettings)
	mux.HandleFunc("POST /api/digest/send", s.handleSendDigest)
	mux.HandleFunc("POST /api/maintenance/cleanup", s.handleCleanup)
	mux.HandleFunc("POST /api/maintenance/cleanup-offline", s.handleCleanupOffline)
	mux.HandleFunc("GET /api/maintenance/backup", s.handleBackupDB)
	mux.HandleFunc("GET /api/edu/search", s.handleEduSearch)
	mux.HandleFunc("GET /api/edu/directory", s.handleEduDirectory)
	mux.HandleFunc("POST /api/edu/resolve", s.handleEduResolve)
	mux.HandleFunc("POST /api/edu/import", s.handleEduImport)
	mux.HandleFunc("GET /api/watchlist/rules", s.handleListWatchlistRules)
	mux.HandleFunc("POST /api/watchlist/rules", s.handleCreateWatchlistRule)
	mux.HandleFunc("GET /api/watchlist/rules/export", s.handleExportWatchlistRules)
	mux.HandleFunc("POST /api/watchlist/rules/import", s.handleImportWatchlistRules)
	mux.HandleFunc("POST /api/watchlist/rules/reset-builtin", s.handleResetBuiltinWatchlistRules)
	mux.HandleFunc("PUT /api/watchlist/rules/{id}", s.handleUpdateWatchlistRule)
	mux.HandleFunc("DELETE /api/watchlist/rules/{id}", s.handleDeleteWatchlistRule)
	mux.HandleFunc("DELETE /api/watchlist/hits", s.handleDeleteWatchlistHit)
	mux.HandleFunc("POST /api/watchlist/hits/suppress", s.handleSuppressWatchlistHit)
	mux.HandleFunc("POST /api/watchlist/ad-hoc", s.handleWatchlistAdHoc)
	mux.HandleFunc("GET /api/watchlist/scan", s.handleWatchlistScan)
	mux.HandleFunc("POST /api/watchlist/probe", s.handleWatchlistProbeStart)
	mux.HandleFunc("GET /api/watchlist/probe/status", s.handleWatchlistProbeStatus)
	mux.HandleFunc("POST /api/watchlist/probe/cancel", s.handleWatchlistProbeCancel)
	mux.Handle("/mcp", s.newMCPHandler())

	mux.HandleFunc("GET /screenshots/{name}", s.handleServeScreenshot)
	mux.HandleFunc("GET /screenshots/", func(w http.ResponseWriter, r *http.Request) {
		writeErr(w, 404, "not found")
	})
	mux.Handle("/", webStaticHandler(s.webFS))

	return securityHeadersMiddleware(gzipMiddleware(csrfGuardMiddleware(maxBodyMiddleware(mux))))
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		return gzip.NewWriter(io.Discard)
	},
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gw          *gzip.Writer
	wroteHeader bool
	useGzip     bool
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.wroteHeader {
		return
	}
	g.wroteHeader = true
	g.useGzip = code >= 200 && code != http.StatusNoContent && code != http.StatusNotModified && g.Header().Get("Content-Encoding") == ""
	if g.useGzip {
		g.Header().Del("Content-Length")
		g.Header().Set("Content-Encoding", "gzip")
		g.Header().Add("Vary", "Accept-Encoding")
	}
	g.ResponseWriter.WriteHeader(code)
}

func (g *gzipResponseWriter) Write(p []byte) (int, error) {
	if !g.wroteHeader {
		g.WriteHeader(http.StatusOK)
	}
	if !g.useGzip {
		return g.ResponseWriter.Write(p)
	}
	return g.gw.Write(p)
}

func hasCompressedExt(p string) bool {
	low := strings.ToLower(p)
	for _, ext := range []string{".woff2", ".woff", ".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".zip", ".gz"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

func gzipMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead ||
			!strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") ||
			strings.HasPrefix(r.URL.Path, "/screenshots/") ||
			strings.HasPrefix(r.URL.Path, "/mcp") ||
			r.URL.Path == "/api/maintenance/backup" ||
			hasCompressedExt(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		gw := gzipWriterPool.Get().(*gzip.Writer)
		gw.Reset(w)
		grw := &gzipResponseWriter{ResponseWriter: w, gw: gw}
		defer func() {
			if grw.useGzip {
				_ = gw.Close()
			}
			gw.Reset(io.Discard)
			gzipWriterPool.Put(gw)
		}()
		next.ServeHTTP(grw, r)
	})
}

func maxBodyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
			limit := int64(1 << 20) // 1 MiB default
			if r.URL.Path == "/api/edu/import" {
				limit = 4 << 20 // 4 MiB for CSV school list imports
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleServeScreenshot(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	low := strings.ToLower(name)
	isPNG := strings.HasSuffix(low, ".png")
	isJPG := strings.HasSuffix(low, ".jpg")
	if name == "" || strings.Contains(name, "/") || strings.Contains(name, `\`) || strings.Contains(name, "..") || (!isPNG && !isJPG) {
		writeErr(w, 404, "not found")
		return
	}
	path := filepath.Join("screenshots", name)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		writeErr(w, 404, "not found")
		return
	}
	if isJPG {
		w.Header().Set("Content-Type", "image/jpeg")
	} else {
		w.Header().Set("Content-Type", "image/png")
	}
	w.Header().Set("Cache-Control", "private, max-age=3600")
	http.ServeFile(w, r, path)
}

// csrfGuardMiddleware blocks cross-site state-changing browser requests (so a malicious
// webpage open in the same browser cannot POST to a locally running 127.0.0.1 instance).
// Non-browser API clients (curl/scripts) send neither Origin nor Sec-Fetch-Site and pass through.
func csrfGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
				writeErr(w, 403, "已拦截跨站请求（CSRF 防护）：请在本系统页面内操作")
				return
			}
			origin := strings.TrimSpace(r.Header.Get("Origin"))
			if origin != "" {
				if u, err := url.Parse(origin); err != nil || !strings.EqualFold(u.Host, r.Host) {
					writeErr(w, 403, "已拦截非同源写请求（CSRF 防护）")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// webStaticHandler serves embedded frontend assets and pins MIME types for fonts
// and scripts/styles so X-Content-Type-Options: nosniff never blocks them on
// Windows or minimal Linux containers lacking /etc/mime.types.
func webStaticHandler(webFS fs.FS) http.Handler {
	files := http.FileServer(http.FS(webFS))
	mimeByExt := map[string]string{
		".woff2": "font/woff2",
		".woff":  "font/woff",
		".ttf":   "font/ttf",
		".css":   "text/css; charset=utf-8",
		".js":    "application/javascript; charset=utf-8",
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.ToLower(r.URL.Path)
		for ext, mime := range mimeByExt {
			if strings.HasSuffix(p, ext) {
				w.Header().Set("Content-Type", mime)
				break
			}
		}
		files.ServeHTTP(w, r)
	})
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
