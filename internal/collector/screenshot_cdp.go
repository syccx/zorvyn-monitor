package collector

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image/jpeg"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"
)

const (
	cdpIdleTimeout        = 3 * time.Minute
	cdpMaxPayloadBytes    = 32 * 1024 * 1024
	cdpUserAgent          = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	cdpNetworkIdleQuiet   = 450 * time.Millisecond
	cdpPostLoadMaxWait    = 3500 * time.Millisecond
	cdpPostDOMMaxWait     = 4500 * time.Millisecond
	cdpHardNavTimeout     = 10 * time.Second
	cdpBlankRetryWait     = 1800 * time.Millisecond
)

// cdpBlockedURLs blocks analytics, trackers, and heavy media streams that stall headless
// rendering without affecting visual page accuracy.
var cdpBlockedURLs = []string{
	"*google-analytics.com*",
	"*googletagmanager.com*",
	"*doubleclick.net*",
	"*googlesyndication.com*",
	"*facebook.net*",
	"*connect.facebook.com*",
	"*hotjar.com*",
	"*clarity.ms*",
	"*hm.baidu.com*",
	"*cnzz.com*",
	"*51.la*",
	"*umeng.com*",
	"*matomo.*",
	"*.mp4",
	"*.mp4?*",
	"*.webm",
	"*.webm?*",
	"*.avi",
	"*.mov",
	"*.m3u8",
	"*.mp3",
	"*.wav",
}

type cdpRequest struct {
	ID        int64  `json:"id"`
	Method    string `json:"method"`
	Params    any    `json:"params,omitempty"`
	SessionID string `json:"sessionId,omitempty"`
}

type cdpError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type cdpMessage struct {
	ID        int64           `json:"id,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    json.RawMessage `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpError       `json:"error,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
}

type cdpEvent struct {
	Method string
	Params json.RawMessage
}

type cdpRPCResp struct {
	Result json.RawMessage
	Err    error
}

// errCDPFallback wraps infrastructure/transport errors where falling back to CLI mode is safe.
type errCDPFallback struct {
	err error
}

func (e errCDPFallback) Error() string { return e.err.Error() }
func (e errCDPFallback) Unwrap() error { return e.err }

type cdpBrowserPool struct {
	mu sync.Mutex

	cmd        *exec.Cmd
	procCancel context.CancelFunc
	tmpProfile string
	ws         *websocket.Conn
	writeMu    sync.Mutex

	nextID int64

	pendingMu sync.Mutex
	pending   map[int64]chan cdpRPCResp

	sessMu   sync.Mutex
	sessions map[string]chan cdpEvent

	active    int
	idleTimer *time.Timer
	closed    bool
	alive     bool
}

var globalCDPPool = &cdpBrowserPool{}

// CloseScreenshotPool shuts down the persistent headless Chromium instance (if running)
// and cleans up its temporary profile directory. Safe to call multiple times.
func CloseScreenshotPool() {
	globalCDPPool.closeInstance(true)
}

func (p *cdpBrowserPool) acquire(ctx context.Context, browser string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.idleTimer != nil {
		p.idleTimer.Stop()
		p.idleTimer = nil
	}
	if p.alive && p.ws != nil {
		p.active++
		return nil
	}
	if err := p.startLocked(ctx, browser); err != nil {
		return errCDPFallback{err: err}
	}
	p.active++
	return nil
}

func (p *cdpBrowserPool) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.active > 0 {
		p.active--
	}
	if p.active == 0 && p.alive {
		if p.idleTimer != nil {
			p.idleTimer.Stop()
		}
		p.idleTimer = time.AfterFunc(cdpIdleTimeout, func() {
			p.mu.Lock()
			stillIdle := p.active == 0 && p.alive
			p.mu.Unlock()
			if stillIdle {
				p.closeInstance(false)
			}
		})
	}
}

func (p *cdpBrowserPool) startLocked(ctx context.Context, browser string) error {
	p.cleanupLocked()

	tmpProfile, err := os.MkdirTemp("", "zorvyn-cdp-*")
	if err != nil {
		return err
	}

	args := []string{
		"--headless=new",
		"--remote-debugging-port=0",
		"--remote-debugging-address=127.0.0.1",
		"--remote-allow-origins=*",
		"--disable-dev-shm-usage",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--ignore-certificate-errors",
		"--hide-scrollbars",
		"--disable-blink-features=AutomationControlled",
		"--disable-background-networking",
		"--disable-default-apps",
		"--disable-extensions",
		"--disable-sync",
		"--metrics-recording-only",
		"--mute-audio",
		"--user-data-dir=" + tmpProfile,
		"about:blank",
	}
	if shouldDisableBrowserSandbox() || os.Getenv("ZORVYN_BROWSER_NO_SANDBOX") == "1" {
		args = append(args, "--no-sandbox")
	}

	procCtx, procCancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(procCtx, browser, args...)
	configureBrowserProc(cmd)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		procCancel()
		_ = os.RemoveAll(tmpProfile)
		return err
	}
	cmd.Stdout = io.Discard

	if err := cmd.Start(); err != nil {
		procCancel()
		_ = os.RemoveAll(tmpProfile)
		return fmt.Errorf("启动常驻浏览器失败: %w", err)
	}

	wsURLCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		scanner := bufio.NewScanner(stderr)
		scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
		found := false
		for scanner.Scan() {
			line := scanner.Text()
			if !found {
				if idx := strings.Index(line, "DevTools listening on "); idx >= 0 {
					raw := strings.TrimSpace(line[idx+len("DevTools listening on "):])
					if strings.HasPrefix(raw, "ws://") || strings.HasPrefix(raw, "wss://") {
						found = true
						wsURLCh <- raw
					}
				}
			}
		}
		if !found {
			errCh <- fmt.Errorf("未从浏览器输出中获取到 DevTools WebSocket 地址")
		}
	}()

	startTimeout := 10 * time.Second
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 && rem < startTimeout {
			startTimeout = rem
		}
	}
	timer := time.NewTimer(startTimeout)
	defer timer.Stop()

	var wsURL string
	select {
	case wsURL = <-wsURLCh:
	case e := <-errCh:
		procCancel()
		killBrowserCmd(cmd)
		_ = os.RemoveAll(tmpProfile)
		return e
	case <-timer.C:
		procCancel()
		killBrowserCmd(cmd)
		_ = os.RemoveAll(tmpProfile)
		return fmt.Errorf("等待常驻浏览器 DevTools 端口超时")
	case <-ctx.Done():
		procCancel()
		killBrowserCmd(cmd)
		_ = os.RemoveAll(tmpProfile)
		return ctx.Err()
	}

	cfg, err := websocket.NewConfig(wsURL, "http://127.0.0.1")
	if err != nil {
		procCancel()
		killBrowserCmd(cmd)
		_ = os.RemoveAll(tmpProfile)
		return err
	}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		procCancel()
		killBrowserCmd(cmd)
		_ = os.RemoveAll(tmpProfile)
		return fmt.Errorf("连接 DevTools WebSocket 失败: %w", err)
	}
	ws.MaxPayloadBytes = cdpMaxPayloadBytes

	p.cmd = cmd
	p.procCancel = procCancel
	p.tmpProfile = tmpProfile
	p.ws = ws
	p.pending = make(map[int64]chan cdpRPCResp)
	p.sessions = make(map[string]chan cdpEvent)
	p.alive = true
	p.closed = false

	go p.readLoop(ws, cmd)
	return nil
}

func killBrowserCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.Cancel != nil {
		_ = cmd.Cancel()
	} else if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	_ = cmd.Wait()
}

func (p *cdpBrowserPool) readLoop(ws *websocket.Conn, cmd *exec.Cmd) {
	defer func() {
		p.mu.Lock()
		isCurrent := p.ws == ws
		if isCurrent {
			p.alive = false
			p.ws = nil
		}
		p.mu.Unlock()
		if isCurrent {
			p.failAllPending(errors.New("cdp connection closed"))
			p.closeInstance(false)
		}
	}()

	for {
		var raw []byte
		if err := websocket.Message.Receive(ws, &raw); err != nil {
			return
		}
		var msg cdpMessage
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		if msg.ID != 0 {
			p.pendingMu.Lock()
			ch, ok := p.pending[msg.ID]
			if ok {
				delete(p.pending, msg.ID)
			}
			p.pendingMu.Unlock()
			if ok {
				var resp cdpRPCResp
				if msg.Error != nil {
					resp.Err = fmt.Errorf("cdp %d: %s", msg.Error.Code, msg.Error.Message)
				} else {
					resp.Result = msg.Result
				}
				ch <- resp
			}
			continue
		}
		if msg.Method != "" && msg.SessionID != "" {
			p.sessMu.Lock()
			ch := p.sessions[msg.SessionID]
			p.sessMu.Unlock()
			if ch != nil {
				select {
				case ch <- cdpEvent{Method: msg.Method, Params: msg.Params}:
				default:
				}
			}
		}
	}
}

func (p *cdpBrowserPool) failAllPending(err error) {
	p.pendingMu.Lock()
	for id, ch := range p.pending {
		delete(p.pending, id)
		select {
		case ch <- cdpRPCResp{Err: err}:
		default:
		}
	}
	p.pendingMu.Unlock()
}

func (p *cdpBrowserPool) cleanupLocked() {
	if p.idleTimer != nil {
		p.idleTimer.Stop()
		p.idleTimer = nil
	}
	if p.ws != nil {
		_ = p.ws.Close()
		p.ws = nil
	}
	if p.procCancel != nil {
		p.procCancel()
		p.procCancel = nil
	}
	if p.cmd != nil {
		killBrowserCmd(p.cmd)
		p.cmd = nil
	}
	if p.tmpProfile != "" {
		_ = os.RemoveAll(p.tmpProfile)
		p.tmpProfile = ""
	}
	p.alive = false
}

func (p *cdpBrowserPool) closeInstance(markClosed bool) {
	p.mu.Lock()
	if markClosed {
		p.closed = true
	}
	p.cleanupLocked()
	p.mu.Unlock()
	p.failAllPending(errors.New("cdp pool closed"))
}

func (p *cdpBrowserPool) call(ctx context.Context, sessionID, method string, params any, out any) error {
	p.mu.Lock()
	ws := p.ws
	alive := p.alive
	p.mu.Unlock()
	if !alive || ws == nil {
		return errCDPFallback{err: errors.New("cdp browser not running")}
	}

	id := atomic.AddInt64(&p.nextID, 1)
	ch := make(chan cdpRPCResp, 1)

	p.pendingMu.Lock()
	if p.pending == nil {
		p.pending = make(map[int64]chan cdpRPCResp)
	}
	p.pending[id] = ch
	p.pendingMu.Unlock()

	payload, err := json.Marshal(cdpRequest{
		ID:        id,
		Method:    method,
		Params:    params,
		SessionID: sessionID,
	})
	if err != nil {
		p.pendingMu.Lock()
		delete(p.pending, id)
		p.pendingMu.Unlock()
		return err
	}

	p.writeMu.Lock()
	writeErr := websocket.Message.Send(ws, string(payload))
	p.writeMu.Unlock()
	if writeErr != nil {
		p.pendingMu.Lock()
		delete(p.pending, id)
		p.pendingMu.Unlock()
		p.closeInstance(false)
		return errCDPFallback{err: fmt.Errorf("cdp send %s: %w", method, writeErr)}
	}

	select {
	case resp := <-ch:
		if resp.Err != nil {
			return resp.Err
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return err
			}
		}
		return nil
	case <-ctx.Done():
		p.pendingMu.Lock()
		delete(p.pending, id)
		p.pendingMu.Unlock()
		return ctx.Err()
	}
}

func (p *cdpBrowserPool) registerSession(sessionID string) chan cdpEvent {
	ch := make(chan cdpEvent, 256)
	p.sessMu.Lock()
	if p.sessions == nil {
		p.sessions = make(map[string]chan cdpEvent)
	}
	p.sessions[sessionID] = ch
	p.sessMu.Unlock()
	return ch
}

func (p *cdpBrowserPool) unregisterSession(sessionID string) {
	p.sessMu.Lock()
	delete(p.sessions, sessionID)
	p.sessMu.Unlock()
}

// captureViaCDP captures a JPEG screenshot using the persistent headless Chromium pool
// with an isolated incognito BrowserContext, event-driven networkIdle wait, tracker/media
// blocking, and two-stage blank-page protection.
func captureViaCDP(ctx context.Context, browser, normalizedURL string) ([]byte, error) {
	if _, err := url.Parse(normalizedURL); err != nil {
		return nil, fmt.Errorf("截图目标 URL 无效")
	}
	if err := globalCDPPool.acquire(ctx, browser); err != nil {
		return nil, err
	}
	defer globalCDPPool.release()

	var bcRes struct {
		BrowserContextID string `json:"browserContextId"`
	}
	if err := globalCDPPool.call(ctx, "", "Target.createBrowserContext", map[string]any{
		"disposeOnDetach": true,
	}, &bcRes); err != nil {
		return nil, errCDPFallback{err: fmt.Errorf("创建隐身上下文失败: %w", err)}
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = globalCDPPool.call(cleanCtx, "", "Target.disposeBrowserContext", map[string]any{
			"browserContextId": bcRes.BrowserContextID,
		}, nil)
	}()

	var targetRes struct {
		TargetID string `json:"targetId"`
	}
	if err := globalCDPPool.call(ctx, "", "Target.createTarget", map[string]any{
		"url":              "about:blank",
		"browserContextId": bcRes.BrowserContextID,
		"width":            1440,
		"height":           900,
	}, &targetRes); err != nil {
		return nil, errCDPFallback{err: fmt.Errorf("创建截图标签页失败: %w", err)}
	}
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = globalCDPPool.call(cleanCtx, "", "Target.closeTarget", map[string]any{
			"targetId": targetRes.TargetID,
		}, nil)
	}()

	var attachRes struct {
		SessionID string `json:"sessionId"`
	}
	if err := globalCDPPool.call(ctx, "", "Target.attachToTarget", map[string]any{
		"targetId": targetRes.TargetID,
		"flatten":  true,
	}, &attachRes); err != nil {
		return nil, errCDPFallback{err: fmt.Errorf("附加截图会话失败: %w", err)}
	}
	sid := attachRes.SessionID
	evCh := globalCDPPool.registerSession(sid)
	defer globalCDPPool.unregisterSession(sid)

	_ = globalCDPPool.call(ctx, sid, "Page.enable", nil, nil)
	_ = globalCDPPool.call(ctx, sid, "Network.enable", nil, nil)
	_ = globalCDPPool.call(ctx, sid, "Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}, nil)
	_ = globalCDPPool.call(ctx, sid, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width":             1440,
		"height":            900,
		"deviceScaleFactor": 1,
		"mobile":            false,
	}, nil)
	_ = globalCDPPool.call(ctx, sid, "Network.setUserAgentOverride", map[string]any{
		"userAgent": cdpUserAgent,
	}, nil)
	_ = globalCDPPool.call(ctx, sid, "Network.setBlockedURLs", map[string]any{
		"urls": cdpBlockedURLs,
	}, nil)

	var navRes struct {
		FrameID   string `json:"frameId"`
		ErrorText string `json:"errorText"`
	}
	if err := globalCDPPool.call(ctx, sid, "Page.navigate", map[string]any{
		"url": normalizedURL,
	}, &navRes); err != nil {
		return nil, fmt.Errorf("页面导航失败: %w", err)
	}
	if navRes.ErrorText != "" && !strings.EqualFold(navRes.ErrorText, "net::ERR_ABORTED") {
		return nil, fmt.Errorf("目标页面不可达: %s", navRes.ErrorText)
	}

	waitForPageReady(ctx, evCh)

	jpgBytes, blank, err := grabAndCheckJPEG(ctx, sid)
	if err != nil {
		return nil, err
	}
	// Two-stage adaptive wait: if the first capture looks blank (e.g. async SPA hydration),
	// wait briefly for client-side rendering to settle and capture once more.
	if blank {
		timer := time.NewTimer(cdpBlankRetryWait)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		}
		jpgBytes, blank, err = grabAndCheckJPEG(ctx, sid)
		if err != nil {
			return nil, err
		}
		if blank {
			return nil, fmt.Errorf("目标页面渲染为空白（可能是前端异步鉴权重定向或无头拦截）")
		}
	}
	return jpgBytes, nil
}

func waitForPageReady(ctx context.Context, evCh <-chan cdpEvent) {
	inflight := make(map[string]struct{}, 16)
	loadFired := false
	domReady := false

	hardTimer := time.NewTimer(cdpHardNavTimeout)
	defer hardTimer.Stop()

	var quietTimer *time.Timer
	var quietCh <-chan time.Time
	resetQuiet := func() {
		if quietTimer != nil {
			quietTimer.Stop()
			quietTimer = nil
			quietCh = nil
		}
		if loadFired && len(inflight) == 0 {
			quietTimer = time.NewTimer(cdpNetworkIdleQuiet)
			quietCh = quietTimer.C
		}
	}
	defer func() {
		if quietTimer != nil {
			quietTimer.Stop()
		}
	}()

	var postCapTimer *time.Timer
	var postCapCh <-chan time.Time
	armPostCap := func(d time.Duration) {
		if postCapTimer != nil {
			postCapTimer.Stop()
		}
		postCapTimer = time.NewTimer(d)
		postCapCh = postCapTimer.C
	}
	defer func() {
		if postCapTimer != nil {
			postCapTimer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-hardTimer.C:
			return
		case <-postCapCh:
			return
		case <-quietCh:
			return
		case ev := <-evCh:
			switch ev.Method {
			case "Network.requestWillBeSent":
				var p struct {
					RequestID string `json:"requestId"`
					Type      string `json:"type"`
				}
				if json.Unmarshal(ev.Params, &p) == nil && p.RequestID != "" {
					if p.Type != "WebSocket" && p.Type != "EventSource" && p.Type != "Ping" {
						inflight[p.RequestID] = struct{}{}
						if quietTimer != nil {
							quietTimer.Stop()
							quietTimer = nil
							quietCh = nil
						}
					}
				}
			case "Network.loadingFinished", "Network.loadingFailed":
				var p struct {
					RequestID string `json:"requestId"`
				}
				if json.Unmarshal(ev.Params, &p) == nil && p.RequestID != "" {
					delete(inflight, p.RequestID)
					resetQuiet()
				}
			case "Page.domContentEventFired":
				if !domReady {
					domReady = true
					if !loadFired {
						armPostCap(cdpPostDOMMaxWait)
					}
				}
			case "Page.loadEventFired":
				if !loadFired {
					loadFired = true
					armPostCap(cdpPostLoadMaxWait)
					resetQuiet()
				}
			}
		}
	}
}

func grabAndCheckJPEG(ctx context.Context, sessionID string) ([]byte, bool, error) {
	var shotRes struct {
		Data string `json:"data"`
	}
	if err := globalCDPPool.call(ctx, sessionID, "Page.captureScreenshot", map[string]any{
		"format":  "jpeg",
		"quality": 80,
	}, &shotRes); err != nil {
		return nil, false, fmt.Errorf("CDP 截图失败: %w", err)
	}
	if shotRes.Data == "" {
		return nil, false, fmt.Errorf("未生成有效截图数据")
	}
	jpgBytes, err := base64.StdEncoding.DecodeString(shotRes.Data)
	if err != nil || len(jpgBytes) == 0 {
		return nil, false, fmt.Errorf("解码截图数据失败")
	}
	img, err := jpeg.Decode(bytes.NewReader(jpgBytes))
	if err != nil {
		return nil, false, fmt.Errorf("校验截图图像失败: %w", err)
	}
	return jpgBytes, isBlankImage(img), nil
}
