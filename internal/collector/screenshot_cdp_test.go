package collector

import (
	"bytes"
	"context"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsBlankImage(t *testing.T) {
	// Pure white image should be detected as blank.
	white := image.NewRGBA(image.Rect(0, 0, 200, 120))
	for y := 0; y < 120; y++ {
		for x := 0; x < 200; x++ {
			white.Set(x, y, color.RGBA{255, 255, 255, 255})
		}
	}
	if !isBlankImage(white) {
		t.Fatalf("expected pure white image to be detected as blank")
	}

	// Image with distinct UI blocks should not be blank.
	rich := image.NewRGBA(image.Rect(0, 0, 200, 120))
	for y := 0; y < 120; y++ {
		for x := 0; x < 200; x++ {
			switch {
			case y < 30:
				rich.Set(x, y, color.RGBA{20, 40, 80, 255})
			case x > 40 && x < 160 && y > 45 && y < 95:
				rich.Set(x, y, color.RGBA{16, 185, 129, 255})
			default:
				rich.Set(x, y, color.RGBA{245, 247, 250, 255})
			}
		}
	}
	if isBlankImage(rich) {
		t.Fatalf("expected multi-color UI image to be detected as non-blank")
	}
}

func TestCaptureViaCDP_PersistentPoolAndAsyncSPA(t *testing.T) {
	browser := findBrowser()
	if browser == "" {
		t.Skip("no local Chrome/Edge browser found")
	}
	defer CloseScreenshotPool()

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/spa":
			// Initially blank white; renders colored content after 600ms to test smart wait / 2-stage blank retry.
			fmt.Fprint(w, `<!doctype html><html><body style="margin:0;background:#fff"><div id="app"></div><script>setTimeout(function(){document.getElementById('app').innerHTML='<div style="background:#0f172a;color:#34d399;padding:80px;font-size:48px">Zorvyn SPA Rendered</div>';}, 600);</script></body></html>`)
		default:
			fmt.Fprint(w, `<!doctype html><html><body style="margin:0;background:#0f172a;color:#fff"><h1 style="padding:60px;background:#1e293b;color:#38bdf8">Zorvyn Fast Static Page</h1></body></html>`)
		}
	}))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()

	// 1st capture warms up the persistent Chromium process.
	t0 := time.Now()
	jpg1, err := captureViaCDP(ctx, browser, ts.URL+"/static")
	if err != nil {
		t.Fatalf("first CDP capture failed: %v", err)
	}
	d1 := time.Since(t0)
	if _, err := jpeg.Decode(bytes.NewReader(jpg1)); err != nil {
		t.Fatalf("first capture is not valid JPEG: %v", err)
	}

	globalCDPPool.mu.Lock()
	var pid1 int
	if globalCDPPool.cmd != nil && globalCDPPool.cmd.Process != nil {
		pid1 = globalCDPPool.cmd.Process.Pid
	}
	globalCDPPool.mu.Unlock()
	if pid1 == 0 {
		t.Fatalf("expected persistent CDP browser process to be alive")
	}

	// 2nd capture should reuse the exact same browser process and be fast!
	t1 := time.Now()
	jpg2, err := captureViaCDP(ctx, browser, ts.URL+"/spa")
	if err != nil {
		t.Fatalf("second CDP capture (async SPA) failed: %v", err)
	}
	d2 := time.Since(t1)
	if _, err := jpeg.Decode(bytes.NewReader(jpg2)); err != nil {
		t.Fatalf("second capture is not valid JPEG: %v", err)
	}

	globalCDPPool.mu.Lock()
	var pid2 int
	if globalCDPPool.cmd != nil && globalCDPPool.cmd.Process != nil {
		pid2 = globalCDPPool.cmd.Process.Pid
	}
	globalCDPPool.mu.Unlock()
	if pid2 != pid1 {
		t.Fatalf("expected persistent browser PID %d to be reused, got %d", pid1, pid2)
	}
	t.Logf("CDP capture timings: cold(1st)=%v, warm+SPA(2nd)=%v, reused PID=%d, jpg1=%dB, jpg2=%dB", d1, d2, pid1, len(jpg1), len(jpg2))
}
