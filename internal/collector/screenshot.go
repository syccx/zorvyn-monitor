package collector

import (
	"context"
	"fmt"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CaptureScreenshot uses locally installed Edge or Chrome in an isolated headless profile to capture a PNG snapshot.
func CaptureScreenshot(ctx context.Context, targetURL string, outDir string, host string) (string, error) {
	browser := findBrowser()
	if browser == "" {
		return "", fmt.Errorf("未在本机找到 Edge/Chrome 浏览器")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	safeName := strings.NewReplacer(":", "_", "/", "_", "\\", "_").Replace(host) + ".png"
	absOut, err := filepath.Abs(filepath.Join(outDir, safeName))
	if err != nil {
		return "", err
	}
	_ = os.Remove(absOut)

	// Isolated temp profile prevents Windows Edge/Chrome from delegating to an already-open browser window
	tmpProfile, err := os.MkdirTemp("", "zorvyn-shot-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpProfile)

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, browser,
		"--headless=new",
		"--no-sandbox",
		"--disable-dev-shm-usage",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--ignore-certificate-errors",
		"--allow-running-insecure-content",
		"--hide-scrollbars",
		"--disable-blink-features=AutomationControlled",
		"--run-all-compositor-stages-before-draw",
		"--virtual-time-budget=8000",
		"--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
		"--user-data-dir="+tmpProfile,
		"--window-size=1440,900",
		"--screenshot="+absOut,
		targetURL,
	)
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("截图失败: %w", err)
	}
	if st, err := os.Stat(absOut); err != nil || st.Size() == 0 {
		return "", fmt.Errorf("未生成有效截图文件，目标可能拦截了无头访问")
	}
	if isBlankPNG(absOut) {
		_ = os.Remove(absOut)
		return "", fmt.Errorf("目标页面渲染为空白（可能是前端异步鉴权重定向或无头拦截）")
	}
	return "/screenshots/" + safeName, nil
}

// isBlankPNG samples pixels across the image to detect 100% solid-color (e.g. pure white/black) blank captures.
func isBlankPNG(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	img, err := png.Decode(f)
	if err != nil {
		return false
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w < 10 || h < 10 {
		return true
	}
	r0, g0, b0, a0 := img.At(b.Min.X+w/2, b.Min.Y+h/2).RGBA()
	stepX := max(1, w/24)
	stepY := max(1, h/16)
	for y := b.Min.Y + 4; y < b.Max.Y-4; y += stepY {
		for x := b.Min.X + 4; x < b.Max.X-4; x += stepX {
			r, g, bl, a := img.At(x, y).RGBA()
			if r != r0 || g != g0 || bl != b0 || a != a0 {
				return false
			}
		}
	}
	return true
}

func findBrowser() string {
	candidates := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
		"/usr/bin/google-chrome",
		"/usr/bin/google-chrome-stable",
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/snap/bin/chromium",
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	for _, name := range []string{"msedge", "chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	return ""
}
