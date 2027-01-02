package collector

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Global semaphore limits concurrent screenshot tabs/browsers to avoid resource exhaustion.
// With the persistent CDP pool, 5 isolated incognito tabs consume less RAM than 3 separate processes.
var screenshotSem = make(chan struct{}, 5)

// screenshotBlockedPrefixes blocks IANA special-purpose / CGNAT (Tailscale) / cloud metadata / reserved
// ranges while still allowing RFC1918 LAN targets for authorized intranet mapping checks.
var screenshotBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// ValidateScreenshotTarget rejects non-http(s) URLs and hosts resolving to loopback,
// link-local (cloud metadata 169.254.169.254), or unspecified addresses. Private LAN
// ranges (10/8, 172.16/12, 192.168/16) remain allowed for authorized intranet mapping checks.
func ValidateScreenshotTarget(ctx context.Context, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("截图目标仅支持有效的 http/https 地址")
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("不允许对本机回环地址截图")
	}
	isBlockedIP := func(ipObj net.IP) bool {
		if ipObj.IsLoopback() || ipObj.IsLinkLocalUnicast() || ipObj.IsLinkLocalMulticast() || ipObj.IsUnspecified() || ipObj.IsInterfaceLocalMulticast() || ipObj.IsMulticast() {
			return true
		}
		if addr, ok := netip.AddrFromSlice(ipObj); ok {
			addr = addr.Unmap()
			for _, pfx := range screenshotBlockedPrefixes {
				if pfx.Contains(addr) {
					return true
				}
			}
		}
		return false
	}
	if ipObj := net.ParseIP(host); ipObj != nil {
		if isBlockedIP(ipObj) {
			return fmt.Errorf("出于安全考虑禁止对本机回环/链路本地(云元数据)地址截图: %s (%s)", host, ipObj.String())
		}
		return nil
	}
	// Resolve via ResolveRealIPs so TUN Fake-IP (127.255.x.x / 198.18.x.x) does not
	// falsely block legitimate public domains.
	realIPs := ResolveRealIPs(ctx, host)
	if len(realIPs) == 0 {
		return fmt.Errorf("无法解析截图目标真实 IP: %s", host)
	}
	for _, rawIP := range realIPs {
		ipObj := net.ParseIP(rawIP)
		if ipObj != nil && isBlockedIP(ipObj) {
			return fmt.Errorf("出于安全考虑禁止对本机回环/链路本地(云元数据)地址截图: %s (%s)", host, ipObj.String())
		}
	}
	return nil
}

func screenshotBaseName(host string) string {
	safe := strings.NewReplacer(":", "_", "/", "_", "\\", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_").Replace(host)
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(host))))
	return safe + "_" + hex.EncodeToString(sum[:4])
}

func screenshotFileName(host string) string {
	return screenshotBaseName(host) + ".png"
}

// CaptureScreenshot uses a persistent headless Edge/Chrome CDP pool with isolated incognito
// contexts, event-driven networkIdle waiting, tracker/media blocking, and direct JPEG capture.
// If CDP initialization fails on a host, it transparently falls back to per-shot CLI mode.
func CaptureScreenshot(ctx context.Context, targetURL string, outDir string, host string) (string, error) {
	if err := ValidateScreenshotTarget(ctx, targetURL); err != nil {
		return "", err
	}
	select {
	case screenshotSem <- struct{}{}:
		defer func() { <-screenshotSem }()
	case <-ctx.Done():
		return "", ctx.Err()
	}
	browser := findBrowser()
	if browser == "" {
		return "", fmt.Errorf("未在本机找到 Edge/Chrome 浏览器")
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	// Rotate existing snapshot to *_prev.jpg before replacing so UI can show before/after diff.
	baseName := screenshotBaseName(host)
	jpgName := baseName + ".jpg"
	legacyPNGPath, _ := filepath.Abs(filepath.Join(outDir, baseName+".png"))
	absJPG, err := filepath.Abs(filepath.Join(outDir, jpgName))
	if err != nil {
		return "", err
	}
	absPrevJPG, _ := filepath.Abs(filepath.Join(outDir, baseName+"_prev.jpg"))

	parsedURL, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return "", fmt.Errorf("截图目标 URL 无效")
	}
	normalizedURL := parsedURL.String()

	runCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	// Fast path: persistent headless Chromium over CDP (direct JPEG, isolated incognito tab).
	jpgBytes, cdpErr := captureViaCDP(runCtx, browser, normalizedURL)
	if cdpErr == nil && len(jpgBytes) > 0 {
		if err := saveScreenshotJPEG(absJPG, absPrevJPG, legacyPNGPath, jpgBytes); err != nil {
			return "", err
		}
		return "/screenshots/" + jpgName, nil
	}
	var fb errCDPFallback
	if cdpErr != nil && !errors.As(cdpErr, &fb) {
		return "", cdpErr
	}

	// Fallback path: one-shot CLI headless capture (single-decode PNG -> JPEG).
	return captureViaCLI(ctx, browser, normalizedURL, outDir, baseName, jpgName, absJPG, absPrevJPG, legacyPNGPath)
}

func saveScreenshotJPEG(absJPG, absPrevJPG, legacyPNGPath string, jpgBytes []byte) error {
	if absPrevJPG != "" {
		if st, err := os.Stat(absJPG); err == nil && st.Size() > 0 {
			_ = os.Rename(absJPG, absPrevJPG)
		}
	}
	if err := os.WriteFile(absJPG, jpgBytes, 0o644); err != nil {
		return fmt.Errorf("保存 JPEG 快照失败: %w", err)
	}
	if legacyPNGPath != "" {
		_ = os.Remove(legacyPNGPath)
	}
	return nil
}

func captureViaCLI(ctx context.Context, browser, normalizedURL, outDir, baseName, jpgName, absJPG, absPrevJPG, legacyPNGPath string) (string, error) {
	tmpPNGName := baseName + ".tmp.png"
	absTmpPNG, err := filepath.Abs(filepath.Join(outDir, tmpPNGName))
	if err != nil {
		return "", err
	}
	_ = os.Remove(absTmpPNG)
	defer os.Remove(absTmpPNG)

	// Isolated temp profile prevents Windows Edge/Chrome from delegating to an already-open browser window
	tmpProfile, err := os.MkdirTemp("", "zorvyn-shot-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpProfile)

	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{
		"--headless=new",
		"--disable-dev-shm-usage",
		"--disable-gpu",
		"--no-first-run",
		"--no-default-browser-check",
		"--ignore-certificate-errors",
		"--hide-scrollbars",
		"--disable-blink-features=AutomationControlled",
		"--run-all-compositor-stages-before-draw",
		"--virtual-time-budget=6000",
		"--user-agent=" + cdpUserAgent,
		"--user-data-dir=" + tmpProfile,
		"--window-size=1440,900",
		"--screenshot=" + absTmpPNG,
	}
	if shouldDisableBrowserSandbox() || os.Getenv("ZORVYN_BROWSER_NO_SANDBOX") == "1" {
		args = append(args, "--no-sandbox")
	}
	args = append(args, normalizedURL)
	cmd := exec.CommandContext(runCtx, browser, args...)
	configureBrowserProc(cmd)
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("截图失败: %w", err)
	}
	if st, err := os.Stat(absTmpPNG); err != nil || st.Size() == 0 {
		return "", fmt.Errorf("未生成有效截图文件，目标可能拦截了无头访问")
	}
	// Single-pass PNG decode for both blank check and JPEG transcoding.
	inF, err := os.Open(absTmpPNG)
	if err != nil {
		return "", fmt.Errorf("读取临时截图失败: %w", err)
	}
	img, decErr := png.Decode(inF)
	inF.Close()
	if decErr != nil {
		return "", fmt.Errorf("解码临时截图失败: %w", decErr)
	}
	if isBlankImage(img) {
		return "", fmt.Errorf("目标页面渲染为空白（可能是前端异步鉴权重定向或无头拦截）")
	}
	if absPrevJPG != "" {
		if st, err := os.Stat(absJPG); err == nil && st.Size() > 0 {
			_ = os.Rename(absJPG, absPrevJPG)
		}
	}
	outF, err := os.Create(absJPG)
	if err != nil {
		return "", fmt.Errorf("创建快照文件失败: %w", err)
	}
	encErr := jpeg.Encode(outF, img, &jpeg.Options{Quality: 80})
	closeErr := outF.Close()
	if encErr != nil || closeErr != nil {
		_ = os.Remove(absJPG)
		if encErr != nil {
			return "", fmt.Errorf("编码 JPEG 快照失败: %w", encErr)
		}
		return "", fmt.Errorf("保存 JPEG 快照失败: %w", closeErr)
	}
	if legacyPNGPath != "" {
		_ = os.Remove(legacyPNGPath)
	}
	return "/screenshots/" + jpgName, nil
}

// PrevScreenshotPath returns the /screenshots/<base>_prev.jpg URL if a rotated previous snapshot exists on disk.
func PrevScreenshotPath(outDir, host string) string {
	prevName := screenshotBaseName(host) + "_prev.jpg"
	if st, err := os.Stat(filepath.Join(outDir, prevName)); err == nil && st.Size() > 0 {
		return "/screenshots/" + prevName
	}
	return ""
}

// isBlankPNG checks whether a PNG file on disk is solid-color / near-blank.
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
	return isBlankImage(img)
}

// isBlankImage builds a quantized color histogram across a fine pixel grid to detect solid-color
// (e.g. pure white/black) blank captures without missing small logos or text.
func isBlankImage(img image.Image) bool {
	if img == nil {
		return true
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w < 10 || h < 10 {
		return true
	}
	hist := make(map[uint32]int, 64)
	stepX := max(1, w/120)
	stepY := max(1, h/80)
	samples := 0
	for y := b.Min.Y + 2; y < b.Max.Y-2; y += stepY {
		for x := b.Min.X + 2; x < b.Max.X-2; x += stepX {
			r, g, bl, a := img.At(x, y).RGBA()
			// Quantize 16-bit channels to 6 bits to tolerate anti-aliasing/compression noise
			key := uint32(r>>10)<<12 | uint32(g>>10)<<6 | uint32(bl>>10) | (uint32(a>>15) << 18)
			hist[key]++
			samples++
		}
	}
	if len(hist) <= 1 {
		return true
	}
	// Even if there is slight gradient noise, require at least one meaningful color cluster >= 0.2% pixels
	// or >= 3 distinct color buckets; otherwise near-blank.
	if len(hist) >= 3 {
		topTwo := 0
		for _, c := range hist {
			if c > topTwo {
				topTwo = c
			}
		}
		if float64(topTwo)/float64(max(1, samples)) < 0.995 {
			return false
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
