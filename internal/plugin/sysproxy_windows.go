//go:build windows

package plugin

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// systemProxyURL reads the Windows per-user Internet Settings proxy (the proxy used by
// browsers and WinINet on machines where HTTP_PROXY/HTTPS_PROXY env vars are unset).
// Go's http.ProxyFromEnvironment only consults environment variables on Windows, so on
// desktops running a local system proxy (Clash/v2ray/etc.) direct egress may be WAF-blocked
// while the system proxy works fine.
func systemProxyURL() string {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	enable, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enable == 0 {
		return ""
	}
	srv, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return ""
	}
	srv = strings.TrimSpace(srv)
	if srv == "" {
		return ""
	}
	// Per-protocol form: "http=host:port;https=host:port;socks=host:port"
	if strings.Contains(srv, "=") {
		picked := ""
		for _, part := range strings.Split(srv, ";") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) != 2 {
				continue
			}
			key := strings.ToLower(strings.TrimSpace(kv[0]))
			val := strings.TrimSpace(kv[1])
			if val == "" {
				continue
			}
			if key == "https" {
				picked = val
			} else if key == "http" && picked == "" {
				picked = val
			}
		}
		srv = picked
	}
	if srv == "" {
		return ""
	}
	if !strings.Contains(srv, "://") {
		srv = "http://" + srv
	}
	return srv
}
