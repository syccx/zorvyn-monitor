package notifier

import (
	"net"
	"strings"
	"testing"
)

func TestIsDisallowedWebhookIP_IANAReserved(t *testing.T) {
	blocked := []string{
		"100.64.0.1",           // CGNAT / Tailscale
		"::ffff:100.64.0.1",    // IPv4-mapped CGNAT
		"169.254.169.254",      // Cloud metadata
		"198.18.0.5",           // Benchmarking / Fake-IP
		"240.0.0.1",            // Reserved
		"224.0.0.1",            // Multicast
		"0.0.0.0",              // Unspecified
		"fc00::1",              // IPv6 ULA
		"fe80::1",              // IPv6 Link-local
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if !isDisallowedWebhookIP(ip) {
			t.Fatalf("expected IANA reserved IP %s to be blocked", s)
		}
	}

	allowed := []string{
		"114.114.114.114",
		"1.1.1.1",
		"2606:4700:4700::1111",
	}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if isDisallowedWebhookIP(ip) {
			t.Fatalf("expected public IP %s to be allowed", s)
		}
	}
}

func TestRedactSensitiveText(t *testing.T) {
	cases := []struct {
		in     string
		secret string
	}{
		{
			in:     `Post "https://oapi.dingtalk.com/robot/send?access_token=ding_secret_123456&timestamp=1700&sign=abcDEF%3D": i/o timeout`,
			secret: "ding_secret_123456",
		},
		{
			in:     `Post "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=wecom-key-987654": dial tcp timeout`,
			secret: "wecom-key-987654",
		},
		{
			in:     `Post "https://open.feishu.cn/open-apis/bot/v2/hook/feishu-hook-uuid-xyz": EOF`,
			secret: "feishu-hook-uuid-xyz",
		},
		{
			in:     `Post "https://api.telegram.org/bot123456789:AAHsecretTokenValue999/sendMessage": connection reset`,
			secret: "AAHsecretTokenValue999",
		},
	}
	for _, tc := range cases {
		out := RedactSensitiveText(tc.in)
		if strings.Contains(out, tc.secret) {
			t.Fatalf("secret %q leaked in redacted output: %s", tc.secret, out)
		}
		if !strings.Contains(out, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] marker in output: %s", out)
		}
	}
}
