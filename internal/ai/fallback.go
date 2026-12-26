package ai

import (
	"fmt"
	"strings"
)

// maxFallbackBytes keeps the rule based summary inside every channel budget.
const maxFallbackBytes = 1800

// RenderFallback produces a human readable summary without calling any model.
// It is used when AI is not configured or the model call failed, so a school
// still receives one coherent digest instead of hundreds of raw event lines.
func RenderFallback(r Report) string {
	var sb strings.Builder

	window := strings.TrimSpace(r.Window)
	if window == "" {
		window = "最近一次巡检"
	}
	school := r.School
	if school == "" {
		school = r.Domain
	}

	counts := r.CountLines()
	if counts == "" {
		sb.WriteString(fmt.Sprintf("%s：%s未发现资产变动，一切正常。", school, window))
		return sb.String()
	}
	sb.WriteString(fmt.Sprintf("%s：%s共 %d 条资产变动（%s）。", school, window, r.TotalEvents, counts))
	sb.WriteString("\n")

	var bullets []string
	add := func(format string, args ...any) {
		bullets = append(bullets, fmt.Sprintf(format, args...))
	}

	if n := r.Counts["高危暴露"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("高危暴露"))
		add("· 高危暴露 %d 项%s，需优先排查是否未授权上线", n, hosts)
	}
	if n := r.Counts["悬空 CNAME 风险"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("悬空 CNAME 风险"))
		add("· %d 个域名存在悬空 CNAME%s，存在被接管风险", n, hosts)
	}
	if n := r.Counts["证书临期"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("证书临期"))
		add("· %d 个站点证书即将到期%s，建议尽快续签", n, hosts)
	}
	if n := r.Counts["新增资产"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("新增资产"))
		add("· 新增资产 %d 个%s，建议确认是否为已知业务上线", n, hosts)
	}
	if n := r.Counts["资产下线"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("资产下线"))
		add("· %d 个资产已下线%s，请确认是否为正常停用", n, hosts)
	}
	if n := r.Counts["解析 IP 变更"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("解析 IP 变更"))
		add("· %d 个域名解析 IP 变更%s，请确认是否为迁移或 CDN 调度", n, hosts)
	}
	if n := r.Counts["网页标题变更"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("网页标题变更"))
		add("· %d 个页面标题发生变化%s，建议复核内容是否被替换", n, hosts)
	}
	if n := r.Counts["状态码变更"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("状态码变更"))
		add("· %d 个站点响应状态码变化%s，请确认是否影响业务", n, hosts)
	}
	if n := r.Counts["资产恢复上线"]; n > 0 {
		hosts := joinHosts(r.HostsByKind("资产恢复上线"))
		add("· %d 个此前离线的资产已恢复上线%s", n, hosts)
	}
	if len(bullets) == 0 {
		bullets = append(bullets, "· 以上变动均属常规抖动，暂无需人工介入")
	}
	if len(bullets) > 6 {
		bullets = bullets[:6]
	}
	sb.WriteString(strings.Join(bullets, "\n"))

	if r.TotalAssets > 0 {
		sb.WriteString(fmt.Sprintf("\n· 当前共 %d 个资产，%d 个在线，其中边缘高关注 %d 个", r.TotalAssets, r.OnlineAssets, r.EdgeAssets))
	}

	return truncateLines(sb.String(), maxFallbackBytes)
}

// truncateLines drops whole trailing lines until the text fits into maxBytes, so a
// summary never ends in the middle of a host name.
func truncateLines(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	lines := strings.Split(s, "\n")
	for len(lines) > 1 {
		lines = lines[:len(lines)-1]
		candidate := strings.Join(lines, "\n")
		if len(candidate)+4 <= maxBytes {
			return candidate + "\n…"
		}
	}
	return truncateBytes(s, maxBytes)
}

// joinHosts renders sample hosts as "（如 a、b）".
func joinHosts(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	const maxShow = 3
	shown := hosts
	suffix := ""
	if len(shown) > maxShow {
		shown = shown[:maxShow]
		suffix = " 等"
	}
	return "（如 " + strings.Join(shown, "、") + suffix + "）"
}
