package collector

import (
	"strings"
	"zorvyn-monitor/internal/model"
)

// ServiceStateLabel returns a human-readable Chinese label for a service state.
func ServiceStateLabel(s string) string {
	switch s {
	case model.ServiceStateLive:
		return "正常业务"
	case model.ServiceStateAuth:
		return "认证保护"
	case model.ServiceStateIntranetPublished:
		return "内网映射受限"
	case model.ServiceStateBlock:
		return "WAF/设备拦截"
	case model.ServiceStateProxyDefault:
		return "代理默认响应"
	case model.ServiceStateSoft404:
		return "404/默认页"
	case model.ServiceStateUnconfigured:
		return "网关未绑定"
	case model.ServiceStateError:
		return "服务端异常"
	case model.ServiceStateBanner:
		return "非Web服务"
	case model.ServiceStateWebVPN:
		return "WebVPN外部映射"
	case model.ServiceStateWildcard:
		return "泛解析占位主机"
	case model.ServiceStateOffline:
		return "不可达"
	default:
		return "未分类"
	}
}

// IsEffectiveServiceState reports whether a service_state represents a usable real service (for screenshots & online KPI).
func IsEffectiveServiceState(s string) bool {
	return model.IsEffectiveWebState(s) || s == model.ServiceStateBanner
}

// EvaluateServiceState computes deterministic service_state from persisted fields only (no network needed).
// Used by store backfill, API list enrichment and single-asset checks.
func EvaluateServiceState(a *model.Asset) string {
	if a.WildcardZone != "" || a.ServiceState == model.ServiceStateWildcard {
		return model.ServiceStateWildcard
	}
	st := evaluateServiceStateBase(a, 0, false)
	if isWebVPNForAsset(a) {
		return model.ServiceStateWebVPN
	}
	return st
}

func isSquidBody(title, server, tech string) bool {
	ls, lt := strings.ToLower(server), strings.ToLower(title)
	return strings.Contains(ls, "squid") || strings.Contains(lt, "the requested url could not be retrieved") || strings.Contains(lt, "squid")
}

func isIntranetPublished(a *model.Asset) bool {
	if a.StatusCode == 483 {
		return true
	}
	if a.StatusCode != 200 && a.StatusCode != 403 && a.StatusCode != 404 && a.StatusCode != 483 && a.StatusCode != 488 {
		return false
	}
	for _, kw := range []string{"内网资源访问", "仅限内网", "校内访问", "校园网内访问", "内网访问", "请使用vpn", "请连接vpn", "校外访问请", "仅限校园网", "内网资源", "通过vpn访问", "carsi"} {
		if strings.Contains(a.Title, kw) {
			return true
		}
	}
	return false
}

func isWAFBlock(a *model.Asset) bool {
	if a.StatusCode == 483 || a.StatusCode == 488 {
		return false
	}
	t := a.Title
	lt := strings.ToLower(t)
	tech := strings.ToLower(a.TechStack)
	srv := strings.ToLower(a.Server)
	if strings.Contains(lt, "waf拦截") || strings.Contains(lt, "安全拦截") || strings.Contains(lt, "拦截页面") || strings.Contains(lt, "访问被拦截") {
		return true
	}
	if a.StatusCode == 403 && (strings.Contains(tech, "waf") || strings.Contains(srv, "waf") || strings.Contains(lt, "waf")) {
		return true
	}

	if a.StatusCode == 403 && (strings.Contains(lt, "安全狗") || strings.Contains(lt, "防火墙拦截") || strings.Contains(lt, "forbidden -") || strings.Contains(lt, "attack")) {
		return true
	}
	return false
}

func isDefaultServerPage(t string) bool {
	lt := strings.ToLower(t)
	kws := []string{
		"welcome to nginx", "welcome to openresty", "apache2 ubuntu default page", "apache2 debian default page",
		"apache http server test page", "iis windows server", "microsoft internet information services",
		"test page for the apache http server", "centos 默认页面", "centos test page", "lanmp 默认页面",
		"lnmp一键安装包默认页面", "phpinfo()", "xampp", "tomcat default page", "apache tomcat",
		"测试页", "默认页面", "恭喜，站点创建成功", "网站默认页", "找不到页面", "404 not found",
		"404错误", "页面不存在", "page not found", "not found", "the page cannot be found",
		"http 404", "error 404",
	}
	for _, k := range kws {
		if strings.Contains(lt, k) {
			return true
		}
	}
	return false
}

func evaluateServiceStateBase(a *model.Asset, contentLengthBaseline int, proxyDefault bool) string {

	if !a.Online {
		return model.ServiceStateOffline
	}
	if proxyDefault || a.ProxyDefault {
		if a.ServiceState == model.ServiceStateIntranetPublished {
			return model.ServiceStateIntranetPublished
		}
		return model.ServiceStateProxyDefault
	}
	if a.Scheme == "tcp" || a.Banner != "" && a.StatusCode == 0 {
		if a.StatusCode == 0 {
			return model.ServiceStateBanner
		}
	}

	t := strings.TrimSpace(a.Title)
	lt := strings.ToLower(t)
	srv := strings.ToLower(a.Server)

	if strings.Contains(lt, "非法域名") || strings.Contains(lt, "域名未绑定") || strings.Contains(lt, "未绑定域名") ||
		strings.Contains(lt, "域名未配置") || strings.Contains(lt, "default server") && a.StatusCode >= 400 ||
		strings.Contains(lt, "站点未开通") || strings.Contains(lt, "尚未绑定") || strings.Contains(lt, "请绑定域名") {
		return model.ServiceStateUnconfigured
	}

	if model.HasTag(a.RiskTags, "login_redirect") {
		return model.ServiceStateAuth
	}

	if isIntranetPublished(a) {
		return model.ServiceStateIntranetPublished
	}

	if a.StatusCode == 488 || strings.Contains(lt, "访问出错") || strings.Contains(lt, "访问超时") && a.StatusCode != 200 {
		return model.ServiceStateProxyDefault
	}

	isSquid := isSquidBody(t, a.Server, a.TechStack) || model.HasTag(a.RiskTags, "squid_proxy")
	if isSquid && (a.StatusCode >= 400 || strings.Contains(lt, "error")) {
		return model.ServiceStateProxyDefault
	}

	if a.StatusCode == 400 && t == "" {
		if a.ContentLength == 0 || a.ContentLength <= 96 || hasCustomPortHost(a.Host) {
			return model.ServiceStateProxyDefault
		}
	}

	if a.StatusCode == 503 && t == "" && hasCustomPortHost(a.Host) {
		return model.ServiceStateProxyDefault
	}

	if isSquidBody(t, a.Server, a.TechStack) || strings.Contains(srv, "squid") || model.HasTag(a.RiskTags, "squid_proxy") {
		if a.StatusCode >= 400 {
			return model.ServiceStateProxyDefault
		}
	}

	if isWAFBlock(a) {
		return model.ServiceStateBlock
	}

	if a.StatusCode == 401 || a.StatusCode == 407 {
		return model.ServiceStateAuth
	}

	if a.StatusCode == 404 || a.StatusCode == 410 || isDefaultServerPage(t) {

		if strings.ToLower(t) == "apache tomcat" || strings.Contains(lt, "apache tomcat/") || strings.Contains(lt, "tomcat default") {
			return model.ServiceStateSoft404
		}
		if a.StatusCode == 404 || a.StatusCode == 410 || isDefaultServerPage(t) {

			if !strings.Contains(lt, "manager") && !strings.Contains(lt, "host-manager") {
				return model.ServiceStateSoft404
			}
		}
	}

	if a.StatusCode >= 500 {
		return model.ServiceStateError
	}
	if a.StatusCode == 403 {

		if lt == "403 forbidden" || (t == "" && a.ContentLength < 1000) {
			return model.ServiceStateBlock
		}

		if a.HasPassword || strings.Contains(lt, "登录") || strings.Contains(lt, "login") {
			return model.ServiceStateAuth
		}
		return model.ServiceStateBlock
	}

	if a.Online && a.StatusCode >= 200 && a.StatusCode < 400 {

		if a.StatusCode >= 300 {
			// A 3xx redirect bounce (often http->https or path->app) is a live vhost, never an empty soft_404.
			return model.ServiceStateLive
		}
		if lt == "" && a.ContentLength > 0 && a.ContentLength < 120 {
			return model.ServiceStateSoft404
		}
		if strings.Contains(lt, "404") && (strings.Contains(lt, "页面") || strings.Contains(lt, "not found")) {
			return model.ServiceStateSoft404
		}
		return model.ServiceStateLive
	}
	if a.Online {

		if a.HasPassword || strings.Contains(lt, "登录") || strings.Contains(lt, "login") {
			return model.ServiceStateLive
		}
		return model.ServiceStateSoft404
	}
	return model.ServiceStateOffline
}
