package collector

import (
	"net"
	"strings"
	"zorvyn-monitor/internal/model"
)

func hasCustomPortHost(host string) bool {
	h, p, err := net.SplitHostPort(host)
	if err == nil {
		_ = h
		return p != "80" && p != "443"
	}
	if idx := strings.LastIndexByte(host, ':'); idx > 0 {
		p = host[idx+1:]
		return p != "80" && p != "443"
	}
	return false
}

func isTechMatch(tech, title string, kws []string) bool {
	lowTech := strings.ToLower(tech)
	for _, kw := range kws {
		if strings.Contains(lowTech, kw) {
			return true
		}
	}
	_ = title
	return false
}

// classifyOneContext computes service_state, risk_tags, mutually exclusive primary category, tier & score.
func classifyOneContext(a *model.Asset, cnameCount map[string]int, genericFav map[string]bool, clusterTech map[string]int, ipFanout map[string]int) {
	a.Title = CleanStoredTitle(a.Title)

	if a.ServiceState != model.ServiceStateWildcard && a.WildcardZone == "" && isParkingMirrorTitle(a.Host, a.Title) {
		// Domain-parking mirror / for-sale landing page: classify as wildcard so pre-persist
		// mutes any previously stored row to wildcard and never inserts it as a live asset.
		a.ServiceState = model.ServiceStateWildcard
		a.EffectiveOnline = false
		a.IsExternalVPN = false
		return
	}

	a.ServiceState = ""
	proxyDefault := a.ProxyDefault
	st := evaluateServiceStateBase(a, 0, proxyDefault)
	if a.IsExternalVPN || isWebVPNForAsset(a) {
		a.IsExternalVPN = true
		st = model.ServiceStateWebVPN
	}
	a.ServiceState = st
	a.EffectiveOnline = a.Online && (st == model.ServiceStateLive || st == model.ServiceStateAuth || st == model.ServiceStateBanner)
	if a.IsExternalVPN || a.Ignored || st == model.ServiceStateOffline || st == model.ServiceStateWildcard {
		a.EffectiveOnline = false
	}

	hostFull := strings.ToLower(strings.TrimSpace(a.Host))
	hostOnly := hostFull
	port := ""
	hasCustomPort := false
	if h, p, err := net.SplitHostPort(hostFull); err == nil {
		hostOnly = h
		port = p
		hasCustomPort = port != "80" && port != "443"
	} else if idx := strings.LastIndexByte(hostFull, ':'); idx > 0 {
		hostOnly = hostFull[:idx]
		port = hostFull[idx+1:]
		hasCustomPort = port != "80" && port != "443"
	}
	rawTokens := extractSubTokens(hostOnly)
	tokens := normalizeTokens(rawTokens)

	title := a.Title
	lowTitle := strings.ToLower(title)
	tech := a.TechStack
	if a.FaviconHash != "" && genericFav[a.FaviconHash] {
		a.RiskTags = addTagOnce(a.RiskTags, "shared_favicon")
	}
	lowTech := strings.ToLower(tech)
	banner := a.Banner
	lowBanner := strings.ToLower(banner)
	cname := strings.ToLower(a.CNAME)
	textMeta := lowTitle + " " + lowTech

	gateway := ""
	if cname != "" && !a.IsCDN && cnameCount[cname] >= 4 {
		gateway = cname
	}
	a.GatewayHost = gateway

	passwordForm := a.HasPassword
	loginHint := passwordForm || matchAnyStr(lowTitle, []string{"登录", "login", "log in", "登陆", "用户认证", "账号登录", "统一认证", "单点登录", "sign in"})

	hasTestSignal := matchToken(tokens, testTokens) || matchAnyStr(lowTitle, testKwsTitle) ||

		matchAnyStr(lowTitle, []string{"测试", "旧版", "演示环境", "预发布"})

	isDevice := matchAnyStr(textMeta, deviceKwsTitle) || matchToken(tokens, deviceTokens) || isTechMatch(lowTech, lowTitle, deviceCMS) ||
		(strings.Contains(lowBanner, "ssh-") && hasCustomPort)
	isMiddleware := isTechMatch(lowTech, lowTitle, middlewareCMS) ||
		matchAnyStr(lowTitle, middlewareKwsTitle) || (hasCustomPort && matchToken(tokens, middlewareTokens)) ||
		st == model.ServiceStateBanner && (strings.Contains(lowTech, "mysql") || strings.Contains(lowTech, "redis") || strings.Contains(lowTech, "mariadb"))

	devopsStrong := matchAnyStr(lowTitle, devopsKwsTitle) || isTechMatch(lowTech, lowTitle, devopsStrongCMS) ||
		matchToken(tokens, []string{"jenkins", "gitlab", "gitea", "gogs", "gitblit", "zabbix", "kibana", "grafana", "sonar", "nexus", "harbor", "bastion", "jumpserver", "osms", "nagios", "prometheus", "rancher", "portainer", "swagger", "druid", "devops", "ansible", "skywalking", "xxljob"})

	vpnSuffixToken := false
	for _, tk := range rawTokens {
		trimmed := strings.TrimRight(tk, "0123456789")
		if strings.HasSuffix(trimmed, "vpn") && len(trimmed) >= 3 && len(trimmed) <= 12 {
			vpnSuffixToken = true
		}
	}
	vpnSelf := matchToken(tokens, vpnTokens) || vpnSuffixToken || strings.Contains(lowTech, "ssl vpn") || strings.Contains(lowTech, "openvpn") ||
		hasWordToken(lowTitle, []string{"vpn", "sslvpn", "webvpn", "atrust", "easyconnect"}) || matchAnyStr(lowTitle, vpnTitleKws)
	if model.HasTag(a.RiskTags, "squid_proxy") {
		vpnSelf = false
	}
	if vpnSelf && !loginHint {

		if strings.Contains(lowTitle, "指南") || strings.Contains(lowTitle, "教程") || strings.Contains(lowTitle, "说明") || strings.Contains(lowTitle, "通知") {
			vpnSelf = false
		}
	}

	publicityTitle := isPublicityTitle(title)
	loginTitle := isLoginTitle(lowTitle)
	adminKwsHit := matchAnyStr(lowTitle, adminKwsTitle)

	if publicityTitle && !passwordForm && !loginTitle && !strings.Contains(title, "管理系统") && !strings.Contains(title, "管理平台") {
		adminKwsHit = false
	}
	adminTokenStrong := matchToken(tokens, adminTokens) && (passwordForm || loginTitle || adminKwsHit || !publicityTitle && hasSystemOrServiceWord(lowTitle))
	adminStrong := (passwordForm && st != model.ServiceStateOffline) || loginTitle || adminKwsHit || adminTokenStrong
	if st == model.ServiceStateAuth && !vpnSelf && !devopsStrong && !isDevice && !isMiddleware {

		adminStrong = true
	}

	if a.HasPassword {
		a.RiskTags = addTagOnce(a.RiskTags, "login_form")
	}

	if a.DanglingCNAME != "" {
		a.RiskTags = addTagOnce(a.RiskTags, "dangling_cname")
	}

	if a.CertIssues != "" {
		a.RiskTags = addTagOnce(a.RiskTags, "cert_risk")
	}

	if isLegacyServer(a.Server) {
		a.RiskTags = addTagOnce(a.RiskTags, "legacy_stack")
	}

	if st == model.ServiceStateUnconfigured || (gateway != "" && st == model.ServiceStateOffline && a.IPs != "") {
		a.RiskTags = addTagOnce(a.RiskTags, "gateway_orphan")
	}
	if st == model.ServiceStateIntranetPublished {
		a.RiskTags = addTagOnce(a.RiskTags, "intranet_exposed")
	}
	if st == model.ServiceStateBanner {
		a.RiskTags = addTagOnce(a.RiskTags, "non_web_service")
	}
	if a.CertIssues != "" && !strings.Contains(a.CertIssues, "域名不匹配") {
		a.RiskTags = addTagOnce(a.RiskTags, "cert_high_risk")
	}
	if isHighFanoutCNAME(cname, cnameCount) {
		a.RiskTags = addTagOnce(a.RiskTags, "shared_gateway")
	}

	cloudSuffixes := []string{".aliyuncs.com", ".myqcloud.com", ".amazonaws.com", ".github.io", ".gitee.io", ".azurewebsites.net", ".herokuapp.com", ".pantheonsite.io", ".obs.cn-", ".cos.ap-"}
	isCloud := matchSuffix(cname, cloudSuffixes) || a.DanglingCNAME != "" ||
		(strings.Contains(lowTech, "oss") || strings.Contains(lowTech, "s3")) && strings.Contains(lowTech, "bucket")

	isOrg := matchToken(tokens, orgTokens) || matchTokenSuffix(rawTokens, []string{"xy"}) || matchAnyStr(title, orgTitleKws)
	isCollegeHomepage := publicityTitle && !passwordForm && !loginTitle

	isNonStdWeb := hasCustomPort && (st == model.ServiceStateLive || st == model.ServiceStateAuth)

	isOutlier := false
	if st == model.ServiceStateLive {
		domTech := ""
		domCount := 0
		for t, cnt := range clusterTech {
			if cnt > domCount {
				domCount = cnt
				domTech = t
			}
		}
		onClusterGateway := gateway != "" || (cname != "" && cnameCount[cname] >= 5)
		maxSharedIPFan := 0
		for _, ip := range strings.Split(a.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if ip != "" && ipFanout[ip] > maxSharedIPFan {
				maxSharedIPFan = ipFanout[ip]
			}
		}
		inSiteGroupPool := onClusterGateway || maxSharedIPFan >= 8

		if inSiteGroupPool {
			schoolBrandedTitle := strings.Contains(title, "大学") || strings.Contains(title, "学院") || strings.Contains(title, "学校") || strings.Contains(title, "中学")
			hasDom := domCount >= 5 && domTech != ""
			isBareWebServer := domTech == "nginx" || domTech == "apache" || domTech == "iis" || domTech == "openresty" || domTech == "microsoft iis"

			// Find specific app frameworks used by this asset (excluding generic bare servers & frontend libs)
			var myApps []string
			for _, tk := range splitTechTokens(lowTech) {
				tk = strings.TrimSpace(tk)
				if tk == "" || genericInfraTech[tk] || tk == "tomcat" {
					continue
				}
				myApps = append(myApps, tk)
			}

			switch {
			case hasDom && isBareWebServer && len(myApps) > 0 && !isCollegeHomepage:

				rare := false
				for _, app := range myApps {

					if cnt := clusterTech[app]; cnt > 0 && cnt*5 <= domCount && cnt <= 3 {
						rare = true
					}
				}
				if rare {
					isOutlier = true
				}
			case hasDom && !isBareWebServer && !strings.Contains(lowTech, domTech) && len(myApps) > 0 && !isCollegeHomepage:
				isOutlier = true
			case loginHint && !schoolBrandedTitle && !matchAnyStr(lowTitle, []string{"统一身份", "统一认证", "门户", "上网认证", "校园网认证"}):
				isOutlier = true
			}
		}
	}
	if isOutlier {
		a.RiskTags = addTagOnce(a.RiskTags, "outlier")
	}

	riskBonus := 0
	if model.HasTag(a.RiskTags, "unauth_risk") {
		riskBonus += 30
	}
	if model.HasTag(a.RiskTags, "stack_leak") {
		riskBonus += 14
	}
	if model.HasTag(a.RiskTags, "legacy_stack") {
		riskBonus += 10
	}
	if a.DanglingCNAME != "" {
		riskBonus += 30
	}
	if a.CertIssues != "" {
		riskBonus += 6
	}

	// 登录入口本身不等于薄弱：普通业务/管理后台需要同时带有非统一认证暴露面或脆弱信号才算边缘。
	adminWeakSignal := hasCustomPort || isOutlier ||
		model.HasTag(a.RiskTags, "legacy_stack") || model.HasTag(a.RiskTags, "stack_leak") ||
		model.HasTag(a.RiskTags, "unauth_risk") || a.CertIssues != ""

	// 学校统一认证(SSO/CAS)、统一信息门户与 VPN 网关属于防护集中的核心正门，默认不算边缘资产（测试环境除外）。
	isUnifiedCoreEntry := false
	if !hasTestSignal {
		for _, tk := range tokens {
			switch tk {
			case "sso", "cas", "passport", "ids", "idp", "iam", "portal", "ehall", "e-hall":
				isUnifiedCoreEntry = true
			}
		}
		if matchAnyStr(lowTitle, []string{"统一身份认证", "统一认证", "统一登录", "单点登录", "统一门户", "信息门户", "综合门户"}) {
			isUnifiedCoreEntry = true
		}
	}
	isCoreGateway := (vpnSelf || isUnifiedCoreEntry) && !hasTestSignal

	category := CoreCategory
	baseScore := 0
	var reasons []string

	switch {
	case hasTestSignal:
		category = "测试与旧系统"
		baseScore = 62
		reasons = append(reasons, "测试/预发布/旧版特征")
	case isDevice && st != model.ServiceStateWebVPN:
		category = "设备与物联网"
		baseScore = 55
		reasons = append(reasons, "设备/安全硬件指纹")
	case isMiddleware:
		category = "数据库与中间件"
		baseScore = 58
		reasons = append(reasons, "数据库/中间件/监控指纹")
	case devopsStrong:
		category = "运维与DevOps"
		baseScore = 58
		reasons = append(reasons, "DevOps/运维安全组件")
	case vpnSelf:
		category = VPNCategory
		baseScore = 58
		reasons = append(reasons, "VPN远程接入入口")
	case adminStrong && (st == model.ServiceStateLive || st == model.ServiceStateAuth || passwordForm) && adminWeakSignal:
		category = "关键业务入口"
		baseScore = 52
		if matchAnyStr(lowTitle, []string{"统一身份", "统一认证", "sso", "教务", "一卡通", "财务", "oa", "协同办公", "管理后台", "后台", "堡垒机"}) || strings.Contains(strings.Join(tokens, ","), "sso") || strings.Contains(strings.Join(tokens, ","), "admin") {
			baseScore = 58
		}
		reasons = append(reasons, "业务/认证/管理入口")
	case st == model.ServiceStateIntranetPublished:
		category = "内网映射暴露"
		baseScore = 50
		reasons = append(reasons, "内网系统经反向代理发布(访问受限)")
	case isNonStdWeb && !isOrg:
		category = "非标端口服务"
		baseScore = 44
		reasons = append(reasons, "非标端口在线Web服务")
	case isCloud && a.DanglingCNAME != "":
		category = "云托管与存储"
		baseScore = 62
		reasons = append(reasons, "悬空CNAME/第三方云托管风险")
	case isCloud:
		category = "云托管与存储"
		baseScore = 38
		reasons = append(reasons, "第三方云托管/对象存储CNAME")
	case st == model.ServiceStateLive && !isCollegeHomepage && (matchAnyStr(lowTitle, appKwsTitle) || isOutlier || hasAppSpecificWords(lowTitle)):
		category = "业务应用系统"
		baseScore = 46
		if isOutlier {
			baseScore = 50
		}
		if matchAnyStr(lowTitle, []string{"dicom", "pacs", "宿管", "填报"}) {
			baseScore = 48
		}
		reasons = append(reasons, "业务应用系统")
	case isOrg && (a.CertIssues != "" || isCloud || hasCustomPort && st == model.ServiceStateLive || isOutlier || model.HasTag(a.RiskTags, "legacy_stack") || model.HasTag(a.RiskTags, "stack_leak") || model.HasTag(a.RiskTags, "unauth_risk") || hasTestSignal):

		category = "二级单位与附属"
		baseScore = 40
		reasons = append(reasons, "二级单位站点+边缘特征信号")
	}

	manual := strings.TrimSpace(a.ManualCategory)
	manualTier := strings.TrimSpace(a.ManualTier)

	if manual == "core" {
		manual = CoreCategory
		if manualTier == "" {
			manualTier = "core"
		}
	}

	multiplier := 1.0
	switch st {
	case model.ServiceStateLive:
		multiplier = 1.3
	case model.ServiceStateAuth:
		multiplier = 1.25
	case model.ServiceStateBanner:
		multiplier = 1.2
	case model.ServiceStateIntranetPublished:
		multiplier = 0.95
	case model.ServiceStateError:
		multiplier = 0.55
		if model.HasTag(a.RiskTags, "stack_leak") {
			multiplier = 0.85
		}
	case model.ServiceStateOffline:

		multiplier = 0.42
		if a.DanglingCNAME != "" {
			multiplier = 1.0
		}
	default:

		multiplier = 0.12
	}
	if st == model.ServiceStateWebVPN || a.IsExternalVPN {
		multiplier = 0.0
	}

	score := int(float64(baseScore)*multiplier + float64(riskBonus)*multiplierFactor(st))

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	isEdge := false
	if category != CoreCategory && score >= 40 && !isCoreGateway {
		switch st {
		case model.ServiceStateLive, model.ServiceStateAuth, model.ServiceStateBanner:
			isEdge = true
		case model.ServiceStateIntranetPublished:

			isEdge = category == "内网映射暴露"
		case model.ServiceStateError:
			isEdge = model.HasTag(a.RiskTags, "stack_leak") || model.HasTag(a.RiskTags, "unauth_risk")
		case model.ServiceStateOffline:
			isEdge = a.DanglingCNAME != "" && score >= 40
		default:
			isEdge = false
		}
	}

	if category == "二级单位与附属" && !isCloud && a.DanglingCNAME == "" && a.CertIssues == "" && !isNonStdWeb && !isOutlier && !model.HasTag(a.RiskTags, "legacy_stack") && !model.HasTag(a.RiskTags, "stack_leak") && !model.HasTag(a.RiskTags, "unauth_risk") && !hasTestSignal {
		isEdge = false
	}

	collegeWeakSignal := isNonStdWeb || hasTestSignal || isOutlier || a.DanglingCNAME != "" ||
		a.CertIssues != "" || model.HasTag(a.RiskTags, "legacy_stack") ||
		model.HasTag(a.RiskTags, "stack_leak") || model.HasTag(a.RiskTags, "unauth_risk")
	if isCollegeHomepage && !collegeWeakSignal {
		isEdge = false
		category = CoreCategory
	}

	if isCoreGateway {
		isEdge = false
		category = CoreCategory
		if score > 20 {
			score = 20
		}
	}

	if isEdge {
		a.AssetTier = "edge"
		a.EdgeCategory = category
	} else {
		a.AssetTier = "core"
		if category == "内网映射暴露" || st == model.ServiceStateIntranetPublished {

			if st == model.ServiceStateIntranetPublished && a.ManualTier != "core" && !isCoreGateway {
				a.AssetTier = "edge"
				a.EdgeCategory = "内网映射暴露"
				if score < 40 {
					score = 45
				}
			} else {
				a.EdgeCategory = CoreCategory
			}
		} else {
			a.EdgeCategory = CoreCategory
		}
	}
	a.EdgeScore = score
	if isEdge {
		if model.HasTag(a.RiskTags, "login_form") {
			reasons = append(reasons, "含密码登录框")
		}
		if model.HasTag(a.RiskTags, "unauth_risk") {
			reasons = append(reasons, "服务未授权可访问")
		}
		if model.HasTag(a.RiskTags, "stack_leak") {
			reasons = append(reasons, "页面泄露报错/路径堆栈")
		}
		if model.HasTag(a.RiskTags, "legacy_stack") {
			reasons = append(reasons, "老旧服务版本组件")
		}
		if a.CertIssues != "" {
			reasons = append(reasons, "TLS证书异常("+a.CertIssues+")")
		}
		if a.DanglingCNAME != "" {
			reasons = append(reasons, "悬空CNAME风险")
		}
		if isOutlier {
			reasons = append(reasons, "站群异类资产")
		}
		if hasCustomPort {
			reasons = append(reasons, "端口:"+port)
		}
		a.EdgeReason = strings.Join(reasons, " + ")
	} else {
		switch st {
		case model.ServiceStateWebVPN:
			a.EdgeReason = "WebVPN编码的外部互联网网站映射，非自有资产"
		case model.ServiceStateProxyDefault:
			a.EdgeReason = "代理默认响应/未命中虚拟主机（已降噪排除）"
		case model.ServiceStateBlock:
			a.EdgeReason = "WAF/安全设备统一拦截页（已降噪排除）"
		case model.ServiceStateSoft404:
			a.EdgeReason = "404/默认页面（非有效业务，已降噪）"
		case model.ServiceStateUnconfigured:
			a.EdgeReason = "网关未配置该域名（非法域名/默认拒绝）"
		case model.ServiceStateOffline:
			if a.DanglingCNAME != "" {
				a.EdgeReason = "离线资产，但存在悬空CNAME风险(" + a.DanglingCNAME + ")"
			} else if a.EdgeScore >= 20 && baseScore >= 40 {
				a.EdgeReason = strings.Join(reasons, "+") + "（当前不可达，已降权）"
			} else {
				a.EdgeReason = "离线资产"
			}
		default:
			a.EdgeReason = "常规公开站点或主页"
		}
	}

	if isCoreGateway {
		a.EdgeReason = "学校统一认证/信息门户或VPN核心入口（防护集中，非薄弱边缘资产）"
	}

	if manual != "" || manualTier != "" {
		if manual != "" {
			if manual == CoreCategory || manual == "核心/常规站点" {
				a.AssetTier = "core"
				a.EdgeCategory = CoreCategory
			} else if IsValidManualCategory(manual) {
				a.AssetTier = "edge"
				a.EdgeCategory = manual
				if a.EdgeScore < 40 {
					a.EdgeScore = 50
				}
			}
		}
		switch manualTier {
		case "edge":
			a.AssetTier = "edge"
			if a.EdgeCategory == CoreCategory {
				if manual != "" && manual != CoreCategory {
					a.EdgeCategory = manual
				} else {
					a.EdgeCategory = "业务应用系统"
				}
			}
			if a.EdgeScore < 40 {
				a.EdgeScore = 50
			}
		case "core":
			a.AssetTier = "core"
			a.EdgeCategory = CoreCategory
		}
		a.EdgeReason = "人工指定分类" + func() string {
			if a.ManualCategory != "" {
				return "(" + a.ManualCategory + ")"
			}
			return ""
		}()
	}

	if a.IsExternalVPN || st == model.ServiceStateWebVPN {
		if manualTier != "edge" && manual == "" {
			a.AssetTier = "core"
			a.EdgeCategory = CoreCategory
			a.EdgeScore = 0
		}
	}
}

func multiplierFactor(st string) float64 {
	switch st {
	case model.ServiceStateLive, model.ServiceStateAuth:
		return 1.0
	case model.ServiceStateBanner:
		return 1.0
	case model.ServiceStateOffline:
		return 0.5
	default:
		return 0.6
	}
}

func isHighFanoutCNAME(cname string, cnameCount map[string]int) bool {
	return cname != "" && cnameCount[cname] >= 5
}

func isFrontendOrNoiseTech(l string) bool {
	switch l {
	case "vue", "react", "angular io (angularjs)", "next.js", "nuxt js", "jquery", "jquery ui", "bootstrap", "有waf", "cdn", "cloudflare":
		return true
	}
	return strings.HasPrefix(l, "data-")
}

func isSpecificAppTech(lowTech string) bool {
	kws := []string{"wordpress", "thinkphp", "spring-boot", "shiro", "laravel", "若依", "ruoyi", "jeecg", "discuz", "drupal", "joomla", "express", "tomcat", "asp.net", "django", "flask", "laravel", "zend"}
	for _, k := range kws {
		if strings.Contains(lowTech, k) {
			return true
		}
	}
	return false
}

func removeTechLabel(tech, label string) string {
	lb := strings.ToLower(label)
	var kept []string
	for _, t := range strings.Split(tech, ",") {
		t = strings.TrimSpace(t)
		if t != "" && strings.ToLower(t) != lb {
			kept = append(kept, t)
		}
	}
	return strings.Join(kept, ", ")
}

func isBareFrameworkOnly(lowTech string) bool {
	frameworks := []string{"spring-boot", "express", "sails", "thinkphp", "shiro", "laravel"}
	specific := false
	hasFW := false
	for _, fw := range frameworks {
		if strings.Contains(lowTech, fw) {
			hasFW = true
		}
	}
	for _, tk := range splitTechTokens(lowTech) {
		l := strings.ToLower(tk)
		if !genericInfraTech[l] && !strings.Contains(strings.Join(frameworks, ","), l) {
			specific = true
		}
	}
	return hasFW && !specific
}

func isPublicityTitle(t string) bool {
	t = strings.TrimSpace(t)
	if t == "" {
		return false
	}
	if strings.Contains(t, "—") || strings.Contains(t, "－") {
		if !strings.Contains(t, "管理平台") && !strings.Contains(t, "管理系统") && !strings.Contains(t, "系统登录") {
			return true
		}
	}
	if !strings.Contains(t, "系统") && !strings.Contains(t, "平台") && !strings.Contains(t, "登录") && !strings.Contains(t, "查询") {
		if strings.HasSuffix(t, "学院") || strings.HasSuffix(t, "大学") || strings.HasSuffix(t, "中学") || strings.HasSuffix(t, "小学") ||
			!strings.Contains(t, "管理") && (strings.HasSuffix(t, "人事处") || strings.HasSuffix(t, "财务处") || strings.HasSuffix(t, "教务处") ||
				strings.HasSuffix(t, "科研处") || strings.HasSuffix(t, "办公室") || strings.HasSuffix(t, "工作部") || strings.HasSuffix(t, "委员会")) {
			return true
		}
		if strings.Contains(t, "_") && (strings.Contains(t, "学院") || strings.Contains(t, "大学")) {
			return true
		}
	}
	if t == "省实验中学" || strings.HasSuffix(t, "重点实验室") || strings.HasSuffix(t, "工程研究中心") || strings.HasSuffix(t, "图书馆") {
		if !strings.Contains(t, "系统") && !strings.Contains(t, "管理") {
			return true
		}
	}
	if t == "系统维护通知" || t == "网站维护" || strings.Contains(strings.ToLower(t), "loading...") ||
		strings.HasSuffix(t, "信息公开网首页") || strings.Contains(t, "大讲堂") {
		return true
	}
	if strings.HasPrefix(t, "欢迎来到") || strings.HasPrefix(t, "博士后之家") || strings.HasSuffix(t, "管理办公室-首页") {
		return !strings.Contains(t, "系统") && !strings.Contains(t, "平台")
	}
	return false
}

func isLoginTitle(lowTitle string) bool {
	if lowTitle == "" {
		return false
	}
	if strings.Contains(lowTitle, "登录指南") || strings.Contains(lowTitle, "登录说明") || strings.Contains(lowTitle, "如何登录") || strings.Contains(lowTitle, "登录问题") {
		return false
	}
	if strings.Contains(lowTitle, "登录") || strings.Contains(lowTitle, "登陆") {
		return true
	}
	if hasWordToken(lowTitle, []string{"login", "log in", "sso", "passport", "signin"}) {
		return true
	}
	return false
}

func hasSystemOrServiceWord(lowTitle string) bool {
	for _, w := range []string{"系统", "平台", "后台", "门户", "大厅", "工作台", "服务大厅", "办事", "查询", "填报", "认证"} {
		if strings.Contains(lowTitle, w) {
			return true
		}
	}
	return false
}

func hasAppSpecificWords(lowTitle string) bool {
	for _, w := range []string{"填报", "dicom", "pacs", "宿管", "工作台", "成绩", "考试", "预约", "虚拟仿真", "实训", "消息分发", "教学一体化", "档案管理"} {
		if strings.Contains(lowTitle, w) {
			return true
		}
	}
	return false
}

func addTagOnce(tags, tag string) string {
	return model.AddTag(tags, tag)
}

func matchAnyStr(s string, kws []string) bool {
	for _, kw := range kws {
		if kw != "" && strings.Contains(s, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

func extractSubTokens(host string) []string {
	parts := strings.Split(host, ".")
	cut := len(parts) - 2
	if len(parts) >= 3 {
		suffix2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
		switch suffix2 {
		case "edu.cn", "gov.cn", "com.cn", "org.cn", "net.cn", "ac.cn", "mil.cn",
			"co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
			"co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
			"com.au", "net.au", "org.au", "edu.au", "gov.au",
			"co.kr", "or.kr", "ac.kr", "co.in", "net.in", "org.in",
			"co.nz", "org.nz", "ac.nz", "co.za", "org.za",
			"com.br", "com.mx", "com.ar", "com.tr", "com.sg", "com.my",
			"com.hk", "edu.hk", "org.hk", "net.hk", "com.tw", "edu.tw", "org.tw", "gov.tw":
			cut = len(parts) - 3
		}
	}
	if cut <= 0 {
		return nil
	}
	var tokens []string
	for _, p := range parts[:cut] {
		tokens = append(tokens, p)
		for _, sub := range strings.FieldsFunc(p, func(r rune) bool { return r == '-' || r == '_' }) {
			if sub != "" && sub != p {
				tokens = append(tokens, sub)
			}
		}
	}
	return tokens
}

func matchToken(tokens []string, targets []string) bool {
	for _, tk := range tokens {
		for _, t := range targets {
			if tk == t {
				return true
			}
		}
	}
	return false
}

func matchTokenSuffix(tokens []string, suffixes []string) bool {
	for _, tk := range tokens {
		if len(tk) <= 2 || tk == "proxy" {
			continue
		}
		for _, suf := range suffixes {
			if strings.HasSuffix(tk, suf) {
				return true
			}
		}
	}
	return false
}

func matchSuffix(s string, suffixes []string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}
