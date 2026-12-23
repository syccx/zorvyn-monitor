package collector

import (
	"strings"

	"zorvyn-monitor/internal/model"
)

// ClassifyEdgeAsset performs high-precision token-level classification (Core vs Edge)
// and dynamic exposure scoring (0-100) with anti-false-positive rules.
func ClassifyEdgeAsset(a *model.Asset) {
	hostFull := strings.ToLower(strings.TrimSpace(a.Host))
	hostOnly := hostFull
	hasCustomPort := false
	if idx := strings.Index(hostFull, ":"); idx > 0 {
		hostOnly = hostFull[:idx]
		hasCustomPort = true
	}

	// Extract subdomain tokens (split by '.', '-', '_') excluding the root 2-3 labels
	tokens := extractSubTokens(hostOnly)
	title := strings.ToLower(a.Title)
	tech := strings.ToLower(a.TechStack)
	cname := strings.ToLower(a.CNAME)
	textMeta := title + " " + tech

	score := 0
	var reasons []string
	category := ""

	setCat := func(c string) {
		if category == "" {
			category = c
		}
	}

	// 1. IoT / Network Devices (Exact/strong signatures)
	deviceTextKws := []string{"hikvision", "dahua", "海康", "大华", "深信服", "锐捷", "h3c", "fortinet", "摄像头", "nvr", "nas", "printer", "打印机", "路由器", "交换机", "机房监控"}
	deviceTokens := []string{"nvr", "nas", "cam", "camera", "printer", "router", "switch", "fw", "waf", "bastion"}
	if matchAny(textMeta, deviceTextKws) || matchToken(tokens, deviceTokens) {
		score += 55
		setCat("设备与物联网")
		reasons = append(reasons, "网络设备/IoT特征")
	}

	// 2. Test / Dev / Staging / Legacy Systems (Token-level: prevents "press" matching "pre")
	testTokens := []string{"test", "dev", "staging", "stage", "beta", "uat", "old", "bak", "backup", "demo", "temp", "pre", "sandbox", "www2", "test1", "test2", "dev1", "dev2", "old1"}
	testTitleKws := []string{"测试", "旧版", "演示环境", "开发环境", "staging", "demo"}
	if matchToken(tokens, testTokens) || matchAny(title, testTitleKws) {
		score += 50
		setCat("测试与旧系统")
		reasons = append(reasons, "测试/开发/旧版系统")
	}

	// 3. Non-standard Web Ports
	if hasCustomPort {
		score += 45
		setCat("非标端口服务")
		reasons = append(reasons, "非 80/443 端口暴露")
	}

	// 4. Third-party Cloud Hosting / Object Storage (CNAME suffix precision)
	cloudSuffixes := []string{".aliyuncs.com", ".myqcloud.com", ".amazonaws.com", ".github.io", ".gitee.io", ".azurewebsites.net", ".herokuapp.com", ".pantheonsite.io"}
	if matchSuffix(cname, cloudSuffixes) || a.DanglingCNAME != "" {
		score += 45
		setCat("云托管与存储")
		reasons = append(reasons, "第三方云托管/对象存储")
	}

	// 5. Key Business / Admin / Auth / DevOps Entrypoints (Token-level: prevents "board" matching "oa", "three" matching "hr")
	bizTokens := []string{"vpn", "webvpn", "sslvpn", "oa", "oa2", "mail", "webmail", "sso", "cas", "auth", "ids", "jw", "jwxt", "jwc", "jwgl", "ecard", "cwc", "rsc", "hr", "jenkins", "gitlab", "gitea", "nacos", "zabbix", "kibana", "druid", "swagger", "admin", "manage", "manager", "console", "api", "gateway", "ehall", "portal"}
	bizTextKws := []string{"vpn", "oa系统", "协同办公", "邮箱", "邮件系统", "教务", "一卡通", "统一身份", "管理后台", "管理系统", "堡垒机", "jenkins", "gitlab", "nacos", "kibana", "swagger", "zentao", "禅道"}
	if matchToken(tokens, bizTokens) || matchAny(textMeta, bizTextKws) {
		score += 40
		setCat("关键业务入口")
		reasons = append(reasons, "业务/认证/管理入口")
	}

	// 6. Sub-colleges / Affiliated Units (Token-level: prevents "proxy" matching "xy")
	orgTokens := []string{"xy", "xueyuan", "college", "dept", "school", "lab", "labs", "center", "ky", "kyc", "hq", "hqc", "alumni", "fuzhong", "jxjy", "mba", "yjs", "yjsy", "zs", "zsb", "jy", "job", "lib", "library", "xg", "xgb", "bwc", "xcb", "zzb"}
	orgTitleKws := []string{"学院", "研究所", "实验室", "研究中心", "附属", "校友", "招标", "采购", "招聘", "后勤", "继续教育", "图书馆", "研究生"}
	if matchToken(tokens, orgTokens) || matchTokenSuffix(tokens, []string{"xy"}) || matchAny(title, orgTitleKws) {
		score += 25
		setCat("二级单位与附属")
		reasons = append(reasons, "二级学院/附属单位")
	}

	// Risk signals
	if a.CertIssues != "" {
		score += 20
		setCat("关键业务入口")
		reasons = append(reasons, "TLS异常("+a.CertIssues+")")
	}
	if a.DanglingCNAME != "" {
		score += 35
		setCat("云托管与存储")
		reasons = append(reasons, "悬空CNAME风险")
	}

	// Dynamic Exposure Adjustment: Online live services > Block pages > Offline
	isBlockPage := a.StatusCode == 483 || a.StatusCode == 403 || a.StatusCode == 404 ||
		matchAny(title, []string{"访问提示", "访问出错", "404", "403", "forbidden", "not found"})

	if score >= 20 {
		if a.Online && !isBlockPage && (a.StatusCode >= 200 && a.StatusCode < 400) {
			score += 15 // Live accessible business surface bonus
		} else if a.Online && isBlockPage {
			score -= 15 // Unified block/error page penalty
			reasons = append(reasons, "拦截/错误页降权")
		} else if !a.Online {
			score -= 30 // Offline asset heavy penalty
			if score < 20 {
				score = 20
			}
			reasons = append(reasons, "离线降权")
		}
	}

	if score > 100 {
		score = 100
	}
	if score < 0 {
		score = 0
	}

	if score >= 20 && category != "" {
		a.AssetTier = "edge"
		a.EdgeCategory = category
		a.EdgeScore = score
		a.EdgeReason = strings.Join(reasons, " + ")
	} else {
		a.AssetTier = "core"
		a.EdgeCategory = "核心/常规站点"
		a.EdgeScore = score
		a.EdgeReason = "常规主站或普通公开页面"
	}
}

func extractSubTokens(host string) []string {
	parts := strings.Split(host, ".")
	// Strip root domain labels (e.g., edu.cn + domain = 3, or com + domain = 2)
	cut := len(parts) - 2
	if len(parts) >= 3 && (parts[len(parts)-1] == "cn" && (parts[len(parts)-2] == "edu" || parts[len(parts)-2] == "gov" || parts[len(parts)-2] == "com" || parts[len(parts)-2] == "org")) {
		cut = len(parts) - 3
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

func matchAny(s string, kws []string) bool {
	for _, kw := range kws {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}
