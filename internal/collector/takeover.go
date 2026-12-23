package collector

import (
	_ "embed"
	"encoding/json"
	"strings"
)

//go:embed takeover.json
var takeoverJSON []byte

type takeoverRule struct {
	Service     string   `json:"service"`
	CNAMEs      []string `json:"cname"`
	Fingerprint string   `json:"fingerprint"`
	NXDomain    bool     `json:"nxdomain"`
	Vulnerable  bool     `json:"vulnerable"`
}

var takeoverRules []takeoverRule

func init() {
	var all []takeoverRule
	if err := json.Unmarshal(takeoverJSON, &all); err == nil {
		for _, r := range all {
			if !r.Vulnerable || len(r.CNAMEs) == 0 {
				continue
			}
			for i := range r.CNAMEs {
				r.CNAMEs[i] = strings.ToLower(r.CNAMEs[i])
			}
			r.Fingerprint = strings.ToLower(r.Fingerprint)
			takeoverRules = append(takeoverRules, r)
		}
	}
	// Supplement with domestic cloud object storage rules
	takeoverRules = append(takeoverRules,
		takeoverRule{Service: "Aliyun OSS", CNAMEs: []string{"oss-cn-"}, Fingerprint: "nosuchbucket", NXDomain: true, Vulnerable: true},
		takeoverRule{Service: "Tencent COS", CNAMEs: []string{"myqcloud.com"}, Fingerprint: "nosuchbucket", NXDomain: true, Vulnerable: true},
	)
}

// CheckDanglingCNAME matches a host's CNAME & HTTP response against the embedded 65+ can-i-take-over-xyz rules.
func CheckDanglingCNAME(cname string, hasIP bool, statusCode int, body string) string {
	if cname == "" {
		return ""
	}
	lowC := strings.ToLower(cname)
	lowB := strings.ToLower(body)

	for _, r := range takeoverRules {
		matchedCNAME := false
		for _, c := range r.CNAMEs {
			if strings.Contains(lowC, c) {
				matchedCNAME = true
				break
			}
		}
		if !matchedCNAME {
			continue
		}
		if !hasIP && r.NXDomain {
			return r.Service + " (CNAME 悬空无 A 记录)"
		}
		if hasIP && r.Fingerprint != "" && r.Fingerprint != "nxdomain" && strings.Contains(lowB, r.Fingerprint) {
			return r.Service + " (疑似未认领资源)"
		}
	}
	return ""
}
