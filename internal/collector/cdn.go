package collector

import (
	"net/netip"
	"strings"
)

// Industrial-grade CDN CNAME signatures distilled from nemo_go/v3/pkg/task/custom/cdncheck.go
var cdnCNAMEs = []string{
	"cdn.net", "fwdns.net", "bitgravity.com", "21okglb.cn", "kxcdn", "fastwebcdn.com", "cachefly.net",
	"simplecdn.net", "tbcache.com", "footprint.net", "cloudflare.net", "51cdn.com", "bluehatnetwork.com",
	"hadns.net", "incapdns", "skyparkcdn", "akamai", "hwcdn", "cdn77.org", "aicdn.com", "akamaitechnologies.com",
	"fastly", "fpbns", "cdn77.net", "zenedge.net", "akadns.net", "customcdn.com", "fastly.net", "lswcdn",
	"googleusercontent.com", "mncdn.com", "21speedcdn.com", "hiberniacdn.com", "mirror-image.net", "anankecdn.com.br",
	"cncssr.chinacache.net", "hichina.net", "insnw.net", "jiashule.com", "llnwd", "cdn.dnsv1.com", "bitgravity",
	"mwcloudcdn.com", "systemcdn.net", "wscdns.com", "cdnvideo", "ccgslb", "fpbns.net", "dnsv1",
	"360wzb.com", "inscname.net", "ytcdn.net", "21vokglb.cn", "aliyuncs.com", "cdntip", "netdna-ssl.com", "att-dsa.net",
	"tcdn.qq.com", "netdna", "ccgslb.com.cn", "netdna.com", "chinaidns.net", "turbobytes-cdn.com",
	"instacontent.net", "speedcdns", "akamai-staging.net", "fastcdn.cn", "wscloudcdn",
	"gslb.taobao.com", "hichina.com", "fastcache.com", "cachecn.com", "verygslb.com", "cdnzz.net", "fwcdn.com",
	"kunlunca.com", "cdn.cloudflare.net", "customcdn.cn", "vo.llnwd.net", "swiftserve.com", "lldns.net", "afxcdn.net",
	"ourwebpic.com", "edgekey", "ucloud.cn", "cdn20.com", "swiftcdn1.com", "cdn77", "azioncdn.net", "akamaized.net",
	"incapdns.net", "tlgslb.com", "kunlun.com", "cloudflare.com", "anankecdn", "cdnudns.com",
	"footprint", "txnetworks.cn", "akamai.com", "cdnsun.net", "qiniudns.com", "okglb.com", "cloudflare",
	"ngenix", "cloudfront", "belugacdn.com", "edgecast", "alicdn.com", "lxdns.com",
	"internapcdn.net", "ewcache.com", "llnwd.net", "c3cdn.net", "chinacache.net", "21vianet.com.cn", "qingcdn.com",
	"yunjiasu-cdn", "cdn.ngenix.net", "skyparkcdn.net", "ccgslb.com", "presscdn", "panthercdn.com",
	"edgecastcdn.net", "alicloudsec.com", "cachefly", "kunlunar.com", "bdydns.com", "cloudfront.net",
	"acadn.com", "gslb.tbcache.com", "cdnify.io", "kxcdn.com", "00cdn.com", "cdnetworks.net",
	"akamaitech.net", "presscdn.com", "cdnetworks", "cdntip.com", "cdnify", "hacdn.net", "azureedge.net",
	"alicloudlayer.com", "internapcdn", "speedcdns.com", "cdnsun", "cdngc.net", "gccdn.net", "fastlylb.net",
	"cdnnetworks.com", "mwcloudcdn", "21cvcdn.com", "ccgslb.net", "azioncdn", "unicache.com", "vo.msecnd.net",
	"stackpathdns.com", "lswcdn.net", "dnspao.com", "akamai.net", "azureedge", "aodianyun.com", "dnion.com",
	"wscloudcdn.com", "ourwebcdn.net", "netdna-cdn.com", "chinacache", "c3cache.net", "aliyun-inc.com",
	"sprycdn.com", "hwcdn.net", "alikunlun.com", "chinanetcenter.com", "cloudcdn.net", "xgslb.net",
	"gccdn.cn", "globalcdn.cn", "lxcdn.com", "txcdn.cn", "edgesuite.net", "okcdn.com", "akamaiedge.net", "cdnhwc",
}

// Core major CDN CIDR ranges (Cloudflare, CloudFront, Fastly, etc.)
var cdnCIDRStrings = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/12",
	"172.64.0.0/13", "131.0.72.0/22", "52.84.0.0/15", "54.192.0.0/16",
	"54.230.0.0/16", "54.239.128.0/18", "99.84.0.0/16", "99.86.0.0/16",
	"13.32.0.0/15", "13.35.0.0/16", "13.224.0.0/14", "13.249.0.0/16",
	"143.204.0.0/16", "205.251.192.0/19",
}

var cdnPrefixes []netip.Prefix

func init() {
	for _, s := range cdnCIDRStrings {
		if p, err := netip.ParsePrefix(s); err == nil {
			cdnPrefixes = append(cdnPrefixes, p)
		}
	}
}

// IsCDNMatch checks both CNAME signatures (170+ providers) and IP CIDR ranges.
func IsCDNMatch(cname string, ips []string) bool {
	low := strings.ToLower(cname)
	if low != "" {
		for _, sig := range cdnCNAMEs {
			if strings.Contains(low, sig) {
				return true
			}
		}
	}
	for _, ipStr := range ips {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			continue
		}
		for _, prefix := range cdnPrefixes {
			if prefix.Contains(addr) {
				return true
			}
		}
	}
	return false
}
