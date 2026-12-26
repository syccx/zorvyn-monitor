package collector

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"zorvyn-monitor/internal/model"
)

// BannerTargetPorts are well-known non-HTTP services identified by protocol handshake instead of HTTP GET.
var BannerTargetPorts = map[string]bool{
	"21":   true, // FTP
	"22":   true, // SSH
	"3306": true, // MySQL
	"3389": true, // RDP
	"6379": true, // Redis
}

// IsBannerPort reports whether a port is a dedicated non-HTTP service port.
func IsBannerPort(port string) bool {
	return BannerTargetPorts[port]
}

func cleanPrintable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\r' || r == '\n' {
			break
		}
		if unicode.IsPrint(r) || r >= 0x80 {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	runes := []rune(out)
	if len(runes) > 160 {
		out = string(runes[:160])
	}
	return out
}

// rdpNegotiationRequest is a standard X.224 Connection Request with RDP Negotiation Request (type 1, PROTOCOL_HYBRID|PROTOCOL_SSL).
var rdpNegotiationRequest = []byte{
	0x03, 0x00, 0x00, 0x13, // TPKT header (length 19)
	0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 CR TPDU
	0x01, 0x00, 0x08, 0x00, 0x03, 0x00, 0x00, 0x00, // RDP_NEG_REQ: type=1, flags=0, len=8, requestedProtocols=3 (SSL|HYBRID)
}

// probeBanner performs a polite, read-only protocol handshake (no brute force, no login attempts).
func probeBanner(ctx context.Context, host, port string) (banner, tech string, unauth bool, open bool) {
	d := &net.Dialer{Timeout: 3 * time.Second}
	dctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return "", "", false, false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	buf := make([]byte, 512)
	readOnce := func() string {
		n, _ := conn.Read(buf)
		if n <= 0 {
			return ""
		}
		return string(buf[:n])
	}

	switch port {
	case "22":
		s := readOnce()
		if strings.Contains(s, "SSH-") {
			idx := strings.Index(s, "SSH-")
			line := cleanPrintable(s[idx:])
			name := "OpenSSH"
			if m := strings.Split(strings.TrimPrefix(line, "SSH-"), " "); len(m) > 0 {
				ver := strings.SplitN(m[0], "-", 2)
				_ = ver
			}
			// e.g. SSH-2.0-OpenSSH_8.9p1
			trim := strings.TrimPrefix(line, "SSH-2.0-")
			trim = strings.TrimPrefix(trim, "SSH-1.99-")
			if strings.HasPrefix(trim, "OpenSSH") {
				name = strings.SplitN(trim, "_", 2)[0]
				return line, "OpenSSH " + strings.TrimPrefix(trim, "OpenSSH_"), false, true
			}
			return line, name, false, true
		}
		return cleanPrintable(s), "SSH", false, true

	case "21":
		s := readOnce()
		line := cleanPrintable(s)
		if strings.HasPrefix(line, "220") {
			return line, "FTP", false, true
		}
		return line, "FTP", false, true

	case "3306":
		n, _ := conn.Read(buf)
		if n >= 6 {
			// MySQL handshake packet: 3-byte payload length + 1-byte seq + protocol(10) + server version NUL
			proto := buf[4]
			if proto == 10 || proto == 9 {
				rest := buf[5:n]
				if idx := indexByte(rest, 0); idx > 0 {
					ver := string(rest[:idx])
					tech := "MySQL " + ver
					if strings.Contains(strings.ToLower(ver), "mariadb") {
						tech = "MariaDB " + ver
					}
					return fmt.Sprintf("MySQL Handshake protocol=%d version=%s", proto, ver), tech, false, true
				}
			}
		}
		return "MySQL TCP Open", "MySQL", false, true

	case "6379":
		_, _ = conn.Write([]byte("PING\r\n"))
		s := readOnce()
		trim := strings.TrimSpace(s)
		switch {
		case strings.HasPrefix(trim, "+PONG"):
			return "Redis +PONG (无需认证即可执行命令)", "Redis", true, true
		case strings.Contains(trim, "NOAUTH") || strings.Contains(trim, "Authentication required"):
			return cleanPrintable(trim), "Redis (已启用认证)", false, true
		case strings.HasPrefix(trim, "-ERR"):
			return cleanPrintable(trim), "Redis", false, true
		default:
			return cleanPrintable(trim), "Redis", false, true
		}

	case "3389":
		_, _ = conn.Write(rdpNegotiationRequest)
		n, _ := conn.Read(buf)
		if n >= 11 && buf[0] == 0x03 {
			var modes []string
			if buf[5] == 0x02 { // RDP_NEG_RESP
				flags := binary.LittleEndian.Uint32(buf[7:11])
				if flags&0x1 != 0 {
					modes = append(modes, "TLS")
				}
				if flags&0x2 != 0 {
					modes = append(modes, "CredSSP/NLA")
				}
				if flags&0x8 != 0 {
					modes = append(modes, "RDSTLS")
				}
			} else if n >= 19 && buf[5] == 0x03 {
				return "RDP Negotiation Failure (协议不支持或需特定客户端)", "Remote Desktop (RDP)", false, true
			}
			modeStr := "SSL"
			if len(modes) > 0 {
				modeStr = strings.Join(modes, "+")
			}
			return "RDP X.224 Negotiation Response (" + modeStr + ")", "Remote Desktop (RDP)", false, true
		}
		return "RDP TCP Open", "Remote Desktop (RDP)", false, true
	}

	s := readOnce()
	return cleanPrintable(s), "", false, true
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

// ProbeBanners discovers non-Web services (FTP/SSH/MySQL/RDP/Redis) on resolved non-CDN hosts.
// Gated by cfg.EnableBannerProbe (explicit opt-in for authorized targets only).
func (c *Collector) ProbeBanners(ctx context.Context, targetID int64, baseAssets []model.Asset, cfgLimit int) []model.Asset {
	if cfgLimit <= 0 {
		cfgLimit = 80
	}
	if cfgLimit > 150 {
		cfgLimit = 150
	}

	// Collect deterministic candidate hosts with non-shared (or less-shared) IPs first.
	candidates := prioritizePortHosts(baseAssets, cfgLimit)
	ports := []string{"22", "3306", "3389", "6379", "21"}

	// TCP precheck once per IP:port; then run protocol handshake for at most one hostname per open IP:port
	// (banner greetings are host-independent).
	type pair struct{ ip, port string }
	ipSet := map[string]bool{}
	repHost := map[string]string{}
	for _, b := range candidates {
		for _, ip := range strings.Split(b.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			ipSet[ip] = true
			if repHost[ip] == "" || isPreferredRepHost(b.Host, repHost[ip]) {
				repHost[ip] = b.Host
			}
		}
	}
	var ips []string
	for ip := range ipSet {
		ips = append(ips, ip)
	}
	sort.Strings(ips)

	var openPairs []pair
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, c.concurrency)
	for _, ip := range ips {
		for _, port := range ports {
			wg.Add(1)
			go func(ip, port string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				d := net.Dialer{Timeout: 1500 * time.Millisecond}
				dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, port))
				if err == nil {
					conn.Close()
					mu.Lock()
					openPairs = append(openPairs, pair{ip, port})
					mu.Unlock()
				}
			}(ip, port)
		}
	}
	wg.Wait()

	sort.Slice(openPairs, func(i, j int) bool {
		if openPairs[i].ip != openPairs[j].ip {
			return openPairs[i].ip < openPairs[j].ip
		}
		return openPairs[i].port < openPairs[j].port
	})

	var results []model.Asset
	var resMu sync.Mutex
	var wg2 sync.WaitGroup
	for _, op := range openPairs {
		host := repHost[op.ip]
		if host == "" {
			continue
		}
		wg2.Add(1)
		go func(host string, op pair) {
			defer wg2.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			bannerTxt, tech, unauth, open := probeBanner(ctx, host, op.port)
			if !open {
				return
			}
			now := time.Now()
			title := bannerServiceTitle(op.port, tech)
			a := model.Asset{
				TargetID:        targetID,
				Host:            net.JoinHostPort(host, op.port),
				IPs:             op.ip,
				Scheme:          "tcp",
				Online:          true,
				ServiceState:    model.ServiceStateBanner,
				EffectiveOnline: true,
				Title:           title,
				Banner:          bannerTxt,
				TechStack:       tech,
				FirstSeenAt:     now,
				LastSeenAt:      now,
			}
			resolvedAt := now
			a.LastResolvedAt = &resolvedAt
			if unauth {
				a.RiskTags = model.AddTag(a.RiskTags, "unauth_risk")
			}
			if op.port == "3306" || op.port == "6379" || op.port == "3389" {
				a.RiskTags = model.AddTag(a.RiskTags, "sensitive_service")
			}
			resMu.Lock()
			results = append(results, a)
			resMu.Unlock()
		}(host, op)
	}
	wg2.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
	return results
}

func bannerServiceTitle(port, tech string) string {
	switch port {
	case "22":
		return "SSH 远程登录服务"
	case "21":
		return "FTP 文件传输服务"
	case "3306":
		return "MySQL 数据库服务"
	case "6379":
		return "Redis 缓存数据库服务"
	case "3389":
		return "Windows 远程桌面 (RDP)"
	}
	if tech != "" {
		return tech + " 服务"
	}
	return "非 Web TCP 服务"
}

func isPreferredRepHost(a, b string) bool {
	// Prefer www or shorter subdomain as representative (more canonical, better vhost default)
	aw := strings.HasPrefix(a, "www.")
	bw := strings.HasPrefix(b, "www.")
	if aw != bw {
		return aw
	}
	return len(a) < len(b) || (len(a) == len(b) && a < b)
}

// prioritizePortHosts orders base hosts deterministically for custom-port sweeps:
// starred first, then non-CDN hosts on less-shared IPs (independent servers over big NAT gateways), then host name.
func prioritizePortHosts(baseAssets []model.Asset, limit int) []model.Asset {
	type item struct {
		a      model.Asset
		fanout int
		biz    int
	}
	ipCount := map[string]int{}
	seenIPByHost := map[string]map[string]bool{}
	for _, b := range baseAssets {
		if strings.Contains(b.Host, ":") || b.IPs == "" {
			continue
		}
		seenIPByHost[b.Host] = map[string]bool{}
		for _, ip := range strings.Split(b.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if !isUsablePublicIPv4(ip) || seenIPByHost[b.Host][ip] {
				continue
			}
			seenIPByHost[b.Host][ip] = true
			ipCount[ip]++
		}
	}

	var items []item
	for _, b := range baseAssets {
		if strings.Contains(b.Host, ":") || b.IPs == "" || b.IsCDN {
			continue
		}
		// Minimum public IP fanout for this host (hosts with only private IPs go last).
		fan := 100000
		for _, ip := range strings.Split(b.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if isUsablePublicIPv4(ip) && ipCount[ip] < fan {
				fan = ipCount[ip]
			}
		}
		st := b.ServiceState
		if st == "" {
			st = evaluateServiceStateBase(&b, 0, false)
		}
		biz := 1
		if st == model.ServiceStateLive || st == model.ServiceStateAuth {
			biz = 2
		} else if st == model.ServiceStateProxyDefault || st == model.ServiceStateSoft404 || st == model.ServiceStateBlock {
			biz = 0
		}
		items = append(items, item{a: b, fanout: fan, biz: biz})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].a.Starred != items[j].a.Starred {
			return items[i].a.Starred
		}
		// Less-shared independent IPs first (they host the lab/custom-port services); large
		// shared vhost gateways last so a handful of 100-vhost NAT gateways cannot starve
		// standalone 8-vhost servers out of the candidate limit.
		if items[i].fanout != items[j].fanout {
			return items[i].fanout < items[j].fanout
		}
		if items[i].biz != items[j].biz {
			return items[i].biz > items[j].biz
		}
		return items[i].a.Host < items[j].a.Host
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	out := make([]model.Asset, 0, len(items))
	for _, it := range items {
		out = append(out, it.a)
	}
	return out
}
