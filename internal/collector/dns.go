package collector

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var dohClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 32,
		IdleConnTimeout:     30 * time.Second,
	},
	Timeout: 3 * time.Second,
}

type dohResponse struct {
	Status int `json:"Status"`
	Answer []struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	} `json:"Answer"`
}

// IsFakeIP detects local loopback (127.0.0.0/8), unspecified (0.0.0.0),
// and Clash/Mihomo/sing-box TUN Fake-IP ranges (198.18.0.0/15).
func IsFakeIP(rawIP string) bool {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	if v4 == nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	if v4[0] == 127 || v4[0] == 0 {
		return true
	}
	// 198.18.0.0/15 (198.18.0.0 - 198.19.255.255)
	if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
		return true
	}
	return false
}

// ResolveRealIPs resolves A/AAAA records for host, automatically bypassing TUN Fake-IP
// proxies via AliDNS/DNSPod DoH when the OS resolver returns Fake-IPs.
func ResolveRealIPs(ctx context.Context, host string) []string {
	dnsCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	addrs, err := net.DefaultResolver.LookupHost(dnsCtx, host)
	if err == nil && len(addrs) > 0 {
		var realIPs []string
		sawFake := false
		for _, ip := range addrs {
			if IsFakeIP(ip) {
				sawFake = true
			} else {
				realIPs = append(realIPs, ip)
			}
		}
		if len(realIPs) > 0 {
			return realIPs
		}
		if !sawFake {
			return nil
		}
		// OS resolver returned only Fake-IPs (Clash/Mihomo TUN active); verify via DoH.
		return queryDoHA(ctx, host)
	}
	return nil
}

func queryDoHA(ctx context.Context, host string) []string {
	endpoints := []string{
		"https://dns.alidns.com/resolve?name=" + url.QueryEscape(host) + "&type=1",
		"https://doh.pub/dns-query?name=" + url.QueryEscape(host) + "&type=A",
	}
	for _, ep := range endpoints {
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, ep, nil)
		if err != nil {
			cancel()
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := dohClient.Do(req)
		if err != nil {
			cancel()
			continue
		}
		var dr dohResponse
		decErr := json.NewDecoder(resp.Body).Decode(&dr)
		resp.Body.Close()
		cancel()
		if decErr != nil {
			continue
		}
		if dr.Status == 3 {
			// Authoritative NXDOMAIN
			return nil
		}
		if dr.Status == 0 {
			var ips []string
			for _, ans := range dr.Answer {
				if ans.Type == 1 && !IsFakeIP(ans.Data) {
					ips = append(ips, ans.Data)
				}
			}
			return ips
		}
	}
	return nil
}
