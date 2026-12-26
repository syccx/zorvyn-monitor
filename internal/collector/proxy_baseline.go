package collector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"html"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/model"
)

// CleanStoredTitle sanitizes titles already stored in DB (repairs legacy byte-truncated UTF-8 and HTML entities).
func CleanStoredTitle(t string) string {
	if t == "" {
		return ""
	}
	t = strings.ToValidUTF8(t, "")
	t = html.UnescapeString(t)
	t = html.UnescapeString(t)
	t = titleTagStripRe.ReplaceAllString(t, " ")
	t = strings.TrimSpace(wsCleanRe.ReplaceAllString(t, " "))
	if t == "" {
		return ""
	}
	runes := []rune(t)
	if len(runes) > 120 {
		t = string(runes[:120])
	}
	return t
}

type responseSig struct {
	status int
	dom    string
	title  string
	clen   int64
	hasPwd bool
}

func (s responseSig) sameExact(o responseSig) bool {
	if s.status != o.status {
		return false
	}
	if s.clen == o.clen && s.title == o.title && s.dom == o.dom {
		return true
	}
	// Templated pages can embed the queried Host header (minor length drift <=3%)
	diff := s.clen - o.clen
	if diff < 0 {
		diff = -diff
	}
	return s.title == o.title && diff <= max64(48, s.clen/33) && (s.dom == o.dom || s.dom == "" || o.dom == "")
}

// wildcardEquivalent reports whether asset response matches the zone's random-subdomain
// catch-all baseline (same status + matching structure/content).
func (s responseSig) wildcardEquivalent(base responseSig) bool {
	if s.status != base.status {
		return false
	}
	if s.hasPwd && !base.hasPwd {
		return false
	}
	if s.sameExact(base) {
		return true
	}
	// 200 pages must agree on title (or both untitled) AND (DOM or size) so distinct
	// business apps sharing a CMS template are never suppressed as catch-all.
	if s.status == 200 || s.status == 201 || (s.status >= 300 && s.status < 400) {
		if s.title != base.title {
			return false
		}
		diff := s.clen - base.clen
		if diff < 0 {
			diff = -diff
		}
		return s.dom == base.dom || diff <= max64(64, base.clen/20)
	}
	// Non-200 error/auth/gateway bounce pages: matching title (or both untitled) + close size
	if s.title != base.title {
		return false
	}
	diff := s.clen - base.clen
	if diff < 0 {
		diff = -diff
	}
	return diff <= max64(64, base.clen/10)
}

func (s responseSig) matches(other responseSig) bool {
	if s.status != other.status {
		return false
	}
	// Empty 400/401/403 proxy responses often carry small fixed gateway banners
	if s.title == "" && other.title == "" && (s.status == 400 || s.status == 401 || s.status == 403 || s.status == 488) {
		diff := s.clen - other.clen
		if diff < 0 {
			diff = -diff
		}
		return diff <= max64(32, s.clen/20)
	}
	if s.dom != "" && other.dom != "" && s.dom == other.dom {
		return true
	}
	if s.title != "" && strings.EqualFold(s.title, other.title) {
		if s.status != 200 {
			return true
		}
		diff := s.clen - other.clen
		if diff < 0 {
			diff = -diff
		}
		return diff <= max64(64, s.clen/20)
	}
	return false
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

func randomInvalidHost() string {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	return "zorvyn-nonexistent-" + hex.EncodeToString(b) + ".invalid"
}

func (c *Collector) probeRandomHostBaseline(ctx context.Context, scheme, ip, port, siblingDomain string) ([]responseSig, bool) {
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	hostPort := net.JoinHostPort(ip, port)

	var out []responseSig
	pinCtx := withDialPin(ctx, scheme, []string{ip})
	tryHost := func(h string) {
		resp, bodyStr, clen, ok := c.requestOnceEx(pinCtx, scheme, hostPort, h, 4*time.Second, 128*1024, false, false)
		if !ok {
			return
		}
		// Ignore 3xx redirect baselines: port 80 -> HTTPS redirects are normal for every real site
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return
		}
		sig := responseSig{
			status: resp.StatusCode,
			dom:    computeDOMHash(bodyStr),
			title:  extractTitle(bodyStr),
			clen:   clen,
			hasPwd: hasPasswordField(strings.ToLower(bodyStr)),
		}
		dup := false
		for _, ex := range out {
			if ex.sameExact(sig) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, sig)
		}
	}
	tryHost(randomInvalidHost())
	if siblingDomain != "" {
		tryHost("zorvyn-wc-" + randomLabel() + "." + strings.ToLower(strings.TrimSpace(siblingDomain)))
	}
	return out, len(out) > 0
}

// ApplyGatewayBaselines identifies shared reverse-proxy IP gateways and high-fanout CNAME gateways,
// probes each with a random non-existent Host header, and flags assets whose response matches that default page.
// Also propagates ManualCategory / ManualTier from prevAssets and evaluates service states before diff/persist.
func (c *Collector) ApplyGatewayBaselines(ctx context.Context, assets []model.Asset, prevAssets []model.Asset) {
	prevByHost := make(map[string]model.Asset, len(prevAssets))
	for _, p := range prevAssets {
		prevByHost[p.Host] = p
	}

	for i := range assets {
		a := &assets[i]
		if prev, ok := prevByHost[a.Host]; ok {
			// Preserve manual classification unless probe produced explicit manual values
			if a.ManualCategory == "" && prev.ManualCategory != "" {
				a.ManualCategory = prev.ManualCategory
			}
			if a.ManualTier == "" && prev.ManualTier != "" {
				a.ManualTier = prev.ManualTier
			}
			// Preserve user-curated metadata hints not owned by probe
			a.Starred = prev.Starred
			a.Ignored = prev.Ignored
			// Persist stack_leak / legacy_stack / has_password from probe; if asset skipped probe, retain prior values
			if a.SkipProbe {
				a.HasPassword = prev.HasPassword
				a.Banner = prev.Banner
				if prev.Banner != "" && a.Banner != "" {
					a.ServiceState = model.ServiceStateBanner
				}
			}
			// Merge non-transient risk tags from previous scan that need body inspection if probe omitted
			for _, t := range []string{"stack_leak", "legacy_stack"} {
				if model.HasTag(prev.RiskTags, t) && model.HasTag(a.RiskTags, t) == false && (a.SkipProbe || stAllowsRetainedTag(a)) {
					// Only retain stack_leak on 5xx if probe still had error state
					if t == "stack_leak" && a.StatusCode < 500 && a.StatusCode != 200 {
						continue
					}
					if !a.Online {
						continue
					}
					a.RiskTags = model.AddTag(a.RiskTags, t)
				}
			}
		}
		a.Title = CleanStoredTitle(a.Title)
	}

	// Group HTTP-online non-CDN assets by IP:port (first IP) and CNAME
	type targetGroup struct {
		kind    string // "ip" or "cname"
		key     string // IP or CNAME
		port    string
		scheme  string
		sibling string // parent domain of member hosts for in-domain random Host probe
		hosts   []int  // indices into assets
	}
	groups := map[string]*targetGroup{}
	ipHostSet := map[string]map[string]bool{}

	for i := range assets {
		a := &assets[i]
		if !a.Online || a.StatusCode == 0 || a.IsCDN || a.WildcardZone != "" || a.ServiceState == model.ServiceStateWildcard {
			continue
		}
		hostOnly, port, err := net.SplitHostPort(a.Host)
		if err != nil {
			hostOnly = a.Host
			if a.Scheme == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		_ = hostOnly
		if a.Scheme != "http" && a.Scheme != "https" {
			continue
		}
		scheme := a.Scheme
		// Only standard web ports (80/443) are reverse-proxy vhost gateways where an unknown
		// Host header falls through to a default vhost. On custom ports (801/8080/10105...),
		// services listen specifically for their own application and respond with their real
		// application page even to an unknown Host — never flag that as a proxy default.
		if port != "80" && port != "443" {
			continue
		}
		for _, ip := range strings.Split(a.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if ip == "" || IsFakeIP(ip) {
				continue
			}
			if ipHostSet[ip] == nil {
				ipHostSet[ip] = map[string]bool{}
			}
			ipHostSet[ip][strings.ToLower(strings.Split(a.Host, ":")[0])] = true
			gk := "ip|" + ip + "|" + port + "|" + scheme
			g, ok := groups[gk]
			if !ok {
				sibling := ""
				hostOnlyLower := strings.ToLower(strings.Split(a.Host, ":")[0])
				if parts := strings.Split(hostOnlyLower, "."); len(parts) >= 3 {
					// Prefer 3-label parent for edu.cn style domains, 2-label for com/net/org
					if parts[len(parts)-2] == "edu" || parts[len(parts)-2] == "gov" || parts[len(parts)-2] == "ac" || parts[len(parts)-2] == "com" {
						if len(parts) >= 4 {
							sibling = strings.Join(parts[len(parts)-4:], ".")
						}
					}
					if sibling == "" {
						sibling = strings.Join(parts[len(parts)-3:], ".")
					}
				} else if len(parts) == 2 {
					sibling = hostOnlyLower
				}
				g = &targetGroup{kind: "ip", key: ip, port: port, scheme: scheme, sibling: sibling}
				groups[gk] = g
			}
			g.hosts = append(g.hosts, i)
			break // only use first valid IP to avoid duplicate baseline probes per asset
		}
	}

	// CNAME gateway grouping (e.g. 32 domains CNAME'd to nginx.target-a.edu.cn or proxy.target-b.edu.cn)
	cnameHostSet := map[string]map[string]bool{}
	for i := range assets {
		a := &assets[i]
		cn := strings.ToLower(strings.TrimSuffix(a.CNAME, "."))
		if cn == "" || a.IsCDN {
			continue
		}
		// Only non-web-online or proxy-error CNAME members need CNAME-level baseline
		if a.Online {
			if cnameHostSet[cn] == nil {
				cnameHostSet[cn] = map[string]bool{}
			}
			cnameHostSet[cn][strings.ToLower(strings.Split(a.Host, ":")[0])] = true
		}
	}

	// Collect candidate IP groups to probe (shared by >=4 distinct hosts)
	var candidateGroups []*targetGroup
	seenProbeKey := map[string]bool{}
	for gk, g := range groups {
		// Count distinct hostnames for this IP across all ports (a gateway IP often serves many domains on :80/:443)
		distinctHosts := len(ipHostSet[g.key])
		if distinctHosts >= 5 && len(g.hosts) >= 2 {
			g.hosts = dedupHostIndices(assets, g.hosts)
			candidateGroups = append(candidateGroups, g)
			seenProbeKey[gk] = true
		}
	}
	sort.Slice(candidateGroups, func(i, j int) bool {
		return candidateGroups[i].key+"|"+candidateGroups[i].port < candidateGroups[j].key+"|"+candidateGroups[j].port
	})
	// Cap baseline probes politely
	const maxBaselineProbes = 40
	if len(candidateGroups) > maxBaselineProbes {
		candidateGroups = candidateGroups[:maxBaselineProbes]
	}

	type keyedSig struct {
		sigs []responseSig
		ok   bool
	}
	results := make([]keyedSig, len(candidateGroups))
	done := make(chan int, len(candidateGroups))
	sem := make(chan struct{}, 4)
	for idx, g := range candidateGroups {
		go func(i int, g *targetGroup) {
			sem <- struct{}{}
			defer func() { <-sem }()
			rctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()
			sigs, ok := c.probeRandomHostBaseline(rctx, g.scheme, g.key, g.port, g.sibling)
			results[i] = keyedSig{sigs: sigs, ok: ok}
			done <- i
		}(idx, g)
	}
	for range candidateGroups {
		<-done
	}

	for idx, g := range candidateGroups {
		r := results[idx]
		if !r.ok {
			continue
		}
		// Collect candidates that matched a random-Host baseline; verify cross-scheme before flagging.
		type flagCand struct {
			ai      int
			matched responseSig
		}
		var toFlag []flagCand
		for _, ai := range g.hosts {
			a := &assets[ai]
			if !a.Online || a.HasPassword || model.HasTag(a.RiskTags, "login_redirect") {
				continue
			}
			// A titled HTTP 200 page that is NOT a generic server/catch-all default page
			// (e.g. campus Vue SPA shells like "省实验中学" which a shared frontend happily
			// serves for unknown Host headers too) is a real application page — explicit-DNS
			// vhosts sharing such an SPA shell must never be marked proxy_default and dropped.
			if a.StatusCode == 200 && a.Title != "" && !isDefaultServerPage(a.Title) && !looksLikeCatchAllTitle(a.Title) {
				continue
			}
			aSig := responseSig{status: a.StatusCode, dom: a.DOMHash, title: a.Title, clen: a.ContentLength, hasPwd: a.HasPassword}
			for _, bsig := range r.sigs {
				if bsig.matches(aSig) || (bsig.status != 200 && aSig.wildcardEquivalent(bsig)) {
					toFlag = append(toFlag, flagCand{ai: ai, matched: bsig})
					break
				}
			}
		}
		// Bounded parallel cross-scheme rescue for flagged assets (cap 40 concurrent checks).
		semCheck := make(chan struct{}, 24)
		var cw sync.WaitGroup
		for _, fc := range toFlag {
			cw.Add(1)
			go func(fc flagCand) {
				defer cw.Done()
				semCheck <- struct{}{}
				defer func() { <-semCheck }()
				a := &assets[fc.ai]
				isBare := !strings.Contains(a.Host, ":")

				// If matching on a non-200 baseline, the host really serves the same gateway error page.
				// For 200 matches: check the OTHER scheme to see whether a real vhost-specific page exists there.
				if isBare && fc.matched.status == 200 && a.StatusCode == 200 {
					otherScheme := "http"
					if a.Scheme == "http" {
						otherScheme = "https"
					}
					if r2, b2, l2, ok2 := c.requestOnceEx(withDialPin(ctx, otherScheme, strings.Split(a.IPs, ",")), otherScheme, a.Host, "", 5*time.Second, 256*1024, false, false); ok2 && r2 != nil {
						if !(r2.StatusCode >= 200 && r2.StatusCode < 400) {
							// other scheme didn't give a usable page -> keep proxy_default below
						} else {
							tmp := resetAssetForProbe(a)
							fillCoreHTTPAsset(&tmp, r2, b2, l2)
							tmp.Scheme = otherScheme
							// Check against random Host baseline on that other scheme too!
							otherPort := "80"
							if otherScheme == "https" {
								otherPort = "443"
							}
							pctx, pcancel := context.WithTimeout(ctx, 5*time.Second)
							oBases, _ := c.probeRandomHostBaseline(pctx, otherScheme, firstIP(a.IPs), otherPort, g.sibling)
							pcancel()
							otherMatch := false
							oSig := responseSig{status: tmp.StatusCode, dom: tmp.DOMHash, title: tmp.Title, clen: tmp.ContentLength, hasPwd: tmp.HasPassword}
							for _, ob := range oBases {
								if ob.matches(oSig) {
									otherMatch = true
									break
								}
							}
							if !otherMatch && (tmp.Title != a.Title || tmp.ContentLength > a.ContentLength*2) {
								// Real vhost-specific page found on the other scheme: adopt it instead of proxy_default!
								preserveIPs := a.IPs
								preserveCNAME := a.CNAME
								*a = tmp
								a.IPs = preserveIPs
								a.CNAME = preserveCNAME
								return
							}
						}
					}
				}
				// Also: a 200 page whose title is a real distinctive business title AND differs from baseline
				// in size significantly is not a default page (matches() already requires size diff <=5% for 200).
				lt := strings.ToLower(fc.matched.title)
				if strings.Contains(lt, "非法域名") || strings.Contains(lt, "default server") || strings.Contains(lt, "域名未") {
					a.ServiceState = model.ServiceStateUnconfigured
				} else {
					a.ProxyDefault = true
					a.ServiceState = model.ServiceStateProxyDefault
				}
			}(fc)
		}
		cw.Wait()
	}

	// Also mark high-fanout CNAME unconfigured pages and CNAME gateway attribution when CNAME itself serves a default/unconfigured page
	cnamesSorted := make([]string, 0, len(cnameHostSet))
	for cn, set := range cnameHostSet {
		if len(set) >= 4 {
			cnamesSorted = append(cnamesSorted, cn)
		}
	}
	sort.Strings(cnamesSorted)
	if len(cnamesSorted) > 10 {
		cnamesSorted = cnamesSorted[:10]
	}
	for _, cn := range cnamesSorted {
		for i := range assets {
			a := &assets[i]
			if strings.EqualFold(strings.TrimSuffix(a.CNAME, "."), cn) && !a.IsCDN {
				if a.GatewayHost == "" {
					a.GatewayHost = cn
				}
				// If CNAME gateway itself returns "非法域名" on 80/443, same CNAME members returning 404 非法域名 are unconfigured
				if strings.Contains(strings.ToLower(a.Title), "非法域名") {
					a.ServiceState = model.ServiceStateUnconfigured
				}
			}
		}
	}
}

func stAllowsRetainedTag(a *model.Asset) bool {
	return a.StatusCode >= 400 || a.Online
}

func dedupHostIndices(assets []model.Asset, idxs []int) []int {
	seen := map[string]bool{}
	var out []int
	for _, i := range idxs {
		h := strings.ToLower(assets[i].Host)
		if !seen[h] {
			seen[h] = true
			out = append(out, i)
		}
	}
	return out
}

func firstIP(ips string) string {
	if i := strings.IndexByte(ips, ','); i >= 0 {
		return strings.TrimSpace(ips[:i])
	}
	return strings.TrimSpace(ips)
}
