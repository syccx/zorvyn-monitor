package collector

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/model"
)

// filterHoneypotPortPairs drops all open pairs belonging to any IP whose distinct open
// non-standard port count reaches threshold (when totalScannedPorts >= 15).
func filterHoneypotPortPairs(pairs []extraPortPair, totalScannedPorts, threshold int) ([]extraPortPair, map[string]bool) {
	if totalScannedPorts < 15 || threshold <= 0 || len(pairs) == 0 {
		return pairs, nil
	}
	byIP := make(map[string]map[string]struct{})
	for _, p := range pairs {
		if byIP[p.ip] == nil {
			byIP[p.ip] = make(map[string]struct{})
		}
		byIP[p.ip][p.port] = struct{}{}
	}
	suspect := make(map[string]bool)
	for ip, pset := range byIP {
		if len(pset) >= threshold {
			suspect[ip] = true
		}
	}
	if len(suspect) == 0 {
		return pairs, nil
	}
	kept := make([]extraPortPair, 0, len(pairs))
	for _, p := range pairs {
		if !suspect[p.ip] {
			kept = append(kept, p)
		}
	}
	return kept, suspect
}

// PortScanPorts returns non-standard web ports for the given scan level in deterministic order.
func PortScanPorts(level string) []string {
	// standard: 30 high-yield web/management ports (includes 9001, 9002, 81 and 10100-10107
	// frequently seen on campus lab/teaching systems)
	base := []string{"8080", "8443", "8000", "8888", "9000", "8081", "8088", "8848", "9090", "9443",
		"801", "8001", "8090", "10080", "10443", "7001", "9080", "81", "9001", "9002", "9030", "8180", "8880", "8008",
		"10100", "10103", "10104", "10105", "10106", "10107"}
	if level == "extended" {
		ext := append(append([]string{}, base...),
			"7002", "8009", "8161", "9091", "10000", "5601", "9200", "4443", "8020", "8181", "8280", "8889",
			"9999", "18080", "8168", "8083", "9003", "10013")
		return dedupStrings(ext)
	}
	return dedupStrings(base)
}

// ProbeExtraPorts probes configured + extra non-standard web ports on resolved non-wildcard hosts.
// Uses deterministic host prioritization + high-concurrency TCP precheck, then HTTP(S) probes with
// proper vhost Host headers on open IP:port pairs (up to portVhostLimit vhosts per IP:port).
func (c *Collector) ProbeExtraPorts(ctx context.Context, targetID int64, baseAssets []model.Asset, extraPorts ...string) []model.Asset {
	return c.ProbeExtraPortsWithSeen(ctx, targetID, baseAssets, nil, extraPorts...)
}

// ProbeExtraPortsWithSeen behaves like ProbeExtraPorts and, when seenOut is non-nil,
// records every host:port task it attempted into seenOut (regardless of whether the
// HTTP probe came online). Persisting attempted tasks into seen_hosts prevents Round 2
// from emitting false NEW_ASSET backfills for ports that were probed in Round 1 but
// merely timed out or failed classification under load.
func (c *Collector) ProbeExtraPortsWithSeen(ctx context.Context, targetID int64, baseAssets []model.Asset, seenOut map[string]bool, extraPorts ...string) []model.Asset {
	portSet := map[string]bool{}
	var ports []string
	for _, p := range PortScanPorts(c.portScanLevel) {
		if !portSet[p] {
			portSet[p] = true
			ports = append(ports, p)
		}
	}
	for _, p := range append(append([]string{}, c.extraPorts...), extraPorts...) {
		for _, ep := range parseExtraPorts(p) {
			if !portSet[ep] {
				portSet[ep] = true
				ports = append(ports, ep)
			}
		}
	}
	// Keep curated port order (high-yield ports first) rather than lexicographic sort
	// ("10080" before "81"); openPairs below are ordered by this same priority index.
	limit := c.portScanHostLimit
	if limit <= 0 {
		limit = 120
	}
	var nonWC []model.Asset
	for _, b := range baseAssets {
		if b.WildcardZone == "" && b.ServiceState != model.ServiceStateWildcard {
			nonWC = append(nonWC, b)
		}
	}
	candidates := prioritizePortHosts(nonWC, limit)

	// Map public IP -> ordered candidate base assets. Skip private / LAN / Fake-IP / CDN addresses:
	// probing internal VPN VIPs on 30 ports per host floods unrelated internal services and wastes
	// the TCP budget on unreachable 10.x endpoints.
	hostsByIP := make(map[string][]model.Asset)
	var uniqueIPs []string
	seenIP := map[string]bool{}
	for _, b := range candidates {
		if b.WildcardZone != "" || b.IsCDN {
			continue
		}
		perHost := 0
		seenLocal := map[string]bool{}
		for _, ip := range strings.Split(b.IPs, ",") {
			ip = strings.TrimSpace(ip)
			if !isUsablePublicIPv4(ip) || seenLocal[ip] {
				continue
			}
			seenLocal[ip] = true
			perHost++
			hostsByIP[ip] = append(hostsByIP[ip], b)
			if !seenIP[ip] {
				seenIP[ip] = true
				uniqueIPs = append(uniqueIPs, ip)
			}
			if perHost >= 2 {
				break
			}
		}
	}
	// Cap unique public IPs so large gateways cannot blow up the IP x port matrix.
	// Low-fanout independent server IPs already lead `uniqueIPs` via prioritizePortHosts.
	const maxPortPrecheckIPs = 80
	if len(uniqueIPs) > maxPortPrecheckIPs {
		uniqueIPs = uniqueIPs[:maxPortPrecheckIPs]
	}

	type pair = extraPortPair
	var openPairs []pair
	var mu sync.Mutex
	// Per-target worker pool of 32 PLUS a process-global TCP precheck semaphore (cap 40).
	// Empirically on campus networks / Windows + TUN stacks, bursting >=96 concurrent SYNs
	// silently drops real open ports (13/15 known-open CP ports timed out at 96 workers, 0/15
	// missed at <=48). A global semaphore keeps total concurrent SYNs across ALL concurrently
	// scanning targets within the safe envelope instead of multiplying per-target limits.
	type tcpJob struct{ ip, port string }
	jobs := make(chan tcpJob, 256)
	var tcpWg sync.WaitGroup
	const tcpWorkers = 32
	for w := 0; w < tcpWorkers; w++ {
		tcpWg.Add(1)
		go func() {
			defer tcpWg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					continue
				}
				select {
				case globalPortPrecheckSem <- struct{}{}:
				case <-ctx.Done():
					continue
				}
				ok := tcpReachable(ctx, j.ip, j.port, 1150*time.Millisecond)
				<-globalPortPrecheckSem
				if ok {
					mu.Lock()
					openPairs = append(openPairs, pair{j.ip, j.port})
					mu.Unlock()
				}
			}
		}()
	}
feedLoop:
	for _, ip := range uniqueIPs {
		for _, port := range ports {
			select {
			case jobs <- tcpJob{ip, port}:
			case <-ctx.Done():
				break feedLoop
			}
		}
	}
	close(jobs)
	tcpWg.Wait()

	// Second-chance TCP precheck for failed pairs: a single 1150ms SYN timeout during burst
	// drops otherwise-open ports for the whole round (and only recovers in Round 2, causing
	// port-service backfill churn). Re-check failed pairs once at a slightly longer timeout,
	// bounded to 1200 pairs, reusing the same global semaphore.
	{
		foundPair := make(map[extraPortPair]bool, len(openPairs))
		for _, op := range openPairs {
			foundPair[op] = true
		}
		var retryJobs []tcpJob
		for _, ip := range uniqueIPs {
			for _, p := range ports {
				if !foundPair[extraPortPair{ip, p}] {
					retryJobs = append(retryJobs, tcpJob{ip, p})
				}
			}
		}
		const maxRetryPairs = 1200
		if len(retryJobs) > maxRetryPairs {
			retryJobs = retryJobs[:maxRetryPairs]
		}
		rjobs := make(chan tcpJob, len(retryJobs))
		for _, j := range retryJobs {
			rjobs <- j
		}
		close(rjobs)
		var rtwg sync.WaitGroup
		for w := 0; w < 24; w++ {
			rtwg.Add(1)
			go func() {
				defer rtwg.Done()
				for j := range rjobs {
					if ctx.Err() != nil {
						continue
					}
					select {
					case globalPortPrecheckSem <- struct{}{}:
					case <-ctx.Done():
						continue
					}
					ok := tcpReachable(ctx, j.ip, j.port, 1600*time.Millisecond)
					<-globalPortPrecheckSem
					if ok {
						mu.Lock()
						openPairs = append(openPairs, extraPortPair{j.ip, j.port})
						mu.Unlock()
					}
				}
			}()
		}
		rtwg.Wait()
	}

	// Honeypot / all-open firewall IP circuit breaker (nemo_go honeypot.go style):
	// if a single IP answers TCP open on >= 12 distinct non-standard ports (when >= 15 ports scanned),
	// treat it as a honeypot or all-open boundary device to avoid polluting the ledger with 30 fake ports.
	openPairs, honeypotIPs := filterHoneypotPortPairs(openPairs, len(ports), 12)
	if len(honeypotIPs) > 0 {
		for i := range baseAssets {
			for _, ip := range strings.Split(baseAssets[i].IPs, ",") {
				if honeypotIPs[strings.TrimSpace(ip)] {
					baseAssets[i].RiskTags = model.AddTag(baseAssets[i].RiskTags, "honeypot_suspect")
					break
				}
			}
		}
	}

	portRank := make(map[string]int, len(ports))
	for i, p := range ports {
		portRank[p] = i
	}
	ipRank := make(map[string]int, len(uniqueIPs))
	for i, ip := range uniqueIPs {
		ipRank[ip] = i
	}
	sort.Slice(openPairs, func(i, j int) bool {
		if portRank[openPairs[i].port] != portRank[openPairs[j].port] {
			return portRank[openPairs[i].port] < portRank[openPairs[j].port]
		}
		return ipRank[openPairs[i].ip] < ipRank[openPairs[j].ip]
	})

	vhostLimit := c.portVhostLimit
	if vhostLimit < 64 {
		vhostLimit = 64
	}
	// Deterministic vhost order per IP (independent of pass-1 HTTP biz classification, which
	// changes from R1 to R2 when a vhost times out once). Without this, a vhost that was live
	// in R1 and timed out in R2 drops in `biz` priority and lets 32+ new neighbours into the
	// per-IP:port vhostLimit window -> fake NEW_ASSET port backfill storms in Round 2.
	for ip := range hostsByIP {
		hs := hostsByIP[ip]
		sort.SliceStable(hs, func(i, j int) bool {
			if hs[i].Starred != hs[j].Starred {
				return hs[i].Starred
			}
			return hs[i].Host < hs[j].Host
		})
	}

	// Build probe tasks: up to vhostLimit distinct vhost domains per open IP:port.
	// Pin the task's primary IP to op.ip (the specific IP that passed TCP precheck on this
	// port), because hosts with multiple A records often have per-IP port bindings.
	tasks := buildExtraPortTasks(openPairs, hostsByIP, portRank, ipRank, vhostLimit, 6000, targetID)
	if seenOut != nil {
		for _, t := range tasks {
			seenOut[t.Host] = true
		}
	}

	var (
		wg2     sync.WaitGroup
		res     []model.Asset
		rmu     sync.Mutex
		httpSem = make(chan struct{}, maxInt(16, c.concurrency))
	)
	for _, t := range tasks {
		wg2.Add(1)
		go func(t model.Asset) {
			defer wg2.Done()
			select {
			case httpSem <- struct{}{}:
				defer func() { <-httpSem }()
			case <-ctx.Done():
				return
			}
			a := c.probeSingleHostPort(ctx, targetID, t, true)
			if a.Online {
				rmu.Lock()
				res = append(res, a)
				rmu.Unlock()
			}
		}(t)
	}
	wg2.Wait()
	sort.Slice(res, func(i, j int) bool { return res[i].Host < res[j].Host })
	return res
}

type extraPortPair struct{ ip, port string }

// buildExtraPortTasks converts open IP:port pairs into vhost probe tasks. Open pairs are
// ordered round-robin across IPs (interleaved) rather than exhausting all :8080 ports on
// every IP before touching :801/:10105 — spreading load across gateways and preventing
// single high-fanout IP groups from monopolizing the maxTasks budget.
func buildExtraPortTasks(openPairs []extraPortPair, hostsByIP map[string][]model.Asset, portRank, ipRank map[string]int, vhostLimit, maxTasks int, targetID int64) []model.Asset {
	byIPSet := make(map[string]map[string]bool)
	for _, op := range openPairs {
		if byIPSet[op.ip] == nil {
			byIPSet[op.ip] = map[string]bool{}
		}
		byIPSet[op.ip][op.port] = true
	}
	ips := make([]string, 0, len(byIPSet))
	for ip := range byIPSet {
		ips = append(ips, ip)
	}
	sort.Slice(ips, func(i, j int) bool {
		ri, iok := ipRank[ips[i]]
		rj, jok := ipRank[ips[j]]
		if iok && jok && ri != rj {
			return ri < rj
		}
		return ips[i] < ips[j]
	})
	portsForIP := make(map[string][]string, len(ips))
	maxPorts := 0
	for _, ip := range ips {
		ps := make([]string, 0, len(byIPSet[ip]))
		for p := range byIPSet[ip] {
			ps = append(ps, p)
		}
		sort.Slice(ps, func(i, j int) bool {
			ri, iok := portRank[ps[i]]
			rj, jok := portRank[ps[j]]
			if iok && jok && ri != rj {
				return ri < rj
			}
			return ps[i] < ps[j]
		})
		portsForIP[ip] = ps
		if len(ps) > maxPorts {
			maxPorts = len(ps)
		}
	}

	var tasks []model.Asset
	seenHP := map[string]bool{}
	now := time.Now()
	for idx := 0; idx < maxPorts; idx++ {
		for _, ip := range ips {
			if idx >= len(portsForIP[ip]) || len(tasks) >= maxTasks {
				continue
			}
			port := portsForIP[ip][idx]
			hs := hostsByIP[ip]
			picked := 0
			for _, b := range hs {
				hp := net.JoinHostPort(b.Host, port)
				if seenHP[hp] {
					continue
				}
				seenHP[hp] = true
				tasks = append(tasks, model.Asset{
					TargetID: targetID, Host: hp, IPs: ip, CNAME: b.CNAME, IsCDN: b.IsCDN,
					FirstSeenAt: now, LastSeenAt: now,
				})
				picked++
				if picked >= vhostLimit || len(tasks) >= maxTasks {
					break
				}
			}
		}
	}
	return tasks
}

var globalPortPrecheckSem = make(chan struct{}, 40)

func isUsablePublicIPv4(ip string) bool {
	if ip == "" || strings.Contains(ip, ":") || IsFakeIP(ip) || isPrivateOrLANIP(ip) {
		return false
	}
	parsed := net.ParseIP(ip)
	return parsed != nil && parsed.To4() != nil
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func tryHTTPSOnce(ctx context.Context, hostOnly, hostPort string, fetchFavicon bool) (model.Asset, bool) {
	resp, bodyStr, clen, ok := (&Collector{httpClient: sharedFallbackClient}).requestOnce(ctx, "https", hostPort, "", 3*time.Second, 192*1024, false)
	if !ok {
		return model.Asset{}, false
	}
	c := &Collector{httpClient: sharedFallbackClient}
	a := model.Asset{Host: hostPort, Scheme: "https", FirstSeenAt: time.Now(), LastSeenAt: time.Now()}
	c.fillHTTPAsset(ctx, &a, resp, bodyStr, clen, hostOnly, "https://"+hostPort, fetchFavicon)
	return a, true
}

var sharedFallbackClient = func() *http.Client {
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext}, Timeout: 4 * time.Second}
}()

func isSquidResponse(h http.Header, lowBody string) bool {
	srv := strings.ToLower(h.Get("Server"))
	via := strings.ToLower(h.Get("Via"))
	if strings.Contains(srv, "squid") || strings.Contains(via, "squid") {
		return true
	}
	return strings.Contains(lowBody, "the requested url could not be retrieved") ||
		(strings.Contains(lowBody, "squid") && strings.Contains(lowBody, "cache") && strings.Contains(lowBody, "err_"))
}

func tcpReachable(ctx context.Context, ip, port string, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(dctx, "tcp", net.JoinHostPort(ip, port))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func preferredSchemesForPort(port, prevScheme string) []string {
	if prevScheme == "https" || port == "8443" || port == "9443" || port == "4443" || port == "10443" {
		return []string{"https", "http"}
	}
	return []string{"http", "https"}
}

// probeSingleHostPort probes a host:port (HTTP/HTTPS with vhost Host header, or non-HTTP banner for known service ports).
func (c *Collector) probeSingleHostPort(ctx context.Context, targetID int64, p model.Asset, fetchFavicon bool) model.Asset {
	now := time.Now()
	a := model.Asset{
		TargetID:    targetID,
		Host:        p.Host,
		IPs:         p.IPs,
		CNAME:       p.CNAME,
		IsCDN:       p.IsCDN,
		FirstSeenAt: now,
		LastSeenAt:  now,
	}
	if p.ManualCategory != "" || p.ManualTier != "" {
		a.ManualCategory = p.ManualCategory
		a.ManualTier = p.ManualTier
	}
	hostOnly, port, err := net.SplitHostPort(p.Host)
	if err != nil {
		hostOnly = p.Host
		idx := strings.LastIndex(p.Host, ":")
		if idx > 0 {
			port = p.Host[idx+1:]
		}
	}

	// Always resolve base hostname so host:port rows carry IPs on HTTP success too
	// (previously only failure path set IPs, causing ips='' wipes and suppressed IP_CHANGE).
	// When the caller already verified an open IP for this port (ProbeExtraPorts precheck),
	// keep that open IP FIRST so round-robin DNS rotation never pins a :10100-only IP port to
	// a sibling address that does not listen on :10100.
	knownIPs := []string(nil)
	for _, ip := range strings.Split(p.IPs, ",") {
		if ip = strings.TrimSpace(ip); ip != "" && net.ParseIP(ip) != nil && !IsFakeIP(ip) {
			knownIPs = append(knownIPs, ip)
		}
	}
	if addrs, uncertain := ResolveRealIPsDetailed(ctx, hostOnly); len(addrs) > 0 || len(knownIPs) > 0 {
		ordered := append(append([]string{}, knownIPs...), addrs...)
		uniqueAddrs := dedupStrings(ordered)
		if len(knownIPs) == 0 {
			sort.Strings(uniqueAddrs)
		}
		a.IPs = strings.Join(uniqueAddrs, ",")
		resolvedAt := now
		a.LastResolvedAt = &resolvedAt
		if a.CNAME == "" {
			// Best-effort short CNAME lookup: never hold a port-scan worker slot for 2s per
			// host:port on OS UDP resolver timeouts during concurrent multi-target scans.
			ch := make(chan string, 1)
			go func() {
				rctx, rcancel := context.WithTimeout(ctx, 1200*time.Millisecond)
				defer rcancel()
				cn, _ := dnsResolver.LookupCNAME(rctx, hostOnly)
				ch <- strings.TrimSuffix(strings.ToLower(cn), ".")
			}()
			t := time.NewTimer(200 * time.Millisecond)
			select {
			case cs := <-ch:
				if cs != "" && cs != hostOnly {
					a.CNAME = cs
					a.IsCDN = detectCDN(cs) || a.IsCDN
				}
				t.Stop()
			case <-t.C:
			}
		}
	} else {
		a.DNSUncertain = uncertain
		if a.IPs == "" {
			return a
		}
	}

	// Non-HTTP banner ports: use protocol handshake (never send HTTP GET to Redis/MySQL/RDP).
	if IsBannerPort(port) && (c.bannerProbe || p.ServiceState == model.ServiceStateBanner || p.Scheme == "tcp") {
		bannerTxt, tech, unauth, open := probeBanner(ctx, hostOnly, port)
		if open {
			a.Online = true
			a.Scheme = "tcp"
			a.ServiceState = model.ServiceStateBanner
			a.EffectiveOnline = true
			a.Banner = bannerTxt
			a.TechStack = tech
			a.Title = bannerServiceTitle(port, tech)
			resolvedAt := now
			a.LastResolvedAt = &resolvedAt
			if unauth {
				a.RiskTags = model.AddTag(a.RiskTags, "unauth_risk")
			}
			if port == "3306" || port == "6379" || port == "3389" {
				a.RiskTags = model.AddTag(a.RiskTags, "sensitive_service")
			}
			return a
		}
	}

	// Never send HTTP GET to known non-HTTP service ports (SMTP/POP3/IMAP/MySQL/MSSQL/SSH etc.) even
	// when banner probing is disabled: it produces garbage "unsolicited response" banners and false HTTP data.
	if isNonHTTPServicePort(port) {
		if p.Banner != "" && p.ServiceState == model.ServiceStateBanner {
			a.Online = p.Online
			a.Banner = p.Banner
			a.ServiceState = model.ServiceStateBanner
			return a
		}
		return a
	}

	schemes := preferredSchemesForPort(port, p.Scheme)
	prefScheme := ""
	if p.Scheme == "http" || p.Scheme == "https" {
		prefScheme = p.Scheme
	}
	// Some non-standard ports speak HTTPS (e.g. 10104/10106/9002 on campus networks).
	// resolveURLVariant compares both and picks the better response, retrying transient failures.
	// Do NOT wrap the whole call in a single 16s budget: per-IP governor queue waits inside
	// requestOnceEx would consume the request budget before the socket is even dialed. Each
	// attempt applies its own 6s timeout AFTER acquiring its governor slot.
	resolved, bodyStr := c.resolveURLVariant(ctx, &a, p.Host, schemes, 5*time.Second, 192*1024, prefScheme)
	a = resolved
	needPortProxyDefault := (a.ServiceState == model.ServiceStateProxyDefault || a.StatusCode == 488 || a.StatusCode == 483) && len(strings.Split(a.IPs, ",")) > 1
	// Note: plain_http_to_https means resolveURLVariant ALREADY probed https twice, got a 400
	// on http, and ran its own extra https fallback. Re-running full resolveURLVariant here
	// multiplied that into 6+ serial TLS timeouts (~36s) on misconfigured 8443 endpoints.
	needPlainHTTPRetry := (a.StatusCode == 400 || model.HasTag(a.RiskTags, "plain_http_to_https")) && a.Online
	if needPlainHTTPRetry ||
		(a.Online && evaluateServiceStateBase(&a, 0, false) == model.ServiceStateIntranetPublished) || needPortProxyDefault {
		// Retry transient failures and plain-HTTP-to-HTTPS 400 hints. When the server explicitly
		// told us the port speaks TLS ("plain HTTP request was sent to https port"), only retry
		// https (never re-probe http against a known TLS port).
		retrySchemes := schemes
		if needPlainHTTPRetry {
			retrySchemes = []string{"https"}
		}
		select {
		case <-ctx.Done():
		case <-time.After(250 * time.Millisecond):
			canonicalPortIPs := a.IPs
			retryA := a
			if needPortProxyDefault {
				ips := strings.Split(a.IPs, ",")
				if len(ips) > 1 {
					ips = append(append([]string{}, ips[1:]...), ips[0])
					retryA.IPs = strings.Join(ips, ",")
				}
			}
			retryA.Online = false
			retryA.StatusCode = 0
			retryA.ServiceState = ""
			retryA.ProxyDefault = false
			retryA.RiskTags = p.RiskTags
			ra, rb := c.resolveURLVariant(ctx, &retryA, p.Host, retrySchemes, 5*time.Second, 192*1024, "https")
			if schemeScoreWithPref(&ra, prefScheme) > schemeScoreWithPref(&a, prefScheme) {
				a, bodyStr = ra, rb
			}
			a.IPs = canonicalPortIPs
		}
	}

	if a.Online {
		urlStr := a.Scheme + "://" + p.Host
		if a.CNAME != "" || isSharedHost(a.Host) {
			a.DanglingCNAME = CheckDanglingCNAME(a.CNAME, true, a.StatusCode, bodyStr)
		}
		// Favicon for HTML responses on port services (bounded)
		ctHTML := strings.Contains(strings.ToLower(bodyStr), "<html") || strings.Contains(strings.ToLower(bodyStr), "<!doctype") || a.Title != ""
		if fetchFavicon && ctHTML {
			pinCtx := withDialPin(ctx, a.Scheme, strings.Split(a.IPs, ","))
			// Pass host:port so /favicon.ico fallback fetches THIS port's icon, not port 80/443's.
			a.FaviconHash = c.FetchFaviconFromHTML(pinCtx, a.Scheme, p.Host, urlStr, bodyStr)
		}
		applyFaviconTech(&a)
		if c.uaRecheck && shouldUARecheck(a.StatusCode, a.Title, bodyStr) {
			pinCtx := withDialPin(ctx, a.Scheme, strings.Split(a.IPs, ","))
			if r2, b2, l2, ok2 := c.requestOnce(pinCtx, a.Scheme, p.Host, "", 5*time.Second, 192*1024, true); ok2 {
				if r2.StatusCode != a.StatusCode || !strings.Contains(b2, "拦截") {
					a.StatusCode = r2.StatusCode
					a.Title = extractTitle(b2)
					a.DOMHash = computeDOMHash(b2)
					a.TechStack = detectTechStack(r2.Header, b2)
					applyWappalyzerVersions(&a, r2.Header, b2)
					a.ContentLength = l2
					a.HasPassword = hasPasswordField(strings.ToLower(b2))
					a.Server = r2.Header.Get("Server")
					a.RiskTags = model.AddTag(a.RiskTags, "ua_rechecked")
					applyFaviconTech(&a)
				}
			}
		}
		if model.HasTag(a.RiskTags, "login_redirect") {
			// recognized login redirect entry -> evaluated as auth by edge_state
		}
	}

	if a.DanglingCNAME != "" {
		a.RiskTags = model.AddTag(a.RiskTags, "dangling_cname")
	}
	resolvedAt := now
	a.LastResolvedAt = &resolvedAt
	return a
}

var nonHTTPSvcPorts = map[string]bool{
	"21": true, "22": true, "23": true, "25": true, "110": true, "143": true,
	"465": true, "587": true, "993": true, "995": true, "1433": true, "1521": true,
	"3306": true, "3389": true, "5432": true, "5900": true, "6379": true, "27017": true,
}

func isNonHTTPServicePort(port string) bool {
	return nonHTTPSvcPorts[port]
}

// ProbePortAssets re-probes known or discovered host:port assets directly without re-discovering DNS names on host:port.
func (c *Collector) ProbePortAssets(ctx context.Context, targetID int64, prevPorts []model.Asset) []model.Asset {
	if len(prevPorts) == 0 {
		return nil
	}
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results = make([]model.Asset, 0, len(prevPorts))
		sem     = make(chan struct{}, c.concurrency)
	)
	for _, prev := range prevPorts {
		if prev.SkipProbe {
			mu.Lock()
			results = append(results, prev)
			mu.Unlock()
			continue
		}
		wg.Add(1)
		go func(p model.Asset) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			a := c.probeSingleHostPort(ctx, targetID, p, true)
			mu.Lock()
			results = append(results, a)
			mu.Unlock()
		}(prev)
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
	return results
}

