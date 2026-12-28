package collector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var dohClient = &http.Client{
	Transport: &http.Transport{
		MaxIdleConns:        128,
		MaxIdleConnsPerHost: 64,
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

func isPrivateOrLANIP(rawIP string) bool {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	return false
}

// --- In-scan DNS cache + round-robin IP pool stabilizer ---
type dnsCacheEntry struct {
	ips       []string
	uncertain bool
	at        time.Time
}

var dnsCacheStore = struct {
	sync.Mutex
	items map[string]dnsCacheEntry
	pools map[string]dnsPoolEntry
}{items: map[string]dnsCacheEntry{}, pools: map[string]dnsPoolEntry{}}

type dnsPoolEntry struct {
	ips           map[string]bool
	updated       time.Time
	disjointCount int
	disjointLast  time.Time
}

const dnsCacheTTL = 6 * time.Minute          // positive answers cached across an entire scan
const dnsNegCacheTTL = 60 * time.Second      // confirmed NXDOMAIN cached briefly
const dnsUncertainCacheTTL = 8 * time.Second // transient failures expire fast so retries re-query
const dnsPoolStabilizeTTL = 30 * time.Minute

// stabilizeIPPool unions current lookup results with recently observed IPs of the
// same host (bounded to 24). Round-robin DNS returns a rotating subset each query;
// without union stabilization, every scan sees a different IP string and emits fake
// IP_CHANGE events. Genuine migrations (disjoint new set) replace the cached pool
// when overlap is zero and never accumulate stale addresses beyond the TTL.
func stabilizeIPPool(host string, ips []string) []string {
	if len(ips) == 0 {
		return ips
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	now := time.Now()
	incoming := make(map[string]bool, len(ips))
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if ip != "" && !IsFakeIP(ip) {
			incoming[ip] = true
		}
	}
	if len(incoming) == 0 {
		return nil
	}

	dnsCacheStore.Lock()
	pool, ok := dnsCacheStore.pools[host]
	if !ok || now.Sub(pool.updated) > dnsPoolStabilizeTTL {
		pool = dnsPoolEntry{ips: map[string]bool{}}
	}
	incomingPub := 0
	poolPub := 0
	for ip := range incoming {
		if !isPrivateOrLANIP(ip) {
			incomingPub++
		}
	}
	for ip := range pool.ips {
		if !isPrivateOrLANIP(ip) {
			poolPub++
		}
	}
	// Split-horizon protection: never overwrite an established public IP pool with a
	// private-only answer (e.g. campus VPN DNS returning 10.10.8.41 when DoH timed out).
	// Public migrations must also be public so a transient LAN resolver never clears them.
	if poolPub > 0 && incomingPub == 0 {
		out := sortedPoolIPs(pool.ips)
		dnsCacheStore.Unlock()
		return out
	}
	overlap := 0
	for ip := range incoming {
		if pool.ips[ip] {
			overlap++
		}
	}
	// Rotating round-robin pools (e.g. 20-40 A records answering 1-4 at a time) can return a
	// disjoint subset on one query. Only treat overlap==0 as a migration when incoming is a
	// substantial answer (>= half of the established pool, or pool is small), never collapse
	// a 24-IP pool down to a single rotating answer.
	// Two consecutive substantial disjoint answers are required to declare migration.
	// Small disjoint RR subsets simply union into the pool and never count toward migration.
	migrationConfirmed := false
	// Small round-robin pools (<=3 A records) routinely hand out one rotating A record per
	// query (e.g. sltm answering {192.0.2.107} then {198.51.100.38} hours apart after the
	// 6-minute DNS cache expires). Treating two such answers as a confirmed migration wipes
	// the pool and fires a false IP_CHANGE. For small pools:
	//   - never confirm migration from a partial answer (< all known pool IPs replaced
	//     only after several time-separated observations that also include fresh subnet
	//     evidence, or a substantial multi-IP answer separated in time);
	//   - accumulate disjoint IPs into the stable pool (bounded) and return the union so
	//     every subsequent lookup sees a superset with high overlap instead of a fresh
	//     disjoint comparison.
	smallPool := len(pool.ips) > 0 && len(pool.ips) <= 3
	if overlap == 0 && len(pool.ips) > 0 {
		if smallPool {
			// Only count a disjoint observation when at least 4 minutes have elapsed since
			// the previous disjoint observation AND it is not merely the single other half
			// of a rotating pool that overlaps a recently seen pool member.
			enoughGap := pool.disjointLast.IsZero() || now.Sub(pool.disjointLast) >= 4*time.Minute
			substantial := len(incoming) >= 2 && len(incoming)*2 >= len(pool.ips)
			if substantial && enoughGap {
				pool.disjointCount++
				pool.disjointLast = now
				// Require 3 well-separated substantial disjoint answers before replacing a
				// small pool (12+ minutes of consistently disjoint answers).
				if pool.disjointCount >= 3 {
					migrationConfirmed = true
				}
			}
		} else {
			pool.disjointLast = now
			if len(incoming)*4 >= len(pool.ips) {
				pool.disjointCount++
			} else {
				pool.disjointCount = 0
			}
			if pool.disjointCount >= 2 {
				migrationConfirmed = true
			}
		}
	} else {
		pool.disjointCount = 0
		pool.disjointLast = time.Time{}
	}
	if len(pool.ips) > 0 && !migrationConfirmed && overlap == 0 {
		if smallPool {
			// Persist the new IPs into the small pool so subsequent queries compare against
			// the accumulated membership (overlap > 0) rather than re-comparing stale IPs.
			pool.disjointCount = 0
			for ip := range incoming {
				pool.ips[ip] = true
			}
			pool.updated = now
			out := sortedPoolIPs(pool.ips)
			dnsCacheStore.pools[host] = pool
			dnsCacheStore.Unlock()
			return out
		}
		// Disjoint from established pool: do NOT persist the transient subset into the
		// stable pool yet (so repeated rotation cannot wipe it and repeated identical
		// disjoint answers still show overlap==0 to confirm a real migration).
		pool.updated = now
		dnsCacheStore.pools[host] = pool
		unionView := make(map[string]bool, len(pool.ips)+len(incoming))
		for ip := range pool.ips {
			unionView[ip] = true
		}
		for ip := range incoming {
			unionView[ip] = true
		}
		out := sortedPoolIPs(unionView)
		dnsCacheStore.Unlock()
		return out
	}
	if len(pool.ips) == 0 || migrationConfirmed {
		// Fresh start or confirmed clean migration: replace pool
		pool.ips = map[string]bool{}
		pool.disjointCount = 0
	}
	for ip := range incoming {
		pool.ips[ip] = true
	}
	// Bound pool size to avoid unbounded growth on huge CDNs. Always keep the current
	// incoming IPs first, then fill with existing pool members in deterministic numeric
	// IP order (string sort would rank .100 before .24 and drop tail addresses like .254).
	const maxPoolIPs = 48
	if len(pool.ips) > maxPoolIPs {
		trimmed := make(map[string]bool, maxPoolIPs)
		inList := make([]string, 0, len(incoming))
		for ip := range incoming {
			inList = append(inList, ip)
		}
		sortIPStrings(inList)
		for _, ip := range inList {
			if len(trimmed) >= maxPoolIPs {
				break
			}
			trimmed[ip] = true
		}
		rest := make([]string, 0, len(pool.ips))
		for ip := range pool.ips {
			if !trimmed[ip] {
				rest = append(rest, ip)
			}
		}
		sortIPStrings(rest)
		for _, ip := range rest {
			if len(trimmed) >= maxPoolIPs {
				break
			}
			trimmed[ip] = true
		}
		pool.ips = trimmed
	}
	out := sortedPoolIPs(pool.ips)
	pool.updated = now
	if len(dnsCacheStore.pools) > 20000 {
		for k, v := range dnsCacheStore.pools {
			if now.Sub(v.updated) > 30*time.Minute {
				delete(dnsCacheStore.pools, k)
			}
		}
		if len(dnsCacheStore.pools) > 20000 {
			dnsCacheStore.pools = make(map[string]dnsPoolEntry)
		}
	}
	dnsCacheStore.pools[host] = pool
	dnsCacheStore.Unlock()
	return out
}

// sortIPStrings sorts IP literals numerically (byte-wise), falling back to string order for non-IPs.
func sortIPStrings(ips []string) {
	sort.Slice(ips, func(i, j int) bool {
		pi, pj := net.ParseIP(ips[i]), net.ParseIP(ips[j])
		if pi != nil && pj != nil {
			return bytes.Compare(pi.To16(), pj.To16()) < 0
		}
		return ips[i] < ips[j]
	})
}

// sortedPoolIPs returns a sorted slice of IPs in a pool map (never mutates caller maps).
func sortedPoolIPs(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for ip := range m {
		out = append(out, ip)
	}
	sortIPStrings(out)
	return out
}

// lastPublicPoolIPs returns previously stabilized public IPs for host (within TTL) without
// modifying pool timestamps. Used when split-horizon OS DNS answers private-only 10.x.
func lastPublicPoolIPs(host string) []string {
	dnsCacheStore.Lock()
	defer dnsCacheStore.Unlock()
	pool, ok := dnsCacheStore.pools[host]
	if !ok || time.Since(pool.updated) > dnsPoolStabilizeTTL {
		return nil
	}
	out := make([]string, 0, len(pool.ips))
	for ip := range pool.ips {
		if !isPrivateOrLANIP(ip) && !IsFakeIP(ip) {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

// sortPublicFirstOrders returns addrs with public IPs first (sorted), private/LAN IPs last (sorted).
// Deterministic ordering keeps IP_CHANGE comparisons stable and prefers internet-facing endpoints
// over shared campus VPN VIPs like 10.10.8.41 that serve catch-all or proxy-default pages.
func sortPublicFirstOrders(addrs []string) {
	sort.SliceStable(addrs, func(i, j int) bool {
		pi := isPrivateOrLANIP(addrs[i])
		pj := isPrivateOrLANIP(addrs[j])
		if pi != pj {
			return !pi
		}
		return addrs[i] < addrs[j]
	})
}

func getCachedDNS(host string) ([]string, bool, bool) {
	dnsCacheStore.Lock()
	defer dnsCacheStore.Unlock()
	e, ok := dnsCacheStore.items[host]
	if !ok {
		return nil, false, false
	}
	ttl := dnsCacheTTL
	if e.uncertain {
		ttl = dnsUncertainCacheTTL
	} else if len(e.ips) == 0 {
		ttl = dnsNegCacheTTL
	}
	if time.Since(e.at) > ttl {
		return nil, false, false
	}
	return append([]string(nil), e.ips...), e.uncertain, true
}

func putCachedDNS(host string, ips []string, uncertain bool) {
	now := time.Now()
	dnsCacheStore.Lock()
	if len(dnsCacheStore.items) > 20000 {
		for k, e := range dnsCacheStore.items {
			ttl := dnsCacheTTL
			if e.uncertain {
				ttl = dnsUncertainCacheTTL
			} else if len(e.ips) == 0 {
				ttl = dnsNegCacheTTL
			}
			if now.Sub(e.at) > ttl {
				delete(dnsCacheStore.items, k)
			}
		}
		if len(dnsCacheStore.items) > 20000 {
			dnsCacheStore.items = make(map[string]dnsCacheEntry)
		}
	}
	dnsCacheStore.items[host] = dnsCacheEntry{ips: append([]string(nil), ips...), uncertain: uncertain, at: now}
	dnsCacheStore.Unlock()
}

// ResolveRealIPs resolves A/AAAA records for host, automatically bypassing TUN Fake-IP
// proxies via AliDNS/DNSPod DoH when the OS resolver returns Fake-IPs.
func ResolveRealIPs(ctx context.Context, host string) []string {
	ips, _ := ResolveRealIPsDetailed(ctx, host)
	return ips
}

type dnsFlightCall struct {
	done chan struct{}
	ips  []string
	unc  bool
}

var dnsInflight = struct {
	sync.Mutex
	m map[string]*dnsFlightCall
}{m: map[string]*dnsFlightCall{}}

// ResolveRealIPsDetailed resolves A records and reports uncertain=true when the failure
// is due to timeout/network error rather than an authoritative NXDOMAIN confirmed by
// every reachable public resolver.
//
// Hardening rules (anti false-offline & anti split-DNS flip):
//   - Never conclude "domain gone" from a single OS resolver NXDOMAIN; cross-check public DoH.
//   - Singleflight coalesces concurrent lookups of the same host into one OS+DoH race so
//     Stage 2/3 bursts cannot multiply DNS traffic and starve dohSem slots.
//   - Query DoH resolvers in parallel (never sequential 6s chains).
//   - When OS returns private/LAN IPs (split-horizon campus DNS while on VPN), cross-check
//     public DoH so switching VPN on/off does not flip asset IPs back and forth.
//   - Stabilize round-robin multi-A pools with a bounded union cache.
func ResolveRealIPsDetailed(ctx context.Context, host string) ([]string, bool) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, false
	}
	if ips, uncertain, ok := getCachedDNS(host); ok {
		return ips, uncertain
	}

	dnsInflight.Lock()
	if call, ok := dnsInflight.m[host]; ok {
		dnsInflight.Unlock()
		select {
		case <-call.done:
			return append([]string(nil), call.ips...), call.unc
		case <-ctx.Done():
			// Caller's own deadline expired while waiting: never cache this as NXDOMAIN.
			if ips, unc, ok := getCachedDNS(host); ok {
				return ips, unc
			}
			return nil, true
		}
	}
	call := &dnsFlightCall{done: make(chan struct{})}
	dnsInflight.m[host] = call
	dnsInflight.Unlock()

	ips, unc := resolveRealIPsDetailedInner(ctx, host)
	call.ips, call.unc = ips, unc
	dnsInflight.Lock()
	delete(dnsInflight.m, host)
	close(call.done)
	dnsInflight.Unlock()
	return append([]string(nil), ips...), unc
}

func resolveRealIPsDetailedInner(ctx context.Context, host string) ([]string, bool) {
	if ips, uncertain, ok := getCachedDNS(host); ok {
		return ips, uncertain
	}

	// Race OS resolver and public DoH with a single bounded budget (4s total).
	// OS gets a 300ms head start so healthy local DNS answers with zero extra DoH traffic;
	// on networks where campus/ISP UDP resolvers drop packets or return private sinkholes,
	// DoH answers directly in parallel and its public IPs win.
	raceStart := time.Now()
	raceCtx, raceCancel := context.WithTimeout(ctx, 4*time.Second)
	defer raceCancel()

	type osResult struct {
		addrs []string
		err   error
	}
	osCh := make(chan osResult, 1)
	osCtx, osCancel := context.WithTimeout(raceCtx, 2*time.Second)
	defer osCancel()
	go func() {
		a, e := lookupHostFn(osCtx, host)
		osCh <- osResult{addrs: a, err: e}
	}()

	type dohResult struct {
		ips []string
		unc bool
	}
	dohCh := make(chan dohResult, 1)
	dohStarted := false
	startDoH := func() {
		if dohStarted {
			return
		}
		dohStarted = true
		go func() {
			ips, unc := queryDoHA(raceCtx, host)
			dohCh <- dohResult{ips: ips, unc: unc}
		}()
	}

	publicOnly := func(addrs []string) []string {
		out := make([]string, 0, len(addrs))
		for _, ip := range addrs {
			if ip = strings.TrimSpace(ip); ip != "" && !IsFakeIP(ip) && !isPrivateOrLANIP(ip) && net.ParseIP(ip) != nil {
				out = append(out, ip)
			}
		}
		return out
	}
	realOnly := func(addrs []string) []string {
		out := make([]string, 0, len(addrs))
		for _, ip := range addrs {
			if ip = strings.TrimSpace(ip); ip != "" && !IsFakeIP(ip) && net.ParseIP(ip) != nil {
				out = append(out, ip)
			}
		}
		return out
	}

	var osRes *osResult
	var dohRes *dohResult
	for {
		if osRes != nil && osRes.err == nil {
			if pub := publicOnly(osRes.addrs); len(pub) > 0 {
				out := stabilizeIPPool(host, pub)
				putCachedDNS(host, out, false)
				return out, false
			}
		}
		if dohRes != nil {
			// Use DoH public answer as soon as it arrives when OS hasn't already produced
			// public IPs. Previously this required osRes == nil, so when OS answered Fake-IPs
			// or private sinkholes within 300ms, DoH answers were ignored until race timeout.
			if pub := publicOnly(dohRes.ips); len(pub) > 0 {
				out := stabilizeIPPool(host, pub)
				putCachedDNS(host, out, false)
				return out, false
			}
		}
		if (osRes != nil && dohRes != nil) || raceCtx.Err() != nil {
			break
		}
		if !dohStarted && time.Since(raceStart) >= 300*time.Millisecond {
			startDoH()
		}
		wait := 50 * time.Millisecond
		if !dohStarted {
			wait = time.Until(raceStart.Add(300 * time.Millisecond))
			if wait < 5*time.Millisecond {
				wait = 5 * time.Millisecond
			}
		}
		t := time.NewTimer(wait)
		select {
		case r := <-osCh:
			t.Stop()
			osRes = &r
		case d := <-dohCh:
			t.Stop()
			dohRes = &d
		case <-t.C:
		case <-raceCtx.Done():
			t.Stop()
		}
	}

	var osAddrs []string
	if osRes != nil {
		osAddrs = osRes.addrs
	}
	realIPs := realOnly(osAddrs)
	osPub := publicOnly(osAddrs)
	if len(osPub) > 0 {
		out := stabilizeIPPool(host, osPub)
		putCachedDNS(host, out, false)
		return out, false
	}

	if dohRes != nil && len(dohRes.ips) > 0 {
		if pub := publicOnly(dohRes.ips); len(pub) > 0 {
			out := stabilizeIPPool(host, pub)
			putCachedDNS(host, out, false)
			return out, false
		}
		merged := append(append([]string(nil), realIPs...), dohRes.ips...)
		out := stabilizeIPPool(host, dedupStrings(merged))
		putCachedDNS(host, out, false)
		return out, false
	}

	if len(realIPs) > 0 {
		// OS resolver positively answered private/LAN IPs (split-horizon VPN internal VIP or
		// internal-only hostname). Keep them instead of treating DoH NXDOMAIN as authoritative
		// deletion — otherwise internal-only hosts flap online/offline with OS cache state.
		if pub := lastPublicPoolIPs(host); len(pub) > 0 {
			// Known public IPs exist for this host: keep public IP identity stable so VPN toggle
			// does not emit fake IP_CHANGE and dial catch-all VPN VIPs (10.10.8.41).
			putCachedDNS(host, pub, false)
			return pub, false
		}
		out := stabilizeIPPool(host, realIPs)
		putCachedDNS(host, out, false)
		return out, false
	}
	// Only conclude definitive NXDOMAIN when a DoH batch finished and unanimously reported NXDOMAIN.
	uncertain := true
	if dohRes != nil && !dohRes.unc {
		uncertain = false
	}
	putCachedDNS(host, nil, uncertain)
	return nil, uncertain
}

// dohEndpoints are the public DNS-over-HTTPS resolvers used to cross-check the OS
// resolver. IP-literal endpoints come FIRST because campus/TUN local DNS stubs
// (10.x.x.x) frequently drop UDP packets and cannot resolve dns.alidns.com itself.
// Both AliDNS IPs (223.5.5.5, 223.6.6.6) have their IPs in TLS SANs, so full TLS
// verification works without SNI tricks. DNSPod 120.53.53.53 is intentionally NOT used:
// it returns HTTP 429 on >25% of requests (67% under burst) and serves stale NXDOMAIN
// for real hostnames. Declared as a variable so tests can inject deterministic resolvers.
var dohEndpoints = []string{
	"https://223.5.5.5/resolve?name=%s&type=1",
	"https://223.6.6.6/resolve?name=%s&type=1",
}

var dohSem = make(chan struct{}, 64)

type dohVote struct {
	ips []string
	nx  bool
	err error
}

// queryDoHA queries public DoH resolvers concurrently and returns (ips, uncertain).
//   - ips != nil            : at least one resolver returned usable A records (union of answers)
//   - ips == nil, uncertain=false : every reachable resolver agrees on NXDOMAIN
//   - ips == nil, uncertain=true  : resolvers failed, timed out or disagreed (keep previous state)
func queryDoHA(ctx context.Context, host string) ([]string, bool) {
	if len(dohEndpoints) == 0 {
		return nil, true
	}
	// Bound concurrent DoH queries so bulk DNS probing doesn't exhaust sockets/proxies.
	eps := dohEndpoints
	if len(eps) > 3 {
		eps = eps[:3]
	}
	votes := make([]dohVote, len(eps))
	var wg sync.WaitGroup
	for i, tpl := range eps {
		wg.Add(1)
		go func(idx int, tmpl string) {
			defer wg.Done()
			defer func() {
				// Recover guard: never leave a slot missing if a vote panics.
				if r := recover(); r != nil {
					votes[idx] = dohVote{err: fmt.Errorf("doh vote panic: %v", r)}
				}
			}()
			select {
			case dohSem <- struct{}{}:
				defer func() { <-dohSem }()
			case <-ctx.Done():
				votes[idx] = dohVote{err: ctx.Err()}
				return
			}
			if ctx.Err() != nil {
				votes[idx] = dohVote{err: ctx.Err()}
				return
			}
			ep := fmt.Sprintf(tmpl, url.QueryEscape(host))
			ips, isNX, err := queryOneDoH(ctx, ep)
			// If the batch context already expired, an NXDOMAIN racing the timeout is
			// not trustworthy evidence of non-existence.
			if err == nil && isNX && ctx.Err() != nil {
				err = ctx.Err()
			}
			votes[idx] = dohVote{ips: ips, nx: isNX, err: err}
		}(i, tpl)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		// Never read votes while goroutines may still write them (data race). Use a
		// second small grace window or fall back to conservative uncertain result.
		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			return nil, true
		}
	}

	answered, nxdomain := 0, 0
	ipSet := map[string]bool{}
	for _, v := range votes {
		if v.err != nil {
			continue // failed resolver casts no vote
		}
		answered++
		if v.nx {
			nxdomain++
			continue
		}
		for _, ip := range v.ips {
			if !IsFakeIP(ip) {
				ipSet[ip] = true
			}
		}
	}
	if len(ipSet) > 0 {
		out := make([]string, 0, len(ipSet))
		for ip := range ipSet {
			out = append(out, ip)
		}
		sort.Strings(out)
		return out, false
	}
	// Strict NXDOMAIN quorum: EVERY configured endpoint must have explicitly returned
	// NXDOMAIN (zero transport errors, zero HTTP 429s, zero NOERROR-empty disagreements).
	// Previously 1 NXDOMAIN out of 3 with 2 timeouts was cached as authoritative absence
	// for 60s, wiping real campus assets during DNS storms.
	if answered == len(eps) && nxdomain == len(eps) {
		return nil, false
	}
	return nil, true
}

// queryOneDoH performs a single DoH query. It reports (ips, isNXDOMAIN, error).
func queryOneDoH(ctx context.Context, endpoint string) ([]string, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := dohClient.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false, errors.New("doh http " + strconv.Itoa(resp.StatusCode))
	}
	var dr dohResponse
	if err := json.NewDecoder(resp.Body).Decode(&dr); err != nil {
		return nil, false, err
	}
	if dr.Status == 3 {
		return nil, true, nil // authoritative NXDOMAIN
	}
	if dr.Status != 0 {
		return nil, false, errors.New("doh status " + strconv.Itoa(dr.Status))
	}
	var ips []string
	for _, ans := range dr.Answer {
		if ans.Type == 1 && !IsFakeIP(ans.Data) {
			ips = append(ips, ans.Data)
		}
	}
	return ips, false, nil
}

// lookupHostFn wraps net.DefaultResolver.LookupHost as a variable so unit tests can
// inject deterministic DNS answers without real network access.
var lookupHostFn = func(ctx context.Context, host string) ([]string, error) {
	return net.DefaultResolver.LookupHost(ctx, host)
}
