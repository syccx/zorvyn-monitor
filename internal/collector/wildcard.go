package collector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"sort"
	"strings"
	"sync"
	"time"

	"zorvyn-monitor/internal/model"
)

// WildcardSet tracks wildcard DNS answers per zone, plus HTTP response baselines
// probed with random Host headers UNDER that zone (not .invalid, because gateways
// route purely by Host header and answer .invalid differently from *.zone).
//
// Why HTTP baselines matter: campus WebVPN gateways (e.g. *.tsgvpn2.example.edu.cn)
// wildcard-resolve every random label to the gateway IP, yet route real internal
// applications by Host header. Pure DNS-IP matching wrongly discards real apps.
// Instead we compare each host's HTTP response against the gateway's answer to a
// random subdomain Host header in the same zone:
//   - response matches random-subdomain baseline (or host label is a random hex
//     proxy token) -> wildcard placeholder, not an independent asset;
//   - response differs from baseline (e.g. SSO portal, business app, distinct 401
//     login page) -> real virtual host behind the wildcard gateway.
//
// The type is safe for concurrent use.
type WildcardSet struct {
	root  string
	mu    sync.RWMutex
	zones map[string]map[string]bool // zone -> wildcard DNS IPs

	httpMu   sync.Mutex
	httpBase map[string]*zoneHTTPBaseline // zone -> HTTP random-Host baseline per scheme
}

type zoneHTTPBaseline struct {
	probed   bool
	ready    chan struct{}            // closed when initial probe completes
	byScheme map[string][]responseSig // "http" / "https" -> baseline signatures
}

// NewWildcardSet creates an empty tracker for the given root domain.
func NewWildcardSet(rootDomain string) *WildcardSet {
	return &WildcardSet{
		root:     strings.ToLower(strings.TrimSpace(rootDomain)),
		zones:    map[string]map[string]bool{},
		httpBase: map[string]*zoneHTTPBaseline{},
	}
}

// AddZone records the wildcard DNS answer of a zone.
func (w *WildcardSet) AddZone(zone string, ips []string) {
	if w == nil || len(ips) == 0 {
		return
	}
	set := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if ip = strings.TrimSpace(ip); ip != "" {
			set[ip] = true
		}
	}
	if len(set) == 0 {
		return
	}
	w.mu.Lock()
	w.zones[strings.ToLower(strings.TrimSpace(zone))] = set
	w.mu.Unlock()
}

// ZoneIPs returns the cached wildcard IPs of a zone (nil when the zone has no
// known wildcard answer).
func (w *WildcardSet) ZoneIPs(zone string) map[string]bool {
	if w == nil {
		return nil
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.zones[strings.ToLower(strings.TrimSpace(zone))]
}

// AncestorZones returns the candidate wildcard zones of a host, closest first:
// the parent domain plus every intermediate domain up to (and including) the
// monitored root domain. The root domain itself has no ancestor zone.
func (w *WildcardSet) AncestorZones(host string) []string {
	if w == nil || w.root == "" {
		return nil
	}
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || h == w.root || !strings.HasSuffix(h, "."+w.root) {
		return nil
	}
	rest := strings.TrimSuffix(h, "."+w.root)
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, ".")
	zones := make([]string, 0, len(parts))
	for i := 1; i <= len(parts); i++ {
		suffix := strings.Join(parts[i:], ".")
		if suffix == "" {
			zones = append(zones, w.root)
			continue
		}
		zones = append(zones, suffix+"."+w.root)
	}
	return zones
}

// Hit reports whether the given IPs are exactly the wildcard answer of one of
// the host's ancestor zones (DNS-level check, kept for discovery & unit tests).
func (w *WildcardSet) Hit(host string, ips []string) bool {
	if w == nil || len(ips) == 0 {
		return false
	}
	for _, zone := range w.AncestorZones(host) {
		set := w.ZoneIPs(zone)
		if len(set) == 0 {
			continue
		}
		if allInSet(ips, set) {
			return true
		}
	}
	return false
}

// MatchZone returns the ancestor zone whose wildcard DNS answer matches the given
// IPs (empty when the host's IPs are not a wildcard DNS answer).
func (w *WildcardSet) MatchZone(host string, ips []string) string {
	if w == nil || len(ips) == 0 {
		return ""
	}
	zones := w.AncestorZones(host)
	for i := len(zones) - 1; i >= 0; i-- {
		set := w.ZoneIPs(zones[i])
		if len(set) == 0 {
			continue
		}
		if allInSet(ips, set) {
			return zones[i]
		}
	}
	return ""
}

// Detect probes the candidate zones of the given hosts for DNS wildcard answers.
func (w *WildcardSet) Detect(ctx context.Context, hosts []string) int {
	if w == nil || len(hosts) == 0 {
		return 0
	}
	counts := make(map[string]int)
	for _, h := range hosts {
		if strings.Contains(h, ":") {
			continue
		}
		for _, zone := range w.AncestorZones(h) {
			counts[zone]++
		}
	}
	zones := make([]string, 0, len(counts))
	for zone, c := range counts {
		if c < 2 || len(w.ZoneIPs(zone)) > 0 {
			continue
		}
		zones = append(zones, zone)
	}
	if len(zones) == 0 {
		return 0
	}
	sort.Strings(zones)

	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		sem   = make(chan struct{}, 12)
		found int
	)
	for _, zone := range zones {
		wg.Add(1)
		go func(z string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			ips := w.probeZone(ctx, z)
			if len(ips) == 0 {
				return
			}
			w.AddZone(z, ips)
			mu.Lock()
			found++
			mu.Unlock()
		}(zone)
	}
	wg.Wait()
	return found
}

func (w *WildcardSet) probeZone(ctx context.Context, zone string) []string {
	// Require two independent random labels to resolve to intersecting IP sets: a single
	// lucky/stale negative-cache or CDN hostname collision must never register a nested
	// wildcard zone that then mutes dozens of real subdomains (e.g. false zone "webvpn...").
	probe1 := randomProbeLabel(zone) + "." + zone
	ips1, unc1 := ResolveRealIPsDetailed(ctx, probe1)
	if len(ips1) == 0 || unc1 {
		return nil
	}
	probe2 := randomProbeLabel(zone) + "." + zone
	ips2, unc2 := ResolveRealIPsDetailed(ctx, probe2)
	if len(ips2) == 0 || unc2 {
		return nil
	}
	var shared []string
	m2 := make(map[string]bool, len(ips2))
	for _, ip := range ips2 {
		m2[ip] = true
	}
	for _, ip := range ips1 {
		if m2[ip] {
			shared = append(shared, ip)
		}
	}
	if len(shared) == 0 {
		return nil
	}
	sort.Strings(shared)
	return shared
}

// randomProbeLabel returns a random hostname label starting with a letter so
// it is a valid DNS label and clearly synthetic.
func randomProbeLabel(seed string) string {
	_ = seed
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "zrzw" + hex.EncodeToString(b)
}

func randomLabel() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "fallback01"
	}
	return hex.EncodeToString(b)
}

// isRandomTokenLabel detects high-entropy proxy tokens / hash labels (>=16 hex-ish
// characters with digits, e.g. WebVPN encrypted session subdomains like
// "2ua0d1i5h7vtynp1phzt6h39ab09hr"). These are session identifiers, not assets.
func isRandomTokenLabel(label string) bool {
	l := strings.ToLower(strings.TrimSpace(label))
	if len(l) < 16 {
		return false
	}
	hexN, dig := 0, 0
	nonDigitAfterFirstDigit := false
	seenDigit := false
	for i := 0; i < len(l); i++ {
		c := l[i]
		if c >= '0' && c <= '9' {
			hexN++
			dig++
			seenDigit = true
		} else {
			if seenDigit {
				nonDigitAfterFirstDigit = true
			}
			if c >= 'a' && c <= 'f' {
				hexN++
			}
		}
	}
	if dig < 3 {
		return false
	}
	// Pure suffix numbering like "lab20262027" is rare; hex strings or base32/36 mixed tokens
	// (with digits interspersed with letters and >=15% digit density) are random tokens.
	if hexN*10 >= len(l)*6 {
		return true
	}
	return dig*100 >= len(l)*15 && nonDigitAfterFirstDigit
}

// isRandomLabelUnderHost checks labels of host strictly below rootDomain for hash tokens.
func hasRandomTokenUnderRoot(host, root string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.Split(host, ":")[0], "."))
	root = strings.ToLower(strings.TrimSuffix(root, "."))
	if root == "" {
		return false
	}
	if h == root {
		return false
	}
	rel := strings.TrimSuffix(h, "."+root)
	if rel == h {
		return false
	}
	for _, lb := range strings.Split(rel, ".") {
		if isRandomTokenLabel(lb) {
			return true
		}
	}
	return false
}

// ensureHTTPBaseline probes 4 random sibling names under zone over both schemes and
// records every HTTP response signature returned by >= 2 distinct random names.
// A wildcard parking pool often mixes behaviors across pool IPs (e.g. half return
// 502 with no title and half return 200 parking page); sampling only 2 names and
// requiring pairwise equality missed multi-pool parking mirrors. Requiring >= 2
// distinct random names to return the SAME signature still rejects non-catch-all
// gateways that never agree.
func (w *WildcardSet) ensureHTTPBaseline(ctx context.Context, c *Collector, zone, scheme string) []responseSig {
	if w == nil || c == nil || zone == "" {
		return nil
	}
	w.httpMu.Lock()
	zb, ok := w.httpBase[zone]
	if !ok {
		zb = &zoneHTTPBaseline{byScheme: map[string][]responseSig{}, ready: make(chan struct{})}
		w.httpBase[zone] = zb
	} else if zb.probed {
		sigs := append([]responseSig(nil), zb.byScheme[scheme]...)
		w.httpMu.Unlock()
		return sigs
	} else {
		// Another goroutine is already probing this zone: wait for it (singleflight).
		ready := zb.ready
		w.httpMu.Unlock()
		select {
		case <-ready:
		case <-ctx.Done():
			return nil
		case <-time.After(10 * time.Second):
			return nil
		}
		w.httpMu.Lock()
		sigs := append([]responseSig(nil), zb.byScheme[scheme]...)
		w.httpMu.Unlock()
		return sigs
	}
	w.httpMu.Unlock()

	type probeResult struct {
		scheme string
		name   string
		sig    responseSig
		ok     bool
	}
	const numSamples = 4
	var pwg sync.WaitGroup
	resCh := make(chan probeResult, numSamples*2)
	sem := make(chan struct{}, 4)
	for i := 0; i < numSamples; i++ {
		name := randomProbeLabel(zone) + "." + zone
		for _, sc := range []string{"https", "http"} {
			pwg.Add(1)
			go func(sc, name string) {
				defer pwg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-ctx.Done():
					return
				}
				pctx, cancel := context.WithTimeout(ctx, 7*time.Second)
				defer cancel()
				rctx, rcancel := context.WithTimeout(pctx, 2*time.Second)
				zips := ResolveRealIPs(rctx, name)
				rcancel()
				pctx = withDialPin(pctx, sc, zips)
				resp, bodyStr, clen, ok := c.requestOnceEx(pctx, sc, name, name, 5*time.Second, 128*1024, false, false)
				if !ok {
					resCh <- probeResult{scheme: sc, name: name}
					return
				}
				sig := responseSig{status: resp.StatusCode, dom: computeDOMHash(bodyStr), title: extractTitle(bodyStr), clen: clen, hasPwd: hasPasswordField(strings.ToLower(bodyStr))}
				resCh <- probeResult{scheme: sc, name: name, sig: sig, ok: true}
			}(sc, name)
		}
	}
	pwg.Wait()
	close(resCh)

	type pairKey struct{ scheme, name string }
	byPair := map[pairKey]responseSig{}
	for pr := range resCh {
		if pr.ok {
			byPair[pairKey{pr.scheme, pr.name}] = pr.sig
		}
	}
	byScheme := map[string][]responseSig{}
	for _, sc := range []string{"https", "http"} {
		var names []string
		for k := range byPair {
			if k.scheme == sc {
				names = append(names, k.name)
			}
		}
		sort.Strings(names)
		if len(names) < 2 {
			continue
		}
		// Group by wildcard equivalence: a signature qualifies when >= 2 distinct
		// random names return matching responses.
		used := make([]bool, len(names))
		var groupSigs []responseSig
		for i := 0; i < len(names); i++ {
			if used[i] {
				continue
			}
			si := byPair[pairKey{sc, names[i]}]
			members := []responseSig{si}
			used[i] = true
			for j := i + 1; j < len(names); j++ {
				if used[j] {
					continue
				}
				sj := byPair[pairKey{sc, names[j]}]
				if si.wildcardEquivalent(sj) || sj.wildcardEquivalent(si) {
					used[j] = true
					members = append(members, sj)
				}
			}
			if len(members) >= 2 {
				// Use the shortest title / representative member of the group
				rep := members[0]
				for _, m := range members {
					if len(m.title) < len(rep.title) {
						rep = m
					}
				}
				groupSigs = append(groupSigs, rep)
			}
		}
		byScheme[sc] = groupSigs
	}

	w.httpMu.Lock()
	zb.byScheme = byScheme
	zb.probed = true
	close(zb.ready)
	out := append([]responseSig(nil), byScheme[scheme]...)
	w.httpMu.Unlock()
	return out
}

// candidateZonesForIPs returns zones whose wildcard DNS IP set intersects ips,
// ordered from most specific (longest suffix) to broadest.
func (w *WildcardSet) candidateZonesForIPs(host string, ips []string) []string {
	if w == nil || len(ips) == 0 {
		return nil
	}
	var out []string
	for _, zone := range w.AncestorZones(host) {
		set := w.ZoneIPs(zone)
		if len(set) == 0 {
			continue
		}
		hit := false
		for _, ip := range ips {
			ip = strings.TrimSpace(ip)
			if set[ip] {
				hit = true
				break
			}
		}
		// Also: if the zone has an HTTP baseline whose Host-routing we check, and host is directly
		// under zone while zone is a wildcard pool, check via any overlap or root zone with pool size >= 4.
		if hit {
			out = append(out, zone)
		}
	}
	// Round-robin wildcard pools return only 1 random IP per query, which may not be in our
	// 3-probe sample. If root (or a nested zone) is a known DNS wildcard zone and host's IPs are
	// NOT confirmed non-wildcard, we still test HTTP baseline match for hosts directly under it.
	// We collect all DNS wildcard ancestor zones and let HTTP baseline decide definitively.
	var all []string
	for i := len(out) - 1; i >= 0; i-- {
		all = append(all, out[i])
	}
	_ = all
	return out
}

// MatchZoneHTTP applies HTTP-aware wildcard filtering to a probed bare-host asset.
// Returns the zone name when host should be treated as a wildcard placeholder
// (caller sets a.WildcardZone so store mutes existing rows and skips inserting new ones).
func (w *WildcardSet) MatchZoneHTTP(ctx context.Context, c *Collector, a *model.Asset) string {
	if w == nil || a == nil || strings.Contains(a.Host, ":") {
		return ""
	}
	host := strings.ToLower(a.Host)
	// Only consider ancestor zones (never the host's own FQDN as a zone)
	ancZones := w.AncestorZones(host)
	hasKnownWC := false
	for _, z := range ancZones {
		if len(w.ZoneIPs(z)) > 0 {
			hasKnownWC = true
			break
		}
	}
	if !hasKnownWC {
		return ""
	}

	// 1. High-entropy proxy token labels inside a DNS-wildcard-resolving parent zone:
	// e.g. <32-hex>.webvpn.example.edu.cn -> session tokens, never real business assets.
	if hasRandomTokenUnderRoot(host, w.root) {
		// Require the immediate parent or root zone to be a wildcard zone
		for _, z := range ancZones {
			if len(w.ZoneIPs(z)) > 0 {
				return z
			}
		}
	}

	ips := strings.Split(a.IPs, ",")
	// Pick zones where either (a) IPs intersect zone wildcard IPs, or (b) zone has a
	// deterministic HTTP catch-all baseline AND host is under a wildcard zone.
	// We always try HTTP baseline comparison for all DNS-wildcard ancestor zones,
	// but ONLY declare wildcard when the HTTP response matches the random-subdomain baseline.
	// This prevents killing explicitly configured hosts (like www.example.edu.cn sharing CDN IPs).

	// Hosts under a DNS-wildcard zone that failed HTTP: only treat as wildcard placeholders
	// when their DNS answers actually intersect the zone's wildcard pool (or they have no
	// non-wildcard A record at all). A real public-IP vhost (e.g. dept1 -> 198.51.101.232)
	// that merely timed out on one round must NEVER be muted as wildcard when the zone's
	// wildcard pool is a private/unreachable address (like 10.10.99.145).
	if !a.Online {
		if a.DNSUncertain {
			return ""
		}
		nonWcIPs := make([]string, 0, len(ips))
		for _, ip := range ips {
			ip = strings.TrimSpace(ip)
			if ip == "" {
				continue
			}
			isPool := false
			for _, z := range ancZones {
				set := w.ZoneIPs(z)
				if len(set) > 0 && zoneIPIntersect(z, []string{ip}, set) {
					isPool = true
					break
				}
			}
			if !isPool {
				nonWcIPs = append(nonWcIPs, ip)
			}
		}
		if len(nonWcIPs) > 0 {
			return ""
		}
		// All resolved IPs belong to wildcard pool(s), or host has no A record at all:
		// mark with the matching (or closest) wildcard zone.
		for _, z := range ancZones {
			set := w.ZoneIPs(z)
			if len(set) == 0 {
				continue
			}
			if zoneIPIntersect(z, ips, set) {
				return z
			}
		}
		for _, z := range ancZones {
			if len(w.ZoneIPs(z)) > 0 {
				return z
			}
		}
		return ""
	}

	if a.IPs == "" {
		return ""
	}

	// HTTP baseline comparison across DNS-wildcard ancestor zones (most specific first).
	// Priority to IP-intersecting zones, then any other wildcard ancestor zone (handles
	// round-robin pools rotating IPs across subnets, as long as HTTP response matches baseline).
	// Skip zones whose wildcard pool is private-only (e.g. 10.10.99.145 sinkhole) when this
	// asset resolved to public IPs that do NOT intersect the pool: probing an unreachable
	// private sinkhole for HTTP baselines stalls all probe workers for ~8s and can never
	// match a public-IP asset anyway.
	skipZoneBaseline := func(z string) bool {
		set := w.ZoneIPs(z)
		if len(set) == 0 {
			return true
		}
		allPrivate := true
		for ip := range set {
			if !isPrivateOrLANIP(ip) {
				allPrivate = false
				break
			}
		}
		return allPrivate && !zoneIPIntersect(z, ips, set)
	}
	for _, wantIPMatch := range []bool{true, false} {
		for _, z := range ancZones {
			if skipZoneBaseline(z) {
				continue
			}
			set := w.ZoneIPs(z)
			inter := zoneIPIntersect(z, ips, set)
			if inter != wantIPMatch {
				continue
			}
			zone := w.matchAgainstZoneBaseline(ctx, c, z, a)
			if zone != "" {
				return zone
			}
		}
	}

	// Fallback for round-robin pools where the host resolved to a pool IP outside our small sample:
	// compare against root (or broadest zone) HTTP baseline when its title strongly looks like a
	// catch-all / parking / default page.
	for _, z := range ancZones {
		if skipZoneBaseline(z) {
			continue
		}
		bases := w.ensureHTTPBaseline(ctx, c, z, a.Scheme)
		for _, b := range bases {
			if b.status == a.StatusCode && b.title != "" && strings.EqualFold(b.title, a.Title) && (looksLikeCatchAllTitle(b.title) || looksLikeMirrorHomepageTitle(host, b.title)) {
				return z
			}
		}
	}
	// Final safety net on DNS-wildcard ancestors: a "<other>.<domain>-官网首页" title served
	// on a different subdomain is a parking mirror, even if the baseline sample missed 200.
	if looksLikeMirrorHomepageTitle(host, a.Title) && zoneIPIntersect(w.root, ips, w.ZoneIPs(w.root)) {
		for _, z := range ancZones {
			if len(w.ZoneIPs(z)) > 0 {
				return z
			}
		}
	}
	return ""
}

func zoneIPIntersect(_ string, ips []string, set map[string]bool) bool {
	set24 := make(map[string]bool)
	set16 := map[string]bool{}
	var slash24List []string
	for ip := range set {
		if pfx, ok := ipv4Slash24(ip); ok {
			if !set24[pfx] {
				slash24List = append(slash24List, pfx)
			}
			set24[pfx] = true
		}
	}
	// Parking pools (e.g. 198.51.40.x + 198.51.43.x) span multiple /24s inside one /16.
	// Only enable /16 overlap when the wildcard zone itself spans >= 2 /24 subnets of
	// the same /16 (never treat a single campus /16 gateway range as one wildcard pool).
	if len(slash24List) >= 2 {
		p16of := func(p24 string) string {
			idx := strings.LastIndexByte(p24, '.')
			if idx < 0 {
				return ""
			}
			return p24[:idx]
		}
		first16 := p16of(slash24List[0])
		allSame16 := first16 != ""
		for _, p24 := range slash24List[1:] {
			if p16of(p24) != first16 {
				allSame16 = false
				break
			}
		}
		if allSame16 {
			set16[first16] = true
		}
	}
	for _, ip := range ips {
		ip = strings.TrimSpace(ip)
		if set[ip] {
			return true
		}
		// Round-robin pools rotate over many IPs in the same /24: treat same /24 as pool member
		if pfx, ok := ipv4Slash24(ip); ok {
			if set24[pfx] {
				return true
			}
			if len(set16) > 0 {
				if idx := strings.LastIndexByte(pfx, '.'); idx > 0 && set16[pfx[:idx]] {
					return true
				}
			}
		}
	}
	return false
}

// looksLikeMirrorHomepageTitle reports "<other>.<domain>-官网首页" / domain-for-sale mirror
// titles on a host that is NOT that <other> host itself. Parking mirrors brand their landing
// page with the canonical "www.<root>-官网首页" while serving it on every random subdomain.
func looksLikeMirrorHomepageTitle(host, title string) bool {
	lt := strings.ToLower(strings.TrimSpace(title))
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	if !strings.HasSuffix(lt, "-官网首页") {
		return false
	}
	prefix := strings.TrimSuffix(lt, "-官网首页")
	if prefix == "" || !strings.Contains(prefix, ".") {
		return false
	}
	return prefix != h
}

// isParkingMirrorTitle reports domain-parking landing pages that must never be kept as
// live business assets, including the apex domain itself (which MatchZoneHTTP skips).
// Examples: school-b.net -> title "www.school-b.net-官网首页", or any page titled "域名可以转让".
func isParkingMirrorTitle(host, title string) bool {
	lt := strings.ToLower(strings.TrimSpace(title))
	if lt == "" {
		return false
	}
	if strings.Contains(lt, "域名可以转让") || strings.Contains(lt, "域名出售") || strings.Contains(lt, "该域名正在出售") {
		return true
	}
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	// Bare apex "school-b.net" branded as "www.school-b.net-官网首页" on a parking pool:
	// prefix domain (prefix after optional leading "www.") equals the host itself.
	if strings.HasSuffix(lt, "-官网首页") {
		prefix := strings.TrimSuffix(lt, "-官网首页")
		prefixApex := strings.TrimPrefix(prefix, "www.")
		hostApex := strings.TrimPrefix(h, "www.")
		if prefixApex != "" && (prefixApex == h || prefixApex == hostApex || prefix == h) {
			for _, suf := range []string{".net", ".com", ".cn", ".org", ".top", ".vip", ".cc"} {
				if strings.HasSuffix(h, suf) {
					return true
				}
			}
		}
	}
	return false
}

func ipv4Slash24(ip string) (string, bool) {
	parts := strings.Split(strings.TrimSpace(ip), ".")
	if len(parts) != 4 {
		return "", false
	}
	for i := 0; i < 3; i++ {
		for _, ch := range parts[i] {
			if ch < '0' || ch > '9' {
				return "", false
			}
		}
	}
	return parts[0] + "." + parts[1] + "." + parts[2], true
}

func looksLikeCatchAllTitle(t string) bool {
	lt := strings.ToLower(t)
	for _, kw := range []string{
		"官网首页", "域名可以转让", "域名转让", "domain for sale", "buy this domain",
		"welcome to nginx", "welcome to apache", "apache2 default", "iis windows server",
		"default page", "默认页面", "测试页", "404 not found", "404错误", "页面不存在", "page not found",
		"非自定义域名", "invalid domain", "default server",
	} {
		if strings.Contains(lt, kw) {
			return true
		}
	}
	return false
}

func (w *WildcardSet) matchAgainstZoneBaseline(ctx context.Context, c *Collector, zone string, a *model.Asset) string {
	if !a.Online {
		return ""
	}
	bases := w.ensureHTTPBaseline(ctx, c, zone, a.Scheme)
	aSig := responseSig{status: a.StatusCode, dom: a.DOMHash, title: a.Title, clen: a.ContentLength, hasPwd: a.HasPassword}
	for _, b := range bases {
		if aSig.wildcardEquivalent(b) {
			return zone
		}
	}
	return ""
}
