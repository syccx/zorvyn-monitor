package collector

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"zorvyn-monitor/internal/model"
)

var (
	jsLocationRe     = regexp.MustCompile(`(?i)(?:window\.)?(?:top\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']`)
	metaTagRe        = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	metaRefreshURLRe = regexp.MustCompile(`(?i)url\s*=\s*(?:'([^']+)'|"([^"]+)"|([^'"\s>]+))`)
)

// extractScriptRedirect extracts a JS window.location / meta-refresh target from small HTML shells.
func extractScriptRedirect(body string) string {
	trim := strings.TrimSpace(body)
	if len(trim) > 8192 || trim == "" {
		return ""
	}
	if len(trim) > 1500 && extractTitle(trim) != "" {
		return ""
	}
	if m := jsLocationRe.FindStringSubmatch(trim); len(m) >= 2 {
		u := cleanRedirectTarget(m[1])
		if u != "" {
			return u
		}
	}
	for _, tag := range metaTagRe.FindAllString(trim, 20) {
		low := strings.ToLower(tag)
		if !strings.Contains(low, "http-equiv") || !strings.Contains(low, "refresh") {
			continue
		}
		if m := metaRefreshURLRe.FindStringSubmatch(tag); len(m) >= 4 {
			for _, sub := range m[1:] {
				if u := cleanRedirectTarget(sub); u != "" {
					return u
				}
			}
		}
	}
	return ""
}

func cleanRedirectTarget(raw string) string {
	u := strings.Trim(strings.TrimSpace(raw), `'" `)
	low := strings.ToLower(u)
	if u == "" || strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "data:") {
		return ""
	}
	return u
}

// requestURL fetches a resolved absolute URL. When pinIPs are given (or ctx already carries a
// pin) requests dial those IPs directly; otherwise resolve the URL's hostname via DoH-aware
// ResolveRealIPs so cross-host SSO jumps (e.g. zsxt -> sso-1) never dial OS sinkholes.
func (c *Collector) requestURL(ctx context.Context, fullURL string, timeout time.Duration, bodyLimit int64) (*http.Response, string, int64, bool) {
	return c.requestURLEx(ctx, fullURL, timeout, bodyLimit, true)
}

func (c *Collector) requestURLEx(ctx context.Context, fullURL string, timeout time.Duration, bodyLimit int64, follow bool) (*http.Response, string, int64, bool) {
	u, err := url.Parse(fullURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", 0, false
	}
	rctx := ctx
	if _, hasPin := pinFromContext(ctx); !hasPin {
		if net.ParseIP(u.Hostname()) == nil {
			ripCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
			ips := ResolveRealIPs(ripCtx, strings.ToLower(u.Hostname()))
			cancel()
			rctx = withDialPin(ctx, u.Scheme, ips)
		}
	}

	// Acquire per-IP governor slot BEFORE starting the HTTP timeout budget so queueing
	// behind other vhosts on the same gateway never eats into request timeout.
	release := func() {}
	if pin, ok := pinFromContext(rctx); ok && len(pin.ips) > 0 {
		release = acquireIPSlot(ctx, pin.ips[0])
	}
	defer release()
	if ctx.Err() != nil {
		return nil, "", 0, false
	}

	reqCtx, cancel := context.WithTimeout(rctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, "", 0, false
	}
	setBrowserHeaders(req, false)
	req.Header.Set("Connection", "close")
	req.Host = u.Host

	client := c.httpClient
	if !follow {
		client = &http.Client{
			Transport: c.httpClient.Transport,
			Timeout:   c.httpClient.Timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, false
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
	bodyStr := decodeHTMLToUTF8(resp.Header.Get("Content-Type"), b)
	return resp, bodyStr, int64(len(b)), true
}

func resetAssetForProbe(base *model.Asset) model.Asset {
	tmp := *base
	tmp.Online = false
	tmp.StatusCode = 0
	tmp.ServiceState = ""
	tmp.EffectiveOnline = false
	tmp.ProxyDefault = false
	tmp.Title = ""
	tmp.DOMHash = ""
	tmp.ContentLength = 0
	tmp.HasPassword = false
	tmp.TechStack = ""
	tmp.Server = ""
	tmp.Scheme = ""
	// Drop probe-derived tags that belong to a different scheme/response
	tmp.RiskTags = removeTagWords(base.RiskTags, "squid_proxy", "login_redirect", "sso_login_jump")
	return tmp
}

func removeTagWords(tags string, drop ...string) string {
	if tags == "" {
		return ""
	}
	dm := map[string]bool{}
	for _, d := range drop {
		dm[d] = true
	}
	var keep []string
	for _, t := range strings.Split(tags, ",") {
		t = strings.TrimSpace(t)
		if t != "" && !dm[t] {
			keep = append(keep, t)
		}
	}
	return strings.Join(keep, ",")
}

// isWeakHTTPResponse reports whether a response is a gateway default, proxy bounce,
// generic error, or empty/soft-404 page rather than a real application landing page.
func isWeakHTTPResponse(a *model.Asset) bool {
	if a == nil || !a.Online || a.StatusCode == 0 {
		return true
	}
	st := evaluateServiceStateBase(a, 0, false)
	switch st {
	case model.ServiceStateProxyDefault, model.ServiceStateUnconfigured, model.ServiceStateSoft404, model.ServiceStateError:
		return true
	}
	if a.StatusCode == 403 && a.Title == "403 Forbidden" && a.ContentLength < 1000 {
		return true
	}
	return false
}

func isBadLandingState(st string) bool {
	switch st {
	case model.ServiceStateProxyDefault, model.ServiceStateUnconfigured, model.ServiceStateSoft404,
		model.ServiceStateBlock, model.ServiceStateError, model.ServiceStateIntranetPublished,
		model.ServiceStateOffline, model.ServiceStateWildcard:
		return true
	}
	return false
}

// schemeResponseScore ranks candidate scheme responses so we prefer real business apps
// over gateway default pages / 404s / proxy bounces / intranet-only interstitials.
func schemeResponseScore(a *model.Asset) int {
	if a == nil || !a.Online || a.StatusCode == 0 {
		return -10000
	}
	sc := 0
	switch a.StatusCode {
	case 200, 201, 202, 204:
		sc = 200
		if a.HasPassword {
			sc += 50
		} else if a.Title != "" {
			sc += 40
		}
		if a.ContentLength > 1000 {
			sc += 20
		}
		// Size tie-breaker: a 7.5KB real backend beats a 1.2KB default vhost shell with a similar title
		tb := int(a.ContentLength / 512)
		if tb > 45 {
			tb = 45
		}
		sc += tb
		if a.ContentLength < 256 && a.Title == "" && !a.HasPassword {
			sc -= 120
		}
		if a.Title != "" && isDefaultServerPage(a.Title) {
			sc -= 180
		}
	case 301, 302, 303, 307, 308:
		sc = 160 // vhost-specific redirect (kept unfollowed when landing is weaker than the bounce)
		loc := strings.ToLower(a.Location)
		if a.HasPassword || strings.Contains(loc, "login") || strings.Contains(loc, "sso") || strings.Contains(loc, "cas") {
			sc += 15
		}
	case 401, 407:
		sc = 140
		if a.HasPassword {
			sc += 30
		}
		if a.Title != "" {
			sc += 20
		}
	case 403:
		sc = 60
		if a.HasPassword || strings.Contains(strings.ToLower(a.Title), "登录") {
			sc += 80
		}
	case 404, 410:
		sc = -30
	case 483, 488:
		sc = -150
	default:
		if a.StatusCode >= 500 {
			sc = -200
		} else {
			sc = -50
		}
	}
	if isIntranetPublished(a) {
		sc -= 200
	}
	if isSquidBody(a.Title, a.Server, a.TechStack) || model.HasTag(a.RiskTags, "squid_proxy") {
		sc -= 200
	}
	st := evaluateServiceStateBase(a, 0, false)
	if st == model.ServiceStateUnconfigured {
		sc = -220
	} else if st == model.ServiceStateProxyDefault {
		sc -= 160
	}
	return sc
}

// resolveURLVariant probes schemes for hostPort (honoring testDialMapper via requestOnce and
// pinning TCP dials to base.IPs). The first-hop response is read WITHOUT auto-following 3xx so
// "http 302 -> https://self" is never silently downgraded into an https 483 intranet notice,
// 404 or timeout. A single manual follow is only adopted when the landing page is genuinely
// better and not an intranet/error/gateway-default state.
func (c *Collector) resolveURLVariant(ctx context.Context, base *model.Asset, hostPort string, schemes []string, timeout time.Duration, bodyLimit int64, preferScheme ...string) (model.Asset, string) {
	type cand struct {
		asset model.Asset
		body  string
	}
	prefScheme := ""
	if len(preferScheme) > 0 {
		prefScheme = preferScheme[0]
	}
	orderedSchemes := make([]string, 0, len(schemes))
	if prefScheme != "" {
		for _, s := range schemes {
			if s == prefScheme {
				orderedSchemes = append(orderedSchemes, s)
				break
			}
		}
	}
	for _, s := range schemes {
		dup := false
		for _, os := range orderedSchemes {
			if os == s {
				dup = true
				break
			}
		}
		if !dup {
			orderedSchemes = append(orderedSchemes, s)
		}
	}

	probed := map[string]bool{}
	var candidates []cand
	var plainHTTPFb *model.Asset

	pinIPs := strings.Split(base.IPs, ",")
	baseHostOnly := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		baseHostOnly = h
	}

	tryScheme := func(scheme string) {
		if probed[scheme] {
			return
		}
		probed[scheme] = true
		var resp *http.Response
		var bodyStr string
		var clen int64
		var ok bool
		for attempt := 0; attempt < 2; attempt++ {
			// Rotate pinned IP order on retry so a single unresponsive A record on shared
			// multi-A gateways never makes HTTPS fail and fall back to a weaker HTTP bounce.
			ips := pinIPs
			if attempt == 1 && len(pinIPs) > 1 {
				ips = append(append([]string{}, pinIPs[1:]...), pinIPs[0])
			}
			sctx := withDialPin(ctx, scheme, ips)
			var reqErr error
			resp, bodyStr, clen, ok, reqErr = c.requestOnceExErr(sctx, scheme, hostPort, "", timeout, bodyLimit, false, false)
			if ok && resp != nil {
				break
			}
			// Deterministic protocol mismatch: retrying TLS against a plain-HTTP port can
			// never succeed and only wastes a full timeout budget per worker. Keep retrying
			// transient failures (RST/EOF mid-handshake, timeouts) as before.
			if reqErr != nil && isProtocolMismatchErr(reqErr.Error()) {
				break
			}
			if ctx.Err() != nil {
				return
			}
			if attempt == 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(150 * time.Millisecond):
				}
			}
		}
		if !ok || resp == nil {
			return
		}
		tmp := resetAssetForProbe(base)
		fillCoreHTTPAsset(&tmp, resp, bodyStr, clen)
		if isSquidResponse(resp.Header, strings.ToLower(bodyStr)) {
			tmp.RiskTags = model.AddTag(tmp.RiskTags, "squid_proxy")
		}
		populateTLS(&tmp, resp, baseHostOnly)
		tmp.Scheme = scheme

		lowB := strings.ToLower(bodyStr)
		if strings.Contains(lowB, "plain http request was sent to https port") || (tmp.StatusCode == 400 && strings.Contains(lowB, "https port")) {
			if plainHTTPFb == nil {
				cp := tmp
				plainHTTPFb = &cp
			}
			return
		}

		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if loc != "" {
			tmp.Location = loc
		}

		// 3xx policy (deterministic across scans, never a race against follow-hop latency):
		// Keep the first-hop 3xx bounce itself as the primary HTTP evidence. It is a genuine
		// vhost response (http->https, /->/app, ->CAS SSO), immune to landing-page timeouts
		// under load that otherwise flap StatusCode (302<->200) and Title/DOM between rounds.
		// Tag login redirects for SSO/auth semantics so SSO bounces classify as auth.
		if tmp.StatusCode >= 300 && tmp.StatusCode < 400 && loc != "" {
			lowLoc := strings.ToLower(loc)
			if strings.Contains(lowLoc, "login") || strings.Contains(lowLoc, "sso") || strings.Contains(lowLoc, "cas") ||
				strings.Contains(lowLoc, "oauth") || strings.Contains(lowLoc, "authserver") {
				tmp.RiskTags = model.AddTag(tmp.RiskTags, "login_redirect")
			}
			candidates = append(candidates, cand{asset: tmp, body: bodyStr})
			return
		}

		// 2xx tiny JS / meta refresh shell: represent deterministically as a 302 bounce to its
		// target rather than racing a landing-page fetch (landing success vs timeout used to
		// alternate StatusCode 200<->301/302 and Title every round, creating fake STATUS_CHANGE).
		if tmp.StatusCode >= 200 && tmp.StatusCode < 300 {
			if targetRel := extractScriptRedirect(bodyStr); targetRel != "" {
				if resolved := resolveRef(scheme+"://"+hostPort+"/", targetRel); resolved != "" {
					if ru, err := url.Parse(resolved); err == nil && (ru.Scheme == "http" || ru.Scheme == "https") && ru.Host != "" {
						tmp.StatusCode = 302
						tmp.Title = "302 Found"
						tmp.Location = resolved
						tmp.DOMHash = ""
						tmp.ContentLength = int64(len(bodyStr))
						tmp.HasPassword = false
						lowLoc := strings.ToLower(resolved)
						if strings.Contains(lowLoc, "login") || strings.Contains(lowLoc, "sso") || strings.Contains(lowLoc, "cas") ||
							strings.Contains(lowLoc, "oauth") || strings.Contains(lowLoc, "authserver") {
							tmp.RiskTags = model.AddTag(tmp.RiskTags, "login_redirect")
						}
					}
				}
			}
		}
		candidates = append(candidates, cand{asset: tmp, body: bodyStr})
	}

	// Probe schemes in priority order. When http is preferred (typical on non-standard
	// ports), a strong non-proxy HTTP answer means the port speaks plain HTTP — a single
	// TCP socket cannot simultaneously serve HTTPS, so skip blind https handshakes unless
	// the http answer is weak/ambiguous or a plain-HTTP-to-HTTPS hint was seen.
	for i, s := range orderedSchemes {
		tryScheme(s)
		if s == "http" && i == 0 && len(orderedSchemes) > 1 && plainHTTPFb == nil {
			bestIdxNow, bestSc := -1, -1000000
			for ci := range candidates {
				sc := schemeResponseScore(&candidates[ci].asset)
				if sc > bestSc {
					bestSc, bestIdxNow = sc, ci
				}
			}
			if bestIdxNow >= 0 && bestSc >= 180 && !model.HasTag(candidates[bestIdxNow].asset.RiskTags, "squid_proxy") {
				break
			}
		}
		if s == "https" && i == 0 && len(orderedSchemes) > 1 && plainHTTPFb == nil {
			// Symmetric optimization: a strong HTTPS answer (titled/content-rich 200, auth
			// login form, score >= 200) already proves the vhost serves real content on TLS.
			// Probing plain HTTP afterwards only doubles SYN traffic (a major contributor
			// to burst SYN drops) and can override a strong HTTPS page with a weaker bounce.
			// Weak answers (302 score 160/175, 401, 403, 404, 483 intranet notice) still
			// fall through to HTTP so http-served business pages are never missed.
			bestIdxNow, bestSc := -1, -1000000
			for ci := range candidates {
				sc := schemeResponseScore(&candidates[ci].asset)
				if sc > bestSc {
					bestSc, bestIdxNow = sc, ci
				}
			}
			// Only short-circuit when HTTPS itself carries a password login form (HasPassword,
			// score >= 250): a plain titled 200 page on HTTPS can still be a placeholder/default
			// vhost while HTTP serves the actual business backend (guarded by
			// TestResolveURLVariantPrefersHTTPBusinessOverHTTPSDefault), whereas a live login
			// form on HTTPS is conclusive business evidence on that port.
			if bestIdxNow >= 0 && bestSc >= 250 && candidates[bestIdxNow].asset.HasPassword &&
				!model.HasTag(candidates[bestIdxNow].asset.RiskTags, "squid_proxy") &&
				candidates[bestIdxNow].asset.ServiceState != model.ServiceStateIntranetPublished {
				break
			}
		}
	}

	// effScore applies a small stickiness bonus for the previously persisted scheme so
	// near-tie gateway responses never alternate scheme/status between rounds.
	effScore := func(a *model.Asset) int {
		sc := schemeResponseScore(a)
		if prefScheme != "" && a != nil && a.Online && a.Scheme == prefScheme {
			sc += 12
		}
		return sc
	}

	pickBest := func() (int, int) {
		bestIdx, bestScore := -1, -1000000
		for i, cd := range candidates {
			sc := effScore(&cd.asset)
			if sc > bestScore {
				bestScore = sc
				bestIdx = i
			}
		}
		return bestIdx, bestScore
	}

	bestIdx, _ := pickBest()
	// If best is weak (raw score <180, i.e. not a strong titled 200/auth), probe the remaining schemes.
	needOther := bestIdx < 0
	if bestIdx >= 0 && schemeResponseScore(&candidates[bestIdx].asset) < 180 {
		needOther = true
	}
	if needOther {
		for _, alt := range []string{"http", "https"} {
			tryScheme(alt)
		}
		bestIdx, _ = pickBest()
	}

	var out model.Asset
	var outBody string
	if bestIdx >= 0 {
		out = candidates[bestIdx].asset
		outBody = candidates[bestIdx].body
	} else if plainHTTPFb != nil {
		// Only got a "plain HTTP sent to HTTPS port" 400 on one scheme. If https was not probed at
		// all by the caller's scheme list, try it once with a fresh budget. When https WAS already
		// probed (tryScheme already retries twice on transport failure), do not stack a 5th/6th
		// TLS attempt that stalls the worker for 20+ seconds on a misconfigured port.
		if plainHTTPFb.Scheme != "https" && !probed["https"] {
			sctx := withDialPin(ctx, "https", pinIPs)
			if resp, body, clen, ok := c.requestOnceEx(sctx, "https", hostPort, "", minDur(timeout, 8*time.Second), bodyLimit, false, false); ok && resp != nil {
				tmp := resetAssetForProbe(base)
				fillCoreHTTPAsset(&tmp, resp, body, clen)
				populateTLS(&tmp, resp, baseHostOnly)
				tmp.Scheme = "https"
				if tmp.StatusCode >= 200 && tmp.StatusCode < 400 || tmp.StatusCode == 401 || tmp.StatusCode == 407 {
					if tmp.StatusCode >= 300 && tmp.StatusCode < 400 {
						if l := strings.TrimSpace(resp.Header.Get("Location")); l != "" {
							tmp.Location = l
							lowL := strings.ToLower(l)
							if strings.Contains(lowL, "login") || strings.Contains(lowL, "sso") || strings.Contains(lowL, "cas") {
								tmp.RiskTags = model.AddTag(tmp.RiskTags, "login_redirect")
							}
						}
					}
					out, outBody = tmp, body
				}
			}
		}
		if !out.Online {
			out = *plainHTTPFb
			out.RiskTags = model.AddTag(out.RiskTags, "plain_http_to_https")
		}
	} else {
		out = *base
	}

	// Identity guard: never allow scheme/redirect comparison to alter Host, TargetID, IPs
	// (or other asset-identity fields). A prior regression constructed a hop candidate from
	// an empty Asset and wiped Host="" and TargetID=0 on every followed redirect.
	out.Host = base.Host
	out.TargetID = base.TargetID
	if out.IPs == "" {
		out.IPs = base.IPs
	}
	out.CNAME = base.CNAME
	out.IsCDN = base.IsCDN
	out.FirstSeenAt = base.FirstSeenAt
	out.LastSeenAt = base.LastSeenAt

	// Provisional ServiceState so probeOne retry checks and MatchZoneHTTP see accurate state
	// (ClassifyEdgeAssets recomputes it authoritatively at the end of the scan).
	if out.Online && out.Scheme != "" {
		out.ServiceState = evaluateServiceStateBase(&out, 0, false)
	}
	return out, outBody
}

func (c *Collector) followOneHop(sctx context.Context, target string, timeout time.Duration, bodyLimit int64) (model.Asset, string, string, bool) {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return model.Asset{}, "", "", false
	}
	// Bound manual hop time so slow redirects never stall scheme comparison.
	hctx, cancel := context.WithTimeout(sctx, minDur(timeout, 4*time.Second))
	defer cancel()
	// Pin target host to its DoH-resolved IPs (same IP when same hostname, else fresh resolution).
	rctx := hctx
	if net.ParseIP(u.Hostname()) == nil {
		ripCtx, cancelR := context.WithTimeout(hctx, 2*time.Second)
		ips := ResolveRealIPs(ripCtx, strings.ToLower(u.Hostname()))
		cancelR()
		rctx = withDialPin(hctx, u.Scheme, ips)
	}
	r2, b2, l2, ok := c.requestURLEx(rctx, target, minDur(timeout, 4*time.Second), bodyLimit, false)
	if !ok || r2 == nil {
		return model.Asset{}, "", u.Scheme, false
	}
	tmp2 := model.Asset{Host: u.Hostname(), TargetID: 0}
	fillCoreHTTPAsset(&tmp2, r2, b2, l2)
	tmp2.Scheme = u.Scheme
	return tmp2, b2, u.Scheme, true
}

func isProtocolMismatchErr(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "tls: first record does not look like a tls handshake") ||
		strings.Contains(m, "server gave http response to https client")
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
