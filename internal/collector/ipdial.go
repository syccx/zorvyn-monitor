package collector

import (
	"context"
	"net"
	"sync"
	"time"
)

// Context-scoped pin information passed through resolveURLVariant -> requestOnce -> DialContext.
// HTTP requests built as "https://host" dial the DoH-verified IPs in the pin instead of the OS
// resolver (which on some networks returns broken 10.x sinkholes or drops UDP packets).
type dialPinCtxKey struct{}

type dialPin struct {
	ips    []string // candidate IPs to dial (in priority order)
	scheme string   // scheme currently being attempted
}

func withDialPin(ctx context.Context, scheme string, ips []string) context.Context {
	clean := make([]string, 0, len(ips))
	for _, ip := range ips {
		if net.ParseIP(ip) != nil {
			clean = append(clean, ip)
		}
	}
	if len(clean) == 0 {
		return ctx
	}
	return context.WithValue(ctx, dialPinCtxKey{}, dialPin{ips: clean, scheme: scheme})
}

func pinFromContext(ctx context.Context) (dialPin, bool) {
	p, ok := ctx.Value(dialPinCtxKey{}).(dialPin)
	return p, ok
}

// Per-destination-IP in-flight HTTP request governor.
// Many campus sites CNAME to a single nginx gateway IP (e.g. 60+ names on 192.0.2.107).
// Opening 24-48 concurrent requests to one gateway triggers burst connection limits, producing
// random timeouts, 403s, or default-vhost "非法域名" pages on real vhosts -> false offline/unconfigured
// results and fake IP_CHANGE / ASSET_ONLINE flaps. Limiting in-flight requests per target IP keeps
// every vhost's response authentic without slowing down multi-IP scans.
type ipLimiterKey struct {
	mu sync.Mutex
	m  map[string]chan struct{}
	sz int
}

var probeIPLimiter = &ipLimiterKey{m: map[string]chan struct{}{}, sz: 8}

func (l *ipLimiterKey) sem(ip string) chan struct{} {
	l.mu.Lock()
	defer l.mu.Unlock()
	ch, ok := l.m[ip]
	if !ok {
		if len(l.m) > 8192 {
			for k, existing := range l.m {
				if len(existing) == 0 {
					delete(l.m, k)
				}
			}
		}
		ch = make(chan struct{}, l.sz)
		l.m[ip] = ch
	}
	return ch
}

func acquireIPSlot(ctx context.Context, ip string) func() {
	if net.ParseIP(ip) == nil {
		return func() {}
	}
	sem := probeIPLimiter.sem(ip)
	t := time.NewTimer(30 * time.Second)
	defer t.Stop()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }
	case <-ctx.Done():
		return func() {}
	case <-t.C:
		// Never deadlock a scan indefinitely on a wedged slot, but keep the escape hatch high
		// enough that normal gateway queues (<=8 in flight per IP) never go uncapped and burst.
		return func() {}
	}
}

// makePinnedDialer wraps a base DialContext so that requests carrying a dialPin (attached via
// withDialPin from DoH-verified IPs) connect directly to those IPs while keeping SNI and the HTTP
// Host header intact. When every pinned IP fails to accept TCP, it returns the dial error rather
// than falling back to OS DNS (which may resolve to an unreachable private sinkhole).
//
// Tests that override Collector.httpClient.Transport with their own DialContext are unaffected
// because their wrapper intercepts the hostname addr before calling our dialer, or maps to an
// IP literal which short-circuits below.
// outboundDialPacer is a process-global token bucket smoothing TCP SYN bursts from
// concurrent multi-target discovery + probing (24 workers x 4 targets, plus scheme
// fallbacks and retries, otherwise emit 200-600 unpaced SYN/s bursts). Under burst load
// local gateways / Wi-Fi / WFP stacks silently drop SYNs, which made real vhosts time out
// in pass-1 as offline/0 and then "recover" in round 2 (fake ASSET_ONLINE / NEW_ASSET).
// Pacing at ~150 SYN/s with a small burst of 24 keeps interactive scans fast while
// preventing micro-bursts from exceeding the local network stack's SYN queue.
type dialPacer struct {
	mu     sync.Mutex
	tokens float64
	last   time.Time
	rate   float64 // tokens per second
	burst  float64
}

var globalDialPacer = &dialPacer{tokens: 24, last: time.Now(), rate: 150, burst: 24}

func (p *dialPacer) wait(ctx context.Context) error {
	if testDialMapper != nil || ctx.Err() != nil {
		return ctx.Err()
	}
	for {
		p.mu.Lock()
		now := time.Now()
		p.tokens += now.Sub(p.last).Seconds() * p.rate
		if p.tokens > p.burst {
			p.tokens = p.burst
		}
		p.last = now
		if p.tokens >= 1 {
			p.tokens--
			p.mu.Unlock()
			return nil
		}
		need := (1 - p.tokens) / p.rate
		p.mu.Unlock()
		d := time.Duration(need * float64(time.Second))
		if d < 2*time.Millisecond {
			d = 2 * time.Millisecond
		}
		// Never let pacing consume more than a short bounded slice of a request budget.
		if d > 600*time.Millisecond {
			d = 600 * time.Millisecond
		}
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		}
	}
}

func makePinnedDialer(base func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil || net.ParseIP(host) != nil {
			return base(ctx, network, addr)
		}
		if testDialMapper != nil {
			return base(ctx, network, addr)
		}
		pin, ok := pinFromContext(ctx)
		if !ok || len(pin.ips) == 0 {
			return base(ctx, network, addr)
		}
		var lastErr error
		var candidates []string
		for _, ip := range pin.ips {
			if ip != host {
				candidates = append(candidates, ip)
			}
		}
		maxTry := len(candidates)
		if maxTry > 3 {
			maxTry = 3
		}
		if maxTry == 0 {
			return base(ctx, network, addr)
		}
		for i := 0; i < maxTry; i++ {
			ip := candidates[i]
			// Per-IP sub-budget: a blackholed first A record must not consume the entire
			// request deadline and starve healthy sibling IPs. Split remaining budget
			// evenly across remaining candidates (each capped at 2.5s, min 600ms bounded
			// by parent ctx deadline).
			subCtx := ctx
			var subCancel context.CancelFunc
			rem := 3 * time.Second
			if dl, ok := ctx.Deadline(); ok {
				rem = time.Until(dl)
			}
			subBudget := rem / time.Duration(maxTry-i)
			if subBudget > 2500*time.Millisecond {
				subBudget = 2500 * time.Millisecond
			}
			if subBudget < 600*time.Millisecond {
				subBudget = 600 * time.Millisecond
			}
			if subBudget < rem {
				subCtx, subCancel = context.WithTimeout(ctx, subBudget)
			}
			if perr := globalDialPacer.wait(subCtx); perr != nil {
				if subCancel != nil {
					subCancel()
				}
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				lastErr = perr
				continue
			}
			conn, derr := base(subCtx, network, net.JoinHostPort(ip, port))
			if subCancel != nil {
				subCancel()
			}
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		if lastErr != nil {
			return nil, lastErr
		}
		return base(ctx, network, addr)
	}
}
