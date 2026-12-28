package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsNonLoopbackListen(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:8088", "localhost:8088", "[::1]:8088"} {
		if isNonLoopbackListen(addr) {
			t.Errorf("loopback listen address %s must not be flagged as non-loopback", addr)
		}
	}
	for _, addr := range []string{":8088", "0.0.0.0:8088", "[::]:8088", "192.168.1.5:8088"} {
		if !isNonLoopbackListen(addr) {
			t.Errorf("expected %s flagged as non-loopback", addr)
		}
	}
}

func TestBasicAuthMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	})
	h := basicAuthMiddleware("secret-pass", okHandler)

	req := httptest.NewRequest("GET", "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing credentials should be 401, got %d", rec.Code)
	}

	req = httptest.NewRequest("GET", "/", nil)
	req.SetBasicAuth("admin", "secret-pass")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("correct credentials should be 200, got %d", rec.Code)
	}
}

func TestBasicAuthRateLimiterLockoutAndReset(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	limiter := newAuthRateLimiter()
	limiter.now = func() time.Time { return now }

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := basicAuthMiddlewareWithLimiter("secret-pass", limiter, okHandler)

	// 9 bad attempts return 401; 10th triggers 429 lockout.
	for i := 1; i <= 9; i++ {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = "203.0.113.10:12345"
		req.SetBasicAuth("admin", "wrong")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: got %d, want 401", i, rr.Code)
		}
	}
	req10 := httptest.NewRequest(http.MethodGet, "/", nil)
	req10.RemoteAddr = "203.0.113.10:12346"
	req10.SetBasicAuth("admin", "wrong")
	rr10 := httptest.NewRecorder()
	h.ServeHTTP(rr10, req10)
	if rr10.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt 10: got %d, want 429", rr10.Code)
	}

	// Even valid credentials from locked IP remain blocked during lockout.
	reqBlocked := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBlocked.RemoteAddr = "203.0.113.10:12347"
	reqBlocked.SetBasicAuth("admin", "secret-pass")
	rrBlocked := httptest.NewRecorder()
	h.ServeHTTP(rrBlocked, reqBlocked)
	if rrBlocked.Code != http.StatusTooManyRequests {
		t.Fatalf("valid creds while locked: got %d, want 429", rrBlocked.Code)
	}

	// Another IP is unaffected.
	reqOther := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOther.RemoteAddr = "203.0.113.11:22222"
	reqOther.SetBasicAuth("admin", "secret-pass")
	rrOther := httptest.NewRecorder()
	h.ServeHTTP(rrOther, reqOther)
	if rrOther.Code != http.StatusOK {
		t.Fatalf("other IP valid creds: got %d, want 200", rrOther.Code)
	}

	// After 5 minutes lockout expires and valid auth resets counter.
	now = now.Add(6 * time.Minute)
	reqAfter := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAfter.RemoteAddr = "203.0.113.10:12348"
	reqAfter.SetBasicAuth("admin", "secret-pass")
	rrAfter := httptest.NewRecorder()
	h.ServeHTTP(rrAfter, reqAfter)
	if rrAfter.Code != http.StatusOK {
		t.Fatalf("after lockout expired: got %d, want 200", rrAfter.Code)
	}
}

func TestLoopbackHostGuardMiddleware(t *testing.T) {
	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h := loopbackHostGuardMiddleware(okHandler)

	allowed := []string{"127.0.0.1:8088", "localhost:8088", "[::1]:8088", "127.0.0.1"}
	for _, host := range allowed {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Errorf("host %q: got %d, want 200", host, rr.Code)
		}
	}

	denied := []string{"evil.example:8088", "rebind.attacker.com", "192.168.1.5:8088"}
	for _, host := range denied {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = host
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Errorf("host %q: got %d, want 403", host, rr.Code)
		}
	}
}

func TestClientIPFromRequest(t *testing.T) {
	reqLoopback := httptest.NewRequest(http.MethodGet, "/", nil)
	reqLoopback.RemoteAddr = "127.0.0.1:54321"
	reqLoopback.Header.Set("X-Forwarded-For", "198.51.100.7, 10.0.0.1")
	if got := clientIPFromRequest(reqLoopback, false); got != "127.0.0.1" {
		t.Fatalf("trustProxy=false got %q, want 127.0.0.1", got)
	}
	if got := clientIPFromRequest(reqLoopback, true); got != "198.51.100.7" {
		t.Fatalf("trustProxy=true loopback got %q, want 198.51.100.7", got)
	}

	reqLoopback.Header.Set("X-Real-IP", "203.0.113.9")
	if got := clientIPFromRequest(reqLoopback, true); got != "203.0.113.9" {
		t.Fatalf("trustProxy=true X-Real-IP got %q, want 203.0.113.9", got)
	}

	// Non-loopback client must never spoof X-Forwarded-For even when trustProxy=true.
	reqRemote := httptest.NewRequest(http.MethodGet, "/", nil)
	reqRemote.RemoteAddr = "203.0.113.42:12345"
	reqRemote.Header.Set("X-Real-IP", "1.2.3.4")
	reqRemote.Header.Set("X-Forwarded-For", "5.6.7.8")
	if got := clientIPFromRequest(reqRemote, true); got != "203.0.113.42" {
		t.Fatalf("remote spoof got %q, want 203.0.113.42", got)
	}
}
