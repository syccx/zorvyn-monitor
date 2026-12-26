package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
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
