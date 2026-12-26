package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// fakeDoH spins up a local DNS-over-HTTPS JSON responder and temporarily replaces the
// public resolver list so the decision logic can be tested deterministically.
func fakeDoH(t *testing.T, handler func(w http.ResponseWriter, r *http.Request)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(handler))
	old := dohEndpoints
	dohEndpoints = []string{srv.URL + "/resolve?name=%s&type=1"}
	t.Cleanup(func() {
		dohEndpoints = old
		srv.Close()
	})
}

func TestQueryDoHReturnsRecordsFromResolver(t *testing.T) {
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":1,"data":"1.2.3.4"}]}`))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, uncertain := queryDoHA(ctx, "host.example.com")
	if uncertain {
		t.Fatalf("expected confident result, got uncertain")
	}
	if len(ips) != 1 || ips[0] != "1.2.3.4" {
		t.Fatalf("unexpected ips: %v", ips)
	}
}

func TestQueryDoHAllResolversNXDOMAINIsDefinitive(t *testing.T) {
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":3}`))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, uncertain := queryDoHA(ctx, "gone.example.com")
	if uncertain {
		t.Fatalf("all resolvers agreeing on NXDOMAIN must be definitive, got uncertain")
	}
	if len(ips) != 0 {
		t.Fatalf("expected no ips, got %v", ips)
	}
}

func TestQueryDoHResolverFailureIsUncertain(t *testing.T) {
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, uncertain := queryDoHA(ctx, "flaky.example.com")
	if !uncertain {
		t.Fatalf("resolver failure must be reported as uncertain (keeps previous asset state)")
	}
	if len(ips) != 0 {
		t.Fatalf("expected no ips, got %v", ips)
	}
}

func TestQueryDoHDisagreementIsUncertain(t *testing.T) {
	// One resolver says NXDOMAIN, the other answers NOERROR without A records:
	// the name may still exist behind a CNAME -> must not be declared gone.
	srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":3}`))
	}))
	defer srvA.Close()
	srvB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[{"type":5,"data":"cname.example.com"}]}`))
	}))
	defer srvB.Close()

	old := dohEndpoints
	dohEndpoints = []string{srvA.URL + "/r?name=%s&type=1", srvB.URL + "/r?name=%s&type=A"}
	defer func() { dohEndpoints = old }()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, uncertain := queryDoHA(ctx, "weird.example.com")
	if !uncertain {
		t.Fatalf("disagreeing resolvers must be treated as uncertain")
	}
}

func TestQueryDoHEmptyNoErrorAnswerIsNotAbsence(t *testing.T) {
	fakeDoH(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"Status":0,"Answer":[]}`))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, uncertain := queryDoHA(ctx, "empty.example.com")
	if !uncertain {
		t.Fatalf("NOERROR without A records must not be treated as proof of absence")
	}
}
