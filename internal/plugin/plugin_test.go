package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCleanHostPreservesNonStandardPort(t *testing.T) {
	cases := map[string]string{
		"https://sub.example.edu.cn:8443/login?x=1": "sub.example.edu.cn:8443",
		"http://sub.example.edu.cn:8080":            "sub.example.edu.cn:8080",
		"sub.example.edu.cn":                        "sub.example.edu.cn",
		"*.sub.example.edu.cn.":                     "sub.example.edu.cn",
		"https://sub.example.edu.cn/":               "sub.example.edu.cn",
		"sub.example.edu.cn:badport":                "",
	}
	for in, want := range cases {
		if got := cleanHost(in); got != want {
			t.Errorf("cleanHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFofaEnabledRequiresKeyOnly(t *testing.T) {
	p := &fofaPlugin{}
	if p.Enabled(Config{}) {
		t.Fatal("expected FOFA disabled when key empty")
	}
	if p.Enabled(Config{FofaEmail: "user@example.com"}) {
		t.Fatal("expected FOFA disabled when only email set")
	}
	if !p.Enabled(Config{FofaKey: "abc123"}) {
		t.Fatal("expected FOFA enabled with key only")
	}
}

func TestFofaBaseURLNormalization(t *testing.T) {
	cases := map[string]string{
		"":                          defaultFofaBaseURL,
		"https://fofa.icu":          "https://fofa.icu",
		"http://fofa.icu/":          "http://fofa.icu",
		"fofa.icu":                  "https://fofa.icu",
		"https://fofa.icu/api/v1/":  "https://fofa.icu",
		" https://fofa.info/api/v1": "https://fofa.info",
	}
	for in, want := range cases {
		got, err := fofaBaseURL(in)
		if err != nil {
			t.Errorf("fofaBaseURL(%q) unexpected err: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("fofaBaseURL(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := fofaBaseURL("ftp://fofa.icu"); err == nil {
		t.Fatal("expected error for non-http scheme")
	}
}

func TestFofaDiscoverCustomBaseURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/search/all" {
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		q := r.URL.Query()
		if q.Get("key") != "mykey" {
			t.Errorf("key = %q, want mykey", q.Get("key"))
		}
		if _, ok := q["email"]; ok {
			t.Errorf("email param should be omitted when empty, got %v", q["email"])
		}
		wantQ := base64.StdEncoding.EncodeToString([]byte(`domain="example.edu.cn"`))
		if q.Get("qbase64") != wantQ {
			t.Errorf("qbase64 = %q, want %q", q.Get("qbase64"), wantQ)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": false,
			"size":  2,
			"results": [][]any{
				{"https://a.example.edu.cn", "1.2.3.4", "443"},
				{"b.example.edu.cn", "1.2.3.5", float64(8080)},
			},
		})
	}))
	defer srv.Close()

	p := &fofaPlugin{}
	got, err := p.Discover(context.Background(), "example.edu.cn", Config{FofaURL: srv.URL + "/", FofaKey: "mykey"})
	if err != nil {
		t.Fatalf("Discover err: %v", err)
	}
	// Non-standard ports emit BOTH the bare hostname (for 80/443 probing) and host:port.
	want := []string{"a.example.edu.cn", "b.example.edu.cn", "b.example.edu.cn:8080"}
	if len(got) != len(want) {
		t.Fatalf("unexpected hosts: %v (want %v)", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("unexpected hosts: %v (want %v)", got, want)
		}
	}
}

func TestFofaPaginationAndPortAttribution(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		size := 0
		_, _ = fmt.Sscanf(page, "%d", &size)
		switch size {
		case 1:
			// 500 results on page 1
			rows := make([][]any, 0, 500)
			for i := 0; i < 500; i++ {
				rows = append(rows, []any{fmt.Sprintf("h%d.example.edu.cn", i), "1.2.3.4", float64(443)})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "size": 501, "results": rows})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": false, "size": 501,
				"results": [][]any{{"extra.example.edu.cn:9000", "1.2.3.9", float64(9000)}},
			})
		default:
			t.Errorf("unexpected page %s", page)
		}
	}))
	defer srv.Close()
	dr := (&Manager{plugins: []SourcePlugin{&fofaPlugin{}}}).DiscoverDetailed(context.Background(), "example.edu.cn", Config{
		FofaURL: srv.URL, FofaKey: "k", FofaMaxPages: 6, PassiveTimeoutSec: 10,
	})
	foundBare, foundExtra, foundPort := false, false, false
	for _, h := range dr.Hosts {
		if h == "h499.example.edu.cn" {
			foundBare = true
		}
		if h == "extra.example.edu.cn" {
			foundExtra = true
			srcs := strings.Join(dr.HostSources[h], ",")
			if !strings.Contains(srcs, "FOFA") {
				t.Fatalf("extra.example.edu.cn sources = %q, want FOFA", srcs)
			}
		}
	}
	for _, hp := range dr.PortHosts {
		if hp == "extra.example.edu.cn:9000" {
			foundPort = true
		}
	}
	if !foundBare || !foundExtra || !foundPort {
		t.Fatalf("pagination/attribution missing: bare=%v extraBare=%v port=%v", foundBare, foundExtra, foundPort)
	}
}

func TestFofaPartialResultsSurvivePageError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("page") == "1" {
			rows := make([][]any, 500)
			for i := range rows {
				rows[i] = []any{fmt.Sprintf("p1-%d.example.edu.cn", i), "1.1.1.1", float64(80)}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"error": false, "size": 900, "results": rows})
			return
		}
		// Page 2 upstream error (non-JSON / HTTP 502)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("upstream unavailable"))
	}))
	defer srv.Close()
	dr := (&Manager{plugins: []SourcePlugin{&fofaPlugin{}}}).DiscoverDetailed(context.Background(), "example.edu.cn", Config{
		FofaURL: srv.URL, FofaKey: "k", FofaMaxPages: 3, PassiveTimeoutSec: 15,
	})
	count := 0
	for _, res := range dr.Results {
		if res.Name == "FOFA" {
			count = res.Count
			if res.Error != "" || res.Partial {
				t.Fatalf("partial pages kept cleanly should not report failure: %+v", res)
			}
		}
	}
	if count != 500 {
		t.Fatalf("expected 500 partial FOFA hosts kept, got %d", count)
	}
}

func TestDiscoverDetailedOTXKeyGatingAndLegacyOptIn(t *testing.T) {
	otx := &alienVaultPlugin{}
	if otx.Enabled(Config{}) {
		t.Fatal("OTX must be disabled without OTXKey")
	}
	if !otx.Enabled(Config{OTXKey: "secret"}) {
		t.Fatal("OTX must be enabled when OTXKey is set")
	}
	ht := &hackerTargetPlugin{}
	an := &anubisPlugin{}
	if ht.Enabled(Config{}) || an.Enabled(Config{}) {
		t.Fatal("legacy passive sources must be opt-in by default")
	}
	if !ht.Enabled(Config{EnableLegacyPassive: true}) || !an.Enabled(Config{EnableLegacyPassive: true}) {
		t.Fatal("legacy passive sources must enable when EnableLegacyPassive=true")
	}
}

func TestSanitizeErrReasonMasksSecrets(t *testing.T) {
	err := errors.New("Get https://fofa.icu/api/v1/search/all?key=supersecretkey123: context deadline exceeded")
	got := sanitizeErrReason(err, Config{FofaKey: "supersecretkey123"})
	if strings.Contains(got, "supersecretkey123") {
		t.Fatalf("secret leaked in error reason: %q", got)
	}
}

func TestTestFofa(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/info/my" || r.URL.Query().Get("key") != "good" {
			_ = json.NewEncoder(w).Encode(map[string]any{"error": true, "errmsg": "[-700] 账号无效"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": false, "email": "demo@example.com", "username": "vip", "isvip": true,
			"vip_level": 1, "remain_api_query": 100000, "expiration": "2027-10-01",
		})
	}))
	defer srv.Close()

	info, err := TestFofa(context.Background(), srv.URL, "good")
	if err != nil {
		t.Fatalf("TestFofa err: %v", err)
	}
	if !info.IsVIP || info.Username != "vip" || info.RemainAPIQuery != 100000 {
		t.Fatalf("unexpected info: %+v", info)
	}
	if _, err := TestFofa(context.Background(), srv.URL, "bad"); err == nil {
		t.Fatal("expected error for bad key")
	}
}
