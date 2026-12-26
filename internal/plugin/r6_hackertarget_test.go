package plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestR6ParseHackerTargetHostsearch(t *testing.T) {
	root := "example.edu.cn"
	body := "www.example.edu.cn,1.2.3.4\nmail.example.edu.cn,1.2.3.5\n*.wildcard.example.edu.cn,6.7.8.9\nout.other.edu.cn,9.9.9.9\nBAD LABEL.example.edu.cn,1.1.1.1\nwww.example.edu.cn,1.2.3.4\n\n"
	got := parseHackerTargetHostsearch(root, []byte(body))
	if len(got) != 2 || got[0] != "mail.example.edu.cn" || got[1] != "www.example.edu.cn" {
		t.Fatalf("unexpected parsed hosts: %v", got)
	}
	if out := parseHackerTargetHostsearch(root, []byte("API count exceeded - Increase Quota with Membership")); out != nil {
		t.Fatalf("quota response must yield nil, got %v", out)
	}
	if out := parseHackerTargetHostsearch(root, []byte("error check your search parameter")); out != nil {
		t.Fatalf("error response must yield nil, got %v", out)
	}
}

func TestR6HackerTargetNativePluginEndToEndAndLegacyOptIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("oa.example.edu.cn,1.2.3.4\ncas.example.edu.cn,1.2.3.5\n"))
	}))
	defer srv.Close()
	oldBase := hackerTargetBaseURL
	oldGate := htNativeGate
	hackerTargetBaseURL = srv.URL
	htNativeGate = newRateGate(1, 0)
	defer func() { hackerTargetBaseURL = oldBase; htNativeGate = oldGate }()

	p := &hackerTargetNativePlugin{}
	if !p.Enabled(Config{}) {
		t.Fatal("native HackerTarget plugin should be enabled by default")
	}
	if p.Name() == (&hackerTargetPlugin{}).Name() {
		t.Fatalf("native plugin name must differ from legacy opt-in plugin: %s", p.Name())
	}
	hosts, err := p.Discover(context.Background(), "example.edu.cn", Config{})
	if err != nil || len(hosts) != 2 {
		t.Fatalf("expected 2 hosts, got %v err=%v", hosts, err)
	}
	// Legacy plugin must remain opt-in (unit-test contract).
	ht := &hackerTargetPlugin{}
	if ht.Enabled(Config{}) || !ht.Enabled(Config{EnableLegacyPassive: true}) {
		t.Fatal("legacy hackerTargetPlugin opt-in contract broken")
	}
}
