package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestExtractSensitiveSecretsAndJSClues(t *testing.T) {
	allowLoopbackForTest = true
	defer func() { allowLoopbackForTest = false }()

	// Placeholder passwords must NOT trigger secret_leak; real AK/webhook/JDBC must trigger and be masked.
	sample := `
		const pwd = "password";
		const demo = "123456";
		const ak = "LTAI5t9XyZ1234567890AbCd";
		const hook = "https://oapi.dingtalk.com/robot/send?access_token=abcdef1234567890";
		const db = "jdbc:mysql://10.10.1.5:3306/campus_db";
	`
	secs := ExtractSensitiveSecrets(sample)
	if len(secs) < 3 {
		t.Fatalf("expected >=3 masked secrets, got %+v", secs)
	}
	joined := strings.Join(secs, "\n")
	if strings.Contains(joined, "LTAI5t9XyZ1234567890AbCd") {
		t.Fatalf("expected Aliyun AK to be masked, got %s", joined)
	}
	if !strings.Contains(joined, "AliyunAK:") || !strings.Contains(joined, "Webhook:") || !strings.Contains(joined, "JDBC:") {
		t.Fatalf("missing expected secret categories: %s", joined)
	}

	// End-to-end ExtractDeepJSClues against httptest server (fetches app.js, skips jquery.min.js).
	jqueryFetched := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><script src="/static/jquery.min.js"></script><script src="/static/app.1234.js"></script></head><body>ok</body></html>`))
		case "/static/jquery.min.js":
			jqueryFetched = true
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`// vendor`))
		case "/static/app.1234.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`
				const api = "/api/v1/admin/export";
				const oss = "campus-files.oss-cn-hangzhou.aliyuncs.com";
				const internal = "http://192.168.10.22:8080/internal";
				const hidden = "https://dev-oa.demo.edu.cn/login";
				const ak = "LTAI5t9XyZ1234567890AbCd";
				//# sourceMappingURL=app.1234.js.map
			`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	c := New(2)
	res, err := c.ExtractDeepJSClues(context.Background(), model.Asset{Host: u.Host, Scheme: "http"}, "demo.edu.cn")
	if err != nil {
		t.Fatalf("ExtractDeepJSClues: %v", err)
	}
	if jqueryFetched {
		t.Fatalf("vendor jquery.min.js should have been skipped")
	}
	if len(res.Secrets) == 0 || len(res.APIs) == 0 || len(res.Buckets) == 0 || len(res.SourceMaps) == 0 || len(res.Subdomains) == 0 || len(res.IntranetURLs) == 0 {
		t.Fatalf("expected all clue categories extracted, got %+v", res)
	}
}

func TestFilterHoneypotPortPairs(t *testing.T) {
	var pairs []extraPortPair
	// Normal IP with 3 open ports
	for _, p := range []string{"8080", "8443", "9000"} {
		pairs = append(pairs, extraPortPair{ip: "1.2.3.4", port: p})
	}
	// Honeypot IP with 14 open ports
	for _, p := range []string{"8080", "8443", "8000", "8888", "9000", "8081", "8088", "8848", "9090", "9443", "8001", "8090", "7001", "9080"} {
		pairs = append(pairs, extraPortPair{ip: "5.6.7.8", port: p})
	}
	kept, suspect := filterHoneypotPortPairs(pairs, 30, 12)
	if !suspect["5.6.7.8"] || suspect["1.2.3.4"] {
		t.Fatalf("expected 5.6.7.8 flagged as honeypot only, got %+v", suspect)
	}
	if len(kept) != 3 {
		t.Fatalf("expected 3 pairs kept for normal IP, got %d", len(kept))
	}
}

func TestSemanticDOMHashAndTextDigest(t *testing.T) {
	htmlA := `<html><body><!-- build 111 --><input type="hidden" name="_csrf" value="aaa"><script>var t=111;</script><h1>教务系统</h1><a href="/login">统一登录</a></body></html>`
	htmlB := `<html><body><!-- build 222 --><input type="hidden" name="_csrf" value="bbb"><script>var t=222;</script><h1>教务系统</h1><a href="/login">统一登录</a></body></html>`
	if computeDOMHash(htmlA) != computeDOMHash(htmlB) {
		t.Fatalf("volatile comment/script/hidden input should not change semantic DOMHash")
	}
	digest := ExtractPageTextDigest(htmlA)
	if !strings.Contains(digest, "教务系统") || !strings.Contains(digest, "统一登录") {
		t.Fatalf("unexpected text digest: %q", digest)
	}
}
