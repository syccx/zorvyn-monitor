package collector

import (
	"strings"
	"testing"
)

func TestExtractPageCluesAndTakeoverRules(t *testing.T) {
	body := `
	<script>
		fetch("/api/admin/users");
		const up = "/v1/upload/avatar";
		const bucket = "https://campus-files.oss-cn-beijing.aliyuncs.com/a.png";
		//# sourceMappingURL=app.bundle.js.map
	</script>
	<a href="/api/admin/users">dup</a>
	<img src="/api/logo.png"/>
	`
	clues := ExtractPageClues(body)
	for _, want := range []string{"api: /api/admin/users", "api: /v1/upload/avatar", "bucket: campus-files.oss-cn-beijing.aliyuncs.com", "map: app.bundle.js.map"} {
		if !strings.Contains(clues, want) {
			t.Errorf("missing clue %q in:\n%s", want, clues)
		}
	}
	if strings.Contains(clues, "logo.png") {
		t.Errorf("image path should be excluded from clues: %s", clues)
	}
	if strings.Count(clues, "/api/admin/users") != 1 {
		t.Errorf("duplicate clue not deduplicated: %s", clues)
	}

	got := CheckDanglingCNAME("foo.cname.vercel-dns.com", true, 404, "DEPLOYMENT NOT FOUND")
	if !strings.Contains(got, "Vercel") || !strings.Contains(got, "疑似未认领资源") {
		t.Fatalf("expected Vercel takeover match, got %q", got)
	}
}
