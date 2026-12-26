package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestPluginsCatalogAndOverridePersistence(t *testing.T) {
	st, ts := newTestAPIServer(t)

	resp, err := http.Get(ts.URL + "/api/plugins")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET /api/plugins status = %d", resp.StatusCode)
	}
	var items []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&items); err != nil {
		t.Fatal(err)
	}
	seenNative := false
	for _, it := range items {
		if it["name"] == "HackerTarget-API" {
			seenNative = true
			if it["enabled"] != true {
				t.Fatalf("HackerTarget-API should be enabled by default: %+v", it)
			}
		}
		for k := range it {
			if strings.Contains(k, "fofa_key") && k != "needs_key" {
				t.Fatalf("catalog must never return key material fields: %+v", it)
			}
		}
	}
	if !seenNative {
		t.Fatal("catalog missing HackerTarget-API")
	}

	body := `{"plugin_overrides":{"IP138":false,"Anubis":true}}`
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/settings", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	putResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != 200 {
		t.Fatalf("PUT /api/settings status = %d", putResp.StatusCode)
	}
	got := st.GetPluginConfig().PluginOverrides
	if got["IP138"] != false || got["Anubis"] != true {
		t.Fatalf("plugin_overrides not persisted: %+v", got)
	}

	// Partial PUT from a form that omits plugin_overrides preserves saved overrides.
	req2, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/settings", bytes.NewBufferString(`{"passive_timeout_sec":25}`))
	req2.Header.Set("Content-Type", "application/json")
	putResp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	putResp2.Body.Close()
	if got2 := st.GetPluginConfig().PluginOverrides; got2["Anubis"] != true || len(got2) != 2 {
		t.Fatalf("omitted plugin_overrides should be preserved: %+v", got2)
	}
}
