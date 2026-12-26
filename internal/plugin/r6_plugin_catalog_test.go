package plugin

import "testing"

func TestPluginCatalogAndOverrides(t *testing.T) {
	m := NewManager()
	cat := m.Catalog(Config{})
	if len(cat) < 18 {
		t.Fatalf("expected full catalog (>=18 sources), got %d", len(cat))
	}
	byName := map[string]CatalogItem{}
	for _, it := range cat {
		byName[it.Name] = it
	}
	if it, ok := byName["HackerTarget-API"]; !ok || !it.Enabled || it.Group != "free" {
		t.Fatalf("HackerTarget-API must be in catalog, enabled, group=free: %+v", it)
	}
	if _, ok := byName["TH-C"]; !ok {
		t.Fatal("TH-C missing from catalog")
	}
	if _, ok := byName["ShodanCT"]; !ok {
		t.Fatal("ShodanCT missing from catalog")
	}
	if it := byName["crt.sh"]; it.Enabled || it.DefaultOn || it.Group != "legacy" {
		t.Fatalf("crt.sh must be legacy-group and default-off in empty Config: %+v", it)
	}

	// Explicit override disables a default-on source and enables a legacy source independently of EnableLegacyPassive.
	cfg := Config{
		PluginOverrides: map[string]bool{
			"RapidDNS": false,
			"Anubis":   true,
		},
	}
	for _, p := range m.plugins {
		switch p.Name() {
		case "RapidDNS":
			if pluginActive(p, cfg) {
				t.Fatal("RapidDNS override=false must disable it")
			}
		case "Anubis":
			if !pluginActive(p, cfg) {
				t.Fatal("Anubis override=true must enable it even with EnableLegacyPassive=false")
			}
		case "crt.sh":
			if pluginActive(p, cfg) {
				t.Fatal("crt.sh without override must keep built-in default")
			}
		}
	}
	cat2 := m.Catalog(cfg)
	for _, it := range cat2 {
		if it.Name == "RapidDNS" && (it.Enabled || !it.Overridden) {
			t.Fatalf("catalog must reflect override for RapidDNS: %+v", it)
		}
		if it.Name == "FOFA" && it.KeyConfigured {
			t.Fatal("FOFA key_configured must be false when no key set")
		}
	}
}
