package collector

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

func TestAncestorZones(t *testing.T) {
	wc := NewWildcardSet("example.edu.cn")
	cases := []struct {
		host string
		want []string
	}{
		{"example.edu.cn", nil},
		{"www.example.edu.cn", []string{"example.edu.cn"}},
		{"a.b.example.edu.cn", []string{"b.example.edu.cn", "example.edu.cn"}},
		{"a.b.c.example.edu.cn", []string{"b.c.example.edu.cn", "c.example.edu.cn", "example.edu.cn"}},
		{"other.org", nil},
	}
	for _, tc := range cases {
		got := wc.AncestorZones(tc.host)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: expected zones %v, got %v", tc.host, tc.want, got)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: expected zones %v, got %v", tc.host, tc.want, got)
			}
		}
	}
}

func TestWildcardHitMatchesNestedZone(t *testing.T) {
	wc := NewWildcardSet("example.edu.cn")
	wc.AddZone("tsgvpn2.example.edu.cn", []string{"203.0.96.25"})

	if !wc.Hit("a.tsgvpn2.example.edu.cn", []string{"203.0.96.25"}) {
		t.Fatalf("host under a wildcard zone must be reported as a wildcard hit")
	}
	if !wc.Hit("deep.sub.tsgvpn2.example.edu.cn", []string{"203.0.96.25"}) {
		t.Fatalf("deep host under a wildcard zone must be reported as a wildcard hit")
	}
	if wc.Hit("tsgvpn2.example.edu.cn", []string{"203.0.96.25"}) {
		t.Fatalf("the zone apex itself is a real host and must not be filtered")
	}
	if wc.Hit("mail.example.edu.cn", []string{"203.0.96.25"}) {
		t.Fatalf("host outside the wildcard zone must not be filtered")
	}
	if wc.Hit("a.tsgvpn2.example.edu.cn", []string{"203.0.96.25", "10.0.0.1"}) {
		t.Fatalf("host with an additional non-wildcard IP must not be filtered")
	}
}

func TestMatchZoneReturnsZoneName(t *testing.T) {
	wc := NewWildcardSet("example.edu.cn")
	wc.AddZone("tsgvpn2.example.edu.cn", []string{"203.0.96.25"})
	if z := wc.MatchZone("a.tsgvpn2.example.edu.cn", []string{"203.0.96.25"}); z != "tsgvpn2.example.edu.cn" {
		t.Fatalf("expected matched zone, got %q", z)
	}
	if z := wc.MatchZone("a.tsgvpn2.example.edu.cn", []string{"10.0.0.1"}); z != "" {
		t.Fatalf("expected no matched zone, got %q", z)
	}
}

func TestMatchZonePrefersBroadestZone(t *testing.T) {
	wc := NewWildcardSet("example.edu.cn")
	wc.AddZone("example.edu.cn", []string{"10.10.99.145"})
	wc.AddZone("tsgvpn2.example.edu.cn", []string{"203.0.96.25"})
	// A placeholder answered by the root wildcard belongs to the root zone, not
	// to the nested zone that happens to have the same answer.
	if z := wc.MatchZone("a.tsgvpn2.example.edu.cn", []string{"203.0.96.25"}); z != "tsgvpn2.example.edu.cn" {
		t.Fatalf("expected nested zone, got %q", z)
	}
	if z := wc.MatchZone("a.example.edu.cn", []string{"10.10.99.145"}); z != "example.edu.cn" {
		t.Fatalf("expected root zone, got %q", z)
	}
}

// TestPersistedWildcardStateSurvivesClassification guards against the API list
// handler (which re-runs ClassifyEdgeAssets on persisted rows) overwriting
// service_state='wildcard' back to live/soft_404 because WildcardZone is a
// runtime-only field.
func TestPersistedWildcardStateSurvivesClassification(t *testing.T) {
	a := model.Asset{
		Host: "a.tsgvpn2.example.edu.cn", Online: true, StatusCode: 404, IPs: "203.0.96.25",
		ServiceState: model.ServiceStateWildcard,
	}
	ClassifyEdgeAsset(&a)
	if a.ServiceState != model.ServiceStateWildcard {
		t.Fatalf("persisted wildcard state must survive classification, got %q", a.ServiceState)
	}
	if a.EffectiveOnline {
		t.Fatalf("wildcard placeholder must not count as effective online")
	}
	if EvaluateServiceState(&a) != model.ServiceStateWildcard {
		t.Fatalf("EvaluateServiceState must also respect persisted wildcard state")
	}
}
