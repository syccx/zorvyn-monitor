package diff

import (
	"testing"

	"zorvyn-monitor/internal/model"
)

// TestWildcardPlaceholderProducesNoEvents verifies that hosts answered by a
// wildcard DNS zone never produce change events: they are one gateway replying
// for arbitrary names, not real assets of the monitored target.
func TestWildcardPlaceholderProducesNoEvents(t *testing.T) {
	targetID := int64(1)
	prev := []model.Asset{
		{TargetID: targetID, Host: "a.tsgvpn2.example.edu.cn", Online: true, StatusCode: 404, IPs: "203.0.96.25"},
	}
	curr := []model.Asset{
		{TargetID: targetID, Host: "a.tsgvpn2.example.edu.cn", Online: false, WildcardZone: "tsgvpn2.example.edu.cn"},
		{TargetID: targetID, Host: "b.tsgvpn2.example.edu.cn", Online: false, WildcardZone: "tsgvpn2.example.edu.cn"},
	}
	events := Compare(targetID, prev, curr)
	if len(events) != 0 {
		for _, ev := range events {
			t.Fatalf("wildcard placeholder must not emit events, got %+v", ev)
		}
	}
}
