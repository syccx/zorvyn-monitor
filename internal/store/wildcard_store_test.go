package store

import (
	"path/filepath"
	"testing"
	"time"

	"zorvyn-monitor/internal/model"
)

// TestWildcardPlaceholderNeverStored verifies that:
//   - a NEW wildcard placeholder never enters the asset ledger;
//   - an EXISTING asset that matches a wildcard zone is never deleted: it is
//     muted (ignored=1) and marked service_state='wildcard', keeping its
//     historical events and IP intact.
func TestWildcardPlaceholderNeverStored(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "wildcard.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(target); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}

	// Round 1: the host was previously recorded as a normal asset.
	first := []model.Asset{
		{TargetID: target.ID, Host: "a.tsgvpn2.example.edu.cn", Scheme: "https", Online: true, StatusCode: 404, IPs: "203.0.96.25"},
	}
	if err := st.SaveScanBatch(target.ID, first, []model.AssetEvent{{
		TargetID: target.ID, Host: "a.tsgvpn2.example.edu.cn", EventType: model.EventNewAsset,
		Severity: "info", Summary: "发现新资产 a.tsgvpn2.example.edu.cn", CreatedAt: time.Now(),
	}}, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch(round1): %v", err)
	}

	// Round 2: the host matches a wildcard zone; another one is brand new.
	second := []model.Asset{
		{TargetID: target.ID, Host: "a.tsgvpn2.example.edu.cn", WildcardZone: "tsgvpn2.example.edu.cn"},
		{TargetID: target.ID, Host: "brandnew.tsgvpn2.example.edu.cn", WildcardZone: "tsgvpn2.example.edu.cn"},
		{TargetID: target.ID, Host: "real.example.edu.cn", Scheme: "https", Online: true, StatusCode: 200, IPs: "10.0.0.9"},
	}
	if err := st.SaveScanBatch(target.ID, second, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch(round2): %v", err)
	}

	list, err := st.GetAssetsByTarget(target.ID)
	if err != nil {
		t.Fatalf("GetAssetsByTarget: %v", err)
	}
	byHost := map[string]model.Asset{}
	for _, a := range list {
		byHost[a.Host] = a
	}
	known, ok := byHost["a.tsgvpn2.example.edu.cn"]
	if !ok {
		t.Fatalf("existing asset must NOT be deleted just because it matches a wildcard zone")
	}
	if known.ServiceState != model.ServiceStateWildcard {
		t.Fatalf("existing wildcard asset should be marked wildcard, got state=%q", known.ServiceState)
	}
	if known.Ignored {
		t.Fatalf("system must not touch the user's 'ignored' flag for wildcard matching")
	}
	if known.IPs != "203.0.96.25" {
		t.Fatalf("existing row's IP must not be wiped, got %q", known.IPs)
	}
	if _, ok := byHost["brandnew.tsgvpn2.example.edu.cn"]; ok {
		t.Fatalf("brand-new wildcard placeholder must not be inserted into the ledger")
	}
	if _, ok := byHost["real.example.edu.cn"]; !ok {
		t.Fatalf("real asset must stay in the ledger, got %+v", list)
	}

	events, err := st.ListEventsByHost(target.ID, "a.tsgvpn2.example.edu.cn")
	if err != nil {
		t.Fatalf("ListEventsByHost: %v", err)
	}
	if len(events) == 0 {
		t.Fatalf("historical events of a muted wildcard asset must be preserved")
	}
}

// TestStarredWildcardAssetIsPreserved verifies that a wildcard placeholder that
// the user starred or annotated is never deleted by the automatic cleanup.
func TestStarredWildcardAssetIsPreserved(t *testing.T) {
	st, err := New(filepath.Join(t.TempDir(), "wildcard_starred.db"))
	if err != nil {
		t.Fatalf("store.New: %v", err)
	}
	defer st.Close()

	target := &model.Target{Name: "t", RootDomain: "example.edu.cn", Enabled: true, IntervalHours: 24}
	if err := st.CreateTarget(target); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	seed := []model.Asset{
		{TargetID: target.ID, Host: "www.tsgvpn2.example.edu.cn", Scheme: "https", Online: true, StatusCode: 401, IPs: "203.0.96.25"},
	}
	if err := st.SaveScanBatch(target.ID, seed, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch(seed): %v", err)
	}
	// Annotations are written through the dedicated user-action endpoints, not the scan upsert.
	rows, err := st.GetAssetsByTarget(target.ID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("expected 1 seeded asset, got %d err=%v", len(rows), err)
	}
	if _, err := st.ToggleAssetStar(rows[0].ID); err != nil {
		t.Fatalf("ToggleAssetStar: %v", err)
	}
	if err := st.UpdateAssetNotes(rows[0].ID, "需人工复核"); err != nil {
		t.Fatalf("UpdateAssetNotes: %v", err)
	}

	next := []model.Asset{
		{TargetID: target.ID, Host: "www.tsgvpn2.example.edu.cn", WildcardZone: "tsgvpn2.example.edu.cn"},
	}
	if err := st.SaveScanBatch(target.ID, next, nil, time.Now()); err != nil {
		t.Fatalf("SaveScanBatch(next): %v", err)
	}

	list, err := st.GetAssetsByTarget(target.ID)
	if err != nil {
		t.Fatalf("GetAssetsByTarget: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("starred wildcard asset must not be deleted, got %d rows", len(list))
	}
	row := list[0]
	if !row.Starred || row.Notes != "需人工复核" {
		t.Fatalf("annotations must be preserved, got starred=%v notes=%q", row.Starred, row.Notes)
	}
	if row.ServiceState != model.ServiceStateWildcard {
		t.Fatalf("expected service_state=wildcard, got state=%q", row.ServiceState)
	}
}
