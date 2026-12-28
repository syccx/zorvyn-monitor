package store

import (
	"fmt"
	"strings"
	"zorvyn-monitor/internal/model"
)

var (
	edgeClassifier      func(*model.Asset)
	edgeBatchClassifier func([]model.Asset)
)

func SetEdgeClassifier(fn func(*model.Asset)) {
	edgeClassifier = fn
}

func SetEdgeBatchClassifier(fn func([]model.Asset)) {
	edgeBatchClassifier = fn
}

// UpdateAssetManualCategory persists manual classification and immediately refreshes tier/category/score.
// manualTier: "" (auto), "core", "edge"; manualCategory: "" (auto) or one of the supported edge categories.
func (s *Store) UpdateAssetManualCategory(id int64, manualTier, manualCategory string) (*model.Asset, error) {
	a, err := s.GetAssetByID(id)
	if err != nil {
		return nil, err
	}
	a.ManualTier = manualTier
	a.ManualCategory = manualCategory

	all, err := s.GetAssetsByTarget(a.TargetID)
	if err == nil {
		found := false
		for i := range all {
			if all[i].ID == id {
				all[i].ManualTier = manualTier
				all[i].ManualCategory = manualCategory
				found = true
				break
			}
		}
		if !found {
			all = append(all, *a)
		}
		applyBatchClassifier(all)
		for i := range all {
			if all[i].ID == id {
				*a = all[i]
				break
			}
		}
	} else {
		applySingleClassifier(a)
	}
	_, err = s.wdb.Exec(`UPDATE assets SET manual_tier = ?, manual_category = ?, asset_tier = ?, edge_category = ?, edge_score = ?, edge_reason = ?, service_state = ?, effective_online = ? WHERE id = ?`,
		a.ManualTier, a.ManualCategory, a.AssetTier, a.EdgeCategory, a.EdgeScore, a.EdgeReason, a.ServiceState, boolToInt(a.EffectiveOnline), a.ID)
	if err != nil {
		return nil, err
	}
	return a, nil
}

// BatchIgnoreSimilar marks all assets sharing a specific field value as ignored (field whitelist enforced).
// matchMode: "exact" (field = value), "prefix" (field LIKE value%), "contains" (field LIKE %value%).
func (s *Store) BatchIgnoreSimilar(targetID int64, field, value, matchMode string, excludeIgnored bool) (int64, error) {
	allowed := map[string]string{
		"title":         "title",
		"cname":         "cname",
		"tech_stack":    "tech_stack",
		"service_state": "service_state",
		"edge_category": "edge_category",
		"gateway_host":  "gateway_host",
		"ips":           "ips",
	}
	col, ok := allowed[field]
	if !ok {
		return 0, fmt.Errorf("不支持的批量忽略字段: %s", field)
	}
	if strings.TrimSpace(value) == "" {
		return 0, fmt.Errorf("匹配值不能为空")
	}
	cond := col + " = ?"
	args := []any{value}
	switch matchMode {
	case "prefix":
		cond = col + ` LIKE ? ESCAPE '\'`
		args = []any{escapeLike(value) + "%"}
	case "contains":
		cond = col + ` LIKE ? ESCAPE '\'`
		args = []any{"%" + escapeLike(value) + "%"}
	}
	if targetID > 0 {
		cond += ` AND target_id = ?`
		args = append(args, targetID)
	}
	if excludeIgnored {
		cond += ` AND ignored = 0`
	}
	res, err := s.wdb.Exec(`UPDATE assets SET ignored = 1, effective_online = 0 WHERE `+cond, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReclassifyAll re-evaluates every stored asset with the current classification rules without network probes.
func (s *Store) ReclassifyAll() (int, error) {
	list, err := s.GetAssetsByTarget(0)
	if err != nil {
		return 0, err
	}
	for i := range list {
		list[i].Title = CleanStoredTitleSafe(list[i].Title)
		if !list[i].Online {
			list[i].ProxyDefault = false
		}
	}
	applyBatchClassifier(list)
	tx, err := s.wdb.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare(`UPDATE assets SET title = ?, asset_tier = ?, edge_category = ?, edge_score = ?, edge_reason = ?, service_state = ?, risk_tags = ?, is_external_vpn = ?, gateway_host = ?, effective_online = ?, proxy_default = ? WHERE id = ?`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	for i := range list {
		a := &list[i]
		if _, err := stmt.Exec(a.Title, a.AssetTier, a.EdgeCategory, a.EdgeScore, a.EdgeReason, a.ServiceState, a.RiskTags, boolToInt(a.IsExternalVPN), a.GatewayHost, boolToInt(a.EffectiveOnline), boolToInt(a.ProxyDefault), a.ID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(list), nil
}

var titleSanitizer func(string) string

func SetTitleSanitizer(fn func(string) string) {
	titleSanitizer = fn
}

func CleanStoredTitleSafe(t string) string {
	if titleSanitizer != nil {
		return titleSanitizer(t)
	}
	return t
}

// SanitizeStoredTitles cleans legacy byte-truncated or entity-containing titles.
func (s *Store) SanitizeStoredTitles(fn func(string) string) (int, error) {
	if fn == nil {
		return 0, nil
	}
	list, err := s.GetAssetsByTarget(0)
	if err != nil {
		return 0, err
	}
	updated := 0
	for _, a := range list {
		c := fn(a.Title)
		if c != a.Title {
			if _, err := s.wdb.Exec(`UPDATE assets SET title = ? WHERE id = ?`, c, a.ID); err != nil {
				return updated, err
			}
			updated++
		}
	}
	return updated, nil
}

func applyBatchClassifier(list []model.Asset) {
	if edgeBatchClassifier != nil {
		edgeBatchClassifier(list)
		for i := range list {
			enforceAssetOnlineInvariant(&list[i])
		}
		return
	}
	for i := range list {
		applySingleClassifier(&list[i])
	}
}

func applySingleClassifier(a *model.Asset) {
	if edgeClassifier != nil {
		edgeClassifier(a)
	}
	enforceAssetOnlineInvariant(a)
}

// enforceAssetOnlineInvariant is the non-negotiable storage-level floor independent of
// hook registration order or caller: offline and wildcard rows can NEVER be effective_online,
// and VPN-external / ignored rows are excluded from effective online counts.
func enforceAssetOnlineInvariant(a *model.Asset) {
	if a.WildcardZone != "" || a.ServiceState == model.ServiceStateWildcard {
		a.ServiceState = model.ServiceStateWildcard
		a.EffectiveOnline = false
		a.IsExternalVPN = false
		return
	}
	if !a.Online || a.ServiceState == model.ServiceStateOffline || a.Ignored || a.IsExternalVPN {
		a.EffectiveOnline = false
	}
}
