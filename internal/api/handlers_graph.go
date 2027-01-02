package api

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"zorvyn-monitor/internal/model"
)

type graphNode struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Category   string         `json:"category"` // target | edge | web | ip | watchlist
	Value      string         `json:"value,omitempty"`
	SymbolSize int            `json:"symbolSize"`
	AssetID    int64          `json:"asset_id,omitempty"`
	Meta       map[string]any `json:"meta,omitempty"`
}

type graphLink struct {
	Source   string `json:"source"`
	Target   string `json:"target"`
	Relation string `json:"relation"`
}

type graphTreeNode struct {
	Name     string          `json:"name"`
	Category string          `json:"category"`
	Value    string          `json:"value,omitempty"`
	AssetID  int64           `json:"asset_id,omitempty"`
	Children []graphTreeNode `json:"children,omitempty"`
}

type graphResponse struct {
	RootID    string         `json:"root_id"`
	RootLabel string         `json:"root_label"`
	Truncated bool           `json:"truncated"`
	Stats     map[string]int `json:"stats"`
	Nodes     []graphNode    `json:"nodes"`
	Links     []graphLink    `json:"links"`
	Tree      graphTreeNode  `json:"tree"`
}

func splitCleanIPs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, part := range strings.Split(raw, ",") {
		ip := strings.TrimSpace(part)
		if ip == "" || seen[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out
}

// handleAssetGraph returns a root-focused BFS asset relationship subgraph (force graph + attack chain tree),
// capped at <= 300 nodes so ECharts renders smoothly even for large universities.
func (s *Server) handleAssetGraph(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	targetID, _ := strconv.ParseInt(q.Get("target_id"), 10, 64)
	assetID, _ := strconv.ParseInt(q.Get("asset_id"), 10, 64)
	edgeOnly := q.Get("edge_only") == "1" || q.Get("edge_only") == "true"
	depth, _ := strconv.Atoi(q.Get("depth"))
	if depth < 1 || depth > 3 {
		depth = 2
	}
	maxNodes, _ := strconv.Atoi(q.Get("limit"))
	if maxNodes <= 0 || maxNodes > 300 {
		maxNodes = 160
	}

	var focusAsset *model.Asset
	if assetID > 0 {
		a, err := s.store.GetAssetByID(assetID)
		if err != nil {
			writeErr(w, 404, "资产不存在")
			return
		}
		focusAsset = a
		targetID = a.TargetID
	}

	if targetID <= 0 {
		targets, err := s.store.ListTargets()
		if err != nil || len(targets) == 0 {
			writeErr(w, 404, "暂无可展示的监控目标")
			return
		}
		targetID = targets[0].ID
	}

	target, err := s.store.GetTarget(targetID)
	if err != nil {
		writeErr(w, 404, "目标不存在")
		return
	}

	allAssets, err := s.store.GetAssetsByTarget(targetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// Load watchlist hits for this target so high-risk matches highlight in red.
	wlMatches, _, _, _ := s.store.ScreenWatchlist(0, targetID, true, true, "", "", false, "")
	wlByAsset := make(map[int64][]model.WatchlistMatch)
	for _, m := range wlMatches {
		wlByAsset[m.Asset.ID] = append(wlByAsset[m.Asset.ID], m)
	}

	nodeMap := make(map[string]graphNode)
	var nodes []graphNode
	var links []graphLink
	linkSeen := make(map[string]bool)
	truncated := false

	addNode := func(n graphNode) bool {
		if _, ok := nodeMap[n.ID]; ok {
			return true
		}
		if len(nodes) >= maxNodes {
			truncated = true
			return false
		}
		nodeMap[n.ID] = n
		nodes = append(nodes, n)
		return true
	}
	addLink := func(src, dst, rel string) {
		if src == "" || dst == "" || src == dst {
			return
		}
		key := src + "->" + dst + ":" + rel
		if linkSeen[key] {
			return
		}
		linkSeen[key] = true
		links = append(links, graphLink{Source: src, Target: dst, Relation: rel})
	}

	// Filter & rank assets: watchlist hits > starred > edge score > online live web.
	var candidates []model.Asset
	for _, a := range allAssets {
		if a.Ignored || !a.Online {
			continue
		}
		if focusAsset == nil && edgeOnly && a.AssetTier != "edge" && len(wlByAsset[a.ID]) == 0 {
			continue
		}
		candidates = append(candidates, a)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		wi, wj := len(wlByAsset[candidates[i].ID]), len(wlByAsset[candidates[j].ID])
		if wi != wj {
			return wi > wj
		}
		if candidates[i].Starred != candidates[j].Starred {
			return candidates[i].Starred
		}
		if candidates[i].EdgeScore != candidates[j].EdgeScore {
			return candidates[i].EdgeScore > candidates[j].EdgeScore
		}
		return candidates[i].Host < candidates[j].Host
	})

	targetNodeID := fmt.Sprintf("target:%d", target.ID)
	targetLabel := target.Name
	if targetLabel == "" {
		targetLabel = target.RootDomain
	}

	// Mode A: Rooted at a specific asset (shows School -> Asset -> IPs -> Co-hosted sibling assets + Watchlist hits).
	if focusAsset != nil {
		rootID := fmt.Sprintf("asset:%d", focusAsset.ID)
		rootCat := "web"
		if focusAsset.AssetTier == "edge" {
			rootCat = "edge"
		}
		addNode(graphNode{
			ID:         rootID,
			Name:       focusAsset.Host,
			Category:   rootCat,
			Value:      fmt.Sprintf("HTTP %d · %s", focusAsset.StatusCode, focusAsset.Title),
			SymbolSize: 32,
			AssetID:    focusAsset.ID,
			Meta: map[string]any{
				"host": focusAsset.Host, "title": focusAsset.Title, "status": focusAsset.StatusCode,
				"tech": focusAsset.TechStack, "tier": focusAsset.AssetTier, "edge_score": focusAsset.EdgeScore,
			},
		})
		if addNode(graphNode{
			ID:         targetNodeID,
			Name:       targetLabel,
			Category:   "target",
			Value:      target.RootDomain,
			SymbolSize: 28,
		}) {
			addLink(targetNodeID, rootID, "BELONGS_TO")
		}

		tree := graphTreeNode{
			Name:     focusAsset.Host,
			Category: rootCat,
			Value:    fmt.Sprintf("HTTP %d", focusAsset.StatusCode),
			AssetID:  focusAsset.ID,
		}

		// Attach watchlist hits
		hitCount := 0
		for _, m := range wlByAsset[focusAsset.ID] {
			wlID := fmt.Sprintf("wl:%d:%d", m.RuleID, focusAsset.ID)
			if addNode(graphNode{
				ID:         wlID,
				Name:       m.RuleName,
				Category:   "watchlist",
				Value:      strings.ToUpper(m.Severity) + " · " + m.Evidence,
				SymbolSize: 22,
			}) {
				addLink(rootID, wlID, "WATCHLIST_HIT")
				tree.Children = append(tree.Children, graphTreeNode{
					Name: m.RuleName, Category: "watchlist", Value: m.Severity,
				})
				hitCount++
			}
		}

		// Attach IPs and co-hosted sibling assets on those IPs
		focusIPs := splitCleanIPs(focusAsset.IPs)
		ipSet := make(map[string]bool, len(focusIPs))
		for _, ip := range focusIPs {
			ipSet[ip] = true
		}
		siblingByIP := make(map[string][]model.Asset)
		if depth >= 2 && len(ipSet) > 0 {
			for _, a := range candidates {
				if a.ID == focusAsset.ID {
					continue
				}
				for _, ip := range splitCleanIPs(a.IPs) {
					if ipSet[ip] {
						siblingByIP[ip] = append(siblingByIP[ip], a)
					}
				}
			}
		}

		edgeCount := 0
		if focusAsset.AssetTier == "edge" {
			edgeCount++
		}
		for _, ip := range focusIPs {
			ipID := "ip:" + ip
			sibs := siblingByIP[ip]
			if !addNode(graphNode{
				ID:         ipID,
				Name:       ip,
				Category:   "ip",
				Value:      fmt.Sprintf("同 IP 关联 %d 个站点", len(sibs)+1),
				SymbolSize: min(30, 18+len(sibs)),
			}) {
				break
			}
			addLink(rootID, ipID, "RESOLVES_TO")
			ipTree := graphTreeNode{Name: ip, Category: "ip", Value: fmt.Sprintf("%d 旁站", len(sibs))}
			for idx, sib := range sibs {
				if idx >= 20 {
					truncated = true
					break
				}
				sCat := "web"
				if sib.AssetTier == "edge" {
					sCat = "edge"
					edgeCount++
				}
				sID := fmt.Sprintf("asset:%d", sib.ID)
				if !addNode(graphNode{
					ID:         sID,
					Name:       sib.Host,
					Category:   sCat,
					Value:      fmt.Sprintf("HTTP %d · %s", sib.StatusCode, sib.Title),
					SymbolSize: 16,
					AssetID:    sib.ID,
					Meta: map[string]any{
						"host": sib.Host, "title": sib.Title, "status": sib.StatusCode,
						"tech": sib.TechStack, "tier": sib.AssetTier, "edge_score": sib.EdgeScore,
					},
				}) {
					break
				}
				addLink(ipID, sID, "CO_HOSTED")
				ipTree.Children = append(ipTree.Children, graphTreeNode{
					Name: sib.Host, Category: sCat, Value: sib.Title, AssetID: sib.ID,
				})
			}
			tree.Children = append(tree.Children, ipTree)
		}

		writeJSON(w, 200, graphResponse{
			RootID:    rootID,
			RootLabel: focusAsset.Host,
			Truncated: truncated,
			Stats: map[string]int{
				"assets":         len(candidates),
				"ips":            len(focusIPs),
				"edge":           edgeCount,
				"watchlist_hits": hitCount,
			},
			Nodes: nodes,
			Links: links,
			Tree:  tree,
		})
		return
	}

	// Mode B: Rooted at Target (school / root domain) -> Assets -> Shared IP hubs + Watchlist hits.
	addNode(graphNode{
		ID:         targetNodeID,
		Name:       targetLabel,
		Category:   "target",
		Value:      target.RootDomain,
		SymbolSize: 34,
		Meta: map[string]any{
			"root_domain": target.RootDomain,
			"edu_type":    target.EduType,
		},
	})

	tree := graphTreeNode{
		Name:     targetLabel,
		Category: "target",
		Value:    target.RootDomain,
	}

	// Limit how many assets we plot so IP hubs & watchlist hits also fit within maxNodes.
	assetCap := maxNodes / 2
	if depth == 1 {
		assetCap = maxNodes - 1
	}
	if assetCap < 20 {
		assetCap = 20
	}

	ipCount := make(map[string]int)
	edgeCount := 0
	wlHitTotal := 0
	plottedAssets := make([]model.Asset, 0, min(len(candidates), assetCap))
	for i, a := range candidates {
		if i >= assetCap {
			truncated = true
			break
		}
		cat := "web"
		size := 15
		if a.AssetTier == "edge" {
			cat = "edge"
			size = 20
			edgeCount++
		}
		if len(wlByAsset[a.ID]) > 0 {
			size = 24
		}
		aID := fmt.Sprintf("asset:%d", a.ID)
		if !addNode(graphNode{
			ID:         aID,
			Name:       a.Host,
			Category:   cat,
			Value:      fmt.Sprintf("HTTP %d · %s", a.StatusCode, a.Title),
			SymbolSize: size,
			AssetID:    a.ID,
			Meta: map[string]any{
				"host": a.Host, "title": a.Title, "status": a.StatusCode,
				"tech": a.TechStack, "tier": a.AssetTier, "edge_score": a.EdgeScore,
			},
		}) {
			break
		}
		addLink(targetNodeID, aID, "HAS_ASSET")
		plottedAssets = append(plottedAssets, a)
		for _, ip := range splitCleanIPs(a.IPs) {
			ipCount[ip]++
		}
	}

	// Depth >= 2: attach IP nodes (revealing shared-IP clusters) and Watchlist hits.
	ipSetAdded := make(map[string]bool)
	for _, a := range plottedAssets {
		aID := fmt.Sprintf("asset:%d", a.ID)
		aCat := "web"
		if a.AssetTier == "edge" {
			aCat = "edge"
		}
		aTree := graphTreeNode{
			Name:     a.Host,
			Category: aCat,
			Value:    fmt.Sprintf("HTTP %d", a.StatusCode),
			AssetID:  a.ID,
		}

		if depth >= 2 {
			for _, m := range wlByAsset[a.ID] {
				wlID := fmt.Sprintf("wl:%d:%d", m.RuleID, a.ID)
				if addNode(graphNode{
					ID:         wlID,
					Name:       m.RuleName,
					Category:   "watchlist",
					Value:      strings.ToUpper(m.Severity) + " · " + m.Evidence,
					SymbolSize: 22,
				}) {
					addLink(aID, wlID, "WATCHLIST_HIT")
					aTree.Children = append(aTree.Children, graphTreeNode{
						Name: m.RuleName, Category: "watchlist", Value: m.Severity,
					})
					wlHitTotal++
				}
			}
			for _, ip := range splitCleanIPs(a.IPs) {
				ipID := "ip:" + ip
				cnt := ipCount[ip]
				if addNode(graphNode{
					ID:         ipID,
					Name:       ip,
					Category:   "ip",
					Value:      fmt.Sprintf("承载 %d 个站点", cnt),
					SymbolSize: min(30, 14+cnt*2),
				}) {
					ipSetAdded[ip] = true
					addLink(aID, ipID, "RESOLVES_TO")
					if len(aTree.Children) < 4 {
						aTree.Children = append(aTree.Children, graphTreeNode{Name: ip, Category: "ip"})
					}
				}
			}
		}

		// Keep attack tree concise (top 35 assets) so left->right tree stays readable.
		if len(tree.Children) < 35 {
			tree.Children = append(tree.Children, aTree)
		}
	}

	writeJSON(w, 200, graphResponse{
		RootID:    targetNodeID,
		RootLabel: fmt.Sprintf("%s (%s)", targetLabel, target.RootDomain),
		Truncated: truncated,
		Stats: map[string]int{
			"assets":         len(plottedAssets),
			"ips":            len(ipSetAdded),
			"edge":           edgeCount,
			"watchlist_hits": wlHitTotal,
		},
		Nodes: nodes,
		Links: links,
		Tree:  tree,
	})
}
