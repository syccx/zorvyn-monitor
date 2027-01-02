package store

import (
	"strconv"
	"strings"
)

// knownSearchFields maps FOFA-style field names (and aliases) to canonical keys.
// Unrecognized prefixes (such as "http:" / "https:" in URLs) fall back to plain keyword search.
var knownSearchFields = map[string]string{
	"host":     "host",
	"domain":   "host",
	"ip":       "ip",
	"port":     "port",
	"status":   "status",
	"code":     "status",
	"title":    "title",
	"tech":     "tech",
	"app":      "tech",
	"finger":   "tech",
	"server":   "server",
	"tier":     "tier",
	"cat":      "category",
	"category": "category",
	"school":   "school",
	"target":   "school",
	"tested":   "tested",
	"test":     "tested",
	"online":   "online",
	"star":     "star",
	"starred":  "star",
	"tag":      "tag",
	"risk":     "tag",
	"note":     "notes",
	"notes":    "notes",
	"score":    "score",
}

// buildStructuredAssetSearch translates FOFA-style queries like:
//
//	status:200 && title:后台
//	tech:SpringBoot || port:8080
//	tier:edge && tested:0 && school:农大
//	status!=404 && title="管理系统"
//
// into a safe parameterized SQL WHERE clause against table `assets` (aliased `a`).
// Returns ("", nil, false) when the input is a plain keyword/URL so callers can use FTS5/LIKE.
func buildStructuredAssetSearch(raw string) (string, []any, bool) {
	q := strings.TrimSpace(raw)
	if q == "" {
		return "", nil, false
	}

	orGroups := splitLogical(q, "||")
	hasStructured := len(orGroups) > 1

	var orSQL []string
	var args []any

	for _, grp := range orGroups {
		andTerms := splitAndTerms(grp)
		if len(andTerms) == 0 {
			continue
		}
		if len(andTerms) > 1 {
			hasStructured = true
		}
		var andSQL []string
		for _, term := range andTerms {
			sqlPart, termArgs, isField := compileSearchTerm(term)
			if sqlPart == "" {
				continue
			}
			if isField {
				hasStructured = true
			}
			andSQL = append(andSQL, sqlPart)
			args = append(args, termArgs...)
		}
		if len(andSQL) > 0 {
			orSQL = append(orSQL, "("+strings.Join(andSQL, " AND ")+")")
		}
	}

	if !hasStructured || len(orSQL) == 0 {
		return "", nil, false
	}
	return strings.Join(orSQL, " OR "), args, true
}

// splitLogical splits s by sep (e.g. "||" or "&&") outside of single/double quotes.
func splitLogical(s, sep string) []string {
	var parts []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
			i++
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteByte(ch)
			i++
			continue
		}
		if strings.HasPrefix(s[i:], sep) {
			if p := strings.TrimSpace(cur.String()); p != "" {
				parts = append(parts, p)
			}
			cur.Reset()
			i += len(sep)
			continue
		}
		cur.WriteByte(ch)
		i++
	}
	if p := strings.TrimSpace(cur.String()); p != "" {
		parts = append(parts, p)
	}
	return parts
}

// splitAndTerms splits by explicit "&&" first; if any segment contains space-separated
// recognized field tokens (e.g. `status:200 tier:edge`), splits those too while keeping
// quoted values intact. Plain Chinese phrases without field prefixes remain intact.
func splitAndTerms(s string) []string {
	explicit := splitLogical(s, "&&")
	var out []string
	for _, seg := range explicit {
		wsTokens := splitWhitespaceRespectQuotes(seg)
		if len(wsTokens) <= 1 {
			if seg != "" {
				out = append(out, seg)
			}
			continue
		}
		hasFieldToken := false
		for _, tok := range wsTokens {
			if _, _, _, ok := parseFieldExpr(tok); ok {
				hasFieldToken = true
				break
			}
		}
		if hasFieldToken {
			out = append(out, wsTokens...)
		} else {
			out = append(out, seg)
		}
	}
	return out
}

func splitWhitespaceRespectQuotes(s string) []string {
	var out []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func unquoteSearchVal(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return v[1 : len(v)-1]
	}
	return v
}

// parseFieldExpr parses field:val, field=val, field!=val, field>=val, -field:val.
func parseFieldExpr(term string) (field, op, val string, ok bool) {
	t := strings.TrimSpace(term)
	if t == "" {
		return "", "", "", false
	}
	negated := false
	if strings.HasPrefix(t, "-") || strings.HasPrefix(t, "!") {
		negated = true
		t = strings.TrimSpace(t[1:])
	}

	// Find earliest operator outside quotes
	ops := []string{"!=", ">=", "<=", ":", "=", ">", "<"}
	bestIdx := -1
	bestOp := ""
	for _, candidate := range ops {
		idx := strings.Index(t, candidate)
		if idx <= 0 {
			continue
		}
		if bestIdx == -1 || idx < bestIdx || (idx == bestIdx && len(candidate) > len(bestOp)) {
			bestIdx = idx
			bestOp = candidate
		}
	}
	if bestIdx <= 0 {
		return "", "", "", false
	}

	rawField := strings.ToLower(strings.TrimSpace(t[:bestIdx]))
	canon, exists := knownSearchFields[rawField]
	if !exists {
		return "", "", "", false
	}
	rawVal := unquoteSearchVal(t[bestIdx+len(bestOp):])
	if rawVal == "" {
		return "", "", "", false
	}
	if negated && bestOp != "!=" {
		bestOp = "!="
	}
	return canon, bestOp, rawVal, true
}

func compileSearchTerm(term string) (string, []any, bool) {
	field, op, val, ok := parseFieldExpr(term)
	if !ok {
		plain := unquoteSearchVal(term)
		if plain == "" {
			return "", nil, false
		}
		like := "%" + escapeLike(plain) + "%"
		return `(a.host LIKE ? ESCAPE '\' OR a.title LIKE ? ESCAPE '\' OR a.ips LIKE ? ESCAPE '\' OR a.tech_stack LIKE ? ESCAPE '\' OR a.notes LIKE ? ESCAPE '\')`,
			[]any{like, like, like, like, like}, false
	}

	not := op == "!="
	likeVal := "%" + escapeLike(val) + "%"
	wrapNot := func(expr string) string {
		if not {
			return "NOT (" + expr + ")"
		}
		return expr
	}

	switch field {
	case "host":
		return wrapNot(`a.host LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "ip":
		return wrapNot(`a.ips LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "title":
		return wrapNot(`a.title LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "tech":
		return wrapNot(`a.tech_stack LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "server":
		return wrapNot(`a.server LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "category":
		return wrapNot(`a.edge_category LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "tag":
		return wrapNot(`a.risk_tags LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "notes":
		return wrapNot(`a.notes LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "tier":
		return wrapNot(`LOWER(a.asset_tier) = ?`), []any{strings.ToLower(val)}, true
	case "port":
		if p, err := strconv.Atoi(val); err == nil && p > 0 && p <= 65535 {
			pStr := strconv.Itoa(p)
			switch p {
			case 80:
				return wrapNot(`(a.host LIKE '%:80' OR (a.scheme = 'http' AND a.host NOT LIKE '%:%'))`), nil, true
			case 443:
				return wrapNot(`(a.host LIKE '%:443' OR (a.scheme = 'https' AND a.host NOT LIKE '%:%'))`), nil, true
			default:
				return wrapNot(`a.host LIKE ? ESCAPE '\'`), []any{"%:" + pStr}, true
			}
		}
		return wrapNot(`a.host LIKE ? ESCAPE '\'`), []any{likeVal}, true
	case "status":
		low := strings.ToLower(val)
		if len(low) == 3 && strings.HasSuffix(low, "xx") && low[0] >= '1' && low[0] <= '5' {
			base := int(low[0]-'0') * 100
			return wrapNot(`(a.status_code >= ? AND a.status_code < ?)`), []any{base, base + 100}, true
		}
		if code, err := strconv.Atoi(low); err == nil {
			switch op {
			case ">=":
				return `a.status_code >= ?`, []any{code}, true
			case ">":
				return `a.status_code > ?`, []any{code}, true
			case "<=":
				return `a.status_code <= ?`, []any{code}, true
			case "<":
				return `a.status_code < ?`, []any{code}, true
			default:
				return wrapNot(`a.status_code = ?`), []any{code}, true
			}
		}
		return "", nil, false
	case "score":
		if sc, err := strconv.Atoi(val); err == nil {
			switch op {
			case ">":
				return `a.edge_score > ?`, []any{sc}, true
			case "<=":
				return `a.edge_score <= ?`, []any{sc}, true
			case "<":
				return `a.edge_score < ?`, []any{sc}, true
			case "!=":
				return `a.edge_score != ?`, []any{sc}, true
			default:
				return `a.edge_score >= ?`, []any{sc}, true
			}
		}
		return "", nil, false
	case "online":
		b := parseBoolToken(val)
		want := 0
		if b {
			want = 1
		}
		return wrapNot(`a.online = ?`), []any{want}, true
	case "star":
		b := parseBoolToken(val)
		want := 0
		if b {
			want = 1
		}
		return wrapNot(`a.starred = ?`), []any{want}, true
	case "tested":
		low := strings.ToLower(val)
		if low == "0" || low == "false" || low == "no" || low == "untested" {
			return wrapNot(`(a.test_status = '' OR a.test_status = 'untested')`), nil, true
		}
		if low == "1" || low == "true" || low == "yes" {
			return wrapNot(`(a.test_status != '' AND a.test_status != 'untested')`), nil, true
		}
		return wrapNot(`LOWER(a.test_status) = ?`), []any{low}, true
	case "school":
		return wrapNot(`EXISTS (SELECT 1 FROM targets t WHERE t.id = a.target_id AND (t.name LIKE ? ESCAPE '\' OR t.root_domain LIKE ? ESCAPE '\'))`),
			[]any{likeVal, likeVal}, true
	}
	return "", nil, false
}

func parseBoolToken(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on", "y":
		return true
	default:
		return false
	}
}
