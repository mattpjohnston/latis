package tofudiff

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

type iamPolicy struct {
	version    string
	statements []iamStatement
	unmodeled  []string
}

type iamStatement struct {
	effect     string
	actions    []string
	resources  []string
	principals []string
	conditions map[string]map[string]json.RawMessage
	unmodeled  []string
}

func parseIAMPolicyJSON(raw string) (iamPolicy, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return iamPolicy{}, nil
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return iamPolicy{}, fmt.Errorf("parse IAM policy JSON: %w", err)
	}
	var out iamPolicy
	if rawVer, hasVer := doc["Version"]; hasVer && rawVer != nil {
		ver, ok := asString(rawVer)
		if !ok {
			out.unmodeled = append(out.unmodeled, "iam_invalid_version")
		} else {
			ver = strings.TrimSpace(ver)
			if ver != "" && ver != "2012-10-17" && ver != "2008-10-17" {
				out.unmodeled = append(out.unmodeled, "iam_unmodeled_version:"+ver)
			}
			out.version = ver
		}
	}
	rawStmts, ok := doc["Statement"]
	if !ok {
		return out, nil
	}
	stmtMaps, ok := asMapSlice(rawStmts)
	if !ok {
		return iamPolicy{}, fmt.Errorf("IAM policy Statement must be an object or array")
	}

	for _, sm := range stmtMaps {
		var s iamStatement
		effRaw, _ := asString(sm["Effect"])
		switch strings.ToLower(strings.TrimSpace(effRaw)) {
		case "allow":
			s.effect = "Allow"
		case "deny":
			s.effect = "Deny"
		default:
			s.unmodeled = append(s.unmodeled, "iam_effect:"+effRaw)
		}

		for _, forbidden := range []string{"NotAction", "NotResource", "NotPrincipal"} {
			if _, present := sm[forbidden]; present {
				s.unmodeled = append(s.unmodeled, "iam_"+strings.ToLower(forbidden))
			}
		}

		if acts, ok := asStringSlice(sm["Action"]); ok {
			for _, a := range acts {
				s.actions = append(s.actions, strings.ToLower(strings.TrimSpace(a)))
			}
		} else if _, hasAct := sm["Action"]; hasAct {
			s.unmodeled = append(s.unmodeled, "iam_invalid_action")
		}

		if res, ok := asStringSlice(sm["Resource"]); ok {
			for _, r := range res {
				s.resources = append(s.resources, strings.TrimSpace(r))
			}
		} else if _, hasRes := sm["Resource"]; hasRes {
			s.unmodeled = append(s.unmodeled, "iam_invalid_resource")
		}

		if rawPrin, hasPrin := sm["Principal"]; hasPrin {
			prins, pOK := normalizeIAMPrincipals(rawPrin)
			if !pOK {
				s.unmodeled = append(s.unmodeled, "iam_unmodeled_principal")
			} else {
				s.principals = prins
			}
		}

		if rawCond, hasCond := sm["Condition"]; hasCond && rawCond != nil {
			condMap, ok := rawCond.(map[string]any)
			if !ok {
				s.unmodeled = append(s.unmodeled, "iam_invalid_condition")
			} else if len(condMap) > 0 {
				parsed := make(map[string]map[string]json.RawMessage, len(condMap))
				for op, opVal := range condMap {
					kv, kvOK := opVal.(map[string]any)
					if !kvOK {
						s.unmodeled = append(s.unmodeled, "iam_invalid_condition_operator:"+op)
						continue
					}
					inner := make(map[string]json.RawMessage, len(kv))
					for k, v := range kv {
						canon, cErr := receipt.CanonicalJSON(v)
						if cErr != nil {
							s.unmodeled = append(s.unmodeled, "iam_invalid_condition_value:"+k)
							continue
						}
						inner[strings.ToLower(k)] = canon
					}
					parsed[op] = inner
				}
				s.conditions = parsed
			}
		}

		out.unmodeled = append(out.unmodeled, s.unmodeled...)
		out.statements = append(out.statements, s)
	}
	return out, nil
}

func normalizeIAMPrincipals(raw any) ([]string, bool) {
	switch x := raw.(type) {
	case string:
		return []string{strings.TrimSpace(x)}, true
	case []any:
		out := make([]string, 0, len(x))
		for _, elem := range x {
			s, ok := elem.(string)
			if !ok {
				return nil, false
			}
			out = append(out, strings.TrimSpace(s))
		}
		return out, true
	case map[string]any:
		var out []string
		for k, v := range x {
			vals, ok := asStringSlice(v)
			if !ok {
				return nil, false
			}
			kind := strings.ToLower(strings.TrimSpace(k))
			for _, val := range vals {
				val = strings.TrimSpace(val)
				if val == "*" {
					out = append(out, kind+":*")
				} else {
					out = append(out, kind+":"+val)
				}
			}
		}
		sort.Strings(out)
		return out, true
	default:
		return nil, false
	}
}

// globCovers reports whether every string accepted by inner (supporting '*' and '?')
// is also accepted by outer. Returns ok=false if the product automaton exceeds bounds.
func globCovers(outer, inner string, caseInsensitive bool) (covered bool, ok bool) {
	if caseInsensitive {
		outer = strings.ToLower(outer)
		inner = strings.ToLower(inner)
	}
	if outer == "*" {
		return true, true
	}
	if !strings.ContainsAny(outer, "*?") && !strings.ContainsAny(inner, "*?") {
		return outer == inner, true
	}
	const maxPatternLen = 256
	const maxStates = 10_000
	if len(outer) > maxPatternLen || len(inner) > maxPatternLen {
		return false, false
	}

	// Build minimal concrete alphabet covering every literal byte in outer and inner,
	// plus sentinel 0x00 representing any character absent from outer.
	alphaSet := make(map[byte]bool)
	alphaSet[0] = true
	for i := range len(outer) {
		if outer[i] != '*' && outer[i] != '?' {
			alphaSet[outer[i]] = true
		}
	}
	for i := range len(inner) {
		if inner[i] != '*' && inner[i] != '?' {
			alphaSet[inner[i]] = true
		}
	}
	alpha := make([]byte, 0, len(alphaSet))
	for b := range alphaSet {
		alpha = append(alpha, b)
	}
	sort.Slice(alpha, func(i, j int) bool { return alpha[i] < alpha[j] })

	epsCloseOuter := func(cur []bool) []bool {
		next := make([]bool, len(outer)+1)
		copy(next, cur)
		for i := range len(outer) {
			if next[i] && outer[i] == '*' {
				next[i+1] = true
			}
		}
		return next
	}
	stepOuter := func(cur []bool, ch byte) []bool {
		next := make([]bool, len(outer)+1)
		for i := range len(outer) {
			if !cur[i] {
				continue
			}
			switch outer[i] {
			case '*':
				next[i] = true
			case '?':
				next[i+1] = true
			default:
				if outer[i] == ch {
					next[i+1] = true
				}
			}
		}
		return epsCloseOuter(next)
	}
	encodeKey := func(inPos int, outStates []bool) string {
		var b strings.Builder
		b.Grow(len(outStates) + 8)
		fmt.Fprintf(&b, "%d:", inPos)
		for _, on := range outStates {
			if on {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		return b.String()
	}
	innerAccepts := func(pos int) bool {
		for pos < len(inner) && inner[pos] == '*' {
			pos++
		}
		return pos == len(inner)
	}

	type node struct {
		inPos     int
		outStates []bool
	}
	startOut := make([]bool, len(outer)+1)
	startOut[0] = true
	startOut = epsCloseOuter(startOut)

	visited := map[string]bool{encodeKey(0, startOut): true}
	queue := []node{{inPos: 0, outStates: startOut}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if innerAccepts(cur.inPos) && !cur.outStates[len(outer)] {
			return false, true
		}
		if cur.inPos == len(inner) {
			continue
		}
		enqueue := func(nextPos int, nextOut []bool) bool {
			key := encodeKey(nextPos, nextOut)
			if visited[key] {
				return true
			}
			if len(visited) >= maxStates {
				return false
			}
			visited[key] = true
			queue = append(queue, node{inPos: nextPos, outStates: nextOut})
			return true
		}
		switch inner[cur.inPos] {
		case '*':
			// Epsilon skip '*' or consume one alphabet byte staying at '*'.
			if !enqueue(cur.inPos+1, cur.outStates) {
				return false, false
			}
			for _, ch := range alpha {
				if !enqueue(cur.inPos, stepOuter(cur.outStates, ch)) {
					return false, false
				}
			}
		case '?':
			for _, ch := range alpha {
				if !enqueue(cur.inPos+1, stepOuter(cur.outStates, ch)) {
					return false, false
				}
			}
		default:
			ch := inner[cur.inPos]
			if !enqueue(cur.inPos+1, stepOuter(cur.outStates, ch)) {
				return false, false
			}
		}
	}
	return true, true
}

func principalCovers(outer, inner string) (covered bool, ok bool) {
	if outer == "*" {
		return true, true
	}
	if outer == "aws:*" && strings.HasPrefix(inner, "aws:") {
		return true, true
	}
	if outer == inner {
		return true, true
	}
	if strings.ContainsAny(outer, "*?") || strings.ContainsAny(inner, "*?") {
		return globCovers(outer, inner, false)
	}
	return false, true
}

// conditionRelation compares two IAM Condition maps for strict clause-set containment.
// Returns:
//   - "equal": identical canonical conditions
//   - "stronger": head preserves every base clause identically and adds extra clauses (head => base)
//   - "weaker": head strictly drops one or more base clauses without adding replacements (base => head)
//   - "unknown": any value changed, or a base operator/key was replaced with a different one
func conditionRelation(base, head map[string]map[string]json.RawMessage) string {
	if len(base) == 0 && len(head) == 0 {
		return "equal"
	}
	if len(base) > 0 && len(head) == 0 {
		return "weaker"
	}
	if len(base) == 0 && len(head) > 0 {
		return "stronger"
	}
	dropped := false
	added := false
	for op, baseKVs := range base {
		headKVs, ok := head[op]
		if !ok {
			dropped = true
			continue
		}
		for k, bVal := range baseKVs {
			hVal, kOK := headKVs[k]
			if !kOK {
				dropped = true
				continue
			}
			if string(bVal) != string(hVal) {
				return "unknown"
			}
		}
	}
	for op, headKVs := range head {
		baseKVs, ok := base[op]
		if !ok {
			added = true
			continue
		}
		for k := range headKVs {
			if _, kOK := baseKVs[k]; !kOK {
				added = true
			}
		}
	}
	switch {
	case dropped && added:
		return "unknown"
	case dropped:
		return "weaker"
	case added:
		return "stronger"
	default:
		return "equal"
	}
}

func effectivePrincipals(s iamStatement) []string {
	if len(s.principals) == 0 {
		return []string{"<implicit>"}
	}
	return s.principals
}

func effectiveResources(s iamStatement) []string {
	if len(s.resources) == 0 {
		return []string{"*"}
	}
	return s.resources
}

func iamTargetAttrs(resType string) []string {
	switch resType {
	case "aws_iam_policy":
		return []string{"name", "path", "policy_arn"}
	case "aws_iam_role_policy":
		return []string{"role", "name"}
	case "aws_iam_user_policy":
		return []string{"user", "name"}
	case "aws_iam_group_policy":
		return []string{"group", "name"}
	case "aws_s3_bucket_policy":
		return []string{"bucket", "expected_bucket_owner"}
	case "aws_kms_key_policy":
		return []string{"key_id", "account_id"}
	default:
		return nil
	}
}

func compareIAMResource(pair resourcePair, st *diffState) {
	targetAttrs := iamTargetAttrs(pair.Type)
	unkAttrs := append([]string{"policy"}, targetAttrs...)
	collectSecurityUnknowns(pair.Address, "head", pair.AfterUnknown, unkAttrs, st)
	collectSecurityUnknowns(pair.Address, "base", pair.BaseUnknown, unkAttrs, st)
	checkChangedSelectors(pair, targetAttrs, "iam_target_changed", st)
	if hasUnknownAttr(pair.AfterUnknown, "policy") || hasUnknownAttr(pair.BaseUnknown, "policy") {
		return
	}

	baseRaw, _ := asString(pair.Before["policy"])
	headRaw, _ := asString(pair.After["policy"])
	if baseRaw == headRaw {
		return
	}

	basePol, baseErr := parseIAMPolicyJSON(baseRaw)
	headPol, headErr := parseIAMPolicyJSON(headRaw)
	if baseErr != nil {
		st.addUnsupported("malformed_base_iam_policy:"+pair.Address, true)
		return
	}
	if headErr != nil {
		st.addUnsupported("malformed_head_iam_policy:"+pair.Address, true)
		return
	}

	for _, u := range basePol.unmodeled {
		st.addUnsupported(u+":base:"+pair.Address, false)
	}
	for _, u := range headPol.unmodeled {
		st.addUnsupported(u+":head:"+pair.Address, false)
	}
	if baseRaw != "" && headRaw != "" && basePol.version != headPol.version {
		st.addUnsupported("iam_policy_version_changed:"+pair.Address, false)
	}

	// 1. Every base Deny statement must remain covered by a head Deny with equal or looser condition.
	for _, bd := range basePol.statements {
		if bd.effect != "Deny" || len(bd.unmodeled) > 0 {
			continue
		}
		for _, act := range bd.actions {
			for _, res := range effectiveResources(bd) {
				for _, prin := range effectivePrincipals(bd) {
					covered := false
					uncertain := false
					for _, hd := range headPol.statements {
						if hd.effect != "Deny" || len(hd.unmodeled) > 0 {
							continue
						}
						if !stmtCoversTuple(hd, act, res, prin, &uncertain) {
							continue
						}
						rel := conditionRelation(bd.conditions, hd.conditions)
						switch rel {
						case "equal", "weaker":
							// For Deny, dropping a condition makes Deny apply more broadly (strictly safer).
							covered = true
						case "stronger":
							// Adding a condition to Deny narrows when Deny applies -> regression.
						case "unknown":
							uncertain = true
						}
					}
					if covered {
						continue
					}
					if uncertain {
						st.addUnsupported("iam_deny_condition_change:"+pair.Address, false)
						continue
					}
					summary := fmt.Sprintf("IAM Deny removed or narrowed on %s for action %q resource %q", pair.Address, act, res)
					ce := &model.Counterexample{
						ObligationID: st.obligationID,
						Summary:      summary,
						Input: map[string]any{
							"resource":     pair.Address,
							"effect":       "Deny",
							"action":       act,
							"resource_arn": res,
							"principal":    prin,
						},
						BaseResult:              "denied",
						HeadResult:              "allowed",
						ReproducibleInEvaluator: true,
					}
					st.addRegression(Regression{
						Resource:  pair.Address,
						Type:      pair.Type,
						Category:  "iam_policy",
						Attribute: "policy",
						BaseValue: "Deny " + act + " on " + res,
						HeadValue: "removed_or_narrowed",
						Summary:   summary,
					}, ce)
					return
				}
			}
		}
	}

	// 2. Every head Allow statement tuple must be covered by a base Allow statement without dropping conditions.
	for _, ha := range headPol.statements {
		if ha.effect != "Allow" || len(ha.unmodeled) > 0 {
			continue
		}
		for _, act := range ha.actions {
			for _, res := range effectiveResources(ha) {
				for _, prin := range effectivePrincipals(ha) {
					covered := false
					droppedCond := false
					uncertain := false
					for _, ba := range basePol.statements {
						if ba.effect != "Allow" || len(ba.unmodeled) > 0 {
							continue
						}
						if !stmtCoversTuple(ba, act, res, prin, &uncertain) {
							continue
						}
						rel := conditionRelation(ba.conditions, ha.conditions)
						switch rel {
						case "equal", "stronger":
							// For Allow, keeping or adding conditions preserves or narrows access.
							covered = true
						case "weaker":
							droppedCond = true
						case "unknown":
							uncertain = true
						}
					}
					if covered {
						continue
					}
					if uncertain && !droppedCond {
						st.addUnsupported("iam_allow_condition_change:"+pair.Address, false)
						continue
					}
					summary := fmt.Sprintf("IAM Allow widened on %s for action %q resource %q", pair.Address, act, res)
					if droppedCond {
						summary = fmt.Sprintf("IAM Allow dropped Condition on %s for action %q resource %q", pair.Address, act, res)
					}
					ce := &model.Counterexample{
						ObligationID: st.obligationID,
						Summary:      summary,
						Input: map[string]any{
							"resource":     pair.Address,
							"effect":       "Allow",
							"action":       act,
							"resource_arn": res,
							"principal":    prin,
						},
						BaseResult:              "denied",
						HeadResult:              "allowed",
						ReproducibleInEvaluator: true,
					}
					st.addRegression(Regression{
						Resource:  pair.Address,
						Type:      pair.Type,
						Category:  "iam_policy",
						Attribute: "policy",
						BaseValue: "denied",
						HeadValue: "Allow " + act + " on " + res,
						Summary:   summary,
					}, ce)
					return
				}
			}
		}
	}
}

func stmtCoversTuple(s iamStatement, act, res, prin string, uncertain *bool) bool {
	actCovered := false
	for _, sa := range s.actions {
		cov, ok := globCovers(sa, act, true)
		if !ok {
			*uncertain = true
			continue
		}
		if cov {
			actCovered = true
			break
		}
	}
	if !actCovered {
		return false
	}

	resCovered := false
	for _, sr := range effectiveResources(s) {
		cov, ok := globCovers(sr, res, false)
		if !ok {
			*uncertain = true
			continue
		}
		if cov {
			resCovered = true
			break
		}
	}
	if !resCovered {
		return false
	}

	prinCovered := false
	for _, sp := range effectivePrincipals(s) {
		cov, ok := principalCovers(sp, prin)
		if !ok {
			*uncertain = true
			continue
		}
		if cov {
			prinCovered = true
			break
		}
	}
	return prinCovered
}
