package policydiff

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

type triVal int

const (
	triErr triVal = iota
	triFalse
	triTrue
	triUnknown
)

// evaluateCedar evaluates a parsed Cedar policyBundle against a concrete request.
// Forbid strictly overrides permit; default decision is deny.
func evaluateCedar(bundle *policyBundle, req request) decision {
	var dec decision
	for _, r := range bundle.Rules {
		if !evalCedarRuleMatches(r, req) {
			continue
		}
		if r.Effect == EffectForbid {
			dec.Allowed = false
			dec.MatchedForbidID = r.ID
			return dec
		}
		if dec.MatchedPermitID == "" {
			dec.MatchedPermitID = r.ID
		}
		dec.Allowed = true
	}
	return dec
}

func evalCedarRuleMatches(r rule, req request) bool {
	for i := range 3 {
		if !evalSlotConstraintConcrete(r.Constraints[i], req.Slots[i]) {
			return false
		}
	}
	for _, w := range r.When {
		if evalCedarExprConcrete(w, req) != triTrue {
			return false
		}
	}
	for _, u := range r.Unless {
		if evalCedarExprConcrete(u, req) != triFalse {
			return false
		}
	}
	return true
}

func evalSlotConstraintConcrete(sc slotConstraint, sv slotValue) bool {
	if sc.HasIs && sv.Entity.Type != sc.IsType {
		return false
	}
	switch sc.Op {
	case slotOpAny:
		return true
	case slotOpEq:
		return len(sc.Entities) == 1 && sv.Entity == sc.Entities[0]
	case slotOpIn:
		for _, target := range sc.Entities {
			if sv.matchesIn(target) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func evalCedarExprConcrete(e *expr, req request) triVal {
	if e == nil {
		return triErr
	}
	switch e.Kind {
	case exprBool:
		if e.BoolVal {
			return triTrue
		}
		return triFalse
	case exprNot:
		switch evalCedarExprConcrete(e.Left, req) {
		case triTrue:
			return triFalse
		case triFalse:
			return triTrue
		default:
			return triErr
		}
	case exprAnd:
		// Left-to-right short-circuit per Cedar semantics.
		l := evalCedarExprConcrete(e.Left, req)
		if l == triFalse {
			return triFalse
		}
		if l == triErr {
			return triErr
		}
		return evalCedarExprConcrete(e.Right, req)
	case exprOr:
		l := evalCedarExprConcrete(e.Left, req)
		if l == triTrue {
			return triTrue
		}
		if l == triErr {
			return triErr
		}
		return evalCedarExprConcrete(e.Right, req)
	case exprSlotEq:
		idx := slotIndex(e.Slot)
		if idx < 0 {
			return triErr
		}
		if req.Slots[idx].Entity == e.Entity {
			return triTrue
		}
		return triFalse
	case exprSlotIn:
		idx := slotIndex(e.Slot)
		if idx < 0 {
			return triErr
		}
		for _, target := range e.Entities {
			if req.Slots[idx].matchesIn(target) {
				return triTrue
			}
		}
		return triFalse
	case exprSlotIs:
		idx := slotIndex(e.Slot)
		if idx < 0 {
			return triErr
		}
		if req.Slots[idx].Entity.Type == e.TypeName {
			return triTrue
		}
		return triFalse
	case exprAttrHas:
		v, ok := req.Attrs[e.AttrKey]
		if ok && v.Kind != ValueMissing {
			return triTrue
		}
		return triFalse
	case exprAttrBareBool:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind != ValueBool {
			return triErr
		}
		if v.Bool {
			return triTrue
		}
		return triFalse
	case exprAttrEq:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return triErr
		}
		if v.equal(e.Value) {
			return triTrue
		}
		return triFalse
	case exprAttrNeq:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return triErr
		}
		if !v.equal(e.Value) {
			return triTrue
		}
		return triFalse
	case exprAttrIn:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return triErr
		}
		for _, cand := range e.Values {
			if v.equal(cand) {
				return triTrue
			}
		}
		return triFalse
	default:
		return triErr
	}
}

// evaluateRegoWithMode evaluates a parsed Rego policyBundle against a concrete request
// under the specified deny-only mode. Deny strictly overrides allow.
func evaluateRegoWithMode(bundle *policyBundle, req request, denyOnly bool) decision {
	var dec decision
	allowMatched := bundle.DefaultAllow || denyOnly
	permitID := ""
	if bundle.DefaultAllow {
		permitID = "default_allow"
	} else if denyOnly {
		permitID = "implicit_allow_deny_only"
	}

	if bundle.DefaultDeny {
		dec.Allowed = false
		dec.MatchedForbidID = "default_deny"
		return dec
	}

	for _, r := range bundle.Rules {
		if !evalRegoRuleMatches(r, req) {
			continue
		}
		if r.Effect == EffectForbid {
			dec.Allowed = false
			dec.MatchedForbidID = r.ID
			return dec
		}
		if !allowMatched || permitID == "default_allow" {
			permitID = r.ID
		}
		allowMatched = true
	}
	if allowMatched {
		dec.Allowed = true
		dec.MatchedPermitID = permitID
	}
	return dec
}

func evalRegoRuleMatches(r rule, req request) bool {
	for _, cond := range r.When {
		if !evalRegoExprConcrete(cond, req) {
			return false
		}
	}
	return true
}

func evalRegoExprConcrete(e *expr, req request) bool {
	if e == nil {
		return false
	}
	switch e.Kind {
	case exprBool:
		return e.BoolVal
	case exprNot:
		return !evalRegoExprConcrete(e.Left, req)
	case exprAttrBareBool:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return false
		}
		return v.Kind != ValueBool || v.Bool
	case exprAttrEq:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return false
		}
		return v.equal(e.Value)
	case exprAttrNeq:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return false
		}
		return !v.equal(e.Value)
	case exprAttrIn:
		v, ok := req.Attrs[e.AttrKey]
		if !ok || v.Kind == ValueMissing {
			return false
		}
		for _, cand := range e.Values {
			if v.equal(cand) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func evaluateBundle(bundle *policyBundle, req request, denyOnly bool) decision {
	if bundle.Format == FormatCedar {
		return evaluateCedar(bundle, req)
	}
	return evaluateRegoWithMode(bundle, req, denyOnly)
}

// containmentSolver solves ∃ x. H(x) ∧ ¬B(x) exactly over finite domains plus fresh sentinels.
type containmentSolver struct {
	format        Format
	slotDomains   [3][]Entity
	inTargets     [3][]Entity
	inTargetIdx   [3]map[Entity]int
	attrNames     []string
	attrIdx       map[string]int
	attrDomains   [][]Value
	attrSentinels []Value
	attrParents   [][]int
	attrChildren  [][]int

	slotIDAssign [3]int   // -1 = unset
	inAssign     [3][]int // -1 = unset, 0 = false, 1 = true
	attrAssign   []int    // -1 = unset
	solution     request

	nodes int
}

func newContainmentSolver(base, head *policyBundle) *containmentSolver {
	s := &containmentSolver{
		format:  head.Format,
		attrIdx: make(map[string]int),
	}
	if s.format == "" {
		s.format = base.Format
	}

	var entSets [3]map[Entity]bool
	var inSets [3]map[Entity]bool
	var typeSets [3]map[string]bool
	var isTypeUsed [3]map[string]bool
	for i := range 3 {
		entSets[i] = make(map[Entity]bool)
		inSets[i] = make(map[Entity]bool)
		typeSets[i] = make(map[string]bool)
		isTypeUsed[i] = make(map[string]bool)
		s.inTargetIdx[i] = make(map[Entity]int)
	}

	attrLits := make(map[string]map[string]Value)
	attrNeedsBool := make(map[string]bool)

	collectExpr := func(e *expr) {
		var walk func(*expr)
		walk = func(cur *expr) {
			if cur == nil {
				return
			}
			walk(cur.Left)
			walk(cur.Right)
			switch cur.Kind {
			case exprSlotEq:
				if idx := slotIndex(cur.Slot); idx >= 0 {
					entSets[idx][cur.Entity] = true
					typeSets[idx][cur.Entity.Type] = true
				}
			case exprSlotIn:
				if idx := slotIndex(cur.Slot); idx >= 0 {
					for _, ent := range cur.Entities {
						entSets[idx][ent] = true
						inSets[idx][ent] = true
						typeSets[idx][ent.Type] = true
					}
				}
			case exprSlotIs:
				if idx := slotIndex(cur.Slot); idx >= 0 {
					typeSets[idx][cur.TypeName] = true
					isTypeUsed[idx][cur.TypeName] = true
				}
			case exprAttrEq, exprAttrNeq:
				m := ensureAttrMap(attrLits, cur.AttrKey)
				m[cur.Value.key()] = cur.Value
			case exprAttrIn:
				m := ensureAttrMap(attrLits, cur.AttrKey)
				for _, v := range cur.Values {
					m[v.key()] = v
				}
			case exprAttrHas:
				_ = ensureAttrMap(attrLits, cur.AttrKey)
			case exprAttrBareBool:
				_ = ensureAttrMap(attrLits, cur.AttrKey)
				attrNeedsBool[cur.AttrKey] = true
			default:
			}
		}
		walk(e)
	}

	collectBundle := func(b *policyBundle) {
		for _, r := range b.Rules {
			for i := range 3 {
				sc := r.Constraints[i]
				if sc.HasIs {
					typeSets[i][sc.IsType] = true
					isTypeUsed[i][sc.IsType] = true
				}
				for _, ent := range sc.Entities {
					entSets[i][ent] = true
					typeSets[i][ent.Type] = true
					if sc.Op == slotOpIn {
						inSets[i][ent] = true
					}
				}
			}
			for _, w := range r.When {
				collectExpr(w)
			}
			for _, u := range r.Unless {
				collectExpr(u)
			}
		}
	}
	collectBundle(base)
	collectBundle(head)

	usedTypes := make(map[string]bool)
	usedIDsByType := make(map[string]map[string]bool)
	recordEnt := func(e Entity) {
		usedTypes[e.Type] = true
		ids := usedIDsByType[e.Type]
		if ids == nil {
			ids = make(map[string]bool)
			usedIDsByType[e.Type] = ids
		}
		ids[e.ID] = true
	}

	for i := range 3 {
		for e := range entSets[i] {
			recordEnt(e)
		}
		for tName := range isTypeUsed[i] {
			usedTypes[tName] = true
		}
	}

	for i := range 3 {
		ents := make([]Entity, 0, len(entSets[i]))
		for e := range entSets[i] {
			ents = append(ents, e)
		}
		sortEntities(ents)
		for _, tName := range slices.Sorted(maps.Keys(isTypeUsed[i])) {
			sid := freshIdentifier(sentinelID, usedIDsByType[tName])
			sent := Entity{Type: tName, ID: sid}
			ents = append(ents, sent)
			recordEnt(sent)
		}
		// Always append a genuinely fresh sentinel entity outside all enumerated literals and types.
		sType := freshIdentifier(sentinelType, usedTypes)
		sID := freshIdentifier(sentinelID, usedIDsByType[sType])
		ents = append(ents, Entity{Type: sType, ID: sID})
		s.slotDomains[i] = ents
		s.slotIDAssign[i] = -1

		inList := make([]Entity, 0, len(inSets[i]))
		for e := range inSets[i] {
			inList = append(inList, e)
		}
		sortEntities(inList)
		s.inTargets[i] = inList
		s.inAssign[i] = make([]int, len(inList))
		for j, e := range inList {
			s.inTargetIdx[i][e] = j
			s.inAssign[i][j] = -1
		}
	}

	s.attrNames = slices.Sorted(maps.Keys(attrLits))
	s.attrDomains = make([][]Value, len(s.attrNames))
	s.attrSentinels = make([]Value, len(s.attrNames))
	s.attrAssign = make([]int, len(s.attrNames))
	for i, name := range s.attrNames {
		s.attrIdx[name] = i
		s.attrAssign[i] = -1

		m := attrLits[name]
		if attrNeedsBool[name] {
			m[boolValue(true).key()] = boolValue(true)
			m[boolValue(false).key()] = boolValue(false)
		}
		usedStrs := make(map[string]bool)
		keys := slices.Sorted(maps.Keys(m))
		dom := make([]Value, 0, len(keys)+2)
		for _, k := range keys {
			v := m[k]
			if v.Kind == ValueString {
				usedStrs[v.Str] = true
			}
			dom = append(dom, v)
		}
		freshSent := Value{Kind: ValueSentinel, Str: freshIdentifier(sentinelID, usedStrs)}
		s.attrSentinels[i] = freshSent
		// Always include sentinel outside enumerated literals and missing value.
		dom = append(dom, freshSent, missingValue)
		s.attrDomains[i] = dom
	}

	s.attrParents = make([][]int, len(s.attrNames))
	s.attrChildren = make([][]int, len(s.attrNames))
	decodedSegs := make([][]string, len(s.attrNames))
	for i, name := range s.attrNames {
		if segs, ok := decodeAttrKey(name); ok {
			decodedSegs[i] = segs
		}
	}
	for i := range s.attrNames {
		if len(decodedSegs[i]) == 0 {
			continue
		}
		for j := range s.attrNames {
			if i == j || len(decodedSegs[j]) <= len(decodedSegs[i]) {
				continue
			}
			if slices.Equal(decodedSegs[i], decodedSegs[j][:len(decodedSegs[i])]) {
				s.attrChildren[i] = append(s.attrChildren[i], j)
				s.attrParents[j] = append(s.attrParents[j], i)
			}
		}
	}

	return s
}

func ensureAttrMap(m map[string]map[string]Value, key string) map[string]Value {
	sub, ok := m[key]
	if !ok {
		sub = make(map[string]Value)
		m[key] = sub
	}
	return sub
}

func sortEntities(ents []Entity) {
	sort.Slice(ents, func(i, j int) bool {
		if ents[i].Type != ents[j].Type {
			return ents[i].Type < ents[j].Type
		}
		return ents[i].ID < ents[j].ID
	})
}

type varRefKind int

const (
	varSlotID varRefKind = iota
	varSlotIn
	varAttr
)

type varRef struct {
	kind   varRefKind
	slot   int
	inIdx  int
	attrID int
}

// checkContainment returns (witness, found, err) for ∃ x. head(x) ∧ ¬base(x).
func checkContainment(base, head *policyBundle, obligationID string, baseDenyOnly, headDenyOnly bool) (*model.Counterexample, bool, error) {
	s := newContainmentSolver(base, head)

	var headPermits []rule
	var headForbids []rule
	for _, r := range head.Rules {
		if r.Effect == EffectPermit {
			headPermits = append(headPermits, r)
		} else {
			headForbids = append(headForbids, r)
		}
	}
	var basePermits []rule
	var baseForbids []rule
	for _, r := range base.Rules {
		if r.Effect == EffectPermit {
			basePermits = append(basePermits, r)
		} else {
			baseForbids = append(baseForbids, r)
		}
	}

	headUncondAllow := head.Format == FormatRego && (head.DefaultAllow || headDenyOnly)
	baseUncondAllow := base.Format == FormatRego && (base.DefaultAllow || baseDenyOnly)

	if head.Format == FormatRego && head.DefaultDeny {
		return nil, false, nil
	}

	effectiveHeadPermits := headPermits
	if headUncondAllow {
		effectiveHeadPermits = []rule{{
			ID:     "default_or_implicit_allow",
			Effect: EffectPermit,
			When:   []*expr{{Kind: exprBool, BoolVal: true}},
		}}
	}

	for _, pH := range effectiveHeadPermits {
		// Case A: head permits via pH, no head forbid fires, and base has no matching permit.
		if !baseUncondAllow {
			mustTrue := []rule{pH}
			mustFalse := make([]rule, 0, len(headForbids)+len(basePermits))
			mustFalse = append(mustFalse, headForbids...)
			mustFalse = append(mustFalse, basePermits...)
			req, ok, err := s.solve(mustTrue, mustFalse)
			if err != nil {
				return nil, false, err
			}
			if ok {
				return buildVerifiedCE(base, head, req, obligationID, pH.ID, "base does not permit request allowed by head", baseDenyOnly, headDenyOnly)
			}
		}

		// Case B: head permits via pH, no head forbid fires, and base explicitly forbids via fB.
		if base.Format == FormatRego && base.DefaultDeny {
			mustTrue := []rule{pH}
			req, ok, err := s.solve(mustTrue, headForbids)
			if err != nil {
				return nil, false, err
			}
			if ok {
				return buildVerifiedCE(base, head, req, obligationID, pH.ID, "base default_deny forbids request allowed by head", baseDenyOnly, headDenyOnly)
			}
		}
		for _, fB := range baseForbids {
			mustTrue := []rule{pH, fB}
			req, ok, err := s.solve(mustTrue, headForbids)
			if err != nil {
				return nil, false, err
			}
			if ok {
				return buildVerifiedCE(base, head, req, obligationID, pH.ID, fmt.Sprintf("head bypasses base forbid/deny %q", fB.ID), baseDenyOnly, headDenyOnly)
			}
		}
	}

	return nil, false, nil
}

// hasRemovedOrNarrowedForbid reports whether any request forbidden by base is no longer forbidden by head.
func hasRemovedOrNarrowedForbid(base, head *policyBundle, obligationID string) (bool, error) {
	baseForbids := &policyBundle{Format: FormatCedar}
	headForbids := &policyBundle{Format: FormatCedar}
	for _, r := range base.Rules {
		if r.Effect == EffectForbid {
			cp := r
			cp.Effect = EffectPermit
			baseForbids.Rules = append(baseForbids.Rules, cp)
		}
	}
	if len(baseForbids.Rules) == 0 {
		return false, nil
	}
	for _, r := range head.Rules {
		if r.Effect == EffectForbid {
			cp := r
			cp.Effect = EffectPermit
			headForbids.Rules = append(headForbids.Rules, cp)
		}
	}
	_, dropped, err := checkContainment(headForbids, baseForbids, obligationID, false, false)
	return dropped, err
}

var errModelMismatch = errors.New("candidate counterexample failed evaluator reproduction")

func buildVerifiedCE(base, head *policyBundle, req request, obligationID, headRuleID, detail string, baseDenyOnly, headDenyOnly bool) (*model.Counterexample, bool, error) {
	baseDec := evaluateBundle(base, req, baseDenyOnly)
	headDec := evaluateBundle(head, req, headDenyOnly)
	if baseDec.Allowed || !headDec.Allowed {
		return nil, false, fmt.Errorf("%w: base=%t head=%t", errModelMismatch, baseDec.Allowed, headDec.Allowed)
	}

	input := make(map[string]any)
	if head.Format == FormatCedar {
		for i, slot := range allSlots {
			entry := map[string]any{
				"type": req.Slots[i].Entity.Type,
				"id":   req.Slots[i].Entity.ID,
			}
			if len(req.Slots[i].Parents) > 0 {
				parents := make([]string, len(req.Slots[i].Parents))
				for j, p := range req.Slots[i].Parents {
					parents[j] = p.String()
				}
				entry["parents"] = parents
			}
			input[string(slot)] = entry
		}
		if len(req.Attrs) > 0 {
			attrs := make(map[string]any, len(req.Attrs))
			for _, k := range slices.Sorted(maps.Keys(req.Attrs)) {
				displayKey := k
				if segs, ok := decodeAttrKey(k); ok {
					displayKey = formatDisplayAttrKey(segs)
				}
				attrs[displayKey] = req.Attrs[k].display()
			}
			input["attrs"] = attrs
		}
	} else {
		missingPrefixes := make(map[string]bool)
		presentKeys := slices.Sorted(maps.Keys(req.Attrs))
		for _, k := range presentKeys {
			if req.Attrs[k].Kind == ValueMissing {
				missingPrefixes[k] = true
			}
		}
		hasPresentChild := make(map[string]bool)
		for _, k := range presentKeys {
			if req.Attrs[k].Kind == ValueMissing {
				continue
			}
			segs, ok := decodeAttrKey(k)
			if !ok {
				return nil, false, fmt.Errorf("%w: invalid attribute path key %q", errModelMismatch, k)
			}
			for n := 1; n < len(segs); n++ {
				parentKey := encodeAttrKey(segs[:n])
				if missingPrefixes[parentKey] {
					return nil, false, fmt.Errorf("%w: parent attribute %v is missing while child %v is present", errModelMismatch, segs[:n], segs)
				}
				hasPresentChild[parentKey] = true
			}
		}
		regInput := make(map[string]any)
		for _, k := range presentKeys {
			v := req.Attrs[k]
			if v.Kind == ValueMissing {
				continue
			}
			// A fresh sentinel parent with concrete child keys materializes as that nested object.
			if v.Kind == ValueSentinel && hasPresentChild[k] {
				continue
			}
			segs, ok := decodeAttrKey(k)
			if !ok {
				return nil, false, fmt.Errorf("%w: invalid attribute path key %q", errModelMismatch, k)
			}
			if err := setNestedInput(regInput, segs, v.display()); err != nil {
				return nil, false, fmt.Errorf("%w: %w", errModelMismatch, err)
			}
		}
		input["input"] = regInput
	}

	summary := fmt.Sprintf("head policy (%s) allows request denied by base policy: %s", headRuleID, detail)
	if baseDec.MatchedForbidID != "" {
		summary = fmt.Sprintf("head policy (%s) allows request forbidden by base rule %q", headRuleID, baseDec.MatchedForbidID)
	}
	return &model.Counterexample{
		ObligationID:            obligationID,
		Summary:                 summary,
		Input:                   input,
		BaseResult:              "deny",
		HeadResult:              "allow",
		ReproducibleInEvaluator: true,
	}, true, nil
}

func (s *containmentSolver) solve(mustTrue, mustFalse []rule) (request, bool, error) {
	s.slotIDAssign = [3]int{-1, -1, -1}
	for i := range 3 {
		for j := range s.inAssign[i] {
			s.inAssign[i][j] = -1
		}
	}
	for i := range s.attrAssign {
		s.attrAssign[i] = -1
	}

	s.solution = request{}
	ok, err := s.search(mustTrue, mustFalse)
	if err != nil {
		return request{}, false, err
	}
	if !ok {
		return request{}, false, nil
	}
	return s.solution, true, nil
}

func (s *containmentSolver) search(mustTrue, mustFalse []rule) (bool, error) {
	s.nodes++
	if s.nodes > MaxSolverNodes {
		return false, errBudgetExceeded
	}

	var pickVar varRef
	havePick := false

	for _, r := range mustTrue {
		tv, dep, hasDep := s.partialEvalRule(r)
		if tv == triFalse || tv == triErr {
			return false, nil
		}
		if tv == triUnknown && !havePick && hasDep {
			pickVar = dep
			havePick = true
		}
	}
	for _, r := range mustFalse {
		tv, dep, hasDep := s.partialEvalRule(r)
		if tv == triTrue {
			return false, nil
		}
		if tv == triUnknown && !havePick && hasDep {
			pickVar = dep
			havePick = true
		}
	}

	if !havePick {
		// Materialize before recursive frames unwind and clear assignments.
		s.solution = s.materialize()
		return true, nil
	}

	switch pickVar.kind {
	case varSlotID:
		slot := pickVar.slot
		for idx, ent := range s.slotDomains[slot] {
			// Enforce reflexivity: if ent ∈ inTargets[slot], inAssign[slot][ent] cannot be false.
			forcedIn := -1
			if inIdx, exists := s.inTargetIdx[slot][ent]; exists {
				if s.inAssign[slot][inIdx] == 0 {
					continue
				}
				if s.inAssign[slot][inIdx] == -1 {
					forcedIn = inIdx
					s.inAssign[slot][inIdx] = 1
				}
			}
			s.slotIDAssign[slot] = idx
			ok, err := s.search(mustTrue, mustFalse)
			s.slotIDAssign[slot] = -1
			if forcedIn >= 0 {
				s.inAssign[slot][forcedIn] = -1
			}
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil

	case varSlotIn:
		slot := pickVar.slot
		inIdx := pickVar.inIdx
		target := s.inTargets[slot][inIdx]
		// Prefer false first so counterexamples omit unnecessary parent hierarchies.
		for _, val := range [2]int{0, 1} {
			if val == 0 && s.slotIDAssign[slot] >= 0 && s.slotDomains[slot][s.slotIDAssign[slot]] == target {
				continue
			}
			s.inAssign[slot][inIdx] = val
			ok, err := s.search(mustTrue, mustFalse)
			s.inAssign[slot][inIdx] = -1
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil

	case varAttr:
		aid := pickVar.attrID
		for idx, val := range s.attrDomains[aid] {
			if s.hasAttrPathConflict(aid, val) {
				continue
			}
			s.attrAssign[aid] = idx
			ok, err := s.search(mustTrue, mustFalse)
			s.attrAssign[aid] = -1
			if err != nil || ok {
				return ok, err
			}
		}
		return false, nil
	}
	return false, nil
}

func (s *containmentSolver) partialEvalRule(r rule) (triVal, varRef, bool) {
	if s.format == FormatCedar {
		unknown := false
		var firstDep varRef
		for i := range 3 {
			tv, dep, hasDep := s.partialEvalSlotConstraint(r.Constraints[i])
			if tv == triFalse {
				return triFalse, varRef{}, false
			}
			if tv == triUnknown && !unknown {
				unknown = true
				firstDep = dep
				_ = hasDep
			}
		}
		for _, w := range r.When {
			tv, dep, hasDep := s.partialEvalCedarExpr(w)
			if tv == triFalse || tv == triErr {
				return triFalse, varRef{}, false
			}
			if tv == triUnknown && !unknown {
				unknown = true
				firstDep = dep
				_ = hasDep
			}
		}
		for _, u := range r.Unless {
			tv, dep, hasDep := s.partialEvalCedarExpr(u)
			if tv == triTrue || tv == triErr {
				return triFalse, varRef{}, false
			}
			if tv == triUnknown && !unknown {
				unknown = true
				firstDep = dep
				_ = hasDep
			}
		}
		if unknown {
			return triUnknown, firstDep, true
		}
		return triTrue, varRef{}, false
	}

	unknown := false
	var firstDep varRef
	for _, w := range r.When {
		tv, dep, hasDep := s.partialEvalRegoExpr(w)
		if tv == triFalse {
			return triFalse, varRef{}, false
		}
		if tv == triUnknown && !unknown {
			unknown = true
			firstDep = dep
			_ = hasDep
		}
	}
	if unknown {
		return triUnknown, firstDep, true
	}
	return triTrue, varRef{}, false
}

func (s *containmentSolver) partialEvalSlotConstraint(sc slotConstraint) (triVal, varRef, bool) {
	idx := slotIndex(sc.Slot)
	if idx < 0 {
		return triFalse, varRef{}, false
	}
	if sc.HasIs {
		if s.slotIDAssign[idx] < 0 {
			return triUnknown, varRef{kind: varSlotID, slot: idx}, true
		}
		if s.slotDomains[idx][s.slotIDAssign[idx]].Type != sc.IsType {
			return triFalse, varRef{}, false
		}
	}
	switch sc.Op {
	case slotOpAny:
		return triTrue, varRef{}, false
	case slotOpEq:
		if len(sc.Entities) != 1 {
			return triFalse, varRef{}, false
		}
		return s.partialEvalSlotEq(idx, sc.Entities[0])
	case slotOpIn:
		return s.partialEvalSlotIn(idx, sc.Entities)
	default:
		return triFalse, varRef{}, false
	}
}

func (s *containmentSolver) partialEvalSlotEq(slot int, target Entity) (triVal, varRef, bool) {
	if s.slotIDAssign[slot] < 0 {
		return triUnknown, varRef{kind: varSlotID, slot: slot}, true
	}
	if s.slotDomains[slot][s.slotIDAssign[slot]] == target {
		return triTrue, varRef{}, false
	}
	return triFalse, varRef{}, false
}

func (s *containmentSolver) partialEvalSlotIn(slot int, targets []Entity) (triVal, varRef, bool) {
	if len(targets) == 0 {
		return triFalse, varRef{}, false
	}
	unknown := false
	var firstDep varRef
	for _, target := range targets {
		if s.slotIDAssign[slot] >= 0 && s.slotDomains[slot][s.slotIDAssign[slot]] == target {
			return triTrue, varRef{}, false
		}
		inIdx, exists := s.inTargetIdx[slot][target]
		if !exists {
			continue
		}
		switch s.inAssign[slot][inIdx] {
		case 1:
			return triTrue, varRef{}, false
		case -1:
			if !unknown {
				unknown = true
				firstDep = varRef{kind: varSlotIn, slot: slot, inIdx: inIdx}
			}
		}
	}
	if unknown {
		return triUnknown, firstDep, true
	}
	return triFalse, varRef{}, false
}

func (s *containmentSolver) partialEvalCedarExpr(e *expr) (triVal, varRef, bool) {
	if e == nil {
		return triErr, varRef{}, false
	}
	switch e.Kind {
	case exprBool:
		if e.BoolVal {
			return triTrue, varRef{}, false
		}
		return triFalse, varRef{}, false
	case exprNot:
		tv, dep, hasDep := s.partialEvalCedarExpr(e.Left)
		switch tv {
		case triTrue:
			return triFalse, varRef{}, false
		case triFalse:
			return triTrue, varRef{}, false
		case triErr:
			return triErr, varRef{}, false
		default:
			return triUnknown, dep, hasDep
		}
	case exprAnd:
		l, ldep, lhas := s.partialEvalCedarExpr(e.Left)
		if l == triFalse || l == triErr {
			return l, varRef{}, false
		}
		if l == triUnknown {
			return triUnknown, ldep, lhas
		}
		return s.partialEvalCedarExpr(e.Right)
	case exprOr:
		l, ldep, lhas := s.partialEvalCedarExpr(e.Left)
		if l == triTrue || l == triErr {
			return l, varRef{}, false
		}
		if l == triUnknown {
			return triUnknown, ldep, lhas
		}
		return s.partialEvalCedarExpr(e.Right)
	case exprSlotEq:
		return s.partialEvalSlotEq(slotIndex(e.Slot), e.Entity)
	case exprSlotIn:
		return s.partialEvalSlotIn(slotIndex(e.Slot), e.Entities)
	case exprSlotIs:
		idx := slotIndex(e.Slot)
		if s.slotIDAssign[idx] < 0 {
			return triUnknown, varRef{kind: varSlotID, slot: idx}, true
		}
		if s.slotDomains[idx][s.slotIDAssign[idx]].Type == e.TypeName {
			return triTrue, varRef{}, false
		}
		return triFalse, varRef{}, false
	case exprAttrHas, exprAttrBareBool, exprAttrEq, exprAttrNeq, exprAttrIn:
		aid, ok := s.attrIdx[e.AttrKey]
		if !ok {
			return triErr, varRef{}, false
		}
		if s.attrAssign[aid] < 0 {
			return triUnknown, varRef{kind: varAttr, attrID: aid}, true
		}
		v := s.attrDomains[aid][s.attrAssign[aid]]
		return evalAttrExprCedar(e, v), varRef{}, false
	default:
		return triErr, varRef{}, false
	}
}

func evalAttrExprCedar(e *expr, v Value) triVal {
	if e.Kind == exprAttrHas {
		if v.Kind != ValueMissing {
			return triTrue
		}
		return triFalse
	}
	if v.Kind == ValueMissing {
		return triErr
	}
	switch e.Kind {
	case exprAttrBareBool:
		if v.Kind != ValueBool {
			return triErr
		}
		if v.Bool {
			return triTrue
		}
		return triFalse
	case exprAttrEq:
		if v.equal(e.Value) {
			return triTrue
		}
		return triFalse
	case exprAttrNeq:
		if !v.equal(e.Value) {
			return triTrue
		}
		return triFalse
	case exprAttrIn:
		for _, cand := range e.Values {
			if v.equal(cand) {
				return triTrue
			}
		}
		return triFalse
	default:
		return triErr
	}
}

func (s *containmentSolver) partialEvalRegoExpr(e *expr) (triVal, varRef, bool) {
	if e == nil {
		return triFalse, varRef{}, false
	}
	switch e.Kind {
	case exprBool:
		if e.BoolVal {
			return triTrue, varRef{}, false
		}
		return triFalse, varRef{}, false
	case exprNot:
		tv, dep, hasDep := s.partialEvalRegoExpr(e.Left)
		switch tv {
		case triTrue:
			return triFalse, varRef{}, false
		case triFalse:
			return triTrue, varRef{}, false
		default:
			return triUnknown, dep, hasDep
		}
	case exprAttrBareBool, exprAttrEq, exprAttrNeq, exprAttrIn:
		aid, ok := s.attrIdx[e.AttrKey]
		if !ok {
			return triFalse, varRef{}, false
		}
		if s.attrAssign[aid] < 0 {
			return triUnknown, varRef{kind: varAttr, attrID: aid}, true
		}
		v := s.attrDomains[aid][s.attrAssign[aid]]
		if evalAttrExprRego(e, v) {
			return triTrue, varRef{}, false
		}
		return triFalse, varRef{}, false
	default:
		return triFalse, varRef{}, false
	}
}

func evalAttrExprRego(e *expr, v Value) bool {
	if v.Kind == ValueMissing {
		return false
	}
	switch e.Kind {
	case exprAttrBareBool:
		return v.Kind != ValueBool || v.Bool
	case exprAttrEq:
		return v.equal(e.Value)
	case exprAttrNeq:
		return !v.equal(e.Value)
	case exprAttrIn:
		for _, cand := range e.Values {
			if v.equal(cand) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func (s *containmentSolver) hasAttrPathConflict(aid int, val Value) bool {
	if s.format != FormatRego {
		return false
	}
	if val.Kind == ValueMissing {
		for _, cid := range s.attrChildren[aid] {
			if s.attrAssign[cid] >= 0 && s.attrDomains[cid][s.attrAssign[cid]].Kind != ValueMissing {
				return true
			}
		}
		return false
	}
	if val.Kind != ValueSentinel {
		// Scalar parent values cannot coexist with any present nested child key.
		for _, cid := range s.attrChildren[aid] {
			if s.attrAssign[cid] >= 0 && s.attrDomains[cid][s.attrAssign[cid]].Kind != ValueMissing {
				return true
			}
		}
	}
	for _, pid := range s.attrParents[aid] {
		if s.attrAssign[pid] >= 0 {
			pk := s.attrDomains[pid][s.attrAssign[pid]].Kind
			if pk != ValueSentinel {
				return true
			}
		}
	}
	return false
}

func (s *containmentSolver) materialize() request {
	var req request
	if s.format == FormatCedar {
		for i := range 3 {
			idx := s.slotIDAssign[i]
			if idx < 0 {
				idx = len(s.slotDomains[i]) - 1 // prefer sentinel for unconstrained slots
			}
			ent := s.slotDomains[i][idx]
			var parents []Entity
			for j, target := range s.inTargets[i] {
				if s.inAssign[i][j] == 1 && target != ent {
					parents = append(parents, target)
				}
			}
			req.Slots[i] = slotValue{Entity: ent, Parents: parents}
		}
	}
	if len(s.attrNames) > 0 {
		req.Attrs = make(map[string]Value, len(s.attrNames))
		for i, name := range s.attrNames {
			idx := s.attrAssign[i]
			if idx < 0 {
				// If an ancestor is assigned missing in Rego, descendants must also be missing.
				if s.format == FormatRego {
					parentMissing := false
					for _, pid := range s.attrParents[i] {
						if s.attrAssign[pid] >= 0 && s.attrDomains[pid][s.attrAssign[pid]].Kind == ValueMissing {
							parentMissing = true
							break
						}
					}
					if parentMissing {
						req.Attrs[name] = missingValue
						continue
					}
				}
				// Use this attribute's fresh non-colliding sentinel for unconstrained attributes.
				req.Attrs[name] = s.attrSentinels[i]
				continue
			}
			req.Attrs[name] = s.attrDomains[i][idx]
		}
	}
	return req
}

func setNestedInput(root map[string]any, segs []string, val any) error {
	cur := root
	for i := range len(segs) - 1 {
		seg := segs[i]
		existing, ok := cur[seg]
		if !ok {
			child := make(map[string]any)
			cur[seg] = child
			cur = child
			continue
		}
		child, isMap := existing.(map[string]any)
		if !isMap {
			return fmt.Errorf("conflicting nested input path segment %q", seg)
		}
		cur = child
	}
	leaf := segs[len(segs)-1]
	if existing, ok := cur[leaf]; ok {
		if _, isMap := existing.(map[string]any); isMap {
			return fmt.Errorf("conflicting leaf input path segment %q", leaf)
		}
	}
	cur[leaf] = val
	return nil
}

func formatDisplayAttrKey(segs []string) string {
	var b strings.Builder
	for i, seg := range segs {
		if isPlainAttrIdent(seg) {
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(seg)
			continue
		}
		b.WriteByte('[')
		b.WriteString(strconv.Quote(seg))
		b.WriteByte(']')
	}
	return b.String()
}

func isPlainAttrIdent(s string) bool {
	if s == "" || !isIdentStart(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		if !isIdentCont(s[i]) {
			return false
		}
	}
	return true
}
