package scanner

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

type haproxySATResult int

const (
	haproxySATFalse haproxySATResult = iota
	haproxySATTrue
	haproxySATUnknown
)

type haproxyEvalMode int

const (
	haproxyEvalGeneral haproxyEvalMode = iota
	haproxyEvalTail
	haproxyEvalFixedTarget
)

type haproxyRuleKind int

const (
	haproxyRuleConstFalse haproxyRuleKind = iota
	haproxyRuleConstTrue
	haproxyRuleDNF
	haproxyRuleNotDNF
)

type haproxyEvalRule struct {
	kind     haproxyRuleKind
	branches [][]int
}

func (r haproxyEvalRule) negated() haproxyEvalRule {
	switch r.kind {
	case haproxyRuleConstFalse:
		return haproxyEvalRule{kind: haproxyRuleConstTrue}
	case haproxyRuleConstTrue:
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	case haproxyRuleDNF:
		return haproxyEvalRule{kind: haproxyRuleNotDNF, branches: r.branches}
	case haproxyRuleNotDNF:
		return haproxyEvalRule{kind: haproxyRuleDNF, branches: r.branches}
	default:
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}
}

type haproxyTableEntryPresence uint8

const (
	haproxyEntryAbsent haproxyTableEntryPresence = iota
	haproxyEntryConditional
	haproxyEntryPresent
)

type haproxyEvalContext struct {
	sectionACLs       map[string]haproxyNamedACL
	defaultsACLs      map[string]haproxyNamedACL
	canon             haproxyFetchCanon
	aclScope          string
	mapFetch          func(haproxyRateFetch) haproxyRateFetch
	tableStoresRate   func(rawTableName, rateType string) (tableExists, storesRate bool)
	tableKeySpec      func(globalTableName string) haproxyStickTableKeySpec
	tableHasAnyEntry  func(globalTableName string) bool
	knownBackend      func(name string) bool
	maxBackendNameLen int
}

func (ctx *haproxyEvalContext) canonicalizeFetch(raw haproxyRateFetch) haproxyRateFetch {
	cf := ctx.canon.canonicalize(raw)
	if ctx.mapFetch != nil {
		cf = ctx.mapFetch(cf)
	}
	return cf
}

func (ctx *haproxyEvalContext) isUnstoredTableFetch(raw haproxyRateFetch) bool {
	if ctx == nil || ctx.tableStoresRate == nil {
		return false
	}
	if raw.usesSlot && raw.tableName == "" {
		return false
	}
	exists, stores := ctx.tableStoresRate(raw.tableName, raw.rateType)
	return exists && !stores
}

// unstoredTableEntryPresence classifies whether key `trackKey` in `globalTable`
// is guaranteed present, guaranteed absent, or conditionally tracked. In HAProxy
// (stick_table.c), looking up an unstored counter on an absent entry returns
// numeric 0, while looking up an unstored counter on an existing entry fails
// the sample fetch (positive ACL match evaluates FALSE).
func (ctx *haproxyEvalContext) unstoredTableEntryPresence(globalTable, trackKey string, snap haproxySlotBindSnap) haproxyTableEntryPresence {
	if trackKey != "" && snap.hasUncondEntry(haproxyTableKey{tableName: globalTable, trackKey: trackKey}) {
		return haproxyEntryPresent
	}
	if ctx != nil && ctx.tableHasAnyEntry != nil && ctx.tableHasAnyEntry(globalTable) {
		return haproxyEntryConditional
	}
	return haproxyEntryAbsent
}

func (ctx *haproxyEvalContext) unstoredFetchState(raw haproxyRateFetch, snap haproxySlotBindSnap, ep haproxyMutationEpochs) (haproxyFetchConstState, bool) {
	if !ctx.isUnstoredTableFetch(raw) {
		return haproxyFetchDynamic, false
	}
	if raw.usesSlot {
		n := snap.len(raw.slot)
		if n == 0 {
			return haproxyFetchUnavailable, true
		}
		globalTbl := ctx.canonicalizeFetch(haproxyRateFetch{tableName: raw.tableName}).tableName
		allPresent := true
		allAbsent := true
		for i := 0; i < n; i++ {
			ev := snap.at(raw.slot, i)
			if ev.globalTable == globalTbl {
				allAbsent = false
				continue
			}
			switch ctx.unstoredTableEntryPresence(globalTbl, ev.trackKey, snap) {
			case haproxyEntryPresent:
				allAbsent = false
			case haproxyEntryAbsent:
				allPresent = false
			default:
				allPresent = false
				allAbsent = false
			}
		}
		if allPresent {
			return haproxyFetchUnavailable, true
		}
		if allAbsent && ctx.canon.slotUncondBound[raw.slot] {
			return haproxyFetchZero, true
		}
		return haproxyFetchCondZero, true
	}
	cf := ctx.canonicalizeFetch(raw)
	if raw.isSrc && (ep.src > 0 || ep.global > 0) {
		cf.trackKey = resolveHAProxySrcTrackKey(ep)
	}
	switch ctx.unstoredTableEntryPresence(cf.tableName, cf.trackKey, snap) {
	case haproxyEntryPresent:
		return haproxyFetchUnavailable, true
	case haproxyEntryAbsent:
		return haproxyFetchZero, true
	default:
		return haproxyFetchCondZero, true
	}
}

type haproxyRuleInput struct {
	ruleID          int
	isTerminal      bool
	rest            []haproxyTok
	hasNoCond       bool
	hasParsedCond   bool
	polarity        string
	condTokens      []string
	parsedBranches  [][]haproxyCondTerm
	ctx             *haproxyEvalContext
	fetchState      func(haproxyRateFetch) haproxyFetchConstState
	zeroCanonFetch  func(haproxyRateFetch) bool
	epochs          haproxyMutationEpochs
	slotBinds       haproxySlotBindSnap
	requireTrackKey string
	keyPosCW        *haproxyCondWrite
	keyNegCWs       []*haproxyCondWrite
}

func (r haproxyRuleInput) isZeroCanon(cf, raw haproxyRateFetch) bool {
	if r.zeroCanonFetch != nil {
		return r.zeroCanonFetch(cf)
	}
	if r.fetchState != nil {
		return r.fetchState(raw) == haproxyFetchZero
	}
	return false
}

func resolveHAProxySlotFetch(raw haproxyRateFetch, ev haproxySlotBindEvent, ctx *haproxyEvalContext) haproxyRateFetch {
	if raw.tableName != "" && ctx != nil {
		cf := ctx.canonicalizeFetch(haproxyRateFetch{
			usesSlot:  false,
			isSrc:     ev.trackKey == "src",
			trackKey:  ev.trackKey,
			tableName: raw.tableName,
			rateType:  raw.rateType,
		})
		if ctx.tableKeySpec != nil {
			cf.trackKey = canonicalizeHAProxyTableTrackKey(cf.trackKey, ctx.tableKeySpec(cf.tableName))
		}
		return cf
	}
	return haproxyRateFetch{
		usesSlot:  false,
		isSrc:     ev.trackKey == "src",
		trackKey:  ev.trackKey,
		tableName: ev.globalTable,
		rateType:  raw.rateType,
	}
}

func haproxyRuleCondition(r haproxyRuleInput) (polarity string, branches [][]haproxyCondTerm, hasCond bool) {
	if r.hasNoCond {
		return "", nil, false
	}
	if r.parsedBranches != nil {
		return r.polarity, r.parsedBranches, true
	}
	if r.hasParsedCond {
		return r.polarity, parseHAProxyCondBranches(r.condTokens), true
	}
	pol, condTokens, ok := findHAProxyActionCondition(r.rest)
	if !ok {
		return "", nil, false
	}
	return pol, parseHAProxyCondBranches(condTokens), true
}

func haproxyIsFloodMonotonicRateType(rateType string) bool {
	switch rateType {
	case "http_req_rate", "conn_rate", "sess_rate", "bytes_in_rate", "bytes_out_rate":
		return true
	default:
		return false
	}
}

func makeHAProxyTailInfCheck(
	targetKeys map[haproxyTableKey]bool,
	uncondTrackedKeys map[haproxyTableKey]bool,
) func(haproxyRateFetch) bool {
	targetTrackKeys := make(map[string]bool, len(targetKeys))
	for tk := range targetKeys {
		if tk.trackKey != "" {
			targetTrackKeys[tk.trackKey] = true
		}
	}
	return func(cf haproxyRateFetch) bool {
		if !haproxyIsFloodMonotonicRateType(cf.rateType) {
			return false
		}
		if cf.usesSlot {
			return false
		}
		key := haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}
		if targetKeys[key] {
			return true
		}
		if cf.trackKey == "" {
			for tk := range targetKeys {
				if tk.tableName == cf.tableName {
					return true
				}
			}
			for uk := range uncondTrackedKeys {
				if uk.tableName == cf.tableName && targetTrackKeys[uk.trackKey] {
					return true
				}
			}
			return false
		}
		if uncondTrackedKeys[key] && targetTrackKeys[cf.trackKey] {
			return true
		}
		return false
	}
}

func haproxyTermHasRateUpperBound(
	term haproxyCondTerm,
	ruleInverted bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if _, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
		return false
	}
	effectiveInverted := ruleInverted != term.negated
	predsHaveUB := func(preds []haproxyRatePredicate) bool {
		if !effectiveInverted {
			for _, p := range preds {
				if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
					continue
				}
				if p.enforcesUpperBound(false) {
					return true
				}
			}
			return false
		}
		hasDynamicUB := false
		for _, p := range preds {
			if fetchState != nil {
				switch fetchState(p.fetch) {
				case haproxyFetchUnavailable:
					continue
				case haproxyFetchZero, haproxyFetchCondZero:
					if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
						return false
					}
					continue
				case haproxyFetchDynamic:
				}
			}
			if !p.enforcesUpperBound(true) {
				return false
			}
			hasDynamicUB = true
		}
		return hasDynamicUB
	}
	if term.isAnon {
		preds, ok := parseHAProxyRatePredicates(term.anonTokens)
		if !ok || len(preds) == 0 {
			return false
		}
		return predsHaveUB(preds)
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
	if !ok || len(acl.ratePreds) == 0 || acl.alwaysTrue {
		return false
	}
	if effectiveInverted && acl.hasNonRate {
		return false
	}
	return predsHaveUB(acl.ratePreds)
}

func haproxyExtractNonRateDenyShortCircuit(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) (haproxyPhase4Rule, bool) {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond {
		return haproxyPhase4Rule{
			isTerminal: true,
			rest:       rest,
		}, true
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return haproxyPhase4Rule{}, false
	}
	if polarity == "unless" {
		hasLive := false
		allUpperBound := true
		for _, br := range branches {
			if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
				continue
			}
			hasLive = true
			brHasUB := false
			for _, term := range br {
				if haproxyTermHasRateUpperBound(term, true, sectionACLs, defaultsACLs, canon, fetchState) {
					brHasUB = true
					break
				}
			}
			if !brHasUB {
				allUpperBound = false
				break
			}
		}
		if !hasLive {
			// Every branch of `unless <cond>` is identically false (e.g. an unbound slot check),
			// making this terminal deny unconditionally true for every request.
			return haproxyPhase4Rule{
				isTerminal: true,
			}, true
		}
		if allUpperBound {
			return haproxyPhase4Rule{}, false
		}
		return haproxyPhase4Rule{
			isTerminal: true,
			rest:       rest,
		}, true
	}
	var nonRateBranches [][]haproxyCondTerm
	for _, br := range branches {
		if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
			continue
		}
		brHasUB := false
		for _, term := range br {
			if haproxyTermHasRateUpperBound(term, false, sectionACLs, defaultsACLs, canon, fetchState) {
				brHasUB = true
				break
			}
		}
		if !brHasUB {
			nonRateBranches = append(nonRateBranches, br)
		}
	}
	if len(nonRateBranches) == 0 {
		return haproxyPhase4Rule{}, false
	}
	if len(nonRateBranches) == len(branches) {
		return haproxyPhase4Rule{
			isTerminal: true,
			rest:       rest,
		}, true
	}
	return haproxyPhase4Rule{
		isTerminal:     true,
		polarity:       "if",
		parsedBranches: nonRateBranches,
	}, true
}

type haproxyFetchIntervalEnc struct {
	pts  []int
	vars []int
}

type haproxyFetchSubsetKey struct {
	fetch haproxyRateFetch
	mask  uint64
}

func haproxyIntervalsContain(ivs []haproxyRateInterval, v int) bool {
	for _, iv := range ivs {
		if v >= iv.lo && v <= iv.hi {
			return true
		}
	}
	return false
}

func haproxyCompareRateFetch(a, b haproxyRateFetch) int {
	if a.usesSlot != b.usesSlot {
		if !a.usesSlot {
			return -1
		}
		return 1
	}
	if a.isSrc != b.isSrc {
		if !a.isSrc {
			return -1
		}
		return 1
	}
	if a.slot != b.slot {
		if a.slot < b.slot {
			return -1
		}
		return 1
	}
	if a.trackKey != b.trackKey {
		return strings.Compare(a.trackKey, b.trackKey)
	}
	if a.tableName != b.tableName {
		return strings.Compare(a.tableName, b.tableName)
	}
	return strings.Compare(a.rateType, b.rateType)
}

func sortHAProxyRateFetchKeys[V any](m map[haproxyRateFetch]V) []haproxyRateFetch {
	keys := make([]haproxyRateFetch, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return haproxyCompareRateFetch(keys[i], keys[j]) < 0
	})
	return keys
}

func haproxyCollectFetchBreakpoints(
	rules []haproxyRuleInput,
	extraRule *haproxyRuleInput,
	bindAsserts []haproxySlotBindAssert,
	isTargetFetch func(haproxyRateFetch) bool,
	filter func(haproxyRateFetch) bool,
	prepWork *int,
	sectionPrepWork *int,
) (map[haproxyRateFetch][]int, bool) {
	type haproxySlotPrefixKey struct {
		store *haproxySlotBindStore
		slot  int
	}
	var ptsSet map[haproxyRateFetch]map[int]bool
	var seenEv map[int]bool
	var seenSC map[int]bool
	var seenCW map[int]bool
	var visitedSlotPrefix map[haproxySlotPrefixKey]int
	budgetOK := true

	charge := func() bool {
		if !budgetOK {
			return false
		}
		if prepWork != nil {
			*prepWork++
			if *prepWork > haproxyMaxSATPrepWork {
				budgetOK = false
				return false
			}
		}
		if sectionPrepWork != nil {
			*sectionPrepWork++
			if *sectionPrepWork > haproxyMaxSectionSATPrepWork {
				budgetOK = false
				return false
			}
		}
		return true
	}

	recordIntervals := func(cf haproxyRateFetch, ivs []haproxyRateInterval) {
		if filter != nil && !filter(cf) {
			return
		}
		if ptsSet == nil {
			ptsSet = make(map[haproxyRateFetch]map[int]bool)
		}
		pts := ptsSet[cf]
		if pts == nil {
			pts = map[int]bool{0: true}
			ptsSet[cf] = pts
		}
		for _, iv := range ivs {
			pts[iv.lo] = true
			if iv.hi < math.MaxInt {
				pts[iv.hi+1] = true
			}
		}
	}

	var collectRule func(r haproxyRuleInput)

	visitCondWrite := func(cw *haproxyCondWrite) {
		for cur := cw; cur != nil; cur = cur.prev {
			if !charge() {
				return
			}
			if cur.id != 0 {
				if seenCW[cur.id] {
					return
				}
				if seenCW == nil {
					seenCW = make(map[int]bool)
				}
				seenCW[cur.id] = true
			}
			collectRule(haproxyRuleInput{
				hasParsedCond:  true,
				polarity:       cur.polarity,
				condTokens:     cur.condTokens,
				ctx:            cur.ctx,
				fetchState:     cur.fetchState,
				zeroCanonFetch: cur.zeroCanonFetch,
				epochs:         cur.prevEpochs,
				slotBinds:      cur.prevBinds,
			})
			if !budgetOK {
				return
			}
		}
	}

	visitBindEvent := func(ev haproxySlotBindEvent) {
		if !charge() {
			return
		}
		if ev.id != 0 {
			if seenEv[ev.id] {
				return
			}
			if seenEv == nil {
				seenEv = make(map[int]bool)
			}
			seenEv[ev.id] = true
		}
		for j := len(ev.priorShortCircs) - 1; j >= 0; j-- {
			sc := ev.priorShortCircs[j]
			if sc.id != 0 && seenSC[sc.id] {
				// priorShortCircs is a prefix; if element j was already visited, all 0..j were too.
				break
			}
			if !charge() {
				return
			}
			if sc.id != 0 {
				if seenSC == nil {
					seenSC = make(map[int]bool)
				}
				seenSC[sc.id] = true
			}
			collectRule(haproxyRuleInput{
				ruleID:         sc.id,
				isTerminal:     sc.isTerminal,
				rest:           sc.rest,
				hasNoCond:      sc.hasNoCond,
				polarity:       sc.polarity,
				parsedBranches: sc.parsedBranches,
				ctx:            ev.ctx,
				fetchState:     ev.scBaseState,
				zeroCanonFetch: ev.zeroCanonFetch,
				epochs:         sc.epochs,
				slotBinds:      sc.slotBinds,
			})
			if !budgetOK {
				return
			}
		}
		if ev.hasCond {
			collectRule(haproxyRuleInput{
				hasParsedCond:  true,
				polarity:       ev.polarity,
				condTokens:     ev.condTokens,
				ctx:            ev.ctx,
				fetchState:     ev.fetchState,
				zeroCanonFetch: ev.zeroCanonFetch,
				epochs:         ev.epochs,
				slotBinds:      ev.slotBinds,
			})
		}
		if ff := haproxyParseFetchField(ev.rawTrackKey); ff.isHdrValue && ff.hdrName != "" {
			if cw := ev.epochs.hdrCond(ff.hdrName); cw != nil {
				visitCondWrite(cw)
			}
		} else if ff.isVarValue && ff.varName != "" {
			if cw := ev.epochs.varCond(ff.varName); cw != nil {
				visitCondWrite(cw)
			}
		}
	}

	visitSlotPrefix := func(snap haproxySlotBindSnap, slot, count int) {
		if count <= 0 || snap.store == nil {
			return
		}
		key := haproxySlotPrefixKey{store: snap.store, slot: slot}
		if visitedSlotPrefix == nil {
			visitedSlotPrefix = make(map[haproxySlotPrefixKey]int)
		}
		for {
			idx := visitedSlotPrefix[key]
			if idx >= count {
				return
			}
			visitedSlotPrefix[key] = idx + 1
			visitBindEvent(snap.at(slot, idx))
			if !budgetOK {
				return
			}
		}
	}

	visitTableKeyBinds := func(snap haproxySlotBindSnap, globalTable, trackKey string) {
		if trackKey == "" {
			return
		}
		refs := snap.tableKeyEvents(haproxyTableKey{tableName: globalTable, trackKey: trackKey})
		if len(refs) == 0 {
			return
		}
		var slots []int
		maxCountBySlot := make(map[int]int)
		for _, ref := range refs {
			c := ref.idx + 1
			if prev, exists := maxCountBySlot[ref.slot]; !exists {
				slots = append(slots, ref.slot)
				maxCountBySlot[ref.slot] = c
			} else if c > prev {
				maxCountBySlot[ref.slot] = c
			}
		}
		for _, slot := range slots {
			visitSlotPrefix(snap, slot, maxCountBySlot[slot])
			if !budgetOK {
				return
			}
		}
	}

	collectPreds := func(raw haproxyRateFetch, ivs []haproxyRateInterval, r haproxyRuleInput) {
		if !charge() {
			return
		}
		unstored := r.ctx != nil && r.ctx.isUnstoredTableFetch(raw)
		if raw.usesSlot {
			n := r.slotBinds.len(raw.slot)
			visitSlotPrefix(r.slotBinds, raw.slot, n)
			if !budgetOK {
				return
			}
			for i := 0; i < n; i++ {
				if !charge() {
					return
				}
				ev := r.slotBinds.at(raw.slot, i)
				if raw.tableName == "" && !ev.rates[raw.rateType] {
					continue
				}
				cf := resolveHAProxySlotFetch(raw, ev, r.ctx)
				if unstored {
					if ev.globalTable != cf.tableName &&
						r.ctx.unstoredTableEntryPresence(cf.tableName, cf.trackKey, r.slotBinds) == haproxyEntryConditional {
						visitTableKeyBinds(r.slotBinds, cf.tableName, cf.trackKey)
						if !budgetOK {
							return
						}
					}
					continue
				}
				if (isTargetFetch == nil || !isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
					continue
				}
				recordIntervals(cf, ivs)
			}
			return
		}
		cf := r.ctx.canonicalizeFetch(raw)
		if raw.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
			cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
		}
		if unstored {
			if r.ctx.unstoredTableEntryPresence(cf.tableName, cf.trackKey, r.slotBinds) == haproxyEntryConditional {
				visitTableKeyBinds(r.slotBinds, cf.tableName, cf.trackKey)
			}
			return
		}
		if (isTargetFetch == nil || !isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
			return
		}
		recordIntervals(cf, ivs)
	}

	visitNonRateCondWrites := func(tokens []string, ep haproxyMutationEpochs) {
		if len(tokens) == 0 {
			return
		}
		ff := haproxyParseFetchField(tokens[0])
		if ff.dom&haproxyDomPath != 0 && ep.pathCond != nil {
			visitCondWrite(ep.pathCond)
		}
		if ff.dom&haproxyDomMethod != 0 && ep.methodCond != nil {
			visitCondWrite(ep.methodCond)
		}
		if ff.dom&haproxyDomHdr != 0 && ff.hdrName != "" {
			if cw := ep.hdrCond(ff.hdrName); cw != nil {
				visitCondWrite(cw)
			}
		}
		if ff.dom&haproxyDomVar != 0 && ff.varName != "" {
			if cw := ep.varCond(ff.varName); cw != nil {
				visitCondWrite(cw)
			}
		}
	}

	collectRule = func(r haproxyRuleInput) {
		if !charge() {
			return
		}
		_, branches, hasCond := haproxyRuleCondition(r)
		if !hasCond || r.ctx == nil {
			return
		}
		ctx := r.ctx
		for _, br := range branches {
			for _, term := range br {
				if !charge() {
					return
				}
				if term.isAnon {
					if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
						collectPreds(preds[0].fetch, haproxyIntervalsForPreds(preds), r)
						if !budgetOK {
							return
						}
						continue
					}
					visitNonRateCondWrites(term.anonTokens, r.epochs)
					if !budgetOK {
						return
					}
					continue
				}
				acl, ok := lookupHAProxyNamedACL(term.aclName, ctx.sectionACLs, ctx.defaultsACLs)
				if !ok {
					if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
						visitNonRateCondWrites(bToks, r.epochs)
					}
					continue
				}
				if len(acl.ratePreds) > 0 {
					slotPreds := make(map[haproxyRateFetch][]haproxyRatePredicate)
					nonSlotPreds := make(map[haproxyRateFetch][]haproxyRatePredicate)
					for _, p := range acl.ratePreds {
						if p.fetch.usesSlot {
							rk := haproxyRateFetch{
								usesSlot:  true,
								slot:      p.fetch.slot,
								tableName: p.fetch.tableName,
								rateType:  p.fetch.rateType,
							}
							slotPreds[rk] = append(slotPreds[rk], p)
						} else {
							cf := ctx.canonicalizeFetch(p.fetch)
							nonSlotPreds[cf] = append(nonSlotPreds[cf], p)
						}
					}
					for rk, fPreds := range slotPreds {
						collectPreds(rk, haproxyIntervalsForPreds(fPreds), r)
						if !budgetOK {
							return
						}
					}
					for _, fPreds := range nonSlotPreds {
						collectPreds(fPreds[0].fetch, haproxyIntervalsForPreds(fPreds), r)
						if !budgetOK {
							return
						}
					}
				}
				if acl.hasNonRate && !acl.nonRateCapped {
					for _, nk := range acl.nonRateKeys {
						visitNonRateCondWrites(nk.tokens, r.epochs)
						if !budgetOK {
							return
						}
					}
				}
			}
		}
	}

	for _, r := range rules {
		collectRule(r)
		if !budgetOK {
			return nil, false
		}
	}
	if extraRule != nil {
		collectRule(*extraRule)
		if !budgetOK {
			return nil, false
		}
	}
	for _, ba := range bindAsserts {
		visitSlotPrefix(ba.binds, ba.slot, ba.binds.len(ba.slot))
		if !budgetOK {
			return nil, false
		}
	}

	if len(ptsSet) == 0 {
		return nil, true
	}
	out := make(map[haproxyRateFetch][]int, len(ptsSet))
	for cf, pts := range ptsSet {
		sortedPts := make([]int, 0, len(pts))
		for p := range pts {
			sortedPts = append(sortedPts, p)
		}
		sort.Ints(sortedPts)
		out[cf] = sortedPts
	}
	return out, true
}

func haproxyCollectMergedTargetBreakpoints(
	rules []haproxyRuleInput,
	bindAsserts []haproxySlotBindAssert,
	isTargetFetch func(haproxyRateFetch) bool,
	sectionPrepWork *int,
) ([]int, bool) {
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return nil, false
	}
	prepWork := 0
	ptsMap, ok := haproxyCollectFetchBreakpoints(rules, nil, bindAsserts, isTargetFetch, isTargetFetch, &prepWork, sectionPrepWork)
	if !ok {
		return nil, false
	}
	if len(ptsMap) == 0 {
		return nil, true
	}
	mergedSet := make(map[int]bool)
	for _, pts := range ptsMap {
		for _, p := range pts {
			mergedSet[p] = true
		}
	}
	// Separate initial bootstrap (`target == 0`, before the first increment when
	// request rate is still finite) from positive finite climbing states (`>= 1`,
	// where sustained-flood monotonic counters diverge to `+inf`).
	if len(mergedSet) >= 2 && mergedSet[0] && !mergedSet[1] {
		mergedSet[1] = true
	}
	if len(mergedSet) > haproxyMaxIntervalsPerFetch {
		return nil, false
	}
	merged := make([]int, 0, len(mergedSet))
	for p := range mergedSet {
		merged = append(merged, p)
	}
	sort.Ints(merged)
	return merged, true
}

type haproxySlotLit struct {
	lit      int
	constVal bool
	isConst  bool
}

type haproxyCNFBuilder struct {
	mode          haproxyEvalMode
	isTargetFetch func(haproxyRateFetch) bool
	isTailInf     func(haproxyRateFetch) bool
	fixedVal      int

	numVars           int
	prepWork          int
	sectionPrepWork   *int
	clauses           [][]int
	atomVars          map[string]int
	exactStrFields    map[string]*haproxyExactStrTheoryField
	exactStrFieldKeys []string
	orMemo            map[string]int
	or2Memo           map[[2]int]int
	fetchEnc          map[haproxyRateFetch]haproxyFetchIntervalEnc
	subsetVar         map[haproxyFetchSubsetKey]int
	bindFiredMemo     map[int]haproxySlotLit
	bindPrefixMemo    map[int]haproxySlotLit
	bindWonMemo       map[int]haproxySlotLit
	bindInProgress    map[int]bool
	scSurviveMemo     map[int]haproxySlotLit
	condWriteMemo     map[int]haproxySlotLit
	cwInProgress      map[int]bool
	hdrCntAtMostMemo  map[haproxyHdrCntMemoKey]haproxySlotLit
	hdrCntAtLeastMemo map[haproxyHdrCntMemoKey]haproxySlotLit
	hdrCntBounds      map[haproxyHdrCntEpochKey][]haproxyHdrCntBoundEntry
	varAvailMemo      map[haproxyVarMemoKey]haproxySlotLit
	varExistsMemo     map[haproxyVarMemoKey]haproxySlotLit
	varIsIntMemo      map[haproxyVarMemoKey]haproxySlotLit
	unsat             bool
	overflow          bool
}

type haproxyHdrCntEpochKey struct {
	hdrName  string
	hdrEpoch int
	hdrAll   int
	global   int
}

type haproxyHdrCntMemoKey struct {
	epoch      haproxyHdrCntEpochKey
	isFullLine bool
	bound      int
}

type haproxyHdrCntBoundEntry struct {
	isFullLine bool
	isGE       bool
	bound      int
	lit        int
}

type haproxyVarMemoKey struct {
	varName  string
	varEpoch int
	varAll   int
	global   int
}

func newHAProxyCNFBuilder(
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	sectionPrepWork *int,
) *haproxyCNFBuilder {
	b := &haproxyCNFBuilder{
		mode:            mode,
		isTargetFetch:   isTargetFetch,
		isTailInf:       isTailInf,
		fixedVal:        fixedVal,
		sectionPrepWork: sectionPrepWork,
	}
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		b.overflow = true
	}
	return b
}

func (b *haproxyCNFBuilder) chargePrep(n int) bool {
	if b.overflow {
		return false
	}
	b.prepWork += n
	if b.prepWork > haproxyMaxSATPrepWork {
		b.overflow = true
		return false
	}
	if b.sectionPrepWork != nil {
		*b.sectionPrepWork += n
		if *b.sectionPrepWork > haproxyMaxSectionSATPrepWork {
			b.overflow = true
			return false
		}
	}
	return true
}

func (b *haproxyCNFBuilder) newVar() int {
	if b.numVars >= haproxyMaxSATVars {
		b.overflow = true
		return 0
	}
	b.numVars++
	return b.numVars
}

func (b *haproxyCNFBuilder) internAtom(key string) int {
	if b.atomVars != nil {
		if v, ok := b.atomVars[key]; ok {
			return v
		}
	}
	v := b.newVar()
	if v != 0 {
		if b.atomVars == nil {
			b.atomVars = make(map[string]int)
		}
		b.atomVars[key] = v
	}
	return v
}

func haproxyDedupLits(lits []int) (uniq []int, tautology bool) {
	if len(lits) <= 16 {
		uniq = make([]int, 0, len(lits))
		for _, lit := range lits {
			if lit == 0 {
				continue
			}
			dup := false
			for _, prev := range uniq {
				if prev == lit {
					dup = true
					break
				}
				if prev == -lit {
					return nil, true
				}
			}
			if !dup {
				uniq = append(uniq, lit)
			}
		}
		return uniq, false
	}
	buf := make([]int, 0, len(lits))
	for _, lit := range lits {
		if lit != 0 {
			buf = append(buf, lit)
		}
	}
	if len(buf) <= 1 {
		return buf, false
	}
	sort.Slice(buf, func(i, j int) bool {
		ai, aj := buf[i], buf[j]
		if ai < 0 {
			ai = -ai
		}
		if aj < 0 {
			aj = -aj
		}
		if ai != aj {
			return ai < aj
		}
		return buf[i] < buf[j]
	})
	uniq = buf[:0]
	for _, lit := range buf {
		if len(uniq) > 0 {
			prev := uniq[len(uniq)-1]
			if prev == lit {
				continue
			}
			if prev == -lit {
				return nil, true
			}
		}
		uniq = append(uniq, lit)
	}
	return uniq, false
}

func (b *haproxyCNFBuilder) addClause(lits []int) {
	if b.unsat || b.overflow {
		return
	}
	if !b.chargePrep(len(lits) + 1) {
		return
	}
	if len(b.clauses) >= haproxyMaxSATClauses {
		b.overflow = true
		return
	}
	out, taut := haproxyDedupLits(lits)
	if taut {
		return
	}
	if len(out) == 0 {
		b.unsat = true
		return
	}
	b.clauses = append(b.clauses, out)
}

func (b *haproxyCNFBuilder) initFetchIntervals(ptsByFetch map[haproxyRateFetch][]int) {
	if len(ptsByFetch) == 0 {
		return
	}
	if b.fetchEnc == nil {
		b.fetchEnc = make(map[haproxyRateFetch]haproxyFetchIntervalEnc, len(ptsByFetch))
	}
	for _, cf := range sortHAProxyRateFetchKeys(ptsByFetch) {
		pts := ptsByFetch[cf]
		k := len(pts)
		if k > haproxyMaxIntervalsPerFetch {
			b.overflow = true
			return
		}
		if k <= 1 {
			b.fetchEnc[cf] = haproxyFetchIntervalEnc{pts: pts}
			continue
		}
		if k == 2 {
			p0 := b.newVar()
			if b.overflow {
				return
			}
			b.fetchEnc[cf] = haproxyFetchIntervalEnc{pts: pts, vars: []int{p0}}
			continue
		}
		pVars := make([]int, k)
		for j := 0; j < k; j++ {
			pVars[j] = b.newVar()
			if b.overflow {
				return
			}
		}
		b.addClause(pVars)
		if k <= 6 {
			for i := 0; i < k; i++ {
				for j := i + 1; j < k; j++ {
					b.addClause([]int{-pVars[i], -pVars[j]})
				}
			}
		} else {
			// Sinz sequential counter encoding for AtMostOne(pVars) in O(k) binary clauses.
			sVars := make([]int, k-1)
			for j := 0; j < k-1; j++ {
				sVars[j] = b.newVar()
				if b.overflow {
					return
				}
			}
			b.addClause([]int{-pVars[0], sVars[0]})
			for i := 1; i < k-1; i++ {
				b.addClause([]int{-pVars[i], sVars[i]})
				b.addClause([]int{-sVars[i-1], sVars[i]})
				b.addClause([]int{-pVars[i], -sVars[i-1]})
			}
			b.addClause([]int{-pVars[k-1], -sVars[k-2]})
		}
		b.fetchEnc[cf] = haproxyFetchIntervalEnc{pts: pts, vars: pVars}
	}
}

func (b *haproxyCNFBuilder) initIntervalsForRules(allRules []haproxyRuleInput, extraRule *haproxyRuleInput, bindAsserts []haproxySlotBindAssert) {
	var filter func(haproxyRateFetch) bool
	if b.mode == haproxyEvalTail || b.mode == haproxyEvalFixedTarget {
		filter = func(cf haproxyRateFetch) bool {
			return (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && (b.isTailInf == nil || !b.isTailInf(cf))
		}
	}
	pts, ok := haproxyCollectFetchBreakpoints(allRules, extraRule, bindAsserts, b.isTargetFetch, filter, &b.prepWork, b.sectionPrepWork)
	if !ok {
		b.overflow = true
		return
	}
	b.initFetchIntervals(pts)
}

func (b *haproxyCNFBuilder) encodeRateInterval(cf haproxyRateFetch, ivs []haproxyRateInterval) (lit int, constVal, isConst bool) {
	enc, ok := b.fetchEnc[cf]
	if !ok || len(enc.pts) <= 1 {
		if len(ivs) == 0 {
			return 0, false, true
		}
		if haproxyIntervalsCoverAll(ivs) {
			return 0, true, true
		}
		return 0, false, true
	}
	k := len(enc.pts)
	var mask uint64
	bit := uint64(1)
	count := 0
	firstIn := -1
	firstOut := -1
	for j, v := range enc.pts {
		if haproxyIntervalsContain(ivs, v) {
			mask |= bit
			count++
			if firstIn < 0 {
				firstIn = j
			}
		} else if firstOut < 0 {
			firstOut = j
		}
		bit <<= 1
	}
	if count == 0 {
		return 0, false, true
	}
	if count == k {
		return 0, true, true
	}
	if k == 2 {
		if firstIn == 0 {
			return enc.vars[0], false, false
		}
		return -enc.vars[0], false, false
	}
	if count == 1 {
		return enc.vars[firstIn], false, false
	}
	if count == k-1 {
		return -enc.vars[firstOut], false, false
	}
	sk := haproxyFetchSubsetKey{fetch: cf, mask: mask}
	if b.subsetVar != nil {
		if v, exists := b.subsetVar[sk]; exists {
			return v, false, false
		}
	}
	v := b.newVar()
	if b.overflow {
		return 0, false, false
	}
	if b.subsetVar == nil {
		b.subsetVar = make(map[haproxyFetchSubsetKey]int)
	}
	b.subsetVar[sk] = v
	bit = uint64(1)
	for j := 0; j < k; j++ {
		if mask&bit != 0 {
			b.addClause([]int{-enc.vars[j], v})
		} else {
			b.addClause([]int{-enc.vars[j], -v})
		}
		bit <<= 1
	}
	return v, false, false
}

func (b *haproxyCNFBuilder) evalFetchIntervals(cf haproxyRateFetch, ivs []haproxyRateInterval) (lit int, constVal, isConst bool) {
	switch b.mode {
	case haproxyEvalTail:
		if (b.isTargetFetch != nil && b.isTargetFetch(cf)) || (b.isTailInf != nil && b.isTailInf(cf)) {
			return 0, haproxyIntervalsUnboundedAbove(ivs), true
		}
		return b.encodeRateInterval(cf, ivs)
	case haproxyEvalFixedTarget:
		if b.isTargetFetch != nil && b.isTargetFetch(cf) {
			return 0, haproxyIntervalsContain(ivs, b.fixedVal), true
		}
		if b.isTailInf != nil && b.isTailInf(cf) {
			return 0, haproxyIntervalsUnboundedAbove(ivs), true
		}
		return b.encodeRateInterval(cf, ivs)
	case haproxyEvalGeneral:
		return b.encodeRateInterval(cf, ivs)
	default:
		return 0, false, true
	}
}

func (b *haproxyCNFBuilder) internOr2(a, c int) (lit int, constVal, isConst bool) {
	if a == 0 && c == 0 {
		return 0, false, true
	}
	if a == 0 {
		return c, false, false
	}
	if c == 0 {
		return a, false, false
	}
	if a == c {
		return a, false, false
	}
	if a == -c {
		return 0, true, true
	}
	if a > c {
		a, c = c, a
	}
	key := [2]int{a, c}
	if b.or2Memo != nil {
		if x, ok := b.or2Memo[key]; ok {
			return x, false, false
		}
	}
	x := b.newVar()
	if b.overflow {
		return 0, false, false
	}
	if b.or2Memo == nil {
		b.or2Memo = make(map[[2]int]int)
	}
	b.or2Memo[key] = x
	b.addClause([]int{-x, a, c})
	b.addClause([]int{-a, x})
	b.addClause([]int{-c, x})
	return x, false, false
}

func (b *haproxyCNFBuilder) internAnd2(a, c int) (lit int, constVal, isConst bool) {
	l, cv, ic := b.internOr2(-a, -c)
	if ic {
		return 0, !cv, true
	}
	return -l, false, false
}

func (b *haproxyCNFBuilder) internDisj(lits []int) (lit int, constVal, isConst bool) {
	if !b.chargePrep(len(lits) + 1) {
		return 0, false, false
	}
	uniq, taut := haproxyDedupLits(lits)
	if taut {
		return 0, true, true
	}
	if len(uniq) == 0 {
		return 0, false, true
	}
	if len(uniq) == 1 {
		return uniq[0], false, false
	}
	if len(uniq) == 2 {
		return b.internOr2(uniq[0], uniq[1])
	}
	sort.Ints(uniq)
	var sb strings.Builder
	sb.WriteString("or:")
	for i, l := range uniq {
		if i > 0 {
			sb.WriteByte(',')
		}
		sb.WriteString(strconv.Itoa(l))
	}
	key := sb.String()
	if b.orMemo != nil {
		if x, ok := b.orMemo[key]; ok {
			return x, false, false
		}
	}
	x := b.newVar()
	if b.overflow {
		return 0, false, false
	}
	if b.orMemo == nil {
		b.orMemo = make(map[string]int)
	}
	b.orMemo[key] = x
	fwd := make([]int, 0, len(uniq)+1)
	fwd = append(fwd, -x)
	fwd = append(fwd, uniq...)
	b.addClause(fwd)
	for _, l := range uniq {
		b.addClause([]int{-l, x})
	}
	return x, false, false
}

func (b *haproxyCNFBuilder) internConj(lits []int) (lit int, constVal, isConst bool) {
	if len(lits) == 2 && lits[0] != 0 && lits[1] != 0 {
		return b.internAnd2(lits[0], lits[1])
	}
	neg := make([]int, 0, len(lits))
	for _, l := range lits {
		if l != 0 {
			neg = append(neg, -l)
		}
	}
	l, cv, ic := b.internDisj(neg)
	if ic {
		return 0, !cv, true
	}
	return -l, false, false
}

func (b *haproxyCNFBuilder) evalRuleLit(er haproxyEvalRule) (lit int, constVal, isConst bool) {
	switch er.kind {
	case haproxyRuleConstTrue:
		return 0, true, true
	case haproxyRuleConstFalse:
		return 0, false, true
	case haproxyRuleDNF, haproxyRuleNotDNF:
		brLits := make([]int, 0, len(er.branches))
		for _, br := range er.branches {
			l, cv, ic := b.internConj(br)
			if b.overflow {
				return 0, false, false
			}
			if ic {
				if cv {
					return 0, er.kind == haproxyRuleDNF, true
				}
				continue
			}
			brLits = append(brLits, l)
		}
		l, cv, ic := b.internDisj(brLits)
		if b.overflow {
			return 0, false, false
		}
		if ic {
			if er.kind == haproxyRuleNotDNF {
				return 0, !cv, true
			}
			return 0, cv, true
		}
		if er.kind == haproxyRuleNotDNF {
			return -l, false, false
		}
		return l, false, false
	default:
		return 0, false, true
	}
}

func (b *haproxyCNFBuilder) evalSlotLitAnd(a, c haproxySlotLit) haproxySlotLit {
	if a.isConst {
		if !a.constVal {
			return haproxySlotLit{constVal: false, isConst: true}
		}
		return c
	}
	if c.isConst {
		if !c.constVal {
			return haproxySlotLit{constVal: false, isConst: true}
		}
		return a
	}
	l, cv, ic := b.internAnd2(a.lit, c.lit)
	return haproxySlotLit{lit: l, constVal: cv, isConst: ic}
}

func (b *haproxyCNFBuilder) evalSlotLitOr(a, c haproxySlotLit) haproxySlotLit {
	if a.isConst {
		if a.constVal {
			return haproxySlotLit{constVal: true, isConst: true}
		}
		return c
	}
	if c.isConst {
		if c.constVal {
			return haproxySlotLit{constVal: true, isConst: true}
		}
		return a
	}
	l, cv, ic := b.internOr2(a.lit, c.lit)
	return haproxySlotLit{lit: l, constVal: cv, isConst: ic}
}

func (b *haproxyCNFBuilder) evalSlotLitNot(a haproxySlotLit) haproxySlotLit {
	if a.isConst {
		return haproxySlotLit{constVal: !a.constVal, isConst: true}
	}
	return haproxySlotLit{lit: -a.lit}
}

func (b *haproxyCNFBuilder) evalSlotLitITE(cond, thenVal, elseVal haproxySlotLit) haproxySlotLit {
	if cond.isConst {
		if cond.constVal {
			return thenVal
		}
		return elseVal
	}
	if thenVal == elseVal {
		return thenVal
	}
	lhs := b.evalSlotLitAnd(cond, thenVal)
	if b.overflow {
		return haproxySlotLit{}
	}
	rhs := b.evalSlotLitAnd(b.evalSlotLitNot(cond), elseVal)
	if b.overflow {
		return haproxySlotLit{}
	}
	return b.evalSlotLitOr(lhs, rhs)
}

func (b *haproxyCNFBuilder) evalCondWriteTrigger(cw *haproxyCondWrite) haproxySlotLit {
	if cw == nil {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if cw.uncondAdd {
		return haproxySlotLit{constVal: true, isConst: true}
	}
	if b.condWriteMemo != nil && cw.id != 0 {
		if cached, ok := b.condWriteMemo[cw.id]; ok {
			return cached
		}
	}
	if cw.id != 0 && b.cwInProgress[cw.id] {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if !b.chargePrep(1) {
		return haproxySlotLit{}
	}
	if cw.id != 0 {
		if b.cwInProgress == nil {
			b.cwInProgress = make(map[int]bool)
		}
		b.cwInProgress[cw.id] = true
		defer delete(b.cwInProgress, cw.id)
	}
	er := b.evalRule(haproxyRuleInput{
		hasParsedCond:  true,
		polarity:       cw.polarity,
		condTokens:     cw.condTokens,
		ctx:            cw.ctx,
		fetchState:     cw.fetchState,
		zeroCanonFetch: cw.zeroCanonFetch,
		epochs:         cw.prevEpochs,
		slotBinds:      cw.prevBinds,
	})
	if b.overflow {
		return haproxySlotLit{}
	}
	l, cv, ic := b.evalRuleLit(er)
	res := haproxySlotLit{lit: l, constVal: cv, isConst: ic}
	if cw.id != 0 {
		if b.condWriteMemo == nil {
			b.condWriteMemo = make(map[int]haproxySlotLit)
		}
		b.condWriteMemo[cw.id] = res
	}
	return res
}

func addGeDelta(bound, delta int) (int, bool) {
	if bound > math.MaxInt-delta {
		return 0, false
	}
	return bound + delta, true
}

func (b *haproxyCNFBuilder) internHdrCntBoundAtom(hdrName string, isFullLine bool, ep haproxyMutationEpochs, isGE bool, bound int) haproxySlotLit {
	if !b.chargePrep(1) {
		return haproxySlotLit{}
	}
	var avail haproxySlotLit
	if bound >= 1 {
		avail = b.evalHdrAvail(hdrName, ep)
		if b.overflow {
			return haproxySlotLit{}
		}
		if avail.isConst && !avail.constVal {
			return haproxySlotLit{constVal: !isGE, isConst: true}
		}
	}
	ek := haproxyHdrCntEpochKey{
		hdrName:  hdrName,
		hdrEpoch: ep.hdrEpoch(hdrName),
		hdrAll:   ep.hdrAll,
		global:   ep.global,
	}
	prefix := "hdrcnt_le"
	if isGE {
		prefix = "hdrcnt_ge"
	}
	atomKey := fmt.Sprintf("%s:%s:%t:%d:%d:%d:%d", prefix, hdrName, isFullLine, ek.hdrEpoch, ek.hdrAll, ek.global, bound)
	_, existed := b.atomVars[atomKey]
	v := b.internAtom(atomKey)
	if b.overflow {
		return haproxySlotLit{}
	}
	if !existed {
		if bound >= 1 && !avail.isConst {
			if isGE {
				b.addClause([]int{-v, avail.lit})
			} else {
				b.addClause([]int{avail.lit, v})
			}
		}
		if b.hdrCntBounds == nil {
			b.hdrCntBounds = make(map[haproxyHdrCntEpochKey][]haproxyHdrCntBoundEntry)
		}
		entries := b.hdrCntBounds[ek]
		if len(entries) >= 512 {
			b.overflow = true
			return haproxySlotLit{}
		}
		delta := 0
		if ep.hdrCond(hdrName) == nil {
			if kh, ok := ep.knownHdr(hdrName); ok && !kh.deleted && !kh.hasExactLineCount() && kh.minValCount() > kh.minLineCount() {
				delta = kh.minValCount() - kh.minLineCount()
			}
		}
		var prevSame, nextSame *haproxyHdrCntBoundEntry
		var tightDisjoint, tightCover *haproxyHdrCntBoundEntry
		var bestCrossImpl, bestCrossDisjoint, bestCrossCover *haproxyHdrCntBoundEntry
		for i := range entries {
			other := &entries[i]
			if other.isFullLine != isFullLine {
				// In HAProxy every full header line contributes at least one comma-separated
				// occurrence, and exact-value unconditional adds shift the invariant to fhdr_cnt + delta <= hdr_cnt.
				switch {
				case isFullLine && isGE && !other.isGE:
					if s, okS := addGeDelta(bound, delta); !okS || s > other.bound {
						if bestCrossDisjoint == nil || other.bound > bestCrossDisjoint.bound {
							bestCrossDisjoint = other
						}
					}
				case !isFullLine && !isGE && other.isGE:
					if s, okS := addGeDelta(other.bound, delta); !okS || s > bound {
						if bestCrossDisjoint == nil || other.bound < bestCrossDisjoint.bound {
							bestCrossDisjoint = other
						}
					}
				case isFullLine && isGE && other.isGE:
					if s, okS := addGeDelta(bound, delta); !okS || s >= other.bound {
						if bestCrossImpl == nil || other.bound > bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case !isFullLine && isGE && other.isGE:
					if s, okS := addGeDelta(other.bound, delta); !okS || s >= bound {
						if bestCrossImpl == nil || other.bound < bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case !isFullLine && !isGE && !other.isGE:
					if s, okS := addGeDelta(other.bound, delta); okS && s >= bound {
						if bestCrossImpl == nil || other.bound < bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case isFullLine && !isGE && !other.isGE:
					if s, okS := addGeDelta(bound, delta); okS && s >= other.bound {
						if bestCrossImpl == nil || other.bound > bestCrossImpl.bound {
							bestCrossImpl = other
						}
					}
				case isFullLine && !isGE && other.isGE:
					if s, okS := addGeDelta(bound, delta); !okS || (s < math.MaxInt && other.bound <= s+1) {
						if bestCrossCover == nil || other.bound > bestCrossCover.bound {
							bestCrossCover = other
						}
					}
				case !isFullLine && isGE && !other.isGE:
					if s, okS := addGeDelta(other.bound, delta); !okS || (s < math.MaxInt && bound <= s+1) {
						if bestCrossCover == nil || other.bound < bestCrossCover.bound {
							bestCrossCover = other
						}
					}
				}
				continue
			}
			if other.isGE == isGE {
				if other.bound < bound && (prevSame == nil || other.bound > prevSame.bound) {
					prevSame = other
				}
				if other.bound > bound && (nextSame == nil || other.bound < nextSame.bound) {
					nextSame = other
				}
			} else {
				if isGE && other.bound < bound && (tightDisjoint == nil || other.bound > tightDisjoint.bound) {
					tightDisjoint = other
				}
				if !isGE && other.bound > bound && (tightDisjoint == nil || other.bound < tightDisjoint.bound) {
					tightDisjoint = other
				}
				if isGE && bound > math.MinInt && other.bound >= bound-1 && (tightCover == nil || other.bound < tightCover.bound) {
					tightCover = other
				}
				if !isGE && bound < math.MaxInt && other.bound <= bound+1 && (tightCover == nil || other.bound > tightCover.bound) {
					tightCover = other
				}
			}
		}
		if prevSame != nil {
			if isGE {
				b.addClause([]int{-v, prevSame.lit})
			} else {
				b.addClause([]int{-prevSame.lit, v})
			}
		}
		if nextSame != nil {
			if isGE {
				b.addClause([]int{-nextSame.lit, v})
			} else {
				b.addClause([]int{-v, nextSame.lit})
			}
		}
		if tightDisjoint != nil {
			b.addClause([]int{-v, -tightDisjoint.lit})
		}
		if tightCover != nil {
			b.addClause([]int{v, tightCover.lit})
		}
		if bestCrossImpl != nil {
			if (isFullLine && isGE) || (!isFullLine && !isGE) {
				b.addClause([]int{-v, bestCrossImpl.lit})
			} else {
				b.addClause([]int{-bestCrossImpl.lit, v})
			}
		}
		if bestCrossDisjoint != nil {
			b.addClause([]int{-v, -bestCrossDisjoint.lit})
		}
		if bestCrossCover != nil {
			b.addClause([]int{v, bestCrossCover.lit})
		}
		b.hdrCntBounds[ek] = append(entries, haproxyHdrCntBoundEntry{isFullLine: isFullLine, isGE: isGE, bound: bound, lit: v})
	}
	return haproxySlotLit{lit: v}
}

func (b *haproxyCNFBuilder) evalHdrCountMayBeAtMost(hdrName string, isFullLine bool, ep haproxyMutationEpochs, maxAllowed int) haproxySlotLit {
	if maxAllowed < 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if ep.mutExhausted || ep.hdrCondExhausted(hdrName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyHdrCntMemoKey{
		epoch:      haproxyHdrCntEpochKey{hdrName: hdrName, hdrEpoch: ep.hdrEpoch(hdrName), hdrAll: ep.hdrAll, global: ep.global},
		isFullLine: isFullLine,
		bound:      maxAllowed,
	}
	if b.hdrCntAtMostMemo != nil {
		if cached, ok := b.hdrCntAtMostMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.hdrCond(hdrName); cw != nil {
		cond := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		case cw.added:
			switch {
			case isFullLine:
				thenRes = b.evalHdrCountMayBeAtMost(hdrName, true, cw.prevEpochs, maxAllowed-1)
			case cw.isLiteral:
				minAdd := 1
				if vc, ok := haproxyHeaderCommaCount(cw.literalVal); ok && vc > minAdd {
					minAdd = vc
				}
				thenRes = b.evalHdrCountMayBeAtMost(hdrName, false, cw.prevEpochs, maxAllowed-minAdd)
			case maxAllowed <= 0:
				thenRes = haproxySlotLit{constVal: false, isConst: true}
			default:
				prevAtMost := b.evalHdrCountMayBeAtMost(hdrName, false, cw.prevEpochs, maxAllowed-1)
				if b.overflow {
					return haproxySlotLit{}
				}
				thenRes = b.evalSlotLitAnd(prevAtMost, b.internHdrCntBoundAtom(hdrName, false, ep, false, maxAllowed))
			}
		case cw.isLiteral:
			if isFullLine {
				thenRes = haproxySlotLit{constVal: 1 <= maxAllowed, isConst: true}
			} else if vc, ok := haproxyHeaderCommaCount(cw.literalVal); ok {
				thenRes = haproxySlotLit{constVal: vc <= maxAllowed, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, false, maxAllowed)
			}
		default:
			if isFullLine || maxAllowed == 0 {
				thenRes = haproxySlotLit{constVal: 1 <= maxAllowed, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, false, maxAllowed)
			}
		}
		if b.overflow {
			return haproxySlotLit{}
		}
		if cond.isConst && cond.constVal {
			res = thenRes
		} else {
			elseRes := b.evalHdrCountMayBeAtMost(hdrName, isFullLine, cw.prevEpochs, maxAllowed)
			if b.overflow {
				return haproxySlotLit{}
			}
			res = b.evalSlotLitITE(cond, thenRes, elseRes)
		}
	} else {
		if kh, ok := ep.knownHdr(hdrName); ok {
			if kh.deleted {
				res = haproxySlotLit{constVal: true, isConst: true}
				goto storeAtMost
			}
			if isFullLine && kh.hasExactLineCount() {
				res = haproxySlotLit{constVal: kh.exactLineCount() <= maxAllowed, isConst: true}
				goto storeAtMost
			}
			if !isFullLine && kh.hasExactValCount() {
				res = haproxySlotLit{constVal: kh.exactValCount() <= maxAllowed, isConst: true}
				goto storeAtMost
			}
			minCount := kh.minValCount()
			if isFullLine {
				minCount = kh.minLineCount()
			}
			if minCount > maxAllowed {
				res = haproxySlotLit{constVal: false, isConst: true}
				goto storeAtMost
			}
			if !kh.hasExactLineCount() && kh.hdr != nil && kh.hdr.allAddsExactVal && isFullLine && maxAllowed == kh.minLineCount() {
				res = b.evalHdrCountMayBeAtMost(hdrName, false, ep, kh.minValCount())
				goto storeAtMost
			}
		}
		if maxAllowed == 0 {
			res = b.evalSlotLitNot(b.evalHdrAvail(hdrName, ep))
		} else {
			res = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, false, maxAllowed)
		}
	}
storeAtMost:
	if !b.overflow {
		if b.hdrCntAtMostMemo == nil {
			b.hdrCntAtMostMemo = make(map[haproxyHdrCntMemoKey]haproxySlotLit)
		}
		b.hdrCntAtMostMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalHdrCountMayBeAtLeast(hdrName string, isFullLine bool, ep haproxyMutationEpochs, minRequired int) haproxySlotLit {
	if minRequired <= 0 {
		return haproxySlotLit{constVal: true, isConst: true}
	}
	if ep.mutExhausted || ep.hdrCondExhausted(hdrName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyHdrCntMemoKey{
		epoch:      haproxyHdrCntEpochKey{hdrName: hdrName, hdrEpoch: ep.hdrEpoch(hdrName), hdrAll: ep.hdrAll, global: ep.global},
		isFullLine: isFullLine,
		bound:      minRequired,
	}
	if b.hdrCntAtLeastMemo != nil {
		if cached, ok := b.hdrCntAtLeastMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.hdrCond(hdrName); cw != nil {
		cond := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.added:
			switch {
			case isFullLine:
				thenRes = b.evalHdrCountMayBeAtLeast(hdrName, true, cw.prevEpochs, minRequired-1)
			case cw.isLiteral:
				maxAdd, ok := haproxyHeaderCommaCount(cw.literalVal)
				if !ok {
					maxAdd = 1
				}
				thenRes = b.evalHdrCountMayBeAtLeast(hdrName, false, cw.prevEpochs, minRequired-maxAdd)
			default:
				if minRequired <= 1 {
					thenRes = haproxySlotLit{constVal: true, isConst: true}
				} else {
					prevAtLeast := b.evalHdrCountMayBeAtLeast(hdrName, false, cw.prevEpochs, minRequired-1)
					if b.overflow {
						return haproxySlotLit{}
					}
					thenRes = b.evalSlotLitOr(prevAtLeast, b.internHdrCntBoundAtom(hdrName, false, ep, true, minRequired))
				}
			}
		case cw.isLiteral:
			if isFullLine {
				thenRes = haproxySlotLit{constVal: 1 >= minRequired, isConst: true}
			} else if vc, ok := haproxyHeaderCommaCount(cw.literalVal); ok {
				thenRes = haproxySlotLit{constVal: vc >= minRequired, isConst: true}
			} else if minRequired > 1 {
				thenRes = haproxySlotLit{constVal: false, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, false, ep, true, minRequired)
			}
		default:
			if isFullLine || minRequired == 1 {
				thenRes = haproxySlotLit{constVal: 1 >= minRequired, isConst: true}
			} else {
				thenRes = b.internHdrCntBoundAtom(hdrName, false, ep, true, minRequired)
			}
		}
		if b.overflow {
			return haproxySlotLit{}
		}
		if cond.isConst && cond.constVal {
			res = thenRes
		} else {
			elseRes := b.evalHdrCountMayBeAtLeast(hdrName, isFullLine, cw.prevEpochs, minRequired)
			if b.overflow {
				return haproxySlotLit{}
			}
			res = b.evalSlotLitITE(cond, thenRes, elseRes)
		}
	} else {
		if kh, ok := ep.knownHdr(hdrName); ok {
			if kh.deleted {
				res = haproxySlotLit{constVal: false, isConst: true}
				goto storeAtLeast
			}
			if isFullLine && kh.hasExactLineCount() {
				res = haproxySlotLit{constVal: kh.exactLineCount() >= minRequired, isConst: true}
				goto storeAtLeast
			}
			if !isFullLine && kh.hasExactValCount() {
				res = haproxySlotLit{constVal: kh.exactValCount() >= minRequired, isConst: true}
				goto storeAtLeast
			}
			minCount := kh.minValCount()
			if isFullLine {
				minCount = kh.minLineCount()
			}
			if minCount >= minRequired {
				res = haproxySlotLit{constVal: true, isConst: true}
				goto storeAtLeast
			}
			if !kh.hasExactLineCount() && kh.hdr != nil && kh.hdr.allAddsExactVal && isFullLine && minRequired == kh.minLineCount()+1 {
				res = b.evalHdrCountMayBeAtLeast(hdrName, false, ep, kh.minValCount()+1)
				goto storeAtLeast
			}
		}
		if minRequired == 1 {
			res = b.evalHdrAvail(hdrName, ep)
		} else {
			res = b.internHdrCntBoundAtom(hdrName, isFullLine, ep, true, minRequired)
		}
	}
storeAtLeast:
	if !b.overflow {
		if b.hdrCntAtLeastMemo == nil {
			b.hdrCntAtLeastMemo = make(map[haproxyHdrCntMemoKey]haproxySlotLit)
		}
		b.hdrCntAtLeastMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalHdrOccAvail(rawTok string, ff haproxyFetchField, ep haproxyMutationEpochs) haproxySlotLit {
	if !ff.hdrHasOcc {
		return b.evalHdrAvail(ff.hdrName, ep)
	}
	occ, okOcc := parseHAProxyHdrOccIndex(rawTok)
	if !okOcc || occ == 0 {
		return b.evalHdrAvail(ff.hdrName, ep)
	}
	if occ == math.MinInt {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	absOcc := occ
	if absOcc < 0 {
		absOcc = -absOcc
	}
	isFullLine := ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr"
	return b.evalHdrCountMayBeAtLeast(ff.hdrName, isFullLine, ep, absOcc)
}

func (b *haproxyCNFBuilder) evalHdrAvail(hdrName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.hdrCondExhausted(hdrName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	if cw := ep.hdrCond(hdrName); cw != nil {
		cond := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		thenRes := haproxySlotLit{constVal: !cw.deleted, isConst: true}
		elseRes := b.evalHdrAvail(hdrName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		return b.evalSlotLitITE(cond, thenRes, elseRes)
	}
	if kh, ok := ep.knownHdr(hdrName); ok {
		if kh.deleted {
			return haproxySlotLit{constVal: false, isConst: true}
		}
		if kh.isHdrPresent() {
			return haproxySlotLit{constVal: true, isConst: true}
		}
	}
	ff := haproxyFetchField{dom: haproxyDomHdr, hdrName: hdrName}
	v := b.internAtom(haproxyEpochAtomKey("keyavail:hdr("+hdrName+")", ff, ep))
	return haproxySlotLit{lit: v}
}

func (b *haproxyCNFBuilder) evalVarExists(varName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.varCondExhausted(varName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyVarMemoKey{varName: varName, varEpoch: ep.varEpoch(varName), varAll: ep.varAll, global: ep.global}
	if b.varExistsMemo != nil {
		if cached, ok := b.varExistsMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.varCond(varName); cw != nil {
		trig := b.evalCondWriteTrigger(cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		if !cw.deleted && cw.sampleSrcKey != "" {
			trig = b.evalSlotLitAnd(trig, b.evalTrackKeyAvail(cw.sampleSrcKey, cw.prevEpochs))
			if b.overflow {
				return haproxySlotLit{}
			}
		}
		elseRes := b.evalVarExists(varName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.varCondFlags&haproxyVarCondIfExists != 0:
			thenRes = elseRes
		case cw.isLiteral || cw.sampleAlwaysAvail || cw.sampleSrcKey != "":
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		default:
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			v := b.internAtom(haproxyEpochAtomKey("varexists:var("+varName+")", ff, ep))
			thenRes = b.evalSlotLitOr(elseRes, haproxySlotLit{lit: v})
		}
		res = b.evalSlotLitITE(trig, thenRes, elseRes)
	} else if ep.isUninitTxnVar(varName) {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if kv, ok := ep.knownVar(varName); ok && (kv.hasVal || kv.dynPresent || kv.existsUnset) {
		res = haproxySlotLit{constVal: true, isConst: true}
	} else if ok && kv.deleted {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else {
		ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
		v := b.internAtom(haproxyEpochAtomKey("varexists:var("+varName+")", ff, ep))
		if !b.overflow {
			avail := b.evalVarAvail(varName, ep)
			if !b.overflow && !avail.isConst {
				b.addClause([]int{-avail.lit, v})
			}
		}
		res = haproxySlotLit{lit: v}
	}
	if !b.overflow {
		if b.varExistsMemo == nil {
			b.varExistsMemo = make(map[haproxyVarMemoKey]haproxySlotLit)
		}
		b.varExistsMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalCondWriteEffective(cw *haproxyCondWrite) haproxySlotLit {
	if cw != nil && (cw.varCondFlags != 0 || cw.sampleSrcKey != "") && cw.varName != "" {
		return b.evalVarWriteEffectiveCond(cw.varName, cw)
	}
	return b.evalCondWriteTrigger(cw)
}

func (b *haproxyCNFBuilder) evalVarIsInt(varName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.varCondExhausted(varName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyVarMemoKey{varName: varName, varEpoch: ep.varEpoch(varName), varAll: ep.varAll, global: ep.global}
	if b.varIsIntMemo != nil {
		if cached, ok := b.varIsIntMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.varCond(varName); cw != nil {
		cond := b.evalVarWriteEffectiveCond(varName, cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.sampleType == haproxySampleInt:
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		case cw.sampleType.isNonInt():
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		default:
			if cw.sampleSrcKey != "" {
				srcFF := haproxyParseFetchField(cw.sampleSrcKey)
				if !srcFF.hasConv && srcFF.fetchName == "var" && srcFF.varName != "" {
					thenRes = b.evalVarIsInt(srcFF.varName, cw.prevEpochs)
					if b.overflow {
						return haproxySlotLit{}
					}
					break
				}
			}
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			thenRes = haproxySlotLit{lit: b.internAtom(haproxyEpochAtomKey("varisint:var("+varName+")", ff, ep))}
		}
		elseRes := b.evalVarIsInt(varName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		res = b.evalSlotLitITE(cond, thenRes, elseRes)
	} else if ep.isUninitTxnVar(varName) {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if kv, ok := ep.knownVar(varName); ok {
		switch {
		case kv.deleted, kv.sampleType.isNonInt():
			res = haproxySlotLit{constVal: false, isConst: true}
		case kv.sampleType == haproxySampleInt:
			res = haproxySlotLit{constVal: true, isConst: true}
		default:
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			res = haproxySlotLit{lit: b.internAtom(haproxyEpochAtomKey("varisint:var("+varName+")", ff, ep))}
		}
	} else {
		ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
		res = haproxySlotLit{lit: b.internAtom(haproxyEpochAtomKey("varisint:var("+varName+")", ff, ep))}
	}
	if !b.overflow {
		if b.varIsIntMemo == nil {
			b.varIsIntMemo = make(map[haproxyVarMemoKey]haproxySlotLit)
		}
		b.varIsIntMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalVarWriteEffectiveCond(varName string, cw *haproxyCondWrite) haproxySlotLit {
	c := b.evalCondWriteTrigger(cw)
	if b.overflow {
		return c
	}
	if !cw.deleted && cw.sampleSrcKey != "" {
		c = b.evalSlotLitAnd(c, b.evalTrackKeyAvail(cw.sampleSrcKey, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if cw.varCondFlags == 0 {
		return c
	}
	flags := cw.varCondFlags
	if flags&haproxyVarCondIfEmpty != 0 && ((cw.isLiteral && cw.literalVal != "") || cw.sampleType.isNonEmptyScalar()) {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if flags&haproxyVarCondIfNotEmpty != 0 && cw.isLiteral && cw.literalVal == "" {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if flags&haproxyVarCondIfExists != 0 {
		c = b.evalSlotLitAnd(c, b.evalVarExists(varName, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIfNotExists != 0 {
		c = b.evalSlotLitAnd(c, b.evalSlotLitNot(b.evalVarExists(varName, cw.prevEpochs)))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIfSet != 0 {
		c = b.evalSlotLitAnd(c, b.evalVarAvail(varName, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIfNotSet != 0 {
		c = b.evalSlotLitAnd(c, b.evalSlotLitNot(b.evalVarAvail(varName, cw.prevEpochs)))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondIntCmp != 0 {
		// HAProxy 3.2.0 src/vars.c:479 only enforces ifgt/iflt when the destination is already SMP_T_SINT.
		cmpAtom := haproxySlotLit{lit: b.internAtom(fmt.Sprintf("varcond_intcmp:%s:%d:%d", varName, cw.epoch, cw.id))}
		if b.overflow {
			return haproxySlotLit{}
		}
		prevNotInt := b.evalSlotLitNot(b.evalVarIsInt(varName, cw.prevEpochs))
		if b.overflow {
			return haproxySlotLit{}
		}
		c = b.evalSlotLitAnd(c, b.evalSlotLitOr(prevNotInt, cmpAtom))
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if flags&haproxyVarCondUnknown != 0 || (!cw.isLiteral && !cw.sampleType.isNonEmptyScalar() && flags&(haproxyVarCondIfEmpty|haproxyVarCondIfNotEmpty) != 0) {
		c = b.evalSlotLitAnd(c, haproxySlotLit{lit: b.internAtom(fmt.Sprintf("varcond:%s:%d:%d", varName, cw.epoch, cw.id))})
	}
	return c
}

func (b *haproxyCNFBuilder) evalVarAvail(varName string, ep haproxyMutationEpochs) haproxySlotLit {
	if ep.mutExhausted || ep.varCondExhausted(varName) {
		b.overflow = true
		return haproxySlotLit{}
	}
	mk := haproxyVarMemoKey{varName: varName, varEpoch: ep.varEpoch(varName), varAll: ep.varAll, global: ep.global}
	if b.varAvailMemo != nil {
		if cached, ok := b.varAvailMemo[mk]; ok {
			return cached
		}
	}
	var res haproxySlotLit
	if cw := ep.varCond(varName); cw != nil {
		cond := b.evalVarWriteEffectiveCond(varName, cw)
		if b.overflow {
			return haproxySlotLit{}
		}
		var thenRes haproxySlotLit
		switch {
		case cw.deleted:
			thenRes = haproxySlotLit{constVal: false, isConst: true}
		case cw.isLiteral || cw.sampleAlwaysAvail || cw.sampleSrcKey != "":
			thenRes = haproxySlotLit{constVal: true, isConst: true}
		default:
			ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
			v := b.internAtom(haproxyEpochAtomKey("keyavail:var("+varName+")", ff, ep))
			thenRes = haproxySlotLit{lit: v}
		}
		elseRes := b.evalVarAvail(varName, cw.prevEpochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		res = b.evalSlotLitITE(cond, thenRes, elseRes)
	} else if ep.isUninitTxnVar(varName) {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if kv, ok := ep.knownVar(varName); ok && kv.deleted {
		res = haproxySlotLit{constVal: false, isConst: true}
	} else if ok && (kv.hasVal || kv.dynPresent) {
		res = haproxySlotLit{constVal: true, isConst: true}
	} else {
		ff := haproxyFetchField{dom: haproxyDomVar, varName: varName}
		v := b.internAtom(haproxyEpochAtomKey("keyavail:var("+varName+")", ff, ep))
		res = haproxySlotLit{lit: v}
	}
	if !b.overflow {
		if b.varAvailMemo == nil {
			b.varAvailMemo = make(map[haproxyVarMemoKey]haproxySlotLit)
		}
		b.varAvailMemo[mk] = res
	}
	return res
}

func (b *haproxyCNFBuilder) evalTrackKeyAvail(rawTrackKey string, ep haproxyMutationEpochs) haproxySlotLit {
	ff := haproxyParseFetchField(rawTrackKey)
	if ep.fieldCondExhausted(ff) {
		b.overflow = true
		return haproxySlotLit{}
	}
	avail := classifyHAProxyTrackKeyAvail(rawTrackKey, ep)
	switch avail {
	case haproxyKeyAlwaysPresent:
		return haproxySlotLit{constVal: true, isConst: true}
	case haproxyKeyAlwaysAbsent:
		return haproxySlotLit{constVal: false, isConst: true}
	case haproxyKeyOptional:
	}
	if ff.isHdrValue && ff.hdrName != "" &&
		(ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") {
		return b.evalHdrOccAvail(rawTrackKey, ff, ep)
	}
	if ff.isVarValue && ff.varName != "" {
		return b.evalVarAvail(ff.varName, ep)
	}
	canonKey := canonicalizeHAProxyTrackKey(rawTrackKey)
	v := b.internAtom(haproxyEpochAtomKey("keyavail:"+canonKey, ff, ep))
	return haproxySlotLit{lit: v}
}

func (b *haproxyCNFBuilder) evalNonRateTokens(tokens []string, cachedBaseKey string, ep haproxyMutationEpochs) (lit int, constVal, isConst bool) {
	if !b.chargePrep(1) {
		return 0, false, false
	}
	if ep.mutExhausted {
		b.overflow = true
		return 0, false, false
	}
	baseKey := cachedBaseKey
	if baseKey == "" {
		baseKey = haproxyNormalizedAnonKey(tokens)
	}
	if baseKey == "" {
		v := b.newVar()
		return v, false, false
	}
	ff := haproxyParseFetchField(tokens[0])
	if ep.fieldCondExhausted(ff) {
		b.overflow = true
		return 0, false, false
	}

	// Resolve direct `-m found` presence predicates to the exact availability literal
	// used by `track-sc*`, including mutation and conditional-write history.
	if isHAProxyDirectFoundPred(tokens) {
		avail := b.evalTrackKeyAvail(tokens[0], ep)
		return avail.lit, avail.constVal, avail.isConst
	}

	var occAvail haproxySlotLit
	hasOccAvail := false
	if ff.isHdrValue && ff.hdrName != "" && ff.hdrHasOcc {
		occAvail = b.evalHdrOccAvail(tokens[0], ff, ep)
		if b.overflow {
			return 0, false, false
		}
		if occAvail.isConst && !occAvail.constVal {
			return 0, false, true
		}
		hasOccAvail = true
	}

	// Check pending conditional writes for single-field predicates (`path`, `method`, `hdr(H)`, `var(V)`).
	var cw *haproxyCondWrite
	switch {
	case ff.dom == haproxyDomPath && ep.pathCond != nil:
		cw = ep.pathCond
	case ff.dom == haproxyDomMethod && ep.methodCond != nil:
		cw = ep.methodCond
	case ff.dom == haproxyDomHdr && ff.hdrName != "":
		cw = ep.hdrCond(ff.hdrName)
	case ff.dom == haproxyDomVar && ff.varName != "":
		cw = ep.varCond(ff.varName)
	}
	if ff.dom == haproxyDomHdr && ff.hdrName != "" && isHAProxyHdrCntFetch(ff.fetchName) && !ff.hasConv && !ff.hdrHasOcc {
		if cw == nil {
			if kh, okK := ep.knownHdr(ff.hdrName); okK {
				if matched, okM := haproxyMatchStaticLiteral(ff, tokens, kh); okM {
					return 0, matched, true
				}
			}
		}
		if ivs, okIvs := parseHAProxyIntIntervals(tokens[1:]); okIvs {
			if len(ivs) == 0 {
				return 0, false, true
			}
			if haproxyIntervalsCoverAll(ivs) {
				return 0, true, true
			}
			isFullLine := ff.fetchName == "fhdr_cnt" || ff.fetchName == "req.fhdr_cnt"
			disj := haproxySlotLit{constVal: false, isConst: true}
			for _, iv := range ivs {
				if !b.chargePrep(1) {
					return 0, false, false
				}
				ivLit := haproxySlotLit{constVal: true, isConst: true}
				if iv.lo > 0 {
					ivLit = b.evalSlotLitAnd(ivLit, b.evalHdrCountMayBeAtLeast(ff.hdrName, isFullLine, ep, iv.lo))
				}
				if !b.overflow && iv.hi < math.MaxInt {
					ivLit = b.evalSlotLitAnd(ivLit, b.evalHdrCountMayBeAtMost(ff.hdrName, isFullLine, ep, iv.hi))
				}
				if b.overflow {
					return 0, false, false
				}
				disj = b.evalSlotLitOr(disj, ivLit)
				if b.overflow {
					return 0, false, false
				}
				if disj.isConst && disj.constVal {
					return 0, true, true
				}
			}
			return disj.lit, disj.constVal, disj.isConst
		}
	}
	if cw != nil {
		var cond haproxySlotLit
		if ff.dom == haproxyDomVar && ff.varName != "" {
			cond = b.evalVarWriteEffectiveCond(ff.varName, cw)
		} else {
			cond = b.evalCondWriteTrigger(cw)
		}
		if b.overflow {
			return 0, false, false
		}
		el, ecv, eic := b.evalNonRateTokens(tokens, baseKey, cw.prevEpochs)
		if b.overflow {
			return 0, false, false
		}
		var thenRes haproxySlotLit
		switch {
		case cw.added:
			resolvedThen := false
			if cw.prevEpochs.hdrCond(ff.hdrName) == nil && !cw.prevEpochs.hdrCondExhausted(ff.hdrName) {
				prevKH, hasPrevKH := cw.prevEpochs.knownHdr(ff.hdrName)
				nextKH := applyHAProxyAddHeader(prevKH, hasPrevKH, cw.isLiteral, cw.literalVal)
				if matched, ok := haproxyMatchStaticLiteral(ff, tokens, nextKH); ok {
					thenRes = haproxySlotLit{constVal: matched, isConst: true}
					resolvedThen = true
				}
			}
			if !resolvedThen && cw.isLiteral && ff.isHdrValue && !ff.hdrHasOcc {
				if matched, ok := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{hdr: &haproxyKnownHdr{appendedLines: []string{cw.literalVal}}}); ok && matched {
					thenRes = haproxySlotLit{constVal: true, isConst: true}
					resolvedThen = true
				}
			}
			if !resolvedThen && ff.isHdrValue && !ff.hdrHasOcc && eic && ecv {
				// `add-header` never removes existing header lines, so a guaranteed prior match persists.
				thenRes = haproxySlotLit{constVal: true, isConst: true}
				resolvedThen = true
			}
			if !resolvedThen {
				v := b.internAtom(haproxyEpochAtomKey(baseKey, ff, ep))
				thenRes = haproxySlotLit{lit: v}
			}
		case cw.deleted || cw.isLiteral:
			var kv haproxyKnownVal
			if cw.deleted {
				kv = haproxyKnownVal{deleted: true}
			} else {
				kv = haproxyKnownVal{hasVal: true, val: cw.literalVal}
			}
			if matched, ok := haproxyMatchStaticLiteral(ff, tokens, kv); ok {
				thenRes = haproxySlotLit{constVal: matched, isConst: true}
			} else {
				v := b.internAtom(haproxyEpochAtomKey(baseKey, ff, ep))
				thenRes = haproxySlotLit{lit: v}
			}
		default:
			if !b.overflow && ff.isVarValue && ff.varName != "" && !cw.deleted && cw.sampleSrcKey != "" {
				if srcLit, okSrc := b.evalSampleSrcMatchesVarPred(cw.sampleSrcKey, cw.prevEpochs, ff, tokens, 0); okSrc {
					thenRes = srcLit
					break
				}
			}
			if !b.overflow && ff.isVarValue && ff.varName != "" && !cw.deleted && cw.sampleType.hasStrDomain() {
				if m, okM := haproxyMatchDynScalarStr(tokens, cw.sampleType); okM {
					thenRes = haproxySlotLit{constVal: m, isConst: true}
					break
				}
			}
			v := b.internAtom(haproxyEpochAtomKey(baseKey, ff, ep))
			thenRes = haproxySlotLit{lit: v}
			if !b.overflow && ff.isVarValue && ff.varName != "" {
				availFF := haproxyFetchField{dom: haproxyDomVar, varName: ff.varName}
				availV := b.internAtom(haproxyEpochAtomKey("keyavail:var("+ff.varName+")", availFF, ep))
				if !b.overflow {
					b.addClause([]int{-v, availV})
				}
			} else if !b.overflow && ff.isHdrValue && ff.hdrName != "" {
				availFF := haproxyFetchField{dom: haproxyDomHdr, hdrName: ff.hdrName}
				availV := b.internAtom(haproxyEpochAtomKey("keyavail:hdr("+ff.hdrName+")", availFF, ep))
				if !b.overflow {
					b.addClause([]int{-v, availV})
				}
			}
		}
		res := b.evalSlotLitITE(cond, thenRes, haproxySlotLit{lit: el, constVal: ecv, isConst: eic})
		if hasOccAvail {
			res = b.evalSlotLitAnd(res, occAvail)
		}
		return res.lit, res.constVal, res.isConst
	}

	// Evaluate against deterministically known request state when available.
	if ff.dom == haproxyDomPath && ep.hasKnownPath {
		if matched, ok := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{hasVal: true, val: ep.knownPath}); ok {
			return 0, matched, true
		}
	}
	if ff.dom == haproxyDomQuery && ep.hasQueryPrefix {
		if matched, ok := haproxyMatchQueryPrefix(ff, tokens, ep.queryPrefix, ep.queryPrefixLower); ok {
			return 0, matched, true
		}
	}
	if ff.dom == haproxyDomMethod && ep.hasKnownMethod {
		if matched, ok := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{hasVal: true, val: ep.knownMethod}); ok {
			return 0, matched, true
		}
	}
	if ff.dom == haproxyDomHdr && ff.hdrName != "" {
		if kh, okK := ep.knownHdr(ff.hdrName); okK {
			if matched, okM := haproxyMatchStaticLiteral(ff, tokens, kh); okM {
				return 0, matched, true
			}
		}
	}
	if ff.dom == haproxyDomVar && ff.varName != "" {
		if ep.isUninitTxnVar(ff.varName) {
			if matched, okM := haproxyMatchStaticLiteral(ff, tokens, haproxyKnownVal{deleted: true}); okM {
				return 0, matched, true
			}
		} else if kv, okK := ep.knownVar(ff.varName); okK {
			if matched, okM := haproxyMatchStaticLiteral(ff, tokens, kv); okM {
				return 0, matched, true
			}
		}
	}

	atomKey := haproxyEpochAtomKey(baseKey, ff, ep)
	_, existed := b.atomVars[atomKey]
	v := b.internAtom(atomKey)
	if b.overflow {
		return 0, false, false
	}
	if !existed {
		if pred, okP := parseHAProxyExactStrPred(tokens); okP {
			var fieldEp int
			switch pred.field {
			case "path":
				fieldEp = ep.path
			case "method":
				fieldEp = ep.method
			case "query":
				fieldEp = ep.query
			}
			feKey := fmt.Sprintf("%s:%d:%d", pred.field, ep.global, fieldEp)
			if b.exactStrFields == nil {
				b.exactStrFields = make(map[string]*haproxyExactStrTheoryField)
			}
			fld := b.exactStrFields[feKey]
			if fld == nil {
				fld = &haproxyExactStrTheoryField{}
				b.exactStrFields[feKey] = fld
				b.exactStrFieldKeys = append(b.exactStrFieldKeys, feKey)
			}
			fld.atoms = append(fld.atoms, &haproxyExactStrTheoryAtom{
				lit:         v,
				ci:          pred.caseInsensitive,
				rawPatterns: pred.patterns,
			})
		}
	}
	// Sound HAProxy axiom: a positive header/var value predicate implies the header/var (and requested occurrence) is present.
	if ff.isHdrValue && ff.hdrName != "" {
		avail := occAvail
		if !hasOccAvail {
			avail = b.evalHdrAvail(ff.hdrName, ep)
		}
		if !b.overflow {
			if avail.isConst && !avail.constVal {
				return 0, false, true
			}
			if !avail.isConst {
				b.addClause([]int{-v, avail.lit})
			}
		}
	} else if ff.isVarValue && ff.varName != "" {
		avail := b.evalVarAvail(ff.varName, ep)
		if !b.overflow {
			if avail.isConst && !avail.constVal {
				return 0, false, true
			}
			if !avail.isConst {
				b.addClause([]int{-v, avail.lit})
			}
		}
	}
	return v, false, false
}

func (b *haproxyCNFBuilder) evalSampleSrcMatchesVarPred(
	sampleSrcKey string,
	ep haproxyMutationEpochs,
	varFF haproxyFetchField,
	tokens []string,
	depth int,
) (haproxySlotLit, bool) {
	if depth > haproxyMaxCondWriteDepth {
		return haproxySlotLit{}, false
	}
	srcFF := haproxyParseFetchField(sampleSrcKey)
	if srcFF.hasConv || srcFF.hdrHasOcc {
		return haproxySlotLit{}, false
	}
	if (srcFF.fetchName == "hdr" || srcFF.fetchName == "req.hdr" || srcFF.fetchName == "fhdr" || srcFF.fetchName == "req.fhdr") && srcFF.hdrName != "" {
		if ep.hdrCondExhausted(srcFF.hdrName) {
			return haproxySlotLit{}, false
		}
		if hdrCW := ep.hdrCond(srcFF.hdrName); hdrCW != nil {
			var thenLit haproxySlotLit
			switch {
			case hdrCW.deleted:
				thenLit = haproxySlotLit{constVal: false, isConst: true}
			case hdrCW.isLiteral:
				lit := haproxyLastHeaderCommaItem(hdrCW.literalVal)
				if srcFF.fetchName == "fhdr" || srcFF.fetchName == "req.fhdr" {
					lit = strings.Trim(hdrCW.literalVal, " \t")
				}
				m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: lit})
				if !okM {
					return haproxySlotLit{}, false
				}
				thenLit = haproxySlotLit{constVal: m, isConst: true}
			default:
				return haproxySlotLit{}, false
			}
			elseLit, okE := b.evalSampleSrcMatchesVarPred(sampleSrcKey, hdrCW.prevEpochs, varFF, tokens, depth+1)
			if !okE {
				return haproxySlotLit{}, false
			}
			trig := b.evalCondWriteTrigger(hdrCW)
			if b.overflow {
				return haproxySlotLit{}, false
			}
			return b.evalSlotLitITE(trig, thenLit, elseLit), true
		}
		if classifyHAProxyTrackKeyAvail(sampleSrcKey, ep) == haproxyKeyAlwaysAbsent {
			return haproxySlotLit{constVal: false, isConst: true}, true
		}
		if lit, _, okLit := resolveHAProxyKnownSampleLiteral(sampleSrcKey, ep); okLit {
			if m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: lit}); okM {
				return haproxySlotLit{constVal: m, isConst: true}, true
			}
		}
	}
	if srcFF.fetchName == "var" && srcFF.varName != "" {
		if ep.varCondExhausted(srcFF.varName) {
			return haproxySlotLit{}, false
		}
		if varCW := ep.varCond(srcFF.varName); varCW != nil {
			var thenLit haproxySlotLit
			switch {
			case varCW.deleted:
				thenLit = haproxySlotLit{constVal: false, isConst: true}
			case varCW.isLiteral:
				m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: varCW.literalVal})
				if !okM {
					return haproxySlotLit{}, false
				}
				thenLit = haproxySlotLit{constVal: m, isConst: true}
			case varCW.sampleSrcKey != "":
				var okT bool
				thenLit, okT = b.evalSampleSrcMatchesVarPred(varCW.sampleSrcKey, varCW.prevEpochs, varFF, tokens, depth+1)
				if !okT {
					return haproxySlotLit{}, false
				}
			default:
				if varCW.sampleType.hasStrDomain() {
					if m, okM := haproxyMatchDynScalarStr(tokens, varCW.sampleType); okM {
						thenLit = haproxySlotLit{constVal: m, isConst: true}
						break
					}
				}
				return haproxySlotLit{}, false
			}
			elseLit, okE := b.evalSampleSrcMatchesVarPred(sampleSrcKey, varCW.prevEpochs, varFF, tokens, depth+1)
			if !okE {
				return haproxySlotLit{}, false
			}
			trig := b.evalVarWriteEffectiveCond(srcFF.varName, varCW)
			if b.overflow {
				return haproxySlotLit{}, false
			}
			return b.evalSlotLitITE(trig, thenLit, elseLit), true
		}
		if classifyHAProxyTrackKeyAvail(sampleSrcKey, ep) == haproxyKeyAlwaysAbsent {
			return haproxySlotLit{constVal: false, isConst: true}, true
		}
		if lit, _, okLit := resolveHAProxyKnownSampleLiteral(sampleSrcKey, ep); okLit {
			if m, okM := haproxyMatchStaticLiteral(varFF, tokens, haproxyKnownVal{hasVal: true, val: lit}); okM {
				return haproxySlotLit{constVal: m, isConst: true}, true
			}
		}
		if kv, okKV := ep.knownVar(srcFF.varName); okKV && kv.dynPresent && kv.sampleType.hasStrDomain() {
			if m, okM := haproxyMatchDynScalarStr(tokens, kv.sampleType); okM {
				return haproxySlotLit{constVal: m, isConst: true}, true
			}
		}
	}
	return haproxySlotLit{}, false
}
