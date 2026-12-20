package scanner

import (
	"math"
	"strings"
	"unicode"
)

func (b *haproxyCNFBuilder) evalSurvivedShortCircuits(
	prior []haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	scBaseState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
) haproxySlotLit {
	if len(prior) == 0 {
		return haproxySlotLit{constVal: true, isConst: true}
	}
	last := prior[len(prior)-1]
	if b.scSurviveMemo != nil && last.id != 0 {
		if cached, ok := b.scSurviveMemo[last.id]; ok {
			return cached
		}
	}
	start := -1
	if b.scSurviveMemo != nil {
		for j := len(prior) - 1; j >= 0; j-- {
			if prior[j].id != 0 {
				if _, ok := b.scSurviveMemo[prior[j].id]; ok {
					start = j
					break
				}
			}
		}
	}
	acc := haproxySlotLit{constVal: true, isConst: true}
	if start >= 0 {
		acc = b.scSurviveMemo[prior[start].id]
	}
	for j := start + 1; j < len(prior); j++ {
		sc := prior[j]
		if !b.chargePrep(1) {
			return haproxySlotLit{}
		}
		if acc.isConst && !acc.constVal {
			if sc.id != 0 {
				if b.scSurviveMemo == nil {
					b.scSurviveMemo = make(map[int]haproxySlotLit)
				}
				b.scSurviveMemo[sc.id] = acc
			}
			continue
		}
		scInput := haproxyRuleInput{
			ruleID:         sc.id,
			isTerminal:     sc.isTerminal,
			rest:           sc.rest,
			hasNoCond:      sc.hasNoCond,
			polarity:       sc.polarity,
			parsedBranches: sc.parsedBranches,
			ctx:            ctx,
			fetchState:     scBaseState,
			zeroCanonFetch: zeroCanonFetch,
			epochs:         sc.epochs,
			slotBinds:      sc.slotBinds,
		}
		er := b.evalRule(scInput)
		if b.overflow {
			return haproxySlotLit{}
		}
		l, cv, ic := b.evalRuleLit(er)
		if b.overflow {
			return haproxySlotLit{}
		}
		notFired := b.evalSlotLitNot(haproxySlotLit{lit: l, constVal: cv, isConst: ic})
		acc = b.evalSlotLitAnd(acc, notFired)
		if b.overflow {
			return haproxySlotLit{}
		}
		if sc.id != 0 {
			if b.scSurviveMemo == nil {
				b.scSurviveMemo = make(map[int]haproxySlotLit)
			}
			b.scSurviveMemo[sc.id] = acc
		}
	}
	return acc
}

func (b *haproxyCNFBuilder) evalBindEventFired(ev haproxySlotBindEvent) haproxySlotLit {
	if b.bindFiredMemo != nil {
		if cached, ok := b.bindFiredMemo[ev.id]; ok {
			return cached
		}
	}
	if b.bindInProgress != nil && b.bindInProgress[ev.id] {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	if !b.chargePrep(1) {
		return haproxySlotLit{}
	}
	if b.bindInProgress == nil {
		b.bindInProgress = make(map[int]bool)
	}
	b.bindInProgress[ev.id] = true
	defer delete(b.bindInProgress, ev.id)

	acc := b.evalSurvivedShortCircuits(ev.priorShortCircs, ev.ctx, ev.scBaseState, ev.zeroCanonFetch)
	if b.overflow {
		return haproxySlotLit{}
	}
	if !acc.isConst || acc.constVal {
		keyLit := b.evalTrackKeyAvail(ev.rawTrackKey, ev.epochs)
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, keyLit)
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if (!acc.isConst || acc.constVal) && ev.keyPosCW != nil {
		posLit := b.evalCondWriteEffective(ev.keyPosCW)
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, posLit)
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	for _, ncw := range ev.keyNegCWs {
		if acc.isConst && !acc.constVal {
			break
		}
		negLit := b.evalSlotLitNot(b.evalCondWriteEffective(ncw))
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, negLit)
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if (!acc.isConst || acc.constVal) && ev.hasCond {
		condInput := haproxyRuleInput{
			hasParsedCond:  true,
			polarity:       ev.polarity,
			condTokens:     ev.condTokens,
			ctx:            ev.ctx,
			fetchState:     ev.fetchState,
			zeroCanonFetch: ev.zeroCanonFetch,
			epochs:         ev.epochs,
			slotBinds:      ev.slotBinds,
		}
		er := b.evalRule(condInput)
		if b.overflow {
			return haproxySlotLit{}
		}
		l, cv, ic := b.evalRuleLit(er)
		if b.overflow {
			return haproxySlotLit{}
		}
		acc = b.evalSlotLitAnd(acc, haproxySlotLit{lit: l, constVal: cv, isConst: ic})
		if b.overflow {
			return haproxySlotLit{}
		}
	}
	if b.bindFiredMemo == nil {
		b.bindFiredMemo = make(map[int]haproxySlotLit)
	}
	b.bindFiredMemo[ev.id] = acc
	return acc
}

// evalAnyPriorBound returns whether any binding event in `binds[slot][0..idx-1]` fired,
// computed incrementally in O(N) clauses using memoized prefix literals.
func (b *haproxyCNFBuilder) evalAnyPriorBound(binds haproxySlotBindSnap, slot, idx int) haproxySlotLit {
	if idx <= 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	lastEv := binds.at(slot, idx-1)
	if b.bindPrefixMemo != nil {
		if cached, ok := b.bindPrefixMemo[lastEv.id]; ok {
			return cached
		}
	}
	start := -1
	if b.bindPrefixMemo != nil {
		for j := idx - 1; j >= 0; j-- {
			if _, ok := b.bindPrefixMemo[binds.at(slot, j).id]; ok {
				start = j
				break
			}
		}
	}
	acc := haproxySlotLit{constVal: false, isConst: true}
	if start >= 0 {
		acc = b.bindPrefixMemo[binds.at(slot, start).id]
	}
	for j := start + 1; j < idx; j++ {
		if !b.chargePrep(1) {
			return haproxySlotLit{}
		}
		ev := binds.at(slot, j)
		if !acc.isConst || !acc.constVal {
			f := b.evalBindEventFired(ev)
			if b.overflow {
				return haproxySlotLit{}
			}
			acc = b.evalSlotLitOr(acc, f)
			if b.overflow {
				return haproxySlotLit{}
			}
		}
		if b.bindPrefixMemo == nil {
			b.bindPrefixMemo = make(map[int]haproxySlotLit)
		}
		b.bindPrefixMemo[ev.id] = acc
	}
	return acc
}

func (b *haproxyCNFBuilder) evalBindEventWon(binds haproxySlotBindSnap, slot, idx int) haproxySlotLit {
	ev := binds.at(slot, idx)
	if b.bindWonMemo != nil {
		if cached, ok := b.bindWonMemo[ev.id]; ok {
			return cached
		}
	}
	prior := b.evalAnyPriorBound(binds, slot, idx)
	if b.overflow {
		return haproxySlotLit{}
	}
	if prior.isConst && prior.constVal {
		res := haproxySlotLit{constVal: false, isConst: true}
		if b.bindWonMemo == nil {
			b.bindWonMemo = make(map[int]haproxySlotLit)
		}
		b.bindWonMemo[ev.id] = res
		return res
	}
	f := b.evalBindEventFired(ev)
	if b.overflow {
		return haproxySlotLit{}
	}
	res := b.evalSlotLitAnd(f, b.evalSlotLitNot(prior))
	if b.overflow {
		return haproxySlotLit{}
	}
	if b.bindWonMemo == nil {
		b.bindWonMemo = make(map[int]haproxySlotLit)
	}
	b.bindWonMemo[ev.id] = res
	return res
}

func (b *haproxyCNFBuilder) evalSlotBoundToTarget(req haproxySlotBindAssert) haproxySlotLit {
	n := req.binds.len(req.slot)
	if n == 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	// Fast path: if every event up to the last matching event binds the exact target
	// `(targetTable, targetKey)`, then `OR_i won(ev_i) == OR_i fired(ev_i)` without
	// allocating any incremental prefix/winner variables.
	lastMatch := -1
	allMatchUpToLast := true
	for i := 0; i < n; i++ {
		ev := req.binds.at(req.slot, i)
		if ev.globalTable == req.targetTable && ev.trackKey == req.targetKey {
			lastMatch = i
		}
	}
	if lastMatch < 0 {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	for i := 0; i < lastMatch; i++ {
		ev := req.binds.at(req.slot, i)
		if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
			allMatchUpToLast = false
			break
		}
	}
	var winLits []int
	if allMatchUpToLast {
		for i := 0; i <= lastMatch; i++ {
			f := b.evalBindEventFired(req.binds.at(req.slot, i))
			if b.overflow {
				return haproxySlotLit{}
			}
			if f.isConst {
				if f.constVal {
					return haproxySlotLit{constVal: true, isConst: true}
				}
				continue
			}
			winLits = append(winLits, f.lit)
		}
	} else {
		for i := 0; i <= lastMatch; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
				continue
			}
			w := b.evalBindEventWon(req.binds, req.slot, i)
			if b.overflow {
				return haproxySlotLit{}
			}
			if w.isConst {
				if w.constVal {
					return haproxySlotLit{constVal: true, isConst: true}
				}
				continue
			}
			winLits = append(winLits, w.lit)
		}
	}
	l, cv, ic := b.internDisj(winLits)
	return haproxySlotLit{lit: l, constVal: cv, isConst: ic}
}

func (b *haproxyCNFBuilder) assertAnySlotBound(reqs []haproxySlotBindAssert) {
	if len(reqs) == 0 || b.unsat || b.overflow {
		return
	}
	// Single-assertion fast path emits the disjunction clause directly without an extra Tseitin var.
	if len(reqs) == 1 {
		req := reqs[0]
		n := req.binds.len(req.slot)
		lastMatch := -1
		for i := 0; i < n; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable == req.targetTable && ev.trackKey == req.targetKey {
				lastMatch = i
			}
		}
		if lastMatch < 0 {
			b.unsat = true
			return
		}
		allMatchUpToLast := true
		for i := 0; i < lastMatch; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
				allMatchUpToLast = false
				break
			}
		}
		var winLits []int
		for i := 0; i <= lastMatch; i++ {
			ev := req.binds.at(req.slot, i)
			if ev.globalTable != req.targetTable || ev.trackKey != req.targetKey {
				continue
			}
			var w haproxySlotLit
			if allMatchUpToLast {
				w = b.evalBindEventFired(ev)
			} else {
				w = b.evalBindEventWon(req.binds, req.slot, i)
			}
			if b.overflow {
				return
			}
			if w.isConst {
				if w.constVal {
					return
				}
				continue
			}
			winLits = append(winLits, w.lit)
		}
		if len(winLits) == 0 {
			b.unsat = true
			return
		}
		b.addClause(winLits)
		return
	}
	var clauseLits []int
	for _, req := range reqs {
		res := b.evalSlotBoundToTarget(req)
		if b.overflow {
			return
		}
		if res.isConst {
			if res.constVal {
				return
			}
			continue
		}
		clauseLits = append(clauseLits, res.lit)
	}
	if len(clauseLits) == 0 {
		b.unsat = true
		return
	}
	b.addClause(clauseLits)
}

func (b *haproxyCNFBuilder) evalUnstoredTablePredicate(globalTable, trackKey string, zeroVal bool, r haproxyRuleInput) haproxySlotLit {
	if !zeroVal {
		return haproxySlotLit{constVal: false, isConst: true}
	}
	switch r.ctx.unstoredTableEntryPresence(globalTable, trackKey, r.slotBinds) {
	case haproxyEntryPresent:
		return haproxySlotLit{constVal: false, isConst: true}
	case haproxyEntryAbsent:
		return haproxySlotLit{constVal: true, isConst: true}
	default:
		v := b.internAtom("entry_present:" + globalTable + ":" + trackKey)
		if b.overflow {
			return haproxySlotLit{}
		}
		refs := r.slotBinds.tableKeyEvents(haproxyTableKey{tableName: globalTable, trackKey: trackKey})
		if len(refs) == 0 {
			// Absent entry returns numeric 0 (matches zeroVal); present entry fails fetch (FALSE).
			return haproxySlotLit{lit: -v}
		}
		if !b.chargePrep(len(refs)) {
			return haproxySlotLit{}
		}
		presentLits := make([]int, 0, len(refs)+1)
		presentLits = append(presentLits, v)
		for _, ref := range refs {
			w := b.evalBindEventWon(r.slotBinds, ref.slot, ref.idx)
			if b.overflow {
				return haproxySlotLit{}
			}
			if w.isConst {
				if w.constVal {
					return haproxySlotLit{constVal: false, isConst: true}
				}
				continue
			}
			presentLits = append(presentLits, w.lit)
		}
		pl, pcv, pic := b.internDisj(presentLits)
		if b.overflow {
			return haproxySlotLit{}
		}
		if pic {
			return haproxySlotLit{constVal: !pcv, isConst: true}
		}
		return haproxySlotLit{lit: -pl}
	}
}

func (b *haproxyCNFBuilder) evalSlotRatePredicate(raw haproxyRateFetch, ivs []haproxyRateInterval, r haproxyRuleInput) (lit int, constVal, isConst bool) {
	if len(ivs) == 0 {
		return 0, false, true
	}
	unstored := r.ctx != nil && r.ctx.isUnstoredTableFetch(raw)
	zeroVal := haproxyIntervalsContainZero(ivs)
	if unstored && !zeroVal {
		return 0, false, true
	}
	n := r.slotBinds.len(raw.slot)
	if n == 0 {
		// Unbound slot fails its sample fetch: positive ACL match is ALWAYS FALSE
		// (even for `eq 0`, `le 5`, or `ge 0`).
		return 0, false, true
	}
	if !b.chargePrep(n) {
		return 0, false, false
	}

	evalEventVal := func(ev haproxySlotBindEvent) haproxySlotLit {
		if raw.tableName == "" && !ev.rates[raw.rateType] {
			// Counter not stored in bound table -> stktable_data_ptr returns NULL -> fetch fails (FALSE).
			return haproxySlotLit{constVal: false, isConst: true}
		}
		cf := resolveHAProxySlotFetch(raw, ev, r.ctx)
		if unstored {
			if ev.globalTable == cf.tableName {
				return haproxySlotLit{constVal: false, isConst: true}
			}
			return b.evalUnstoredTablePredicate(cf.tableName, cf.trackKey, zeroVal, r)
		}
		if (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
			return haproxySlotLit{constVal: zeroVal, isConst: true}
		}
		vl, vcv, vic := b.evalFetchIntervals(cf, ivs)
		return haproxySlotLit{lit: vl, constVal: vcv, isConst: vic}
	}

	// Fast path: if every bind event on `raw.slot` produces the exact same rate value V,
	// then `OR_i (won_i AND V) == (OR_i won_i) AND V == (OR_i fired_i) AND V`, keeping
	// CNF size strictly O(N) with zero prefix/winner variables.
	firstVal := evalEventVal(r.slotBinds.at(raw.slot, 0))
	if b.overflow {
		return 0, false, false
	}
	allSameVal := true
	if n > 1 {
		for i := 1; i < n; i++ {
			v := evalEventVal(r.slotBinds.at(raw.slot, i))
			if b.overflow {
				return 0, false, false
			}
			if v != firstVal {
				allSameVal = false
				break
			}
		}
	}
	if allSameVal {
		if firstVal.isConst && !firstVal.constVal {
			return 0, false, true
		}
		var firedLits []int
		anyAlwaysFired := false
		for i := 0; i < n; i++ {
			f := b.evalBindEventFired(r.slotBinds.at(raw.slot, i))
			if b.overflow {
				return 0, false, false
			}
			if f.isConst {
				if f.constVal {
					anyAlwaysFired = true
					break
				}
				continue
			}
			firedLits = append(firedLits, f.lit)
		}
		var anyBound haproxySlotLit
		if anyAlwaysFired {
			anyBound = haproxySlotLit{constVal: true, isConst: true}
		} else {
			l, cv, ic := b.internDisj(firedLits)
			if b.overflow {
				return 0, false, false
			}
			anyBound = haproxySlotLit{lit: l, constVal: cv, isConst: ic}
		}
		res := b.evalSlotLitAnd(anyBound, firstVal)
		return res.lit, res.constVal, res.isConst
	}

	var disjLits []int
	for i := 0; i < n; i++ {
		ev := r.slotBinds.at(raw.slot, i)
		w := b.evalBindEventWon(r.slotBinds, raw.slot, i)
		if b.overflow {
			return 0, false, false
		}
		if w.isConst && !w.constVal {
			continue
		}
		val := evalEventVal(ev)
		if b.overflow {
			return 0, false, false
		}
		if w.isConst {
			return val.lit, val.constVal, val.isConst
		}
		if val.isConst {
			if val.constVal {
				disjLits = append(disjLits, w.lit)
			}
			continue
		}
		cl, ccv, cic := b.internAnd2(w.lit, val.lit)
		if b.overflow {
			return 0, false, false
		}
		if cic {
			if ccv {
				return 0, true, true
			}
			continue
		}
		disjLits = append(disjLits, cl)
	}
	return b.internDisj(disjLits)
}

func (b *haproxyCNFBuilder) evalTerm(term haproxyCondTerm, r haproxyRuleInput) (lit int, constVal, isConst bool) {
	if !b.chargePrep(1) {
		return 0, false, false
	}
	ctx := r.ctx
	if term.isAnon {
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true":
				return 0, !term.negated, true
			case "always_false":
				return 0, term.negated, true
			}
		}
		if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
			raw := preds[0].fetch
			ivs := haproxyIntervalsForPreds(preds)
			var l int
			var cv, ic bool
			switch {
			case raw.usesSlot:
				l, cv, ic = b.evalSlotRatePredicate(raw, ivs, r)
			case ctx != nil && ctx.isUnstoredTableFetch(raw):
				cf := ctx.canonicalizeFetch(raw)
				if raw.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
					cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
				}
				res := b.evalUnstoredTablePredicate(cf.tableName, cf.trackKey, haproxyIntervalsContainZero(ivs), r)
				l, cv, ic = res.lit, res.constVal, res.isConst
			default:
				cf := ctx.canonicalizeFetch(raw)
				if raw.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
					cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
				}
				if (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && r.isZeroCanon(cf, raw) {
					cv, ic = haproxyIntervalsContainZero(ivs), true
				} else {
					l, cv, ic = b.evalFetchIntervals(cf, ivs)
				}
			}
			if b.overflow {
				return 0, false, false
			}
			if ic {
				return 0, cv != term.negated, true
			}
			if term.negated {
				l = -l
			}
			return l, false, false
		}
		l, cv, ic := b.evalNonRateTokens(term.anonTokens, term.anonKey, r.epochs)
		if b.overflow {
			return 0, false, false
		}
		if ic {
			return 0, cv != term.negated, true
		}
		if term.negated {
			l = -l
		}
		return l, false, false
	}

	switch strings.ToUpper(term.aclName) {
	case "TRUE":
		return 0, !term.negated, true
	case "FALSE":
		return 0, term.negated, true
	}

	acl, ok := lookupHAProxyNamedACL(term.aclName, ctx.sectionACLs, ctx.defaultsACLs)
	if !ok || (len(acl.ratePreds) == 0 && len(acl.nonRateKeys) == 0 && !acl.alwaysTrue && !acl.alwaysFalse) {
		if !ok {
			if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
				l, cv, ic := b.evalNonRateTokens(bToks, "", r.epochs)
				if b.overflow {
					return 0, false, false
				}
				if ic {
					return 0, cv != term.negated, true
				}
				if term.negated {
					l = -l
				}
				return l, false, false
			}
		}
		dom := haproxyBuiltinACLDomains(term.aclName)
		ff := haproxyFetchField{dom: dom}
		if r.epochs.fieldCondExhausted(ff) {
			b.overflow = true
			return 0, false, false
		}
		v := b.internAtom(haproxyEpochAtomKey(ctx.aclScope+"acl:"+strings.TrimSpace(term.aclName), ff, r.epochs))
		if term.negated {
			return -v, false, false
		}
		return v, false, false
	}
	if acl.alwaysTrue {
		return 0, !term.negated, true
	}
	if acl.alwaysFalse && !acl.hasNonRate && len(acl.ratePreds) == 0 {
		return 0, term.negated, true
	}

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
			if p.fetch.isSrc && (r.epochs.src > 0 || r.epochs.global > 0) {
				cf.trackKey = resolveHAProxySrcTrackKey(r.epochs)
			}
			nonSlotPreds[cf] = append(nonSlotPreds[cf], p)
		}
	}
	var disjLits []int
	for _, rk := range sortHAProxyRateFetchKeys(slotPreds) {
		ivs := haproxyIntervalsForPreds(slotPreds[rk])
		if len(ivs) == 0 {
			continue
		}
		l, cv, ic := b.evalSlotRatePredicate(rk, ivs, r)
		if b.overflow {
			return 0, false, false
		}
		if ic {
			if cv {
				return 0, !term.negated, true
			}
			continue
		}
		disjLits = append(disjLits, l)
	}
	for _, cf := range sortHAProxyRateFetchKeys(nonSlotPreds) {
		fPreds := nonSlotPreds[cf]
		ivs := haproxyIntervalsForPreds(fPreds)
		if len(ivs) == 0 {
			continue
		}
		var l int
		var cv, ic bool
		switch {
		case ctx != nil && ctx.isUnstoredTableFetch(fPreds[0].fetch):
			res := b.evalUnstoredTablePredicate(cf.tableName, cf.trackKey, haproxyIntervalsContainZero(ivs), r)
			l, cv, ic = res.lit, res.constVal, res.isConst
		case (b.isTargetFetch == nil || !b.isTargetFetch(cf)) && r.isZeroCanon(cf, fPreds[0].fetch):
			cv, ic = haproxyIntervalsContainZero(ivs), true
		default:
			l, cv, ic = b.evalFetchIntervals(cf, ivs)
		}
		if b.overflow {
			return 0, false, false
		}
		if ic {
			if cv {
				return 0, !term.negated, true
			}
			continue
		}
		disjLits = append(disjLits, l)
	}
	if acl.hasNonRate {
		if !acl.nonRateCapped && len(acl.nonRateKeys) > 0 {
			for _, nk := range acl.nonRateKeys {
				l, cv, ic := b.evalNonRateTokens(nk.tokens, nk.key, r.epochs)
				if b.overflow {
					return 0, false, false
				}
				if ic {
					if cv {
						return 0, !term.negated, true
					}
					continue
				}
				disjLits = append(disjLits, l)
			}
		} else {
			ff := haproxyFetchField{dom: acl.nonRateDomains}
			if r.epochs.fieldCondExhausted(ff) {
				b.overflow = true
				return 0, false, false
			}
			disjLits = append(disjLits, b.internAtom(haproxyEpochAtomKey(ctx.aclScope+"acl:"+strings.TrimSpace(term.aclName), ff, r.epochs)))
		}
	}
	l, cv, ic := b.internDisj(disjLits)
	if ic {
		return 0, cv != term.negated, true
	}
	if term.negated {
		l = -l
	}
	return l, false, false
}

func (b *haproxyCNFBuilder) evalRule(r haproxyRuleInput) haproxyEvalRule {
	if !b.chargePrep(1) {
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}
	if r.epochs.mutExhausted {
		b.overflow = true
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}
	polarity, branches, hasCond := haproxyRuleCondition(r)
	if !hasCond {
		return haproxyEvalRule{kind: haproxyRuleConstTrue}
	}
	if len(branches) == 0 || r.ctx == nil {
		return haproxyEvalRule{kind: haproxyRuleConstFalse}
	}

	var liveBranches [][]int
	for _, br := range branches {
		if len(br) == 0 {
			continue
		}
		var brLits []int
		brDead := false
		for _, term := range br {
			l, cv, ic := b.evalTerm(term, r)
			if b.overflow {
				return haproxyEvalRule{kind: haproxyRuleConstFalse}
			}
			if ic {
				if !cv {
					brDead = true
					break
				}
				continue
			}
			dup := false
			for _, prev := range brLits {
				if prev == l {
					dup = true
					break
				}
				if prev == -l {
					brDead = true
					break
				}
			}
			if brDead {
				break
			}
			if !dup {
				brLits = append(brLits, l)
			}
		}
		if brDead {
			continue
		}
		if len(brLits) == 0 {
			if polarity == "if" {
				return haproxyEvalRule{kind: haproxyRuleConstTrue}
			}
			return haproxyEvalRule{kind: haproxyRuleConstFalse}
		}
		liveBranches = append(liveBranches, brLits)
	}
	if len(liveBranches) == 0 {
		if polarity == "if" {
			return haproxyEvalRule{kind: haproxyRuleConstFalse}
		}
		return haproxyEvalRule{kind: haproxyRuleConstTrue}
	}
	if polarity == "if" {
		return haproxyEvalRule{kind: haproxyRuleDNF, branches: liveBranches}
	}
	return haproxyEvalRule{kind: haproxyRuleNotDNF, branches: liveBranches}
}

func (b *haproxyCNFBuilder) assertRuleTrue(guard int, er haproxyEvalRule) {
	if b.unsat || b.overflow {
		return
	}
	switch er.kind {
	case haproxyRuleConstTrue:
		return
	case haproxyRuleConstFalse:
		if guard == 0 {
			b.unsat = true
		} else {
			b.addClause([]int{-guard})
		}
	case haproxyRuleNotDNF:
		// guard => NOT(B_1 || ... || B_p)  <=>  for every B_j: (NOT guard || OR_{l in B_j} -l)
		for _, br := range er.branches {
			cl := make([]int, 0, len(br)+1)
			if guard > 0 {
				cl = append(cl, -guard)
			}
			for _, l := range br {
				cl = append(cl, -l)
			}
			b.addClause(cl)
		}
	case haproxyRuleDNF:
		// guard => (B_1 || ... || B_p) via linear Tseitin encoding for multi-literal branches.
		if len(er.branches) == 1 {
			for _, l := range er.branches[0] {
				if guard > 0 {
					b.addClause([]int{-guard, l})
				} else {
					b.addClause([]int{l})
				}
			}
			return
		}
		top := make([]int, 0, len(er.branches)+1)
		if guard > 0 {
			top = append(top, -guard)
		}
		for _, br := range er.branches {
			if len(br) == 1 {
				top = append(top, br[0])
				continue
			}
			z := b.newVar()
			if b.overflow {
				return
			}
			top = append(top, z)
			for _, l := range br {
				b.addClause([]int{-z, l})
			}
		}
		b.addClause(top)
	}
}

func (b *haproxyCNFBuilder) assertRuleFalse(guard int, er haproxyEvalRule) {
	b.assertRuleTrue(guard, er.negated())
}

// encodePhaseChain asserts that a request survives a sequential phase chain of
// non-terminal `allow`/`accept` rules (which skip the rest of the phase) and
// terminal `return`/`redirect`/non-rate-`deny` rules (which terminate the request).
func (b *haproxyCNFBuilder) encodePhaseChain(rules []haproxyRuleInput) {
	if b.unsat || b.overflow {
		return
	}
	hasTerminal := false
	for _, r := range rules {
		if r.isTerminal {
			hasTerminal = true
			break
		}
	}
	if !hasTerminal {
		return
	}

	// uCur: 0 = unconditionally alive so far, >0 = survival variable, <0 = dead prefix.
	uCur := 0
	var allowWins []int
	for _, r := range rules {
		if uCur < 0 || b.unsat || b.overflow {
			break
		}
		er := b.evalRule(r)
		if b.overflow {
			return
		}
		if r.isTerminal {
			switch er.kind {
			case haproxyRuleConstFalse:
				continue
			case haproxyRuleConstTrue:
				uCur = -1
			default:
				uNext := b.newVar()
				if b.overflow {
					return
				}
				if uCur > 0 {
					b.addClause([]int{-uNext, uCur})
				}
				b.assertRuleFalse(uNext, er)
				uCur = uNext
			}
			continue
		}

		switch er.kind {
		case haproxyRuleConstFalse:
			continue
		case haproxyRuleConstTrue:
			if uCur == 0 {
				return
			}
			allowWins = append(allowWins, uCur)
			uCur = -1
		default:
			w := b.newVar()
			if b.overflow {
				return
			}
			if uCur > 0 {
				b.addClause([]int{-w, uCur})
			}
			b.assertRuleTrue(w, er)
			allowWins = append(allowWins, w)
		}
	}

	if uCur == 0 {
		return
	}
	winClause := make([]int, 0, len(allowWins)+1)
	winClause = append(winClause, allowWins...)
	if uCur > 0 {
		winClause = append(winClause, uCur)
	}
	if len(winClause) == 0 {
		b.unsat = true
		return
	}
	b.addClause(winClause)
}

// encodeRoutingToBackend asserts that HAProxy's ordered `use_backend` rules
// and `default_backend` fallback route the request to `targetBackend`.
func (b *haproxyCNFBuilder) encodeRoutingToBackend(
	targetBackend string,
	useRules []haproxyUseBackendRule,
	defaultBackend string,
	feCtx *haproxyEvalContext,
	feFetchState func(haproxyRateFetch) haproxyFetchConstState,
	feZeroCanonFetch func(haproxyRateFetch) bool,
	feEndEpochs haproxyMutationEpochs,
	feEndSlotBinds haproxySlotBindSnap,
) {
	if b.unsat || b.overflow {
		return
	}
	const noDefaultBackendSentinel = "\x00no_default_backend"
	maxKnownLen := len(targetBackend)
	if feCtx != nil && feCtx.maxBackendNameLen > maxKnownLen {
		maxKnownLen = feCtx.maxBackendNameLen
	}
	isKnownBE := func(name string) bool {
		return name != "" && feCtx != nil && feCtx.knownBackend != nil && feCtx.knownBackend(name)
	}
	effectiveFormattedTarget := func(resolvedName string) string {
		if resolvedName != "" && (resolvedName == targetBackend || isKnownBE(resolvedName)) {
			return resolvedName
		}
		// In HAProxy 3.2, a formatted use_backend resolving to an unavailable backend
		// stops processing subsequent use_backend rules and falls back directly to default_backend.
		if defaultBackend != "" {
			return defaultBackend
		}
		return noDefaultBackendSentinel
	}
	ruleParts := func(r haproxyUseBackendRule) []haproxyBackendExprPart {
		if r.parts != nil {
			return r.parts
		}
		return parseHAProxyBackendExprParts(strings.TrimSpace(r.backendName))
	}
	rCur := 0
	var routeWins []int
	ruleCanMatchTarget := func(r haproxyUseBackendRule) bool {
		if !r.isDynamic {
			if r.fromFormat {
				return effectiveFormattedTarget(r.backendName) == targetBackend
			}
			return r.backendName == targetBackend
		}
		parts, allRes, resVal := resolveHAProxyBackendPartsAtEpochs(ruleParts(r), feEndEpochs, maxKnownLen)
		if allRes {
			return effectiveFormattedTarget(resVal) == targetBackend
		}
		return haproxyBackendPartsCanMatch(parts, targetBackend)
	}
	for i, u := range useRules {
		if rCur < 0 || b.unsat || b.overflow {
			break
		}
		staticName := u.backendName
		isStaticRule := !u.isDynamic
		if !u.isDynamic && u.fromFormat {
			staticName = effectiveFormattedTarget(u.backendName)
		}
		if u.isDynamic {
			parts, allRes, resVal := resolveHAProxyBackendPartsAtEpochs(ruleParts(u), feEndEpochs, maxKnownLen)
			if allRes {
				staticName = effectiveFormattedTarget(resVal)
				isStaticRule = true
			} else {
				if !haproxyBackendPartsCanMatch(parts, targetBackend) {
					continue
				}
				// When the dynamic expression has exactly one simple fetch part with
				// literal prefix/suffix, constrain that fetch to equal the required
				// substring at feEndEpochs (handling conditional writes, denials, etc.).
				eqLit := 0
				exprCount := 0
				exprIdx := -1
				for pi, p := range parts {
					if p.isExpr {
						exprCount++
						exprIdx = pi
					}
				}
				if exprCount == 1 {
					prefix := ""
					if exprIdx > 0 && !parts[0].isExpr {
						prefix = parts[0].text
					}
					suffix := ""
					if exprIdx+1 < len(parts) && !parts[len(parts)-1].isExpr {
						suffix = parts[len(parts)-1].text
					}
					if len(prefix)+len(suffix) > len(targetBackend) {
						continue
					}
					wantVal := targetBackend[len(prefix) : len(targetBackend)-len(suffix)]
					if wantVal != "" {
						exprText := strings.TrimSpace(parts[exprIdx].text)
						ff := haproxyParseFetchField(exprText)
						if !ff.hasConv {
							isSimpleFetch := ((ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") && ff.hdrName != "" && !ff.hdrHasOcc) ||
								(ff.fetchName == "var" && ff.varName != "") ||
								ff.fetchName == "path" ||
								ff.fetchName == "method"
							if isSimpleFetch {
								var eqToks []string
								if ff.fetchName == "var" || strings.HasPrefix(wantVal, "-") {
									eqToks = []string{exprText, "-m", "str", "--", wantVal}
								} else {
									eqToks = []string{exprText, wantVal}
								}
								lit, constVal, isConst := b.evalNonRateTokens(eqToks, "", feEndEpochs)
								if b.overflow {
									return
								}
								if isConst {
									if !constVal {
										continue
									}
								} else {
									eqLit = lit
								}
							}
						}
					}
				}
				er := b.evalRule(haproxyRuleInput{
					rest:           u.rest,
					ctx:            feCtx,
					fetchState:     feFetchState,
					zeroCanonFetch: feZeroCanonFetch,
					epochs:         feEndEpochs,
					slotBinds:      feEndSlotBinds,
				})
				if b.overflow {
					return
				}
				switch er.kind {
				case haproxyRuleConstFalse:
					continue
				case haproxyRuleConstTrue:
					if eqLit == 0 {
						if rCur == 0 {
							return
						}
						routeWins = append(routeWins, rCur)
					} else {
						w := b.newVar()
						if b.overflow {
							return
						}
						if rCur > 0 {
							b.addClause([]int{-w, rCur})
						}
						b.addClause([]int{-w, eqLit})
						routeWins = append(routeWins, w)
					}
				default:
					w := b.newVar()
					if b.overflow {
						return
					}
					if rCur > 0 {
						b.addClause([]int{-w, rCur})
					}
					if eqLit > 0 {
						b.addClause([]int{-w, eqLit})
					}
					b.assertRuleTrue(w, er)
					routeWins = append(routeWins, w)
				}
				continue
			}
		}
		if !isStaticRule {
			continue
		}
		er := b.evalRule(haproxyRuleInput{
			rest:           u.rest,
			ctx:            feCtx,
			fetchState:     feFetchState,
			zeroCanonFetch: feZeroCanonFetch,
			epochs:         feEndEpochs,
			slotBinds:      feEndSlotBinds,
		})
		if b.overflow {
			return
		}
		if staticName == targetBackend {
			switch er.kind {
			case haproxyRuleConstFalse:
				continue
			case haproxyRuleConstTrue:
				if rCur == 0 {
					return
				}
				routeWins = append(routeWins, rCur)
				rCur = -1
			default:
				w := b.newVar()
				if b.overflow {
					return
				}
				if rCur > 0 {
					b.addClause([]int{-w, rCur})
				}
				b.assertRuleTrue(w, er)
				routeWins = append(routeWins, w)

				hasLaterTarget := defaultBackend == targetBackend
				if !hasLaterTarget {
					for k := i + 1; k < len(useRules); k++ {
						if ruleCanMatchTarget(useRules[k]) {
							hasLaterTarget = true
							break
						}
					}
				}
				if !hasLaterTarget {
					rCur = -1
					break
				}
				rNext := b.newVar()
				if b.overflow {
					return
				}
				if rCur > 0 {
					b.addClause([]int{-rNext, rCur})
				}
				b.assertRuleFalse(rNext, er)
				rCur = rNext
			}
			continue
		}

		// `use_backend` routes to a different backend when it matches.
		switch er.kind {
		case haproxyRuleConstFalse:
			continue
		case haproxyRuleConstTrue:
			rCur = -1
		default:
			rNext := b.newVar()
			if b.overflow {
				return
			}
			if rCur > 0 {
				b.addClause([]int{-rNext, rCur})
			}
			b.assertRuleFalse(rNext, er)
			rCur = rNext
		}
	}

	if defaultBackend == targetBackend {
		if rCur == 0 {
			return
		}
		if rCur > 0 {
			routeWins = append(routeWins, rCur)
		}
	}
	if len(routeWins) == 0 {
		b.unsat = true
		return
	}
	b.addClause(routeWins)
}

func (b *haproxyCNFBuilder) solve() haproxySATResult {
	if b.unsat {
		return haproxySATFalse
	}
	if b.overflow {
		return haproxySATUnknown
	}
	var theoryFields []*haproxyExactStrTheoryField
	for _, k := range b.exactStrFieldKeys {
		fld := b.exactStrFields[k]
		if len(fld.atoms) >= 2 {
			theoryFields = append(theoryFields, fld)
		}
	}
	return solveHAProxyCNF(b.numVars, b.clauses, theoryFields, b.sectionPrepWork)
}

type haproxyNegFoldCache struct {
	csAtomIdx     []int
	seenBlocked   map[string]int
	blockedByFold map[string]int
	ciAtomIdx     []int
	negCISet      map[string]int
}

func (c *haproxyNegFoldCache) resetCS() {
	c.csAtomIdx = nil
	c.seenBlocked = nil
	c.blockedByFold = nil
}

func (c *haproxyNegFoldCache) resetCI() {
	c.ciAtomIdx = nil
	c.negCISet = nil
}

func syncHAProxyNegAtomSet(
	cachedIdx *[]int,
	newIdx []int,
	atoms []*haproxyExactStrTheoryAtom,
	totalPats int,
	seenMap *map[string]int,
	foldMap *map[string]int,
	charge func() bool,
) bool {
	if *seenMap != nil && sameHAProxyAtomIdx(*cachedIdx, newIdx) {
		return true
	}
	if *seenMap == nil {
		*cachedIdx = (*cachedIdx)[:0]
		*seenMap = make(map[string]int, totalPats)
		if foldMap != nil {
			*foldMap = make(map[string]int)
		}
	}
	applyStr := func(s string, delta int) bool {
		if !charge() {
			return false
		}
		if delta > 0 {
			prev := (*seenMap)[s]
			(*seenMap)[s] = prev + 1
			if prev == 0 && foldMap != nil {
				(*foldMap)[haproxyFoldStrKey(s)]++
			}
			return true
		}
		next := (*seenMap)[s] - 1
		if next <= 0 {
			delete(*seenMap, s)
			if foldMap != nil {
				fk := haproxyFoldStrKey(s)
				if (*foldMap)[fk] <= 1 {
					delete(*foldMap, fk)
				} else {
					(*foldMap)[fk]--
				}
			}
		} else {
			(*seenMap)[s] = next
		}
		return true
	}
	applyAtom := func(a *haproxyExactStrTheoryAtom, delta int) bool {
		if !a.ensureInited(charge) {
			return false
		}
		if a.isSingle {
			return applyStr(a.single, delta)
		}
		for _, s := range a.ordered {
			if !applyStr(s, delta) {
				return false
			}
		}
		return true
	}
	oldIdx := *cachedIdx
	i, j := 0, 0
	for i < len(oldIdx) || j < len(newIdx) {
		switch {
		case i < len(oldIdx) && (j == len(newIdx) || oldIdx[i] < newIdx[j]):
			if !applyAtom(atoms[oldIdx[i]], -1) {
				return false
			}
			i++
		case j < len(newIdx) && (i == len(oldIdx) || newIdx[j] < oldIdx[i]):
			if !applyAtom(atoms[newIdx[j]], 1) {
				return false
			}
			j++
		default:
			i++
			j++
		}
	}
	*cachedIdx = append((*cachedIdx)[:0], newIdx...)
	return true
}

func sameHAProxyAtomIdx(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if a[k] != b[k] {
			return false
		}
	}
	return true
}

func solveHAProxyCNF(numVars int, clauses [][]int, theoryFields []*haproxyExactStrTheoryField, sectionPrepWork *int) haproxySATResult {
	if len(clauses) == 0 {
		return haproxySATTrue
	}
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return haproxySATUnknown
	}
	var varToField []int
	var varToAtom []*haproxyExactStrTheoryAtom
	var fldPosCount []int
	var fldNegCount []int
	var fldDirty []bool
	var dirtyFields []int
	var fldHasCS []bool
	var fldHasCI []bool
	var fldHasSmallMulti []bool
	var fldDupCSState []uint8
	var fldDupCIState []uint8
	var negFoldCaches []haproxyNegFoldCache
	if len(theoryFields) > 0 {
		varToField = make([]int, numVars+1)
		varToAtom = make([]*haproxyExactStrTheoryAtom, numVars+1)
		fldPosCount = make([]int, len(theoryFields))
		fldNegCount = make([]int, len(theoryFields))
		fldDirty = make([]bool, len(theoryFields))
		fldHasCS = make([]bool, len(theoryFields))
		fldHasCI = make([]bool, len(theoryFields))
		fldHasSmallMulti = make([]bool, len(theoryFields))
		fldDupCSState = make([]uint8, len(theoryFields))
		fldDupCIState = make([]uint8, len(theoryFields))
		negFoldCaches = make([]haproxyNegFoldCache, len(theoryFields))
		for fIdx, fld := range theoryFields {
			for _, a := range fld.atoms {
				if a.lit > 0 && a.lit <= numVars {
					varToField[a.lit] = fIdx + 1
					varToAtom[a.lit] = a
				}
				if a.ci {
					fldHasCI[fIdx] = true
				} else {
					fldHasCS[fIdx] = true
				}
				if len(a.rawPatterns) >= 2 && len(a.rawPatterns) <= 64 {
					fldHasSmallMulti[fIdx] = true
				}
			}
		}
	}
	assign := make([]int8, numVars+1)
	trail := make([]int, 0, numVars)
	seen := make([]uint8, numVars+1)
	touched := make([]int, 0, numVars)
	steps := 0
	literalScans := 0
	scanOverflow := false

	chargeScan := func() bool {
		literalScans++
		if literalScans > haproxyMaxSATLiteralScans {
			scanOverflow = true
			return false
		}
		if sectionPrepWork != nil && literalScans&15 == 0 {
			*sectionPrepWork++
			if *sectionPrepWork > haproxyMaxSectionSATPrepWork {
				scanOverflow = true
				return false
			}
		}
		return true
	}

	markFieldDirty := func(fIdx int) {
		if !fldDirty[fIdx] {
			fldDirty[fIdx] = true
			dirtyFields = append(dirtyFields, fIdx)
		}
	}

	hasDupSingle := func(fIdx int, ci bool, state []uint8) bool {
		if state[fIdx] != 0 {
			return state[fIdx] == 2
		}
		var seenKeys map[string]struct{}
		for _, a := range theoryFields[fIdx].atoms {
			if a.ci != ci || len(a.rawPatterns) != 1 {
				continue
			}
			k := a.rawPatterns[0]
			if ci {
				k = haproxyFoldStrKey(k)
			}
			if seenKeys == nil {
				seenKeys = make(map[string]struct{}, 8)
			}
			if _, dup := seenKeys[k]; dup {
				state[fIdx] = 2
				return true
			}
			seenKeys[k] = struct{}{}
		}
		state[fIdx] = 1
		return false
	}

	assignLit := func(lit int, triggerTheory bool) bool {
		v := lit
		want := int8(1)
		if lit < 0 {
			v = -lit
			want = -1
		}
		if v <= 0 || v > numVars {
			return false
		}
		if assign[v] == want {
			return true
		}
		if assign[v] == -want {
			return false
		}
		assign[v] = want
		trail = append(trail, v)
		if len(varToField) > 0 {
			if fTag := varToField[v]; fTag > 0 {
				fIdx := fTag - 1
				if want == 1 {
					fldPosCount[fIdx]++
					if triggerTheory {
						markFieldDirty(fIdx)
					}
				} else {
					fldNegCount[fIdx]++
					if triggerTheory {
						if fldPosCount[fIdx] > 0 {
							markFieldDirty(fIdx)
						} else if a := varToAtom[v]; a != nil {
							canSubsume := len(a.rawPatterns) > 1 ||
								(a.ci && (fldHasCS[fIdx] || fldHasSmallMulti[fIdx] || hasDupSingle(fIdx, true, fldDupCIState))) ||
								(!a.ci && (fldHasCI[fIdx] || fldHasSmallMulti[fIdx] || hasDupSingle(fIdx, false, fldDupCSState)))
							if canSubsume {
								markFieldDirty(fIdx)
							}
						}
					}
				}
			}
		}
		return true
	}
	setLit := func(lit int) bool { return assignLit(lit, true) }
	setLitFromTheory := func(lit int) bool { return assignLit(lit, false) }

	undoTo := func(mark int) {
		for i := len(trail) - 1; i >= mark; i-- {
			v := trail[i]
			old := assign[v]
			assign[v] = 0
			if len(varToField) > 0 && old != 0 {
				if fTag := varToField[v]; fTag > 0 {
					if old == 1 {
						fldPosCount[fTag-1]--
					} else {
						fldNegCount[fTag-1]--
					}
				}
			}
		}
		trail = trail[:mark]
		for _, fIdx := range dirtyFields {
			fldDirty[fIdx] = false
		}
		dirtyFields = dirtyFields[:0]
	}

	checkAndPropagateField := func(fIdx int, propagate bool) (consistent bool, didProp bool) {
		fld := theoryFields[fIdx]
		var posCS, posCI, negCS, negCI []*haproxyExactStrTheoryAtom
		var negCSIdx, negCIIdx []int
		hasUnassigned := false
		for idx, a := range fld.atoms {
			av := assign[a.lit]
			if av == 0 {
				hasUnassigned = true
				continue
			}
			if av == 1 {
				if !a.ensureInited(chargeScan) {
					return false, false
				}
				if !a.ci {
					posCS = append(posCS, a)
				} else {
					posCI = append(posCI, a)
				}
				continue
			}
			if !a.ci {
				negCS = append(negCS, a)
				negCSIdx = append(negCSIdx, idx)
			} else {
				negCI = append(negCI, a)
				negCIIdx = append(negCIIdx, idx)
			}
		}
		if len(posCS) == 0 && len(posCI) == 0 {
			if !propagate || !hasUnassigned || (len(negCS) == 0 && len(negCI) == 0) {
				return true, false
			}
		}

		c := &negFoldCaches[fIdx]
		totalNegCS := 0
		for _, n := range negCS {
			totalNegCS += n.rawSize()
		}
		totalNegCI := 0
		for _, n := range negCI {
			totalNegCI += n.rawSize()
		}
		ensureCS := func(needFold bool) bool {
			var foldPtr *map[string]int
			if fldHasCI[fIdx] || needFold {
				foldPtr = &c.blockedByFold
			}
			if c.seenBlocked != nil && foldPtr != nil && *foldPtr == nil {
				c.resetCS()
			}
			if !syncHAProxyNegAtomSet(&c.csAtomIdx, negCSIdx, fld.atoms, totalNegCS, &c.seenBlocked, foldPtr, chargeScan) {
				c.resetCS()
				return false
			}
			return true
		}
		ensureCI := func() bool {
			if !syncHAProxyNegAtomSet(&c.ciAtomIdx, negCIIdx, fld.atoms, totalNegCI, &c.negCISet, nil, chargeScan) {
				c.resetCI()
				return false
			}
			return true
		}
		preferDirectNeg := false
		negAllowsCI := func(fk string) bool {
			if len(negCI) == 0 {
				return true
			}
			if c.negCISet != nil && sameHAProxyAtomIdx(c.ciAtomIdx, negCIIdx) {
				if !chargeScan() {
					return false
				}
				return c.negCISet[fk] == 0
			}
			if len(negCI) <= 8 || preferDirectNeg {
				for _, n := range negCI {
					if !preferDirectNeg && !n.inited && len(n.rawPatterns) > 16 {
						if !n.ensureInited(chargeScan) {
							return false
						}
					}
					found, ok := n.containsRaw(fk, chargeScan)
					if !ok || found {
						return false
					}
				}
				return true
			}
			if !ensureCI() || !chargeScan() {
				return false
			}
			return c.negCISet[fk] == 0
		}
		negAllowsCSExact := func(s string) bool {
			if len(negCS) == 0 {
				return true
			}
			if c.seenBlocked != nil && sameHAProxyAtomIdx(c.csAtomIdx, negCSIdx) {
				if !chargeScan() {
					return false
				}
				return c.seenBlocked[s] == 0
			}
			if len(negCS) <= 8 || preferDirectNeg {
				for _, n := range negCS {
					if !preferDirectNeg && !n.inited && len(n.rawPatterns) > 16 {
						if !n.ensureInited(chargeScan) {
							return false
						}
					}
					found, ok := n.containsRaw(s, chargeScan)
					if !ok || found {
						return false
					}
				}
				return true
			}
			if !ensureCS(false) || !chargeScan() {
				return false
			}
			return c.seenBlocked[s] == 0
		}
		witnessOKCS := func(s string, skipPos *haproxyExactStrTheoryAtom) bool {
			if !chargeScan() {
				return false
			}
			for _, p := range posCS {
				if p == skipPos {
					continue
				}
				if !chargeScan() || !p.contains(s) {
					return false
				}
			}
			if len(posCI) > 0 || len(negCI) > 0 {
				fk := haproxyFoldStrKey(s)
				for _, p := range posCI {
					if !chargeScan() || !p.contains(fk) {
						return false
					}
				}
				if !negAllowsCI(fk) {
					return false
				}
			}
			return negAllowsCSExact(s)
		}
		witnessOKCI := func(fk string, skipPos *haproxyExactStrTheoryAtom) bool {
			if !chargeScan() {
				return false
			}
			for _, p := range posCI {
				if p == skipPos {
					continue
				}
				if !chargeScan() || !p.contains(fk) {
					return false
				}
			}
			if !negAllowsCI(fk) {
				return false
			}
			if len(negCS) > 0 {
				need := haproxyFoldClassSize(fk)
				if need == 1 && !strings.ContainsRune(fk, unicode.ReplacementChar) && (len(negCS) <= 8 || preferDirectNeg) {
					return negAllowsCSExact(fk)
				}
				if totalNegCS >= need {
					if !ensureCS(true) || !chargeScan() {
						return false
					}
					if c.blockedByFold[fk] >= need {
						return false
					}
				}
			}
			return true
		}

		// Soft budget for optional forward propagation so wide disjunctions never
		// exhaust literalScans needed to verify an immediately feasible witness.
		const maxPropScansPerCall = haproxyMaxSATLiteralScans / 8
		propCap := literalScans + maxPropScansPerCall
		if half := haproxyMaxSATLiteralScans / 2; propCap > half {
			propCap = half
		}
		propBudgetOK := func() bool { return literalScans < propCap }

		propagateUnassigned := func(testAtom func(u *haproxyExactStrTheoryAtom) (canMatch, ok bool)) (bool, bool) {
			for _, u := range fld.atoms {
				if !propBudgetOK() {
					break
				}
				if assign[u.lit] != 0 || (!u.inited && len(u.rawPatterns) > 64) {
					continue
				}
				canMatch, ok := testAtom(u)
				if !ok {
					return false, false
				}
				if !canMatch && setLitFromTheory(-u.lit) {
					didProp = true
				}
			}
			return true, didProp
		}

		inSurvKeys := func(k string, keys []string, set *map[string]struct{}) (bool, bool) {
			if len(keys) <= 8 {
				for _, cand := range keys {
					if !chargeScan() {
						return false, false
					}
					if cand == k {
						return true, true
					}
				}
				return false, true
			}
			if *set == nil {
				m := make(map[string]struct{}, len(keys))
				for _, cand := range keys {
					m[cand] = struct{}{}
				}
				*set = m
			}
			if !chargeScan() {
				return false, false
			}
			_, ok := (*set)[k]
			return ok, true
		}

		matchAtomKeys := func(u *haproxyExactStrTheoryAtom, keys []string, set *map[string]struct{}) (bool, bool) {
			if u.inited && !u.isSingle && len(keys) < len(u.ordered) {
				for _, k := range keys {
					if !propBudgetOK() {
						return true, true
					}
					if !chargeScan() {
						return false, false
					}
					if u.contains(k) {
						return true, true
					}
				}
				return false, true
			}
			return u.anyPattern(func(k string) (bool, bool) {
				if !propBudgetOK() {
					return true, true
				}
				return inSurvKeys(k, keys, set)
			})
		}

		// Case 1: At least one positive case-sensitive predicate is active.
		if len(posCS) > 0 {
			smallest := posCS[0]
			for _, p := range posCS[1:] {
				if p.size() < smallest.size() {
					smallest = p
				}
			}
			if !propagate || !hasUnassigned || smallest.size() > 64 {
				preferDirectNeg = !propagate && smallest.size() <= 4
				consistent, ok := smallest.anyPattern(func(s string) (bool, bool) {
					return witnessOKCS(s, smallest), !scanOverflow
				})
				if !ok || !consistent {
					return false, false
				}
				if !propagate || !hasUnassigned {
					return true, false
				}
				var posCSFoldSet map[string]struct{}
				posCSFoldState := 0 // 0=unbuilt, 1=ready, 2=aborted
				ensurePosCSFoldSet := func() bool {
					switch posCSFoldState {
					case 1:
						return true
					case 2:
						return false
					}
					posCSFoldSet = make(map[string]struct{}, smallest.size())
					for _, s := range smallest.ordered {
						if !propBudgetOK() {
							posCSFoldState = 2
							return false
						}
						if witnessOKCS(s, smallest) {
							posCSFoldSet[haproxyFoldStrKey(s)] = struct{}{}
						} else if scanOverflow {
							return false
						}
					}
					posCSFoldState = 1
					return true
				}
				return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
					if !u.ci {
						return u.anyPattern(func(s string) (bool, bool) {
							if !propBudgetOK() {
								return true, true
							}
							return witnessOKCS(s, nil), !scanOverflow
						})
					}
					return u.anyPattern(func(fk string) (bool, bool) {
						if !propBudgetOK() {
							return true, true
						}
						if need := haproxyFoldClassSize(fk); need == 1 && !strings.ContainsRune(fk, unicode.ReplacementChar) {
							return witnessOKCS(fk, nil), !scanOverflow
						}
						if !ensurePosCSFoldSet() {
							return true, !scanOverflow
						}
						if !chargeScan() {
							return false, false
						}
						_, hit := posCSFoldSet[fk]
						return hit, true
					})
				})
			}
			survCS := make([]string, 0, smallest.size())
			_, ok := smallest.anyPattern(func(s string) (bool, bool) {
				if witnessOKCS(s, smallest) {
					survCS = append(survCS, s)
				} else if scanOverflow {
					return false, false
				}
				return false, true
			})
			if !ok || len(survCS) == 0 {
				return false, false
			}
			var survCSSet map[string]struct{}
			var survCSFold []string
			var survCSFoldSet map[string]struct{}
			return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
				if !u.ci {
					return matchAtomKeys(u, survCS, &survCSSet)
				}
				if survCSFold == nil {
					survCSFold = make([]string, 0, len(survCS))
					var dedup map[string]struct{}
					if len(survCS) > 8 {
						dedup = make(map[string]struct{}, len(survCS))
					}
					for _, s := range survCS {
						fk := haproxyFoldStrKey(s)
						if dedup != nil {
							if _, dup := dedup[fk]; dup {
								continue
							}
							dedup[fk] = struct{}{}
						}
						survCSFold = append(survCSFold, fk)
					}
					survCSFoldSet = dedup
				}
				return matchAtomKeys(u, survCSFold, &survCSFoldSet)
			})
		}

		// Case 2: Only positive case-insensitive predicates are active.
		if len(posCI) > 0 {
			smallest := posCI[0]
			for _, p := range posCI[1:] {
				if p.size() < smallest.size() {
					smallest = p
				}
			}
			if !propagate || !hasUnassigned || smallest.size() > 64 {
				preferDirectNeg = !propagate && smallest.size() <= 4
				consistent, ok := smallest.anyPattern(func(fk string) (bool, bool) {
					return witnessOKCI(fk, smallest), !scanOverflow
				})
				if !ok || !consistent {
					return false, false
				}
				if !propagate || !hasUnassigned {
					return true, false
				}
				return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
					return u.anyPattern(func(pat string) (bool, bool) {
						if !propBudgetOK() {
							return true, true
						}
						if u.ci {
							return witnessOKCI(pat, nil), !scanOverflow
						}
						return witnessOKCS(pat, nil), !scanOverflow
					})
				})
			}
			survCI := make([]string, 0, smallest.size())
			_, ok := smallest.anyPattern(func(fk string) (bool, bool) {
				if witnessOKCI(fk, smallest) {
					survCI = append(survCI, fk)
				} else if scanOverflow {
					return false, false
				}
				return false, true
			})
			if !ok || len(survCI) == 0 {
				return false, false
			}
			var survCISet map[string]struct{}
			return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
				if u.ci {
					return matchAtomKeys(u, survCI, &survCISet)
				}
				return u.anyPattern(func(s string) (bool, bool) {
					if !propBudgetOK() {
						return true, true
					}
					inSurv, scanOK := inSurvKeys(haproxyFoldStrKey(s), survCI, &survCISet)
					if !scanOK || !inSurv {
						return false, scanOK
					}
					return witnessOKCS(s, nil), !scanOverflow
				})
			})
		}

		// Case 3: No positive predicates yet, propagate unassigned atoms already subsumed by negatives.
		return propagateUnassigned(func(u *haproxyExactStrTheoryAtom) (bool, bool) {
			return u.anyPattern(func(pat string) (bool, bool) {
				if !propBudgetOK() {
					return true, true
				}
				if !u.ci {
					return witnessOKCS(pat, nil), !scanOverflow
				}
				return witnessOKCI(pat, nil), !scanOverflow
			})
		})
	}

	drainDirtyFields := func(propagate bool) (haproxySATResult, bool) {
		didProp := false
		for len(dirtyFields) > 0 {
			fIdx := dirtyFields[len(dirtyFields)-1]
			dirtyFields = dirtyFields[:len(dirtyFields)-1]
			fldDirty[fIdx] = false
			if !propagate && fldPosCount[fIdx] == 0 {
				continue
			}
			if propagate && fldPosCount[fIdx] == 0 && fldNegCount[fIdx] == 0 {
				continue
			}
			ok, p := checkAndPropagateField(fIdx, propagate)
			if !ok {
				if scanOverflow {
					return haproxySATUnknown, false
				}
				return haproxySATFalse, false
			}
			if p {
				didProp = true
			}
		}
		return haproxySATTrue, didProp
	}

	var dpll func() haproxySATResult
	dpll = func() haproxySATResult {
		savedMark := len(trail)
		for {
			propagated := true
			reverseScan := false
			for propagated {
				propagated = false
				allSat := true
				for step := 0; step < len(clauses); step++ {
					clIdx := step
					if reverseScan {
						clIdx = len(clauses) - 1 - step
					}
					cl := clauses[clIdx]
					sat := false
					unassignedCount := 0
					lastUnassigned := 0
					for _, lit := range cl {
						if !chargeScan() {
							undoTo(savedMark)
							return haproxySATUnknown
						}
						v := lit
						if v < 0 {
							v = -v
						}
						a := assign[v]
						if a == 0 {
							unassignedCount++
							lastUnassigned = lit
						} else if (lit > 0 && a == 1) || (lit < 0 && a == -1) {
							sat = true
							break
						}
					}
					if sat {
						continue
					}
					allSat = false
					if unassignedCount == 0 {
						undoTo(savedMark)
						return haproxySATFalse
					}
					if unassignedCount == 1 {
						if !setLit(lastUnassigned) {
							undoTo(savedMark)
							return haproxySATFalse
						}
						propagated = true
					}
				}
				reverseScan = !reverseScan
				if allSat {
					if tres, _ := drainDirtyFields(false); tres != haproxySATTrue {
						undoTo(savedMark)
						return tres
					}
					undoTo(savedMark)
					return haproxySATTrue
				}
			}

			tres, theoryProp := drainDirtyFields(true)
			if tres != haproxySATTrue {
				undoTo(savedMark)
				return tres
			}
			if theoryProp {
				continue
			}

			bestLen := math.MaxInt
			branchLit := 0
			for _, cl := range clauses {
				sat := false
				unassignedCount := 0
				firstUnassigned := 0
				for _, lit := range cl {
					if !chargeScan() {
						for _, tv := range touched {
							seen[tv] = 0
						}
						touched = touched[:0]
						undoTo(savedMark)
						return haproxySATUnknown
					}
					v := lit
					if v < 0 {
						v = -v
					}
					a := assign[v]
					if a == 0 {
						unassignedCount++
						if firstUnassigned == 0 {
							firstUnassigned = lit
						}
					} else if (lit > 0 && a == 1) || (lit < 0 && a == -1) {
						sat = true
						break
					}
				}
				if sat {
					continue
				}
				if unassignedCount == 0 {
					for _, v := range touched {
						seen[v] = 0
					}
					touched = touched[:0]
					undoTo(savedMark)
					return haproxySATFalse
				}
				if unassignedCount < bestLen {
					bestLen = unassignedCount
					branchLit = firstUnassigned
				}
				for _, lit := range cl {
					if !chargeScan() {
						for _, tv := range touched {
							seen[tv] = 0
						}
						touched = touched[:0]
						undoTo(savedMark)
						return haproxySATUnknown
					}
					v := lit
					bit := uint8(1)
					if lit < 0 {
						v = -lit
						bit = 2
					}
					if assign[v] != 0 {
						continue
					}
					if seen[v] == 0 {
						touched = append(touched, v)
					}
					seen[v] |= bit
				}
			}

			assignedPure := false
			for _, v := range touched {
				pol := seen[v]
				seen[v] = 0
				if len(varToField) > 0 && varToField[v] > 0 {
					continue
				}
				switch pol {
				case 1:
					if setLit(v) {
						assignedPure = true
					}
				case 2:
					if setLit(-v) {
						assignedPure = true
					}
				}
			}
			touched = touched[:0]
			if assignedPure {
				continue
			}
			if branchLit == 0 {
				if tres, _ := drainDirtyFields(false); tres != haproxySATTrue {
					undoTo(savedMark)
					return tres
				}
				undoTo(savedMark)
				return haproxySATTrue
			}

			steps++
			if steps > haproxyMaxSATSteps {
				undoTo(savedMark)
				return haproxySATUnknown
			}

			branchMark := len(trail)
			if setLit(branchLit) {
				if res := dpll(); res != haproxySATFalse {
					undoTo(savedMark)
					return res
				}
			}
			undoTo(branchMark)

			if setLit(-branchLit) {
				res := dpll()
				undoTo(savedMark)
				return res
			}
			undoTo(savedMark)
			return haproxySATFalse
		}
	}

	return dpll()
}

func makeHAProxyExactGPCTargetFetchCheck(targetTable, targetKey, gpcRate string) func(haproxyRateFetch) bool {
	targetCF := haproxyRateFetch{
		usesSlot:  false,
		isSrc:     targetKey == "src",
		trackKey:  targetKey,
		tableName: targetTable,
		rateType:  gpcRate,
	}
	return func(cf haproxyRateFetch) bool {
		if cf == targetCF {
			return true
		}
		// Table-wide fetch `table_gpc*_rate(tbl)` (empty trackKey) grows alongside any
		// incremented key in `tbl`.
		return !cf.usesSlot && cf.rateType == gpcRate && cf.tableName == targetTable && cf.trackKey == ""
	}
}

func makeHAProxySingleShortCircuitInput(
	r haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	baseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	baseZeroCanonFetch func(haproxyRateFetch) bool,
) haproxyRuleInput {
	return haproxyRuleInput{
		ruleID:         r.id,
		isTerminal:     r.isTerminal,
		rest:           r.rest,
		hasNoCond:      r.hasNoCond,
		polarity:       r.polarity,
		parsedBranches: r.parsedBranches,
		ctx:            ctx,
		fetchState:     baseFetchState,
		zeroCanonFetch: baseZeroCanonFetch,
		epochs:         r.epochs,
		slotBinds:      r.slotBinds,
	}
}

func makeHAProxyShortCircuitRuleInputs(
	rules []haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	baseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	baseZeroCanonFetch func(haproxyRateFetch) bool,
) []haproxyRuleInput {
	if len(rules) == 0 {
		return nil
	}
	out := make([]haproxyRuleInput, len(rules))
	for i, r := range rules {
		out[i] = makeHAProxySingleShortCircuitInput(r, ctx, baseFetchState, baseZeroCanonFetch)
	}
	return out
}

func haproxyEvalSinglePhaseRule(
	blockers []haproxyRuleInput,
	target *haproxyRuleInput,
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	bindReqs []haproxySlotBindAssert,
	sectionPrepWork *int,
) haproxySATResult {
	res, _ := haproxyEvalSinglePhaseRuleWithMeta(blockers, target, mode, isTargetFetch, isTailInf, fixedVal, bindReqs, sectionPrepWork)
	return res
}

func (b *haproxyCNFBuilder) assertTargetExtra(target *haproxyRuleInput) {
	if target == nil || b.unsat || b.overflow {
		return
	}
	if target.requireTrackKey != "" {
		avail := b.evalTrackKeyAvail(target.requireTrackKey, target.epochs)
		if b.overflow {
			return
		}
		if avail.isConst {
			if !avail.constVal {
				b.unsat = true
				return
			}
		} else {
			b.addClause([]int{avail.lit})
		}
	}
	if target.keyPosCW != nil {
		posLit := b.evalCondWriteEffective(target.keyPosCW)
		if b.overflow {
			return
		}
		if posLit.isConst {
			if !posLit.constVal {
				b.unsat = true
				return
			}
		} else {
			b.addClause([]int{posLit.lit})
		}
	}
	for _, ncw := range target.keyNegCWs {
		negLit := b.evalSlotLitNot(b.evalCondWriteEffective(ncw))
		if b.overflow {
			return
		}
		if negLit.isConst {
			if !negLit.constVal {
				b.unsat = true
				return
			}
		} else {
			b.addClause([]int{negLit.lit})
		}
	}
}

func haproxyEvalSinglePhaseRuleWithMeta(
	blockers []haproxyRuleInput,
	target *haproxyRuleInput,
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	bindReqs []haproxySlotBindAssert,
	sectionPrepWork *int,
) (haproxySATResult, bool) {
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return haproxySATUnknown, false
	}
	b := newHAProxyCNFBuilder(mode, isTargetFetch, isTailInf, fixedVal, sectionPrepWork)
	b.initIntervalsForRules(blockers, target, bindReqs)
	if b.overflow {
		return haproxySATUnknown, false
	}
	hadRates := len(b.fetchEnc) > 0
	for _, scRule := range blockers {
		er := b.evalRule(scRule)
		b.assertRuleFalse(0, er)
		if b.unsat {
			return haproxySATFalse, hadRates
		}
		if b.overflow {
			return haproxySATUnknown, hadRates
		}
		// Every prefix of `blockers` has now been asserted FALSE at top level, so any
		// same-phase bind event whose `priorShortCircs` ends at `scRule.ruleID` is
		// guaranteed to have survived those short-circuits under every model.
		if scRule.ruleID != 0 {
			if b.scSurviveMemo == nil {
				b.scSurviveMemo = make(map[int]haproxySlotLit, len(blockers))
			}
			b.scSurviveMemo[scRule.ruleID] = haproxySlotLit{constVal: true, isConst: true}
		}
	}
	if target != nil {
		er := b.evalRule(*target)
		b.assertRuleTrue(0, er)
		b.assertTargetExtra(target)
		if b.unsat {
			return haproxySATFalse, hadRates
		}
		if b.overflow {
			return haproxySATUnknown, hadRates
		}
	}
	if len(bindReqs) > 0 {
		b.assertAnySlotBound(bindReqs)
		if b.unsat {
			return haproxySATFalse, hadRates
		}
		if b.overflow {
			return haproxySATUnknown, hadRates
		}
	}
	return b.solve(), hadRates
}

func haproxyEvalBackendPath(
	feEarlyChains [][]haproxyRuleInput,
	fePhase4Inputs []haproxyRuleInput,
	targetBackend string,
	useRules []haproxyUseBackendRule,
	defaultBackend string,
	feEndCtx *haproxyEvalContext,
	feEndFetchState func(haproxyRateFetch) haproxyFetchConstState,
	feEndZeroCanonFetch func(haproxyRateFetch) bool,
	feEndEpochs haproxyMutationEpochs,
	feEndSlotBinds haproxySlotBindSnap,
	beEarlyChains [][]haproxyRuleInput,
	beBlockers []haproxyRuleInput,
	beTarget *haproxyRuleInput,
	mode haproxyEvalMode,
	isTargetFetch func(haproxyRateFetch) bool,
	isTailInf func(haproxyRateFetch) bool,
	fixedVal int,
	bindReq *haproxySlotBindAssert,
	sectionPrepWork *int,
) haproxySATResult {
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return haproxySATUnknown
	}
	allRules := make([]haproxyRuleInput, 0, len(fePhase4Inputs)+len(useRules)+len(beBlockers)+1)
	for _, ch := range feEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, fePhase4Inputs...)
	for _, u := range useRules {
		allRules = append(allRules, haproxyRuleInput{
			rest:           u.rest,
			ctx:            feEndCtx,
			fetchState:     feEndFetchState,
			zeroCanonFetch: feEndZeroCanonFetch,
			epochs:         feEndEpochs,
			slotBinds:      feEndSlotBinds,
		})
	}
	for _, ch := range beEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, beBlockers...)
	if beTarget != nil {
		allRules = append(allRules, *beTarget)
	}

	var bindAsserts []haproxySlotBindAssert
	if bindReq != nil {
		bindAsserts = []haproxySlotBindAssert{*bindReq}
	}
	b := newHAProxyCNFBuilder(mode, isTargetFetch, isTailInf, fixedVal, sectionPrepWork)
	b.initIntervalsForRules(allRules, nil, bindAsserts)
	if b.overflow {
		return haproxySATUnknown
	}
	for _, ch := range feEarlyChains {
		b.encodePhaseChain(ch)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	b.encodePhaseChain(fePhase4Inputs)
	if b.unsat {
		return haproxySATFalse
	}
	if b.overflow {
		return haproxySATUnknown
	}
	b.encodeRoutingToBackend(targetBackend, useRules, defaultBackend, feEndCtx, feEndFetchState, feEndZeroCanonFetch, feEndEpochs, feEndSlotBinds)
	if b.unsat {
		return haproxySATFalse
	}
	if b.overflow {
		return haproxySATUnknown
	}
	for _, ch := range beEarlyChains {
		b.encodePhaseChain(ch)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	for _, blkRule := range beBlockers {
		er := b.evalRule(blkRule)
		b.assertRuleFalse(0, er)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
		if blkRule.ruleID != 0 {
			if b.scSurviveMemo == nil {
				b.scSurviveMemo = make(map[int]haproxySlotLit, len(beBlockers))
			}
			b.scSurviveMemo[blkRule.ruleID] = haproxySlotLit{constVal: true, isConst: true}
		}
	}
	if beTarget != nil {
		er := b.evalRule(*beTarget)
		b.assertRuleTrue(0, er)
		b.assertTargetExtra(beTarget)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	if len(bindAsserts) > 0 {
		b.assertAnySlotBound(bindAsserts)
		if b.unsat {
			return haproxySATFalse
		}
		if b.overflow {
			return haproxySATUnknown
		}
	}
	return b.solve()
}

// haproxyGPCIncHasUnboundedTail verifies that a `sc-inc-gpc*` rule can keep
// incrementing its target `(targetTable, targetKey)` `gpc*_rate` counter across
// `[0, +inf)` while the slot is actually bound to `(targetTable, targetKey)`,
// without a finite ceiling or unreachable barrier from either its own condition
// or earlier short-circuit rules in the same phase.
func haproxyGPCIncHasUnboundedTail(
	rest []haproxyTok,
	targetTable, targetKey, gpcRate string,
	bindReq *haproxySlotBindAssert,
	phaseShortCircuits []haproxyPhase4Rule,
	ctx *haproxyEvalContext,
	uncondTrackedKeys map[haproxyTableKey]bool,
	baseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	baseZeroCanonFetch func(haproxyRateFetch) bool,
	epochs haproxyMutationEpochs,
	slotBinds haproxySlotBindSnap,
	sectionPrepWork *int,
) bool {
	isTargetFetch := makeHAProxyExactGPCTargetFetchCheck(targetTable, targetKey, gpcRate)
	targetKeys := map[haproxyTableKey]bool{{tableName: targetTable, trackKey: targetKey}: true}
	isTailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)

	blockers := makeHAProxyShortCircuitRuleInputs(phaseShortCircuits, ctx, baseFetchState, baseZeroCanonFetch)
	targetInput := haproxyRuleInput{
		rest:           rest,
		ctx:            ctx,
		fetchState:     baseFetchState,
		zeroCanonFetch: baseZeroCanonFetch,
		epochs:         epochs,
		slotBinds:      slotBinds,
	}
	var bindAsserts []haproxySlotBindAssert
	if bindReq != nil {
		bindAsserts = []haproxySlotBindAssert{*bindReq}
	}
	if haproxyEvalSinglePhaseRule(blockers, &targetInput, haproxyEvalTail, isTargetFetch, isTailInf, 0, bindAsserts, sectionPrepWork) != haproxySATTrue {
		return false
	}

	allRules := make([]haproxyRuleInput, 0, len(blockers)+1)
	allRules = append(allRules, blockers...)
	allRules = append(allRules, targetInput)
	mergedPts, okPts := haproxyCollectMergedTargetBreakpoints(allRules, bindAsserts, isTargetFetch, sectionPrepWork)
	if !okPts {
		return false
	}
	for j := 0; j < len(mergedPts)-1; j++ {
		stepTailInf := isTailInf
		if mergedPts[j] == 0 {
			stepTailInf = nil
		}
		if haproxyEvalSinglePhaseRule(blockers, &targetInput, haproxyEvalFixedTarget, isTargetFetch, stepTailInf, mergedPts[j], bindAsserts, sectionPrepWork) != haproxySATTrue {
			return false
		}
	}
	return true
}

// haproxyBackendGPCIncHasUnboundedTail verifies in a single coupled SAT model
// that traffic can traverse frontend phases, route via `use_backend`/`default_backend`
// to `targetBackend`, survive backend short-circuits, bind `gpcSlot` to
// `(targetTable, targetKey)`, and keep incrementing `gpcRate` across `[0, +inf)`
// without a finite ceiling or gap.
func haproxyBackendGPCIncHasUnboundedTail(
	feEarlyChainsRaw [][]haproxyPhase4Rule,
	fePhase4Rules []haproxyPhase4Rule,
	targetTable, targetKey, gpcRate string,
	bindReq *haproxySlotBindAssert,
	targetBackend string,
	useRules []haproxyUseBackendRule,
	defaultBackend string,
	feCtx *haproxyEvalContext,
	feBaseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	feBaseZeroCanonFetch func(haproxyRateFetch) bool,
	feEndEpochs haproxyMutationEpochs,
	feEndSlotBinds haproxySlotBindSnap,
	uncondTrackedKeys map[haproxyTableKey]bool,
	bePhase3Chain []haproxyPhase4Rule,
	bePhaseShortCircuits []haproxyPhase4Rule,
	beTargetRest []haproxyTok,
	beCtx *haproxyEvalContext,
	beBaseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	beBaseZeroCanonFetch func(haproxyRateFetch) bool,
	beEpochs haproxyMutationEpochs,
	beSlotBinds haproxySlotBindSnap,
	sectionPrepWork *int,
) bool {
	isTargetFetch := makeHAProxyExactGPCTargetFetchCheck(targetTable, targetKey, gpcRate)
	targetKeys := map[haproxyTableKey]bool{{tableName: targetTable, trackKey: targetKey}: true}
	isTailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)

	feEarlyChains := make([][]haproxyRuleInput, 0, len(feEarlyChainsRaw))
	for _, rawChain := range feEarlyChainsRaw {
		feEarlyChains = append(feEarlyChains, makeHAProxyShortCircuitRuleInputs(rawChain, feCtx, feBaseFetchState, feBaseZeroCanonFetch))
	}
	fePhase4Inputs := makeHAProxyShortCircuitRuleInputs(fePhase4Rules, feCtx, feBaseFetchState, feBaseZeroCanonFetch)
	var beEarlyChains [][]haproxyRuleInput
	if len(bePhase3Chain) > 0 {
		beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase3Chain, beCtx, beBaseFetchState, beBaseZeroCanonFetch))
	}
	beBlockers := makeHAProxyShortCircuitRuleInputs(bePhaseShortCircuits, beCtx, beBaseFetchState, beBaseZeroCanonFetch)
	beTarget := haproxyRuleInput{
		rest:           beTargetRest,
		ctx:            beCtx,
		fetchState:     beBaseFetchState,
		zeroCanonFetch: beBaseZeroCanonFetch,
		epochs:         beEpochs,
		slotBinds:      beSlotBinds,
	}

	if haproxyEvalBackendPath(
		feEarlyChains, fePhase4Inputs, targetBackend, useRules, defaultBackend,
		feCtx, feBaseFetchState, feBaseZeroCanonFetch, feEndEpochs, feEndSlotBinds,
		beEarlyChains, beBlockers, &beTarget,
		haproxyEvalTail, isTargetFetch, isTailInf, 0, bindReq, sectionPrepWork,
	) != haproxySATTrue {
		return false
	}

	allRules := make([]haproxyRuleInput, 0, len(fePhase4Inputs)+len(useRules)+len(beBlockers)+1)
	for _, ch := range feEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, fePhase4Inputs...)
	for _, u := range useRules {
		allRules = append(allRules, haproxyRuleInput{
			rest:           u.rest,
			ctx:            feCtx,
			fetchState:     feBaseFetchState,
			zeroCanonFetch: feBaseZeroCanonFetch,
			epochs:         feEndEpochs,
			slotBinds:      feEndSlotBinds,
		})
	}
	for _, ch := range beEarlyChains {
		allRules = append(allRules, ch...)
	}
	allRules = append(allRules, beBlockers...)
	allRules = append(allRules, beTarget)

	var bindAsserts []haproxySlotBindAssert
	if bindReq != nil {
		bindAsserts = []haproxySlotBindAssert{*bindReq}
	}
	mergedPts, okPts := haproxyCollectMergedTargetBreakpoints(allRules, bindAsserts, isTargetFetch, sectionPrepWork)
	if !okPts {
		return false
	}
	for j := 0; j < len(mergedPts)-1; j++ {
		stepTailInf := isTailInf
		if mergedPts[j] == 0 {
			stepTailInf = nil
		}
		if haproxyEvalBackendPath(
			feEarlyChains, fePhase4Inputs, targetBackend, useRules, defaultBackend,
			feCtx, feBaseFetchState, feBaseZeroCanonFetch, feEndEpochs, feEndSlotBinds,
			beEarlyChains, beBlockers, &beTarget,
			haproxyEvalFixedTarget, isTargetFetch, stepTailInf, mergedPts[j], bindReq, sectionPrepWork,
		) != haproxySATTrue {
			return false
		}
	}
	return true
}

func parseHAProxyTrackSCArgs(rest []haproxyTok) (rawTrackKey, tableName string, hasCond bool, polarity string, condTokens []string, ok bool) {
	if len(rest) == 0 {
		return "", "", false, "", nil, false
	}
	firstRaw := strings.TrimSpace(rest[0].text)
	firstLower := strings.ToLower(firstRaw)
	if firstLower == "" || firstLower == "if" || firstLower == "unless" || firstLower == "table" {
		return "", "", false, "", nil, false
	}
	rawTrackKey = firstRaw
	for i := 1; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i].text))
		if lower == "if" || lower == "unless" {
			return rawTrackKey, tableName, true, lower, haproxyTokTexts(rest[i+1:]), true
		}
		if lower == "table" {
			if i+1 >= len(rest) {
				return "", "", false, "", nil, false
			}
			tableName = strings.TrimSpace(rest[i+1].text)
			i++
		}
	}
	return rawTrackKey, tableName, false, "", nil, true
}

func haproxyPredsEnforceRate(
	preds []haproxyRatePredicate,
	effectiveInverted bool,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(preds) == 0 {
		return false
	}
	byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
	byFetchGuaranteedAvail := make(map[haproxyRateFetch]bool)
	for _, p := range preds {
		if p.isAlwaysTrue() && (!p.fetch.usesSlot || canon.slotUncondBound[p.fetch.slot]) {
			return false
		}
		st := haproxyFetchDynamic
		if fetchState != nil {
			st = fetchState(p.fetch)
		}
		switch st {
		case haproxyFetchUnavailable:
			continue
		case haproxyFetchZero:
			if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
				return false
			}
			continue
		case haproxyFetchCondZero:
			continue
		case haproxyFetchDynamic:
		}
		cf := canon.canonicalize(p.fetch)
		byFetch[cf] = append(byFetch[cf], p)
		if !p.fetch.usesSlot || canon.slotUncondBound[p.fetch.slot] {
			byFetchGuaranteedAvail[cf] = true
		}
	}
	for cf, fPreds := range byFetch {
		if haproxyIntervalsCoverAll(haproxyIntervalsForPreds(fPreds)) && byFetchGuaranteedAvail[cf] {
			return false
		}
	}
	if !effectiveInverted {
		// Positive trigger: any OR-clause enforcing upper bound triggers denial at high rate.
		for _, pred := range preds {
			if fetchState != nil && fetchState(pred.fetch) != haproxyFetchDynamic {
				continue
			}
			if pred.fetch.matchesTracked(trackedSlots, trackedTables) && pred.enforcesUpperBound(false) {
				return true
			}
		}
		return false
	}
	// Negative trigger (`unless` / `if !`): every OR-clause must fail at high rate.
	for _, pred := range preds {
		if !pred.fetch.matchesTracked(trackedSlots, trackedTables) || !pred.enforcesUpperBound(true) {
			return false
		}
	}
	return true
}

func haproxyTermEnforcesRate(
	term haproxyCondTerm,
	ruleInverted bool,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	effectiveInverted := ruleInverted != term.negated
	if term.isAnon {
		preds, ok := parseHAProxyRatePredicates(term.anonTokens)
		if !ok {
			return false
		}
		return haproxyPredsEnforceRate(preds, effectiveInverted, trackedSlots, trackedTables, canon, fetchState)
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
	if !ok || len(acl.ratePreds) == 0 || acl.alwaysTrue {
		return false
	}
	if effectiveInverted && acl.hasNonRate {
		return false
	}
	return haproxyPredsEnforceRate(acl.ratePreds, effectiveInverted, trackedSlots, trackedTables, canon, fetchState)
}

func haproxyRuleEnforcesRateLimit(
	ruleRest []haproxyTok,
	trackedSlots map[int]map[string]bool,
	trackedTables map[string]map[string]bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	tableStoresRate func(rawTableName, rateType string) (bool, bool),
	tableHasAnyEntry func(globalTableName string) bool,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	phaseShortCircuits []haproxyPhase4Rule,
	blockerBaseFetchState func(haproxyRateFetch) haproxyFetchConstState,
	blockerBaseZeroCanonFetch func(haproxyRateFetch) bool,
	uncondTrackedKeys map[haproxyTableKey]bool,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
	epochs haproxyMutationEpochs,
	slotBinds haproxySlotBindSnap,
	sectionPrepWork *int,
) bool {
	if epochs.mutExhausted || (sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork) {
		return false
	}
	polarity, condTokens, hasCond := findHAProxyActionCondition(ruleRest)
	if !hasCond || len(condTokens) == 0 {
		return false
	}
	if haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, canon, fetchState) {
		return false
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return false
	}

	subtractAllowed := func(cf haproxyRateFetch, ivs []haproxyRateInterval) []haproxyRateInterval {
		if allowed, hasAllow := phaseAllowedRates[cf]; hasAllow && len(allowed) > 0 {
			return haproxyIntersectIntervals(ivs, haproxyComplementIntervals(allowed))
		}
		return ivs
	}

	unshadowedTail := func(cf haproxyRateFetch, ivs []haproxyRateInterval) bool {
		return haproxyIntervalsUnboundedAbove(subtractAllowed(cf, ivs))
	}

	evalCtx := &haproxyEvalContext{
		sectionACLs:      sectionACLs,
		defaultsACLs:     defaultsACLs,
		canon:            canon,
		aclScope:         "fe:",
		tableStoresRate:  tableStoresRate,
		tableHasAnyEntry: tableHasAnyEntry,
	}
	blockerInputs := makeHAProxyShortCircuitRuleInputs(phaseShortCircuits, evalCtx, blockerBaseFetchState, blockerBaseZeroCanonFetch)
	runTailSAT := func(
		enforcedTargetFetches map[haproxyRateFetch]bool,
		targetKeys map[haproxyTableKey]bool,
		bindReqs []haproxySlotBindAssert,
		targetPol string,
		targetBranches [][]haproxyCondTerm,
	) bool {
		if len(enforcedTargetFetches) == 0 {
			return false
		}
		isEnforcedFetch := func(cf haproxyRateFetch) bool {
			if enforcedTargetFetches[cf] {
				return true
			}
			if cf.trackKey == "" && !cf.usesSlot {
				for ef := range enforcedTargetFetches {
					if cf.rateType == ef.rateType && cf.tableName == ef.tableName {
						return true
					}
				}
			}
			return false
		}
		isTailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)
		targetInput := haproxyRuleInput{
			polarity:       targetPol,
			parsedBranches: targetBranches,
			ctx:            evalCtx,
			fetchState:     fetchState,
			zeroCanonFetch: zeroCanonFetch,
			epochs:         epochs,
			slotBinds:      slotBinds,
		}
		return haproxyEvalSinglePhaseRule(blockerInputs, &targetInput, haproxyEvalTail, isEnforcedFetch, isTailInf, 0, bindReqs, sectionPrepWork) == haproxySATTrue
	}
	expandEnforcedSlot := func(ef haproxyRateFetch) []haproxyRateFetch {
		if evalCtx.isUnstoredTableFetch(ef) {
			return nil
		}
		var out []haproxyRateFetch
		seen := make(map[haproxyRateFetch]bool)
		n := slotBinds.len(ef.slot)
		for i := 0; i < n; i++ {
			ev := slotBinds.at(ef.slot, i)
			if ef.tableName == "" && !ev.rates[ef.rateType] {
				continue
			}
			cf := resolveHAProxySlotFetch(ef, ev, evalCtx)
			if zeroCanonFetch != nil && zeroCanonFetch(cf) {
				continue
			}
			if !seen[cf] {
				seen[cf] = true
				out = append(out, cf)
			}
		}
		return out
	}
	checkTailWithCNF := func(enforcedFetches map[haproxyRateFetch]bool, enforcedRawSlots map[int]haproxyRateFetch, targetPol string, targetBranches [][]haproxyCondTerm) bool {
		if len(enforcedFetches) == 0 {
			return false
		}
		// If a single slot fetch is being enforced (whether canonicalized or ambiguous),
		// test each candidate `(tableName, trackKey)` independently and require the slot to
		// actually be bound on the witnessing execution so an unbound-slot `unless`/`!`
		// unconditional deny cannot masquerade as rate limiting.
		if len(enforcedFetches) == 1 && len(enforcedRawSlots) == 1 {
			for _, rawSlotFetch := range enforcedRawSlots {
				cands := expandEnforcedSlot(rawSlotFetch)
				for _, cf := range cands {
					efMap := map[haproxyRateFetch]bool{cf: true}
					tkMap := map[haproxyTableKey]bool{{tableName: cf.tableName, trackKey: cf.trackKey}: true}
					bindReqs := []haproxySlotBindAssert{{
						binds:       slotBinds,
						slot:        rawSlotFetch.slot,
						targetTable: cf.tableName,
						targetKey:   cf.trackKey,
					}}
					if runTailSAT(efMap, tkMap, bindReqs, targetPol, targetBranches) {
						return true
					}
				}
				return false
			}
		}
		enforcedTargetFetches := make(map[haproxyRateFetch]bool, len(enforcedFetches))
		targetKeys := make(map[haproxyTableKey]bool, len(enforcedFetches))
		hasNonSlotEnforced := false
		var bindReqs []haproxySlotBindAssert
		for ef := range enforcedFetches {
			if ef.usesSlot {
				for _, cf := range expandEnforcedSlot(ef) {
					enforcedTargetFetches[cf] = true
					targetKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}] = true
					bindReqs = append(bindReqs, haproxySlotBindAssert{
						binds:       slotBinds,
						slot:        ef.slot,
						targetTable: cf.tableName,
						targetKey:   cf.trackKey,
					})
				}
			} else {
				cf := ef
				if cf.isSrc && (epochs.src > 0 || epochs.global > 0) {
					cf.trackKey = resolveHAProxySrcTrackKey(epochs)
				}
				enforcedTargetFetches[cf] = true
				targetKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}] = true
				if len(enforcedRawSlots) == 0 {
					hasNonSlotEnforced = true
				}
			}
		}
		if !hasNonSlotEnforced && len(bindReqs) == 0 && len(enforcedRawSlots) > 0 {
			for _, rawSlotFetch := range enforcedRawSlots {
				for _, cf := range expandEnforcedSlot(rawSlotFetch) {
					bindReqs = append(bindReqs, haproxySlotBindAssert{
						binds:       slotBinds,
						slot:        rawSlotFetch.slot,
						targetTable: cf.tableName,
						targetKey:   cf.trackKey,
					})
				}
			}
		}
		if hasNonSlotEnforced {
			bindReqs = nil
		}
		return runTailSAT(enforcedTargetFetches, targetKeys, bindReqs, targetPol, targetBranches)
	}

	if polarity == "if" {
		for _, br := range branches {
			dead, bounds := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
			if dead {
				continue
			}
			// Check branch-level reachability after subtracting earlier phase allow/accept intervals.
			// If any required AND-bound becomes empty or loses its required unbounded upper tail,
			// the entire AND-branch cannot enforce rate limiting at high rate.
			branchShadowed := false
			for cf, ivs := range bounds {
				rem := subtractAllowed(cf, ivs)
				if len(rem) == 0 || (haproxyIntervalsUnboundedAbove(ivs) && !haproxyIntervalsUnboundedAbove(rem)) {
					branchShadowed = true
					break
				}
			}
			if branchShadowed {
				continue
			}
			// Also ensure every positive pure-rate named ACL in the AND-branch still has at least
			// one reachable OR-clause after subtracting earlier phase allow/accept intervals.
			for _, term := range br {
				if term.isAnon || term.negated {
					continue
				}
				acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
				if !ok || acl.hasNonRate || acl.alwaysTrue || len(acl.ratePreds) == 0 {
					continue
				}
				anyReachable := false
				for _, p := range acl.ratePreds {
					st := haproxyFetchDynamic
					if fetchState != nil {
						st = fetchState(p.fetch)
					}
					if st == haproxyFetchUnavailable {
						continue
					}
					if st == haproxyFetchZero || st == haproxyFetchCondZero {
						if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
							anyReachable = true
							break
						}
						continue
					}
					cf := canon.canonicalize(p.fetch)
					cur, hasB := bounds[cf]
					if !hasB {
						cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
					}
					pIvs := haproxyIntervalsForPreds([]haproxyRatePredicate{p})
					if len(subtractAllowed(cf, haproxyIntersectIntervals(cur, pIvs))) > 0 {
						anyReachable = true
						break
					}
				}
				if !anyReachable {
					branchShadowed = true
					break
				}
			}
			if branchShadowed {
				continue
			}
			branchEnforced := make(map[haproxyRateFetch]bool)
			branchRawSlots := make(map[int]haproxyRateFetch)
			for _, term := range br {
				if !haproxyTermEnforcesRate(term, false, trackedSlots, trackedTables, sectionACLs, defaultsACLs, canon, fetchState) {
					continue
				}
				// Verify that the term's canonical rate fetch remains unbounded above after
				// branch-local intersections AND after subtracting any earlier `allow`/`accept`
				// rate ranges in the same phase.
				if term.isAnon {
					if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
						cf := canon.canonicalize(preds[0].fetch)
						ivs, hasB := bounds[cf]
						if !hasB {
							ivs = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
						}
						if !unshadowedTail(cf, ivs) {
							continue
						}
						branchEnforced[cf] = true
						if preds[0].fetch.usesSlot {
							branchRawSlots[preds[0].fetch.slot] = preds[0].fetch
						}
					}
				} else if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
					if !term.negated {
						unboundedTracked := false
						for _, p := range acl.ratePreds {
							if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
								continue
							}
							if !p.fetch.matchesTracked(trackedSlots, trackedTables) || !p.enforcesUpperBound(false) {
								continue
							}
							cf := canon.canonicalize(p.fetch)
							ivs, hasB := bounds[cf]
							if !hasB {
								ivs = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
							}
							eff := haproxyIntersectIntervals(ivs, haproxyIntervalsForPreds([]haproxyRatePredicate{p}))
							if unshadowedTail(cf, eff) {
								unboundedTracked = true
								branchEnforced[cf] = true
								if p.fetch.usesSlot {
									branchRawSlots[p.fetch.slot] = p.fetch
								}
							}
						}
						if !unboundedTracked {
							continue
						}
					} else {
						// Negated named ACL `!acl` requires EVERY fetch in `acl.ratePreds` to
						// exceed its upper bound simultaneously; every canonical fetch must keep
						// an unshadowed upper tail.
						byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
						for _, p := range acl.ratePreds {
							cf := canon.canonicalize(p.fetch)
							byFetch[cf] = append(byFetch[cf], p)
						}
						allUnbounded := len(byFetch) > 0
						for cf := range byFetch {
							ivs, hasB := bounds[cf]
							if !hasB {
								ivs = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
							}
							if !unshadowedTail(cf, ivs) {
								allUnbounded = false
								break
							}
						}
						if !allUnbounded {
							continue
						}
						for cf, fPreds := range byFetch {
							branchEnforced[cf] = true
							for _, p := range fPreds {
								if p.fetch.usesSlot {
									branchRawSlots[p.fetch.slot] = p.fetch
								}
							}
						}
					}
				}
			}
			if len(branchEnforced) > 0 && checkTailWithCNF(branchEnforced, branchRawSlots, "if", [][]haproxyCondTerm{br}) {
				return true
			}
		}
		return false
	}

	// polarity == "unless": rule executes when ALL OR-branches evaluate false.
	// Every non-dead OR-branch must become false at high rate on an unshadowed fetch.
	enforcedBranches := 0
	unlessEnforced := make(map[haproxyRateFetch]bool)
	unlessRawSlots := make(map[int]haproxyRateFetch)
	for _, br := range branches {
		if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
			continue
		}
		branchEnforces := false
		for _, term := range br {
			if !haproxyTermEnforcesRate(term, true, trackedSlots, trackedTables, sectionACLs, defaultsACLs, canon, fetchState) {
				continue
			}
			// Check that earlier `allow`/`accept` in this phase does not shadow the high-rate
			// complement on which this `unless` branch becomes false.
			if term.isAnon {
				if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
					cf := canon.canonicalize(preds[0].fetch)
					deniedIvs := haproxyIntervalsForPreds(preds)
					if !term.negated {
						deniedIvs = haproxyComplementIntervals(deniedIvs)
					}
					if !unshadowedTail(cf, deniedIvs) {
						continue
					}
					unlessEnforced[cf] = true
					if preds[0].fetch.usesSlot {
						unlessRawSlots[preds[0].fetch.slot] = preds[0].fetch
					}
				}
			} else if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
				if term.negated {
					// `unless !acl` fires when `acl` is true (OR of all lines).
					unshadowed := false
					for _, p := range acl.ratePreds {
						if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
							continue
						}
						if !p.fetch.matchesTracked(trackedSlots, trackedTables) || !p.enforcesUpperBound(false) {
							continue
						}
						cf := canon.canonicalize(p.fetch)
						deniedIvs := haproxyIntervalsForPreds([]haproxyRatePredicate{p})
						if unshadowedTail(cf, deniedIvs) {
							unshadowed = true
							unlessEnforced[cf] = true
							if p.fetch.usesSlot {
								unlessRawSlots[p.fetch.slot] = p.fetch
							}
						}
					}
					if !unshadowed {
						continue
					}
				} else {
					// `unless acl` fires when `acl` is false (AND of negated lines across all fetches).
					byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
					for _, p := range acl.ratePreds {
						cf := canon.canonicalize(p.fetch)
						byFetch[cf] = append(byFetch[cf], p)
					}
					allUnbounded := len(byFetch) > 0
					for cf, fPreds := range byFetch {
						deniedIvs := haproxyComplementIntervals(haproxyIntervalsForPreds(fPreds))
						if !unshadowedTail(cf, deniedIvs) {
							allUnbounded = false
							break
						}
					}
					if !allUnbounded {
						continue
					}
					for cf, fPreds := range byFetch {
						unlessEnforced[cf] = true
						for _, p := range fPreds {
							if p.fetch.usesSlot {
								unlessRawSlots[p.fetch.slot] = p.fetch
							}
						}
					}
				}
			}
			branchEnforces = true
		}
		if !branchEnforces {
			return false
		}
		enforcedBranches++
	}
	return enforcedBranches > 0 && checkTailWithCNF(unlessEnforced, unlessRawSlots, "unless", branches)
}
