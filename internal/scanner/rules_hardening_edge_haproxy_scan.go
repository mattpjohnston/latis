package scanner

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func haproxyFirstPublicBindAddr(bindArg string) (string, bool) {
	s := strings.TrimSpace(bindArg)
	if s == "" {
		return "", false
	}
	for _, part := range strings.Split(s, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		if !isSingleLoopbackBindAddr(p) {
			return p, true
		}
	}
	return "", false
}

func parseHAProxyBlocks(data []byte) ([]haproxySectionBlock, bool) {
	src := string(stripUTF8BOM(data))
	lines := strings.Split(src, "\n")

	var blocks []haproxySectionBlock
	curIdx := -1
	parseOK := true

	for i := 0; i < len(lines); i++ {
		startLine := i + 1
		combined := strings.TrimSuffix(lines[i], "\r")
		for hasHAProxyLineContinuation(combined) && i+1 < len(lines) {
			combined = strings.TrimSuffix(combined, `\`)
			i++
			combined += " " + strings.TrimSuffix(lines[i], "\r")
		}
		toks, lineOK := tokenizeHAProxyLineWithQuotes(combined)
		if !lineOK {
			parseOK = false
			continue
		}
		if len(toks) == 0 {
			continue
		}
		first := strings.ToLower(toks[0].text)
		if isHAProxySectionKeyword(first) {
			secName := ""
			if len(toks) > 1 {
				secName = toks[1].text
			}
			blocks = append(blocks, haproxySectionBlock{
				Kind: first,
				Name: secName,
				Line: startLine,
			})
			curIdx = len(blocks) - 1
			continue
		}
		if curIdx < 0 {
			continue
		}
		argToks := toks[1:]
		blocks[curIdx].Entries = append(blocks[curIdx].Entries, haproxyEntry{
			BlockID:   curIdx + 1,
			Section:   blocks[curIdx].Kind,
			Directive: first,
			Args:      haproxyTokTexts(argToks),
			Line:      startLine,
		})
		blocks[curIdx].EntryTokens = append(blocks[curIdx].EntryTokens, argToks)
	}
	return blocks, parseOK
}

func scanHAProxyEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	blocks, parseOK := parseHAProxyBlocks(data)

	// Index stick-tables with explicit `store *_rate(...)` counters by section name,
	// and index backend blocks alongside the `defaults` ACLs active at each section.
	namedStickTables := make(map[string]map[string]bool)
	namedStickTableExists := make(map[string]bool)
	namedStickTableSpecs := make(map[string]haproxyStickTableKeySpec)
	backendBlocks := make(map[string][]haproxyBackendInfo)
	backendTargetExists := make(map[string]bool)
	feDefaultsByIdx := make(map[int]map[string]haproxyNamedACL)
	feDefaultsHasFilterByIdx := make(map[int]bool)
	feDefaultsGenByIdx := make(map[int]int)
	beDefaultsACLs := make(map[string]haproxyNamedACL)
	beDefaultsHasFilter := false
	defaultsGen := 0
	for blkIdx, blk := range blocks {
		switch blk.Kind {
		case "defaults":
			defaultsGen++
			beDefaultsACLs = make(map[string]haproxyNamedACL)
			beDefaultsHasFilter = haproxySectionHasFilterDirective(blk)
			for _, e := range blk.Entries {
				if e.Directive == "acl" && len(e.Args) >= 2 {
					recordHAProxyNamedACL(beDefaultsACLs, e.Args[0], e.Args[1:])
				}
			}
		case "frontend":
			feDefaultsByIdx[blkIdx] = beDefaultsACLs
			feDefaultsHasFilterByIdx[blkIdx] = beDefaultsHasFilter
			feDefaultsGenByIdx[blkIdx] = defaultsGen
		case "listen":
			feDefaultsByIdx[blkIdx] = beDefaultsACLs
			feDefaultsHasFilterByIdx[blkIdx] = beDefaultsHasFilter
			feDefaultsGenByIdx[blkIdx] = defaultsGen
			if name := strings.TrimSpace(blk.Name); name != "" {
				backendTargetExists[name] = true
			}
		case "backend":
			if name := strings.TrimSpace(blk.Name); name != "" {
				backendTargetExists[name] = true
				backendBlocks[name] = append(backendBlocks[name], haproxyBackendInfo{
					blk:               blk,
					defaultsACLs:      beDefaultsACLs,
					defaultsHasFilter: beDefaultsHasFilter,
				})
			}
		}
		if blk.Name == "" {
			continue
		}
		for _, e := range blk.Entries {
			if e.Directive != "stick-table" {
				continue
			}
			namedStickTableExists[blk.Name] = true
			namedStickTableSpecs[blk.Name] = parseHAProxyStickTableKeySpec(e.Args)
			rates := haproxyStickTableStoredRateTypes(e.Args)
			if len(rates) == 0 {
				continue
			}
			if namedStickTables[blk.Name] == nil {
				namedStickTables[blk.Name] = make(map[string]bool)
			}
			for r := range rates {
				namedStickTables[blk.Name][r] = true
			}
		}
	}

	// Build strictly O(entries) phase-aware syntactic indices of candidate
	// frontend/listen sections that can reach writes (directly or via static
	// backends) to each named stick-table, plus a separate reverse table-to-backend
	// index and dynamic-frontend list resolved lazily only for queried tables.
	backendSyntacticWriters := make(map[string][]string, len(backendBlocks))
	backendUncondWriters := make(map[string]map[string]bool, len(backendBlocks))
	backendsWritingTable := make(map[string][]string)
	backendsUncondWritingTable := make(map[string][]string)
	maxBackendNameLen := 0
	for beName := range backendTargetExists {
		if len(beName) > maxBackendNameLen {
			maxBackendNameLen = len(beName)
		}
	}
	for beName, beList := range backendBlocks {
		var seen map[string]bool
		var seenUncond map[string]bool
		for _, beInfo := range beList {
			beWriters, beUncond, _ := collectHAProxySyntacticTableWriters(beInfo.blk, namedStickTableExists)
			for _, tbl := range beWriters {
				if seen == nil {
					seen = make(map[string]bool)
				}
				if !seen[tbl] {
					seen[tbl] = true
					backendSyntacticWriters[beName] = append(backendSyntacticWriters[beName], tbl)
					backendsWritingTable[tbl] = append(backendsWritingTable[tbl], beName)
				}
			}
			for tbl := range beUncond {
				if backendUncondWriters[beName] == nil {
					backendUncondWriters[beName] = make(map[string]bool)
				}
				backendUncondWriters[beName][tbl] = true
				if seenUncond == nil {
					seenUncond = make(map[string]bool)
				}
				if !seenUncond[tbl] {
					seenUncond[tbl] = true
					backendsUncondWritingTable[tbl] = append(backendsUncondWritingTable[tbl], beName)
				}
			}
		}
	}
	for tbl := range backendsWritingTable {
		sort.Strings(backendsWritingTable[tbl])
	}
	for tbl := range backendsUncondWritingTable {
		sort.Strings(backendsUncondWritingTable[tbl])
	}

	type haproxyDynamicRouteFront struct {
		blkIdx   int
		isSimple bool
		parts    [][]haproxyBackendExprPart
	}
	simpleRoutingSigByIdx := make(map[int]haproxySimpleRoutingInfo)
	hasDynamicRoute := make(map[int]bool)
	directUncondByTable := make(map[string][]int)
	routedSimpleByTable := make(map[string][]int)
	directOtherByTable := make(map[string][]int)
	routedOtherByTable := make(map[string][]int)
	var dynamicRouteFrontends []haproxyDynamicRouteFront
	var simpleDynRouteFrontends []haproxyDynamicRouteFront

	for blkIdx, blk := range blocks {
		if blk.Kind != "frontend" && blk.Kind != "listen" {
			continue
		}
		if sr, okSR := haproxySimpleRoutingKey(blk, feDefaultsGenByIdx[blkIdx], namedStickTableExists); okSR {
			simpleRoutingSigByIdx[blkIdx] = sr
		}
		// Track best (lowest) static tier per table for this frontend so it appears at most once:
		// 0 = unconditional direct (Class A), 1 = simple unconditional static route (Class A),
		// 2 = other direct (Class B), 3 = other static route (Class B).
		var bestTier map[string]uint8
		recordStaticTier := func(tbl string, tier uint8) {
			if bestTier == nil {
				bestTier = make(map[string]uint8)
			}
			if prev, ok := bestTier[tbl]; !ok || tier < prev {
				bestTier[tbl] = tier
			}
		}
		feWriters, feUncond, feDead := collectHAProxySyntacticTableWriters(blk, namedStickTableExists)
		for _, tbl := range feWriters {
			if feUncond[tbl] {
				recordStaticTier(tbl, 0)
			} else {
				recordStaticTier(tbl, 2)
			}
		}
		if !feDead {
			hasPhaseRules := false
			var defaultBE string
			for _, e := range blk.Entries {
				if !hasPhaseRules {
					if _, _, okPhase := haproxyPhaseOrder(e.Directive, e.Args); okPhase {
						hasPhaseRules = true
					}
				}
				if e.Directive == "default_backend" && len(e.Args) >= 1 {
					if name := strings.TrimSpace(e.Args[0]); name != "" {
						defaultBE = name
					}
				}
			}
			routeShadowed := false
			hadPriorCondUse := false
			hasSimpleDyn := false
			var dynExprParts [][]haproxyBackendExprPart
			var seenDynRaw map[string]bool
			for idx, e := range blk.Entries {
				if e.Directive != "use_backend" || routeShadowed || len(e.Args) < 1 {
					continue
				}
				rawName := strings.TrimSpace(e.Args[0])
				if rawName == "" {
					continue
				}
				_, _, hasCond := findHAProxyActionCondition(blk.EntryTokens[idx][1:])
				if staticName, isStatic, fromFormat := resolveHAProxyStaticBackendExpr(rawName); isStatic {
					effectiveName := staticName
					if fromFormat && (staticName == "" || !backendTargetExists[staticName]) {
						// HAProxy falls back directly to default_backend and stops
						// evaluating subsequent use_backend rules when a formatted
						// backend name resolves to a missing backend.
						effectiveName = defaultBE
					}
					isSimpleUncondRoute := !hasPhaseRules && !hasCond && !hadPriorCondUse
					if effectiveName != "" {
						for _, tbl := range backendSyntacticWriters[effectiveName] {
							if isSimpleUncondRoute && backendUncondWriters[effectiveName][tbl] {
								recordStaticTier(tbl, 1)
							} else {
								recordStaticTier(tbl, 3)
							}
						}
					}
					if !hasCond {
						routeShadowed = true
					} else {
						hadPriorCondUse = true
					}
				} else {
					if !hasPhaseRules && !hasCond && !hadPriorCondUse {
						hasSimpleDyn = true
					}
					hadPriorCondUse = true
					if seenDynRaw == nil {
						seenDynRaw = make(map[string]bool)
					}
					if !seenDynRaw[rawName] {
						seenDynRaw[rawName] = true
						if parsed := parseHAProxyBackendExprParts(rawName); len(parsed) > 0 {
							dynExprParts = append(dynExprParts, parsed)
						}
					}
				}
			}
			if !routeShadowed && defaultBE != "" {
				isSimpleUncondRoute := !hasPhaseRules && !hadPriorCondUse
				for _, tbl := range backendSyntacticWriters[defaultBE] {
					if isSimpleUncondRoute && backendUncondWriters[defaultBE][tbl] {
						recordStaticTier(tbl, 1)
					} else {
						recordStaticTier(tbl, 3)
					}
				}
			}
			if len(dynExprParts) > 0 {
				hasDynamicRoute[blkIdx] = true
				df := haproxyDynamicRouteFront{
					blkIdx:   blkIdx,
					isSimple: hasSimpleDyn,
					parts:    dynExprParts,
				}
				dynamicRouteFrontends = append(dynamicRouteFrontends, df)
				if hasSimpleDyn {
					simpleDynRouteFrontends = append(simpleDynRouteFrontends, df)
				}
			}
		}
		for tbl, tier := range bestTier {
			switch tier {
			case 0:
				directUncondByTable[tbl] = append(directUncondByTable[tbl], blkIdx)
			case 1:
				routedSimpleByTable[tbl] = append(routedSimpleByTable[tbl], blkIdx)
			case 2:
				directOtherByTable[tbl] = append(directOtherByTable[tbl], blkIdx)
			default:
				routedOtherByTable[tbl] = append(routedOtherByTable[tbl], blkIdx)
			}
		}
	}

	type haproxyVerifiedTableState struct {
		firstWriter int
		hasMultiple bool
		exhausted   bool
	}
	type haproxyDynTargetKey struct {
		blkIdx int
		tbl    string
	}
	type haproxySigTargetKey struct {
		sig string
		tbl string
	}
	knownWritersByTable := make(map[string]map[int]bool)
	knownWriteVersion := 0
	recordKnownWriter := func(tbl string, wIdx int) {
		m := knownWritersByTable[tbl]
		if m == nil {
			m = make(map[int]bool)
			knownWritersByTable[tbl] = m
		}
		if m[wIdx] {
			return
		}
		m[wIdx] = true
		knownWriteVersion++
	}
	verifiedSectionFinal := make(map[int]map[string]bool)
	verifiedRoutingSigFinal := make(map[string]map[string]bool)
	verifiedDynFinal := make(map[haproxyDynTargetKey]bool)
	verifiedRoutingSigDynFinal := make(map[haproxySigTargetKey]bool)
	verifiedDynPartialFinal := make(map[haproxyDynTargetKey]bool)
	verifiedRoutingSigDynPartialFinal := make(map[haproxySigTargetKey]bool)
	// Generation-stamped incomplete memoization (value = knownWriteVersion + 1) prevents
	// exponential re-traversal of unseeded cyclic dependencies within a single generation.
	attemptedSectionGen := make(map[int]int)
	attemptedDynGen := make(map[haproxyDynTargetKey]int)
	attemptedDynPartialGen := make(map[haproxyDynTargetKey]int)
	verifiedTableState := make(map[string]*haproxyVerifiedTableState)
	verifyingSection := make(map[int]bool)
	tablePrepWork := make(map[string]int)
	totalExtPrepWork := 0
	const haproxyMaxTotalExtPrepWork = haproxyMaxSATPrepWork * 4

	var hasVerifiedExternalTableWriter func(curBlkIdx int, targetNamedTbl string, callerSkippedActive *bool, callerBudgetExhausted *bool, callerIncomplete *bool) bool
	hasVerifiedExternalTableWriter = func(curBlkIdx int, targetNamedTbl string, callerSkippedActive *bool, callerBudgetExhausted *bool, callerIncomplete *bool) bool {
		if known := knownWritersByTable[targetNamedTbl]; len(known) > 1 || (len(known) == 1 && !known[curBlkIdx]) {
			return true
		}
		st := verifiedTableState[targetNamedTbl]
		if st == nil {
			st = &haproxyVerifiedTableState{firstWriter: -1}
			verifiedTableState[targetNamedTbl] = st
		}
		if st.hasMultiple || (st.firstWriter >= 0 && st.firstWriter != curBlkIdx) {
			return true
		}
		if st.exhausted {
			return false
		}
		t0 := directUncondByTable[targetNamedTbl]
		t1 := routedSimpleByTable[targetNamedTbl]
		t3 := directOtherByTable[targetNamedTbl]
		t4 := routedOtherByTable[targetNamedTbl]
		targetBEList := backendsWritingTable[targetNamedTbl]
		targetUncondBEList := backendsUncondWritingTable[targetNamedTbl]
		hasSimpleDynCands := len(targetUncondBEList) > 0 && len(simpleDynRouteFrontends) > 0
		hasDynCands := len(targetBEList) > 0 && len(dynamicRouteFrontends) > 0
		if len(t0)+len(t1)+len(t3)+len(t4) == 0 && !hasDynCands {
			st.exhausted = true
			return false
		}
		var targetBESet map[string]bool
		getTargetBESet := func() map[string]bool {
			if targetBESet == nil {
				targetBESet = make(map[string]bool, len(targetBEList))
				for _, be := range targetBEList {
					targetBESet[be] = true
				}
			}
			return targetBESet
		}
		var targetUncondBESet map[string]bool
		getTargetUncondBESet := func() map[string]bool {
			if targetUncondBESet == nil {
				targetUncondBESet = make(map[string]bool, len(targetUncondBEList))
				for _, be := range targetUncondBEList {
					targetUncondBESet[be] = true
				}
			}
			return targetUncondBESet
		}

		maxPasses := 1
		if callerSkippedActive == nil {
			maxPasses = 8
		}
		for pass := 0; pass < maxPasses; pass++ {
			startVer := knownWriteVersion
			passSkippedActive := false
			passSkippedSelfUnverified := false
			passBudgetExhausted := false
			passIncomplete := false

			recordWriterHit := func(wIdx int) {
				if st.firstWriter < 0 {
					st.firstWriter = wIdx
				} else if st.firstWriter != wIdx {
					st.hasMultiple = true
				}
			}
			recordAttempted := func(wIdx int, isDyn, coversAllDyn, isPartial bool, candStartVer int) {
				if !isDyn {
					attemptedSectionGen[wIdx] = candStartVer + 1
					return
				}
				dKey := haproxyDynTargetKey{blkIdx: wIdx, tbl: targetNamedTbl}
				switch {
				case coversAllDyn:
					attemptedDynGen[dKey] = candStartVer + 1
				case isPartial:
					attemptedDynPartialGen[dKey] = candStartVer + 1
				}
			}
			dynCacheSkip := func(blkIdx int, isPartial bool) bool {
				dKey := haproxyDynTargetKey{blkIdx: blkIdx, tbl: targetNamedTbl}
				if verifiedDynFinal[dKey] {
					return true
				}
				sr, hasSR := simpleRoutingSigByIdx[blkIdx]
				if hasSR && sr.isDynamic && verifiedRoutingSigDynFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] {
					verifiedDynFinal[dKey] = true
					return true
				}
				if attemptedDynGen[dKey] == knownWriteVersion+1 {
					passSkippedActive = true
					return true
				}
				if isPartial {
					if verifiedDynPartialFinal[dKey] {
						return true
					}
					if hasSR && sr.isDynamic && verifiedRoutingSigDynPartialFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] {
						verifiedDynPartialFinal[dKey] = true
						return true
					}
					if attemptedDynPartialGen[dKey] == knownWriteVersion+1 {
						passSkippedActive = true
						return true
					}
				}
				return false
			}

			// evalCand verifies a single candidate. Returns (proved, ranVerify).
			// When partialDynFilter != nil, dynamic verification checks only that subset
			// of backends unless coversAllForCand proves no excluded backend can match.
			evalCand := func(wIdx int, isTier0Direct bool, partialDynFilter map[string]bool, coversAllForCand bool, hasOtherCands bool) (proved, ranVerify bool) {
				isDyn := hasDynamicRoute[wIdx]
				coversAllDyn := !isDyn || partialDynFilter == nil || coversAllForCand
				isPartial := isDyn && partialDynFilter != nil && !coversAllDyn
				if wIdx == curBlkIdx {
					if isDyn {
						if !verifiedDynFinal[haproxyDynTargetKey{blkIdx: wIdx, tbl: targetNamedTbl}] {
							passSkippedSelfUnverified = true
						}
					} else if _, ok := verifiedSectionFinal[wIdx]; !ok {
						passSkippedSelfUnverified = true
					}
					return false, false
				}
				if knownWritersByTable[targetNamedTbl][wIdx] {
					recordWriterHit(wIdx)
					return true, false
				}
				if verifyingSection[wIdx] {
					passSkippedActive = true
					return false, false
				}
				if !isDyn {
					if written, isFinal := verifiedSectionFinal[wIdx]; isFinal {
						if written[targetNamedTbl] {
							recordWriterHit(wIdx)
							return true, false
						}
						return false, false
					}
					if sr, hasSR := simpleRoutingSigByIdx[wIdx]; hasSR && !sr.isDynamic {
						if bw, okSR := verifiedRoutingSigFinal[sr.sig]; okSR {
							verifiedSectionFinal[wIdx] = bw
							for tbl := range bw {
								recordKnownWriter(tbl, wIdx)
							}
							if bw[targetNamedTbl] {
								recordWriterHit(wIdx)
								return true, false
							}
							return false, false
						}
					}
					if attemptedSectionGen[wIdx] == knownWriteVersion+1 {
						passSkippedActive = true
						return false, false
					}
				} else if dynCacheSkip(wIdx, isPartial) {
					return false, false
				}

				var budget int
				if isTier0Direct {
					if totalExtPrepWork > haproxyMaxTotalExtPrepWork*2 {
						passBudgetExhausted = true
						return false, false
					}
					budget = haproxyMaxSATPrepWork
				} else {
					remTbl := haproxyMaxSATPrepWork - tablePrepWork[targetNamedTbl]
					remTotal := haproxyMaxTotalExtPrepWork - totalExtPrepWork
					budget = remTbl
					if remTotal < budget {
						budget = remTotal
					}
					if budget <= 0 {
						passBudgetExhausted = true
						return false, false
					}
				}
				const perCandLimit = haproxyMaxSATPrepWork / 4
				candCapped := false
				if hasOtherCands && budget > perCandLimit {
					budget = perCandLimit
					candCapped = true
				}

				var dynFilter map[string]bool
				if isDyn {
					if partialDynFilter != nil {
						dynFilter = partialDynFilter
					} else {
						dynFilter = getTargetBESet()
					}
				}
				candStartVer := knownWriteVersion
				verifyingSection[wIdx] = true
				written, childSkippedActive, childBudgetExhausted, childIncomplete, usedPrep := verifyHAProxySectionTableWriters(
					wIdx, blocks[wIdx], feDefaultsByIdx[wIdx], feDefaultsHasFilterByIdx[wIdx],
					namedStickTables, namedStickTableExists, namedStickTableSpecs, backendBlocks,
					backendTargetExists, maxBackendNameLen,
					backendSyntacticWriters, dynFilter, hasVerifiedExternalTableWriter, budget,
				)
				delete(verifyingSection, wIdx)
				tablePrepWork[targetNamedTbl] += usedPrep
				totalExtPrepWork += usedPrep
				for tbl := range written {
					recordKnownWriter(tbl, wIdx)
				}
				if childBudgetExhausted && candCapped &&
					tablePrepWork[targetNamedTbl] < haproxyMaxSATPrepWork &&
					totalExtPrepWork < haproxyMaxTotalExtPrepWork {
					childBudgetExhausted = false
					childIncomplete = true
				}
				switch {
				case childBudgetExhausted:
					passBudgetExhausted = true
				case childIncomplete:
					passIncomplete = true
					if childSkippedActive {
						passSkippedActive = true
					}
					recordAttempted(wIdx, isDyn, coversAllDyn, isPartial, candStartVer)
				case !childSkippedActive:
					if !isDyn {
						verifiedSectionFinal[wIdx] = written
						if sr, hasSR := simpleRoutingSigByIdx[wIdx]; hasSR && !sr.isDynamic {
							verifiedRoutingSigFinal[sr.sig] = written
						}
					} else if !written[targetNamedTbl] {
						dKey := haproxyDynTargetKey{blkIdx: wIdx, tbl: targetNamedTbl}
						sr, hasSR := simpleRoutingSigByIdx[wIdx]
						switch {
						case coversAllDyn:
							verifiedDynFinal[dKey] = true
							if hasSR && sr.isDynamic {
								verifiedRoutingSigDynFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] = true
							}
						case isPartial:
							verifiedDynPartialFinal[dKey] = true
							if hasSR && sr.isDynamic {
								verifiedRoutingSigDynPartialFinal[haproxySigTargetKey{sig: sr.sig, tbl: targetNamedTbl}] = true
							}
						}
					}
				default:
					passSkippedActive = true
					recordAttempted(wIdx, isDyn, coversAllDyn, isPartial, candStartVer)
				}
				if written[targetNamedTbl] || knownWritersByTable[targetNamedTbl][wIdx] {
					recordWriterHit(wIdx)
					return true, true
				}
				return false, true
			}

			// Helper to step a static candidate list until 1 uncached verification executes.
			stepStaticList := func(list []int, cursor *int, isTier0Direct, hasOtherCands bool) (proved, ran bool) {
				for *cursor < len(list) {
					wIdx := list[*cursor]
					*cursor++
					p, r := evalCand(wIdx, isTier0Direct, nil, true, hasOtherCands || *cursor < len(list))
					if p {
						return true, true
					}
					if r || passBudgetExhausted {
						return false, r
					}
				}
				return false, false
			}

			// Helper to step a dynamic candidate list until 1 matching uncached verification executes.
			dynMatchChecks := 0
			stepDynList := func(list []haproxyDynamicRouteFront, cursor *int, beList []string, filter map[string]bool, hasOtherCands bool) (proved, ran bool) {
				isPartial := filter != nil && len(filter) < len(targetBEList)
				for *cursor < len(list) {
					df := list[*cursor]
					*cursor++
					if df.blkIdx == curBlkIdx {
						if !verifiedDynFinal[haproxyDynTargetKey{blkIdx: df.blkIdx, tbl: targetNamedTbl}] {
							passSkippedSelfUnverified = true
						}
						continue
					}
					if dynCacheSkip(df.blkIdx, isPartial) {
						continue
					}
					if tablePrepWork[targetNamedTbl] > haproxyMaxSATPrepWork || totalExtPrepWork > haproxyMaxTotalExtPrepWork {
						passBudgetExhausted = true
						return false, false
					}
					matched := false
					for _, parts := range df.parts {
						for _, beName := range beList {
							dynMatchChecks++
							if dynMatchChecks&15 == 0 {
								tablePrepWork[targetNamedTbl]++
								totalExtPrepWork++
							}
							if haproxyBackendPartsCanMatch(parts, beName) {
								matched = true
								break
							}
						}
						if matched {
							break
						}
					}
					if !matched {
						continue
					}
					coversAllForCand := !isPartial
					if isPartial {
						coversAllForCand = true
						for _, beName := range targetBEList {
							if filter[beName] {
								continue
							}
							for _, parts := range df.parts {
								dynMatchChecks++
								if dynMatchChecks&15 == 0 {
									tablePrepWork[targetNamedTbl]++
									totalExtPrepWork++
								}
								if haproxyBackendPartsCanMatch(parts, beName) {
									coversAllForCand = false
									break
								}
							}
							if !coversAllForCand {
								break
							}
						}
					}
					p, r := evalCand(df.blkIdx, false, filter, coversAllForCand, hasOtherCands || *cursor < len(list))
					if p {
						return true, true
					}
					if r || passBudgetExhausted {
						return false, r
					}
				}
				return false, false
			}

			// Interleaved 8:1 Class A (unconditional direct, simple static, simple dynamic)
			// vs Class B (conditional/complex static & dynamic) round-robin with per-candidate
			// budget caps so neither class nor single heavy candidates can starve reachable writers.
			i0, i1, i2, i3, i4, i5 := 0, 0, 0, 0, 0, 0
			var uncondDynFilter map[string]bool
			if hasSimpleDynCands {
				uncondDynFilter = getTargetUncondBESet()
			}
			hasMoreClassA := func() bool {
				return i0 < len(t0) || i1 < len(t1) || (hasSimpleDynCands && i2 < len(simpleDynRouteFrontends))
			}
			hasMoreClassB := func() bool {
				return i3 < len(t3) || i4 < len(t4) || (hasDynCands && i5 < len(dynamicRouteFrontends))
			}
			for (hasMoreClassA() || hasMoreClassB()) && !passBudgetExhausted {
				classARuns := 0
				burstStartPrep := tablePrepWork[targetNamedTbl]
				for classARuns < 8 && (tablePrepWork[targetNamedTbl]-burstStartPrep) < haproxyMaxSATPrepWork/8 && hasMoreClassA() && !passBudgetExhausted {
					progressed := false
					if i0 < len(t0) {
						hasOther := i1 < len(t1) || (hasSimpleDynCands && i2 < len(simpleDynRouteFrontends)) || hasMoreClassB()
						p, r := stepStaticList(t0, &i0, true, hasOther)
						if p {
							return true
						}
						if r {
							classARuns++
							progressed = true
						}
					}
					if classARuns < 8 && i1 < len(t1) && !passBudgetExhausted {
						hasOther := i0 < len(t0) || (hasSimpleDynCands && i2 < len(simpleDynRouteFrontends)) || hasMoreClassB()
						p, r := stepStaticList(t1, &i1, false, hasOther)
						if p {
							return true
						}
						if r {
							classARuns++
							progressed = true
						}
					}
					if classARuns < 8 && hasSimpleDynCands && i2 < len(simpleDynRouteFrontends) && !passBudgetExhausted {
						hasOther := i0 < len(t0) || i1 < len(t1) || hasMoreClassB()
						p, r := stepDynList(simpleDynRouteFrontends, &i2, targetUncondBEList, uncondDynFilter, hasOther)
						if p {
							return true
						}
						if r {
							classARuns++
							progressed = true
						}
					}
					if !progressed {
						break
					}
				}
				if i3 < len(t3) && !passBudgetExhausted {
					hasOther := hasMoreClassA() || i4 < len(t4) || (hasDynCands && i5 < len(dynamicRouteFrontends))
					if p, _ := stepStaticList(t3, &i3, false, hasOther); p {
						return true
					}
				}
				if i4 < len(t4) && !passBudgetExhausted {
					hasOther := hasMoreClassA() || i3 < len(t3) || (hasDynCands && i5 < len(dynamicRouteFrontends))
					if p, _ := stepStaticList(t4, &i4, false, hasOther); p {
						return true
					}
				}
				if hasDynCands && i5 < len(dynamicRouteFrontends) && !passBudgetExhausted {
					hasOther := hasMoreClassA() || i3 < len(t3) || i4 < len(t4)
					if p, _ := stepDynList(dynamicRouteFrontends, &i5, targetBEList, nil, hasOther); p {
						return true
					}
				}
			}

			if !passSkippedActive && !passBudgetExhausted && !passIncomplete {
				if !passSkippedSelfUnverified {
					st.exhausted = true
				}
				return false
			}
			if callerSkippedActive != nil {
				if passSkippedActive {
					*callerSkippedActive = true
				}
				if passBudgetExhausted && callerBudgetExhausted != nil {
					*callerBudgetExhausted = true
				}
				if passIncomplete && callerIncomplete != nil {
					*callerIncomplete = true
				}
				return false
			}
			if (passBudgetExhausted || passIncomplete) && !passSkippedActive {
				return false
			}
			if knownWriteVersion == startVer {
				return false
			}
		}
		return false
	}

	defaultsACLs := make(map[string]haproxyNamedACL)
	defaultsHasFilter := false
	for blkIdx, blk := range blocks {
		if blk.Kind == "defaults" {
			defaultsACLs = make(map[string]haproxyNamedACL)
			defaultsHasFilter = haproxySectionHasFilterDirective(blk)
			for _, e := range blk.Entries {
				if e.Directive == "acl" && len(e.Args) >= 2 {
					recordHAProxyNamedACL(defaultsACLs, e.Args[0], e.Args[1:])
				}
			}
			continue
		}
		if blk.Kind != "frontend" && blk.Kind != "listen" {
			continue
		}

		hasLocalStickTable := false
		localStoredRates := make(map[string]bool)
		var localStickTableSpec haproxyStickTableKeySpec
		sectionACLs := make(map[string]haproxyNamedACL)
		for _, e := range blk.Entries {
			switch e.Directive {
			case "stick-table":
				hasLocalStickTable = true
				localStickTableSpec = parseHAProxyStickTableKeySpec(e.Args)
				for r := range haproxyStickTableStoredRateTypes(e.Args) {
					localStoredRates[r] = true
				}
			case "acl":
				if len(e.Args) >= 2 {
					recordHAProxyNamedACL(sectionACLs, e.Args[0], e.Args[1:])
				}
			}
		}

		var publicBindLine int
		var publicBindAddr string
		for _, e := range blk.Entries {
			if e.Directive == "bind" && len(e.Args) > 0 {
				if pubAddr, hasPub := haproxyFirstPublicBindAddr(e.Args[0]); hasPub {
					publicBindLine = e.Line
					publicBindAddr = pubAddr
					break
				}
			}
		}
		if publicBindLine == 0 {
			continue
		}

		var trackEvents []haproxyTrackEvent
		type haproxyTrackEventKey struct {
			slot      int
			tableName string
			trackKey  string
		}
		seenTrackEvents := make(map[haproxyTrackEventKey]bool)

		// Execute phases 1..4 in HAProxy's runtime phase order, tracking per-slot sticky
		// counter bindings, per-phase short-circuits / rate-shadowing allow rules, gpc0/1
		// increments, request mutations, and active rate-enforcing deny/reject/tarpit rules.
		sectionPrepWork := 0
		sectionMutWrites := 0
		isSectionBudgetBlown := func() bool {
			return sectionPrepWork > haproxyMaxSectionSATPrepWork
		}
		globalBoundSlots := make(map[int]bool)
		uncondTrackedKeys := make(map[haproxyTableKey]bool)
		canon := newHAProxyFetchCanon(blk.Name)
		feTableStoresRate := func(rawTableName, rateType string) (bool, bool) {
			cTbl := canon.canonTable(rawTableName)
			if cTbl == "" {
				return hasLocalStickTable, localStoredRates[rateType]
			}
			return namedStickTableExists[cTbl], namedStickTables[cTbl][rateType]
		}
		trackedSlotsSoFar := make(map[int]map[string]bool)
		trackedTablesSoFar := make(map[string]map[string]bool)
		trackedEntryTablesSoFar := make(map[string]bool)
		gpcIncSlots := make(map[int]map[string]bool)
		gpcIncTables := make(map[string]map[string]bool)
		gpcIncKeys := make(map[haproxyTableKey]map[string]bool)
		slotBinds := newHAProxySlotBindStore()
		nextBindEventID := 1
		nextSCRuleID := 1
		nextCWID := 1
		curEpochs := newHAProxyMutationEpochs(&sectionMutWrites)
		if !defaultsHasFilter && !haproxySectionHasFilterDirective(blk) {
			curEpochs.txnVarsInitiallyAbsent = true
		}

		externalTableHasEntry := func(globalTbl string) bool {
			targetTbl := globalTbl
			if targetTbl == "" {
				if !hasLocalStickTable || blk.Name == "" {
					return false
				}
				targetTbl = blk.Name
			}
			return hasVerifiedExternalTableWriter(blkIdx, targetTbl, nil, nil, nil)
		}

		var pubDynTargetBackends map[string]bool
		if hasDynamicRoute[blkIdx] {
			pubDynTargetBackends = make(map[string]bool)
			for tbl := range collectHAProxyReferencedTables(blk, hasLocalStickTable, sectionACLs, defaultsACLs, namedStickTableExists) {
				for _, beName := range backendsWritingTable[tbl] {
					pubDynTargetBackends[beName] = true
				}
			}
		}

		everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, sectionBudgetExhausted := collectHAProxySectionReachability(
			blk, hasLocalStickTable, localStoredRates, localStickTableSpec,
			sectionACLs, defaultsACLs, defaultsHasFilter,
			namedStickTables, namedStickTableExists, namedStickTableSpecs, externalTableHasEntry, backendBlocks,
			backendTargetExists, maxBackendNameLen, backendSyntacticWriters, pubDynTargetBackends,
			&sectionPrepWork, &sectionMutWrites, nil,
		)
		feTableHasAnyEntry := func(globalTbl string) bool {
			return everTrackedEntryTables[globalTbl] || trackedEntryTablesSoFar[globalTbl] || externalTableHasEntry(globalTbl)
		}
		feTableKeySpec := func(globalTbl string) haproxyStickTableKeySpec {
			if globalTbl == "" {
				return localStickTableSpec
			}
			return namedStickTableSpecs[globalTbl]
		}
		feCtx := &haproxyEvalContext{
			sectionACLs:       sectionACLs,
			defaultsACLs:      defaultsACLs,
			canon:             canon,
			aclScope:          "fe:",
			tableStoresRate:   feTableStoresRate,
			tableKeySpec:      feTableKeySpec,
			tableHasAnyEntry:  feTableHasAnyEntry,
			knownBackend:      func(name string) bool { return backendTargetExists[name] },
			maxBackendNameLen: maxBackendNameLen,
		}

		// allowZeroCanonFetch / allowFetchState distinguish unavailable samples (unbound
		// slot or unstored counter -> fetch fails, every positive ACL match is FALSE) from
		// permanently numeric-zero fetches (src_* on untracked table, or bound slot storing
		// an unincremented gpc*_rate -> fetch succeeds with 0).
		allowZeroCanonFetch := func(cf haproxyRateFetch) bool {
			if !everTrackedTables[cf.tableName][cf.rateType] {
				return true
			}
			if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
				if cf.trackKey != "" {
					tk := haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}
					return !everGPCIncKeys[tk][cf.rateType] && !gpcIncKeys[tk][cf.rateType]
				}
				return !everGPCIncTables[cf.tableName][cf.rateType] && !gpcIncTables[cf.tableName][cf.rateType]
			}
			return false
		}
		allowFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
			snap := slotBinds.snapshot()
			if st, ok := feCtx.unstoredFetchState(raw, snap, curEpochs); ok {
				return st
			}
			if raw.usesSlot {
				n := snap.len(raw.slot)
				if n == 0 {
					return haproxyFetchUnavailable
				}
				if raw.tableName == "" && !trackedSlotsSoFar[raw.slot][raw.rateType] {
					return haproxyFetchUnavailable
				}
				alwaysZeroWhenBound := false
				if raw.tableName != "" {
					canonTbl := canon.canonTable(raw.tableName)
					if !everTrackedTables[canonTbl][raw.rateType] {
						alwaysZeroWhenBound = true
					} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
						alwaysZeroWhenBound = true
						if len(everGPCIncKeys) > 0 || len(gpcIncKeys) > 0 {
							for i := 0; i < n; i++ {
								ev := snap.at(raw.slot, i)
								tk := haproxyTableKey{tableName: canonTbl, trackKey: ev.trackKey}
								if everGPCIncKeys[tk][raw.rateType] || gpcIncKeys[tk][raw.rateType] {
									alwaysZeroWhenBound = false
									break
								}
							}
						}
					}
				} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
					alwaysZeroWhenBound = true
					if len(everGPCIncKeys) > 0 || len(gpcIncKeys) > 0 {
						for i := 0; i < n; i++ {
							ev := snap.at(raw.slot, i)
							if ev.rates[raw.rateType] {
								tk := haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}
								if everGPCIncKeys[tk][raw.rateType] || gpcIncKeys[tk][raw.rateType] {
									alwaysZeroWhenBound = false
									break
								}
							}
						}
					}
				}
				if alwaysZeroWhenBound {
					if canon.slotUncondBound[raw.slot] && (raw.tableName != "" || snap.allEventsStoreRate(raw.slot, raw.rateType)) {
						return haproxyFetchZero
					}
					return haproxyFetchCondZero
				}
				return haproxyFetchDynamic
			}
			if allowZeroCanonFetch(canon.canonicalize(raw)) {
				return haproxyFetchZero
			}
			return haproxyFetchDynamic
		}

		hasRateEnforcedRule := false
		for phase := 1; phase <= 4 && !hasRateEnforcedRule && !sectionBudgetExhausted; phase++ {
			slotBinds.setPhase(phase)
			phaseStopped := false
			phaseBoundSlots := make(map[int]bool, len(globalBoundSlots))
			for s, v := range globalBoundSlots {
				if v {
					phaseBoundSlots[s] = true
				}
			}
			canon.syncUncondBound(phaseBoundSlots)
			phaseAllowedRates := make(map[haproxyRateFetch][]haproxyRateInterval)
			var phaseShortCircuits []haproxyPhase4Rule
			var phaseBlockerInputs []haproxyRuleInput
			phaseTriv := newHAProxyPhaseTrivialState()
			checkedShortCircuitsLen := 0

			for entryIdx, e := range blk.Entries {
				p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
				if !okPhase || p != phase {
					continue
				}
				if curEpochs.mutExhausted || isSectionBudgetBlown() {
					sectionBudgetExhausted = true
					break
				}
				if phaseStopped {
					break
				}
				action := strings.ToLower(e.Args[actionIdx])
				rest := blk.EntryTokens[entryIdx][actionIdx+1:]

				if isHAProxyPhaseShortCircuit(phase, action) {
					scRule := haproxyPhase4Rule{
						id:         nextSCRuleID,
						isTerminal: phase == 4 && (action == "return" || action == "redirect"),
						rest:       rest,
						epochs:     curEpochs,
						slotBinds:  slotBinds.snapshot(),
					}
					preparseHAProxyPhase4Rule(&scRule)
					phaseShortCircuits = append(phaseShortCircuits, scRule)
					phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(scRule, feCtx, allowFetchState, allowZeroCanonFetch))
					phaseTriv.addBlocker(scRule, feCtx)
					nextSCRuleID++
					if haproxyActionIsUnconditionallyTrue(rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
						phaseStopped = true
						break
					}
					for cf, ivs := range haproxyAllowRuleMatchedIntervals(rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
						merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
						phaseAllowedRates[cf] = merged
						if haproxyIntervalsCoverAll(merged) {
							phaseStopped = true
						}
					}
					continue
				}

				if mutAct, okMut := haproxyActionMutationInfo(action, rest); okMut {
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible || curEpochs.mutExhausted || isSectionBudgetBlown() {
							if haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, &sectionPrepWork) != haproxySATTrue {
								if isSectionBudgetBlown() {
									sectionBudgetExhausted = true
								}
								phaseStopped = true
								break
							}
						}
					}
					haproxyApplyPhaseMutation(
						mutAct, phaseShortCircuits, phaseBlockerInputs, &phaseTriv, phaseAllowedRates, feCtx,
						allowFetchState, allowZeroCanonFetch, &curEpochs, nil,
						slotBinds.snapshot(), &nextCWID, &sectionPrepWork,
					)
					if curEpochs.mutExhausted || isSectionBudgetBlown() {
						sectionBudgetExhausted = true
						break
					}
					continue
				}

				slot, okSlot := parseHAProxyTrackSCSlot(action)
				gpcRate, gpcSlot, okGPC := parseHAProxyGPCIncAction(action)
				isEnforceAction := isHAProxyPhaseDenyAction(phase, action)
				if !okSlot && !okGPC && !isEnforceAction {
					continue
				}
				checkPhaseFallthrough := func() bool {
					if isSectionBudgetBlown() || curEpochs.mutExhausted {
						sectionBudgetExhausted = true
						phaseStopped = true
						return false
					}
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible {
							if haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, &sectionPrepWork) != haproxySATTrue {
								if isSectionBudgetBlown() {
									sectionBudgetExhausted = true
								}
								phaseStopped = true
								return false
							}
						}
					}
					return true
				}

				if okSlot {
					// HAProxy binds slot N on the first track-scN that executes and fetches a key;
					// any later track-scN for an unconditionally bound slot is a no-op even when
					// the earlier table stores no rate counters.
					if phaseBoundSlots[slot] {
						continue
					}
					rawTrackKey, rawTableName, hasCond, polarity, condTokens, okTrack := parseHAProxyTrackSCArgs(rest)
					if !okTrack {
						continue
					}
					keyAvail := classifyHAProxyTrackKeyAvail(rawTrackKey, curEpochs)
					if keyAvail == haproxyKeyAlwaysAbsent {
						continue
					}
					tbl := canon.canonTable(rawTableName)
					tblSpec := feTableKeySpec(tbl)
					branches := resolveHAProxyTrackKeyBranches(rawTrackKey, curEpochs, tblSpec)
					slotFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
						if raw.usesSlot && raw.slot == slot {
							return haproxyFetchUnavailable
						}
						return allowFetchState(raw)
					}
					if hasCond && (haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, canon, slotFetchState) ||
						haproxyConditionIsShadowed(polarity, condTokens, sectionACLs, defaultsACLs, canon, phaseAllowedRates, slotFetchState)) {
						continue
					}
					snapBinds := slotBinds.snapshot()
					condAlwaysTrue := !hasCond || haproxyConditionIsUnconditionallyTrue(polarity, condTokens, sectionACLs, defaultsACLs, canon, slotFetchState)
					singleUncond := len(branches) == 1 && !branches[0].absent && branches[0].posCW == nil && len(branches[0].negCWs) == 0
					hasAbsentBranch := false
					anyBound := false
					var stored map[string]bool
					if tbl != "" {
						stored = namedStickTables[tbl]
					} else {
						stored = localStoredRates
					}
					tblExists := (tbl == "" && hasLocalStickTable) || (tbl != "" && namedStickTableExists[tbl])
					reqKey := ""
					if keyAvail == haproxyKeyOptional {
						reqKey = rawTrackKey
					}
					stoppedMidLoop := false
					for _, br := range branches {
						if br.absent {
							hasAbsentBranch = true
							continue
						}
						trackKey := br.trackKey
						needBranchSAT := hasCond || len(phaseShortCircuits) > 0 || br.posCW != nil || len(br.negCWs) > 0 || reqKey != ""
						if needBranchSAT {
							var targetPtr *haproxyRuleInput
							if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
								t := haproxyRuleInput{
									hasNoCond:       !hasCond,
									hasParsedCond:   hasCond,
									polarity:        polarity,
									condTokens:      condTokens,
									ctx:             feCtx,
									fetchState:      slotFetchState,
									zeroCanonFetch:  allowZeroCanonFetch,
									epochs:          curEpochs,
									slotBinds:       snapBinds,
									requireTrackKey: reqKey,
									keyPosCW:        br.posCW,
									keyNegCWs:       br.negCWs,
								}
								targetPtr = &t
							}
							needTail := true
							if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
								canTriv := hasCond && reqKey == "" && br.posCW == nil && len(br.negCWs) == 0 && !isSectionBudgetBlown() && phaseTriv.targetTriviallySAT(*targetPtr)
								if canTriv {
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = false
								} else {
									resGen, hadRates := haproxyEvalSinglePhaseRuleWithMeta(phaseBlockerInputs, targetPtr, haproxyEvalGeneral, nil, nil, 0, nil, &sectionPrepWork)
									if isSectionBudgetBlown() {
										sectionBudgetExhausted = true
										stoppedMidLoop = true
										break
									}
									if resGen != haproxySATTrue {
										if singleUncond && !checkPhaseFallthrough() {
											stoppedMidLoop = true
											break
										}
										continue
									}
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = hadRates
								}
							} else if !checkPhaseFallthrough() {
								stoppedMidLoop = true
								break
							}
							if needTail {
								targetKeys := map[haproxyTableKey]bool{{tableName: tbl, trackKey: trackKey}: true}
								tailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)
								if haproxyEvalSinglePhaseRule(phaseBlockerInputs, targetPtr, haproxyEvalTail, nil, tailInf, 0, nil, &sectionPrepWork) != haproxySATTrue {
									if isSectionBudgetBlown() {
										sectionBudgetExhausted = true
										stoppedMidLoop = true
										break
									}
									continue
								}
							}
						}
						anyBound = true
						ev := haproxySlotBindEvent{
							id:              nextBindEventID,
							slot:            slot,
							tableName:       tbl,
							globalTable:     tbl,
							rawTrackKey:     rawTrackKey,
							trackKey:        trackKey,
							rates:           stored,
							hasCond:         hasCond && !condAlwaysTrue,
							polarity:        polarity,
							condTokens:      condTokens,
							priorShortCircs: haproxyFreezePhase4Rules(phaseShortCircuits),
							ctx:             feCtx,
							fetchState:      slotFetchState,
							scBaseState:     allowFetchState,
							zeroCanonFetch:  allowZeroCanonFetch,
							epochs:          curEpochs,
							slotBinds:       snapBinds,
							keyPosCW:        br.posCW,
							keyNegCWs:       br.negCWs,
						}
						nextBindEventID++
						slotBinds.appendEvent(slot, ev)
						canon.recordSlot(slot, tbl, trackKey)
						checkedShortCircuitsLen = 0
						if tblExists {
							trackedEntryTablesSoFar[tbl] = true
							slotBinds.recordTableKeyEntry(slot, haproxyTableKey{tableName: tbl, trackKey: trackKey})
							if singleUncond && condAlwaysTrue && keyAvail == haproxyKeyAlwaysPresent && snapBinds.allEventsMatchTableKey(slot, tbl, trackKey) {
								slotBinds.recordUncondEntry(phase, !haproxyHasNonTerminalRule(phaseShortCircuits), haproxyTableKey{tableName: tbl, trackKey: trackKey})
							}
						}
						if len(stored) == 0 {
							continue
						}
						if singleUncond && condAlwaysTrue && !haproxyHasNonTerminalRule(phaseShortCircuits) {
							uncondTrackedKeys[haproxyTableKey{tableName: tbl, trackKey: trackKey}] = true
						}
						teKey := haproxyTrackEventKey{slot: slot, tableName: tbl, trackKey: trackKey}
						if !seenTrackEvents[teKey] {
							seenTrackEvents[teKey] = true
							trackEvents = append(trackEvents, haproxyTrackEvent{
								slot:      slot,
								tableName: tbl,
								trackKey:  trackKey,
								rates:     stored,
							})
						}
						if trackedSlotsSoFar[slot] == nil {
							trackedSlotsSoFar[slot] = make(map[string]bool)
						}
						if trackedTablesSoFar[tbl] == nil {
							trackedTablesSoFar[tbl] = make(map[string]bool)
						}
						for r := range stored {
							trackedSlotsSoFar[slot][r] = true
							trackedTablesSoFar[tbl][r] = true
						}
					}
					if stoppedMidLoop {
						break
					}
					if anyBound && condAlwaysTrue && !hasAbsentBranch && keyAvail == haproxyKeyAlwaysPresent {
						phaseBoundSlots[slot] = true
						canon.slotUncondBound[slot] = true
						if !haproxyHasNonTerminalRule(phaseShortCircuits) {
							globalBoundSlots[slot] = true
						}
					}
					continue
				}

				if okGPC {
					if !checkPhaseFallthrough() {
						break
					}
					if !trackedSlotsSoFar[gpcSlot][gpcRate] {
						continue
					}
					if !haproxyActionCondIsReachable(rest, sectionACLs, defaultsACLs, canon, phaseAllowedRates, allowFetchState) {
						continue
					}
					snapBinds := slotBinds.snapshot()
					for _, cand := range haproxyGPCIncCandidateKeys(snapBinds, gpcSlot, gpcRate) {
						bindReq := &haproxySlotBindAssert{
							binds:       snapBinds,
							slot:        gpcSlot,
							targetTable: cand.tableName,
							targetKey:   cand.trackKey,
						}
						if !haproxyGPCIncHasUnboundedTail(
							rest, cand.tableName, cand.trackKey, gpcRate, bindReq,
							phaseShortCircuits, feCtx, uncondTrackedKeys,
							allowFetchState, allowZeroCanonFetch, curEpochs, snapBinds,
							&sectionPrepWork,
						) {
							if isSectionBudgetBlown() {
								sectionBudgetExhausted = true
								break
							}
							continue
						}
						markHAProxyNestedBool(gpcIncSlots, gpcSlot, gpcRate)
						markHAProxyNestedBool(gpcIncTables, cand.tableName, gpcRate)
						markHAProxyNestedBool(gpcIncKeys, cand, gpcRate)
					}
					if sectionBudgetExhausted {
						break
					}
					continue
				}

				if !isEnforceAction {
					continue
				}
				if !checkPhaseFallthrough() {
					break
				}

				if len(trackEvents) > 0 {
					trackedSlots := make(map[int]map[string]bool)
					trackedTables := make(map[string]map[string]bool)
					for _, ev := range trackEvents {
						for r := range ev.rates {
							if r == "gpc0_rate" || r == "gpc1_rate" {
								tk := haproxyTableKey{tableName: ev.tableName, trackKey: ev.trackKey}
								inc := gpcIncKeys[tk][r] || everGPCIncKeys[tk][r]
								if !inc {
									continue
								}
							}
							if trackedSlots[ev.slot] == nil {
								trackedSlots[ev.slot] = make(map[string]bool)
							}
							if trackedTables[ev.tableName] == nil {
								trackedTables[ev.tableName] = make(map[string]bool)
							}
							trackedSlots[ev.slot][r] = true
							trackedTables[ev.tableName][r] = true
							if ev.tableName == "" && blk.Name != "" {
								if trackedTables[blk.Name] == nil {
									trackedTables[blk.Name] = make(map[string]bool)
								}
								trackedTables[blk.Name][r] = true
							}
						}
					}
					if len(trackedSlots) > 0 {
						snapBinds := slotBinds.snapshot()
						enforceZeroCanonFetch := func(cf haproxyRateFetch) bool {
							if !trackedTablesSoFar[cf.tableName][cf.rateType] {
								return true
							}
							if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
								if cf.trackKey != "" {
									tk := haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}
									return !gpcIncKeys[tk][cf.rateType] && !everGPCIncKeys[tk][cf.rateType]
								}
								return !gpcIncTables[cf.tableName][cf.rateType] && !everGPCIncTables[cf.tableName][cf.rateType]
							}
							return false
						}
						enforceFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
							if st, ok := feCtx.unstoredFetchState(raw, snapBinds, curEpochs); ok {
								return st
							}
							if raw.usesSlot {
								n := snapBinds.len(raw.slot)
								if n == 0 {
									return haproxyFetchUnavailable
								}
								if raw.tableName == "" && !trackedSlotsSoFar[raw.slot][raw.rateType] {
									return haproxyFetchUnavailable
								}
								alwaysZeroWhenBound := false
								if raw.tableName != "" {
									canonTbl := canon.canonTable(raw.tableName)
									if !trackedTablesSoFar[canonTbl][raw.rateType] {
										alwaysZeroWhenBound = true
									} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
										alwaysZeroWhenBound = true
										if len(gpcIncKeys) > 0 || len(everGPCIncKeys) > 0 {
											for i := 0; i < n; i++ {
												ev := snapBinds.at(raw.slot, i)
												tk := haproxyTableKey{tableName: canonTbl, trackKey: ev.trackKey}
												if gpcIncKeys[tk][raw.rateType] || everGPCIncKeys[tk][raw.rateType] {
													alwaysZeroWhenBound = false
													break
												}
											}
										}
									}
								} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
									alwaysZeroWhenBound = true
									if len(gpcIncKeys) > 0 || len(everGPCIncKeys) > 0 {
										for i := 0; i < n; i++ {
											ev := snapBinds.at(raw.slot, i)
											if ev.rates[raw.rateType] {
												tk := haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}
												if gpcIncKeys[tk][raw.rateType] || everGPCIncKeys[tk][raw.rateType] {
													alwaysZeroWhenBound = false
													break
												}
											}
										}
									}
								}
								if alwaysZeroWhenBound {
									if canon.slotUncondBound[raw.slot] && (raw.tableName != "" || snapBinds.allEventsStoreRate(raw.slot, raw.rateType)) {
										return haproxyFetchZero
									}
									return haproxyFetchCondZero
								}
								return haproxyFetchDynamic
							}
							if enforceZeroCanonFetch(canon.canonicalize(raw)) {
								return haproxyFetchZero
							}
							return haproxyFetchDynamic
						}
						if haproxyRuleEnforcesRateLimit(
							rest, trackedSlots, trackedTables, sectionACLs, defaultsACLs, canon, feTableStoresRate, feTableHasAnyEntry,
							phaseAllowedRates, phaseShortCircuits, allowFetchState, allowZeroCanonFetch,
							uncondTrackedKeys, enforceFetchState, enforceZeroCanonFetch,
							curEpochs, snapBinds, &sectionPrepWork,
						) {
							hasRateEnforcedRule = true
							break
						}
						if isSectionBudgetBlown() {
							sectionBudgetExhausted = true
							break
						}
					}
				}

				// Non-rate-enforcing deny/tarpit/reject/silent-drop terminates matching traffic
				// before any subsequent rule in this phase can execute.
				if nonRateDeny, okNonRate := haproxyExtractNonRateDenyShortCircuit(rest, sectionACLs, defaultsACLs, canon, allowFetchState); okNonRate {
					nonRateDeny.id = nextSCRuleID
					nextSCRuleID++
					nonRateDeny.epochs = curEpochs
					nonRateDeny.slotBinds = slotBinds.snapshot()
					wasUnparsed := nonRateDeny.parsedBranches == nil
					preparseHAProxyPhase4Rule(&nonRateDeny)
					phaseShortCircuits = append(phaseShortCircuits, nonRateDeny)
					phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(nonRateDeny, feCtx, allowFetchState, allowZeroCanonFetch))
					phaseTriv.addBlocker(nonRateDeny, feCtx)
					if wasUnparsed {
						if haproxyActionIsUnconditionallyTrue(nonRateDeny.rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
							phaseStopped = true
							break
						}
						for cf, ivs := range haproxyAllowRuleMatchedIntervals(nonRateDeny.rest, sectionACLs, defaultsACLs, canon, allowFetchState) {
							merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
							phaseAllowedRates[cf] = merged
							if haproxyIntervalsCoverAll(merged) {
								phaseStopped = true
							}
						}
					} else if nonRateDeny.polarity == "if" && haproxyBranchesAreTautology(nonRateDeny.parsedBranches, sectionACLs, defaultsACLs, canon, allowFetchState) {
						phaseStopped = true
						break
					}
				}
			}
		}

		name := blk.Name
		if name == "" {
			name = publicBindAddr
		}
		if hasRateEnforcedRule && !sectionBudgetExhausted {
			if parseOK {
				fp.Hardening.AddWAFControl(fmt.Sprintf("haproxy-rate-limit:%s:%s", blk.Kind, strings.ToLower(strings.TrimSpace(name))))
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		exempt, exemptNote := lookupExemptionLines(exempts, blk.Line, publicBindLine)
		safeName := sanitizeFindingText(name)
		safeBind := sanitizeFindingText(publicBindAddr)
		fpKey := "haproxy-ratelimit:" + safeName
		if blk.Kind != "frontend" {
			fpKey = fmt.Sprintf("haproxy-ratelimit:%s:%s", blk.Kind, safeName)
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fpKey),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        maxLine(blk.Line, publicBindLine),
			Message:     fmt.Sprintf("Public HAProxy %s %q (%s) lacks stick-table rate-limiting enforcement", blk.Kind, safeName, safeBind),
			Remediation: "Add `stick-table type ip size 100k expire 30s store http_req_rate(10s)`, `http-request track-sc0 src`, and `http-request deny deny_status 429 if { sc_http_req_rate(0) gt <limit> }` (or `tarpit`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func isHAProxyPositiveDuration(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	numStr := s
	switch {
	case strings.HasSuffix(s, "us"), strings.HasSuffix(s, "ms"):
		numStr = s[:len(s)-2]
	case strings.HasSuffix(s, "s"), strings.HasSuffix(s, "m"), strings.HasSuffix(s, "h"), strings.HasSuffix(s, "d"):
		numStr = s[:len(s)-1]
	}
	if numStr == "" {
		return false
	}
	hasNonZero := false
	for i := 0; i < len(numStr); i++ {
		c := numStr[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != '0' {
			hasNonZero = true
		}
	}
	return hasNonZero
}

func parseHAProxyStickTableStoreRate(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	open := strings.IndexByte(s, '(')
	if open <= 0 || !strings.HasSuffix(s, ")") {
		return ""
	}
	period := strings.TrimSpace(s[open+1 : len(s)-1])
	if !isHAProxyPositiveDuration(period) {
		return ""
	}
	name := strings.TrimSpace(s[:open])
	switch name {
	case "http_req_rate", "http_err_rate", "conn_rate", "sess_rate",
		"bytes_in_rate", "bytes_out_rate", "gpc0_rate", "gpc1_rate":
		return name
	default:
		return ""
	}
}

func parseHAProxyGPCIncAction(lowerAction string) (rateType string, slot int, ok bool) {
	open := strings.IndexByte(lowerAction, '(')
	if open <= 0 || !strings.HasSuffix(lowerAction, ")") {
		return "", 0, false
	}
	fn := lowerAction[:open]
	inner := strings.TrimSpace(lowerAction[open+1 : len(lowerAction)-1])
	switch fn {
	case "sc-inc-gpc0":
		v, err := strconv.Atoi(inner)
		if err != nil || v < 0 {
			return "", 0, false
		}
		return "gpc0_rate", v, true
	case "sc-inc-gpc1":
		v, err := strconv.Atoi(inner)
		if err != nil || v < 0 {
			return "", 0, false
		}
		return "gpc1_rate", v, true
	case "sc-inc-gpc":
		parts := strings.Split(inner, ",")
		if len(parts) != 2 {
			return "", 0, false
		}
		gpcIdx, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		scSlot, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || scSlot < 0 {
			return "", 0, false
		}
		switch gpcIdx {
		case 0:
			return "gpc0_rate", scSlot, true
		case 1:
			return "gpc1_rate", scSlot, true
		}
	}
	return "", 0, false
}

func haproxyStickTableStoredRateTypes(args []string) map[string]bool {
	var out map[string]bool
	for i := 0; i < len(args); i++ {
		if !strings.EqualFold(args[i], "store") || i+1 >= len(args) {
			continue
		}
		i++
		for _, part := range strings.Split(args[i], ",") {
			rateType := parseHAProxyStickTableStoreRate(part)
			if rateType == "" {
				continue
			}
			if out == nil {
				out = make(map[string]bool)
			}
			out[rateType] = true
		}
	}
	return out
}

func parseHAProxyTrackSCSlot(lowerAction string) (int, bool) {
	if !strings.HasPrefix(lowerAction, "track-sc") || len(lowerAction) <= len("track-sc") {
		return 0, false
	}
	suffix := lowerAction[len("track-sc"):]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.Atoi(suffix)
	if err != nil || v < 0 {
		return 0, false
	}
	return v, true
}

type haproxyRateFetch struct {
	usesSlot  bool
	isSrc     bool
	slot      int
	trackKey  string
	tableName string
	rateType  string
}

type haproxyFetchCanon struct {
	sectionName         string
	slotTables          map[int]string
	slotKeys            map[int]string
	slotAmbiguous       map[int]bool
	slotCandidateTables map[int]map[string]bool
	slotUncondBound     map[int]bool
}

func newHAProxyFetchCanon(sectionName string) haproxyFetchCanon {
	return haproxyFetchCanon{
		sectionName:         strings.TrimSpace(sectionName),
		slotTables:          make(map[int]string),
		slotKeys:            make(map[int]string),
		slotAmbiguous:       make(map[int]bool),
		slotCandidateTables: make(map[int]map[string]bool),
		slotUncondBound:     make(map[int]bool),
	}
}

func (c *haproxyFetchCanon) syncUncondBound(src map[int]bool) {
	for k := range c.slotUncondBound {
		delete(c.slotUncondBound, k)
	}
	for k, v := range src {
		if v {
			c.slotUncondBound[k] = true
		}
	}
}

func (c haproxyFetchCanon) canonTable(raw string) string {
	tbl := strings.TrimSpace(raw)
	if tbl != "" && c.sectionName != "" && tbl == c.sectionName {
		return ""
	}
	return tbl
}

func (c *haproxyFetchCanon) recordSlot(slot int, canonTbl, trackKey string) {
	markHAProxyNestedBool(c.slotCandidateTables, slot, canonTbl)
	if c.slotAmbiguous[slot] {
		return
	}
	if prevTbl, exists := c.slotTables[slot]; exists {
		if prevTbl != canonTbl || c.slotKeys[slot] != trackKey {
			c.slotAmbiguous[slot] = true
			delete(c.slotTables, slot)
			delete(c.slotKeys, slot)
		}
		return
	}
	c.slotTables[slot] = canonTbl
	c.slotKeys[slot] = trackKey
}

func (c haproxyFetchCanon) canonicalize(f haproxyRateFetch) haproxyRateFetch {
	out := f
	out.tableName = c.canonTable(out.tableName)
	if out.usesSlot {
		if boundTbl, hasSlot := c.slotTables[out.slot]; hasSlot && !c.slotAmbiguous[out.slot] {
			effTbl := out.tableName
			if effTbl == "" {
				effTbl = boundTbl
			}
			key := c.slotKeys[out.slot]
			if key != "" {
				return haproxyRateFetch{
					usesSlot:  false,
					isSrc:     key == "src",
					trackKey:  key,
					tableName: effTbl,
					rateType:  out.rateType,
				}
			}
			out.tableName = effTbl
		}
	} else if out.isSrc {
		out.trackKey = "src"
	}
	return out
}

func parseHAProxyRateFetch(rawToken string) (haproxyRateFetch, bool) {
	tok := strings.TrimSpace(rawToken)
	tok = strings.TrimLeft(tok, "{!")
	tok = strings.TrimRight(tok, "}")
	if tok == "" {
		return haproxyRateFetch{}, false
	}

	var namePart, argBody string
	if open := strings.IndexByte(tok, '('); open >= 0 {
		closeIdx := strings.IndexByte(tok[open:], ')')
		// Reject unclosed parens or trailing sample converters (e.g. `sc_http_req_rate(0),mul(0)`).
		if closeIdx < 0 || open+closeIdx != len(tok)-1 {
			return haproxyRateFetch{}, false
		}
		namePart = strings.ToLower(strings.TrimSpace(tok[:open]))
		argBody = tok[open+1 : open+closeIdx]
	} else {
		// Reject sample converters on paren-free fetches (e.g. `sc0_http_req_rate,neg`).
		if strings.IndexByte(tok, ',') >= 0 {
			return haproxyRateFetch{}, false
		}
		namePart = strings.ToLower(tok)
	}

	var argList []string
	if strings.TrimSpace(argBody) != "" {
		for _, p := range strings.Split(argBody, ",") {
			argList = append(argList, strings.TrimSpace(p))
		}
	}

	isKnownRate := func(r string) bool {
		switch r {
		case "http_req_rate", "http_err_rate", "conn_rate", "sess_rate",
			"bytes_in_rate", "bytes_out_rate", "gpc0_rate", "gpc1_rate":
			return true
		default:
			return false
		}
	}

	// sc_<rate>(<slot>[,<table>])
	if strings.HasPrefix(namePart, "sc_") {
		rt := namePart[len("sc_"):]
		if !isKnownRate(rt) || len(argList) == 0 || len(argList) > 2 {
			return haproxyRateFetch{}, false
		}
		slot, err := strconv.Atoi(argList[0])
		if err != nil || slot < 0 {
			return haproxyRateFetch{}, false
		}
		tbl := ""
		if len(argList) == 2 {
			tbl = argList[1]
		}
		return haproxyRateFetch{usesSlot: true, slot: slot, tableName: tbl, rateType: rt}, true
	}

	// sc<N>_<rate>([<table>])
	if strings.HasPrefix(namePart, "sc") {
		if us := strings.IndexByte(namePart, '_'); us > 2 {
			slotStr := namePart[2:us]
			rt := namePart[us+1:]
			if isKnownRate(rt) && len(argList) <= 1 {
				if slot, err := strconv.Atoi(slotStr); err == nil && slot >= 0 {
					tbl := ""
					if len(argList) == 1 {
						tbl = argList[0]
					}
					return haproxyRateFetch{usesSlot: true, slot: slot, tableName: tbl, rateType: rt}, true
				}
			}
		}
	}

	// src_<rate>([<table>]) or table_<rate>([<table>])
	for _, prefix := range []string{"src_", "table_"} {
		if strings.HasPrefix(namePart, prefix) {
			rt := namePart[len(prefix):]
			if isKnownRate(rt) && len(argList) <= 1 {
				tbl := ""
				if len(argList) == 1 {
					tbl = argList[0]
				}
				trackKey := ""
				if prefix == "src_" {
					trackKey = "src"
				}
				return haproxyRateFetch{usesSlot: false, isSrc: prefix == "src_", trackKey: trackKey, tableName: tbl, rateType: rt}, true
			}
		}
	}
	return haproxyRateFetch{}, false
}

func (f haproxyRateFetch) matchesTracked(trackedSlots map[int]map[string]bool, trackedTables map[string]map[string]bool) bool {
	if f.usesSlot {
		if !trackedSlots[f.slot][f.rateType] {
			return false
		}
		if f.tableName != "" && !trackedTables[f.tableName][f.rateType] {
			return false
		}
		return true
	}
	if f.tableName != "" {
		return trackedTables[f.tableName][f.rateType]
	}
	return trackedTables[""][f.rateType]
}

type haproxyRatePredicate struct {
	fetch haproxyRateFetch
	op    string // "gt", "ge", "lt", "le", "eq", "range", "empty"
	val   int
	hiVal int
}

func (p haproxyRatePredicate) isAlwaysTrue() bool {
	return (p.op == "ge" && p.val <= 0) || (p.op == "gt" && p.val < 0)
}

func (p haproxyRatePredicate) enforcesUpperBound(inverted bool) bool {
	if !inverted {
		return (p.op == "gt" && p.val >= 0) || (p.op == "ge" && p.val >= 1)
	}
	return (p.op == "lt" && p.val >= 1) ||
		(p.op == "le" && p.val >= 0) ||
		(p.op == "eq" && p.val >= 0) ||
		(p.op == "range" && p.hiVal >= 0)
}

func parseHAProxyIntIntervals(tokens []string) ([]haproxyRateInterval, bool) {
	preds, ok := parseHAProxyIntPredicates(haproxyRateFetch{}, tokens)
	if !ok {
		return nil, false
	}
	return haproxyIntervalsForPreds(preds), true
}

func parseHAProxyIntPredicates(fetch haproxyRateFetch, tokens []string) ([]haproxyRatePredicate, bool) {
	idx := 0
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			if len(t) > 1 && t[1] >= '0' && t[1] <= '9' {
				break
			}
			switch t {
			case "-f":
				// External pattern files cannot be statically verified.
				return nil, false
			case "-m":
				if idx+1 >= len(tokens) || !strings.EqualFold(strings.TrimSpace(tokens[idx+1]), "int") {
					return nil, false
				}
				idx += 2
			default:
				idx++
			}
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return nil, false
	}
	var preds []haproxyRatePredicate
	for idx < len(tokens) {
		op := strings.ToLower(strings.TrimSpace(tokens[idx]))
		if op == "" {
			idx++
			continue
		}
		switch op {
		case "gt", "ge", "lt", "le", "eq":
			if idx+1 >= len(tokens) {
				return nil, false
			}
			v, err := strconv.Atoi(strings.TrimSpace(tokens[idx+1]))
			if err != nil {
				return nil, false
			}
			preds = append(preds, haproxyRatePredicate{fetch: fetch, op: op, val: v})
			idx += 2
		default:
			if loStr, hiStr, hasColon := strings.Cut(op, ":"); hasColon {
				loStr = strings.TrimSpace(loStr)
				hiStr = strings.TrimSpace(hiStr)
				switch {
				case hiStr == "" && loStr != "":
					lo, err := strconv.Atoi(loStr)
					if err != nil {
						return nil, false
					}
					preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "ge", val: lo})
				case (loStr == "" || loStr == "0") && hiStr != "":
					hi, err := strconv.Atoi(hiStr)
					if err != nil {
						return nil, false
					}
					preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "le", val: hi})
				case loStr != "" && hiStr != "":
					lo, errLo := strconv.Atoi(loStr)
					hi, errHi := strconv.Atoi(hiStr)
					if errLo != nil || errHi != nil {
						return nil, false
					}
					if lo > hi {
						preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "empty"})
					} else {
						preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "range", val: lo, hiVal: hi})
					}
				default:
					return nil, false
				}
				idx++
				continue
			}
			v, err := strconv.Atoi(op)
			if err != nil {
				return nil, false
			}
			preds = append(preds, haproxyRatePredicate{fetch: fetch, op: "eq", val: v})
			idx++
		}
	}
	if len(preds) == 0 {
		return nil, false
	}
	return preds, true
}

func parseHAProxyRatePredicates(tokens []string) ([]haproxyRatePredicate, bool) {
	if len(tokens) == 0 {
		return nil, false
	}
	fetch, ok := parseHAProxyRateFetch(tokens[0])
	if !ok {
		return nil, false
	}
	return parseHAProxyIntPredicates(fetch, tokens[1:])
}

const haproxyMaxNamedACLNonRateKeys = 64

type haproxyNamedACLKey struct {
	key    string
	dom    uint8
	tokens []string
}

type haproxyNamedACL struct {
	ratePreds      []haproxyRatePredicate
	nonRateKeys    []haproxyNamedACLKey
	nonRateDomains uint8
	nonRateCapped  bool
	hasNonRate     bool
	alwaysTrue     bool
	alwaysFalse    bool
}

func haproxyNormalizedAnonKey(tokens []string) string {
	parts := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if t := strings.TrimSpace(tok); t != "" {
			parts = append(parts, t)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "anon:" + strings.Join(parts, " ")
}

func recordHAProxyNamedACL(dst map[string]haproxyNamedACL, name string, exprTokens []string) {
	entry := dst[name]
	if len(exprTokens) == 1 {
		switch strings.ToLower(strings.TrimSpace(exprTokens[0])) {
		case "always_true":
			entry.alwaysTrue = true
			dst[name] = entry
			return
		case "always_false":
			entry.alwaysFalse = true
			dst[name] = entry
			return
		}
	}
	if preds, ok := parseHAProxyRatePredicates(exprTokens); ok {
		entry.ratePreds = append(entry.ratePreds, preds...)
	} else {
		entry.hasNonRate = true
		dom := haproxyFetchDomainsForTokens(exprTokens)
		entry.nonRateDomains |= dom
		if !entry.nonRateCapped {
			if key := haproxyNormalizedAnonKey(exprTokens); key != "" {
				dup := false
				for _, prev := range entry.nonRateKeys {
					if prev.key == key {
						dup = true
						break
					}
				}
				if !dup {
					if len(entry.nonRateKeys) >= haproxyMaxNamedACLNonRateKeys {
						entry.nonRateCapped = true
						entry.nonRateKeys = nil
					} else {
						tokCopy := make([]string, len(exprTokens))
						copy(tokCopy, exprTokens)
						entry.nonRateKeys = append(entry.nonRateKeys, haproxyNamedACLKey{key: key, dom: dom, tokens: tokCopy})
					}
				}
			}
		}
	}
	dst[name] = entry
}

type haproxyCondTerm struct {
	negated    bool
	isAnon     bool
	anonTokens []string
	anonKey    string
	aclName    string
}

func parseHAProxyCondBranches(condTokens []string) [][]haproxyCondTerm {
	var branches [][]haproxyCondTerm
	var cur []haproxyCondTerm
	pendingNeg := false

	for i := 0; i < len(condTokens); i++ {
		tok := strings.TrimSpace(condTokens[i])
		if tok == "" {
			continue
		}
		if tok == "||" || strings.EqualFold(tok, "or") {
			if len(cur) > 0 {
				branches = append(branches, cur)
				cur = nil
			}
			pendingNeg = false
			continue
		}
		if tok == "!" {
			pendingNeg = !pendingNeg
			continue
		}
		neg := pendingNeg
		pendingNeg = false
		if strings.HasPrefix(tok, "!") {
			neg = !neg
			tok = tok[1:]
		}
		if tok == "" {
			pendingNeg = neg
			continue
		}
		if strings.HasPrefix(tok, "{") {
			var inner []string
			rest := tok[1:]
			closed := false
			if strings.HasSuffix(rest, "}") {
				closed = true
				rest = strings.TrimSuffix(rest, "}")
			}
			if strings.TrimSpace(rest) != "" {
				inner = append(inner, strings.TrimSpace(rest))
			}
			for !closed && i+1 < len(condTokens) {
				i++
				nt := strings.TrimSpace(condTokens[i])
				if nt == "}" {
					closed = true
					break
				}
				if strings.HasSuffix(nt, "}") {
					closed = true
					nt = strings.TrimSuffix(nt, "}")
				}
				if nt != "" {
					inner = append(inner, nt)
				}
			}
			cur = append(cur, haproxyCondTerm{negated: neg, isAnon: true, anonTokens: inner, anonKey: haproxyNormalizedAnonKey(inner)})
			continue
		}
		cur = append(cur, haproxyCondTerm{negated: neg, aclName: tok})
	}
	if len(cur) > 0 {
		branches = append(branches, cur)
	}
	return branches
}

// haproxyTermConstEval returns (constVal, isConst) for a single condition term.
func haproxyTermConstEval(term haproxyCondTerm, sectionACLs, defaultsACLs map[string]haproxyNamedACL, canon haproxyFetchCanon, fetchState func(haproxyRateFetch) haproxyFetchConstState) (bool, bool) {
	if term.isAnon {
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true":
				return !term.negated, true
			case "always_false":
				return term.negated, true
			}
		}
		if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
			ivs := haproxyIntervalsForPreds(preds)
			st := haproxyFetchDynamic
			if fetchState != nil {
				st = fetchState(preds[0].fetch)
			}
			switch st {
			case haproxyFetchUnavailable:
				// Failed sample fetch makes the positive ACL match FALSE for every operator;
				// negation (`!` / `unless`) applies afterwards.
				return term.negated, true
			case haproxyFetchZero:
				matchesZero := haproxyIntervalsContainZero(ivs)
				return matchesZero != term.negated, true
			case haproxyFetchCondZero:
				if !haproxyIntervalsContainZero(ivs) {
					return term.negated, true
				}
				return false, false
			case haproxyFetchDynamic:
			}
			if len(ivs) == 0 {
				return term.negated, true
			}
			if haproxyIntervalsCoverAll(ivs) && (!preds[0].fetch.usesSlot || canon.slotUncondBound[preds[0].fetch.slot]) {
				return !term.negated, true
			}
		}
		return false, false
	}
	switch strings.ToUpper(term.aclName) {
	case "TRUE":
		return !term.negated, true
	case "FALSE":
		return term.negated, true
	}
	if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
		if acl.alwaysTrue {
			return !term.negated, true
		}
		if acl.alwaysFalse && !acl.hasNonRate && len(acl.ratePreds) == 0 {
			return term.negated, true
		}
		if len(acl.ratePreds) > 0 {
			byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
			byFetchGuaranteedAvail := make(map[haproxyRateFetch]bool)
			anyZeroTrue := false
			hasNonConstCondZero := false
			for _, p := range acl.ratePreds {
				st := haproxyFetchDynamic
				if fetchState != nil {
					st = fetchState(p.fetch)
				}
				switch st {
				case haproxyFetchUnavailable:
					continue
				case haproxyFetchZero:
					if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
						anyZeroTrue = true
					}
					continue
				case haproxyFetchCondZero:
					if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
						hasNonConstCondZero = true
					}
					continue
				case haproxyFetchDynamic:
				}
				var cf haproxyRateFetch
				avail := !p.fetch.usesSlot || canon.slotUncondBound[p.fetch.slot]
				if p.fetch.usesSlot && !canon.slotUncondBound[p.fetch.slot] {
					cf = haproxyRateFetch{
						usesSlot:  true,
						slot:      p.fetch.slot,
						tableName: canon.canonTable(p.fetch.tableName),
						rateType:  p.fetch.rateType,
					}
				} else {
					cf = canon.canonicalize(p.fetch)
				}
				byFetch[cf] = append(byFetch[cf], p)
				if avail {
					byFetchGuaranteedAvail[cf] = true
				}
			}
			if anyZeroTrue {
				return !term.negated, true
			}
			anyAlwaysTrue := false
			allAlwaysFalse := !hasNonConstCondZero
			for cf, fPreds := range byFetch {
				ivs := haproxyIntervalsForPreds(fPreds)
				if haproxyIntervalsCoverAll(ivs) && byFetchGuaranteedAvail[cf] {
					anyAlwaysTrue = true
				}
				if len(ivs) > 0 {
					allAlwaysFalse = false
				}
			}
			if anyAlwaysTrue {
				return !term.negated, true
			}
			if !acl.hasNonRate && allAlwaysFalse {
				return term.negated, true
			}
		}
	}
	return false, false
}

func lookupHAProxyNamedACL(name string, sectionACLs, defaultsACLs map[string]haproxyNamedACL) (haproxyNamedACL, bool) {
	if a, ok := sectionACLs[name]; ok {
		return a, true
	}
	a, ok := defaultsACLs[name]
	return a, ok
}

type haproxyRateInterval struct {
	lo int
	hi int
}

func haproxyNormalizeIntervals(in []haproxyRateInterval) []haproxyRateInterval {
	if len(in) <= 1 {
		return in
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].lo != in[j].lo {
			return in[i].lo < in[j].lo
		}
		return in[i].hi < in[j].hi
	})
	out := make([]haproxyRateInterval, 0, len(in))
	cur := in[0]
	for _, iv := range in[1:] {
		if cur.hi == math.MaxInt || iv.lo <= cur.hi+1 {
			if iv.hi > cur.hi {
				cur.hi = iv.hi
			}
			continue
		}
		out = append(out, cur)
		cur = iv
	}
	out = append(out, cur)
	return out
}

func haproxyIntersectIntervals(a, b []haproxyRateInterval) []haproxyRateInterval {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	var out []haproxyRateInterval
	for _, ia := range a {
		for _, ib := range b {
			lo := ia.lo
			if ib.lo > lo {
				lo = ib.lo
			}
			hi := ia.hi
			if ib.hi < hi {
				hi = ib.hi
			}
			if lo <= hi {
				out = append(out, haproxyRateInterval{lo: lo, hi: hi})
			}
		}
	}
	return haproxyNormalizeIntervals(out)
}

func haproxyComplementIntervals(in []haproxyRateInterval) []haproxyRateInterval {
	norm := haproxyNormalizeIntervals(in)
	if len(norm) == 0 {
		return []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
	}
	var out []haproxyRateInterval
	cur := 0
	for _, iv := range norm {
		if cur < iv.lo {
			out = append(out, haproxyRateInterval{lo: cur, hi: iv.lo - 1})
		}
		if iv.hi == math.MaxInt {
			return out
		}
		cur = iv.hi + 1
	}
	out = append(out, haproxyRateInterval{lo: cur, hi: math.MaxInt})
	return out
}

func haproxyIntervalsForPreds(preds []haproxyRatePredicate) []haproxyRateInterval {
	var out []haproxyRateInterval
	for _, p := range preds {
		switch p.op {
		case "gt":
			if p.val < 0 {
				out = append(out, haproxyRateInterval{lo: 0, hi: math.MaxInt})
			} else if p.val < math.MaxInt {
				out = append(out, haproxyRateInterval{lo: p.val + 1, hi: math.MaxInt})
			}
		case "ge":
			lo := p.val
			if lo < 0 {
				lo = 0
			}
			out = append(out, haproxyRateInterval{lo: lo, hi: math.MaxInt})
		case "lt":
			if p.val > 0 {
				out = append(out, haproxyRateInterval{lo: 0, hi: p.val - 1})
			}
		case "le":
			if p.val >= 0 {
				out = append(out, haproxyRateInterval{lo: 0, hi: p.val})
			}
		case "eq":
			if p.val >= 0 {
				out = append(out, haproxyRateInterval{lo: p.val, hi: p.val})
			}
		case "range":
			lo := p.val
			if lo < 0 {
				lo = 0
			}
			if lo <= p.hiVal {
				out = append(out, haproxyRateInterval{lo: lo, hi: p.hiVal})
			}
		case "empty":
		}
	}
	return haproxyNormalizeIntervals(out)
}

func haproxyIntervalsCoverAll(in []haproxyRateInterval) bool {
	norm := haproxyNormalizeIntervals(in)
	return len(norm) == 1 && norm[0].lo == 0 && norm[0].hi == math.MaxInt
}

func haproxyIntervalsContainZero(in []haproxyRateInterval) bool {
	for _, iv := range in {
		if iv.lo <= 0 && iv.hi >= 0 {
			return true
		}
	}
	return false
}

func haproxyIntervalsUnboundedAbove(in []haproxyRateInterval) bool {
	return len(in) > 0 && in[len(in)-1].hi == math.MaxInt
}

func haproxyCondTermAtomKey(term haproxyCondTerm) string {
	if !term.isAnon {
		return "acl:" + strings.TrimSpace(term.aclName)
	}
	if term.anonKey != "" {
		return term.anonKey
	}
	return haproxyNormalizedAnonKey(term.anonTokens)
}

// haproxyAnalyzeAndBranch checks whether a conjunction of condition terms is unsatisfiable
// (constant false, direct positive/negated atom contradiction, or empty numeric rate bound
// intersection on any canonical rate fetch) and returns the narrowed feasible rate intervals per
// canonical fetch.
func haproxyAnalyzeAndBranch(
	br []haproxyCondTerm,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) (dead bool, bounds map[haproxyRateFetch][]haproxyRateInterval) {
	seenPos := make(map[string]bool, len(br))
	seenNeg := make(map[string]bool, len(br))
	bounds = make(map[haproxyRateFetch][]haproxyRateInterval)

	applyCanonConstraint := func(f haproxyRateFetch, allowed []haproxyRateInterval) bool {
		cur, exists := bounds[f]
		if !exists {
			cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
		}
		next := haproxyIntersectIntervals(cur, allowed)
		bounds[f] = next
		return len(next) == 0
	}

	type haproxyExactStrDomain struct {
		hasCS     bool
		csAllowed map[string]struct{}
		hasCI     bool
		ciAllowed map[string]struct{}
	}
	var posMultiRateACLs []map[haproxyRateFetch][]haproxyRateInterval
	var exactDomains map[string]*haproxyExactStrDomain
	checkPosExact := func(tokens []string) bool {
		pred, ok := parseHAProxyExactStrPred(tokens)
		if !ok {
			return false
		}
		if exactDomains == nil {
			exactDomains = make(map[string]*haproxyExactStrDomain, 3)
		}
		dom := exactDomains[pred.field]
		if dom == nil {
			dom = &haproxyExactStrDomain{}
			exactDomains[pred.field] = dom
		}
		if !pred.caseInsensitive {
			if !dom.hasCS {
				dom.hasCS = true
				dom.csAllowed = make(map[string]struct{}, len(pred.patterns))
				for _, p := range pred.patterns {
					dom.csAllowed[p] = struct{}{}
				}
				return false
			}
			next := make(map[string]struct{})
			for _, p := range pred.patterns {
				if _, exists := dom.csAllowed[p]; exists {
					next[p] = struct{}{}
				}
			}
			dom.csAllowed = next
			return len(dom.csAllowed) == 0
		}
		if !dom.hasCI {
			dom.hasCI = true
			dom.ciAllowed = make(map[string]struct{}, len(pred.patterns))
			for _, p := range pred.patterns {
				dom.ciAllowed[haproxyFoldStrKey(p)] = struct{}{}
			}
			return false
		}
		next := make(map[string]struct{})
		for _, p := range pred.patterns {
			k := haproxyFoldStrKey(p)
			if _, exists := dom.ciAllowed[k]; exists {
				next[k] = struct{}{}
			}
		}
		dom.ciAllowed = next
		return len(dom.ciAllowed) == 0
	}

	for _, term := range br {
		if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
			if !val {
				return true, bounds
			}
			continue
		}
		key := haproxyCondTermAtomKey(term)
		if key != "" {
			if term.negated {
				if seenPos[key] {
					return true, bounds
				}
				if seenNeg[key] {
					continue
				}
				seenNeg[key] = true
			} else {
				if seenNeg[key] {
					return true, bounds
				}
				if seenPos[key] {
					continue
				}
				seenPos[key] = true
			}
		}

		if term.isAnon {
			if !term.negated && checkPosExact(term.anonTokens) {
				return true, bounds
			}
			if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
				allowed := haproxyIntervalsForPreds(preds)
				if term.negated {
					allowed = haproxyComplementIntervals(allowed)
				}
				// An unbound conditionally bound slot fails its sample fetch (positive match
				// FALSE, negated match TRUE). Thus positive terms require the slot to be bound
				// and match `allowed`, whereas negated terms can pass while unbound without
				// constraining the underlying table counter.
				if !preds[0].fetch.usesSlot || canon.slotUncondBound[preds[0].fetch.slot] || !term.negated {
					if applyCanonConstraint(canon.canonicalize(preds[0].fetch), allowed) {
						return true, bounds
					}
				}
			}
			continue
		}

		if !term.negated {
			if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
				if checkPosExact(bToks) {
					return true, bounds
				}
			} else if acl, okACL := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); okACL && len(acl.nonRateKeys) == 1 && !acl.nonRateCapped && len(acl.ratePreds) == 0 && !acl.alwaysTrue {
				if checkPosExact(acl.nonRateKeys[0].tokens) {
					return true, bounds
				}
			}
		}
		acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
		if !ok || len(acl.ratePreds) == 0 {
			continue
		}
		if term.negated {
			// Negated named ACL requires EVERY OR-line of the ACL to be false.
			// Conditionally bound slot lines already fail (evaluate FALSE) when unbound,
			// so only guaranteed-available fetches constrain the underlying counter.
			uncondByFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
			for _, p := range acl.ratePreds {
				if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
					continue
				}
				if p.fetch.usesSlot && !canon.slotUncondBound[p.fetch.slot] {
					continue
				}
				cf := canon.canonicalize(p.fetch)
				uncondByFetch[cf] = append(uncondByFetch[cf], p)
			}
			for cf, fPreds := range uncondByFetch {
				if ivs := haproxyIntervalsForPreds(fPreds); len(ivs) > 0 {
					if applyCanonConstraint(cf, haproxyComplementIntervals(ivs)) {
						return true, bounds
					}
				}
			}
			continue
		}
		byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
		hasCondZeroSat := false
		for _, p := range acl.ratePreds {
			st := haproxyFetchDynamic
			if fetchState != nil {
				st = fetchState(p.fetch)
			}
			if st == haproxyFetchUnavailable || st == haproxyFetchZero {
				continue
			}
			if st == haproxyFetchCondZero {
				if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
					hasCondZeroSat = true
				}
				continue
			}
			cf := canon.canonicalize(p.fetch)
			byFetch[cf] = append(byFetch[cf], p)
		}
		if hasCondZeroSat {
			continue
		}
		nonEmptyByFetch := make(map[haproxyRateFetch][]haproxyRateInterval, len(byFetch))
		for cf, fPreds := range byFetch {
			if ivs := haproxyIntervalsForPreds(fPreds); len(ivs) > 0 {
				nonEmptyByFetch[cf] = ivs
			}
		}
		switch {
		case !acl.hasNonRate && len(nonEmptyByFetch) == 1:
			for cf, ivs := range nonEmptyByFetch {
				if applyCanonConstraint(cf, ivs) {
					return true, bounds
				}
			}
		default:
			if !acl.hasNonRate && len(nonEmptyByFetch) > 1 {
				posMultiRateACLs = append(posMultiRateACLs, nonEmptyByFetch)
			}
		}
	}
	for _, dom := range exactDomains {
		if dom.hasCS && dom.hasCI {
			matched := false
			for s := range dom.csAllowed {
				if _, ok := dom.ciAllowed[haproxyFoldStrKey(s)]; ok {
					matched = true
					break
				}
			}
			if !matched {
				return true, bounds
			}
		}
	}
	// Verify every positive pure-rate multi-fetch named ACL still has at least one OR-clause
	// compatible with the branch's narrowed bounds.
	for _, m := range posMultiRateACLs {
		anySatisfiable := false
		for cf, ivs := range m {
			cur, exists := bounds[cf]
			if !exists {
				cur = []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
			}
			if len(haproxyIntersectIntervals(cur, ivs)) > 0 {
				anySatisfiable = true
				break
			}
		}
		if !anySatisfiable {
			return true, bounds
		}
	}
	return false, bounds
}

// haproxyBranchGuaranteedIntervals returns, for each canonical rate fetch `cf`, the intervals I
// such that whenever `cf` is in I, the AND-branch `br` is guaranteed to evaluate true regardless
// of other fetches and non-rate predicates.
func haproxyBranchGuaranteedIntervals(
	br []haproxyCondTerm,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) map[haproxyRateFetch][]haproxyRateInterval {
	candidates := make(map[haproxyRateFetch]bool)
	for _, term := range br {
		if _, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
			continue
		}
		if term.isAnon {
			if preds, ok := parseHAProxyRatePredicates(term.anonTokens); ok && len(preds) > 0 {
				if fetchState == nil || fetchState(preds[0].fetch) == haproxyFetchDynamic {
					candidates[canon.canonicalize(preds[0].fetch)] = true
				}
			}
			continue
		}
		if acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs); ok {
			for _, p := range acl.ratePreds {
				if fetchState != nil && fetchState(p.fetch) != haproxyFetchDynamic {
					continue
				}
				candidates[canon.canonicalize(p.fetch)] = true
			}
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	out := make(map[haproxyRateFetch][]haproxyRateInterval)
	for cf := range candidates {
		allowed := []haproxyRateInterval{{lo: 0, hi: math.MaxInt}}
		guaranteed := true
		for _, term := range br {
			if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
				if !val {
					guaranteed = false
					break
				}
				continue
			}
			if term.isAnon {
				preds, ok := parseHAProxyRatePredicates(term.anonTokens)
				if !ok || len(preds) == 0 || canon.canonicalize(preds[0].fetch) != cf {
					guaranteed = false
					break
				}
				if preds[0].fetch.usesSlot && !canon.slotUncondBound[preds[0].fetch.slot] && !term.negated {
					// A positive predicate on a conditionally bound slot evaluates FALSE when
					// unbound, so no counter value can guarantee the branch fires.
					guaranteed = false
					break
				}
				ivs := haproxyIntervalsForPreds(preds)
				if term.negated {
					ivs = haproxyComplementIntervals(ivs)
				}
				allowed = haproxyIntersectIntervals(allowed, ivs)
			} else {
				acl, ok := lookupHAProxyNamedACL(term.aclName, sectionACLs, defaultsACLs)
				if !ok || len(acl.ratePreds) == 0 {
					guaranteed = false
					break
				}
				byFetch := make(map[haproxyRateFetch][]haproxyRatePredicate)
				hasCondZeroSat := false
				for _, p := range acl.ratePreds {
					st := haproxyFetchDynamic
					if fetchState != nil {
						st = fetchState(p.fetch)
					}
					if st == haproxyFetchUnavailable || st == haproxyFetchZero {
						continue
					}
					if st == haproxyFetchCondZero {
						if haproxyIntervalsContainZero(haproxyIntervalsForPreds([]haproxyRatePredicate{p})) {
							hasCondZeroSat = true
						}
						continue
					}
					isCondSlot := p.fetch.usesSlot && !canon.slotUncondBound[p.fetch.slot]
					if !term.negated && isCondSlot {
						// Positive line on a conditionally bound slot fails when unbound.
						continue
					}
					pcf := canon.canonicalize(p.fetch)
					byFetch[pcf] = append(byFetch[pcf], p)
				}
				if !term.negated {
					// Positive named ACL ORs all its lines: matching `cf`'s rate predicates
					// guarantees the ACL is true regardless of `acl.hasNonRate` or other fetches.
					fPreds, hasCF := byFetch[cf]
					if !hasCF {
						guaranteed = false
						break
					}
					allowed = haproxyIntersectIntervals(allowed, haproxyIntervalsForPreds(fPreds))
				} else {
					// Negated named ACL ANDs the negation of every line: guaranteed from `cf` alone
					// only when there are no non-rate lines, no conditional-zero line that can fire
					// when bound, and no other fetch has a satisfiable line.
					if acl.hasNonRate || hasCondZeroSat {
						guaranteed = false
						break
					}
					nonEmpty := make(map[haproxyRateFetch][]haproxyRateInterval, len(byFetch))
					for pcf, fPreds := range byFetch {
						if ivs := haproxyIntervalsForPreds(fPreds); len(ivs) > 0 {
							nonEmpty[pcf] = ivs
						}
					}
					fIvs, hasCF := nonEmpty[cf]
					if !hasCF || len(nonEmpty) != 1 {
						guaranteed = false
						break
					}
					allowed = haproxyIntersectIntervals(allowed, haproxyComplementIntervals(fIvs))
				}
			}
			if len(allowed) == 0 {
				guaranteed = false
				break
			}
		}
		if guaranteed && len(allowed) > 0 {
			out[cf] = haproxyNormalizeIntervals(append(out[cf], allowed...))
		}
	}
	return out
}

// haproxyBranchesAreTautology detects whether a disjunction of AND-branches is always true
// via single always-true branch, propositional tautology (e.g. `A || !A`), or full `[0, +inf)`
// interval union across pure-rate branches on the same canonical fetch (e.g. `le 100 || gt 100`).
func haproxyBranchesAreTautology(
	branches [][]haproxyCondTerm,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(branches) == 0 {
		return false
	}
	type lit struct {
		atomIdx int
		negated bool
	}
	atomIdxMap := make(map[string]int)
	var liveClauses [][]lit
	singlePos := make(map[string]bool)
	singleNeg := make(map[string]bool)
	unionByFetch := make(map[haproxyRateFetch][]haproxyRateInterval)

	for _, br := range branches {
		if len(br) == 0 {
			continue
		}
		dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
		if dead {
			continue
		}
		var nonConst []haproxyCondTerm
		for _, term := range br {
			if val, isConst := haproxyTermConstEval(term, sectionACLs, defaultsACLs, canon, fetchState); isConst {
				if val {
					continue
				}
			}
			nonConst = append(nonConst, term)
		}
		if len(nonConst) == 0 {
			return true
		}
		for cf, ivs := range haproxyBranchGuaranteedIntervals(br, sectionACLs, defaultsACLs, canon, fetchState) {
			unionByFetch[cf] = append(unionByFetch[cf], ivs...)
		}
		if len(nonConst) == 1 {
			k := haproxyCondTermAtomKey(nonConst[0])
			if k != "" {
				if nonConst[0].negated {
					if singlePos[k] {
						return true
					}
					singleNeg[k] = true
				} else {
					if singleNeg[k] {
						return true
					}
					singlePos[k] = true
				}
			}
		}
		clause := make([]lit, 0, len(nonConst))
		validClause := true
		for _, term := range nonConst {
			k := haproxyCondTermAtomKey(term)
			if k == "" {
				validClause = false
				break
			}
			idx, exists := atomIdxMap[k]
			if !exists {
				idx = len(atomIdxMap)
				atomIdxMap[k] = idx
			}
			clause = append(clause, lit{atomIdx: idx, negated: term.negated})
		}
		if validClause {
			liveClauses = append(liveClauses, clause)
		}
	}

	for _, ivs := range unionByFetch {
		if haproxyIntervalsCoverAll(ivs) {
			return true
		}
	}

	// Propositional tautology check for small atom counts (sound: true under every valuation).
	numAtoms := len(atomIdxMap)
	if numAtoms > 0 && numAtoms <= 8 && len(liveClauses) > 1 {
		limit := 1 << numAtoms
		allSat := true
		for mask := 0; mask < limit; mask++ {
			anyClauseTrue := false
			for _, cl := range liveClauses {
				clauseTrue := true
				for _, l := range cl {
					bit := (mask>>l.atomIdx)&1 == 1
					if l.negated {
						bit = !bit
					}
					if !bit {
						clauseTrue = false
						break
					}
				}
				if clauseTrue {
					anyClauseTrue = true
					break
				}
			}
			if !anyClauseTrue {
				allSat = false
				break
			}
		}
		if allSat {
			return true
		}
	}
	return false
}

// haproxyAllowRuleMatchedIntervals returns the rate intervals per canonical fetch for which
// an `allow`/`accept` rule is guaranteed to fire regardless of non-rate predicates.
func haproxyAllowRuleMatchedIntervals(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) map[haproxyRateFetch][]haproxyRateInterval {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond || len(condTokens) == 0 {
		return nil
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return nil
	}
	out := make(map[haproxyRateFetch][]haproxyRateInterval)
	if polarity == "if" {
		for _, br := range branches {
			if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
				continue
			}
			for cf, ivs := range haproxyBranchGuaranteedIntervals(br, sectionACLs, defaultsACLs, canon, fetchState) {
				out[cf] = haproxyNormalizeIntervals(append(out[cf], ivs...))
			}
		}
		return out
	}
	// polarity == "unless": rule fires when EVERY non-dead branch is false. If every non-dead
	// branch constrains canonical fetch `cf` to `I_i`, then whenever `cf` is in
	// `complement(union_i I_i)`, every branch is guaranteed false and the rule fires.
	var liveBounds []map[haproxyRateFetch][]haproxyRateInterval
	for _, br := range branches {
		dead, bounds := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
		if dead {
			continue
		}
		liveBounds = append(liveBounds, bounds)
	}
	if len(liveBounds) == 0 {
		return nil
	}
	for cf := range liveBounds[0] {
		allConstrain := true
		var unionIvs []haproxyRateInterval
		for _, b := range liveBounds {
			ivs, ok := b[cf]
			if !ok {
				allConstrain = false
				break
			}
			unionIvs = append(unionIvs, ivs...)
		}
		if allConstrain {
			if comp := haproxyComplementIntervals(unionIvs); len(comp) > 0 {
				out[cf] = comp
			}
		}
	}
	return out
}

func haproxyConditionIsAlwaysFalse(
	polarity string,
	condTokens []string,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return true
	}
	if polarity == "if" {
		for _, br := range branches {
			if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); !dead {
				return false
			}
		}
		return true
	}
	// polarity == "unless": rule never runs if `<cond>` is a tautology.
	return haproxyBranchesAreTautology(branches, sectionACLs, defaultsACLs, canon, fetchState)
}

func haproxyConditionIsUnconditionallyTrue(
	polarity string,
	condTokens []string,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(condTokens) == 0 {
		return false
	}
	if polarity == "unless" {
		// `unless <cond>` is unconditionally true iff `<cond>` is always false.
		return haproxyConditionIsAlwaysFalse("if", condTokens, sectionACLs, defaultsACLs, canon, fetchState)
	}
	// `if <cond>` is unconditionally true iff `<cond>` is a tautology.
	branches := parseHAProxyCondBranches(condTokens)
	return haproxyBranchesAreTautology(branches, sectionACLs, defaultsACLs, canon, fetchState)
}

func haproxyActionIsUnconditionallyTrue(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond {
		return true
	}
	return haproxyConditionIsUnconditionallyTrue(polarity, condTokens, sectionACLs, defaultsACLs, canon, fetchState)
}

func haproxyConditionIsShadowed(
	polarity string,
	condTokens []string,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	if len(phaseAllowedRates) == 0 {
		return false
	}
	branches := parseHAProxyCondBranches(condTokens)
	if len(branches) == 0 {
		return true
	}
	subtractAllowed := func(cf haproxyRateFetch, ivs []haproxyRateInterval) []haproxyRateInterval {
		if allowed, hasAllow := phaseAllowedRates[cf]; hasAllow && len(allowed) > 0 {
			return haproxyIntersectIntervals(ivs, haproxyComplementIntervals(allowed))
		}
		return ivs
	}
	if polarity == "if" {
		for _, br := range branches {
			dead, bounds := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState)
			if dead {
				continue
			}
			branchShadowed := false
			for cf, ivs := range bounds {
				if len(subtractAllowed(cf, ivs)) == 0 {
					branchShadowed = true
					break
				}
			}
			if branchShadowed {
				continue
			}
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
			if !branchShadowed {
				return false
			}
		}
		return true
	}
	// polarity == "unless": rule executes only when every branch is false. If for some
	// canonical fetch `cf` the union of earlier `phaseAllowedRates[cf]` and the intervals
	// where some branch is guaranteed true covers `[0, +inf)`, no request can reach and trigger it.
	guaranteedByFetch := make(map[haproxyRateFetch][]haproxyRateInterval)
	for _, br := range branches {
		if dead, _ := haproxyAnalyzeAndBranch(br, sectionACLs, defaultsACLs, canon, fetchState); dead {
			continue
		}
		for cf, ivs := range haproxyBranchGuaranteedIntervals(br, sectionACLs, defaultsACLs, canon, fetchState) {
			guaranteedByFetch[cf] = haproxyNormalizeIntervals(append(guaranteedByFetch[cf], ivs...))
		}
	}
	for cf, allowed := range phaseAllowedRates {
		if len(allowed) == 0 {
			continue
		}
		if gIvs, ok := guaranteedByFetch[cf]; ok && len(gIvs) > 0 {
			combined := make([]haproxyRateInterval, 0, len(allowed)+len(gIvs))
			combined = append(combined, allowed...)
			combined = append(combined, gIvs...)
			if haproxyIntervalsCoverAll(combined) {
				return true
			}
		}
	}
	return false
}

func haproxyActionCondIsReachable(
	rest []haproxyTok,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	canon haproxyFetchCanon,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
) bool {
	polarity, condTokens, hasCond := findHAProxyActionCondition(rest)
	if !hasCond {
		return true
	}
	if haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, canon, fetchState) {
		return false
	}
	return !haproxyConditionIsShadowed(polarity, condTokens, sectionACLs, defaultsACLs, canon, phaseAllowedRates, fetchState)
}

const (
	haproxyMaxSATVars            = 4096
	haproxyMaxSATClauses         = 16384
	haproxyMaxSATSteps           = 4096
	haproxyMaxSATLiteralScans    = 262144
	haproxyMaxSATPrepWork        = 65536
	haproxyMaxSectionSATPrepWork = 262144
	haproxyMaxIntervalsPerFetch  = 64
)
