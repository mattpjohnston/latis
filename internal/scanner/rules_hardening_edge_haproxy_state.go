package scanner

import (
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

// --- HAProxy Pillar 1: WAF & Rate-Limiting ---

type haproxyTok struct {
	text string
}

type haproxySectionBlock struct {
	Kind        string
	Name        string
	Line        int
	Entries     []haproxyEntry
	EntryTokens [][]haproxyTok
}

type haproxyTrackEvent struct {
	slot      int
	tableName string // canonical: "" for current section
	trackKey  string // canonicalized track key
	rates     map[string]bool
}

type haproxyTableKey struct {
	tableName string
	trackKey  string
}

const (
	haproxyDomPath uint8 = 1 << iota
	haproxyDomQuery
	haproxyDomMethod
	haproxyDomHdr
	haproxyDomVar
	haproxyDomSrc
	haproxyDomDst
	haproxyDomGlobal
)

const (
	haproxyMaxCondWriteDepth         = 8
	haproxyMaxMutationEntries        = 16384
	haproxyMaxSectionMutationEntries = 65536
	haproxyMaxKnownHdrLines          = 8
)

type haproxyStickTableKeySpec struct {
	keyType string
	keyLen  int
}

func parseHAProxyStickTableKeySpec(args []string) haproxyStickTableKeySpec {
	var spec haproxyStickTableKeySpec
	for i := 0; i < len(args); i++ {
		tok := strings.ToLower(strings.TrimSpace(args[i]))
		switch tok {
		case "type":
			if i+1 < len(args) {
				i++
				spec.keyType = strings.ToLower(strings.TrimSpace(args[i]))
			}
		case "len":
			if i+1 < len(args) {
				i++
				if n, err := strconv.Atoi(strings.TrimSpace(args[i])); err == nil && n > 0 {
					spec.keyLen = n
				}
			}
		}
	}
	if (spec.keyType == "string" || spec.keyType == "binary") && spec.keyLen <= 0 {
		spec.keyLen = 32
	}
	return spec
}

func haproxySectionHasFilterDirective(blk haproxySectionBlock) bool {
	for _, e := range blk.Entries {
		if e.Directive == "filter" {
			return true
		}
	}
	return false
}

func isHAProxyTxnLocalVar(varName string) bool {
	return strings.HasPrefix(varName, "txn.") || strings.HasPrefix(varName, "req.") || strings.HasPrefix(varName, "res.")
}

func haproxySplitHeaderValues(line string) []string {
	// Match HAProxy header value splitting: commas outside double-quoted strings
	// separate occurrences, preserving empty items (e.g. "a," -> ["a", ""], "a,,b" -> ["a", "", "b"]).
	var out []string
	inQuotes := false
	escaped := false
	start := 0
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuotes = false
			}
			continue
		}
		switch c {
		case '"':
			inQuotes = true
		case ',':
			out = append(out, strings.Trim(line[start:i], " \t"))
			start = i + 1
		}
	}
	// HAProxy's http_find_hdr_value_end returns end-of-line on an unterminated quote,
	// preserving all previously split occurrences before the trailing segment.
	out = append(out, strings.Trim(line[start:], " \t"))
	return out
}

func haproxyHeaderCommaCount(line string) (int, bool) {
	return len(haproxySplitHeaderValues(line)), true
}

func haproxyLastHeaderCommaItem(line string) string {
	vals := haproxySplitHeaderValues(line)
	return vals[len(vals)-1]
}

func applyHAProxyAddHeader(prev haproxyKnownVal, hasPrev, isLit bool, litVal string) haproxyKnownVal {
	if !hasPrev {
		prev = haproxyKnownVal{}
	}
	if prev.deleted {
		if isLit {
			return haproxyKnownVal{hasVal: true, val: litVal}
		}
		return haproxyKnownVal{dynSingleLine: true}
	}
	prevHasExactLC := prev.hasExactLineCount()
	prevExactLC := prev.exactLineCount()
	prevHasExactVC := prev.hasExactValCount()
	prevExactVC := prev.exactValCount()
	litVC, litVCOK := 0, false
	if isLit {
		litVC, litVCOK = haproxyHeaderCommaCount(litVal)
	}
	if isLit && prev.hasExactLines() && len(prev.exactLines()) < haproxyMaxKnownHdrLines {
		prevLines := prev.exactLines()
		nextLines := make([]string, len(prevLines)+1)
		copy(nextLines, prevLines)
		nextLines[len(prevLines)] = litVal
		appended := nextLines
		if len(appended) > haproxyMaxKnownHdrLines {
			appended = appended[:haproxyMaxKnownHdrLines]
		}
		return haproxyKnownVal{
			hasVal: len(nextLines) == 1,
			val:    litVal,
			hdr: &haproxyKnownHdr{
				hasExactLines:     true,
				exactLines:        nextLines,
				appendedLines:     appended,
				hasLastLine:       true,
				lastLine:          litVal,
				minLineCount:      len(nextLines),
				minValCount:       prev.minValCount() + litVC,
				hasExactLineCount: true,
				exactLineCount:    len(nextLines),
				hasExactValCount:  prevHasExactVC && litVCOK,
				exactValCount:     prevExactVC + litVC,
			},
		}
	}
	var appended []string
	if prevApp := prev.appendedLines(); len(prevApp) > 0 {
		appended = make([]string, len(prevApp))
		copy(appended, prevApp)
	}
	if isLit && len(appended) < haproxyMaxKnownHdrLines {
		appended = append(appended, litVal)
	}
	minLines := max(prev.minLineCount(), 0) + 1
	minVals := max(prev.minValCount(), 0)
	if isLit {
		minVals += litVC
	} else {
		minVals++
	}
	prevAllExact := !hasPrev || prev.deleted || prev.hasExactLines() || (prev.hdr != nil && prev.hdr.allAddsExactVal)
	return haproxyKnownVal{
		hdr: &haproxyKnownHdr{
			appendedLines:     appended,
			hasLastLine:       isLit,
			lastLine:          litVal,
			minLineCount:      minLines,
			minValCount:       minVals,
			hasExactLineCount: prevHasExactLC,
			exactLineCount:    prevExactLC + 1,
			hasExactValCount:  prevHasExactVC && litVCOK,
			exactValCount:     prevExactVC + litVC,
			allAddsExactVal:   prevAllExact && isLit && litVCOK,
		},
	}
}

type haproxyFetchConstState uint8

const (
	haproxyFetchDynamic haproxyFetchConstState = iota
	haproxyFetchUnavailable
	haproxyFetchZero
	haproxyFetchCondZero
)

type haproxyKnownHdr struct {
	hasExactLines     bool
	exactLines        []string
	appendedLines     []string
	hasLastLine       bool
	lastLine          string
	minLineCount      int
	minValCount       int
	hasExactLineCount bool
	exactLineCount    int
	hasExactValCount  bool
	exactValCount     int
	allAddsExactVal   bool
}

type haproxySampleType uint8

const (
	haproxySampleUnknown haproxySampleType = iota
	haproxySampleStr
	haproxySampleInt
	haproxySampleBool
	haproxySampleNonIntScalar
	haproxySampleIP
)

func (st haproxySampleType) isNonEmptyScalar() bool {
	return st == haproxySampleInt || st == haproxySampleBool || st == haproxySampleNonIntScalar || st == haproxySampleIP
}

func (st haproxySampleType) isNonInt() bool {
	return st == haproxySampleStr || st == haproxySampleBool || st == haproxySampleNonIntScalar || st == haproxySampleIP
}

func (st haproxySampleType) hasStrDomain() bool {
	return st == haproxySampleInt || st == haproxySampleBool || st == haproxySampleIP
}

type haproxyKnownVal struct {
	deleted       bool
	hasVal        bool
	dynSingleLine bool
	dynPresent    bool
	existsUnset   bool
	sampleType    haproxySampleType
	val           string
	hdr           *haproxyKnownHdr
}

func (kv haproxyKnownVal) hasExactLines() bool {
	return kv.deleted || kv.hasVal || (kv.hdr != nil && kv.hdr.hasExactLines)
}

func (kv haproxyKnownVal) hasExactLineCount() bool {
	return kv.deleted || kv.hasVal || kv.dynSingleLine || (kv.hdr != nil && kv.hdr.hasExactLineCount)
}

func (kv haproxyKnownVal) exactLineCount() int {
	if kv.deleted {
		return 0
	}
	if kv.hdr != nil && kv.hdr.hasExactLineCount {
		return kv.hdr.exactLineCount
	}
	if kv.hasVal || kv.dynSingleLine {
		return 1
	}
	return 0
}

func (kv haproxyKnownVal) hasExactValCount() bool {
	if kv.deleted {
		return true
	}
	if kv.hdr != nil {
		return kv.hdr.hasExactValCount
	}
	if kv.hasVal {
		_, ok := haproxyHeaderCommaCount(kv.val)
		return ok
	}
	return false
}

func (kv haproxyKnownVal) exactValCount() int {
	if kv.deleted {
		return 0
	}
	if kv.hdr != nil && kv.hdr.hasExactValCount {
		return kv.hdr.exactValCount
	}
	if kv.hasVal {
		c, _ := haproxyHeaderCommaCount(kv.val)
		return c
	}
	return 0
}

func (kv haproxyKnownVal) exactLines() []string {
	if kv.hdr != nil && kv.hdr.hasExactLines {
		return kv.hdr.exactLines
	}
	if kv.hasVal {
		return []string{kv.val}
	}
	return nil
}

func (kv haproxyKnownVal) appendedLines() []string {
	if kv.hdr == nil {
		return nil
	}
	return kv.hdr.appendedLines
}

func (kv haproxyKnownVal) hasLastLine() bool {
	return kv.hasVal || (kv.hdr != nil && kv.hdr.hasLastLine)
}

func (kv haproxyKnownVal) lastLine() string {
	if kv.hdr != nil && kv.hdr.hasLastLine {
		return kv.hdr.lastLine
	}
	if kv.hasVal {
		return kv.val
	}
	return ""
}

func (kv haproxyKnownVal) minLineCount() int {
	if kv.hdr != nil {
		return kv.hdr.minLineCount
	}
	if kv.hasVal || kv.dynSingleLine {
		return 1
	}
	return 0
}

func (kv haproxyKnownVal) minValCount() int {
	if kv.hdr != nil {
		return kv.hdr.minValCount
	}
	if kv.hasVal {
		c, _ := haproxyHeaderCommaCount(kv.val)
		return c
	}
	if kv.dynSingleLine {
		return 1
	}
	return 0
}

func (kv haproxyKnownVal) isHdrPresent() bool {
	return kv.hasVal || kv.dynSingleLine || (kv.hdr != nil && (kv.hdr.minLineCount > 0 || kv.hdr.hasLastLine || len(kv.hdr.appendedLines) > 0))
}

type haproxyFieldHistoryEntry struct {
	pos           int
	epoch         int
	hasKnown      bool
	known         haproxyKnownVal
	cond          *haproxyCondWrite
	condExhausted bool
}

type haproxyFieldHistoryStore struct {
	parent        *haproxyFieldHistoryStore
	parentPos     int
	nextPos       int
	writes        int
	sectionWrites *int
	hdrByField    map[string][]haproxyFieldHistoryEntry
	varByField    map[string][]haproxyFieldHistoryEntry
}

type haproxyVarCondFlags uint8

const (
	haproxyVarCondIfExists haproxyVarCondFlags = 1 << iota
	haproxyVarCondIfNotExists
	haproxyVarCondIfSet
	haproxyVarCondIfNotSet
	haproxyVarCondIfEmpty
	haproxyVarCondIfNotEmpty
	haproxyVarCondIntCmp
	haproxyVarCondUnknown
)

type haproxyCondWrite struct {
	id                int
	depth             int
	prev              *haproxyCondWrite
	prevEpochs        haproxyMutationEpochs
	prevBinds         haproxySlotBindSnap
	ctx               *haproxyEvalContext
	fetchState        func(haproxyRateFetch) haproxyFetchConstState
	zeroCanonFetch    func(haproxyRateFetch) bool
	polarity          string
	condTokens        []string
	isLiteral         bool
	deleted           bool
	added             bool
	uncondAdd         bool
	sampleAlwaysAvail bool
	varCondFlags      haproxyVarCondFlags
	sampleType        haproxySampleType
	varName           string
	sampleSrcKey      string
	literalVal        string
	epoch             int
}

type haproxyMutationAction struct {
	dom               uint8
	condRest          []haproxyTok
	hdrName           string
	varName           string
	varCondFlags      haproxyVarCondFlags
	sampleType        haproxySampleType
	sampleAlwaysAvail bool
	sampleSrcKey      string
	setsPath          bool
	setsMethod        bool
	setsHdr           bool
	delsHdr           bool
	addsHdr           bool
	setsVar           bool
	delsVar           bool
	isLiteral         bool
	literalVal        string
	hasQueryPrefix    bool
	queryPrefix       string
}

type haproxyMutationEpochs struct {
	path   int
	query  int
	method int
	hdrAll int
	hdrAny int
	varAll int
	varAny int
	src    int
	dst    int
	global int

	hasKnownPath        bool
	knownPath           string
	hasQueryPrefix      bool
	queryPrefix         string
	queryPrefixLower    string
	hasKnownMethod      bool
	knownMethod         string
	pathCond            *haproxyCondWrite
	methodCond          *haproxyCondWrite
	pathCondExhausted   bool
	methodCondExhausted bool
	anyHdrCondExhausted bool
	anyVarCondExhausted bool

	// Shared append-only per-field history store; snapshotting copies only the
	// store pointer and monotonic positions in O(1) with zero heap allocations.
	store                  *haproxyFieldHistoryStore
	sectionWrites          *int
	histPos                int
	hdrClearPos            int
	varClearPos            int
	mutExhausted           bool
	txnVarsInitiallyAbsent bool
}

func newHAProxyMutationEpochs(sectionWrites *int) haproxyMutationEpochs {
	return haproxyMutationEpochs{sectionWrites: sectionWrites}
}

func (e *haproxyMutationEpochs) ensureStore() *haproxyFieldHistoryStore {
	if e.store == nil {
		e.store = &haproxyFieldHistoryStore{sectionWrites: e.sectionWrites}
	}
	return e.store
}

func (e haproxyMutationEpochs) fork() haproxyMutationEpochs {
	if e.store == nil {
		return e
	}
	child := &haproxyFieldHistoryStore{
		parent:        e.store,
		parentPos:     e.histPos,
		nextPos:       e.histPos,
		writes:        e.store.writes,
		sectionWrites: e.sectionWrites,
	}
	e.store = child
	return e
}

func lookupHAProxyFieldHistory(store *haproxyFieldHistoryStore, isVar bool, name string, pos int) (haproxyFieldHistoryEntry, bool) {
	for s := store; s != nil; s = s.parent {
		if pos <= 0 {
			return haproxyFieldHistoryEntry{}, false
		}
		var m map[string][]haproxyFieldHistoryEntry
		if isVar {
			m = s.varByField
		} else {
			m = s.hdrByField
		}
		if m != nil {
			if list := m[name]; len(list) > 0 {
				last := list[len(list)-1]
				if last.pos <= pos {
					return last, true
				}
				idx := sort.Search(len(list), func(i int) bool {
					return list[i].pos > pos
				})
				if idx > 0 {
					return list[idx-1], true
				}
			}
		}
		if s.parent != nil && pos > s.parentPos {
			pos = s.parentPos
		}
	}
	return haproxyFieldHistoryEntry{}, false
}

func (e haproxyMutationEpochs) hdrEpoch(name string) int {
	if e.store == nil || name == "" {
		return 0
	}
	if ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos); ok {
		return ent.epoch
	}
	return 0
}

func (e haproxyMutationEpochs) varEpoch(name string) int {
	if e.store == nil || name == "" {
		return 0
	}
	if ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos); ok {
		return ent.epoch
	}
	return 0
}

func (e haproxyMutationEpochs) knownHdr(name string) (haproxyKnownVal, bool) {
	if e.store == nil || name == "" {
		return haproxyKnownVal{}, false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos)
	if !ok || ent.pos <= e.hdrClearPos || !ent.hasKnown {
		return haproxyKnownVal{}, false
	}
	return ent.known, true
}

func (e haproxyMutationEpochs) knownVar(name string) (haproxyKnownVal, bool) {
	if e.store == nil || name == "" {
		return haproxyKnownVal{}, false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos)
	if !ok || ent.pos <= e.varClearPos || !ent.hasKnown {
		return haproxyKnownVal{}, false
	}
	return ent.known, true
}

func (e haproxyMutationEpochs) hdrCond(name string) *haproxyCondWrite {
	if e.store == nil || name == "" {
		return nil
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos)
	if !ok || ent.pos <= e.hdrClearPos {
		return nil
	}
	return ent.cond
}

func (e haproxyMutationEpochs) varCond(name string) *haproxyCondWrite {
	if e.store == nil || name == "" {
		return nil
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos)
	if !ok || ent.pos <= e.varClearPos {
		return nil
	}
	return ent.cond
}

func (e haproxyMutationEpochs) hdrCondExhausted(name string) bool {
	if e.store == nil || name == "" {
		return false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, false, name, e.histPos)
	if !ok {
		return false
	}
	return ent.condExhausted
}

func (e haproxyMutationEpochs) varCondExhausted(name string) bool {
	if e.store == nil || name == "" {
		return false
	}
	ent, ok := lookupHAProxyFieldHistory(e.store, true, name, e.histPos)
	if !ok {
		return false
	}
	return ent.condExhausted
}

func (e haproxyMutationEpochs) fieldCondExhausted(ff haproxyFetchField) bool {
	if e.mutExhausted {
		return true
	}
	if ff.dom&haproxyDomPath != 0 && e.pathCondExhausted {
		return true
	}
	if ff.dom&haproxyDomMethod != 0 && e.methodCondExhausted {
		return true
	}
	if ff.dom&haproxyDomHdr != 0 {
		if ff.hdrName != "" {
			if e.hdrCondExhausted(ff.hdrName) {
				return true
			}
		} else if e.anyHdrCondExhausted {
			return true
		}
	}
	if ff.dom&haproxyDomVar != 0 {
		if ff.varName != "" {
			if e.varCondExhausted(ff.varName) {
				return true
			}
		} else if e.anyVarCondExhausted {
			return true
		}
	}
	return false
}

func (e haproxyMutationEpochs) isUninitTxnVar(varName string) bool {
	return e.txnVarsInitiallyAbsent &&
		isHAProxyTxnLocalVar(varName) &&
		e.global == 0 &&
		e.varAll == 0 &&
		e.varEpoch(varName) == 0 &&
		e.varCond(varName) == nil &&
		!e.varCondExhausted(varName)
}

func (e haproxyMutationEpochs) fieldIsPureSymbolic(ff haproxyFetchField) bool {
	if e.mutExhausted || e.fieldCondExhausted(ff) {
		return false
	}
	if ff.dom&haproxyDomPath != 0 && (e.hasKnownPath || e.pathCond != nil) {
		return false
	}
	if ff.dom&haproxyDomQuery != 0 && e.hasQueryPrefix {
		return false
	}
	if ff.dom&haproxyDomMethod != 0 && (e.hasKnownMethod || e.methodCond != nil) {
		return false
	}
	if ff.dom&haproxyDomHdr != 0 {
		if ff.hdrName != "" {
			if e.hdrCond(ff.hdrName) != nil {
				return false
			}
			if _, ok := e.knownHdr(ff.hdrName); ok {
				return false
			}
		} else if e.store != nil {
			return false
		}
	}
	if ff.dom&haproxyDomVar != 0 {
		if ff.varName != "" {
			if e.varCond(ff.varName) != nil {
				return false
			}
			if _, ok := e.knownVar(ff.varName); ok {
				return false
			}
			if e.isUninitTxnVar(ff.varName) {
				return false
			}
		} else if e.store != nil {
			return false
		}
	}
	return true
}

func (e *haproxyMutationEpochs) appendField(isVar bool, name string, ent haproxyFieldHistoryEntry) {
	if e.mutExhausted {
		return
	}
	s := e.ensureStore()
	if s.writes >= haproxyMaxMutationEntries {
		e.mutExhausted = true
		return
	}
	if s.sectionWrites != nil && *s.sectionWrites >= haproxyMaxSectionMutationEntries {
		e.mutExhausted = true
		return
	}
	s.nextPos++
	s.writes++
	if s.sectionWrites != nil {
		*s.sectionWrites++
	}
	ent.pos = s.nextPos
	if isVar {
		if s.varByField == nil {
			s.varByField = make(map[string][]haproxyFieldHistoryEntry)
		}
		s.varByField[name] = append(s.varByField[name], ent)
	} else {
		if s.hdrByField == nil {
			s.hdrByField = make(map[string][]haproxyFieldHistoryEntry)
		}
		s.hdrByField[name] = append(s.hdrByField[name], ent)
	}
	e.histPos = ent.pos
}

func (e *haproxyMutationEpochs) clearAllFields(clearHdr, clearVar bool) {
	if e.store == nil {
		return
	}
	e.store.nextPos++
	e.histPos = e.store.nextPos
	if clearHdr {
		e.hdrClearPos = e.histPos
	}
	if clearVar {
		e.varClearPos = e.histPos
	}
}

func (e *haproxyMutationEpochs) applyOpaque(act haproxyMutationAction) {
	if act.dom&haproxyDomGlobal != 0 {
		e.global++
		e.hasKnownPath = false
		e.knownPath = ""
		e.hasQueryPrefix = false
		e.queryPrefix = ""
		e.queryPrefixLower = ""
		e.hasKnownMethod = false
		e.knownMethod = ""
		e.pathCond = nil
		e.methodCond = nil
		e.clearAllFields(true, true)
	}
	if act.dom&haproxyDomPath != 0 {
		e.path++
		e.hasKnownPath = false
		e.knownPath = ""
		e.pathCond = nil
	}
	if act.dom&haproxyDomQuery != 0 {
		e.query++
		e.hasQueryPrefix = false
		e.queryPrefix = ""
		e.queryPrefixLower = ""
	}
	if act.dom&haproxyDomMethod != 0 {
		e.method++
		e.hasKnownMethod = false
		e.knownMethod = ""
		e.methodCond = nil
	}
	if act.dom&haproxyDomHdr != 0 {
		e.hdrAny++
		if act.hdrName != "" {
			nextEp := e.hdrEpoch(act.hdrName) + 1
			prevExh := e.hdrCondExhausted(act.hdrName)
			e.appendField(false, act.hdrName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: prevExh,
			})
		} else {
			e.hdrAll++
			e.clearAllFields(true, false)
		}
	}
	if act.dom&haproxyDomVar != 0 {
		e.varAny++
		if act.varName != "" {
			nextEp := e.varEpoch(act.varName) + 1
			prevExh := e.varCondExhausted(act.varName)
			e.appendField(true, act.varName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: prevExh,
			})
		} else {
			e.varAll++
			e.clearAllFields(false, true)
		}
	}
	if act.dom&haproxyDomSrc != 0 {
		e.src++
	}
	if act.dom&haproxyDomDst != 0 {
		e.dst++
	}
}

func resolveHAProxyKnownSampleLiteral(rawKey string, ep haproxyMutationEpochs) (val string, st haproxySampleType, ok bool) {
	ff := haproxyParseFetchField(rawKey)
	if ff.hasConv || ff.hdrHasOcc {
		return "", haproxySampleUnknown, false
	}
	switch ff.fetchName {
	case "hdr", "req.hdr":
		if ff.hdrName == "" || ep.hdrCond(ff.hdrName) != nil || ep.hdrCondExhausted(ff.hdrName) {
			return "", haproxySampleUnknown, false
		}
		if kh, hasKH := ep.knownHdr(ff.hdrName); hasKH && !kh.deleted && (kh.hasVal || (kh.hdr != nil && kh.hdr.hasLastLine)) {
			return haproxyLastHeaderCommaItem(kh.lastLine()), haproxySampleStr, true
		}
	case "fhdr", "req.fhdr":
		if ff.hdrName == "" || ep.hdrCond(ff.hdrName) != nil || ep.hdrCondExhausted(ff.hdrName) {
			return "", haproxySampleUnknown, false
		}
		if kh, hasKH := ep.knownHdr(ff.hdrName); hasKH && !kh.deleted && (kh.hasVal || (kh.hdr != nil && kh.hdr.hasLastLine)) {
			return strings.Trim(kh.lastLine(), " \t"), haproxySampleStr, true
		}
	case "var":
		if ff.varName == "" || ep.varCond(ff.varName) != nil || ep.varCondExhausted(ff.varName) {
			return "", haproxySampleUnknown, false
		}
		if kv, hasKV := ep.knownVar(ff.varName); hasKV && kv.hasVal {
			return kv.val, kv.sampleType, true
		}
	}
	return "", haproxySampleUnknown, false
}

func resolveHAProxyKnownVarSampleType(rawKey string, ep haproxyMutationEpochs) haproxySampleType {
	ff := haproxyParseFetchField(rawKey)
	if ff.hasConv || ff.fetchName != "var" || ff.varName == "" || ep.varCond(ff.varName) != nil || ep.varCondExhausted(ff.varName) {
		return haproxySampleUnknown
	}
	if kv, hasKV := ep.knownVar(ff.varName); hasKV && !kv.deleted {
		return kv.sampleType
	}
	return haproxySampleUnknown
}

func (e *haproxyMutationEpochs) applyUncond(act haproxyMutationAction) {
	if act.dom&haproxyDomGlobal != 0 {
		e.applyOpaque(act)
		return
	}
	if act.dom&haproxyDomPath != 0 {
		e.path++
		e.pathCond = nil
		if act.setsPath {
			e.pathCondExhausted = false
		}
		if act.setsPath && act.isLiteral {
			e.hasKnownPath = true
			e.knownPath = act.literalVal
		} else {
			e.hasKnownPath = false
			e.knownPath = ""
		}
	}
	if act.dom&haproxyDomQuery != 0 {
		e.query++
		if act.hasQueryPrefix {
			e.hasQueryPrefix = true
			e.queryPrefix = act.queryPrefix
			e.queryPrefixLower = strings.ToLower(act.queryPrefix)
		} else {
			e.hasQueryPrefix = false
			e.queryPrefix = ""
			e.queryPrefixLower = ""
		}
	}
	if act.dom&haproxyDomMethod != 0 {
		e.method++
		e.methodCond = nil
		if act.setsMethod {
			e.methodCondExhausted = false
		}
		if act.setsMethod && act.isLiteral {
			e.hasKnownMethod = true
			e.knownMethod = act.literalVal
		} else {
			e.hasKnownMethod = false
			e.knownMethod = ""
		}
	}
	if act.dom&haproxyDomHdr != 0 {
		e.hdrAny++
		if act.hdrName != "" {
			nextEp := e.hdrEpoch(act.hdrName) + 1
			prevKH, hasPrevKH := e.knownHdr(act.hdrName)
			prevExh := e.hdrCondExhausted(act.hdrName)
			ent := haproxyFieldHistoryEntry{epoch: nextEp}
			switch {
			case act.delsHdr:
				ent.hasKnown = true
				ent.known = haproxyKnownVal{deleted: true}
			case act.setsHdr && act.isLiteral:
				ent.hasKnown = true
				ent.known = haproxyKnownVal{hasVal: true, val: act.literalVal}
			case act.setsHdr:
				// Unconditional dynamic overwrite resets prior conditional exhaustion while
				// still guaranteeing at least one header line exists.
				ent.hasKnown = true
				ent.known = haproxyKnownVal{dynSingleLine: true}
			case act.addsHdr:
				if prevCW := e.hdrCond(act.hdrName); prevCW != nil {
					prevExhHdr := e.hdrCondExhausted(act.hdrName)
					if !prevExhHdr && prevCW.depth < haproxyMaxCondWriteDepth {
						prevCopy := *e
						ent.cond = &haproxyCondWrite{
							depth:      prevCW.depth + 1,
							prev:       prevCW,
							prevEpochs: prevCopy,
							added:      true,
							uncondAdd:  true,
							isLiteral:  act.isLiteral,
							literalVal: act.literalVal,
							epoch:      nextEp,
						}
					} else {
						e.anyHdrCondExhausted = true
						ent.condExhausted = true
					}
				} else {
					ent.hasKnown = true
					ent.known = applyHAProxyAddHeader(prevKH, hasPrevKH, act.isLiteral, act.literalVal)
					ent.condExhausted = prevExh
				}
			default:
				ent.condExhausted = prevExh
			}
			e.appendField(false, act.hdrName, ent)
		} else {
			e.hdrAll++
			e.clearAllFields(true, false)
		}
	}
	if act.dom&haproxyDomVar != 0 {
		e.varAny++
		if act.varName != "" {
			if act.setsVar && act.sampleSrcKey != "" {
				if classifyHAProxyTrackKeyAvail(act.sampleSrcKey, *e) == haproxyKeyAlwaysAbsent {
					// HAProxy's action_store skips var_set completely when sample_process fails.
					goto doneVar
				}
				if !act.isLiteral {
					if lit, srcType, okLit := resolveHAProxyKnownSampleLiteral(act.sampleSrcKey, *e); okLit {
						act.isLiteral = true
						act.literalVal = lit
						act.sampleSrcKey = ""
						act.sampleAlwaysAvail = true
						if srcType != haproxySampleUnknown {
							act.sampleType = srcType
						}
						if srcType.isNonInt() {
							act.varCondFlags &^= haproxyVarCondIntCmp
						}
					} else if srcType := resolveHAProxyKnownVarSampleType(act.sampleSrcKey, *e); srcType != haproxySampleUnknown {
						act.sampleType = srcType
						if srcType.isNonInt() {
							act.varCondFlags &^= haproxyVarCondIntCmp
						}
					}
				}
			}
			sampleAlwaysAvail := act.sampleAlwaysAvail || (act.sampleSrcKey != "" && classifyHAProxyTrackKeyAvail(act.sampleSrcKey, *e) == haproxyKeyAlwaysPresent)
			nextEp := e.varEpoch(act.varName) + 1
			prevKV, hasPrevKV := e.knownVar(act.varName)
			prevCond := e.varCond(act.varName)
			prevExh := e.varCondExhausted(act.varName)
			ent := haproxyFieldHistoryEntry{epoch: nextEp}
			switch {
			case act.delsVar:
				ent.hasKnown = true
				ent.known = haproxyKnownVal{deleted: true}
			case act.setsVar && act.varCondFlags == 0 && sampleAlwaysAvail:
				st := act.sampleType
				if act.isLiteral {
					if st == haproxySampleUnknown {
						st = haproxySampleStr
					}
					ent.hasKnown = true
					ent.known = haproxyKnownVal{hasVal: true, val: act.literalVal, sampleType: st}
				} else {
					ent.hasKnown = true
					ent.known = haproxyKnownVal{dynPresent: true, sampleType: st}
				}
			case act.setsVar:
				flags := act.varCondFlags
				knownNotExists := prevCond == nil && !prevExh && ((hasPrevKV && prevKV.deleted && !prevKV.existsUnset) || e.isUninitTxnVar(act.varName))
				knownExists := prevCond == nil && !prevExh && hasPrevKV && (prevKV.hasVal || prevKV.dynPresent || prevKV.existsUnset)
				knownUnset := prevCond == nil && !prevExh && ((hasPrevKV && prevKV.deleted) || e.isUninitTxnVar(act.varName))
				knownSet := prevCond == nil && !prevExh && hasPrevKV && (prevKV.hasVal || prevKV.dynPresent)
				if prevCond == nil && !prevExh && flags&haproxyVarCondIntCmp != 0 && (knownUnset || (hasPrevKV && prevKV.sampleType.isNonInt())) {
					// HAProxy 3.2.0 src/vars.c:479 skips ifgt/iflt when previous_type != SMP_T_SINT.
					flags &^= haproxyVarCondIntCmp
				}
				sampleBlocked := (flags&haproxyVarCondIfEmpty != 0 && ((act.isLiteral && act.literalVal != "") || act.sampleType.isNonEmptyScalar())) ||
					(flags&haproxyVarCondIfNotEmpty != 0 && act.isLiteral && act.literalVal == "")
				sampleDynamic := !act.isLiteral && !act.sampleType.isNonEmptyScalar() && (flags&(haproxyVarCondIfEmpty|haproxyVarCondIfNotEmpty) != 0)
				if prevCond == nil && !prevExh {
					if (flags&haproxyVarCondIfExists != 0 && knownNotExists) || (flags&haproxyVarCondIfNotExists != 0 && knownExists) {
						goto doneVar
					}
					blocked := sampleBlocked || (flags&haproxyVarCondIfSet != 0 && knownUnset) || (flags&haproxyVarCondIfNotSet != 0 && knownSet)
					if blocked {
						if knownExists || flags&haproxyVarCondIfExists != 0 {
							goto doneVar
						}
						if knownNotExists && sampleAlwaysAvail {
							// HAProxy creates the SMP_T_ANY variable container before testing ifset/ifnotset/ifempty/ifnotempty.
							ent.hasKnown = true
							ent.known = haproxyKnownVal{deleted: true, existsUnset: true}
							e.appendField(true, act.varName, ent)
							goto doneVar
						}
					}
					guaranteed := sampleAlwaysAvail && flags&(haproxyVarCondUnknown|haproxyVarCondIntCmp) == 0 && !sampleDynamic && !sampleBlocked &&
						(flags&haproxyVarCondIfExists == 0 || knownExists) &&
						(flags&haproxyVarCondIfNotExists == 0 || knownNotExists) &&
						(flags&haproxyVarCondIfSet == 0 || knownSet) &&
						(flags&haproxyVarCondIfNotSet == 0 || knownUnset)
					if guaranteed {
						st := act.sampleType
						if act.isLiteral {
							if st == haproxySampleUnknown {
								st = haproxySampleStr
							}
							ent.hasKnown = true
							ent.known = haproxyKnownVal{hasVal: true, val: act.literalVal, sampleType: st}
						} else {
							ent.hasKnown = true
							ent.known = haproxyKnownVal{dynPresent: true, sampleType: st}
						}
						e.appendField(true, act.varName, ent)
						goto doneVar
					}
				}
				if !prevExh && (prevCond == nil || prevCond.depth < haproxyMaxCondWriteDepth) {
					prevCopy := *e
					depth := 1
					if prevCond != nil {
						depth = prevCond.depth + 1
					}
					ent.cond = &haproxyCondWrite{
						depth:             depth,
						prev:              prevCond,
						prevEpochs:        prevCopy,
						uncondAdd:         true,
						sampleAlwaysAvail: sampleAlwaysAvail,
						varCondFlags:      flags,
						sampleType:        act.sampleType,
						varName:           act.varName,
						sampleSrcKey:      act.sampleSrcKey,
						isLiteral:         act.isLiteral,
						literalVal:        act.literalVal,
						epoch:             nextEp,
					}
				} else {
					e.anyVarCondExhausted = true
					ent.condExhausted = true
				}
			default:
				ent.condExhausted = prevExh
			}
			e.appendField(true, act.varName, ent)
		} else {
			e.varAll++
			e.clearAllFields(false, true)
		}
	doneVar:
	}
	if act.dom&haproxyDomSrc != 0 {
		e.src++
	}
	if act.dom&haproxyDomDst != 0 {
		e.dst++
	}
}

func (e *haproxyMutationEpochs) applyCond(
	act haproxyMutationAction,
	cwID int,
	prevBinds haproxySlotBindSnap,
	ctx *haproxyEvalContext,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
	polarity string,
	condTokens []string,
) {
	prev := *e
	if act.dom&haproxyDomPath != 0 && act.setsPath && (act.dom & ^(haproxyDomPath|haproxyDomQuery)) == 0 {
		if act.dom == haproxyDomPath && act.isLiteral &&
			prev.hasKnownPath && prev.pathCond == nil && !prev.pathCondExhausted &&
			prev.knownPath == act.literalVal {
			return
		}
		if act.dom&haproxyDomQuery != 0 {
			e.query++
			e.hasQueryPrefix = false
			e.queryPrefix = ""
			e.queryPrefixLower = ""
		}
		e.path++
		e.hasKnownPath = false
		e.knownPath = ""
		if !prev.pathCondExhausted && (prev.pathCond == nil || prev.pathCond.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prev.pathCond != nil {
				depth = prev.pathCond.depth + 1
			}
			e.pathCond = &haproxyCondWrite{
				id:             cwID,
				depth:          depth,
				prev:           prev.pathCond,
				prevEpochs:     prev,
				prevBinds:      prevBinds,
				ctx:            ctx,
				fetchState:     fetchState,
				zeroCanonFetch: zeroCanonFetch,
				polarity:       polarity,
				condTokens:     condTokens,
				isLiteral:      act.isLiteral,
				literalVal:     act.literalVal,
				epoch:          e.path,
			}
		} else {
			e.pathCond = nil
			e.pathCondExhausted = true
		}
		return
	}
	if act.dom == haproxyDomMethod && act.setsMethod {
		if act.isLiteral &&
			prev.hasKnownMethod && prev.methodCond == nil && !prev.methodCondExhausted &&
			prev.knownMethod == act.literalVal {
			return
		}
		e.method++
		e.hasKnownMethod = false
		e.knownMethod = ""
		if !prev.methodCondExhausted && (prev.methodCond == nil || prev.methodCond.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prev.methodCond != nil {
				depth = prev.methodCond.depth + 1
			}
			e.methodCond = &haproxyCondWrite{
				id:             cwID,
				depth:          depth,
				prev:           prev.methodCond,
				prevEpochs:     prev,
				prevBinds:      prevBinds,
				ctx:            ctx,
				fetchState:     fetchState,
				zeroCanonFetch: zeroCanonFetch,
				polarity:       polarity,
				condTokens:     condTokens,
				isLiteral:      act.isLiteral,
				literalVal:     act.literalVal,
				epoch:          e.method,
			}
		} else {
			e.methodCond = nil
			e.methodCondExhausted = true
		}
		return
	}
	if act.dom == haproxyDomHdr && act.hdrName != "" && (act.setsHdr || act.delsHdr || act.addsHdr) {
		if prev.hdrCond(act.hdrName) == nil && !prev.hdrCondExhausted(act.hdrName) {
			if kh, ok := prev.knownHdr(act.hdrName); ok {
				if act.setsHdr && act.isLiteral && kh.hasExactLines() && len(kh.exactLines()) == 1 && kh.exactLines()[0] == act.literalVal {
					return
				}
				if act.delsHdr && kh.deleted {
					return
				}
			}
		}
		e.hdrAny++
		nextEp := prev.hdrEpoch(act.hdrName) + 1
		prevCW := prev.hdrCond(act.hdrName)
		prevExh := prev.hdrCondExhausted(act.hdrName)
		if !prevExh && (prevCW == nil || prevCW.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prevCW != nil {
				depth = prevCW.depth + 1
			}
			e.appendField(false, act.hdrName, haproxyFieldHistoryEntry{
				epoch: nextEp,
				cond: &haproxyCondWrite{
					id:             cwID,
					depth:          depth,
					prev:           prevCW,
					prevEpochs:     prev,
					prevBinds:      prevBinds,
					ctx:            ctx,
					fetchState:     fetchState,
					zeroCanonFetch: zeroCanonFetch,
					polarity:       polarity,
					condTokens:     condTokens,
					isLiteral:      (act.setsHdr || act.addsHdr) && act.isLiteral,
					deleted:        act.delsHdr,
					added:          act.addsHdr,
					literalVal:     act.literalVal,
					epoch:          nextEp,
				},
			})
		} else {
			e.anyHdrCondExhausted = true
			e.appendField(false, act.hdrName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: true,
			})
		}
		return
	}
	if act.dom == haproxyDomVar && act.varName != "" && (act.setsVar || act.delsVar) {
		if act.setsVar && act.sampleSrcKey != "" {
			if classifyHAProxyTrackKeyAvail(act.sampleSrcKey, prev) == haproxyKeyAlwaysAbsent {
				return
			}
			if !act.isLiteral {
				if lit, srcType, okLit := resolveHAProxyKnownSampleLiteral(act.sampleSrcKey, prev); okLit {
					act.isLiteral = true
					act.literalVal = lit
					act.sampleSrcKey = ""
					act.sampleAlwaysAvail = true
					if srcType != haproxySampleUnknown {
						act.sampleType = srcType
					}
					if srcType.isNonInt() {
						act.varCondFlags &^= haproxyVarCondIntCmp
					}
				} else if srcType := resolveHAProxyKnownVarSampleType(act.sampleSrcKey, prev); srcType != haproxySampleUnknown {
					act.sampleType = srcType
					if srcType.isNonInt() {
						act.varCondFlags &^= haproxyVarCondIntCmp
					}
				}
			}
		}
		sampleAlwaysAvail := act.sampleAlwaysAvail || (act.sampleSrcKey != "" && classifyHAProxyTrackKeyAvail(act.sampleSrcKey, prev) == haproxyKeyAlwaysPresent)
		if prev.varCond(act.varName) == nil && !prev.varCondExhausted(act.varName) {
			prevKV, hasPrevKV := prev.knownVar(act.varName)
			knownNotExists := (hasPrevKV && prevKV.deleted && !prevKV.existsUnset) || prev.isUninitTxnVar(act.varName)
			knownExists := hasPrevKV && (prevKV.hasVal || prevKV.dynPresent || prevKV.existsUnset)
			knownUnset := (hasPrevKV && prevKV.deleted) || prev.isUninitTxnVar(act.varName)
			knownSet := hasPrevKV && (prevKV.hasVal || prevKV.dynPresent)
			if act.setsVar && act.varCondFlags != 0 {
				flags := act.varCondFlags
				if (flags&haproxyVarCondIfExists != 0 && knownNotExists) || (flags&haproxyVarCondIfNotExists != 0 && knownExists) {
					return
				}
				sampleBlocked := (flags&haproxyVarCondIfEmpty != 0 && ((act.isLiteral && act.literalVal != "") || act.sampleType.isNonEmptyScalar())) ||
					(flags&haproxyVarCondIfNotEmpty != 0 && act.isLiteral && act.literalVal == "")
				if knownExists && (sampleBlocked || (flags&haproxyVarCondIfSet != 0 && knownUnset) || (flags&haproxyVarCondIfNotSet != 0 && knownSet)) {
					return
				}
			}
			if act.setsVar && act.isLiteral && prevKV.hasVal && knownSet && prevKV.val == act.literalVal && act.sampleType != haproxySampleUnknown && prevKV.sampleType == act.sampleType {
				return
			}
			if act.delsVar && knownNotExists {
				return
			}
		}
		e.varAny++
		nextEp := prev.varEpoch(act.varName) + 1
		prevCW := prev.varCond(act.varName)
		prevExh := prev.varCondExhausted(act.varName)
		if !prevExh && (prevCW == nil || prevCW.depth < haproxyMaxCondWriteDepth) {
			depth := 1
			if prevCW != nil {
				depth = prevCW.depth + 1
			}
			e.appendField(true, act.varName, haproxyFieldHistoryEntry{
				epoch: nextEp,
				cond: &haproxyCondWrite{
					id:                cwID,
					depth:             depth,
					prev:              prevCW,
					prevEpochs:        prev,
					prevBinds:         prevBinds,
					ctx:               ctx,
					fetchState:        fetchState,
					zeroCanonFetch:    zeroCanonFetch,
					polarity:          polarity,
					condTokens:        condTokens,
					isLiteral:         act.setsVar && act.isLiteral,
					deleted:           act.delsVar,
					sampleAlwaysAvail: sampleAlwaysAvail,
					varCondFlags:      act.varCondFlags,
					sampleType:        act.sampleType,
					varName:           act.varName,
					sampleSrcKey:      act.sampleSrcKey,
					literalVal:        act.literalVal,
					epoch:             nextEp,
				},
			})
		} else {
			e.anyVarCondExhausted = true
			e.appendField(true, act.varName, haproxyFieldHistoryEntry{
				epoch:         nextEp,
				condExhausted: true,
			})
		}
		return
	}
	e.applyOpaque(act)
}

func parseHAProxyIntLiteralExpr(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 6 || !strings.EqualFold(s[:4], "int(") || s[len(s)-1] != ')' {
		return "", false
	}
	inner := strings.TrimSpace(s[4 : len(s)-1])
	n, err := strconv.ParseInt(inner, 10, 64)
	if err != nil {
		return "", false
	}
	return strconv.FormatInt(n, 10), true
}

func parseHAProxyStrLiteralExpr(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if len(s) < 5 {
		return "", false
	}
	if !strings.EqualFold(s[:4], "str(") || s[len(s)-1] != ')' {
		return "", false
	}
	depth := 1
	for i := 4; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return "", false
			}
		}
	}
	if depth != 0 {
		return "", false
	}
	return s[4 : len(s)-1], true
}

func parseHAProxyActionParenArg(lowerAction string) string {
	open := strings.IndexByte(lowerAction, '(')
	if open < 0 || !strings.HasSuffix(lowerAction, ")") {
		return ""
	}
	return strings.TrimSpace(lowerAction[open+1 : len(lowerAction)-1])
}

func parseHAProxyVarActionArg(lowerAction string) (varName string, condFlags haproxyVarCondFlags) {
	inner := parseHAProxyActionParenArg(lowerAction)
	name, modsStr, hasComma := strings.Cut(inner, ",")
	if !hasComma {
		return inner, 0
	}
	for _, rawMod := range strings.Split(modsStr, ",") {
		switch strings.TrimSpace(rawMod) {
		case "":
		case "ifexists":
			condFlags |= haproxyVarCondIfExists
		case "ifnotexists":
			condFlags |= haproxyVarCondIfNotExists
		case "ifset":
			condFlags |= haproxyVarCondIfSet
		case "ifnotset":
			condFlags |= haproxyVarCondIfNotSet
		case "ifempty":
			condFlags |= haproxyVarCondIfEmpty
		case "ifnotempty":
			condFlags |= haproxyVarCondIfNotEmpty
		case "ifgt", "iflt":
			condFlags |= haproxyVarCondIntCmp
		default:
			condFlags |= haproxyVarCondUnknown
		}
	}
	return strings.TrimSpace(name), condFlags
}

func haproxyActionMutationInfo(lowerAction string, rest []haproxyTok) (haproxyMutationAction, bool) {
	skipArgs := func(n int) []haproxyTok {
		if len(rest) <= n {
			return nil
		}
		return rest[n:]
	}
	isLitFmt := func(s string) bool {
		return !strings.Contains(s, "%")
	}
	switch lowerAction {
	case "set-path", "set-path-fmt":
		act := haproxyMutationAction{dom: haproxyDomPath, condRest: skipArgs(1), setsPath: true}
		switch {
		case len(rest) < 1, !isLitFmt(rest[0].text):
			act.dom |= haproxyDomQuery
		default:
			if qIdx := strings.IndexByte(rest[0].text, '?'); qIdx >= 0 {
				act.dom |= haproxyDomQuery
				act.hasQueryPrefix = true
				act.queryPrefix = rest[0].text[qIdx+1:]
				act.literalVal = rest[0].text[:qIdx]
			} else {
				act.literalVal = rest[0].text
			}
			act.isLiteral = true
		}
		return act, true
	case "set-pathq":
		act := haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(1), setsPath: true}
		if len(rest) >= 1 && isLitFmt(rest[0].text) {
			act.isLiteral = true
			act.literalVal = strings.SplitN(rest[0].text, "?", 2)[0]
		}
		return act, true
	case "set-uri", "set-uri-fmt":
		act := haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(1)}
		if len(rest) >= 1 && isLitFmt(rest[0].text) && strings.HasPrefix(rest[0].text, "/") {
			act.setsPath = true
			act.isLiteral = true
			act.literalVal = strings.SplitN(rest[0].text, "?", 2)[0]
		}
		return act, true
	case "set-query", "set-query-fmt":
		return haproxyMutationAction{dom: haproxyDomQuery, condRest: skipArgs(1)}, true
	case "replace-path":
		dom := haproxyDomPath
		if len(rest) < 2 || strings.ContainsAny(rest[1].text, "?%\\") {
			dom |= haproxyDomQuery
		}
		return haproxyMutationAction{dom: dom, condRest: skipArgs(2)}, true
	case "replace-pathq", "replace-uri":
		return haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(2)}, true
	case "normalize-uri":
		n := 1
		if len(rest) >= 2 && strings.EqualFold(strings.TrimSpace(rest[1].text), "full") {
			n = 2
		}
		return haproxyMutationAction{dom: haproxyDomPath | haproxyDomQuery, condRest: skipArgs(n)}, true
	case "set-method":
		act := haproxyMutationAction{dom: haproxyDomMethod, condRest: skipArgs(1), setsMethod: true}
		if len(rest) >= 1 && isLitFmt(rest[0].text) {
			act.isLiteral = true
			act.literalVal = rest[0].text
		}
		return act, true
	case "set-header":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(2), setsHdr: true}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		if len(rest) >= 2 && isLitFmt(rest[1].text) {
			act.isLiteral = true
			act.literalVal = rest[1].text
		}
		return act, true
	case "add-header":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(2), addsHdr: true}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		if len(rest) >= 2 && isLitFmt(rest[1].text) {
			act.isLiteral = true
			act.literalVal = rest[1].text
		}
		return act, true
	case "early-hint":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(2)}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		return act, true
	case "replace-header", "replace-value":
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(3)}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		return act, true
	case "del-header":
		if len(rest) >= 3 && strings.TrimSpace(rest[0].text) == "-m" {
			act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(3)}
			if strings.EqualFold(strings.TrimSpace(rest[1].text), "str") {
				act.hdrName = strings.ToLower(strings.TrimSpace(rest[2].text))
				act.delsHdr = true
			}
			return act, true
		}
		act := haproxyMutationAction{dom: haproxyDomHdr, condRest: skipArgs(1), delsHdr: true}
		if len(rest) >= 1 {
			act.hdrName = strings.ToLower(strings.TrimSpace(rest[0].text))
		}
		return act, true
	case "set-src", "set-src-port":
		return haproxyMutationAction{dom: haproxyDomSrc, condRest: skipArgs(1)}, true
	case "set-dst", "set-dst-port":
		return haproxyMutationAction{dom: haproxyDomDst, condRest: skipArgs(1)}, true
	case "send-spoe-group":
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(2)}, true
	case "set-var", "set-var-fmt":
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1)}, true
	case "unset-var":
		return haproxyMutationAction{dom: haproxyDomVar, condRest: rest}, true
	case "set-map":
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(2)}, true
	case "del-map":
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(1)}, true
	}
	switch {
	case strings.HasPrefix(lowerAction, "set-var("):
		varName, condFlags := parseHAProxyVarActionArg(lowerAction)
		act := haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1), varName: varName, varCondFlags: condFlags, setsVar: true}
		if len(rest) >= 1 {
			if lit, okLit := parseHAProxyStrLiteralExpr(rest[0].text); okLit {
				act.isLiteral = true
				act.literalVal = lit
				act.sampleType = haproxySampleStr
				act.sampleAlwaysAvail = true
				// HAProxy 3.2.0 ignores ifgt/iflt for non-integer (SMP_T_STR) samples.
				act.varCondFlags &^= haproxyVarCondIntCmp
			} else if intLit, okInt := parseHAProxyIntLiteralExpr(rest[0].text); okInt {
				act.isLiteral = true
				act.literalVal = intLit
				act.sampleType = haproxySampleInt
				act.sampleAlwaysAvail = true
			} else {
				ff := haproxyParseFetchField(rest[0].text)
				if !ff.hasConv {
					switch ff.fetchName {
					case "hdr", "req.hdr", "fhdr", "req.fhdr", "path", "pathq", "url", "base", "unique-id", "uuid", "str":
						act.sampleType = haproxySampleStr
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "method":
						act.sampleType = haproxySampleNonIntScalar
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "bool":
						act.sampleType = haproxySampleBool
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "ipv4", "ipv6", "src", "fc_src", "bc_src", "dst":
						act.sampleType = haproxySampleIP
						act.varCondFlags &^= haproxyVarCondIntCmp
					case "int", "src_port", "dst_port", "hdr_cnt", "req.hdr_cnt", "fhdr_cnt", "req.fhdr_cnt", "cook_cnt", "req.cook_cnt", "date", "rand":
						act.sampleType = haproxySampleInt
					}
					if (ff.isHdrValue && ff.hdrName != "" && (ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr")) || (ff.isVarValue && ff.varName != "") {
						act.sampleSrcKey = rest[0].text
					} else if classifyHAProxyTrackKeyAvail(rest[0].text, haproxyMutationEpochs{}) == haproxyKeyAlwaysPresent {
						act.sampleAlwaysAvail = true
					}
				}
			}
		}
		return act, true
	case strings.HasPrefix(lowerAction, "set-var-fmt("):
		varName, condFlags := parseHAProxyVarActionArg(lowerAction)
		// HAProxy 3.2.0 src/vars.c:842 always formats set-var-fmt as SMP_T_STR and always calls var_set.
		act := haproxyMutationAction{
			dom:               haproxyDomVar,
			condRest:          skipArgs(1),
			varName:           varName,
			varCondFlags:      condFlags &^ haproxyVarCondIntCmp,
			sampleType:        haproxySampleStr,
			sampleAlwaysAvail: true,
			setsVar:           true,
		}
		if len(rest) >= 1 && isLitFmt(rest[0].text) {
			act.isLiteral = true
			act.literalVal = rest[0].text
		}
		return act, true
	case strings.HasPrefix(lowerAction, "unset-var("):
		varName, _ := parseHAProxyVarActionArg(lowerAction)
		return haproxyMutationAction{dom: haproxyDomVar, condRest: rest, varName: varName, delsVar: true}, true
	case strings.HasPrefix(lowerAction, "do-resolve("):
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1)}, true
	case strings.HasPrefix(lowerAction, "sc-set-gpt"), strings.HasPrefix(lowerAction, "sc-add-gpc"),
		strings.HasPrefix(lowerAction, "sc-set-gpc"):
		return haproxyMutationAction{dom: haproxyDomVar, condRest: skipArgs(1)}, true
	case strings.HasPrefix(lowerAction, "set-map("):
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(2)}, true
	case strings.HasPrefix(lowerAction, "del-map("):
		return haproxyMutationAction{dom: haproxyDomGlobal, condRest: skipArgs(1)}, true
	case strings.HasPrefix(lowerAction, "lua."):
		// Lua actions take arbitrary arguments and can mutate any request field.
		return haproxyMutationAction{dom: haproxyDomGlobal}, true
	default:
		return haproxyMutationAction{}, false
	}
}

type haproxyFetchField struct {
	dom        uint8
	fetchName  string
	hdrName    string
	hdrHasOcc  bool
	varName    string
	hasConv    bool
	isHdrValue bool
	isVarValue bool
}

func haproxyParseFetchField(rawTok string) haproxyFetchField {
	tok := strings.TrimSpace(rawTok)
	if tok == "" {
		return haproxyFetchField{dom: haproxyDomGlobal}
	}
	tok = strings.TrimLeft(tok, "{!")
	tok = strings.TrimRight(tok, "}")
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return haproxyFetchField{dom: haproxyDomGlobal}
	}

	i := 0
	for i < len(tok) && tok[i] != '(' && tok[i] != ',' {
		i++
	}
	fetch := strings.ToLower(strings.TrimSpace(tok[:i]))
	var argBody string
	hasConv := false
	if i < len(tok) && tok[i] == '(' {
		argStart := i + 1
		depth := 1
		i++
		for i < len(tok) && depth > 0 {
			if tok[i] == '\\' && i+1 < len(tok) {
				i += 2
				continue
			}
			switch tok[i] {
			case '(':
				depth++
			case ')':
				depth--
			}
			if depth > 0 {
				i++
			}
		}
		if depth == 0 {
			argBody = tok[argStart:i]
			i++
		} else {
			argBody = tok[argStart:]
		}
	}
	if i < len(tok) && tok[i] == ',' {
		hasConv = true
	}

	ff := haproxyFetchField{fetchName: fetch, hasConv: hasConv}
	switch {
	case fetch == "base" || fetch == "base32" || strings.HasPrefix(fetch, "base_"):
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomHdr
		ff.hdrName = "host"
	case fetch == "base32+src":
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomHdr | haproxyDomSrc
		ff.hdrName = "host"
	case fetch == "url32+src":
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomSrc
	case fetch == "path" || strings.HasPrefix(fetch, "path_"):
		ff.dom = haproxyDomPath
	case fetch == "query" || fetch == "url_param" || fetch == "urlp" || strings.HasPrefix(fetch, "urlp_"):
		ff.dom = haproxyDomQuery
	case fetch == "pathq" || fetch == "url" || fetch == "url32" || fetch == "capture.req.uri" || strings.HasPrefix(fetch, "url_"):
		ff.dom = haproxyDomPath | haproxyDomQuery
	case fetch == "method" || fetch == "capture.req.method":
		ff.dom = haproxyDomMethod
	case fetch == "hdr" || fetch == "fhdr" || fetch == "req.hdr" || fetch == "req.fhdr" ||
		strings.HasPrefix(fetch, "hdr_") || strings.HasPrefix(fetch, "fhdr_") ||
		strings.HasPrefix(fetch, "req.hdr_") || strings.HasPrefix(fetch, "req.fhdr_"):
		ff.dom = haproxyDomHdr
		if argBody != "" {
			if comma := strings.IndexByte(argBody, ','); comma >= 0 {
				ff.hdrName = strings.ToLower(strings.TrimSpace(argBody[:comma]))
				ff.hdrHasOcc = true
			} else {
				ff.hdrName = strings.ToLower(strings.TrimSpace(argBody))
			}
		}
		ff.isHdrValue = ff.hdrName != "" && !strings.HasSuffix(fetch, "_cnt")
	case fetch == "cook" || fetch == "req.cook" || strings.HasPrefix(fetch, "cook_") || strings.HasPrefix(fetch, "req.cook_"):
		ff.dom = haproxyDomHdr
		ff.hdrName = "cookie"
	case fetch == "http_auth" || fetch == "http_auth_group" || fetch == "http_auth_bearer":
		ff.dom = haproxyDomHdr
		ff.hdrName = "authorization"
	case fetch == "shdr" || fetch == "sfhdr" || fetch == "scook" ||
		fetch == "res.hdr" || fetch == "res.fhdr" || fetch == "res.cook" ||
		strings.HasPrefix(fetch, "shdr_") || strings.HasPrefix(fetch, "sfhdr_") ||
		strings.HasPrefix(fetch, "res.hdr_") || strings.HasPrefix(fetch, "res.fhdr_") ||
		strings.HasPrefix(fetch, "scook_") || strings.HasPrefix(fetch, "res.cook_") ||
		strings.HasPrefix(fetch, "capture.req.hdr"):
		ff.dom = haproxyDomHdr
	case fetch == "var":
		ff.dom = haproxyDomVar
		if argBody != "" {
			ff.varName = strings.ToLower(strings.TrimSpace(argBody))
			ff.isVarValue = true
		}
	case strings.HasPrefix(fetch, "sc_get_gpt") || strings.HasPrefix(fetch, "sc0_get_gpt") ||
		strings.HasPrefix(fetch, "sc1_get_gpt") || strings.HasPrefix(fetch, "sc2_get_gpt") ||
		strings.HasPrefix(fetch, "sc_get_gpc") || strings.HasPrefix(fetch, "src_get_gpt") ||
		strings.HasPrefix(fetch, "table_get_gpt"):
		ff.dom = haproxyDomVar
	case fetch == "src" || fetch == "src_port" || fetch == "src_is_local" ||
		fetch == "fc_src" || fetch == "fc_src_port" || fetch == "bc_src" || fetch == "bc_src_port":
		ff.dom = haproxyDomSrc
	case fetch == "dst" || fetch == "dst_port" || fetch == "dst_is_local" ||
		fetch == "fc_dst" || fetch == "fc_dst_port" || fetch == "bc_dst" || fetch == "bc_dst_port":
		ff.dom = haproxyDomDst
	case strings.HasPrefix(fetch, "lua."):
		ff.dom = haproxyDomPath | haproxyDomQuery | haproxyDomMethod | haproxyDomHdr | haproxyDomVar | haproxyDomSrc | haproxyDomDst
	}
	return ff
}

func haproxyFetchDomainsForTokens(tokens []string) uint8 {
	if len(tokens) == 0 {
		return haproxyDomGlobal
	}
	return haproxyParseFetchField(tokens[0]).dom
}

func haproxyBuiltinACLTokens(aclName string) ([]string, bool) {
	switch strings.ToUpper(strings.TrimSpace(aclName)) {
	case "METH_CONNECT":
		return []string{"method", "CONNECT"}, true
	case "METH_DELETE":
		return []string{"method", "DELETE"}, true
	case "METH_GET":
		return []string{"method", "GET"}, true
	case "METH_HEAD":
		return []string{"method", "HEAD"}, true
	case "METH_OPTIONS":
		return []string{"method", "OPTIONS"}, true
	case "METH_POST":
		return []string{"method", "POST"}, true
	case "METH_PUT":
		return []string{"method", "PUT"}, true
	case "METH_TRACE":
		return []string{"method", "TRACE"}, true
	case "HTTP_URL_SLASH":
		return []string{"path_beg", "/"}, true
	case "HTTP_URL_STAR":
		return []string{"path", "*"}, true
	default:
		return nil, false
	}
}

func haproxyBuiltinACLDomains(aclName string) uint8 {
	switch strings.ToUpper(strings.TrimSpace(aclName)) {
	case "METH_CONNECT", "METH_DELETE", "METH_GET", "METH_HEAD", "METH_OPTIONS", "METH_POST", "METH_PUT", "METH_TRACE":
		return haproxyDomMethod
	case "HTTP_URL_ABS", "HTTP_URL_SLASH", "HTTP_URL_STAR":
		return haproxyDomPath
	case "HTTP_CONTENT":
		return haproxyDomHdr
	case "LOCALHOST":
		return haproxyDomSrc
	default:
		return 0
	}
}

func haproxyEpochAtomKey(baseKey string, ff haproxyFetchField, ep haproxyMutationEpochs) string {
	p, q, m, hA, hF, vA, vF, s, d, g := 0, 0, 0, 0, 0, 0, 0, 0, 0, ep.global
	if ff.dom&haproxyDomPath != 0 {
		p = ep.path
	}
	if ff.dom&haproxyDomQuery != 0 {
		q = ep.query
	}
	if ff.dom&haproxyDomMethod != 0 {
		m = ep.method
	}
	if ff.dom&haproxyDomHdr != 0 {
		hA = ep.hdrAll
		if ff.hdrName != "" {
			hF = ep.hdrEpoch(ff.hdrName)
		} else {
			hF = ep.hdrAny
		}
	}
	if ff.dom&haproxyDomVar != 0 {
		vA = ep.varAll
		if ff.varName != "" {
			vF = ep.varEpoch(ff.varName)
		} else {
			vF = ep.varAny
		}
	}
	if ff.dom&haproxyDomSrc != 0 {
		s = ep.src
	}
	if ff.dom&haproxyDomDst != 0 {
		d = ep.dst
	}
	if p == 0 && q == 0 && m == 0 && hA == 0 && hF == 0 && vA == 0 && vF == 0 && s == 0 && d == 0 && g == 0 {
		return baseKey
	}
	return fmt.Sprintf("%s@%d.%d,%d,%d.%d,%d.%d,%d,%d,%d", baseKey, p, q, m, hA, hF, vA, vF, s, d, g)
}

func haproxyMatchDirSegment(val, pat string) bool {
	if pat == "" {
		return false
	}
	start := 0
	for start <= len(val)-len(pat) {
		idx := strings.Index(val[start:], pat)
		if idx < 0 {
			return false
		}
		pos := start + idx
		leftOK := pos == 0 || val[pos-1] == '/'
		rightPos := pos + len(pat)
		rightOK := rightPos == len(val) || val[rightPos] == '/'
		if leftOK && rightOK {
			return true
		}
		start = pos + 1
	}
	return false
}

func isHAProxyDirectFoundPred(tokens []string) bool {
	if len(tokens) < 3 {
		return false
	}
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false
			}
			continue
		}
		break
	}
	return matchMethod == "found" && idx == len(tokens)
}

func haproxyMatchDynScalarStr(tokens []string, st haproxySampleType) (matched, ok bool) {
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false, false
			}
			continue
		}
		break
	}
	if matchMethod != "str" || idx >= len(tokens) {
		return false, false
	}
	for _, pat := range tokens[idx:] {
		switch st {
		case haproxySampleInt:
			if n, err := strconv.ParseInt(pat, 10, 64); err == nil && strconv.FormatInt(n, 10) == pat {
				return false, false
			}
		case haproxySampleBool:
			if pat == "0" || pat == "1" {
				return false, false
			}
		case haproxySampleIP:
			if _, err := netip.ParseAddr(pat); err == nil {
				return false, false
			}
		default:
			return false, false
		}
	}
	return false, true
}

func isHAProxyHdrCntFetch(fetchName string) bool {
	return fetchName == "hdr_cnt" || fetchName == "req.hdr_cnt" ||
		fetchName == "fhdr_cnt" || fetchName == "req.fhdr_cnt"
}

func haproxyMatchStaticLiteral(ff haproxyFetchField, tokens []string, kv haproxyKnownVal) (matched, ok bool) {
	if len(tokens) == 0 || ff.hasConv {
		return false, false
	}
	if isHAProxyHdrCntFetch(ff.fetchName) && ff.hdrName != "" && !ff.hdrHasOcc {
		if isHAProxyDirectFoundPred(tokens) {
			return true, true
		}
		ivs, okIvs := parseHAProxyIntIntervals(tokens[1:])
		if !okIvs {
			return false, false
		}
		if len(ivs) == 0 {
			return false, true
		}
		if haproxyIntervalsCoverAll(ivs) {
			return true, true
		}
		isFullLine := ff.fetchName == "fhdr_cnt" || ff.fetchName == "req.fhdr_cnt"
		if kv.deleted {
			return haproxyIntervalsContain(ivs, 0), true
		}
		if isFullLine && kv.hasExactLineCount() {
			return haproxyIntervalsContain(ivs, kv.exactLineCount()), true
		}
		if !isFullLine && kv.hasExactValCount() {
			return haproxyIntervalsContain(ivs, kv.exactValCount()), true
		}
		minCount := kv.minValCount()
		if isFullLine {
			minCount = kv.minLineCount()
		}
		if minCount > 0 {
			tail := []haproxyRateInterval{{lo: minCount, hi: math.MaxInt}}
			if len(ivs) > 0 && ivs[len(ivs)-1].hi == math.MaxInt {
				for _, iv := range ivs {
					if iv.lo <= minCount && iv.hi == math.MaxInt {
						return true, true
					}
				}
			}
			overlap := false
			for _, iv := range ivs {
				if iv.hi >= tail[0].lo && iv.lo <= tail[0].hi {
					overlap = true
					break
				}
			}
			if !overlap {
				return false, true
			}
		}
		return false, false
	}
	if kv.deleted {
		if ff.isHdrValue || ff.isVarValue {
			return false, true
		}
		return false, false
	}
	hasHeaderLines := ff.isHdrValue && (kv.hasExactLines() || len(kv.appendedLines()) > 0)
	if !kv.hasVal && !hasHeaderLines {
		if kv.dynPresent && kv.sampleType.hasStrDomain() {
			return haproxyMatchDynScalarStr(tokens, kv.sampleType)
		}
		return false, false
	}
	extractedOcc := false
	if ff.hdrHasOcc {
		if ff.fetchName != "hdr" && ff.fetchName != "req.hdr" && ff.fetchName != "fhdr" && ff.fetchName != "req.fhdr" {
			return false, false
		}
		occ, okOcc := parseHAProxyHdrOccIndex(tokens[0])
		if !okOcc {
			return false, false
		}
		if occ == math.MinInt {
			return false, true
		}
		if occ != 0 {
			if !kv.hasExactLines() {
				return false, false
			}
			isFullLine := ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr"
			var items []string
			for _, line := range kv.exactLines() {
				if isFullLine {
					items = append(items, strings.Trim(line, " \t"))
				} else {
					items = append(items, haproxySplitHeaderValues(line)...)
				}
			}
			idx := occ - 1
			if occ < 0 {
				idx = len(items) + occ
			}
			if idx < 0 || idx >= len(items) {
				return false, true
			}
			kv = haproxyKnownVal{hasVal: true, val: items[idx]}
			hasHeaderLines = false
			extractedOcc = true
		}
	}

	caseInsensitive := false
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				caseInsensitive = true
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false, false
			}
			continue
		}
		break
	}

	if matchMethod == "found" {
		if !kv.hasVal && !kv.hasExactLines() && len(kv.appendedLines()) == 0 {
			return false, false
		}
		return true, true
	}

	if matchMethod == "" {
		switch ff.fetchName {
		case "path", "method", "hdr", "req.hdr", "fhdr", "req.fhdr":
			matchMethod = "str"
		case "path_beg", "hdr_beg", "req.hdr_beg":
			matchMethod = "beg"
		case "path_end", "hdr_end", "req.hdr_end":
			matchMethod = "end"
		case "path_sub", "hdr_sub", "req.hdr_sub":
			matchMethod = "sub"
		case "path_dir", "hdr_dir", "req.hdr_dir":
			matchMethod = "dir"
		default:
			return false, false
		}
	} else {
		switch ff.fetchName {
		case "path", "path_beg", "path_end", "path_sub", "path_dir",
			"method",
			"hdr", "req.hdr", "fhdr", "req.fhdr",
			"hdr_beg", "req.hdr_beg", "hdr_end", "req.hdr_end",
			"hdr_sub", "req.hdr_sub", "hdr_dir", "req.hdr_dir",
			"var":
		default:
			return false, false
		}
	}

	switch matchMethod {
	case "str", "beg", "end", "sub", "dir":
	default:
		return false, false
	}

	patterns := tokens[idx:]
	if len(patterns) == 0 {
		return false, false
	}

	lines := []string{kv.val}
	exactLines := true
	if hasHeaderLines {
		if kv.hasExactLines() {
			lines = kv.exactLines()
		} else {
			lines = kv.appendedLines()
			exactLines = false
		}
	}
	var vals []string
	if extractedOcc {
		vals = []string{kv.val}
	} else {
		switch ff.fetchName {
		case "hdr", "req.hdr", "hdr_beg", "req.hdr_beg", "hdr_end", "req.hdr_end",
			"hdr_sub", "req.hdr_sub", "hdr_dir", "req.hdr_dir":
			for _, line := range lines {
				vals = append(vals, haproxySplitHeaderValues(line)...)
			}
		case "fhdr", "req.fhdr":
			for _, line := range lines {
				vals = append(vals, strings.Trim(line, " \t"))
			}
		default:
			vals = lines
		}
	}

	for _, v := range vals {
		cmpVal := v
		if caseInsensitive {
			cmpVal = strings.ToLower(v)
		}
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			switch matchMethod {
			case "str":
				if cmpVal == pat {
					return true, true
				}
			case "beg":
				if strings.HasPrefix(cmpVal, pat) {
					return true, true
				}
			case "end":
				if strings.HasSuffix(cmpVal, pat) {
					return true, true
				}
			case "sub":
				if strings.Contains(cmpVal, pat) {
					return true, true
				}
			case "dir":
				if haproxyMatchDirSegment(cmpVal, pat) {
					return true, true
				}
			}
		}
	}
	if !exactLines {
		return false, false
	}
	return false, true
}

// haproxyMatchQueryPrefix evaluates a `query` ACL predicate against a literal
// query prefix introduced by `set-path` (e.g., `set-path /x?a=b`), where HAProxy
// appends any retained incoming `?old_query` after the replacement so the runtime
// query is either `queryPrefix` or `queryPrefix + "?" + suffix`.
func haproxyMatchQueryPrefix(ff haproxyFetchField, tokens []string, queryPrefix, queryPrefixLower string) (matched, ok bool) {
	if len(tokens) == 0 || ff.hasConv || ff.fetchName != "query" {
		return false, false
	}
	caseInsensitive := false
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				caseInsensitive = true
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return false, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return false, false
			}
			continue
		}
		break
	}
	if matchMethod == "found" {
		if queryPrefix != "" {
			return true, true
		}
		return false, false
	}
	if matchMethod == "" {
		matchMethod = "str"
	}
	patterns := tokens[idx:]
	if len(patterns) == 0 {
		return false, false
	}
	cmpPrefix := queryPrefix
	if caseInsensitive {
		cmpPrefix = queryPrefixLower
	}
	hasPrefixWithQ := func(pat string) bool {
		return len(pat) > len(cmpPrefix) && pat[len(cmpPrefix)] == '?' && strings.HasPrefix(pat, cmpPrefix)
	}
	switch matchMethod {
	case "str":
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			if pat == cmpPrefix || hasPrefixWithQ(pat) {
				return false, false
			}
		}
		return false, true
	case "beg":
		canMatch := false
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			if strings.HasPrefix(cmpPrefix, pat) {
				return true, true
			}
			if hasPrefixWithQ(pat) {
				canMatch = true
			}
		}
		if !canMatch {
			return false, true
		}
		return false, false
	case "sub":
		for _, rawPat := range patterns {
			pat := rawPat
			if caseInsensitive {
				pat = strings.ToLower(pat)
			}
			if strings.Contains(cmpPrefix, pat) {
				return true, true
			}
		}
		return false, false
	default:
		return false, false
	}
}

type haproxyExactStrPred struct {
	field           string
	caseInsensitive bool
	patterns        []string
}

type haproxyExactStrTheoryAtom struct {
	lit         int
	ci          bool
	rawPatterns []string
	inited      bool
	isSingle    bool
	single      string // exact if !ci, folded if ci
	set         map[string]struct{}
	ordered     []string
}

func (a *haproxyExactStrTheoryAtom) ensureInited(charge func() bool) bool {
	if a.inited {
		return true
	}
	if len(a.rawPatterns) == 1 {
		if a.ci {
			a.single = haproxyFoldStrKey(a.rawPatterns[0])
		} else {
			a.single = a.rawPatterns[0]
		}
		a.isSingle = true
		a.inited = true
		return true
	}
	a.set = make(map[string]struct{}, len(a.rawPatterns))
	a.ordered = make([]string, 0, len(a.rawPatterns))
	for _, p := range a.rawPatterns {
		if charge != nil && !charge() {
			a.set = nil
			a.ordered = nil
			return false
		}
		key := p
		if a.ci {
			key = haproxyFoldStrKey(p)
		}
		if _, dup := a.set[key]; dup {
			continue
		}
		a.set[key] = struct{}{}
		a.ordered = append(a.ordered, key)
	}
	if len(a.ordered) == 1 {
		a.single = a.ordered[0]
		a.isSingle = true
		a.set = nil
		a.ordered = nil
	}
	a.inited = true
	return true
}

func (a *haproxyExactStrTheoryAtom) size() int {
	if a.isSingle {
		return 1
	}
	return len(a.ordered)
}

func (a *haproxyExactStrTheoryAtom) rawSize() int {
	if a.inited {
		return a.size()
	}
	return len(a.rawPatterns)
}

func (a *haproxyExactStrTheoryAtom) contains(key string) bool {
	if a.isSingle {
		return a.single == key
	}
	_, ok := a.set[key]
	return ok
}

func (a *haproxyExactStrTheoryAtom) containsRaw(key string, charge func() bool) (found, ok bool) {
	if a.inited {
		if !charge() {
			return false, false
		}
		return a.contains(key), true
	}
	for _, p := range a.rawPatterns {
		if !charge() {
			return false, false
		}
		k := p
		if a.ci {
			k = haproxyFoldStrKey(p)
		}
		if k == key {
			return true, true
		}
	}
	return false, true
}

func (a *haproxyExactStrTheoryAtom) anyPattern(fn func(pat string) (match, ok bool)) (matched, ok bool) {
	if a.inited {
		if a.isSingle {
			return fn(a.single)
		}
		for _, p := range a.ordered {
			m, okStep := fn(p)
			if !okStep || m {
				return m, okStep
			}
		}
		return false, true
	}
	for _, p := range a.rawPatterns {
		k := p
		if a.ci {
			k = haproxyFoldStrKey(p)
		}
		m, okStep := fn(k)
		if !okStep || m {
			return m, okStep
		}
	}
	return false, true
}

type haproxyExactStrTheoryField struct {
	atoms []*haproxyExactStrTheoryAtom
}

// haproxyFoldClassSize returns the number of distinct strings folding to the
// canonical key `k` under unicode.SimpleFold, capped at 1<<20.
func haproxyFoldClassSize(k string) int {
	const maxSize = 1 << 20
	size := 1
	for _, r := range k {
		if r < 0x80 && (r < 'a' || r > 'z') {
			continue
		}
		cycle := 1
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			cycle++
		}
		if cycle > 1 {
			size *= cycle
			if size >= maxSize {
				return maxSize
			}
		}
	}
	return size
}

// haproxyFoldStrKey maps a string to its canonical Unicode SimpleFold key so that
// haproxyFoldStrKey(a) == haproxyFoldStrKey(b) iff strings.EqualFold(a, b).
func haproxyFoldStrKey(s string) string {
	hasUpper := false
	hasNonASCII := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			hasNonASCII = true
			break
		}
		if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if !hasNonASCII {
		if !hasUpper {
			return s
		}
		buf := make([]byte, len(s))
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			buf[i] = c
		}
		return string(buf)
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for _, r := range s {
		if r < 0x80 {
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			sb.WriteRune(r)
			continue
		}
		best := r
		asciiMatch := rune(-1)
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < 0x80 {
				if f >= 'A' && f <= 'Z' {
					f += 'a' - 'A'
				}
				asciiMatch = f
				break
			}
			if f < best {
				best = f
			}
		}
		if asciiMatch >= 0 {
			sb.WriteRune(asciiMatch)
		} else {
			sb.WriteRune(best)
		}
	}
	return sb.String()
}

func parseHAProxyExactStrPred(tokens []string) (haproxyExactStrPred, bool) {
	if len(tokens) < 2 {
		return haproxyExactStrPred{}, false
	}
	ff := haproxyParseFetchField(tokens[0])
	if ff.hasConv || (ff.fetchName != "path" && ff.fetchName != "method" && ff.fetchName != "query") {
		return haproxyExactStrPred{}, false
	}
	caseInsensitive := false
	matchMethod := ""
	idx := 1
	for idx < len(tokens) {
		t := strings.TrimSpace(tokens[idx])
		if t == "--" {
			idx++
			break
		}
		if strings.HasPrefix(t, "-") {
			switch t {
			case "-i":
				caseInsensitive = true
				idx++
			case "-m":
				if idx+1 >= len(tokens) {
					return haproxyExactStrPred{}, false
				}
				matchMethod = strings.ToLower(strings.TrimSpace(tokens[idx+1]))
				idx += 2
			default:
				return haproxyExactStrPred{}, false
			}
			continue
		}
		break
	}
	if matchMethod != "" && matchMethod != "str" {
		return haproxyExactStrPred{}, false
	}
	patterns := tokens[idx:]
	if len(patterns) == 0 {
		return haproxyExactStrPred{}, false
	}
	return haproxyExactStrPred{
		field:           ff.fetchName,
		caseInsensitive: caseInsensitive,
		patterns:        patterns,
	}, true
}

type haproxyTrackKeyAvail uint8

const (
	haproxyKeyAlwaysPresent haproxyTrackKeyAvail = iota
	haproxyKeyAlwaysAbsent
	haproxyKeyOptional
)

func parseHAProxyHdrOccIndex(rawTok string) (occ int, hasOcc bool) {
	open := strings.IndexByte(rawTok, '(')
	if open < 0 {
		return 0, false
	}
	closeIdx := strings.LastIndexByte(rawTok, ')')
	if closeIdx <= open {
		return 0, false
	}
	inner := rawTok[open+1 : closeIdx]
	_, occStr, ok := strings.Cut(inner, ",")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(occStr))
	if err != nil {
		return 0, false
	}
	return n, true
}

func classifyHAProxyTrackKeyAvail(rawTrackKey string, ep haproxyMutationEpochs) haproxyTrackKeyAvail {
	ff := haproxyParseFetchField(rawTrackKey)
	switch ff.fetchName {
	case "src", "fc_src", "bc_src", "src_port", "dst", "dst_port",
		"str", "int", "bool", "ipv4", "ipv6", "bin",
		"path", "pathq", "url", "url32", "url32+src", "method",
		"base", "base32", "base32+src", "date", "rand", "uuid",
		"hdr_cnt", "req.hdr_cnt", "fhdr_cnt", "req.fhdr_cnt", "cook_cnt", "req.cook_cnt":
		return haproxyKeyAlwaysPresent
	}
	if ff.isHdrValue && ff.hdrName != "" {
		if ep.hdrCond(ff.hdrName) != nil || ep.hdrCondExhausted(ff.hdrName) {
			return haproxyKeyOptional
		}
		if kh, ok := ep.knownHdr(ff.hdrName); ok {
			if kh.deleted {
				return haproxyKeyAlwaysAbsent
			}
			if ff.hdrHasOcc {
				if occ, okOcc := parseHAProxyHdrOccIndex(rawTrackKey); okOcc {
					if occ == math.MinInt {
						return haproxyKeyAlwaysAbsent
					}
					isFullLine := ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr"
					if occ == 0 {
						if kh.isHdrPresent() {
							return haproxyKeyAlwaysPresent
						}
					} else {
						absOcc := occ
						if absOcc < 0 {
							absOcc = -absOcc
						}
						if isFullLine && kh.hasExactLineCount() {
							if absOcc > kh.exactLineCount() {
								return haproxyKeyAlwaysAbsent
							}
							return haproxyKeyAlwaysPresent
						}
						if !isFullLine && kh.hasExactValCount() {
							if absOcc > kh.exactValCount() {
								return haproxyKeyAlwaysAbsent
							}
							return haproxyKeyAlwaysPresent
						}
						if (isFullLine && absOcc <= kh.minLineCount()) || (!isFullLine && absOcc <= kh.minValCount()) {
							return haproxyKeyAlwaysPresent
						}
					}
				}
			} else if kh.isHdrPresent() &&
				(ff.fetchName == "hdr" || ff.fetchName == "req.hdr" || ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") {
				return haproxyKeyAlwaysPresent
			}
		}
		return haproxyKeyOptional
	}
	if ff.isVarValue && ff.varName != "" {
		if ep.varCond(ff.varName) != nil || ep.varCondExhausted(ff.varName) {
			return haproxyKeyOptional
		}
		if ep.isUninitTxnVar(ff.varName) {
			return haproxyKeyAlwaysAbsent
		}
		if kv, ok := ep.knownVar(ff.varName); ok {
			if kv.deleted {
				return haproxyKeyAlwaysAbsent
			}
			if kv.hasVal || kv.dynPresent {
				return haproxyKeyAlwaysPresent
			}
		}
		return haproxyKeyOptional
	}
	return haproxyKeyOptional
}

func canonicalizeHAProxyTableTrackKey(trackKey string, spec haproxyStickTableKeySpec) string {
	val, ok := parseHAProxyStrLiteralExpr(trackKey)
	if !ok {
		return trackKey
	}
	switch spec.keyType {
	case "string":
		if nul := strings.IndexByte(val, 0); nul >= 0 {
			val = val[:nul]
		}
		if spec.keyLen > 0 && len(val) > spec.keyLen {
			val = val[:spec.keyLen]
		}
		return "str(" + val + ")"
	case "binary":
		if spec.keyLen > 0 && len(val) > spec.keyLen {
			val = val[:spec.keyLen]
		}
		return "str(" + val + ")"
	case "ip":
		if addr, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil && addr.Is4() {
			return "ip(" + addr.String() + ")"
		}
	case "ipv6":
		if addr, err := netip.ParseAddr(strings.TrimSpace(val)); err == nil && !addr.Is4() {
			return "ipv6(" + addr.String() + ")"
		}
	}
	return trackKey
}

func resolveHAProxySrcTrackKey(ep haproxyMutationEpochs) string {
	return resolveHAProxyTrackKeyForTable("src", ep, haproxyStickTableKeySpec{})
}

func resolveHAProxyTrackKeyForTable(rawTrackKey string, ep haproxyMutationEpochs, tblSpec haproxyStickTableKeySpec) string {
	canonKey := canonicalizeHAProxyTrackKey(rawTrackKey)
	if canonKey == "" {
		return ""
	}
	if lit, okLit := parseHAProxyStrLiteralExpr(rawTrackKey); okLit {
		return canonicalizeHAProxyTableTrackKey("str("+lit+")", tblSpec)
	}
	ff := haproxyParseFetchField(rawTrackKey)
	if !ff.hasConv && !ff.hdrHasOcc {
		switch ff.fetchName {
		case "path":
			if ep.hasKnownPath && ep.pathCond == nil && !ep.pathCondExhausted {
				return canonicalizeHAProxyTableTrackKey("str("+ep.knownPath+")", tblSpec)
			}
		case "method":
			if ep.hasKnownMethod && ep.methodCond == nil && !ep.methodCondExhausted {
				return canonicalizeHAProxyTableTrackKey("str("+ep.knownMethod+")", tblSpec)
			}
		case "hdr", "req.hdr":
			if ff.hdrName != "" && ep.hdrCond(ff.hdrName) == nil && !ep.hdrCondExhausted(ff.hdrName) {
				if kh, ok := ep.knownHdr(ff.hdrName); ok {
					switch {
					case kh.hasLastLine():
						return canonicalizeHAProxyTableTrackKey("str("+haproxyLastHeaderCommaItem(kh.lastLine())+")", tblSpec)
					case kh.hasVal:
						return canonicalizeHAProxyTableTrackKey("str("+haproxyLastHeaderCommaItem(kh.val)+")", tblSpec)
					}
				}
			}
		case "fhdr", "req.fhdr":
			if ff.hdrName != "" && ep.hdrCond(ff.hdrName) == nil && !ep.hdrCondExhausted(ff.hdrName) {
				if kh, ok := ep.knownHdr(ff.hdrName); ok {
					switch {
					case kh.hasLastLine():
						return canonicalizeHAProxyTableTrackKey("str("+kh.lastLine()+")", tblSpec)
					case kh.hasVal:
						return canonicalizeHAProxyTableTrackKey("str("+kh.val+")", tblSpec)
					}
				}
			}
		case "var":
			if ff.varName != "" && ep.varCond(ff.varName) == nil && !ep.varCondExhausted(ff.varName) {
				if kv, ok := ep.knownVar(ff.varName); ok && kv.hasVal {
					return canonicalizeHAProxyTableTrackKey("str("+kv.val+")", tblSpec)
				}
			}
		}
	}
	return haproxyEpochAtomKey(canonKey, ff, ep)
}

type haproxyTrackKeyBranch struct {
	trackKey string
	absent   bool
	posCW    *haproxyCondWrite
	negCWs   []*haproxyCondWrite
}

func resolveHAProxyTrackKeyBranches(rawTrackKey string, ep haproxyMutationEpochs, tblSpec haproxyStickTableKeySpec) []haproxyTrackKeyBranch {
	ff := haproxyParseFetchField(rawTrackKey)
	if ff.hasConv || ff.hdrHasOcc {
		return []haproxyTrackKeyBranch{{trackKey: resolveHAProxyTrackKeyForTable(rawTrackKey, ep, tblSpec)}}
	}
	var headCW *haproxyCondWrite
	exhausted := false
	switch ff.fetchName {
	case "path":
		headCW = ep.pathCond
		exhausted = ep.pathCondExhausted
	case "method":
		headCW = ep.methodCond
		exhausted = ep.methodCondExhausted
	case "hdr", "req.hdr", "fhdr", "req.fhdr":
		if ff.hdrName != "" {
			headCW = ep.hdrCond(ff.hdrName)
			exhausted = ep.hdrCondExhausted(ff.hdrName)
		}
	case "var":
		if ff.varName != "" {
			headCW = ep.varCond(ff.varName)
			exhausted = ep.varCondExhausted(ff.varName)
		}
	}
	if headCW == nil || exhausted {
		if classifyHAProxyTrackKeyAvail(rawTrackKey, ep) == haproxyKeyAlwaysAbsent {
			return []haproxyTrackKeyBranch{{absent: true}}
		}
		return []haproxyTrackKeyBranch{{trackKey: resolveHAProxyTrackKeyForTable(rawTrackKey, ep, tblSpec)}}
	}

	canonKey := canonicalizeHAProxyTrackKey(rawTrackKey)
	var branches []haproxyTrackKeyBranch
	var negSoFar []*haproxyCondWrite
	cur := headCW
	var baseEp haproxyMutationEpochs
	for steps := 0; cur != nil && steps <= haproxyMaxCondWriteDepth; steps++ {
		negCopy := make([]*haproxyCondWrite, len(negSoFar))
		copy(negCopy, negSoFar)
		var br haproxyTrackKeyBranch
		br.posCW = cur
		br.negCWs = negCopy
		switch {
		case cur.deleted:
			br.absent = true
		case cur.isLiteral:
			rawVal := cur.literalVal
			if ff.fetchName == "hdr" || ff.fetchName == "req.hdr" {
				rawVal = haproxyLastHeaderCommaItem(rawVal)
			}
			br.trackKey = canonicalizeHAProxyTableTrackKey("str("+rawVal+")", tblSpec)
		default:
			epAt := ep
			switch ff.fetchName {
			case "path":
				epAt.path = cur.epoch
			case "method":
				epAt.method = cur.epoch
			case "hdr", "req.hdr", "fhdr", "req.fhdr":
				// Use epoch-tagged key unique to this conditional write branch.
				br.trackKey = fmt.Sprintf("%s@cw:%d", canonKey, cur.id)
			case "var":
				br.trackKey = fmt.Sprintf("%s@cw:%d", canonKey, cur.id)
			}
			if br.trackKey == "" {
				br.trackKey = haproxyEpochAtomKey(canonKey, ff, epAt)
			}
		}
		branches = append(branches, br)
		negSoFar = append(negSoFar, cur)
		baseEp = cur.prevEpochs
		cur = cur.prev
	}
	baseNeg := make([]*haproxyCondWrite, len(negSoFar))
	copy(baseNeg, negSoFar)
	if classifyHAProxyTrackKeyAvail(rawTrackKey, baseEp) == haproxyKeyAlwaysAbsent {
		branches = append(branches, haproxyTrackKeyBranch{absent: true, negCWs: baseNeg})
	} else {
		branches = append(branches, haproxyTrackKeyBranch{
			trackKey: resolveHAProxyTrackKeyForTable(rawTrackKey, baseEp, tblSpec),
			negCWs:   baseNeg,
		})
	}

	allPresent := true
	firstKey := ""
	allSame := true
	for _, br := range branches {
		if br.absent {
			allPresent = false
			allSame = false
			break
		}
		if firstKey == "" {
			firstKey = br.trackKey
		} else if br.trackKey != firstKey {
			allSame = false
		}
	}
	if allPresent && allSame && firstKey != "" {
		return []haproxyTrackKeyBranch{{trackKey: firstKey}}
	}
	return branches
}

func isHAProxyHeaderSampleFetch(lowerFetch string) bool {
	switch lowerFetch {
	case "hdr", "req.hdr", "fhdr", "req.fhdr",
		"hdr_val", "req.hdr_val", "fhdr_val", "req.fhdr_val",
		"hdr_ip", "req.hdr_ip",
		"hdr_cnt", "req.hdr_cnt", "fhdr_cnt", "req.fhdr_cnt",
		"shdr", "res.hdr", "sfhdr", "res.fhdr",
		"shdr_val", "res.hdr_val", "shdr_ip", "res.hdr_ip",
		"shdr_cnt", "res.hdr_cnt":
		return true
	default:
		return false
	}
}

// canonicalizeHAProxyTrackKey lowercases sample fetch and converter names (and HTTP
// header names inside hdr*/req.hdr*/fhdr* fetches per RFC 9110) while preserving exact
// case of case-sensitive sample arguments such as `str(Api)` vs `str(api)`.
func canonicalizeHAProxyTrackKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	var out strings.Builder
	out.Grow(len(s))
	i := 0
	isFirst := true
	for i < len(s) {
		nameStart := i
		for i < len(s) && s[i] != '(' && s[i] != ',' {
			i++
		}
		name := strings.ToLower(strings.TrimSpace(s[nameStart:i]))
		out.WriteString(name)
		if i < len(s) && s[i] == '(' {
			argStart := i + 1
			depth := 1
			i++
			for i < len(s) && depth > 0 {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				switch s[i] {
				case '(':
					depth++
				case ')':
					depth--
				}
				if depth > 0 {
					i++
				}
			}
			if depth != 0 {
				out.WriteByte('(')
				out.WriteString(s[argStart:])
				return out.String()
			}
			argBody := s[argStart:i]
			i++ // consume ')'
			out.WriteByte('(')
			if isFirst && isHAProxyHeaderSampleFetch(name) {
				if comma := strings.IndexByte(argBody, ','); comma >= 0 {
					out.WriteString(strings.ToLower(argBody[:comma]))
					out.WriteString(argBody[comma:])
				} else {
					out.WriteString(strings.ToLower(argBody))
				}
			} else {
				out.WriteString(argBody)
			}
			out.WriteByte(')')
		}
		isFirst = false
		if i < len(s) && s[i] == ',' {
			out.WriteByte(',')
			i++
		} else if i < len(s) {
			out.WriteString(s[i:])
			break
		}
	}
	return out.String()
}

type haproxyBackendInfo struct {
	blk               haproxySectionBlock
	defaultsACLs      map[string]haproxyNamedACL
	defaultsHasFilter bool
}

func tokenizeHAProxyLineWithQuotes(line string) ([]haproxyTok, bool) {
	var tokens []haproxyTok
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			if c == '\\' {
				if i+1 >= len(line) {
					return nil, false
				}
				i++
				cur.WriteByte(line[i])
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			cur.WriteByte(c)
			continue
		}

		switch c {
		case '#':
			if inToken {
				tokens = append(tokens, haproxyTok{text: cur.String()})
			}
			return tokens, true
		case ' ', '\t', '\r':
			if inToken {
				tokens = append(tokens, haproxyTok{text: cur.String()})
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			inToken = true
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
		default:
			inToken = true
			cur.WriteByte(c)
		}
	}

	if inSingle || inDouble {
		return nil, false
	}
	if inToken {
		tokens = append(tokens, haproxyTok{text: cur.String()})
	}
	return tokens, true
}

func haproxyTokTexts(toks []haproxyTok) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.text
	}
	return out
}

func haproxyOptionArgCount(lowerOpt string) (int, bool) {
	switch lowerOpt {
	case "hdr":
		return 2, true
	case "deny_status", "status", "content-type", "string", "lf-string",
		"file", "lf-file", "errorfile", "errorfiles", "table", "rst-ttl",
		"scheme", "location", "prefix", "code", "set-cookie", "clear-cookie":
		return 1, true
	case "default-errorfiles", "drop-query", "append-slash", "ignore-empty":
		return 0, true
	default:
		return 0, false
	}
}

func isHAProxyPhaseShortCircuit(phase int, lowerAction string) bool {
	if phase == 4 {
		return lowerAction == "allow" || lowerAction == "return" || lowerAction == "redirect"
	}
	return phase >= 1 && phase <= 3 && lowerAction == "accept"
}

func isHAProxyPhaseDenyAction(phase int, lowerAction string) bool {
	if phase == 4 {
		return lowerAction == "deny" || lowerAction == "tarpit" || lowerAction == "silent-drop" || lowerAction == "reject"
	}
	return phase >= 1 && phase <= 3 && (lowerAction == "reject" || lowerAction == "silent-drop")
}

func findHAProxyActionCondition(rest []haproxyTok) (polarity string, condTokens []string, hasCond bool) {
	for i := 0; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i].text))
		if lower == "if" || lower == "unless" {
			return lower, haproxyTokTexts(rest[i+1:]), true
		}
		if argCount, isOpt := haproxyOptionArgCount(lower); isOpt {
			if i+argCount >= len(rest) {
				return "", nil, false
			}
			i += argCount
		}
	}
	return "", nil, false
}

func haproxyPhaseOrder(directive string, args []string) (int, int, bool) {
	switch directive {
	case "tcp-request":
		if len(args) < 2 {
			return 0, 0, false
		}
		switch strings.ToLower(args[0]) {
		case "connection":
			return 1, 1, true
		case "session":
			return 2, 1, true
		case "content":
			return 3, 1, true
		default:
			return 0, 0, false
		}
	case "http-request":
		if len(args) < 1 {
			return 0, 0, false
		}
		return 4, 0, true
	default:
		return 0, 0, false
	}
}

func markHAProxyNestedBool[K comparable](m map[K]map[string]bool, k K, sub string) bool {
	if m[k] == nil {
		m[k] = make(map[string]bool)
	}
	if m[k][sub] {
		return false
	}
	m[k][sub] = true
	return true
}

type haproxyPhaseTableKey struct {
	phase int
	tk    haproxyTableKey
}

type haproxySlotEventRef struct {
	seqPos int
	slot   int
	idx    int
}

type haproxySlotBindStore struct {
	parent               *haproxySlotBindStore
	parentSnap           haproxySlotBindSnap
	seqLen               int
	curPhase             int
	bySlot               map[int][]haproxySlotBindEvent
	byTableKey           map[haproxyTableKey][]haproxySlotEventRef
	globalUncondEntryPos map[haproxyTableKey]int
	phaseUncondEntryPos  map[haproxyPhaseTableKey]int
}

type haproxySlotBindSnap struct {
	store  *haproxySlotBindStore
	seqLen int
	phase  int
}

func newHAProxySlotBindStore() *haproxySlotBindStore {
	return &haproxySlotBindStore{}
}

func (s *haproxySlotBindStore) fork(snap haproxySlotBindSnap) *haproxySlotBindStore {
	return &haproxySlotBindStore{parent: s, parentSnap: snap}
}

func (s *haproxySlotBindStore) setPhase(phase int) {
	s.curPhase = phase
}

func (s *haproxySlotBindStore) appendEvent(slot int, ev haproxySlotBindEvent) {
	ev.seqPos = s.seqLen
	s.seqLen++
	if s.bySlot == nil {
		s.bySlot = make(map[int][]haproxySlotBindEvent)
	}
	s.bySlot[slot] = append(s.bySlot[slot], ev)
}

func (s *haproxySlotBindStore) recordTableKeyEntry(slot int, tk haproxyTableKey) {
	if s.seqLen <= 0 || tk.trackKey == "" {
		return
	}
	evs := s.bySlot[slot]
	if len(evs) == 0 {
		return
	}
	if s.byTableKey == nil {
		s.byTableKey = make(map[haproxyTableKey][]haproxySlotEventRef)
	}
	s.byTableKey[tk] = append(s.byTableKey[tk], haproxySlotEventRef{
		seqPos: s.seqLen - 1,
		slot:   slot,
		idx:    len(evs) - 1,
	})
}

func (s *haproxySlotBindStore) recordUncondEntry(phase int, global bool, tk haproxyTableKey) {
	pos := s.seqLen
	if pos <= 0 {
		return
	}
	if global {
		if s.globalUncondEntryPos == nil {
			s.globalUncondEntryPos = make(map[haproxyTableKey]int)
		}
		if s.globalUncondEntryPos[tk] == 0 {
			s.globalUncondEntryPos[tk] = pos
		}
		return
	}
	if phase > 0 {
		if s.phaseUncondEntryPos == nil {
			s.phaseUncondEntryPos = make(map[haproxyPhaseTableKey]int)
		}
		ptk := haproxyPhaseTableKey{phase: phase, tk: tk}
		if s.phaseUncondEntryPos[ptk] == 0 {
			s.phaseUncondEntryPos[ptk] = pos
		}
	}
}

func (s *haproxySlotBindStore) snapshot() haproxySlotBindSnap {
	return haproxySlotBindSnap{store: s, seqLen: s.seqLen, phase: s.curPhase}
}

func (snap haproxySlotBindSnap) hasGlobalUncondEntry(tk haproxyTableKey) bool {
	if snap.store == nil {
		return false
	}
	if pos := snap.store.globalUncondEntryPos[tk]; pos > 0 && pos <= snap.seqLen {
		return true
	}
	if snap.store.parent != nil {
		return snap.store.parentSnap.hasGlobalUncondEntry(tk)
	}
	return false
}

func (snap haproxySlotBindSnap) hasUncondEntry(tk haproxyTableKey) bool {
	if snap.store == nil {
		return false
	}
	if pos := snap.store.globalUncondEntryPos[tk]; pos > 0 && pos <= snap.seqLen {
		return true
	}
	if snap.phase > 0 {
		if pos := snap.store.phaseUncondEntryPos[haproxyPhaseTableKey{phase: snap.phase, tk: tk}]; pos > 0 && pos <= snap.seqLen {
			return true
		}
	}
	if snap.store.parent != nil {
		return snap.store.parentSnap.hasGlobalUncondEntry(tk)
	}
	return false
}

func (snap haproxySlotBindSnap) tableKeyEvents(tk haproxyTableKey) []haproxySlotEventRef {
	if snap.store == nil || tk.trackKey == "" {
		return nil
	}
	var out []haproxySlotEventRef
	if snap.store.parent != nil {
		out = snap.store.parentSnap.tableKeyEvents(tk)
	}
	refs := snap.store.byTableKey[tk]
	for _, ref := range refs {
		if ref.seqPos >= snap.seqLen {
			break
		}
		globalIdx := ref.idx
		if snap.store.parent != nil {
			globalIdx += snap.store.parentSnap.len(ref.slot)
		}
		out = append(out, haproxySlotEventRef{seqPos: ref.seqPos, slot: ref.slot, idx: globalIdx})
	}
	return out
}

func (snap haproxySlotBindSnap) allEventsMatchTableKey(slot int, globalTbl, trackKey string) bool {
	n := snap.len(slot)
	for i := 0; i < n; i++ {
		ev := snap.at(slot, i)
		if ev.globalTable != globalTbl || ev.trackKey != trackKey {
			return false
		}
	}
	return true
}

func (snap haproxySlotBindSnap) localLen(slot int) int {
	if snap.store == nil || snap.seqLen == 0 || snap.store.bySlot == nil {
		return 0
	}
	evs := snap.store.bySlot[slot]
	n := len(evs)
	if n == 0 {
		return 0
	}
	if evs[n-1].seqPos < snap.seqLen {
		return n
	}
	return sort.Search(n, func(i int) bool {
		return evs[i].seqPos >= snap.seqLen
	})
}

func (snap haproxySlotBindSnap) len(slot int) int {
	if snap.store == nil {
		return 0
	}
	n := snap.localLen(slot)
	if snap.store.parent != nil {
		n += snap.store.parentSnap.len(slot)
	}
	return n
}

func (snap haproxySlotBindSnap) at(slot, idx int) haproxySlotBindEvent {
	s := snap.store
	if s.parent != nil {
		pLen := s.parentSnap.len(slot)
		if idx < pLen {
			return s.parentSnap.at(slot, idx)
		}
		idx -= pLen
	}
	return s.bySlot[slot][idx]
}

func (snap haproxySlotBindSnap) allEventsStoreRate(slot int, rateType string) bool {
	n := snap.len(slot)
	if n == 0 {
		return false
	}
	for i := 0; i < n; i++ {
		if !snap.at(slot, i).rates[rateType] {
			return false
		}
	}
	return true
}

type haproxySlotBindEvent struct {
	id              int
	seqPos          int
	slot            int
	tableName       string // canonical in ctx's section namespace
	globalTable     string // canonical in frontend's global table namespace
	rawTrackKey     string // original raw key expression for availability checks
	trackKey        string // resolved key identity at binding position
	rates           map[string]bool
	hasCond         bool
	polarity        string
	condTokens      []string
	priorShortCircs []haproxyPhase4Rule
	ctx             *haproxyEvalContext
	fetchState      func(haproxyRateFetch) haproxyFetchConstState
	scBaseState     func(haproxyRateFetch) haproxyFetchConstState
	zeroCanonFetch  func(haproxyRateFetch) bool
	epochs          haproxyMutationEpochs
	slotBinds       haproxySlotBindSnap
	keyPosCW        *haproxyCondWrite
	keyNegCWs       []*haproxyCondWrite
}

type haproxySlotBindAssert struct {
	binds       haproxySlotBindSnap
	slot        int
	targetTable string
	targetKey   string
}

func haproxyHasNonTerminalRule(rules []haproxyPhase4Rule) bool {
	for _, r := range rules {
		if !r.isTerminal {
			return true
		}
	}
	return false
}

func haproxyFreezePhase4Rules(rules []haproxyPhase4Rule) []haproxyPhase4Rule {
	if len(rules) == 0 {
		return nil
	}
	return rules[:len(rules):len(rules)]
}

type haproxyPhase4Rule struct {
	id             int
	isTerminal     bool
	rest           []haproxyTok
	hasNoCond      bool
	polarity       string
	parsedBranches [][]haproxyCondTerm
	epochs         haproxyMutationEpochs
	slotBinds      haproxySlotBindSnap
}

func preparseHAProxyPhase4Rule(r *haproxyPhase4Rule) {
	if r.hasNoCond || r.parsedBranches != nil {
		return
	}
	pol, condTokens, hasCond := findHAProxyActionCondition(r.rest)
	if !hasCond {
		r.hasNoCond = true
		return
	}
	r.polarity = pol
	r.parsedBranches = parseHAProxyCondBranches(condTokens)
}

type haproxyPhaseTrivialState struct {
	eligible   bool
	singletons map[string]bool
	byAnchor   map[string][][]string
	seenMulti  map[string]bool
}

func newHAProxyPhaseTrivialState() haproxyPhaseTrivialState {
	return haproxyPhaseTrivialState{eligible: true}
}

func haproxySimplePureSymbolicAtomKey(term haproxyCondTerm, ctx *haproxyEvalContext, ep haproxyMutationEpochs) (string, bool) {
	if ctx == nil || ep.mutExhausted {
		return "", false
	}
	if term.isAnon {
		if len(term.anonTokens) == 0 {
			return "", false
		}
		if len(term.anonTokens) == 1 {
			switch strings.ToLower(term.anonTokens[0]) {
			case "always_true", "always_false":
				return "", false
			}
		}
		if _, isRate := parseHAProxyRatePredicates(term.anonTokens); isRate {
			return "", false
		}
		if isHAProxyDirectFoundPred(term.anonTokens) {
			return "", false
		}
		baseKey := term.anonKey
		if baseKey == "" {
			baseKey = haproxyNormalizedAnonKey(term.anonTokens)
		}
		if baseKey == "" {
			return "", false
		}
		ff := haproxyParseFetchField(term.anonTokens[0])
		if isHAProxyHdrCntFetch(ff.fetchName) {
			return "", false
		}
		if !ep.fieldIsPureSymbolic(ff) {
			return "", false
		}
		return haproxyEpochAtomKey(baseKey, ff, ep), true
	}

	switch strings.ToUpper(term.aclName) {
	case "TRUE", "FALSE":
		return "", false
	}
	acl, ok := lookupHAProxyNamedACL(term.aclName, ctx.sectionACLs, ctx.defaultsACLs)
	if !ok || (len(acl.ratePreds) == 0 && len(acl.nonRateKeys) == 0 && !acl.alwaysTrue && !acl.alwaysFalse) {
		if !ok {
			if bToks, okB := haproxyBuiltinACLTokens(term.aclName); okB {
				baseKey := haproxyNormalizedAnonKey(bToks)
				if baseKey == "" {
					return "", false
				}
				ff := haproxyParseFetchField(bToks[0])
				if !ep.fieldIsPureSymbolic(ff) {
					return "", false
				}
				return haproxyEpochAtomKey(baseKey, ff, ep), true
			}
		}
		dom := haproxyBuiltinACLDomains(term.aclName)
		ff := haproxyFetchField{dom: dom}
		if ep.fieldCondExhausted(ff) {
			return "", false
		}
		return haproxyEpochAtomKey(ctx.aclScope+"acl:"+strings.TrimSpace(term.aclName), ff, ep), true
	}
	if acl.alwaysTrue || acl.alwaysFalse || len(acl.ratePreds) > 0 || !acl.hasNonRate || acl.nonRateCapped || len(acl.nonRateKeys) != 1 {
		return "", false
	}
	nk := acl.nonRateKeys[0]
	if len(nk.tokens) == 0 || nk.key == "" {
		return "", false
	}
	ff := haproxyParseFetchField(nk.tokens[0])
	if !ep.fieldIsPureSymbolic(ff) {
		return "", false
	}
	return haproxyEpochAtomKey(nk.key, ff, ep), true
}

func (t *haproxyPhaseTrivialState) addBlocker(sc haproxyPhase4Rule, ctx *haproxyEvalContext) {
	if !t.eligible {
		return
	}
	invalidate := func() {
		t.eligible = false
		t.singletons = nil
		t.byAnchor = nil
		t.seenMulti = nil
	}
	if sc.hasNoCond || sc.polarity != "if" || len(sc.parsedBranches) == 0 || sc.epochs.mutExhausted {
		invalidate()
		return
	}
	newBranches := make([][]string, 0, len(sc.parsedBranches))
	for _, br := range sc.parsedBranches {
		if len(br) == 0 {
			invalidate()
			return
		}
		var posAtoms []string
		for _, term := range br {
			key, ok := haproxySimplePureSymbolicAtomKey(term, ctx, sc.epochs)
			if !ok {
				invalidate()
				return
			}
			if !term.negated {
				posAtoms = append(posAtoms, key)
			}
		}
		if len(posAtoms) == 0 {
			invalidate()
			return
		}
		if len(posAtoms) > 1 {
			sort.Strings(posAtoms)
			w := 1
			for i := 1; i < len(posAtoms); i++ {
				if posAtoms[i] != posAtoms[w-1] {
					posAtoms[w] = posAtoms[i]
					w++
				}
			}
			posAtoms = posAtoms[:w]
		}
		newBranches = append(newBranches, posAtoms)
	}
	for _, posAtoms := range newBranches {
		if len(posAtoms) == 1 {
			if t.singletons == nil {
				t.singletons = make(map[string]bool)
			}
			t.singletons[posAtoms[0]] = true
			continue
		}
		subsumed := false
		for _, k := range posAtoms {
			if t.singletons[k] {
				subsumed = true
				break
			}
		}
		if subsumed {
			continue
		}
		var sb strings.Builder
		for _, k := range posAtoms {
			sb.WriteString(strconv.Itoa(len(k)))
			sb.WriteByte(':')
			sb.WriteString(k)
		}
		sig := sb.String()
		if t.seenMulti[sig] {
			continue
		}
		if t.seenMulti == nil {
			t.seenMulti = make(map[string]bool)
		}
		t.seenMulti[sig] = true
		if t.byAnchor == nil {
			t.byAnchor = make(map[string][][]string)
		}
		anchor := posAtoms[0]
		bestLen := len(t.byAnchor[anchor])
		for _, k := range posAtoms[1:] {
			if l := len(t.byAnchor[k]); l < bestLen {
				anchor = k
				bestLen = l
			}
		}
		t.byAnchor[anchor] = append(t.byAnchor[anchor], posAtoms)
	}
}

func (t *haproxyPhaseTrivialState) targetTriviallySAT(target haproxyRuleInput) bool {
	if !t.eligible || target.epochs.mutExhausted || target.ctx == nil {
		return false
	}
	polarity, branches, hasCond := haproxyRuleCondition(target)
	if !hasCond || len(branches) == 0 {
		return false
	}
	type resolvedTerm struct {
		key     string
		negated bool
	}
	resolved := make([][]resolvedTerm, len(branches))
	for i, br := range branches {
		if len(br) == 0 {
			return false
		}
		rbr := make([]resolvedTerm, len(br))
		for j, term := range br {
			key, ok := haproxySimplePureSymbolicAtomKey(term, target.ctx, target.epochs)
			if !ok {
				return false
			}
			rbr[j] = resolvedTerm{key: key, negated: term.negated}
		}
		resolved[i] = rbr
	}
	if polarity == "if" {
		for _, rbr := range resolved {
			pos := make(map[string]bool, len(rbr))
			neg := make(map[string]bool, len(rbr))
			branchOK := true
			for _, rt := range rbr {
				if !rt.negated {
					if t.singletons[rt.key] || neg[rt.key] {
						branchOK = false
						break
					}
					pos[rt.key] = true
				} else {
					if pos[rt.key] {
						branchOK = false
						break
					}
					neg[rt.key] = true
				}
			}
			if branchOK && len(pos) >= 2 && len(t.byAnchor) > 0 {
				for k := range pos {
					for _, bAtoms := range t.byAnchor[k] {
						if len(bAtoms) > len(pos) {
							continue
						}
						allInPos := true
						for _, ba := range bAtoms {
							if !pos[ba] {
								allInPos = false
								break
							}
						}
						if allInPos {
							branchOK = false
							break
						}
					}
					if !branchOK {
						break
					}
				}
			}
			if branchOK {
				return true
			}
		}
		return false
	}
	if polarity == "unless" {
		for _, rbr := range resolved {
			hasPos := false
			for _, rt := range rbr {
				if !rt.negated {
					hasPos = true
					break
				}
			}
			if !hasPos {
				return false
			}
		}
		return true
	}
	return false
}

type haproxyUseBackendRule struct {
	backendName string
	isDynamic   bool
	fromFormat  bool
	parts       []haproxyBackendExprPart
	rest        []haproxyTok
}

func remapHAProxyTableName(raw, fromSection, toSection string) string {
	actual := strings.TrimSpace(raw)
	if actual == "" {
		actual = strings.TrimSpace(fromSection)
	}
	if actual != "" && actual == strings.TrimSpace(toSection) {
		return ""
	}
	return actual
}

func haproxyApplyPhaseMutation(
	act haproxyMutationAction,
	phaseShortCircuits []haproxyPhase4Rule,
	phaseBlockerInputs []haproxyRuleInput,
	phaseTriv *haproxyPhaseTrivialState,
	phaseAllowedRates map[haproxyRateFetch][]haproxyRateInterval,
	ctx *haproxyEvalContext,
	fetchState func(haproxyRateFetch) haproxyFetchConstState,
	zeroCanonFetch func(haproxyRateFetch) bool,
	epochs *haproxyMutationEpochs,
	crossPhaseEpochs *haproxyMutationEpochs,
	slotBinds haproxySlotBindSnap,
	nextCWID *int,
	sectionPrepWork *int,
) {
	hasNonTerm := haproxyHasNonTerminalRule(phaseShortCircuits)
	if act.condRest == nil {
		epochs.applyUncond(act)
		if crossPhaseEpochs != nil {
			if !hasNonTerm {
				crossPhaseEpochs.applyUncond(act)
			} else {
				crossPhaseEpochs.applyOpaque(act)
			}
		}
		return
	}
	mPol, mCond, hasMCond := findHAProxyActionCondition(act.condRest)
	if !hasMCond {
		epochs.applyUncond(act)
		if crossPhaseEpochs != nil {
			if !hasNonTerm {
				crossPhaseEpochs.applyUncond(act)
			} else {
				crossPhaseEpochs.applyOpaque(act)
			}
		}
		return
	}
	if haproxyConditionIsAlwaysFalse(mPol, mCond, ctx.sectionACLs, ctx.defaultsACLs, ctx.canon, fetchState) ||
		haproxyConditionIsShadowed(mPol, mCond, ctx.sectionACLs, ctx.defaultsACLs, ctx.canon, phaseAllowedRates, fetchState) {
		return
	}
	target := haproxyRuleInput{
		hasParsedCond:  true,
		polarity:       mPol,
		condTokens:     mCond,
		ctx:            ctx,
		fetchState:     fetchState,
		zeroCanonFetch: zeroCanonFetch,
		epochs:         *epochs,
		slotBinds:      slotBinds,
	}
	if sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork {
		return
	}
	if phaseTriv == nil || !phaseTriv.targetTriviallySAT(target) {
		if haproxyEvalSinglePhaseRule(phaseBlockerInputs, &target, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork) == haproxySATFalse {
			return
		}
	}
	if haproxyConditionIsUnconditionallyTrue(mPol, mCond, ctx.sectionACLs, ctx.defaultsACLs, ctx.canon, fetchState) {
		epochs.applyUncond(act)
		if crossPhaseEpochs != nil {
			if !hasNonTerm {
				crossPhaseEpochs.applyUncond(act)
			} else {
				crossPhaseEpochs.applyOpaque(act)
			}
		}
		return
	}
	cwID := *nextCWID
	*nextCWID++
	epochs.applyCond(act, cwID, slotBinds, ctx, fetchState, zeroCanonFetch, mPol, mCond)
	if crossPhaseEpochs != nil {
		if !hasNonTerm {
			crossPhaseEpochs.applyCond(act, cwID, slotBinds, ctx, fetchState, zeroCanonFetch, mPol, mCond)
		} else {
			crossPhaseEpochs.applyOpaque(act)
		}
	}
}

func haproxyGPCIncCandidateKeys(slotBinds haproxySlotBindSnap, slot int, gpcRate string) []haproxyTableKey {
	var out []haproxyTableKey
	seen := make(map[haproxyTableKey]bool)
	n := slotBinds.len(slot)
	for i := 0; i < n; i++ {
		ev := slotBinds.at(slot, i)
		if !ev.rates[gpcRate] {
			continue
		}
		tk := haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}
		if !seen[tk] {
			seen[tk] = true
			out = append(out, tk)
		}
	}
	return out
}

type haproxyStickWrite struct {
	tbl        string
	hasCond    bool
	polarity   string
	condTokens []string
}

func findHAProxyStickCondition(rest []haproxyTok) (polarity string, condTokens []string, hasCond bool) {
	// `stick <on|store-request|store-response> <pattern> [table <name>] [if|unless <cond>]`
	for i := 2; i < len(rest); i++ {
		lower := strings.ToLower(strings.TrimSpace(rest[i].text))
		if lower == "table" {
			i++
			continue
		}
		if lower == "if" || lower == "unless" {
			return lower, haproxyTokTexts(rest[i+1:]), true
		}
	}
	return "", nil, false
}

func collectHAProxyStickDirectives(blk haproxySectionBlock, hasLocal bool, namedStickTableExists map[string]bool) []haproxyStickWrite {
	var out []haproxyStickWrite
	for idx, e := range blk.Entries {
		if e.Directive != "stick" || len(e.Args) < 2 {
			continue
		}
		sub := strings.ToLower(strings.TrimSpace(e.Args[0]))
		if sub != "on" && sub != "store-request" && sub != "store-response" {
			continue
		}
		target := ""
		for i := 1; i+1 < len(e.Args); i++ {
			if strings.EqualFold(strings.TrimSpace(e.Args[i]), "table") {
				target = strings.TrimSpace(e.Args[i+1])
				break
			}
		}
		tbl := ""
		if target == "" {
			if !hasLocal {
				continue
			}
		} else {
			if !namedStickTableExists[target] {
				continue
			}
			if hasLocal && blk.Name != "" && target == blk.Name {
				tbl = ""
			} else {
				tbl = target
			}
		}
		pol, condToks, hasCond := findHAProxyStickCondition(blk.EntryTokens[idx])
		out = append(out, haproxyStickWrite{
			tbl:        tbl,
			hasCond:    hasCond,
			polarity:   pol,
			condTokens: condToks,
		})
	}
	return out
}

type haproxyBackendExprPart struct {
	isExpr bool
	text   string
}

func applyHAProxySimpleCaseConvs(val, convTail string) (string, bool) {
	tail := strings.TrimSpace(convTail)
	if tail == "" {
		return val, true
	}
	if !strings.HasPrefix(tail, ",") {
		return "", false
	}
	for _, conv := range strings.Split(tail[1:], ",") {
		switch strings.ToLower(strings.TrimSpace(conv)) {
		case "lower":
			val = strings.ToLower(val)
		case "upper":
			val = strings.ToUpper(val)
		default:
			return "", false
		}
	}
	return val, true
}

func evalHAProxyConstBackendSample(inner string) (string, bool) {
	s := strings.TrimSpace(inner)
	if len(s) < 5 || !strings.EqualFold(s[:4], "str(") {
		return "", false
	}
	depth := 1
	closeIdx := -1
	for i := 4; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closeIdx = i
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx < 0 {
		return "", false
	}
	return applyHAProxySimpleCaseConvs(s[4:closeIdx], s[closeIdx+1:])
}

func parseHAProxyBackendExprParts(raw string) []haproxyBackendExprPart {
	var parts []haproxyBackendExprPart
	var litBuf strings.Builder
	flushLit := func() {
		if litBuf.Len() == 0 {
			return
		}
		parts = append(parts, haproxyBackendExprPart{isExpr: false, text: litBuf.String()})
		litBuf.Reset()
	}
	i := 0
	for i < len(raw) {
		pct := strings.IndexByte(raw[i:], '%')
		if pct < 0 {
			litBuf.WriteString(raw[i:])
			break
		}
		if pct > 0 {
			litBuf.WriteString(raw[i : i+pct])
		}
		i += pct
		if i+1 >= len(raw) {
			litBuf.WriteByte('%')
			break
		}
		if raw[i+1] == '%' {
			litBuf.WriteByte('%')
			i += 2
			continue
		}
		if raw[i+1] != '[' {
			flushLit()
			parts = append(parts, haproxyBackendExprPart{isExpr: true, text: raw[i : i+2]})
			i += 2
			continue
		}
		j := i + 2
		parenDepth := 0
		closed := false
		for j < len(raw) {
			if raw[j] == '\\' && j+1 < len(raw) {
				j += 2
				continue
			}
			switch raw[j] {
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case ']':
				if parenDepth == 0 {
					closed = true
				}
			}
			if closed {
				break
			}
			j++
		}
		if !closed {
			flushLit()
			parts = append(parts, haproxyBackendExprPart{isExpr: true, text: raw[i:]})
			break
		}
		inner := strings.TrimSpace(raw[i+2 : j])
		if lit, ok := evalHAProxyConstBackendSample(inner); ok {
			litBuf.WriteString(lit)
		} else {
			flushLit()
			parts = append(parts, haproxyBackendExprPart{isExpr: true, text: inner})
		}
		i = j + 1
	}
	flushLit()
	return parts
}

func resolveHAProxyStaticBackendExpr(raw string) (name string, isStatic, fromFormat bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false
	}
	if !strings.Contains(s, "%") {
		return s, true, false
	}
	parts := parseHAProxyBackendExprParts(s)
	if len(parts) == 0 {
		return "", true, true
	}
	if len(parts) == 1 && !parts[0].isExpr {
		return strings.TrimSpace(parts[0].text), true, true
	}
	return "", false, true
}

func haproxyBackendPartsCanMatch(parts []haproxyBackendExprPart, beName string) bool {
	if beName == "" || len(parts) == 0 {
		return false
	}
	if len(parts) == 1 && !parts[0].isExpr {
		return parts[0].text == beName
	}
	rem := beName
	start := 0
	end := len(parts)
	if !parts[0].isExpr {
		if !strings.HasPrefix(rem, parts[0].text) {
			return false
		}
		rem = rem[len(parts[0].text):]
		start = 1
	}
	if end > start && !parts[end-1].isExpr {
		if !strings.HasSuffix(rem, parts[end-1].text) {
			return false
		}
		rem = rem[:len(rem)-len(parts[end-1].text)]
		end--
	}
	for k := start; k < end; k++ {
		if parts[k].isExpr {
			continue
		}
		idx := strings.Index(rem, parts[k].text)
		if idx < 0 {
			return false
		}
		rem = rem[idx+len(parts[k].text):]
	}
	return true
}

func resolveHAProxySampleAtEpochs(expr string, ep haproxyMutationEpochs) (val string, resolved bool) {
	s := strings.TrimSpace(expr)
	if s == "" || strings.HasPrefix(s, "%") {
		return "", false
	}
	// Split base sample fetch from optional trailing converters (e.g. req.hdr(X-Pool),lower).
	i := 0
	parenDepth := 0
	convIdx := -1
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) {
			i += 2
			continue
		}
		switch s[i] {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case ',':
			if parenDepth == 0 {
				convIdx = i
			}
		}
		if convIdx >= 0 {
			break
		}
		i++
	}
	baseExpr := s
	convTail := ""
	if convIdx >= 0 {
		baseExpr = strings.TrimSpace(s[:convIdx])
		convTail = s[convIdx:]
	}
	ff := haproxyParseFetchField(baseExpr)
	if ff.hasConv {
		return "", false
	}
	var rawVal string
	haveVal := false
	switch {
	case (ff.fetchName == "hdr" || ff.fetchName == "req.hdr") && ff.hdrName != "" && !ff.hdrHasOcc:
		if kh, ok := ep.knownHdr(ff.hdrName); ok {
			switch {
			case kh.deleted:
				rawVal = ""
				haveVal = true
			case kh.hasLastLine():
				rawVal = haproxyLastHeaderCommaItem(kh.lastLine())
				haveVal = true
			case kh.hasVal:
				rawVal = haproxyLastHeaderCommaItem(kh.val)
				haveVal = true
			}
		}
	case (ff.fetchName == "fhdr" || ff.fetchName == "req.fhdr") && ff.hdrName != "" && !ff.hdrHasOcc:
		if kh, ok := ep.knownHdr(ff.hdrName); ok {
			switch {
			case kh.deleted:
				rawVal = ""
				haveVal = true
			case kh.hasLastLine():
				rawVal = kh.lastLine()
				haveVal = true
			case kh.hasVal:
				rawVal = kh.val
				haveVal = true
			}
		}
	case ff.fetchName == "var" && ff.varName != "":
		if ep.isUninitTxnVar(ff.varName) {
			rawVal = ""
			haveVal = true
		} else if kv, ok := ep.knownVar(ff.varName); ok {
			switch {
			case kv.deleted:
				rawVal = ""
				haveVal = true
			case kv.hasVal:
				rawVal = kv.val
				haveVal = true
			}
		}
	case ff.fetchName == "path" && ep.hasKnownPath:
		rawVal = ep.knownPath
		haveVal = true
	case ff.fetchName == "method" && ep.hasKnownMethod:
		rawVal = ep.knownMethod
		haveVal = true
	}
	if !haveVal {
		return "", false
	}
	return applyHAProxySimpleCaseConvs(rawVal, convTail)
}

func resolveHAProxyBackendPartsAtEpochs(parsed []haproxyBackendExprPart, ep haproxyMutationEpochs, maxKnownLen int) (parts []haproxyBackendExprPart, allResolved bool, resolvedVal string) {
	var out []haproxyBackendExprPart
	var litBuf strings.Builder
	flushLit := func() {
		if litBuf.Len() == 0 {
			return
		}
		out = append(out, haproxyBackendExprPart{isExpr: false, text: litBuf.String()})
		litBuf.Reset()
	}
	knownBytes := 0
	hasExpr := false
	for _, p := range parsed {
		var lit string
		if !p.isExpr {
			lit = p.text
		} else if val, ok := resolveHAProxySampleAtEpochs(p.text, ep); ok {
			lit = val
		} else {
			flushLit()
			hasExpr = true
			out = append(out, p)
			continue
		}
		if lit == "" {
			continue
		}
		knownBytes += len(lit)
		if maxKnownLen > 0 && knownBytes > maxKnownLen {
			// Exceeds every known backend name in the config; guaranteed to resolve
			// to a missing backend name (triggering fallback to default_backend).
			return nil, true, ""
		}
		litBuf.WriteString(lit)
	}
	flushLit()
	if !hasExpr {
		if len(out) == 0 {
			return nil, true, ""
		}
		return out, true, strings.TrimSpace(out[0].text)
	}
	return out, false, ""
}

type haproxySimpleRoutingInfo struct {
	sig       string
	isDynamic bool
}

func haproxySimpleRoutingKey(blk haproxySectionBlock, defaultsGen int, namedStickTableExists map[string]bool) (haproxySimpleRoutingInfo, bool) {
	if blk.Name != "" && namedStickTableExists[blk.Name] {
		return haproxySimpleRoutingInfo{}, false
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "d%d", defaultsGen)
	var defaultBE string
	hasRoute := false
	isDyn := false
	for idx, e := range blk.Entries {
		if _, _, okPhase := haproxyPhaseOrder(e.Directive, e.Args); okPhase {
			return haproxySimpleRoutingInfo{}, false
		}
		switch e.Directive {
		case "stick-table", "acl", "stick":
			return haproxySimpleRoutingInfo{}, false
		case "default_backend":
			if len(e.Args) < 1 {
				return haproxySimpleRoutingInfo{}, false
			}
			defaultBE = strings.TrimSpace(e.Args[0])
			if defaultBE != "" {
				hasRoute = true
			}
		case "use_backend":
			if len(e.Args) < 1 {
				return haproxySimpleRoutingInfo{}, false
			}
			raw := strings.TrimSpace(e.Args[0])
			if raw == "" {
				continue
			}
			hasRoute = true
			if staticName, isStatic, fromFormat := resolveHAProxyStaticBackendExpr(raw); isStatic {
				if fromFormat {
					sb.WriteString("\x00uf:")
				} else {
					sb.WriteString("\x00us:")
				}
				sb.WriteString(staticName)
			} else {
				isDyn = true
				sb.WriteString("\x00ud:")
				sb.WriteString(raw)
			}
			for _, tok := range blk.EntryTokens[idx][1:] {
				sb.WriteByte('\x01')
				sb.WriteString(tok.text)
			}
		}
	}
	if !hasRoute {
		return haproxySimpleRoutingInfo{}, false
	}
	if defaultBE != "" {
		sb.WriteString("\x00def:")
		sb.WriteString(defaultBE)
	}
	return haproxySimpleRoutingInfo{sig: sb.String(), isDynamic: isDyn}, true
}

// collectHAProxySyntacticTableWriters performs a fast O(entries) phase-aware scan
// returning the existing named stick-tables that `blk` might populate directly,
// which of those are unconditional direct writes before any phase blocking rules,
// and whether an unconditional terminal denial kills all requests before routing.
func collectHAProxySyntacticTableWriters(blk haproxySectionBlock, namedStickTableExists map[string]bool) (writers []string, uncondDirect map[string]bool, reqDead bool) {
	hasLocal := false
	for _, e := range blk.Entries {
		if e.Directive == "stick-table" {
			hasLocal = true
			break
		}
	}
	var seen map[string]bool
	mark := func(tbl string, isUncond bool) {
		if tbl == "" || !namedStickTableExists[tbl] {
			return
		}
		if seen == nil {
			seen = make(map[string]bool)
		}
		if !seen[tbl] {
			seen[tbl] = true
			writers = append(writers, tbl)
		}
		if isUncond {
			if uncondDirect == nil {
				uncondDirect = make(map[string]bool)
			}
			uncondDirect[tbl] = true
		}
	}
	anyPriorBlocking := false
	for phase := 1; phase <= 4 && !reqDead; phase++ {
		phaseDead := false
		phaseHadNonTerm := false
		phaseHadBlocking := false
		for idx, e := range blk.Entries {
			p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
			if !okPhase || p != phase {
				continue
			}
			if phaseDead {
				break
			}
			action := strings.ToLower(e.Args[actionIdx])
			rest := blk.EntryTokens[idx][actionIdx+1:]
			isSC := isHAProxyPhaseShortCircuit(phase, action)
			isDeny := isHAProxyPhaseDenyAction(phase, action)
			if isSC || isDeny {
				phaseHadBlocking = true
				anyPriorBlocking = true
				isTerm := isDeny || (phase == 4 && (action == "return" || action == "redirect"))
				_, _, hasCond := findHAProxyActionCondition(rest)
				if !hasCond {
					phaseDead = true
					if isTerm && !phaseHadNonTerm {
						reqDead = true
					}
				} else if !isTerm {
					phaseHadNonTerm = true
				}
				continue
			}
			if _, okSlot := parseHAProxyTrackSCSlot(action); okSlot {
				rawKey, tbl, hasCond, _, _, okArgs := parseHAProxyTrackSCArgs(rest)
				if !okArgs {
					continue
				}
				isUncond := !anyPriorBlocking && !phaseHadBlocking && !hasCond &&
					classifyHAProxyTrackKeyAvail(rawKey, haproxyMutationEpochs{}) == haproxyKeyAlwaysPresent
				if tbl == "" {
					if hasLocal && blk.Name != "" {
						mark(blk.Name, isUncond)
					}
				} else {
					mark(tbl, isUncond)
				}
			}
		}
	}
	if !reqDead {
		for idx, e := range blk.Entries {
			if e.Directive != "stick" || len(e.Args) < 2 {
				continue
			}
			sub := strings.ToLower(strings.TrimSpace(e.Args[0]))
			if sub != "on" && sub != "store-request" && sub != "store-response" {
				continue
			}
			target := ""
			for i := 1; i+1 < len(e.Args); i++ {
				if strings.EqualFold(strings.TrimSpace(e.Args[i]), "table") {
					target = strings.TrimSpace(e.Args[i+1])
					break
				}
			}
			if target == "" && hasLocal && blk.Name != "" {
				target = blk.Name
			}
			_, _, hasCond := findHAProxyStickCondition(blk.EntryTokens[idx])
			mark(target, !anyPriorBlocking && !hasCond)
		}
	}
	return writers, uncondDirect, reqDead
}

func collectHAProxyReferencedTables(
	blk haproxySectionBlock,
	hasLocalStickTable bool,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	namedStickTableExists map[string]bool,
) map[string]bool {
	out := make(map[string]bool)
	add := func(tbl string) {
		if tbl != "" && namedStickTableExists[tbl] {
			out[tbl] = true
		}
	}
	if hasLocalStickTable && blk.Name != "" {
		add(blk.Name)
	}
	for _, acl := range sectionACLs {
		for _, p := range acl.ratePreds {
			add(p.fetch.tableName)
		}
	}
	for _, acl := range defaultsACLs {
		for _, p := range acl.ratePreds {
			add(p.fetch.tableName)
		}
	}
	for _, e := range blk.Entries {
		for i, a := range e.Args {
			if strings.EqualFold(strings.TrimSpace(a), "table") && i+1 < len(e.Args) {
				add(strings.TrimSpace(e.Args[i+1]))
			}
			open := strings.IndexByte(a, '(')
			closeIdx := strings.LastIndexByte(a, ')')
			if open >= 0 && closeIdx > open {
				inner := a[open+1 : closeIdx]
				if comma := strings.LastIndexByte(inner, ','); comma >= 0 {
					add(strings.TrimSpace(inner[comma+1:]))
				} else {
					add(strings.TrimSpace(inner))
				}
			}
		}
	}
	return out
}

func verifyHAProxySectionTableWriters(
	blkIdx int,
	blk haproxySectionBlock,
	defaultsACLs map[string]haproxyNamedACL,
	defaultsHasFilter bool,
	namedStickTables map[string]map[string]bool,
	namedStickTableExists map[string]bool,
	namedStickTableSpecs map[string]haproxyStickTableKeySpec,
	backendBlocks map[string][]haproxyBackendInfo,
	backendTargetExists map[string]bool,
	maxBackendNameLen int,
	backendSyntacticWriters map[string][]string,
	dynTargetBackends map[string]bool,
	hasExternalWriter func(curBlkIdx int, targetNamedTbl string, callerSkippedActive *bool, callerBudgetExhausted *bool, callerIncomplete *bool) bool,
	budget int,
) (written map[string]bool, depSkippedActive bool, sharedBudgetExhausted bool, candIncomplete bool, usedPrep int) {
	if budget <= 0 {
		return nil, false, true, false, 0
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
	childBudgetExhausted := false
	childIncomplete := false
	externalHasEntry := func(globalTbl string) bool {
		if hasExternalWriter == nil {
			return false
		}
		targetTbl := globalTbl
		if targetTbl == "" {
			if !hasLocalStickTable || blk.Name == "" {
				return false
			}
			targetTbl = blk.Name
		}
		return hasExternalWriter(blkIdx, targetTbl, &depSkippedActive, &childBudgetExhausted, &childIncomplete)
	}
	initPrep := 0
	if budget < haproxyMaxSectionSATPrepWork {
		initPrep = haproxyMaxSectionSATPrepWork - budget
	}
	localPrepWork := initPrep
	mutWrites := 0
	secHadSATUnknown := false
	_, everTrackedEntryTables, _, _, secBudgetExhausted := collectHAProxySectionReachability(
		blk, hasLocalStickTable, localStoredRates, localStickTableSpec,
		sectionACLs, defaultsACLs, defaultsHasFilter,
		namedStickTables, namedStickTableExists, namedStickTableSpecs, externalHasEntry, backendBlocks,
		backendTargetExists, maxBackendNameLen, backendSyntacticWriters, dynTargetBackends,
		&localPrepWork, &mutWrites, &secHadSATUnknown,
	)
	usedPrep = (localPrepWork - initPrep) + mutWrites + 1
	sharedBudgetExhausted = secBudgetExhausted || childBudgetExhausted
	candIncomplete = secHadSATUnknown || childIncomplete
	if len(everTrackedEntryTables) == 0 {
		return nil, depSkippedActive, sharedBudgetExhausted, candIncomplete, usedPrep
	}
	written = make(map[string]bool, len(everTrackedEntryTables))
	for tbl := range everTrackedEntryTables {
		if tbl == "" {
			if hasLocalStickTable && blk.Name != "" {
				written[blk.Name] = true
			}
		} else {
			written[tbl] = true
		}
	}
	return written, depSkippedActive, sharedBudgetExhausted, candIncomplete, usedPrep
}

func collectHAProxySectionReachability(
	blk haproxySectionBlock,
	hasLocalStickTable bool,
	localStoredRates map[string]bool,
	localStickTableSpec haproxyStickTableKeySpec,
	sectionACLs, defaultsACLs map[string]haproxyNamedACL,
	defaultsHasFilter bool,
	namedStickTables map[string]map[string]bool,
	namedStickTableExists map[string]bool,
	namedStickTableSpecs map[string]haproxyStickTableKeySpec,
	externalTableHasEntry func(globalTbl string) bool,
	backendBlocks map[string][]haproxyBackendInfo,
	backendTargetExists map[string]bool,
	maxBackendNameLen int,
	backendSyntacticWriters map[string][]string,
	dynTargetBackends map[string]bool,
	sectionPrepWork *int,
	sectionMutWrites *int,
	hadSATUnknown *bool,
) (
	everTrackedTables map[string]map[string]bool,
	everTrackedEntryTables map[string]bool,
	everGPCIncTables map[string]map[string]bool,
	everGPCIncKeys map[haproxyTableKey]map[string]bool,
	budgetExhausted bool,
) {
	everTrackedTables = make(map[string]map[string]bool)
	everTrackedEntryTables = make(map[string]bool)
	everGPCIncSlots := make(map[int]map[string]bool)
	everGPCIncTables = make(map[string]map[string]bool)
	everGPCIncKeys = make(map[haproxyTableKey]map[string]bool)

	isSectionBudgetBlown := func() bool {
		return sectionPrepWork != nil && *sectionPrepWork > haproxyMaxSectionSATPrepWork
	}
	noteSATRes := func(res haproxySATResult) haproxySATResult {
		if res == haproxySATUnknown && hadSATUnknown != nil {
			*hadSATUnknown = true
		}
		return res
	}

	const unnamedFrontSentinel = "\x00unnamed_frontend"
	const unnamedBackSentinel = "\x00unnamed_backend"

	// Record `default_backend` first (HAProxy applies it regardless of line order),
	// then ordered `use_backend` rules in this section.
	var feUseBackends []haproxyUseBackendRule
	var feDefaultBackend string
	for _, e := range blk.Entries {
		if e.Directive == "default_backend" && len(e.Args) >= 1 {
			if name := strings.TrimSpace(e.Args[0]); name != "" {
				feDefaultBackend = name
			}
		}
	}
	refBackendsSet := make(map[string]bool)
	for idx, e := range blk.Entries {
		if e.Directive != "use_backend" || len(e.Args) < 1 {
			continue
		}
		rawName := strings.TrimSpace(e.Args[0])
		if rawName == "" {
			continue
		}
		if staticName, isStatic, fromFormat := resolveHAProxyStaticBackendExpr(rawName); isStatic {
			feUseBackends = append(feUseBackends, haproxyUseBackendRule{
				backendName: staticName,
				isDynamic:   false,
				fromFormat:  fromFormat,
				rest:        blk.EntryTokens[idx][1:],
			})
			if staticName != "" && (!fromFormat || backendTargetExists[staticName]) {
				refBackendsSet[staticName] = true
			}
		} else {
			parts := parseHAProxyBackendExprParts(rawName)
			feUseBackends = append(feUseBackends, haproxyUseBackendRule{
				backendName: rawName,
				isDynamic:   true,
				fromFormat:  true,
				parts:       parts,
				rest:        blk.EntryTokens[idx][1:],
			})
			if dynTargetBackends != nil {
				for beName := range dynTargetBackends {
					if haproxyBackendPartsCanMatch(parts, beName) {
						refBackendsSet[beName] = true
					}
				}
			} else {
				for beName := range backendSyntacticWriters {
					if haproxyBackendPartsCanMatch(parts, beName) {
						refBackendsSet[beName] = true
					}
				}
			}
		}
	}
	if feDefaultBackend != "" {
		refBackendsSet[feDefaultBackend] = true
	}
	refBackends := make([]string, 0, len(refBackendsSet))
	for name := range refBackendsSet {
		refBackends = append(refBackends, name)
	}
	sort.Strings(refBackends)
	feStickWrites := collectHAProxyStickDirectives(blk, hasLocalStickTable, namedStickTableExists)
	needPhaseHistory := len(refBackends) > 0 || len(feStickWrites) > 0

	for iter := 0; iter < 4; iter++ {
		changed := false
		globalBoundSlots := make(map[int]bool)
		uncondTrackedKeys := make(map[haproxyTableKey]bool)
		preCanon := newHAProxyFetchCanon(blk.Name)
		feTableStoresRate := func(rawTableName, rateType string) (bool, bool) {
			cTbl := preCanon.canonTable(rawTableName)
			if cTbl == "" {
				return hasLocalStickTable, localStoredRates[rateType]
			}
			return namedStickTableExists[cTbl], namedStickTables[cTbl][rateType]
		}
		trackedSlotsSoFar := make(map[int]map[string]bool)
		trackedTablesSoFar := make(map[string]map[string]bool)
		trackedEntryTablesSoFar := make(map[string]bool)
		feTableHasAnyEntry := func(globalTbl string) bool {
			return everTrackedEntryTables[globalTbl] || trackedEntryTablesSoFar[globalTbl] || (externalTableHasEntry != nil && externalTableHasEntry(globalTbl))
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
			canon:             preCanon,
			aclScope:          "fe:",
			tableStoresRate:   feTableStoresRate,
			tableKeySpec:      feTableKeySpec,
			tableHasAnyEntry:  feTableHasAnyEntry,
			knownBackend:      func(name string) bool { return backendTargetExists[name] },
			maxBackendNameLen: maxBackendNameLen,
		}
		feSlotBinds := newHAProxySlotBindStore()
		nextBindEventID := 1
		nextSCRuleID := 1
		nextCWID := 1
		feEpochs := newHAProxyMutationEpochs(sectionMutWrites)
		feCrossPhaseEpochs := newHAProxyMutationEpochs(sectionMutWrites)
		if (blk.Kind == "frontend" || blk.Kind == "listen") && !defaultsHasFilter && !haproxySectionHasFilterDirective(blk) {
			feEpochs.txnVarsInitiallyAbsent = true
			feCrossPhaseEpochs.txnVarsInitiallyAbsent = true
		}

		preZeroCanonFetch := func(cf haproxyRateFetch) bool {
			if !everTrackedTables[cf.tableName][cf.rateType] && !trackedTablesSoFar[cf.tableName][cf.rateType] {
				return true
			}
			if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
				if cf.trackKey != "" {
					return !everGPCIncKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}][cf.rateType]
				}
				return !everGPCIncTables[cf.tableName][cf.rateType]
			}
			return false
		}
		preFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
			snap := feSlotBinds.snapshot()
			if st, ok := feCtx.unstoredFetchState(raw, snap, feEpochs); ok {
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
					cTbl := preCanon.canonTable(raw.tableName)
					if !everTrackedTables[cTbl][raw.rateType] && !trackedTablesSoFar[cTbl][raw.rateType] {
						alwaysZeroWhenBound = true
					} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
						alwaysZeroWhenBound = true
						if len(everGPCIncKeys) > 0 {
							for i := 0; i < n; i++ {
								ev := snap.at(raw.slot, i)
								if everGPCIncKeys[haproxyTableKey{tableName: cTbl, trackKey: ev.trackKey}][raw.rateType] {
									alwaysZeroWhenBound = false
									break
								}
							}
						}
					}
				} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
					alwaysZeroWhenBound = true
					if len(everGPCIncKeys) > 0 {
						for i := 0; i < n; i++ {
							ev := snap.at(raw.slot, i)
							if ev.rates[raw.rateType] && everGPCIncKeys[haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}][raw.rateType] {
								alwaysZeroWhenBound = false
								break
							}
						}
					}
				}
				if alwaysZeroWhenBound {
					if preCanon.slotUncondBound[raw.slot] && (raw.tableName != "" || snap.allEventsStoreRate(raw.slot, raw.rateType)) {
						return haproxyFetchZero
					}
					return haproxyFetchCondZero
				}
				return haproxyFetchDynamic
			}
			if preZeroCanonFetch(preCanon.canonicalize(raw)) {
				return haproxyFetchZero
			}
			return haproxyFetchDynamic
		}

		var frontendEarlyChains [][]haproxyPhase4Rule
		var frontendPhase4Rules []haproxyPhase4Rule
		reqTerminated := false
		for phase := 1; phase <= 4 && !reqTerminated; phase++ {
			feSlotBinds.setPhase(phase)
			phaseStopped := false
			phaseBoundSlots := make(map[int]bool, len(globalBoundSlots))
			for s, v := range globalBoundSlots {
				if v {
					phaseBoundSlots[s] = true
				}
			}
			preCanon.syncUncondBound(phaseBoundSlots)
			phaseAllowedRates := make(map[haproxyRateFetch][]haproxyRateInterval)
			var phaseShortCircuits []haproxyPhase4Rule
			var phaseBlockerInputs []haproxyRuleInput
			phaseTriv := newHAProxyPhaseTrivialState()
			var phaseChain []haproxyPhase4Rule
			phaseChainHasTerminal := false
			checkedShortCircuitsLen := 0
			for idx, e := range blk.Entries {
				p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
				if !okPhase || p != phase {
					continue
				}
				if feEpochs.mutExhausted || feCrossPhaseEpochs.mutExhausted || isSectionBudgetBlown() {
					return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
				}
				action := strings.ToLower(e.Args[actionIdx])
				rest := blk.EntryTokens[idx][actionIdx+1:]
				if isHAProxyPhaseShortCircuit(phase, action) {
					scRule := haproxyPhase4Rule{
						id:         nextSCRuleID,
						isTerminal: phase == 4 && (action == "return" || action == "redirect"),
						rest:       rest,
						epochs:     feEpochs,
						slotBinds:  feSlotBinds.snapshot(),
					}
					preparseHAProxyPhase4Rule(&scRule)
					nextSCRuleID++
					if needPhaseHistory {
						if phase == 4 {
							frontendPhase4Rules = append(frontendPhase4Rules, scRule)
						} else {
							phaseChain = append(phaseChain, scRule)
						}
					}
					if phaseStopped {
						continue
					}
					phaseShortCircuits = append(phaseShortCircuits, scRule)
					phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(scRule, feCtx, preFetchState, preZeroCanonFetch))
					phaseTriv.addBlocker(scRule, feCtx)
					if haproxyActionIsUnconditionallyTrue(rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
						phaseStopped = true
						continue
					}
					for cf, ivs := range haproxyAllowRuleMatchedIntervals(rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
						merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
						phaseAllowedRates[cf] = merged
						if haproxyIntervalsCoverAll(merged) {
							phaseStopped = true
						}
					}
					continue
				}
				if isHAProxyPhaseDenyAction(phase, action) {
					if nonRateDeny, okNonRate := haproxyExtractNonRateDenyShortCircuit(rest, sectionACLs, defaultsACLs, preCanon, preFetchState); okNonRate {
						nonRateDeny.id = nextSCRuleID
						nextSCRuleID++
						nonRateDeny.epochs = feEpochs
						nonRateDeny.slotBinds = feSlotBinds.snapshot()
						wasUnparsed := nonRateDeny.parsedBranches == nil
						preparseHAProxyPhase4Rule(&nonRateDeny)
						if needPhaseHistory {
							if phase == 4 {
								frontendPhase4Rules = append(frontendPhase4Rules, nonRateDeny)
							} else {
								phaseChain = append(phaseChain, nonRateDeny)
								phaseChainHasTerminal = true
							}
						}
						if !phaseStopped {
							hadNonTerm := haproxyHasNonTerminalRule(phaseShortCircuits)
							phaseShortCircuits = append(phaseShortCircuits, nonRateDeny)
							phaseBlockerInputs = append(phaseBlockerInputs, makeHAProxySingleShortCircuitInput(nonRateDeny, feCtx, preFetchState, preZeroCanonFetch))
							phaseTriv.addBlocker(nonRateDeny, feCtx)
							if wasUnparsed {
								if haproxyActionIsUnconditionallyTrue(nonRateDeny.rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
									phaseStopped = true
									if !hadNonTerm {
										reqTerminated = true
									}
									continue
								}
								for cf, ivs := range haproxyAllowRuleMatchedIntervals(nonRateDeny.rest, sectionACLs, defaultsACLs, preCanon, preFetchState) {
									merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
									phaseAllowedRates[cf] = merged
									if haproxyIntervalsCoverAll(merged) {
										phaseStopped = true
									}
								}
							} else if nonRateDeny.polarity == "if" && haproxyBranchesAreTautology(nonRateDeny.parsedBranches, sectionACLs, defaultsACLs, preCanon, preFetchState) {
								phaseStopped = true
								if !hadNonTerm {
									reqTerminated = true
								}
								continue
							}
						}
					}
					continue
				}
				if phaseStopped {
					continue
				}

				if mutAct, okMut := haproxyActionMutationInfo(action, rest); okMut {
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible || feEpochs.mutExhausted || isSectionBudgetBlown() {
							if noteSATRes(haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
								phaseStopped = true
								continue
							}
						}
					}
					var crossPhasePtr *haproxyMutationEpochs
					if len(refBackends) > 0 {
						crossPhasePtr = &feCrossPhaseEpochs
					}
					haproxyApplyPhaseMutation(
						mutAct, phaseShortCircuits, phaseBlockerInputs, &phaseTriv, phaseAllowedRates, feCtx,
						preFetchState, preZeroCanonFetch, &feEpochs, crossPhasePtr,
						feSlotBinds.snapshot(), &nextCWID, sectionPrepWork,
					)
					if feEpochs.mutExhausted || feCrossPhaseEpochs.mutExhausted || isSectionBudgetBlown() {
						return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
					}
					continue
				}

				slot, okSlot := parseHAProxyTrackSCSlot(action)
				gpcRate, gpcSlot, okGPC := parseHAProxyGPCIncAction(action)
				if !okSlot && !okGPC {
					continue
				}
				checkPhaseFallthrough := func() bool {
					if isSectionBudgetBlown() || feEpochs.mutExhausted {
						phaseStopped = true
						return false
					}
					if len(phaseShortCircuits) >= 1 && len(phaseShortCircuits) != checkedShortCircuitsLen {
						checkedShortCircuitsLen = len(phaseShortCircuits)
						if !phaseTriv.eligible {
							if noteSATRes(haproxyEvalSinglePhaseRule(phaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
								phaseStopped = true
								return false
							}
						}
					}
					return true
				}

				if okSlot {
					if phaseBoundSlots[slot] {
						continue
					}
					rawTrackKey, rawTableName, hasCond, polarity, condTokens, okTrack := parseHAProxyTrackSCArgs(rest)
					if !okTrack {
						continue
					}
					keyAvail := classifyHAProxyTrackKeyAvail(rawTrackKey, feEpochs)
					if keyAvail == haproxyKeyAlwaysAbsent {
						continue
					}
					tbl := preCanon.canonTable(rawTableName)
					tblSpec := feTableKeySpec(tbl)
					branches := resolveHAProxyTrackKeyBranches(rawTrackKey, feEpochs, tblSpec)
					slotFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
						if raw.usesSlot && raw.slot == slot {
							return haproxyFetchUnavailable
						}
						return preFetchState(raw)
					}
					if hasCond && (haproxyConditionIsAlwaysFalse(polarity, condTokens, sectionACLs, defaultsACLs, preCanon, slotFetchState) ||
						haproxyConditionIsShadowed(polarity, condTokens, sectionACLs, defaultsACLs, preCanon, phaseAllowedRates, slotFetchState)) {
						continue
					}
					snapBinds := feSlotBinds.snapshot()
					condAlwaysTrue := !hasCond || haproxyConditionIsUnconditionallyTrue(polarity, condTokens, sectionACLs, defaultsACLs, preCanon, slotFetchState)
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
									zeroCanonFetch:  preZeroCanonFetch,
									epochs:          feEpochs,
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
									resGen, hadRates := haproxyEvalSinglePhaseRuleWithMeta(phaseBlockerInputs, targetPtr, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)
									noteSATRes(resGen)
									if isSectionBudgetBlown() {
										return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
									}
									if resGen != haproxySATTrue {
										if singleUncond {
											checkPhaseFallthrough()
										}
										continue
									}
									checkedShortCircuitsLen = len(phaseShortCircuits)
									needTail = hadRates
								}
							} else if !checkPhaseFallthrough() {
								continue
							}
							if needTail {
								targetKeys := map[haproxyTableKey]bool{{tableName: tbl, trackKey: trackKey}: true}
								tailInf := makeHAProxyTailInfCheck(targetKeys, uncondTrackedKeys)
								if noteSATRes(haproxyEvalSinglePhaseRule(phaseBlockerInputs, targetPtr, haproxyEvalTail, nil, tailInf, 0, nil, sectionPrepWork)) != haproxySATTrue {
									if isSectionBudgetBlown() {
										return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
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
							scBaseState:     preFetchState,
							zeroCanonFetch:  preZeroCanonFetch,
							epochs:          feEpochs,
							slotBinds:       snapBinds,
							keyPosCW:        br.posCW,
							keyNegCWs:       br.negCWs,
						}
						nextBindEventID++
						feSlotBinds.appendEvent(slot, ev)
						preCanon.recordSlot(slot, tbl, trackKey)
						checkedShortCircuitsLen = 0
						if tblExists {
							trackedEntryTablesSoFar[tbl] = true
							if !everTrackedEntryTables[tbl] {
								everTrackedEntryTables[tbl] = true
								changed = true
							}
							feSlotBinds.recordTableKeyEntry(slot, haproxyTableKey{tableName: tbl, trackKey: trackKey})
							if singleUncond && condAlwaysTrue && keyAvail == haproxyKeyAlwaysPresent && snapBinds.allEventsMatchTableKey(slot, tbl, trackKey) {
								feSlotBinds.recordUncondEntry(phase, !haproxyHasNonTerminalRule(phaseShortCircuits), haproxyTableKey{tableName: tbl, trackKey: trackKey})
							}
						}
						if len(stored) == 0 {
							continue
						}
						if singleUncond && condAlwaysTrue && !haproxyHasNonTerminalRule(phaseShortCircuits) {
							uncondTrackedKeys[haproxyTableKey{tableName: tbl, trackKey: trackKey}] = true
						}
						for r := range stored {
							markHAProxyNestedBool(trackedSlotsSoFar, slot, r)
							markHAProxyNestedBool(trackedTablesSoFar, tbl, r)
							if markHAProxyNestedBool(everTrackedTables, tbl, r) {
								changed = true
							}
						}
					}
					if anyBound && condAlwaysTrue && !hasAbsentBranch && keyAvail == haproxyKeyAlwaysPresent {
						phaseBoundSlots[slot] = true
						preCanon.slotUncondBound[slot] = true
						if !haproxyHasNonTerminalRule(phaseShortCircuits) {
							globalBoundSlots[slot] = true
						}
					}
					continue
				}

				if okGPC {
					if !checkPhaseFallthrough() {
						continue
					}
					if !trackedSlotsSoFar[gpcSlot][gpcRate] {
						continue
					}
					if !haproxyActionCondIsReachable(rest, sectionACLs, defaultsACLs, preCanon, phaseAllowedRates, preFetchState) {
						continue
					}
					snapBinds := feSlotBinds.snapshot()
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
							preFetchState, preZeroCanonFetch, feEpochs, snapBinds,
							sectionPrepWork,
						) {
							if isSectionBudgetBlown() {
								return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
							}
							continue
						}
						if markHAProxyNestedBool(everGPCIncSlots, gpcSlot, gpcRate) {
							changed = true
						}
						if markHAProxyNestedBool(everGPCIncTables, cand.tableName, gpcRate) {
							changed = true
						}
						if markHAProxyNestedBool(everGPCIncKeys, cand, gpcRate) {
							changed = true
						}
					}
					continue
				}
			}
			if phase < 4 && phaseChainHasTerminal {
				frontendEarlyChains = append(frontendEarlyChains, phaseChain)
			}
		}

		if len(feStickWrites) > 0 && !reqTerminated {
			hasPhase4Terminal := false
			for _, r := range frontendPhase4Rules {
				if r.isTerminal {
					hasPhase4Terminal = true
					break
				}
			}
			var feEarlyInputs [][]haproxyRuleInput
			if len(frontendEarlyChains) > 0 {
				feEarlyInputs = make([][]haproxyRuleInput, 0, len(frontendEarlyChains))
				for _, ch := range frontendEarlyChains {
					feEarlyInputs = append(feEarlyInputs, makeHAProxyShortCircuitRuleInputs(ch, feCtx, preFetchState, preZeroCanonFetch))
				}
			}
			var p4Inputs []haproxyRuleInput
			if hasPhase4Terminal {
				p4Inputs = makeHAProxyShortCircuitRuleInputs(frontendPhase4Rules, feCtx, preFetchState, preZeroCanonFetch)
			}
			feSnap := feSlotBinds.snapshot()
			for _, sw := range feStickWrites {
				if everTrackedEntryTables[sw.tbl] {
					continue
				}
				if sw.hasCond && haproxyConditionIsAlwaysFalse(sw.polarity, sw.condTokens, sectionACLs, defaultsACLs, preCanon, preFetchState) {
					continue
				}
				var targetPtr *haproxyRuleInput
				if sw.hasCond {
					t := haproxyRuleInput{
						hasParsedCond:  true,
						polarity:       sw.polarity,
						condTokens:     sw.condTokens,
						ctx:            feCtx,
						fetchState:     preFetchState,
						zeroCanonFetch: preZeroCanonFetch,
						epochs:         feCrossPhaseEpochs,
						slotBinds:      feSnap,
					}
					targetPtr = &t
				}
				res := haproxySATTrue
				if len(feEarlyInputs) > 0 || len(p4Inputs) > 0 || targetPtr != nil {
					res = noteSATRes(haproxyEvalBackendPath(
						feEarlyInputs, p4Inputs, "", nil, "",
						feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feSnap,
						nil, nil, targetPtr, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
					))
				}
				if isSectionBudgetBlown() {
					return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
				}
				if res == haproxySATTrue {
					everTrackedEntryTables[sw.tbl] = true
					changed = true
				}
			}
		}

		// Inspect reachable referenced backends (`default_backend` / `use_backend`) in a
		// single coupled frontend+routing+backend SAT model for `track-sc*` and `sc-inc-gpc*`.
		if len(refBackends) > 0 && !reqTerminated {
			preCanon.syncUncondBound(globalBoundSlots)
			feSlotBinds.setPhase(0)
			feEndSlotBinds := feSlotBinds.snapshot()
			feEarlyInputsGen := make([][]haproxyRuleInput, 0, len(frontendEarlyChains))
			for _, ch := range frontendEarlyChains {
				feEarlyInputsGen = append(feEarlyInputsGen, makeHAProxyShortCircuitRuleInputs(ch, feCtx, preFetchState, preZeroCanonFetch))
			}
			fePhase4InputsGen := makeHAProxyShortCircuitRuleInputs(frontendPhase4Rules, feCtx, preFetchState, preZeroCanonFetch)

			for _, beName := range refBackends {
				if len(backendBlocks[beName]) == 0 {
					continue
				}
				if isSectionBudgetBlown() {
					return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
				}
				if noteSATRes(haproxyEvalBackendPath(
					feEarlyInputsGen, fePhase4InputsGen, beName, feUseBackends, feDefaultBackend,
					feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
					nil, nil, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
				)) != haproxySATTrue {
					if isSectionBudgetBlown() {
						return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
					}
					continue
				}

				for _, beInfo := range backendBlocks[beName] {
					beBlk := beInfo.blk
					beHasLocalStickTable := false
					beLocalRates := make(map[string]bool)
					var beLocalStickTableSpec haproxyStickTableKeySpec
					beACLs := make(map[string]haproxyNamedACL)
					for _, e := range beBlk.Entries {
						switch e.Directive {
						case "stick-table":
							beHasLocalStickTable = true
							beLocalStickTableSpec = parseHAProxyStickTableKeySpec(e.Args)
							for r := range haproxyStickTableStoredRateTypes(e.Args) {
								beLocalRates[r] = true
							}
						case "acl":
							if len(e.Args) >= 2 {
								recordHAProxyNamedACL(beACLs, e.Args[0], e.Args[1:])
							}
						}
					}

					beGlobalBoundSlots := make(map[int]bool, len(globalBoundSlots))
					for s, b := range globalBoundSlots {
						if b {
							beGlobalBoundSlots[s] = true
						}
					}
					beTrackedSlots := make(map[int]map[string]bool, len(trackedSlotsSoFar))
					for s, rs := range trackedSlotsSoFar {
						for r := range rs {
							markHAProxyNestedBool(beTrackedSlots, s, r)
						}
					}
					beSlotBinds := feSlotBinds.fork(feEndSlotBinds)
					beEpochs := feCrossPhaseEpochs.fork()
					if beInfo.defaultsHasFilter || haproxySectionHasFilterDirective(beBlk) {
						beEpochs.txnVarsInitiallyAbsent = false
					}
					beCanon := newHAProxyFetchCanon(beBlk.Name)
					for s, tbl := range preCanon.slotTables {
						if preCanon.slotAmbiguous[s] {
							continue
						}
						remapped := remapHAProxyTableName(tbl, blk.Name, beBlk.Name)
						if tbl == "" && strings.TrimSpace(blk.Name) == "" {
							remapped = unnamedFrontSentinel
						}
						beCanon.recordSlot(s, remapped, preCanon.slotKeys[s])
					}
					for s := range preCanon.slotAmbiguous {
						beCanon.slotAmbiguous[s] = true
					}
					for s, tbls := range preCanon.slotCandidateTables {
						for tbl := range tbls {
							remapped := remapHAProxyTableName(tbl, blk.Name, beBlk.Name)
							if tbl == "" && strings.TrimSpace(blk.Name) == "" {
								remapped = unnamedFrontSentinel
							}
							markHAProxyNestedBool(beCanon.slotCandidateTables, s, remapped)
						}
					}
					beCanon.syncUncondBound(beGlobalBoundSlots)

					toFrontTable := func(beTbl string) (string, bool) {
						if beTbl == unnamedFrontSentinel {
							return "", true
						}
						if beTbl == "" && strings.TrimSpace(beBlk.Name) == "" {
							return "", false
						}
						return remapHAProxyTableName(beTbl, beBlk.Name, blk.Name), true
					}
					beTableStoresRate := func(rawTableName, rateType string) (bool, bool) {
						cTbl := beCanon.canonTable(rawTableName)
						if cTbl == "" {
							return beHasLocalStickTable, beLocalRates[rateType]
						}
						if feTbl, okFe := toFrontTable(cTbl); okFe && feTbl == "" {
							return hasLocalStickTable, localStoredRates[rateType]
						}
						return namedStickTableExists[cTbl], namedStickTables[cTbl][rateType]
					}
					beTrackedLocalEntry := false
					beTableHasAnyEntry := func(globalTbl string) bool {
						if globalTbl == unnamedBackSentinel {
							return beTrackedLocalEntry
						}
						return everTrackedEntryTables[globalTbl] || trackedEntryTablesSoFar[globalTbl] || (externalTableHasEntry != nil && externalTableHasEntry(globalTbl))
					}
					beTableKeySpec := func(globalTbl string) haproxyStickTableKeySpec {
						if globalTbl == unnamedBackSentinel {
							return beLocalStickTableSpec
						}
						return feTableKeySpec(globalTbl)
					}
					beCtx := &haproxyEvalContext{
						sectionACLs:      beACLs,
						defaultsACLs:     beInfo.defaultsACLs,
						canon:            beCanon,
						aclScope:         "be:",
						tableStoresRate:  beTableStoresRate,
						tableKeySpec:     beTableKeySpec,
						tableHasAnyEntry: beTableHasAnyEntry,
						mapFetch: func(cf haproxyRateFetch) haproxyRateFetch {
							if cf.usesSlot && cf.tableName == "" {
								return cf
							}
							if feTbl, okFe := toFrontTable(cf.tableName); okFe {
								cf.tableName = feTbl
							} else {
								cf.tableName = unnamedBackSentinel
							}
							return cf
						},
					}

					beZeroCanonFetch := func(cf haproxyRateFetch) bool {
						if cf.tableName == unnamedBackSentinel {
							if !beLocalRates[cf.rateType] {
								return true
							}
							return cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate"
						}
						if !everTrackedTables[cf.tableName][cf.rateType] && !trackedTablesSoFar[cf.tableName][cf.rateType] {
							return true
						}
						if cf.rateType == "gpc0_rate" || cf.rateType == "gpc1_rate" {
							if cf.trackKey != "" {
								return !everGPCIncKeys[haproxyTableKey{tableName: cf.tableName, trackKey: cf.trackKey}][cf.rateType]
							}
							return !everGPCIncTables[cf.tableName][cf.rateType]
						}
						return false
					}
					beFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
						snap := beSlotBinds.snapshot()
						if st, ok := beCtx.unstoredFetchState(raw, snap, beEpochs); ok {
							return st
						}
						if raw.usesSlot {
							n := snap.len(raw.slot)
							if n == 0 {
								return haproxyFetchUnavailable
							}
							if raw.tableName == "" && !beTrackedSlots[raw.slot][raw.rateType] {
								return haproxyFetchUnavailable
							}
							alwaysZeroWhenBound := false
							if raw.tableName != "" {
								feTbl, ok := toFrontTable(beCanon.canonTable(raw.tableName))
								if !ok || !everTrackedTables[feTbl][raw.rateType] {
									alwaysZeroWhenBound = true
								} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
									alwaysZeroWhenBound = true
									if len(everGPCIncKeys) > 0 {
										for i := 0; i < n; i++ {
											ev := snap.at(raw.slot, i)
											if everGPCIncKeys[haproxyTableKey{tableName: feTbl, trackKey: ev.trackKey}][raw.rateType] {
												alwaysZeroWhenBound = false
												break
											}
										}
									}
								}
							} else if raw.rateType == "gpc0_rate" || raw.rateType == "gpc1_rate" {
								alwaysZeroWhenBound = true
								if len(everGPCIncKeys) > 0 {
									for i := 0; i < n; i++ {
										ev := snap.at(raw.slot, i)
										if ev.rates[raw.rateType] && ev.globalTable != unnamedBackSentinel &&
											everGPCIncKeys[haproxyTableKey{tableName: ev.globalTable, trackKey: ev.trackKey}][raw.rateType] {
											alwaysZeroWhenBound = false
											break
										}
									}
								}
							}
							if alwaysZeroWhenBound {
								if beCanon.slotUncondBound[raw.slot] && (raw.tableName != "" || snap.allEventsStoreRate(raw.slot, raw.rateType)) {
									return haproxyFetchZero
								}
								return haproxyFetchCondZero
							}
							return haproxyFetchDynamic
						}
						if beZeroCanonFetch(beCtx.canonicalizeFetch(raw)) {
							return haproxyFetchZero
						}
						return haproxyFetchDynamic
					}

					// HAProxy only executes `tcp-request content` (phase 3) and `http-request`
					// (phase 4) in `backend` sections; `tcp-request connection`/`session` do not run there.
					beStickWrites := collectHAProxyStickDirectives(beBlk, beHasLocalStickTable, namedStickTableExists)
					var bePhase3Chain []haproxyPhase4Rule
					var bePhase4Chain []haproxyPhase4Rule
					bePhase3HasTerminal := false
					bePhase4HasTerminal := false
					for phase := 3; phase <= 4; phase++ {
						beSlotBinds.setPhase(phase)
						phaseStopped := false
						bePhaseBoundSlots := make(map[int]bool, len(beGlobalBoundSlots))
						for s, v := range beGlobalBoundSlots {
							if v {
								bePhaseBoundSlots[s] = true
							}
						}
						beCanon.syncUncondBound(bePhaseBoundSlots)
						phaseAllowedRates := make(map[haproxyRateFetch][]haproxyRateInterval)
						var bePhaseShortCircuits []haproxyPhase4Rule
						var bePhaseBlockerInputs []haproxyRuleInput
						bePhaseTriv := newHAProxyPhaseTrivialState()
						beCheckedShortCircuitsLen := 0
						for idx, e := range beBlk.Entries {
							p, actionIdx, okPhase := haproxyPhaseOrder(e.Directive, e.Args)
							if !okPhase || p != phase {
								continue
							}
							if beEpochs.mutExhausted || isSectionBudgetBlown() {
								return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
							}
							if phaseStopped {
								break
							}
							action := strings.ToLower(e.Args[actionIdx])
							rest := beBlk.EntryTokens[idx][actionIdx+1:]

							if isHAProxyPhaseShortCircuit(phase, action) {
								scRule := haproxyPhase4Rule{
									id:         nextSCRuleID,
									isTerminal: phase == 4 && (action == "return" || action == "redirect"),
									rest:       rest,
									epochs:     beEpochs,
									slotBinds:  beSlotBinds.snapshot(),
								}
								preparseHAProxyPhase4Rule(&scRule)
								nextSCRuleID++
								bePhaseShortCircuits = append(bePhaseShortCircuits, scRule)
								bePhaseBlockerInputs = append(bePhaseBlockerInputs, makeHAProxySingleShortCircuitInput(scRule, beCtx, beFetchState, beZeroCanonFetch))
								bePhaseTriv.addBlocker(scRule, beCtx)
								if phase == 3 {
									bePhase3Chain = append(bePhase3Chain, scRule)
								} else if len(beStickWrites) > 0 {
									bePhase4Chain = append(bePhase4Chain, scRule)
									if scRule.isTerminal {
										bePhase4HasTerminal = true
									}
								}
								if haproxyActionIsUnconditionallyTrue(rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
									phaseStopped = true
									break
								}
								for cf, ivs := range haproxyAllowRuleMatchedIntervals(rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
									merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
									phaseAllowedRates[cf] = merged
									if haproxyIntervalsCoverAll(merged) {
										phaseStopped = true
									}
								}
								continue
							}
							if isHAProxyPhaseDenyAction(phase, action) {
								if nonRateDeny, okNonRate := haproxyExtractNonRateDenyShortCircuit(rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState); okNonRate {
									nonRateDeny.id = nextSCRuleID
									nextSCRuleID++
									nonRateDeny.epochs = beEpochs
									nonRateDeny.slotBinds = beSlotBinds.snapshot()
									wasUnparsed := nonRateDeny.parsedBranches == nil
									preparseHAProxyPhase4Rule(&nonRateDeny)
									bePhaseShortCircuits = append(bePhaseShortCircuits, nonRateDeny)
									bePhaseBlockerInputs = append(bePhaseBlockerInputs, makeHAProxySingleShortCircuitInput(nonRateDeny, beCtx, beFetchState, beZeroCanonFetch))
									bePhaseTriv.addBlocker(nonRateDeny, beCtx)
									if phase == 3 {
										bePhase3Chain = append(bePhase3Chain, nonRateDeny)
										bePhase3HasTerminal = true
									} else if len(beStickWrites) > 0 {
										bePhase4Chain = append(bePhase4Chain, nonRateDeny)
										bePhase4HasTerminal = true
									}
									if wasUnparsed {
										if haproxyActionIsUnconditionallyTrue(nonRateDeny.rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
											phaseStopped = true
											break
										}
										for cf, ivs := range haproxyAllowRuleMatchedIntervals(nonRateDeny.rest, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
											merged := haproxyNormalizeIntervals(append(phaseAllowedRates[cf], ivs...))
											phaseAllowedRates[cf] = merged
											if haproxyIntervalsCoverAll(merged) {
												phaseStopped = true
											}
										}
									} else if nonRateDeny.polarity == "if" && haproxyBranchesAreTautology(nonRateDeny.parsedBranches, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
										phaseStopped = true
										break
									}
								}
								continue
							}

							if mutAct, okMut := haproxyActionMutationInfo(action, rest); okMut {
								if len(bePhaseShortCircuits) >= 1 && len(bePhaseShortCircuits) != beCheckedShortCircuitsLen {
									beCheckedShortCircuitsLen = len(bePhaseShortCircuits)
									if !bePhaseTriv.eligible || beEpochs.mutExhausted || isSectionBudgetBlown() {
										if noteSATRes(haproxyEvalSinglePhaseRule(bePhaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
											phaseStopped = true
											break
										}
									}
								}
								haproxyApplyPhaseMutation(
									mutAct, bePhaseShortCircuits, bePhaseBlockerInputs, &bePhaseTriv, phaseAllowedRates, beCtx,
									beFetchState, beZeroCanonFetch, &beEpochs, nil,
									beSlotBinds.snapshot(), &nextCWID, sectionPrepWork,
								)
								if beEpochs.mutExhausted || isSectionBudgetBlown() {
									return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
								}
								continue
							}

							slot, okSlot := parseHAProxyTrackSCSlot(action)
							gpcRate, gpcSlot, okGPC := parseHAProxyGPCIncAction(action)
							if !okSlot && !okGPC {
								continue
							}
							if len(bePhaseShortCircuits) >= 1 && len(bePhaseShortCircuits) != beCheckedShortCircuitsLen {
								beCheckedShortCircuitsLen = len(bePhaseShortCircuits)
								if !bePhaseTriv.eligible || beEpochs.mutExhausted || isSectionBudgetBlown() {
									if noteSATRes(haproxyEvalSinglePhaseRule(bePhaseBlockerInputs, nil, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork)) != haproxySATTrue {
										phaseStopped = true
										break
									}
								}
							}

							if okSlot {
								if bePhaseBoundSlots[slot] {
									continue
								}
								rawTrackKey, rawTableName, hasCond, polarity, condTokens, okTrack := parseHAProxyTrackSCArgs(rest)
								if !okTrack {
									continue
								}
								keyAvail := classifyHAProxyTrackKeyAvail(rawTrackKey, beEpochs)
								if keyAvail == haproxyKeyAlwaysAbsent {
									continue
								}
								tbl := beCanon.canonTable(rawTableName)
								feTbl, okFe := toFrontTable(tbl)
								globalTbl := feTbl
								if !okFe {
									globalTbl = unnamedBackSentinel
								}
								tblSpec := beTableKeySpec(globalTbl)
								branches := resolveHAProxyTrackKeyBranches(rawTrackKey, beEpochs, tblSpec)
								slotFetchState := func(raw haproxyRateFetch) haproxyFetchConstState {
									if raw.usesSlot && raw.slot == slot {
										return haproxyFetchUnavailable
									}
									return beFetchState(raw)
								}
								if hasCond && (haproxyConditionIsAlwaysFalse(polarity, condTokens, beACLs, beInfo.defaultsACLs, beCanon, slotFetchState) ||
									haproxyConditionIsShadowed(polarity, condTokens, beACLs, beInfo.defaultsACLs, beCanon, phaseAllowedRates, slotFetchState)) {
									continue
								}
								var beEarlyChains [][]haproxyRuleInput
								if phase == 4 && bePhase3HasTerminal {
									beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase3Chain, beCtx, beFetchState, beZeroCanonFetch))
								}
								snapBinds := beSlotBinds.snapshot()
								condAlwaysTrue := !hasCond || haproxyConditionIsUnconditionallyTrue(polarity, condTokens, beACLs, beInfo.defaultsACLs, beCanon, slotFetchState)
								singleUncond := len(branches) == 1 && !branches[0].absent && branches[0].posCW == nil && len(branches[0].negCWs) == 0
								hasAbsentBranch := false
								anyBound := false
								var stored map[string]bool
								if tbl != "" {
									stored = namedStickTables[tbl]
								} else {
									stored = beLocalRates
								}
								beTblExists := (tbl == "" && beHasLocalStickTable) || (tbl != "" && namedStickTableExists[tbl])
								reqKey := ""
								if keyAvail == haproxyKeyOptional {
									reqKey = rawTrackKey
								}
								for _, br := range branches {
									if br.absent {
										hasAbsentBranch = true
										continue
									}
									trackKey := br.trackKey
									var beTargetPtr *haproxyRuleInput
									if hasCond || reqKey != "" || br.posCW != nil || len(br.negCWs) > 0 {
										t := haproxyRuleInput{
											hasNoCond:       !hasCond,
											hasParsedCond:   hasCond,
											polarity:        polarity,
											condTokens:      condTokens,
											ctx:             beCtx,
											fetchState:      slotFetchState,
											zeroCanonFetch:  beZeroCanonFetch,
											epochs:          beEpochs,
											slotBinds:       snapBinds,
											requireTrackKey: reqKey,
											keyPosCW:        br.posCW,
											keyNegCWs:       br.negCWs,
										}
										beTargetPtr = &t
									}
									if noteSATRes(haproxyEvalBackendPath(
										feEarlyInputsGen, fePhase4InputsGen, beName, feUseBackends, feDefaultBackend,
										feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
										beEarlyChains, bePhaseBlockerInputs, beTargetPtr,
										haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
									)) != haproxySATTrue {
										if isSectionBudgetBlown() {
											return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
										}
										continue
									}
									anyBound = true
									ev := haproxySlotBindEvent{
										id:              nextBindEventID,
										slot:            slot,
										tableName:       tbl,
										globalTable:     globalTbl,
										rawTrackKey:     rawTrackKey,
										trackKey:        trackKey,
										rates:           stored,
										hasCond:         hasCond && !condAlwaysTrue,
										polarity:        polarity,
										condTokens:      condTokens,
										priorShortCircs: haproxyFreezePhase4Rules(bePhaseShortCircuits),
										ctx:             beCtx,
										fetchState:      slotFetchState,
										scBaseState:     beFetchState,
										zeroCanonFetch:  beZeroCanonFetch,
										epochs:          beEpochs,
										slotBinds:       snapBinds,
										keyPosCW:        br.posCW,
										keyNegCWs:       br.negCWs,
									}
									nextBindEventID++
									beSlotBinds.appendEvent(slot, ev)
									beCanon.recordSlot(slot, tbl, trackKey)
									beCheckedShortCircuitsLen = 0
									if beTblExists {
										if okFe {
											if !everTrackedEntryTables[feTbl] {
												everTrackedEntryTables[feTbl] = true
												changed = true
											}
										} else {
											beTrackedLocalEntry = true
										}
										beSlotBinds.recordTableKeyEntry(slot, haproxyTableKey{tableName: globalTbl, trackKey: trackKey})
										if singleUncond && condAlwaysTrue && keyAvail == haproxyKeyAlwaysPresent && snapBinds.allEventsMatchTableKey(slot, globalTbl, trackKey) {
											beSlotBinds.recordUncondEntry(phase, !haproxyHasNonTerminalRule(bePhaseShortCircuits), haproxyTableKey{tableName: globalTbl, trackKey: trackKey})
										}
									}
									if len(stored) == 0 {
										continue
									}
									for r := range stored {
										markHAProxyNestedBool(beTrackedSlots, slot, r)
										if okFe && markHAProxyNestedBool(everTrackedTables, feTbl, r) {
											changed = true
										}
									}
								}
								if anyBound && condAlwaysTrue && !hasAbsentBranch && keyAvail == haproxyKeyAlwaysPresent {
									bePhaseBoundSlots[slot] = true
									beCanon.slotUncondBound[slot] = true
									if !haproxyHasNonTerminalRule(bePhaseShortCircuits) {
										beGlobalBoundSlots[slot] = true
									}
								}
								continue
							}

							if okGPC {
								if !beTrackedSlots[gpcSlot][gpcRate] {
									continue
								}
								if !haproxyActionCondIsReachable(rest, beACLs, beInfo.defaultsACLs, beCanon, phaseAllowedRates, beFetchState) {
									continue
								}
								var p3Chain []haproxyPhase4Rule
								if phase == 4 && bePhase3HasTerminal {
									p3Chain = bePhase3Chain
								}
								snapBinds := beSlotBinds.snapshot()
								for _, cand := range haproxyGPCIncCandidateKeys(snapBinds, gpcSlot, gpcRate) {
									bindReq := &haproxySlotBindAssert{
										binds:       snapBinds,
										slot:        gpcSlot,
										targetTable: cand.tableName,
										targetKey:   cand.trackKey,
									}
									if !haproxyBackendGPCIncHasUnboundedTail(
										frontendEarlyChains, frontendPhase4Rules,
										cand.tableName, cand.trackKey, gpcRate, bindReq,
										beName, feUseBackends, feDefaultBackend,
										feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
										uncondTrackedKeys, p3Chain, bePhaseShortCircuits, rest,
										beCtx, beFetchState, beZeroCanonFetch, beEpochs, snapBinds,
										sectionPrepWork,
									) {
										if isSectionBudgetBlown() {
											return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
										}
										continue
									}
									if trackedSlotsSoFar[gpcSlot][gpcRate] {
										if markHAProxyNestedBool(everGPCIncSlots, gpcSlot, gpcRate) {
											changed = true
										}
									}
									if cand.tableName != unnamedBackSentinel {
										if markHAProxyNestedBool(everGPCIncTables, cand.tableName, gpcRate) {
											changed = true
										}
										if markHAProxyNestedBool(everGPCIncKeys, cand, gpcRate) {
											changed = true
										}
									}
								}
								continue
							}
						}
					}
					if len(beStickWrites) > 0 {
						var beEarlyChains [][]haproxyRuleInput
						if bePhase3HasTerminal {
							beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase3Chain, beCtx, beFetchState, beZeroCanonFetch))
						}
						if bePhase4HasTerminal {
							beEarlyChains = append(beEarlyChains, makeHAProxyShortCircuitRuleInputs(bePhase4Chain, beCtx, beFetchState, beZeroCanonFetch))
						}
						beSnap := beSlotBinds.snapshot()
						for _, sw := range beStickWrites {
							feTbl, okFe := toFrontTable(sw.tbl)
							if !okFe || everTrackedEntryTables[feTbl] {
								continue
							}
							if sw.hasCond && haproxyConditionIsAlwaysFalse(sw.polarity, sw.condTokens, beACLs, beInfo.defaultsACLs, beCanon, beFetchState) {
								continue
							}
							var beTargetPtr *haproxyRuleInput
							if sw.hasCond {
								t := haproxyRuleInput{
									hasParsedCond:  true,
									polarity:       sw.polarity,
									condTokens:     sw.condTokens,
									ctx:            beCtx,
									fetchState:     beFetchState,
									zeroCanonFetch: beZeroCanonFetch,
									epochs:         beEpochs,
									slotBinds:      beSnap,
								}
								beTargetPtr = &t
							}
							if noteSATRes(haproxyEvalBackendPath(
								feEarlyInputsGen, fePhase4InputsGen, beName, feUseBackends, feDefaultBackend,
								feCtx, preFetchState, preZeroCanonFetch, feCrossPhaseEpochs, feEndSlotBinds,
								beEarlyChains, nil, beTargetPtr, haproxyEvalGeneral, nil, nil, 0, nil, sectionPrepWork,
							)) == haproxySATTrue {
								everTrackedEntryTables[feTbl] = true
								changed = true
							} else if isSectionBudgetBlown() {
								return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, true
							}
						}
					}
				}
			}
		}

		if !changed {
			break
		}
	}
	return everTrackedTables, everTrackedEntryTables, everGPCIncTables, everGPCIncKeys, false
}
