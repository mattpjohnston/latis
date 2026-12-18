package scanner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"
	"golang.org/x/text/unicode/norm"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	hardeningSensitivePorts = []int{22, 3389, 5432, 3306, 6379, 27017, 9200, 2379, 6443}
	hardeningSensitivePaths = []string{"/admin", "/internal", "/metrics", "/debug"}
)

func isPublicCIDRKeyword(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "0.0.0.0/0", "::/0", "*", "any", "internet":
		return true
	default:
		return false
	}
}

func isPublicCIDR(raw string) bool {
	s := strings.TrimSpace(raw)
	if isPublicCIDRKeyword(s) {
		return true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	if p.Bits() <= 1 {
		return true
	}
	if p.Addr().Is4In6() && p.Bits() <= 97 {
		return true
	}
	return false
}

func isOverlyBroadCIDR(raw string) bool {
	s := strings.TrimSpace(raw)
	if isPublicCIDR(s) {
		return true
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	p = p.Masked()
	addr := p.Addr()
	if addr.Is4() {
		return p.Bits() < 8
	}
	if addr.Is4In6() {
		return p.Bits() < 104
	}
	return !addr.IsPrivate() && p.Bits() < 16
}

type cidrV4Interval struct {
	start uint32
	end   uint32
}

type cidrU128 struct {
	hi uint64
	lo uint64
}

type cidrV6Interval struct {
	start cidrU128
	end   cidrU128
}

func cmpCidrU128(a, b cidrU128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func addOneCidrU128(a cidrU128) cidrU128 {
	if a.lo == math.MaxUint64 {
		return cidrU128{hi: a.hi + 1, lo: 0}
	}
	return cidrU128{hi: a.hi, lo: a.lo + 1}
}

func cidrListCoversInternet(cidrs []string) bool {
	var v4 []cidrV4Interval
	var v6 []cidrV6Interval

	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if isPublicCIDRKeyword(s) {
			return true
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			continue
		}
		p = p.Masked()
		addr := p.Addr()
		bits := p.Bits()
		if addr.Is4() {
			if bits == 0 {
				return true
			}
			b := addr.As4()
			start := binary.BigEndian.Uint32(b[:])
			hostBits := uint(32 - bits)
			mask := (uint32(1) << hostBits) - 1
			v4 = append(v4, cidrV4Interval{start: start, end: start | mask})
			continue
		}
		if addr.Is6() {
			if bits == 0 {
				return true
			}
			b := addr.As16()
			hi := binary.BigEndian.Uint64(b[0:8])
			lo := binary.BigEndian.Uint64(b[8:16])
			hostBits := uint(128 - bits)
			endHi, endLo := hi, lo
			switch {
			case hostBits == 0:
			case hostBits < 64:
				endLo |= (uint64(1) << hostBits) - 1
			case hostBits == 64:
				endLo = math.MaxUint64
			default:
				endHi |= (uint64(1) << (hostBits - 64)) - 1
				endLo = math.MaxUint64
			}
			v6 = append(v6, cidrV6Interval{
				start: cidrU128{hi: hi, lo: lo},
				end:   cidrU128{hi: endHi, lo: endLo},
			})
		}
	}

	if len(v4) > 0 {
		sort.Slice(v4, func(i, j int) bool {
			if v4[i].start != v4[j].start {
				return v4[i].start < v4[j].start
			}
			return v4[i].end < v4[j].end
		})
		if v4[0].start == 0 {
			curEnd := v4[0].end
			for _, iv := range v4[1:] {
				if curEnd == math.MaxUint32 {
					return true
				}
				if iv.start > curEnd+1 {
					break
				}
				if iv.end > curEnd {
					curEnd = iv.end
				}
			}
			if curEnd == math.MaxUint32 {
				return true
			}
		}
	}

	if len(v6) > 0 {
		sort.Slice(v6, func(i, j int) bool {
			if c := cmpCidrU128(v6[i].start, v6[j].start); c != 0 {
				return c < 0
			}
			return cmpCidrU128(v6[i].end, v6[j].end) < 0
		})
		zero := cidrU128{}
		max128 := cidrU128{hi: math.MaxUint64, lo: math.MaxUint64}
		if v6[0].start == zero {
			curEnd := v6[0].end
			for _, iv := range v6[1:] {
				if curEnd == max128 {
					return true
				}
				if cmpCidrU128(iv.start, addOneCidrU128(curEnd)) > 0 {
					break
				}
				if cmpCidrU128(iv.end, curEnd) > 0 {
					curEnd = iv.end
				}
			}
			if curEnd == max128 {
				return true
			}
		}
	}

	return false
}

type sgPortCIDRAggregator struct {
	cidrsByPort   map[int][]string
	flaggedByPort map[int]bool
}

func newSGPortCIDRAggregator() *sgPortCIDRAggregator {
	return &sgPortCIDRAggregator{
		cidrsByPort:   make(map[int][]string),
		flaggedByPort: make(map[int]bool),
	}
}

func (a *sgPortCIDRAggregator) record(ports []int, cidrs []string, flagged bool) {
	if a == nil || len(ports) == 0 {
		return
	}
	for _, sp := range ports {
		if flagged {
			a.flaggedByPort[sp] = true
			continue
		}
		if len(cidrs) > 0 {
			a.cidrsByPort[sp] = append(a.cidrsByPort[sp], cidrs...)
		}
	}
}

func (a *sgPortCIDRAggregator) firstUnflaggedInternetCoveredPort() (int, []string, bool) {
	if a == nil {
		return 0, nil, false
	}
	for _, sp := range hardeningSensitivePorts {
		if a.flaggedByPort[sp] {
			continue
		}
		if cs := a.cidrsByPort[sp]; len(cs) > 0 && cidrListCoversInternet(cs) {
			return sp, cs, true
		}
	}
	return 0, nil, false
}

func sensitivePortsExposedByRange(fromPort, toPort int, hasRange bool, proto string) []int {
	pLower := strings.ToLower(strings.TrimSpace(proto))
	if pLower == "-1" || pLower == "all" || pLower == "*" {
		return hardeningSensitivePorts
	}
	if !hasRange {
		return nil
	}
	if fromPort > toPort {
		fromPort, toPort = toPort, fromPort
	}
	if (fromPort <= 0 && toPort >= 65535) || (fromPort == 1 && toPort >= 65535) {
		return hardeningSensitivePorts
	}
	var out []int
	for _, sp := range hardeningSensitivePorts {
		if fromPort <= sp && sp <= toPort {
			out = append(out, sp)
		}
	}
	return out
}

func sensitivePortsExposedBySpec(spec string) []int {
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil
	}
	if s == "*" || strings.EqualFold(s, "all") {
		return hardeningSensitivePorts
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		lo, errLo := strconv.Atoi(strings.TrimSpace(s[:dash]))
		hi, errHi := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
		if errLo == nil && errHi == nil {
			return sensitivePortsExposedByRange(lo, hi, true, "tcp")
		}
		return nil
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return nil
	}
	return sensitivePortsExposedByRange(p, p, true, "tcp")
}

func portRangeExposesSensitive(fromPort, toPort int, hasRange bool, proto string) (string, bool) {
	pLower := strings.ToLower(strings.TrimSpace(proto))
	if pLower == "-1" || pLower == "all" || pLower == "*" {
		return "all ports (protocol " + proto + ")", true
	}
	if !hasRange {
		return "", false
	}
	if fromPort > toPort {
		fromPort, toPort = toPort, fromPort
	}
	if fromPort <= 0 && toPort >= 65535 {
		return fmt.Sprintf("all ports (%d-%d)", fromPort, toPort), true
	}
	if fromPort == 1 && toPort >= 65535 {
		return fmt.Sprintf("all ports (%d-%d)", fromPort, toPort), true
	}
	for _, sp := range hardeningSensitivePorts {
		if fromPort <= sp && sp <= toPort {
			return fmt.Sprintf("port %d", sp), true
		}
	}
	return "", false
}

func portSpecExposesSensitive(spec string) (string, bool) {
	s := strings.TrimSpace(spec)
	if s == "" {
		return "", false
	}
	if s == "*" || strings.EqualFold(s, "all") {
		return "all ports (*)", true
	}
	if dash := strings.IndexByte(s, '-'); dash >= 0 {
		lo, errLo := strconv.Atoi(strings.TrimSpace(s[:dash]))
		hi, errHi := strconv.Atoi(strings.TrimSpace(s[dash+1:]))
		if errLo == nil && errHi == nil {
			return portRangeExposesSensitive(lo, hi, true, "tcp")
		}
		return "", false
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return "", false
	}
	return portRangeExposesSensitive(p, p, true, "tcp")
}

func isSensitiveEndpointPath(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	// Strip leading regex anchors such as "^" in nginx regex locations (e.g. `~* ^/admin`).
	s = strings.TrimLeft(s, "^")
	if idx := strings.IndexAny(s, "?$"); idx >= 0 {
		s = s[:idx]
	}
	for _, prefix := range hardeningSensitivePaths {
		if s == prefix || strings.HasPrefix(s, prefix+"/") || strings.HasPrefix(s, prefix+"(") || strings.HasPrefix(s, prefix+".") {
			return true
		}
	}
	return false
}

// --- Terraform File-Level Locals & Dynamic Iterator Scope ---

type hclJSONVariant struct {
	doc        any
	hasDupKeys bool
}

// hclCanonicalObjectKey normalizes HCL2 object keys and identifiers to Unicode NFC
// matching OpenTofu/HCL2 semantics while preserving exact case and significant whitespace.
func hclCanonicalObjectKey(k string) string {
	return norm.NFC.String(k)
}

type hclLocalVal struct {
	hasStr               bool
	str                  string
	hasNum               bool
	num                  float64
	hasBool              bool
	boolVal              bool
	hasStrList           bool
	strList              []string
	isEmptyList          bool
	isSet                bool
	isUnresolved         bool
	unresolvedElems      int
	listVals             []hclLocalVal
	objVal               map[string]hclLocalVal
	objHasDynamicKey     bool
	objShadowedVals      map[string][]hclLocalVal
	objShadowedTruncated map[string]bool
	ambiguousVal         bool
	rawAny               any
	hasRawAny            bool
	rawAnyVariants       []hclJSONVariant
	hasDupKeys           bool
	hadDirective         bool
	unverifiedBranches   bool
	fullyResolved        bool
	resolvedNodes        int
	unresolvedNodes      int
}

type hclEvalScope struct {
	parent       *hclEvalScope
	locals       map[string]hclLocalVal
	activeLocals map[string]bool
	visits       *int
	iterName     string
	hasIterVal   bool
	iterKey      string
	iterVal      hclLocalVal
}

const maxHCLResolutionNodeCount = 1 << 28

func saturatingAddHCLNodes(a, b int) int {
	if a >= maxHCLResolutionNodeCount || b >= maxHCLResolutionNodeCount {
		return maxHCLResolutionNodeCount
	}
	s := a + b
	if s > maxHCLResolutionNodeCount || s < 0 {
		return maxHCLResolutionNodeCount
	}
	return s
}

func (s hclEvalScope) isActiveLocal(name string) bool {
	for cur := &s; cur != nil; cur = cur.parent {
		if cur.activeLocals[name] {
			return true
		}
	}
	return false
}

func (s hclEvalScope) resolveRoot(rootIdent, attr1 string, isLeaf bool) (hclLocalVal, bool) {
	switch {
	case rootIdent == "local":
		canonAttr := hclCanonicalObjectKey(attr1)
		if s.isActiveLocal(canonAttr) {
			return hclLocalVal{}, false
		}
		v, ok := s.locals[canonAttr]
		if !ok {
			if s.parent != nil {
				return s.parent.resolveRoot(rootIdent, canonAttr, isLeaf)
			}
			return hclLocalVal{}, false
		}
		return v, true
	case s.hasIterVal && rootIdent == s.iterName:
		switch attr1 {
		case "value":
			return s.iterVal, true
		case "key":
			if isLeaf && !isTFInterpString(s.iterKey) {
				return hclLocalVal{
					hasStr:        true,
					str:           s.iterKey,
					fullyResolved: true,
					resolvedNodes: 2,
				}, true
			}
			return hclLocalVal{}, false
		default:
			return hclLocalVal{}, false
		}
	default:
		if s.parent != nil {
			return s.parent.resolveRoot(rootIdent, attr1, isLeaf)
		}
		return hclLocalVal{}, false
	}
}

type hclIterItem struct {
	key        string
	val        hclLocalVal
	unresolved bool
}

func hclNodeIdentifierText(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	if node == nil {
		return ""
	}
	for i := 0; i < node.NamedChildCount(); i++ {
		if node.NamedChild(i).Type(lang) == "identifier" {
			return strings.TrimSpace(node.NamedChild(i).Text(src))
		}
	}
	return ""
}

func hclResolveScopeVal(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (hclLocalVal, bool) {
	return hclResolveScopeValDepth(expr, lang, src, scope, 0)
}

func hclFloatToExactInt(v float64) (int, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || math.Trunc(v) != v {
		return 0, false
	}
	const maxExactInt = float64(1 << 53)
	if v < -maxExactInt || v > maxExactInt {
		return 0, false
	}
	if strconv.IntSize == 32 && (v < float64(math.MinInt32) || v > float64(math.MaxInt32)) {
		return 0, false
	}
	return int(v), true
}

const maxHCLResolvedAltVariants = 32

func hclLocalValCollectPolicyVariants(lv hclLocalVal, out *[]hclJSONVariant, visits *int) (unverified, hadDir bool) {
	if lv.unverifiedBranches || lv.isUnresolved {
		unverified = true
	}
	if lv.hadDirective {
		hadDir = true
	}
	appendVariant := func(v hclJSONVariant) bool {
		if len(*out) >= maxHCLResolvedAltVariants {
			unverified = true
			return false
		}
		*out = append(*out, v)
		return true
	}
	switch {
	case lv.hasRawAny:
		if !appendVariant(hclJSONVariant{doc: lv.rawAny, hasDupKeys: true}) {
			return unverified, hadDir
		}
		for _, v := range lv.rawAnyVariants {
			if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
				break
			}
		}
	case lv.hasStr:
		var doc any
		if err := json.Unmarshal([]byte(lv.str), &doc); err == nil {
			switch doc.(type) {
			case map[string]any, []any:
				appendVariant(hclJSONVariant{doc: doc, hasDupKeys: true})
			}
		}
	case len(lv.listVals) > 0:
		var meta hclAnyMeta
		if anyVal, _, ok := hclLocalValToAnyWithMeta(lv, 0, visits, &meta); ok {
			if meta.unverifiedBranches {
				unverified = true
			}
			if meta.hadDirective {
				hadDir = true
			}
			if slice, isSlice := anyVal.([]any); isSlice {
				if !appendVariant(hclJSONVariant{doc: slice, hasDupKeys: true}) {
					return unverified, hadDir
				}
			}
			for _, v := range meta.extraDocs {
				if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
					break
				}
			}
		} else if meta.unverifiedBranches {
			unverified = true
		}
		for _, item := range lv.listVals {
			if item.unverifiedBranches {
				unverified = true
			}
			if item.hadDirective {
				hadDir = true
			}
			for _, v := range item.rawAnyVariants {
				if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
					return unverified, hadDir
				}
			}
		}
	case lv.objVal != nil:
		var meta hclAnyMeta
		if anyVal, _, ok := hclLocalValToAnyWithMeta(lv, 0, visits, &meta); ok {
			if meta.unverifiedBranches {
				unverified = true
			}
			if meta.hadDirective {
				hadDir = true
			}
			if _, isMap := anyVal.(map[string]any); isMap {
				if !appendVariant(hclJSONVariant{doc: anyVal, hasDupKeys: true}) {
					return unverified, hadDir
				}
			}
			for _, v := range meta.extraDocs {
				if !appendVariant(hclJSONVariant{doc: v.doc, hasDupKeys: true}) {
					break
				}
			}
		} else if meta.unverifiedBranches {
			unverified = true
		}
	}
	return unverified, hadDir
}

func hclAppendProjectedAnyVariant(subVal any, out *[]hclJSONVariant) bool {
	switch x := subVal.(type) {
	case map[string]any, []any:
		if len(*out) >= maxHCLResolvedAltVariants {
			return false
		}
		*out = append(*out, hclJSONVariant{doc: x, hasDupKeys: true})
		return true
	case string:
		var decoded any
		if err := json.Unmarshal([]byte(x), &decoded); err == nil {
			switch decoded.(type) {
			case map[string]any, []any:
				if len(*out) >= maxHCLResolvedAltVariants {
					return false
				}
				*out = append(*out, hclJSONVariant{doc: decoded, hasDupKeys: true})
				return true
			}
		}
		return false
	default:
		return false
	}
}

func hclProjectVariantByKey(v hclJSONVariant, lookupKey string, out *[]hclJSONVariant) (unverified bool) {
	m, ok := v.doc.(map[string]any)
	if !ok {
		return true
	}
	lookupKey = hclCanonicalObjectKey(lookupKey)
	var matched []any
	if val, exists := m[lookupKey]; exists {
		matched = append(matched, val)
	}
	var altKeys []string
	for k := range m {
		if k == lookupKey {
			continue
		}
		if isTFInterpString(k) || hclCanonicalObjectKey(k) == lookupKey {
			altKeys = append(altKeys, k)
		}
	}
	sort.Strings(altKeys)
	for _, k := range altKeys {
		matched = append(matched, m[k])
	}
	if len(matched) == 0 {
		return true
	}
	for _, subVal := range matched {
		if !hclAppendProjectedAnyVariant(subVal, out) {
			unverified = true
		}
	}
	return unverified
}

func hclProjectVariantByIndex(v hclJSONVariant, idx int, out *[]hclJSONVariant) (unverified bool) {
	slice, ok := v.doc.([]any)
	if !ok || idx < 0 || idx >= len(slice) {
		return true
	}
	if !hclAppendProjectedAnyVariant(slice[idx], out) {
		return true
	}
	return false
}

func hclResolveScopeValSteps(cur hclLocalVal, parentNode *gotreesitter.Node, startIdx int, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	inheritDupKeys := false
	inheritUnverified := false
	inheritHadDirective := false
	inheritAmbiguous := false
	var altCandidates []hclLocalVal
	var steppedVariants []hclJSONVariant

	seedSteppedFromVal := func(v hclLocalVal) {
		if !v.ambiguousVal && len(v.rawAnyVariants) == 0 {
			return
		}
		inheritAmbiguous = true
		inheritDupKeys = true
		if v.unverifiedBranches {
			inheritUnverified = true
		}
		if v.hadDirective {
			inheritHadDirective = true
		}
		added := 0
		for _, rv := range v.rawAnyVariants {
			if len(steppedVariants) >= maxHCLResolvedAltVariants {
				inheritUnverified = true
				break
			}
			steppedVariants = append(steppedVariants, rv)
			added++
		}
		if v.objVal == nil && len(v.listVals) == 0 && v.hasRawAny {
			if len(steppedVariants) >= maxHCLResolvedAltVariants {
				inheritUnverified = true
			} else {
				steppedVariants = append(steppedVariants, hclJSONVariant{doc: v.rawAny, hasDupKeys: true})
				added++
			}
		}
		if added == 0 {
			inheritUnverified = true
		}
	}

	if startIdx < parentNode.NamedChildCount() {
		seedSteppedFromVal(cur)
	}

	collectSiblingCandidates := func(obj hclLocalVal, lookupKey string, stepIdx int) {
		hasKeyShadow := len(obj.objShadowedVals[lookupKey]) > 0
		hasKeyTruncated := obj.objShadowedTruncated[lookupKey]
		if !obj.objHasDynamicKey && !hasKeyShadow && !hasKeyTruncated {
			return
		}
		inheritDupKeys = true
		inheritAmbiguous = true
		if hasKeyTruncated {
			inheritUnverified = true
		}
		var sibs []hclLocalVal
		if obj.objHasDynamicKey && obj.objVal != nil {
			var extraKeys []string
			for k := range obj.objVal {
				if k == lookupKey {
					continue
				}
				if isTFInterpString(k) {
					extraKeys = append(extraKeys, k)
				}
			}
			sort.Strings(extraKeys)
			for _, k := range extraKeys {
				sibs = append(sibs, obj.objVal[k])
			}
		}
		if hasKeyShadow {
			sibs = append(sibs, obj.objShadowedVals[lookupKey]...)
		}
		for _, sib := range sibs {
			if sib.unverifiedBranches || sib.isUnresolved {
				inheritUnverified = true
			}
			if sib.hadDirective {
				inheritHadDirective = true
			}
			if len(altCandidates) >= maxHCLResolvedAltVariants {
				inheritUnverified = true
				break
			}
			if stepIdx+1 >= parentNode.NamedChildCount() {
				altCandidates = append(altCandidates, sib)
			} else if nextSib, okS := hclResolveScopeValSteps(sib, parentNode, stepIdx+1, lang, src, scope, depth+1); okS {
				if nextSib.unverifiedBranches {
					inheritUnverified = true
				}
				if nextSib.hadDirective {
					inheritHadDirective = true
				}
				altCandidates = append(altCandidates, nextSib)
			} else {
				inheritUnverified = true
			}
		}
	}

	stepObjectLookup := func(lookupKey string, stepIdx int) (ok, stop bool) {
		lookupKey = hclCanonicalObjectKey(lookupKey)
		if len(steppedVariants) > 0 {
			var nextStepped []hclJSONVariant
			for _, sv := range steppedVariants {
				if hclProjectVariantByKey(sv, lookupKey, &nextStepped) {
					inheritUnverified = true
				}
			}
			steppedVariants = nextStepped
			if inheritAmbiguous && len(steppedVariants) == 0 {
				inheritUnverified = true
			}
		}
		if cur.objVal == nil {
			if inheritAmbiguous && (len(steppedVariants) > 0 || inheritUnverified) {
				cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
				return true, len(steppedVariants) == 0
			}
			return false, false
		}
		collectSiblingCandidates(cur, lookupKey, stepIdx)
		if next, exists := cur.objVal[lookupKey]; exists {
			if next.ambiguousVal || len(next.rawAnyVariants) > 0 {
				if stepIdx+1 < parentNode.NamedChildCount() {
					seedSteppedFromVal(next)
				} else {
					inheritAmbiguous = true
					inheritDupKeys = true
				}
			}
			cur = next
			return true, false
		}
		if (cur.objHasDynamicKey || len(cur.objShadowedVals[lookupKey]) > 0 || cur.objShadowedTruncated[lookupKey]) && (len(altCandidates) > 0 || inheritUnverified) {
			if stepIdx+1 < parentNode.NamedChildCount() && len(steppedVariants) > 0 {
				inheritUnverified = true
			}
			cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
			return true, true
		}
		if inheritAmbiguous && (len(steppedVariants) > 0 || inheritUnverified) {
			cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
			return true, len(steppedVariants) == 0
		}
		return false, false
	}

	stepListIndex := func(idx int, stepIdx int) (ok, stop bool) {
		if len(steppedVariants) > 0 {
			var nextStepped []hclJSONVariant
			for _, sv := range steppedVariants {
				if hclProjectVariantByIndex(sv, idx, &nextStepped) {
					inheritUnverified = true
				}
			}
			steppedVariants = nextStepped
			if inheritAmbiguous && len(steppedVariants) == 0 {
				inheritUnverified = true
			}
		}
		if !cur.isSet && idx >= 0 && idx < len(cur.listVals) {
			next := cur.listVals[idx]
			if next.ambiguousVal || len(next.rawAnyVariants) > 0 {
				if stepIdx+1 < parentNode.NamedChildCount() {
					seedSteppedFromVal(next)
				} else {
					inheritAmbiguous = true
					inheritDupKeys = true
				}
			}
			cur = next
			return true, false
		}
		if inheritAmbiguous && (len(steppedVariants) > 0 || inheritUnverified) {
			cur = hclLocalVal{hasDupKeys: true, ambiguousVal: true, fullyResolved: false}
			return true, len(steppedVariants) == 0
		}
		return false, false
	}

	for i := startIdx; i < parentNode.NamedChildCount(); i++ {
		ch := parentNode.NamedChild(i)
		switch ch.Type(lang) {
		case "get_attr":
			attrIdent := hclNodeIdentifierText(ch, lang, src)
			if attrIdent == "" {
				return hclLocalVal{}, false
			}
			ok, stop := stepObjectLookup(attrIdent, i)
			if !ok {
				return hclLocalVal{}, false
			}
			if stop {
				i = parentNode.NamedChildCount()
			}
		case "index":
			if ch.HasError() || ch.NamedChildCount() != 1 {
				return hclLocalVal{}, false
			}
			inner := ch.NamedChild(0)
			switch inner.Type(lang) {
			case "new_index":
				if inner.NamedChildCount() != 1 {
					return hclLocalVal{}, false
				}
				keyExpr := inner.NamedChild(0)
				if keyExpr == nil || keyExpr.HasError() {
					return hclLocalVal{}, false
				}
				if s, okS := hclExactStaticString(keyExpr, lang, src); okS {
					ok, stop := stepObjectLookup(s, i)
					if !ok {
						return hclLocalVal{}, false
					}
					if stop {
						i = parentNode.NamedChildCount()
					}
				} else if num, okN := hclEvalStaticNumber(keyExpr, lang, src); okN {
					idx, okI := hclFloatToExactInt(num)
					if !okI {
						return hclLocalVal{}, false
					}
					ok, stop := stepListIndex(idx, i)
					if !ok {
						return hclLocalVal{}, false
					}
					if stop {
						i = parentNode.NamedChildCount()
					}
				} else if kv, okK := hclResolveScopeValDepth(keyExpr, lang, src, scope, depth+1); okK {
					if kv.hasDupKeys || kv.ambiguousVal || len(kv.rawAnyVariants) > 0 {
						inheritDupKeys = true
						inheritAmbiguous = true
						inheritUnverified = true
					}
					if kv.unverifiedBranches {
						inheritUnverified = true
					}
					if kv.hadDirective {
						inheritHadDirective = true
					}
					switch {
					case kv.hasStr:
						ok, stop := stepObjectLookup(kv.str, i)
						if !ok {
							return hclLocalVal{}, false
						}
						if stop {
							i = parentNode.NamedChildCount()
						}
					case kv.hasNum:
						idx, okI := hclFloatToExactInt(kv.num)
						if !okI {
							return hclLocalVal{}, false
						}
						ok, stop := stepListIndex(idx, i)
						if !ok {
							return hclLocalVal{}, false
						}
						if stop {
							i = parentNode.NamedChildCount()
						}
					default:
						return hclLocalVal{}, false
					}
				} else if rendered, resolved, isTmpl := hclResolveTemplateStringInScopeDepth(keyExpr, lang, src, scope, depth+1); isTmpl && resolved && !isTFInterpString(rendered) {
					ok, stop := stepObjectLookup(rendered, i)
					if !ok {
						return hclLocalVal{}, false
					}
					if stop {
						i = parentNode.NamedChildCount()
					}
				} else {
					return hclLocalVal{}, false
				}
			case "legacy_index":
				raw := strings.TrimPrefix(strings.TrimSpace(inner.Text(src)), ".")
				idx, err := strconv.Atoi(raw)
				if err != nil {
					return hclLocalVal{}, false
				}
				ok, stop := stepListIndex(idx, i)
				if !ok {
					return hclLocalVal{}, false
				}
				if stop {
					i = parentNode.NamedChildCount()
				}
			default:
				return hclLocalVal{}, false
			}
		default:
			return hclLocalVal{}, false
		}
	}

	if len(altCandidates) > 0 || len(steppedVariants) > 0 {
		if !cur.hasRawAny {
			switch {
			case cur.hasStr:
				var doc any
				if err := json.Unmarshal([]byte(cur.str), &doc); err == nil {
					switch doc.(type) {
					case map[string]any, []any:
						if jsonBytesHasDuplicateCIKeys([]byte(cur.str)) {
							inheritDupKeys = true
						}
						cur.rawAny = doc
						cur.hasRawAny = true
						cur.hasStr = false
						cur.str = ""
					}
				}
			case cur.objVal != nil, len(cur.listVals) > 0:
				var meta hclAnyMeta
				if anyVal, resolved, ok := hclLocalValToAnyWithMeta(cur, 0, scope.visits, &meta); ok {
					if meta.hasDupKeys {
						inheritDupKeys = true
					}
					if meta.hadDirective {
						inheritHadDirective = true
					}
					if meta.unverifiedBranches {
						inheritUnverified = true
					}
					switch anyVal.(type) {
					case map[string]any, []any:
						cur.rawAny = anyVal
						cur.hasRawAny = true
						cur.fullyResolved = cur.fullyResolved && resolved
					}
				} else if meta.unverifiedBranches {
					inheritUnverified = true
				}
			case cur.isEmptyList:
				cur.rawAny = []any{}
				cur.hasRawAny = true
			}
		}
		extraVariants := make([]hclJSONVariant, 0, len(steppedVariants)+len(altCandidates))
		extraVariants = append(extraVariants, steppedVariants...)
		for _, cand := range altCandidates {
			unv, hadDir := hclLocalValCollectPolicyVariants(cand, &extraVariants, scope.visits)
			if unv {
				inheritUnverified = true
			}
			if hadDir {
				inheritHadDirective = true
			}
		}
		if len(extraVariants) > 0 {
			combined := make([]hclJSONVariant, 0, len(cur.rawAnyVariants)+len(extraVariants))
			combined = append(combined, cur.rawAnyVariants...)
			for _, ev := range extraVariants {
				if len(combined) >= maxHCLResolvedAltVariants {
					inheritUnverified = true
					break
				}
				combined = append(combined, ev)
			}
			cur.rawAnyVariants = combined
			if !cur.hasRawAny && len(cur.rawAnyVariants) > 0 {
				cur.rawAny = cur.rawAnyVariants[0].doc
				cur.hasRawAny = true
				cur.hasStr = false
				cur.str = ""
				cur.hasDupKeys = cur.hasDupKeys || cur.rawAnyVariants[0].hasDupKeys
				cur.rawAnyVariants = cur.rawAnyVariants[1:]
				cur.isUnresolved = false
			}
		}
	}
	if inheritAmbiguous {
		cur.ambiguousVal = true
		cur.fullyResolved = false
	}
	if inheritDupKeys {
		cur.hasDupKeys = true
		cur.fullyResolved = false
	}
	if inheritUnverified {
		cur.unverifiedBranches = true
		cur.fullyResolved = false
	}
	if inheritHadDirective {
		cur.hadDirective = true
		cur.fullyResolved = false
	}
	if cur.isUnresolved && !cur.unverifiedBranches {
		return hclLocalVal{}, false
	}
	return cur, true
}

func hclResolveScopeValDepth(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return hclLocalVal{}, false
	}
	if inner, ok := hclTemplateExactSingleInterpExpr(n, lang, src); ok {
		n = hclUnwrapExpr(inner, lang)
		if n == nil || n.HasError() {
			return hclLocalVal{}, false
		}
	}
	for n != nil && n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = hclUnwrapExpr(n.NamedChild(0), lang)
	}
	if n == nil || n.HasError() || n.Type(lang) != "expression" || n.NamedChildCount() < 2 {
		return hclLocalVal{}, false
	}
	first := n.NamedChild(0)
	if first == nil || first.Type(lang) != "variable_expr" {
		return hclLocalVal{}, false
	}
	rootIdent := hclNodeIdentifierText(first, lang, src)
	if rootIdent == "" {
		return hclLocalVal{}, false
	}
	second := n.NamedChild(1)
	if second == nil || second.Type(lang) != "get_attr" {
		return hclLocalVal{}, false
	}
	attr1 := hclNodeIdentifierText(second, lang, src)
	if attr1 == "" {
		return hclLocalVal{}, false
	}
	cur, ok := scope.resolveRoot(rootIdent, attr1, n.NamedChildCount() == 2)
	if !ok {
		return hclLocalVal{}, false
	}
	return hclResolveScopeValSteps(cur, n, 2, lang, src, scope, depth)
}

func hclIndexNodeIsStatic(idxNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if idxNode == nil || idxNode.HasError() || idxNode.Type(lang) != "index" || idxNode.NamedChildCount() != 1 {
		return false
	}
	inner := idxNode.NamedChild(0)
	switch inner.Type(lang) {
	case "new_index":
		if inner.NamedChildCount() != 1 {
			return false
		}
		keyExpr := inner.NamedChild(0)
		if keyExpr == nil || keyExpr.HasError() {
			return false
		}
		if s, ok := hclExprStaticString(keyExpr, lang, src); ok {
			return strings.TrimSpace(s) != ""
		}
		if num, ok := hclEvalStaticNumber(keyExpr, lang, src); ok {
			idx, okI := hclFloatToExactInt(num)
			return okI && idx >= 0
		}
		return false
	case "legacy_index":
		raw := strings.TrimPrefix(strings.TrimSpace(inner.Text(src)), ".")
		if raw == "" {
			return false
		}
		n, err := strconv.Atoi(raw)
		return err == nil && n >= 0
	default:
		return false
	}
}

func hclExtractAttrPath(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) ([]string, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	if n.Type(lang) != "expression" || n.NamedChildCount() < 2 {
		return nil, false
	}
	first := n.NamedChild(0)
	if first == nil || first.Type(lang) != "variable_expr" {
		return nil, false
	}
	var rootIdent string
	for i := 0; i < first.NamedChildCount(); i++ {
		if first.NamedChild(i).Type(lang) == "identifier" {
			rootIdent = strings.TrimSpace(first.NamedChild(i).Text(src))
			break
		}
	}
	if rootIdent == "" {
		return nil, false
	}
	parts := make([]string, 0, n.NamedChildCount())
	parts = append(parts, rootIdent)
	seenIndex := false
	for i := 1; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch.Type(lang) == "index" {
			// Allow a single static index step (e.g. `[0]` or `["prod"]`) only immediately after a
			// managed resource or data-source instance name followed by a trailing attribute lookup,
			// never on `local.*`, `var.*`, or dynamic iterator accesses.
			isManagedResPos := len(parts) == 2 && isTFProviderResourceType(parts[0]) && parts[1] != "value" && parts[1] != "key"
			isDataResPos := len(parts) == 3 && parts[0] == "data" && isTFProviderResourceType(parts[1])
			if !seenIndex && (isManagedResPos || isDataResPos) && i+1 < n.NamedChildCount() && hclIndexNodeIsStatic(ch, lang, src) {
				seenIndex = true
				continue
			}
			return nil, false
		}
		if ch.Type(lang) != "get_attr" {
			return nil, false
		}
		var attrIdent string
		for j := 0; j < ch.NamedChildCount(); j++ {
			if ch.NamedChild(j).Type(lang) == "identifier" {
				attrIdent = strings.TrimSpace(ch.NamedChild(j).Text(src))
				break
			}
		}
		if attrIdent == "" {
			return nil, false
		}
		parts = append(parts, attrIdent)
	}
	return parts, len(parts) >= 2
}

func countAnyResolutionStats(v any, depth int, visits *int) (resolved, unresolved int) {
	if depth > 16 {
		return 0, 0
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			return 0, 1
		}
	}
	switch x := v.(type) {
	case nil:
		return 1, 0
	case string:
		if isTFInterpString(x) {
			return 0, 1
		}
		return 1, 0
	case bool, float64, int:
		return 1, 0
	case []any:
		r, u := 1, 0
		for _, elem := range x {
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				u = saturatingAddHCLNodes(u, 1)
				break
			}
			er, eu := countAnyResolutionStats(elem, depth+1, visits)
			r = saturatingAddHCLNodes(r, er)
			u = saturatingAddHCLNodes(u, eu)
		}
		return r, u
	case map[string]any:
		r, u := 1, 0
		for k, val := range x {
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				u = saturatingAddHCLNodes(u, 1)
				break
			}
			if isTFInterpString(k) {
				u = saturatingAddHCLNodes(u, 1)
			} else {
				r = saturatingAddHCLNodes(r, 1)
			}
			vr, vu := countAnyResolutionStats(val, depth+1, visits)
			r = saturatingAddHCLNodes(r, vr)
			u = saturatingAddHCLNodes(u, vu)
		}
		return r, u
	default:
		return 0, 1
	}
}

func hclLocalValImproved(prev, next hclLocalVal) bool {
	if prev.fullyResolved != next.fullyResolved {
		return next.fullyResolved
	}
	if prev.resolvedNodes != next.resolvedNodes {
		return next.resolvedNodes > prev.resolvedNodes
	}
	return next.unresolvedNodes < prev.unresolvedNodes
}

func collectTFFileLocals(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]hclLocalVal {
	locals, _ := collectTFFileLocalsWithBudget(root, lang, src)
	return locals
}

func collectTFFileLocalsWithBudget(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (map[string]hclLocalVal, bool) {
	if root == nil {
		return nil, false
	}
	var rawAttrs []struct {
		name string
		expr *gotreesitter.Node
	}
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "locals" || len(labels) != 0 || blkBody == nil {
			continue
		}
		for i := 0; i < blkBody.ChildCount(); i++ {
			ch := blkBody.Child(i)
			if ch.Type(lang) != "attribute" {
				continue
			}
			var attrName string
			var exprNode *gotreesitter.Node
			for j := 0; j < ch.ChildCount(); j++ {
				part := ch.Child(j)
				switch part.Type(lang) {
				case "identifier":
					if attrName == "" {
						attrName = hclCanonicalObjectKey(strings.TrimSpace(part.Text(src)))
					}
				case "expression":
					exprNode = part
				}
			}
			if attrName != "" && exprNode != nil {
				rawAttrs = append(rawAttrs, struct {
					name string
					expr *gotreesitter.Node
				}{name: attrName, expr: exprNode})
			}
		}
	}
	if len(rawAttrs) == 0 {
		return nil, false
	}
	locals := make(map[string]hclLocalVal, len(rawAttrs))
	maxPasses := min(len(rawAttrs)+1, 16)
	visits := 0
	budgetExceeded := false
	activeLocals := make(map[string]bool, 1)
	// Resolve up to min(len(rawAttrs)+1, 16) passes with a shared visit budget so forward-referenced
	// local chains converge cleanly while DAGs and cycles terminate in bounded time.
	for pass := 0; pass < maxPasses; pass++ {
		if visits > maxScannerYAMLNodeVisits {
			budgetExceeded = true
			break
		}
		scope := hclEvalScope{
			locals:       locals,
			activeLocals: activeLocals,
			visits:       &visits,
		}
		changed := false
		for _, attr := range rawAttrs {
			if visits > maxScannerYAMLNodeVisits {
				budgetExceeded = true
				break
			}
			existing, exists := locals[attr.name]
			if exists && existing.fullyResolved {
				continue
			}
			activeLocals[attr.name] = true
			val, ok := hclEvalLocalExpr(attr.expr, lang, src, scope, 0)
			delete(activeLocals, attr.name)
			if visits > maxScannerYAMLNodeVisits {
				budgetExceeded = true
				break
			}
			if ok {
				if !exists || hclLocalValImproved(existing, val) {
					locals[attr.name] = val
					changed = true
				}
			}
		}
		if visits > maxScannerYAMLNodeVisits {
			budgetExceeded = true
			break
		}
		if !changed {
			break
		}
	}
	return locals, budgetExceeded
}

func hclEvalLocalExpr(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	if scope.visits != nil {
		*scope.visits++
		if *scope.visits > maxScannerYAMLNodeVisits {
			return hclLocalVal{}, false
		}
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() || n.Type(lang) == "conditional" {
		return hclLocalVal{}, false
	}
	if s, ok := hclExactStaticString(n, lang, src); ok {
		resNodes, unresNodes := 2, 0
		if isTFInterpString(s) {
			resNodes, unresNodes = 1, 1
		}
		return hclLocalVal{
			hasStr:          true,
			str:             s,
			fullyResolved:   true,
			resolvedNodes:   resNodes,
			unresolvedNodes: unresNodes,
		}, true
	}
	if innerExpr, delegates := hclSingleInterpDelegatesToAny(n, lang, src, scope); delegates {
		return hclEvalLocalExpr(innerExpr, lang, src, scope, depth+1)
	}
	if variants, interpolated, hadDirective, unverifiedBranches, ok := hclRenderTemplateJSONVariantsInScope(n, lang, src, scope); ok && (interpolated || unverifiedBranches) {
		var parsed []hclJSONVariant
		for _, rendered := range variants {
			var doc any
			if err := json.Unmarshal([]byte(rendered), &doc); err == nil {
				if _, isMap := doc.(map[string]any); isMap {
					parsed = append(parsed, hclJSONVariant{
						doc:        doc,
						hasDupKeys: jsonBytesHasDuplicateCIKeys([]byte(rendered)),
					})
				}
			}
		}
		if len(parsed) > 0 {
			statsVisits := scope.visits
			if statsVisits == nil {
				localStatsVisits := 0
				statsVisits = &localStatsVisits
			}
			resNodes, unresNodes := 1, 0
			for _, p := range parsed {
				pr, pu := countAnyResolutionStats(p.doc, 0, statsVisits)
				if *statsVisits > maxScannerYAMLNodeVisits {
					return hclLocalVal{
						unverifiedBranches: true,
						hadDirective:       true,
						fullyResolved:      false,
						resolvedNodes:      1,
						unresolvedNodes:    1,
					}, true
				}
				resNodes = saturatingAddHCLNodes(resNodes, pr)
				unresNodes = saturatingAddHCLNodes(unresNodes, pu)
			}
			lv := hclLocalVal{
				rawAny:             parsed[0].doc,
				hasRawAny:          true,
				hasDupKeys:         parsed[0].hasDupKeys,
				hadDirective:       hadDirective,
				unverifiedBranches: unverifiedBranches,
				fullyResolved:      false,
				resolvedNodes:      resNodes,
				unresolvedNodes:    unresNodes,
			}
			if len(parsed) > 1 {
				lv.rawAnyVariants = parsed[1:]
			}
			return lv, true
		}
		if unverifiedBranches {
			return hclLocalVal{
				unverifiedBranches: true,
				hadDirective:       true,
				fullyResolved:      false,
				resolvedNodes:      1,
				unresolvedNodes:    1,
			}, true
		}
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return hclLocalVal{hasBool: true, boolVal: b, fullyResolved: true, resolvedNodes: 1}, true
	}
	if num, ok := hclEvalStaticNumber(n, lang, src); ok {
		return hclLocalVal{hasNum: true, num: num, fullyResolved: true, resolvedNodes: 1}, true
	}
	if lv, ok := hclResolveScopeVal(n, lang, src, scope); ok {
		return lv, true
	}
	if subTmpl, _ := hclExprTemplateNode(n, lang); subTmpl != nil {
		if rendered, _, hadDir, unv, ok := hclRenderTemplatePassesInScope(n, lang, src, scope, false); ok && len(rendered) == 1 && !hadDir && !unv && !isTFInterpString(rendered[0]) && len(rendered[0]) <= 16384 {
			return hclLocalVal{
				hasStr:          true,
				str:             rendered[0],
				fullyResolved:   true,
				resolvedNodes:   2,
				unresolvedNodes: 0,
			}, true
		}
	}
	if n.Type(lang) == "function_call" {
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if argsNode != nil && argsNode.NamedChildCount() == 1 {
			switch strings.ToLower(fnName) {
			case "toset":
				v, ok := hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
				if ok {
					v.isSet = true
				}
				return v, ok
			case "tolist":
				v, ok := hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
				if ok {
					v.isSet = false
				}
				return v, ok
			case "tomap":
				return hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
			case "jsonencode":
				var meta hclAnyMeta
				if anyVal, fullyResolved, ok := hclExprToAnyInScopeWithDup(argsNode.NamedChild(0), lang, src, scope, depth+1, &meta); ok {
					statsVisits := scope.visits
					if statsVisits == nil {
						localStatsVisits := 0
						statsVisits = &localStatsVisits
					}
					resNodes, unresNodes := countAnyResolutionStats(anyVal, 0, statsVisits)
					if *statsVisits > maxScannerYAMLNodeVisits {
						return hclLocalVal{
							unverifiedBranches: true,
							hadDirective:       true,
							fullyResolved:      false,
							resolvedNodes:      1,
							unresolvedNodes:    1,
						}, true
					}
					resNodes = saturatingAddHCLNodes(1, resNodes)
					for _, extra := range meta.extraDocs {
						er, eu := countAnyResolutionStats(extra.doc, 0, statsVisits)
						if *statsVisits > maxScannerYAMLNodeVisits {
							return hclLocalVal{
								unverifiedBranches: true,
								hadDirective:       true,
								fullyResolved:      false,
								resolvedNodes:      1,
								unresolvedNodes:    1,
							}, true
						}
						resNodes = saturatingAddHCLNodes(resNodes, er)
						unresNodes = saturatingAddHCLNodes(unresNodes, eu)
					}
					return hclLocalVal{
						rawAny:             anyVal,
						hasRawAny:          true,
						rawAnyVariants:     meta.extraDocs,
						hasDupKeys:         meta.hasDupKeys,
						hadDirective:       meta.hadDirective,
						unverifiedBranches: meta.unverifiedBranches,
						fullyResolved:      fullyResolved && !meta.unverifiedBranches,
						resolvedNodes:      resNodes,
						unresolvedNodes:    unresNodes,
					}, true
				} else if meta.unverifiedBranches {
					return hclLocalVal{
						unverifiedBranches: true,
						hadDirective:       true,
						fullyResolved:      false,
						resolvedNodes:      1,
						unresolvedNodes:    1,
					}, true
				}
			}
		}
		return hclLocalVal{}, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch n.Type(lang) {
	case "tuple":
		var listVals []hclLocalVal
		var strList []string
		allStr := true
		allResolved := true
		hasDupKeys := false
		hadDirective := false
		unverifiedBranches := false
		unresolvedElems := 0
		resolvedNodes := 1
		unresolvedNodes := 0
		elemCount := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			elemCount++
			ev, ok := hclEvalLocalExpr(ch, lang, src, scope, depth+1)
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			if !ok {
				allResolved = false
				allStr = false
				unresolvedElems++
				unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, 1)
				listVals = append(listVals, hclLocalVal{isUnresolved: true, unresolvedNodes: 1})
				continue
			}
			if !ev.fullyResolved {
				allResolved = false
			}
			hasDupKeys = hasDupKeys || ev.hasDupKeys
			hadDirective = hadDirective || ev.hadDirective
			unverifiedBranches = unverifiedBranches || ev.unverifiedBranches
			resolvedNodes = saturatingAddHCLNodes(resolvedNodes, ev.resolvedNodes)
			unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, ev.unresolvedNodes)
			listVals = append(listVals, ev)
			if ev.hasStr {
				strList = append(strList, ev.str)
			} else {
				allStr = false
			}
		}
		if elemCount == 0 {
			return hclLocalVal{isEmptyList: true, fullyResolved: true, resolvedNodes: 1}, true
		}
		return hclLocalVal{
			hasStrList:         allStr && len(strList) > 0,
			strList:            strList,
			unresolvedElems:    unresolvedElems,
			listVals:           listVals,
			hasDupKeys:         hasDupKeys,
			hadDirective:       hadDirective,
			unverifiedBranches: unverifiedBranches,
			fullyResolved:      allResolved && !unverifiedBranches,
			resolvedNodes:      resolvedNodes,
			unresolvedNodes:    unresolvedNodes,
		}, true
	case "object":
		obj := make(map[string]hclLocalVal)
		seenKeys := make(map[string]bool, n.NamedChildCount())
		var objShadowed map[string][]hclLocalVal
		var objShadowedTruncated map[string]bool
		allResolved := true
		hasDupKeys := false
		hadDirective := false
		unverifiedBranches := false
		hasDynamicKey := false
		unresolvedElems := 0
		elemCount := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			elemCount++
			key, keyResolved := hclResolveObjectElemKey(elem.NamedChild(0), lang, src, scope)
			if !keyResolved {
				allResolved = false
				hasDynamicKey = true
				if !isTFInterpString(key) {
					key = hclInterpPlaceholder
				}
				if _, exists := obj[key]; exists {
					key = fmt.Sprintf("%s#%d", key, elemCount)
				}
			}
			if seenKeys[key] {
				hasDupKeys = true
				if objShadowed == nil {
					objShadowed = make(map[string][]hclLocalVal)
				}
				if prev, exact := obj[key]; exact {
					if len(objShadowed[key]) < maxHCLResolvedAltVariants {
						objShadowed[key] = append(objShadowed[key], prev)
					} else {
						unverifiedBranches = true
						if objShadowedTruncated == nil {
							objShadowedTruncated = make(map[string]bool)
						}
						objShadowedTruncated[key] = true
					}
				}
			}
			seenKeys[key] = true
			ev, ok := hclEvalLocalExpr(elem.NamedChild(1), lang, src, scope, depth+1)
			if scope.visits != nil && *scope.visits > maxScannerYAMLNodeVisits {
				return hclLocalVal{}, false
			}
			if !ok {
				allResolved = false
				obj[key] = hclLocalVal{isUnresolved: true, unresolvedNodes: 1}
				continue
			}
			if !ev.fullyResolved {
				allResolved = false
			}
			hasDupKeys = hasDupKeys || ev.hasDupKeys
			hadDirective = hadDirective || ev.hadDirective
			unverifiedBranches = unverifiedBranches || ev.unverifiedBranches
			obj[key] = ev
		}
		if hasDynamicKey && elemCount > 1 {
			hasDupKeys = true
		}
		resolvedNodes := 1
		unresolvedNodes := unresolvedElems
		for k, elem := range obj {
			if isTFInterpString(k) {
				unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, 1)
			} else {
				resolvedNodes = saturatingAddHCLNodes(resolvedNodes, 1)
			}
			resolvedNodes = saturatingAddHCLNodes(resolvedNodes, elem.resolvedNodes)
			unresolvedNodes = saturatingAddHCLNodes(unresolvedNodes, elem.unresolvedNodes)
		}
		return hclLocalVal{
			objVal:               obj,
			objHasDynamicKey:     hasDynamicKey,
			objShadowedVals:      objShadowed,
			objShadowedTruncated: objShadowedTruncated,
			unresolvedElems:      unresolvedElems,
			hasDupKeys:           hasDupKeys,
			hadDirective:         hadDirective,
			unverifiedBranches:   unverifiedBranches,
			fullyResolved:        allResolved && !unverifiedBranches,
			resolvedNodes:        resolvedNodes,
			unresolvedNodes:      unresolvedNodes,
		}, true
	}
	return hclLocalVal{}, false
}

func hclExprResolveStringInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (string, bool) {
	return hclExprResolveStringInScopeDepth(expr, lang, src, scope, 0)
}

func hclExprResolveStringInScopeDepth(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (string, bool) {
	if depth > maxHCLSingleInterpDepth {
		return "", false
	}
	if s, ok := hclExactStaticString(expr, lang, src); ok {
		return s, true
	}
	target := expr
	if inner, ok := hclTemplateExactSingleInterpExpr(expr, lang, src); ok {
		if s, okS := hclExactStaticString(inner, lang, src); okS {
			return s, true
		}
		target = inner
	}
	if v, found := hclResolveScopeValDepth(target, lang, src, scope, depth+1); found {
		if v.hasDupKeys || v.unverifiedBranches || len(v.rawAnyVariants) > 0 {
			return "", false
		}
		if v.hasStr {
			return v.str, true
		}
		if v.hasNum {
			return strconv.FormatFloat(v.num, 'f', -1, 64), true
		}
	}
	return "", false
}

func hclExprResolveIntInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (int, bool) {
	if v, ok := hclEvalStaticNumber(expr, lang, src); ok {
		return hclFloatToExactInt(v)
	}
	if v, found := hclResolveScopeVal(expr, lang, src, scope); found {
		if v.hasDupKeys || v.unverifiedBranches {
			return 0, false
		}
		if v.hasNum {
			return hclFloatToExactInt(v.num)
		}
		if v.hasStr {
			if n, err := strconv.Atoi(strings.TrimSpace(v.str)); err == nil {
				return n, true
			}
		}
	}
	if s, ok := hclExactStaticString(expr, lang, src); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
			return n, true
		}
	}
	return 0, false
}

func hclExprResolveStringsInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) ([]string, bool) {
	if expr == nil || expr.HasError() {
		return nil, false
	}
	if hclExprIsNull(expr, lang, src) {
		return nil, true
	}
	if s, ok := hclExactStaticString(expr, lang, src); ok {
		return []string{s}, true
	}
	if v, found := hclResolveScopeVal(expr, lang, src, scope); found {
		if v.isEmptyList {
			return nil, true
		}
		if v.hasStr {
			return []string{v.str}, v.fullyResolved
		}
		if v.hasStrList {
			return append([]string(nil), v.strList...), v.fullyResolved
		}
		if len(v.listVals) > 0 {
			var out []string
			allStr := v.fullyResolved
			for _, lv := range v.listVals {
				switch {
				case lv.hasStr:
					out = append(out, lv.str)
				case lv.hasNum:
					out = append(out, strconv.FormatFloat(lv.num, 'f', -1, 64))
				default:
					allStr = false
				}
			}
			return out, allStr
		}
		return nil, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	if n.Type(lang) == "function_call" {
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) &&
			argsNode != nil && argsNode.NamedChildCount() == 1 {
			return hclExprResolveStringsInScope(argsNode.NamedChild(0), lang, src, scope)
		}
		return nil, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) != "tuple" {
		return nil, false
	}
	var out []string
	allResolved := true
	elemCount := 0
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		t := ch.Type(lang)
		if t == "tuple_start" || t == "tuple_end" {
			continue
		}
		elemCount++
		if s, ok := hclExprResolveStringInScope(ch, lang, src, scope); ok {
			out = append(out, s)
		} else if rendered, _, hadDir, okT := hclRenderTemplateWithPlaceholdersInScope(ch, lang, src, scope); okT && !isTFInterpString(rendered) {
			out = append(out, rendered)
			if hadDir {
				allResolved = false
			}
		} else {
			allResolved = false
		}
	}
	if elemCount == 0 {
		return nil, true
	}
	return out, allResolved
}

func hclBodyFirstStaticStringInScope(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string, scope hclEvalScope) (val string, present bool, resolved bool) {
	attrs := hclBodyAttrs(body, lang, src, name)
	if len(attrs) == 0 {
		return "", false, false
	}
	for _, a := range attrs {
		if s, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			return strings.TrimSpace(s), true, true
		}
	}
	return "", true, false
}

func hclBodyDynamicIteratorName(dynBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (val string, present bool, resolved bool) {
	attrs := hclBodyAttrs(dynBody, lang, src, "iterator")
	if len(attrs) == 0 {
		return "", false, false
	}
	for _, a := range attrs {
		n := hclUnwrapExpr(a.expr, lang)
		if n != nil && !n.HasError() && n.Type(lang) == "variable_expr" {
			for i := 0; i < n.NamedChildCount(); i++ {
				if n.NamedChild(i).Type(lang) == "identifier" {
					if ident := strings.TrimSpace(n.NamedChild(i).Text(src)); ident != "" {
						return ident, true, true
					}
				}
			}
		}
		if s, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed, true, true
			}
		}
	}
	return "", true, false
}

func hclBodyFirstStaticIntInScope(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string, scope hclEvalScope) (val int, present bool, resolved bool) {
	attrs := hclBodyAttrs(body, lang, src, name)
	if len(attrs) == 0 {
		return 0, false, false
	}
	for _, a := range attrs {
		if v, ok := hclExprResolveIntInScope(a.expr, lang, src, scope); ok {
			return v, true, true
		}
	}
	return 0, true, false
}

func hclExprResolveForEachDetailed(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (items []hclIterItem, fullyResolved bool, ok bool) {
	val, evalOK := hclEvalLocalExpr(expr, lang, src, scope, 0)
	if !evalOK {
		return nil, false, false
	}
	fullyResolved = val.fullyResolved
	if val.isEmptyList {
		return nil, fullyResolved, true
	}
	if len(val.listVals) > 0 {
		items = make([]hclIterItem, 0, len(val.listVals))
		if val.isSet {
			var unresolvedItems []hclIterItem
			for _, lv := range val.listVals {
				if lv.isUnresolved {
					fullyResolved = false
					unresolvedItems = append(unresolvedItems, hclIterItem{
						key:        hclInterpPlaceholder,
						val:        lv,
						unresolved: true,
					})
					continue
				}
				var key string
				itemUnresolved := false
				switch {
				case lv.hasStr:
					key = lv.str
					if isTFInterpString(key) {
						itemUnresolved = true
						fullyResolved = false
					}
				case lv.hasNum:
					key = strconv.FormatFloat(lv.num, 'f', -1, 64)
				case lv.hasBool:
					key = strconv.FormatBool(lv.boolVal)
				default:
					key = hclInterpPlaceholder
					itemUnresolved = true
					fullyResolved = false
				}
				items = append(items, hclIterItem{key: key, val: lv, unresolved: itemUnresolved})
			}
			items = append(items, unresolvedItems...)
			return items, fullyResolved, true
		}
		for i, lv := range val.listVals {
			if lv.isUnresolved {
				fullyResolved = false
				items = append(items, hclIterItem{
					key:        strconv.Itoa(i),
					val:        lv,
					unresolved: true,
				})
				continue
			}
			items = append(items, hclIterItem{key: strconv.Itoa(i), val: lv, unresolved: false})
		}
		return items, fullyResolved, true
	}
	if val.objVal != nil {
		if len(val.objVal) == 0 && !fullyResolved {
			return nil, false, false
		}
		keys := make([]string, 0, len(val.objVal))
		for k := range val.objVal {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items = make([]hclIterItem, 0, len(keys)+val.unresolvedElems)
		for _, k := range keys {
			itemUnresolved := isTFInterpString(k)
			if itemUnresolved {
				fullyResolved = false
			}
			items = append(items, hclIterItem{key: k, val: val.objVal[k], unresolved: itemUnresolved})
		}
		for j := 0; j < val.unresolvedElems; j++ {
			fullyResolved = false
			items = append(items, hclIterItem{
				key:        hclInterpPlaceholder,
				val:        hclLocalVal{isUnresolved: true, unresolvedNodes: 1},
				unresolved: true,
			})
		}
		return items, fullyResolved, true
	}
	return nil, false, false
}

const (
	hclInterpPlaceholder    = "__latis_tf_interp__"
	hclScopedARNPlaceholder = "__latis_tf_scoped_arn__"
)

func isTFInterpString(s string) bool {
	return strings.Contains(s, hclInterpPlaceholder) || strings.Contains(s, hclScopedARNPlaceholder)
}

func isKnownScopedTFARNResourceType(resType string) bool {
	switch resType {
	case "aws_s3_bucket",
		"aws_kms_key",
		"aws_kms_alias",
		"aws_sqs_queue",
		"aws_sns_topic",
		"aws_dynamodb_table",
		"aws_secretsmanager_secret",
		"aws_ssm_parameter",
		"aws_lambda_function",
		"aws_lambda_alias",
		"aws_cloudwatch_log_group",
		"aws_ecr_repository",
		"aws_iam_role",
		"aws_iam_user",
		"aws_iam_policy",
		"aws_kinesis_stream",
		"aws_kinesis_firehose_delivery_stream",
		"aws_rds_cluster",
		"aws_db_instance",
		"aws_efs_file_system",
		"aws_opensearch_domain",
		"aws_elasticsearch_domain",
		"aws_sfn_state_machine",
		"aws_ecs_cluster",
		"aws_ecs_service",
		"aws_eks_cluster",
		"aws_api_gateway_rest_api",
		"aws_apigatewayv2_api",
		"aws_cloudfront_distribution",
		"aws_lb",
		"aws_alb",
		"aws_cognito_user_pool",
		"aws_cloudwatch_event_bus":
		return true
	default:
		return false
	}
}

func isKnownScopedTFResourceARNParts(parts []string) bool {
	if len(parts) == 3 && isKnownScopedTFARNResourceType(parts[0]) && parts[1] != "" && parts[2] == "arn" {
		return true
	}
	if len(parts) == 4 && parts[0] == "data" && isKnownScopedTFARNResourceType(parts[1]) && parts[2] != "" && parts[3] == "arn" {
		return true
	}
	return false
}

func hclExprIsKnownScopedTFResourceARN(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	parts, ok := hclExtractAttrPath(expr, lang, src)
	return ok && isKnownScopedTFResourceARNParts(parts)
}

func hclTemplateInterpExpr(interpNode *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	if interpNode == nil {
		return nil
	}
	var expr *gotreesitter.Node
	for i := 0; i < interpNode.NamedChildCount(); i++ {
		ch := interpNode.NamedChild(i)
		if ch.Type(lang) == "expression" {
			if expr != nil {
				return nil
			}
			expr = ch
		}
	}
	return expr
}

func isScopedInterpolatedARN(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" {
		return false
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) != 6 {
		return false
	}
	if !strings.EqualFold(parts[0], "arn") {
		return false
	}
	partLower := strings.ToLower(strings.TrimSpace(parts[1]))
	switch partLower {
	case "aws", "aws-cn", "aws-us-gov", "${aws::partition}":
	default:
		return false
	}
	svc := strings.ToLower(strings.TrimSpace(parts[2]))
	if svc == "" || isTFInterpString(svc) || strings.Contains(svc, "${") {
		return false
	}
	for i := 0; i < len(svc); i++ {
		c := svc[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	region := strings.TrimSpace(parts[3])
	account := strings.TrimSpace(parts[4])
	if strings.ContainsAny(region, "*?") || strings.ContainsAny(account, "*?") {
		return false
	}
	res := strings.TrimSpace(parts[5])
	if res == "" || strings.Trim(res, "*/:?") == "" {
		return false
	}
	// Reject leading wildcards or bare delimiters (e.g. "*", "*${var.suffix}", "*/*", "/*").
	if res[0] == '*' || res[0] == '?' || res[0] == '/' || res[0] == ':' {
		return false
	}
	if isWildcardCloudWatchLogGroupRes(svc, res) {
		return false
	}
	// Reject bare-placeholder resource components without a concrete static prefix
	// (e.g. `arn:aws:ec2:${var.region}:${var.account}:${var.res}`), while preserving
	// the standard S3 bucket-object pattern `arn:aws:s3:::${var.bucket}/*` and CFN `!Sub "arn:aws:s3:::${BucketName}/*"`.
	switch {
	case strings.HasPrefix(res, hclScopedARNPlaceholder):
		return false
	case strings.HasPrefix(res, hclInterpPlaceholder):
		rest := res[len(hclInterpPlaceholder):]
		return svc == "s3" && region == "" && account == "" && len(rest) >= 2 && rest[0] == '/'
	case strings.HasPrefix(res, "${"):
		end := strings.IndexByte(res[2:], '}')
		if end <= 0 {
			return false
		}
		varName := res[2 : 2+end]
		if strings.ContainsAny(varName, "*?/") {
			return false
		}
		rest := res[2+end+1:]
		return svc == "s3" && region == "" && account == "" && len(rest) >= 2 && rest[0] == '/'
	}
	return true
}

func isWildcardCloudWatchLogGroupRes(svc, res string) bool {
	if !strings.EqualFold(svc, "logs") {
		return false
	}
	segs := strings.Split(res, ":")
	if len(segs) == 0 {
		return false
	}
	if strings.ContainsAny(segs[0], "*?") {
		return true
	}
	if len(segs) < 2 || !strings.EqualFold(strings.TrimSpace(segs[0]), "log-group") {
		return false
	}
	groupName := strings.TrimSpace(segs[1])
	return groupName == "" || strings.Trim(groupName, "/") == "" || strings.ContainsAny(groupName, "*?")
}

func isWildcardAllResourcesARN(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.Contains(s, "*") && strings.Trim(s, "*?:") == "" {
		return true
	}
	if !strings.HasPrefix(strings.ToLower(s), "arn:") {
		return false
	}
	parts := strings.SplitN(s, ":", 6)
	if len(parts) < 6 {
		if strings.HasSuffix(s, "*") {
			return true
		}
		for _, p := range parts[1:] {
			if strings.ContainsAny(strings.TrimSpace(p), "*?") {
				return true
			}
		}
		return false
	}
	part := strings.TrimSpace(parts[1])
	svc := strings.TrimSpace(parts[2])
	region := strings.TrimSpace(parts[3])
	account := strings.TrimSpace(parts[4])
	res := strings.TrimSpace(parts[5])
	if strings.ContainsAny(part, "*?") || strings.ContainsAny(svc, "*?") ||
		strings.ContainsAny(region, "*?") || strings.ContainsAny(account, "*?") {
		return true
	}
	if res == "" || res[0] == '*' || res[0] == '?' || strings.Trim(res, "*/:?") == "" {
		return true
	}
	if isWildcardCloudWatchLogGroupRes(svc, res) {
		return true
	}
	// Treat trailing `:*` (or colon-separated trailing wildcard segments) as wildcard-all only when
	// the resource segment lacks a concrete identifier between the resource type and the trailing
	// wildcard (e.g. `log-group:*`, `log-group:*:*`, `bucket:*`, `:*`), while allowing scoped ARNs
	// such as `log-group:/aws/lambda/my-fn:*` and `log-group:/aws/lambda/my-fn:log-stream:*`.
	if lastColon := strings.LastIndexByte(res, ':'); lastColon >= 0 {
		tail := strings.TrimSpace(res[lastColon+1:])
		if strings.Contains(tail, "*") && strings.Trim(tail, "*?") == "" {
			segs := strings.Split(res, ":")
			hasConcreteIdent := false
			for _, seg := range segs[1 : len(segs)-1] {
				if strings.Trim(strings.TrimSpace(seg), "*/?") != "" {
					hasConcreteIdent = true
					break
				}
			}
			if !hasConcreteIdent {
				return true
			}
		}
	}
	return false
}

func isScopedTFOrARNResource(raw string) bool {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, hclScopedARNPlaceholder) {
		rest := s[len(hclScopedARNPlaceholder):]
		return rest == "" || rest[0] == '/' || rest[0] == ':'
	}
	return isScopedInterpolatedARN(s)
}

func hclExprResolveIAMResourcesInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) ([]string, bool) {
	if expr == nil || expr.HasError() {
		return nil, false
	}
	if hclExprIsNull(expr, lang, src) {
		return nil, true
	}
	if s, ok := hclExprResolveStringInScope(expr, lang, src, scope); ok {
		return []string{s}, true
	}
	if hclExprIsKnownScopedTFResourceARN(expr, lang, src) {
		return []string{hclScopedARNPlaceholder}, true
	}
	if rendered, interpolated, hadDirective, ok := hclRenderTemplateWithPlaceholdersInScope(expr, lang, src, scope); ok && interpolated {
		return []string{rendered}, !hadDirective && isScopedTFOrARNResource(rendered)
	}
	if v, found := hclResolveScopeVal(expr, lang, src, scope); found {
		if v.isEmptyList {
			return nil, true
		}
		if v.hasStr {
			if isTFInterpString(v.str) {
				return []string{v.str}, isScopedTFOrARNResource(v.str)
			}
			return []string{v.str}, v.fullyResolved
		}
		if v.hasStrList {
			return append([]string(nil), v.strList...), v.fullyResolved
		}
		if len(v.listVals) > 0 {
			var out []string
			allValid := v.fullyResolved
			for _, lv := range v.listVals {
				if lv.hasStr {
					out = append(out, lv.str)
					if isTFInterpString(lv.str) && !isScopedTFOrARNResource(lv.str) {
						allValid = false
					}
				} else {
					allValid = false
				}
			}
			return out, allValid
		}
		return nil, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	if n.Type(lang) == "function_call" {
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) &&
			argsNode != nil && argsNode.NamedChildCount() == 1 {
			return hclExprResolveIAMResourcesInScope(argsNode.NamedChild(0), lang, src, scope)
		}
		return nil, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) != "tuple" {
		return nil, false
	}
	var out []string
	allValid := true
	elemCount := 0
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		t := ch.Type(lang)
		if t == "tuple_start" || t == "tuple_end" {
			continue
		}
		elemCount++
		if s, ok := hclExprResolveStringInScope(ch, lang, src, scope); ok {
			out = append(out, s)
			continue
		}
		if hclExprIsKnownScopedTFResourceARN(ch, lang, src) {
			out = append(out, hclScopedARNPlaceholder)
			continue
		}
		if rendered, interpolated, hadDirective, ok := hclRenderTemplateWithPlaceholdersInScope(ch, lang, src, scope); ok && interpolated {
			out = append(out, rendered)
			if hadDirective || !isScopedTFOrARNResource(rendered) {
				allValid = false
			}
			continue
		}
		allValid = false
	}
	if elemCount == 0 {
		return nil, true
	}
	return out, allValid
}

func hclUnescapeHeredocChunk(s string) string {
	if !strings.Contains(s, "$${") && !strings.Contains(s, "%%{") {
		return s
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '$' && i+2 < len(s) && s[i+1] == '$' && s[i+2] == '{' {
			out.WriteString("${")
			i += 3
			continue
		}
		if s[i] == '%' && i+2 < len(s) && s[i+1] == '%' && s[i+2] == '{' {
			out.WriteString("%{")
			i += 3
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// hclCountHeredocIndent counts leading horizontal/Unicode whitespace runes on a single
// heredoc line (excluding CR/LF) and reports whether the line contains no other characters.
func hclCountHeredocIndent(line string) (int, bool) {
	indent := 0
	for _, r := range line {
		if r == '\r' || r == '\n' {
			return indent, true
		}
		if !unicode.IsSpace(r) {
			return indent, false
		}
		indent++
	}
	return indent, true
}

func hclTrimLeadingIndentRunes(line string, count int) string {
	if count <= 0 {
		return line
	}
	trimmed := 0
	for i, r := range line {
		if trimmed >= count {
			return line[i:]
		}
		if r == '\r' || r == '\n' || !unicode.IsSpace(r) {
			return line[i:]
		}
		trimmed++
	}
	return ""
}

func hclStripHeredocIndent(s string) string {
	lines := strings.Split(s, "\n")
	minIndent := -1
	for _, line := range lines {
		indent, wsOnly := hclCountHeredocIndent(line)
		if wsOnly {
			continue
		}
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent <= 0 {
		return s
	}
	for i, line := range lines {
		_, wsOnly := hclCountHeredocIndent(line)
		if wsOnly {
			continue
		}
		lines[i] = hclTrimLeadingIndentRunes(line, minIndent)
	}
	return strings.Join(lines, "\n")
}

func updateJSONStringState(s string, inStr, escaped bool) (bool, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inStr = false
			}
		} else if c == '"' {
			inStr = true
		}
	}
	return inStr, escaped
}

// firstNonSpaceByte returns the first non-ASCII-whitespace byte in s, or 0 if none.
func firstNonSpaceByte(s string) byte {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return s[i]
		}
	}
	return 0
}

// lastNonSpaceByte returns the last non-ASCII-whitespace byte in s, or 0 if none.
func lastNonSpaceByte(s string) byte {
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return s[i]
		}
	}
	return 0
}

// normalizeJSONDirectiveArtifacts cleans minor comma artifacts (leading `[,`/`{,`, duplicate `,,`,
// trailing `,]`/`,}`) introduced outside JSON strings when stripping HCL template directives
// (`%{if}`, `%{else}`, `%{endif}`, `%{for}`, `%{endfor}`) from a JSON heredoc.
func normalizeJSONDirectiveArtifacts(s string) string {
	out := make([]byte, 0, len(s))
	inStr := false
	escaped := false
	var lastSig byte
	lastSigIdx := -1

	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inStr = false
				lastSig = '"'
				lastSigIdx = len(out) - 1
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			out = append(out, c)
		case '"':
			inStr = true
			out = append(out, c)
			lastSig = '"'
			lastSigIdx = len(out) - 1
		case ',':
			if lastSig == 0 || lastSig == '[' || lastSig == '{' || lastSig == ',' || lastSig == ':' {
				continue
			}
			out = append(out, c)
			lastSig = ','
			lastSigIdx = len(out) - 1
		case ']', '}':
			if lastSig == ',' && lastSigIdx >= 0 {
				out[lastSigIdx] = ' '
			}
			out = append(out, c)
			lastSig = c
			lastSigIdx = len(out) - 1
		default:
			out = append(out, c)
			lastSig = c
			lastSigIdx = len(out) - 1
		}
	}
	return string(out)
}

func hclOuterParensMatch(nodes []*gotreesitter.Node, src []byte) bool {
	if len(nodes) < 3 {
		return false
	}
	if nodes[0].IsNamed() || strings.TrimSpace(nodes[0].Text(src)) != "(" {
		return false
	}
	if nodes[len(nodes)-1].IsNamed() || strings.TrimSpace(nodes[len(nodes)-1].Text(src)) != ")" {
		return false
	}
	depth := 0
	for i, n := range nodes {
		if n.IsNamed() {
			continue
		}
		switch strings.TrimSpace(n.Text(src)) {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 && i < len(nodes)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func hclUnwrapNodeSlice(nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte) []*gotreesitter.Node {
	for step := 0; step < 32; step++ {
		if hclOuterParensMatch(nodes, src) {
			nodes = nodes[1 : len(nodes)-1]
			continue
		}
		if len(nodes) == 1 {
			t := nodes[0].Type(lang)
			if (t == "expression" || t == "operation" || t == "parenthesized_expression") && nodes[0].NamedChildCount() == 1 {
				nodes = []*gotreesitter.Node{nodes[0].NamedChild(0)}
				continue
			}
		}
		break
	}
	return nodes
}

func hclTemplateIfStaticBool(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (bool, bool) {
	if expr == nil || depth > 16 || expr.HasError() {
		return false, false
	}
	unwrapped := hclUnwrapNodeSlice([]*gotreesitter.Node{expr}, lang, src)
	if len(unwrapped) != 1 {
		return false, false
	}
	n := unwrapped[0]
	if n == nil || n.HasError() {
		return false, false
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return b, true
	}
	if n.Type(lang) == "unary_operation" && n.ChildCount() >= 2 && strings.TrimSpace(n.Child(0).Text(src)) == "!" {
		inner := make([]*gotreesitter.Node, 0, n.ChildCount()-1)
		for i := 1; i < n.ChildCount(); i++ {
			inner = append(inner, n.Child(i))
		}
		inner = hclUnwrapNodeSlice(inner, lang, src)
		if len(inner) == 1 {
			if b, ok := hclTemplateIfStaticBool(inner[0], lang, src, depth+1); ok {
				return !b, true
			}
		}
	}
	return false, false
}

func hclTemplateIfStaticCond(ifIntro *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	if ifIntro == nil {
		return false, false
	}
	for i := 0; i < ifIntro.NamedChildCount(); i++ {
		ch := ifIntro.NamedChild(i)
		if ch.Type(lang) == "expression" {
			return hclTemplateIfStaticBool(ch, lang, src, 0)
		}
	}
	return false, false
}

type hclNodeSpan struct {
	start uint32
	end   uint32
}

type hclDynTemplateIf struct {
	span         hclNodeSpan
	slotKey      string
	negated      bool
	metadataOnly bool
}

func hclNodeContainsFunctionCall(node *gotreesitter.Node, lang *gotreesitter.Language, depth int) bool {
	if node == nil || depth > 32 || node.HasError() {
		return true
	}
	if node.Type(lang) == "function_call" {
		return true
	}
	for i := 0; i < node.ChildCount(); i++ {
		if hclNodeContainsFunctionCall(node.Child(i), lang, depth+1) {
			return true
		}
	}
	return false
}

func hclAppendCanonicalLeafTokens(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte, out *[]string, depth int) {
	if node == nil || depth > 32 || node.Type(lang) == "comment" {
		return
	}
	if node.ChildCount() == 0 {
		if node.Type(lang) == "template_literal" {
			*out = append(*out, node.Text(src))
			return
		}
		if tok := strings.TrimSpace(node.Text(src)); tok != "" {
			*out = append(*out, tok)
		}
		return
	}
	for i := 0; i < node.ChildCount(); i++ {
		hclAppendCanonicalLeafTokens(node.Child(i), lang, src, out, depth+1)
	}
}

func hclNodesStaticBool(nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	unwrapped := hclUnwrapNodeSlice(nodes, lang, src)
	if len(unwrapped) == 1 {
		return hclTemplateIfStaticBool(unwrapped[0], lang, src, 0)
	}
	return false, false
}

func hclTemplateIfCondSlotKey(ifIntro *gotreesitter.Node, lang *gotreesitter.Language, src []byte, forScope uint32) (slotKey string, negated, pure bool) {
	if ifIntro == nil {
		return "", false, false
	}
	var condExpr *gotreesitter.Node
	for i := 0; i < ifIntro.NamedChildCount(); i++ {
		ch := ifIntro.NamedChild(i)
		if ch.Type(lang) == "expression" {
			condExpr = ch
			break
		}
	}
	if condExpr == nil || condExpr.HasError() || hclNodeContainsFunctionCall(condExpr, lang, 0) {
		return "", false, false
	}

	nodes := []*gotreesitter.Node{condExpr}
	for step := 0; step < 16; step++ {
		nodes = hclUnwrapNodeSlice(nodes, lang, src)
		if len(nodes) != 1 {
			break
		}
		cur := nodes[0]
		switch cur.Type(lang) {
		case "unary_operation":
			if cur.ChildCount() >= 2 && strings.TrimSpace(cur.Child(0).Text(src)) == "!" {
				negated = !negated
				next := make([]*gotreesitter.Node, 0, cur.ChildCount()-1)
				for i := 1; i < cur.ChildCount(); i++ {
					next = append(next, cur.Child(i))
				}
				nodes = next
				continue
			}
		case "binary_operation":
			opIdx := -1
			opStr := ""
			for i := 0; i < cur.ChildCount(); i++ {
				ch := cur.Child(i)
				if ch.IsNamed() {
					continue
				}
				txt := strings.TrimSpace(ch.Text(src))
				if txt == "==" || txt == "!=" {
					opIdx = i
					opStr = txt
					break
				}
			}
			if opIdx > 0 && opIdx+1 < cur.ChildCount() {
				lhs := make([]*gotreesitter.Node, 0, opIdx)
				for i := 0; i < opIdx; i++ {
					lhs = append(lhs, cur.Child(i))
				}
				rhs := make([]*gotreesitter.Node, 0, cur.ChildCount()-opIdx-1)
				for i := opIdx + 1; i < cur.ChildCount(); i++ {
					rhs = append(rhs, cur.Child(i))
				}
				if b, ok := hclNodesStaticBool(rhs, lang, src); ok {
					if (opStr == "==" && !b) || (opStr == "!=" && b) {
						negated = !negated
					}
					nodes = lhs
					continue
				}
				if b, ok := hclNodesStaticBool(lhs, lang, src); ok {
					if (opStr == "==" && !b) || (opStr == "!=" && b) {
						negated = !negated
					}
					nodes = rhs
					continue
				}
				if opStr == "!=" {
					negated = !negated
					var toks []string
					for _, ln := range lhs {
						hclAppendCanonicalLeafTokens(ln, lang, src, &toks, 0)
					}
					toks = append(toks, "==")
					for _, rn := range rhs {
						hclAppendCanonicalLeafTokens(rn, lang, src, &toks, 0)
					}
					if len(toks) > 0 {
						return fmt.Sprintf("%d:%s", forScope, strings.Join(toks, "\x00")), negated, true
					}
					return "", false, false
				}
			}
		}
		break
	}

	var toks []string
	for _, n := range nodes {
		hclAppendCanonicalLeafTokens(n, lang, src, &toks, 0)
	}
	if len(toks) == 0 {
		return "", false, false
	}
	return fmt.Sprintf("%d:%s", forScope, strings.Join(toks, "\x00")), negated, true
}

type hclTemplateJSONState struct {
	inString     bool
	escaped      bool
	lastNonSpace byte
	containers   []bool   // true = '{', false = '['
	inObjValue   []bool   // aligned with object containers (len == braceDepth)
	currentKey   []string // aligned with object containers (len == braceDepth)
	capturingKey bool
	keyBuf       string
	tainted      bool
}

func (s hclTemplateJSONState) clone() hclTemplateJSONState {
	cp := s
	cp.containers = append([]bool(nil), s.containers...)
	cp.inObjValue = append([]bool(nil), s.inObjValue...)
	cp.currentKey = append([]string(nil), s.currentKey...)
	return cp
}

func (s *hclTemplateJSONState) inObjectContainer() bool {
	return len(s.containers) > 0 && s.containers[len(s.containers)-1]
}

func (s *hclTemplateJSONState) inMetadataFieldValue() bool {
	if s.tainted || !s.inObjectContainer() || len(s.inObjValue) == 0 || len(s.currentKey) == 0 {
		return false
	}
	top := len(s.inObjValue) - 1
	if !s.inObjValue[top] {
		return false
	}
	k := strings.ToLower(strings.TrimSpace(s.currentKey[top]))
	switch len(s.inObjValue) {
	case 1:
		return k == "id" || k == "version"
	case 2:
		return k == "sid"
	default:
		return false
	}
}

func (s *hclTemplateJSONState) advance(chunk string) {
	for i := 0; i < len(chunk); i++ {
		c := chunk[i]
		if s.inString {
			if s.escaped {
				s.escaped = false
				if s.capturingKey {
					s.keyBuf += "\\" + string(c)
				}
				continue
			}
			switch c {
			case '\\':
				s.escaped = true
			case '"':
				s.inString = false
				s.lastNonSpace = '"'
				if s.capturingKey {
					s.capturingKey = false
					if len(s.currentKey) > 0 {
						s.currentKey[len(s.currentKey)-1] = s.keyBuf
					}
					s.keyBuf = ""
				}
			default:
				if s.capturingKey {
					s.keyBuf += string(c)
				}
			}
			continue
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '"':
			s.inString = true
			s.escaped = false
			s.lastNonSpace = '"'
			if s.inObjectContainer() && len(s.inObjValue) > 0 && !s.inObjValue[len(s.inObjValue)-1] {
				s.capturingKey = true
				s.keyBuf = ""
			} else {
				s.capturingKey = false
			}
		case '{':
			s.containers = append(s.containers, true)
			s.inObjValue = append(s.inObjValue, false)
			s.currentKey = append(s.currentKey, "")
			s.lastNonSpace = '{'
		case '[':
			s.containers = append(s.containers, false)
			s.lastNonSpace = '['
		case '}':
			if s.inObjectContainer() {
				s.containers = s.containers[:len(s.containers)-1]
				if len(s.inObjValue) > 0 {
					s.inObjValue = s.inObjValue[:len(s.inObjValue)-1]
				}
				if len(s.currentKey) > 0 {
					s.currentKey = s.currentKey[:len(s.currentKey)-1]
				}
			} else {
				s.tainted = true
			}
			s.lastNonSpace = '}'
		case ']':
			if len(s.containers) > 0 && !s.containers[len(s.containers)-1] {
				s.containers = s.containers[:len(s.containers)-1]
			} else {
				s.tainted = true
			}
			s.lastNonSpace = ']'
		case ':':
			if s.inObjectContainer() && len(s.inObjValue) > 0 {
				s.inObjValue[len(s.inObjValue)-1] = true
			}
			s.lastNonSpace = ':'
		case ',':
			if s.inObjectContainer() && len(s.inObjValue) > 0 {
				s.inObjValue[len(s.inObjValue)-1] = false
				if len(s.currentKey) > 0 {
					s.currentKey[len(s.currentKey)-1] = ""
				}
			}
			s.lastNonSpace = ','
		default:
			s.lastNonSpace = c
		}
	}
}

func mergeTemplateJSONBranchStates(thenS, elseS hclTemplateJSONState) hclTemplateJSONState {
	out := thenS.clone()
	if thenS.tainted || elseS.tainted {
		out.tainted = true
		return out
	}
	if thenS.inString != elseS.inString ||
		thenS.escaped != elseS.escaped ||
		thenS.capturingKey != elseS.capturingKey ||
		!slices.Equal(thenS.containers, elseS.containers) ||
		!slices.Equal(thenS.inObjValue, elseS.inObjValue) {
		out.tainted = true
		return out
	}
	for i := range out.currentKey {
		if i >= len(elseS.currentKey) || out.currentKey[i] != elseS.currentKey[i] {
			out.currentKey[i] = ""
		}
	}
	if thenS.capturingKey && thenS.keyBuf != elseS.keyBuf {
		out.keyBuf = hclInterpPlaceholder
	}
	return out
}

func hclStringSafeInJSONString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '"' || s[i] == '\\' || s[i] < 0x20 {
			return false
		}
	}
	return true
}

func hclTemplateForBodyNodes(forNode *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
	if forNode == nil {
		return nil
	}
	var body []*gotreesitter.Node
	for j := 0; j < forNode.ChildCount(); j++ {
		part := forNode.Child(j)
		switch part.Type(lang) {
		case "template_for_start", "template_for_end":
		default:
			body = append(body, part)
		}
	}
	return body
}

const maxHCLSingleInterpDepth = 16

func hclExprTemplateNode(expr *gotreesitter.Node, lang *gotreesitter.Language) (*gotreesitter.Node, bool) {
	n := hclUnwrapExpr(expr, lang)
	for n != nil && n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = hclUnwrapExpr(n.NamedChild(0), lang)
	}
	if n == nil || n.HasError() {
		return nil, false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "string_lit" {
			return n.NamedChild(0), false
		}
	case "string_lit", "quoted_template":
		return n, false
	case "heredoc_template":
		return n, true
	case "template_expr":
		if n.NamedChildCount() == 1 {
			ch := n.NamedChild(0)
			switch ch.Type(lang) {
			case "quoted_template", "string_lit":
				return ch, false
			case "heredoc_template":
				return ch, true
			}
		}
	}
	return nil, false
}

func hclTemplateSingleInterpStep(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (*gotreesitter.Node, bool) {
	tmpl, isHeredoc := hclExprTemplateNode(expr, lang)
	if tmpl == nil || tmpl.HasError() {
		return nil, false
	}
	var interpExpr *gotreesitter.Node
	for i := 0; i < tmpl.ChildCount(); i++ {
		ch := tmpl.Child(i)
		switch ch.Type(lang) {
		case "quoted_template_start", "quoted_template_end", "heredoc_start", "heredoc_identifier":
		case "template_literal":
			var chunk string
			if isHeredoc {
				chunk = hclUnescapeHeredocChunk(ch.Text(src))
			} else {
				var ok bool
				chunk, ok = hclUnescapeQuoted(ch.Text(src))
				if !ok {
					return nil, false
				}
			}
			if strings.TrimSpace(chunk) != "" {
				return nil, false
			}
		case "template_interpolation":
			if interpExpr != nil {
				return nil, false
			}
			inner := hclTemplateInterpExpr(ch, lang)
			if inner == nil {
				return nil, false
			}
			interpExpr = inner
		default:
			return nil, false
		}
	}
	if interpExpr == nil {
		return nil, false
	}
	return interpExpr, true
}

func hclTemplateSingleInterpExprBounded(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (*gotreesitter.Node, bool, bool) {
	cur := expr
	peeled := false
	for depth := 0; depth < maxHCLSingleInterpDepth; depth++ {
		next, ok := hclTemplateSingleInterpStep(cur, lang, src)
		if !ok {
			break
		}
		cur = next
		peeled = true
	}
	if !peeled {
		return nil, false, false
	}
	if _, stillWrapped := hclTemplateSingleInterpStep(cur, lang, src); stillWrapped {
		return nil, false, true
	}
	return cur, true, false
}

func hclTemplateSingleInterpExpr(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (*gotreesitter.Node, bool) {
	inner, ok, _ := hclTemplateSingleInterpExprBounded(expr, lang, src)
	return inner, ok
}

// hclTemplateExactSingleInterpStep peels a quoted HCL2 template unwrap `"${expr}"`
// only when there are zero surrounding literal bytes (including whitespace) and no strip markers.
func hclTemplateExactSingleInterpStep(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (*gotreesitter.Node, bool) {
	tmpl, isHeredoc := hclExprTemplateNode(expr, lang)
	if tmpl == nil || isHeredoc || tmpl.HasError() {
		return nil, false
	}
	var startNode, interpNode, endNode *gotreesitter.Node
	for i := 0; i < tmpl.ChildCount(); i++ {
		ch := tmpl.Child(i)
		if ch == nil || ch.IsError() || ch.HasError() {
			return nil, false
		}
		switch ch.Type(lang) {
		case "quoted_template_start":
			if startNode != nil {
				return nil, false
			}
			startNode = ch
		case "quoted_template_end":
			if endNode != nil {
				return nil, false
			}
			endNode = ch
		case "template_interpolation":
			if interpNode != nil {
				return nil, false
			}
			interpNode = ch
		default:
			return nil, false
		}
	}
	if startNode == nil || interpNode == nil || endNode == nil {
		return nil, false
	}
	if startNode.EndByte() != interpNode.StartByte() || interpNode.EndByte() != endNode.StartByte() {
		return nil, false
	}
	interpText := interpNode.Text(src)
	if strings.HasPrefix(interpText, "${~") || strings.HasSuffix(interpText, "~}") {
		return nil, false
	}
	inner := hclTemplateInterpExpr(interpNode, lang)
	if inner == nil {
		return nil, false
	}
	return inner, true
}

func hclTemplateExactSingleInterpExpr(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (*gotreesitter.Node, bool) {
	cur := expr
	peeled := false
	for depth := 0; depth < maxHCLSingleInterpDepth; depth++ {
		next, ok := hclTemplateExactSingleInterpStep(cur, lang, src)
		if !ok {
			break
		}
		cur = next
		peeled = true
	}
	if !peeled {
		return nil, false
	}
	if _, stillWrapped := hclTemplateExactSingleInterpStep(cur, lang, src); stillWrapped {
		return nil, false
	}
	return cur, true
}

type hclTemplatePart struct {
	rawLit string
	node   *gotreesitter.Node
}

// hclQuotedSpanParts recovers complete literal fragments from source byte spans between
// template delimiters so tree-sitter-hcl skipped whitespace extras are preserved verbatim.
func hclQuotedSpanParts(spanStart, spanEnd uint32, nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte) ([]hclTemplatePart, bool) {
	if spanStart > spanEnd || int(spanEnd) > len(src) {
		return nil, false
	}
	var parts []hclTemplatePart
	cursor := spanStart
	for _, ch := range nodes {
		if ch == nil || ch.IsError() || ch.HasError() {
			return nil, false
		}
		switch ch.Type(lang) {
		case "template_interpolation", "template_directive":
			if ch.StartByte() < cursor || ch.EndByte() > spanEnd {
				return nil, false
			}
			if ch.StartByte() > cursor {
				parts = append(parts, hclTemplatePart{rawLit: string(src[cursor:ch.StartByte()])})
			}
			parts = append(parts, hclTemplatePart{node: ch})
			cursor = ch.EndByte()
		case "template_literal":
			// Covered by [cursor, nextNonLiteral.StartByte()] including skipped whitespace extras.
		default:
			// Ignore non-error extra nodes whose bytes are already inside the literal span.
		}
	}
	if spanEnd > cursor {
		parts = append(parts, hclTemplatePart{rawLit: string(src[cursor:spanEnd])})
	}
	return parts, true
}

func hclQuotedTemplateParts(tmpl *gotreesitter.Node, lang *gotreesitter.Language, src []byte) ([]hclTemplatePart, bool) {
	if tmpl == nil || tmpl.HasError() {
		return nil, false
	}
	var startNode, endNode *gotreesitter.Node
	var inner []*gotreesitter.Node
	for i := 0; i < tmpl.ChildCount(); i++ {
		ch := tmpl.Child(i)
		if ch == nil || ch.IsError() || ch.HasError() {
			return nil, false
		}
		switch ch.Type(lang) {
		case "quoted_template_start":
			if startNode != nil {
				return nil, false
			}
			startNode = ch
		case "quoted_template_end":
			if startNode == nil || endNode != nil {
				return nil, false
			}
			endNode = ch
		default:
			if startNode == nil || endNode != nil {
				return nil, false
			}
			inner = append(inner, ch)
		}
	}
	if startNode == nil || endNode == nil {
		return nil, false
	}
	return hclQuotedSpanParts(startNode.EndByte(), endNode.StartByte(), inner, lang, src)
}

func hclApplyQuotedPartStripMarkers(chunk string, parts []hclTemplatePart, idx int, lang *gotreesitter.Language, src []byte) string {
	if idx > 0 && parts[idx-1].node != nil {
		prev := parts[idx-1].node
		if t := prev.Type(lang); t == "template_interpolation" || t == "template_directive" {
			if strings.HasSuffix(prev.Text(src), "~}") {
				chunk = strings.TrimLeftFunc(chunk, unicode.IsSpace)
			}
		}
	}
	if idx+1 < len(parts) && parts[idx+1].node != nil {
		next := parts[idx+1].node
		if t := next.Type(lang); t == "template_interpolation" || t == "template_directive" {
			nextText := next.Text(src)
			if strings.HasPrefix(nextText, "${~") || strings.HasPrefix(nextText, "%{~") {
				chunk = strings.TrimRightFunc(chunk, unicode.IsSpace)
			}
		}
	}
	return chunk
}

// hclHeredocBodySpan recovers the exact source byte span [bodyStart:bodyEnd] of a heredoc_template
// between the end of the opening marker line and the start of the closing marker line,
// preserving leading/trailing whitespace and the terminating newline.
func hclHeredocBodySpan(tmpl *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bodyStart, bodyEnd uint32, inner []*gotreesitter.Node, indented, ok bool) {
	if tmpl == nil || tmpl.HasError() || tmpl.Type(lang) != "heredoc_template" {
		return 0, 0, nil, false, false
	}
	var startNode, openIdent, closeIdent *gotreesitter.Node
	childCount := tmpl.ChildCount()
	for i := 0; i < childCount; i++ {
		ch := tmpl.Child(i)
		if ch == nil || ch.IsError() || ch.HasError() {
			return 0, 0, nil, false, false
		}
		switch ch.Type(lang) {
		case "heredoc_start":
			if startNode != nil || openIdent != nil {
				return 0, 0, nil, false, false
			}
			startNode = ch
			indented = strings.Contains(ch.Text(src), "-")
		case "heredoc_identifier":
			if startNode == nil {
				return 0, 0, nil, false, false
			}
			switch {
			case openIdent == nil:
				openIdent = ch
			case i == childCount-1 && closeIdent == nil:
				closeIdent = ch
			default:
				return 0, 0, nil, false, false
			}
		default:
			if openIdent == nil || closeIdent != nil {
				return 0, 0, nil, false, false
			}
			inner = append(inner, ch)
		}
	}
	if startNode == nil || openIdent == nil || closeIdent == nil {
		return 0, 0, nil, false, false
	}
	if openIdent.EndByte() <= openIdent.StartByte() || closeIdent.EndByte() <= closeIdent.StartByte() {
		return 0, 0, nil, false, false
	}
	if openIdent.Text(src) != closeIdent.Text(src) {
		return 0, 0, nil, false, false
	}
	p := openIdent.EndByte()
	end := closeIdent.StartByte()
	if uint64(end) > uint64(len(src)) || p > end {
		return 0, 0, nil, false, false
	}
	if p < end && src[p] == '\r' {
		p++
	}
	if p >= end || src[p] != '\n' {
		return 0, 0, nil, false, false
	}
	p++
	// Strip leading horizontal whitespace on the closing delimiter line independently of
	// `indented` (`<<-`), since HCL2 allows indented closing delimiters on ordinary `<<`
	// heredocs while reserving body flush-stripping for `<<-`.
	for end > p {
		if b := src[end-1]; b < utf8.RuneSelf {
			if b != ' ' && b != '\t' && b != '\v' && b != '\f' {
				break
			}
			end--
			continue
		}
		r, sz := utf8.DecodeLastRune(src[p:end])
		if sz <= 0 || !unicode.IsSpace(r) {
			break
		}
		for range sz {
			end--
		}
	}
	if end > p && src[end-1] != '\n' {
		return 0, 0, nil, false, false
	}
	return p, end, inner, indented, true
}

// hclApplyHeredocStripLeft mirrors HCL2's per-line heredoc literal trimming for `~}`:
// only the immediately following line token is trimmed of leading whitespace.
func hclApplyHeredocStripLeft(chunk string) string {
	if chunk == "" {
		return ""
	}
	if nl := strings.IndexByte(chunk, '\n'); nl >= 0 {
		return strings.TrimLeftFunc(chunk[:nl+1], unicode.IsSpace) + chunk[nl+1:]
	}
	return strings.TrimLeftFunc(chunk, unicode.IsSpace)
}

// hclApplyHeredocStripRight mirrors HCL2's per-line heredoc literal trimming for `${~`/`%{~`:
// only the immediately preceding line token is trimmed of trailing whitespace.
func hclApplyHeredocStripRight(chunk string) string {
	if chunk == "" {
		return ""
	}
	searchEnd := len(chunk)
	if chunk[searchEnd-1] == '\n' {
		searchEnd--
	}
	if nl := strings.LastIndexByte(chunk[:searchEnd], '\n'); nl >= 0 {
		return chunk[:nl+1] + strings.TrimRightFunc(chunk[nl+1:], unicode.IsSpace)
	}
	return strings.TrimRightFunc(chunk, unicode.IsSpace)
}

func hclPrepareHeredocPartChunk(parts []hclTemplatePart, idx int, trimFirstLeading, trimLastTrailing bool, lang *gotreesitter.Language, src []byte) string {
	chunk := hclUnescapeHeredocChunk(parts[idx].rawLit)
	if idx == 0 && trimFirstLeading {
		chunk = hclApplyHeredocStripLeft(chunk)
	} else if idx > 0 && parts[idx-1].node != nil {
		prev := parts[idx-1].node
		if t := prev.Type(lang); t == "template_interpolation" || t == "template_directive" {
			if strings.HasSuffix(prev.Text(src), "~}") {
				chunk = hclApplyHeredocStripLeft(chunk)
			}
		}
	}
	if idx+1 < len(parts) && parts[idx+1].node != nil {
		next := parts[idx+1].node
		if t := next.Type(lang); t == "template_interpolation" || t == "template_directive" {
			nextText := next.Text(src)
			if strings.HasPrefix(nextText, "${~") || strings.HasPrefix(nextText, "%{~") {
				chunk = hclApplyHeredocStripRight(chunk)
			}
		}
	} else if idx == len(parts)-1 && trimLastTrailing {
		chunk = hclApplyHeredocStripRight(chunk)
	}
	return chunk
}

// hclHeredocMinIndent computes the flush-heredoc (`<<-`) minimum indentation across all
// non-empty template lines after applying `~` strip markers, matching HCL2 parse-time semantics.
func hclHeredocMinIndent(bodyStart, bodyEnd uint32, inner []*gotreesitter.Node, lang *gotreesitter.Language, src []byte, budget *hclTemplateRenderBudget) (int, bool) {
	atLineStart := true
	lineIndent := 0
	minIndent := -1

	recordNonLit := func() {
		if atLineStart {
			if minIndent == -1 || lineIndent < minIndent {
				minIndent = lineIndent
			}
			atLineStart = false
		}
	}

	consumeLit := func(chunk string) {
		for len(chunk) > 0 {
			nl := strings.IndexByte(chunk, '\n')
			var seg string
			hasNL := false
			if nl >= 0 {
				seg = chunk[:nl]
				chunk = chunk[nl+1:]
				hasNL = true
			} else {
				seg = chunk
				chunk = ""
			}
			if atLineStart {
				indent, wsOnly := hclCountHeredocIndent(seg)
				lineIndent += indent
				if !wsOnly {
					if minIndent == -1 || lineIndent < minIndent {
						minIndent = lineIndent
					}
					atLineStart = false
				}
			}
			if hasNL {
				atLineStart = true
				lineIndent = 0
			}
		}
	}

	var walkSpan func(spanStart, spanEnd uint32, nodes []*gotreesitter.Node, trimLead, trimTrail bool, depth int) bool
	walkSpan = func(spanStart, spanEnd uint32, nodes []*gotreesitter.Node, trimLead, trimTrail bool, depth int) bool {
		if depth > 16 {
			return false
		}
		parts, ok := hclQuotedSpanParts(spanStart, spanEnd, nodes, lang, src)
		if !ok {
			return false
		}
		for idx, part := range parts {
			if budget != nil && !budget.consume() {
				return false
			}
			if part.node == nil {
				chunk := hclPrepareHeredocPartChunk(parts, idx, trimLead, trimTrail, lang, src)
				consumeLit(chunk)
				continue
			}
			ch := part.node
			switch ch.Type(lang) {
			case "template_interpolation":
				recordNonLit()
			case "template_directive":
				if ch.NamedChildCount() != 1 {
					recordNonLit()
					continue
				}
				dir := ch.NamedChild(0)
				switch dir.Type(lang) {
				case "template_if":
					var ifIntro, elseIntro, ifEnd *gotreesitter.Node
					var thenNodes, elseNodes []*gotreesitter.Node
					inElse := false
					for j := 0; j < dir.ChildCount(); j++ {
						p := dir.Child(j)
						switch p.Type(lang) {
						case "template_if_intro":
							ifIntro = p
						case "template_else_intro":
							elseIntro = p
							inElse = true
						case "template_if_end":
							ifEnd = p
						default:
							if inElse {
								elseNodes = append(elseNodes, p)
							} else {
								thenNodes = append(thenNodes, p)
							}
						}
					}
					if ifIntro == nil || ifEnd == nil {
						recordNonLit()
						continue
					}
					recordNonLit()
					thenClose := ifEnd
					if elseIntro != nil {
						thenClose = elseIntro
					}
					if !walkSpan(ifIntro.EndByte(), thenClose.StartByte(), thenNodes,
						strings.HasSuffix(ifIntro.Text(src), "~}"),
						strings.HasPrefix(thenClose.Text(src), "%{~"),
						depth+1) {
						return false
					}
					if elseIntro != nil {
						recordNonLit()
						if !walkSpan(elseIntro.EndByte(), ifEnd.StartByte(), elseNodes,
							strings.HasSuffix(elseIntro.Text(src), "~}"),
							strings.HasPrefix(ifEnd.Text(src), "%{~"),
							depth+1) {
							return false
						}
					}
					recordNonLit()
				case "template_for":
					var forStart, forEnd *gotreesitter.Node
					var forBody []*gotreesitter.Node
					for j := 0; j < dir.ChildCount(); j++ {
						p := dir.Child(j)
						switch p.Type(lang) {
						case "template_for_start":
							forStart = p
						case "template_for_end":
							forEnd = p
						default:
							forBody = append(forBody, p)
						}
					}
					if forStart == nil || forEnd == nil {
						recordNonLit()
						continue
					}
					recordNonLit()
					if !walkSpan(forStart.EndByte(), forEnd.StartByte(), forBody,
						strings.HasSuffix(forStart.Text(src), "~}"),
						strings.HasPrefix(forEnd.Text(src), "%{~"),
						depth+1) {
						return false
					}
					recordNonLit()
				default:
					recordNonLit()
				}
			default:
				recordNonLit()
			}
		}
		return true
	}

	if !walkSpan(bodyStart, bodyEnd, inner, false, false, 0) {
		return 0, false
	}
	if minIndent < 0 {
		return 0, true
	}
	return minIndent, true
}

func hclStripHeredocChunkIndent(chunk string, minIndent int, atLineStart bool, followedByNonLit bool) (string, bool) {
	if chunk == "" {
		return "", atLineStart
	}
	if minIndent <= 0 {
		if strings.HasSuffix(chunk, "\n") {
			return chunk, true
		}
		if atLineStart {
			if _, wsOnly := hclCountHeredocIndent(chunk); !wsOnly {
				return chunk, false
			}
		}
		return chunk, atLineStart
	}
	var out strings.Builder
	out.Grow(len(chunk))
	rest := chunk
	for len(rest) > 0 {
		nl := strings.IndexByte(rest, '\n')
		var seg string
		hasNL := false
		if nl >= 0 {
			seg = rest[:nl]
			rest = rest[nl+1:]
			hasNL = true
		} else {
			seg = rest
			rest = ""
		}
		if atLineStart {
			_, wsOnly := hclCountHeredocIndent(seg)
			if !wsOnly || (!hasNL && followedByNonLit) {
				seg = hclTrimLeadingIndentRunes(seg, minIndent)
				if !wsOnly {
					atLineStart = false
				}
			}
		}
		out.WriteString(seg)
		if hasNL {
			out.WriteByte('\n')
			atLineStart = true
		}
	}
	return out.String(), atLineStart
}

func hclExprIsJSONEncodeCall(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	n := hclUnwrapExpr(expr, lang)
	for n != nil && n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = hclUnwrapExpr(n.NamedChild(0), lang)
	}
	if n == nil || n.HasError() || n.Type(lang) != "function_call" {
		return false
	}
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch.Type(lang) == "identifier" {
			return strings.EqualFold(strings.TrimSpace(ch.Text(src)), "jsonencode")
		}
	}
	return false
}

func hclSingleInterpDelegatesToAny(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (*gotreesitter.Node, bool) {
	innerExpr, ok := hclTemplateSingleInterpExpr(expr, lang, src)
	if !ok {
		return nil, false
	}
	if hclExprIsJSONEncodeCall(innerExpr, lang, src) {
		return innerExpr, true
	}
	if lv, found := hclResolveScopeVal(innerExpr, lang, src, scope); found {
		if lv.hasRawAny || lv.unverifiedBranches || lv.hasDupKeys || len(lv.rawAnyVariants) > 0 {
			return innerExpr, true
		}
	}
	return nil, false
}

type hclTemplateRenderBudget struct {
	workRemaining int
	exhausted     bool
}

const maxHCLTemplateRenderWork = 32768

func newHCLTemplateRenderBudget() *hclTemplateRenderBudget {
	return &hclTemplateRenderBudget{workRemaining: maxHCLTemplateRenderWork}
}

func (b *hclTemplateRenderBudget) consume() bool {
	if b == nil {
		return true
	}
	if b.workRemaining <= 0 {
		b.exhausted = true
		return false
	}
	b.workRemaining--
	return true
}

func hclHeredocIsIndented(tmpl *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if tmpl == nil {
		return false
	}
	for i := 0; i < tmpl.ChildCount(); i++ {
		ch := tmpl.Child(i)
		if ch.Type(lang) == "heredoc_start" {
			return strings.Contains(ch.Text(src), "-")
		}
	}
	return false
}

func hclNodeChildren(node *gotreesitter.Node) []*gotreesitter.Node {
	if node == nil || node.ChildCount() == 0 {
		return nil
	}
	out := make([]*gotreesitter.Node, node.ChildCount())
	for i := 0; i < node.ChildCount(); i++ {
		out[i] = node.Child(i)
	}
	return out
}

func hclTemplateNodesSafeInJSONString(nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, isHeredoc bool, depth, tmplDepth int, budget *hclTemplateRenderBudget) bool {
	if depth > 16 || tmplDepth >= maxHCLSingleInterpDepth {
		return false
	}
	for _, n := range nodes {
		if !budget.consume() {
			return false
		}
		if n == nil || n.HasError() || n.IsError() {
			return false
		}
		switch n.Type(lang) {
		case "quoted_template_start", "quoted_template_end", "heredoc_start", "heredoc_identifier",
			"template_if_intro", "template_else_intro", "template_if_end",
			"template_for_start", "template_for_end":
		case "template_literal":
			var chunk string
			if isHeredoc {
				chunk = hclUnescapeHeredocChunk(n.Text(src))
			} else {
				var ok bool
				chunk, ok = hclUnescapeQuoted(n.Text(src))
				if !ok {
					return false
				}
			}
			if !hclStringSafeInJSONString(chunk) {
				return false
			}
		case "template_interpolation":
			innerExpr := hclTemplateInterpExpr(n, lang)
			if innerExpr != nil {
				if _, _, depthExceeded := hclTemplateSingleInterpExprBounded(innerExpr, lang, src); depthExceeded {
					return false
				}
				if lv, found := hclResolveScopeVal(innerExpr, lang, src, scope); found {
					if lv.hasDupKeys || lv.unverifiedBranches || lv.hasRawAny || len(lv.rawAnyVariants) > 0 {
						return false
					}
				}
				if s, resolved := hclExprResolveStringInScope(innerExpr, lang, src, scope); resolved && !isTFInterpString(s) {
					if !hclStringSafeInJSONString(s) {
						return false
					}
				} else if subTmpl, subIsHeredoc := hclExprTemplateNode(innerExpr, lang); subTmpl != nil {
					if tmplDepth+1 >= maxHCLSingleInterpDepth {
						return false
					}
					if !hclTemplateNodesSafeInJSONString(hclNodeChildren(subTmpl), lang, src, scope, subIsHeredoc, depth, tmplDepth+1, budget) {
						return false
					}
				}
			}
		case "template_directive":
			if n.NamedChildCount() != 1 {
				return false
			}
			inner := n.NamedChild(0)
			switch inner.Type(lang) {
			case "template_if":
				var subThen, subElse []*gotreesitter.Node
				inElse := false
				for j := 0; j < inner.ChildCount(); j++ {
					part := inner.Child(j)
					switch part.Type(lang) {
					case "template_if_intro", "template_if_end":
					case "template_else_intro":
						inElse = true
					default:
						if inElse {
							subElse = append(subElse, part)
						} else {
							subThen = append(subThen, part)
						}
					}
				}
				if !hclTemplateNodesSafeInJSONString(subThen, lang, src, scope, isHeredoc, depth+1, tmplDepth, budget) ||
					!hclTemplateNodesSafeInJSONString(subElse, lang, src, scope, isHeredoc, depth+1, tmplDepth, budget) {
					return false
				}
			case "template_for":
				if !hclTemplateNodesSafeInJSONString(hclTemplateForBodyNodes(inner, lang), lang, src, scope, isHeredoc, depth+1, tmplDepth, budget) {
					return false
				}
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}

func hclTemplateBranchIsSafeJSONStringValue(nodes []*gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, isHeredoc bool, tmplDepth int, budget *hclTemplateRenderBudget) bool {
	if len(nodes) == 0 || tmplDepth >= maxHCLSingleInterpDepth {
		return false
	}
	var b strings.Builder
	inStr := false
	esc := false
	var walkNodes func(curNodes []*gotreesitter.Node, curIsHeredoc bool, curTmplDepth int) bool
	walkNodes = func(curNodes []*gotreesitter.Node, curIsHeredoc bool, curTmplDepth int) bool {
		if curTmplDepth >= maxHCLSingleInterpDepth {
			return false
		}
		for _, n := range curNodes {
			if !budget.consume() {
				return false
			}
			if n == nil || n.HasError() || n.IsError() {
				return false
			}
			switch n.Type(lang) {
			case "quoted_template_start", "quoted_template_end", "heredoc_start", "heredoc_identifier",
				"template_if_intro", "template_else_intro", "template_if_end",
				"template_for_start", "template_for_end":
			case "template_literal":
				var chunk string
				if curIsHeredoc {
					chunk = hclUnescapeHeredocChunk(n.Text(src))
				} else {
					var ok bool
					chunk, ok = hclUnescapeQuoted(n.Text(src))
					if !ok {
						return false
					}
				}
				b.WriteString(chunk)
				inStr, esc = updateJSONStringState(chunk, inStr, esc)
			case "template_interpolation":
				if inStr && esc {
					return false
				}
				innerExpr := hclTemplateInterpExpr(n, lang)
				if innerExpr != nil {
					if _, _, depthExceeded := hclTemplateSingleInterpExprBounded(innerExpr, lang, src); depthExceeded {
						return false
					}
					if lv, found := hclResolveScopeVal(innerExpr, lang, src, scope); found {
						if lv.hasDupKeys || lv.unverifiedBranches || lv.hasRawAny || len(lv.rawAnyVariants) > 0 {
							return false
						}
					}
					if s, resolved := hclExprResolveStringInScope(innerExpr, lang, src, scope); resolved && !isTFInterpString(s) {
						b.WriteString(s)
						inStr, esc = updateJSONStringState(s, inStr, esc)
						continue
					}
					if subTmpl, subIsHeredoc := hclExprTemplateNode(innerExpr, lang); subTmpl != nil {
						if curTmplDepth+1 >= maxHCLSingleInterpDepth {
							return false
						}
						if subIsHeredoc && hclHeredocIsIndented(subTmpl, lang, src) {
							return false
						}
						if !walkNodes(hclNodeChildren(subTmpl), subIsHeredoc, curTmplDepth+1) {
							return false
						}
						continue
					}
				}
				if inStr {
					b.WriteString(hclInterpPlaceholder)
				} else {
					b.WriteByte('"')
					b.WriteString(hclInterpPlaceholder)
					b.WriteByte('"')
				}
			case "template_directive":
				if !inStr || esc || n.NamedChildCount() != 1 {
					return false
				}
				inner := n.NamedChild(0)
				switch inner.Type(lang) {
				case "template_if":
					var subThen, subElse []*gotreesitter.Node
					inElse := false
					for j := 0; j < inner.ChildCount(); j++ {
						part := inner.Child(j)
						switch part.Type(lang) {
						case "template_if_intro", "template_if_end":
						case "template_else_intro":
							inElse = true
						default:
							if inElse {
								subElse = append(subElse, part)
							} else {
								subThen = append(subThen, part)
							}
						}
					}
					if !hclTemplateNodesSafeInJSONString(subThen, lang, src, scope, curIsHeredoc, 0, curTmplDepth, budget) ||
						!hclTemplateNodesSafeInJSONString(subElse, lang, src, scope, curIsHeredoc, 0, curTmplDepth, budget) {
						return false
					}
					b.WriteString(hclInterpPlaceholder)
				case "template_for":
					if !hclTemplateNodesSafeInJSONString(hclTemplateForBodyNodes(inner, lang), lang, src, scope, curIsHeredoc, 0, curTmplDepth, budget) {
						return false
					}
					b.WriteString(hclInterpPlaceholder)
				default:
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if !walkNodes(nodes, isHeredoc, tmplDepth) {
		return false
	}
	trimmed := strings.TrimSpace(b.String())
	if trimmed == "" {
		return false
	}
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return false
	}
	var parsed string
	return json.Unmarshal([]byte(trimmed), &parsed) == nil
}

func hclCollectDynamicTemplateIfs(tmpl *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, isHeredoc bool, budget *hclTemplateRenderBudget) (out []hclDynTemplateIf, hasStructuralFor, truncated bool) {
	const maxCollectedDynIfs = 256
	var walk func(node *gotreesitter.Node, depth, tmplDepth int, curIsHeredoc bool, forScope uint32, state *hclTemplateJSONState)
	walk = func(node *gotreesitter.Node, depth, tmplDepth int, curIsHeredoc bool, forScope uint32, state *hclTemplateJSONState) {
		if node == nil {
			return
		}
		if !budget.consume() {
			truncated = true
			return
		}
		if depth > 16 || tmplDepth >= maxHCLSingleInterpDepth {
			truncated = true
			return
		}
		switch node.Type(lang) {
		case "quoted_template_start", "quoted_template_end", "heredoc_start", "heredoc_identifier",
			"template_if_intro", "template_else_intro", "template_if_end",
			"template_for_start", "template_for_end":
			return
		case "template_literal":
			var chunk string
			if curIsHeredoc {
				chunk = hclUnescapeHeredocChunk(node.Text(src))
			} else {
				var ok bool
				chunk, ok = hclUnescapeQuoted(node.Text(src))
				if !ok {
					state.tainted = true
					return
				}
			}
			state.advance(chunk)
			return
		case "template_interpolation":
			if state.inString && state.escaped {
				state.tainted = true
				return
			}
			if innerExpr := hclTemplateInterpExpr(node, lang); innerExpr != nil {
				if _, _, depthExceeded := hclTemplateSingleInterpExprBounded(innerExpr, lang, src); depthExceeded {
					state.tainted = true
					truncated = true
					return
				}
				if lv, found := hclResolveScopeVal(innerExpr, lang, src, scope); found {
					if lv.hasDupKeys || lv.unverifiedBranches || lv.hasRawAny || len(lv.rawAnyVariants) > 0 {
						state.tainted = true
						return
					}
				}
				if s, resolved := hclExprResolveStringInScope(innerExpr, lang, src, scope); resolved && !isTFInterpString(s) {
					state.advance(s)
					return
				}
				if subTmpl, subIsHeredoc := hclExprTemplateNode(innerExpr, lang); subTmpl != nil {
					if tmplDepth+1 >= maxHCLSingleInterpDepth {
						state.tainted = true
						truncated = true
						return
					}
					walk(subTmpl, depth, tmplDepth+1, subIsHeredoc, forScope, state)
					return
				}
			}
			if state.inString {
				if state.capturingKey {
					state.keyBuf += hclInterpPlaceholder
				}
				return
			}
			if state.inObjectContainer() && len(state.inObjValue) > 0 && !state.inObjValue[len(state.inObjValue)-1] && len(state.currentKey) > 0 {
				state.currentKey[len(state.currentKey)-1] = hclInterpPlaceholder
			}
			state.lastNonSpace = '"'
			return
		case "template_directive":
			if node.NamedChildCount() == 1 {
				inner := node.NamedChild(0)
				switch inner.Type(lang) {
				case "template_if":
					var ifIntro *gotreesitter.Node
					var thenNodes, elseNodes []*gotreesitter.Node
					inElse := false
					for j := 0; j < inner.ChildCount(); j++ {
						part := inner.Child(j)
						switch part.Type(lang) {
						case "template_if_intro":
							ifIntro = part
						case "template_else_intro":
							inElse = true
						case "template_if_end":
						default:
							if inElse {
								elseNodes = append(elseNodes, part)
							} else {
								thenNodes = append(thenNodes, part)
							}
						}
					}
					if condVal, isStatic := hclTemplateIfStaticCond(ifIntro, lang, src); isStatic {
						branch := elseNodes
						if condVal {
							branch = thenNodes
						}
						for _, sub := range branch {
							if budget.exhausted {
								truncated = true
								return
							}
							walk(sub, depth+1, tmplDepth, curIsHeredoc, forScope, state)
						}
						return
					}
					slotKey, negated, pure := hclTemplateIfCondSlotKey(ifIntro, lang, src, forScope)
					if !pure {
						slotKey = fmt.Sprintf("#%d", inner.StartByte())
						negated = false
					}
					metadataOnly := false
					if state.inMetadataFieldValue() {
						switch {
						case state.inString && !state.escaped:
							metadataOnly = hclTemplateNodesSafeInJSONString(thenNodes, lang, src, scope, curIsHeredoc, 0, tmplDepth, budget) &&
								hclTemplateNodesSafeInJSONString(elseNodes, lang, src, scope, curIsHeredoc, 0, tmplDepth, budget)
						case !state.inString && state.lastNonSpace == ':':
							metadataOnly = hclTemplateBranchIsSafeJSONStringValue(thenNodes, lang, src, scope, curIsHeredoc, tmplDepth, budget) &&
								hclTemplateBranchIsSafeJSONStringValue(elseNodes, lang, src, scope, curIsHeredoc, tmplDepth, budget)
						}
						if budget.exhausted {
							truncated = true
							return
						}
					}
					if len(out) >= maxCollectedDynIfs {
						truncated = true
						return
					}
					out = append(out, hclDynTemplateIf{
						span:         hclNodeSpan{start: inner.StartByte(), end: inner.EndByte()},
						slotKey:      slotKey,
						negated:      negated,
						metadataOnly: metadataOnly,
					})
					beforeState := state.clone()
					wasValuePos := !beforeState.inString && beforeState.lastNonSpace == ':'
					thenState := beforeState.clone()
					for _, sub := range thenNodes {
						if budget.exhausted {
							truncated = true
							return
						}
						walk(sub, depth+1, tmplDepth, curIsHeredoc, forScope, &thenState)
					}
					if wasValuePos && !thenState.inString && thenState.lastNonSpace == ':' {
						thenState.lastNonSpace = '"'
					}
					elseState := beforeState.clone()
					for _, sub := range elseNodes {
						if budget.exhausted {
							truncated = true
							return
						}
						walk(sub, depth+1, tmplDepth, curIsHeredoc, forScope, &elseState)
					}
					if wasValuePos && !elseState.inString && elseState.lastNonSpace == ':' {
						elseState.lastNonSpace = '"'
					}
					*state = mergeTemplateJSONBranchStates(thenState, elseState)
					return
				case "template_for":
					forBody := hclTemplateForBodyNodes(inner, lang)
					if state.inString && !state.escaped && state.inMetadataFieldValue() &&
						hclTemplateNodesSafeInJSONString(forBody, lang, src, scope, curIsHeredoc, 0, tmplDepth, budget) {
						if state.capturingKey {
							state.keyBuf += hclInterpPlaceholder
						}
						return
					}
					if budget.exhausted {
						truncated = true
						return
					}
					hasStructuralFor = true
					beforeState := state.clone()
					wasValuePos := !beforeState.inString && beforeState.lastNonSpace == ':'
					bodyState := beforeState.clone()
					nextScope := inner.StartByte() + 1
					for _, sub := range forBody {
						if budget.exhausted {
							truncated = true
							return
						}
						walk(sub, depth+1, tmplDepth, curIsHeredoc, nextScope, &bodyState)
					}
					if wasValuePos {
						if !bodyState.inString && bodyState.lastNonSpace == ':' {
							bodyState.lastNonSpace = '"'
						}
						beforeState.lastNonSpace = '"'
					}
					*state = mergeTemplateJSONBranchStates(bodyState, beforeState)
					return
				}
			}
			return
		}
		for i := 0; i < node.ChildCount(); i++ {
			if budget.exhausted {
				truncated = true
				return
			}
			walk(node.Child(i), depth, tmplDepth, curIsHeredoc, forScope, state)
		}
	}
	var initState hclTemplateJSONState
	walk(tmpl, 0, 0, isHeredoc, 0, &initState)
	return out, hasStructuralFor, truncated || budget.exhausted
}

type hclTemplateDirectiveMode uint8

const (
	hclTemplateDirIncludeBoth hclTemplateDirectiveMode = iota
	hclTemplateDirThenOnly
	hclTemplateDirElseOnly
	hclTemplateDirOmitAll
)

func hclRenderTemplatePassesInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, forJSON bool) (variants []string, interpolated, hadDirective, unverifiedBranches, ok bool) {
	if _, _, depthExceeded := hclTemplateSingleInterpExprBounded(expr, lang, src); depthExceeded {
		if forJSON {
			return nil, true, false, true, true
		}
		return []string{hclInterpPlaceholder}, true, false, true, true
	}
	tmpl, isHeredoc := hclExprTemplateNode(expr, lang)
	if tmpl == nil || tmpl.HasError() {
		return nil, false, false, false, false
	}
	budget := newHCLTemplateRenderBudget()
	var (
		rootBodyStart uint32
		rootBodyEnd   uint32
		rootInner     []*gotreesitter.Node
		rootIndented  bool
		rootSpanOK    bool
		rootMinIndent int
	)
	if isHeredoc {
		rootBodyStart, rootBodyEnd, rootInner, rootIndented, rootSpanOK = hclHeredocBodySpan(tmpl, lang, src)
		if !rootSpanOK {
			return nil, false, false, false, false
		}
		if rootIndented {
			var okIndent bool
			rootMinIndent, okIndent = hclHeredocMinIndent(rootBodyStart, rootBodyEnd, rootInner, lang, src, budget)
			if !okIndent {
				if budget.exhausted {
					if forJSON {
						return nil, true, true, true, true
					}
					return []string{hclInterpPlaceholder}, true, true, true, true
				}
				return nil, false, false, false, false
			}
		}
	}

	renderPass := func(dirMode hclTemplateDirectiveMode, ifChoices map[hclNodeSpan]bool) (string, bool, bool, bool, bool) {
		var out strings.Builder
		curOut := &out
		currentEndsWithColon := func() bool {
			if curOut.Len() > 0 {
				if b := lastNonSpaceByte(curOut.String()); b != 0 {
					return b == ':'
				}
			}
			return false
		}
		heredocMinIndent := 0
		heredocAtLineStart := true
		inJSONString := false
		jsonEscaped := false
		passInterp := false
		passDirective := false
		passUnverified := false
		pendingEmptyValueIf := false
		flushPendingEmptyValueIf := func() {
			if forJSON && !inJSONString && pendingEmptyValueIf {
				curOut.WriteByte('"')
				curOut.WriteString(hclInterpPlaceholder)
				curOut.WriteByte('"')
				pendingEmptyValueIf = false
			}
		}

		var renderChildren func(node *gotreesitter.Node, depth, tmplDepth int, curIsHeredoc bool) bool
		var renderChild func(ch *gotreesitter.Node, depth, tmplDepth int, curIsHeredoc bool) bool
		renderLiteralChunk := func(chunk string) {
			if forJSON && !inJSONString && pendingEmptyValueIf {
				switch firstNonSpaceByte(chunk) {
				case 0:
					// Pure whitespace; wait for the next non-whitespace token to decide.
				case ',', '}', ']':
					flushPendingEmptyValueIf()
				default:
					// A sibling JSON value follows; do not inject a placeholder.
					pendingEmptyValueIf = false
				}
			}
			curOut.WriteString(chunk)
			if forJSON {
				inJSONString, jsonEscaped = updateJSONStringState(chunk, inJSONString, jsonEscaped)
			}
		}
		renderQuotedParts := func(parts []hclTemplatePart, depth, tmplDepth int, trimFirstLeading, trimLastTrailing bool) bool {
			for idx, part := range parts {
				if part.node == nil {
					if !budget.consume() {
						passUnverified = true
						return false
					}
					chunk, unescOK := hclUnescapeQuoted(part.rawLit)
					if !unescOK {
						return false
					}
					if idx == 0 && trimFirstLeading {
						chunk = strings.TrimLeftFunc(chunk, unicode.IsSpace)
					}
					if idx == len(parts)-1 && trimLastTrailing {
						chunk = strings.TrimRightFunc(chunk, unicode.IsSpace)
					}
					chunk = hclApplyQuotedPartStripMarkers(chunk, parts, idx, lang, src)
					renderLiteralChunk(chunk)
					continue
				}
				if !renderChild(part.node, depth, tmplDepth, false) {
					return false
				}
			}
			return true
		}
		renderHeredocParts := func(parts []hclTemplatePart, depth, tmplDepth int, trimFirstLeading, trimLastTrailing, endHasNonLit bool) bool {
			for idx, part := range parts {
				if part.node == nil {
					if !budget.consume() {
						passUnverified = true
						return false
					}
					chunk := hclPrepareHeredocPartChunk(parts, idx, trimFirstLeading, trimLastTrailing, lang, src)
					if heredocMinIndent > 0 {
						followedByNonLit := (idx+1 < len(parts) && parts[idx+1].node != nil) || (idx == len(parts)-1 && endHasNonLit)
						chunk, heredocAtLineStart = hclStripHeredocChunkIndent(chunk, heredocMinIndent, heredocAtLineStart, followedByNonLit)
					}
					renderLiteralChunk(chunk)
					continue
				}
				heredocAtLineStart = false
				if !renderChild(part.node, depth, tmplDepth, true) {
					return false
				}
			}
			return true
		}

		renderChildren = func(node *gotreesitter.Node, depth, tmplDepth int, curIsHeredoc bool) bool {
			if node == nil || depth > 16 || tmplDepth >= maxHCLSingleInterpDepth {
				return false
			}
			if !curIsHeredoc {
				switch node.Type(lang) {
				case "quoted_template", "string_lit":
					parts, partsOK := hclQuotedTemplateParts(node, lang, src)
					if !partsOK {
						return false
					}
					return renderQuotedParts(parts, depth, tmplDepth, false, false)
				}
			} else if node.Type(lang) == "heredoc_template" {
				var (
					bodyStart uint32
					bodyEnd   uint32
					inner     []*gotreesitter.Node
					minIndent int
				)
				if node == tmpl && rootSpanOK {
					bodyStart, bodyEnd, inner, minIndent = rootBodyStart, rootBodyEnd, rootInner, rootMinIndent
				} else {
					var indented, spanOK bool
					bodyStart, bodyEnd, inner, indented, spanOK = hclHeredocBodySpan(node, lang, src)
					if !spanOK {
						return false
					}
					if indented {
						var okIndent bool
						minIndent, okIndent = hclHeredocMinIndent(bodyStart, bodyEnd, inner, lang, src, budget)
						if !okIndent {
							if budget.exhausted {
								passUnverified = true
							}
							return false
						}
					}
				}
				parts, partsOK := hclQuotedSpanParts(bodyStart, bodyEnd, inner, lang, src)
				if !partsOK {
					return false
				}
				prevMinIndent, prevAtLineStart := heredocMinIndent, heredocAtLineStart
				heredocMinIndent = minIndent
				heredocAtLineStart = true
				okSub := renderHeredocParts(parts, depth, tmplDepth, false, false, false)
				heredocMinIndent, heredocAtLineStart = prevMinIndent, prevAtLineStart
				return okSub
			}
			for i := 0; i < node.ChildCount(); i++ {
				if !renderChild(node.Child(i), depth, tmplDepth, curIsHeredoc) {
					return false
				}
			}
			return true
		}

		renderChild = func(ch *gotreesitter.Node, depth, tmplDepth int, curIsHeredoc bool) bool {
			if ch == nil || depth > 16 || tmplDepth >= maxHCLSingleInterpDepth {
				return false
			}
			if !budget.consume() {
				passUnverified = true
				return false
			}
			switch ch.Type(lang) {
			case "quoted_template_start", "quoted_template_end", "heredoc_start", "heredoc_identifier",
				"template_if_intro", "template_else_intro", "template_if_end",
				"template_for_start", "template_for_end":
				return true
			case "template_literal":
				var chunk string
				if curIsHeredoc {
					chunk = hclUnescapeHeredocChunk(ch.Text(src))
				} else {
					var unescOK bool
					chunk, unescOK = hclUnescapeQuoted(ch.Text(src))
					if !unescOK {
						return false
					}
				}
				renderLiteralChunk(chunk)
				return true
			case "template_interpolation":
				passInterp = true
				if forJSON && !inJSONString && pendingEmptyValueIf {
					pendingEmptyValueIf = false
				}
				innerExpr := hclTemplateInterpExpr(ch, lang)
				if innerExpr != nil {
					depthExceeded := false
					if _, _, depthExceeded = hclTemplateSingleInterpExprBounded(innerExpr, lang, src); depthExceeded {
						passUnverified = true
					}
					if lv, found := hclResolveScopeVal(innerExpr, lang, src, scope); found {
						if lv.unverifiedBranches {
							passUnverified = true
						}
						if forJSON && lv.hasRawAny {
							if lv.hasDupKeys || len(lv.rawAnyVariants) > 0 {
								passUnverified = true
							}
							if enc, err := json.Marshal(lv.rawAny); err == nil {
								encStr := string(enc)
								if inJSONString && !hclStringSafeInJSONString(encStr) {
									passUnverified = true
								}
								curOut.Write(enc)
								inJSONString, jsonEscaped = updateJSONStringState(encStr, inJSONString, jsonEscaped)
								return true
							}
						}
						if forJSON && (lv.hasDupKeys || len(lv.rawAnyVariants) > 0) {
							passUnverified = true
						}
					}
					if s, resolved := hclExprResolveStringInScope(innerExpr, lang, src, scope); resolved && !isTFInterpString(s) {
						// Terraform interpolates template expressions verbatim (without JSON-escaping).
						curOut.WriteString(s)
						if forJSON {
							inJSONString, jsonEscaped = updateJSONStringState(s, inJSONString, jsonEscaped)
						}
						return true
					}
					if !depthExceeded {
						if subTmpl, subIsHeredoc := hclExprTemplateNode(innerExpr, lang); subTmpl != nil {
							if tmplDepth+1 >= maxHCLSingleInterpDepth {
								passUnverified = true
							} else {
								if renderChildren(subTmpl, depth, tmplDepth+1, subIsHeredoc) {
									return true
								}
								if forJSON {
									passUnverified = true
								}
								return false
							}
						}
					}
				}
				if forJSON && inJSONString && jsonEscaped {
					passUnverified = true
				}
				placeholder := hclInterpPlaceholder
				if innerExpr != nil && hclExprIsKnownScopedTFResourceARN(innerExpr, lang, src) {
					placeholder = hclScopedARNPlaceholder
				}
				if forJSON && !inJSONString {
					curOut.WriteByte('"')
					curOut.WriteString(placeholder)
					curOut.WriteByte('"')
				} else {
					if forJSON && inJSONString && jsonEscaped {
						// Close the dangling JSON escape cleanly so surrounding wildcard statements
						// still parse while passUnverified guarantees fail-closed handling.
						curOut.WriteByte('\\')
						jsonEscaped = false
					}
					curOut.WriteString(placeholder)
				}
				return true
			case "template_directive":
				passInterp = true
				passDirective = true
				inValuePos := forJSON && !inJSONString && currentEndsWithColon()
				if ch.NamedChildCount() == 1 {
					inner := ch.NamedChild(0)
					switch inner.Type(lang) {
					case "template_if":
						var ifIntro, elseIntro, ifEnd *gotreesitter.Node
						var thenNodes, elseNodes []*gotreesitter.Node
						inElse := false
						for j := 0; j < inner.ChildCount(); j++ {
							part := inner.Child(j)
							switch part.Type(lang) {
							case "template_if_intro":
								ifIntro = part
							case "template_else_intro":
								elseIntro = part
								inElse = true
							case "template_if_end":
								ifEnd = part
							default:
								if inElse {
									elseNodes = append(elseNodes, part)
								} else {
									thenNodes = append(thenNodes, part)
								}
							}
						}
						renderBranch := func(nodes []*gotreesitter.Node, openDelim, closeDelim *gotreesitter.Node) (int, bool) {
							beforeLen := curOut.Len()
							if openDelim != nil && closeDelim != nil {
								parts, partsOK := hclQuotedSpanParts(openDelim.EndByte(), closeDelim.StartByte(), nodes, lang, src)
								if !partsOK {
									return 0, false
								}
								trimLead := strings.HasSuffix(openDelim.Text(src), "~}")
								trimTrail := strings.HasPrefix(closeDelim.Text(src), "%{~")
								if curIsHeredoc {
									heredocAtLineStart = false
									if !renderHeredocParts(parts, depth+1, tmplDepth, trimLead, trimTrail, true) {
										return 0, false
									}
									heredocAtLineStart = false
								} else if !renderQuotedParts(parts, depth+1, tmplDepth, trimLead, trimTrail) {
									return 0, false
								}
								return curOut.Len() - beforeLen, true
							}
							for _, sub := range nodes {
								if !renderChild(sub, depth+1, tmplDepth, curIsHeredoc) {
									return 0, false
								}
							}
							return curOut.Len() - beforeLen, true
						}
						thenClose := ifEnd
						if elseIntro != nil {
							thenClose = elseIntro
						}
						renderThen := func() (int, bool) {
							return renderBranch(thenNodes, ifIntro, thenClose)
						}
						renderElse := func() (int, bool) {
							if elseIntro == nil {
								return 0, true
							}
							return renderBranch(elseNodes, elseIntro, ifEnd)
						}
						// Always evaluate static %{if true}/%{if false} branches, including inside JSON strings
						// and quoted HCL templates (e.g. `"Action": "%{if true}*%{endif}"`).
						if condVal, isStatic := hclTemplateIfStaticCond(ifIntro, lang, src); isStatic {
							beforeLen := curOut.Len()
							var okB bool
							if condVal {
								_, okB = renderThen()
							} else {
								_, okB = renderElse()
							}
							if !okB {
								return false
							}
							if forJSON && !inJSONString && strings.TrimSpace(curOut.String()[beforeLen:]) == "" {
								if inValuePos {
									pendingEmptyValueIf = true
								} else {
									curOut.WriteByte(' ')
								}
							}
							return true
						}
						if !forJSON {
							curOut.WriteString(hclInterpPlaceholder)
							return true
						}
						effectiveMode := dirMode
						if ifChoices != nil {
							if takeThen, hasChoice := ifChoices[hclNodeSpan{start: inner.StartByte(), end: inner.EndByte()}]; hasChoice {
								if takeThen {
									effectiveMode = hclTemplateDirThenOnly
								} else {
									effectiveMode = hclTemplateDirElseOnly
								}
							}
						}
						if inJSONString {
							switch effectiveMode {
							case hclTemplateDirThenOnly, hclTemplateDirIncludeBoth:
								if _, okT := renderThen(); !okT {
									return false
								}
							case hclTemplateDirElseOnly:
								if _, okE := renderElse(); !okE {
									return false
								}
							case hclTemplateDirOmitAll:
								if jsonEscaped {
									passUnverified = true
								}
								curOut.WriteString(hclInterpPlaceholder)
							}
							return true
						}
						if inValuePos {
							beforeLen := curOut.Len()
							switch effectiveMode {
							case hclTemplateDirThenOnly, hclTemplateDirIncludeBoth:
								if _, okT := renderThen(); !okT {
									return false
								}
								if strings.TrimSpace(curOut.String()[beforeLen:]) == "" {
									pendingEmptyValueIf = true
								}
							case hclTemplateDirElseOnly:
								if _, okE := renderElse(); !okE {
									return false
								}
								if strings.TrimSpace(curOut.String()[beforeLen:]) == "" {
									pendingEmptyValueIf = true
								}
							case hclTemplateDirOmitAll:
								pendingEmptyValueIf = true
							}
							return true
						}
						switch effectiveMode {
						case hclTemplateDirOmitAll:
							curOut.WriteByte(' ')
							return true
						case hclTemplateDirThenOnly:
							written, okT := renderThen()
							if !okT {
								return false
							}
							if written == 0 {
								curOut.WriteByte(' ')
							}
							return true
						case hclTemplateDirElseOnly:
							written, okE := renderElse()
							if !okE {
								return false
							}
							if written == 0 {
								curOut.WriteByte(' ')
							}
							return true
						default: // hclTemplateDirIncludeBoth
							thenWritten, okT := renderThen()
							if !okT {
								return false
							}
							if len(elseNodes) > 0 {
								if thenWritten > 0 && !inJSONString {
									curOut.WriteByte(',')
								}
								if _, okE := renderElse(); !okE {
									return false
								}
							}
							if thenWritten == 0 && len(elseNodes) == 0 {
								curOut.WriteByte(' ')
							}
							return true
						}
					case "template_for":
						if !forJSON {
							curOut.WriteString(hclInterpPlaceholder)
							return true
						}
						if dirMode == hclTemplateDirOmitAll {
							switch {
							case inJSONString:
								if jsonEscaped {
									passUnverified = true
								}
								curOut.WriteString(hclInterpPlaceholder)
							case inValuePos:
								pendingEmptyValueIf = true
							default:
								curOut.WriteByte(' ')
							}
							return true
						}
						beforeLen := curOut.Len()
						var forStart, forEnd *gotreesitter.Node
						var forBody []*gotreesitter.Node
						for j := 0; j < inner.ChildCount(); j++ {
							part := inner.Child(j)
							switch part.Type(lang) {
							case "template_for_start":
								forStart = part
							case "template_for_end":
								forEnd = part
							default:
								forBody = append(forBody, part)
							}
						}
						if forStart != nil && forEnd != nil {
							parts, partsOK := hclQuotedSpanParts(forStart.EndByte(), forEnd.StartByte(), forBody, lang, src)
							trimLead := strings.HasSuffix(forStart.Text(src), "~}")
							trimTrail := strings.HasPrefix(forEnd.Text(src), "%{~")
							if !partsOK {
								passUnverified = true
								return false
							}
							if curIsHeredoc {
								heredocAtLineStart = false
								if !renderHeredocParts(parts, depth+1, tmplDepth, trimLead, trimTrail, true) {
									passUnverified = true
									return false
								}
								heredocAtLineStart = false
							} else if !renderQuotedParts(parts, depth+1, tmplDepth, trimLead, trimTrail) {
								passUnverified = true
								return false
							}
						} else if !renderChildren(inner, depth+1, tmplDepth, curIsHeredoc) {
							passUnverified = true
							return false
						}
						if !inJSONString && strings.TrimSpace(curOut.String()[beforeLen:]) == "" {
							if inValuePos {
								pendingEmptyValueIf = true
							} else {
								curOut.WriteByte(' ')
							}
						}
						return true
					}
				}
				if forJSON {
					passUnverified = true
				}
				if !forJSON || inJSONString {
					curOut.WriteString(hclInterpPlaceholder)
					return true
				}
				if inValuePos {
					pendingEmptyValueIf = false
					curOut.WriteByte('"')
					curOut.WriteString(hclInterpPlaceholder)
					curOut.WriteByte('"')
				} else {
					curOut.WriteByte(' ')
				}
				return true
			default:
				return !ch.IsError() && !ch.HasError()
			}
		}

		if !renderChildren(tmpl, 0, 0, isHeredoc) {
			return "", passInterp, passDirective, passUnverified || budget.exhausted, false
		}
		flushPendingEmptyValueIf()
		res := out.String()
		if forJSON && passDirective {
			res = normalizeJSONDirectiveArtifacts(res)
		}
		return res, passInterp, passDirective, passUnverified || budget.exhausted, true
	}

	if !forJSON {
		res, interp, dir, unv, passOK := renderPass(hclTemplateDirIncludeBoth, nil)
		if !passOK {
			if unv || budget.exhausted {
				return nil, true, dir, true, true
			}
			return nil, false, false, false, false
		}
		return []string{res}, interp, dir, unv || budget.exhausted, true
	}

	firstRes, firstInterp, firstDir, firstUnverified, firstOK := renderPass(hclTemplateDirThenOnly, nil)
	if firstOK && !firstDir {
		return []string{firstRes}, firstInterp, firstDir, firstUnverified || budget.exhausted, true
	}
	if budget.exhausted {
		if firstOK {
			return []string{firstRes}, firstInterp, firstDir, true, true
		}
		return nil, true, firstDir, true, true
	}
	if !firstOK && !firstDir {
		if firstUnverified {
			return nil, true, false, true, true
		}
		return nil, false, false, false, false
	}

	seen := make(map[string]bool, 16)
	var validOut []string
	var fallbackOut string
	hasFallback := false
	anyInterp := firstInterp
	anyDir := firstDir
	anyUnverified := firstUnverified
	addCandidate := func(res string, interp, dir, unv, passOK bool) {
		anyUnverified = anyUnverified || unv
		if !passOK {
			return
		}
		anyInterp = anyInterp || interp
		anyDir = anyDir || dir
		if !hasFallback {
			fallbackOut = res
			hasFallback = true
		}
		if json.Valid([]byte(res)) && !seen[res] {
			seen[res] = true
			validOut = append(validOut, res)
		}
	}

	dynIfs, hasStructuralFor, truncated := hclCollectDynamicTemplateIfs(tmpl, lang, src, scope, isHeredoc, budget)
	secSlotIdx := make(map[string]int, len(dynIfs))
	secSlotCount := 0
	for _, d := range dynIfs {
		if d.metadataOnly {
			continue
		}
		if _, exists := secSlotIdx[d.slotKey]; !exists {
			secSlotIdx[d.slotKey] = secSlotCount
			secSlotCount++
		}
	}
	renderWithChoices := func(choices map[hclNodeSpan]bool) {
		if budget.exhausted {
			return
		}
		r, interp, dir, unv, passOK := renderPass(hclTemplateDirThenOnly, choices)
		addCandidate(r, interp, dir, unv, passOK)
		if hasStructuralFor && !budget.exhausted {
			// Also test empty %{for} iteration while preserving valid %{if} branch choices.
			rOmit, interpOmit, dirOmit, unvOmit, passOKOmit := renderPass(hclTemplateDirOmitAll, choices)
			addCandidate(rOmit, interpOmit, dirOmit, unvOmit, passOKOmit)
		}
	}

	const (
		maxExactTemplateIfSlots = 6
		maxFlipTemplateIfSlots  = 24
	)
	unverifiedBranches = truncated || budget.exhausted || secSlotCount > maxExactTemplateIfSlots || anyUnverified
	switch {
	case budget.exhausted:
		addCandidate(firstRes, firstInterp, firstDir, firstUnverified, firstOK)
	case len(dynIfs) == 0:
		addCandidate(firstRes, firstInterp, firstDir, firstUnverified, firstOK)
		for _, mode := range []hclTemplateDirectiveMode{
			hclTemplateDirElseOnly,
			hclTemplateDirIncludeBoth,
			hclTemplateDirOmitAll,
		} {
			if budget.exhausted {
				break
			}
			r, interp, dir, unv, passOK := renderPass(mode, nil)
			addCandidate(r, interp, dir, unv, passOK)
		}
	case secSlotCount == 0:
		for _, metaVal := range []bool{true, false} {
			if budget.exhausted {
				break
			}
			choices := make(map[hclNodeSpan]bool, len(dynIfs))
			for _, d := range dynIfs {
				choices[d.span] = metaVal != d.negated
			}
			renderWithChoices(choices)
			if len(validOut) > 0 {
				break
			}
		}
		if len(validOut) == 0 && !budget.exhausted {
			rOmit, interpOmit, dirOmit, unvOmit, passOKOmit := renderPass(hclTemplateDirOmitAll, nil)
			addCandidate(rOmit, interpOmit, dirOmit, unvOmit, passOKOmit)
			addCandidate(firstRes, firstInterp, firstDir, firstUnverified, firstOK)
			if !budget.exhausted {
				rBoth, interpBoth, dirBoth, unvBoth, passOKBoth := renderPass(hclTemplateDirIncludeBoth, nil)
				addCandidate(rBoth, interpBoth, dirBoth, unvBoth, passOKBoth)
			}
		}
	case secSlotCount <= maxExactTemplateIfSlots:
		totalMasks := 1 << secSlotCount
		for mask := 0; mask < totalMasks; mask++ {
			if budget.exhausted {
				break
			}
			choices := make(map[hclNodeSpan]bool, len(dynIfs))
			for _, d := range dynIfs {
				if idx, isSec := secSlotIdx[d.slotKey]; isSec {
					slotVal := (mask & (1 << idx)) != 0
					choices[d.span] = slotVal != d.negated
				} else {
					choices[d.span] = !d.negated
				}
			}
			renderWithChoices(choices)
		}
		if len(validOut) == 0 && !budget.exhausted {
			rOmit, interpOmit, dirOmit, unvOmit, passOKOmit := renderPass(hclTemplateDirOmitAll, nil)
			addCandidate(rOmit, interpOmit, dirOmit, unvOmit, passOKOmit)
			addCandidate(firstRes, firstInterp, firstDir, firstUnverified, firstOK)
			if !budget.exhausted {
				rBoth, interpBoth, dirBoth, unvBoth, passOKBoth := renderPass(hclTemplateDirIncludeBoth, nil)
				addCandidate(rBoth, interpBoth, dirBoth, unvBoth, passOKBoth)
			}
		}
	default:
		for _, baseVal := range []bool{true, false} {
			if budget.exhausted {
				break
			}
			choices := make(map[hclNodeSpan]bool, len(dynIfs))
			for _, d := range dynIfs {
				if _, isSec := secSlotIdx[d.slotKey]; isSec {
					choices[d.span] = baseVal != d.negated
				} else {
					choices[d.span] = !d.negated
				}
			}
			renderWithChoices(choices)
		}
		flipLimit := min(secSlotCount, maxFlipTemplateIfSlots)
		for flipIdx := 0; flipIdx < flipLimit; flipIdx++ {
			if budget.exhausted {
				break
			}
			for _, baseVal := range []bool{true, false} {
				if budget.exhausted {
					break
				}
				choices := make(map[hclNodeSpan]bool, len(dynIfs))
				for _, d := range dynIfs {
					if idx, isSec := secSlotIdx[d.slotKey]; isSec {
						slotVal := baseVal
						if idx == flipIdx {
							slotVal = !baseVal
						}
						choices[d.span] = slotVal != d.negated
					} else {
						choices[d.span] = !d.negated
					}
				}
				renderWithChoices(choices)
			}
		}
		if len(validOut) == 0 && !budget.exhausted {
			addCandidate(firstRes, firstInterp, firstDir, firstUnverified, firstOK)
			for _, mode := range []hclTemplateDirectiveMode{
				hclTemplateDirElseOnly,
				hclTemplateDirIncludeBoth,
				hclTemplateDirOmitAll,
			} {
				if budget.exhausted {
					break
				}
				r, interp, dir, unv, passOK := renderPass(mode, nil)
				addCandidate(r, interp, dir, unv, passOK)
			}
		}
	}
	unverifiedBranches = unverifiedBranches || anyUnverified || budget.exhausted
	if len(validOut) > 0 {
		return validOut, anyInterp, anyDir, unverifiedBranches, true
	}
	if hasFallback {
		return []string{fallbackOut}, anyInterp, anyDir, unverifiedBranches, true
	}
	if unverifiedBranches {
		return nil, true, true, true, true
	}
	return nil, false, false, false, false
}

// hclRenderTemplateJSONVariantsInScope returns all distinct valid JSON renderings of an HCL string
// or heredoc across conditional template directive branches (then-only, else-only, combined, and
// omitted) so IAM policy evaluation catches both conditional wildcards and unconditional wildcards
// masked by conditional Condition/Effect clauses.
func hclRenderTemplateJSONVariantsInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (variants []string, interpolated, hadDirective, unverifiedBranches, ok bool) {
	return hclRenderTemplatePassesInScope(expr, lang, src, scope, true)
}

// hclRenderTemplateWithPlaceholdersInScope converts a quoted HCL string or heredoc containing ${...}
// interpolations or %{if}/%{for} template directives into a concrete string by resolving static
// in-scope references or substituting an opaque placeholder for each dynamic span.
func hclRenderTemplateWithPlaceholdersInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (rendered string, interpolated, hadDirective, ok bool) {
	variants, interpolated, hadDirective, _, ok := hclRenderTemplatePassesInScope(expr, lang, src, scope, false)
	if !ok || len(variants) == 0 {
		return "", false, false, false
	}
	return variants[0], interpolated, hadDirective, true
}

type hclAnyMeta struct {
	hasDupKeys         bool
	hadDirective       bool
	unverifiedBranches bool
	extraDocs          []hclJSONVariant
}

func hclResolveTemplateStringInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (rendered string, allResolved, isTemplate bool) {
	return hclResolveTemplateStringInScopeDepth(expr, lang, src, scope, 0)
}

func hclResolveTemplateStringInScopeDepth(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (rendered string, allResolved, isTemplate bool) {
	tmpl, isHeredoc := hclExprTemplateNode(expr, lang)
	if tmpl == nil || tmpl.HasError() {
		return "", false, false
	}
	if depth >= maxHCLSingleInterpDepth {
		return hclInterpPlaceholder, false, true
	}
	if !isHeredoc {
		parts, ok := hclQuotedTemplateParts(tmpl, lang, src)
		if !ok {
			return hclInterpPlaceholder, false, true
		}
		var out strings.Builder
		allResolved = true
		for idx, part := range parts {
			if part.node == nil {
				chunk, unescOK := hclUnescapeQuoted(part.rawLit)
				if !unescOK {
					return hclInterpPlaceholder, false, true
				}
				chunk = hclApplyQuotedPartStripMarkers(chunk, parts, idx, lang, src)
				out.WriteString(chunk)
				continue
			}
			ch := part.node
			switch ch.Type(lang) {
			case "template_interpolation":
				innerExpr := hclTemplateInterpExpr(ch, lang)
				if innerExpr != nil {
					if s, okS := hclExprResolveStringInScopeDepth(innerExpr, lang, src, scope, depth+1); okS && !isTFInterpString(s) {
						out.WriteString(s)
						continue
					}
					if sub, subResolved, isSubTmpl := hclResolveTemplateStringInScopeDepth(innerExpr, lang, src, scope, depth+1); isSubTmpl && subResolved && !isTFInterpString(sub) {
						out.WriteString(sub)
						continue
					}
				}
				allResolved = false
				out.WriteString(hclInterpPlaceholder)
			case "template_directive":
				allResolved = false
				out.WriteString(hclInterpPlaceholder)
			default:
				if ch.IsError() || ch.HasError() {
					return hclInterpPlaceholder, false, true
				}
			}
		}
		return out.String(), allResolved, true
	}
	bodyStart, bodyEnd, inner, indented, ok := hclHeredocBodySpan(tmpl, lang, src)
	if !ok {
		return hclInterpPlaceholder, false, true
	}
	parts, ok := hclQuotedSpanParts(bodyStart, bodyEnd, inner, lang, src)
	if !ok {
		return hclInterpPlaceholder, false, true
	}
	minIndent := 0
	if indented {
		var okIndent bool
		minIndent, okIndent = hclHeredocMinIndent(bodyStart, bodyEnd, inner, lang, src, newHCLTemplateRenderBudget())
		if !okIndent {
			return hclInterpPlaceholder, false, true
		}
	}
	var out strings.Builder
	allResolved = true
	atLineStart := true
	for idx, part := range parts {
		if part.node == nil {
			chunk := hclPrepareHeredocPartChunk(parts, idx, false, false, lang, src)
			if minIndent > 0 {
				followedByNonLit := idx+1 < len(parts) && parts[idx+1].node != nil
				chunk, atLineStart = hclStripHeredocChunkIndent(chunk, minIndent, atLineStart, followedByNonLit)
			}
			out.WriteString(chunk)
			continue
		}
		atLineStart = false
		ch := part.node
		switch ch.Type(lang) {
		case "template_interpolation":
			innerExpr := hclTemplateInterpExpr(ch, lang)
			if innerExpr != nil {
				if s, okS := hclExprResolveStringInScopeDepth(innerExpr, lang, src, scope, depth+1); okS && !isTFInterpString(s) {
					out.WriteString(s)
					continue
				}
				if sub, subResolved, isSubTmpl := hclResolveTemplateStringInScopeDepth(innerExpr, lang, src, scope, depth+1); isSubTmpl && subResolved && !isTFInterpString(sub) {
					out.WriteString(sub)
					continue
				}
			}
			allResolved = false
			out.WriteString(hclInterpPlaceholder)
		case "template_directive":
			allResolved = false
			out.WriteString(hclInterpPlaceholder)
		default:
			if ch.IsError() || ch.HasError() {
				return hclInterpPlaceholder, false, true
			}
		}
	}
	return out.String(), allResolved, true
}

// hclExactStaticString extracts a static HCL string while preserving leading and trailing
// whitespace that tree-sitter-hcl places in skipped extra tokens outside template_literal.
func hclExactStaticString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	q, isHeredoc := hclExprTemplateNode(expr, lang)
	if q == nil || q.HasError() {
		return "", false
	}
	if !isHeredoc {
		var startNode, endNode *gotreesitter.Node
		for i := 0; i < q.ChildCount(); i++ {
			ch := q.Child(i)
			switch ch.Type(lang) {
			case "quoted_template_start":
				startNode = ch
			case "quoted_template_end":
				endNode = ch
			case "template_literal":
			case "template_interpolation", "template_directive":
				return "", false
			default:
				if ch.IsError() || ch.HasError() {
					return "", false
				}
			}
		}
		if startNode != nil && endNode != nil && startNode.EndByte() <= endNode.StartByte() && int(endNode.StartByte()) <= len(src) {
			return hclUnescapeQuoted(string(src[startNode.EndByte():endNode.StartByte()]))
		}
		return "", false
	}
	bodyStart, bodyEnd, inner, indented, ok := hclHeredocBodySpan(q, lang, src)
	if !ok {
		return "", false
	}
	for _, ch := range inner {
		switch ch.Type(lang) {
		case "template_literal":
		case "template_interpolation", "template_directive":
			return "", false
		default:
			if ch.IsError() || ch.HasError() {
				return "", false
			}
		}
	}
	res := hclUnescapeHeredocChunk(string(src[bodyStart:bodyEnd]))
	if indented {
		res = hclStripHeredocIndent(res)
	}
	return res, true
}

func hclResolveObjectElemKey(rawKey *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (string, bool) {
	if rawKey == nil || rawKey.HasError() {
		return hclInterpPlaceholder, false
	}
	// In HCL2, an unparenthesized single identifier on the LHS of an object element
	// (e.g. `AWS = "*"`, `Version = "2012-10-17"`) is a static literal key name.
	if rawKey.Type(lang) == "variable_expr" ||
		(rawKey.Type(lang) == "expression" && rawKey.ChildCount() == 1 && rawKey.Child(0).Type(lang) == "variable_expr") {
		ve := rawKey
		if rawKey.Type(lang) == "expression" {
			ve = rawKey.Child(0)
		}
		for i := 0; i < ve.NamedChildCount(); i++ {
			if ve.NamedChild(i).Type(lang) == "identifier" {
				if ident := strings.TrimSpace(ve.NamedChild(i).Text(src)); ident != "" {
					return hclCanonicalObjectKey(ident), true
				}
			}
		}
	}
	if s, ok := hclExactStaticString(rawKey, lang, src); ok {
		return hclCanonicalObjectKey(s), true
	}
	// Resolve parenthesized local/iterator references such as `(local.p_key)` or `(statement.value.key)`.
	if s, ok := hclExprResolveStringInScope(rawKey, lang, src, scope); ok {
		if !isTFInterpString(s) {
			return hclCanonicalObjectKey(s), true
		}
		return s, false
	}
	// Resolve quoted templates such as `"${local.p_key}"` or mark `"${var.p_type}"` as dynamic placeholder.
	if rendered, resolved, isTmpl := hclResolveTemplateStringInScope(rawKey, lang, src, scope); isTmpl {
		if resolved {
			return hclCanonicalObjectKey(rendered), true
		}
		if !isTFInterpString(rendered) {
			return hclInterpPlaceholder, false
		}
		return rendered, false
	}
	return hclInterpPlaceholder, false
}

func hclExprToAnyInScopeWithDup(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int, meta *hclAnyMeta) (any, bool, bool) {
	if depth > maxHardeningYAMLDepth {
		return nil, false, false
	}
	n := hclUnwrapExpr(expr, lang)
	for n != nil && n.Type(lang) == "parenthesized_expression" && n.NamedChildCount() == 1 {
		n = hclUnwrapExpr(n.NamedChild(0), lang)
	}
	if n == nil || n.HasError() {
		return nil, false, false
	}
	if n.Type(lang) == "conditional" {
		return hclInterpPlaceholder, false, true
	}
	if s, ok := hclExactStaticString(n, lang, src); ok {
		return s, true, true
	}
	if innerExpr, delegates := hclSingleInterpDelegatesToAny(n, lang, src, scope); delegates {
		return hclExprToAnyInScopeWithDup(innerExpr, lang, src, scope, depth+1, meta)
	}
	if s, interpolated, hadDirective, unverifiedBranches, ok := hclRenderTemplatePassesInScope(n, lang, src, scope, false); ok && len(s) > 0 {
		if meta != nil {
			if hadDirective {
				meta.hadDirective = true
			}
			if unverifiedBranches {
				meta.unverifiedBranches = true
			}
		}
		return s[0], !interpolated && !hadDirective && !unverifiedBranches, true
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return b, true, true
	}
	if hclExprIsNull(n, lang, src) {
		return nil, true, true
	}
	if num, ok := hclEvalStaticNumber(n, lang, src); ok {
		return num, true, true
	}
	if lv, found := hclResolveScopeVal(n, lang, src, scope); found {
		if meta != nil && lv.ambiguousVal && len(lv.rawAnyVariants) == 0 {
			meta.unverifiedBranches = true
		}
		return hclLocalValToAnyWithMeta(lv, 0, scope.visits, meta)
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		if isKnownScopedTFResourceARNParts(parts) {
			return hclScopedARNPlaceholder, false, true
		}
		return hclInterpPlaceholder, false, true
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch n.Type(lang) {
	case "tuple":
		arr := make([]any, 0, n.NamedChildCount())
		allResolved := true
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			prevExtra := 0
			if meta != nil {
				prevExtra = len(meta.extraDocs)
			}
			v, elemResolved, ok := hclExprToAnyInScopeWithDup(ch, lang, src, scope, depth+1, meta)
			if meta != nil && len(meta.extraDocs) > prevExtra {
				meta.unverifiedBranches = true
			}
			if !ok {
				allResolved = false
				arr = append(arr, hclInterpPlaceholder)
				continue
			}
			if !elemResolved {
				allResolved = false
			}
			arr = append(arr, v)
		}
		return arr, allResolved, true
	case "object":
		obj := make(map[string]any, n.NamedChildCount())
		seenKeys := make(map[string]bool, n.NamedChildCount())
		allResolved := true
		elemCount := 0
		hasDynamicKey := false
		for i := 0; i < n.NamedChildCount(); i++ {
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			elemCount++
			key, keyResolved := hclResolveObjectElemKey(elem.NamedChild(0), lang, src, scope)
			if !keyResolved {
				allResolved = false
				hasDynamicKey = true
				if !isTFInterpString(key) {
					key = hclInterpPlaceholder
				}
				if _, exists := obj[key]; exists {
					key = fmt.Sprintf("%s#%d", key, elemCount)
				}
			}
			if seenKeys[key] && meta != nil {
				meta.hasDupKeys = true
			}
			seenKeys[key] = true
			prevExtra := 0
			if meta != nil {
				prevExtra = len(meta.extraDocs)
			}
			val, valResolved, ok := hclExprToAnyInScopeWithDup(elem.NamedChild(1), lang, src, scope, depth+1, meta)
			if meta != nil && len(meta.extraDocs) > prevExtra {
				meta.unverifiedBranches = true
			}
			if !ok {
				allResolved = false
				obj[key] = hclInterpPlaceholder
				continue
			}
			if !valResolved {
				allResolved = false
			}
			obj[key] = val
		}
		if hasDynamicKey && elemCount > 1 && meta != nil {
			meta.hasDupKeys = true
		}
		return obj, allResolved, true
	case "function_call":
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if argsNode != nil && argsNode.NamedChildCount() >= 1 {
			switch strings.ToLower(fnName) {
			case "jsonencode", "toset", "tolist":
				return hclExprToAnyInScopeWithDup(argsNode.NamedChild(0), lang, src, scope, depth+1, meta)
			}
		}
		return hclInterpPlaceholder, false, true
	}
	return hclInterpPlaceholder, false, true
}

func hclLocalValToAnyWithMeta(lv hclLocalVal, depth int, visits *int, meta *hclAnyMeta) (any, bool, bool) {
	if depth > maxHardeningYAMLDepth {
		if meta != nil {
			meta.unverifiedBranches = true
		}
		return nil, false, false
	}
	if visits == nil {
		localVisits := 0
		visits = &localVisits
	}
	*visits++
	if *visits > maxScannerYAMLNodeVisits {
		if meta != nil {
			meta.unverifiedBranches = true
		}
		return nil, false, false
	}
	if meta != nil {
		if lv.hasDupKeys {
			meta.hasDupKeys = true
		}
		if lv.hadDirective {
			meta.hadDirective = true
		}
		if lv.unverifiedBranches {
			meta.unverifiedBranches = true
		}
		if depth == 0 && len(lv.rawAnyVariants) > 0 {
			meta.extraDocs = append(meta.extraDocs, lv.rawAnyVariants...)
		} else if depth > 0 && (lv.ambiguousVal || len(lv.rawAnyVariants) > 0) {
			meta.unverifiedBranches = true
		}
	}
	if lv.isUnresolved {
		return nil, false, false
	}
	switch {
	case lv.hasRawAny:
		return lv.rawAny, lv.fullyResolved, true
	case lv.hasStr:
		return lv.str, lv.fullyResolved, true
	case lv.hasBool:
		return lv.boolVal, lv.fullyResolved, true
	case lv.hasNum:
		return lv.num, lv.fullyResolved, true
	case lv.isEmptyList:
		return []any{}, lv.fullyResolved, true
	case len(lv.listVals) > 0:
		arr := make([]any, 0, len(lv.listVals))
		allRes := lv.fullyResolved
		for _, item := range lv.listVals {
			if *visits > maxScannerYAMLNodeVisits {
				if meta != nil {
					meta.unverifiedBranches = true
				}
				return nil, false, false
			}
			v, r, ok := hclLocalValToAnyWithMeta(item, depth+1, visits, meta)
			if *visits > maxScannerYAMLNodeVisits {
				if meta != nil {
					meta.unverifiedBranches = true
				}
				return nil, false, false
			}
			if !ok {
				allRes = false
				arr = append(arr, hclInterpPlaceholder)
				continue
			}
			if !r {
				allRes = false
			}
			arr = append(arr, v)
		}
		return arr, allRes, true
	case lv.objVal != nil:
		obj := make(map[string]any, len(lv.objVal))
		allRes := lv.fullyResolved
		for k, item := range lv.objVal {
			if *visits > maxScannerYAMLNodeVisits {
				if meta != nil {
					meta.unverifiedBranches = true
				}
				return nil, false, false
			}
			v, r, ok := hclLocalValToAnyWithMeta(item, depth+1, visits, meta)
			if *visits > maxScannerYAMLNodeVisits {
				if meta != nil {
					meta.unverifiedBranches = true
				}
				return nil, false, false
			}
			if !ok {
				allRes = false
				obj[k] = hclInterpPlaceholder
				continue
			}
			if !r {
				allRes = false
			}
			obj[k] = v
		}
		return obj, allRes, true
	default:
		return nil, false, false
	}
}

// --- Terraform Pillar 4: Security Groups, Firewalls & Wildcard Cloud IAM ---

type tfIAMPolicyDocRef struct {
	body      *gotreesitter.Node
	startLine int
}

func collectTFIAMPolicyDocBodies(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]tfIAMPolicyDocRef {
	if root == nil {
		return nil
	}
	var docs map[string]tfIAMPolicyDocRef
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "data" || len(labels) < 2 || labels[0] != "aws_iam_policy_document" || blkBody == nil {
			continue
		}
		if docs == nil {
			docs = make(map[string]tfIAMPolicyDocRef)
		}
		docs[labels[1]] = tfIAMPolicyDocRef{
			body:      blkBody,
			startLine: int(blk.StartPoint().Row) + 1,
		}
	}
	return docs
}

func scanTerraformAccessHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	locals, localsBudgetExceeded := collectTFFileLocalsWithBudget(root, lang, src)
	if localsBudgetExceeded {
		allowPositive = false
		fp.Hardening.HasWeakAccessControl = true
		lineNo := 1
		if root != nil {
			lineNo = maxLine(int(root.StartPoint().Row)+1, 1)
		}
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, 1)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, "tf-access:locals-budget-exceeded"),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Terraform locals evaluation exceeded the maximum node visit budget (%d) during IAM/access analysis (possible multiplicative local DAG); failing closed", maxScannerYAMLNodeVisits),
			Remediation: "Simplify deeply nested or multiplicative Terraform `locals` DAGs / `jsonencode(...)` expressions so access controls can be verified deterministically.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
	scope := hclEvalScope{locals: locals}
	docBodies := collectTFIAMPolicyDocBodies(root, lang, src)
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkBody == nil || len(labels) < 2 {
			continue
		}
		resType, resName := labels[0], labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		if blkType == "data" && resType == "aws_iam_policy_document" {
			scanTFIAMPolicyDocumentDataWithDocs(relPath, resName, startLine, blkBody, lang, src, scope, docBodies, nil, exempts, fp, isTest, blockAllowPositive)
			continue
		}
		if blkType != "resource" {
			continue
		}

		switch resType {
		case "aws_security_group":
			scanTFAWSSecurityGroup(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "aws_security_group_rule":
			scanTFAWSSecurityGroupRule(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "aws_vpc_security_group_ingress_rule":
			scanTFAWSVPCSGIngressRule(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "azurerm_network_security_group":
			scanTFAzureNSG(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "azurerm_network_security_rule":
			scanTFAzureNSGRule(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "google_compute_firewall":
			scanTFGCPFirewall(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy", "aws_iam_group_policy",
			"aws_s3_bucket_policy", "aws_sqs_queue_policy", "aws_sns_topic_policy", "aws_kms_key":
			scanTFIAMPolicyAttr(relPath, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName, startLine, blkBody, "policy", lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_role":
			scanTFAWSIAMRole(relPath, resType, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		}
	}
}

func hclExprIsIAMPolicyDocJSONRef(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	parts, ok := hclExtractAttrPath(expr, lang, src)
	return ok && len(parts) == 4 && parts[0] == "data" && parts[1] == "aws_iam_policy_document" && parts[3] == "json"
}

func scanTFAWSIAMRole(relPath, resType, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, blockAllowPositive bool) {
	var dynFP model.FilePosture
	dynUnresolved := false

	for dynIdx, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 || dynLabels[0] != "inline_policy" {
			continue
		}
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			dynUnresolved = true
			continue
		}
		iterName := "inline_policy"
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
				dynUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if !iterUnresolved && len(forEachAttrs) > 0 {
			if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
				if !forEachResolved {
					dynUnresolved = true
				}
				itemAllowPositive := blockAllowPositive && forEachResolved
				seenOpaqueUnresolved := false
				for _, item := range items {
					if item.unresolved && item.val.isUnresolved {
						if seenOpaqueUnresolved {
							continue
						}
						seenOpaqueUnresolved = true
					}
					parentScope := scope
					iterScope := hclEvalScope{
						parent:     &parentScope,
						locals:     scope.locals,
						iterName:   iterName,
						hasIterVal: true,
						iterKey:    item.key,
						iterVal:    item.val,
					}
					for _, contentBlk := range contents {
						_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
						if contentBody == nil {
							dynUnresolved = true
							continue
						}
						inlineKey := fmt.Sprintf("inline_policy.dynamic[%d][%s]", dynIdx, item.key)
						if inName, present, resolved := hclBodyFirstStaticStringInScope(contentBody, lang, src, "name", iterScope); present && resolved && inName != "" {
							inlineKey = fmt.Sprintf("inline_policy.dynamic[%d].%s", dynIdx, inName)
						}
						cLine := int(contentBlk.StartPoint().Row) + 1
						policyAttrs := hclBodyAttrs(contentBody, lang, src, "policy")
						if len(policyAttrs) == 0 {
							dynUnresolved = true
							continue
						}
						var itemFP model.FilePosture
						scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, cLine, contentBody, "policy", lang, src, iterScope, exempts, &itemFP, isTest, itemAllowPositive)
						if len(itemFP.Findings) > 0 {
							dynFP.Findings = append(dynFP.Findings, itemFP.Findings...)
						}
						if itemFP.Hardening.HasWeakAccessControl {
							dynFP.Hardening.HasWeakAccessControl = true
						}
						for _, ctrl := range itemFP.Hardening.AuthControls {
							dynFP.Hardening.AddAuthControl(ctrl)
						}
						if !itemFP.Hardening.HasStrictAuthOrMTLS && len(itemFP.Findings) == 0 && !itemFP.Hardening.HasWeakAccessControl {
							allDocRefs := true
							for _, pa := range policyAttrs {
								if !hclExprIsIAMPolicyDocJSONRef(pa.expr, lang, src) {
									allDocRefs = false
									break
								}
							}
							if !allDocRefs {
								dynUnresolved = true
							}
						}
					}
				}
				continue
			}
		}
		// Unresolved or omitted for_each: still inspect content.policy for static wildcards,
		// and fail closed by withholding tf-iam-strict across the aws_iam_role.
		dynUnresolved = true
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			inlineKey := fmt.Sprintf("inline_policy.dynamic[%d]", dynIdx)
			if inName, present, resolved := hclBodyFirstStaticStringInScope(contentBody, lang, src, "name", scope); present && resolved && inName != "" {
				inlineKey = fmt.Sprintf("inline_policy.dynamic[%d].%s", dynIdx, inName)
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, cLine, contentBody, "policy", lang, src, scope, exempts, &dynFP, isTest, false)
		}
	}

	roleAllowPositive := blockAllowPositive && !dynUnresolved
	scanTFIAMPolicyAttr(relPath, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName+".assume_role_policy", startLine, blkBody, "assume_role_policy", lang, src, scope, exempts, fp, isTest, roleAllowPositive)
	for subIdx, sub := range hclSubBlocks(blkBody, lang, src, "inline_policy") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		inlineKey := fmt.Sprintf("inline_policy[%d]", subIdx)
		if inName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && inName != "" {
			inlineKey = "inline_policy." + inName
		}
		scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, exempts, fp, isTest, roleAllowPositive)
	}
	if len(dynFP.Findings) > 0 {
		fp.Findings = append(fp.Findings, dynFP.Findings...)
	}
	if dynFP.Hardening.HasWeakAccessControl {
		fp.Hardening.HasWeakAccessControl = true
	}
	if roleAllowPositive {
		for _, ctrl := range dynFP.Hardening.AuthControls {
			fp.Hardening.AddAuthControl(ctrl)
		}
	}
}

type sgRuleEvalOutcome struct {
	restricted  bool
	violation   bool
	unresolved  bool
	overlyBroad bool
}

func scanTFAWSSecurityGroup(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	agg := newSGPortCIDRAggregator()
	var sgOutcome sgRuleEvalOutcome
	mergeOutcome := func(o sgRuleEvalOutcome) {
		sgOutcome.restricted = sgOutcome.restricted || o.restricted
		sgOutcome.violation = sgOutcome.violation || o.violation
		sgOutcome.unresolved = sgOutcome.unresolved || o.unresolved
		sgOutcome.overlyBroad = sgOutcome.overlyBroad || o.overlyBroad
	}
	for idx, ing := range hclSubBlocks(blkBody, lang, src, "ingress") {
		_, _, ingBody := hclBlockHeader(ing, lang, src)
		if ingBody == nil {
			continue
		}
		ingLine := int(ing.StartPoint().Row) + 1
		mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s[%d]", resName, idx), ingLine, startLine, ingBody, lang, src, scope, agg, exempts, fp, isTest, allowPositive, false))
	}
	for dynIdx, dyn := range hclSubBlocks(blkBody, lang, src, "dynamic") {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 || dynLabels[0] != "ingress" {
			continue
		}
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			continue
		}
		iterName := "ingress"
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if !iterUnresolved && len(forEachAttrs) > 0 {
			if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
				if !forEachResolved {
					sgOutcome.unresolved = true
				}
				itemAllowPositive := allowPositive && forEachResolved
				seenOpaqueUnresolved := false
				for _, item := range items {
					if item.unresolved && item.val.isUnresolved {
						if seenOpaqueUnresolved {
							continue
						}
						seenOpaqueUnresolved = true
					}
					parentScope := scope
					iterScope := hclEvalScope{
						parent:     &parentScope,
						locals:     scope.locals,
						iterName:   iterName,
						hasIterVal: true,
						iterKey:    item.key,
						iterVal:    item.val,
					}
					for _, contentBlk := range contents {
						_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
						if contentBody == nil {
							continue
						}
						cLine := int(contentBlk.StartPoint().Row) + 1
						mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d][%s]", resName, dynIdx, item.key), cLine, startLine, contentBody, lang, src, iterScope, agg, exempts, fp, isTest, itemAllowPositive, false))
					}
				}
				continue
			}
		}
		// Unresolved or omitted for_each: still inspect content for static permissive ingress,
		// but never credit HasStrictAuthOrMTLS from an unresolved dynamic block.
		sgOutcome.unresolved = true
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d]", resName, dynIdx), cLine, startLine, contentBody, lang, src, scope, agg, exempts, fp, isTest, false, false))
		}
	}
	if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(); ok {
		sgOutcome.violation = true
		portDesc := fmt.Sprintf("port %d", sp)
		fp.Hardening.HasPermissiveIngress = true
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, startLine, startLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-sg-ingress:aws_security_group.%s:split:%s", resName, portDesc)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        startLine,
			Message:     fmt.Sprintf("Permissive security group ingress on aws_security_group.%s covers full internet via combined CIDRs (%s) to %s", resName, strings.Join(cs, ", "), portDesc),
			Remediation: "Restrict ingress CIDRs to RFC1918/explicit corporate ranges, a bastion/VPN security group, or AWS SSM Session Manager / zero-trust identity proxy.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
	if sgOutcome.restricted && !sgOutcome.violation && !sgOutcome.unresolved && !sgOutcome.overlyBroad && allowPositive {
		fp.Hardening.AddAuthControl("tf-sg-restricted:aws_security_group." + resName)
	}
}

func scanTFAWSSecurityGroupRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	ruleType, present, resolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "type", scope)
	if !present || !resolved || !strings.EqualFold(ruleType, "ingress") {
		return
	}
	evalTFAWSIngressBody(relPath, "aws_security_group_rule."+resName, startLine, startLine, blkBody, lang, src, scope, nil, exempts, fp, isTest, allowPositive, true)
}

func scanTFAWSVPCSGIngressRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAWSIngressBody(relPath, "aws_vpc_security_group_ingress_rule."+resName, startLine, startLine, blkBody, lang, src, scope, nil, exempts, fp, isTest, allowPositive, true)
}

func evalTFAWSIngressBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive, emitControl bool) sgRuleEvalOutcome {
	var cidrs []string
	hasUnresolved := false
	for _, attrName := range []string{"cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			cidrs = append(cidrs, vals...)
			if !resolved {
				hasUnresolved = true
			}
		}
	}
	hasSourceSG := hclBodyHasUnconditionalNonEmptyAttr(body, lang, src, "security_groups") ||
		hclBodyHasUnconditionalNonEmptyAttr(body, lang, src, "source_security_group_id") ||
		hclBodyHasUnconditionalNonEmptyAttr(body, lang, src, "referenced_security_group_id")
	hasSelf, selfOK := hclBodyFirstStaticBool(body, lang, src, "self")
	if selfOK && hasSelf {
		hasSourceSG = true
	}

	proto, protoPresent, protoResolved := hclBodyFirstStaticStringInScope(body, lang, src, "protocol", scope)
	if !protoPresent {
		proto, protoPresent, protoResolved = hclBodyFirstStaticStringInScope(body, lang, src, "ip_protocol", scope)
	}
	if protoPresent && !protoResolved {
		if protoNum, _, numOK := hclBodyFirstStaticIntInScope(body, lang, src, "protocol", scope); numOK {
			proto = strconv.Itoa(protoNum)
		} else if protoNum, _, numOK := hclBodyFirstStaticIntInScope(body, lang, src, "ip_protocol", scope); numOK {
			proto = strconv.Itoa(protoNum)
		} else {
			hasUnresolved = true
		}
	}

	fromPort, fromPresent, hasFrom := hclBodyFirstStaticIntInScope(body, lang, src, "from_port", scope)
	if fromPresent && !hasFrom {
		hasUnresolved = true
	}
	toPort, toPresent, hasTo := hclBodyFirstStaticIntInScope(body, lang, src, "to_port", scope)
	if toPresent && !hasTo {
		hasUnresolved = true
	}
	hasRange := hasFrom && hasTo
	exposedPorts := sensitivePortsExposedByRange(fromPort, toPort, hasRange, proto)

	var publicMatched []string
	hasRestrictedCIDR := false
	hasOverlyBroadCIDR := false
	for _, c := range cidrs {
		if isPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else if t := strings.TrimSpace(c); t != "" {
			if _, err := netip.ParsePrefix(t); err != nil {
				hasUnresolved = true
			} else if isOverlyBroadCIDR(t) {
				hasOverlyBroadCIDR = true
			} else {
				hasRestrictedCIDR = true
			}
		}
	}
	if len(publicMatched) == 0 && cidrListCoversInternet(cidrs) {
		for _, c := range cidrs {
			if t := strings.TrimSpace(c); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}

	if len(publicMatched) > 0 {
		if portDesc, exposed := portRangeExposesSensitive(fromPort, toPort, hasRange, proto); exposed {
			agg.record(exposedPorts, cidrs, true)
			fp.Hardening.HasPermissiveIngress = true
			fp.Hardening.HasWeakAccessControl = true
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-sg-ingress:%s:%s:%s", label, strings.Join(publicMatched, ","), portDesc)),
				RuleID:      policy.RuleHardeningAccess,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Permissive security group ingress on %s allows %s to %s", label, strings.Join(publicMatched, ", "), portDesc),
				Remediation: "Restrict ingress CIDRs to RFC1918/explicit corporate ranges, a bastion/VPN security group, or AWS SSM Session Manager / zero-trust identity proxy.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
			return sgRuleEvalOutcome{violation: true, unresolved: hasUnresolved}
		}
		return sgRuleEvalOutcome{unresolved: hasUnresolved}
	}

	agg.record(exposedPorts, cidrs, false)

	restricted := ((hasRestrictedCIDR || hasSourceSG) && !hasOverlyBroadCIDR) && !hasUnresolved
	if restricted && allowPositive && emitControl {
		fp.Hardening.AddAuthControl("tf-sg-restricted:" + label)
	}
	return sgRuleEvalOutcome{
		restricted:  restricted,
		unresolved:  hasUnresolved,
		overlyBroad: hasOverlyBroadCIDR,
	}
}

func scanTFAzureNSG(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	agg := newSGPortCIDRAggregator()
	for idx, sub := range hclSubBlocks(blkBody, lang, src, "security_rule") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		if subBody == nil {
			continue
		}
		ruleLine := int(sub.StartPoint().Row) + 1
		ruleLabel := fmt.Sprintf("azurerm_network_security_group.%s[%d]", resName, idx)
		if rName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && rName != "" {
			ruleLabel = fmt.Sprintf("azurerm_network_security_group.%s.%s", resName, rName)
		}
		evalTFAzureNSGRuleBody(relPath, ruleLabel, ruleLine, startLine, subBody, lang, src, scope, agg, exempts, fp, isTest, allowPositive)
	}
	if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(); ok {
		portDesc := fmt.Sprintf("port %d", sp)
		fp.Hardening.HasPermissiveIngress = true
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, startLine, startLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-az-nsg:azurerm_network_security_group.%s:split:%s", resName, portDesc)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        startLine,
			Message:     fmt.Sprintf("Permissive Azure NSG azurerm_network_security_group.%s covers full internet via combined prefixes (%s) to %s", resName, strings.Join(cs, ", "), portDesc),
			Remediation: "Restrict `source_address_prefix` / `source_address_prefixes` to private VNet/RFC1918 CIDRs or explicit trusted IP ranges.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func scanTFAzureNSGRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAzureNSGRuleBody(relPath, "azurerm_network_security_rule."+resName, startLine, startLine, blkBody, lang, src, scope, nil, exempts, fp, isTest, allowPositive)
}

func evalTFAzureNSGRuleBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	dir, _, _ := hclBodyFirstStaticStringInScope(body, lang, src, "direction", scope)
	access, _, _ := hclBodyFirstStaticStringInScope(body, lang, src, "access", scope)
	if !strings.EqualFold(dir, "Inbound") || !strings.EqualFold(access, "Allow") {
		return
	}

	var sources []string
	hasUnresolved := false
	for _, attrName := range []string{"source_address_prefix", "source_address_prefixes"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			sources = append(sources, vals...)
			if !resolved {
				hasUnresolved = true
			}
		}
	}

	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, s := range sources {
		if isPublicCIDR(s) {
			publicMatched = append(publicMatched, s)
		} else if t := strings.TrimSpace(s); t != "" {
			if _, err := netip.ParsePrefix(t); err == nil {
				if isOverlyBroadCIDR(t) {
					hasOverlyBroad = true
				} else {
					hasRestricted = true
				}
			} else if addr, errAddr := netip.ParseAddr(t); (errAddr == nil && !addr.IsUnspecified()) ||
				strings.EqualFold(t, "VirtualNetwork") || strings.EqualFold(t, "AzureLoadBalancer") {
				hasRestricted = true
			} else {
				hasUnresolved = true
			}
		}
	}
	if len(publicMatched) == 0 && cidrListCoversInternet(sources) {
		for _, s := range sources {
			if t := strings.TrimSpace(s); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}

	var portSpecs []string
	for _, attrName := range []string{"destination_port_range", "destination_port_ranges"} {
		for _, a := range hclBodyAttrs(body, lang, src, attrName) {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			portSpecs = append(portSpecs, vals...)
			if !resolved {
				hasUnresolved = true
			}
		}
	}

	var exposedPorts []int
	for _, ps := range portSpecs {
		exposedPorts = append(exposedPorts, sensitivePortsExposedBySpec(ps)...)
	}

	if len(publicMatched) > 0 {
		for _, ps := range portSpecs {
			if portDesc, exposed := portSpecExposesSensitive(ps); exposed {
				agg.record(exposedPorts, sources, true)
				fp.Hardening.HasPermissiveIngress = true
				fp.Hardening.HasWeakAccessControl = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-az-nsg:%s:%s:%s", label, strings.Join(publicMatched, ","), portDesc)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Permissive Azure NSG inbound rule %s allows %s to %s", label, strings.Join(publicMatched, ", "), portDesc),
					Remediation: "Restrict `source_address_prefix` / `source_address_prefixes` to private VNet/RFC1918 CIDRs or explicit trusted IP ranges.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
				return
			}
		}
		return
	}

	agg.record(exposedPorts, sources, false)

	if hasRestricted && !hasOverlyBroad && !hasUnresolved && allowPositive {
		fp.Hardening.AddAuthControl("azure-nsg-restricted:" + label)
	}
}

func scanTFGCPFirewall(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if disabled, ok := hclBodyFirstStaticBool(blkBody, lang, src, "disabled"); ok && disabled {
		return
	}
	if dir, _, resolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "direction", scope); resolved && strings.EqualFold(dir, "EGRESS") {
		return
	}
	allowBlocks := hclSubBlocks(blkBody, lang, src, "allow")
	if len(allowBlocks) == 0 {
		return
	}

	var sources []string
	hasUnresolved := false
	for _, a := range hclBodyAttrs(blkBody, lang, src, "source_ranges") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		sources = append(sources, vals...)
		if !resolved {
			hasUnresolved = true
		}
	}
	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, s := range sources {
		if isPublicCIDR(s) {
			publicMatched = append(publicMatched, s)
		} else if t := strings.TrimSpace(s); t != "" {
			if _, err := netip.ParsePrefix(t); err != nil {
				hasUnresolved = true
			} else if isOverlyBroadCIDR(t) {
				hasOverlyBroad = true
			} else {
				hasRestricted = true
			}
		}
	}
	if len(publicMatched) == 0 && cidrListCoversInternet(sources) {
		for _, s := range sources {
			if t := strings.TrimSpace(s); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}
	if hclBodyHasUnconditionalNonEmptyAttr(blkBody, lang, src, "source_tags") || hclBodyHasUnconditionalNonEmptyAttr(blkBody, lang, src, "source_service_accounts") {
		hasRestricted = true
	}

	if len(publicMatched) > 0 {
		for _, ab := range allowBlocks {
			_, _, abBody := hclBlockHeader(ab, lang, src)
			if abBody == nil {
				continue
			}
			proto, _, _ := hclBodyFirstStaticStringInScope(abBody, lang, src, "protocol", scope)
			var ports []string
			for _, a := range hclBodyAttrs(abBody, lang, src, "ports") {
				vals, _ := hclExprResolveStringsInScope(a.expr, lang, src, scope)
				ports = append(ports, vals...)
			}
			exposedDesc := ""
			if isGCPICMPProtocol(proto) && len(ports) == 0 {
				continue
			}
			if strings.EqualFold(proto, "all") || len(ports) == 0 {
				exposedDesc = fmt.Sprintf("all ports (protocol %s)", proto)
			} else {
				for _, ps := range ports {
					if desc, ok := portSpecExposesSensitive(ps); ok {
						exposedDesc = desc
						break
					}
				}
			}
			if exposedDesc != "" {
				fp.Hardening.HasPermissiveIngress = true
				fp.Hardening.HasWeakAccessControl = true
				lineNo := int(ab.StartPoint().Row) + 1
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, startLine)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("tf-gcp-fw:%s:%s:%s", resName, strings.Join(publicMatched, ","), exposedDesc)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Permissive GCP firewall %q allows %s to %s", resName, strings.Join(publicMatched, ", "), exposedDesc),
					Remediation: "Restrict `source_ranges` to RFC1918/IAP (`35.235.240.0/20`) ranges or `source_service_accounts`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
				return
			}
		}
		return
	}

	if hasRestricted && !hasOverlyBroad && !hasUnresolved && allowPositive {
		fp.Hardening.AddAuthControl("gcp-fw-restricted:" + resName)
	}
}

func isGCPICMPProtocol(proto string) bool {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "icmp", "ipv6-icmp", "icmpv6", "1", "58":
		return true
	default:
		return false
	}
}

// --- Terraform IAM Policy Document & JSON/jsonencode IAM Policies ---

func scanTFIAMPolicyDocumentDataWithDocs(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, docBodies map[string]tfIAMPolicyDocRef, visited map[string]bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	stmts := hclSubBlocks(blkBody, lang, src, "statement")
	dynBlks := hclSubBlocks(blkBody, lang, src, "dynamic")
	hasPolicyDocAttrs := false
	for _, attrName := range []string{"override_policy_documents", "source_policy_documents", "override_json", "source_json"} {
		if len(hclBodyAttrs(blkBody, lang, src, attrName)) > 0 {
			hasPolicyDocAttrs = true
			break
		}
	}
	if len(stmts) == 0 && len(dynBlks) == 0 && !hasPolicyDocAttrs {
		return
	}

	hadViolation := false
	hasUnresolved := false
	hadNotResource := false
	hasAnyPolicyContent := len(stmts) > 0

	for idx, st := range stmts {
		_, _, stBody := hclBlockHeader(st, lang, src)
		if stBody == nil {
			continue
		}
		stLine := int(st.StartPoint().Row) + 1
		v, u, nr := evalTFIAMStatementBody(relPath, resName, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), idx+1, stLine, startLine, stBody, lang, src, scope, exempts, fp, isTest)
		hadViolation = hadViolation || v
		hasUnresolved = hasUnresolved || u
		hadNotResource = hadNotResource || nr
	}

	for dynIdx, dyn := range dynBlks {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 {
			hasUnresolved = true
			continue
		}
		if dynLabels[0] != "statement" {
			hasUnresolved = true
			continue
		}
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			hasUnresolved = true
			continue
		}
		iterName := "statement"
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if !iterUnresolved && len(forEachAttrs) > 0 {
			if items, forEachResolved, ok := hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope); ok {
				if !forEachResolved {
					hasUnresolved = true
				}
				seenOpaqueUnresolved := false
				for itemIdx, item := range items {
					if item.unresolved && item.val.isUnresolved {
						if seenOpaqueUnresolved {
							continue
						}
						seenOpaqueUnresolved = true
					}
					hasAnyPolicyContent = true
					parentScope := scope
					iterScope := hclEvalScope{
						parent:     &parentScope,
						locals:     scope.locals,
						iterName:   iterName,
						hasIterVal: true,
						iterKey:    item.key,
						iterVal:    item.val,
					}
					for _, contentBlk := range contents {
						_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
						if contentBody == nil {
							continue
						}
						cLine := int(contentBlk.StartPoint().Row) + 1
						v, u, nr := evalTFIAMStatementBody(relPath, resName, fmt.Sprintf("data.aws_iam_policy_document.%s.dynamic[%d][%s]", resName, dynIdx, item.key), len(stmts)+itemIdx+1, cLine, startLine, contentBody, lang, src, iterScope, exempts, fp, isTest)
						hadViolation = hadViolation || v
						hasUnresolved = hasUnresolved || u
						hadNotResource = hadNotResource || nr
					}
				}
				continue
			}
		}
		// Unresolved dynamic "statement": still walk content for static wildcards/violations,
		// and withhold tf-iam-strict credit.
		hasUnresolved = true
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			v, _, nr := evalTFIAMStatementBody(relPath, resName, fmt.Sprintf("data.aws_iam_policy_document.%s.dynamic[%d]", resName, dynIdx), len(stmts)+dynIdx+1, cLine, startLine, contentBody, lang, src, scope, exempts, fp, isTest)
			hadViolation = hadViolation || v
			hadNotResource = hadNotResource || nr
		}
	}

	if hasPolicyDocAttrs {
		if visited == nil {
			visited = make(map[string]bool)
		}
		visited[resName] = true
		defer delete(visited, resName)
		for _, attrName := range []string{"override_policy_documents", "source_policy_documents", "override_json", "source_json"} {
			isListAttr := attrName == "override_policy_documents" || attrName == "source_policy_documents"
			for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
				subHasContent, subViol, subUnres := evalTFIAMDocPolicyAttr(relPath, resName, attrName, isListAttr, a, startLine, lang, src, scope, docBodies, visited, exempts, fp, isTest)
				hasAnyPolicyContent = hasAnyPolicyContent || subHasContent
				hadViolation = hadViolation || subViol
				hasUnresolved = hasUnresolved || subUnres
			}
		}
	}

	if hasAnyPolicyContent && !hadViolation && !hasUnresolved && !hadNotResource && allowPositive {
		fp.Hardening.AddAuthControl("tf-iam-strict:data.aws_iam_policy_document." + resName)
	}
}

func evalTFIAMDocPolicyAttr(relPath, resName, attrName string, isListAttr bool, a hclAttrMatch, startLine int, lang *gotreesitter.Language, src []byte, scope hclEvalScope, docBodies map[string]tfIAMPolicyDocRef, visited map[string]bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	if a.expr == nil || a.expr.HasError() {
		return true, false, true
	}
	if hclExprIsNull(a.expr, lang, src) {
		return false, false, false
	}
	n := hclUnwrapExpr(a.expr, lang)
	if n == nil || n.HasError() {
		return true, false, true
	}
	if n.Type(lang) == "function_call" {
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if (strings.EqualFold(fnName, "toset") || strings.EqualFold(fnName, "tolist")) && argsNode != nil && argsNode.NamedChildCount() == 1 {
			return evalTFIAMDocPolicyAttr(relPath, resName, attrName, isListAttr, hclAttrMatch{expr: argsNode.NamedChild(0), lineNo: a.lineNo}, startLine, lang, src, scope, docBodies, visited, exempts, fp, isTest)
		}
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if isListAttr && n.Type(lang) == "tuple" {
		elemIdx := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			hc, v, u := evalTFIAMDocPolicyRefElem(relPath, resName, attrName, elemIdx, ch, int(ch.StartPoint().Row)+1, startLine, lang, src, scope, docBodies, visited, exempts, fp, isTest)
			hasContent = hasContent || hc
			hadViolation = hadViolation || v
			hasUnresolved = hasUnresolved || u
			elemIdx++
		}
		return hasContent, hadViolation, hasUnresolved
	}
	if isListAttr {
		if lv, ok := hclEvalLocalExpr(a.expr, lang, src, scope, 0); ok {
			if lv.isEmptyList && !lv.hasRawAny && len(lv.rawAnyVariants) == 0 && !lv.unverifiedBranches {
				return false, false, !lv.fullyResolved
			}
			seen := make(map[hardeningVariantFindingKey]int)
			evalRawOrSliceVariant := func(raw any, dupKeys, allowPos bool) (hc, v, u bool) {
				if slice, isSlice := raw.([]any); isSlice {
					for elemIdx, item := range slice {
						subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx)
						var itemFP model.FilePosture
						ihc, iv, iu := evalTFIAMRawAnyPolicyDoc(relPath, subLabel, a.lineNo, startLine, item, dupKeys, allowPos, exempts, &itemFP, isTest)
						mergeVariantHardeningFindings(fp, &itemFP, seen)
						hc = hc || ihc
						v = v || iv
						u = u || iu
					}
					return hc, v, u
				}
				subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName)
				var altFP model.FilePosture
				hc, v, u = evalTFIAMRawAnyPolicyDoc(relPath, subLabel, a.lineNo, startLine, raw, dupKeys, allowPos, exempts, &altFP, isTest)
				mergeVariantHardeningFindings(fp, &altFP, seen)
				return hc, v, u
			}
			if len(lv.listVals) > 0 {
				hasUnresolved = !lv.fullyResolved || lv.hasDupKeys || lv.hadDirective || lv.unverifiedBranches || len(lv.rawAnyVariants) > 0
				for elemIdx, item := range lv.listVals {
					subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx)
					var itemFP model.FilePosture
					hc, v, u := evalTFIAMLocalPolicyDoc(relPath, subLabel, a.lineNo, startLine, item, exempts, &itemFP, isTest)
					mergeVariantHardeningFindings(fp, &itemFP, seen)
					hasContent = hasContent || hc
					hadViolation = hadViolation || v
					hasUnresolved = hasUnresolved || u
				}
				if lv.hasRawAny {
					if _, isSlice := lv.rawAny.([]any); !isSlice {
						hc, v, u := evalRawOrSliceVariant(lv.rawAny, true, false)
						hasContent = hasContent || hc
						hadViolation = hadViolation || v
						hasUnresolved = hasUnresolved || u
					}
				}
				for _, extra := range lv.rawAnyVariants {
					ehc, ev, eu := evalRawOrSliceVariant(extra.doc, true, false)
					hasContent = hasContent || ehc
					hadViolation = hadViolation || ev
					hasUnresolved = hasUnresolved || eu
				}
				if lv.unverifiedBranches && !hadViolation {
					emitTFIAMTemplateBranchLimitFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName), a.lineNo, startLine, exempts, fp, isTest)
					hasContent = true
					hadViolation = true
					hasUnresolved = true
				}
				return hasContent, hadViolation, hasUnresolved
			}
			if lv.hasRawAny || len(lv.rawAnyVariants) > 0 {
				hasUnresolved = !lv.fullyResolved || lv.hasDupKeys || lv.hadDirective || lv.unverifiedBranches || len(lv.rawAnyVariants) > 0
				allowPos := !lv.hasDupKeys && !lv.hadDirective && !lv.unverifiedBranches && len(lv.rawAnyVariants) == 0
				if lv.hasRawAny {
					hc, v, u := evalRawOrSliceVariant(lv.rawAny, lv.hasDupKeys, allowPos)
					hasContent = hasContent || hc
					hadViolation = hadViolation || v
					hasUnresolved = hasUnresolved || u
				}
				for _, extra := range lv.rawAnyVariants {
					ehc, ev, eu := evalRawOrSliceVariant(extra.doc, true, false)
					hasContent = hasContent || ehc
					hadViolation = hadViolation || ev
					hasUnresolved = hasUnresolved || eu
				}
				if lv.unverifiedBranches && !hadViolation {
					emitTFIAMTemplateBranchLimitFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName), a.lineNo, startLine, exempts, fp, isTest)
					hasContent = true
					hadViolation = true
					hasUnresolved = true
				}
				return hasContent, hadViolation, hasUnresolved
			}
			if lv.unverifiedBranches {
				emitTFIAMTemplateBranchLimitFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s", resName, attrName), a.lineNo, startLine, exempts, fp, isTest)
				return true, true, true
			}
		}
		if vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope); resolved {
			if len(vals) == 0 {
				return false, false, false
			}
			for elemIdx, rawJSON := range vals {
				hc, v, u := evalTFIAMInlineDocJSON(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx), a.lineNo, startLine, rawJSON, true, exempts, fp, isTest)
				hasContent = hasContent || hc
				hadViolation = hadViolation || v
				hasUnresolved = hasUnresolved || u
			}
			return hasContent, hadViolation, hasUnresolved
		}
		return true, false, true
	}
	return evalTFIAMDocPolicyRefElem(relPath, resName, attrName, 0, a.expr, a.lineNo, startLine, lang, src, scope, docBodies, visited, exempts, fp, isTest)
}

type hardeningVariantFindingKey struct {
	ruleID model.RuleID
	file   string
	line   int
	msg    string
}

func normalizeVariantFindingMsg(msg string) string {
	const marker = " statement #"
	idx := strings.Index(msg, marker)
	if idx < 0 {
		return msg
	}
	rest := msg[idx+len(marker):]
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	if end == 0 {
		return msg
	}
	return msg[:idx+len(marker)] + rest[end:]
}

func mergeVariantHardeningFindings(dst *model.FilePosture, src *model.FilePosture, maxSeen map[hardeningVariantFindingKey]int) {
	if src.Hardening.HasWeakAccessControl {
		dst.Hardening.HasWeakAccessControl = true
	}
	if src.Hardening.HasPermissiveIngress {
		dst.Hardening.HasPermissiveIngress = true
	}
	curCount := make(map[hardeningVariantFindingKey]int, len(src.Findings))
	for _, f := range src.Findings {
		k := hardeningVariantFindingKey{
			ruleID: f.RuleID,
			file:   f.File,
			line:   f.Line,
			msg:    normalizeVariantFindingMsg(f.Message),
		}
		curCount[k]++
		if curCount[k] > maxSeen[k] {
			maxSeen[k] = curCount[k]
			dst.Findings = append(dst.Findings, f)
		}
	}
}

func evalTFIAMLocalPolicyDoc(relPath, label string, lineNo, startLine int, lv hclLocalVal, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	switch {
	case lv.hasRawAny:
		seen := make(map[hardeningVariantFindingKey]int)
		var baseFP model.FilePosture
		hc, v, u := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, lv.rawAny, lv.hasDupKeys, !lv.hadDirective && !lv.unverifiedBranches, exempts, &baseFP, isTest)
		mergeVariantHardeningFindings(fp, &baseFP, seen)
		for _, extra := range lv.rawAnyVariants {
			var extraFP model.FilePosture
			ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, extra.doc, extra.hasDupKeys, false, exempts, &extraFP, isTest)
			mergeVariantHardeningFindings(fp, &extraFP, seen)
			hc = hc || ehc
			v = v || ev
			u = u || eu
		}
		if lv.unverifiedBranches && !v {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			hc = true
			v = true
			u = true
		}
		return hc, v, u || !lv.fullyResolved
	case lv.hasStr:
		seen := make(map[hardeningVariantFindingKey]int)
		var baseFP model.FilePosture
		hc, v, u := evalTFIAMInlineDocJSON(relPath, label, lineNo, startLine, lv.str, !lv.hasDupKeys && !lv.hadDirective && !lv.unverifiedBranches && len(lv.rawAnyVariants) == 0, exempts, &baseFP, isTest)
		mergeVariantHardeningFindings(fp, &baseFP, seen)
		for _, extra := range lv.rawAnyVariants {
			var extraFP model.FilePosture
			ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, extra.doc, extra.hasDupKeys, false, exempts, &extraFP, isTest)
			mergeVariantHardeningFindings(fp, &extraFP, seen)
			hc = hc || ehc
			v = v || ev
			u = u || eu
		}
		if lv.unverifiedBranches && !v {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
		return hc, v, u || !lv.fullyResolved
	case lv.objVal != nil:
		var meta hclAnyMeta
		visits := 0
		anyVal, resolved, ok := hclLocalValToAnyWithMeta(lv, 0, &visits, &meta)
		unverified := lv.unverifiedBranches || meta.unverifiedBranches
		if !ok {
			if unverified {
				emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
				return true, true, true
			}
			return true, false, true
		}
		seen := make(map[hardeningVariantFindingKey]int)
		var baseFP model.FilePosture
		hc, v, u := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, anyVal, lv.hasDupKeys || meta.hasDupKeys, !lv.hadDirective && !meta.hadDirective && !unverified, exempts, &baseFP, isTest)
		mergeVariantHardeningFindings(fp, &baseFP, seen)
		for _, extra := range meta.extraDocs {
			var extraFP model.FilePosture
			ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, label, lineNo, startLine, extra.doc, extra.hasDupKeys, false, exempts, &extraFP, isTest)
			mergeVariantHardeningFindings(fp, &extraFP, seen)
			hc = hc || ehc
			v = v || ev
			u = u || eu
		}
		if unverified && !v {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
		return hc, v, u || !resolved
	default:
		if lv.unverifiedBranches {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
		return true, false, true
	}
}

func evalTFIAMRawAnyPolicyDoc(relPath, label string, lineNo, startLine int, raw any, dupKeys, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	switch v := raw.(type) {
	case string:
		return evalTFIAMInlineDocJSON(relPath, label, lineNo, startLine, v, allowPositive, exempts, fp, isTest)
	case map[string]any:
		var subFP model.FilePosture
		evalIAMPolicyDocWithDupKeys(relPath, label, "tf-iam-sub-strict:"+label, lineNo, startLine, v, exempts, &subFP, isTest, allowPositive, dupKeys)
		if len(subFP.Findings) > 0 {
			fp.Findings = append(fp.Findings, subFP.Findings...)
		}
		if subFP.Hardening.HasWeakAccessControl {
			fp.Hardening.HasWeakAccessControl = true
		}
		return true, len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl, !subFP.Hardening.HasStrictAuthOrMTLS
	default:
		return true, false, true
	}
}

func evalTFIAMInlineDocJSON(relPath, label string, lineNo, startLine int, rawJSON string, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	var doc any
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return true, false, true
	}
	dupKeys := jsonBytesHasDuplicateCIKeys([]byte(rawJSON))
	var subFP model.FilePosture
	evalIAMPolicyDocWithDupKeys(relPath, label, "tf-iam-sub-strict:"+label, lineNo, startLine, doc, exempts, &subFP, isTest, allowPositive, dupKeys)
	if len(subFP.Findings) > 0 {
		fp.Findings = append(fp.Findings, subFP.Findings...)
	}
	if subFP.Hardening.HasWeakAccessControl {
		fp.Hardening.HasWeakAccessControl = true
	}
	return true, len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl, !subFP.Hardening.HasStrictAuthOrMTLS
}

func evalTFIAMDocPolicyRefElem(relPath, resName, attrName string, elemIdx int, expr *gotreesitter.Node, lineNo, startLine int, lang *gotreesitter.Language, src []byte, scope hclEvalScope, docBodies map[string]tfIAMPolicyDocRef, visited map[string]bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	if expr == nil || expr.HasError() {
		return true, false, true
	}
	if hclExprIsNull(expr, lang, src) {
		return false, false, false
	}
	subLabel := fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx)
	if parts, ok := hclExtractAttrPath(expr, lang, src); ok && len(parts) == 4 &&
		parts[0] == "data" && parts[1] == "aws_iam_policy_document" && parts[3] == "json" {
		targetName := parts[2]
		ref, found := docBodies[targetName]
		if !found || ref.body == nil || visited[targetName] {
			return true, false, true
		}
		var checkFP model.FilePosture
		emptyExempts := newFileExemptionCache(nil)
		targetAllowPos := !hclBodyCountIsZero(ref.body, lang, src)
		scanTFIAMPolicyDocumentDataWithDocs(relPath, targetName, ref.startLine, ref.body, lang, src, scope, docBodies, visited, emptyExempts, &checkFP, isTest, targetAllowPos)
		if len(checkFP.Findings) > 0 || checkFP.Hardening.HasWeakAccessControl {
			return true, true, false
		}
		if !checkFP.Hardening.HasStrictAuthOrMTLS {
			return true, false, true
		}
		return true, false, false
	}
	if rawJSON, ok := hclExprResolveStringInScope(expr, lang, src, scope); ok {
		return evalTFIAMInlineDocJSON(relPath, subLabel, lineNo, startLine, rawJSON, true, exempts, fp, isTest)
	}
	if _, delegates := hclSingleInterpDelegatesToAny(expr, lang, src, scope); !delegates {
		if variants, _, hadDirective, unverifiedBranches, ok := hclRenderTemplateJSONVariantsInScope(expr, lang, src, scope); ok {
			seen := make(map[hardeningVariantFindingKey]int)
			anyContent := false
			anyViol := false
			anyUnres := hadDirective || unverifiedBranches
			for _, renderedJSON := range variants {
				var varFP model.FilePosture
				hc, v, u := evalTFIAMInlineDocJSON(relPath, subLabel, lineNo, startLine, renderedJSON, !hadDirective && !unverifiedBranches, exempts, &varFP, isTest)
				mergeVariantHardeningFindings(fp, &varFP, seen)
				anyContent = anyContent || hc
				anyViol = anyViol || v
				anyUnres = anyUnres || u
			}
			if unverifiedBranches && !anyViol {
				emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
				anyContent = true
				anyViol = true
				anyUnres = true
			}
			return anyContent, anyViol, anyUnres
		}
	}
	var meta hclAnyMeta
	if val, _, ok := hclExprToAnyInScopeWithDup(expr, lang, src, scope, 0, &meta); ok {
		if rawStr, isStr := val.(string); isStr {
			var doc any
			if err := json.Unmarshal([]byte(rawStr), &doc); err == nil {
				if m, isMap := doc.(map[string]any); isMap {
					val = m
					if jsonBytesHasDuplicateCIKeys([]byte(rawStr)) {
						meta.hasDupKeys = true
					}
				}
			}
		}
		if _, isMap := val.(map[string]any); isMap {
			seen := make(map[hardeningVariantFindingKey]int)
			var baseFP model.FilePosture
			hc, v, u := evalTFIAMRawAnyPolicyDoc(relPath, subLabel, lineNo, startLine, val, meta.hasDupKeys, !meta.hadDirective && !meta.unverifiedBranches, exempts, &baseFP, isTest)
			mergeVariantHardeningFindings(fp, &baseFP, seen)
			for _, extra := range meta.extraDocs {
				var extraFP model.FilePosture
				ehc, ev, eu := evalTFIAMRawAnyPolicyDoc(relPath, subLabel, lineNo, startLine, extra.doc, extra.hasDupKeys, false, exempts, &extraFP, isTest)
				mergeVariantHardeningFindings(fp, &extraFP, seen)
				hc = hc || ehc
				v = v || ev
				u = u || eu
			}
			if meta.unverifiedBranches && !v {
				emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
				hc = true
				v = true
				u = true
			}
			return hc, v, u
		}
		if meta.unverifiedBranches {
			emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
			return true, true, true
		}
	} else if meta.unverifiedBranches {
		emitTFIAMTemplateBranchLimitFinding(relPath, subLabel, lineNo, startLine, exempts, fp, isTest)
		return true, true, true
	}
	return true, false, true
}

func evalTFIAMStatementBody(relPath, resName, stmtLabel string, stmtNum, stLine, startLine int, stBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hadViolation, hasUnresolved, hadNotResource bool) {
	// Terraform defaults aws_iam_policy_document statement effect to "Allow" when omitted.
	effect, hasEffectAttr, effectResolved := hclBodyFirstStaticStringInScope(stBody, lang, src, "effect", scope)
	if hasEffectAttr {
		switch {
		case !effectResolved:
			hasUnresolved = true
		case strings.EqualFold(effect, "Deny"):
			return false, false, false
		case !strings.EqualFold(effect, "Allow"):
			// Unrecognized Effect string: fail closed instead of silently skipping.
			hasUnresolved = true
		}
	}

	var actions, notActions, resources, notResources []string
	hasUnresolvedNotActions := false
	hasUnresolvedNotResources := false
	for _, a := range hclBodyAttrs(stBody, lang, src, "actions") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		actions = append(actions, vals...)
		if !resolved {
			hasUnresolved = true
		}
	}
	for _, a := range hclBodyAttrs(stBody, lang, src, "not_actions") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		notActions = append(notActions, vals...)
		if !resolved && hclExprHasNonEmptyValue(a.expr, lang, src) {
			hasUnresolved = true
			hasUnresolvedNotActions = true
		}
	}
	for _, a := range hclBodyAttrs(stBody, lang, src, "resources") {
		vals, validForStrict := hclExprResolveIAMResourcesInScope(a.expr, lang, src, scope)
		resources = append(resources, vals...)
		if !validForStrict {
			hasUnresolved = true
		}
	}
	for _, a := range hclBodyAttrs(stBody, lang, src, "not_resources") {
		vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
		notResources = append(notResources, vals...)
		if !resolved && hclExprHasNonEmptyValue(a.expr, lang, src) {
			hasUnresolved = true
			hasUnresolvedNotResources = true
		}
	}

	hasWildcardPrincipal := false
	inspectPrincipalsBody := func(pBody *gotreesitter.Node, pScope hclEvalScope) {
		if pBody == nil {
			return
		}
		pType, typePresent, typeResolved := hclBodyFirstStaticStringInScope(pBody, lang, src, "type", pScope)
		if typePresent && !typeResolved {
			hasUnresolved = true
		}
		for _, a := range hclBodyAttrs(pBody, lang, src, "identifiers") {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, pScope)
			if !resolved {
				hasUnresolved = true
			}
			for _, id := range vals {
				if strings.TrimSpace(id) == "*" && (pType == "" || pType == "*" || strings.EqualFold(pType, "AWS")) {
					hasWildcardPrincipal = true
				}
			}
		}
	}
	for _, pBlk := range hclSubBlocks(stBody, lang, src, "principals") {
		_, _, pBody := hclBlockHeader(pBlk, lang, src)
		inspectPrincipalsBody(pBody, scope)
	}

	hasNotPrincipal := false
	inspectNotPrincipalsBody := func(npBody *gotreesitter.Node, npScope hclEvalScope) {
		if npBody == nil {
			return
		}
		for _, a := range hclBodyAttrs(npBody, lang, src, "identifiers") {
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, npScope)
			if !resolved {
				hasUnresolved = true
				if hclExprHasNonEmptyValue(a.expr, lang, src) {
					hasNotPrincipal = true
				}
			}
			for _, id := range vals {
				if strings.TrimSpace(id) != "" {
					hasNotPrincipal = true
				}
			}
		}
	}
	for _, npBlk := range hclSubBlocks(stBody, lang, src, "not_principals") {
		_, _, npBody := hclBlockHeader(npBlk, lang, src)
		inspectNotPrincipalsBody(npBody, scope)
	}

	type tfCondKey struct {
		test     string
		variable string
	}
	type tfCondGroup struct {
		test     string
		variable string
		values   []string
		tainted  bool
	}
	condGroups := make(map[tfCondKey]*tfCondGroup)
	hasUnknownDynCond := false
	inspectConditionBody := func(cBody *gotreesitter.Node, cScope hclEvalScope, fromUnresolvedDynamic bool) {
		if cBody == nil {
			if fromUnresolvedDynamic {
				hasUnknownDynCond = true
			}
			return
		}
		testOp, _, testOK := hclBodyFirstStaticStringInScope(cBody, lang, src, "test", cScope)
		varName, _, varOK := hclBodyFirstStaticStringInScope(cBody, lang, src, "variable", cScope)
		if !testOK || !varOK {
			hasUnresolved = true
			if fromUnresolvedDynamic {
				hasUnknownDynCond = true
			}
			return
		}
		k := tfCondKey{
			test:     strings.ToLower(strings.TrimSpace(testOp)),
			variable: strings.ToLower(strings.TrimSpace(varName)),
		}
		grp, exists := condGroups[k]
		if !exists {
			grp = &tfCondGroup{test: testOp, variable: varName}
			condGroups[k] = grp
		}
		if fromUnresolvedDynamic {
			grp.tainted = true
		}
		for _, a := range hclBodyAttrs(cBody, lang, src, "values") {
			vs, resolved := hclExprResolveStringsInScope(a.expr, lang, src, cScope)
			grp.values = append(grp.values, vs...)
			if !resolved {
				grp.tainted = true
				hasUnresolved = true
			}
		}
	}
	for _, cBlk := range hclSubBlocks(stBody, lang, src, "condition") {
		_, _, cBody := hclBlockHeader(cBlk, lang, src)
		inspectConditionBody(cBody, scope, false)
	}

	for _, dyn := range hclSubBlocks(stBody, lang, src, "dynamic") {
		_, dynLabels, dynBody := hclBlockHeader(dyn, lang, src)
		if dynBody == nil || len(dynLabels) == 0 {
			hasUnresolved = true
			continue
		}
		dynType := dynLabels[0]
		contents := hclSubBlocks(dynBody, lang, src, "content")
		if len(contents) == 0 {
			hasUnresolved = true
			if dynType == "condition" {
				hasUnknownDynCond = true
			}
			continue
		}
		iterName := dynType
		iterUnresolved := false
		if customIter, present, resolved := hclBodyDynamicIteratorName(dynBody, lang, src, scope); present {
			if resolved && customIter != "" {
				iterName = customIter
			} else {
				iterUnresolved = true
			}
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		resolvedForEach := false
		forEachFullyResolved := false
		var items []hclIterItem
		if !iterUnresolved && len(forEachAttrs) > 0 {
			items, forEachFullyResolved, resolvedForEach = hclExprResolveForEachDetailed(forEachAttrs[0].expr, lang, src, scope)
		}
		if !resolvedForEach || !forEachFullyResolved {
			hasUnresolved = true
		}

		runContent := func(cBody *gotreesitter.Node, cScope hclEvalScope, unresolvedDyn bool) {
			switch dynType {
			case "principals":
				inspectPrincipalsBody(cBody, cScope)
			case "not_principals":
				inspectNotPrincipalsBody(cBody, cScope)
			case "condition":
				inspectConditionBody(cBody, cScope, unresolvedDyn)
			default:
				hasUnresolved = true
			}
		}

		if resolvedForEach {
			seenOpaqueUnresolved := false
			for _, item := range items {
				if item.unresolved && item.val.isUnresolved {
					if seenOpaqueUnresolved {
						continue
					}
					seenOpaqueUnresolved = true
				}
				parentScope := scope
				iterScope := hclEvalScope{
					parent:     &parentScope,
					locals:     scope.locals,
					iterName:   iterName,
					hasIterVal: true,
					iterKey:    item.key,
					iterVal:    item.val,
				}
				for _, contentBlk := range contents {
					_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
					runContent(contentBody, iterScope, !forEachFullyResolved)
				}
			}
		} else {
			for _, contentBlk := range contents {
				_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
				runContent(contentBody, scope, true)
			}
		}
	}

	hasCallerConstraint := false
	if !hasUnknownDynCond {
		for _, grp := range condGroups {
			if !grp.tainted && iamConditionConstrainsCaller(grp.test, grp.variable, grp.values) {
				hasCallerConstraint = true
				break
			}
		}
	}

	hasNotAction := len(notActions) > 0 || hasUnresolvedNotActions
	hasNotResource := len(notResources) > 0 || hasUnresolvedNotResources

	if hasNotAction {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "not-action", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_actions` (implicitly grants all unlisted AWS actions)", resName, stmtNum),
			exempts, fp, isTest)
	}
	if hasNotResource {
		hadNotResource = true
		if sliceHasBroadIAMAction(actions) || hasNotAction {
			hadViolation = true
			emitIAMWildcardFinding(relPath, stmtLabel, "not-resource", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_resources` and broad/wildcard actions", resName, stmtNum),
				exempts, fp, isTest)
		}
	}
	for _, r := range resources {
		rt := strings.TrimSpace(r)
		if !iamResourceElemIsAnalyzable(rt) {
			hasUnresolved = true
		}
		if sliceContainsStar(actions) && (isTFInterpString(rt) || isWildcardAllResourcesARN(rt) || strings.HasSuffix(rt, "*")) {
			hasUnresolved = true
		}
	}
	if sliceContainsStar(actions) && (sliceContainsStar(resources) || sliceContainsWildcardAllResourcesARN(resources)) {
		hadViolation = true
		msg := fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", resName, stmtNum)
		if !sliceContainsStar(resources) {
			msg = fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and broad wildcard `Resource` ARN", resName, stmtNum)
		}
		emitIAMWildcardFinding(relPath, stmtLabel, "action-resource", stLine, startLine, msg, exempts, fp, isTest)
	}
	if hasNotPrincipal {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "not-principal", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_principals` (grants access to all unlisted principals including anonymous callers)", resName, stmtNum),
			exempts, fp, isTest)
	}
	if hasWildcardPrincipal && !hasCallerConstraint {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "principal", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d grants `Principal: \"*\"` without a caller-constraining `Condition` (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceIp`)", resName, stmtNum),
			exempts, fp, isTest)
	}
	return hadViolation, hasUnresolved, hadNotResource
}

func jsonBytesHasDuplicateCIKeys(raw []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	type frame struct {
		isObj     bool
		expectKey bool
		seen      map[string]bool
	}
	var stack []frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{':
				if len(stack) > 0 && stack[len(stack)-1].isObj && !stack[len(stack)-1].expectKey {
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, frame{isObj: true, expectKey: true, seen: make(map[string]bool)})
			case '}':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			case '[':
				if len(stack) > 0 && stack[len(stack)-1].isObj && !stack[len(stack)-1].expectKey {
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, frame{isObj: false})
			case ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
			}
			continue
		}
		if len(stack) == 0 {
			continue
		}
		top := &stack[len(stack)-1]
		if top.isObj {
			if top.expectKey {
				if s, ok := tok.(string); ok {
					kl := strings.ToLower(strings.TrimSpace(s))
					if top.seen[kl] {
						return true
					}
					top.seen[kl] = true
				}
				top.expectKey = false
			} else {
				top.expectKey = true
			}
		}
	}
}

func mapHasDuplicateCIKeys(m map[string]any) bool {
	if len(m) < 2 {
		return false
	}
	seen := make(map[string]bool, len(m))
	for k := range m {
		kl := strings.ToLower(strings.TrimSpace(k))
		if seen[kl] {
			return true
		}
		seen[kl] = true
	}
	return false
}

func scanTFIAMPolicyAttr(relPath, label, controlKey string, startLine int, blkBody *gotreesitter.Node, attrName string, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
		if rawJSON, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			var doc any
			if err := json.Unmarshal([]byte(rawJSON), &doc); err == nil {
				evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, doc, exempts, fp, isTest, allowPositive, jsonBytesHasDuplicateCIKeys([]byte(rawJSON)))
			}
			continue
		}
		if _, delegates := hclSingleInterpDelegatesToAny(a.expr, lang, src, scope); !delegates {
			if variants, _, hadDirective, unverifiedBranches, ok := hclRenderTemplateJSONVariantsInScope(a.expr, lang, src, scope); ok {
				seen := make(map[hardeningVariantFindingKey]int)
				hadFinding := false
				for _, renderedJSON := range variants {
					var doc any
					if err := json.Unmarshal([]byte(renderedJSON), &doc); err == nil {
						var varFP model.FilePosture
						evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, doc, exempts, &varFP, isTest, allowPositive && !hadDirective && !unverifiedBranches, jsonBytesHasDuplicateCIKeys([]byte(renderedJSON)))
						if len(varFP.Findings) > 0 || varFP.Hardening.HasWeakAccessControl {
							hadFinding = true
						}
						mergeVariantHardeningFindings(fp, &varFP, seen)
						if allowPositive && !hadDirective && !unverifiedBranches {
							for _, ctrl := range varFP.Hardening.AuthControls {
								fp.Hardening.AddAuthControl(ctrl)
							}
						}
					}
				}
				if unverifiedBranches && !hadFinding {
					emitTFIAMTemplateBranchLimitFinding(relPath, label, a.lineNo, startLine, exempts, fp, isTest)
				}
				continue
			}
		}
		var meta hclAnyMeta
		if val, _, ok := hclExprToAnyInScopeWithDup(a.expr, lang, src, scope, 0, &meta); ok {
			if rawStr, isStr := val.(string); isStr {
				var doc any
				if err := json.Unmarshal([]byte(rawStr), &doc); err == nil {
					if m, isMap := doc.(map[string]any); isMap {
						val = m
						if jsonBytesHasDuplicateCIKeys([]byte(rawStr)) {
							meta.hasDupKeys = true
						}
					}
				}
			}
			seen := make(map[hardeningVariantFindingKey]int)
			hadFinding := false
			var baseFP model.FilePosture
			evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, val, exempts, &baseFP, isTest, allowPositive && !meta.hadDirective && !meta.unverifiedBranches, meta.hasDupKeys)
			if len(baseFP.Findings) > 0 || baseFP.Hardening.HasWeakAccessControl {
				hadFinding = true
			}
			mergeVariantHardeningFindings(fp, &baseFP, seen)
			if allowPositive && !meta.hadDirective && !meta.unverifiedBranches {
				for _, ctrl := range baseFP.Hardening.AuthControls {
					fp.Hardening.AddAuthControl(ctrl)
				}
			}
			for _, extra := range meta.extraDocs {
				var extraFP model.FilePosture
				evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, extra.doc, exempts, &extraFP, isTest, false, extra.hasDupKeys)
				if len(extraFP.Findings) > 0 || extraFP.Hardening.HasWeakAccessControl {
					hadFinding = true
				}
				mergeVariantHardeningFindings(fp, &extraFP, seen)
			}
			if meta.unverifiedBranches && !hadFinding {
				emitTFIAMTemplateBranchLimitFinding(relPath, label, a.lineNo, startLine, exempts, fp, isTest)
			}
		} else if meta.unverifiedBranches {
			emitTFIAMTemplateBranchLimitFinding(relPath, label, a.lineNo, startLine, exempts, fp, isTest)
		}
	}
}

func hasIAMFieldTaint(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return false
	case cfnIntrinsicMarker:
		return true
	case string:
		return isTFInterpString(v)
	case []any:
		for _, elem := range v {
			if hasIAMFieldTaint(elem) {
				return true
			}
		}
		return false
	case map[string]any:
		for k, mv := range v {
			if isTFInterpString(k) || hasIAMFieldTaint(mv) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func iamFieldIsStaticStrings(raw any) bool {
	switch v := raw.(type) {
	case string:
		return !isTFInterpString(v)
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || isTFInterpString(s) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func iamResourceElemIsAnalyzable(raw any) bool {
	switch v := raw.(type) {
	case string:
		if isTFInterpString(v) {
			return isScopedTFOrARNResource(v)
		}
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || !strings.HasPrefix(strings.ToLower(trimmed), "arn:") || isWildcardAllResourcesARN(trimmed) {
			return false
		}
		return true
	case cfnIntrinsicMarker:
		return v.kind == "Sub" && isScopedInterpolatedARN(v.template)
	default:
		return false
	}
}

func iamResourceHasWildcardSuffixOrInterp(raw any) bool {
	switch v := raw.(type) {
	case cfnIntrinsicMarker:
		return true
	case string:
		trimmed := strings.TrimSpace(v)
		return isTFInterpString(trimmed) || isWildcardAllResourcesARN(trimmed) || strings.HasSuffix(trimmed, "*")
	case []any:
		for _, elem := range v {
			if iamResourceHasWildcardSuffixOrInterp(elem) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func sliceContainsWildcardAllResourcesARN(items []string) bool {
	for _, s := range items {
		if isWildcardAllResourcesARN(s) {
			return true
		}
	}
	return false
}

func iamResourceFieldIsAnalyzable(raw any) bool {
	switch v := raw.(type) {
	case []any:
		if len(v) == 0 {
			return false
		}
		for _, elem := range v {
			if !iamResourceElemIsAnalyzable(elem) {
				return false
			}
		}
		return true
	default:
		return iamResourceElemIsAnalyzable(raw)
	}
}

func evalIAMPolicyDocWithDupKeys(relPath, label, controlKey string, lineNo, parentLine int, doc any, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive, policyHasDupKeys bool) {
	m, ok := doc.(map[string]any)
	if !ok {
		return
	}
	if mapHasDuplicateCIKeys(m) {
		policyHasDupKeys = true
	}
	rawStmts, ok := jsonMapLookup(m, "Statement")
	if !ok {
		return
	}
	var stmts []map[string]any
	hasUnanalyzable := policyHasDupKeys
	for k := range m {
		if isTFInterpString(k) {
			hasUnanalyzable = true
			break
		}
	}
	switch v := rawStmts.(type) {
	case []any:
		for _, elem := range v {
			if sm, okM := elem.(map[string]any); okM {
				stmts = append(stmts, sm)
			} else {
				hasUnanalyzable = true
			}
		}
	case map[string]any:
		stmts = append(stmts, v)
	}
	if len(stmts) == 0 {
		return
	}

	hadViolation := false
	hadNotResource := false
	for idx, st := range stmts {
		stmtDupKeys := policyHasDupKeys || mapHasDuplicateCIKeys(st)
		if stmtDupKeys {
			hasUnanalyzable = true
		}
		effFound := false
		effIsCleanDeny := true
		for k, v := range st {
			if isTFInterpString(k) {
				hasUnanalyzable = true
			}
			if !strings.EqualFold(strings.TrimSpace(k), "Effect") {
				continue
			}
			effFound = true
			effStr, okStr := v.(string)
			if !okStr || isTFInterpString(effStr) {
				hasUnanalyzable = true
				effIsCleanDeny = false
				continue
			}
			trimmedEff := strings.TrimSpace(effStr)
			switch {
			case strings.EqualFold(trimmedEff, "Deny"):
				// Valid explicit Deny statement.
			case strings.EqualFold(trimmedEff, "Allow"):
				effIsCleanDeny = false
			default:
				// Unrecognized Effect value (e.g. typo/bogus string): fail closed.
				hasUnanalyzable = true
				effIsCleanDeny = false
			}
		}
		if effFound && effIsCleanDeny && !stmtDupKeys {
			continue
		}
		if !effFound {
			hasUnanalyzable = true
		}

		actions := extractAnyStringSlice(st, "Action")
		notActions := extractAnyStringSlice(st, "NotAction")
		resources := extractAnyStringSlice(st, "Resource")
		notResources := extractAnyStringSlice(st, "NotResource")
		rawAction, hasRawAction := jsonMapLookup(st, "Action")
		rawNotAction, hasRawNotAction := jsonMapLookup(st, "NotAction")
		rawRes, hasRawRes := jsonMapLookup(st, "Resource")
		rawNotResource, hasRawNotResource := jsonMapLookup(st, "NotResource")
		rawPrincipal, hasRawPrincipal := jsonMapLookup(st, "Principal")
		rawNotPrincipal, hasRawNotPrincipal := jsonMapLookup(st, "NotPrincipal")
		rawCond, hasRawCond := jsonMapLookup(st, "Condition")

		hasNotAction := len(notActions) > 0 || (hasRawNotAction && rawAnyIsNonEmpty(rawNotAction))
		hasNotResource := len(notResources) > 0 || (hasRawNotResource && rawAnyIsNonEmpty(rawNotResource))

		if len(actions) == 0 && !hasNotAction {
			hasUnanalyzable = true
		}
		if hasRawAction && !iamFieldIsStaticStrings(rawAction) {
			hasUnanalyzable = true
		}
		if hasRawNotAction && hasIAMFieldTaint(rawNotAction) {
			hasUnanalyzable = true
		}
		if hasRawPrincipal {
			if hasIAMFieldTaint(rawPrincipal) {
				hasUnanalyzable = true
			}
			if pm, okPM := rawPrincipal.(map[string]any); okPM && mapHasDuplicateCIKeys(pm) {
				hasUnanalyzable = true
			}
		}
		if hasRawNotPrincipal && hasIAMFieldTaint(rawNotPrincipal) {
			hasUnanalyzable = true
		}
		if hasRawCond && hasIAMFieldTaint(rawCond) {
			hasUnanalyzable = true
		}
		if hasRawNotResource && hasIAMFieldTaint(rawNotResource) {
			hasUnanalyzable = true
		}
		if hasRawRes && !iamResourceFieldIsAnalyzable(rawRes) {
			hasUnanalyzable = true
		}
		if sliceContainsStar(actions) && hasRawRes && iamResourceHasWildcardSuffixOrInterp(rawRes) {
			hasUnanalyzable = true
		}

		hasWildcardPrincipal := iamPrincipalIsWildcard(st)
		hasNotPrincipal := iamHasNonEmptyNotPrincipal(st)
		hasCallerConstraint, condTainted := iamHasCallerConstrainingCondition(st)
		if condTainted {
			hasUnanalyzable = true
		}
		if stmtDupKeys {
			hasCallerConstraint = false
		}

		if hasNotAction {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "not-action", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d uses `Effect: Allow` with `NotAction` (implicitly grants all unlisted AWS actions)", label, idx+1),
				exempts, fp, isTest)
		}
		if hasNotResource {
			hadNotResource = true
			if sliceHasBroadIAMAction(actions) || hasNotAction {
				hadViolation = true
				emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "not-resource", lineNo, parentLine,
					fmt.Sprintf("IAM policy %q statement #%d uses `Effect: Allow` with `NotResource` and broad/wildcard actions", label, idx+1),
					exempts, fp, isTest)
			}
		}
		if sliceContainsStar(actions) && (sliceContainsStar(resources) || sliceContainsWildcardAllResourcesARN(resources)) {
			hadViolation = true
			msg := fmt.Sprintf("IAM policy %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", label, idx+1)
			if !sliceContainsStar(resources) {
				msg = fmt.Sprintf("IAM policy %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and broad wildcard `Resource` ARN", label, idx+1)
			}
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "action-resource", lineNo, parentLine, msg, exempts, fp, isTest)
		}
		if hasNotPrincipal {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "not-principal", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d uses `Effect: Allow` with `NotPrincipal` (grants access to all unlisted principals including anonymous callers)", label, idx+1),
				exempts, fp, isTest)
		}
		if hasWildcardPrincipal && !hasCallerConstraint {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "principal", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d grants `Principal: \"*\"` without a caller-constraining `Condition` (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceIp`)", label, idx+1),
				exempts, fp, isTest)
		}
	}
	if !hadViolation && !hadNotResource && !hasUnanalyzable && allowPositive {
		fp.Hardening.AddAuthControl(controlKey)
	}
}

func emitTFIAMTemplateBranchLimitFinding(relPath, label string, lineNo, parentLine int, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	emitIAMWildcardFinding(relPath, label, "template-if-limit", lineNo, parentLine,
		fmt.Sprintf("IAM policy %q contains too many dynamic Terraform `%%{if}` template branches to exhaustively verify for wildcard grants; failing closed", label),
		exempts, fp, isTest)
}

func emitIAMWildcardFinding(relPath, label, kind string, lineNo, parentLine int, msg string, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	fp.Hardening.HasWeakAccessControl = true
	exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("iam-wildcard:%s:%s", label, kind)),
		RuleID:      policy.RuleHardeningAccess,
		File:        relPath,
		Line:        maxLine(lineNo, 1),
		Message:     msg,
		Remediation: "Apply least-privilege IAM permissions with explicit actions (avoiding `Allow` + `NotAction`/`NotResource`/`NotPrincipal`), scoped resource ARNs, and explicit principals or caller-constraining `Condition` keys (`aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:SourceArn`, `aws:SourceIp`).",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func extractAnyStringSlice(m map[string]any, key string) []string {
	raw, ok := jsonMapLookup(m, key)
	if !ok || raw == nil {
		return nil
	}
	return anyToStringSlice(raw)
}

func anyToStringSlice(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case cfnIntrinsicMarker:
		if v.kind == "Sub" && v.template != "" {
			return []string{v.template}
		}
		return nil
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			switch e := elem.(type) {
			case string:
				out = append(out, e)
			case cfnIntrinsicMarker:
				if e.kind == "Sub" && e.template != "" {
					out = append(out, e.template)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func rawAnyIsNonEmpty(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		return len(v) > 0
	default:
		return true
	}
}

func iamPrincipalElemIsStar(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "*"
	case cfnIntrinsicMarker:
		return v.kind == "Sub" && strings.TrimSpace(v.template) == "*"
	default:
		return false
	}
}

func iamPrincipalIsWildcard(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "Principal")
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string, cfnIntrinsicMarker:
		return iamPrincipalElemIsStar(v)
	case []any:
		for _, elem := range v {
			if iamPrincipalElemIsStar(elem) {
				return true
			}
		}
	case map[string]any:
		for k, pv := range v {
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl != "aws" && kl != "*" && !isTFInterpString(k) {
				continue
			}
			switch inner := pv.(type) {
			case string, cfnIntrinsicMarker:
				if iamPrincipalElemIsStar(inner) {
					return true
				}
			case []any:
				for _, elem := range inner {
					if iamPrincipalElemIsStar(elem) {
						return true
					}
				}
			}
		}
	}
	return false
}

func iamHasNonEmptyNotPrincipal(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "NotPrincipal")
	if !ok || raw == nil {
		return false
	}
	return iamPrincipalValIsNonEmpty(raw)
}

func iamPrincipalValIsNonEmpty(raw any) bool {
	switch v := raw.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(v) != ""
	case []any:
		for _, elem := range v {
			if iamPrincipalValIsNonEmpty(elem) {
				return true
			}
		}
		return false
	case map[string]any:
		for _, pv := range v {
			if iamPrincipalValIsNonEmpty(pv) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func isCallerConstrainingConditionKey(keyLower string) bool {
	// aws:username and aws:PrincipalTag/* are NOT standalone cross-account boundaries:
	// any AWS account can create a user named "deploy" or tag its own principal.
	// They are accepted only when the same statement's Condition block ALSO enforces a true
	// cross-account boundary key (e.g. aws:PrincipalOrgID, aws:PrincipalAccount, aws:PrincipalArn).
	switch keyLower {
	case "aws:principalorgid",
		"aws:principalorgpaths",
		"aws:principalaccount",
		"aws:principalarn",
		"aws:sourceaccount",
		"aws:sourcearn",
		"aws:sourcevpce",
		"aws:sourcevpc",
		"aws:sourceip",
		"aws:userid",
		"aws:vpcsourceip":
		return true
	default:
		return false
	}
}

func iamConditionConstrainsCaller(op, key string, values []string) bool {
	opLower := strings.ToLower(strings.TrimSpace(op))
	if opLower == "" || strings.Contains(opLower, "ifexists") || strings.HasPrefix(opLower, "forallvalues:") {
		return false
	}
	opLower = strings.TrimPrefix(opLower, "foranyvalue:")
	if opLower == "null" || strings.Contains(opLower, "not") {
		return false
	}
	switch opLower {
	case "stringequals", "stringequalsignorecase", "stringlike", "stringlikeignorecase", "arnequals", "arnlike", "ipaddress":
	default:
		return false
	}

	keyLower := strings.ToLower(strings.TrimSpace(key))
	if !isCallerConstrainingConditionKey(keyLower) {
		return false
	}
	if len(values) == 0 {
		return false
	}
	// Glob/wildcard operators (and ArnEquals, which AWS evaluates identically to ArnLike)
	// must never credit wildcard-bearing values as strict caller constraints.
	isGlobOp := strings.HasSuffix(opLower, "like") || strings.HasSuffix(opLower, "likeignorecase") || opLower == "arnequals"
	isSourceIPKey := keyLower == "aws:sourceip" || keyLower == "aws:vpcsourceip"
	if opLower == "ipaddress" && !isSourceIPKey {
		return false
	}
	if isSourceIPKey && cidrListCoversInternet(values) {
		return false
	}
	for _, rawVal := range values {
		v := strings.TrimSpace(rawVal)
		if v == "" || v == "*" || strings.Trim(v, "*?") == "" || isTFInterpString(v) {
			return false
		}
		if isGlobOp && strings.ContainsAny(v, "*?") {
			return false
		}
		if isSourceIPKey {
			if isPublicCIDR(v) || isOverlyBroadCIDR(v) {
				return false
			}
			if _, errP := netip.ParsePrefix(v); errP != nil {
				if _, errA := netip.ParseAddr(v); errA != nil {
					return false
				}
			}
		}
	}
	return true
}

func anyToExactStringSlice(raw any) ([]string, bool) {
	switch v := raw.(type) {
	case string:
		return []string{v}, true
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			s, okS := elem.(string)
			if !okS {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	default:
		return nil, false
	}
}

func iamHasCallerConstrainingCondition(st map[string]any) (constrained bool, tainted bool) {
	raw, ok := jsonMapLookup(st, "Condition")
	if !ok || raw == nil {
		return false, false
	}
	cm, okM := raw.(map[string]any)
	if !okM || len(cm) == 0 {
		return false, hasIAMFieldTaint(raw)
	}
	if mapHasDuplicateCIKeys(cm) {
		return false, true
	}
	for op, condObj := range cm {
		if isTFInterpString(op) {
			return false, true
		}
		kvMap, okKV := condObj.(map[string]any)
		if !okKV {
			tainted = true
			continue
		}
		if mapHasDuplicateCIKeys(kvMap) {
			return false, true
		}
		for key, valRaw := range kvMap {
			if isTFInterpString(key) {
				return false, true
			}
			vals, exact := anyToExactStringSlice(valRaw)
			if !exact {
				if hasIAMFieldTaint(valRaw) {
					tainted = true
				}
				continue
			}
			if iamConditionConstrainsCaller(op, key, vals) {
				constrained = true
			}
		}
	}
	return constrained, tainted
}

func sliceContainsStar(items []string) bool {
	for _, s := range items {
		t := strings.TrimSpace(s)
		if strings.Contains(t, "*") && strings.Trim(t, "*?:") == "" {
			return true
		}
	}
	return false
}

func sliceHasBroadIAMAction(items []string) bool {
	for _, s := range items {
		t := strings.TrimSpace(s)
		if t == "*" || t == "*:*" || strings.Contains(t, "*") {
			return true
		}
	}
	return false
}

// --- CloudFormation Pillar 4: Security Groups & Wildcard Cloud IAM (YAML & JSON) ---

func evalCFNYAMLResourceConditionWithEval(resBody *yaml.Node, condEval *cfnYAMLEval) cfnCondVal {
	if resBody != nil && resBody.Kind == yaml.MappingNode {
		condMatches := 0
		var condNode *yaml.Node
		for i := 0; i+1 < len(resBody.Content); i += 2 {
			k := resolveYAMLAlias(resBody.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "Condition") {
				condMatches++
				condNode = resolveYAMLAlias(resBody.Content[i+1])
			}
		}
		if condMatches > 1 {
			return cfnCondInvalid
		}
		if condNode == nil {
			return cfnCondTrue
		}
		condName, ok := yamlPlainStringScalar(condNode)
		if !ok || condName == "" {
			return cfnCondInvalid
		}
		return condEval.evalNamed(condName)
	}
	return cfnCondTrue
}

func scanCFNYAMLAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings       []model.Finding
		controls       []string
		hasWeak        bool
		hasPermIngress bool
	}
	var results []docResult
	anyBudgetExceeded := false

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}

		var docFP model.FilePosture
		ifVisits := 0
		condEval := newCFNYAMLEval(root, &ifVisits)

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			if ifVisits > maxScannerYAMLNodeVisits {
				break
			}
			resKeyNode := resolveYAMLAlias(resNode.Content[i])
			resName := ""
			if resKeyNode != nil {
				resName = strings.TrimSpace(resKeyNode.Value)
			}
			resBody := resolveYAMLAlias(resNode.Content[i+1])
			if resBody == nil || resBody.Kind != yaml.MappingNode {
				continue
			}
			typeNode := yamlMappingValue(resBody, "Type")
			typeVal, ok := yamlPlainStringScalar(typeNode)
			if !ok {
				continue
			}
			props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
			if props == nil || props.Kind != yaml.MappingNode {
				continue
			}
			condState := evalCFNYAMLResourceConditionWithEval(resBody, condEval)
			if ifVisits > maxScannerYAMLNodeVisits {
				break
			}
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			parentLine := maxLine(typeNode.Line, resBody.Line)

			switch {
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroup"):
				if ing := yamlMappingValue(props, "SecurityGroupIngress"); ing != nil && ing.Kind == yaml.SequenceNode {
					agg := newSGPortCIDRAggregator()
					var sgOutcome sgRuleEvalOutcome
					for idx, elem := range ing.Content {
						rule := resolveYAMLAlias(elem)
						if rule != nil && rule.Kind == yaml.MappingNode {
							o := evalCFNSGIngressRule(relPath, fmt.Sprintf("%s[%d]", resName, idx), maxLine(rule.Line, parentLine), parentLine, rule, agg, exempts, &docFP, isTest, allowPositive, false)
							sgOutcome.restricted = sgOutcome.restricted || o.restricted
							sgOutcome.violation = sgOutcome.violation || o.violation
							sgOutcome.unresolved = sgOutcome.unresolved || o.unresolved
							sgOutcome.overlyBroad = sgOutcome.overlyBroad || o.overlyBroad
						}
					}
					if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(); ok {
						sgOutcome.violation = true
						portDesc := fmt.Sprintf("port %d", sp)
						docFP.Hardening.HasPermissiveIngress = true
						docFP.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := lookupExemptionLines(exempts, parentLine, resKeyNode.Line)
						docFP.Findings = append(docFP.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("cfn-sg-ingress:%s:split:%s", resName, portDesc)),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        parentLine,
							Message:     fmt.Sprintf("Permissive CloudFormation security group %q covers full internet via combined CIDRs (%s) to %s", resName, strings.Join(cs, ", "), portDesc),
							Remediation: "Restrict `CidrIp` / `CidrIpv6` to private/trusted CIDRs or reference a `SourceSecurityGroupId`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
					if sgOutcome.restricted && !sgOutcome.violation && !sgOutcome.unresolved && !sgOutcome.overlyBroad && allowPositive {
						docFP.Hardening.AddAuthControl("cfn-sg-restricted:" + resName)
					}
				}
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroupIngress"):
				evalCFNSGIngressRule(relPath, resName, parentLine, parentLine, props, nil, exempts, &docFP, isTest, allowPositive, true)
			case strings.EqualFold(typeVal, "AWS::IAM::Policy"),
				strings.EqualFold(typeVal, "AWS::IAM::ManagedPolicy"),
				strings.EqualFold(typeVal, "AWS::S3::BucketPolicy"),
				strings.EqualFold(typeVal, "AWS::SQS::QueuePolicy"),
				strings.EqualFold(typeVal, "AWS::SNS::TopicPolicy"):
				evalCFNYAMLIAMPolicyNodeWithEval(relPath, resName, parentLine, root, yamlMappingValue(props, "PolicyDocument"), exempts, &docFP, isTest, allowPositive, &ifVisits, condEval)
			case strings.EqualFold(typeVal, "AWS::KMS::Key"):
				evalCFNYAMLIAMPolicyNodeWithEval(relPath, resName, parentLine, root, yamlMappingValue(props, "KeyPolicy"), exempts, &docFP, isTest, allowPositive, &ifVisits, condEval)
			case strings.EqualFold(typeVal, "AWS::IAM::Role"),
				strings.EqualFold(typeVal, "AWS::IAM::User"),
				strings.EqualFold(typeVal, "AWS::IAM::Group"):
				var roleFP model.FilePosture
				inlineHadFinding := false
				roleHasUnresolvedPolicyList := false
				inlineDocUnresolved := false
				inlineOpaqueDoc := false
				assumeOpaqueDoc := false
				if pols := yamlMappingValue(props, "Policies"); pols != nil {
					polLists, polListsResolved, polListsNoVal, polListsInv := expandCFNYAMLIfNodesDetailed(root, pols, make(map[*yaml.Node]bool), 0, &ifVisits, condEval)
					if ifVisits > maxScannerYAMLNodeVisits {
						break
					}
					if polListsNoVal || polListsInv || (!polListsResolved && len(polLists) == 0) {
						roleHasUnresolvedPolicyList = true
					}
					for listIdx, polListNode := range polLists {
						if ifVisits > maxScannerYAMLNodeVisits {
							break
						}
						polListNode = resolveYAMLAlias(polListNode)
						if polListNode == nil || polListNode.Kind != yaml.SequenceNode || isCFNIntrinsicTag(polListNode.Tag) {
							roleHasUnresolvedPolicyList = true
							continue
						}
						if len(polListNode.Content) == 0 && !polListsResolved {
							roleHasUnresolvedPolicyList = true
						}
						for idx, elem := range polListNode.Content {
							if ifVisits > maxScannerYAMLNodeVisits {
								break
							}
							entries, entryResolved, entryNoVal, entryInv := expandCFNYAMLIfNodesDetailed(root, elem, make(map[*yaml.Node]bool), 1, &ifVisits, condEval)
							if ifVisits > maxScannerYAMLNodeVisits {
								break
							}
							if entryNoVal || entryInv || (!entryResolved && len(entries) == 0) {
								roleHasUnresolvedPolicyList = true
							}
							for eIdx, entry := range entries {
								if ifVisits > maxScannerYAMLNodeVisits {
									break
								}
								pm := resolveYAMLAlias(entry)
								if pm == nil || pm.Kind != yaml.MappingNode || isCFNIntrinsicTag(pm.Tag) || isCFNIntrinsicMapNode(pm) {
									roleHasUnresolvedPolicyList = true
									continue
								}
								entryLabel := fmt.Sprintf("%s.Policies[%d]", resName, idx)
								if len(polLists) > 1 {
									entryLabel = fmt.Sprintf("%s.Policies#b%d[%d]", resName, listIdx, idx)
								}
								if len(entries) > 1 {
									entryLabel = fmt.Sprintf("%s#b%d", entryLabel, eIdx)
								}
								hadF, unres, opaque := evalCFNYAMLIAMPolicyNodeDetailed(relPath, entryLabel, maxLine(pm.Line, parentLine), root, yamlMappingValue(pm, "PolicyDocument"), exempts, &roleFP, isTest, allowPositive, &ifVisits, condEval)
								if hadF {
									inlineHadFinding = true
								}
								if unres {
									inlineDocUnresolved = true
								}
								if opaque {
									inlineOpaqueDoc = true
								}
								if ifVisits > maxScannerYAMLNodeVisits {
									break
								}
							}
						}
					}
				}
				if ifVisits > maxScannerYAMLNodeVisits {
					break
				}
				assumeAllowPositive := allowPositive && !roleHasUnresolvedPolicyList && !inlineDocUnresolved && !inlineOpaqueDoc && !inlineHadFinding
				if assume := yamlMappingValue(props, "AssumeRolePolicyDocument"); assume != nil {
					hadF, _, opaque := evalCFNYAMLIAMPolicyNodeDetailed(relPath, resName+".AssumeRolePolicyDocument", parentLine, root, assume, exempts, &roleFP, isTest, assumeAllowPositive, &ifVisits, condEval)
					if hadF {
						inlineHadFinding = true
					}
					if opaque {
						assumeOpaqueDoc = true
					}
				}
				if ifVisits > maxScannerYAMLNodeVisits {
					break
				}
				docFP.Findings = append(docFP.Findings, roleFP.Findings...)
				if roleFP.Hardening.HasWeakAccessControl {
					docFP.Hardening.HasWeakAccessControl = true
				}
				if roleFP.Hardening.HasPermissiveIngress {
					docFP.Hardening.HasPermissiveIngress = true
				}
				if allowPositive && !roleHasUnresolvedPolicyList && !inlineOpaqueDoc && !assumeOpaqueDoc && !inlineHadFinding {
					for _, ctrl := range roleFP.Hardening.AuthControls {
						docFP.Hardening.AddAuthControl(ctrl)
					}
				}
			}
		}

		if ifVisits > maxScannerYAMLNodeVisits {
			anyBudgetExceeded = true
			lineNo := maxLine(root.Line, 1)
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, root.Line)
			results = append(results, docResult{
				hasWeak: true,
				findings: []model.Finding{{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("cfn-access:yaml-budget-exceeded:%d", docIdx)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation YAML document #%d exceeded the maximum node visit budget (%d) during IAM access analysis (possible multiplicative !If or alias expansion); failing closed", docIdx+1, maxScannerYAMLNodeVisits),
					Remediation: "Simplify nested CloudFormation `!If` / `Fn::If` conditionals and YAML anchors/aliases in IAM policies so access controls can be verified deterministically.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				}},
			})
			continue
		}
		results = append(results, docResult{
			findings:       docFP.Findings,
			controls:       docFP.Hardening.AuthControls,
			hasWeak:        docFP.Hardening.HasWeakAccessControl,
			hasPermIngress: docFP.Hardening.HasPermissiveIngress,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasWeak {
			fp.Hardening.HasWeakAccessControl = true
		}
		if r.hasPermIngress {
			fp.Hardening.HasPermissiveIngress = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddAuthControl(ctrl)
			}
		}
	}
}

func evalCFNSGIngressRule(relPath, label string, lineNo, parentLine int, rule *yaml.Node, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive, emitControl bool) sgRuleEvalOutcome {
	var cidrs []string
	hasUnresolved := false
	if cidrNode := yamlMappingValue(rule, "CidrIp"); cidrNode != nil {
		if v, ok := yamlPlainStringScalar(cidrNode); ok {
			if v != "" {
				cidrs = append(cidrs, v)
			}
		} else {
			hasUnresolved = true
		}
	}
	if cidr6Node := yamlMappingValue(rule, "CidrIpv6"); cidr6Node != nil {
		if v, ok := yamlPlainStringScalar(cidr6Node); ok {
			if v != "" {
				cidrs = append(cidrs, v)
			}
		} else {
			hasUnresolved = true
		}
	}
	hasSourceSG := yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupId")) ||
		yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupName"))

	protoNode := yamlMappingValue(rule, "IpProtocol")
	proto, hasProto := yamlPlainStringScalar(protoNode)
	if !hasProto && protoNode != nil {
		if protoNum, ok := yamlPlainIntScalar(protoNode); ok {
			proto = strconv.Itoa(protoNum)
		} else {
			hasUnresolved = true
		}
	}
	fromPortNode := yamlMappingValue(rule, "FromPort")
	fromPort, hasFrom := yamlPlainIntScalar(fromPortNode)
	if fromPortNode != nil && !hasFrom {
		hasUnresolved = true
	}
	toPortNode := yamlMappingValue(rule, "ToPort")
	toPort, hasTo := yamlPlainIntScalar(toPortNode)
	if toPortNode != nil && !hasTo {
		hasUnresolved = true
	}
	exposedPorts := sensitivePortsExposedByRange(fromPort, toPort, hasFrom && hasTo, proto)

	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, c := range cidrs {
		if isPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else if t := strings.TrimSpace(c); t != "" {
			if _, err := netip.ParsePrefix(t); err != nil {
				hasUnresolved = true
			} else if isOverlyBroadCIDR(t) {
				hasOverlyBroad = true
			} else {
				hasRestricted = true
			}
		}
	}
	if len(publicMatched) == 0 && cidrListCoversInternet(cidrs) {
		for _, c := range cidrs {
			if t := strings.TrimSpace(c); t != "" {
				publicMatched = append(publicMatched, t)
			}
		}
	}

	if len(publicMatched) > 0 {
		if portDesc, exposed := portRangeExposesSensitive(fromPort, toPort, hasFrom && hasTo, proto); exposed {
			agg.record(exposedPorts, cidrs, true)
			fp.Hardening.HasPermissiveIngress = true
			fp.Hardening.HasWeakAccessControl = true
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("cfn-sg-ingress:%s:%s:%s", label, strings.Join(publicMatched, ","), portDesc)),
				RuleID:      policy.RuleHardeningAccess,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Permissive CloudFormation security group ingress %q allows %s to %s", label, strings.Join(publicMatched, ", "), portDesc),
				Remediation: "Restrict `CidrIp` / `CidrIpv6` to private/trusted CIDRs or reference a `SourceSecurityGroupId`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
			return sgRuleEvalOutcome{violation: true, unresolved: hasUnresolved}
		}
		return sgRuleEvalOutcome{unresolved: hasUnresolved}
	}

	agg.record(exposedPorts, cidrs, false)

	restricted := ((hasRestricted || hasSourceSG) && !hasOverlyBroad) && !hasUnresolved
	if restricted && allowPositive && emitControl {
		fp.Hardening.AddAuthControl("cfn-sg-restricted:" + label)
	}
	return sgRuleEvalOutcome{
		restricted:  restricted,
		unresolved:  hasUnresolved,
		overlyBroad: hasOverlyBroad,
	}
}

type cfnIntrinsicMarker struct {
	kind          string
	template      string
	rawSubPattern string
}

func isCFNIntrinsicTag(tag string) bool {
	return strings.HasPrefix(tag, "!") && !strings.HasPrefix(tag, "!!")
}

func isCFNIntrinsicMapNode(node *yaml.Node) bool {
	if node == nil || node.Kind != yaml.MappingNode || len(node.Content) != 2 {
		return false
	}
	k := resolveYAMLAlias(node.Content[0])
	if k == nil || k.Kind != yaml.ScalarNode {
		return false
	}
	return k.Value == "Ref" || strings.HasPrefix(k.Value, "Fn::")
}

func substituteCFNSubVars(tmpl string, vars map[string]string) string {
	var out strings.Builder
	out.Grow(len(tmpl))
	for i := 0; i < len(tmpl); {
		if tmpl[i] == '$' && i+1 < len(tmpl) && tmpl[i+1] == '{' {
			end := strings.IndexByte(tmpl[i+2:], '}')
			if end >= 0 {
				token := tmpl[i+2 : i+2+end]
				if strings.HasPrefix(token, "!") {
					// Escaped literal ${!VarName} in CloudFormation Fn::Sub.
					out.WriteString(tmpl[i : i+2+end+1])
					i += 2 + end + 1
					continue
				}
				if repl, ok := vars[token]; ok {
					out.WriteString(repl)
					i += 2 + end + 1
					continue
				}
			}
		}
		out.WriteByte(tmpl[i])
		i++
	}
	return out.String()
}

func cfnSubVarIntrinsicIsRefOrGetAtt(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || cfnYAMLAccessIsNoValue(node) {
		return false
	}
	if isCFNIntrinsicTag(node.Tag) {
		kind := strings.TrimPrefix(node.Tag, "!")
		return kind == "Ref" || kind == "GetAtt"
	}
	if isCFNIntrinsicMapNode(node) {
		k := resolveYAMLAlias(node.Content[0])
		if k != nil && k.Kind == yaml.ScalarNode {
			return k.Value == "Ref" || k.Value == "Fn::GetAtt"
		}
	}
	return false
}

func extractCFNSubTemplateDetailed(node *yaml.Node) (template, rawPattern string, ok bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", "", false
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return "", "", false
		}
		return node.Value, "", true
	case yaml.SequenceNode:
		if len(node.Content) == 1 {
			first := resolveYAMLAlias(node.Content[0])
			if first != nil && first.Kind == yaml.ScalarNode && first.Tag != "!!null" {
				return first.Value, "", true
			}
			return "", "", false
		}
		if len(node.Content) != 2 {
			return "", "", false
		}
		first := resolveYAMLAlias(node.Content[0])
		varMapNode := resolveYAMLAlias(node.Content[1])
		if first == nil || first.Kind != yaml.ScalarNode || first.Tag == "!!null" {
			return "", "", false
		}
		if varMapNode == nil || varMapNode.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(varMapNode) {
			return "", "", false
		}
		vars := make(map[string]string, len(varMapNode.Content)/2)
		hasUnresolvedVar := false
		hasUnsafeUnresolvedVar := false
		for i := 0; i+1 < len(varMapNode.Content); i += 2 {
			kNode := resolveYAMLAlias(varMapNode.Content[i])
			vNode := resolveYAMLAlias(varMapNode.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode || kNode.Tag == "!!null" {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			varName := strings.TrimSpace(kNode.Value)
			if varName == "" {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			if vNode == nil {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			if isCFNIntrinsicTag(vNode.Tag) || isCFNIntrinsicMapNode(vNode) {
				hasUnresolvedVar = true
				if !cfnSubVarIntrinsicIsRefOrGetAtt(vNode) {
					hasUnsafeUnresolvedVar = true
				}
				continue
			}
			if vNode.Kind != yaml.ScalarNode || (vNode.Tag != "" && vNode.Tag != "!!str") {
				hasUnresolvedVar = true
				hasUnsafeUnresolvedVar = true
				continue
			}
			vars[varName] = vNode.Value
		}
		substituted := substituteCFNSubVars(first.Value, vars)
		if hasUnresolvedVar {
			// If static variable substitution already yields an explicit wildcard, preserve it
			// so downstream IAM wildcard checks still fire; otherwise fail closed for positive
			// strict credit while preserving the scoped pattern for non-opaque sibling checks
			// when unresolved values are standard Ref/GetAtt intrinsics.
			if strings.TrimSpace(substituted) == "*" || isWildcardAllResourcesARN(substituted) {
				return substituted, "", true
			}
			if !hasUnsafeUnresolvedVar {
				return "", substituted, false
			}
			return "", "", false
		}
		return substituted, "", true
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
	}
	return "", "", false
}

func extractCFNIntrinsicMarker(node *yaml.Node) cfnIntrinsicMarker {
	if node == nil {
		return cfnIntrinsicMarker{}
	}
	if isCFNIntrinsicTag(node.Tag) {
		kind := strings.TrimPrefix(node.Tag, "!")
		if kind == "Sub" {
			tmpl, rawPat, ok := extractCFNSubTemplateDetailed(node)
			if ok {
				return cfnIntrinsicMarker{kind: "Sub", template: tmpl}
			}
			if rawPat != "" {
				return cfnIntrinsicMarker{kind: "Sub", rawSubPattern: rawPat}
			}
		}
		return cfnIntrinsicMarker{kind: kind}
	}
	if isCFNIntrinsicMapNode(node) {
		k := resolveYAMLAlias(node.Content[0])
		v := resolveYAMLAlias(node.Content[1])
		kind := strings.TrimPrefix(k.Value, "Fn::")
		if k.Value == "Fn::Sub" {
			tmpl, rawPat, ok := extractCFNSubTemplateDetailed(v)
			if ok {
				return cfnIntrinsicMarker{kind: "Sub", template: tmpl}
			}
			if rawPat != "" {
				return cfnIntrinsicMarker{kind: "Sub", rawSubPattern: rawPat}
			}
		}
		return cfnIntrinsicMarker{kind: kind}
	}
	return cfnIntrinsicMarker{}
}

func cfnYAMLAccessIsNoValue(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil {
		return false
	}
	if node.Tag == "!Ref" && node.Kind == yaml.ScalarNode && strings.TrimSpace(node.Value) == "AWS::NoValue" {
		return true
	}
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		k := resolveYAMLAlias(node.Content[0])
		v := resolveYAMLAlias(node.Content[1])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == "Ref" {
			if vs, ok := yamlPlainStringScalar(v); ok && strings.TrimSpace(vs) == "AWS::NoValue" {
				return true
			}
		}
	}
	return false
}

func cfnYAMLAccessExtractIf(node *yaml.Node) (condName string, trueBranch, falseBranch *yaml.Node, ok bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", nil, nil, false
	}
	if node.Tag == "!If" {
		if node.Kind == yaml.SequenceNode && len(node.Content) == 3 {
			cn, _ := yamlPlainStringScalar(node.Content[0])
			return strings.TrimSpace(cn), node.Content[1], node.Content[2], true
		}
		return "", nil, nil, false
	}
	if node.Kind == yaml.MappingNode && len(node.Content) == 2 {
		k := resolveYAMLAlias(node.Content[0])
		if k != nil && k.Kind == yaml.ScalarNode && k.Value == "Fn::If" {
			seq := resolveYAMLAlias(node.Content[1])
			if seq != nil && seq.Kind == yaml.SequenceNode && len(seq.Content) == 3 {
				cn, _ := yamlPlainStringScalar(seq.Content[0])
				return strings.TrimSpace(cn), seq.Content[1], seq.Content[2], true
			}
		}
	}
	return "", nil, nil, false
}

func expandCFNYAMLIfNodesWithEval(root, node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, condEval *cfnYAMLEval) (nodes []*yaml.Node, resolved, hasNoValue bool) {
	nodes, resolved, hasNoValue, _ = expandCFNYAMLIfNodesDetailed(root, node, active, depth, visits, condEval)
	return nodes, resolved, hasNoValue
}

func expandCFNYAMLIfNodesDetailed(root, node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, condEval *cfnYAMLEval) (nodes []*yaml.Node, resolved, hasNoValue, hasInvalid bool) {
	if node == nil {
		return nil, true, false, false
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			return nil, false, false, true
		}
	}
	if depth > maxHardeningYAMLDepth {
		return nil, false, false, true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil, false, false, true
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return expandCFNYAMLIfNodesDetailed(root, node.Alias, active, depth+1, visits, condEval)
	}
	if cfnYAMLAccessIsNoValue(node) {
		return nil, true, true, false
	}
	if condName, trueBr, falseBr, isIf := cfnYAMLAccessExtractIf(node); isIf {
		if condEval == nil {
			condEval = newCFNYAMLEval(root, visits)
		}
		condVal := condEval.evalNamed(strings.TrimSpace(condName))
		switch condVal {
		case cfnCondTrue:
			return expandCFNYAMLIfNodesDetailed(root, trueBr, active, depth+1, visits, condEval)
		case cfnCondFalse:
			return expandCFNYAMLIfNodesDetailed(root, falseBr, active, depth+1, visits, condEval)
		default:
			condInvalid := condVal == cfnCondInvalid
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				return nil, false, false, true
			}
			tNodes, _, tNoVal, tInv := expandCFNYAMLIfNodesDetailed(root, trueBr, active, depth+1, visits, condEval)
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				return nil, false, false, true
			}
			fNodes, _, fNoVal, fInv := expandCFNYAMLIfNodesDetailed(root, falseBr, active, depth+1, visits, condEval)
			if visits != nil && *visits > maxScannerYAMLNodeVisits {
				return nil, false, false, true
			}
			if len(tNodes)+len(fNodes) > maxScannerYAMLNodeVisits {
				if visits != nil {
					*visits = maxScannerYAMLNodeVisits + 1
				}
				return nil, false, false, true
			}
			out := make([]*yaml.Node, 0, len(tNodes)+len(fNodes))
			out = append(out, tNodes...)
			out = append(out, fNodes...)
			return out, false, tNoVal || fNoVal, condInvalid || tInv || fInv
		}
	}
	return []*yaml.Node{node}, true, false, false
}

func cfnYAMLPolicyNodeHasIfStatement(stmtNode *yaml.Node) bool {
	stmtNode = resolveYAMLAlias(stmtNode)
	if stmtNode == nil {
		return false
	}
	if _, _, _, isIf := cfnYAMLAccessExtractIf(stmtNode); isIf || cfnYAMLAccessIsNoValue(stmtNode) {
		return true
	}
	if stmtNode.Kind == yaml.SequenceNode && !isCFNIntrinsicTag(stmtNode.Tag) {
		for _, elem := range stmtNode.Content {
			el := resolveYAMLAlias(elem)
			if el == nil {
				continue
			}
			if _, _, _, isIf := cfnYAMLAccessExtractIf(el); isIf || cfnYAMLAccessIsNoValue(el) {
				return true
			}
		}
	}
	return false
}

func evalCFNYAMLIAMPolicyNodeWithEval(relPath, label string, parentLine int, root, polNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, visits *int, condEval *cfnYAMLEval) (hadFinding, hasUnresolved bool) {
	hadFinding, hasUnresolved, _ = evalCFNYAMLIAMPolicyNodeDetailed(relPath, label, parentLine, root, polNode, exempts, fp, isTest, allowPositive, visits, condEval)
	return hadFinding, hasUnresolved
}

func cfnIAMActionFieldIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "" || isTFInterpString(v)
	case []any:
		if len(v) == 0 {
			return true
		}
		for _, elem := range v {
			s, ok := elem.(string)
			if !ok || strings.TrimSpace(s) == "" || isTFInterpString(s) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func cfnIAMResourceElemIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "" || isTFInterpString(v)
	case cfnIntrinsicMarker:
		switch v.kind {
		case "GetAtt":
			return false
		case "Sub":
			if isScopedInterpolatedARN(v.template) {
				return false
			}
			return v.rawSubPattern == "" || !isScopedInterpolatedARN(v.rawSubPattern)
		default:
			return true
		}
	default:
		return true
	}
}

func cfnIAMResourceFieldIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case []any:
		if len(v) == 0 {
			return true
		}
		for _, elem := range v {
			if cfnIAMResourceElemIsOpaque(elem) {
				return true
			}
		}
		return false
	default:
		return cfnIAMResourceElemIsOpaque(raw)
	}
}

func splitARNPartsOutsideInterp(s string) ([]string, bool) {
	var parts []string
	start := 0
	inInterp := false
	for i := 0; i < len(s); i++ {
		if inInterp {
			if s[i] == '}' {
				inInterp = false
			}
			continue
		}
		if s[i] == '$' && i+1 < len(s) && s[i+1] == '{' {
			inInterp = true
			i++
			continue
		}
		if s[i] == ':' {
			parts = append(parts, s[start:i])
			start = i + 1
			if len(parts) == 5 {
				parts = append(parts, s[start:])
				return parts, true
			}
		}
	}
	return nil, false
}

func cfnIAMPrincipalSubIsScopedARN(t, tl string) bool {
	if !strings.HasPrefix(tl, "arn:") {
		return false
	}
	parts, ok := splitARNPartsOutsideInterp(t)
	if !ok || len(parts) != 6 {
		return false
	}
	partLower := strings.ToLower(strings.TrimSpace(parts[1]))
	switch partLower {
	case "aws", "aws-cn", "aws-us-gov", "${aws::partition}":
	default:
		return false
	}
	svc := strings.ToLower(strings.TrimSpace(parts[2]))
	if svc == "" || strings.Contains(svc, "${") {
		return false
	}
	for i := 0; i < len(svc); i++ {
		c := svc[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return strings.TrimSpace(parts[5]) != ""
}

func cfnIAMPrincipalSubValidServicePrefix(prefix string) bool {
	if prefix == "" || strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") {
		return false
	}
	labelLen := 0
	for i := 0; i < len(prefix); {
		c := prefix[i]
		if c == '.' {
			if labelLen == 0 {
				return false
			}
			labelLen = 0
			i++
			continue
		}
		if c == '$' && i+1 < len(prefix) && prefix[i+1] == '{' {
			end := strings.IndexByte(prefix[i+2:], '}')
			if end <= 0 {
				return false
			}
			inner := prefix[i+2 : i+2+end]
			for j := 0; j < len(inner); j++ {
				ic := inner[j]
				if (ic < 'a' || ic > 'z') && (ic < '0' || ic > '9') && ic != '_' && ic != ':' && ic != '.' && ic != '-' {
					return false
				}
			}
			labelLen++
			i += 2 + end + 1
			continue
		}
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
		labelLen++
		i++
	}
	return labelLen > 0
}

func cfnIAMPrincipalSubIsScopedService(tl string) bool {
	for _, suffix := range []string{".amazonaws.com", ".amazonaws.com.cn", ".amazonaws-us-gov.com", ".${aws::urlsuffix}"} {
		if strings.HasSuffix(tl, suffix) {
			prefix := tl[:len(tl)-len(suffix)]
			if cfnIAMPrincipalSubValidServicePrefix(prefix) {
				return true
			}
		}
	}
	return false
}

func cfnIAMPrincipalSubIsScoped(principalKey, raw string) bool {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "*?") {
		return false
	}
	tl := strings.ToLower(raw)
	switch strings.ToLower(strings.TrimSpace(principalKey)) {
	case "aws":
		return cfnIAMPrincipalSubIsScopedARN(raw, tl)
	case "service":
		return cfnIAMPrincipalSubIsScopedService(tl)
	case "federated":
		return cfnIAMPrincipalSubIsScopedARN(raw, tl) || cfnIAMPrincipalSubIsScopedService(tl)
	case "canonicaluser":
		return false
	default:
		return false
	}
}

func cfnIAMPrincipalMapElemIsOpaque(principalKey string, raw any) bool {
	switch v := raw.(type) {
	case string:
		return v == "" || strings.TrimSpace(v) != v || isTFInterpString(v)
	case cfnIntrinsicMarker:
		switch v.kind {
		case "Ref", "GetAtt":
			return false
		case "Sub":
			rawSub := v.template
			if rawSub == "" {
				rawSub = v.rawSubPattern
			}
			return !cfnIAMPrincipalSubIsScoped(principalKey, rawSub)
		default:
			return true
		}
	default:
		return true
	}
}

func cfnIAMPrincipalFieldIsOpaque(raw any) bool {
	switch v := raw.(type) {
	case string:
		return v == "" || strings.TrimSpace(v) != v || isTFInterpString(v)
	case map[string]any:
		if len(v) == 0 {
			return true
		}
		for k, pv := range v {
			kl := strings.ToLower(strings.TrimSpace(k))
			switch kl {
			case "aws", "service", "federated", "canonicaluser":
			default:
				return true
			}
			switch elem := pv.(type) {
			case []any:
				if len(elem) == 0 {
					return true
				}
				for _, item := range elem {
					if cfnIAMPrincipalMapElemIsOpaque(kl, item) {
						return true
					}
				}
			default:
				if cfnIAMPrincipalMapElemIsOpaque(kl, pv) {
					return true
				}
			}
		}
		return false
	default:
		return true
	}
}

func cfnIAMStatementHasOpaqueFields(st map[string]any) bool {
	if len(st) == 0 {
		return true
	}
	effFound := false
	effAllDeny := true
	for k, v := range st {
		if !strings.EqualFold(strings.TrimSpace(k), "Effect") {
			continue
		}
		effFound = true
		effStr, okStr := v.(string)
		if !okStr || isTFInterpString(effStr) {
			return true
		}
		trimmed := strings.TrimSpace(effStr)
		switch {
		case strings.EqualFold(trimmed, "Deny"):
		case strings.EqualFold(trimmed, "Allow"):
			effAllDeny = false
		default:
			return true
		}
	}
	if !effFound {
		return true
	}
	if effAllDeny && !mapHasDuplicateCIKeys(st) {
		return false
	}

	rawAction, hasAction := jsonMapLookup(st, "Action")
	rawNotAction, hasNotAction := jsonMapLookup(st, "NotAction")
	if !hasAction && !hasNotAction {
		return true
	}
	if hasAction && cfnIAMActionFieldIsOpaque(rawAction) {
		return true
	}
	if hasNotAction && cfnIAMActionFieldIsOpaque(rawNotAction) {
		return true
	}

	rawRes, hasRes := jsonMapLookup(st, "Resource")
	rawNotRes, hasNotRes := jsonMapLookup(st, "NotResource")
	rawPrin, hasPrin := jsonMapLookup(st, "Principal")
	rawNotPrin, hasNotPrin := jsonMapLookup(st, "NotPrincipal")
	if !hasRes && !hasNotRes && !hasPrin && !hasNotPrin {
		return true
	}
	if hasRes && cfnIAMResourceFieldIsOpaque(rawRes) {
		return true
	}
	if hasNotRes && cfnIAMResourceFieldIsOpaque(rawNotRes) {
		return true
	}
	if hasPrin && cfnIAMPrincipalFieldIsOpaque(rawPrin) {
		return true
	}
	if hasNotPrin && cfnIAMPrincipalFieldIsOpaque(rawNotPrin) {
		return true
	}
	return false
}

func cfnIAMPolicyDocHasOpaqueStatement(docMap map[string]any) bool {
	rawStmt, hasStmt := jsonMapLookup(docMap, "Statement")
	if !hasStmt {
		return true
	}
	switch sv := rawStmt.(type) {
	case map[string]any:
		return cfnIAMStatementHasOpaqueFields(sv)
	case []any:
		if len(sv) == 0 {
			return true
		}
		for _, elem := range sv {
			sm, ok := elem.(map[string]any)
			if !ok || cfnIAMStatementHasOpaqueFields(sm) {
				return true
			}
		}
		return false
	default:
		return true
	}
}

func evalCFNYAMLIAMPolicyNodeDetailed(relPath, label string, parentLine int, root, polNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, visits *int, condEval *cfnYAMLEval) (hadFinding, hasUnresolved, hasOpaqueDoc bool) {
	if polNode == nil {
		return false, true, true
	}
	if visits == nil {
		localVisits := 0
		visits = &localVisits
	}
	if *visits > maxScannerYAMLNodeVisits {
		return false, true, true
	}
	if condEval == nil {
		condEval = newCFNYAMLEval(root, visits)
	}
	branches, branchesResolved, branchesHasNoValue, branchesInvalid := expandCFNYAMLIfNodesDetailed(root, polNode, make(map[*yaml.Node]bool), 0, visits, condEval)
	if *visits > maxScannerYAMLNodeVisits {
		return false, true, true
	}
	if branchesHasNoValue || branchesInvalid {
		hasUnresolved = true
		hasOpaqueDoc = true
	}
	if !branchesResolved && len(branches) == 0 {
		hasUnresolved = true
		hasOpaqueDoc = true
	}
	if len(branches) == 0 {
		return false, true, true
	}
	seen := make(map[hardeningVariantFindingKey]int)
	var candidateControls []string
	for bIdx, branch := range branches {
		if *visits > maxScannerYAMLNodeVisits {
			return hadFinding, true, true
		}
		pn := resolveYAMLAlias(branch)
		if pn == nil {
			hasUnresolved = true
			hasOpaqueDoc = true
			continue
		}
		branchLabel := label
		if len(branches) > 1 {
			branchLabel = fmt.Sprintf("%s#if%d", label, bIdx)
		}
		controlKey := "cfn-iam-strict:" + branchLabel

		if pn.Kind == yaml.ScalarNode {
			*visits++
			if *visits > maxScannerYAMLNodeVisits {
				return hadFinding, true, true
			}
			if isCFNIntrinsicTag(pn.Tag) {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			raw, ok := yamlPlainStringScalar(pn)
			if !ok {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err != nil {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			docMap, okMap := doc.(map[string]any)
			if !okMap {
				hasUnresolved = true
				hasOpaqueDoc = true
				continue
			}
			rawDupKeys := jsonBytesHasDuplicateCIKeys([]byte(raw))
			if rawDupKeys || cfnIAMPolicyDocHasOpaqueStatement(docMap) {
				hasOpaqueDoc = true
			}
			var subFP model.FilePosture
			evalIAMPolicyDocWithDupKeys(relPath, branchLabel, controlKey, maxLine(pn.Line, parentLine), parentLine, docMap, exempts, &subFP, isTest, true, rawDupKeys)
			mergeVariantHardeningFindings(fp, &subFP, seen)
			subHadFinding := len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl
			if subHadFinding {
				hadFinding = true
			}
			if !subHadFinding && !subFP.Hardening.HasStrictAuthOrMTLS {
				hasUnresolved = true
			}
			if !subHadFinding && subFP.Hardening.HasStrictAuthOrMTLS {
				candidateControls = append(candidateControls, subFP.Hardening.AuthControls...)
			}
			continue
		}

		if pn.Kind != yaml.MappingNode || isCFNIntrinsicTag(pn.Tag) || isCFNIntrinsicMapNode(pn) {
			hasUnresolved = true
			hasOpaqueDoc = true
			continue
		}

		hasIntrinsic := false
		yamlBudgetExceeded := false
		dupKeys := yamlNodeHasDuplicateKeys(pn)
		if dupKeys {
			hasOpaqueDoc = true
		}
		doc := yamlNodeToAnyWithBudget(pn, make(map[*yaml.Node]bool), 0, &hasIntrinsic, visits, &yamlBudgetExceeded)
		if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
			return hadFinding, true, true
		}
		docMap, okMap := doc.(map[string]any)
		if !okMap {
			hasUnresolved = true
			hasOpaqueDoc = true
			continue
		}

		// Also unpack !If / Fn::If inside PolicyDocument.Statement (either as the Statement value
		// itself or as elements inside a Statement sequence). Scan all pairs rather than stopping on
		// the first match so duplicate Statement keys cannot bypass !If expansion on a later key.
		type cfnStmtEntry struct {
			key  string
			node *yaml.Node
		}
		var stmtEntries []cfnStmtEntry
		anyStmtHasIf := false
		for i := 0; i+1 < len(pn.Content); i += 2 {
			k := resolveYAMLAlias(pn.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "Statement") {
				val := pn.Content[i+1]
				stmtEntries = append(stmtEntries, cfnStmtEntry{key: k.Value, node: val})
				if cfnYAMLPolicyNodeHasIfStatement(val) {
					anyStmtHasIf = true
				}
			}
		}
		stmtBranchResolved := true
		stmtOpaque := false
		if len(stmtEntries) > 0 && (anyStmtHasIf || len(stmtEntries) > 1) {
			var expandedStmts []any
			for _, se := range stmtEntries {
				stmtNodes, topStmtRes, topStmtNoVal, topStmtInv := expandCFNYAMLIfNodesDetailed(root, se.node, make(map[*yaml.Node]bool), 1, visits, condEval)
				if *visits > maxScannerYAMLNodeVisits {
					return hadFinding, true, true
				}
				if !topStmtRes || topStmtNoVal || topStmtInv {
					stmtBranchResolved = false
				}
				if topStmtNoVal || topStmtInv || len(stmtNodes) == 0 {
					stmtOpaque = true
				}
				for _, sb := range stmtNodes {
					if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
						return hadFinding, true, true
					}
					sb = resolveYAMLAlias(sb)
					if sb == nil {
						stmtBranchResolved = false
						stmtOpaque = true
						continue
					}
					if sb.Kind == yaml.SequenceNode && !isCFNIntrinsicTag(sb.Tag) {
						if len(sb.Content) == 0 {
							stmtOpaque = true
						}
						for _, elem := range sb.Content {
							if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
								return hadFinding, true, true
							}
							elNodes, elRes, elNoVal, elInv := expandCFNYAMLIfNodesDetailed(root, elem, make(map[*yaml.Node]bool), 2, visits, condEval)
							if *visits > maxScannerYAMLNodeVisits {
								return hadFinding, true, true
							}
							if !elRes || elNoVal || elInv {
								stmtBranchResolved = false
							}
							if elInv || (!elNoVal && len(elNodes) == 0) {
								stmtOpaque = true
							}
							for _, en := range elNodes {
								expandedStmts = append(expandedStmts, yamlNodeToAnyWithBudget(en, make(map[*yaml.Node]bool), 0, &hasIntrinsic, visits, &yamlBudgetExceeded))
								if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
									return hadFinding, true, true
								}
							}
						}
					} else {
						expandedStmts = append(expandedStmts, yamlNodeToAnyWithBudget(sb, make(map[*yaml.Node]bool), 0, &hasIntrinsic, visits, &yamlBudgetExceeded))
						if yamlBudgetExceeded || *visits > maxScannerYAMLNodeVisits {
							return hadFinding, true, true
						}
					}
				}
			}
			if len(expandedStmts) == 0 {
				stmtOpaque = true
			}
			for _, se := range stmtEntries {
				delete(docMap, se.key)
			}
			docMap[stmtEntries[len(stmtEntries)-1].key] = expandedStmts
			if !stmtBranchResolved || yamlBudgetExceeded {
				hasUnresolved = true
			}
			if stmtOpaque || yamlBudgetExceeded {
				hasOpaqueDoc = true
			}
		}
		if cfnIAMPolicyDocHasOpaqueStatement(docMap) {
			hasOpaqueDoc = true
		}

		var subFP model.FilePosture
		evalIAMPolicyDocWithDupKeys(relPath, branchLabel, controlKey, maxLine(pn.Line, parentLine), parentLine, docMap, exempts, &subFP, isTest, true, dupKeys)
		mergeVariantHardeningFindings(fp, &subFP, seen)
		subHadFinding := len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl
		if subHadFinding {
			hadFinding = true
		}
		if !subHadFinding && !subFP.Hardening.HasStrictAuthOrMTLS {
			hasUnresolved = true
		}
		if !subHadFinding && subFP.Hardening.HasStrictAuthOrMTLS && stmtBranchResolved {
			candidateControls = append(candidateControls, subFP.Hardening.AuthControls...)
		}
	}
	if allowPositive && !hadFinding && !hasUnresolved && !hasOpaqueDoc {
		for _, ctrl := range candidateControls {
			fp.Hardening.AddAuthControl(ctrl)
		}
	}
	return hadFinding, hasUnresolved, hasOpaqueDoc
}

func yamlNodeToAnyWithBudget(node *yaml.Node, active map[*yaml.Node]bool, depth int, hasIntrinsic *bool, visits *int, budgetExceeded *bool) any {
	if node == nil || depth > maxHardeningYAMLDepth {
		return nil
	}
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		if hasIntrinsic != nil {
			*hasIntrinsic = true
		}
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return yamlNodeToAnyWithBudget(node.Alias, active, depth+1, hasIntrinsic, visits, budgetExceeded)
	}
	if isCFNIntrinsicTag(node.Tag) || isCFNIntrinsicMapNode(node) {
		if hasIntrinsic != nil {
			*hasIntrinsic = true
		}
		return extractCFNIntrinsicMarker(node)
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return yamlNodeToAnyWithBudget(node.Content[0], active, depth+1, hasIntrinsic, visits, budgetExceeded)
		}
		return nil
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			if budgetExceeded != nil && *budgetExceeded {
				return nil
			}
			k := resolveYAMLAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			out[k.Value] = yamlNodeToAnyWithBudget(node.Content[i+1], active, depth+1, hasIntrinsic, visits, budgetExceeded)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, ch := range node.Content {
			if budgetExceeded != nil && *budgetExceeded {
				return nil
			}
			out = append(out, yamlNodeToAnyWithBudget(ch, active, depth+1, hasIntrinsic, visits, budgetExceeded))
		}
		return out
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return nil
		}
		if b, ok := yamlPlainBoolScalar(node); ok {
			return b
		}
		return node.Value
	default:
		return nil
	}
}

func k8sMetadataNamespace(root *yaml.Node) string {
	meta := yamlMappingValue(root, "metadata")
	if ns, ok := yamlPlainStringScalar(yamlMappingValue(meta, "namespace")); ok && strings.TrimSpace(ns) != "" {
		return strings.TrimSpace(ns)
	}
	return "default"
}

// --- Istio PeerAuthentication Pillar 4 ---

func istioSelectorSuffix(spec *yaml.Node) string {
	sel := yamlMappingValue(spec, "selector")
	if sel == nil {
		return ""
	}
	if sel.Kind != yaml.MappingNode {
		return "?selector-scoped"
	}
	if len(sel.Content) == 0 {
		return ""
	}
	ml := yamlMappingValue(sel, "matchLabels")
	if ml == nil {
		return "?selector-scoped"
	}
	if ml.Kind != yaml.MappingNode {
		return "?selector-scoped"
	}
	if len(ml.Content) == 0 {
		if len(sel.Content) > 2 {
			return "?selector-scoped"
		}
		return ""
	}
	pairs := make([]string, 0, len(ml.Content)/2)
	for i := 0; i+1 < len(ml.Content); i += 2 {
		kNode := resolveYAMLAlias(ml.Content[i])
		vNode := resolveYAMLAlias(ml.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			continue
		}
		kStr := strings.TrimSpace(kNode.Value)
		vStr := ""
		if vNode != nil && vNode.Kind == yaml.ScalarNode {
			vStr = strings.TrimSpace(vNode.Value)
		}
		pairs = append(pairs, kStr+"="+vStr)
	}
	if len(pairs) == 0 {
		return "?selector-scoped"
	}
	sort.Strings(pairs)
	return "?" + strings.Join(pairs, "&")
}

type istioPeerAuthEffectiveDoc struct {
	ns            string
	resName       string
	root          *yaml.Node
	allowPositive bool
}

func scanIstioPeerAuthAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	// Apply last-doc-wins semantics per (namespace, name) across multi-document YAML streams
	// (matching `kubectl apply`) so later UNSET/PERMISSIVE/DISABLE overrides revoke earlier STRICT credit.
	byKey := make(map[string]istioPeerAuthEffectiveDoc)
	var order []string
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		if !strings.Contains(strings.ToLower(apiVal), "istio.io/") || !strings.EqualFold(kindVal, "PeerAuthentication") {
			continue
		}
		ns := k8sMetadataNamespace(root)
		resName := k8sMetadataName(root, "peerauthentication")
		key := strings.ToLower(strings.TrimSpace(ns)) + "/" + strings.ToLower(strings.TrimSpace(resName))
		if _, exists := byKey[key]; !exists {
			order = append(order, key)
		}
		byKey[key] = istioPeerAuthEffectiveDoc{
			ns:            ns,
			resName:       resName,
			root:          root,
			allowPositive: !yamlNodeHasDuplicateKeys(root),
		}
	}

	for _, key := range order {
		entry := byKey[key]
		spec := yamlMappingValue(entry.root, "spec")
		if spec == nil || spec.Kind != yaml.MappingNode {
			continue
		}
		selectorSuffix := istioSelectorSuffix(spec)

		if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
			if modeNode := yamlMappingValue(mtls, "mode"); modeNode != nil {
				if mode, ok := yamlPlainStringScalar(modeNode); ok {
					evalIstioHardeningMTLSMode(relPath, entry.ns, entry.resName, "", selectorSuffix, modeNode.Line, mtls.Line, mode, exempts, fp, isTest, entry.allowPositive)
				}
			}
		}
		if portMap := yamlMappingValue(spec, "portLevelMtls"); portMap != nil && portMap.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(portMap.Content); i += 2 {
				portKey := resolveYAMLAlias(portMap.Content[i])
				portVal := resolveYAMLAlias(portMap.Content[i+1])
				portLabel := ""
				if portKey != nil {
					portLabel = strings.TrimSpace(portKey.Value)
				}
				if modeNode := yamlMappingValue(portVal, "mode"); modeNode != nil {
					if mode, ok := yamlPlainStringScalar(modeNode); ok {
						evalIstioHardeningMTLSMode(relPath, entry.ns, entry.resName, portLabel, selectorSuffix, modeNode.Line, portVal.Line, mode, exempts, fp, isTest, entry.allowPositive)
					}
				}
			}
		}
	}
}

func evalIstioHardeningMTLSMode(relPath, ns, resName, portLabel, selectorSuffix string, lineNo, parentLine int, mode string, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	upper := strings.ToUpper(strings.TrimSpace(mode))
	qualified := ns + "/" + resName
	target := qualified
	if portLabel != "" {
		target = qualified + ":" + portLabel
	}
	switch upper {
	case "STRICT":
		if allowPositive {
			fp.Hardening.AddAuthControl("istio-strict:" + target + selectorSuffix)
		}
	case "PERMISSIVE", "DISABLE":
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("istio-mtls:%s:%s", target, upper)),
			RuleID:      policy.RuleHardeningAccess,
			File:        relPath,
			Line:        maxLine(lineNo, 1),
			Message:     fmt.Sprintf("Istio PeerAuthentication %q sets mTLS mode to %s (allows unauthenticated plaintext traffic)", target, upper),
			Remediation: "Set `spec.mtls.mode: STRICT` (and remove `PERMISSIVE` / `DISABLE` port-level overrides) to enforce mutual TLS.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Nginx Pillar 4: mTLS & Sensitive Location Auth ---

type nginxAuthState struct {
	authBasicOn       bool
	authRequestOn     bool
	sslVerifyClientOn bool
	sslOn             bool
	denyAllRestricted bool
	satisfyAny        bool
	hasPublicAllow    bool
}

func (s nginxAuthState) applyScope(list crossplane.Directives) nginxAuthState {
	out := s
	hasAccessRule := false
	for _, d := range list {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		dir := strings.ToLower(d.Directive)
		arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
		switch dir {
		case "auth_basic":
			if arg0 == "off" {
				out.authBasicOn = false
			} else if arg0 != "" {
				out.authBasicOn = true
			}
		case "auth_request":
			if arg0 == "off" {
				out.authRequestOn = false
			} else if arg0 != "" {
				out.authRequestOn = true
			}
		case "ssl_verify_client":
			switch arg0 {
			case "on":
				out.sslVerifyClientOn = true
			case "off", "optional", "optional_no_ca":
				out.sslVerifyClientOn = false
			}
		case "ssl":
			switch arg0 {
			case "on":
				out.sslOn = true
			case "off":
				out.sslOn = false
			}
		case "satisfy":
			switch arg0 {
			case "any":
				out.satisfyAny = true
			case "all":
				out.satisfyAny = false
			}
		case "allow", "deny":
			hasAccessRule = true
		}
	}
	if hasAccessRule {
		// In Nginx, allow/deny directives in a child block replace inherited allow/deny rules.
		sawPublicAllow := false
		sawDenyAll := false
		var allowedCIDRs []string
		restricted := false
		for _, d := range list {
			if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
				continue
			}
			arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
			switch strings.ToLower(d.Directive) {
			case "allow":
				if sawDenyAll {
					continue
				}
				if arg0 == "all" || isPublicCIDR(arg0) || isOverlyBroadCIDR(arg0) {
					sawPublicAllow = true
				} else if arg0 != "" {
					allowedCIDRs = append(allowedCIDRs, arg0)
				}
			case "deny":
				if arg0 == "all" {
					if !sawPublicAllow && !cidrListCoversInternet(allowedCIDRs) {
						restricted = true
					}
					sawDenyAll = true
				}
			}
		}
		out.denyAllRestricted = restricted
		// In Nginx ngx_http_access_module, any allow/deny rule list without a terminating
		// `deny all;` implicitly allows all unmatched client IPs (0.0.0.0/0).
		out.hasPublicAllow = !sawDenyAll || sawPublicAllow || cidrListCoversInternet(allowedCIDRs)
	}
	return out
}

func (s nginxAuthState) effectiveAuthBasic() bool {
	return s.authBasicOn && (!s.satisfyAny || !s.hasPublicAllow)
}

func (s nginxAuthState) effectiveAuthRequest() bool {
	return s.authRequestOn && (!s.satisfyAny || !s.hasPublicAllow)
}

func (s nginxAuthState) effectiveSSLVerifyClient(hasSSL bool) bool {
	return s.sslVerifyClientOn && hasSSL
}

func (s nginxAuthState) isProtected(hasSSL bool) bool {
	return s.effectiveAuthBasic() || s.effectiveAuthRequest() || s.effectiveSSLVerifyClient(hasSSL) || s.denyAllRestricted
}

func nginxServerHasStrictSSL(block crossplane.Directives, inheritedSSLOn bool) bool {
	sslOn := inheritedSSLOn
	sslListenCount := 0
	plainListenCount := 0
	for _, d := range block {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "ssl":
			switch strings.ToLower(strings.TrimSpace(d.Args[0])) {
			case "on":
				sslOn = true
			case "off":
				sslOn = false
			}
		case "listen":
			hasSSLParam := false
			for _, arg := range d.Args[1:] {
				if strings.EqualFold(strings.TrimSpace(arg), "ssl") {
					hasSSLParam = true
					break
				}
			}
			if hasSSLParam {
				sslListenCount++
			} else {
				plainListenCount++
			}
		}
	}
	if sslOn {
		return true
	}
	return sslListenCount > 0 && plainListenCount == 0
}

func nginxBlockHasServer(list crossplane.Directives) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "server":
			return true
		case "http":
			if nginxBlockHasServer(d.Block) {
				return true
			}
		}
	}
	return false
}

func nginxBlockHasChildLocDisabling(list crossplane.Directives, parentState nginxAuthState, kind string) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		name := strings.ToLower(d.Directive)
		childState := parentState.applyScope(d.Block)
		if name == "location" || name == "limit_except" {
			switch kind {
			case "auth_request":
				if !childState.effectiveAuthRequest() {
					return true
				}
			case "auth_basic":
				if !childState.effectiveAuthBasic() {
					return true
				}
			}
		}
		if nginxBlockHasChildLocDisabling(d.Block, childState, kind) {
			return true
		}
	}
	return false
}

func nginxBlockHasLimitExceptUnprotected(list crossplane.Directives, locState nginxAuthState, srvHasSSL bool) bool {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		name := strings.ToLower(d.Directive)
		if name == "location" {
			continue
		}
		if name == "limit_except" {
			leState := locState.applyScope(d.Block)
			if !leState.isProtected(srvHasSSL) {
				return true
			}
			continue
		}
		if nginxBlockHasLimitExceptUnprotected(d.Block, locState.applyScope(d.Block), srvHasSSL) {
			return true
		}
	}
	return false
}

func nextNginxAccessServerKey(block crossplane.Directives, seen map[string]int) string {
	var serverNames []string
	var listenAddr string
	for _, d := range block {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "server_name":
			if len(serverNames) == 0 {
				for _, a := range d.Args {
					if s := strings.ToLower(strings.TrimSpace(a)); s != "" {
						serverNames = append(serverNames, s)
					}
				}
			}
		case "listen":
			if listenAddr == "" {
				listenAddr = strings.ToLower(strings.TrimSpace(d.Args[0]))
			}
		}
	}
	var base string
	switch {
	case len(serverNames) > 0 && listenAddr != "":
		base = strings.Join(serverNames, ",") + "@" + listenAddr
	case len(serverNames) > 0:
		base = strings.Join(serverNames, ",")
	case listenAddr != "":
		base = "listen@" + listenAddr
	default:
		base = "server"
	}
	seen[base]++
	if base == "server" || seen[base] > 1 {
		return fmt.Sprintf("%s#%d", base, seen[base])
	}
	return base
}

func scanNginxAccessHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	seenServers := make(map[string]int)
	seenWeakVerify := make(map[string]int)
	seenSensitiveLoc := make(map[string]int)

	var walk func(list crossplane.Directives, inherited nginxAuthState, serverScope, locScope string, inServer, isServerBody, srvHasSSL bool, seenLocs map[string]int)
	walk = func(list crossplane.Directives, inherited nginxAuthState, serverScope, locScope string, inServer, isServerBody, srvHasSSL bool, seenLocs map[string]int) {
		scopeState := inherited.applyScope(list)
		controlScope := serverScope
		if locScope != "" {
			controlScope = serverScope + ":" + locScope
		}

		for _, d := range list {
			if d == nil || d.IsComment() || d.IsBlock() {
				continue
			}
			if strings.EqualFold(d.Directive, "ssl_verify_client") && len(d.Args) > 0 {
				val := strings.ToLower(strings.TrimSpace(d.Args[0]))
				if val == "off" || val == "optional_no_ca" {
					fp.Hardening.HasWeakAccessControl = true
					exempt, exemptNote := exempts.lookup(d.Line)
					verifyKey := controlScope + ":" + val
					seenWeakVerify[verifyKey]++
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-ssl-verify-client:%s:%s:%d", controlScope, val, seenWeakVerify[verifyKey])),
						RuleID:      policy.RuleHardeningAccess,
						File:        relPath,
						Line:        maxLine(d.Line, 1),
						Message:     fmt.Sprintf("Nginx sets `ssl_verify_client %s` (client certificate authentication disabled or unverified)", val),
						Remediation: "Set `ssl_verify_client on;` with a trusted `ssl_client_certificate` CA bundle for mTLS endpoints.",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			}
		}

		if parseOK {
			switch {
			case isServerBody && locScope == "":
				if scopeState.effectiveSSLVerifyClient(srvHasSSL) {
					fp.Hardening.AddAuthControl("nginx-verify-client:" + serverScope)
				}
				if scopeState.effectiveAuthRequest() && !nginxBlockHasChildLocDisabling(list, scopeState, "auth_request") {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + serverScope)
				}
				if scopeState.effectiveAuthBasic() && !nginxBlockHasChildLocDisabling(list, scopeState, "auth_basic") {
					fp.Hardening.AddAuthControl("nginx-auth-basic:" + serverScope)
				}
			case locScope != "":
				if scopeState.effectiveAuthRequest() && !nginxBlockHasChildLocDisabling(list, scopeState, "auth_request") {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + controlScope)
				}
				if scopeState.effectiveAuthBasic() && !nginxBlockHasChildLocDisabling(list, scopeState, "auth_basic") {
					fp.Hardening.AddAuthControl("nginx-auth-basic:" + controlScope)
				}
			case !inServer && !nginxBlockHasServer(list):
				if scopeState.effectiveSSLVerifyClient(scopeState.sslOn) {
					fp.Hardening.AddAuthControl("nginx-verify-client:" + controlScope)
				}
				if scopeState.effectiveAuthRequest() && !nginxBlockHasChildLocDisabling(list, scopeState, "auth_request") {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + controlScope)
				}
				if scopeState.effectiveAuthBasic() && !nginxBlockHasChildLocDisabling(list, scopeState, "auth_basic") {
					fp.Hardening.AddAuthControl("nginx-auth-basic:" + controlScope)
				}
			}
		}

		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			switch strings.ToLower(d.Directive) {
			case "http":
				walk(d.Block, scopeState, "http", "", false, false, false, nil)
			case "server":
				srvKey := nextNginxAccessServerKey(d.Block, seenServers)
				hasSSL := nginxServerHasStrictSSL(d.Block, scopeState.sslOn)
				walk(d.Block, scopeState, srvKey, "", true, true, hasSSL, make(map[string]int))
			case "location":
				locPath := extractNginxLocationPath(d.Args)
				locKey := locPath
				if seenLocs != nil {
					seenLocs[locPath]++
					if seenLocs[locPath] > 1 {
						locKey = fmt.Sprintf("%s#%d", locPath, seenLocs[locPath])
					}
				}
				locState := scopeState.applyScope(d.Block)
				if isSensitiveEndpointPath(locPath) {
					if locState.isProtected(srvHasSSL) && !nginxBlockHasLimitExceptUnprotected(d.Block, locState, srvHasSSL) {
						if parseOK {
							fp.Hardening.AddAuthControl(fmt.Sprintf("nginx-sensitive-loc:%s:%s", serverScope, locKey))
						}
					} else {
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := exempts.lookup(d.Line)
						locFPKey := serverScope + ":" + locPath
						seenSensitiveLoc[locFPKey]++
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-sensitive-loc:%s:%s:%d", serverScope, locPath, seenSensitiveLoc[locFPKey])),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        maxLine(d.Line, 1),
							Message:     fmt.Sprintf("Nginx sensitive location %q lacks identity authentication (`auth_request`, `auth_basic`, `ssl_verify_client on`, or `deny all`)", locPath),
							Remediation: "Protect sensitive locations with `auth_request`, `auth_basic` (without `auth_basic off;`), `ssl_verify_client on;`, or `allow <trusted-cidr>; deny all;`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					}
				}
				walk(d.Block, scopeState, serverScope, locKey, inServer, false, srvHasSSL, seenLocs)
			case "limit_except":
				// limit_except only applies to non-listed HTTP methods; weakening inside it is
				// already checked by nginxBlockHasChildLocDisabling / nginxBlockHasLimitExceptUnprotected,
				// and it must never grant location-wide auth credit.
			default:
				walk(d.Block, scopeState, serverScope, locScope, inServer, false, srvHasSSL, seenLocs)
			}
		}
	}
	walk(rootDirs, nginxAuthState{}, "global", "", false, false, false, nil)
}

func extractNginxLocationPath(args []string) string {
	switch len(args) {
	case 0:
		return ""
	case 1:
		return args[0]
	default:
		// First arg may be modifier: =, ~, ~*, ^~
		switch args[0] {
		case "=", "~", "~*", "^~":
			return args[1]
		default:
			return args[0]
		}
	}
}

// --- Envoy Pillar 4: DownstreamTlsContext mTLS & jwt_authn / ext_authz ---

func envoyAccessConsumeVisit(visits *int, budgetExceeded *bool) bool {
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	if visits != nil {
		*visits++
		if *visits > maxScannerYAMLNodeVisits {
			if budgetExceeded != nil {
				*budgetExceeded = true
			}
			return false
		}
	}
	return true
}

func yamlDocHasEnvoyAccessAST(root *yaml.Node) bool {
	if root == nil {
		return false
	}
	if root.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := resolveYAMLAlias(root.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "static_resources", "staticresources",
					"dynamic_resources", "dynamicresources",
					"admin", "listeners",
					"filter_chains", "filterchains",
					"default_filter_chain", "defaultfilterchain",
					"http_filters", "httpfilters",
					"downstream_tls_context", "downstreamtlscontext",
					"common_tls_context", "commontlscontext",
					"require_client_certificate", "requireclientcertificate":
					return true
				}
			}
		}
	}
	visited := make(map[*yaml.Node]bool)
	var walk func(n *yaml.Node, depth int) bool
	walk = func(n *yaml.Node, depth int) bool {
		n = resolveYAMLAlias(n)
		if n == nil || depth > maxHardeningYAMLDepth || visited[n] || len(visited) >= maxScannerYAMLNodeVisits {
			return false
		}
		visited[n] = true
		switch n.Kind {
		case yaml.DocumentNode, yaml.SequenceNode:
			for _, ch := range n.Content {
				if walk(ch, depth+1) {
					return true
				}
			}
		case yaml.MappingNode:
			if isEnvoyHCMNode(n) || findEnvoyRequireClientCert(n) != nil {
				return true
			}
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := resolveYAMLAlias(n.Content[i])
				v := resolveYAMLAlias(n.Content[i+1])
				if k != nil && k.Kind == yaml.ScalarNode {
					switch strings.ToLower(strings.TrimSpace(k.Value)) {
					case "static_resources", "staticresources",
						"dynamic_resources", "dynamicresources",
						"filter_chains", "filterchains",
						"default_filter_chain", "defaultfilterchain",
						"http_filters", "httpfilters",
						"downstream_tls_context", "downstreamtlscontext",
						"common_tls_context", "commontlscontext",
						"require_client_certificate", "requireclientcertificate":
						return true
					case "@type":
						if tv, ok := yamlPlainStringScalar(v); ok {
							tl := strings.ToLower(tv)
							if strings.Contains(tl, "envoy.extensions.") ||
								strings.Contains(tl, "envoy.config.") ||
								strings.Contains(tl, "httpconnectionmanager") ||
								strings.Contains(tl, "downstreamtlscontext") {
								return true
							}
						}
					}
				}
				if walk(v, depth+1) {
					return true
				}
			}
		default:
		}
		return false
	}
	return walk(root, 0)
}

func scanEnvoyAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	type docResult struct {
		findings []model.Finding
		controls []string
		hasWeak  bool
	}
	var results []docResult
	anyBudgetExceeded := false
	seenListeners := make(map[string]int)

	for docIdx, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if !yamlDocHasEnvoyAccessAST(root) {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		ctxIdx := 0
		authIdx := 0
		visits := 0
		budgetExceeded := false
		var docFP model.FilePosture
		walkEnvoyAccessNode(relPath, root, 0, active, nil, &ctxIdx, &authIdx, "", seenListeners, exempts, &docFP, isTest, allowPositive, &visits, &budgetExceeded)
		if budgetExceeded {
			anyBudgetExceeded = true
			lineNo := maxLine(root.Line, 1)
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, root.Line)
			results = append(results, docResult{
				hasWeak: true,
				findings: []model.Finding{{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-access:yaml-budget-exceeded:%d", docIdx)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Envoy configuration YAML document #%d exceeded the maximum node visit budget (%d) during access-control analysis (possible alias expansion bomb); failing closed", docIdx+1, maxScannerYAMLNodeVisits),
					Remediation: "Remove deeply nested or exponentially expanding YAML anchors/aliases so Envoy access-control configuration can be verified deterministically.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				}},
			})
			continue
		}
		results = append(results, docResult{
			findings: docFP.Findings,
			controls: docFP.Hardening.AuthControls,
			hasWeak:  docFP.Hardening.HasWeakAccessControl,
		})
	}

	for _, r := range results {
		fp.Findings = append(fp.Findings, r.findings...)
		if r.hasWeak {
			fp.Hardening.HasWeakAccessControl = true
		}
		if !anyBudgetExceeded {
			for _, ctrl := range r.controls {
				fp.Hardening.AddAuthControl(ctrl)
			}
		}
	}
}

func nextEnvoyAccessListenerKey(listenerNode *yaml.Node, idx int, seen map[string]int) string {
	var base string
	if listenerNode != nil && listenerNode.Kind == yaml.MappingNode {
		if name, ok := yamlPlainStringScalar(yamlMappingValue(listenerNode, "name")); ok && name != "" {
			base = name
		} else if addrNode := resolveYAMLAlias(yamlMappingValue(listenerNode, "address")); addrNode != nil && addrNode.Kind == yaml.MappingNode {
			sa := resolveYAMLAlias(yamlMappingValue(addrNode, "socket_address"))
			if sa == nil {
				sa = resolveYAMLAlias(yamlMappingValue(addrNode, "socketAddress"))
			}
			if sa != nil && sa.Kind == yaml.MappingNode {
				addr, okA := yamlPlainStringScalar(yamlMappingValue(sa, "address"))
				port, okP := yamlPlainIntScalar(yamlMappingValue(sa, "port_value"))
				if !okP {
					port, okP = yamlPlainIntScalar(yamlMappingValue(sa, "portValue"))
				}
				switch {
				case okA && addr != "" && okP:
					base = fmt.Sprintf("%s:%d", addr, port)
				case okP:
					base = fmt.Sprintf("port:%d", port)
				}
			}
		}
	}
	if base == "" {
		base = fmt.Sprintf("listener#%d", idx)
	}
	seen[base]++
	if seen[base] > 1 {
		return fmt.Sprintf("%s#%d", base, seen[base])
	}
	return base
}

func envoyHCMConfigNode(hcmNode *yaml.Node) *yaml.Node {
	if hcmNode == nil || hcmNode.Kind != yaml.MappingNode {
		return nil
	}
	// Never treat a listener, filter chain, or static_resources container as an HCM config.
	for _, containerKey := range []string{"listeners", "filter_chains", "filterChains", "default_filter_chain", "defaultFilterChain", "transport_socket", "transportSocket", "clusters"} {
		if yamlMappingValue(hcmNode, containerKey) != nil {
			return nil
		}
	}
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}
	if hf := yamlMappingValue(cfg, "http_filters"); hf != nil && hf.Kind == yaml.SequenceNode {
		return cfg
	}
	if hf := yamlMappingValue(cfg, "httpFilters"); hf != nil && hf.Kind == yaml.SequenceNode {
		return cfg
	}
	return nil
}

func envoyTrustChainIsAcceptUntrusted(v *yaml.Node) bool {
	v = resolveYAMLAlias(v)
	if v == nil {
		return false
	}
	if s, ok := yamlPlainStringScalar(v); ok {
		st := strings.TrimSpace(s)
		if strings.EqualFold(st, "ACCEPT_UNTRUSTED") || st == "1" {
			return true
		}
	}
	if iv, ok := yamlPlainIntScalar(v); ok && iv == 1 {
		return true
	}
	return false
}

func findEnvoyAcceptUntrustedInValidationCtx(vc *yaml.Node) *yaml.Node {
	vc = resolveYAMLAlias(vc)
	if vc == nil || vc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(vc.Content); i += 2 {
		k := resolveYAMLAlias(vc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "trust_chain_verification", "trustchainverification":
			if envoyTrustChainIsAcceptUntrusted(vc.Content[i+1]) {
				return resolveYAMLAlias(vc.Content[i+1])
			}
		}
	}
	return nil
}

func findEnvoyAcceptUntrustedInTLSContainer(container *yaml.Node) *yaml.Node {
	container = resolveYAMLAlias(container)
	if container == nil || container.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(container.Content); i += 2 {
		k := resolveYAMLAlias(container.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "validation_context", "validationcontext":
			if n := findEnvoyAcceptUntrustedInValidationCtx(container.Content[i+1]); n != nil {
				return n
			}
		case "combined_validation_context", "combinedvalidationcontext":
			cvc := resolveYAMLAlias(container.Content[i+1])
			if cvc != nil && cvc.Kind == yaml.MappingNode {
				for j := 0; j+1 < len(cvc.Content); j += 2 {
					ck := resolveYAMLAlias(cvc.Content[j])
					if ck == nil || ck.Kind != yaml.ScalarNode {
						continue
					}
					switch strings.ToLower(strings.TrimSpace(ck.Value)) {
					case "default_validation_context", "defaultvalidationcontext":
						if n := findEnvoyAcceptUntrustedInValidationCtx(cvc.Content[j+1]); n != nil {
							return n
						}
					}
				}
			}
		}
	}
	return nil
}

func findEnvoyAcceptUntrustedNode(tlsCtx *yaml.Node) *yaml.Node {
	tlsCtx = resolveYAMLAlias(tlsCtx)
	if tlsCtx == nil || tlsCtx.Kind != yaml.MappingNode {
		return nil
	}
	if n := findEnvoyAcceptUntrustedInTLSContainer(tlsCtx); n != nil {
		return n
	}
	for i := 0; i+1 < len(tlsCtx.Content); i += 2 {
		k := resolveYAMLAlias(tlsCtx.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "common_tls_context", "commontlscontext":
			if n := findEnvoyAcceptUntrustedInTLSContainer(tlsCtx.Content[i+1]); n != nil {
				return n
			}
		}
	}
	return nil
}

func walkEnvoyAccessNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, skipHCM *yaml.Node, ctxIdx, authIdx *int, listenerKey string, seenListeners map[string]int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, visits *int, budgetExceeded *bool) {
	if node == nil || !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyAccessNode(relPath, node.Alias, depth+1, active, skipHCM, ctxIdx, authIdx, listenerKey, seenListeners, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			walkEnvoyAccessNode(relPath, ch, depth+1, active, nil, ctxIdx, authIdx, listenerKey, seenListeners, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
		}
	case yaml.MappingNode:
		// Detect Envoy jwt_authn or ext_authz strictly inside HttpConnectionManager http_filters,
		// skipping only the immediate wrapper's own inner typed_config/config child so subsequent
		// listeners or filter chains aliasing a shared *hcm anchor are still evaluated.
		var skipChildHCM *yaml.Node
		if isEnvoyHCMNode(node) {
			if cfg := envoyHCMConfigNode(node); cfg != nil && node != skipHCM {
				inspectEnvoyHCMAccess(node, authIdx, listenerKey, fp, allowPositive, visits, budgetExceeded)
				if budgetExceeded != nil && *budgetExceeded {
					return
				}
				if cfg != node {
					skipChildHCM = cfg
				}
			}
		}

		// Inspect DownstreamTlsContext require_client_certificate & trust_chain_verification.
		if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
			*ctxIdx++
			if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
				if reqVal {
					if untrustedNode := findEnvoyAcceptUntrustedNode(node); untrustedNode != nil {
						fp.Hardening.HasWeakAccessControl = true
						lineNo := maxLine(untrustedNode.Line, node.Line)
						exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-mtls:%d:accept-untrusted", *ctxIdx)),
							RuleID:      policy.RuleHardeningAccess,
							File:        relPath,
							Line:        lineNo,
							Message:     fmt.Sprintf("Envoy DownstreamTlsContext #%d sets `trust_chain_verification: ACCEPT_UNTRUSTED` (accepts untrusted/self-signed client certificates)", *ctxIdx),
							Remediation: "Set `trust_chain_verification: VERIFY_TRUST_CHAIN` (or omit it to use the strict default) with a trusted CA in `validation_context`.",
							Severity:    model.SeverityError,
							Posture:     model.PostureQuantumVulnerable,
							Exempted:    exempt,
							ExemptNote:  exemptNote,
							IsTest:      isTest,
						})
					} else if allowPositive {
						key := listenerKey
						if key == "" {
							key = fmt.Sprintf("ctx#%d", *ctxIdx)
						}
						fp.Hardening.AddAuthControl("envoy-mtls:" + key)
					}
				} else {
					fp.Hardening.HasWeakAccessControl = true
					lineNo := maxLine(reqNode.Line, node.Line)
					exempt, exemptNote := lookupExemptionLines(exempts, lineNo, node.Line)
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("envoy-mtls:%d:false", *ctxIdx)),
						RuleID:      policy.RuleHardeningAccess,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("Envoy DownstreamTlsContext #%d sets `require_client_certificate: false` (mTLS disabled)", *ctxIdx),
						Remediation: "Set `require_client_certificate: true` with a trusted `validation_context` (or enforce `envoy.filters.http.jwt_authn` / `ext_authz`).",
						Severity:    model.SeverityError,
						Posture:     model.PostureQuantumVulnerable,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			}
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			k := resolveYAMLAlias(node.Content[i])
			rawV := node.Content[i+1]
			v := resolveYAMLAlias(rawV)
			if k != nil && k.Kind == yaml.ScalarNode && v != nil {
				kl := strings.ToLower(strings.TrimSpace(k.Value))
				if v.Kind == yaml.SequenceNode && (kl == "listeners" || kl == "filter_chains" || kl == "filterchains") {
					if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
						if active[rawV.Alias] {
							continue
						}
						active[rawV.Alias] = true
					}
					switch kl {
					case "listeners":
						for idx, elem := range v.Content {
							if budgetExceeded != nil && *budgetExceeded {
								if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
									delete(active, rawV.Alias)
								}
								return
							}
							lKey := nextEnvoyAccessListenerKey(resolveYAMLAlias(elem), idx, seenListeners)
							walkEnvoyAccessNode(relPath, elem, depth+1, active, nil, ctxIdx, authIdx, lKey, seenListeners, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
						}
					case "filter_chains", "filterchains":
						for idx, elem := range v.Content {
							if budgetExceeded != nil && *budgetExceeded {
								if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
									delete(active, rawV.Alias)
								}
								return
							}
							chainKey := listenerKey
							if idx > 0 {
								if chainKey != "" {
									chainKey = fmt.Sprintf("%s#fc%d", chainKey, idx)
								} else {
									chainKey = fmt.Sprintf("fc%d", idx)
								}
							}
							walkEnvoyAccessNode(relPath, elem, depth+1, active, nil, ctxIdx, authIdx, chainKey, seenListeners, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
						}
					}
					if rawV.Kind == yaml.AliasNode && rawV.Alias != nil {
						delete(active, rawV.Alias)
					}
					continue
				}
				if v.Kind == yaml.MappingNode && (kl == "default_filter_chain" || kl == "defaultfilterchain") {
					chainKey := "default"
					if listenerKey != "" {
						chainKey = listenerKey + "#default"
					}
					walkEnvoyAccessNode(relPath, rawV, depth+1, active, nil, ctxIdx, authIdx, chainKey, seenListeners, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
					continue
				}
			}
			var nextSkip *yaml.Node
			if skipChildHCM != nil && v == skipChildHCM && k != nil && k.Kind == yaml.ScalarNode {
				switch k.Value {
				case "typed_config", "typedConfig", "config":
					nextSkip = skipChildHCM
				}
			}
			walkEnvoyAccessNode(relPath, rawV, depth+1, active, nextSkip, ctxIdx, authIdx, listenerKey, seenListeners, exempts, fp, isTest, allowPositive, visits, budgetExceeded)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func isEnvoyAuthTerminalRouterFilter(f *yaml.Node) bool {
	if f == nil || f.Kind != yaml.MappingNode {
		return false
	}
	if dNode := yamlMappingValue(f, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); ok && b {
			return false
		}
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(f, "name")); ok {
		nl := strings.ToLower(strings.TrimSpace(name))
		if nl == "envoy.filters.http.router" || nl == "envoy.router" {
			return true
		}
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		tc := resolveYAMLAlias(yamlMappingValue(f, k))
		if tc == nil || tc.Kind != yaml.MappingNode {
			continue
		}
		cur := tc
		typeLower := ""
		for depth := 0; depth <= 8 && cur != nil && cur.Kind == yaml.MappingNode; depth++ {
			if typeLower == "" {
				if t, ok := yamlPlainStringScalar(yamlMappingValue(cur, "@type")); ok {
					typeLower = strings.ToLower(strings.TrimSpace(t))
				}
			}
			if typeLower == "" {
				break
			}
			if isEnvoyEdgeRouterType(typeLower) {
				return true
			}
			if !envoyIsTypedStructType(typeLower) {
				break
			}
			typeURL, _ := yamlPlainStringScalar(yamlMappingValue(cur, "type_url"))
			if strings.TrimSpace(typeURL) == "" {
				typeURL, _ = yamlPlainStringScalar(yamlMappingValue(cur, "typeUrl"))
			}
			typeLower = strings.ToLower(strings.TrimSpace(typeURL))
			if typeLower == "" {
				break
			}
			if isEnvoyEdgeRouterType(typeLower) {
				return true
			}
			cur = resolveYAMLAlias(yamlMappingValue(cur, "value"))
		}
	}
	return false
}

func envoyAuthFilterTypedConfig(m *yaml.Node) (*yaml.Node, string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, ""
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		node := resolveYAMLAlias(yamlMappingValue(m, k))
		if node == nil || node.Kind != yaml.MappingNode {
			continue
		}
		cur := node
		typeLower := ""
		if t, ok := yamlPlainStringScalar(yamlMappingValue(cur, "@type")); ok {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
		for depth := 0; depth <= 8 && cur != nil && cur.Kind == yaml.MappingNode && envoyIsTypedStructType(typeLower); depth++ {
			tu, _ := yamlPlainStringScalar(yamlMappingValue(cur, "type_url"))
			if strings.TrimSpace(tu) == "" {
				tu, _ = yamlPlainStringScalar(yamlMappingValue(cur, "typeUrl"))
			}
			typeLower = strings.ToLower(strings.TrimSpace(tu))
			if typeLower == "" {
				return nil, ""
			}
			cur = resolveYAMLAlias(yamlMappingValue(cur, "value"))
		}
		if envoyIsTypedStructType(typeLower) {
			return nil, ""
		}
		return cur, typeLower
	}
	return nil, ""
}

func inspectEnvoyHCMAccess(hcmNode *yaml.Node, authIdx *int, listenerKey string, fp *model.FilePosture, allowPositive bool, visits *int, budgetExceeded *bool) {
	if !allowPositive || hcmNode == nil || (budgetExceeded != nil && *budgetExceeded) {
		return
	}
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}

	httpFilters := yamlMappingValue(cfg, "http_filters")
	if httpFilters == nil {
		httpFilters = yamlMappingValue(cfg, "httpFilters")
	}
	if httpFilters == nil || httpFilters.Kind != yaml.SequenceNode {
		return
	}
	for _, elem := range httpFilters.Content {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return
		}
		f := resolveYAMLAlias(elem)
		if f == nil || f.Kind != yaml.MappingNode {
			continue
		}
		if isEnvoyAuthTerminalRouterFilter(f) {
			break
		}
		authKind := envoyAuthFilterKindWithBudget(f, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return
		}
		if authKind == "" {
			continue
		}
		filterName, _ := yamlRawStringScalar(yamlMappingValue(f, "name"))
		if !envoyHCMAuthFilterEffectiveForNodeWithBudget(cfg, f, filterName, authKind, visits, budgetExceeded) {
			if budgetExceeded != nil && *budgetExceeded {
				return
			}
			continue
		}
		*authIdx++
		key := listenerKey
		if key == "" {
			key = fmt.Sprintf("filter#%d", *authIdx)
		}
		fp.Hardening.AddAuthControl(fmt.Sprintf("envoy-%s:%s", authKind, key))
	}
}

type envoyAuthOverrideEffect int

const (
	envoyAuthOverrideNeutral envoyAuthOverrideEffect = iota
	envoyAuthOverrideWeakens
	envoyAuthOverrideEnforces
)

type envoyAuthRouteState struct {
	weakened   bool
	hasReqName bool
}

func envoyClusterWeightIsZero(cl *yaml.Node) bool {
	if cl == nil || cl.Kind != yaml.MappingNode {
		return false
	}
	wNode := resolveYAMLAlias(yamlMappingValue(cl, "weight"))
	if wNode == nil {
		return false
	}
	if w, ok := yamlPlainIntScalar(wNode); ok {
		return w == 0
	}
	if wNode.Kind == yaml.MappingNode {
		if w, ok := yamlPlainIntScalar(yamlMappingValue(wNode, "value")); ok {
			return w == 0
		}
	}
	return false
}

func envoyHCMAuthFilterEffectiveForNodeWithBudget(cfg, filterNode *yaml.Node, filterName, authKind string, visits *int, budgetExceeded *bool) bool {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		return false
	}
	if cfg == nil || cfg.Kind != yaml.MappingNode {
		return true
	}

	needsPerRouteReq := false
	var enforcingReqMap map[string]bool
	if authKind == "jwt" {
		tc, _ := envoyAuthFilterTypedConfig(filterNode)
		info := analyzeEnvoyJWTConfig(tc, visits, budgetExceeded)
		if (budgetExceeded != nil && *budgetExceeded) || !info.valid {
			return false
		}
		enforcingReqMap = info.enforcingReqMap
		if !info.hasCatchAllRule {
			if len(enforcingReqMap) == 0 {
				return false
			}
			needsPerRouteReq = true
		}
	}

	applyPFC := func(parent envoyAuthRouteState, pfc *yaml.Node) (envoyAuthRouteState, bool) {
		if pfc == nil {
			return parent, true
		}
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return envoyAuthRouteState{weakened: true}, false
		}
		if yamlNodeHasDuplicateKeys(pfc) {
			return envoyAuthRouteState{weakened: true}, false
		}
		entries := lookupEnvoyAuthPerFilterEntries(pfc, filterName, authKind, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return envoyAuthRouteState{weakened: true}, false
		}
		if len(entries) == 0 {
			return parent, true
		}
		if len(entries) > 1 {
			return envoyAuthRouteState{weakened: true}, false
		}
		entry := entries[0]
		eff := evalEnvoyAuthPerFilterEntry(entry.node, "", authKind, enforcingReqMap, 0, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return envoyAuthRouteState{weakened: true}, false
		}
		switch eff {
		case envoyAuthOverrideWeakens:
			return envoyAuthRouteState{weakened: true, hasReqName: false}, true
		case envoyAuthOverrideEnforces:
			if !entry.exactKeyMatch {
				// Mismatched typed_per_filter_config keys never apply to this filter in Envoy,
				// so they MUST NOT clear a parent disabled:true or satisfy a JWT requirement_name.
				return parent, true
			}
			return envoyAuthRouteState{weakened: false, hasReqName: authKind == "jwt"}, true
		default:
			if !entry.exactKeyMatch {
				return parent, true
			}
			// Never let an empty/neutral per-route config clear a parent disable, and clear
			// any inherited requirement_name since child per-filter config replaces parent.
			return envoyAuthRouteState{weakened: parent.weakened, hasReqName: false}, true
		}
	}

	stateEnforces := func(st envoyAuthRouteState) bool {
		if st.weakened {
			return false
		}
		if needsPerRouteReq && !st.hasReqName {
			return false
		}
		return true
	}

	rc := resolveYAMLAlias(yamlMappingValue(cfg, "route_config"))
	if rc == nil {
		rc = resolveYAMLAlias(yamlMappingValue(cfg, "routeConfig"))
	}
	if rc == nil || rc.Kind != yaml.MappingNode {
		return !needsPerRouteReq
	}
	rcPFC, rcInvalid := envoyTypedPerFilterConfigStrict(rc)
	if rcInvalid {
		return false
	}
	rcState, ok := applyPFC(envoyAuthRouteState{}, rcPFC)
	if !ok {
		return false
	}

	vhosts := resolveYAMLAlias(yamlMappingValue(rc, "virtual_hosts"))
	if vhosts == nil {
		vhosts = resolveYAMLAlias(yamlMappingValue(rc, "virtualHosts"))
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode || len(vhosts.Content) == 0 {
		if needsPerRouteReq {
			return false
		}
		return stateEnforces(rcState)
	}

	for _, vhElem := range vhosts.Content {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return false
		}
		vh := resolveYAMLAlias(vhElem)
		if vh == nil || vh.Kind != yaml.MappingNode {
			if needsPerRouteReq {
				return false
			}
			continue
		}
		vhPFC, vhInvalid := envoyTypedPerFilterConfigStrict(vh)
		if vhInvalid {
			return false
		}
		vhState, ok := applyPFC(rcState, vhPFC)
		if !ok {
			return false
		}
		routes := resolveYAMLAlias(yamlMappingValue(vh, "routes"))
		if routes == nil || routes.Kind != yaml.SequenceNode || len(routes.Content) == 0 {
			if !stateEnforces(vhState) {
				return false
			}
			continue
		}
		for _, rElem := range routes.Content {
			if !envoyAccessConsumeVisit(visits, budgetExceeded) {
				return false
			}
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				if needsPerRouteReq {
					return false
				}
				continue
			}
			rPFC, rInvalid := envoyTypedPerFilterConfigStrict(r)
			if rInvalid {
				return false
			}
			rState, ok := applyPFC(vhState, rPFC)
			if !ok {
				return false
			}

			// Inspect route.weighted_clusters.clusters[].typed_per_filter_config when present.
			checkedWeightedClusters := false
			if routeAction := resolveYAMLAlias(yamlMappingValue(r, "route")); routeAction != nil && routeAction.Kind == yaml.MappingNode {
				wc := resolveYAMLAlias(yamlMappingValue(routeAction, "weighted_clusters"))
				if wc == nil {
					wc = resolveYAMLAlias(yamlMappingValue(routeAction, "weightedClusters"))
				}
				if wc != nil && wc.Kind == yaml.MappingNode {
					clusters := resolveYAMLAlias(yamlMappingValue(wc, "clusters"))
					if clusters != nil && clusters.Kind == yaml.SequenceNode && len(clusters.Content) > 0 {
						activeClusterCount := 0
						for _, clElem := range clusters.Content {
							if !envoyAccessConsumeVisit(visits, budgetExceeded) {
								return false
							}
							cl := resolveYAMLAlias(clElem)
							if cl == nil || cl.Kind != yaml.MappingNode {
								return false
							}
							if envoyClusterWeightIsZero(cl) {
								continue
							}
							activeClusterCount++
							clPFC, clInvalid := envoyTypedPerFilterConfigStrict(cl)
							if clInvalid {
								return false
							}
							clState, ok := applyPFC(rState, clPFC)
							if !ok || !stateEnforces(clState) {
								return false
							}
						}
						if activeClusterCount > 0 {
							checkedWeightedClusters = true
						}
					}
				}
			}

			if !checkedWeightedClusters && !stateEnforces(rState) {
				return false
			}
		}
	}
	return true
}

func envoyAuthPerFilterValueMatchesKind(v *yaml.Node, effectiveType, authKind string, depth int, visits *int, budgetExceeded *bool) bool {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return false
	}
	v = resolveYAMLAlias(v)
	if v == nil || v.Kind != yaml.MappingNode {
		return false
	}
	checkType := func(s string) bool {
		sl := strings.ToLower(strings.TrimSpace(s))
		if authKind == "jwt" && strings.Contains(sl, "jwt_authn") {
			return true
		}
		if authKind == "ext-authz" && strings.Contains(sl, "ext_authz") {
			return true
		}
		return false
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(v, "@type")); ok {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if checkType(typeLower) {
		return true
	}
	if envoyIsTypedStructType(typeLower) {
		tu, _ := yamlPlainStringScalar(yamlMappingValue(v, "type_url"))
		if strings.TrimSpace(tu) == "" {
			tu, _ = yamlPlainStringScalar(yamlMappingValue(v, "typeUrl"))
		}
		tuLower := strings.ToLower(strings.TrimSpace(tu))
		if checkType(tuLower) {
			return true
		}
		if tuLower != "" {
			if inner := resolveYAMLAlias(yamlMappingValue(v, "value")); inner != nil {
				if envoyAuthPerFilterValueMatchesKind(inner, tuLower, authKind, depth+1, visits, budgetExceeded) {
					return true
				}
			}
		}
		return false
	}
	if envoyIsFilterConfigType(typeLower) {
		if cfgNode := yamlMappingValue(v, "config"); cfgNode != nil {
			return envoyAuthPerFilterValueMatchesKind(cfgNode, "", authKind, depth+1, visits, budgetExceeded)
		}
	}
	return false
}

type envoyAuthPerFilterEntry struct {
	node          *yaml.Node
	exactKeyMatch bool
}

func yamlRawStringScalar(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if node.Tag != "" && node.Tag != "!!str" {
		return "", false
	}
	return node.Value, true
}

func lookupEnvoyAuthPerFilterEntries(pfc *yaml.Node, filterName, authKind string, visits *int, budgetExceeded *bool) []envoyAuthPerFilterEntry {
	if pfc == nil || pfc.Kind != yaml.MappingNode {
		return nil
	}
	filterNameLower := strings.ToLower(strings.TrimSpace(filterName))
	var out []envoyAuthPerFilterEntry
	for i := 0; i+1 < len(pfc.Content); i += 2 {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return nil
		}
		k := resolveYAMLAlias(pfc.Content[i])
		v := resolveYAMLAlias(pfc.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		rawKey := k.Value
		isStrKey := k.Tag == "" || k.Tag == "!!str"
		kl := strings.ToLower(strings.TrimSpace(rawKey))
		exactMatch := isStrKey && filterName != "" && rawKey == filterName
		matched := exactMatch ||
			(filterNameLower != "" && kl == filterNameLower) ||
			(authKind == "jwt" && strings.Contains(kl, "jwt_authn")) ||
			(authKind == "ext-authz" && strings.Contains(kl, "ext_authz")) ||
			envoyAuthPerFilterValueMatchesKind(v, "", authKind, 0, visits, budgetExceeded)
		if budgetExceeded != nil && *budgetExceeded {
			return nil
		}
		if matched {
			out = append(out, envoyAuthPerFilterEntry{
				node:          v,
				exactKeyMatch: exactMatch,
			})
		}
	}
	return out
}

func envoyAuthPerFilterTypeMatchesKind(typeLower, authKind string) bool {
	msgType := strings.TrimPrefix(typeLower, "type.googleapis.com/")
	matchPrefixSuffix := func(prefixes, suffixes []string) bool {
		for _, p := range prefixes {
			rest, ok := strings.CutPrefix(msgType, p)
			if !ok {
				continue
			}
			for _, suf := range suffixes {
				if ver, okS := strings.CutSuffix(rest, suf); okS && envoyIsKnownAPIVersion(ver) {
					return true
				}
			}
		}
		return false
	}
	switch authKind {
	case "jwt":
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.jwt_authn.", "envoy.config.filter.http.jwt_authn."},
			[]string{".perrouteconfig"},
		)
	case "ext-authz":
		return matchPrefixSuffix(
			[]string{"envoy.extensions.filters.http.ext_authz.", "envoy.config.filter.http.ext_authz."},
			[]string{".extauthzperroute"},
		)
	default:
		return false
	}
}

func evalEnvoyAuthPerFilterEntry(entry *yaml.Node, effectiveType, authKind string, enforcingReqMap map[string]bool, depth int, visits *int, budgetExceeded *bool) envoyAuthOverrideEffect {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return envoyAuthOverrideWeakens
	}
	entry = resolveYAMLAlias(entry)
	if entry == nil || entry.Kind != yaml.MappingNode || len(entry.Content) == 0 {
		return envoyAuthOverrideWeakens
	}
	if yamlNodeHasDuplicateKeys(entry) {
		return envoyAuthOverrideWeakens
	}
	typeLower := strings.ToLower(strings.TrimSpace(effectiveType))
	if typeLower == "" {
		if t, ok := yamlPlainStringScalar(yamlMappingValue(entry, "@type")); ok && strings.TrimSpace(t) != "" {
			typeLower = strings.ToLower(strings.TrimSpace(t))
		}
	}
	if typeLower == "" {
		return envoyAuthOverrideWeakens
	}
	if envoyIsTypedStructType(typeLower) {
		typeURL, _ := yamlPlainStringScalar(yamlMappingValue(entry, "type_url"))
		if strings.TrimSpace(typeURL) == "" {
			typeURL, _ = yamlPlainStringScalar(yamlMappingValue(entry, "typeUrl"))
		}
		if strings.TrimSpace(typeURL) == "" {
			return envoyAuthOverrideWeakens
		}
		inner := resolveYAMLAlias(yamlMappingValue(entry, "value"))
		if inner == nil || inner.Kind != yaml.MappingNode || len(inner.Content) == 0 {
			return envoyAuthOverrideWeakens
		}
		return evalEnvoyAuthPerFilterEntry(inner, typeURL, authKind, enforcingReqMap, depth+1, visits, budgetExceeded)
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); !ok || b {
			return envoyAuthOverrideWeakens
		}
	}
	switch authKind {
	case "jwt":
		if envoyNodeHasJWTAllowMissing(entry, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return envoyAuthOverrideWeakens
		}
	case "ext-authz":
		if envoyNodeHasFailureModeAllow(entry, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return envoyAuthOverrideWeakens
		}
	}
	if envoyIsFilterConfigType(typeLower) {
		for _, optKey := range []string{"is_optional", "isOptional"} {
			if optNode := yamlMappingValue(entry, optKey); optNode != nil {
				if b, ok := extractEnvoyBoolValue(optNode); !ok || b {
					return envoyAuthOverrideWeakens
				}
			}
		}
		inner := resolveYAMLAlias(yamlMappingValue(entry, "config"))
		if inner == nil || inner.Kind != yaml.MappingNode || len(inner.Content) == 0 {
			return envoyAuthOverrideWeakens
		}
		return evalEnvoyAuthPerFilterEntry(inner, "", authKind, enforcingReqMap, depth+1, visits, budgetExceeded)
	}

	switch authKind {
	case "jwt":
		if !envoyAuthPerFilterTypeMatchesKind(typeLower, authKind) {
			return envoyAuthOverrideWeakens
		}
		for _, rnKey := range []string{"requirement_name", "requirementName"} {
			if rnNode := yamlMappingValue(entry, rnKey); rnNode != nil {
				if rn, ok := yamlPlainStringScalar(rnNode); ok && enforcingReqMap[strings.TrimSpace(rn)] {
					return envoyAuthOverrideEnforces
				}
				return envoyAuthOverrideWeakens
			}
		}
		// Empty PerRouteConfig: {} or disabled: false without requirement_name never enforces or clears a parent disable.
		return envoyAuthOverrideWeakens
	case "ext-authz":
		if !envoyAuthPerFilterTypeMatchesKind(typeLower, authKind) {
			return envoyAuthOverrideWeakens
		}
		for _, csKey := range []string{"check_settings", "checkSettings"} {
			if cs := resolveYAMLAlias(yamlMappingValue(entry, csKey)); cs != nil && cs.Kind == yaml.MappingNode {
				return envoyAuthOverrideEnforces
			}
		}
		// Empty ExtAuthzPerRoute: {} or disabled: false without check_settings never clears a parent disable.
		return envoyAuthOverrideWeakens
	default:
		return envoyAuthOverrideNeutral
	}
}

func envoyNodeHasJWTAllowMissing(node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if node == nil {
		return false
	}
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return envoyNodeHasJWTAllowMissing(node.Alias, active, depth+1, visits, budgetExceeded)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasJWTAllowMissing(ch, active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "allow_missing", "allowmissing", "allow_missing_or_failed", "allowmissingorfailed":
					if b, ok := extractEnvoyBoolValue(v); ok && !b {
						continue
					}
					return true
				}
			}
			if envoyNodeHasJWTAllowMissing(node.Content[i+1], active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func envoyNodeHasFailureModeAllow(node *yaml.Node, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if node == nil {
		return false
	}
	if !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return envoyNodeHasFailureModeAllow(node.Alias, active, depth+1, visits, budgetExceeded)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasFailureModeAllow(ch, active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "failure_mode_allow", "failuremodeallow":
					if b, ok := extractEnvoyBoolValue(v); ok && b {
						return true
					}
				}
			}
			if envoyNodeHasFailureModeAllow(node.Content[i+1], active, depth+1, visits, budgetExceeded) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func findEnvoyRequireClientCert(m *yaml.Node) *yaml.Node {
	if req := yamlMappingValue(m, "require_client_certificate"); req != nil {
		return req
	}
	return yamlMappingValue(m, "requireClientCertificate")
}

func extractEnvoyBoolValue(node *yaml.Node) (bool, bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return false, false
	}
	if b, ok := yamlPlainBoolScalar(node); ok {
		return b, true
	}
	if node.Kind == yaml.MappingNode {
		return yamlPlainBoolScalar(yamlMappingValue(node, "value"))
	}
	return false, false
}

func envoyAuthFilterKindWithBudget(m *yaml.Node, visits *int, budgetExceeded *bool) string {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		return ""
	}
	if m == nil || m.Kind != yaml.MappingNode {
		return ""
	}
	if disabledNode := yamlMappingValue(m, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return ""
		}
	}
	tc, typeLower := envoyAuthFilterTypedConfig(m)
	// Require an explicit typed_config.@type matching Envoy's jwt_authn or ext_authz HTTP filter
	// (never match arbitrary names such as clusters or virtual hosts, and never per-route configs).
	if tc == nil || tc.Kind != yaml.MappingNode || typeLower == "" {
		return ""
	}
	if strings.Contains(typeLower, "perroute") || strings.Contains(typeLower, "per_route") {
		return ""
	}
	if disabledNode := yamlMappingValue(tc, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return ""
		}
	}
	switch {
	case strings.Contains(typeLower, "envoy.extensions.filters.http.jwt_authn") ||
		strings.Contains(typeLower, "envoy.config.filter.http.jwt_authn"):
		if envoyNodeHasJWTAllowMissing(tc, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return ""
		}
		if !envoyJWTConfigIsEnforcing(tc, visits, budgetExceeded) {
			return ""
		}
		return "jwt"
	case strings.Contains(typeLower, "envoy.extensions.filters.http.ext_authz") ||
		strings.Contains(typeLower, "envoy.config.filter.http.ext_authz"):
		if envoyNodeHasFailureModeAllow(tc, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
			return ""
		}
		if !envoyExtAuthzConfigIsEnforcing(tc) {
			return ""
		}
		return "ext-authz"
	default:
		return ""
	}
}

func envoyJWTRequirementIsEnforcing(req *yaml.Node, providers map[string]bool, active map[*yaml.Node]bool, depth int, visits *int, budgetExceeded *bool) bool {
	if req == nil || !envoyAccessConsumeVisit(visits, budgetExceeded) || depth > maxHardeningYAMLDepth {
		return false
	}
	if req.Kind == yaml.AliasNode && req.Alias != nil {
		if active[req.Alias] {
			return false
		}
		active[req.Alias] = true
		defer delete(active, req.Alias)
		return envoyJWTRequirementIsEnforcing(req.Alias, providers, active, depth+1, visits, budgetExceeded)
	}
	if req.Kind != yaml.MappingNode || len(req.Content) < 2 {
		return false
	}
	for _, allowKey := range []string{"allow_missing", "allowMissing", "allow_missing_or_failed", "allowMissingOrFailed"} {
		if v := yamlMappingValue(req, allowKey); v != nil {
			if b, ok := extractEnvoyBoolValue(v); !ok || b {
				return false
			}
		}
	}
	for _, pKey := range []string{"provider_name", "providerName"} {
		if pn, ok := yamlPlainStringScalar(yamlMappingValue(req, pKey)); ok && pn != "" {
			return providers[pn]
		}
	}
	for _, paKey := range []string{"provider_and_audiences", "providerAndAudiences"} {
		if pa := resolveYAMLAlias(yamlMappingValue(req, paKey)); pa != nil && pa.Kind == yaml.MappingNode {
			for _, pKey := range []string{"provider_name", "providerName"} {
				if pn, ok := yamlPlainStringScalar(yamlMappingValue(pa, pKey)); ok && pn != "" {
					return providers[pn]
				}
			}
		}
	}
	for _, anyKey := range []string{"requires_any", "requiresAny"} {
		if ra := resolveYAMLAlias(yamlMappingValue(req, anyKey)); ra != nil && ra.Kind == yaml.MappingNode {
			reqs := resolveYAMLAlias(yamlMappingValue(ra, "requirements"))
			if reqs == nil || reqs.Kind != yaml.SequenceNode || len(reqs.Content) == 0 {
				return false
			}
			for _, sub := range reqs.Content {
				if !envoyJWTRequirementIsEnforcing(sub, providers, active, depth+1, visits, budgetExceeded) {
					return false
				}
			}
			return true
		}
	}
	for _, allKey := range []string{"requires_all", "requiresAll"} {
		if ra := resolveYAMLAlias(yamlMappingValue(req, allKey)); ra != nil && ra.Kind == yaml.MappingNode {
			reqs := resolveYAMLAlias(yamlMappingValue(ra, "requirements"))
			if reqs == nil || reqs.Kind != yaml.SequenceNode || len(reqs.Content) == 0 {
				return false
			}
			hasOne := false
			for _, sub := range reqs.Content {
				if budgetExceeded != nil && *budgetExceeded {
					return false
				}
				if envoyJWTRequirementIsEnforcing(sub, providers, active, depth+1, visits, budgetExceeded) {
					hasOne = true
				}
			}
			return hasOne && (budgetExceeded == nil || !*budgetExceeded)
		}
	}
	return false
}

func envoyHasOuterBalancedParens(s string) bool {
	if len(s) < 2 || s[0] != '(' || s[len(s)-1] != ')' {
		return false
	}
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i != len(s)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

func envoySafeRegexIsCatchAll(pattern string) bool {
	p := strings.TrimSuffix(strings.TrimPrefix(pattern, "^"), "$")
	for envoyHasOuterBalancedParens(p) {
		if strings.HasPrefix(p, "(?:") {
			p = p[3 : len(p)-1]
		} else {
			p = p[1 : len(p)-1]
		}
	}
	switch p {
	case ".*", ".*?", ".+", ".+?", "/.*", "/.*?", "/.+", "/.+?", `[\s\S]*`, `[\s\S]+`:
		return true
	default:
		return false
	}
}

func envoyJWTRuleMatchIsCatchAll(rule *yaml.Node) bool {
	m := resolveYAMLAlias(yamlMappingValue(rule, "match"))
	if m == nil || m.Kind != yaml.MappingNode || len(m.Content) < 2 || yamlNodeHasDuplicateKeys(m) {
		return false
	}
	hasCatchAllPath := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode := resolveYAMLAlias(m.Content[i])
		vNode := resolveYAMLAlias(m.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(kNode.Value)) {
		case "prefix":
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || (p != "/" && p != "") {
				return false
			}
			hasCatchAllPath = true
		case "safe_regex", "saferegex":
			if vNode == nil || vNode.Kind != yaml.MappingNode {
				return false
			}
			rx, ok := yamlPlainStringScalar(yamlMappingValue(vNode, "regex"))
			if !ok || !envoySafeRegexIsCatchAll(rx) {
				return false
			}
			hasCatchAllPath = true
		case "case_sensitive", "casesensitive":
			// case_sensitive does not restrict catch-all matchers ("/", "", ".*").
		case "headers", "query_parameters", "queryparameters", "dynamic_metadata", "dynamicmetadata":
			if vNode != nil && (vNode.Kind != yaml.ScalarNode || vNode.Tag != "!!null") {
				if vNode.Kind != yaml.SequenceNode || len(vNode.Content) > 0 {
					return false
				}
			}
		default:
			return false
		}
	}
	return hasCatchAllPath
}

var envoyJWTSensitivePaths = []string{"/admin", "/internal", "/metrics", "/debug", "/api", "/auth"}

func envoyJWTPathIsSensitive(raw string) bool {
	if isSensitiveEndpointPath(raw) {
		return true
	}
	pl := strings.ToLower(strings.TrimSpace(raw))
	for _, sp := range envoyJWTSensitivePaths {
		if pl == sp || strings.HasPrefix(pl, sp+"/") {
			return true
		}
	}
	return false
}

func envoyJWTPrefixMayMatchSensitive(raw string, pathSeparated bool) bool {
	pl := strings.ToLower(strings.TrimSpace(raw))
	if pl == "" || pl == "/" {
		return true
	}
	if envoyJWTPathIsSensitive(pl) {
		return true
	}
	for _, sp := range envoyJWTSensitivePaths {
		if !pathSeparated {
			if strings.HasPrefix(sp, pl) {
				return true
			}
		} else if pl == sp || strings.HasPrefix(sp, pl+"/") {
			return true
		}
	}
	return false
}

func envoyJWTRuleMatchTargetsSensitivePath(rule *yaml.Node) bool {
	m := resolveYAMLAlias(yamlMappingValue(rule, "match"))
	if m == nil || m.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(m) {
		return true
	}
	hasKnownPathMatcher := false
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode := resolveYAMLAlias(m.Content[i])
		vNode := resolveYAMLAlias(m.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(kNode.Value)) {
		case "safe_regex", "saferegex", "path_match_policy", "pathmatchpolicy", "connect_matcher", "connectmatcher":
			// Any preceding non-enforcing rule using regex or custom path matchers may bypass sensitive routes.
			return true
		case "prefix":
			hasKnownPathMatcher = true
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || envoyJWTPrefixMayMatchSensitive(p, false) {
				return true
			}
		case "path_separated_prefix", "pathseparatedprefix":
			hasKnownPathMatcher = true
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || envoyJWTPrefixMayMatchSensitive(p, true) {
				return true
			}
		case "path":
			hasKnownPathMatcher = true
			p, ok := yamlPlainStringScalar(vNode)
			if !ok || envoyJWTPathIsSensitive(p) {
				return true
			}
		case "case_sensitive", "casesensitive", "headers", "query_parameters", "queryparameters", "dynamic_metadata", "dynamicmetadata", "runtime_fraction", "runtimefraction":
			// Non-path predicates do not neutralize a root or sensitive-path bypass.
		default:
			// Unknown matcher on a preceding non-enforcing rule: fail closed.
			return true
		}
	}
	return !hasKnownPathMatcher
}

type envoyJWTConfigInfo struct {
	valid           bool
	hasCatchAllRule bool
	enforcingReqMap map[string]bool
}

func analyzeEnvoyJWTConfig(tc *yaml.Node, visits *int, budgetExceeded *bool) envoyJWTConfigInfo {
	if !envoyAccessConsumeVisit(visits, budgetExceeded) {
		return envoyJWTConfigInfo{}
	}
	if tc == nil || tc.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(tc) {
		return envoyJWTConfigInfo{}
	}
	providersNode := resolveYAMLAlias(yamlMappingValue(tc, "providers"))
	if providersNode == nil || providersNode.Kind != yaml.MappingNode || len(providersNode.Content) < 2 || yamlNodeHasDuplicateKeys(providersNode) {
		return envoyJWTConfigInfo{}
	}
	providers := make(map[string]bool, len(providersNode.Content)/2)
	for i := 0; i+1 < len(providersNode.Content); i += 2 {
		if !envoyAccessConsumeVisit(visits, budgetExceeded) {
			return envoyJWTConfigInfo{}
		}
		kNode := resolveYAMLAlias(providersNode.Content[i])
		vNode := resolveYAMLAlias(providersNode.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil || vNode.Kind != yaml.MappingNode || len(vNode.Content) < 2 {
			continue
		}
		if name := strings.TrimSpace(kNode.Value); name != "" {
			providers[name] = true
		}
	}
	if len(providers) == 0 {
		return envoyJWTConfigInfo{}
	}

	enforcingReqMap := make(map[string]bool)
	reqMapNode := resolveYAMLAlias(yamlMappingValue(tc, "requirement_map"))
	if reqMapNode == nil {
		reqMapNode = resolveYAMLAlias(yamlMappingValue(tc, "requirementMap"))
	}
	if reqMapNode != nil && reqMapNode.Kind == yaml.MappingNode && !yamlNodeHasDuplicateKeys(reqMapNode) {
		for i := 0; i+1 < len(reqMapNode.Content); i += 2 {
			if !envoyAccessConsumeVisit(visits, budgetExceeded) {
				return envoyJWTConfigInfo{}
			}
			kNode := resolveYAMLAlias(reqMapNode.Content[i])
			vNode := resolveYAMLAlias(reqMapNode.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode {
				continue
			}
			rName := strings.TrimSpace(kNode.Value)
			if rName != "" && envoyJWTRequirementIsEnforcing(vNode, providers, make(map[*yaml.Node]bool), 0, visits, budgetExceeded) {
				enforcingReqMap[rName] = true
			}
			if budgetExceeded != nil && *budgetExceeded {
				return envoyJWTConfigInfo{}
			}
		}
	}

	hasCatchAllRule := false
	rulesNode := resolveYAMLAlias(yamlMappingValue(tc, "rules"))
	if rulesNode != nil && rulesNode.Kind == yaml.SequenceNode && len(rulesNode.Content) > 0 {
		sensitiveBypassed := false
		for _, elem := range rulesNode.Content {
			if !envoyAccessConsumeVisit(visits, budgetExceeded) {
				return envoyJWTConfigInfo{}
			}
			rule := resolveYAMLAlias(elem)
			if rule == nil || rule.Kind != yaml.MappingNode {
				continue
			}
			ruleEnforces := false
			if req := yamlMappingValue(rule, "requires"); req != nil {
				ruleEnforces = envoyJWTRequirementIsEnforcing(req, providers, make(map[*yaml.Node]bool), 0, visits, budgetExceeded)
				if budgetExceeded != nil && *budgetExceeded {
					return envoyJWTConfigInfo{}
				}
			} else {
				for _, rnKey := range []string{"requirement_name", "requirementName"} {
					if rn, ok := yamlPlainStringScalar(yamlMappingValue(rule, rnKey)); ok && enforcingReqMap[strings.TrimSpace(rn)] {
						ruleEnforces = true
						break
					}
				}
			}
			if envoyJWTRuleMatchIsCatchAll(rule) {
				if ruleEnforces && !sensitiveBypassed {
					hasCatchAllRule = true
				}
				// A catch-all rule shadows all subsequent rules regardless of whether it enforces.
				break
			}
			if !ruleEnforces && envoyJWTRuleMatchTargetsSensitivePath(rule) {
				sensitiveBypassed = true
			}
		}
	}

	return envoyJWTConfigInfo{
		valid:           true,
		hasCatchAllRule: hasCatchAllRule,
		enforcingReqMap: enforcingReqMap,
	}
}

func envoyJWTConfigIsEnforcing(tc *yaml.Node, visits *int, budgetExceeded *bool) bool {
	info := analyzeEnvoyJWTConfig(tc, visits, budgetExceeded)
	if budgetExceeded != nil && *budgetExceeded {
		return false
	}
	return info.valid && (info.hasCatchAllRule || len(info.enforcingReqMap) > 0)
}

func envoyFractionalPercentIsFull(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(node) {
		return false
	}
	dv := yamlMappingValue(node, "default_value")
	if dv == nil {
		dv = yamlMappingValue(node, "defaultValue")
	}
	dv = resolveYAMLAlias(dv)
	if dv == nil || dv.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(dv) {
		return false
	}
	numNode := yamlMappingValue(dv, "numerator")
	if numNode == nil {
		return false
	}
	num, ok := yamlPlainIntScalar(numNode)
	if !ok || num <= 0 {
		return false
	}
	denom := 100 // Envoy FractionalPercent proto3 default is HUNDRED (0).
	if denomNode := resolveYAMLAlias(yamlMappingValue(dv, "denominator")); denomNode != nil && !isYAMLNullScalar(denomNode) {
		if iv, okI := yamlPlainIntScalar(denomNode); okI {
			switch iv {
			case 0:
				denom = 100
			case 1:
				denom = 10000
			case 2:
				denom = 1000000
			default:
				return false
			}
		} else if sv, okS := yamlPlainStringScalar(denomNode); okS {
			switch strings.ToUpper(strings.TrimSpace(sv)) {
			case "HUNDRED", "0":
				denom = 100
			case "TEN_THOUSAND", "1":
				denom = 10000
			case "MILLION", "2":
				denom = 1000000
			default:
				return false
			}
		} else {
			return false
		}
	}
	return num >= denom
}

func envoyExtAuthzConfigIsEnforcing(tc *yaml.Node) bool {
	if tc == nil || tc.Kind != yaml.MappingNode {
		return false
	}
	// If filter_enabled is explicitly configured, require 100% enforcement.
	for i := 0; i+1 < len(tc.Content); i += 2 {
		k := resolveYAMLAlias(tc.Content[i])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k.Value)) {
		case "filter_enabled", "filterenabled":
			if !envoyFractionalPercentIsFull(tc.Content[i+1]) {
				return false
			}
		}
	}
	// Require a concrete non-empty grpc_service or http_service backend.
	for _, key := range []string{"grpc_service", "grpcService"} {
		gs := resolveYAMLAlias(yamlMappingValue(tc, key))
		if gs == nil || gs.Kind != yaml.MappingNode || len(gs.Content) < 2 {
			continue
		}
		for _, egKey := range []string{"envoy_grpc", "envoyGrpc"} {
			if eg := resolveYAMLAlias(yamlMappingValue(gs, egKey)); eg != nil && eg.Kind == yaml.MappingNode {
				for _, cnKey := range []string{"cluster_name", "clusterName"} {
					if cn, ok := yamlPlainStringScalar(yamlMappingValue(eg, cnKey)); ok && cn != "" {
						return true
					}
				}
			}
		}
		for _, ggKey := range []string{"google_grpc", "googleGrpc"} {
			if gg := resolveYAMLAlias(yamlMappingValue(gs, ggKey)); gg != nil && gg.Kind == yaml.MappingNode {
				for _, tuKey := range []string{"target_uri", "targetUri"} {
					if tu, ok := yamlPlainStringScalar(yamlMappingValue(gg, tuKey)); ok && tu != "" {
						return true
					}
				}
			}
		}
	}
	for _, key := range []string{"http_service", "httpService"} {
		hs := resolveYAMLAlias(yamlMappingValue(tc, key))
		if hs == nil || hs.Kind != yaml.MappingNode || len(hs.Content) < 2 {
			continue
		}
		for _, suKey := range []string{"server_uri", "serverUri"} {
			if su := resolveYAMLAlias(yamlMappingValue(hs, suKey)); su != nil && su.Kind == yaml.MappingNode && len(su.Content) >= 2 {
				uri, okU := yamlPlainStringScalar(yamlMappingValue(su, "uri"))
				cluster, okC := yamlPlainStringScalar(yamlMappingValue(su, "cluster"))
				if (okU && uri != "") || (okC && cluster != "") {
					return true
				}
			}
		}
	}
	return false
}

// --- Kubernetes Ingress Pillar 4: Sensitive Paths Auth Annotations ---

func k8sIngressAnnotationMap(anns *yaml.Node) map[string]string {
	out := make(map[string]string)
	if anns == nil || anns.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(anns.Content); i += 2 {
		k := resolveYAMLAlias(anns.Content[i])
		v := resolveYAMLAlias(anns.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		if val, ok := yamlPlainStringScalar(v); ok {
			out[strings.ToLower(strings.TrimSpace(k.Value))] = strings.TrimSpace(val)
		}
	}
	return out
}

func isActiveAuthAnnotationVal(val string) bool {
	v := strings.TrimSpace(val)
	return v != "" && !strings.EqualFold(v, "none") && !strings.EqualFold(v, "off")
}

func k8sIngressStrictAuthControls(root, anns *yaml.Node, ingNS, name string, traefikMWs []k8sTraefikMiddlewareSpec, ingressClasses map[string]string) []string {
	annMap := k8sIngressAnnotationMap(anns)
	if len(annMap) == 0 {
		return nil
	}
	qualified := ingNS + "/" + name
	var controls []string
	ctrl := k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses)
	switch ctrl {
	case "nginx":
		// 1. NGINX Ingress external auth-url (auth-signin alone does NOT enforce authentication).
		// 2. NGINX Ingress basic/digest auth requires BOTH auth-type AND auth-secret.
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-url"]) ||
			(isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-type"]) &&
				isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-secret"])) {
			controls = append(controls, "k8s-ingress-auth:"+qualified)
		}
		// 3. NGINX Ingress client-certificate mTLS requires auth-tls-secret AND auth-tls-verify-client: "on".
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-tls-secret"]) &&
			strings.EqualFold(annMap["nginx.ingress.kubernetes.io/auth-tls-verify-client"], "on") {
			controls = append(controls, "k8s-ingress-mtls:"+qualified)
		}
	case "alb":
		// 4. AWS ALB Ingress auth-type (cognito / oidc) when using the ALB controller.
		albAuth := strings.ToLower(annMap["alb.ingress.kubernetes.io/auth-type"])
		if albAuth == "cognito" || albAuth == "oidc" {
			controls = append(controls, "k8s-ingress-auth:"+qualified)
		}
	case "traefik":
		// 5. Traefik Ingress middleware explicitly resolved to a forwardAuth/basicAuth/digestAuth Middleware CRD.
		if mwAnn := annMap["traefik.ingress.kubernetes.io/router.middlewares"]; mwAnn != "" {
			if resolveK8sTraefikMiddlewareAnnotation(mwAnn, ingNS, traefikMWs, func(mw k8sTraefikMiddlewareSpec) bool {
				return mw.hasAuth
			}) {
				controls = append(controls, "k8s-ingress-auth:"+qualified)
			}
		}
	}
	return controls
}

func scanK8sIngressAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	traefikMWs := collectK8sTraefikMiddlewares(docs)
	ingressClasses := collectK8sIngressClasses(docs)

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindNode := yamlMappingValue(root, "kind")
		kindVal, ok := yamlPlainStringScalar(kindNode)
		if !ok || !strings.EqualFold(kindVal, "Ingress") {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		meta := yamlMappingValue(root, "metadata")
		anns := yamlMappingValue(meta, "annotations")
		name := k8sMetadataName(root, "ingress")
		ingNS := k8sMetadataNamespace(root)
		qualified := ingNS + "/" + name

		authControls := k8sIngressStrictAuthControls(root, anns, ingNS, name, traefikMWs, ingressClasses)
		hasAuthAnn := len(authControls) > 0

		if hasAuthAnn && allowPositive {
			for _, key := range authControls {
				fp.Hardening.AddAuthControl(key)
			}
		}

		spec := yamlMappingValue(root, "spec")
		rules := yamlMappingValue(spec, "rules")
		if rules == nil || rules.Kind != yaml.SequenceNode {
			continue
		}
		for _, ruleElem := range rules.Content {
			ruleMap := resolveYAMLAlias(ruleElem)
			httpNode := yamlMappingValue(ruleMap, "http")
			pathsNode := yamlMappingValue(httpNode, "paths")
			if pathsNode == nil || pathsNode.Kind != yaml.SequenceNode {
				continue
			}
			for _, pElem := range pathsNode.Content {
				pMap := resolveYAMLAlias(pElem)
				pNode := yamlMappingValue(pMap, "path")
				pVal, okP := yamlPlainStringScalar(pNode)
				if !okP || !isSensitiveEndpointPath(pVal) {
					continue
				}
				if hasAuthAnn {
					continue
				}
				fp.Hardening.HasWeakAccessControl = true
				lineNo := maxLine(pNode.Line, kindNode.Line)
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, kindNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("k8s-ingress-auth:%s:%s", qualified, pVal)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Kubernetes Ingress %q exposes sensitive path %q without controller-enforced authentication annotations", qualified, pVal),
					Remediation: "Configure controller-enforced authentication annotations (`nginx.ingress.kubernetes.io/auth-url`, `auth-type` + `auth-secret`, `auth-tls-secret` + `auth-tls-verify-client: \"on\"`, `alb.ingress.kubernetes.io/auth-type: oidc|cognito`, or a Traefik `forwardAuth`/`basicAuth` `Middleware` CRD).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
}
