package scanner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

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

type hclLocalVal struct {
	hasStr        bool
	str           string
	hasNum        bool
	num           float64
	hasBool       bool
	boolVal       bool
	hasStrList    bool
	strList       []string
	isEmptyList   bool
	listVals      []hclLocalVal
	objVal        map[string]hclLocalVal
	rawAny        any
	hasRawAny     bool
	hasDupKeys    bool
	fullyResolved bool
}

type hclEvalScope struct {
	locals     map[string]hclLocalVal
	iterName   string
	hasIterVal bool
	iterKey    string
	iterVal    hclLocalVal
}

type hclIterItem struct {
	key string
	val hclLocalVal
}

func (s hclEvalScope) resolvePath(parts []string) (hclLocalVal, bool) {
	if len(parts) < 2 {
		return hclLocalVal{}, false
	}
	var cur hclLocalVal
	startIdx := 2
	switch {
	case parts[0] == "local":
		v, ok := s.locals[parts[1]]
		if !ok {
			return hclLocalVal{}, false
		}
		cur = v
	case s.hasIterVal && parts[0] == s.iterName:
		switch parts[1] {
		case "value":
			cur = s.iterVal
		case "key":
			if len(parts) == 2 {
				return hclLocalVal{hasStr: true, str: s.iterKey, fullyResolved: true}, true
			}
			return hclLocalVal{}, false
		default:
			return hclLocalVal{}, false
		}
	default:
		return hclLocalVal{}, false
	}
	for _, field := range parts[startIdx:] {
		if cur.objVal == nil {
			return hclLocalVal{}, false
		}
		next, ok := cur.objVal[field]
		if !ok {
			return hclLocalVal{}, false
		}
		cur = next
	}
	return cur, true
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
	for i := 1; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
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

func collectTFFileLocals(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) map[string]hclLocalVal {
	if root == nil {
		return nil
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
						attrName = strings.TrimSpace(part.Text(src))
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
		return nil
	}
	locals := make(map[string]hclLocalVal, len(rawAttrs))
	// Resolve up to 4 passes so locals referencing earlier/later locals converge safely without cycles.
	for pass := 0; pass < 4; pass++ {
		scope := hclEvalScope{locals: locals}
		changed := false
		for _, attr := range rawAttrs {
			if _, exists := locals[attr.name]; exists {
				continue
			}
			if val, ok := hclEvalLocalExpr(attr.expr, lang, src, scope, 0); ok {
				locals[attr.name] = val
				changed = true
			}
		}
		if !changed {
			break
		}
	}
	return locals
}

func hclEvalLocalExpr(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (hclLocalVal, bool) {
	if depth > 16 {
		return hclLocalVal{}, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() || n.Type(lang) == "conditional" {
		return hclLocalVal{}, false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return hclLocalVal{hasStr: true, str: s, fullyResolved: true}, true
	}
	if rendered, interpolated, ok := hclRenderTemplateWithPlaceholders(n, lang, src, true); ok && interpolated {
		var doc any
		if err := json.Unmarshal([]byte(rendered), &doc); err == nil {
			if _, isMap := doc.(map[string]any); isMap {
				return hclLocalVal{
					rawAny:        doc,
					hasRawAny:     true,
					hasDupKeys:    jsonBytesHasDuplicateCIKeys([]byte(rendered)),
					fullyResolved: false,
				}, true
			}
		}
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return hclLocalVal{hasBool: true, boolVal: b, fullyResolved: true}, true
	}
	if num, ok := hclEvalStaticNumber(n, lang, src); ok {
		return hclLocalVal{hasNum: true, num: num, fullyResolved: true}, true
	}
	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		return scope.resolvePath(parts)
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
			case "toset", "tolist", "tomap":
				return hclEvalLocalExpr(argsNode.NamedChild(0), lang, src, scope, depth+1)
			case "jsonencode":
				hasDupKeys := false
				if anyVal, fullyResolved, ok := hclExprToAnyInScopeWithDup(argsNode.NamedChild(0), lang, src, scope, depth+1, &hasDupKeys); ok {
					return hclLocalVal{
						rawAny:        anyVal,
						hasRawAny:     true,
						hasDupKeys:    hasDupKeys,
						fullyResolved: fullyResolved,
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
		elemCount := 0
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			t := ch.Type(lang)
			if t == "tuple_start" || t == "tuple_end" {
				continue
			}
			elemCount++
			ev, ok := hclEvalLocalExpr(ch, lang, src, scope, depth+1)
			if !ok {
				allResolved = false
				allStr = false
				continue
			}
			if !ev.fullyResolved {
				allResolved = false
			}
			listVals = append(listVals, ev)
			if ev.hasStr {
				strList = append(strList, ev.str)
			} else {
				allStr = false
			}
		}
		if elemCount == 0 {
			return hclLocalVal{isEmptyList: true, fullyResolved: true}, true
		}
		if len(listVals) == 0 {
			return hclLocalVal{}, false
		}
		return hclLocalVal{
			hasStrList:    allStr && len(strList) > 0,
			strList:       strList,
			listVals:      listVals,
			fullyResolved: allResolved,
		}, true
	case "object":
		obj := make(map[string]hclLocalVal)
		allResolved := true
		for i := 0; i < n.NamedChildCount(); i++ {
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			keyNode := hclUnwrapExpr(elem.NamedChild(0), lang)
			var key string
			if s, ok := hclExprStaticString(keyNode, lang, src); ok {
				key = s
			} else if keyNode != nil {
				key = strings.Trim(strings.TrimSpace(keyNode.Text(src)), `"`)
			}
			if key == "" {
				continue
			}
			ev, ok := hclEvalLocalExpr(elem.NamedChild(1), lang, src, scope, depth+1)
			if !ok {
				allResolved = false
				continue
			}
			if !ev.fullyResolved {
				allResolved = false
			}
			obj[key] = ev
		}
		return hclLocalVal{objVal: obj, fullyResolved: allResolved}, true
	}
	return hclLocalVal{}, false
}

func hclExprResolveStringInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (string, bool) {
	if s, ok := hclExprStaticString(expr, lang, src); ok {
		return s, true
	}
	if parts, ok := hclExtractAttrPath(expr, lang, src); ok {
		if v, found := scope.resolvePath(parts); found {
			if v.hasStr {
				return v.str, true
			}
			if v.hasNum {
				return strconv.FormatFloat(v.num, 'f', -1, 64), true
			}
		}
	}
	return "", false
}

func hclExprResolveIntInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) (int, bool) {
	if v, ok := hclEvalStaticNumber(expr, lang, src); ok {
		return int(v), true
	}
	if parts, ok := hclExtractAttrPath(expr, lang, src); ok {
		if v, found := scope.resolvePath(parts); found {
			if v.hasNum {
				return int(v.num), true
			}
			if v.hasStr {
				if n, err := strconv.Atoi(strings.TrimSpace(v.str)); err == nil {
					return n, true
				}
			}
		}
	}
	if s, ok := hclExprStaticString(expr, lang, src); ok {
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
	if s, ok := hclExprStaticString(expr, lang, src); ok {
		return []string{s}, true
	}
	if parts, ok := hclExtractAttrPath(expr, lang, src); ok {
		v, found := scope.resolvePath(parts)
		if !found {
			return nil, false
		}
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

func hclExprResolveForEach(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope) ([]hclIterItem, bool) {
	val, ok := hclEvalLocalExpr(expr, lang, src, scope, 0)
	if !ok || !val.fullyResolved {
		return nil, false
	}
	if val.isEmptyList {
		return nil, true
	}
	if len(val.listVals) > 0 {
		items := make([]hclIterItem, 0, len(val.listVals))
		for i, lv := range val.listVals {
			items = append(items, hclIterItem{key: strconv.Itoa(i), val: lv})
		}
		return items, true
	}
	if val.objVal != nil {
		keys := make([]string, 0, len(val.objVal))
		for k := range val.objVal {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		items := make([]hclIterItem, 0, len(keys))
		for _, k := range keys {
			items = append(items, hclIterItem{key: k, val: val.objVal[k]})
		}
		return items, true
	}
	return nil, false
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
	if svc == "" || isTFInterpString(svc) {
		return false
	}
	for i := 0; i < len(svc); i++ {
		c := svc[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	res := strings.TrimSpace(parts[5])
	if res == "" || strings.Trim(res, "*/:?") == "" {
		return false
	}
	region := strings.TrimSpace(parts[3])
	account := strings.TrimSpace(parts[4])
	if region == "*" && account == "*" {
		return false
	}
	return true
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
	if rendered, interpolated, ok := hclRenderTemplateWithPlaceholders(expr, lang, src, false); ok && interpolated {
		return []string{rendered}, isScopedTFOrARNResource(rendered)
	}
	if parts, ok := hclExtractAttrPath(expr, lang, src); ok {
		v, found := scope.resolvePath(parts)
		if !found {
			return nil, false
		}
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
		if rendered, interpolated, ok := hclRenderTemplateWithPlaceholders(ch, lang, src, false); ok && interpolated {
			out = append(out, rendered)
			if !isScopedTFOrARNResource(rendered) {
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

func hclStripHeredocIndent(s string) string {
	lines := strings.Split(s, "\n")
	minIndent := -1
	for _, line := range lines {
		if strings.Trim(line, " \t\r") == "" {
			continue
		}
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent <= 0 {
		return s
	}
	for i, line := range lines {
		trim := minIndent
		if trim > len(line) {
			trim = len(line)
		}
		n := 0
		for n < trim && line[n] == ' ' {
			n++
		}
		lines[i] = line[n:]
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

// hclRenderTemplateWithPlaceholders converts a quoted HCL string or heredoc containing ${...}
// interpolations into a concrete string by substituting an opaque placeholder for each interpolation.
// When forJSON is true, interpolations outside JSON string literals are wrapped in double quotes so
// the rendered document remains valid JSON for downstream IAM statement inspection.
func hclRenderTemplateWithPlaceholders(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, forJSON bool) (string, bool, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return "", false, false
	}
	var tmpl *gotreesitter.Node
	isHeredoc := false
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "string_lit" {
			tmpl = n.NamedChild(0)
		}
	case "string_lit", "quoted_template":
		tmpl = n
	case "heredoc_template":
		tmpl = n
		isHeredoc = true
	case "template_expr":
		if n.NamedChildCount() == 1 {
			ch := n.NamedChild(0)
			switch ch.Type(lang) {
			case "quoted_template", "string_lit":
				tmpl = ch
			case "heredoc_template":
				tmpl = ch
				isHeredoc = true
			}
		}
	}
	if tmpl == nil || tmpl.HasError() {
		return "", false, false
	}

	isIndentedHeredoc := false
	var out strings.Builder
	interpolated := false
	inJSONString := false
	jsonEscaped := false

	for i := 0; i < tmpl.ChildCount(); i++ {
		ch := tmpl.Child(i)
		switch ch.Type(lang) {
		case "quoted_template_start", "quoted_template_end", "heredoc_identifier":
		case "heredoc_start":
			if strings.Contains(ch.Text(src), "-") {
				isIndentedHeredoc = true
			}
		case "template_literal":
			var chunk string
			if isHeredoc {
				chunk = hclUnescapeHeredocChunk(ch.Text(src))
			} else {
				var ok bool
				chunk, ok = hclUnescapeQuoted(ch.Text(src))
				if !ok {
					return "", false, false
				}
			}
			out.WriteString(chunk)
			if forJSON {
				inJSONString, jsonEscaped = updateJSONStringState(chunk, inJSONString, jsonEscaped)
			}
		case "template_interpolation":
			interpolated = true
			placeholder := hclInterpPlaceholder
			if innerExpr := hclTemplateInterpExpr(ch, lang); innerExpr != nil && hclExprIsKnownScopedTFResourceARN(innerExpr, lang, src) {
				placeholder = hclScopedARNPlaceholder
			}
			if forJSON && !inJSONString {
				out.WriteByte('"')
				out.WriteString(placeholder)
				out.WriteByte('"')
			} else {
				out.WriteString(placeholder)
			}
		case "template_directive":
			return "", false, false
		default:
			if ch.IsError() || ch.HasError() {
				return "", false, false
			}
		}
	}

	rendered := out.String()
	if isHeredoc && isIndentedHeredoc {
		rendered = hclStripHeredocIndent(rendered)
	}
	return rendered, interpolated, true
}

func hclExprToAnyInScopeWithDup(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int, hasDupKeys *bool) (any, bool, bool) {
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
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return s, true, true
	}
	if s, interpolated, ok := hclRenderTemplateWithPlaceholders(n, lang, src, false); ok {
		return s, !interpolated, true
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
	if parts, ok := hclExtractAttrPath(n, lang, src); ok {
		if lv, found := scope.resolvePath(parts); found {
			if lv.hasDupKeys && hasDupKeys != nil {
				*hasDupKeys = true
			}
			return hclLocalValToAny(lv)
		}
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
			v, elemResolved, ok := hclExprToAnyInScopeWithDup(ch, lang, src, scope, depth+1, hasDupKeys)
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
		for i := 0; i < n.NamedChildCount(); i++ {
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			keyNode := hclUnwrapExpr(elem.NamedChild(0), lang)
			var key string
			if s, ok := hclExprStaticString(keyNode, lang, src); ok {
				key = s
			} else if keyNode != nil {
				key = strings.Trim(strings.TrimSpace(keyNode.Text(src)), `"`)
			}
			if key == "" {
				continue
			}
			kl := strings.ToLower(strings.TrimSpace(key))
			if seenKeys[kl] && hasDupKeys != nil {
				*hasDupKeys = true
			}
			seenKeys[kl] = true
			val, valResolved, ok := hclExprToAnyInScopeWithDup(elem.NamedChild(1), lang, src, scope, depth+1, hasDupKeys)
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
				return hclExprToAnyInScopeWithDup(argsNode.NamedChild(0), lang, src, scope, depth+1, hasDupKeys)
			}
		}
		return hclInterpPlaceholder, false, true
	}
	return hclInterpPlaceholder, false, true
}

func hclLocalValToAny(lv hclLocalVal) (any, bool, bool) {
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
			v, r, ok := hclLocalValToAny(item)
			if !ok {
				allRes = false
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
			v, r, ok := hclLocalValToAny(item)
			if !ok {
				allRes = false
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
	scope := hclEvalScope{locals: collectTFFileLocals(root, lang, src)}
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
			scanTFIAMPolicyAttr(relPath, resType+"."+resName, "tf-iam-strict:"+resType+"."+resName+".assume_role_policy", startLine, blkBody, "assume_role_policy", lang, src, scope, exempts, fp, isTest, blockAllowPositive)
			for subIdx, sub := range hclSubBlocks(blkBody, lang, src, "inline_policy") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				inlineKey := fmt.Sprintf("inline_policy[%d]", subIdx)
				if inName, ok := hclBodyFirstStaticString(subBody, lang, src, "name"); ok && inName != "" {
					inlineKey = "inline_policy." + inName
				}
				scanTFIAMPolicyAttr(relPath, resType+"."+resName+"."+inlineKey, "tf-iam-strict:"+resType+"."+resName+"."+inlineKey, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, exempts, fp, isTest, blockAllowPositive)
			}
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
		if customIter, present, resolved := hclBodyFirstStaticStringInScope(dynBody, lang, src, "iterator", scope); present && resolved && customIter != "" {
			iterName = customIter
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if len(forEachAttrs) > 0 {
			if items, ok := hclExprResolveForEach(forEachAttrs[0].expr, lang, src, scope); ok {
				for _, item := range items {
					iterScope := hclEvalScope{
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
						mergeOutcome(evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d][%s]", resName, dynIdx, item.key), cLine, startLine, contentBody, lang, src, iterScope, agg, exempts, fp, isTest, allowPositive, false))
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
		} else if strings.TrimSpace(c) != "" {
			if isOverlyBroadCIDR(c) {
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
		} else if strings.TrimSpace(s) != "" {
			if isOverlyBroadCIDR(s) {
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
		} else if strings.TrimSpace(s) != "" {
			if isOverlyBroadCIDR(s) {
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

func scanTFIAMPolicyDocumentData(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	scanTFIAMPolicyDocumentDataWithDocs(relPath, resName, startLine, blkBody, lang, src, scope, nil, nil, exempts, fp, isTest, allowPositive)
}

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
		if customIter, present, resolved := hclBodyFirstStaticStringInScope(dynBody, lang, src, "iterator", scope); present && resolved && customIter != "" {
			iterName = customIter
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		if len(forEachAttrs) > 0 {
			if items, ok := hclExprResolveForEach(forEachAttrs[0].expr, lang, src, scope); ok {
				for itemIdx, item := range items {
					hasAnyPolicyContent = true
					iterScope := hclEvalScope{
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
		if vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope); resolved {
			if len(vals) == 0 {
				return false, false, false
			}
			for elemIdx, rawJSON := range vals {
				hc, v, u := evalTFIAMInlineDocJSON(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s.%s[%d]", resName, attrName, elemIdx), a.lineNo, startLine, rawJSON, exempts, fp, isTest)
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

func evalTFIAMInlineDocJSON(relPath, label string, lineNo, startLine int, rawJSON string, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hasContent, hadViolation, hasUnresolved bool) {
	var doc any
	if err := json.Unmarshal([]byte(rawJSON), &doc); err != nil {
		return true, false, true
	}
	dupKeys := jsonBytesHasDuplicateCIKeys([]byte(rawJSON))
	var subFP model.FilePosture
	evalIAMPolicyDocWithDupKeys(relPath, label, "tf-iam-sub-strict:"+label, lineNo, startLine, doc, exempts, &subFP, isTest, true, dupKeys)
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
		return evalTFIAMInlineDocJSON(relPath, subLabel, lineNo, startLine, rawJSON, exempts, fp, isTest)
	}
	if renderedJSON, _, ok := hclRenderTemplateWithPlaceholders(expr, lang, src, true); ok {
		return evalTFIAMInlineDocJSON(relPath, subLabel, lineNo, startLine, renderedJSON, exempts, fp, isTest)
	}
	hasDupKeys := false
	if val, _, ok := hclExprToAnyInScopeWithDup(expr, lang, src, scope, 0, &hasDupKeys); ok {
		if _, isMap := val.(map[string]any); isMap {
			var subFP model.FilePosture
			evalIAMPolicyDocWithDupKeys(relPath, subLabel, "tf-iam-sub-strict:"+subLabel, lineNo, startLine, val, exempts, &subFP, isTest, true, hasDupKeys)
			if len(subFP.Findings) > 0 {
				fp.Findings = append(fp.Findings, subFP.Findings...)
			}
			if subFP.Hardening.HasWeakAccessControl {
				fp.Hardening.HasWeakAccessControl = true
			}
			return true, len(subFP.Findings) > 0 || subFP.Hardening.HasWeakAccessControl, !subFP.Hardening.HasStrictAuthOrMTLS
		}
	}
	return true, false, true
}

func evalTFIAMStatementBody(relPath, resName, stmtLabel string, stmtNum, stLine, startLine int, stBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) (hadViolation, hasUnresolved, hadNotResource bool) {
	// Terraform defaults aws_iam_policy_document statement effect to "Allow" when omitted.
	effect, hasEffectAttr, effectResolved := hclBodyFirstStaticStringInScope(stBody, lang, src, "effect", scope)
	if hasEffectAttr {
		if !effectResolved {
			hasUnresolved = true
		} else if !strings.EqualFold(effect, "Allow") {
			return false, false, false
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
		if customIter, present, resolved := hclBodyFirstStaticStringInScope(dynBody, lang, src, "iterator", scope); present && resolved && customIter != "" {
			iterName = customIter
		}
		forEachAttrs := hclBodyAttrs(dynBody, lang, src, "for_each")
		resolvedForEach := false
		var items []hclIterItem
		if len(forEachAttrs) > 0 {
			items, resolvedForEach = hclExprResolveForEach(forEachAttrs[0].expr, lang, src, scope)
		}
		if !resolvedForEach {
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
			for _, item := range items {
				iterScope := hclEvalScope{
					locals:     scope.locals,
					iterName:   iterName,
					hasIterVal: true,
					iterKey:    item.key,
					iterVal:    item.val,
				}
				for _, contentBlk := range contents {
					_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
					runContent(contentBody, iterScope, false)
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
	if sliceContainsStar(actions) && sliceContainsStar(resources) {
		hadViolation = true
		emitIAMWildcardFinding(relPath, stmtLabel, "action-resource", stLine, startLine,
			fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", resName, stmtNum),
			exempts, fp, isTest)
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
		if renderedJSON, _, ok := hclRenderTemplateWithPlaceholders(a.expr, lang, src, true); ok {
			var doc any
			if err := json.Unmarshal([]byte(renderedJSON), &doc); err == nil {
				evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, doc, exempts, fp, isTest, allowPositive, jsonBytesHasDuplicateCIKeys([]byte(renderedJSON)))
			}
			continue
		}
		hasDupKeys := false
		if val, _, ok := hclExprToAnyInScopeWithDup(a.expr, lang, src, scope, 0, &hasDupKeys); ok {
			evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, a.lineNo, startLine, val, exempts, fp, isTest, allowPositive, hasDupKeys)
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
		return strings.TrimSpace(v) != ""
	case cfnIntrinsicMarker:
		return v.kind == "Sub" && isScopedInterpolatedARN(v.template)
	default:
		return false
	}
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
		effAllowOrUnknown := false
		for k, v := range st {
			if !strings.EqualFold(strings.TrimSpace(k), "Effect") {
				continue
			}
			effFound = true
			effStr, okStr := v.(string)
			if !okStr || isTFInterpString(effStr) {
				hasUnanalyzable = true
				effAllowOrUnknown = true
				continue
			}
			if strings.EqualFold(strings.TrimSpace(effStr), "Allow") {
				effAllowOrUnknown = true
			}
		}
		if effFound && !effAllowOrUnknown {
			continue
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
		if hasRawPrincipal && hasIAMFieldTaint(rawPrincipal) {
			hasUnanalyzable = true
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
		if sliceContainsStar(actions) && sliceContainsStar(resources) {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "action-resource", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", label, idx+1),
				exempts, fp, isTest)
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
	case []any:
		out := make([]string, 0, len(v))
		for _, elem := range v {
			if s, okS := elem.(string); okS {
				out = append(out, s)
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

func iamPrincipalIsWildcard(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "Principal")
	if !ok || raw == nil {
		return false
	}
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v) == "*"
	case []any:
		for _, elem := range v {
			if s, okS := elem.(string); okS && strings.TrimSpace(s) == "*" {
				return true
			}
		}
	case map[string]any:
		for k, pv := range v {
			kl := strings.ToLower(strings.TrimSpace(k))
			if kl != "aws" && kl != "*" {
				continue
			}
			switch inner := pv.(type) {
			case string:
				if strings.TrimSpace(inner) == "*" {
					return true
				}
			case []any:
				for _, elem := range inner {
					if s, okS := elem.(string); okS && strings.TrimSpace(s) == "*" {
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
		kvMap, okKV := condObj.(map[string]any)
		if !okKV {
			tainted = true
			continue
		}
		if mapHasDuplicateCIKeys(kvMap) {
			return false, true
		}
		for key, valRaw := range kvMap {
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
		if t == "*" || t == "*:*" {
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

func scanCFNYAMLAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}

		for i := 0; i+1 < len(resNode.Content); i += 2 {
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
			condState := evalCFNYAMLResourceCondition(root, resBody)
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
							o := evalCFNSGIngressRule(relPath, fmt.Sprintf("%s[%d]", resName, idx), maxLine(rule.Line, parentLine), parentLine, rule, agg, exempts, fp, isTest, allowPositive, false)
							sgOutcome.restricted = sgOutcome.restricted || o.restricted
							sgOutcome.violation = sgOutcome.violation || o.violation
							sgOutcome.unresolved = sgOutcome.unresolved || o.unresolved
							sgOutcome.overlyBroad = sgOutcome.overlyBroad || o.overlyBroad
						}
					}
					if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(); ok {
						sgOutcome.violation = true
						portDesc := fmt.Sprintf("port %d", sp)
						fp.Hardening.HasPermissiveIngress = true
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := lookupExemptionLines(exempts, parentLine, resKeyNode.Line)
						fp.Findings = append(fp.Findings, model.Finding{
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
						fp.Hardening.AddAuthControl("cfn-sg-restricted:" + resName)
					}
				}
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroupIngress"):
				evalCFNSGIngressRule(relPath, resName, parentLine, parentLine, props, nil, exempts, fp, isTest, allowPositive, true)
			case strings.EqualFold(typeVal, "AWS::IAM::Policy"),
				strings.EqualFold(typeVal, "AWS::IAM::ManagedPolicy"),
				strings.EqualFold(typeVal, "AWS::S3::BucketPolicy"),
				strings.EqualFold(typeVal, "AWS::SQS::QueuePolicy"),
				strings.EqualFold(typeVal, "AWS::SNS::TopicPolicy"):
				evalCFNYAMLIAMPolicyNode(relPath, resName, parentLine, yamlMappingValue(props, "PolicyDocument"), exempts, fp, isTest, allowPositive)
			case strings.EqualFold(typeVal, "AWS::KMS::Key"):
				evalCFNYAMLIAMPolicyNode(relPath, resName, parentLine, yamlMappingValue(props, "KeyPolicy"), exempts, fp, isTest, allowPositive)
			case strings.EqualFold(typeVal, "AWS::IAM::Role"),
				strings.EqualFold(typeVal, "AWS::IAM::User"),
				strings.EqualFold(typeVal, "AWS::IAM::Group"):
				if assume := yamlMappingValue(props, "AssumeRolePolicyDocument"); assume != nil {
					evalCFNYAMLIAMPolicyNode(relPath, resName+".AssumeRolePolicyDocument", parentLine, assume, exempts, fp, isTest, allowPositive)
				}
				if pols := yamlMappingValue(props, "Policies"); pols != nil && pols.Kind == yaml.SequenceNode {
					for idx, elem := range pols.Content {
						pm := resolveYAMLAlias(elem)
						if pm != nil && pm.Kind == yaml.MappingNode {
							evalCFNYAMLIAMPolicyNode(relPath, fmt.Sprintf("%s.Policies[%d]", resName, idx), maxLine(pm.Line, parentLine), yamlMappingValue(pm, "PolicyDocument"), exempts, fp, isTest, allowPositive)
						}
					}
				}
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
	kind     string
	template string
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

func extractCFNSubTemplate(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil {
		return "", false
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return "", false
		}
		return node.Value, true
	case yaml.SequenceNode:
		if len(node.Content) >= 1 {
			first := resolveYAMLAlias(node.Content[0])
			if first != nil && first.Kind == yaml.ScalarNode && first.Tag != "!!null" {
				return first.Value, true
			}
		}
	case yaml.DocumentNode, yaml.MappingNode, yaml.AliasNode:
	}
	return "", false
}

func extractCFNIntrinsicMarker(node *yaml.Node) cfnIntrinsicMarker {
	if node == nil {
		return cfnIntrinsicMarker{}
	}
	if isCFNIntrinsicTag(node.Tag) {
		kind := strings.TrimPrefix(node.Tag, "!")
		if kind == "Sub" {
			if tmpl, ok := extractCFNSubTemplate(node); ok {
				return cfnIntrinsicMarker{kind: "Sub", template: tmpl}
			}
		}
		return cfnIntrinsicMarker{kind: kind}
	}
	if isCFNIntrinsicMapNode(node) {
		k := resolveYAMLAlias(node.Content[0])
		v := resolveYAMLAlias(node.Content[1])
		kind := strings.TrimPrefix(k.Value, "Fn::")
		if k.Value == "Fn::Sub" {
			if tmpl, ok := extractCFNSubTemplate(v); ok {
				return cfnIntrinsicMarker{kind: "Sub", template: tmpl}
			}
		}
		return cfnIntrinsicMarker{kind: kind}
	}
	return cfnIntrinsicMarker{}
}

func evalCFNYAMLIAMPolicyNode(relPath, label string, parentLine int, polNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	polNode = resolveYAMLAlias(polNode)
	if polNode == nil {
		return
	}
	controlKey := "cfn-iam-strict:" + label
	if polNode.Kind == yaml.ScalarNode {
		if raw, ok := yamlPlainStringScalar(polNode); ok {
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err == nil {
				evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, maxLine(polNode.Line, parentLine), parentLine, doc, exempts, fp, isTest, allowPositive, jsonBytesHasDuplicateCIKeys([]byte(raw)))
			}
		}
		return
	}
	hasIntrinsic := false
	dupKeys := yamlNodeHasDuplicateKeys(polNode)
	if doc := yamlNodeToAny(polNode, make(map[*yaml.Node]bool), 0, &hasIntrinsic); doc != nil {
		evalIAMPolicyDocWithDupKeys(relPath, label, controlKey, maxLine(polNode.Line, parentLine), parentLine, doc, exempts, fp, isTest, allowPositive, dupKeys)
	}
}

func yamlNodeToAny(node *yaml.Node, active map[*yaml.Node]bool, depth int, hasIntrinsic *bool) any {
	if node == nil || depth > maxHardeningYAMLDepth {
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return yamlNodeToAny(node.Alias, active, depth+1, hasIntrinsic)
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
			return yamlNodeToAny(node.Content[0], active, depth+1, hasIntrinsic)
		}
		return nil
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			out[k.Value] = yamlNodeToAny(node.Content[i+1], active, depth+1, hasIntrinsic)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, ch := range node.Content {
			out = append(out, yamlNodeToAny(ch, active, depth+1, hasIntrinsic))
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

func scanIstioPeerAuthAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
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
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		spec := yamlMappingValue(root, "spec")
		if spec == nil || spec.Kind != yaml.MappingNode {
			continue
		}
		ns := k8sMetadataNamespace(root)
		resName := k8sMetadataName(root, "peerauthentication")
		selectorSuffix := istioSelectorSuffix(spec)

		if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
			if modeNode := yamlMappingValue(mtls, "mode"); modeNode != nil {
				if mode, ok := yamlPlainStringScalar(modeNode); ok {
					evalIstioHardeningMTLSMode(relPath, ns, resName, "", selectorSuffix, modeNode.Line, mtls.Line, mode, exempts, fp, isTest, allowPositive)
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
						evalIstioHardeningMTLSMode(relPath, ns, resName, portLabel, selectorSuffix, modeNode.Line, portVal.Line, mode, exempts, fp, isTest, allowPositive)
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
		out.hasPublicAllow = sawPublicAllow || cidrListCoversInternet(allowedCIDRs)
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
		if name == "location" {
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
				if scopeState.effectiveAuthRequest() {
					fp.Hardening.AddAuthControl("nginx-auth-request:" + controlScope)
				}
				if scopeState.effectiveAuthBasic() {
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
					if locState.isProtected(srvHasSSL) {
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

func scanEnvoyAccessHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	seenListeners := make(map[string]int)
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		ctxIdx := 0
		authIdx := 0
		walkEnvoyAccessNode(relPath, root, 0, active, &ctxIdx, &authIdx, "", seenListeners, exempts, fp, isTest, allowPositive)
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

func walkEnvoyAccessNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, ctxIdx, authIdx *int, listenerKey string, seenListeners map[string]int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyAccessNode(relPath, node.Alias, depth+1, active, ctxIdx, authIdx, listenerKey, seenListeners, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkEnvoyAccessNode(relPath, ch, depth+1, active, ctxIdx, authIdx, listenerKey, seenListeners, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy jwt_authn or ext_authz strictly inside HttpConnectionManager http_filters.
		if isEnvoyHCMNode(node) {
			inspectEnvoyHCMAccess(node, authIdx, listenerKey, fp, allowPositive)
			return
		}

		// Inspect DownstreamTlsContext require_client_certificate.
		if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
			*ctxIdx++
			if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
				if reqVal {
					if allowPositive {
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
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode && v != nil && v.Kind == yaml.SequenceNode {
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "listeners":
					for idx, elem := range v.Content {
						lKey := nextEnvoyAccessListenerKey(resolveYAMLAlias(elem), idx, seenListeners)
						walkEnvoyAccessNode(relPath, elem, depth+1, active, ctxIdx, authIdx, lKey, seenListeners, exempts, fp, isTest, allowPositive)
					}
					continue
				case "filter_chains", "filterchains":
					for idx, elem := range v.Content {
						chainKey := listenerKey
						if idx > 0 {
							if chainKey != "" {
								chainKey = fmt.Sprintf("%s#fc%d", chainKey, idx)
							} else {
								chainKey = fmt.Sprintf("fc%d", idx)
							}
						}
						walkEnvoyAccessNode(relPath, elem, depth+1, active, ctxIdx, authIdx, chainKey, seenListeners, exempts, fp, isTest, allowPositive)
					}
					continue
				}
			}
			walkEnvoyAccessNode(relPath, node.Content[i+1], depth+1, active, ctxIdx, authIdx, listenerKey, seenListeners, exempts, fp, isTest, allowPositive)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func inspectEnvoyHCMAccess(hcmNode *yaml.Node, authIdx *int, listenerKey string, fp *model.FilePosture, allowPositive bool) {
	if !allowPositive || hcmNode == nil {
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
		f := resolveYAMLAlias(elem)
		if f == nil || f.Kind != yaml.MappingNode {
			continue
		}
		authKind := envoyAuthFilterKind(f)
		if authKind == "" {
			continue
		}
		filterName, _ := yamlPlainStringScalar(yamlMappingValue(f, "name"))
		filterName = strings.ToLower(strings.TrimSpace(filterName))
		if !envoyHCMAuthFilterEffective(cfg, filterName, authKind) {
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

func envoyHCMAuthFilterEffective(cfg *yaml.Node, filterName, authKind string) bool {
	if cfg == nil || cfg.Kind != yaml.MappingNode {
		return true
	}
	rc := yamlMappingValue(cfg, "route_config")
	if rc == nil {
		rc = yamlMappingValue(cfg, "routeConfig")
	}
	if rc == nil || rc.Kind != yaml.MappingNode {
		return true
	}
	vhosts := yamlMappingValue(rc, "virtual_hosts")
	if vhosts == nil {
		vhosts = yamlMappingValue(rc, "virtualHosts")
	}
	if vhosts == nil || vhosts.Kind != yaml.SequenceNode || len(vhosts.Content) == 0 {
		return true
	}
	for _, vhElem := range vhosts.Content {
		vh := resolveYAMLAlias(vhElem)
		if vh == nil || vh.Kind != yaml.MappingNode {
			continue
		}
		vhPFC := envoyTypedPerFilterConfig(vh)
		vhWeakens := false
		if entry := lookupEnvoyAuthPerFilterEntry(vhPFC, filterName, authKind); entry != nil {
			vhWeakens = envoyPerFilterAuthEntryWeakens(entry, authKind)
		}
		routes := yamlMappingValue(vh, "routes")
		if routes == nil || routes.Kind != yaml.SequenceNode || len(routes.Content) == 0 {
			if vhWeakens {
				return false
			}
			continue
		}
		for _, rElem := range routes.Content {
			r := resolveYAMLAlias(rElem)
			if r == nil || r.Kind != yaml.MappingNode {
				continue
			}
			rPFC := envoyTypedPerFilterConfig(r)
			weakened := vhWeakens
			if entry := lookupEnvoyAuthPerFilterEntry(rPFC, filterName, authKind); entry != nil {
				weakened = envoyPerFilterAuthEntryWeakens(entry, authKind)
			}
			if weakened {
				return false
			}
		}
	}
	return true
}

func lookupEnvoyAuthPerFilterEntry(pfc *yaml.Node, filterName, authKind string) *yaml.Node {
	if pfc == nil || pfc.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(pfc.Content); i += 2 {
		k := resolveYAMLAlias(pfc.Content[i])
		v := resolveYAMLAlias(pfc.Content[i+1])
		if k == nil || k.Kind != yaml.ScalarNode {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k.Value))
		if filterName != "" && kl == filterName {
			return v
		}
		if authKind == "jwt" && strings.Contains(kl, "jwt_authn") {
			return v
		}
		if authKind == "ext-authz" && strings.Contains(kl, "ext_authz") {
			return v
		}
		if v != nil && v.Kind == yaml.MappingNode {
			if t, ok := yamlPlainStringScalar(yamlMappingValue(v, "@type")); ok {
				tl := strings.ToLower(strings.TrimSpace(t))
				if authKind == "jwt" && strings.Contains(tl, "jwt_authn") {
					return v
				}
				if authKind == "ext-authz" && strings.Contains(tl, "ext_authz") {
					return v
				}
			}
		}
	}
	return nil
}

func envoyPerFilterAuthEntryWeakens(entry *yaml.Node, authKind string) bool {
	if entry == nil || entry.Kind != yaml.MappingNode {
		return false
	}
	if dNode := yamlMappingValue(entry, "disabled"); dNode != nil {
		if b, ok := extractEnvoyBoolValue(dNode); ok && b {
			return true
		}
	}
	switch authKind {
	case "jwt":
		if envoyNodeHasJWTAllowMissing(entry, make(map[*yaml.Node]bool), 0) {
			return true
		}
	case "ext-authz":
		if envoyNodeHasFailureModeAllow(entry, make(map[*yaml.Node]bool), 0) {
			return true
		}
	}
	return false
}

func envoyNodeHasJWTAllowMissing(node *yaml.Node, active map[*yaml.Node]bool, depth int) bool {
	if node == nil {
		return false
	}
	if depth > maxHardeningYAMLDepth {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return envoyNodeHasJWTAllowMissing(node.Alias, active, depth+1)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasJWTAllowMissing(ch, active, depth+1) {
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
			if envoyNodeHasJWTAllowMissing(v, active, depth+1) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
}

func envoyNodeHasFailureModeAllow(node *yaml.Node, active map[*yaml.Node]bool, depth int) bool {
	if node == nil {
		return false
	}
	if depth > maxHardeningYAMLDepth {
		return true
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return envoyNodeHasFailureModeAllow(node.Alias, active, depth+1)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if envoyNodeHasFailureModeAllow(ch, active, depth+1) {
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
			if envoyNodeHasFailureModeAllow(v, active, depth+1) {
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

func envoyAuthFilterKind(m *yaml.Node) string {
	if m == nil || m.Kind != yaml.MappingNode {
		return ""
	}
	if disabledNode := yamlMappingValue(m, "disabled"); disabledNode != nil {
		if b, ok := extractEnvoyBoolValue(disabledNode); ok && b {
			return ""
		}
	}
	var tc *yaml.Node
	var typeLower string
	for _, k := range []string{"typed_config", "typedConfig"} {
		if node := yamlMappingValue(m, k); node != nil && node.Kind == yaml.MappingNode {
			tc = node
			if t, ok := yamlPlainStringScalar(yamlMappingValue(node, "@type")); ok {
				typeLower = strings.ToLower(strings.TrimSpace(t))
			}
			break
		}
	}
	// Require an explicit typed_config.@type matching Envoy's jwt_authn or ext_authz HTTP filter
	// (never match arbitrary names such as clusters or virtual hosts, and never per-route configs).
	if tc == nil || typeLower == "" {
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
		if envoyNodeHasJWTAllowMissing(tc, make(map[*yaml.Node]bool), 0) {
			return ""
		}
		return "jwt"
	case strings.Contains(typeLower, "envoy.extensions.filters.http.ext_authz") ||
		strings.Contains(typeLower, "envoy.config.filter.http.ext_authz"):
		if envoyNodeHasFailureModeAllow(tc, make(map[*yaml.Node]bool), 0) {
			return ""
		}
		return "ext-authz"
	default:
		return ""
	}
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
