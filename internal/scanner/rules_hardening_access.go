package scanner

import (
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
	if n == nil || n.HasError() || hclExprHasConditional(n, lang) {
		return hclLocalVal{}, false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return hclLocalVal{hasStr: true, str: s, fullyResolved: true}, true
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
				if anyVal, fullyResolved, ok := hclExprToAnyInScope(argsNode.NamedChild(0), lang, src, scope, depth+1); ok {
					return hclLocalVal{rawAny: anyVal, hasRawAny: true, fullyResolved: fullyResolved}, true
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

func hclExprToAnyInScope(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, depth int) (any, bool, bool) {
	if depth > maxHardeningYAMLDepth {
		return nil, false, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() || hclExprHasConditional(n, lang) {
		return nil, false, false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return s, true, true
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
			return hclLocalValToAny(lv)
		}
		return nil, false, false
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
			v, elemResolved, ok := hclExprToAnyInScope(ch, lang, src, scope, depth+1)
			if !ok {
				allResolved = false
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
			val, valResolved, ok := hclExprToAnyInScope(elem.NamedChild(1), lang, src, scope, depth+1)
			if !ok {
				allResolved = false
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
		if strings.EqualFold(fnName, "jsonencode") && argsNode != nil && argsNode.NamedChildCount() >= 1 {
			return hclExprToAnyInScope(argsNode.NamedChild(0), lang, src, scope, depth+1)
		}
	}
	return nil, false, false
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

func scanTerraformAccessHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	scope := hclEvalScope{locals: collectTFFileLocals(root, lang, src)}
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkBody == nil || len(labels) < 2 {
			continue
		}
		resType, resName := labels[0], labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		if blkType == "data" && resType == "aws_iam_policy_document" {
			scanTFIAMPolicyDocumentData(relPath, resName, startLine, blkBody, lang, src, scope, exempts, fp, isTest, blockAllowPositive)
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
			scanTFIAMPolicyAttr(relPath, resType, resName, startLine, blkBody, "policy", lang, src, scope, exempts, fp, isTest, blockAllowPositive)
		case "aws_iam_role":
			scanTFIAMPolicyAttr(relPath, resType, resName, startLine, blkBody, "assume_role_policy", lang, src, scope, exempts, fp, isTest, blockAllowPositive)
			for _, sub := range hclSubBlocks(blkBody, lang, src, "inline_policy") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				scanTFIAMPolicyAttr(relPath, resType, resName, int(sub.StartPoint().Row)+1, subBody, "policy", lang, src, scope, exempts, fp, isTest, blockAllowPositive)
			}
		}
	}
}

func scanTFAWSSecurityGroup(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	agg := newSGPortCIDRAggregator()
	for idx, ing := range hclSubBlocks(blkBody, lang, src, "ingress") {
		_, _, ingBody := hclBlockHeader(ing, lang, src)
		if ingBody == nil {
			continue
		}
		ingLine := int(ing.StartPoint().Row) + 1
		evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s[%d]", resName, idx), ingLine, startLine, ingBody, lang, src, scope, agg, exempts, fp, isTest, allowPositive)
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
						evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d][%s]", resName, dynIdx, item.key), cLine, startLine, contentBody, lang, src, iterScope, agg, exempts, fp, isTest, allowPositive)
					}
				}
				continue
			}
		}
		// Unresolved or omitted for_each: still inspect content for static permissive ingress,
		// but never credit HasStrictAuthOrMTLS from an unresolved dynamic block.
		for _, contentBlk := range contents {
			_, _, contentBody := hclBlockHeader(contentBlk, lang, src)
			if contentBody == nil {
				continue
			}
			cLine := int(contentBlk.StartPoint().Row) + 1
			evalTFAWSIngressBody(relPath, fmt.Sprintf("aws_security_group.%s.dynamic[%d]", resName, dynIdx), cLine, startLine, contentBody, lang, src, scope, agg, exempts, fp, isTest, false)
		}
	}
	if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(); ok {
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
}

func scanTFAWSSecurityGroupRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	ruleType, present, resolved := hclBodyFirstStaticStringInScope(blkBody, lang, src, "type", scope)
	if !present || !resolved || !strings.EqualFold(ruleType, "ingress") {
		return
	}
	evalTFAWSIngressBody(relPath, "aws_security_group_rule."+resName, startLine, startLine, blkBody, lang, src, scope, nil, exempts, fp, isTest, allowPositive)
}

func scanTFAWSVPCSGIngressRule(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	evalTFAWSIngressBody(relPath, "aws_vpc_security_group_ingress_rule."+resName, startLine, startLine, blkBody, lang, src, scope, nil, exempts, fp, isTest, allowPositive)
}

func evalTFAWSIngressBody(relPath, label string, lineNo, parentLine int, body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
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
			return
		}
		return
	}

	agg.record(exposedPorts, cidrs, false)

	if ((hasRestrictedCIDR || hasSourceSG) && !hasOverlyBroadCIDR) && !hasUnresolved && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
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
		fp.Hardening.HasStrictAuthOrMTLS = true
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
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

// --- Terraform IAM Policy Document & JSON/jsonencode IAM Policies ---

func scanTFIAMPolicyDocumentData(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	stmts := hclSubBlocks(blkBody, lang, src, "statement")
	if len(stmts) == 0 {
		return
	}
	hadViolation := false
	hasUnresolved := false
	hadNotResource := false
	for idx, st := range stmts {
		_, _, stBody := hclBlockHeader(st, lang, src)
		if stBody == nil {
			continue
		}
		stLine := int(st.StartPoint().Row) + 1
		// Terraform defaults aws_iam_policy_document statement effect to "Allow" when omitted.
		effect, hasEffectAttr, effectResolved := hclBodyFirstStaticStringInScope(stBody, lang, src, "effect", scope)
		if hasEffectAttr {
			if !effectResolved {
				hasUnresolved = true
			} else if !strings.EqualFold(effect, "Allow") {
				continue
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
			vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
			resources = append(resources, vals...)
			if !resolved {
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
		for _, pBlk := range hclSubBlocks(stBody, lang, src, "principals") {
			_, _, pBody := hclBlockHeader(pBlk, lang, src)
			if pBody == nil {
				continue
			}
			pType, typePresent, typeResolved := hclBodyFirstStaticStringInScope(pBody, lang, src, "type", scope)
			if typePresent && !typeResolved {
				hasUnresolved = true
			}
			for _, a := range hclBodyAttrs(pBody, lang, src, "identifiers") {
				vals, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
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

		hasCallerConstraint := false
		for _, cBlk := range hclSubBlocks(stBody, lang, src, "condition") {
			_, _, cBody := hclBlockHeader(cBlk, lang, src)
			if cBody == nil {
				continue
			}
			testOp, _, testOK := hclBodyFirstStaticStringInScope(cBody, lang, src, "test", scope)
			varName, _, varOK := hclBodyFirstStaticStringInScope(cBody, lang, src, "variable", scope)
			var condVals []string
			valsOK := true
			for _, a := range hclBodyAttrs(cBody, lang, src, "values") {
				vs, resolved := hclExprResolveStringsInScope(a.expr, lang, src, scope)
				condVals = append(condVals, vs...)
				if !resolved {
					valsOK = false
					hasUnresolved = true
				}
			}
			if testOK && varOK && valsOK && iamConditionConstrainsCaller(testOp, varName, condVals) {
				hasCallerConstraint = true
			}
		}

		hasNotAction := len(notActions) > 0 || hasUnresolvedNotActions
		hasNotResource := len(notResources) > 0 || hasUnresolvedNotResources

		if hasNotAction {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), "not-action", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_actions` (implicitly grants all unlisted AWS actions)", resName, idx+1),
				exempts, fp, isTest)
		}
		if hasNotResource {
			hadNotResource = true
			if sliceHasBroadIAMAction(actions) || hasNotAction {
				hadViolation = true
				emitIAMWildcardFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), "not-resource", stLine, startLine,
					fmt.Sprintf("IAM policy document %q statement #%d uses `Effect: Allow` with `not_resources` and broad/wildcard actions", resName, idx+1),
					exempts, fp, isTest)
			}
		}
		if sliceContainsStar(actions) && sliceContainsStar(resources) {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), "action-resource", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d grants wildcard `Effect: Allow` with `Action: \"*\"` and `Resource: \"*\"`", resName, idx+1),
				exempts, fp, isTest)
		}
		if hasWildcardPrincipal && !hasCallerConstraint {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("data.aws_iam_policy_document.%s[%d]", resName, idx), "principal", stLine, startLine,
				fmt.Sprintf("IAM policy document %q statement #%d grants `Principal: \"*\"` without a caller-constraining `Condition` (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceIp`)", resName, idx+1),
				exempts, fp, isTest)
		}
	}
	if !hadViolation && !hasUnresolved && !hadNotResource && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func scanTFIAMPolicyAttr(relPath, resType, resName string, startLine int, blkBody *gotreesitter.Node, attrName string, lang *gotreesitter.Language, src []byte, scope hclEvalScope, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	for _, a := range hclBodyAttrs(blkBody, lang, src, attrName) {
		if rawJSON, ok := hclExprResolveStringInScope(a.expr, lang, src, scope); ok {
			var doc any
			if err := json.Unmarshal([]byte(rawJSON), &doc); err == nil {
				evalIAMPolicyDoc(relPath, resType+"."+resName, a.lineNo, startLine, doc, exempts, fp, isTest, allowPositive)
			}
			continue
		}
		if val, fullyResolved, ok := hclExprToAnyInScope(a.expr, lang, src, scope, 0); ok {
			evalIAMPolicyDoc(relPath, resType+"."+resName, a.lineNo, startLine, val, exempts, fp, isTest, allowPositive && fullyResolved)
		}
	}
}

func evalIAMPolicyDoc(relPath, label string, lineNo, parentLine int, doc any, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	m, ok := doc.(map[string]any)
	if !ok {
		return
	}
	rawStmts, ok := jsonMapLookup(m, "Statement")
	if !ok {
		return
	}
	var stmts []map[string]any
	switch v := rawStmts.(type) {
	case []any:
		for _, elem := range v {
			if sm, okM := elem.(map[string]any); okM {
				stmts = append(stmts, sm)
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
	hasUnanalyzable := false
	for idx, st := range stmts {
		effRaw, hasEff := jsonMapLookup(st, "Effect")
		if hasEff {
			effStr, okStr := effRaw.(string)
			if !okStr {
				hasUnanalyzable = true
			} else if !strings.EqualFold(strings.TrimSpace(effStr), "Allow") {
				continue
			}
		}

		actions := extractAnyStringSlice(st, "Action")
		notActions := extractAnyStringSlice(st, "NotAction")
		resources := extractAnyStringSlice(st, "Resource")
		notResources := extractAnyStringSlice(st, "NotResource")
		rawNotAction, hasRawNotAction := jsonMapLookup(st, "NotAction")
		rawNotResource, hasRawNotResource := jsonMapLookup(st, "NotResource")
		hasNotAction := len(notActions) > 0 || (hasRawNotAction && rawAnyIsNonEmpty(rawNotAction))
		hasNotResource := len(notResources) > 0 || (hasRawNotResource && rawAnyIsNonEmpty(rawNotResource))

		if len(actions) == 0 && !hasNotAction {
			hasUnanalyzable = true
		}

		hasWildcardPrincipal := iamPrincipalIsWildcard(st)
		hasCallerConstraint := iamHasCallerConstrainingCondition(st)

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
		if hasWildcardPrincipal && !hasCallerConstraint {
			hadViolation = true
			emitIAMWildcardFinding(relPath, fmt.Sprintf("%s[%d]", label, idx), "principal", lineNo, parentLine,
				fmt.Sprintf("IAM policy %q statement #%d grants `Principal: \"*\"` without a caller-constraining `Condition` (e.g. `aws:PrincipalOrgID`, `aws:SourceArn`, `aws:SourceIp`)", label, idx+1),
				exempts, fp, isTest)
		}
	}
	if !hadViolation && !hadNotResource && !hasUnanalyzable && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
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
		Remediation: "Apply least-privilege IAM permissions with explicit actions (avoiding `Allow` + `NotAction`/`NotResource`), scoped resource ARNs, and explicit principals or caller-constraining `Condition` keys (`aws:PrincipalOrgID`, `aws:PrincipalAccount`, `aws:SourceArn`, `aws:SourceIp`).",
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

func isCallerConstrainingConditionKey(keyLower string) bool {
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
		"aws:username",
		"aws:vpcsourceip":
		return true
	default:
		return strings.HasPrefix(keyLower, "aws:principaltag/") && len(keyLower) > len("aws:principaltag/")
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
	if isSourceIPKey && cidrListCoversInternet(values) {
		return false
	}
	for _, rawVal := range values {
		v := strings.TrimSpace(rawVal)
		if v == "" || v == "*" || strings.Trim(v, "*?") == "" {
			return false
		}
		if isGlobOp && strings.ContainsAny(v, "*?") {
			return false
		}
		if isSourceIPKey && (isPublicCIDR(v) || isOverlyBroadCIDR(v)) {
			return false
		}
	}
	return true
}

func iamHasCallerConstrainingCondition(st map[string]any) bool {
	raw, ok := jsonMapLookup(st, "Condition")
	if !ok || raw == nil {
		return false
	}
	cm, okM := raw.(map[string]any)
	if !okM || len(cm) == 0 {
		return false
	}
	for op, condObj := range cm {
		kvMap, okKV := condObj.(map[string]any)
		if !okKV {
			continue
		}
		for key, valRaw := range kvMap {
			vals := anyToStringSlice(valRaw)
			if iamConditionConstrainsCaller(op, key, vals) {
				return true
			}
		}
	}
	return false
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
					for idx, elem := range ing.Content {
						rule := resolveYAMLAlias(elem)
						if rule != nil && rule.Kind == yaml.MappingNode {
							evalCFNSGIngressRule(relPath, fmt.Sprintf("%s[%d]", resName, idx), maxLine(rule.Line, parentLine), parentLine, rule, agg, exempts, fp, isTest, allowPositive)
						}
					}
					if sp, cs, ok := agg.firstUnflaggedInternetCoveredPort(); ok {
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
				}
			case strings.EqualFold(typeVal, "AWS::EC2::SecurityGroupIngress"):
				evalCFNSGIngressRule(relPath, resName, parentLine, parentLine, props, nil, exempts, fp, isTest, allowPositive)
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

func evalCFNSGIngressRule(relPath, label string, lineNo, parentLine int, rule *yaml.Node, agg *sgPortCIDRAggregator, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	var cidrs []string
	if v, ok := yamlPlainStringScalar(yamlMappingValue(rule, "CidrIp")); ok && v != "" {
		cidrs = append(cidrs, v)
	}
	if v, ok := yamlPlainStringScalar(yamlMappingValue(rule, "CidrIpv6")); ok && v != "" {
		cidrs = append(cidrs, v)
	}
	hasSourceSG := yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupId")) ||
		yamlHasNonEmptyValue(yamlMappingValue(rule, "SourceSecurityGroupName"))

	proto, _ := yamlPlainStringScalar(yamlMappingValue(rule, "IpProtocol"))
	fromPort, hasFrom := yamlPlainIntScalar(yamlMappingValue(rule, "FromPort"))
	toPort, hasTo := yamlPlainIntScalar(yamlMappingValue(rule, "ToPort"))
	exposedPorts := sensitivePortsExposedByRange(fromPort, toPort, hasFrom && hasTo, proto)

	var publicMatched []string
	hasRestricted := false
	hasOverlyBroad := false
	for _, c := range cidrs {
		if isPublicCIDR(c) {
			publicMatched = append(publicMatched, c)
		} else if strings.TrimSpace(c) != "" {
			if isOverlyBroadCIDR(c) {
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
			return
		}
		return
	}

	agg.record(exposedPorts, cidrs, false)

	if ((hasRestricted || hasSourceSG) && !hasOverlyBroad) && allowPositive {
		fp.Hardening.HasStrictAuthOrMTLS = true
	}
}

func evalCFNYAMLIAMPolicyNode(relPath, label string, parentLine int, polNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	polNode = resolveYAMLAlias(polNode)
	if polNode == nil {
		return
	}
	if polNode.Kind == yaml.ScalarNode {
		if raw, ok := yamlPlainStringScalar(polNode); ok {
			var doc any
			if err := json.Unmarshal([]byte(raw), &doc); err == nil {
				evalIAMPolicyDoc(relPath, label, maxLine(polNode.Line, parentLine), parentLine, doc, exempts, fp, isTest, allowPositive)
			}
		}
		return
	}
	if doc := yamlNodeToAny(polNode, make(map[*yaml.Node]bool), 0); doc != nil {
		evalIAMPolicyDoc(relPath, label, maxLine(polNode.Line, parentLine), parentLine, doc, exempts, fp, isTest, allowPositive)
	}
}

func yamlNodeToAny(node *yaml.Node, active map[*yaml.Node]bool, depth int) any {
	if node == nil || depth > maxHardeningYAMLDepth {
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return nil
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return yamlNodeToAny(node.Alias, active, depth+1)
	}
	switch node.Kind {
	case yaml.DocumentNode:
		if len(node.Content) > 0 {
			return yamlNodeToAny(node.Content[0], active, depth+1)
		}
		return nil
	case yaml.MappingNode:
		out := make(map[string]any, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			out[k.Value] = yamlNodeToAny(node.Content[i+1], active, depth+1)
		}
		return out
	case yaml.SequenceNode:
		out := make([]any, 0, len(node.Content))
		for _, ch := range node.Content {
			out = append(out, yamlNodeToAny(ch, active, depth+1))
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

// --- Istio PeerAuthentication Pillar 4 ---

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
		resName := k8sMetadataName(root, "peerauthentication")

		if mtls := yamlMappingValue(spec, "mtls"); mtls != nil && mtls.Kind == yaml.MappingNode {
			if modeNode := yamlMappingValue(mtls, "mode"); modeNode != nil {
				if mode, ok := yamlPlainStringScalar(modeNode); ok {
					evalIstioHardeningMTLSMode(relPath, resName, "", modeNode.Line, mtls.Line, mode, exempts, fp, isTest, allowPositive)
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
						evalIstioHardeningMTLSMode(relPath, resName, portLabel, modeNode.Line, portVal.Line, mode, exempts, fp, isTest, allowPositive)
					}
				}
			}
		}
	}
}

func evalIstioHardeningMTLSMode(relPath, resName, portLabel string, lineNo, parentLine int, mode string, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	upper := strings.ToUpper(strings.TrimSpace(mode))
	switch upper {
	case "STRICT":
		if allowPositive {
			fp.Hardening.HasStrictAuthOrMTLS = true
		}
	case "PERMISSIVE", "DISABLE":
		fp.Hardening.HasWeakAccessControl = true
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, parentLine)
		target := resName
		if portLabel != "" {
			target = resName + ":" + portLabel
		}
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
	denyAllRestricted bool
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
		case "allow", "deny":
			hasAccessRule = true
		}
	}
	if hasAccessRule {
		// In Nginx, allow/deny directives in a child block replace inherited allow/deny rules.
		sawPublicAllow := false
		var allowedCIDRs []string
		restricted := false
		for _, d := range list {
			if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
				continue
			}
			arg0 := strings.ToLower(strings.TrimSpace(d.Args[0]))
			switch strings.ToLower(d.Directive) {
			case "allow":
				if arg0 == "all" || isPublicCIDR(arg0) || isOverlyBroadCIDR(arg0) {
					sawPublicAllow = true
				} else if arg0 != "" {
					allowedCIDRs = append(allowedCIDRs, arg0)
				}
			case "deny":
				if arg0 == "all" && !sawPublicAllow && !cidrListCoversInternet(allowedCIDRs) {
					restricted = true
				}
			}
		}
		out.denyAllRestricted = restricted
	}
	return out
}

func (s nginxAuthState) isProtected() bool {
	return s.authBasicOn || s.authRequestOn || s.sslVerifyClientOn || s.denyAllRestricted
}

func scanNginxAccessHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	var walk func(list crossplane.Directives, inherited nginxAuthState)
	walk = func(list crossplane.Directives, inherited nginxAuthState) {
		scopeState := inherited.applyScope(list)
		for _, d := range list {
			if d == nil || d.IsComment() {
				continue
			}
			name := strings.ToLower(d.Directive)
			if !d.IsBlock() {
				switch name {
				case "ssl_verify_client":
					if len(d.Args) == 0 {
						continue
					}
					val := strings.ToLower(strings.TrimSpace(d.Args[0]))
					switch val {
					case "on":
						if parseOK {
							fp.Hardening.HasStrictAuthOrMTLS = true
						}
					case "off", "optional_no_ca":
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := exempts.lookup(d.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-ssl-verify-client:%d:%s", d.Line, val)),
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
				case "auth_request":
					if len(d.Args) > 0 && !strings.EqualFold(strings.TrimSpace(d.Args[0]), "off") {
						if parseOK {
							fp.Hardening.HasStrictAuthOrMTLS = true
						}
					}
				}
				continue
			}

			switch name {
			case "location":
				locPath := extractNginxLocationPath(d.Args)
				locState := scopeState.applyScope(d.Block)
				if isSensitiveEndpointPath(locPath) {
					if locState.isProtected() {
						if parseOK {
							fp.Hardening.HasStrictAuthOrMTLS = true
						}
					} else {
						fp.Hardening.HasWeakAccessControl = true
						exempt, exemptNote := exempts.lookup(d.Line)
						fp.Findings = append(fp.Findings, model.Finding{
							Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("nginx-sensitive-loc:%d:%s", d.Line, locPath)),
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
				walk(d.Block, locState)
			default:
				walk(d.Block, scopeState)
			}
		}
	}
	walk(rootDirs, nginxAuthState{})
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
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		ctxIdx := 0
		walkEnvoyAccessNode(relPath, root, 0, active, &ctxIdx, exempts, fp, isTest, allowPositive)
	}
}

func walkEnvoyAccessNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, ctxIdx *int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyAccessNode(relPath, node.Alias, depth+1, active, ctxIdx, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkEnvoyAccessNode(relPath, ch, depth+1, active, ctxIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy jwt_authn or ext_authz HTTP filters.
		if isEnvoyAuthFilter(node) && allowPositive {
			fp.Hardening.HasStrictAuthOrMTLS = true
		}

		// Inspect DownstreamTlsContext require_client_certificate.
		if reqNode := findEnvoyRequireClientCert(node); reqNode != nil {
			*ctxIdx++
			if reqVal, ok := extractEnvoyBoolValue(reqNode); ok {
				if reqVal {
					if allowPositive {
						fp.Hardening.HasStrictAuthOrMTLS = true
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
			walkEnvoyAccessNode(relPath, node.Content[i+1], depth+1, active, ctxIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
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

func isEnvoyAuthFilter(m *yaml.Node) bool {
	checkToken := func(s string) bool {
		l := strings.ToLower(strings.TrimSpace(s))
		return strings.Contains(l, "jwt_authn") || strings.Contains(l, "ext_authz")
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(m, "name")); ok && checkToken(name) {
		return true
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		if tc := yamlMappingValue(m, k); tc != nil && tc.Kind == yaml.MappingNode {
			if t, ok := yamlPlainStringScalar(yamlMappingValue(tc, "@type")); ok && checkToken(t) {
				return true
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

func k8sIngressHasStrictAuth(root, anns *yaml.Node, ingNS string, traefikMWs []k8sTraefikMiddlewareSpec, ingressClasses map[string]string) bool {
	annMap := k8sIngressAnnotationMap(anns)
	if len(annMap) == 0 {
		return false
	}
	ctrl := k8sIngressController(yamlMappingValue(root, "metadata"), yamlMappingValue(root, "spec"), ingressClasses)
	switch ctrl {
	case "nginx":
		// 1. NGINX Ingress external auth-url (auth-signin alone does NOT enforce authentication).
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-url"]) {
			return true
		}
		// 2. NGINX Ingress basic/digest auth requires BOTH auth-type AND auth-secret.
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-type"]) &&
			isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-secret"]) {
			return true
		}
		// 3. NGINX Ingress client-certificate mTLS requires auth-tls-secret AND auth-tls-verify-client: "on".
		if isActiveAuthAnnotationVal(annMap["nginx.ingress.kubernetes.io/auth-tls-secret"]) &&
			strings.EqualFold(annMap["nginx.ingress.kubernetes.io/auth-tls-verify-client"], "on") {
			return true
		}
	case "alb":
		// 4. AWS ALB Ingress auth-type (cognito / oidc) when using the ALB controller.
		albAuth := strings.ToLower(annMap["alb.ingress.kubernetes.io/auth-type"])
		if albAuth == "cognito" || albAuth == "oidc" {
			return true
		}
	case "traefik":
		// 5. Traefik Ingress middleware explicitly resolved to a forwardAuth/basicAuth/digestAuth Middleware CRD.
		if mwAnn := annMap["traefik.ingress.kubernetes.io/router.middlewares"]; mwAnn != "" {
			if resolveK8sTraefikMiddlewareAnnotation(mwAnn, ingNS, traefikMWs, func(mw k8sTraefikMiddlewareSpec) bool {
				return mw.hasAuth
			}) {
				return true
			}
		}
	}
	return false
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
		ingNS, _ := yamlPlainStringScalar(yamlMappingValue(meta, "namespace"))

		hasAuthAnn := k8sIngressHasStrictAuth(root, anns, ingNS, traefikMWs, ingressClasses)

		if hasAuthAnn && allowPositive {
			fp.Hardening.HasStrictAuthOrMTLS = true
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
					Fingerprint: policy.Fingerprint(policy.RuleHardeningAccess, relPath, fmt.Sprintf("k8s-ingress-auth:%s:%s", name, pVal)),
					RuleID:      policy.RuleHardeningAccess,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Kubernetes Ingress %q exposes sensitive path %q without controller-enforced authentication annotations", name, pVal),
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
