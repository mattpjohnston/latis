package scanner

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
	"golang.org/x/text/unicode/norm"
)

type tfTargetedEvalStatus uint8

const (
	tfTargetedUnresolved tfTargetedEvalStatus = iota
	tfTargetedResolved
	// tfTargetedNotFound represents a clean static lookup failure (missing key on a
	// static object, out-of-bounds/negative index on a concrete tuple, or format/empty-list
	// evaluation error) that Terraform's `try(...)` catches while failing closed outside `try`.
	tfTargetedNotFound
	// tfTargetedAmbiguous represents a fail-closed ambiguity (duplicate local/object keys,
	// dynamic object key, syntax error, or non-EGRESS ternary branch).
	tfTargetedAmbiguous
)

type tfTargetedEvalState struct {
	lang          *gotreesitter.Language
	src           []byte
	lm            *tfTargetedLocalMap
	visiting      map[string]bool
	visits        int
	objElemBudget int
	inTry         int
}

const (
	maxTargetedDepth            = 16
	maxTargetedVisits           = 32
	maxTargetedCollElemsPerNode = 256
	maxTargetedCollElemsTotal   = 1024
	maxTargetedStrLen           = 4096
	maxTargetedFormatWidth      = 256
	maxTargetedJoinElems        = 64
)

func hclNonCommentNamedChildren(n *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
	if n == nil {
		return nil
	}
	count := n.NamedChildCount()
	if count == 0 {
		return nil
	}
	out := make([]*gotreesitter.Node, 0, count)
	for i := 0; i < count; i++ {
		ch := n.NamedChild(i)
		if ch == nil || ch.Type(lang) == "comment" {
			continue
		}
		out = append(out, ch)
	}
	return out
}

func hclTargetedFunctionCallNameAndArgs(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, []*gotreesitter.Node, bool) {
	fnName, rawArgs, ok := hclFunctionCallNameAndArgs(n, lang, src)
	if !ok {
		return "", nil, false
	}
	args := make([]*gotreesitter.Node, 0, len(rawArgs))
	for _, a := range rawArgs {
		if a == nil {
			continue
		}
		t := a.Type(lang)
		if t == "comment" {
			continue
		}
		if t == "ellipsis" {
			// Function call expansion (`fn(list...)`) is not statically expanded.
			return "", nil, false
		}
		args = append(args, a)
	}
	return fnName, args, true
}

func hclTargetedExactStaticString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, tfTargetedEvalStatus, bool) {
	n := hclTargetedUnwrapParens(expr, lang)
	if n == nil {
		return "", tfTargetedUnresolved, false
	}
	if n.HasError() {
		return "", tfTargetedAmbiguous, true
	}
	var strNode *gotreesitter.Node
	switch n.Type(lang) {
	case "literal_value":
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) == 1 && kids[0].Type(lang) == "string_lit" {
			strNode = kids[0]
		}
	case "string_lit", "quoted_template", "heredoc_template":
		strNode = n
	case "template_expr":
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) == 1 {
			switch kids[0].Type(lang) {
			case "quoted_template", "string_lit", "heredoc_template":
				strNode = kids[0]
			}
		}
	}
	if strNode == nil {
		return "", tfTargetedUnresolved, false
	}
	if strNode.HasError() {
		return "", tfTargetedAmbiguous, true
	}
	for i := 0; i < strNode.ChildCount(); i++ {
		ch := strNode.Child(i)
		switch ch.Type(lang) {
		case "template_interpolation", "template_directive":
			return "", tfTargetedUnresolved, false
		default:
			if ch.IsError() || ch.HasError() {
				return "", tfTargetedAmbiguous, true
			}
		}
	}
	// Pre-unescape byte-span guard prevents allocating huge strings from oversized static literals.
	if strNode.EndByte() > strNode.StartByte() && int(strNode.EndByte()-strNode.StartByte()) > maxTargetedStrLen*10+16 {
		return "", tfTargetedUnresolved, true
	}
	s, ok := hclExactStaticString(strNode, lang, src)
	if !ok {
		if strNode.Type(lang) == "quoted_template" || strNode.Type(lang) == "heredoc_template" {
			return "", tfTargetedUnresolved, false
		}
		return "", tfTargetedAmbiguous, true
	}
	if len(s) > maxTargetedStrLen || isTFInterpString(s) {
		return "", tfTargetedUnresolved, true
	}
	return s, tfTargetedResolved, true
}

func hclTargetedSingleInterpExpr(expr *gotreesitter.Node, lang *gotreesitter.Language) (*gotreesitter.Node, bool) {
	cur := expr
	peeled := false
	for depth := 0; depth < maxTargetedDepth; depth++ {
		tmpl, isHeredoc := hclExprTemplateNode(cur, lang)
		if tmpl == nil || tmpl.HasError() || isHeredoc {
			break
		}
		var startNode, endNode, interpNode *gotreesitter.Node
		valid := true
		for i := 0; i < tmpl.ChildCount(); i++ {
			ch := tmpl.Child(i)
			switch ch.Type(lang) {
			case "quoted_template_start":
				startNode = ch
			case "quoted_template_end":
				endNode = ch
			case "template_interpolation":
				if interpNode != nil {
					valid = false
				}
				interpNode = ch
			default:
				valid = false
			}
			if !valid {
				break
			}
		}
		if !valid || startNode == nil || endNode == nil || interpNode == nil {
			break
		}
		// Require zero raw bytes around `${...}` so leading/trailing whitespace is preserved.
		if startNode.EndByte() != interpNode.StartByte() || interpNode.EndByte() != endNode.StartByte() {
			break
		}
		inner := hclTemplateInterpExpr(interpNode, lang)
		if inner == nil {
			break
		}
		cur = inner
		peeled = true
	}
	if !peeled {
		return nil, false
	}
	return cur, true
}

func hclRatExactInBigFloat512(r *big.Rat) bool {
	if r == nil || r.Sign() == 0 {
		return true
	}
	den := r.Denom()
	if den.Sign() <= 0 || new(big.Int).And(den, new(big.Int).Sub(den, big.NewInt(1))).Sign() != 0 {
		return false
	}
	return new(big.Int).Abs(r.Num()).BitLen() <= 512
}

func hclEvalTargetedRat(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (tfTargetedNumber, bool) {
	if depth > maxHCLStaticArithDepth {
		return tfTargetedNumber{}, false
	}
	n = hclUnwrapExpr(n, lang)
	if n == nil || n.HasError() {
		return tfTargetedNumber{}, false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "numeric_lit" {
			raw := strings.TrimSpace(n.NamedChild(0).Text(src))
			if len(raw) > 100 {
				return tfTargetedNumber{}, false
			}
			r, ok := hclParseStaticRatLit(raw)
			if !ok {
				return tfTargetedNumber{}, false
			}
			return tfTargetedNumber{rat: r, inexactBinary: !hclRatExactInBigFloat512(r)}, true
		}
	case "numeric_lit":
		raw := strings.TrimSpace(n.Text(src))
		if len(raw) > 100 {
			return tfTargetedNumber{}, false
		}
		r, ok := hclParseStaticRatLit(raw)
		if !ok {
			return tfTargetedNumber{}, false
		}
		return tfTargetedNumber{rat: r, inexactBinary: !hclRatExactInBigFloat512(r)}, true
	case "operation":
		if n.NamedChildCount() == 1 {
			return hclEvalTargetedRat(n.NamedChild(0), lang, src, depth+1)
		}
	case "unary_operation":
		if n.ChildCount() >= 2 && n.NamedChildCount() == 1 {
			op := strings.TrimSpace(n.Child(0).Text(src))
			inner, ok := hclEvalTargetedRat(n.NamedChild(0), lang, src, depth+1)
			if !ok {
				return tfTargetedNumber{}, false
			}
			if op == "-" {
				res := new(big.Rat).Neg(inner.rat)
				if !hclRatWithinBitLimit(res) {
					return tfTargetedNumber{}, false
				}
				return tfTargetedNumber{
					rat:           res,
					negZero:       res.Sign() == 0 && !inner.negZero,
					fromArith:     inner.fromArith,
					inexactBinary: inner.inexactBinary,
				}, true
			}
			if op == "+" {
				return inner, true
			}
			return tfTargetedNumber{}, false
		}
	case "binary_operation":
		if n.NamedChildCount() == 2 {
			lhs, okL := hclEvalTargetedRat(n.NamedChild(0), lang, src, depth+1)
			rhs, okR := hclEvalTargetedRat(n.NamedChild(1), lang, src, depth+1)
			if !okL || !okR {
				return tfTargetedNumber{}, false
			}
			lhsNeg := lhs.rat.Sign() < 0 || (lhs.rat.Sign() == 0 && lhs.negZero)
			rhsNeg := rhs.rat.Sign() < 0 || (rhs.rat.Sign() == 0 && rhs.negZero)
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if ch.IsNamed() {
					continue
				}
				var res *big.Rat
				negZero := false
				switch strings.TrimSpace(ch.Text(src)) {
				case "+":
					res = new(big.Rat).Add(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && lhs.negZero && rhs.negZero
				case "-":
					res = new(big.Rat).Sub(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && lhs.negZero && !rhs.negZero
				case "*":
					res = new(big.Rat).Mul(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && (lhsNeg != rhsNeg)
				case "/":
					if rhs.rat.Sign() == 0 {
						return tfTargetedNumber{}, false
					}
					res = new(big.Rat).Quo(lhs.rat, rhs.rat)
					negZero = res.Sign() == 0 && (lhsNeg != rhsNeg)
				case "%":
					if rhs.rat.Sign() == 0 {
						return tfTargetedNumber{}, false
					}
					qRat := new(big.Rat).Quo(lhs.rat, rhs.rat)
					qInt := new(big.Int).Quo(qRat.Num(), qRat.Denom())
					prod := new(big.Rat).Mul(new(big.Rat).SetInt(qInt), rhs.rat)
					res = new(big.Rat).Sub(lhs.rat, prod)
					if res.Sign() == 0 && lhsNeg {
						// Signed-zero modulo depends on operand signs (`-0 % -1 == 0`, `-0 % 1 == -0`).
						return tfTargetedNumber{}, false
					}
					negZero = false
				default:
					continue
				}
				if !hclRatWithinBitLimit(res) {
					return tfTargetedNumber{}, false
				}
				return tfTargetedNumber{
					rat:           res,
					negZero:       negZero,
					fromArith:     true,
					inexactBinary: lhs.inexactBinary || rhs.inexactBinary || !hclRatExactInBigFloat512(res),
				}, true
			}
		}
	}
	return tfTargetedNumber{}, false
}

func tfTargetedNumberToExactInt(n tfTargetedNumber) (int, bool) {
	if n.rat == nil || !n.rat.IsInt() {
		return 0, false
	}
	num := n.rat.Num()
	if !num.IsInt64() {
		return 0, false
	}
	iv := num.Int64()
	if iv < int64(minIntVal) || iv > int64(maxIntVal) {
		return 0, false
	}
	return int(iv), true
}

const (
	minIntVal = -1 << (strconv.IntSize - 1)
	maxIntVal = 1<<(strconv.IntSize-1) - 1
)

func formatTFTargetedNumber(n tfTargetedNumber) (string, bool) {
	if n.rat == nil {
		return "", false
	}
	// OpenTofu evaluates binary arithmetic in 512-bit binary float (`cty`/big.Float),
	// so any arithmetic touching non-exact binary values (including exact rational
	// cancellations like `0.3 - 0.2 - 0.1`) may carry a nonzero residual; fail closed.
	if n.fromArith && n.inexactBinary {
		return "", false
	}
	if n.rat.Sign() == 0 {
		if n.negZero {
			return "-0", true
		}
		return "0", true
	}
	if n.rat.IsInt() {
		s := n.rat.Num().String()
		if len(s) > maxTargetedStrLen {
			return "", false
		}
		return s, true
	}
	neg := n.rat.Sign() < 0
	num := new(big.Int).Abs(n.rat.Num())
	den := new(big.Int).Set(n.rat.Denom())
	if !hclRatWithinBitLimit(n.rat) {
		return "", false
	}
	// Factor powers of 2 and 5 from the reduced denominator to format exact terminating decimals
	// matching OpenTofu's arbitrary-precision decimal string conversion.
	two := big.NewInt(2)
	five := big.NewInt(5)
	rem := new(big.Int)
	twos, fives := 0, 0
	for {
		q, r := new(big.Int).QuoRem(den, two, rem)
		if r.Sign() != 0 {
			break
		}
		den = q
		twos++
		if twos > 350 {
			return "", false
		}
	}
	for {
		q, r := new(big.Int).QuoRem(den, five, rem)
		if r.Sign() != 0 {
			break
		}
		den = q
		fives++
		if fives > 350 {
			return "", false
		}
	}
	if den.Cmp(big.NewInt(1)) != 0 {
		return "", false
	}
	scale := twos
	if fives > scale {
		scale = fives
	}
	if scale > twos {
		pow := new(big.Int).Exp(two, big.NewInt(int64(scale-twos)), nil)
		num.Mul(num, pow)
	} else if scale > fives {
		pow := new(big.Int).Exp(five, big.NewInt(int64(scale-fives)), nil)
		num.Mul(num, pow)
	}
	digits := num.String()
	// OpenTofu/cty formats non-integer binary floats via 512-bit precision decimal conversion,
	// so very long expansions (e.g. 2^-224) can round differently than exact rational expansion.
	if scale > 64 || len(digits) > 64 {
		return "", false
	}
	var s string
	if len(digits) <= scale {
		s = "0." + strings.Repeat("0", scale-len(digits)) + digits
	} else {
		split := len(digits) - scale
		s = digits[:split] + "." + digits[split:]
	}
	s = strings.TrimRight(s, "0")
	s = strings.TrimSuffix(s, ".")
	if neg {
		s = "-" + s
	}
	if len(s) > maxTargetedStrLen {
		return "", false
	}
	return s, true
}

// parseTFStrictIndexInt parses OpenTofu's string-to-sequence-index coercion: exact decimal
// syntax with no surrounding whitespace, yielding a whole integer (e.g. "0.0", "+0", "-0", "0e0").
// It distinguishes invalid syntax (`tfTargetedNotFound`) from exceeded internal parser bounds
// (`tfTargetedUnresolved`) so `try(...)` never falls back on valid oversized literals like "0e321".
func parseTFStrictIndexInt(s string) (int, tfTargetedEvalStatus) {
	if s == "" || strings.TrimSpace(s) != s {
		return 0, tfTargetedNotFound
	}
	if len(s) > 100 {
		return 0, tfTargetedUnresolved
	}
	i := 0
	if s[i] == '+' || s[i] == '-' {
		i++
	}
	intDigits := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		intDigits++
		i++
	}
	fracDigits := 0
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			fracDigits++
			i++
		}
	}
	expDigits := -1
	if intDigits+fracDigits > 0 && i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		expDigits = 0
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			expDigits++
			i++
		}
	}
	if intDigits+fracDigits == 0 || expDigits == 0 || i != len(s) {
		if _, _, err10 := big.ParseFloat(s, 10, 512, big.ToNearestEven); err10 == nil {
			return 0, tfTargetedUnresolved
		}
		if _, _, err0 := big.ParseFloat(s, 0, 512, big.ToNearestEven); err0 == nil {
			return 0, tfTargetedUnresolved
		}
		return 0, tfTargetedNotFound
	}
	r, ok := hclParseStaticRatLit(s)
	if !ok {
		return 0, tfTargetedUnresolved
	}
	iv, ok := tfTargetedNumberToExactInt(tfTargetedNumber{rat: r})
	if !ok {
		return 0, tfTargetedNotFound
	}
	return iv, tfTargetedResolved
}

func hclTargetedObjectLookup(objNode *gotreesitter.Node, field string, lang *gotreesitter.Language, src []byte, objElemBudget *int) (valExpr *gotreesitter.Node, status tfTargetedEvalStatus) {
	if objNode == nil || objNode.HasError() {
		return nil, tfTargetedAmbiguous
	}
	if objNode.NamedChildCount() > maxTargetedCollElemsPerNode {
		return nil, tfTargetedUnresolved
	}
	canonField := hclCanonicalObjectKey(field)
	seen := make(map[string]bool, objNode.NamedChildCount())
	var matched *gotreesitter.Node
	for i := 0; i < objNode.NamedChildCount(); i++ {
		*objElemBudget++
		if *objElemBudget > maxTargetedCollElemsTotal {
			return nil, tfTargetedUnresolved
		}
		elem := objNode.NamedChild(i)
		if elem.HasError() {
			return nil, tfTargetedAmbiguous
		}
		if elem.Type(lang) != "object_elem" {
			continue
		}
		elemKids := hclNonCommentNamedChildren(elem, lang)
		if len(elemKids) < 2 {
			continue
		}
		rawKey := elemKids[0]
		if rawKey == nil || rawKey.HasError() {
			return nil, tfTargetedAmbiguous
		}
		var key string
		keyStatic := false
		rawKeyKids := hclNonCommentNamedChildren(rawKey, lang)
		if rawKey.Type(lang) == "variable_expr" ||
			(rawKey.Type(lang) == "expression" && len(rawKeyKids) == 1 && rawKeyKids[0].Type(lang) == "variable_expr") {
			ve := rawKey
			if rawKey.Type(lang) == "expression" {
				ve = rawKeyKids[0]
			}
			if ident := hclNodeIdentifierText(ve, lang, src); ident != "" {
				key = ident
				keyStatic = true
			}
		} else if s, strSt, isStr := hclTargetedExactStaticString(rawKey, lang, src); isStr {
			if strSt != tfTargetedResolved {
				return nil, strSt
			}
			key = s
			keyStatic = true
		}
		if !keyStatic {
			return nil, tfTargetedAmbiguous
		}
		key = hclCanonicalObjectKey(key)
		if seen[key] {
			return nil, tfTargetedAmbiguous
		}
		seen[key] = true
		if key == canonField {
			matched = elemKids[1]
		}
	}
	if matched == nil {
		return nil, tfTargetedNotFound
	}
	return matched, tfTargetedResolved
}

func hclTargetedTupleElems(tupleNode *gotreesitter.Node, lang *gotreesitter.Language, objElemBudget *int) ([]*gotreesitter.Node, tfTargetedEvalStatus) {
	if tupleNode == nil || tupleNode.HasError() || tupleNode.Type(lang) != "tuple" {
		return nil, tfTargetedAmbiguous
	}
	if tupleNode.NamedChildCount() > maxTargetedCollElemsPerNode {
		return nil, tfTargetedUnresolved
	}
	elems := make([]*gotreesitter.Node, 0, tupleNode.NamedChildCount())
	for i := 0; i < tupleNode.NamedChildCount(); i++ {
		*objElemBudget++
		if *objElemBudget > maxTargetedCollElemsTotal {
			return nil, tfTargetedUnresolved
		}
		ch := tupleNode.NamedChild(i)
		if ch.HasError() {
			return nil, tfTargetedAmbiguous
		}
		t := ch.Type(lang)
		if t == "tuple_start" || t == "tuple_end" || t == "comment" || t != "expression" {
			continue
		}
		elems = append(elems, ch)
	}
	return elems, tfTargetedResolved
}

// resolveTFTargetedLocalString performs a strictly bounded O(1)-budget resolution of a single
// HCL expression's `local.*` dependency chain, static numeric/string indexing, template strings,
// and deterministic constant string functions (ignoring unrelated locals that caused
// collectTFFileLocalsWithBudget to exceed its file-wide visit budget).
// Returns (val, resolved, ambiguous), where ambiguous=true signals a duplicate local key,
// duplicate/dynamic object key, syntax error, out-of-bounds/negative static index, or
// non-EGRESS ternary branch that must fail closed.
func resolveTFTargetedLocalString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, lm *tfTargetedLocalMap) (string, bool, bool) {
	st := &tfTargetedEvalState{
		lang:     lang,
		src:      src,
		lm:       lm,
		visiting: make(map[string]bool, 8),
	}
	val, status := st.evalString(expr, nil, 0)
	switch status {
	case tfTargetedResolved:
		return val, true, false
	case tfTargetedAmbiguous, tfTargetedNotFound:
		return "", false, true
	default:
		return "", false, false
	}
}

func hclTargetedUnwrapParens(expr *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	n := expr
	for depth := 0; n != nil && depth < maxTargetedDepth*2; depth++ {
		t := n.Type(lang)
		if t != "expression" && t != "parenthesized_expression" {
			break
		}
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) != 1 {
			break
		}
		n = kids[0]
	}
	return n
}

func (st *tfTargetedEvalState) evalPostfixSteps(children []*gotreesitter.Node, startIdx int, depth int) ([]tfTargetedStep, tfTargetedEvalStatus) {
	if depth > maxTargetedDepth {
		return nil, tfTargetedUnresolved
	}
	count := len(children) - startIdx
	if count <= 0 {
		return nil, tfTargetedResolved
	}
	if count > maxTargetedDepth {
		return nil, tfTargetedUnresolved
	}
	steps := make([]tfTargetedStep, 0, count)
	for i := startIdx; i < len(children); i++ {
		ch := children[i]
		if ch == nil || ch.HasError() {
			return nil, tfTargetedAmbiguous
		}
		switch ch.Type(st.lang) {
		case "get_attr":
			field := hclNodeIdentifierText(ch, st.lang, st.src)
			if field == "" {
				return nil, tfTargetedUnresolved
			}
			steps = append(steps, tfTargetedStep{kind: tfStepAttr, key: hclCanonicalObjectKey(field)})
		case "index":
			idxKids := hclNonCommentNamedChildren(ch, st.lang)
			if len(idxKids) != 1 {
				return nil, tfTargetedUnresolved
			}
			inner := idxKids[0]
			if inner == nil || inner.HasError() {
				return nil, tfTargetedAmbiguous
			}
			switch inner.Type(st.lang) {
			case "new_index":
				newIdxKids := hclNonCommentNamedChildren(inner, st.lang)
				if len(newIdxKids) != 1 {
					return nil, tfTargetedUnresolved
				}
				keyExpr := newIdxKids[0]
				if keyExpr == nil || keyExpr.HasError() {
					return nil, tfTargetedAmbiguous
				}
				if hclExprIsNull(hclTargetedUnwrapParens(keyExpr, st.lang), st.lang, st.src) {
					return nil, tfTargetedNotFound
				}
				if nv, numSt := st.evalNumber(keyExpr, depth+1); numSt == tfTargetedResolved {
					steps = append(steps, tfTargetedStep{kind: tfStepNumber, num: nv})
					continue
				} else if numSt == tfTargetedAmbiguous || numSt == tfTargetedNotFound {
					return nil, numSt
				}
				if bv, boolSt := st.evalBool(keyExpr, depth+1); boolSt == tfTargetedResolved {
					steps = append(steps, tfTargetedStep{kind: tfStepBool, boolVal: bv})
					continue
				} else if boolSt == tfTargetedAmbiguous || boolSt == tfTargetedNotFound {
					return nil, boolSt
				}
				if s, strSt := st.evalString(keyExpr, nil, depth+1); strSt == tfTargetedResolved {
					steps = append(steps, tfTargetedStep{kind: tfStepString, key: s})
					continue
				} else if strSt == tfTargetedAmbiguous || strSt == tfTargetedNotFound {
					return nil, strSt
				}
				return nil, tfTargetedUnresolved
			case "legacy_index":
				raw := strings.TrimPrefix(strings.TrimSpace(inner.Text(st.src)), ".")
				idx, err := strconv.Atoi(raw)
				if err != nil {
					return nil, tfTargetedNotFound
				}
				steps = append(steps, tfTargetedStep{kind: tfStepLegacyIndex, index: idx})
			default:
				return nil, tfTargetedUnresolved
			}
		default:
			return nil, tfTargetedUnresolved
		}
	}
	return steps, tfTargetedResolved
}

func hclTargetedUnwrapCollection(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	if n != nil && n.Type(lang) == "collection_value" {
		kids := hclNonCommentNamedChildren(n, lang)
		if len(kids) == 1 {
			return kids[0]
		}
	}
	return n
}

func hclTargetedIsCollectionNode(n *gotreesitter.Node, lang *gotreesitter.Language) bool {
	c := hclTargetedUnwrapCollection(n, lang)
	if c == nil {
		return false
	}
	t := c.Type(lang)
	return t == "tuple" || t == "object"
}

// resolveNode follows local references, postfix attribute/index chains, static conditionals,
// and transparent collection/lookup functions (`tolist`, `tomap`, `element`, `lookup`, `try`) under
// the shared depth and visit budget, returning either a resolved leaf node (with empty
// remaining steps) or a dynamic conditional/try/coalesce node alongside any remaining steps.
func (st *tfTargetedEvalState) resolveNode(expr *gotreesitter.Node, steps []tfTargetedStep, depth int) (*gotreesitter.Node, []tfTargetedStep, tfTargetedEvalStatus) {
	node, remSteps, _, status := st.resolveNodeTyped(expr, steps, depth)
	return node, remSteps, status
}

func (st *tfTargetedEvalState) resolveNodeTyped(expr *gotreesitter.Node, steps []tfTargetedStep, depth int) (*gotreesitter.Node, []tfTargetedStep, tfElemKind, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return nil, nil, tfKindUnknown, tfTargetedUnresolved
	}
	if expr.HasError() {
		return nil, nil, tfKindUnknown, tfTargetedAmbiguous
	}
	st.visits++

	n := hclTargetedUnwrapParens(expr, st.lang)
	if n == nil {
		return nil, nil, tfKindUnknown, tfTargetedUnresolved
	}
	if n.HasError() {
		return nil, nil, tfKindUnknown, tfTargetedAmbiguous
	}

	if inner, ok := hclTargetedSingleInterpExpr(n, st.lang); ok {
		return st.resolveNodeTyped(inner, steps, depth+1)
	}

	if n.Type(st.lang) == "expression" {
		exprKids := hclNonCommentNamedChildren(n, st.lang)
		if len(exprKids) >= 2 {
			first := exprKids[0]
			second := exprKids[1]
			if first != nil && first.Type(st.lang) == "variable_expr" && hclNodeIdentifierText(first, st.lang, st.src) == "local" && second != nil && second.Type(st.lang) == "get_attr" {
				localName := hclCanonicalObjectKey(hclNodeIdentifierText(second, st.lang, st.src))
				if localName == "" {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				refSteps, stepSt := st.evalPostfixSteps(exprKids, 2, depth+1)
				if stepSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, stepSt
				}
				if st.lm == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				if st.lm.dups[localName] {
					return nil, nil, tfKindUnknown, tfTargetedAmbiguous
				}
				if st.visiting[localName] {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				targetExpr, exists := st.lm.exprs[localName]
				if !exists || targetExpr == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				combined := make([]tfTargetedStep, 0, len(refSteps)+len(steps))
				combined = append(combined, refSteps...)
				combined = append(combined, steps...)
				if len(combined) > maxTargetedDepth {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				st.visiting[localName] = true
				defer delete(st.visiting, localName)
				return st.resolveNodeTyped(targetExpr, combined, depth+1)
			}
			if first != nil && first.Type(st.lang) != "variable_expr" {
				refSteps, stepSt := st.evalPostfixSteps(exprKids, 1, depth+1)
				if stepSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, stepSt
				}
				combined := make([]tfTargetedStep, 0, len(refSteps)+len(steps))
				combined = append(combined, refSteps...)
				combined = append(combined, steps...)
				if len(combined) > maxTargetedDepth {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				return st.resolveNodeTyped(first, combined, depth+1)
			}
			return nil, nil, tfKindUnknown, tfTargetedUnresolved
		}
	}

	if n.Type(st.lang) == "conditional" {
		condKids := hclNonCommentNamedChildren(n, st.lang)
		if len(condKids) == 3 {
			b, condSt := st.evalBoolPredicate(condKids[0], depth+1)
			switch condSt {
			case tfTargetedResolved:
				branch := condKids[2]
				if b {
					branch = condKids[1]
				}
				unifiedKind := tfKindUnknown
				if st.inTry > 0 {
					tk, tSt := st.inferElemKind(condKids[1], depth+1)
					fk, fSt := st.inferElemKind(condKids[2], depth+1)
					if b && tSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, tSt
					}
					if !b && fSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, fSt
					}
					if tSt != tfTargetedResolved || fSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					uk, uSt := unifyTFCollectionElemKinds(tk, fk)
					if uSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					unifiedKind = uk
				}
				resNode, resRem, innerKind, resSt := st.resolveNodeTyped(branch, steps, depth+1)
				if resSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, resSt
				}
				if len(steps) == 0 && len(resRem) == 0 && unifiedKind != tfKindNull && unifiedKind != tfKindUnknown && !hclTargetedIsCollectionNode(resNode, st.lang) {
					return resNode, resRem, unifiedKind, tfTargetedResolved
				}
				return resNode, resRem, innerKind, resSt
			case tfTargetedAmbiguous:
				return nil, nil, tfKindUnknown, tfTargetedAmbiguous
			case tfTargetedNotFound:
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			default:
				if st.inTry > 0 {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				// Dynamic condition: hand back to caller with remaining steps so both branches are checked.
				return n, steps, tfKindUnknown, tfTargetedResolved
			}
		}
	}

	if n.Type(st.lang) == "function_call" {
		fnName, args, ok := hclTargetedFunctionCallNameAndArgs(n, st.lang, st.src)
		if ok {
			switch fnName {
			case "tolist", "tomap":
				if len(args) != 1 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				innerUnwrapped := hclTargetedUnwrapParens(args[0], st.lang)
				if fnName == "tolist" && innerUnwrapped != nil && innerUnwrapped.Type(st.lang) == "function_call" {
					if innerFn, _, okInner := hclTargetedFunctionCallNameAndArgs(innerUnwrapped, st.lang, st.src); okInner && innerFn == "toset" {
						// tolist(toset(...)) reorders elements lexicographically; do not index blindly.
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
				}
				if st.inTry > 0 {
					collCand, collRem, _, collCandSt := st.resolveNodeTyped(args[0], nil, depth+1)
					if collCandSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, collCandSt
					}
					if len(collRem) > 0 || collCand == nil {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					collNode := hclTargetedUnwrapCollection(collCand, st.lang)
					if collNode == nil {
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					wantType := "tuple"
					if fnName == "tomap" {
						wantType = "object"
					}
					if collNode.Type(st.lang) != wantType {
						if collNode.Type(st.lang) == "tuple" || collNode.Type(st.lang) == "object" {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, _, isStr := hclTargetedExactStaticString(collNode, st.lang, st.src); isStr {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okNum := hclEvalTargetedRat(collNode, st.lang, st.src, 0); okNum {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okBool := hclExprStaticBool(collNode, st.lang, st.src); okBool {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
					if valSt := st.validateCollection(collNode, depth+1); valSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, valSt
					}
					elemKind, unifSt := st.inferUnifiedCollectionElemKind(collNode, depth+1)
					if unifSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, unifSt
					}
					resNode, resRem, innerKind, resSt := st.resolveNodeTyped(collNode, steps, depth+1)
					if resSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, resSt
					}
					if len(steps) == 1 && len(resRem) == 0 && (elemKind == tfKindString || elemKind == tfKindNumber || elemKind == tfKindBool) {
						return resNode, resRem, elemKind, tfTargetedResolved
					}
					if len(steps) == 0 && len(resRem) == 0 {
						return resNode, resRem, elemKind, tfTargetedResolved
					}
					return resNode, resRem, innerKind, resSt
				}
				return st.resolveNodeTyped(args[0], steps, depth+1)
			case "element":
				if len(args) != 2 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				idx, idxSt := st.evalInt(args[1], depth+1)
				if idxSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, idxSt
				}
				listNode, remSteps, collElemKind, listSt := st.resolveNodeTyped(args[0], nil, depth+1)
				if listSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, listSt
				}
				if len(remSteps) > 0 || listNode == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				listNode = hclTargetedUnwrapCollection(listNode, st.lang)
				if listNode == nil || listNode.Type(st.lang) != "tuple" {
					if listNode != nil && listNode.Type(st.lang) == "object" {
						return nil, nil, tfKindUnknown, tfTargetedNotFound
					}
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				if st.inTry > 0 {
					if collSt := st.validateCollection(listNode, depth+1); collSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, collSt
					}
				}
				elems, elemSt := hclTargetedTupleElems(listNode, st.lang, &st.objElemBudget)
				if elemSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, elemSt
				}
				if len(elems) == 0 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				// OpenTofu/Terraform `element` wraps modulo len(list) (including negative indices).
				wrapped := ((idx % len(elems)) + len(elems)) % len(elems)
				resNode, resRem, innerKind, resSt := st.resolveNodeTyped(elems[wrapped], steps, depth+1)
				if resSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, resSt
				}
				if len(steps) == 0 && len(resRem) == 0 && (collElemKind == tfKindString || collElemKind == tfKindNumber || collElemKind == tfKindBool) {
					return resNode, resRem, collElemKind, tfTargetedResolved
				}
				return resNode, resRem, innerKind, resSt
			case "lookup":
				if len(args) != 2 && len(args) != 3 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				key, keySt := st.evalScalarAsString(args[1], depth+1)
				if keySt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, keySt
				}
				mapNode, remSteps, collElemKind, mapSt := st.resolveNodeTyped(args[0], nil, depth+1)
				if mapSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, mapSt
				}
				if len(remSteps) > 0 || mapNode == nil {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				mapNode = hclTargetedUnwrapCollection(mapNode, st.lang)
				if mapNode == nil || mapNode.Type(st.lang) != "object" {
					if mapNode != nil && mapNode.Type(st.lang) == "tuple" {
						return nil, nil, tfKindUnknown, tfTargetedNotFound
					}
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				if st.inTry > 0 {
					if collSt := st.validateCollection(mapNode, depth+1); collSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, collSt
					}
					if len(args) == 3 {
						if defSt := st.validateValue(args[2], depth+1); defSt != tfTargetedResolved {
							return nil, nil, tfKindUnknown, defSt
						}
						defKind, defKSt := st.inferElemKind(args[2], depth+1)
						if defKSt != tfTargetedResolved {
							return nil, nil, tfKindUnknown, defKSt
						}
						if defKind == tfKindUnknown {
							return nil, nil, tfKindUnknown, tfTargetedUnresolved
						}
						if defKind != tfKindNull {
							if defKind == tfKindTuple || defKind == tfKindObject {
								return nil, nil, tfKindUnknown, tfTargetedUnresolved
							}
							for i := 0; i < mapNode.NamedChildCount(); i++ {
								elem := mapNode.NamedChild(i)
								if elem.Type(st.lang) != "object_elem" {
									continue
								}
								elemKids := hclNonCommentNamedChildren(elem, st.lang)
								if len(elemKids) < 2 {
									continue
								}
								vk, vkSt := st.inferElemKind(elemKids[1], depth+1)
								if vkSt != tfTargetedResolved {
									return nil, nil, tfKindUnknown, vkSt
								}
								if vk != tfKindNull && vk != defKind {
									return nil, nil, tfKindUnknown, tfTargetedUnresolved
								}
							}
						}
					}
				}
				valExpr, lookupSt := hclTargetedObjectLookup(mapNode, key, st.lang, st.src, &st.objElemBudget)
				switch lookupSt {
				case tfTargetedResolved:
					resNode, resRem, innerKind, resSt := st.resolveNodeTyped(valExpr, steps, depth+1)
					if resSt != tfTargetedResolved {
						return nil, nil, tfKindUnknown, resSt
					}
					if len(steps) == 0 && len(resRem) == 0 && (collElemKind == tfKindString || collElemKind == tfKindNumber || collElemKind == tfKindBool) {
						return resNode, resRem, collElemKind, tfTargetedResolved
					}
					return resNode, resRem, innerKind, resSt
				case tfTargetedNotFound:
					if len(args) == 3 {
						resNode, resRem, innerKind, resSt := st.resolveNodeTyped(args[2], steps, depth+1)
						if resSt != tfTargetedResolved {
							return nil, nil, tfKindUnknown, resSt
						}
						if len(steps) == 0 && len(resRem) == 0 && (collElemKind == tfKindString || collElemKind == tfKindNumber || collElemKind == tfKindBool) {
							return resNode, resRem, collElemKind, tfTargetedResolved
						}
						return resNode, resRem, innerKind, resSt
					}
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				default:
					return nil, nil, tfKindUnknown, lookupSt
				}
			case "try":
				if len(args) == 0 {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
				// Resolve collection-returning `try(...)` expressions directly so pending
				// postfix steps (e.g. `element(try({dirs = ["EGRESS"]}).dirs, 0)`) are
				// applied outside `try(...)` after the winning argument is selected.
				// Validate collection elements completely before accepting a candidate branch.
				for _, arg := range args {
					if hclExprIsNull(hclTargetedUnwrapParens(arg, st.lang), st.lang, st.src) {
						if len(steps) > 0 {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						return nil, nil, tfKindUnknown, tfTargetedAmbiguous
					}
					st.inTry++
					cand, candRem, candKind, candSt := st.resolveNodeTyped(arg, nil, depth+1)
					st.inTry--
					switch candSt {
					case tfTargetedNotFound:
						continue
					case tfTargetedAmbiguous:
						return nil, nil, tfKindUnknown, tfTargetedAmbiguous
					case tfTargetedResolved:
						if len(candRem) > 0 || cand == nil {
							return nil, nil, tfKindUnknown, tfTargetedUnresolved
						}
						if hclTargetedIsCollectionNode(cand, st.lang) {
							st.inTry++
							collSt := st.validateCollection(hclTargetedUnwrapCollection(cand, st.lang), depth+1)
							st.inTry--
							switch collSt {
							case tfTargetedResolved:
							case tfTargetedNotFound:
								continue
							case tfTargetedAmbiguous:
								return nil, nil, tfKindUnknown, tfTargetedAmbiguous
							case tfTargetedUnresolved:
								return nil, nil, tfKindUnknown, tfTargetedUnresolved
							}
							if len(steps) > 0 {
								resNode, resRem, innerKind, resSt := st.resolveNodeTyped(cand, steps, depth+1)
								if resSt != tfTargetedResolved {
									return nil, nil, tfKindUnknown, resSt
								}
								if len(steps) == 1 && len(resRem) == 0 && (candKind == tfKindString || candKind == tfKindNumber || candKind == tfKindBool) {
									return resNode, resRem, candKind, tfTargetedResolved
								}
								return resNode, resRem, innerKind, resSt
							}
							return cand, nil, candKind, tfTargetedResolved
						}
						if len(steps) == 0 {
							// Scalar/template/function-call leaf: hand back to evalString so
							// `try` catches scalar evaluation failures (e.g. format errors).
							return n, nil, candKind, tfTargetedResolved
						}
						// Indexing a non-collection leaf outside `try` cannot succeed.
						if _, strSt, isStr := hclTargetedExactStaticString(cand, st.lang, st.src); isStr && strSt == tfTargetedResolved {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okNum := hclEvalStaticNumber(cand, st.lang, st.src); okNum {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						if _, okBool := hclExprStaticBool(cand, st.lang, st.src); okBool {
							return nil, nil, tfKindUnknown, tfTargetedNotFound
						}
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					default:
						return nil, nil, tfKindUnknown, tfTargetedUnresolved
					}
				}
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			case "coalesce":
				if len(steps) > 0 {
					return n, steps, tfKindUnknown, tfTargetedResolved
				}
			}
		}
	}

	if len(steps) > 0 {
		coll := hclTargetedUnwrapCollection(n, st.lang)
		if coll == nil || coll.HasError() {
			return nil, nil, tfKindUnknown, tfTargetedAmbiguous
		}
		if st.inTry > 0 && (coll.Type(st.lang) == "tuple" || coll.Type(st.lang) == "object") {
			if collSt := st.validateCollection(coll, depth+1); collSt != tfTargetedResolved {
				return nil, nil, tfKindUnknown, collSt
			}
		}
		step := steps[0]
		switch coll.Type(st.lang) {
		case "tuple":
			var idx int
			switch step.kind {
			case tfStepLegacyIndex:
				idx = step.index
			case tfStepNumber:
				if step.num.fromArith && step.num.inexactBinary {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
				var ok bool
				idx, ok = tfTargetedNumberToExactInt(step.num)
				if !ok {
					return nil, nil, tfKindUnknown, tfTargetedNotFound
				}
			case tfStepString:
				var idxSt tfTargetedEvalStatus
				idx, idxSt = parseTFStrictIndexInt(step.key)
				if idxSt != tfTargetedResolved {
					return nil, nil, tfKindUnknown, idxSt
				}
			default:
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			}
			elems, elemSt := hclTargetedTupleElems(coll, st.lang, &st.objElemBudget)
			if elemSt != tfTargetedResolved {
				return nil, nil, tfKindUnknown, elemSt
			}
			if idx < 0 || idx >= len(elems) {
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			}
			return st.resolveNodeTyped(elems[idx], steps[1:], depth+1)
		case "object":
			var key string
			switch step.kind {
			case tfStepAttr, tfStepString:
				key = step.key
			case tfStepBool:
				key = strconv.FormatBool(step.boolVal)
			case tfStepNumber:
				var ok bool
				key, ok = formatTFTargetedNumber(step.num)
				if !ok {
					return nil, nil, tfKindUnknown, tfTargetedUnresolved
				}
			default:
				return nil, nil, tfKindUnknown, tfTargetedNotFound
			}
			valExpr, lookupSt := hclTargetedObjectLookup(coll, key, st.lang, st.src, &st.objElemBudget)
			if lookupSt != tfTargetedResolved {
				return nil, nil, tfKindUnknown, lookupSt
			}
			return st.resolveNodeTyped(valExpr, steps[1:], depth+1)
		default:
			return nil, nil, tfKindUnknown, tfTargetedUnresolved
		}
	}

	return n, nil, tfKindUnknown, tfTargetedResolved
}

type tfElemKind uint8

const (
	tfKindUnknown tfElemKind = iota
	tfKindNull
	tfKindString
	tfKindNumber
	tfKindBool
	tfKindTuple
	tfKindObject
)

func (st *tfTargetedEvalState) inferElemKind(expr *gotreesitter.Node, depth int) (tfElemKind, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return tfKindUnknown, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return tfKindUnknown, tfTargetedAmbiguous
	}
	if hclExprIsNull(unwrapped, st.lang, st.src) {
		return tfKindNull, tfTargetedResolved
	}
	if _, strSt, isStr := hclTargetedExactStaticString(unwrapped, st.lang, st.src); isStr {
		if strSt != tfTargetedResolved {
			return tfKindUnknown, strSt
		}
		return tfKindString, tfTargetedResolved
	}
	if _, okNum := hclEvalTargetedRat(unwrapped, st.lang, st.src, 0); okNum {
		return tfKindNumber, tfTargetedResolved
	}
	if _, okBool := hclExprStaticBool(unwrapped, st.lang, st.src); okBool {
		return tfKindBool, tfTargetedResolved
	}
	node, remSteps, coercedKind, status := st.resolveNodeTyped(expr, nil, depth)
	if status != tfTargetedResolved {
		return tfKindUnknown, status
	}
	if len(remSteps) > 0 || node == nil {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if coercedKind != tfKindUnknown && !hclTargetedIsCollectionNode(node, st.lang) {
		return coercedKind, tfTargetedResolved
	}
	if hclExprIsNull(node, st.lang, st.src) {
		return tfKindNull, tfTargetedResolved
	}
	if hclTargetedIsCollectionNode(node, st.lang) {
		coll := hclTargetedUnwrapCollection(node, st.lang)
		if coll.Type(st.lang) == "tuple" {
			return tfKindTuple, tfTargetedResolved
		}
		return tfKindObject, tfTargetedResolved
	}
	if _, strSt := st.evalString(node, nil, depth+1); strSt == tfTargetedResolved {
		return tfKindString, tfTargetedResolved
	} else if strSt == tfTargetedAmbiguous || strSt == tfTargetedNotFound {
		return tfKindUnknown, strSt
	}
	if _, numSt := st.evalNumber(node, depth+1); numSt == tfTargetedResolved {
		return tfKindNumber, tfTargetedResolved
	} else if numSt == tfTargetedAmbiguous || numSt == tfTargetedNotFound {
		return tfKindUnknown, numSt
	}
	if _, boolSt := st.evalBool(node, depth+1); boolSt == tfTargetedResolved {
		return tfKindBool, tfTargetedResolved
	} else if boolSt == tfTargetedAmbiguous || boolSt == tfTargetedNotFound {
		return tfKindUnknown, boolSt
	}
	return tfKindUnknown, tfTargetedUnresolved
}

func unifyTFCollectionElemKinds(acc, next tfElemKind) (tfElemKind, tfTargetedEvalStatus) {
	if next == tfKindUnknown {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if acc == tfKindNull || acc == tfKindUnknown {
		return next, tfTargetedResolved
	}
	if next == tfKindNull {
		return acc, tfTargetedResolved
	}
	if acc == tfKindTuple || next == tfKindTuple || acc == tfKindObject || next == tfKindObject {
		// Distinct collection/primitive types cannot unify into a homogeneous list/map;
		// two collections require recursive structural unification beyond this static check.
		if acc == next {
			return tfKindUnknown, tfTargetedUnresolved
		}
		return tfKindUnknown, tfTargetedNotFound
	}
	if acc == next {
		return acc, tfTargetedResolved
	}
	if (acc == tfKindString && (next == tfKindNumber || next == tfKindBool)) ||
		(next == tfKindString && (acc == tfKindNumber || acc == tfKindBool)) {
		return tfKindString, tfTargetedResolved
	}
	// OpenTofu rejects unifying number with bool without an accompanying string element.
	return tfKindUnknown, tfTargetedNotFound
}

func (st *tfTargetedEvalState) inferUnifiedCollectionElemKind(coll *gotreesitter.Node, depth int) (tfElemKind, tfTargetedEvalStatus) {
	if coll == nil || depth > maxTargetedDepth {
		return tfKindUnknown, tfTargetedUnresolved
	}
	var exprs []*gotreesitter.Node
	switch coll.Type(st.lang) {
	case "tuple":
		var elemSt tfTargetedEvalStatus
		exprs, elemSt = hclTargetedTupleElems(coll, st.lang, &st.objElemBudget)
		if elemSt != tfTargetedResolved {
			return tfKindUnknown, elemSt
		}
	case "object":
		if coll.NamedChildCount() > maxTargetedCollElemsPerNode {
			return tfKindUnknown, tfTargetedUnresolved
		}
		for i := 0; i < coll.NamedChildCount(); i++ {
			elem := coll.NamedChild(i)
			if elem.Type(st.lang) != "object_elem" {
				continue
			}
			elemKids := hclNonCommentNamedChildren(elem, st.lang)
			if len(elemKids) >= 2 {
				exprs = append(exprs, elemKids[1])
			}
		}
	default:
		return tfKindUnknown, tfTargetedUnresolved
	}
	acc := tfKindNull
	sawNull := false
	sawString := false
	sawNumber := false
	sawBool := false
	sawTuple := false
	sawObject := false
	sawUnknown := false
	for _, e := range exprs {
		k, stK := st.inferElemKind(e, depth+1)
		switch stK {
		case tfTargetedNotFound:
			return tfKindUnknown, tfTargetedNotFound
		case tfTargetedAmbiguous:
			return tfKindUnknown, tfTargetedAmbiguous
		case tfTargetedUnresolved:
			sawUnknown = true
			continue
		case tfTargetedResolved:
		}
		switch k {
		case tfKindString:
			sawString = true
		case tfKindNumber:
			sawNumber = true
		case tfKindBool:
			sawBool = true
		case tfKindTuple:
			sawTuple = true
		case tfKindObject:
			sawObject = true
		case tfKindNull:
			sawNull = true
		case tfKindUnknown:
			sawUnknown = true
			continue
		}
		var unifySt tfTargetedEvalStatus
		acc, unifySt = unifyTFCollectionElemKinds(acc, k)
		if unifySt == tfTargetedNotFound {
			// In OpenTofu, `[1, true, "x"]` unifies via string, so defer number+bool
			// failure until confirming no string element is present in the collection.
			if (sawNumber && sawBool) && !sawTuple && !sawObject {
				continue
			}
			return tfKindUnknown, tfTargetedNotFound
		}
		if unifySt != tfTargetedResolved {
			return tfKindUnknown, unifySt
		}
	}
	if sawUnknown {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if sawNull && (sawTuple || sawObject) {
		return tfKindUnknown, tfTargetedUnresolved
	}
	if (sawTuple && sawObject) || ((sawTuple || sawObject) && (sawString || sawNumber || sawBool)) {
		return tfKindUnknown, tfTargetedNotFound
	}
	if sawNumber && sawBool && !sawString {
		return tfKindUnknown, tfTargetedNotFound
	}
	switch {
	case sawString:
		return tfKindString, tfTargetedResolved
	case sawNumber:
		return tfKindNumber, tfTargetedResolved
	case sawBool:
		return tfKindBool, tfTargetedResolved
	case sawTuple:
		return tfKindTuple, tfTargetedResolved
	case sawObject:
		return tfKindObject, tfTargetedResolved
	default:
		return tfKindNull, tfTargetedResolved
	}
}

func (st *tfTargetedEvalState) validateValue(expr *gotreesitter.Node, depth int) tfTargetedEvalStatus {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return tfTargetedAmbiguous
	}
	if hclExprIsNull(unwrapped, st.lang, st.src) {
		return tfTargetedResolved
	}
	if _, strSt, isStr := hclTargetedExactStaticString(unwrapped, st.lang, st.src); isStr {
		return strSt
	}
	if _, okNum := hclEvalTargetedRat(unwrapped, st.lang, st.src, 0); okNum {
		return tfTargetedResolved
	}
	if _, okBool := hclExprStaticBool(unwrapped, st.lang, st.src); okBool {
		return tfTargetedResolved
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return status
	}
	if len(remSteps) > 0 || node == nil {
		return tfTargetedUnresolved
	}
	if hclExprIsNull(node, st.lang, st.src) {
		return tfTargetedResolved
	}
	if hclTargetedIsCollectionNode(node, st.lang) {
		return st.validateCollection(hclTargetedUnwrapCollection(node, st.lang), depth+1)
	}
	if node.Type(st.lang) == "conditional" {
		condKids := hclNonCommentNamedChildren(node, st.lang)
		if len(condKids) == 3 {
			predSt := st.validateValue(condKids[0], depth+1)
			if predSt != tfTargetedResolved {
				return predSt
			}
			_, predBoolSt := st.evalBoolPredicate(condKids[0], depth+1)
			if predBoolSt == tfTargetedNotFound {
				return tfTargetedNotFound
			}
			if predBoolSt != tfTargetedResolved && st.inTry > 0 {
				return tfTargetedUnresolved
			}
			ts := st.validateValue(condKids[1], depth+1)
			fs := st.validateValue(condKids[2], depth+1)
			if ts == tfTargetedAmbiguous || fs == tfTargetedAmbiguous {
				return tfTargetedAmbiguous
			}
			if ts == tfTargetedResolved && fs == tfTargetedResolved {
				return tfTargetedResolved
			}
			return tfTargetedUnresolved
		}
		return tfTargetedUnresolved
	}
	if _, strSt := st.evalString(node, nil, depth+1); strSt != tfTargetedUnresolved {
		return strSt
	}
	if _, numSt := st.evalNumber(node, depth+1); numSt != tfTargetedUnresolved {
		return numSt
	}
	if _, boolSt := st.evalBool(node, depth+1); boolSt != tfTargetedUnresolved {
		return boolSt
	}
	return tfTargetedUnresolved
}

func (st *tfTargetedEvalState) validateCollection(coll *gotreesitter.Node, depth int) tfTargetedEvalStatus {
	if coll == nil || coll.HasError() {
		return tfTargetedAmbiguous
	}
	if depth > maxTargetedDepth {
		return tfTargetedUnresolved
	}
	sawUnresolved := false
	switch coll.Type(st.lang) {
	case "object":
		if coll.NamedChildCount() > maxTargetedCollElemsPerNode {
			return tfTargetedUnresolved
		}
		seen := make(map[string]bool, coll.NamedChildCount())
		for i := 0; i < coll.NamedChildCount(); i++ {
			st.objElemBudget++
			if st.objElemBudget > maxTargetedCollElemsTotal {
				return tfTargetedUnresolved
			}
			elem := coll.NamedChild(i)
			if elem.HasError() {
				return tfTargetedAmbiguous
			}
			if elem.Type(st.lang) != "object_elem" {
				continue
			}
			elemKids := hclNonCommentNamedChildren(elem, st.lang)
			if len(elemKids) < 2 {
				continue
			}
			rawKey := elemKids[0]
			if rawKey == nil || rawKey.HasError() {
				return tfTargetedAmbiguous
			}
			var key string
			keyStatic := false
			rawKeyKids := hclNonCommentNamedChildren(rawKey, st.lang)
			if rawKey.Type(st.lang) == "variable_expr" ||
				(rawKey.Type(st.lang) == "expression" && len(rawKeyKids) == 1 && rawKeyKids[0].Type(st.lang) == "variable_expr") {
				ve := rawKey
				if rawKey.Type(st.lang) == "expression" {
					ve = rawKeyKids[0]
				}
				if ident := hclNodeIdentifierText(ve, st.lang, st.src); ident != "" {
					key = ident
					keyStatic = true
				}
			} else if s, strSt, isStr := hclTargetedExactStaticString(rawKey, st.lang, st.src); isStr {
				if strSt != tfTargetedResolved {
					return strSt
				}
				key = s
				keyStatic = true
			}
			if !keyStatic {
				return tfTargetedAmbiguous
			}
			key = hclCanonicalObjectKey(key)
			if seen[key] {
				return tfTargetedAmbiguous
			}
			seen[key] = true
			switch st.validateValue(elemKids[1], depth+1) {
			case tfTargetedResolved:
			case tfTargetedNotFound:
				return tfTargetedNotFound
			case tfTargetedAmbiguous:
				return tfTargetedAmbiguous
			case tfTargetedUnresolved:
				sawUnresolved = true
			}
		}
	case "tuple":
		elems, elemSt := hclTargetedTupleElems(coll, st.lang, &st.objElemBudget)
		if elemSt != tfTargetedResolved {
			return elemSt
		}
		for _, elem := range elems {
			switch st.validateValue(elem, depth+1) {
			case tfTargetedResolved:
			case tfTargetedNotFound:
				return tfTargetedNotFound
			case tfTargetedAmbiguous:
				return tfTargetedAmbiguous
			case tfTargetedUnresolved:
				sawUnresolved = true
			}
		}
	default:
		return tfTargetedUnresolved
	}
	if sawUnresolved {
		return tfTargetedUnresolved
	}
	return tfTargetedResolved
}

func (st *tfTargetedEvalState) evalNumber(expr *gotreesitter.Node, depth int) (tfTargetedNumber, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth {
		return tfTargetedNumber{}, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return tfTargetedNumber{}, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return tfTargetedNumber{}, tfTargetedAmbiguous
	}
	if nv, ok := hclEvalTargetedRat(unwrapped, st.lang, st.src, 0); ok {
		return nv, tfTargetedResolved
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return tfTargetedNumber{}, status
	}
	if len(remSteps) > 0 || node == nil {
		return tfTargetedNumber{}, tfTargetedUnresolved
	}
	if nv, ok := hclEvalTargetedRat(node, st.lang, st.src, 0); ok {
		return nv, tfTargetedResolved
	}
	return tfTargetedNumber{}, tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalInt(expr *gotreesitter.Node, depth int) (int, tfTargetedEvalStatus) {
	nv, status := st.evalNumber(expr, depth)
	if status != tfTargetedResolved {
		return 0, status
	}
	if nv.fromArith && nv.inexactBinary {
		return 0, tfTargetedUnresolved
	}
	iv, ok := tfTargetedNumberToExactInt(nv)
	if !ok {
		return 0, tfTargetedNotFound
	}
	return iv, tfTargetedResolved
}

func (st *tfTargetedEvalState) evalStaticBoolTarget(target *gotreesitter.Node) (bool, tfTargetedEvalStatus) {
	if bv, ok := hclExprStaticBool(target, st.lang, st.src); ok {
		return bv, tfTargetedResolved
	}
	if hclExprIsNull(target, st.lang, st.src) || hclTargetedIsCollectionNode(target, st.lang) {
		return false, tfTargetedNotFound
	}
	if _, okNum := hclEvalTargetedRat(target, st.lang, st.src, 0); okNum {
		return false, tfTargetedNotFound
	}
	if s, strSt, isStr := hclTargetedExactStaticString(target, st.lang, st.src); isStr {
		if strSt != tfTargetedResolved {
			return false, strSt
		}
		switch s {
		case "true", "1":
			return true, tfTargetedResolved
		case "false", "0":
			return false, tfTargetedResolved
		default:
			return false, tfTargetedUnresolved
		}
	}
	return false, tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalBool(expr *gotreesitter.Node, depth int) (bool, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth {
		return false, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return false, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return false, tfTargetedAmbiguous
	}
	if bv, ok := hclExprStaticBool(unwrapped, st.lang, st.src); ok {
		return bv, tfTargetedResolved
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return false, status
	}
	if len(remSteps) > 0 || node == nil {
		return false, tfTargetedUnresolved
	}
	if bv, ok := hclExprStaticBool(node, st.lang, st.src); ok {
		return bv, tfTargetedResolved
	}
	return false, tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalBoolPredicate(expr *gotreesitter.Node, depth int) (bool, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth {
		return false, tfTargetedUnresolved
	}
	unwrapped := hclTargetedUnwrapParens(expr, st.lang)
	if unwrapped == nil {
		return false, tfTargetedUnresolved
	}
	if unwrapped.HasError() {
		return false, tfTargetedAmbiguous
	}
	if bv, stB := st.evalStaticBoolTarget(unwrapped); stB != tfTargetedUnresolved {
		return bv, stB
	}
	node, remSteps, status := st.resolveNode(expr, nil, depth)
	if status != tfTargetedResolved {
		return false, status
	}
	if len(remSteps) > 0 || node == nil {
		return false, tfTargetedUnresolved
	}
	return st.evalStaticBoolTarget(node)
}

func (st *tfTargetedEvalState) evalScalarAsString(expr *gotreesitter.Node, depth int) (string, tfTargetedEvalStatus) {
	if expr != nil && hclExprIsNull(hclTargetedUnwrapParens(expr, st.lang), st.lang, st.src) {
		return "", tfTargetedNotFound
	}
	if s, stS := st.evalString(expr, nil, depth); stS != tfTargetedUnresolved {
		return s, stS
	}
	if nv, stN := st.evalNumber(expr, depth); stN == tfTargetedResolved {
		if formatted, ok := formatTFTargetedNumber(nv); ok {
			return formatted, tfTargetedResolved
		}
		return "", tfTargetedUnresolved
	} else if stN == tfTargetedAmbiguous || stN == tfTargetedNotFound {
		return "", stN
	}
	if bv, stB := st.evalBool(expr, depth); stB == tfTargetedResolved {
		return strconv.FormatBool(bv), tfTargetedResolved
	} else if stB == tfTargetedAmbiguous || stB == tfTargetedNotFound {
		return "", stB
	}
	return "", tfTargetedUnresolved
}

func (st *tfTargetedEvalState) evalTemplateString(n *gotreesitter.Node, depth int) (string, tfTargetedEvalStatus, bool) {
	var tmpl *gotreesitter.Node
	isHeredoc := false
	switch n.Type(st.lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(st.lang) == "string_lit" {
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
			switch ch.Type(st.lang) {
			case "quoted_template", "string_lit":
				tmpl = ch
			case "heredoc_template":
				tmpl = ch
				isHeredoc = true
			}
		}
	}
	if tmpl == nil {
		return "", tfTargetedUnresolved, false
	}
	if tmpl.HasError() {
		return "", tfTargetedAmbiguous, true
	}
	var out strings.Builder
	if !isHeredoc {
		parts, ok := hclQuotedTemplateParts(tmpl, st.lang, st.src)
		if !ok {
			return "", tfTargetedAmbiguous, true
		}
		for idx, part := range parts {
			if part.node == nil {
				if len(part.rawLit) > maxTargetedStrLen*10+16 {
					return "", tfTargetedUnresolved, true
				}
				chunk, unescOK := hclUnescapeQuoted(part.rawLit)
				if !unescOK {
					return "", tfTargetedAmbiguous, true
				}
				chunk = hclApplyQuotedPartStripMarkers(chunk, parts, idx, st.lang, st.src)
				if out.Len()+len(chunk) > maxTargetedStrLen {
					return "", tfTargetedUnresolved, true
				}
				out.WriteString(chunk)
				continue
			}
			switch part.node.Type(st.lang) {
			case "template_interpolation":
				innerExpr := hclTemplateInterpExpr(part.node, st.lang)
				if innerExpr == nil {
					return "", tfTargetedAmbiguous, true
				}
				partVal, partSt := st.evalScalarAsString(innerExpr, depth+1)
				if partSt != tfTargetedResolved {
					return "", partSt, true
				}
				if out.Len()+len(partVal) > maxTargetedStrLen {
					return "", tfTargetedUnresolved, true
				}
				out.WriteString(partVal)
			case "template_directive":
				return "", tfTargetedUnresolved, true
			default:
				if part.node.IsError() || part.node.HasError() {
					return "", tfTargetedAmbiguous, true
				}
			}
		}
		return out.String(), tfTargetedResolved, true
	}

	bodyStart, bodyEnd, inner, indented, spanOK := hclHeredocBodySpan(tmpl, st.lang, st.src)
	if !spanOK {
		return "", tfTargetedAmbiguous, true
	}
	if int(bodyEnd-bodyStart) > maxTargetedStrLen*2+16 {
		return "", tfTargetedUnresolved, true
	}
	parts, partsOK := hclQuotedSpanParts(bodyStart, bodyEnd, inner, st.lang, st.src)
	if !partsOK {
		return "", tfTargetedAmbiguous, true
	}
	minIndent := 0
	if indented {
		budget := newHCLTemplateRenderBudget()
		var minOK bool
		minIndent, minOK = hclHeredocMinIndent(bodyStart, bodyEnd, inner, st.lang, st.src, budget)
		if !minOK || budget.exhausted {
			return "", tfTargetedUnresolved, true
		}
	}
	atLineStart := true
	for idx, part := range parts {
		if part.node == nil {
			chunk := hclPrepareHeredocPartChunk(parts, idx, false, false, st.lang, st.src)
			if minIndent > 0 {
				followedByNonLit := idx+1 < len(parts) && parts[idx+1].node != nil
				chunk, atLineStart = hclStripHeredocChunkIndent(chunk, minIndent, atLineStart, followedByNonLit)
			}
			if out.Len()+len(chunk) > maxTargetedStrLen {
				return "", tfTargetedUnresolved, true
			}
			out.WriteString(chunk)
			continue
		}
		atLineStart = false
		switch part.node.Type(st.lang) {
		case "template_interpolation":
			innerExpr := hclTemplateInterpExpr(part.node, st.lang)
			if innerExpr == nil {
				return "", tfTargetedAmbiguous, true
			}
			partVal, partSt := st.evalScalarAsString(innerExpr, depth+1)
			if partSt != tfTargetedResolved {
				return "", partSt, true
			}
			if out.Len()+len(partVal) > maxTargetedStrLen {
				return "", tfTargetedUnresolved, true
			}
			out.WriteString(partVal)
		case "template_directive":
			return "", tfTargetedUnresolved, true
		default:
			if part.node.IsError() || part.node.HasError() {
				return "", tfTargetedAmbiguous, true
			}
		}
	}
	return out.String(), tfTargetedResolved, true
}

func (st *tfTargetedEvalState) evalFormatCall(args []*gotreesitter.Node, depth int) (string, tfTargetedEvalStatus) {
	if len(args) == 0 {
		return "", tfTargetedNotFound
	}
	spec, specSt := st.evalString(args[0], nil, depth+1)
	if specSt != tfTargetedResolved {
		return "", specSt
	}
	if len(spec) > maxTargetedStrLen {
		return "", tfTargetedUnresolved
	}
	valArgs := args[1:]
	argIdx := 0
	maxArgUsed := 0
	var out strings.Builder
	for i := 0; i < len(spec); {
		if spec[i] != '%' {
			if out.Len() >= maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			out.WriteByte(spec[i])
			i++
			continue
		}
		if i+1 >= len(spec) {
			return "", tfTargetedNotFound
		}
		if spec[i+1] == '%' {
			if out.Len() >= maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			out.WriteByte('%')
			i += 2
			continue
		}
		j := i + 1
		// Parse optional flags: '-', '+', ' ', '#', '0'
		for j < len(spec) && strings.IndexByte("-+ #0", spec[j]) >= 0 {
			j++
		}
		// Reject dynamic `*` width cleanly.
		if j < len(spec) && spec[j] == '*' {
			return "", tfTargetedUnresolved
		}
		// Parse optional numeric width (capped to prevent OOM DoS).
		width := 0
		for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
			width = width*10 + int(spec[j]-'0')
			if width > maxTargetedFormatWidth {
				return "", tfTargetedUnresolved
			}
			j++
		}
		// Parse optional precision `.N`.
		if j < len(spec) && spec[j] == '.' {
			j++
			if j < len(spec) && (spec[j] == '[' || spec[j] == '*') {
				return "", tfTargetedUnresolved
			}
			prec := 0
			for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
				prec = prec*10 + int(spec[j]-'0')
				if prec > maxTargetedFormatWidth {
					return "", tfTargetedUnresolved
				}
				j++
			}
		}
		// Parse optional OpenTofu/Terraform 1-based explicit argument index `[N]` immediately before verb.
		idxStart := j
		idxEnd := j
		hasExplicitIdx := false
		explicitIdx := 0
		if j < len(spec) && spec[j] == '[' {
			j++
			// OpenTofu requires first digit of `[N]` to be 1..9 (rejects `[0]` and `[01]`).
			if j >= len(spec) || spec[j] < '1' || spec[j] > '9' {
				return "", tfTargetedNotFound
			}
			n := 0
			for j < len(spec) && spec[j] >= '0' && spec[j] <= '9' {
				if n <= len(valArgs) {
					n = n*10 + int(spec[j]-'0')
				}
				j++
			}
			if j >= len(spec) || spec[j] != ']' {
				return "", tfTargetedNotFound
			}
			j++
			idxEnd = j
			hasExplicitIdx = true
			explicitIdx = n
		}
		if j >= len(spec) {
			return "", tfTargetedNotFound
		}
		var usedIdx int
		if hasExplicitIdx {
			if explicitIdx < 1 || explicitIdx > len(valArgs) {
				return "", tfTargetedNotFound
			}
			usedIdx = explicitIdx - 1
			argIdx = explicitIdx
		} else {
			if argIdx >= len(valArgs) {
				return "", tfTargetedNotFound
			}
			usedIdx = argIdx
			argIdx++
		}
		if usedIdx+1 > maxArgUsed {
			maxArgUsed = usedIdx + 1
		}
		arg := valArgs[usedIdx]
		verb := spec[j]
		verbSpec := spec[i:idxStart] + spec[idxEnd:j+1]
		i = j + 1

		var formatted string
		switch verb {
		case 's':
			sv, svSt := st.evalScalarAsString(arg, depth+1)
			if svSt != tfTargetedResolved {
				return "", svSt
			}
			if len(sv) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			formatted = fmt.Sprintf(verbSpec, sv)
		case 'q':
			sv, svSt := st.evalString(arg, nil, depth+1)
			if svSt != tfTargetedResolved {
				return "", svSt
			}
			if len(sv) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			formatted = fmt.Sprintf(verbSpec, sv)
		case 'd':
			iv, ivSt := st.evalInt(arg, depth+1)
			if ivSt != tfTargetedResolved {
				return "", ivSt
			}
			formatted = fmt.Sprintf(verbSpec, iv)
		case 't':
			bv, bvSt := st.evalBool(arg, depth+1)
			if bvSt != tfTargetedResolved {
				return "", bvSt
			}
			formatted = fmt.Sprintf(verbSpec, bv)
		case 'v':
			if sv, svSt := st.evalString(arg, nil, depth+1); svSt == tfTargetedResolved {
				if len(sv) > maxTargetedStrLen {
					return "", tfTargetedUnresolved
				}
				formatted = fmt.Sprintf(verbSpec, sv)
			} else if svSt == tfTargetedAmbiguous || svSt == tfTargetedNotFound {
				return "", svSt
			} else if iv, ivSt := st.evalInt(arg, depth+1); ivSt == tfTargetedResolved {
				formatted = fmt.Sprintf(verbSpec, iv)
			} else if ivSt == tfTargetedAmbiguous || ivSt == tfTargetedNotFound {
				return "", ivSt
			} else if bv, bvSt := st.evalBool(arg, depth+1); bvSt == tfTargetedResolved {
				formatted = fmt.Sprintf(verbSpec, bv)
			} else if bvSt == tfTargetedAmbiguous || bvSt == tfTargetedNotFound {
				return "", bvSt
			} else {
				return "", tfTargetedUnresolved
			}
		default:
			return "", tfTargetedUnresolved
		}
		if out.Len()+len(formatted) > maxTargetedStrLen {
			return "", tfTargetedUnresolved
		}
		out.WriteString(formatted)
	}
	if maxArgUsed != len(valArgs) {
		return "", tfTargetedNotFound
	}
	return out.String(), tfTargetedResolved
}

func hclTargetedTitle(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	prevSep := true
	for _, r := range s {
		if prevSep && unicode.IsLetter(r) {
			out.WriteRune(unicode.ToTitle(r))
			prevSep = false
			continue
		}
		out.WriteRune(r)
		prevSep = unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsSymbol(r)
	}
	return out.String()
}

type graphemeBreakProp uint8

const (
	gbOther graphemeBreakProp = iota
	gbCR
	gbLF
	gbControl
	gbExtend
	gbZWJ
	gbRegionalIndicator
	gbPrepend
	gbSpacingMark
	gbL
	gbV
	gbT
	gbLV
	gbLVT
	gbExtendedPictographic
)

func isIndicConjunctLinker(r rune) bool {
	switch r {
	case 0x094D, 0x09CD, 0x0ACD, 0x0B4D, 0x0C4D, 0x0D4D:
		return true
	default:
		return false
	}
}

func isIndicConjunctConsonant(r rune) bool {
	return (r >= 0x0915 && r <= 0x0939) || (r >= 0x0958 && r <= 0x095F) ||
		(r >= 0x0995 && r <= 0x09B9) || r == 0x09DC || r == 0x09DD || r == 0x09DF ||
		(r >= 0x0A95 && r <= 0x0AB9) ||
		(r >= 0x0B15 && r <= 0x0B39) || r == 0x0B5C || r == 0x0B5D ||
		(r >= 0x0C15 && r <= 0x0C39) ||
		(r >= 0x0D15 && r <= 0x0D3A)
}

func isExactBMPExtendedPictographic(r rune) bool {
	switch r {
	case 0x00A9, 0x00AE, 0x203C, 0x2049, 0x2122, 0x2139, 0x21A9, 0x21AA,
		0x2328, 0x23CF, 0x24C2, 0x25B6, 0x25C0, 0x260E, 0x2611, 0x2618, 0x261D,
		0x2620, 0x2626, 0x262A, 0x2640, 0x2642, 0x2663, 0x2668, 0x267B, 0x2699,
		0x26A7, 0x26C8, 0x26D1, 0x26FD, 0x2702, 0x2705, 0x270F, 0x2712, 0x2714,
		0x2716, 0x271D, 0x2721, 0x2728, 0x2744, 0x2747, 0x274C, 0x274E, 0x2757,
		0x27A1, 0x27B0, 0x27BF, 0x3030, 0x303D, 0x3297, 0x3299:
		return true
	}
	return (r >= 0x2194 && r <= 0x2199) ||
		(r >= 0x231A && r <= 0x231B) ||
		(r >= 0x23E9 && r <= 0x23F3) ||
		(r >= 0x23F8 && r <= 0x23FA) ||
		(r >= 0x25AA && r <= 0x25AB) ||
		(r >= 0x25FB && r <= 0x25FE) ||
		(r >= 0x2600 && r <= 0x2604) ||
		(r >= 0x2614 && r <= 0x2615) ||
		(r >= 0x2622 && r <= 0x2623) ||
		(r >= 0x262E && r <= 0x262F) ||
		(r >= 0x2638 && r <= 0x263A) ||
		(r >= 0x2648 && r <= 0x2653) ||
		(r >= 0x265F && r <= 0x2660) ||
		(r >= 0x2665 && r <= 0x2666) ||
		(r >= 0x267E && r <= 0x267F) ||
		(r >= 0x2692 && r <= 0x2697) ||
		(r >= 0x269B && r <= 0x269C) ||
		(r >= 0x26A0 && r <= 0x26A1) ||
		(r >= 0x26AA && r <= 0x26AB) ||
		(r >= 0x26B0 && r <= 0x26B1) ||
		(r >= 0x26BD && r <= 0x26BE) ||
		(r >= 0x26C4 && r <= 0x26C5) ||
		(r >= 0x26CE && r <= 0x26CF) ||
		(r >= 0x26D3 && r <= 0x26D4) ||
		(r >= 0x26E9 && r <= 0x26EA) ||
		(r >= 0x26F0 && r <= 0x26F5) ||
		(r >= 0x26F7 && r <= 0x26FA) ||
		(r >= 0x2708 && r <= 0x270D) ||
		(r >= 0x2733 && r <= 0x2734) ||
		(r >= 0x2753 && r <= 0x2755) ||
		(r >= 0x2763 && r <= 0x2764) ||
		(r >= 0x2795 && r <= 0x2797) ||
		(r >= 0x2934 && r <= 0x2935) ||
		(r >= 0x2B05 && r <= 0x2B07) ||
		(r >= 0x2B1B && r <= 0x2B1C) ||
		r == 0x2B50 || r == 0x2B55
}

func isExactSMPExtendedPictographic(r rune) bool {
	return r == 0x1F004 || r == 0x1F0CF ||
		(r >= 0x1F170 && r <= 0x1F171) || (r >= 0x1F17E && r <= 0x1F17F) || r == 0x1F18E ||
		(r >= 0x1F191 && r <= 0x1F19A) || (r >= 0x1F201 && r <= 0x1F202) ||
		r == 0x1F21A || r == 0x1F22F || (r >= 0x1F232 && r <= 0x1F23A) ||
		(r >= 0x1F250 && r <= 0x1F251) || (r >= 0x1F300 && r <= 0x1F321) ||
		(r >= 0x1F324 && r <= 0x1F393) || (r >= 0x1F396 && r <= 0x1F397) ||
		(r >= 0x1F399 && r <= 0x1F39B) || (r >= 0x1F39E && r <= 0x1F3F0) ||
		(r >= 0x1F3F3 && r <= 0x1F3F5) || (r >= 0x1F3F7 && r <= 0x1F3FA) || (r >= 0x1F400 && r <= 0x1F4FD) ||
		(r >= 0x1F4FF && r <= 0x1F53D) || (r >= 0x1F549 && r <= 0x1F54E) ||
		(r >= 0x1F550 && r <= 0x1F567) || (r >= 0x1F56F && r <= 0x1F570) ||
		(r >= 0x1F573 && r <= 0x1F57A) || r == 0x1F587 || (r >= 0x1F58A && r <= 0x1F58D) ||
		r == 0x1F590 || (r >= 0x1F595 && r <= 0x1F596) || (r >= 0x1F5A4 && r <= 0x1F5A5) ||
		r == 0x1F5A8 || (r >= 0x1F5B1 && r <= 0x1F5B2) || r == 0x1F5BC ||
		(r >= 0x1F5C2 && r <= 0x1F5C4) || (r >= 0x1F5D1 && r <= 0x1F5D3) ||
		(r >= 0x1F5DC && r <= 0x1F5DE) || r == 0x1F5E1 || r == 0x1F5E3 || r == 0x1F5E8 ||
		r == 0x1F5EF || r == 0x1F5F3 || (r >= 0x1F5FA && r <= 0x1F64F) ||
		(r >= 0x1F680 && r <= 0x1F6C5) || (r >= 0x1F6CB && r <= 0x1F6D2) ||
		(r >= 0x1F6D5 && r <= 0x1F6D7) || (r >= 0x1F6DC && r <= 0x1F6E5) ||
		r == 0x1F6E9 || (r >= 0x1F6EB && r <= 0x1F6EC) || r == 0x1F6F0 ||
		(r >= 0x1F6F3 && r <= 0x1F6FC) || (r >= 0x1F7E0 && r <= 0x1F7EB) || r == 0x1F7F0 ||
		(r >= 0x1F90C && r <= 0x1F93A) || (r >= 0x1F93C && r <= 0x1F945) ||
		(r >= 0x1F947 && r <= 0x1F9FF) || (r >= 0x1FA70 && r <= 0x1FA7C) ||
		(r >= 0x1FA80 && r <= 0x1FA88) || (r >= 0x1FA90 && r <= 0x1FABD) ||
		(r >= 0x1FABF && r <= 0x1FAC5) || (r >= 0x1FACE && r <= 0x1FADB) ||
		(r >= 0x1FAE0 && r <= 0x1FAE8) || (r >= 0x1FAF0 && r <= 0x1FAF8)
}

func classifyGraphemeBreakProp(r rune) graphemeBreakProp {
	switch {
	case r == '\r':
		return gbCR
	case r == '\n':
		return gbLF
	case r == 0x200D:
		return gbZWJ
	case r >= 0x1F1E6 && r <= 0x1F1FF:
		return gbRegionalIndicator
	case r == 0x200C,
		r >= 0xFE00 && r <= 0xFE0F,
		r >= 0xE0100 && r <= 0xE01EF,
		r >= 0x1F3FB && r <= 0x1F3FF,
		r >= 0xE0020 && r <= 0xE007F:
		return gbExtend
	case r == 0x0600, r == 0x0601, r == 0x0602, r == 0x0603, r == 0x0604, r == 0x0605,
		r == 0x06DD, r == 0x070F, r == 0x0890, r == 0x0891, r == 0x08E2, r == 0x0D4E,
		r == 0x110BD, r == 0x110CD, r == 0x111C2, r == 0x111C3, r == 0x1193F, r == 0x11941,
		r == 0x11A3A, r == 0x11A84, r == 0x11A85, r == 0x11A86, r == 0x11A87, r == 0x11A88,
		r == 0x11A89, r == 0x11D46, r == 0x11F02:
		return gbPrepend
	case (r >= 0x1100 && r <= 0x115F) || (r >= 0xA960 && r <= 0xA97C):
		return gbL
	case (r >= 0x1160 && r <= 0x11A7) || (r >= 0xD7B0 && r <= 0xD7C6):
		return gbV
	case (r >= 0x11A8 && r <= 0x11FF) || (r >= 0xD7CB && r <= 0xD7FB):
		return gbT
	case r >= 0xAC00 && r <= 0xD7A3:
		if (r-0xAC00)%28 == 0 {
			return gbLV
		}
		return gbLVT
	case r == 0x00AD, r == 0x180E, r == 0x200B, r == 0x200E, r == 0x200F,
		r >= 0x2028 && r <= 0x202E, r >= 0x2060 && r <= 0x206F, r == 0xFEFF,
		r >= 0xFFF0 && r <= 0xFFFB, unicode.Is(unicode.Cc, r):
		return gbControl
	case unicode.Is(unicode.Mn, r), unicode.Is(unicode.Me, r):
		return gbExtend
	case r == 0x0E33, r == 0x0EB3, unicode.Is(unicode.Mc, r):
		// U+0E33 (Thai) and U+0EB3 (Lao) are Lo in General_Category but SpacingMark in UAX #29.
		return gbSpacingMark
	case isExactBMPExtendedPictographic(r), isExactSMPExtendedPictographic(r):
		return gbExtendedPictographic
	default:
		return gbOther
	}
}

func splitUnicodeGraphemeClusters(s string) []string {
	if s == "" {
		return nil
	}
	runes := []rune(s)
	props := make([]graphemeBreakProp, len(runes))
	for i, r := range runes {
		props[i] = classifyGraphemeBreakProp(r)
	}
	var clusters []string
	start := 0
	riCount := 0
	if props[0] == gbRegionalIndicator {
		riCount = 1
	}
	// Tracks GB11 state: Extended_Pictographic Extend* ZWJ seen immediately before current position.
	picState := 0 // 0=none, 1=pic/ext, 2=pic/ext+zwj
	if props[0] == gbExtendedPictographic {
		picState = 1
	}
	// Tracks GB9c state: InCB=Consonant [InCB=Extend|InCB=Linker]* InCB=Linker [InCB=Extend|InCB=Linker]*
	indicState := 0 // 0=none, 1=consonant(+ext), 2=consonant+linker(+ext/linker)
	if isIndicConjunctConsonant(runes[0]) {
		indicState = 1
	}
	for i := 1; i < len(runes); i++ {
		prev := props[i-1]
		cur := props[i]
		keep := false
		switch {
		case prev == gbCR && cur == gbLF: // GB3
			keep = true
		case prev == gbControl || prev == gbCR || prev == gbLF: // GB4
			keep = false
		case cur == gbControl || cur == gbCR || cur == gbLF: // GB5
			keep = false
		case prev == gbL && (cur == gbL || cur == gbV || cur == gbLV || cur == gbLVT): // GB6
			keep = true
		case (prev == gbLV || prev == gbV) && (cur == gbV || cur == gbT): // GB7
			keep = true
		case (prev == gbLVT || prev == gbT) && cur == gbT: // GB8
			keep = true
		case cur == gbExtend || cur == gbZWJ || cur == gbSpacingMark: // GB9, GB9a
			keep = true
		case prev == gbPrepend: // GB9b
			keep = true
		case indicState == 2 && isIndicConjunctConsonant(runes[i]): // GB9c
			keep = true
		case picState == 2 && cur == gbExtendedPictographic: // GB11
			keep = true
		case prev == gbRegionalIndicator && cur == gbRegionalIndicator && riCount%2 == 1: // GB12, GB13
			keep = true
		}
		if !keep {
			clusters = append(clusters, string(runes[start:i]))
			start = i
		}
		if cur == gbRegionalIndicator {
			if keep && prev == gbRegionalIndicator {
				riCount++
			} else {
				riCount = 1
			}
		} else {
			riCount = 0
		}
		switch {
		case cur == gbExtendedPictographic:
			picState = 1
		case picState == 1 && cur == gbExtend:
			picState = 1
		case picState == 1 && cur == gbZWJ:
			picState = 2
		default:
			picState = 0
		}
		switch {
		case isIndicConjunctConsonant(runes[i]):
			indicState = 1
		case isIndicConjunctLinker(runes[i]) && indicState >= 1:
			indicState = 2
		case (runes[i] == 0x200D || (unicode.Is(unicode.Mn, runes[i]) && !isIndicConjunctLinker(runes[i]))) && indicState >= 1:
			// Keep indicState across InCB=Extend (ZWJ and non-linker Mn marks) only; never across ZWNJ (U+200C).
		default:
			indicState = 0
		}
	}
	clusters = append(clusters, string(runes[start:]))
	return clusters
}

func isStableSubstrEP(r rune) bool {
	return isExactBMPExtendedPictographic(r) || (r <= 0x1F9FF && isExactSMPExtendedPictographic(r))
}

func isDevanagariSubstrConsonant(r rune) bool {
	return r >= 0x0915 && r <= 0x0939
}

func isDevanagariSubstrMark(r rune) bool {
	return (r >= 0x0900 && r <= 0x0902) || r == 0x093A || r == 0x093C ||
		(r >= 0x0941 && r <= 0x0948) || (r >= 0x0951 && r <= 0x0957) ||
		r == 0x0962 || r == 0x0963
}

// isSupportedSubstrNFC restricts static substr evaluation to a closed allowlist of
// codepoints whose UAX #29 grapheme properties are fixed across Unicode versions,
// failing closed on ZWNJ, newer emoji planes (U+1FA00+), Myanmar, and exotic joiners.
func isSupportedSubstrNFC(s string) bool {
	var prev rune
	prevInEP := false
	hasPrev := false
	for _, r := range s {
		if r <= 0x7F {
			prev = r
			prevInEP = false
			hasPrev = true
			continue
		}
		switch {
		case (unicode.Is(unicode.Latin, r) || unicode.Is(unicode.Greek, r) || unicode.Is(unicode.Cyrillic, r)) && unicode.IsLetter(r):
			prevInEP = false
		case r >= 0x0300 && r <= 0x036F:
			prevInEP = false
		case r >= 0x1F1E6 && r <= 0x1F1FF:
			prevInEP = false
		case isDevanagariSubstrConsonant(r), r == 0x094D, isDevanagariSubstrMark(r):
			prevInEP = false
		case (r >= 0x0E01 && r <= 0x0E5B) || (r >= 0x0E81 && r <= 0x0EDF):
			prevInEP = false
		case r >= 0x1F3FB && r <= 0x1F3FF:
			if !hasPrev || !prevInEP {
				return false
			}
			prevInEP = true
		case isStableSubstrEP(r):
			prevInEP = true
		case r == 0xFE0F:
			if !hasPrev || !prevInEP {
				return false
			}
			prevInEP = true
		case r == 0x200D:
			if !hasPrev || (!prevInEP && !isDevanagariSubstrConsonant(prev) && prev != 0x094D) {
				return false
			}
			prevInEP = false
		default:
			return false
		}
		prev = r
		hasPrev = true
	}
	return true
}

func hclTargetedSubstr(s string, offset, length int) (string, bool) {
	nfc := norm.NFC.String(s)
	if !isSupportedSubstrNFC(nfc) {
		return "", false
	}
	clusters := splitUnicodeGraphemeClusters(nfc)
	n := len(clusters)
	if offset < 0 {
		offset = n + offset
		if offset < 0 {
			offset = 0
		}
	}
	if offset >= n || length == 0 {
		return "", true
	}
	if length < 0 {
		return strings.Join(clusters[offset:], ""), true
	}
	end := offset + length
	if end > n || end < offset {
		end = n
	}
	return strings.Join(clusters[offset:end], ""), true
}

func (st *tfTargetedEvalState) evalString(expr *gotreesitter.Node, steps []tfTargetedStep, depth int) (string, tfTargetedEvalStatus) {
	if expr == nil || depth > maxTargetedDepth || st.visits >= maxTargetedVisits {
		return "", tfTargetedUnresolved
	}
	node, remSteps, status := st.resolveNode(expr, steps, depth)
	if status != tfTargetedResolved || node == nil {
		return "", status
	}

	if node.Type(st.lang) == "conditional" {
		condKids := hclNonCommentNamedChildren(node, st.lang)
		if len(condKids) == 3 {
			if st.inTry > 0 {
				if _, predSt := st.evalBoolPredicate(condKids[0], depth+1); predSt == tfTargetedNotFound {
					return "", tfTargetedNotFound
				} else if predSt != tfTargetedResolved {
					return "", tfTargetedUnresolved
				}
			}
			tv, tst := st.evalString(condKids[1], remSteps, depth+1)
			fv, fst := st.evalString(condKids[2], remSteps, depth+1)
			if tst == tfTargetedAmbiguous || fst == tfTargetedAmbiguous {
				return "", tfTargetedAmbiguous
			}
			if tst == tfTargetedResolved && fst == tfTargetedResolved {
				if (depth == 0 && strings.EqualFold(strings.TrimSpace(tv), strings.TrimSpace(fv))) || (depth > 0 && tv == fv) {
					return tv, tfTargetedResolved
				}
			}
			if (tst == tfTargetedResolved && !strings.EqualFold(strings.TrimSpace(tv), "EGRESS")) ||
				(fst == tfTargetedResolved && !strings.EqualFold(strings.TrimSpace(fv), "EGRESS")) {
				return "", tfTargetedAmbiguous
			}
			return "", tfTargetedUnresolved
		}
	}

	if node.Type(st.lang) == "function_call" {
		fnName, args, ok := hclTargetedFunctionCallNameAndArgs(node, st.lang, st.src)
		if !ok {
			return "", tfTargetedUnresolved
		}
		if fnName == "try" {
			if len(args) == 0 {
				return "", tfTargetedNotFound
			}
			for _, arg := range args {
				if len(remSteps) == 0 && hclExprIsNull(arg, st.lang, st.src) {
					// In Terraform `try(null, ...)` succeeds with `null` (not EGRESS).
					return "", tfTargetedAmbiguous
				}
				st.inTry++
				val, argSt := st.evalString(arg, remSteps, depth+1)
				st.inTry--
				switch argSt {
				case tfTargetedResolved:
					return val, tfTargetedResolved
				case tfTargetedNotFound:
					continue
				case tfTargetedAmbiguous:
					return "", tfTargetedAmbiguous
				default:
					return "", tfTargetedUnresolved
				}
			}
			return "", tfTargetedNotFound
		}
		if fnName == "coalesce" {
			if len(args) == 0 {
				return "", tfTargetedNotFound
			}
			for idx, arg := range args {
				if len(remSteps) == 0 && hclExprIsNull(arg, st.lang, st.src) {
					continue
				}
				val, argSt := st.evalString(arg, remSteps, depth+1)
				switch argSt {
				case tfTargetedResolved:
					if val == "" {
						continue
					}
					if st.inTry > 0 {
						for _, remArg := range args[idx+1:] {
							if remSt := st.validateValue(remArg, depth+1); remSt != tfTargetedResolved {
								return "", remSt
							}
							rk, rkSt := st.inferElemKind(remArg, depth+1)
							if rkSt != tfTargetedResolved {
								return "", rkSt
							}
							if rk == tfKindTuple || rk == tfKindObject || rk == tfKindUnknown {
								return "", tfTargetedUnresolved
							}
						}
					}
					return val, tfTargetedResolved
				case tfTargetedAmbiguous, tfTargetedNotFound:
					return "", argSt
				default:
					// Cannot skip past an unresolved argument (it may evaluate to INGRESS at runtime).
					// Also fail closed if any concrete fallback argument resolves to non-EGRESS.
					for _, remArg := range args[idx+1:] {
						if len(remSteps) == 0 && hclExprIsNull(remArg, st.lang, st.src) {
							continue
						}
						if rv, rvSt := st.evalString(remArg, remSteps, depth+1); rvSt == tfTargetedResolved && rv != "" && !strings.EqualFold(strings.TrimSpace(rv), "EGRESS") {
							return "", tfTargetedAmbiguous
						} else if rvSt == tfTargetedAmbiguous {
							return "", tfTargetedAmbiguous
						}
					}
					return "", tfTargetedUnresolved
				}
			}
			return "", tfTargetedNotFound
		}
		if len(remSteps) > 0 {
			return "", tfTargetedUnresolved
		}
		switch fnName {
		case "upper", "lower", "trimspace", "title":
			if len(args) != 1 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			var res string
			switch fnName {
			case "upper":
				res = strings.ToUpper(s)
			case "lower":
				res = strings.ToLower(s)
			case "title":
				res = hclTargetedTitle(s)
			default:
				res = strings.TrimSpace(s)
			}
			if len(res) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			return res, tfTargetedResolved
		case "tostring":
			if len(args) != 1 {
				return "", tfTargetedNotFound
			}
			if hclExprIsNull(args[0], st.lang, st.src) {
				return "", tfTargetedAmbiguous
			}
			return st.evalScalarAsString(args[0], depth+1)
		case "trim", "trimprefix", "trimsuffix":
			if len(args) != 2 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			arg2, a2St := st.evalString(args[1], nil, depth+1)
			if a2St != tfTargetedResolved {
				return "", a2St
			}
			switch fnName {
			case "trim":
				return strings.Trim(s, arg2), tfTargetedResolved
			case "trimprefix":
				return strings.TrimPrefix(s, arg2), tfTargetedResolved
			default:
				return strings.TrimSuffix(s, arg2), tfTargetedResolved
			}
		case "replace":
			if len(args) != 3 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			sub, subSt := st.evalString(args[1], nil, depth+1)
			if subSt != tfTargetedResolved {
				return "", subSt
			}
			// Terraform treats `/pattern/` as a regex replacement; leave regex replace unresolved.
			if len(sub) >= 2 && strings.HasPrefix(sub, "/") && strings.HasSuffix(sub, "/") {
				return "", tfTargetedUnresolved
			}
			repl, replSt := st.evalString(args[2], nil, depth+1)
			if replSt != tfTargetedResolved {
				return "", replSt
			}
			if len(s) > maxTargetedStrLen || len(sub) > maxTargetedStrLen || len(repl) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			// Compute exact output length with overflow-safe int64 arithmetic before allocating.
			var outLen int64
			if len(sub) == 0 {
				outLen = int64(len(s)) + int64(utf8.RuneCountInString(s)+1)*int64(len(repl))
			} else {
				count := strings.Count(s, sub)
				outLen = int64(len(s)) + int64(count)*(int64(len(repl))-int64(len(sub)))
			}
			if outLen < 0 || outLen > int64(maxTargetedStrLen) {
				return "", tfTargetedUnresolved
			}
			res := strings.ReplaceAll(s, sub, repl)
			if len(res) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			return res, tfTargetedResolved
		case "substr":
			if len(args) != 3 {
				return "", tfTargetedNotFound
			}
			s, sSt := st.evalString(args[0], nil, depth+1)
			if sSt != tfTargetedResolved {
				return "", sSt
			}
			offset, offSt := st.evalInt(args[1], depth+1)
			if offSt != tfTargetedResolved {
				return "", offSt
			}
			length, lenSt := st.evalInt(args[2], depth+1)
			if lenSt != tfTargetedResolved {
				return "", lenSt
			}
			res, ok := hclTargetedSubstr(s, offset, length)
			if !ok {
				return "", tfTargetedUnresolved
			}
			return res, tfTargetedResolved
		case "format":
			return st.evalFormatCall(args, depth)
		case "join":
			if len(args) < 2 {
				return "", tfTargetedNotFound
			}
			sep, sepSt := st.evalString(args[0], nil, depth+1)
			if sepSt != tfTargetedResolved {
				return "", sepSt
			}
			if len(sep) > maxTargetedStrLen {
				return "", tfTargetedUnresolved
			}
			var parts []string
			var totalLen int64
			for _, listArg := range args[1:] {
				listNode, listRem, listSt := st.resolveNode(listArg, nil, depth+1)
				if listSt != tfTargetedResolved {
					return "", listSt
				}
				if len(listRem) > 0 || listNode == nil {
					return "", tfTargetedUnresolved
				}
				listNode = hclTargetedUnwrapCollection(listNode, st.lang)
				if listNode == nil || listNode.Type(st.lang) != "tuple" {
					return "", tfTargetedUnresolved
				}
				elems, elemSt := hclTargetedTupleElems(listNode, st.lang, &st.objElemBudget)
				if elemSt != tfTargetedResolved {
					return "", elemSt
				}
				if len(parts)+len(elems) > maxTargetedJoinElems {
					return "", tfTargetedUnresolved
				}
				for _, elem := range elems {
					sv, svSt := st.evalScalarAsString(elem, depth+1)
					if svSt != tfTargetedResolved {
						return "", svSt
					}
					if len(parts) > 0 {
						totalLen += int64(len(sep))
					}
					totalLen += int64(len(sv))
					if totalLen > int64(maxTargetedStrLen) {
						return "", tfTargetedUnresolved
					}
					parts = append(parts, sv)
				}
			}
			return strings.Join(parts, sep), tfTargetedResolved
		default:
			return "", tfTargetedUnresolved
		}
	}

	if len(remSteps) > 0 {
		return "", tfTargetedUnresolved
	}

	if s, strSt, isStr := hclTargetedExactStaticString(node, st.lang, st.src); isStr {
		return s, strSt
	}
	if rendered, tmplSt, isTmpl := st.evalTemplateString(node, depth); isTmpl {
		return rendered, tmplSt
	}
	return "", tfTargetedUnresolved
}
