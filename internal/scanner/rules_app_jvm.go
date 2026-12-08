package scanner

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// decodeJavaUnicodeEscapes implements Java Language Specification §3.3 lexical
// Unicode escape translation (\uXXXX preceded by an odd number of backslashes).
// It returns the translated bytes and a 0-based line -> 1-based original line map.
func decodeJavaUnicodeEscapes(src []byte) ([]byte, []int) {
	if !bytes.Contains(src, []byte(`\u`)) {
		return src, nil
	}
	var out bytes.Buffer
	out.Grow(len(src))
	lineMap := []int{1}
	origLine := 1

	for i := 0; i < len(src); {
		if src[i] == '\n' {
			origLine++
			out.WriteByte('\n')
			lineMap = append(lineMap, origLine)
			i++
			continue
		}
		if src[i] != '\\' {
			out.WriteByte(src[i])
			i++
			continue
		}
		bsStart := i
		for i < len(src) && src[i] == '\\' {
			i++
		}
		bsCount := i - bsStart
		if bsCount%2 == 1 && i < len(src) && src[i] == 'u' {
			uStart := i
			for i < len(src) && src[i] == 'u' {
				i++
			}
			if i+4 <= len(src) {
				if code, err := strconv.ParseInt(string(src[i:i+4]), 16, 32); err == nil && code >= 0 && code <= 0xFFFF {
					for k := 0; k < bsCount-1; k++ {
						out.WriteByte('\\')
					}
					var buf [utf8.UTFMax]byte
					n := utf8.EncodeRune(buf[:], rune(code))
					out.Write(buf[:n])
					if code == '\n' {
						lineMap = append(lineMap, origLine)
					}
					i += 4
					continue
				}
			}
			out.Write(src[bsStart:uStart])
			i = uStart
			continue
		}
		out.Write(src[bsStart:i])
	}
	return out.Bytes(), lineMap
}

type javaConstDecl struct {
	declNode *gotreesitter.Node
	valNode  *gotreesitter.Node
	scope    *gotreesitter.Node
	isField  bool
	startB   uint32
}

type javaKPGAssign struct {
	scope       *gotreesitter.Node
	varName     string
	algNode     *gotreesitter.Node
	callNode    *gotreesitter.Node
	isThisField bool
	isDead      bool
	isUnknown   bool
}

type javaEnv struct {
	shadowedTypes  map[string]bool
	localTypes     map[string]bool
	rawConsts      map[string]javaConstDecl
	intConsts      map[string]int64
	strConsts      map[string]string
	strArrayConsts map[string][]string
	constScopes    map[string]javaConstDecl
	ambiguousNames map[string]bool
	visiting       map[string]bool
	kpgAlgs        map[*gotreesitter.Node]map[string]string
	kpgAmbiguous   map[*gotreesitter.Node]map[string]bool
	varTypes       map[*gotreesitter.Node]map[string]string
	declared       map[*gotreesitter.Node]map[string]bool
}

func isJavaTrackedCryptoType(name string) bool {
	switch name {
	case "SSLContext", "KeyPairGenerator", "ECGenParameterSpec", "RSAKeyGenParameterSpec",
		"Signature", "KEM", "SSLSocket", "SSLServerSocket", "SSLParameters", "SSLEngine":
		return true
	default:
		return false
	}
}

func javaVarScope(node *gotreesitter.Node, lang *gotreesitter.Language, isField bool) *gotreesitter.Node {
	if node == nil {
		return nil
	}
	var root *gotreesitter.Node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		root = cur
		kind := cur.Type(lang)
		if isField {
			switch kind {
			case "class_body", "interface_body", "enum_body", "annotation_type_body":
				return cur
			}
			continue
		}
		switch kind {
		case "block", "constructor_body", "lambda_expression", "method_declaration",
			"constructor_declaration", "compact_constructor_declaration", "static_initializer",
			"for_statement":
			return cur
		}
	}
	return root
}

func javaScopeChain(node *gotreesitter.Node, lang *gotreesitter.Language, fieldOnly bool) []*gotreesitter.Node {
	var scopes []*gotreesitter.Node
	for cur := node; cur != nil; cur = cur.Parent() {
		kind := cur.Type(lang)
		if fieldOnly {
			switch kind {
			case "class_body", "interface_body", "enum_body", "annotation_type_body", "program":
				scopes = append(scopes, cur)
			}
			continue
		}
		switch kind {
		case "block", "constructor_body", "lambda_expression", "method_declaration",
			"constructor_declaration", "compact_constructor_declaration", "static_initializer",
			"for_statement", "class_body", "interface_body", "enum_body", "annotation_type_body", "program":
			scopes = append(scopes, cur)
		}
	}
	return scopes
}

func javaNodeWithinScope(node, scope *gotreesitter.Node) bool {
	if scope == nil {
		return true
	}
	for cur := node; cur != nil; cur = cur.Parent() {
		if cur == scope {
			return true
		}
	}
	return false
}

func javaSimpleTypeName(typeNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	if typeNode == nil {
		return ""
	}
	switch typeNode.Type(lang) {
	case "type_identifier", "identifier":
		return strings.TrimSpace(typeNode.Text(src))
	case "scoped_type_identifier":
		n := typeNode.NamedChildCount()
		if n > 0 {
			return javaSimpleTypeName(typeNode.NamedChild(n-1), lang, src)
		}
	case "generic_type":
		if typeNode.NamedChildCount() > 0 {
			return javaSimpleTypeName(typeNode.NamedChild(0), lang, src)
		}
	}
	raw := strings.TrimSpace(typeNode.Text(src))
	if idx := strings.LastIndex(raw, "."); idx >= 0 {
		return strings.TrimSpace(raw[idx+1:])
	}
	return raw
}

func javaQualifiedObjEnd(objNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (simpleName string, isBareIdent bool, ok bool) {
	if objNode == nil {
		return "", false, false
	}
	switch objNode.Type(lang) {
	case "identifier":
		return strings.TrimSpace(objNode.Text(src)), true, true
	case "field_access":
		cur := objNode
		for cur != nil && cur.Type(lang) == "field_access" {
			cur = cur.ChildByFieldName("object", lang)
		}
		if cur == nil || cur.Type(lang) != "identifier" {
			return "", false, false
		}
		field := objNode.ChildByFieldName("field", lang)
		if field == nil || field.Type(lang) != "identifier" {
			return "", false, false
		}
		return strings.TrimSpace(field.Text(src)), false, true
	default:
		return "", false, false
	}
}

func javaMatchKPGGetInstanceCall(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (algNode, callNode *gotreesitter.Node, ok bool) {
	for expr != nil && expr.Type(lang) == "parenthesized_expression" && expr.NamedChildCount() > 0 {
		expr = expr.NamedChild(0)
	}
	if expr == nil || expr.Type(lang) != "method_invocation" {
		return nil, nil, false
	}
	nameNode := expr.ChildByFieldName("name", lang)
	objNode := expr.ChildByFieldName("object", lang)
	argsNode := expr.ChildByFieldName("arguments", lang)
	if nameNode == nil || objNode == nil || argsNode == nil || argsNode.NamedChildCount() < 1 {
		return nil, nil, false
	}
	if strings.TrimSpace(nameNode.Text(src)) != "getInstance" {
		return nil, nil, false
	}
	simple, _, matched := javaQualifiedObjEnd(objNode, lang, src)
	if !matched || simple != "KeyPairGenerator" {
		return nil, nil, false
	}
	return argsNode.NamedChild(0), expr, true
}

func javaAssignTargetIdent(left *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (ident string, isThisField bool, ok bool) {
	if left == nil {
		return "", false, false
	}
	switch left.Type(lang) {
	case "identifier":
		return strings.TrimSpace(left.Text(src)), false, true
	case "field_access":
		obj := left.ChildByFieldName("object", lang)
		field := left.ChildByFieldName("field", lang)
		if field == nil || field.Type(lang) != "identifier" {
			return "", false, false
		}
		if obj != nil && obj.Type(lang) == "this" {
			return strings.TrimSpace(field.Text(src)), true, true
		}
		return strings.TrimSpace(field.Text(src)), false, true
	default:
		return "", false, false
	}
}

func collectJavaEnv(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) javaEnv {
	env := javaEnv{
		shadowedTypes:  map[string]bool{},
		localTypes:     map[string]bool{},
		rawConsts:      map[string]javaConstDecl{},
		intConsts:      map[string]int64{},
		strConsts:      map[string]string{},
		strArrayConsts: map[string][]string{},
		constScopes:    map[string]javaConstDecl{},
		ambiguousNames: map[string]bool{},
		visiting:       map[string]bool{},
		kpgAlgs:        map[*gotreesitter.Node]map[string]string{},
		kpgAmbiguous:   map[*gotreesitter.Node]map[string]bool{},
		varTypes:       map[*gotreesitter.Node]map[string]string{},
		declared:       map[*gotreesitter.Node]map[string]bool{},
	}

	declCount := map[string]int{}
	declaredInScope := env.declared
	var kpgAssigns []javaKPGAssign

	recordVarType := func(scope *gotreesitter.Node, name, typeName string) {
		if scope == nil || name == "" {
			return
		}
		if declaredInScope[scope] == nil {
			declaredInScope[scope] = map[string]bool{}
		}
		declaredInScope[scope][name] = true
		if typeName == "" {
			return
		}
		if env.varTypes[scope] == nil {
			env.varTypes[scope] = map[string]string{}
		}
		if existing, exists := env.varTypes[scope][name]; exists && existing != typeName {
			env.varTypes[scope][name] = ""
			return
		}
		env.varTypes[scope][name] = typeName
	}

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		switch kind {
		case "line_comment", "block_comment", "string_literal":
			return false
		case "class_declaration", "interface_declaration", "enum_declaration", "record_declaration", "annotation_type_declaration":
			if nameNode := n.ChildByFieldName("name", lang); nameNode != nil {
				typeName := strings.TrimSpace(nameNode.Text(src))
				env.localTypes[typeName] = true
				if isJavaTrackedCryptoType(typeName) {
					env.shadowedTypes[typeName] = true
				}
			}
		case "formal_parameter":
			if nameNode := n.ChildByFieldName("name", lang); nameNode != nil {
				paramName := strings.TrimSpace(nameNode.Text(src))
				paramType := javaSimpleTypeName(n.ChildByFieldName("type", lang), lang, src)
				scope := javaVarScope(n, lang, false)
				recordVarType(scope, paramName, paramType)
			}
		case "variable_declarator":
			nameNode := n.ChildByFieldName("name", lang)
			if nameNode == nil {
				return true
			}
			varName := strings.TrimSpace(nameNode.Text(src))
			declCount[varName]++
			if declCount[varName] > 1 {
				env.ambiguousNames[varName] = true
			}

			parent := n.Parent()
			if parent == nil {
				return true
			}
			parentKind := parent.Type(lang)
			if parentKind != "field_declaration" && parentKind != "local_variable_declaration" {
				return true
			}

			isField := parentKind == "field_declaration"
			scope := javaVarScope(parent, lang, isField)
			declType := javaSimpleTypeName(parent.ChildByFieldName("type", lang), lang, src)
			if declType == "var" {
				declType = ""
			}
			recordVarType(scope, varName, declType)

			inDead := javaNodeInDeadBranch(n, lang, src)
			valNode := n.ChildByFieldName("value", lang)
			if valNode == nil || inDead {
				return true
			}
			env.rawConsts[varName] = javaConstDecl{
				declNode: n,
				valNode:  valNode,
				scope:    scope,
				isField:  isField,
				startB:   parent.StartByte(),
			}
			if algNode, callNode, ok := javaMatchKPGGetInstanceCall(valNode, lang, src); ok {
				if declType == "" {
					recordVarType(scope, varName, "KeyPairGenerator")
				}
				kpgAssigns = append(kpgAssigns, javaKPGAssign{
					scope:    scope,
					varName:  varName,
					algNode:  algNode,
					callNode: callNode,
				})
			} else if declType == "" {
				if valNode.Type(lang) == "object_creation_expression" {
					ctorType := javaSimpleTypeName(valNode.ChildByFieldName("type", lang), lang, src)
					recordVarType(scope, varName, ctorType)
				}
			}

		case "assignment_expression":
			left := n.ChildByFieldName("left", lang)
			right := n.ChildByFieldName("right", lang)
			varName, isThisField, ok := javaAssignTargetIdent(left, lang, src)
			if !ok {
				return true
			}
			env.ambiguousNames[varName] = true

			opNode := n.ChildByFieldName("operator", lang)
			isPlainAssign := opNode != nil && strings.TrimSpace(opNode.Text(src)) == "="
			if !isPlainAssign || right == nil {
				return true
			}
			inDead := javaNodeInDeadBranch(n, lang, src)
			if algNode, callNode, matched := javaMatchKPGGetInstanceCall(right, lang, src); matched {
				kpgAssigns = append(kpgAssigns, javaKPGAssign{
					scope:       javaVarScope(n, lang, isThisField),
					varName:     varName,
					algNode:     algNode,
					callNode:    callNode,
					isThisField: isThisField,
					isDead:      inDead,
				})
			} else if !inDead {
				kpgAssigns = append(kpgAssigns, javaKPGAssign{
					scope:       javaVarScope(n, lang, isThisField),
					varName:     varName,
					callNode:    n,
					isThisField: isThisField,
					isUnknown:   true,
				})
			}

		case "update_expression":
			walkTS(n, func(sub *gotreesitter.Node) bool {
				switch sub.Type(lang) {
				case "identifier":
					env.ambiguousNames[strings.TrimSpace(sub.Text(src))] = true
					return false
				case "field_access":
					if field := sub.ChildByFieldName("field", lang); field != nil {
						env.ambiguousNames[strings.TrimSpace(field.Text(src))] = true
					}
					return false
				}
				return true
			})
		}
		return true
	})

	for name := range env.ambiguousNames {
		delete(env.rawConsts, name)
	}
	for name, decl := range env.rawConsts {
		env.constScopes[name] = decl
	}
	for name := range env.rawConsts {
		env.resolveConst(name, lang, src)
	}

	resolveAssignScope := func(ka javaKPGAssign) *gotreesitter.Node {
		for _, sc := range javaScopeChain(ka.callNode, lang, ka.isThisField) {
			if declaredInScope[sc][ka.varName] {
				return sc
			}
		}
		return ka.scope
	}

	for _, ka := range kpgAssigns {
		if ka.isDead {
			continue
		}
		targetScope := resolveAssignScope(ka)
		if targetScope == nil {
			continue
		}
		if ka.isUnknown {
			if env.kpgAmbiguous[targetScope] == nil {
				env.kpgAmbiguous[targetScope] = map[string]bool{}
			}
			env.kpgAmbiguous[targetScope][ka.varName] = true
			continue
		}
		alg, ok := javaEvalStringExpr(ka.algNode, lang, src, &env, ka.callNode)
		if !ok || alg == "" {
			if env.kpgAmbiguous[targetScope] == nil {
				env.kpgAmbiguous[targetScope] = map[string]bool{}
			}
			env.kpgAmbiguous[targetScope][ka.varName] = true
			continue
		}
		if env.kpgAlgs[targetScope] == nil {
			env.kpgAlgs[targetScope] = map[string]string{}
		}
		if prev, exists := env.kpgAlgs[targetScope][ka.varName]; exists && !strings.EqualFold(prev, alg) {
			if env.kpgAmbiguous[targetScope] == nil {
				env.kpgAmbiguous[targetScope] = map[string]bool{}
			}
			env.kpgAmbiguous[targetScope][ka.varName] = true
			continue
		}
		env.kpgAlgs[targetScope][ka.varName] = alg
	}

	return env
}

func (e *javaEnv) resolveConst(name string, lang *gotreesitter.Language, src []byte) {
	if e.ambiguousNames[name] || e.visiting[name] {
		return
	}
	if _, ok := e.strConsts[name]; ok {
		return
	}
	if _, ok := e.intConsts[name]; ok {
		return
	}
	if _, ok := e.strArrayConsts[name]; ok {
		return
	}
	decl, ok := e.rawConsts[name]
	if !ok {
		return
	}
	e.visiting[name] = true
	defer delete(e.visiting, name)

	if s, ok := javaEvalStringExpr(decl.valNode, lang, src, e, decl.declNode); ok {
		e.strConsts[name] = s
		return
	}
	if v, ok := javaEvalIntExpr(decl.valNode, lang, src, e, decl.declNode); ok {
		e.intConsts[name] = v
		return
	}
	if arr, ok := javaEvalStringArrayExpr(decl.valNode, lang, src, e, decl.declNode); ok {
		e.strArrayConsts[name] = arr
	}
}

func (e *javaEnv) canUseConst(ident string, curNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if e == nil || e.ambiguousNames[ident] || javaIdentShadowedByEnclosing(curNode, ident, lang, src) {
		return false
	}
	decl, ok := e.constScopes[ident]
	if !ok {
		return false
	}
	if !javaNodeWithinScope(curNode, decl.scope) {
		return false
	}
	if !decl.isField && curNode != nil && curNode.StartByte() <= decl.startB {
		return false
	}
	return true
}

func (e *javaEnv) lookupKPGAlg(callNode, objNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	if objNode == nil {
		return ""
	}
	if algNode, _, ok := javaMatchKPGGetInstanceCall(objNode, lang, src); ok {
		if e != nil && e.shadowedTypes["KeyPairGenerator"] {
			return ""
		}
		if alg, ok := javaEvalStringExpr(algNode, lang, src, e, callNode); ok {
			return alg
		}
		return ""
	}
	varName, isThisField, ok := javaAssignTargetIdent(objNode, lang, src)
	if !ok || e == nil {
		return ""
	}
	for _, sc := range javaScopeChain(callNode, lang, isThisField) {
		if e.kpgAmbiguous[sc][varName] {
			return ""
		}
		if alg, found := e.kpgAlgs[sc][varName]; found {
			kind := sc.Type(lang)
			isClassScope := kind == "class_body" || kind == "interface_body" || kind == "enum_body" || kind == "annotation_type_body"
			if isClassScope && !isThisField && javaIdentShadowedByEnclosing(callNode, varName, lang, src) {
				return ""
			}
			return alg
		}
	}
	return ""
}

func (e *javaEnv) kpgReceiverShadowed(callNode, objNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if e == nil {
		return false
	}
	if e.shadowedTypes["KeyPairGenerator"] {
		return true
	}
	if objNode == nil || objNode.Type(lang) == "this" || objNode.Type(lang) == "object_creation_expression" {
		return true
	}
	if _, _, ok := javaMatchKPGGetInstanceCall(objNode, lang, src); ok {
		return false
	}
	if varName, isThisField, ok := javaAssignTargetIdent(objNode, lang, src); ok {
		for _, sc := range javaScopeChain(callNode, lang, isThisField) {
			if e.declared[sc][varName] {
				return e.varTypes[sc][varName] != "KeyPairGenerator"
			}
		}
		if _, foundAlg := e.kpgAlgs[javaVarScope(callNode, lang, isThisField)][varName]; foundAlg {
			return false
		}
		return true
	}
	return true
}

func (e *javaEnv) receiverShadowed(callNode, objNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if e == nil {
		return false
	}
	if objNode == nil || objNode.Type(lang) == "this" {
		return true
	}
	if objNode.Type(lang) == "object_creation_expression" {
		recvType := javaSimpleTypeName(objNode.ChildByFieldName("type", lang), lang, src)
		return e.shadowedTypes[recvType] || e.localTypes[recvType]
	}
	if varName, isThisField, ok := javaAssignTargetIdent(objNode, lang, src); ok {
		for _, sc := range javaScopeChain(callNode, lang, isThisField) {
			if recvType, exists := e.varTypes[sc][varName]; exists && recvType != "" {
				return e.shadowedTypes[recvType] || e.localTypes[recvType]
			}
		}
	}
	return e.shadowedTypes["SSLSocket"] || e.shadowedTypes["SSLServerSocket"] ||
		e.shadowedTypes["SSLParameters"] || e.shadowedTypes["SSLEngine"]
}

func javaIdentShadowedByEnclosing(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	if node == nil || ident == "" {
		return false
	}
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "method_declaration", "constructor_declaration", "compact_constructor_declaration", "lambda_expression":
			if javaParamsContainIdent(cur.ChildByFieldName("parameters", lang), ident, lang, src) {
				return true
			}
		case "catch_clause":
			for i := 0; i < cur.NamedChildCount(); i++ {
				ch := cur.NamedChild(i)
				if ch.Type(lang) == "catch_formal_parameter" && javaParamsContainIdent(ch, ident, lang, src) {
					return true
				}
			}
		case "enhanced_for_statement":
			if cur.ChildByFieldName("body", lang) == prev {
				if nameNode := cur.ChildByFieldName("name", lang); nameNode != nil && strings.TrimSpace(nameNode.Text(src)) == ident {
					return true
				}
			}
		case "try_with_resources_statement":
			if cur.ChildByFieldName("body", lang) == prev {
				resSpec := cur.ChildByFieldName("resources", lang)
				if resSpec != nil {
					for i := 0; i < resSpec.NamedChildCount(); i++ {
						res := resSpec.NamedChild(i)
						if res.Type(lang) == "resource" {
							if nameNode := res.ChildByFieldName("name", lang); nameNode != nil && strings.TrimSpace(nameNode.Text(src)) == ident {
								return true
							}
						}
					}
				}
			}
		}
		prev = cur
	}
	return false
}

func javaParamsContainIdent(params *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	if params == nil {
		return false
	}
	switch params.Type(lang) {
	case "identifier":
		return strings.TrimSpace(params.Text(src)) == ident
	case "formal_parameter", "catch_formal_parameter":
		if nameNode := params.ChildByFieldName("name", lang); nameNode != nil {
			return strings.TrimSpace(nameNode.Text(src)) == ident
		}
		return false
	case "spread_parameter":
		for i := 0; i < params.NamedChildCount(); i++ {
			ch := params.NamedChild(i)
			if ch.Type(lang) == "variable_declarator" {
				if nameNode := ch.ChildByFieldName("name", lang); nameNode != nil && strings.TrimSpace(nameNode.Text(src)) == ident {
					return true
				}
			}
		}
		return false
	case "formal_parameters", "inferred_parameters":
		for i := 0; i < params.NamedChildCount(); i++ {
			if javaParamsContainIdent(params.NamedChild(i), ident, lang, src) {
				return true
			}
		}
		return false
	}
	return false
}

func javaNodeInDeadBranch(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if node == nil {
		return false
	}
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if cur.Type(lang) == "if_statement" {
			cond := cur.ChildByFieldName("condition", lang)
			if val, ok := javaEvalStaticBoolExpr(cond, lang, src); ok {
				if !val && cur.ChildByFieldName("consequence", lang) == prev {
					return true
				}
				if val && cur.ChildByFieldName("alternative", lang) == prev {
					return true
				}
			}
		}
		prev = cur
	}
	return false
}

func javaEvalStaticBoolExpr(cond *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	if cond == nil {
		return false, false
	}
	switch cond.Type(lang) {
	case "false":
		return false, true
	case "true":
		return true, true
	case "parenthesized_expression":
		if cond.NamedChildCount() == 1 {
			return javaEvalStaticBoolExpr(cond.NamedChild(0), lang, src)
		}
	case "unary_expression":
		op := cond.ChildByFieldName("operator", lang)
		operand := cond.ChildByFieldName("operand", lang)
		if op != nil && operand != nil && strings.TrimSpace(op.Text(src)) == "!" {
			if v, ok := javaEvalStaticBoolExpr(operand, lang, src); ok {
				return !v, true
			}
		}
	}
	return false, false
}

func javaEvalStringExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *javaEnv, curNode *gotreesitter.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type(lang) {
	case "string_literal":
		return javaExtractStringLiteral(n, lang, src)
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return javaEvalStringExpr(n.NamedChild(0), lang, src, env, curNode)
		}
	case "binary_expression":
		opNode := n.ChildByFieldName("operator", lang)
		if opNode == nil || strings.TrimSpace(opNode.Text(src)) != "+" {
			return "", false
		}
		lhsNode := n.ChildByFieldName("left", lang)
		rhsNode := n.ChildByFieldName("right", lang)
		if lhsNode == nil || rhsNode == nil {
			return "", false
		}
		ls, lok := javaEvalStringExpr(lhsNode, lang, src, env, curNode)
		rs, rok := javaEvalStringExpr(rhsNode, lang, src, env, curNode)
		if lok && rok {
			return ls + rs, true
		}
		if lok {
			if ri, ok := javaEvalIntExpr(rhsNode, lang, src, env, curNode); ok {
				return ls + strconv.FormatInt(ri, 10), true
			}
		}
		if rok {
			if li, ok := javaEvalIntExpr(lhsNode, lang, src, env, curNode); ok {
				return strconv.FormatInt(li, 10) + rs, true
			}
		}
	case "identifier":
		if env == nil {
			return "", false
		}
		ident := strings.TrimSpace(n.Text(src))
		if !env.canUseConst(ident, curNode, lang, src) {
			return "", false
		}
		if s, ok := env.strConsts[ident]; ok {
			return s, true
		}
		if _, ok := env.rawConsts[ident]; ok && !env.visiting[ident] {
			env.resolveConst(ident, lang, src)
			if s, ok := env.strConsts[ident]; ok {
				return s, true
			}
		}
	}
	return "", false
}

func javaExtractStringLiteral(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	raw := n.Text(src)
	if strings.HasPrefix(raw, `"""`) {
		return javaExtractTextBlock(raw)
	}
	var out strings.Builder
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "string_fragment", "multiline_string_fragment":
			out.WriteString(ch.Text(src))
		case "escape_sequence":
			u, ok := javaUnescapeSequence(ch.Text(src), false)
			if !ok {
				return "", false
			}
			out.WriteString(u)
		}
	}
	return out.String(), true
}

func javaExtractTextBlock(raw string) (string, bool) {
	if len(raw) < 6 || !strings.HasPrefix(raw, `"""`) || !strings.HasSuffix(raw, `"""`) {
		return "", false
	}
	body := raw[3 : len(raw)-3]
	nlIdx := strings.IndexAny(body, "\r\n")
	if nlIdx < 0 {
		return "", false
	}
	for i := 0; i < nlIdx; i++ {
		switch body[i] {
		case ' ', '\t', '\f':
		default:
			return "", false
		}
	}
	if body[nlIdx] == '\r' && nlIdx+1 < len(body) && body[nlIdx+1] == '\n' {
		body = body[nlIdx+2:]
	} else {
		body = body[nlIdx+1:]
	}
	body = strings.ReplaceAll(body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\r", "\n")

	lines := strings.Split(body, "\n")
	minIndent := -1
	for idx, line := range lines {
		isLast := idx == len(lines)-1
		indent := 0
		allWS := true
		for j := 0; j < len(line); j++ {
			if line[j] == ' ' || line[j] == '\t' || line[j] == '\f' {
				indent++
			} else {
				allWS = false
				break
			}
		}
		if allWS && !isLast {
			continue
		}
		if minIndent == -1 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent < 0 {
		minIndent = 0
	}
	for idx, line := range lines {
		if len(line) >= minIndent {
			line = line[minIndent:]
		} else {
			line = ""
		}
		lines[idx] = strings.TrimRight(line, " \t\f")
	}
	return javaUnescapeTextBlock(strings.Join(lines, "\n"))
}

func javaUnescapeTextBlock(s string) (string, bool) {
	if !strings.ContainsRune(s, '\\') {
		return s, true
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			out.WriteByte(s[i])
			i++
			continue
		}
		if i+1 >= len(s) {
			return "", false
		}
		if s[i+1] == '\n' {
			i += 2
			continue
		}
		if s[i+1] >= '0' && s[i+1] <= '7' {
			end := i + 2
			maxEnd := i + 4
			if s[i+1] > '3' {
				maxEnd = i + 3
			}
			for end < len(s) && end < maxEnd && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			u, ok := javaUnescapeSequence(s[i:end], true)
			if !ok {
				return "", false
			}
			out.WriteString(u)
			i = end
			continue
		}
		u, ok := javaUnescapeSequence(s[i:i+2], true)
		if !ok {
			return "", false
		}
		out.WriteString(u)
		i += 2
	}
	return out.String(), true
}

func javaUnescapeSequence(tok string, textBlock bool) (string, bool) {
	if len(tok) < 2 || tok[0] != '\\' {
		return "", false
	}
	switch tok[1] {
	case 'b':
		return "\b", true
	case 't':
		return "\t", true
	case 'n':
		return "\n", true
	case 'f':
		return "\f", true
	case 'r':
		return "\r", true
	case '"':
		return `"`, true
	case '\'':
		return `'`, true
	case '\\':
		return `\`, true
	case 's':
		return " ", true
	case '\n', '\r':
		if textBlock {
			return "", true
		}
		return "", false
	default:
		if tok[1] >= '0' && tok[1] <= '7' {
			v, err := strconv.ParseInt(tok[1:], 8, 32)
			if err != nil || v < 0 || v > 255 {
				return "", false
			}
			return string(rune(v)), true
		}
		return "", false
	}
}

func javaEvalIntExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *javaEnv, curNode *gotreesitter.Node) (int64, bool) {
	if n == nil {
		return 0, false
	}
	switch n.Type(lang) {
	case "decimal_integer_literal", "hex_integer_literal", "binary_integer_literal", "octal_integer_literal":
		raw := strings.TrimSpace(n.Text(src))
		if strings.HasSuffix(raw, "L") || strings.HasSuffix(raw, "l") {
			raw = raw[:len(raw)-1]
		}
		return parseAppIntLiteral(raw)
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return javaEvalIntExpr(n.NamedChild(0), lang, src, env, curNode)
		}
	case "unary_expression":
		opNode := n.ChildByFieldName("operator", lang)
		argNode := n.ChildByFieldName("operand", lang)
		if opNode == nil || argNode == nil {
			return 0, false
		}
		val, ok := javaEvalIntExpr(argNode, lang, src, env, curNode)
		if !ok {
			return 0, false
		}
		switch strings.TrimSpace(opNode.Text(src)) {
		case "+":
			return val, true
		case "-":
			return -val, true
		}
	case "binary_expression":
		opNode := n.ChildByFieldName("operator", lang)
		lhsNode := n.ChildByFieldName("left", lang)
		rhsNode := n.ChildByFieldName("right", lang)
		if opNode == nil || lhsNode == nil || rhsNode == nil {
			return 0, false
		}
		op := strings.TrimSpace(opNode.Text(src))
		switch op {
		case "+", "-", "*", "/", "<<", ">>":
			lhs, lok := javaEvalIntExpr(lhsNode, lang, src, env, curNode)
			rhs, rok := javaEvalIntExpr(rhsNode, lang, src, env, curNode)
			if !lok || !rok {
				return 0, false
			}
			return evalConstIntBinOp(op, lhs, rhs)
		}
	case "identifier":
		if env == nil {
			return 0, false
		}
		ident := strings.TrimSpace(n.Text(src))
		if !env.canUseConst(ident, curNode, lang, src) {
			return 0, false
		}
		if v, ok := env.intConsts[ident]; ok {
			return v, true
		}
		if _, ok := env.rawConsts[ident]; ok && !env.visiting[ident] {
			env.resolveConst(ident, lang, src)
			if v, ok := env.intConsts[ident]; ok {
				return v, true
			}
		}
	}
	return 0, false
}

func javaEvalStringArrayExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *javaEnv, curNode *gotreesitter.Node) ([]string, bool) {
	if n == nil {
		return nil, false
	}
	switch n.Type(lang) {
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return javaEvalStringArrayExpr(n.NamedChild(0), lang, src, env, curNode)
		}
	case "array_initializer":
		out := make([]string, 0, n.NamedChildCount())
		for i := 0; i < n.NamedChildCount(); i++ {
			s, ok := javaEvalStringExpr(n.NamedChild(i), lang, src, env, curNode)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case "array_creation_expression":
		valNode := n.ChildByFieldName("value", lang)
		if valNode == nil || valNode.Type(lang) != "array_initializer" {
			return nil, false
		}
		typeNode := n.ChildByFieldName("type", lang)
		if typeNode != nil {
			tn := javaSimpleTypeName(typeNode, lang, src)
			if tn != "" && tn != "String" && tn != "CharSequence" && tn != "Object" {
				return nil, false
			}
		}
		return javaEvalStringArrayExpr(valNode, lang, src, env, curNode)
	case "identifier":
		if env == nil {
			return nil, false
		}
		ident := strings.TrimSpace(n.Text(src))
		if !env.canUseConst(ident, curNode, lang, src) {
			return nil, false
		}
		if arr, ok := env.strArrayConsts[ident]; ok {
			return arr, true
		}
		if _, ok := env.rawConsts[ident]; ok && !env.visiting[ident] {
			env.resolveConst(ident, lang, src)
			if arr, ok := env.strArrayConsts[ident]; ok {
				return arr, true
			}
		}
	case "method_invocation":
		return javaEvalStringArrayMethod(n, lang, src, env, curNode)
	}
	return nil, false
}

func javaEvalStringArrayMethod(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *javaEnv, curNode *gotreesitter.Node) ([]string, bool) {
	objNode := n.ChildByFieldName("object", lang)
	nameNode := n.ChildByFieldName("name", lang)
	argsNode := n.ChildByFieldName("arguments", lang)
	if objNode == nil || nameNode == nil || argsNode == nil {
		return nil, false
	}
	methodName := strings.TrimSpace(nameNode.Text(src))
	switch methodName {
	case "of", "asList":
		objSimple, _, ok := javaQualifiedObjEnd(objNode, lang, src)
		if !ok {
			return nil, false
		}
		if (methodName == "of" && objSimple != "List") || (methodName == "asList" && objSimple != "Arrays") {
			return nil, false
		}
		if argsNode.NamedChildCount() == 1 {
			if arr, ok := javaEvalStringArrayExpr(argsNode.NamedChild(0), lang, src, env, curNode); ok {
				return arr, true
			}
		}
		out := make([]string, 0, argsNode.NamedChildCount())
		for i := 0; i < argsNode.NamedChildCount(); i++ {
			s, ok := javaEvalStringExpr(argsNode.NamedChild(i), lang, src, env, curNode)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case "toArray":
		if argsNode.NamedChildCount() != 1 {
			return nil, false
		}
		if !javaIsEmptyStringArrayFactoryArg(argsNode.NamedChild(0), lang, src, env, curNode) {
			return nil, false
		}
		return javaEvalStringArrayExpr(objNode, lang, src, env, curNode)
	}
	return nil, false
}

func javaIsEmptyStringArrayFactoryArg(arg *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *javaEnv, curNode *gotreesitter.Node) bool {
	if arg == nil {
		return false
	}
	switch arg.Type(lang) {
	case "method_reference":
		return strings.Contains(arg.Text(src), "String[]") && strings.HasSuffix(strings.TrimSpace(arg.Text(src)), "::new")
	case "array_creation_expression":
		typeNode := arg.ChildByFieldName("type", lang)
		if javaSimpleTypeName(typeNode, lang, src) != "String" {
			return false
		}
		dims := arg.ChildByFieldName("dimensions", lang)
		if dims == nil || dims.Type(lang) != "dimensions_expr" || dims.NamedChildCount() != 1 {
			return false
		}
		sz, ok := javaEvalIntExpr(dims.NamedChild(0), lang, src, env, curNode)
		return ok && sz == 0
	}
	return false
}

// javaCollectStaticStringElements extracts any statically evaluable string elements
// from a partially dynamic array/list expression so legacy protocols are still flagged.
func javaCollectStaticStringElements(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *javaEnv, curNode *gotreesitter.Node) []string {
	if n == nil {
		return nil
	}
	var out []string
	switch n.Type(lang) {
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return javaCollectStaticStringElements(n.NamedChild(0), lang, src, env, curNode)
		}
	case "array_creation_expression":
		if valNode := n.ChildByFieldName("value", lang); valNode != nil {
			return javaCollectStaticStringElements(valNode, lang, src, env, curNode)
		}
	case "array_initializer":
		for i := 0; i < n.NamedChildCount(); i++ {
			if s, ok := javaEvalStringExpr(n.NamedChild(i), lang, src, env, curNode); ok {
				out = append(out, s)
			}
		}
	case "method_invocation":
		objNode := n.ChildByFieldName("object", lang)
		nameNode := n.ChildByFieldName("name", lang)
		argsNode := n.ChildByFieldName("arguments", lang)
		if objNode == nil || nameNode == nil || argsNode == nil {
			return nil
		}
		methodName := strings.TrimSpace(nameNode.Text(src))
		switch methodName {
		case "of", "asList":
			objSimple, _, ok := javaQualifiedObjEnd(objNode, lang, src)
			if !ok {
				return nil
			}
			if (methodName == "of" && objSimple != "List") || (methodName == "asList" && objSimple != "Arrays") {
				return nil
			}
			for i := 0; i < argsNode.NamedChildCount(); i++ {
				ch := argsNode.NamedChild(i)
				if s, ok := javaEvalStringExpr(ch, lang, src, env, curNode); ok {
					out = append(out, s)
				} else {
					out = append(out, javaCollectStaticStringElements(ch, lang, src, env, curNode)...)
				}
			}
		case "toArray":
			return javaCollectStaticStringElements(objNode, lang, src, env, curNode)
		}
	}
	return out
}

func scanJavaAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, lineMap []int, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	env := collectJavaEnv(root, lang, src)

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		switch kind {
		case "line_comment", "block_comment", "string_literal":
			return false
		case "method_invocation":
			scanJavaMethodInvocation(relPath, n, lang, src, lineMap, &env, exempts, pol, isTest, allowPositive, fp, assets)
		case "object_creation_expression":
			scanJavaObjectCreation(relPath, n, lang, src, lineMap, &env, exempts, pol, isTest, allowPositive, fp, assets)
		}
		return true
	})
}

func scanJavaMethodInvocation(relPath string, n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, lineMap []int, env *javaEnv, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	objNode := n.ChildByFieldName("object", lang)
	nameNode := n.ChildByFieldName("name", lang)
	argsNode := n.ChildByFieldName("arguments", lang)
	if nameNode == nil || argsNode == nil || argsNode.NamedChildCount() < 1 {
		return
	}
	lineNo := mappedLine(n, lineMap)
	methodName := strings.TrimSpace(nameNode.Text(src))
	deadBranch := javaNodeInDeadBranch(n, lang, src)
	basePos := allowPositive && !deadBranch

	switch methodName {
	case "initialize":
		bits, ok := javaEvalIntExpr(argsNode.NamedChild(0), lang, src, env, n)
		if !ok {
			return
		}
		pos := basePos && !env.kpgReceiverShadowed(n, objNode, lang, src)
		kpgAlg := env.lookupKPGAlg(n, objNode, lang, src)
		if strings.EqualFold(kpgAlg, "EC") || strings.EqualFold(kpgAlg, "ECDSA") {
			if curve, mapped := javaECCurveForBits(bits); mapped {
				emitJavaCurve(relPath, lineNo, curve, pol, exempts, isTest, pos, fp, assets)
			}
			return
		}
		if bits >= 512 && bits <= 16384 {
			emitJavaRSA(relPath, lineNo, int(bits), pol, exempts, isTest, pos, fp, assets)
		}

	case "setEnabledProtocols":
		arg0 := argsNode.NamedChild(0)
		pos := basePos && !env.receiverShadowed(n, objNode, lang, src)
		if protos, ok := javaEvalStringArrayExpr(arg0, lang, src, env, n); ok {
			emitJavaEnabledProtocols(relPath, lineNo, protos, exempts, isTest, pos, fp, assets)
			return
		}
		if partial := javaCollectStaticStringElements(arg0, lang, src, env, n); len(partial) > 0 {
			// Partially dynamic arrays cannot prove TLS 1.3-only posture, only flag legacy protocols.
			emitJavaEnabledProtocols(relPath, lineNo, partial, exempts, isTest, false, fp, assets)
		}

	case "getInstance":
		objSimple, isBareIdent, ok := javaQualifiedObjEnd(objNode, lang, src)
		if !ok {
			return
		}
		arg, ok := javaEvalStringExpr(argsNode.NamedChild(0), lang, src, env, n)
		if !ok {
			return
		}
		identShadowed := isBareIdent && javaIdentShadowedByEnclosing(n, objSimple, lang, src)
		pos := basePos && !env.shadowedTypes[objSimple] && !identShadowed
		switch objSimple {
		case "SSLContext":
			emitJavaTLS(relPath, lineNo, arg, exempts, isTest, pos, fp, assets)
		case "Signature":
			emitJavaSignature(relPath, lineNo, arg, pol, exempts, isTest, pos, fp, assets)
		case "KeyPairGenerator":
			if isJavaMLDSAAlg(arg) {
				emitMLDSAAssetAndFinding(relPath, lineNo, arg, pol, exempts, isTest, pos, fp, assets)
			} else if isJavaMLKEMAlg(arg) {
				emitMLKEMAssetAndFinding(relPath, lineNo, arg, pol, exempts, isTest, pos, fp, assets)
			}
		case "KEM":
			if isJavaMLKEMAlg(arg) {
				emitMLKEMAssetAndFinding(relPath, lineNo, arg, pol, exempts, isTest, pos, fp, assets)
			}
		}
	}
}

func scanJavaObjectCreation(relPath string, n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, lineMap []int, env *javaEnv, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	typeNode := n.ChildByFieldName("type", lang)
	argsNode := n.ChildByFieldName("arguments", lang)
	if typeNode == nil || argsNode == nil || argsNode.NamedChildCount() < 1 {
		return
	}
	simpleType := javaSimpleTypeName(typeNode, lang, src)
	lineNo := mappedLine(n, lineMap)
	deadBranch := javaNodeInDeadBranch(n, lang, src)
	pos := allowPositive && !deadBranch && !env.shadowedTypes[simpleType]

	switch simpleType {
	case "ECGenParameterSpec":
		arg, ok := javaEvalStringExpr(argsNode.NamedChild(0), lang, src, env, n)
		if !ok {
			return
		}
		if mapped, hasOID := curveOIDTable[strings.TrimSpace(arg)]; hasOID {
			arg = mapped
		}
		emitJavaCurve(relPath, lineNo, arg, pol, exempts, isTest, pos, fp, assets)
	case "RSAKeyGenParameterSpec":
		bits, ok := javaEvalIntExpr(argsNode.NamedChild(0), lang, src, env, n)
		if !ok || bits < 512 || bits > 16384 {
			return
		}
		emitJavaRSA(relPath, lineNo, int(bits), pol, exempts, isTest, pos, fp, assets)
	}
}

func javaECCurveForBits(bits int64) (string, bool) {
	switch bits {
	case 256:
		return "secp256r1", true
	case 384:
		return "secp384r1", true
	case 521:
		return "secp521r1", true
	case 224:
		return "secp224r1", true
	case 192:
		return "secp192r1", true
	default:
		return "", false
	}
}

func scanKotlinAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		if kind == "line_comment" || kind == "multiline_comment" || kind == "string_literal" {
			return false
		}
		if kind != "call_expression" {
			return true
		}

		if n.NamedChildCount() < 2 {
			return true
		}
		callee := strings.TrimSpace(n.NamedChild(0).Text(src))
		suffix := n.NamedChild(1)
		if suffix.Type(lang) != "call_suffix" {
			return true
		}

		firstArg := ktFirstValueArg(suffix, lang)
		if firstArg == nil {
			return true
		}
		lineNo := int(n.StartPoint().Row) + 1

		switch {
		case strings.HasSuffix(callee, ".initialize"):
			if firstArg.Type(lang) == "integer_literal" {
				raw := strings.TrimSpace(firstArg.Text(src))
				if strings.HasSuffix(raw, "L") || strings.HasSuffix(raw, "l") {
					raw = raw[:len(raw)-1]
				}
				if bits, ok := parseAppIntLiteral(raw); ok && bits >= 512 && bits <= 16384 {
					emitJavaRSA(relPath, lineNo, int(bits), pol, exempts, isTest, allowPositive, fp, assets)
				}
			}
		case callee == "ECGenParameterSpec" || strings.HasSuffix(callee, ".ECGenParameterSpec"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				if mapped, hasOID := curveOIDTable[strings.TrimSpace(s)]; hasOID {
					s = mapped
				}
				emitJavaCurve(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
			}
		case callee == "SSLContext.getInstance" || strings.HasSuffix(callee, ".SSLContext.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				emitJavaTLS(relPath, lineNo, s, exempts, isTest, allowPositive, fp, assets)
			}
		case callee == "Signature.getInstance" || strings.HasSuffix(callee, ".Signature.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				emitJavaSignature(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
			}
		case callee == "KeyPairGenerator.getInstance" || strings.HasSuffix(callee, ".KeyPairGenerator.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok {
				if isJavaMLDSAAlg(s) {
					emitMLDSAAssetAndFinding(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
				} else if isJavaMLKEMAlg(s) {
					emitMLKEMAssetAndFinding(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
				}
			}
		case callee == "KEM.getInstance" || strings.HasSuffix(callee, ".KEM.getInstance"):
			if s, ok := ktStaticString(firstArg, lang, src); ok && isJavaMLKEMAlg(s) {
				emitMLKEMAssetAndFinding(relPath, lineNo, s, pol, exempts, isTest, allowPositive, fp, assets)
			}
		}
		return true
	})
}

func ktFirstValueArg(suffix *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for i := 0; i < suffix.NamedChildCount(); i++ {
		ch := suffix.NamedChild(i)
		if ch.Type(lang) == "value_arguments" && ch.NamedChildCount() >= 1 {
			va := ch.NamedChild(0)
			if va.Type(lang) == "value_argument" && va.NamedChildCount() >= 1 {
				return va.NamedChild(va.NamedChildCount() - 1)
			}
		}
	}
	return nil
}

func ktStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.Type(lang) != "string_literal" {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "interpolated_expression", "interpolated_identifier":
			return "", false
		case "string_content":
			out.WriteString(ch.Text(src))
		}
	}
	return out.String(), true
}

func isJavaMLDSAAlg(alg string) bool {
	return strings.EqualFold(alg, "ML-DSA") || reMLDSAAlgName.MatchString(alg)
}

func isJavaMLKEMAlg(alg string) bool {
	return reMLKEMAlgName.MatchString(alg)
}

func isJavaLegacyTLSProto(proto string) bool {
	switch proto {
	case "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3", "SSLv2":
		return true
	default:
		return false
	}
}

func emitJavaRSA(relPath string, lineNo, bits int, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	d := pol.EvaluateRSA(bits)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:java-rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
		AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, fmt.Sprintf("java-rsa-%d", bits)),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java KeyPairGenerator initializes %s", d.Reason),
			Remediation: "Use JDK 24+ ML-DSA (JEP 497) / BouncyCastle >= 1.79 or RSA-3072 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitJavaCurve(relPath string, lineNo int, rawCurve string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	switch strings.ToLower(strings.TrimSpace(rawCurve)) {
	case "secp256r1", "prime256v1", "secp256k1", "secp224r1", "secp192r1", "secp384r1", "secp521r1", "p-256", "p-384", "p-521":
	default:
		return
	}
	curveName := normalizeAppCurveName(rawCurve)
	d := pol.EvaluateECDSACurve(curveName)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:java-curve-%s", relPath, lineNo, strings.ToLower(rawCurve)), Name: "ECDSA-" + rawCurve,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-curve:"+rawCurve),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java ECGenParameterSpec curve %s violates policy: %s", rawCurve, d.Reason),
			Remediation: "Migrate to ML-DSA (JDK 24+ / BouncyCastle >= 1.79) or secp384r1 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitJavaTLS(relPath string, lineNo int, proto string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if proto == "TLSv1.3" {
		if allowPositive {
			fp.TLS.HasTLS13 = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("proto:%s:%d:java-tls", relPath, lineNo), Name: "Java TLSv1.3",
				AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PosturePQCReady,
				Protocol: &model.ProtocolDetails{Type: "tls", Version: "1.3"},
			})
		}
		return
	}
	if !isJavaLegacyTLSProto(proto) {
		return
	}
	exempt, exemptNote := exempts.lookup(lineNo)
	fp.TLS.HasLegacyTLS = true
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("proto:%s:%d:java-tls", relPath, lineNo), Name: "Java " + proto,
		AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
		Protocol: &model.ProtocolDetails{Type: "tls", Version: proto},
	})
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "java-tls:"+proto),
		RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
		Message:     fmt.Sprintf("Java SSLContext requests legacy protocol %s", proto),
		Remediation: "Upgrade to JDK 25+ with `TLSv1.3` (native X25519MLKEM768).",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
		Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
	})
}

func emitJavaEnabledProtocols(relPath string, lineNo int, protos []string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if len(protos) == 0 {
		return
	}
	seen := make(map[string]bool, len(protos))
	hasLegacy := false
	allTLS13 := true
	for _, p := range protos {
		if seen[p] {
			continue
		}
		seen[p] = true
		if isJavaLegacyTLSProto(p) {
			hasLegacy = true
			allTLS13 = false
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasLegacyTLS = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("proto:%s:%d:java-tls-enabled-%s", relPath, lineNo, strings.ToLower(p)), Name: "Java " + p,
				AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
				Protocol: &model.ProtocolDetails{Type: "tls", Version: p},
			})
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "java-tls-enabled:"+p),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Java TLS configuration enables legacy protocol %s via setEnabledProtocols", p),
				Remediation: "Restrict enabled protocols to `TLSv1.3` (JDK 25+ with native X25519MLKEM768).",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
			continue
		}
		if p != "TLSv1.3" {
			allTLS13 = false
		}
	}
	if !hasLegacy && allTLS13 && allowPositive {
		fp.TLS.HasTLS13 = true
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("proto:%s:%d:java-tls-enabled", relPath, lineNo), Name: "Java TLSv1.3",
			AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PosturePQCReady,
			Protocol: &model.ProtocolDetails{Type: "tls", Version: "1.3"},
		})
	}
}

func emitJavaSignature(relPath string, lineNo int, alg string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if isJavaMLDSAAlg(alg) {
		emitMLDSAAssetAndFinding(relPath, lineNo, alg, pol, exempts, isTest, allowPositive, fp, assets)
		return
	}
	var d policy.Decision
	switch alg {
	case "SHA384withECDSA":
		d = pol.EvaluateECDSACurve("P-384")
	case "SHA512withECDSA":
		d = pol.EvaluateECDSACurve("P-521")
	case "SHA384withRSA", "SHA512withRSA":
		d = pol.EvaluateRSA(3072)
	case "SHA256withRSA", "SHA256withECDSA", "Ed25519":
		exempt, exemptNote := exempts.lookup(lineNo)
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("alg:%s:%d:java-sig-%s", relPath, lineNo, strings.ToLower(alg)), Name: "Java-" + alg,
			AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
		})
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+alg),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java Signature algorithm %s uses classical asymmetric signing", alg),
			Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+) or `SHA384withECDSA` (P-384) stopgap.",
			Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
		return
	default:
		return
	}
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:java-sig-%s", relPath, lineNo, strings.ToLower(alg)), Name: "Java-" + alg,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "java-sig:"+alg),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Java Signature algorithm %s violates policy: %s", alg, d.Reason),
			Remediation: "Use `ML-DSA` (JDK 24+ / BC 1.79+).",
			Severity:    model.SeverityWarning, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}
