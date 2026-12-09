package scanner

import (
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

type jsTLSModuleBinding struct {
	isTLSOnly bool
	scope     *gotreesitter.Node
	reqCall   *gotreesitter.Node
}

type jsScopedModuleBinding struct {
	scope   *gotreesitter.Node
	reqCall *gotreesitter.Node
}

type jsMethodBinding struct {
	orig    string
	scope   *gotreesitter.Node
	reqCall *gotreesitter.Node
}

type jsConstDef struct {
	name      string
	valNode   *gotreesitter.Node
	declNode  *gotreesitter.Node
	scopeNode *gotreesitter.Node
}

type jsTLSCandidateKind int

const (
	candTLSCall jsTLSCandidateKind = iota
	candTLSNew
	candInlineReqCall
	candInlineReqNew
	candDefaultMinVer
)

type jsTLSCandidate struct {
	kind    jsTLSCandidateKind
	node    *gotreesitter.Node
	ident   string
	rhsNode *gotreesitter.Node
	reqCall *gotreesitter.Node
}

type jsEnv struct {
	root                    *gotreesitter.Node
	tlsModules              map[string][]jsTLSModuleBinding
	tlsMethods              map[string][]jsMethodBinding
	cryptoModules           map[string][]jsScopedModuleBinding
	cryptoMethods           map[string][]jsMethodBinding
	shadowed                map[string]bool
	ambiguous               map[string]bool
	declCount               map[string]int
	constDefs               map[string]jsConstDef
	constOrder              []string
	intConsts               map[string]int64
	strConsts               map[string]string
	tlsCandidates           []jsTLSCandidate
	hasUnshadowedTLSContext bool
}

func collectJSEnv(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) jsEnv {
	env := jsEnv{
		root:          root,
		tlsModules:    map[string][]jsTLSModuleBinding{},
		tlsMethods:    map[string][]jsMethodBinding{},
		cryptoModules: map[string][]jsScopedModuleBinding{},
		cryptoMethods: map[string][]jsMethodBinding{},
		shadowed:      map[string]bool{},
		ambiguous:     map[string]bool{},
		declCount:     map[string]int{},
		constDefs:     map[string]jsConstDef{},
		intConsts:     map[string]int64{},
		strConsts:     map[string]string{},
	}

	env.walkPrepass(root, lang, src, false)
	env.resolveAllConsts(lang, src)
	env.evaluateTLSCandidates(lang, src)
	return env
}

func jsShouldSkipSubtree(kind string) bool {
	switch kind {
	case "comment", "html_comment", "jsx_text", "regex", "string", "string_fragment", "escape_sequence",
		"type_annotation", "type_alias_declaration", "interface_declaration", "ambient_declaration":
		return true
	default:
		return false
	}
}

func (e *jsEnv) walkPrepass(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, inDead bool) {
	if n == nil {
		return
	}
	kind := n.Type(lang)
	if jsShouldSkipSubtree(kind) {
		return
	}

	switch kind {
	case "import_statement":
		e.collectImport(n, lang, src, inDead)
		return

	case "function_declaration", "generator_function_declaration", "class_declaration",
		"abstract_class_declaration", "enum_declaration":
		if nameNode := n.ChildByFieldName("name", lang); nameNode != nil {
			name := strings.TrimSpace(nameNode.Text(src))
			if name != "" {
				e.shadowed[name] = true
				e.ambiguous[name] = true
			}
		}

	case "variable_declarator":
		e.collectVarDeclarator(n, lang, src, inDead)

	case "catch_clause":
		e.markPatternAmbiguous(n.ChildByFieldName("parameter", lang), lang, src)

	case "for_in_statement":
		e.markPatternShadowedAndAmbiguous(n.ChildByFieldName("left", lang), lang, src)

	case "assignment_expression", "augmented_assignment_expression":
		left := n.ChildByFieldName("left", lang)
		right := n.ChildByFieldName("right", lang)
		e.collectAssignment(n, left, right, lang, src, inDead)

	case "update_expression":
		e.markPatternShadowedAndAmbiguous(n.ChildByFieldName("argument", lang), lang, src)

	case "call_expression":
		if !inDead {
			e.collectInvocationCandidate(n, n.ChildByFieldName("function", lang), false, lang, src)
		}

	case "new_expression":
		if !inDead {
			e.collectInvocationCandidate(n, n.ChildByFieldName("constructor", lang), true, lang, src)
		}
	}

	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		e.walkPrepass(ch, lang, src, inDead || jsChildIsDead(n, ch, lang, src))
	}
}

func hasDirectAnonToken(n *gotreesitter.Node, lang *gotreesitter.Language, tok string) bool {
	if n == nil {
		return false
	}
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		if !ch.IsNamed() && ch.Type(lang) == tok {
			return true
		}
	}
	return false
}

func (e *jsEnv) collectImport(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, inDead bool) {
	if hasDirectAnonToken(n, lang, "type") {
		return
	}
	srcNode := n.ChildByFieldName("source", lang)
	mod, okMod := jsStaticString(srcNode, lang, src)
	modKind := jsClassifyImportedModule(mod, okMod && !inDead)

	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "import_require_clause":
			var idName, reqMod string
			var okReq bool
			for j := 0; j < ch.NamedChildCount(); j++ {
				sub := ch.NamedChild(j)
				switch sub.Type(lang) {
				case "identifier":
					idName = strings.TrimSpace(sub.Text(src))
				case "string":
					reqMod, okReq = jsStaticString(sub, lang, src)
				}
			}
			reqKind := jsClassifyImportedModule(reqMod, okReq && !inDead)
			e.recordImportModuleIdent(idName, reqKind, nil)
		case "import_clause":
			e.collectImportClause(ch, lang, src, modKind)
		}
	}
}

type jsImportedModuleKind int

const (
	jsModOther jsImportedModuleKind = iota
	jsModTLSOnly
	jsModHTTPS
	jsModCrypto
)

func jsClassifyImportedModule(mod string, active bool) jsImportedModuleKind {
	if !active {
		return jsModOther
	}
	if isTLS, isTLSOnly := nodeTLSModuleKind(mod); isTLS {
		if isTLSOnly {
			return jsModTLSOnly
		}
		return jsModHTTPS
	}
	if isNodeCryptoModule(mod) {
		return jsModCrypto
	}
	return jsModOther
}

func (e *jsEnv) recordImportModuleIdent(name string, modKind jsImportedModuleKind, reqCall *gotreesitter.Node) {
	if name == "" {
		return
	}
	e.ambiguous[name] = true
	switch modKind {
	case jsModTLSOnly:
		e.tlsModules[name] = append(e.tlsModules[name], jsTLSModuleBinding{isTLSOnly: true, scope: e.root, reqCall: reqCall})
	case jsModHTTPS:
		e.tlsModules[name] = append(e.tlsModules[name], jsTLSModuleBinding{isTLSOnly: false, scope: e.root, reqCall: reqCall})
	case jsModCrypto:
		e.cryptoModules[name] = append(e.cryptoModules[name], jsScopedModuleBinding{scope: e.root, reqCall: reqCall})
	default:
		e.shadowed[name] = true
	}
}

func (e *jsEnv) collectImportClause(clause *gotreesitter.Node, lang *gotreesitter.Language, src []byte, modKind jsImportedModuleKind) {
	for i := 0; i < clause.NamedChildCount(); i++ {
		ch := clause.NamedChild(i)
		switch ch.Type(lang) {
		case "identifier":
			e.recordImportModuleIdent(strings.TrimSpace(ch.Text(src)), modKind, nil)
		case "namespace_import":
			for j := 0; j < ch.NamedChildCount(); j++ {
				sub := ch.NamedChild(j)
				if sub.Type(lang) == "identifier" {
					e.recordImportModuleIdent(strings.TrimSpace(sub.Text(src)), modKind, nil)
				}
			}
		case "named_imports":
			for j := 0; j < ch.NamedChildCount(); j++ {
				spec := ch.NamedChild(j)
				if spec.Type(lang) != "import_specifier" || hasDirectAnonToken(spec, lang, "type") {
					continue
				}
				origNode := spec.ChildByFieldName("name", lang)
				aliasNode := spec.ChildByFieldName("alias", lang)
				if origNode == nil {
					continue
				}
				origName := strings.TrimSpace(origNode.Text(src))
				localName := origName
				if aliasNode != nil {
					localName = strings.TrimSpace(aliasNode.Text(src))
				}
				if localName == "" {
					continue
				}
				e.ambiguous[localName] = true
				switch modKind {
				case jsModTLSOnly, jsModHTTPS:
					switch {
					case origName == "default":
						e.tlsModules[localName] = append(e.tlsModules[localName], jsTLSModuleBinding{
							isTLSOnly: modKind == jsModTLSOnly,
							scope:     e.root,
						})
					case isNodeTLSAPISymbol(origName):
						e.tlsMethods[localName] = append(e.tlsMethods[localName], jsMethodBinding{orig: origName, scope: e.root})
					default:
						e.shadowed[localName] = true
					}
				case jsModCrypto:
					switch {
					case origName == "default":
						e.cryptoModules[localName] = append(e.cryptoModules[localName], jsScopedModuleBinding{scope: e.root})
					case isNodeCryptoAPISymbol(origName):
						e.cryptoMethods[localName] = append(e.cryptoMethods[localName], jsMethodBinding{orig: origName, scope: e.root})
					default:
						e.shadowed[localName] = true
					}
				default:
					e.shadowed[localName] = true
				}
			}
		}
	}
}

func (e *jsEnv) collectVarDeclarator(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, inDead bool) {
	parent := n.Parent()
	isConst := parent != nil && parent.Type(lang) == "lexical_declaration" && hasDirectAnonToken(parent, lang, "const")
	isLexical := parent != nil && parent.Type(lang) == "lexical_declaration"
	scopeNode := jsDeclScopeNode(n, isLexical, lang, e.root)

	nameNode := n.ChildByFieldName("name", lang)
	valNode := n.ChildByFieldName("value", lang)
	if nameNode == nil {
		return
	}

	if mod, reqCall, ok := jsRequireModule(valNode, lang, src); ok && !inDead {
		modKind := jsClassifyImportedModule(mod, true)
		if modKind != jsModOther {
			switch nameNode.Type(lang) {
			case "identifier":
				local := strings.TrimSpace(nameNode.Text(src))
				if local != "" {
					e.ambiguous[local] = true
					switch modKind {
					case jsModTLSOnly:
						e.tlsModules[local] = append(e.tlsModules[local], jsTLSModuleBinding{isTLSOnly: true, scope: scopeNode, reqCall: reqCall})
					case jsModHTTPS:
						e.tlsModules[local] = append(e.tlsModules[local], jsTLSModuleBinding{isTLSOnly: false, scope: scopeNode, reqCall: reqCall})
					case jsModCrypto:
						e.cryptoModules[local] = append(e.cryptoModules[local], jsScopedModuleBinding{scope: scopeNode, reqCall: reqCall})
					case jsModOther:
						e.shadowed[local] = true
					}
				}
				return
			case "object_pattern":
				e.collectDestructuredRequire(nameNode, scopeNode, modKind, reqCall, lang, src)
				return
			}
		}
	}

	if isConst && !inDead && nameNode.Type(lang) == "identifier" && valNode != nil && !jsIsFuncOrClassExpr(valNode, lang) {
		id := strings.TrimSpace(nameNode.Text(src))
		if id != "" {
			e.declCount[id]++
			e.shadowed[id] = true
			if e.declCount[id] > 1 {
				e.ambiguous[id] = true
			} else {
				e.constDefs[id] = jsConstDef{
					name:      id,
					valNode:   valNode,
					declNode:  n,
					scopeNode: scopeNode,
				}
				e.constOrder = append(e.constOrder, id)
			}
			return
		}
	}

	e.markPatternShadowedAndAmbiguous(nameNode, lang, src)
}

func (e *jsEnv) collectDestructuredRequire(pat, scopeNode *gotreesitter.Node, modKind jsImportedModuleKind, reqCall *gotreesitter.Node, lang *gotreesitter.Language, src []byte) {
	bindProp := func(local, orig string) {
		e.ambiguous[local] = true
		switch modKind {
		case jsModTLSOnly, jsModHTTPS:
			if isNodeTLSAPISymbol(orig) {
				e.tlsMethods[local] = append(e.tlsMethods[local], jsMethodBinding{orig: orig, scope: scopeNode, reqCall: reqCall})
				return
			}
		case jsModCrypto:
			if isNodeCryptoAPISymbol(orig) {
				e.cryptoMethods[local] = append(e.cryptoMethods[local], jsMethodBinding{orig: orig, scope: scopeNode, reqCall: reqCall})
				return
			}
		case jsModOther:
		}
		e.shadowed[local] = true
	}

	for i := 0; i < pat.NamedChildCount(); i++ {
		ch := pat.NamedChild(i)
		switch ch.Type(lang) {
		case "shorthand_property_identifier_pattern":
			prop := strings.TrimSpace(ch.Text(src))
			if prop != "" {
				bindProp(prop, prop)
			}
		case "pair_pattern":
			key := jsPropertyKeyName(ch.ChildByFieldName("key", lang), lang, src)
			val := ch.ChildByFieldName("value", lang)
			if val != nil && val.Type(lang) == "identifier" {
				local := strings.TrimSpace(val.Text(src))
				if local != "" && ((modKind == jsModCrypto && isNodeCryptoAPISymbol(key)) || ((modKind == jsModTLSOnly || modKind == jsModHTTPS) && isNodeTLSAPISymbol(key))) {
					bindProp(local, key)
					continue
				}
			}
			e.markPatternShadowedAndAmbiguous(val, lang, src)
		default:
			e.markPatternShadowedAndAmbiguous(ch, lang, src)
		}
	}
}

func (e *jsEnv) collectAssignment(assignNode, left, right *gotreesitter.Node, lang *gotreesitter.Language, src []byte, inDead bool) {
	if left == nil {
		return
	}
	if left.Type(lang) == "member_expression" {
		obj := jsUnwrapExpr(left.ChildByFieldName("object", lang), lang)
		prop := left.ChildByFieldName("property", lang)
		if obj != nil && prop != nil && obj.Type(lang) == "identifier" {
			objName := strings.TrimSpace(obj.Text(src))
			propName := strings.TrimSpace(prop.Text(src))
			if propName == "DEFAULT_MIN_VERSION" {
				if !inDead && assignNode.Type(lang) == "assignment_expression" {
					e.tlsCandidates = append(e.tlsCandidates, jsTLSCandidate{
						kind:    candDefaultMinVer,
						node:    assignNode,
						ident:   objName,
						rhsNode: right,
					})
				}
				return
			}
			if isNodeTLSAPISymbol(propName) || isNodeCryptoAPISymbol(propName) {
				e.shadowed[objName] = true
			}
		}
		return
	}
	e.markPatternShadowedAndAmbiguous(left, lang, src)
}

func (e *jsEnv) collectInvocationCandidate(node, target *gotreesitter.Node, wantCtor bool, lang *gotreesitter.Language, src []byte) {
	target = jsUnwrapExpr(target, lang)
	if target == nil {
		return
	}
	identKind, memberKind, reqKind := candTLSCall, candTLSCall, candInlineReqCall
	if wantCtor {
		identKind, memberKind, reqKind = candTLSNew, candTLSNew, candInlineReqNew
	}
	switch target.Type(lang) {
	case "identifier":
		name := strings.TrimSpace(target.Text(src))
		if name != "" {
			e.tlsCandidates = append(e.tlsCandidates, jsTLSCandidate{
				kind:  identKind,
				node:  node,
				ident: name,
			})
		}
	case "member_expression":
		obj := jsUnwrapExpr(target.ChildByFieldName("object", lang), lang)
		prop := target.ChildByFieldName("property", lang)
		if obj == nil || prop == nil {
			return
		}
		propName := strings.TrimSpace(prop.Text(src))
		if (!wantCtor && !isNodeTLSMethod(propName)) || (wantCtor && !isNodeTLSCtor(propName)) {
			return
		}
		switch obj.Type(lang) {
		case "identifier":
			e.tlsCandidates = append(e.tlsCandidates, jsTLSCandidate{
				kind:  memberKind,
				node:  node,
				ident: strings.TrimSpace(obj.Text(src)),
			})
		case "call_expression":
			if mod, reqCall, ok := jsRequireModule(obj, lang, src); ok {
				if isTLS, _ := nodeTLSModuleKind(mod); isTLS {
					e.tlsCandidates = append(e.tlsCandidates, jsTLSCandidate{
						kind:    reqKind,
						node:    node,
						reqCall: reqCall,
					})
				}
			}
		}
	}
}

func (e *jsEnv) markPatternAmbiguous(pat *gotreesitter.Node, lang *gotreesitter.Language, src []byte) {
	jsCollectPatternIdents(pat, lang, src, func(id string) {
		e.declCount[id]++
		e.ambiguous[id] = true
	})
}

func (e *jsEnv) markPatternShadowedAndAmbiguous(pat *gotreesitter.Node, lang *gotreesitter.Language, src []byte) {
	jsCollectPatternIdents(pat, lang, src, func(id string) {
		e.declCount[id]++
		e.shadowed[id] = true
		e.ambiguous[id] = true
	})
}

func (e *jsEnv) resolveAllConsts(lang *gotreesitter.Language, src []byte) {
	state := make(map[string]uint8, len(e.constOrder))
	for _, name := range e.constOrder {
		e.resolveConst(name, lang, src, state, 0)
	}
}

func (e *jsEnv) resolveConst(name string, lang *gotreesitter.Language, src []byte, state map[string]uint8, depth int) {
	if depth > 32 || e.ambiguous[name] || e.declCount[name] > 1 {
		state[name] = 2
		return
	}
	if state[name] == 2 {
		return
	}
	if state[name] == 1 {
		e.ambiguous[name] = true
		return
	}
	def, ok := e.constDefs[name]
	if !ok {
		state[name] = 2
		return
	}
	state[name] = 1
	if v, okInt := e.evalInt(def.valNode, lang, src, def.declNode, state, depth+1); okInt {
		e.intConsts[name] = v
	} else if s, okStr := e.evalString(def.valNode, lang, src, def.declNode, state, depth+1); okStr {
		e.strConsts[name] = s
	}
	state[name] = 2
}

func (e *jsEnv) evaluateTLSCandidates(lang *gotreesitter.Language, src []byte) {
	for _, c := range e.tlsCandidates {
		switch c.kind {
		case candInlineReqCall, candInlineReqNew:
			if e.isRequireUnshadowedAt(c.reqCall, lang, src) {
				e.hasUnshadowedTLSContext = true
				return
			}
		case candTLSCall:
			if _, ok := e.classifyTLSInvocation(c.node, c.node.ChildByFieldName("function", lang), false, lang, src); ok {
				e.hasUnshadowedTLSContext = true
				return
			}
		case candTLSNew:
			if _, ok := e.classifyTLSInvocation(c.node, c.node.ChildByFieldName("constructor", lang), true, lang, src); ok {
				e.hasUnshadowedTLSContext = true
				return
			}
		case candDefaultMinVer:
			if b, ok := e.unshadowedTLSModuleBinding(c.node, c.ident, lang, src); ok && b.isTLSOnly {
				if v, okStr := jsEvalStringExpr(c.rhsNode, lang, src, e, c.node); okStr && isNodeTLSVersionString(v) {
					e.hasUnshadowedTLSContext = true
					return
				}
			}
		}
	}
}

func (e *jsEnv) isScopeAncestor(scopeNode, useNode *gotreesitter.Node) bool {
	if scopeNode == nil || scopeNode == e.root {
		return true
	}
	for cur := useNode; cur != nil; cur = cur.Parent() {
		if cur == scopeNode {
			return true
		}
	}
	return false
}

func (e *jsEnv) isConstVisible(name string, curNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, state map[string]uint8, depth int) bool {
	if e.ambiguous[name] || e.declCount[name] > 1 {
		return false
	}
	if state != nil {
		e.resolveConst(name, lang, src, state, depth+1)
		if e.ambiguous[name] {
			return false
		}
	}
	def, ok := e.constDefs[name]
	if !ok || !e.isScopeAncestor(def.scopeNode, curNode) {
		return false
	}
	return !jsNodeShadowedByEnclosingFunc(curNode, name, lang, src)
}

func (e *jsEnv) isRequireUnshadowedAt(reqCall *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if reqCall == nil || e.shadowed["require"] ||
		len(e.tlsModules["require"]) > 0 || len(e.tlsMethods["require"]) > 0 ||
		len(e.cryptoModules["require"]) > 0 || len(e.cryptoMethods["require"]) > 0 {
		return false
	}
	return !jsNodeShadowedByEnclosingFunc(reqCall, "require", lang, src)
}

func (e *jsEnv) hasBindingCollision(name string) bool {
	// Reject if multiple incompatible module/method categories claim the same local name.
	cats := 0
	if len(e.tlsModules[name]) > 0 {
		cats++
	}
	if len(e.tlsMethods[name]) > 0 {
		cats++
	}
	if len(e.cryptoModules[name]) > 0 {
		cats++
	}
	if len(e.cryptoMethods[name]) > 0 {
		cats++
	}
	return cats > 1
}

func (e *jsEnv) unshadowedTLSModuleBinding(useNode *gotreesitter.Node, name string, lang *gotreesitter.Language, src []byte) (jsTLSModuleBinding, bool) {
	if name == "" || e.shadowed[name] || e.hasBindingCollision(name) {
		return jsTLSModuleBinding{}, false
	}
	bindings := e.tlsModules[name]
	if len(bindings) == 0 || jsNodeShadowedByEnclosingFunc(useNode, name, lang, src) {
		return jsTLSModuleBinding{}, false
	}
	for _, b := range bindings {
		if b.reqCall != nil && !e.isRequireUnshadowedAt(b.reqCall, lang, src) {
			continue
		}
		if e.isScopeAncestor(b.scope, useNode) {
			return b, true
		}
	}
	return jsTLSModuleBinding{}, false
}

func (e *jsEnv) isUnshadowedTLSModuleIdent(useNode *gotreesitter.Node, name string, lang *gotreesitter.Language, src []byte) bool {
	_, ok := e.unshadowedTLSModuleBinding(useNode, name, lang, src)
	return ok
}

func (e *jsEnv) isUnshadowedTLSMethodIdent(useNode *gotreesitter.Node, name string, wantCtor bool, lang *gotreesitter.Language, src []byte) (matchedBinding bool, unshadowed bool) {
	bindings := e.tlsMethods[name]
	if len(bindings) == 0 {
		return false, false
	}
	hasKindMatch := false
	hasScopeMatch := false
	for _, b := range bindings {
		kindOK := (!wantCtor && isNodeTLSMethod(b.orig)) || (wantCtor && isNodeTLSCtor(b.orig))
		if !kindOK {
			continue
		}
		hasKindMatch = true
		if b.reqCall != nil && !e.isRequireUnshadowedAt(b.reqCall, lang, src) {
			continue
		}
		if e.isScopeAncestor(b.scope, useNode) {
			hasScopeMatch = true
			break
		}
	}
	if !hasKindMatch {
		return false, false
	}
	if e.shadowed[name] || e.hasBindingCollision(name) || !hasScopeMatch || jsNodeShadowedByEnclosingFunc(useNode, name, lang, src) {
		return true, false
	}
	return true, true
}

func (e *jsEnv) isUnshadowedCryptoModuleIdent(useNode *gotreesitter.Node, name string, lang *gotreesitter.Language, src []byte) bool {
	if name == "" || e.shadowed[name] || e.hasBindingCollision(name) {
		return false
	}
	bindings := e.cryptoModules[name]
	if len(bindings) == 0 || jsNodeShadowedByEnclosingFunc(useNode, name, lang, src) {
		return false
	}
	for _, b := range bindings {
		if b.reqCall != nil && !e.isRequireUnshadowedAt(b.reqCall, lang, src) {
			continue
		}
		if e.isScopeAncestor(b.scope, useNode) {
			return true
		}
	}
	return false
}

func (e *jsEnv) findUnshadowedCryptoMethod(useNode *gotreesitter.Node, name string, lang *gotreesitter.Language, src []byte) (jsMethodBinding, bool) {
	if name == "" || e.shadowed[name] || e.hasBindingCollision(name) {
		return jsMethodBinding{}, false
	}
	bindings := e.cryptoMethods[name]
	if len(bindings) == 0 || jsNodeShadowedByEnclosingFunc(useNode, name, lang, src) {
		return jsMethodBinding{}, false
	}
	for _, b := range bindings {
		if b.reqCall != nil && !e.isRequireUnshadowedAt(b.reqCall, lang, src) {
			continue
		}
		if e.isScopeAncestor(b.scope, useNode) {
			return b, true
		}
	}
	return jsMethodBinding{}, false
}

func (e *jsEnv) classifyTLSInvocation(node, target *gotreesitter.Node, wantCtor bool, lang *gotreesitter.Language, src []byte) (isTLSAPI bool, unshadowed bool) {
	target = jsUnwrapExpr(target, lang)
	if target == nil {
		return false, false
	}
	switch target.Type(lang) {
	case "identifier":
		name := strings.TrimSpace(target.Text(src))
		return e.isUnshadowedTLSMethodIdent(node, name, wantCtor, lang, src)
	case "member_expression":
		obj := jsUnwrapExpr(target.ChildByFieldName("object", lang), lang)
		prop := target.ChildByFieldName("property", lang)
		if obj == nil || prop == nil {
			return false, false
		}
		propName := strings.TrimSpace(prop.Text(src))
		if (!wantCtor && !isNodeTLSMethod(propName)) || (wantCtor && !isNodeTLSCtor(propName)) {
			return false, false
		}
		switch obj.Type(lang) {
		case "identifier":
			objName := strings.TrimSpace(obj.Text(src))
			if len(e.tlsModules[objName]) == 0 {
				return false, false
			}
			return true, e.isUnshadowedTLSModuleIdent(node, objName, lang, src)
		case "call_expression":
			if mod, reqCall, ok := jsRequireModule(obj, lang, src); ok {
				if isTLS, _ := nodeTLSModuleKind(mod); isTLS {
					return true, e.isRequireUnshadowedAt(reqCall, lang, src)
				}
			}
		}
	}
	return false, false
}

func scanJSAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	env := collectJSEnv(root, lang, src)

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		if jsShouldSkipSubtree(kind) {
			return false
		}

		switch kind {
		case "pair":
			keyNode := n.ChildByFieldName("key", lang)
			valNode := n.ChildByFieldName("value", lang)
			if keyNode == nil || valNode == nil {
				return true
			}
			keyName := jsPropertyKeyName(keyNode, lang, src)
			handleJSProperty(relPath, n, keyName, valNode, lang, src, &env, exempts, pol, isTest, allowPositive, fp, assets)

		case "shorthand_property_identifier":
			if p := n.Parent(); p != nil && p.Type(lang) == "object" {
				keyName := strings.TrimSpace(n.Text(src))
				handleJSProperty(relPath, n, keyName, n, lang, src, &env, exempts, pol, isTest, allowPositive, fp, assets)
			}

		case "assignment_expression":
			left := n.ChildByFieldName("left", lang)
			right := n.ChildByFieldName("right", lang)
			if left == nil || right == nil {
				return true
			}
			switch left.Type(lang) {
			case "identifier":
				if strings.TrimSpace(left.Text(src)) == "algorithm" {
					if val, ok := jsEvalStringExpr(right, lang, src, &env, n); ok {
						lineNo := int(n.StartPoint().Row) + 1
						nodePos := allowPositive && !jsNodeInDeadBranch(n, lang, src)
						emitJWTAlg(relPath, lineNo, val, pol, exempts, isTest, nodePos, fp, assets)
					}
				}
			case "member_expression":
				handleJSMemberAssignment(relPath, n, left, right, lang, src, &env, exempts, isTest, allowPositive, fp, assets)
			}

		case "call_expression":
			fnNode := n.ChildByFieldName("function", lang)
			argsNode := n.ChildByFieldName("arguments", lang)
			if fnNode == nil || argsNode == nil {
				return true
			}
			origCallee, isUnshadowedCrypto := env.resolveCryptoCallee(n, fnNode, lang, src)
			if isNodeMLDSACallee(origCallee) {
				if alg := findJSMLDSAArg(argsNode, lang, src, &env, n); alg != "" {
					lineNo := int(n.StartPoint().Row) + 1
					nodePos := allowPositive && isUnshadowedCrypto && !jsNodeInDeadBranch(n, lang, src)
					emitMLDSAAssetAndFinding(relPath, lineNo, strings.ToUpper(alg), pol, exempts, isTest, nodePos, fp, assets)
				}
			}
		}
		return true
	})
}

func handleJSProperty(relPath string, n *gotreesitter.Node, keyName string, valNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	lineNo := int(n.StartPoint().Row) + 1
	switch keyName {
	case "minVersion", "maxVersion":
		if val, ok := jsEvalStringExpr(valNode, lang, src, env, n); ok {
			emitNodeTLSVersion(relPath, lineNo, n, keyName, val, false, nil, lang, src, env, exempts, isTest, allowPositive, fp, assets)
		}
	case "ecdhCurve":
		if val, ok := jsEvalStringExpr(valNode, lang, src, env, n); ok && strings.TrimSpace(val) != "" {
			nodePos := allowPositive && !jsNodeInDeadBranch(n, lang, src)
			emitNodeECDHCurve(relPath, lineNo, val, exempts, isTest, nodePos, fp, assets)
		}
	case "modulusLength":
		if bits, ok := jsEvalIntExpr(valNode, lang, src, env, n); ok && bits > 0 && bits <= 1<<20 {
			nodePos := allowPositive && !jsNodeInDeadBranch(n, lang, src)
			emitNodeModulus(relPath, lineNo, int(bits), pol, exempts, isTest, nodePos, fp, assets)
		}
	case "namedCurve":
		if val, ok := jsEvalStringExpr(valNode, lang, src, env, n); ok {
			nodePos := allowPositive && !jsNodeInDeadBranch(n, lang, src)
			emitNodeNamedCurve(relPath, lineNo, val, pol, exempts, isTest, nodePos, fp, assets)
		}
	case "algorithm":
		if val, ok := jsEvalStringExpr(valNode, lang, src, env, n); ok {
			nodePos := allowPositive && !jsNodeInDeadBranch(n, lang, src)
			emitJWTAlg(relPath, lineNo, val, pol, exempts, isTest, nodePos, fp, assets)
		}
	}
}

func handleJSMemberAssignment(relPath string, assignNode, left, right *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	obj := jsUnwrapExpr(left.ChildByFieldName("object", lang), lang)
	prop := left.ChildByFieldName("property", lang)
	if obj == nil || prop == nil {
		return
	}
	propName := strings.TrimSpace(prop.Text(src))
	if propName != "DEFAULT_MIN_VERSION" && propName != "DEFAULT_MAX_VERSION" {
		return
	}
	val, ok := jsEvalStringExpr(right, lang, src, env, assignNode)
	if !ok {
		return
	}
	lineNo := int(assignNode.StartPoint().Row) + 1
	emitNodeTLSVersion(relPath, lineNo, assignNode, propName, val, true, obj, lang, src, env, exempts, isTest, allowPositive, fp, assets)
}

func emitNodeTLSVersion(relPath string, lineNo int, node *gotreesitter.Node, keyName, val string, isDefaultAssign bool, recvObj *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	switch val {
	case "TLSv1", "TLSv1.1", "TLSv1.2", "SSLv3", "SSLv2":
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.TLS.HasLegacyTLS = true
		*assets = append(*assets, model.Asset{
			BomRef:    fmt.Sprintf("proto:%s:%d:node-tls", relPath, lineNo),
			Name:      "Node " + val,
			AssetType: "protocol",
			File:      relPath,
			Line:      lineNo,
			Posture:   model.PostureQuantumVulnerable,
			Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
		})
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "node-tls:"+keyName+":"+val),
			RuleID:      policy.RuleTLSVersion,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Node.js TLS %s permits legacy protocol %s", keyName, val),
			Remediation: "Upgrade Node TLS configuration to `minVersion: 'TLSv1.3'` / `tls.DEFAULT_MIN_VERSION = 'TLSv1.3'` and remove legacy `maxVersion` caps.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	case "TLSv1.3":
		if isDefaultAssign {
			if keyName != "DEFAULT_MIN_VERSION" || !allowPositive || jsNodeInDeadBranch(node, lang, src) || recvObj == nil || recvObj.Type(lang) != "identifier" {
				return
			}
			if b, ok := env.unshadowedTLSModuleBinding(node, strings.TrimSpace(recvObj.Text(src)), lang, src); !ok || !b.isTLSOnly {
				return
			}
		} else {
			if keyName != "minVersion" || !allowPositive || jsNodeInDeadBranch(node, lang, src) {
				return
			}
			inCall, inShadowedCall := jsPropertyTLSCallContext(node, lang, src, env)
			if inShadowedCall || (!inCall && !env.hasUnshadowedTLSContext) {
				return
			}
		}
		fp.TLS.HasTLS13 = true
		*assets = append(*assets, model.Asset{
			BomRef:    fmt.Sprintf("proto:%s:%d:node-tls", relPath, lineNo),
			Name:      "Node TLSv1.3",
			AssetType: "protocol",
			File:      relPath,
			Line:      lineNo,
			Posture:   model.PosturePQCReady,
			Protocol:  &model.ProtocolDetails{Type: "tls", Version: "1.3"},
		})
	}
}

func jsPropertyTLSCallContext(propNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv) (inUnshadowedCall, inShadowedCall bool) {
	cur := propNode.Parent()
	for cur != nil {
		switch cur.Type(lang) {
		case "object", "pair", "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion":
			cur = cur.Parent()
		case "arguments":
			callOrNew := cur.Parent()
			if callOrNew == nil {
				return false, false
			}
			switch callOrNew.Type(lang) {
			case "call_expression":
				isAPI, ok := env.classifyTLSInvocation(callOrNew, callOrNew.ChildByFieldName("function", lang), false, lang, src)
				return ok, isAPI && !ok
			case "new_expression":
				isAPI, ok := env.classifyTLSInvocation(callOrNew, callOrNew.ChildByFieldName("constructor", lang), true, lang, src)
				return ok, isAPI && !ok
			default:
				return false, false
			}
		default:
			return false, false
		}
	}
	return false, false
}

func emitNodeECDHCurve(relPath string, lineNo int, val string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if isPQCTLSGroup(val) {
		if allowPositive {
			fp.TLS.HasHybridKEX = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("alg:%s:%d:node-kex", relPath, lineNo), Name: val,
				AssetType: "algorithm", Primitive: "kem", File: relPath, Line: lineNo,
				Posture: model.PosturePQCReady, NISTQuantumLevel: 3,
			})
		}
		return
	}
	exempt, exemptNote := exempts.lookup(lineNo)
	fp.TLS.HasClassicalOnlyKEX = true
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:node-kex", relPath, lineNo), Name: val,
		AssetType: "algorithm", Primitive: "key-agree", File: relPath, Line: lineNo,
		Posture: model.PostureQuantumVulnerable,
	})
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "node-ecdh:"+val),
		RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
		Message:     fmt.Sprintf("Node.js custom ecdhCurve silently suppresses OpenSSL 3.5 X25519MLKEM768 default: %s", val),
		Remediation: "Remove legacy `ecdhCurve` override on Node >= 24 or explicitly configure `X25519MLKEM768`.",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
		Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
	})
}

func emitNodeModulus(relPath string, lineNo, bits int, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	d := pol.EvaluateRSA(bits)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:node-rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
		AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, fmt.Sprintf("node-rsa-%d", bits)),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Node.js RSA modulusLength uses %s", d.Reason),
			Remediation: "Use Node >= 24.7 native ML-DSA or modulusLength >= 3072 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitNodeNamedCurve(relPath string, lineNo int, rawCurve string, pol policy.Policy, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if mapped, ok := curveOIDTable[strings.TrimSpace(rawCurve)]; ok {
		rawCurve = mapped
	}
	switch rawCurve {
	case "P-256", "prime256v1", "secp256r1", "secp256k1", "secp224r1", "secp192r1",
		"P-224", "P-192", "prime192v1", "Ed25519", "P-384", "secp384r1", "P-521", "secp521r1":
	default:
		return
	}
	curveName := normalizeAppCurveName(rawCurve)
	d := pol.EvaluateECDSACurve(curveName)
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:node-curve-%s", relPath, lineNo, strings.ToLower(rawCurve)), Name: "ECDSA-" + rawCurve,
		AssetType: "algorithm", Primitive: "signature", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "node-curve:"+rawCurve),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Node.js namedCurve %s violates policy: %s", rawCurve, d.Reason),
			Remediation: "Use ML-DSA (Node >= 24.7 + jose >= 6.1.0) or P-384 stopgap.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func jsNodeShadowedByEnclosingFunc(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	if node == nil || ident == "" {
		return false
	}
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "function_declaration", "function_expression", "arrow_function", "method_definition",
			"generator_function_declaration", "generator_function", "function":
			if jsPatternBindsIdent(cur.ChildByFieldName("parameters", lang), ident, lang, src) {
				return true
			}
			if cur.Type(lang) == "arrow_function" {
				if jsPatternBindsIdent(cur.ChildByFieldName("parameter", lang), ident, lang, src) {
					return true
				}
			}
			if cur.Type(lang) == "function_expression" || cur.Type(lang) == "generator_function" || cur.Type(lang) == "class_expression" {
				if nameNode := cur.ChildByFieldName("name", lang); nameNode != nil && strings.TrimSpace(nameNode.Text(src)) == ident {
					return true
				}
			}
		case "catch_clause":
			if jsPatternBindsIdent(cur.ChildByFieldName("parameter", lang), ident, lang, src) {
				return true
			}
		case "for_in_statement":
			if prev != cur.ChildByFieldName("right", lang) && jsPatternBindsIdent(cur.ChildByFieldName("left", lang), ident, lang, src) {
				return true
			}
		case "for_statement":
			if init := cur.ChildByFieldName("initializer", lang); init != nil && init != prev {
				if jsForInitBindsIdent(init, ident, lang, src) {
					return true
				}
			}
		}
		prev = cur
	}
	return false
}

func jsForInitBindsIdent(init *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	if init == nil {
		return false
	}
	switch init.Type(lang) {
	case "lexical_declaration", "variable_declaration":
		for i := 0; i < init.NamedChildCount(); i++ {
			ch := init.NamedChild(i)
			if ch.Type(lang) == "variable_declarator" {
				if jsPatternBindsIdent(ch.ChildByFieldName("name", lang), ident, lang, src) {
					return true
				}
			}
		}
	}
	return false
}

func jsPatternBindsIdent(pat *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	found := false
	jsCollectPatternIdents(pat, lang, src, func(name string) {
		if name == ident {
			found = true
		}
	})
	return found
}

func jsCollectPatternIdents(pat *gotreesitter.Node, lang *gotreesitter.Language, src []byte, emit func(string)) {
	if pat == nil {
		return
	}
	switch pat.Type(lang) {
	case "identifier", "shorthand_property_identifier_pattern":
		if name := strings.TrimSpace(pat.Text(src)); name != "" {
			emit(name)
		}
	case "pair_pattern":
		jsCollectPatternIdents(pat.ChildByFieldName("value", lang), lang, src, emit)
	case "assignment_pattern", "object_assignment_pattern":
		jsCollectPatternIdents(pat.ChildByFieldName("left", lang), lang, src, emit)
	case "required_parameter", "optional_parameter", "rest_parameter":
		if p := pat.ChildByFieldName("pattern", lang); p != nil {
			jsCollectPatternIdents(p, lang, src, emit)
		} else if pat.NamedChildCount() > 0 {
			first := pat.NamedChild(0)
			if first.Type(lang) != "type_annotation" && first.Type(lang) != "accessibility_modifier" {
				jsCollectPatternIdents(first, lang, src, emit)
			}
		}
	case "formal_parameters", "object_pattern", "array_pattern", "rest_pattern":
		for i := 0; i < pat.NamedChildCount(); i++ {
			jsCollectPatternIdents(pat.NamedChild(i), lang, src, emit)
		}
	}
}

func jsChildIsDead(parent, child *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if parent == nil || child == nil {
		return false
	}
	switch parent.Type(lang) {
	case "if_statement", "ternary_expression":
		cond := parent.ChildByFieldName("condition", lang)
		conseq := parent.ChildByFieldName("consequence", lang)
		alt := parent.ChildByFieldName("alternative", lang)
		if val, known := jsStaticBool(cond, lang, src); known {
			if conseq != nil && conseq == child && !val {
				return true
			}
			if alt != nil && alt == child && val {
				return true
			}
		}
	case "while_statement":
		cond := parent.ChildByFieldName("condition", lang)
		body := parent.ChildByFieldName("body", lang)
		if val, known := jsStaticBool(cond, lang, src); known && !val && body == child {
			return true
		}
	case "for_statement":
		cond := parent.ChildByFieldName("condition", lang)
		if cond != nil && cond.Type(lang) == "expression_statement" && cond.NamedChildCount() > 0 {
			cond = cond.NamedChild(0)
		}
		body := parent.ChildByFieldName("body", lang)
		inc := parent.ChildByFieldName("increment", lang)
		if val, known := jsStaticBool(cond, lang, src); known && !val && (child == body || child == inc) {
			return true
		}
	case "binary_expression":
		if child != parent.ChildByFieldName("right", lang) {
			return false
		}
		opNode := parent.ChildByFieldName("operator", lang)
		if opNode == nil {
			return false
		}
		op := strings.TrimSpace(opNode.Text(src))
		lhs, ok := jsStaticBool(parent.ChildByFieldName("left", lang), lang, src)
		if !ok {
			return false
		}
		return (op == "&&" && !lhs) || (op == "||" && lhs)
	}
	return false
}

func jsNodeInDeadBranch(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		if jsChildIsDead(cur, prev, lang, src) {
			return true
		}
		prev = cur
	}
	return false
}

func jsStaticBool(cond *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (val, ok bool) {
	cond = jsUnwrapExpr(cond, lang)
	if cond == nil {
		return false, false
	}
	switch cond.Type(lang) {
	case "false", "null", "undefined":
		return false, true
	case "true":
		return true, true
	case "number":
		if n, okNum := parseAppIntLiteral(cond.Text(src)); okNum {
			return n != 0, true
		}
		if f, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(cond.Text(src)), "_", ""), 64); err == nil {
			return f != 0, true
		}
		return false, false
	case "string", "template_string":
		if s, okStr := jsStaticString(cond, lang, src); okStr {
			return s != "", true
		}
		return false, false
	case "unary_expression":
		opNode := cond.ChildByFieldName("operator", lang)
		arg := cond.ChildByFieldName("argument", lang)
		if opNode != nil && strings.TrimSpace(opNode.Text(src)) == "!" {
			if b, okArg := jsStaticBool(arg, lang, src); okArg {
				return !b, true
			}
		}
		return false, false
	case "binary_expression":
		opNode := cond.ChildByFieldName("operator", lang)
		if opNode == nil {
			return false, false
		}
		op := strings.TrimSpace(opNode.Text(src))
		lhs, okL := jsStaticBool(cond.ChildByFieldName("left", lang), lang, src)
		if !okL {
			return false, false
		}
		switch op {
		case "&&":
			if !lhs {
				return false, true
			}
			return jsStaticBool(cond.ChildByFieldName("right", lang), lang, src)
		case "||":
			if lhs {
				return true, true
			}
			return jsStaticBool(cond.ChildByFieldName("right", lang), lang, src)
		default:
			return false, false
		}
	default:
		return false, false
	}
}

func jsUnwrapExpr(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for n != nil {
		switch n.Type(lang) {
		case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
			if n.NamedChildCount() < 1 {
				return n
			}
			n = n.NamedChild(0)
		case "type_assertion":
			if n.NamedChildCount() < 2 {
				return n
			}
			n = n.NamedChild(n.NamedChildCount() - 1)
		default:
			return n
		}
	}
	return nil
}

func jsEvalIntExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv, curNode *gotreesitter.Node) (int64, bool) {
	if env == nil {
		return 0, false
	}
	return env.evalInt(n, lang, src, curNode, nil, 0)
}

func (e *jsEnv) evalInt(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, curNode *gotreesitter.Node, state map[string]uint8, depth int) (int64, bool) {
	if depth > 32 {
		return 0, false
	}
	n = jsUnwrapExpr(n, lang)
	if n == nil {
		return 0, false
	}
	switch n.Type(lang) {
	case "number":
		return parseAppIntLiteral(n.Text(src))
	case "unary_expression":
		opNode := n.ChildByFieldName("operator", lang)
		arg := n.ChildByFieldName("argument", lang)
		if opNode == nil {
			return 0, false
		}
		op := strings.TrimSpace(opNode.Text(src))
		v, ok := e.evalInt(arg, lang, src, curNode, state, depth+1)
		if !ok {
			return 0, false
		}
		switch op {
		case "+":
			return v, true
		case "-":
			if !inAppConstIntRange(-v) {
				return 0, false
			}
			return -v, true
		default:
			return 0, false
		}
	case "binary_expression":
		opNode := n.ChildByFieldName("operator", lang)
		lhsNode := n.ChildByFieldName("left", lang)
		rhsNode := n.ChildByFieldName("right", lang)
		if opNode == nil {
			return 0, false
		}
		op := strings.TrimSpace(opNode.Text(src))
		switch op {
		case "+", "-", "*", "/", "<<", ">>", "**":
		default:
			return 0, false
		}
		lhs, okL := e.evalInt(lhsNode, lang, src, curNode, state, depth+1)
		rhs, okR := e.evalInt(rhsNode, lang, src, curNode, state, depth+1)
		if !okL || !okR {
			return 0, false
		}
		if op == "/" && (rhs == 0 || lhs%rhs != 0) {
			return 0, false
		}
		return evalConstIntBinOp(op, lhs, rhs)
	case "identifier", "shorthand_property_identifier":
		name := strings.TrimSpace(n.Text(src))
		if !e.isConstVisible(name, curNode, lang, src, state, depth) {
			return 0, false
		}
		v, ok := e.intConsts[name]
		return v, ok
	default:
		return 0, false
	}
}

func jsEvalStringExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv, curNode *gotreesitter.Node) (string, bool) {
	if env == nil {
		return jsStaticString(jsUnwrapExpr(n, lang), lang, src)
	}
	return env.evalString(n, lang, src, curNode, nil, 0)
}

func (e *jsEnv) evalString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, curNode *gotreesitter.Node, state map[string]uint8, depth int) (string, bool) {
	if depth > 32 {
		return "", false
	}
	n = jsUnwrapExpr(n, lang)
	if n == nil {
		return "", false
	}
	switch n.Type(lang) {
	case "string", "template_string":
		return jsStaticString(n, lang, src)
	case "binary_expression":
		opNode := n.ChildByFieldName("operator", lang)
		if opNode == nil || strings.TrimSpace(opNode.Text(src)) != "+" {
			return "", false
		}
		lhs, okL := e.evalString(n.ChildByFieldName("left", lang), lang, src, curNode, state, depth+1)
		rhs, okR := e.evalString(n.ChildByFieldName("right", lang), lang, src, curNode, state, depth+1)
		if !okL || !okR {
			return "", false
		}
		return concatBoundedAppStr(lhs, rhs)
	case "identifier", "shorthand_property_identifier":
		name := strings.TrimSpace(n.Text(src))
		if !e.isConstVisible(name, curNode, lang, src, state, depth) {
			return "", false
		}
		v, ok := e.strConsts[name]
		return v, ok
	default:
		return "", false
	}
}

func jsPropertyKeyName(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	if n == nil {
		return ""
	}
	switch n.Type(lang) {
	case "property_identifier", "identifier":
		return strings.TrimSpace(n.Text(src))
	case "string":
		s, _ := jsStaticString(n, lang, src)
		return s
	case "computed_property_name":
		if n.NamedChildCount() >= 1 {
			s, _ := jsStaticString(n.NamedChild(0), lang, src)
			return s
		}
		return ""
	default:
		return ""
	}
}

func jsStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type(lang) {
	case "string", "template_string":
		var out strings.Builder
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "template_substitution":
				return "", false
			case "string_fragment":
				out.WriteString(ch.Text(src))
			case "escape_sequence":
				unesc, ok := jsUnescapeSequence(ch.Text(src))
				if !ok {
					return "", false
				}
				out.WriteString(unesc)
			default:
				return "", false
			}
		}
		return out.String(), true
	default:
		return "", false
	}
}

func jsUnescapeSequence(esc string) (string, bool) {
	if len(esc) < 2 || esc[0] != '\\' {
		return "", false
	}
	switch esc[1] {
	case '\\', '\'', '"', '`':
		return esc[1:2], true
	case 'n':
		return "\n", true
	case 'r':
		return "\r", true
	case 't':
		return "\t", true
	case 'b':
		return "\b", true
	case 'f':
		return "\f", true
	case 'v':
		return "\v", true
	case '0':
		if len(esc) == 2 {
			return "\x00", true
		}
		return "", false
	case '\n', '\r':
		return "", true
	case 'x':
		if len(esc) != 4 {
			return "", false
		}
		v, err := strconv.ParseUint(esc[2:], 16, 8)
		if err != nil {
			return "", false
		}
		return string(rune(v)), true
	case 'u':
		var hexPart string
		switch {
		case len(esc) >= 5 && esc[2] == '{' && esc[len(esc)-1] == '}':
			hexPart = esc[3 : len(esc)-1]
		case len(esc) == 6:
			hexPart = esc[2:]
		default:
			return "", false
		}
		v, err := strconv.ParseUint(hexPart, 16, 32)
		if err != nil || v > utf8.MaxRune {
			return "", false
		}
		return string(rune(v)), true
	default:
		if esc[1] >= '1' && esc[1] <= '9' {
			return "", false
		}
		return esc[1:], true
	}
}

func (e *jsEnv) resolveCryptoCallee(callNode, fn *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (origName string, unshadowed bool) {
	fn = jsUnwrapExpr(fn, lang)
	if fn == nil {
		return "", false
	}
	switch fn.Type(lang) {
	case "identifier":
		name := strings.TrimSpace(fn.Text(src))
		if b, ok := e.findUnshadowedCryptoMethod(callNode, name, lang, src); ok {
			return b.orig, true
		}
		return name, false
	case "member_expression":
		obj := jsUnwrapExpr(fn.ChildByFieldName("object", lang), lang)
		prop := fn.ChildByFieldName("property", lang)
		if prop == nil {
			return "", false
		}
		propName := strings.TrimSpace(prop.Text(src))
		return propName, e.isCryptoReceiverUnshadowed(callNode, obj, lang, src)
	default:
		return "", false
	}
}

func (e *jsEnv) isCryptoReceiverUnshadowed(useNode, obj *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	obj = jsUnwrapExpr(obj, lang)
	if obj == nil {
		return false
	}
	switch obj.Type(lang) {
	case "identifier":
		name := strings.TrimSpace(obj.Text(src))
		if e.isUnshadowedCryptoModuleIdent(useNode, name, lang, src) {
			return true
		}
		if b, ok := e.findUnshadowedCryptoMethod(useNode, name, lang, src); ok {
			return strings.EqualFold(b.orig, "subtle") || strings.EqualFold(b.orig, "webcrypto")
		}
		return false
	case "member_expression":
		subProp := obj.ChildByFieldName("property", lang)
		subObj := jsUnwrapExpr(obj.ChildByFieldName("object", lang), lang)
		if subProp == nil || subObj == nil {
			return false
		}
		sp := strings.TrimSpace(subProp.Text(src))
		switch sp {
		case "subtle":
			if subObj.Type(lang) == "identifier" {
				on := strings.TrimSpace(subObj.Text(src))
				if e.isUnshadowedCryptoModuleIdent(useNode, on, lang, src) {
					return true
				}
				return !e.shadowed[on] && !jsNodeShadowedByEnclosingFunc(useNode, on, lang, src) && (on == "crypto" || on == "webcrypto")
			}
			return e.isCryptoReceiverUnshadowed(useNode, subObj, lang, src)
		case "webcrypto", "crypto":
			if subObj.Type(lang) == "identifier" {
				on := strings.TrimSpace(subObj.Text(src))
				if e.isUnshadowedCryptoModuleIdent(useNode, on, lang, src) {
					return true
				}
				return !e.shadowed[on] && !jsNodeShadowedByEnclosingFunc(useNode, on, lang, src) && on == "globalThis"
			}
		}
	case "call_expression":
		if mod, reqCall, ok := jsRequireModule(obj, lang, src); ok && isNodeCryptoModule(mod) {
			return e.isRequireUnshadowedAt(reqCall, lang, src)
		}
		_, ok := e.resolveCryptoCallee(useNode, obj.ChildByFieldName("function", lang), lang, src)
		return ok
	case "new_expression":
		_, ok := e.resolveCryptoCallee(useNode, obj.ChildByFieldName("constructor", lang), lang, src)
		return ok
	}
	return false
}

func isNodeMLDSACallee(name string) bool {
	switch strings.ToLower(name) {
	case "generatekeypair", "generatekeypairsync", "generatekey", "sign", "verify",
		"createsign", "createverify", "importpkcs8", "importspki", "setprotectedheader":
		return true
	default:
		return false
	}
}

func findJSMLDSAArg(argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, env *jsEnv, callNode *gotreesitter.Node) string {
	for i := 0; i < argsNode.NamedChildCount(); i++ {
		arg := argsNode.NamedChild(i)
		if s, ok := jsEvalStringExpr(arg, lang, src, env, callNode); ok && reMLDSAAlgName.MatchString(s) {
			return s
		}
		if arg.Type(lang) == "object" {
			for j := 0; j < arg.NamedChildCount(); j++ {
				pair := arg.NamedChild(j)
				if pair.Type(lang) != "pair" {
					continue
				}
				val := pair.ChildByFieldName("value", lang)
				if s, ok := jsEvalStringExpr(val, lang, src, env, pair); ok && reMLDSAAlgName.MatchString(s) {
					return s
				}
			}
		}
	}
	return ""
}

// hasNodeTLSContextAST verifies via a real JS/TS AST that the file imports and invokes
// unshadowed Node.js TLS/HTTPS APIs (rejecting gutted stubs, shadowed bindings, and dead code).
func hasNodeTLSContextAST(ext string, data []byte) bool {
	tree, lang, src, _, _, ok := parseAppTree(ext, data, false)
	if !ok || tree.RootNode().HasError() {
		return false
	}
	env := collectJSEnv(tree.RootNode(), lang, src)
	return env.hasUnshadowedTLSContext
}

func nodeTLSModuleKind(mod string) (isTLS, isTLSOnly bool) {
	switch mod {
	case "tls", "node:tls":
		return true, true
	case "https", "node:https":
		return true, false
	default:
		return false, false
	}
}

func isNodeCryptoModule(mod string) bool {
	switch mod {
	case "crypto", "node:crypto", "jose":
		return true
	default:
		return false
	}
}

func isNodeTLSVersionString(v string) bool {
	switch v {
	case "TLSv1.3", "TLSv1.2", "TLSv1.1", "TLSv1", "SSLv3", "SSLv2":
		return true
	default:
		return false
	}
}

func isNodeCryptoAPISymbol(name string) bool {
	return isNodeMLDSACallee(name) || strings.EqualFold(name, "SignJWT") || strings.EqualFold(name, "subtle") || strings.EqualFold(name, "webcrypto")
}

func jsRequireModule(call *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, *gotreesitter.Node, bool) {
	call = jsUnwrapExpr(call, lang)
	if call == nil || call.Type(lang) != "call_expression" {
		return "", nil, false
	}
	fn := call.ChildByFieldName("function", lang)
	args := call.ChildByFieldName("arguments", lang)
	if fn == nil || args == nil || fn.Type(lang) != "identifier" || strings.TrimSpace(fn.Text(src)) != "require" || args.NamedChildCount() < 1 {
		return "", nil, false
	}
	mod, ok := jsStaticString(args.NamedChild(0), lang, src)
	if !ok {
		return "", nil, false
	}
	return mod, call, true
}

func isNodeTLSMethod(name string) bool {
	switch name {
	case "createServer", "createSecureContext", "connect", "request", "get":
		return true
	default:
		return false
	}
}

func isNodeTLSCtor(name string) bool {
	switch name {
	case "Agent", "TLSSocket":
		return true
	default:
		return false
	}
}

func isNodeTLSAPISymbol(name string) bool {
	return isNodeTLSMethod(name) || isNodeTLSCtor(name)
}

func jsIsFuncOrClassExpr(n *gotreesitter.Node, lang *gotreesitter.Language) bool {
	n = jsUnwrapExpr(n, lang)
	if n == nil {
		return false
	}
	switch n.Type(lang) {
	case "arrow_function", "function_expression", "function", "generator_function",
		"generator_function_declaration", "class":
		return true
	default:
		return false
	}
}

func jsDeclScopeNode(decl *gotreesitter.Node, isLexical bool, lang *gotreesitter.Language, root *gotreesitter.Node) *gotreesitter.Node {
	for cur := decl.Parent(); cur != nil; cur = cur.Parent() {
		kind := cur.Type(lang)
		if isLexical {
			switch kind {
			case "statement_block", "for_statement", "for_in_statement", "switch_body", "program":
				return cur
			}
		} else {
			switch kind {
			case "function_declaration", "generator_function_declaration", "function_expression",
				"generator_function", "arrow_function", "method_definition", "function", "program":
				return cur
			}
		}
	}
	return root
}
