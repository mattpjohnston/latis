package scanner

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	rePyMLDSASymbol = regexp.MustCompile(`(?i)^MLDSA(44|65|87)(?:PrivateKey|PublicKey)?$`)

	pyLegacySSLProtocolTokens = map[string]bool{
		"PROTOCOL_TLSv1":   true,
		"PROTOCOL_TLSv1_1": true,
		"PROTOCOL_TLSv1_2": true,
		"PROTOCOL_SSLv2":   true,
		"PROTOCOL_SSLv3":   true,
		"PROTOCOL_SSLv23":  true,
	}

	pyKnownSSLSymbols = map[string]bool{
		"SSLContext":             true,
		"TLSVersion":             true,
		"OP_NO_TLSv1_3":          true,
		"create_default_context": true,
		"wrap_socket":            true,
		"PROTOCOL_TLS":           true,
		"PROTOCOL_TLS_CLIENT":    true,
		"PROTOCOL_TLS_SERVER":    true,
		"PROTOCOL_TLSv1":         true,
		"PROTOCOL_TLSv1_1":       true,
		"PROTOCOL_TLSv1_2":       true,
		"PROTOCOL_SSLv2":         true,
		"PROTOCOL_SSLv3":         true,
		"PROTOCOL_SSLv23":        true,
	}

	pyLegacyTLSVersionTokens = map[string]bool{
		"TLSv1":   true,
		"TLSv1_1": true,
		"TLSv1_2": true,
		"SSLv3":   true,
	}

	pyCurveNamedMap = map[string]string{
		"secp256r1":  "secp256r1",
		"prime256v1": "prime256v1",
		"p-256":      "P-256",
		"secp256k1":  "secp256k1",
		"secp224r1":  "secp224r1",
		"secp192r1":  "secp192r1",
		"secp384r1":  "secp384r1",
		"p-384":      "P-384",
		"secp521r1":  "secp521r1",
		"p-521":      "P-521",
	}

	pyCurveKeyNames = map[string]bool{
		"curve":          true,
		"oid":            true,
		"named_curve":    true,
		"curve_oid":      true,
		"curve_name":     true,
		"elliptic_curve": true,
		"ec_curve":       true,
	}
)

type pySpan struct {
	start uint32
	end   uint32
}

type pyNodeKey struct {
	kind  string
	start uint32
	end   uint32
}

type pyScopedImport struct {
	scope *gotreesitter.Node
	value string
}

type pyBindings struct {
	mldsaModules     map[string][]pyScopedImport // local name -> imported mldsa module
	mldsaClasses     map[string][]pyScopedImport // local name -> "ML-DSA-44"/"65"/"87"
	oqsModules       map[string][]pyScopedImport // local name -> imported oqs module
	oqsSigClass      map[string][]pyScopedImport // local name -> imported oqs.Signature
	sslModules       map[string][]pyScopedImport // local name -> imported ssl module
	sslSymbols       map[string][]pyScopedImport // local name -> canonical ssl symbol
	cryptoAuxImports map[string]bool             // canonical cryptography OID/EC helpers
	wildcardSSL      []*gotreesitter.Node        // scopes containing `from ssl import *`
	shadowed         map[string]bool             // module-level local class/def/non-crypto import/assignment
	localShadows     map[pyNodeKey]map[string]bool
	intConsts        map[string]int64
	strConsts        map[string]string
	ambiguousConsts  map[string]bool
}

func makePyNodeKey(n *gotreesitter.Node, lang *gotreesitter.Language) pyNodeKey {
	return pyNodeKey{
		kind:  n.Type(lang),
		start: n.StartByte(),
		end:   n.EndByte(),
	}
}

func collectPythonBindings(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) pyBindings {
	b := pyBindings{
		mldsaModules:     map[string][]pyScopedImport{},
		mldsaClasses:     map[string][]pyScopedImport{},
		oqsModules:       map[string][]pyScopedImport{},
		oqsSigClass:      map[string][]pyScopedImport{},
		sslModules:       map[string][]pyScopedImport{},
		sslSymbols:       map[string][]pyScopedImport{},
		cryptoAuxImports: map[string]bool{},
		shadowed:         map[string]bool{},
		localShadows:     map[pyNodeKey]map[string]bool{},
		intConsts:        map[string]int64{},
		strConsts:        map[string]string{},
		ambiguousConsts:  map[string]bool{},
	}

	assignCount := map[string]int{}
	var topAssigns []*gotreesitter.Node
	var attrMutatedObjs []string

	// Pass 1: collect imports, local/module shadows, and unambiguous constant candidates.
	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		if kind == "comment" || kind == "string_content" || kind == "escape_sequence" {
			return false
		}
		dead := pyNodeInDeadBranch(n, lang, src)
		scope := pyEnclosingDefScope(n, lang)

		switch kind {
		case "import_statement":
			for i := 0; i < n.NamedChildCount(); i++ {
				ch := n.NamedChild(i)
				switch ch.Type(lang) {
				case "dotted_name":
					full := strings.TrimSpace(ch.Text(src))
					local := full
					if dot := strings.IndexByte(full, '.'); dot >= 0 {
						local = full[:dot]
					}
					b.recordImportModule(full, local, scope, dead, lang)
				case "aliased_import":
					if ch.NamedChildCount() >= 2 {
						full := strings.TrimSpace(ch.NamedChild(0).Text(src))
						alias := strings.TrimSpace(ch.NamedChild(1).Text(src))
						b.recordImportModule(full, alias, scope, dead, lang)
					}
				}
			}

		case "import_from_statement":
			if n.NamedChildCount() >= 2 {
				modPath := strings.TrimSpace(n.NamedChild(0).Text(src))
				for i := 1; i < n.NamedChildCount(); i++ {
					ch := n.NamedChild(i)
					switch ch.Type(lang) {
					case "wildcard_import":
						if !dead && modPath == "ssl" {
							b.wildcardSSL = append(b.wildcardSSL, scope)
						}
					case "dotted_name", "identifier":
						sym := strings.TrimSpace(ch.Text(src))
						b.recordFromImport(modPath, sym, sym, scope, dead, lang)
					case "aliased_import":
						if ch.NamedChildCount() >= 2 {
							sym := strings.TrimSpace(ch.NamedChild(0).Text(src))
							alias := strings.TrimSpace(ch.NamedChild(1).Text(src))
							b.recordFromImport(modPath, sym, alias, scope, dead, lang)
						}
					}
				}
			}

		case "class_definition", "function_definition":
			if nameNode := n.ChildByFieldName("name", lang); nameNode != nil {
				name := strings.TrimSpace(nameNode.Text(src))
				b.addShadow(scope, name, lang)
				if !dead {
					b.ambiguousConsts[name] = true
				}
			}
			if kind == "function_definition" {
				b.recordParamShadows(n, lang, src)
			}

		case "lambda":
			b.recordParamShadows(n, lang, src)

		case "global_statement":
			for i := 0; i < n.NamedChildCount(); i++ {
				ch := n.NamedChild(i)
				if ch.Type(lang) == "identifier" {
					name := strings.TrimSpace(ch.Text(src))
					b.shadowed[name] = true
					b.ambiguousConsts[name] = true
				}
			}

		case "assignment":
			left := n.ChildByFieldName("left", lang)
			right := n.ChildByFieldName("right", lang)
			if left == nil {
				return true
			}
			// Attribute monkeypatching such as `ssl.TLSVersion = Fake` mutates the module globally.
			if left.Type(lang) == "attribute" && !dead {
				if base := pyAttrBaseIdent(left, lang, src); base != "" {
					attrMutatedObjs = append(attrMutatedObjs, base)
				}
			}
			var targets []string
			pyCollectTargetIdents(left, lang, src, &targets)
			for _, name := range targets {
				b.addShadow(scope, name, lang)
			}
			if dead {
				return true
			}
			isTopSingle := n.Parent() == root &&
				left.Type(lang) == "identifier" &&
				right != nil &&
				right.Type(lang) != "assignment" &&
				!pyInControlFlow(n, lang)
			if isTopSingle {
				name := strings.TrimSpace(left.Text(src))
				assignCount[name]++
				if assignCount[name] > 1 {
					b.ambiguousConsts[name] = true
				} else {
					topAssigns = append(topAssigns, n)
				}
			} else {
				for _, name := range targets {
					b.ambiguousConsts[name] = true
				}
			}

		case "augmented_assignment":
			if left := n.ChildByFieldName("left", lang); left != nil {
				var targets []string
				pyCollectTargetIdents(left, lang, src, &targets)
				for _, name := range targets {
					b.addShadow(scope, name, lang)
					if !dead {
						b.ambiguousConsts[name] = true
					}
				}
			}

		case "named_expression":
			if nameNode := n.ChildByFieldName("name", lang); nameNode != nil && nameNode.Type(lang) == "identifier" {
				name := strings.TrimSpace(nameNode.Text(src))
				b.addShadow(scope, name, lang)
				if !dead {
					b.ambiguousConsts[name] = true
				}
			}

		case "for_statement":
			if left := n.ChildByFieldName("left", lang); left != nil {
				var targets []string
				pyCollectTargetIdents(left, lang, src, &targets)
				for _, name := range targets {
					b.addShadow(scope, name, lang)
					if !dead {
						b.ambiguousConsts[name] = true
					}
				}
			}

		case "for_in_clause":
			if comp := pyEnclosingComprehension(n, lang); comp != nil {
				if left := n.ChildByFieldName("left", lang); left != nil {
					var targets []string
					pyCollectTargetIdents(left, lang, src, &targets)
					for _, name := range targets {
						b.addShadow(comp, name, lang)
						if !dead {
							b.ambiguousConsts[name] = true
						}
					}
				}
			}

		case "delete_statement":
			for i := 0; i < n.NamedChildCount(); i++ {
				ch := n.NamedChild(i)
				if ch.Type(lang) == "attribute" && !dead {
					if base := pyAttrBaseIdent(ch, lang, src); base != "" {
						attrMutatedObjs = append(attrMutatedObjs, base)
					}
					continue
				}
				var targets []string
				pyCollectTargetIdents(ch, lang, src, &targets)
				for _, name := range targets {
					b.addShadow(scope, name, lang)
					if !dead {
						b.ambiguousConsts[name] = true
					}
				}
			}

		case "as_pattern_target":
			var targets []string
			pyCollectTargetIdents(n, lang, src, &targets)
			for _, name := range targets {
				b.addShadow(scope, name, lang)
				if !dead {
					b.ambiguousConsts[name] = true
				}
			}
		}
		return true
	})

	for _, objName := range attrMutatedObjs {
		if objName == "ssl" || len(b.sslModules[objName]) > 0 || len(b.sslSymbols[objName]) > 0 ||
			len(b.mldsaModules[objName]) > 0 || len(b.mldsaClasses[objName]) > 0 ||
			len(b.oqsModules[objName]) > 0 || len(b.oqsSigClass[objName]) > 0 {
			b.shadowed[objName] = true
		}
	}
	for name := range b.cryptoAuxImports {
		if len(b.sslModules[name]) > 0 || len(b.sslSymbols[name]) > 0 ||
			len(b.mldsaModules[name]) > 0 || len(b.mldsaClasses[name]) > 0 ||
			len(b.oqsModules[name]) > 0 || len(b.oqsSigClass[name]) > 0 {
			b.shadowed[name] = true
		}
	}

	// Pass 2: fold unambiguous single-assignment module-level constants in source order.
	for _, assign := range topAssigns {
		left := assign.ChildByFieldName("left", lang)
		right := assign.ChildByFieldName("right", lang)
		if left == nil || right == nil {
			continue
		}
		name := strings.TrimSpace(left.Text(src))
		if b.ambiguousConsts[name] {
			continue
		}
		if iv, ok := pyEvalIntExpr(right, lang, src, b, assign); ok {
			b.intConsts[name] = iv
			continue
		}
		if sv, ok := pyEvalStaticString(right, lang, src, b, assign); ok {
			b.strConsts[name] = sv
		}
	}

	return b
}

func pyEnclosingDefScope(node *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "function_definition", "lambda", "class_definition":
			return cur
		}
	}
	return nil
}

func pyEnclosingComprehension(node *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "list_comprehension", "dictionary_comprehension", "set_comprehension", "generator_expression":
			return cur
		}
	}
	return nil
}

func pyAttrBaseIdent(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) string {
	for n != nil && n.Type(lang) == "attribute" {
		n = n.ChildByFieldName("object", lang)
	}
	if n != nil && n.Type(lang) == "identifier" {
		return strings.TrimSpace(n.Text(src))
	}
	return ""
}

func pyInControlFlow(node *gotreesitter.Node, lang *gotreesitter.Language) bool {
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "if_statement", "elif_clause", "else_clause",
			"for_statement", "while_statement",
			"try_statement", "except_clause", "finally_clause",
			"with_statement", "match_statement", "case_clause",
			"function_definition", "class_definition", "lambda":
			return true
		}
	}
	return false
}

func pyCollectTargetIdents(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, out *[]string) {
	if n == nil {
		return
	}
	switch n.Type(lang) {
	case "identifier":
		if name := strings.TrimSpace(n.Text(src)); name != "" && name != "_" {
			*out = append(*out, name)
		}
	case "pattern_list", "tuple_pattern", "list_pattern", "as_pattern_target",
		"list_splat_pattern", "dictionary_splat_pattern", "expression_list", "parenthesized_expression":
		for i := 0; i < n.NamedChildCount(); i++ {
			pyCollectTargetIdents(n.NamedChild(i), lang, src, out)
		}
	}
}

func (b *pyBindings) addScopedImport(m map[string][]pyScopedImport, local string, scope *gotreesitter.Node, value string) {
	if local == "" {
		return
	}
	m[local] = append(m[local], pyScopedImport{scope: scope, value: value})
}

func (b *pyBindings) addShadow(scope *gotreesitter.Node, name string, lang *gotreesitter.Language) {
	if name == "" || name == "_" {
		return
	}
	if scope == nil {
		b.shadowed[name] = true
		return
	}
	key := makePyNodeKey(scope, lang)
	m := b.localShadows[key]
	if m == nil {
		m = map[string]bool{}
		b.localShadows[key] = m
	}
	m[name] = true
}

func pyCollectParamNames(params *gotreesitter.Node, lang *gotreesitter.Language, src []byte, emit func(string)) {
	if params == nil {
		return
	}
	walkTS(params, func(p *gotreesitter.Node) bool {
		// Skip default value expressions and type annotations; only parameter names bind locals.
		switch p.Type(lang) {
		case "default_parameter", "typed_default_parameter":
			if name := p.ChildByFieldName("name", lang); name != nil {
				if id := strings.TrimSpace(name.Text(src)); id != "" {
					emit(id)
				}
			}
			return false
		case "typed_parameter":
			if p.NamedChildCount() > 0 {
				first := p.NamedChild(0)
				switch first.Type(lang) {
				case "identifier":
					if id := strings.TrimSpace(first.Text(src)); id != "" {
						emit(id)
					}
				case "list_splat_pattern", "dictionary_splat_pattern":
					for i := 0; i < first.NamedChildCount(); i++ {
						ch := first.NamedChild(i)
						if ch.Type(lang) == "identifier" {
							if id := strings.TrimSpace(ch.Text(src)); id != "" {
								emit(id)
							}
						}
					}
				}
			}
			return false
		case "list_splat_pattern", "dictionary_splat_pattern":
			for i := 0; i < p.NamedChildCount(); i++ {
				ch := p.NamedChild(i)
				if ch.Type(lang) == "identifier" {
					if id := strings.TrimSpace(ch.Text(src)); id != "" {
						emit(id)
					}
				}
			}
			return false
		case "identifier":
			if id := strings.TrimSpace(p.Text(src)); id != "" {
				emit(id)
			}
			return false
		}
		return true
	})
}

func (b *pyBindings) recordParamShadows(fn *gotreesitter.Node, lang *gotreesitter.Language, src []byte) {
	params := fn.ChildByFieldName("parameters", lang)
	if params == nil {
		return
	}
	key := makePyNodeKey(fn, lang)
	m := b.localShadows[key]
	if m == nil {
		m = map[string]bool{}
		b.localShadows[key] = m
	}
	pyCollectParamNames(params, lang, src, func(name string) {
		m[name] = true
	})
}

func pyIsCanonicalCryptoHelperModule(full string) bool {
	switch full {
	case "cryptography", "cryptography.x509", "cryptography.x509.oid",
		"cryptography.hazmat.primitives.asymmetric.ec":
		return true
	default:
		return false
	}
}

func pyIsCanonicalCryptoHelperFromImport(modPath, sym string) bool {
	switch modPath {
	case "cryptography":
		return sym == "x509"
	case "cryptography.x509":
		return sym == "oid" || sym == "ObjectIdentifier"
	case "cryptography.x509.oid":
		return sym == "ObjectIdentifier" || sym == "EllipticCurveOID"
	case "cryptography.hazmat.primitives.asymmetric":
		return sym == "ec"
	case "cryptography.hazmat.primitives.asymmetric.ec":
		return sym == "get_curve_for_oid" || strings.HasPrefix(sym, "SECP")
	default:
		return false
	}
}

func (b *pyBindings) recordImportModule(full, local string, scope *gotreesitter.Node, dead bool, lang *gotreesitter.Language) {
	matched := false
	if full == "mldsa" || strings.HasSuffix(full, ".mldsa") {
		if !dead {
			b.addScopedImport(b.mldsaModules, local, scope, full)
		}
		matched = true
	}
	if full == "oqs" {
		if !dead {
			b.addScopedImport(b.oqsModules, local, scope, full)
		}
		matched = true
	}
	if full == "ssl" {
		if !dead {
			b.addScopedImport(b.sslModules, local, scope, full)
		}
		matched = true
	}
	if !matched && pyIsCanonicalCryptoHelperModule(full) {
		if !dead && local != "" {
			b.cryptoAuxImports[local] = true
		}
		matched = true
	}
	if !matched && local != "" {
		// Any non-crypto import binding the same local name (for example `import types as mldsa`)
		// shadows or rebinds the crypto import.
		b.addShadow(scope, local, lang)
		if !dead {
			b.ambiguousConsts[local] = true
		}
	}
}

func (b *pyBindings) recordFromImport(modPath, sym, alias string, scope *gotreesitter.Node, dead bool, lang *gotreesitter.Language) {
	matched := false
	if sym == "mldsa" && (modPath == "cryptography.hazmat.primitives.asymmetric" || strings.HasSuffix(modPath, ".asymmetric") || modPath == "cryptography") {
		if !dead {
			b.addScopedImport(b.mldsaModules, alias, scope, sym)
		}
		matched = true
	}
	if modPath == "mldsa" || strings.HasSuffix(modPath, ".mldsa") {
		if m := rePyMLDSASymbol.FindStringSubmatch(sym); m != nil {
			if !dead {
				b.addScopedImport(b.mldsaClasses, alias, scope, "ML-DSA-"+m[1])
			}
			matched = true
		}
	}
	if modPath == "oqs" && sym == "Signature" {
		if !dead {
			b.addScopedImport(b.oqsSigClass, alias, scope, sym)
		}
		matched = true
	}
	if modPath == "ssl" && pyKnownSSLSymbols[sym] {
		if !dead {
			b.addScopedImport(b.sslSymbols, alias, scope, sym)
		}
		matched = true
	}
	if !matched && pyIsCanonicalCryptoHelperFromImport(modPath, sym) {
		if !dead && alias != "" {
			b.cryptoAuxImports[alias] = true
		}
		matched = true
	}
	if !matched && alias != "" {
		b.addShadow(scope, alias, lang)
		if !dead {
			b.ambiguousConsts[alias] = true
		}
	}
}

func pyScopeVisible(impScope, useNode *gotreesitter.Node, lang *gotreesitter.Language) bool {
	if impScope == nil {
		return true
	}
	passedFunc := false
	prev := useNode
	for cur := useNode; cur != nil; cur = cur.Parent() {
		kind := cur.Type(lang)
		if cur == impScope {
			return kind != "class_definition" || !passedFunc
		}
		if kind == "function_definition" || kind == "lambda" {
			if kind != "function_definition" || cur.ChildByFieldName("parameters", lang) != prev {
				passedFunc = true
			}
		}
		prev = cur
	}
	return false
}

func (b *pyBindings) hasScopedImport(entries []pyScopedImport, node *gotreesitter.Node, lang *gotreesitter.Language) (string, bool) {
	for _, imp := range entries {
		if pyScopeVisible(imp.scope, node, lang) {
			return imp.value, true
		}
	}
	return "", false
}

func (b *pyBindings) isShadowedAt(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	return b.shadowed[ident] || b.hasEnclosingScopeShadow(node, ident, lang, src)
}

func (b *pyBindings) isConstUnshadowedAt(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	return !b.ambiguousConsts[ident] && !b.hasEnclosingScopeShadow(node, ident, lang, src)
}

func (b *pyBindings) hasEnclosingScopeShadow(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	if pyNodeShadowedByEnclosingFunc(node, ident, lang, src) {
		return true
	}
	passedFunc := false
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		kind := cur.Type(lang)
		switch kind {
		case "function_definition", "lambda":
			passedFunc = true
			// Skip parameters when evaluating default argument expressions in outer scope.
			if kind == "function_definition" {
				params := cur.ChildByFieldName("parameters", lang)
				if params != nil && params == prev {
					prev = cur
					continue
				}
			}
			if m := b.localShadows[makePyNodeKey(cur, lang)]; m != nil && m[ident] {
				return true
			}
		case "class_definition":
			// In Python LEGB scoping, class body locals only apply directly inside the class body,
			// never inside methods defined in the class.
			if !passedFunc {
				if m := b.localShadows[makePyNodeKey(cur, lang)]; m != nil && m[ident] {
					return true
				}
			}
		case "list_comprehension", "dictionary_comprehension", "set_comprehension", "generator_expression":
			if m := b.localShadows[makePyNodeKey(cur, lang)]; m != nil && m[ident] {
				return true
			}
		}
		prev = cur
	}
	return false
}

func (b *pyBindings) isSSLModule(node *gotreesitter.Node, name string, lang *gotreesitter.Language, src []byte, requireImport bool) bool {
	if name == "" || b.isShadowedAt(node, name, lang, src) {
		return false
	}
	if _, ok := b.hasScopedImport(b.sslModules[name], node, lang); ok {
		return true
	}
	return !requireImport && name == "ssl"
}

func (b *pyBindings) resolveSSLSymbol(node *gotreesitter.Node, name string, lang *gotreesitter.Language, src []byte) string {
	if name == "" || b.isShadowedAt(node, name, lang, src) {
		return ""
	}
	if sym, ok := b.hasScopedImport(b.sslSymbols[name], node, lang); ok {
		return sym
	}
	if pyKnownSSLSymbols[name] {
		for _, scope := range b.wildcardSSL {
			if pyScopeVisible(scope, node, lang) {
				return name
			}
		}
	}
	return ""
}

func pyNodeShadowedByEnclosingFunc(node *gotreesitter.Node, ident string, lang *gotreesitter.Language, src []byte) bool {
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		kind := cur.Type(lang)
		if kind != "function_definition" && kind != "lambda" {
			prev = cur
			continue
		}
		params := cur.ChildByFieldName("parameters", lang)
		if params == nil || params == prev {
			prev = cur
			continue
		}
		shadowed := false
		pyCollectParamNames(params, lang, src, func(name string) {
			if name == ident {
				shadowed = true
			}
		})
		if shadowed {
			return true
		}
		prev = cur
	}
	return false
}

func pyNodeInDeadBranch(node *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	prev := node
	for cur := node.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "if_statement":
			conseq := cur.ChildByFieldName("consequence", lang)
			if conseq != nil && conseq == prev {
				if pyIsStaticFalseExpr(cur.ChildByFieldName("condition", lang), lang, src) {
					return true
				}
			} else if prev != nil && (prev.Type(lang) == "elif_clause" || prev.Type(lang) == "else_clause") {
				if pyPriorIfBranchAlwaysTaken(cur, prev, lang, src) {
					return true
				}
			}
		case "elif_clause":
			conseq := cur.ChildByFieldName("consequence", lang)
			if conseq != nil && conseq == prev {
				if pyIsStaticFalseExpr(cur.ChildByFieldName("condition", lang), lang, src) {
					return true
				}
			}
		case "while_statement":
			body := cur.ChildByFieldName("body", lang)
			if body != nil && body == prev {
				if pyIsStaticFalseExpr(cur.ChildByFieldName("condition", lang), lang, src) {
					return true
				}
			}
		case "conditional_expression":
			// In tree-sitter Python: children are (body, test, alternative).
			if cur.NamedChildCount() >= 3 {
				body := cur.NamedChild(0)
				cond := cur.NamedChild(1)
				alt := cur.NamedChild(2)
				if prev == body && pyIsStaticFalseExpr(cond, lang, src) {
					return true
				}
				if prev == alt && pyIsStaticTrueExpr(cond, lang, src) {
					return true
				}
			}
		}
		prev = cur
	}
	return false
}

func pyPriorIfBranchAlwaysTaken(ifNode, targetAlt *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if pyIsStaticTrueExpr(ifNode.ChildByFieldName("condition", lang), lang, src) {
		return true
	}
	for i := 0; i < ifNode.NamedChildCount(); i++ {
		ch := ifNode.NamedChild(i)
		if ch.StartByte() >= targetAlt.StartByte() {
			break
		}
		if ch.Type(lang) == "elif_clause" && pyIsStaticTrueExpr(ch.ChildByFieldName("condition", lang), lang, src) {
			return true
		}
	}
	return false
}

func pyFirstNonCommentChild(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if ch.Type(lang) != "comment" {
			return ch
		}
	}
	return nil
}

func pyIsStaticFalseExpr(cond *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	v, ok := pyEvalStaticBool(cond, lang, src, 0)
	return ok && !v
}

func pyIsStaticTrueExpr(cond *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	v, ok := pyEvalStaticBool(cond, lang, src, 0)
	return ok && v
}

func pyEvalStaticBool(cond *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (bool, bool) {
	if cond == nil || depth > 32 {
		return false, false
	}
	switch cond.Type(lang) {
	case "false", "none":
		return false, true
	case "true":
		return true, true
	case "integer":
		v, ok := parseAppIntLiteral(cond.Text(src))
		return v != 0, ok
	case "float":
		clean := strings.ReplaceAll(strings.TrimSpace(cond.Text(src)), "_", "")
		if f, err := strconv.ParseFloat(clean, 64); err == nil {
			return f != 0, true
		}
		return false, false
	case "string":
		s, ok := pyStaticString(cond, lang, src)
		return s != "", ok
	case "list", "tuple", "dictionary":
		if cond.NamedChildCount() == 0 {
			return false, true
		}
		return false, false
	case "parenthesized_expression":
		return pyEvalStaticBool(pyFirstNonCommentChild(cond, lang), lang, src, depth+1)
	case "not_operator":
		v, ok := pyEvalStaticBool(cond.ChildByFieldName("argument", lang), lang, src, depth+1)
		if !ok {
			return false, false
		}
		return !v, true
	case "boolean_operator":
		opNode := cond.ChildByFieldName("operator", lang)
		if opNode == nil {
			return false, false
		}
		op := strings.TrimSpace(opNode.Text(src))
		lhs, ok := pyEvalStaticBool(cond.ChildByFieldName("left", lang), lang, src, depth+1)
		if !ok {
			return false, false
		}
		switch op {
		case "and":
			if !lhs {
				return false, true
			}
			return pyEvalStaticBool(cond.ChildByFieldName("right", lang), lang, src, depth+1)
		case "or":
			if lhs {
				return true, true
			}
			return pyEvalStaticBool(cond.ChildByFieldName("right", lang), lang, src, depth+1)
		}
	case "comparison_operator":
		// Handle simple two-operand literal comparisons (`1 == 0`, `'a' != 'a'`).
		var exprs []*gotreesitter.Node
		var ops []string
		for i := 0; i < cond.ChildCount(); i++ {
			ch := cond.Child(i)
			if ch.Type(lang) == "comment" {
				continue
			}
			if ch.IsNamed() {
				exprs = append(exprs, ch)
			} else {
				tok := strings.TrimSpace(ch.Text(src))
				switch tok {
				case "==", "!=", "<", "<=", ">", ">=":
					ops = append(ops, tok)
				default:
					return false, false
				}
			}
		}
		if len(exprs) != 2 || len(ops) != 1 {
			return false, false
		}
		return pyEvalStaticCompare(ops[0], exprs[0], exprs[1], lang, src, depth+1)
	}
	return false, false
}

func pyEvalStaticCompare(op string, lhs, rhs *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (bool, bool) {
	if li, okL := pyEvalIntExprDepth(lhs, lang, src, pyBindings{}, nil, depth+1); okL {
		if ri, okR := pyEvalIntExprDepth(rhs, lang, src, pyBindings{}, nil, depth+1); okR {
			switch op {
			case "==":
				return li == ri, true
			case "!=":
				return li != ri, true
			case "<":
				return li < ri, true
			case "<=":
				return li <= ri, true
			case ">":
				return li > ri, true
			case ">=":
				return li >= ri, true
			}
		}
		return false, false
	}
	if ls, okL := pyStaticString(lhs, lang, src); okL {
		if rs, okR := pyStaticString(rhs, lang, src); okR {
			switch op {
			case "==":
				return ls == rs, true
			case "!=":
				return ls != rs, true
			}
		}
	}
	return false, false
}

func scanPythonAST(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	bindings := collectPythonBindings(root, lang, src)
	handledOIDSpans := map[pySpan]bool{}
	seenCurveOnLine := map[string]bool{}

	walkTS(root, func(n *gotreesitter.Node) bool {
		kind := n.Type(lang)
		// Do not skip "string" wholesale so Python f-string interpolation expressions are walked.
		if kind == "comment" || kind == "string_content" || kind == "escape_sequence" {
			return false
		}

		lineNo := int(n.StartPoint().Row) + 1
		nodePos := allowPositive && !pyNodeInDeadBranch(n, lang, src)

		switch kind {
		case "keyword_argument":
			nameNode := n.ChildByFieldName("name", lang)
			valNode := n.ChildByFieldName("value", lang)
			if nameNode == nil || valNode == nil {
				return true
			}
			keyName := strings.TrimSpace(nameNode.Text(src))
			switch keyName {
			case "key_size":
				if bits64, ok := pyEvalIntExpr(valNode, lang, src, bindings, n); ok && bits64 >= 512 && bits64 <= 16384 {
					emitPythonRSA(relPath, lineNo, int(bits64), pol, exempts, isTest, nodePos, fp, assets)
				}
			case "bits":
				if bits64, ok := pyEvalIntExpr(valNode, lang, src, bindings, n); ok && bits64 >= 512 && bits64 <= 16384 && bits64%256 == 0 {
					posAllowed := nodePos && pyHasCryptoCallContext(n, lang, src)
					emitPythonRSA(relPath, lineNo, int(bits64), pol, exempts, isTest, posAllowed, fp, assets)
				}
			case "algorithm":
				if alg, ok := pyEvalStaticString(valNode, lang, src, bindings, n); ok {
					emitJWTAlg(relPath, lineNo, alg, pol, exempts, isTest, nodePos, fp, assets)
				}
			default:
				if pyCurveKeyNames[strings.ToLower(keyName)] {
					if val, ok := pyEvalStaticString(valNode, lang, src, bindings, n); ok {
						if curveTok, oidStr, matched := resolvePythonCurveValue(val, true); matched {
							markPyHandledSpan(handledOIDSpans, valNode, lang)
							posAllowed := nodePos && !pyEnclosingCallShadowed(n, lang, src, bindings)
							emitPythonCurve(relPath, lineNo, curveTok, oidStr, pol, exempts, isTest, posAllowed, seenCurveOnLine, fp, assets)
						}
					}
				}
			}

		case "pair":
			keyNode := n.ChildByFieldName("key", lang)
			valNode := n.ChildByFieldName("value", lang)
			if keyNode == nil || valNode == nil {
				return true
			}
			k, ok := pyStaticString(keyNode, lang, src)
			if !ok {
				return true
			}
			keyLower := strings.ToLower(strings.TrimSpace(k))
			switch keyLower {
			case "algorithm":
				if alg, ok := pyEvalStaticString(valNode, lang, src, bindings, n); ok {
					emitJWTAlg(relPath, lineNo, alg, pol, exempts, isTest, nodePos, fp, assets)
				}
			case "key_size", "rsa_bits", "bits":
				if bits64, ok := pyEvalIntExpr(valNode, lang, src, bindings, n); ok && bits64 >= 512 && bits64 <= 16384 && bits64%256 == 0 {
					posAllowed := nodePos
					if keyLower == "bits" {
						posAllowed = posAllowed && pyHasCryptoDictContext(n, lang, src)
					}
					emitPythonRSA(relPath, lineNo, int(bits64), pol, exempts, isTest, posAllowed, fp, assets)
				}
			default:
				allowNamed := pyCurveKeyNames[keyLower]
				if val, ok := pyEvalStaticString(valNode, lang, src, bindings, n); ok {
					if curveTok, oidStr, matched := resolvePythonCurveValue(val, allowNamed); matched {
						markPyHandledSpan(handledOIDSpans, valNode, lang)
						posAllowed := nodePos && (allowNamed || pyIsCurveOIDContext(valNode, lang, src, bindings))
						emitPythonCurve(relPath, lineNo, curveTok, oidStr, pol, exempts, isTest, posAllowed, seenCurveOnLine, fp, assets)
					}
				}
			}

		case "assignment":
			left := n.ChildByFieldName("left", lang)
			right := pyUnwrapChainedAssignRight(n.ChildByFieldName("right", lang), lang)
			if left != nil && right != nil && left.Type(lang) == "attribute" {
				if attrNode := left.ChildByFieldName("attribute", lang); attrNode != nil {
					attrName := strings.TrimSpace(attrNode.Text(src))
					switch attrName {
					case "minimum_version", "maximum_version":
						inspectPythonTLSVersionAssign(relPath, lineNo, attrName, right, lang, src, bindings, exempts, isTest, nodePos, fp, assets)
					case "options":
						if pyExprContainsOPNoTLSv13(right, lang, src, bindings, n) {
							emitPythonOPNoTLSv13(relPath, lineNo, exempts, isTest, fp, assets)
						}
					}
				}
			}

		case "augmented_assignment":
			left := n.ChildByFieldName("left", lang)
			opNode := n.ChildByFieldName("operator", lang)
			right := n.ChildByFieldName("right", lang)
			if left != nil && opNode != nil && right != nil && left.Type(lang) == "attribute" && strings.TrimSpace(opNode.Text(src)) == "|=" {
				if attrNode := left.ChildByFieldName("attribute", lang); attrNode != nil && strings.TrimSpace(attrNode.Text(src)) == "options" {
					if pyExprContainsOPNoTLSv13(right, lang, src, bindings, n) {
						emitPythonOPNoTLSv13(relPath, lineNo, exempts, isTest, fp, assets)
					}
				}
			}

		case "call":
			fnNode := n.ChildByFieldName("function", lang)
			argsNode := n.ChildByFieldName("arguments", lang)
			if fnNode == nil {
				return true
			}
			parts := pyAttrChain(fnNode, lang, src)
			if len(parts) > 0 {
				if len(parts) >= 2 && parts[len(parts)-2] == "ec" {
					posAllowed := nodePos && !bindings.isShadowedAt(n, parts[0], lang, src)
					if curveTok := parts[len(parts)-1]; pyHandleStdlibECCurve(relPath, lineNo, curveTok, pol, exempts, isTest, posAllowed, seenCurveOnLine, fp, assets) {
						return true
					}
				}

				// Positive ML-DSA calls must resolve to an imported, unshadowed crypto symbol outside dead branches.
				if alg := matchPythonMLDSACall(n, parts, argsNode, lang, src, bindings); alg != "" {
					emitMLDSAAssetAndFinding(relPath, lineNo, alg, pol, exempts, isTest, nodePos, fp, assets)
				}

				if protoTok := matchPythonLegacySSLCall(n, parts, argsNode, lang, src, bindings); protoTok != "" {
					emitPythonLegacyTLSProto(relPath, lineNo, protoTok, exempts, isTest, fp, assets)
				}

				if bits, ok := matchPythonPositionalRSACall(n, parts, argsNode, lang, src, bindings); ok {
					emitPythonRSA(relPath, lineNo, bits, pol, exempts, isTest, nodePos, fp, assets)
				}

				if last := parts[len(parts)-1]; last == "ObjectIdentifier" || last == "get_curve_for_oid" {
					if argsNode != nil {
						if arg := pyCallCurveArg(argsNode, lang, src); arg != nil {
							if val, ok := pyEvalStaticString(arg, lang, src, bindings, n); ok {
								if curveTok, oidStr, matched := resolvePythonCurveValue(val, true); matched {
									markPyHandledSpan(handledOIDSpans, arg, lang)
									posAllowed := nodePos && !bindings.isShadowedAt(n, parts[0], lang, src)
									emitPythonCurve(relPath, lineNo, curveTok, oidStr, pol, exempts, isTest, posAllowed, seenCurveOnLine, fp, assets)
								}
							}
						}
					}
				}
			}

			if pyIsDotJoinExpr(n, lang, src) {
				if handledOIDSpans[pySpan{start: n.StartByte(), end: n.EndByte()}] {
					return false
				}
				if s, ok := pyEvalStaticString(n, lang, src, bindings, n); ok {
					if curveTok, oidStr, matched := resolvePythonCurveValue(s, false); matched {
						posAllowed := nodePos && pyIsCurveOIDContext(n, lang, src, bindings)
						emitPythonCurve(relPath, lineNo, curveTok, oidStr, pol, exempts, isTest, posAllowed, seenCurveOnLine, fp, assets)
						return false
					}
				}
			}

		case "string", "concatenated_string", "binary_operator":
			if handledOIDSpans[pySpan{start: n.StartByte(), end: n.EndByte()}] {
				return false
			}
			if kind == "binary_operator" {
				op := n.ChildByFieldName("operator", lang)
				if op == nil || strings.TrimSpace(op.Text(src)) != "+" {
					return true
				}
			} else if pyIsStandaloneDocstring(n, lang) {
				return true
			}
			if s, ok := pyEvalStaticString(n, lang, src, bindings, n); ok {
				if curveTok, oidStr, matched := resolvePythonCurveValue(s, false); matched {
					posAllowed := nodePos && pyIsCurveOIDContext(n, lang, src, bindings)
					emitPythonCurve(relPath, lineNo, curveTok, oidStr, pol, exempts, isTest, posAllowed, seenCurveOnLine, fp, assets)
					return false
				}
			}
		}
		return true
	})
}

func markPyHandledSpan(spans map[pySpan]bool, n *gotreesitter.Node, lang *gotreesitter.Language) {
	for n != nil {
		spans[pySpan{start: n.StartByte(), end: n.EndByte()}] = true
		if n.Type(lang) != "parenthesized_expression" {
			break
		}
		n = pyFirstNonCommentChild(n, lang)
	}
}

func pyUnwrapChainedAssignRight(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for n != nil && n.Type(lang) == "assignment" {
		n = n.ChildByFieldName("right", lang)
	}
	return n
}

func pyIsStandaloneDocstring(n *gotreesitter.Node, lang *gotreesitter.Language) bool {
	cur := n.Parent()
	for cur != nil && (cur.Type(lang) == "parenthesized_expression" || cur.Type(lang) == "concatenated_string") {
		cur = cur.Parent()
	}
	if cur == nil {
		return true
	}
	switch cur.Type(lang) {
	case "module", "block":
		return true
	case "expression_statement":
		return cur.NamedChildCount() == 1
	default:
		return false
	}
}

func pyIsDotJoinExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if n == nil || n.Type(lang) != "call" {
		return false
	}
	fn := n.ChildByFieldName("function", lang)
	if fn == nil || fn.Type(lang) != "attribute" {
		return false
	}
	attr := fn.ChildByFieldName("attribute", lang)
	return attr != nil && strings.TrimSpace(attr.Text(src)) == "join"
}

func pyEvalStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings, curNode *gotreesitter.Node) (string, bool) {
	return pyEvalStaticStringDepth(n, lang, src, bindings, curNode, 0)
}

func pyEvalStaticStringDepth(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings, curNode *gotreesitter.Node, depth int) (string, bool) {
	if n == nil || depth > 32 {
		return "", false
	}
	switch n.Type(lang) {
	case "string":
		s, ok := pyStaticString(n, lang, src)
		if !ok || len(s) > maxAppConstStrLen {
			return "", false
		}
		return s, true
	case "concatenated_string":
		var out strings.Builder
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			if ch.Type(lang) == "comment" {
				continue
			}
			s, ok := pyEvalStaticStringDepth(ch, lang, src, bindings, curNode, depth+1)
			if !ok || out.Len()+len(s) > maxAppConstStrLen {
				return "", false
			}
			out.WriteString(s)
		}
		return out.String(), true
	case "parenthesized_expression":
		return pyEvalStaticStringDepth(pyFirstNonCommentChild(n, lang), lang, src, bindings, curNode, depth+1)
	case "binary_operator":
		op := n.ChildByFieldName("operator", lang)
		if op == nil || strings.TrimSpace(op.Text(src)) != "+" {
			return "", false
		}
		lhs, okL := pyEvalStaticStringDepth(n.ChildByFieldName("left", lang), lang, src, bindings, curNode, depth+1)
		if !okL {
			return "", false
		}
		rhs, okR := pyEvalStaticStringDepth(n.ChildByFieldName("right", lang), lang, src, bindings, curNode, depth+1)
		if !okR {
			return "", false
		}
		return concatBoundedAppStr(lhs, rhs)
	case "call":
		fn := n.ChildByFieldName("function", lang)
		args := n.ChildByFieldName("arguments", lang)
		if fn == nil || args == nil || fn.Type(lang) != "attribute" {
			return "", false
		}
		attr := fn.ChildByFieldName("attribute", lang)
		if attr == nil || strings.TrimSpace(attr.Text(src)) != "join" {
			return "", false
		}
		sep, ok := pyEvalStaticStringDepth(fn.ChildByFieldName("object", lang), lang, src, bindings, curNode, depth+1)
		if !ok {
			return "", false
		}
		seq := pySinglePositionalArg(args, lang)
		if seq == nil {
			return "", false
		}
		seqKind := seq.Type(lang)
		if seqKind != "list" && seqKind != "tuple" {
			return "", false
		}
		parts := make([]string, 0, seq.NamedChildCount())
		totalLen := 0
		for i := 0; i < seq.NamedChildCount(); i++ {
			ch := seq.NamedChild(i)
			if ch.Type(lang) == "comment" {
				continue
			}
			elem, okElem := pyEvalStaticStringDepth(ch, lang, src, bindings, curNode, depth+1)
			if !okElem {
				return "", false
			}
			addLen := len(elem)
			if len(parts) > 0 {
				if len(sep) > maxAppConstStrLen || addLen > maxAppConstStrLen-len(sep) {
					return "", false
				}
				addLen += len(sep)
			}
			if totalLen > maxAppConstStrLen-addLen {
				return "", false
			}
			totalLen += addLen
			parts = append(parts, elem)
		}
		return strings.Join(parts, sep), true
	case "identifier":
		name := strings.TrimSpace(n.Text(src))
		if !bindings.isConstUnshadowedAt(curNode, name, lang, src) {
			return "", false
		}
		v, ok := bindings.strConsts[name]
		return v, ok
	default:
		return "", false
	}
}

func pyEvalIntExpr(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings, curNode *gotreesitter.Node) (int64, bool) {
	return pyEvalIntExprDepth(n, lang, src, bindings, curNode, 0)
}

func pyEvalIntExprDepth(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings, curNode *gotreesitter.Node, depth int) (int64, bool) {
	if n == nil || depth > 32 {
		return 0, false
	}
	switch n.Type(lang) {
	case "integer":
		return parseAppIntLiteral(n.Text(src))
	case "parenthesized_expression":
		return pyEvalIntExprDepth(pyFirstNonCommentChild(n, lang), lang, src, bindings, curNode, depth+1)
	case "unary_operator":
		opNode := n.ChildByFieldName("operator", lang)
		argNode := n.ChildByFieldName("argument", lang)
		if opNode == nil || argNode == nil {
			return 0, false
		}
		v, ok := pyEvalIntExprDepth(argNode, lang, src, bindings, curNode, depth+1)
		if !ok {
			return 0, false
		}
		switch strings.TrimSpace(opNode.Text(src)) {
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
	case "binary_operator":
		opNode := n.ChildByFieldName("operator", lang)
		if opNode == nil {
			return 0, false
		}
		op := strings.TrimSpace(opNode.Text(src))
		if op == "/" {
			// Python 3 `/` performs float division, which is invalid for integer key sizes.
			return 0, false
		}
		lhs, okL := pyEvalIntExprDepth(n.ChildByFieldName("left", lang), lang, src, bindings, curNode, depth+1)
		if !okL {
			return 0, false
		}
		rhs, okR := pyEvalIntExprDepth(n.ChildByFieldName("right", lang), lang, src, bindings, curNode, depth+1)
		if !okR {
			return 0, false
		}
		return evalConstIntBinOp(op, lhs, rhs)
	case "identifier":
		name := strings.TrimSpace(n.Text(src))
		if !bindings.isConstUnshadowedAt(curNode, name, lang, src) {
			return 0, false
		}
		v, ok := bindings.intConsts[name]
		return v, ok
	default:
		return 0, false
	}
}

func pySinglePositionalArg(args *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	var found *gotreesitter.Node
	for i := 0; i < args.NamedChildCount(); i++ {
		ch := args.NamedChild(i)
		if ch.Type(lang) == "comment" {
			continue
		}
		if ch.Type(lang) == "keyword_argument" {
			return nil
		}
		if found != nil {
			return nil
		}
		found = ch
	}
	return found
}

func pyCallCurveArg(args *gotreesitter.Node, lang *gotreesitter.Language, src []byte) *gotreesitter.Node {
	var firstPos *gotreesitter.Node
	for i := 0; i < args.NamedChildCount(); i++ {
		ch := args.NamedChild(i)
		switch ch.Type(lang) {
		case "comment":
			continue
		case "keyword_argument":
			nameNode := ch.ChildByFieldName("name", lang)
			valNode := ch.ChildByFieldName("value", lang)
			if nameNode != nil && valNode != nil && pyCurveKeyNames[strings.ToLower(strings.TrimSpace(nameNode.Text(src)))] {
				return valNode
			}
		default:
			if firstPos == nil {
				firstPos = ch
			}
		}
	}
	return firstPos
}

func resolvePythonCurveValue(raw string, allowNamed bool) (curveTok, oidStr string, matched bool) {
	trimmed := strings.TrimSpace(raw)
	if curve, ok := curveOIDTable[trimmed]; ok {
		return curve, trimmed, true
	}
	if allowNamed {
		if curve, ok := pyCurveNamedMap[strings.ToLower(trimmed)]; ok {
			return curve, "", true
		}
	}
	return "", "", false
}

func pyHandleStdlibECCurve(relPath string, lineNo int, curveTok string, pol policy.Policy, exempts *fileExemptionCache, isTest, nodePos bool, seenCurveOnLine map[string]bool, fp *model.FilePosture, assets *[]model.Asset) bool {
	switch curveTok {
	case "SECP256R1", "SECP256K1", "SECP224R1", "SECP192R1", "SECP384R1", "SECP521R1":
		emitPythonCurve(relPath, lineNo, curveTok, "", pol, exempts, isTest, nodePos, seenCurveOnLine, fp, assets)
		return true
	default:
		return false
	}
}

func emitPythonCurve(relPath string, lineNo int, curveTok, oidStr string, pol policy.Policy, exempts *fileExemptionCache, isTest, nodePos bool, seenCurveOnLine map[string]bool, fp *model.FilePosture, assets *[]model.Asset) {
	curveName := normalizeAppCurveName(curveTok)
	dedupKey := fmt.Sprintf("%d:%s", lineNo, strings.ToLower(curveName))
	if seenCurveOnLine[dedupKey] {
		return
	}
	d := pol.EvaluateECDSACurve(curveName)
	if d.Reason == "" && !nodePos {
		return
	}
	seenCurveOnLine[dedupKey] = true
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:%s", relPath, lineNo, strings.ToLower(curveTok)), Name: "ECDSA-" + curveTok,
		AssetType: "algorithm", Primitive: "signature", OID: oidStr, File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason == "" {
		return
	}
	exempt, exemptNote := exempts.lookup(lineNo)
	msg := fmt.Sprintf("ECDSA curve %s violates policy: %s", curveTok, d.Reason)
	remed := "Migrate to ML-DSA (`cryptography.hazmat.primitives.asymmetric.mldsa` in cryptography >= 48)."
	if d.Posture == model.PostureQuantumVulnerable && pol.AllowClassicalStopgap {
		msg = fmt.Sprintf("ECDSA curve %s is quantum-vulnerable (not P-384/P-521 or ML-DSA)", curveTok)
		remed = "Migrate to ML-DSA (`cryptography >= 48`) or P-384 (`ec.SECP384R1`) stopgap."
	}
	if oidStr != "" {
		msg = fmt.Sprintf("%s (OID %s)", msg, oidStr)
	}
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, "curve:"+curveTok),
		RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
		Message:     msg,
		Remediation: remed,
		Severity:    model.SeverityError, Posture: d.Posture,
		Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
	})
}

func emitPythonRSA(relPath string, lineNo, bits int, pol policy.Policy, exempts *fileExemptionCache, isTest, nodePos bool, fp *model.FilePosture, assets *[]model.Asset) {
	d := pol.EvaluateRSA(bits)
	if d.Reason == "" && !nodePos {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("alg:%s:%d:rsa-%d", relPath, lineNo, bits), Name: fmt.Sprintf("RSA-%d", bits),
		AssetType: "algorithm", Primitive: "pke", File: relPath, Line: lineNo, Posture: d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, fmt.Sprintf("rsa-%d:%d", bits, lineNo)),
			RuleID:      policy.RuleAsymWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("RSA key generation uses %s", d.Reason),
			Remediation: "Use ML-DSA (`cryptography.hazmat.primitives.asymmetric.mldsa` in cryptography >= 48) or RSA-3072 / P-384 stopgap with dated exemption.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func matchPythonPositionalRSACall(callNode *gotreesitter.Node, parts []string, argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) (int, bool) {
	if argsNode == nil || len(parts) < 2 {
		return 0, false
	}
	mod := strings.ToLower(parts[len(parts)-2])
	fn := parts[len(parts)-1]
	if !strings.Contains(mod, "rsa") {
		return 0, false
	}
	var posArgs []*gotreesitter.Node
	for i := 0; i < argsNode.NamedChildCount(); i++ {
		ch := argsNode.NamedChild(i)
		kind := ch.Type(lang)
		if kind == "comment" || kind == "keyword_argument" {
			continue
		}
		posArgs = append(posArgs, ch)
	}
	var arg *gotreesitter.Node
	switch fn {
	case "generate", "newkeys":
		if len(posArgs) >= 1 {
			arg = posArgs[0]
		}
	case "generate_private_key":
		if len(posArgs) >= 2 {
			arg = posArgs[1]
		} else if len(posArgs) == 1 {
			arg = posArgs[0]
		}
	default:
		return 0, false
	}
	if arg == nil {
		return 0, false
	}
	bits64, ok := pyEvalIntExpr(arg, lang, src, bindings, callNode)
	if !ok || bits64 < 512 || bits64 > 16384 {
		return 0, false
	}
	if fn == "generate_private_key" && len(posArgs) == 1 && bits64%256 != 0 {
		return 0, false
	}
	return int(bits64), true
}

func matchPythonLegacySSLCall(callNode *gotreesitter.Node, parts []string, argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) string {
	if argsNode == nil || len(parts) == 0 {
		return ""
	}
	isSSLContext := false
	isWrapSocket := false
	switch len(parts) {
	case 1:
		switch bindings.resolveSSLSymbol(callNode, parts[0], lang, src) {
		case "SSLContext":
			isSSLContext = true
		case "wrap_socket":
			isWrapSocket = true
		}
	case 2:
		if bindings.isSSLModule(callNode, parts[0], lang, src, false) {
			switch parts[1] {
			case "SSLContext":
				isSSLContext = true
			case "wrap_socket":
				isWrapSocket = true
			}
		}
	}
	if !isSSLContext && !isWrapSocket {
		return ""
	}

	var protoArg *gotreesitter.Node
	if isSSLContext {
		protoArg = pyCallArgByNameOrPos(argsNode, "protocol", 0, lang, src)
	} else {
		protoArg = pyCallArgByNameOrPos(argsNode, "ssl_version", 5, lang, src)
	}
	if protoArg == nil {
		return ""
	}
	return resolveLegacySSLProtocolToken(protoArg, lang, src, bindings)
}

func pyCallArgByNameOrPos(args *gotreesitter.Node, kwName string, posIdx int, lang *gotreesitter.Language, src []byte) *gotreesitter.Node {
	var posArg *gotreesitter.Node
	pos := 0
	for i := 0; i < args.NamedChildCount(); i++ {
		ch := args.NamedChild(i)
		switch ch.Type(lang) {
		case "comment":
			continue
		case "keyword_argument":
			nameNode := ch.ChildByFieldName("name", lang)
			valNode := ch.ChildByFieldName("value", lang)
			if nameNode != nil && valNode != nil && strings.TrimSpace(nameNode.Text(src)) == kwName {
				return valNode
			}
		default:
			if pos == posIdx {
				posArg = ch
			}
			pos++
		}
	}
	return posArg
}

func resolveLegacySSLProtocolToken(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) string {
	if expr == nil {
		return ""
	}
	for expr.Type(lang) == "parenthesized_expression" {
		expr = pyFirstNonCommentChild(expr, lang)
		if expr == nil {
			return ""
		}
	}
	parts := pyAttrChain(expr, lang, src)
	switch len(parts) {
	case 1:
		sym := bindings.resolveSSLSymbol(expr, parts[0], lang, src)
		if pyLegacySSLProtocolTokens[sym] {
			return sym
		}
	case 2:
		if bindings.isSSLModule(expr, parts[0], lang, src, false) && pyLegacySSLProtocolTokens[parts[1]] {
			return parts[1]
		}
	}
	return ""
}

func inspectPythonTLSVersionAssign(relPath string, lineNo int, fieldName string, rhs *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings, exempts *fileExemptionCache, isTest, nodePos bool, fp *model.FilePosture, assets *[]model.Asset) {
	for rhs != nil && rhs.Type(lang) == "parenthesized_expression" {
		rhs = pyFirstNonCommentChild(rhs, lang)
	}
	if rhs == nil {
		return
	}
	parts := pyAttrChain(rhs, lang, src)
	var verTok string
	var imported bool
	switch len(parts) {
	case 2:
		if bindings.resolveSSLSymbol(rhs, parts[0], lang, src) == "TLSVersion" {
			verTok = parts[1]
			imported = true
		}
	case 3:
		if parts[1] == "TLSVersion" && bindings.isSSLModule(rhs, parts[0], lang, src, false) {
			verTok = parts[2]
			imported = bindings.isSSLModule(rhs, parts[0], lang, src, true)
		}
	default:
		return
	}
	if verTok == "" {
		return
	}
	if verTok == "TLSv1_3" {
		if fieldName == "minimum_version" && nodePos && imported {
			fp.TLS.HasTLS13 = true
			*assets = append(*assets, model.Asset{
				BomRef: fmt.Sprintf("proto:%s:%d:py-tls", relPath, lineNo), Name: "Python TLSv1.3",
				AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PosturePQCReady,
				Protocol: &model.ProtocolDetails{Type: "tls", Version: "1.3"},
			})
		}
		return
	}
	if pyLegacyTLSVersionTokens[verTok] {
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.TLS.HasLegacyTLS = true
		*assets = append(*assets, model.Asset{
			BomRef: fmt.Sprintf("proto:%s:%d:py-tls", relPath, lineNo), Name: "Python " + verTok,
			AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
			Protocol: &model.ProtocolDetails{Type: "tls", Version: verTok},
		})
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "py-tls:"+fieldName+":"+verTok),
			RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("Python ssl %s configures classical TLS version %s (< TLS 1.3)", fieldName, verTok),
			Remediation: "Set `ctx.minimum_version = ssl.TLSVersion.TLSv1_3` and remove legacy `maximum_version` caps.",
			Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

func emitPythonLegacyTLSProto(relPath string, lineNo int, protoTok string, exempts *fileExemptionCache, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	exempt, exemptNote := exempts.lookup(lineNo)
	fp.TLS.HasLegacyTLS = true
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("proto:%s:%d:py-tls", relPath, lineNo), Name: "Python " + protoTok,
		AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
		Protocol: &model.ProtocolDetails{Type: "tls", Version: protoTok},
	})
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "py-tls:"+protoTok),
		RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
		Message:     fmt.Sprintf("Python ssl configuration permits legacy TLS protocol %s (< TLS 1.3)", protoTok),
		Remediation: "Use `ssl.create_default_context()` (or `ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)`) with `ctx.minimum_version = ssl.TLSVersion.TLSv1_3`.",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
		Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
	})
}

func pyExprContainsOPNoTLSv13(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings, curNode *gotreesitter.Node) bool {
	if expr == nil {
		return false
	}
	switch expr.Type(lang) {
	case "parenthesized_expression":
		return pyExprContainsOPNoTLSv13(pyFirstNonCommentChild(expr, lang), lang, src, bindings, curNode)
	case "binary_operator":
		op := expr.ChildByFieldName("operator", lang)
		if op == nil || strings.TrimSpace(op.Text(src)) != "|" {
			return false
		}
		return pyExprContainsOPNoTLSv13(expr.ChildByFieldName("left", lang), lang, src, bindings, curNode) ||
			pyExprContainsOPNoTLSv13(expr.ChildByFieldName("right", lang), lang, src, bindings, curNode)
	case "attribute", "identifier":
		parts := pyAttrChain(expr, lang, src)
		switch len(parts) {
		case 1:
			return bindings.resolveSSLSymbol(curNode, parts[0], lang, src) == "OP_NO_TLSv1_3"
		case 2:
			return parts[1] == "OP_NO_TLSv1_3" && bindings.isSSLModule(curNode, parts[0], lang, src, false)
		}
	}
	return false
}

func emitPythonOPNoTLSv13(relPath string, lineNo int, exempts *fileExemptionCache, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	exempt, exemptNote := exempts.lookup(lineNo)
	fp.TLS.HasLegacyTLS = true
	*assets = append(*assets, model.Asset{
		BomRef: fmt.Sprintf("proto:%s:%d:py-tls-op-no-tlsv13", relPath, lineNo), Name: "Python OP_NO_TLSv1_3",
		AssetType: "protocol", File: relPath, Line: lineNo, Posture: model.PostureQuantumVulnerable,
		Protocol: &model.ProtocolDetails{Type: "tls", Version: "OP_NO_TLSv1_3"},
	})
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "py-tls:op-no-tlsv13"),
		RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
		Message:     "Python ssl options sets OP_NO_TLSv1_3, disabling TLS 1.3 and forcing classical TLS <= 1.2",
		Remediation: "Remove `ssl.OP_NO_TLSv1_3` and enforce `ctx.minimum_version = ssl.TLSVersion.TLSv1_3`.",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
		Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
	})
}

func pyIsCallCalleeShadowed(call *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) bool {
	if call == nil {
		return false
	}
	fn := call.ChildByFieldName("function", lang)
	if fn == nil {
		return true
	}
	parts := pyAttrChain(fn, lang, src)
	if len(parts) == 0 {
		return true
	}
	return bindings.isShadowedAt(call, parts[0], lang, src)
}

func pyEnclosingCallShadowed(kwNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) bool {
	args := kwNode.Parent()
	if args == nil || args.Type(lang) != "argument_list" {
		return false
	}
	call := args.Parent()
	if call == nil || call.Type(lang) != "call" {
		return false
	}
	return pyIsCallCalleeShadowed(call, lang, src, bindings)
}

func pyIsCurveOIDContext(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) bool {
	if pyIsDotJoinExpr(n, lang, src) {
		if fn := n.ChildByFieldName("function", lang); fn != nil {
			if obj := fn.ChildByFieldName("object", lang); obj != nil {
				if sep, ok := pyStaticString(obj, lang, src); ok && sep == "." {
					for cur := n.Parent(); cur != nil; cur = cur.Parent() {
						if cur.Type(lang) == "call" && pyIsCallCalleeShadowed(cur, lang, src, bindings) {
							return false
						}
					}
					return true
				}
			}
		}
	}
	for cur := n.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "call":
			if pyIsCallCalleeShadowed(cur, lang, src, bindings) {
				return false
			}
			if fn := cur.ChildByFieldName("function", lang); fn != nil {
				fnLower := strings.ToLower(fn.Text(src))
				if strings.Contains(fnLower, "objectidentifier") || strings.Contains(fnLower, "get_curve_for_oid") {
					return true
				}
				if pyHasCurveOIDToken(fn.Text(src)) {
					return true
				}
			}
		case "pair":
			if k := cur.ChildByFieldName("key", lang); k != nil && pyHasCurveOIDToken(k.Text(src)) {
				return true
			}
		case "keyword_argument":
			if name := cur.ChildByFieldName("name", lang); name != nil && pyHasCurveOIDToken(name.Text(src)) {
				return true
			}
		case "assignment":
			if left := cur.ChildByFieldName("left", lang); left != nil && pyHasCurveOIDToken(left.Text(src)) {
				return true
			}
			return false
		case "function_definition":
			if name := cur.ChildByFieldName("name", lang); name != nil && pyHasCurveOIDToken(name.Text(src)) {
				return true
			}
			return false
		}
	}
	return false
}

func pyHasCurveOIDToken(raw string) bool {
	for _, w := range pySplitIdentWords(raw) {
		switch {
		case w == "ec" || w == "ecc" || strings.HasPrefix(w, "ecdsa") || strings.HasPrefix(w, "ecdh"):
			return true
		case w == "oid" || w == "alg" || w == "algs" || w == "nist" || w == "key" || w == "keys":
			return true
		case strings.Contains(w, "curve") || strings.HasPrefix(w, "alg") || strings.HasPrefix(w, "sign") ||
			strings.HasPrefix(w, "crypto") || strings.HasPrefix(w, "secp") || strings.HasSuffix(w, "key"):
			return true
		}
	}
	return false
}

func pyHasCryptoDictContext(pairNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	dictNode := pairNode.Parent()
	if dictNode != nil && dictNode.Type(lang) == "dictionary" {
		for i := 0; i < dictNode.NamedChildCount(); i++ {
			ch := dictNode.NamedChild(i)
			if ch.Type(lang) != "pair" || ch == pairNode {
				continue
			}
			if k := ch.ChildByFieldName("key", lang); k != nil && pyHasRSADictCryptoToken(k.Text(src)) {
				return true
			}
		}
	}
	return pyHasCryptoContextInAncestors(pairNode, lang, src)
}

func pyHasCryptoCallContext(kwNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	args := kwNode.Parent()
	if args != nil && args.Type(lang) == "argument_list" {
		if call := args.Parent(); call != nil && call.Type(lang) == "call" {
			if fn := call.ChildByFieldName("function", lang); fn != nil && pyHasRSADictCryptoToken(fn.Text(src)) {
				return true
			}
		}
		for i := 0; i < args.NamedChildCount(); i++ {
			ch := args.NamedChild(i)
			if ch.Type(lang) == "keyword_argument" && ch != kwNode {
				if name := ch.ChildByFieldName("name", lang); name != nil && pyHasRSADictCryptoToken(name.Text(src)) {
					return true
				}
			}
		}
	}
	return pyHasCryptoContextInAncestors(kwNode, lang, src)
}

func pyHasCryptoContextInAncestors(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for cur := n.Parent(); cur != nil; cur = cur.Parent() {
		switch cur.Type(lang) {
		case "assignment":
			if left := cur.ChildByFieldName("left", lang); left != nil && pyHasRSADictCryptoToken(left.Text(src)) {
				return true
			}
			return false
		case "keyword_argument":
			if name := cur.ChildByFieldName("name", lang); name != nil && pyHasRSADictCryptoToken(name.Text(src)) {
				return true
			}
		case "call":
			if fn := cur.ChildByFieldName("function", lang); fn != nil && pyHasRSADictCryptoToken(fn.Text(src)) {
				return true
			}
		case "function_definition", "class_definition":
			if name := cur.ChildByFieldName("name", lang); name != nil && pyHasRSADictCryptoToken(name.Text(src)) {
				return true
			}
		}
	}
	return false
}

func pyHasRSADictCryptoToken(raw string) bool {
	for _, w := range pySplitIdentWords(raw) {
		switch {
		case w == "oid" || w == "rsa" || w == "key" || w == "keys" || w == "curve":
			return true
		case strings.HasPrefix(w, "sign") || strings.HasPrefix(w, "crypto") || strings.Contains(w, "curve") || strings.HasSuffix(w, "key"):
			return true
		}
	}
	return false
}

func pySplitIdentWords(raw string) []string {
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	var prev rune
	for _, r := range raw {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			prev = 0
			continue
		}
		if unicode.IsUpper(r) && cur.Len() > 0 && unicode.IsLower(prev) {
			flush()
		}
		cur.WriteRune(r)
		prev = r
	}
	flush()
	return words
}

func matchPythonMLDSACall(callNode *gotreesitter.Node, parts []string, argsNode *gotreesitter.Node, lang *gotreesitter.Language, src []byte, bindings pyBindings) string {
	root := parts[0]
	if bindings.isShadowedAt(callNode, root, lang, src) {
		return ""
	}
	if _, ok := bindings.hasScopedImport(bindings.mldsaModules[root], callNode, lang); ok && len(parts) >= 2 {
		if m := rePyMLDSASymbol.FindStringSubmatch(parts[1]); m != nil {
			if len(parts) == 2 || (len(parts) == 3 && parts[2] == "generate") {
				return "ML-DSA-" + m[1]
			}
		}
	}
	if alg, ok := bindings.hasScopedImport(bindings.mldsaClasses[root], callNode, lang); ok {
		if len(parts) == 1 || (len(parts) == 2 && parts[1] == "generate") {
			return alg
		}
	}
	_, hasOQSMod := bindings.hasScopedImport(bindings.oqsModules[root], callNode, lang)
	_, hasOQSSig := bindings.hasScopedImport(bindings.oqsSigClass[root], callNode, lang)
	isOQSSig := (hasOQSMod && len(parts) == 2 && parts[1] == "Signature") ||
		(hasOQSSig && len(parts) == 1)
	if isOQSSig && argsNode != nil {
		for i := 0; i < argsNode.NamedChildCount(); i++ {
			arg := argsNode.NamedChild(i)
			if s, ok := pyEvalStaticString(arg, lang, src, bindings, callNode); ok && reMLDSAAlgName.MatchString(s) {
				return strings.ToUpper(s)
			}
		}
	}
	return ""
}

func pyAttrChain(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) []string {
	switch n.Type(lang) {
	case "identifier":
		return []string{strings.TrimSpace(n.Text(src))}
	case "attribute":
		obj := n.ChildByFieldName("object", lang)
		attr := n.ChildByFieldName("attribute", lang)
		if obj == nil || attr == nil {
			return nil
		}
		prefix := pyAttrChain(obj, lang, src)
		if len(prefix) == 0 {
			return nil
		}
		return append(prefix, strings.TrimSpace(attr.Text(src)))
	default:
		return nil
	}
}

func pyStaticString(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.Type(lang) != "string" {
		return "", false
	}
	var out strings.Builder
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		switch ch.Type(lang) {
		case "interpolation":
			return "", false
		case "string_content":
			frag := ch.Text(src)
			if out.Len()+len(frag) > maxAppConstStrLen {
				return "", false
			}
			out.WriteString(frag)
		}
	}
	return out.String(), true
}
