package policydiff

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type regoTokKind int

const (
	rTokEOF regoTokKind = iota
	rTokIdent
	rTokString
	rTokInt
	rTokLBrace
	rTokRBrace
	rTokLBracket
	rTokRBracket
	rTokLParen
	rTokRParen
	rTokComma
	rTokSemi
	rTokDot
	rTokColon
	rTokAssign  // :=
	rTokEq      // =
	rTokEqEq    // ==
	rTokNeq     // !=
	rTokOther   // +, -, *, /, %, <, <=, >, >=, |, &
	rTokNewline // significant newline separating statements
)

type regoTok struct {
	kind regoTokKind
	text string
	pos  int
}

func lexRego(src string) ([]regoTok, string, bool) {
	return lexRegoMode(src, false)
}

func isRegoSpaceAt(src string, i int) bool {
	b := src[i]
	if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
		return true
	}
	if b < utf8.RuneSelf {
		return false
	}
	r, size := utf8.DecodeRuneInString(src[i:])
	return (r != utf8.RuneError || size != 1) && unicode.IsSpace(r)
}

func lexRegoMode(src string, stopAfterPackage bool) ([]regoTok, string, bool) {
	var toks []regoTok
	pkgPhase := 0 // 0=expect package, 1=expect first ident, 2=saw ident (expect '.' or stop), 3=saw '.' (expect ident)
	i := 0
	for i < len(src) {
		b := src[i]
		if stopAfterPackage && pkgPhase == 2 &&
			b != '.' && b != '#' && b != ';' && !isRegoSpaceAt(src, i) {
			break
		}
		prevLen := len(toks)
		switch b {
		case ' ', '\t', '\r':
			i++
			continue
		case '\n':
			if len(toks) > 0 && toks[len(toks)-1].kind != rTokNewline {
				toks = append(toks, regoTok{rTokNewline, "\n", i})
			}
			i++
			continue
		case '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case '{':
			toks = append(toks, regoTok{rTokLBrace, "{", i})
			i++
		case '}':
			toks = append(toks, regoTok{rTokRBrace, "}", i})
			i++
		case '[':
			toks = append(toks, regoTok{rTokLBracket, "[", i})
			i++
		case ']':
			toks = append(toks, regoTok{rTokRBracket, "]", i})
			i++
		case '(':
			toks = append(toks, regoTok{rTokLParen, "(", i})
			i++
		case ')':
			toks = append(toks, regoTok{rTokRParen, ")", i})
			i++
		case ',':
			toks = append(toks, regoTok{rTokComma, ",", i})
			i++
		case ';':
			toks = append(toks, regoTok{rTokSemi, ";", i})
			i++
		case '.':
			toks = append(toks, regoTok{rTokDot, ".", i})
			i++
		case ':':
			if i+1 < len(src) && src[i+1] == '=' {
				toks = append(toks, regoTok{rTokAssign, ":=", i})
				i += 2
			} else {
				toks = append(toks, regoTok{rTokColon, ":", i})
				i++
			}
		case '=':
			if i+1 < len(src) && src[i+1] == '=' {
				toks = append(toks, regoTok{rTokEqEq, "==", i})
				i += 2
			} else {
				toks = append(toks, regoTok{rTokEq, "=", i})
				i++
			}
		case '!':
			if i+1 < len(src) && src[i+1] == '=' {
				toks = append(toks, regoTok{rTokNeq, "!=", i})
				i += 2
			} else {
				toks = append(toks, regoTok{rTokOther, "!", i})
				i++
			}
		case '"':
			s, next, ok := scanCedarString(src, i)
			if !ok {
				return nil, "rego_syntax_error:invalid_string", true
			}
			toks = append(toks, regoTok{rTokString, s, i})
			i = next
		case '`':
			end := strings.IndexByte(src[i+1:], '`')
			if end < 0 {
				return nil, "rego_syntax_error:unterminated_raw_string", true
			}
			toks = append(toks, regoTok{rTokString, src[i+1 : i+1+end], i})
			i += end + 2
		case '-', '+', '*', '/', '%', '<', '>', '|', '&':
			if b == '-' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
				start := i
				i++
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				toks = append(toks, regoTok{rTokInt, src[start:i], start})
			} else {
				op := string(b)
				if (b == '<' || b == '>') && i+1 < len(src) && src[i+1] == '=' {
					op = src[i : i+2]
					i += 2
				} else {
					i++
				}
				toks = append(toks, regoTok{rTokOther, op, i})
			}
		default:
			switch {
			case b >= '0' && b <= '9':
				start := i
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				if i < len(src) && src[i] == '.' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
					return nil, "rego_float_literal", false
				}
				toks = append(toks, regoTok{rTokInt, src[start:i], start})
			case isIdentStart(b):
				start := i
				i++
				for i < len(src) && isIdentCont(src[i]) {
					i++
				}
				toks = append(toks, regoTok{rTokIdent, src[start:i], start})
			default:
				r, size := utf8.DecodeRuneInString(src[i:])
				if r == utf8.RuneError && size == 1 {
					return nil, "rego_syntax_error:invalid_utf8", true
				}
				if unicode.IsSpace(r) {
					i += size
					continue
				}
				return nil, "rego_syntax_error:unexpected_char", true
			}
		}
		if stopAfterPackage && len(toks) > prevLen {
			tok := toks[len(toks)-1]
			switch pkgPhase {
			case 0:
				if tok.kind == rTokNewline || tok.kind == rTokSemi {
					continue
				}
				if tok.kind == rTokIdent && tok.text == "package" {
					pkgPhase = 1
					continue
				}
				toks = append(toks, regoTok{rTokEOF, "", i})
				return toks, "", false
			case 1:
				if tok.kind == rTokIdent {
					pkgPhase = 2
					continue
				}
				toks = append(toks, regoTok{rTokEOF, "", i})
				return toks, "", false
			case 2:
				if tok.kind == rTokDot {
					pkgPhase = 3
					continue
				}
				toks = append(toks, regoTok{rTokEOF, "", i})
				return toks, "", false
			case 3:
				if tok.kind == rTokIdent {
					pkgPhase = 2
					continue
				}
				toks = append(toks, regoTok{rTokEOF, "", i})
				return toks, "", false
			}
		}
	}
	toks = append(toks, regoTok{rTokEOF, "", len(src)})
	return toks, "", false
}

type regoHelper struct {
	vals    []Value
	isArray bool
}

type regoParser struct {
	toks       []regoTok
	pos        int
	file       string
	bundle     *policyBundle
	helpers    map[string]regoHelper
	msgVars    map[string]bool
	usesRegoV1 bool
}

func parseRegoFiles(files map[string]string, out *policyBundle, names []string) {
	out.Format = FormatRego
	out.Files = len(names)
	helpers := make(map[string]regoHelper)
	msgVars := make(map[string]bool)
	allowSet := false
	denySet := false

	for _, name := range names {
		content := files[name]
		if strings.ContainsRune(content, 0) {
			out.addUnsupported("rego_syntax_error:nul_byte", true)
			return
		}
		toks, lexErr, incomplete := lexRego(content)
		if lexErr != "" {
			out.addUnsupported(lexErr, incomplete)
			return
		}
		p := &regoParser{
			toks:    toks,
			file:    name,
			bundle:  out,
			helpers: helpers,
			msgVars: msgVars,
		}
		p.parseFile(&allowSet, &denySet)
		if len(out.Unsupported) > 0 {
			return
		}
	}
	for _, mv := range slices.Sorted(maps.Keys(msgVars)) {
		if _, shadows := helpers[mv]; shadows {
			out.addUnsupported("rego_shadowed_helper:"+mv, false)
			return
		}
	}
}

func (p *regoParser) peek() regoTok {
	if p.pos >= len(p.toks) {
		return regoTok{kind: rTokEOF}
	}
	return p.toks[p.pos]
}

func (p *regoParser) next() regoTok {
	tok := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return tok
}

func (p *regoParser) skipSep() {
	for p.peek().kind == rTokNewline || p.peek().kind == rTokSemi {
		p.next()
	}
}

func (p *regoParser) parseDottedPath() (string, bool) {
	first := p.next()
	if first.kind != rTokIdent {
		p.bundle.addUnsupported("rego_syntax_error:expected_ident", true)
		return "", false
	}
	var b strings.Builder
	b.WriteString(first.text)
	for p.peek().kind == rTokDot {
		p.next()
		seg := p.next()
		if seg.kind != rTokIdent {
			p.bundle.addUnsupported("rego_syntax_error:expected_path_segment", true)
			return "", false
		}
		b.WriteByte('.')
		b.WriteString(seg.text)
	}
	return b.String(), true
}

func (p *regoParser) parsePackageHeader() (string, bool) {
	p.skipSep()
	if p.peek().kind != rTokIdent || p.peek().text != "package" {
		p.bundle.addUnsupported("rego_syntax_error:missing_package", true)
		return "", false
	}
	p.next()
	return p.parseDottedPath()
}

func (p *regoParser) parseFile(allowSet, denySet *bool) {
	pkg, ok := p.parsePackageHeader()
	if !ok {
		return
	}
	if p.bundle.PackageName == "" {
		p.bundle.PackageName = pkg
	} else if p.bundle.PackageName != pkg {
		p.bundle.addUnsupported("rego_multiple_packages", true)
		return
	}

	ruleIdx := 0
	for {
		p.skipSep()
		tok := p.peek()
		if tok.kind == rTokEOF {
			return
		}
		if tok.kind != rTokIdent {
			p.bundle.addUnsupported("rego_syntax_error:unexpected_toplevel", true)
			return
		}
		switch tok.text {
		case "import":
			p.next()
			imp, ok := p.parseDottedPath()
			if !ok {
				return
			}
			if !isAllowedRegoImport(imp) {
				if strings.HasPrefix(imp, "data.") || imp == "data" {
					p.bundle.addUnsupported("rego_dynamic_data_import", false)
				} else {
					p.bundle.addUnsupported("rego_unsupported_import:"+imp, false)
				}
				return
			}
			if p.peek().kind == rTokIdent && p.peek().text == "as" {
				p.bundle.addUnsupported("rego_unsupported_import_alias", false)
				return
			}
			if imp == "rego.v1" {
				p.usesRegoV1 = true
			}
		case "default":
			p.next()
			nameTok := p.next()
			if nameTok.kind != rTokIdent {
				p.bundle.addUnsupported("rego_syntax_error:default_name", true)
				return
			}
			op := p.next()
			if op.kind != rTokAssign && op.kind != rTokEq {
				p.bundle.addUnsupported("rego_syntax_error:default_assign", true)
				return
			}
			valTok := p.next()
			if valTok.kind != rTokIdent || (valTok.text != "true" && valTok.text != "false") {
				p.bundle.addUnsupported("rego_unsupported_default:"+nameTok.text, false)
				return
			}
			boolVal := valTok.text == "true"
			switch nameTok.text {
			case "allow":
				if *allowSet && p.bundle.DefaultAllow != boolVal {
					p.bundle.addUnsupported("rego_conflicting_default:allow", false)
					return
				}
				*allowSet = true
				p.bundle.HasAllowDecl = true
				p.bundle.DefaultAllow = boolVal
			case "deny":
				if *denySet && p.bundle.DefaultDeny != boolVal {
					p.bundle.addUnsupported("rego_conflicting_default:deny", false)
					return
				}
				*denySet = true
				p.bundle.HasDenyDecl = true
				p.bundle.DefaultDeny = boolVal
			default:
				p.bundle.addUnsupported("rego_unsupported_default:"+nameTok.text, false)
				return
			}
		default:
			if !p.parseRuleOrHelper(ruleIdx) {
				return
			}
			ruleIdx++
		}
	}
}

func isAllowedRegoImport(imp string) bool {
	switch imp {
	case "rego.v1",
		"future.keywords",
		"future.keywords.if",
		"future.keywords.in",
		"future.keywords.contains",
		"future.keywords.every":
		return true
	default:
		return false
	}
}

func isRegoReservedKeyword(name string) bool {
	switch name {
	case "else", "default", "import", "package", "if", "in", "not", "some",
		"with", "as", "every", "contains", "null", "true", "false":
		return true
	default:
		return false
	}
}

func hasFalsyRegoSetElement(vals []Value) bool {
	for _, v := range vals {
		if (v.Kind == ValueBool && !v.Bool) || v.Kind == ValueMissing {
			return true
		}
	}
	return false
}

// extractRegoPackage parses the leading `package <dotted.path>` header using the same
// lexer and dotted-path rules as full Rego parsing, stopping immediately after the header.
func extractRegoPackage(src string) (string, bool) {
	if strings.ContainsRune(src, 0) {
		return "", false
	}
	toks, lexErr, _ := lexRegoMode(src, true)
	if lexErr != "" {
		return "", false
	}
	tmp := &regoParser{
		toks:   toks,
		bundle: &policyBundle{Format: FormatRego},
	}
	return tmp.parsePackageHeader()
}

func (p *regoParser) parseRuleOrHelper(idx int) bool {
	nameTok := p.next()
	name := nameTok.text
	if name == "data" {
		p.bundle.addUnsupported("rego_dynamic_data", false)
		return false
	}
	if isRegoReservedKeyword(name) {
		p.bundle.addUnsupported("rego_reserved_keyword:"+name, false)
		return false
	}

	if name != "allow" && name != "deny" {
		// Only static literal sets/arrays are supported as helper declarations.
		if name == "input" || name == "rego" || name == "future" {
			p.bundle.addUnsupported("rego_unsupported_rule:"+name, false)
			return false
		}
		op := p.next()
		if op.kind != rTokAssign && op.kind != rTokEq {
			p.bundle.addUnsupported("rego_unsupported_rule:"+name, false)
			return false
		}
		vals, isArray, ok := p.parseLiteralCollection()
		if !ok {
			return false
		}
		if _, dup := p.helpers[name]; dup {
			p.bundle.addUnsupported("rego_conflicting_helper:"+name, false)
			return false
		}
		p.helpers[name] = regoHelper{vals: vals, isArray: isArray}
		return true
	}

	eff := EffectPermit
	if name == "deny" {
		eff = EffectForbid
	}

	var msgVar string
	isPartialSet := false

	switch p.peek().kind {
	case rTokIdent:
		switch p.peek().text {
		case "contains":
			if eff != EffectForbid {
				p.bundle.addUnsupported("rego_unsupported_allow_set", false)
				return false
			}
			p.next()
			isPartialSet = true
			mTok := p.next()
			switch mTok.kind {
			case rTokString:
				// Static string message does not affect authorization decision.
			case rTokIdent:
				if mTok.text == "data" || mTok.text == "input" {
					p.bundle.addUnsupported("rego_unsupported_deny_message", false)
					return false
				}
				if p.peek().kind == rTokDot || p.peek().kind == rTokLParen {
					p.bundle.addUnsupported("rego_call_or_ref_in_deny_message", false)
					return false
				}
				if _, shadows := p.helpers[mTok.text]; shadows {
					p.bundle.addUnsupported("rego_shadowed_helper:"+mTok.text, false)
					return false
				}
				msgVar = mTok.text
				p.msgVars[msgVar] = true
			default:
				p.bundle.addUnsupported("rego_unsupported_deny_message", false)
				return false
			}
		case "if":
			// Handled below.
		default:
			p.bundle.addUnsupported("rego_syntax_error:rule_head", true)
			return false
		}
	case rTokLBracket:
		if eff != EffectForbid {
			p.bundle.addUnsupported("rego_unsupported_allow_set", false)
			return false
		}
		if p.usesRegoV1 {
			p.bundle.addUnsupported("rego_syntax_error:legacy_partial_set_in_v1", true)
			return false
		}
		p.next()
		isPartialSet = true
		mTok := p.next()
		switch mTok.kind {
		case rTokString:
		case rTokIdent:
			if mTok.text == "data" || mTok.text == "input" {
				p.bundle.addUnsupported("rego_unsupported_deny_message", false)
				return false
			}
			if _, shadows := p.helpers[mTok.text]; shadows {
				p.bundle.addUnsupported("rego_shadowed_helper:"+mTok.text, false)
				return false
			}
			msgVar = mTok.text
			p.msgVars[msgVar] = true
		default:
			p.bundle.addUnsupported("rego_unsupported_deny_message", false)
			return false
		}
		if p.next().kind != rTokRBracket {
			p.bundle.addUnsupported("rego_syntax_error:deny_rbracket", true)
			return false
		}
	case rTokAssign, rTokEq:
		p.next()
		valTok := p.next()
		if valTok.kind != rTokIdent || valTok.text != "true" {
			p.bundle.addUnsupported("rego_"+name+"_non_true_rule", false)
			return false
		}
		if p.peek().kind == rTokNewline || p.peek().kind == rTokSemi || p.peek().kind == rTokEOF {
			p.skipSep()
			if p.peek().kind == rTokIdent && p.peek().text == "else" {
				p.bundle.addUnsupported("rego_else_clause", false)
				return false
			}
			r := rule{
				ID:     fmt.Sprintf("%s#%d:%s", p.file, idx+1, name),
				Effect: eff,
				When:   []*expr{{Kind: exprBool, BoolVal: true}},
			}
			p.addRule(r)
			return true
		}
	case rTokLParen:
		p.bundle.addUnsupported("rego_rule_function:"+name, false)
		return false
	case rTokEOF, rTokString, rTokInt, rTokLBrace, rTokRBrace, rTokRBracket, rTokRParen,
		rTokComma, rTokSemi, rTokDot, rTokColon, rTokEqEq, rTokNeq, rTokOther, rTokNewline:
		// Handled by rule-body validation below.
	}

	hasIf := false
	if p.peek().kind == rTokIdent && p.peek().text == "if" {
		hasIf = true
		p.next()
	}

	if p.peek().kind != rTokLBrace {
		p.bundle.addUnsupported("rego_syntax_error:expected_rule_body", true)
		return false
	}
	if p.usesRegoV1 && !hasIf {
		p.bundle.addUnsupported("rego_syntax_error:missing_if_in_v1", true)
		return false
	}
	p.next()

	conds, ok := p.parseRuleBody(msgVar, isPartialSet)
	if !ok {
		return false
	}

	p.skipSep()
	if p.peek().kind == rTokIdent && p.peek().text == "else" {
		p.bundle.addUnsupported("rego_else_clause", false)
		return false
	}

	r := rule{
		ID:     fmt.Sprintf("%s#%d:%s", p.file, idx+1, name),
		Effect: eff,
		When:   conds,
	}
	p.addRule(r)
	return true
}

func (p *regoParser) addRule(r rule) {
	if r.Effect == EffectPermit {
		p.bundle.HasAllowRule = true
	} else {
		p.bundle.HasDenyRule = true
	}
	p.bundle.Rules = append(p.bundle.Rules, r)
}

func (p *regoParser) parseRuleBody(msgVar string, allowMsgAssign bool) ([]*expr, bool) {
	var conds []*expr
	msgAssigned := false
	for {
		p.skipSep()
		if p.peek().kind == rTokRBrace {
			p.next()
			if allowMsgAssign && msgVar != "" && !msgAssigned {
				p.bundle.addUnsupported("rego_unbound_deny_message", false)
				return nil, false
			}
			if len(conds) == 0 && !msgAssigned {
				p.bundle.addUnsupported("rego_syntax_error:empty_rule_body", true)
				return nil, false
			}
			if len(conds) == 0 {
				return []*expr{{Kind: exprBool, BoolVal: true}}, true
			}
			return conds, true
		}
		if p.peek().kind == rTokEOF {
			p.bundle.addUnsupported("rego_syntax_error:unterminated_body", true)
			return nil, false
		}

		// Allow `msg := "literal"` inside `deny contains msg if { ... }`.
		if allowMsgAssign && msgVar != "" && p.peek().kind == rTokIdent && p.peek().text == msgVar &&
			p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == rTokAssign {
			if msgAssigned {
				p.bundle.addUnsupported("rego_duplicate_msg_binding", false)
				return nil, false
			}
			p.next() // msgVar
			p.next() // :=
			lit := p.next()
			if lit.kind != rTokString {
				p.bundle.addUnsupported("rego_non_literal_deny_message", false)
				return nil, false
			}
			msgAssigned = true
			continue
		}

		e, ok := p.parseBodyStmt()
		if !ok {
			return nil, false
		}
		if p.peek().kind == rTokIdent && p.peek().text == "with" {
			p.bundle.addUnsupported("rego_with_clause", false)
			return nil, false
		}
		conds = append(conds, e)
		if p.peek().kind != rTokNewline && p.peek().kind != rTokSemi && p.peek().kind != rTokRBrace {
			p.bundle.addUnsupported("rego_syntax_error:expected_stmt_sep", true)
			return nil, false
		}
	}
}

func (p *regoParser) parseBodyStmt() (*expr, bool) {
	negated := false
	if p.peek().kind == rTokIdent && p.peek().text == "not" {
		negated = true
		p.next()
	}

	lhs, ok := p.parseRegoOperand()
	if !ok {
		return nil, false
	}

	var e *expr
	tok := p.peek()
	switch {
	case tok.kind == rTokEqEq || tok.kind == rTokEq || tok.kind == rTokNeq:
		op := p.next().kind
		rhs, ok := p.parseRegoOperand()
		if !ok {
			return nil, false
		}
		e, ok = p.buildRegoCompare(op != rTokNeq, lhs, rhs)
		if !ok {
			return nil, false
		}
	case tok.kind == rTokIdent && tok.text == "in":
		p.next()
		rhs, ok := p.parseRegoMembershipRHS()
		if !ok {
			return nil, false
		}
		if lhs.kind != rOpInput {
			p.bundle.addUnsupported("rego_unsupported_in_lhs", false)
			return nil, false
		}
		e = &expr{Kind: exprAttrIn, AttrKey: lhs.path, Values: rhs}
	case tok.kind == rTokOther:
		p.bundle.addUnsupported("rego_arithmetic_or_comparison:"+tok.text, false)
		return nil, false
	case tok.kind == rTokAssign:
		p.bundle.addUnsupported("rego_local_binding", false)
		return nil, false
	default:
		switch lhs.kind {
		case rOpInput:
			e = &expr{Kind: exprAttrBareBool, AttrKey: lhs.path}
		case rOpLit:
			if lhs.val.Kind == ValueBool {
				e = &expr{Kind: exprBool, BoolVal: lhs.val.Bool}
			} else {
				p.bundle.addUnsupported("rego_unsupported_stmt", false)
				return nil, false
			}
		case rOpIndexedMember:
			if lhs.path == "" {
				p.bundle.addUnsupported("rego_wildcard_array_index", false)
				return nil, false
			}
			e = &expr{Kind: exprAttrIn, AttrKey: lhs.path, Values: lhs.vals}
		default:
			p.bundle.addUnsupported("rego_unsupported_stmt", false)
			return nil, false
		}
	}

	if negated {
		return &expr{Kind: exprNot, Left: e}, true
	}
	return e, true
}

type regoOpKind int

const (
	rOpInput regoOpKind = iota
	rOpLit
	rOpIndexedMember
)

type regoOperand struct {
	kind regoOpKind
	path string
	val  Value
	vals []Value
}

func (p *regoParser) parseRegoOperand() (regoOperand, bool) {
	tok := p.peek()
	switch tok.kind {
	case rTokString:
		p.next()
		return regoOperand{kind: rOpLit, val: stringValue(tok.text)}, true
	case rTokInt:
		p.next()
		n, err := strconv.ParseInt(tok.text, 10, 64)
		if err != nil {
			p.bundle.addUnsupported("rego_syntax_error:int_overflow", true)
			return regoOperand{}, false
		}
		return regoOperand{kind: rOpLit, val: intValue(n)}, true
	case rTokLBrace, rTokLBracket:
		// Check for comprehension marker '|' inside collection.
		vals, isArray, ok := p.parseLiteralCollection()
		if !ok {
			return regoOperand{}, false
		}
		if p.peek().kind == rTokLBracket {
			p.next()
			if p.peek().kind == rTokIdent && p.peek().text == "_" {
				p.bundle.addUnsupported("rego_wildcard_array_index", false)
				return regoOperand{}, false
			}
			if isArray {
				// Array indexing looks up by 0-based index, not value membership.
				p.bundle.addUnsupported("rego_dynamic_array_index", false)
				return regoOperand{}, false
			}
			if hasFalsyRegoSetElement(vals) {
				// In OPA, indexed set lookup evaluates to the element itself, so `false`/`null` is falsy.
				p.bundle.addUnsupported("rego_indexed_set_false_or_null", false)
				return regoOperand{}, false
			}
			inner, ok := p.parseInputPath()
			if !ok {
				return regoOperand{}, false
			}
			if p.next().kind != rTokRBracket {
				p.bundle.addUnsupported("rego_syntax_error:expected_rbracket", true)
				return regoOperand{}, false
			}
			return regoOperand{kind: rOpIndexedMember, path: inner, vals: vals}, true
		}
		p.bundle.addUnsupported("rego_unsupported_collection_expr", false)
		return regoOperand{}, false
	case rTokIdent:
		switch tok.text {
		case "true":
			p.next()
			return regoOperand{kind: rOpLit, val: boolValue(true)}, true
		case "false":
			p.next()
			return regoOperand{kind: rOpLit, val: boolValue(false)}, true
		case "data":
			p.bundle.addUnsupported("rego_dynamic_data", false)
			return regoOperand{}, false
		case "every", "some", "with", "else", "null":
			p.bundle.addUnsupported("rego_keyword:"+tok.text, false)
			return regoOperand{}, false
		case "input":
			pathStr, ok := p.parseInputPath()
			if !ok {
				return regoOperand{}, false
			}
			return regoOperand{kind: rOpInput, path: pathStr}, true
		default:
			name, ok := p.parseDottedPath()
			if !ok {
				return regoOperand{}, false
			}
			if p.peek().kind == rTokLParen {
				p.bundle.addUnsupported("rego_call:"+name, false)
				return regoOperand{}, false
			}
			if h, exists := p.helpers[name]; exists {
				if p.peek().kind == rTokLBracket {
					p.next()
					if p.peek().kind == rTokIdent && p.peek().text == "_" {
						p.bundle.addUnsupported("rego_wildcard_array_index", false)
						return regoOperand{}, false
					}
					if h.isArray {
						// Array indexing looks up by 0-based index, not value membership.
						p.bundle.addUnsupported("rego_dynamic_array_index", false)
						return regoOperand{}, false
					}
					if hasFalsyRegoSetElement(h.vals) {
						// In OPA, indexed set lookup evaluates to the element itself, so `false`/`null` is falsy.
						p.bundle.addUnsupported("rego_indexed_set_false_or_null", false)
						return regoOperand{}, false
					}
					if p.peek().kind == rTokIdent && p.peek().text == "input" {
						inner, ok := p.parseInputPath()
						if !ok {
							return regoOperand{}, false
						}
						if p.next().kind != rTokRBracket {
							p.bundle.addUnsupported("rego_syntax_error:expected_rbracket", true)
							return regoOperand{}, false
						}
						return regoOperand{kind: rOpIndexedMember, path: inner, vals: h.vals}, true
					}
					p.bundle.addUnsupported("rego_unsupported_index:"+name, false)
					return regoOperand{}, false
				}
			}
			p.bundle.addUnsupported("rego_unknown_ref:"+name, false)
			return regoOperand{}, false
		}
	default:
		p.bundle.addUnsupported("rego_syntax_error:unexpected_operand", true)
		return regoOperand{}, false
	}
}

func (p *regoParser) parseInputPath() (string, bool) {
	if tok := p.next(); tok.kind != rTokIdent || tok.text != "input" {
		p.bundle.addUnsupported("rego_syntax_error:expected_input", true)
		return "", false
	}
	if p.peek().kind != rTokDot {
		p.bundle.addUnsupported("rego_bare_input_ref", false)
		return "", false
	}
	var parts []string
	for p.peek().kind == rTokDot {
		p.next()
		seg := p.next()
		if seg.kind != rTokIdent {
			p.bundle.addUnsupported("rego_syntax_error:input_segment", true)
			return "", false
		}
		parts = append(parts, seg.text)
	}
	if p.peek().kind == rTokLBracket {
		p.bundle.addUnsupported("rego_dynamic_input_index", false)
		return "", false
	}
	return encodeAttrKey(parts), true
}

func (p *regoParser) parseRegoMembershipRHS() ([]Value, bool) {
	if p.peek().kind == rTokLBrace || p.peek().kind == rTokLBracket {
		vals, _, ok := p.parseLiteralCollection()
		return vals, ok
	}
	name, ok := p.parseDottedPath()
	if !ok {
		return nil, false
	}
	if strings.HasPrefix(name, "data.") || name == "data" {
		p.bundle.addUnsupported("rego_dynamic_data", false)
		return nil, false
	}
	if p.peek().kind == rTokLParen {
		p.bundle.addUnsupported("rego_call:"+name, false)
		return nil, false
	}
	h, exists := p.helpers[name]
	if !exists {
		p.bundle.addUnsupported("rego_unknown_set:"+name, false)
		return nil, false
	}
	return h.vals, true
}

func (p *regoParser) parseLiteralCollection() ([]Value, bool, bool) {
	openTok := p.next()
	var closeKind regoTokKind
	isArray := false
	switch openTok.kind {
	case rTokLBrace:
		closeKind = rTokRBrace
	case rTokLBracket:
		closeKind = rTokRBracket
		isArray = true
	default:
		p.bundle.addUnsupported("rego_syntax_error:expected_collection", true)
		return nil, false, false
	}

	var vals []Value
	for {
		p.skipSep()
		if p.peek().kind == closeKind {
			p.next()
			return vals, isArray, true
		}
		if p.peek().kind == rTokEOF {
			p.bundle.addUnsupported("rego_syntax_error:unterminated_collection", true)
			return nil, false, false
		}
		tok := p.next()
		var v Value
		switch tok.kind {
		case rTokString:
			v = stringValue(tok.text)
		case rTokInt:
			n, err := strconv.ParseInt(tok.text, 10, 64)
			if err != nil {
				p.bundle.addUnsupported("rego_syntax_error:int_overflow", true)
				return nil, false, false
			}
			v = intValue(n)
		case rTokIdent:
			switch tok.text {
			case "true":
				v = boolValue(true)
			case "false":
				v = boolValue(false)
			case "data":
				p.bundle.addUnsupported("rego_dynamic_data", false)
				return nil, false, false
			default:
				p.bundle.addUnsupported("rego_comprehension_or_nonliteral", false)
				return nil, false, false
			}
		default:
			p.bundle.addUnsupported("rego_comprehension_or_nonliteral", false)
			return nil, false, false
		}
		if p.peek().kind == rTokOther && p.peek().text == "|" {
			p.bundle.addUnsupported("rego_comprehension", false)
			return nil, false, false
		}
		if p.peek().kind == rTokColon {
			p.bundle.addUnsupported("rego_object_literal_or_comprehension", false)
			return nil, false, false
		}
		vals = append(vals, v)
		if p.peek().kind == rTokComma {
			p.next()
			continue
		}
		p.skipSep()
		if p.peek().kind != closeKind {
			if p.peek().kind == rTokOther && p.peek().text == "|" {
				p.bundle.addUnsupported("rego_comprehension", false)
			} else {
				p.bundle.addUnsupported("rego_syntax_error:expected_comma_or_close", true)
			}
			return nil, false, false
		}
	}
}

func (p *regoParser) buildRegoCompare(eq bool, lhs, rhs regoOperand) (*expr, bool) {
	if lhs.kind == rOpLit && rhs.kind == rOpInput {
		lhs, rhs = rhs, lhs
	}
	if lhs.kind == rOpInput && rhs.kind == rOpLit {
		k := exprAttrEq
		if !eq {
			k = exprAttrNeq
		}
		return &expr{Kind: k, AttrKey: lhs.path, Value: rhs.val}, true
	}
	if eq && lhs.kind == rOpInput && rhs.kind == rOpIndexedMember && rhs.path == "" {
		return &expr{Kind: exprAttrIn, AttrKey: lhs.path, Values: rhs.vals}, true
	}
	if eq && lhs.kind == rOpIndexedMember && lhs.path == "" && rhs.kind == rOpInput {
		return &expr{Kind: exprAttrIn, AttrKey: rhs.path, Values: lhs.vals}, true
	}
	p.bundle.addUnsupported("rego_dynamic_comparison", false)
	return nil, false
}
