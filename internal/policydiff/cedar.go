package policydiff

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type cedarTokKind int

const (
	cTokEOF cedarTokKind = iota
	cTokIdent
	cTokString
	cTokInt
	cTokLParen
	cTokRParen
	cTokLBrace
	cTokRBrace
	cTokLBracket
	cTokRBracket
	cTokComma
	cTokSemi
	cTokDot
	cTokColonColon
	cTokAt
	cTokQuestion
	cTokEqEq
	cTokNeq
	cTokAndAnd
	cTokOrOr
	cTokBang
	cTokOther
)

type cedarTok struct {
	kind cedarTokKind
	text string
	pos  int
}

func lexCedar(src string) ([]cedarTok, string, bool) {
	var toks []cedarTok
	i := 0
	for i < len(src) {
		b := src[i]
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			i++
			continue
		}
		if b == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' && src[i] != '\r' {
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				return nil, "cedar_syntax_error:block_comment", true
			}
		}
		switch b {
		case '(':
			toks = append(toks, cedarTok{cTokLParen, "(", i})
			i++
		case ')':
			toks = append(toks, cedarTok{cTokRParen, ")", i})
			i++
		case '{':
			toks = append(toks, cedarTok{cTokLBrace, "{", i})
			i++
		case '}':
			toks = append(toks, cedarTok{cTokRBrace, "}", i})
			i++
		case '[':
			toks = append(toks, cedarTok{cTokLBracket, "[", i})
			i++
		case ']':
			toks = append(toks, cedarTok{cTokRBracket, "]", i})
			i++
		case ',':
			toks = append(toks, cedarTok{cTokComma, ",", i})
			i++
		case ';':
			toks = append(toks, cedarTok{cTokSemi, ";", i})
			i++
		case '.':
			toks = append(toks, cedarTok{cTokDot, ".", i})
			i++
		case '@':
			toks = append(toks, cedarTok{cTokAt, "@", i})
			i++
		case '?':
			toks = append(toks, cedarTok{cTokQuestion, "?", i})
			i++
		case ':':
			if i+1 < len(src) && src[i+1] == ':' {
				toks = append(toks, cedarTok{cTokColonColon, "::", i})
				i += 2
			} else {
				toks = append(toks, cedarTok{cTokOther, ":", i})
				i++
			}
		case '=':
			if i+1 < len(src) && src[i+1] == '=' {
				toks = append(toks, cedarTok{cTokEqEq, "==", i})
				i += 2
			} else {
				return nil, "cedar_syntax_error:single_equals", true
			}
		case '!':
			if i+1 < len(src) && src[i+1] == '=' {
				toks = append(toks, cedarTok{cTokNeq, "!=", i})
				i += 2
			} else {
				toks = append(toks, cedarTok{cTokBang, "!", i})
				i++
			}
		case '&':
			if i+1 < len(src) && src[i+1] == '&' {
				toks = append(toks, cedarTok{cTokAndAnd, "&&", i})
				i += 2
			} else {
				return nil, "cedar_syntax_error:single_ampersand", true
			}
		case '|':
			if i+1 < len(src) && src[i+1] == '|' {
				toks = append(toks, cedarTok{cTokOrOr, "||", i})
				i += 2
			} else {
				return nil, "cedar_syntax_error:single_pipe", true
			}
		case '"':
			s, next, ok := scanCedarString(src, i)
			if !ok {
				return nil, "cedar_syntax_error:invalid_string", true
			}
			toks = append(toks, cedarTok{cTokString, s, i})
			i = next
		case '-', '+', '*', '/', '%', '<', '>':
			if b == '-' && i+1 < len(src) && src[i+1] >= '0' && src[i+1] <= '9' {
				start := i
				i++
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				toks = append(toks, cedarTok{cTokInt, src[start:i], start})
			} else {
				op := string(b)
				if (b == '<' || b == '>') && i+1 < len(src) && src[i+1] == '=' {
					op = src[i : i+2]
					i += 2
				} else {
					i++
				}
				toks = append(toks, cedarTok{cTokOther, op, i})
			}
		default:
			switch {
			case b >= '0' && b <= '9':
				start := i
				for i < len(src) && src[i] >= '0' && src[i] <= '9' {
					i++
				}
				toks = append(toks, cedarTok{cTokInt, src[start:i], start})
			case isIdentStart(b):
				start := i
				i++
				for i < len(src) && isIdentCont(src[i]) {
					i++
				}
				toks = append(toks, cedarTok{cTokIdent, src[start:i], start})
			default:
				r, size := utf8.DecodeRuneInString(src[i:])
				if r == utf8.RuneError && size == 1 {
					return nil, "cedar_syntax_error:invalid_utf8", true
				}
				if unicode.IsSpace(r) {
					i += size
					continue
				}
				return nil, "cedar_syntax_error:unexpected_char", true
			}
		}
	}
	toks = append(toks, cedarTok{cTokEOF, "", len(src)})
	return toks, "", false
}

func scanCedarString(src string, start int) (string, int, bool) {
	var b strings.Builder
	i := start + 1
	for i < len(src) {
		ch := src[i]
		if ch == '"' {
			out := b.String()
			if !utf8.ValidString(out) {
				return "", 0, false
			}
			return out, i + 1, true
		}
		if ch == '\n' || ch == '\r' || ch == 0 {
			return "", 0, false
		}
		if ch == '\\' {
			i++
			if i >= len(src) {
				return "", 0, false
			}
			switch src[i] {
			case '"':
				b.WriteByte('"')
				i++
			case '\\':
				b.WriteByte('\\')
				i++
			case 'n':
				b.WriteByte('\n')
				i++
			case 'r':
				b.WriteByte('\r')
				i++
			case 't':
				b.WriteByte('\t')
				i++
			case '0':
				b.WriteByte(0)
				i++
			case '\'':
				b.WriteByte('\'')
				i++
			case 'x':
				if i+2 >= len(src) {
					return "", 0, false
				}
				val, err := strconv.ParseUint(src[i+1:i+3], 16, 8)
				if err != nil || val > 0x7f {
					return "", 0, false
				}
				b.WriteByte(byte(val))
				i += 3
			case 'u':
				if i+1 >= len(src) || src[i+1] != '{' {
					return "", 0, false
				}
				end := strings.IndexByte(src[i+2:], '}')
				if end <= 0 || end > 6 {
					return "", 0, false
				}
				hexStr := src[i+2 : i+2+end]
				val, err := strconv.ParseUint(hexStr, 16, 32)
				if err != nil || val > utf8.MaxRune {
					return "", 0, false
				}
				r := rune(val)
				if !utf8.ValidRune(r) {
					return "", 0, false
				}
				b.WriteRune(r)
				i += 2 + end + 1
			default:
				return "", 0, false
			}
			continue
		}
		b.WriteByte(ch)
		i++
	}
	return "", 0, false
}

func isIdentStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isIdentCont(b byte) bool {
	return isIdentStart(b) || (b >= '0' && b <= '9')
}

type cedarParser struct {
	toks   []cedarTok
	pos    int
	file   string
	bundle *policyBundle
}

func parseCedarFile(fileName, content string, out *policyBundle) {
	out.Format = FormatCedar
	out.Files++
	if strings.ContainsRune(content, 0) {
		out.addUnsupported("cedar_syntax_error:nul_byte", true)
		return
	}
	toks, lexErr, incomplete := lexCedar(content)
	if lexErr != "" {
		out.addUnsupported(lexErr, incomplete)
		return
	}
	p := &cedarParser{
		toks:   toks,
		file:   fileName,
		bundle: out,
	}
	policyIdx := 0
	for p.peek().kind != cTokEOF {
		r, ok := p.parsePolicy(policyIdx)
		if !ok {
			return
		}
		out.Rules = append(out.Rules, r)
		policyIdx++
	}
}

func (p *cedarParser) peek() cedarTok {
	if p.pos >= len(p.toks) {
		return cedarTok{kind: cTokEOF}
	}
	return p.toks[p.pos]
}

func (p *cedarParser) next() cedarTok {
	tok := p.peek()
	if p.pos < len(p.toks) {
		p.pos++
	}
	return tok
}

func (p *cedarParser) fail(tag string, incomplete bool) {
	p.bundle.addUnsupported(tag, incomplete)
}

func (p *cedarParser) parsePolicy(idx int) (rule, bool) {
	var r rule
	id := fmt.Sprintf("%s#%d", p.file, idx+1)

	for p.peek().kind == cTokAt {
		p.next()
		nameTok := p.next()
		if nameTok.kind != cTokIdent {
			p.fail("cedar_syntax_error:annotation_name", true)
			return r, false
		}
		if p.peek().kind != cTokLParen {
			p.fail("cedar_syntax_error:annotation_lparen", true)
			return r, false
		}
		p.next()
		valTok := p.next()
		if valTok.kind != cTokString {
			p.fail("cedar_syntax_error:annotation_string", true)
			return r, false
		}
		if p.peek().kind != cTokRParen {
			p.fail("cedar_syntax_error:annotation_rparen", true)
			return r, false
		}
		p.next()
		if nameTok.text == "id" && valTok.text != "" {
			id = valTok.text
		}
	}
	r.ID = id

	effTok := p.next()
	switch {
	case effTok.kind == cTokIdent && effTok.text == "permit":
		r.Effect = EffectPermit
	case effTok.kind == cTokIdent && effTok.text == "forbid":
		r.Effect = EffectForbid
	default:
		p.fail("cedar_syntax_error:expected_effect", true)
		return r, false
	}

	if p.next().kind != cTokLParen {
		p.fail("cedar_syntax_error:expected_lparen", true)
		return r, false
	}

	for i, wantSlot := range allSlots {
		if i > 0 {
			if p.next().kind != cTokComma {
				p.fail("cedar_syntax_error:expected_comma", true)
				return r, false
			}
		}
		sc, ok := p.parseSlotConstraint(wantSlot)
		if !ok {
			return r, false
		}
		r.Constraints[i] = sc
	}
	if p.peek().kind == cTokComma {
		p.next()
	}
	if p.next().kind != cTokRParen {
		p.fail("cedar_syntax_error:expected_rparen", true)
		return r, false
	}

	for {
		tok := p.peek()
		if tok.kind == cTokSemi {
			p.next()
			return r, true
		}
		if tok.kind == cTokIdent && (tok.text == "when" || tok.text == "unless") {
			clauseKind := p.next().text
			if p.next().kind != cTokLBrace {
				p.fail("cedar_syntax_error:expected_lbrace", true)
				return r, false
			}
			e, ok := p.parseOr(0)
			if !ok {
				return r, false
			}
			if p.next().kind != cTokRBrace {
				p.fail("cedar_syntax_error:expected_rbrace", true)
				return r, false
			}
			if clauseKind == "when" {
				r.When = append(r.When, e)
			} else {
				r.Unless = append(r.Unless, e)
			}
			continue
		}
		p.fail("cedar_syntax_error:expected_clause_or_semicolon", true)
		return r, false
	}
}

func (p *cedarParser) parseSlotConstraint(want Slot) (slotConstraint, bool) {
	sc := slotConstraint{Slot: want}
	tok := p.next()
	if tok.kind != cTokIdent || tok.text != string(want) {
		p.fail("cedar_syntax_error:expected_slot_"+string(want), true)
		return sc, false
	}
	if p.peek().kind == cTokComma || p.peek().kind == cTokRParen {
		return sc, true
	}
	if p.peek().kind == cTokIdent && p.peek().text == "is" {
		if want == SlotAction {
			p.fail("cedar_syntax_error:action_is", true)
			return sc, false
		}
		p.next()
		typeName, ok := p.parseEntityType()
		if !ok {
			return sc, false
		}
		sc.HasIs = true
		sc.IsType = typeName
		if p.peek().kind == cTokComma || p.peek().kind == cTokRParen {
			return sc, true
		}
	}
	opTok := p.next()
	switch {
	case opTok.kind == cTokEqEq:
		if sc.HasIs {
			p.fail("cedar_syntax_error:is_with_eq", true)
			return sc, false
		}
		if p.peek().kind == cTokQuestion {
			p.fail("cedar_template_slot", false)
			return sc, false
		}
		ent, ok := p.parseEntityRef()
		if !ok {
			return sc, false
		}
		sc.Op = slotOpEq
		sc.Entities = []Entity{ent}
		return sc, true
	case opTok.kind == cTokIdent && opTok.text == "in":
		if p.peek().kind == cTokQuestion {
			p.fail("cedar_template_slot", false)
			return sc, false
		}
		if p.peek().kind == cTokLBracket {
			if want != SlotAction {
				p.fail("cedar_syntax_error:"+string(want)+"_in_list", true)
				return sc, false
			}
			ents, ok := p.parseEntityList()
			if !ok {
				return sc, false
			}
			sc.Op = slotOpIn
			sc.Entities = ents
			return sc, true
		}
		ent, ok := p.parseEntityRef()
		if !ok {
			return sc, false
		}
		sc.Op = slotOpIn
		sc.Entities = []Entity{ent}
		return sc, true
	default:
		p.fail("cedar_syntax_error:unsupported_slot_op", true)
		return sc, false
	}
}

func (p *cedarParser) parseEntityType() (string, bool) {
	first := p.next()
	if first.kind != cTokIdent {
		p.fail("cedar_syntax_error:entity_type", true)
		return "", false
	}
	var b strings.Builder
	b.WriteString(first.text)
	for p.peek().kind == cTokColonColon {
		// Look ahead: if followed by string, this "::" terminates the type name.
		if p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == cTokString {
			break
		}
		p.next()
		seg := p.next()
		if seg.kind != cTokIdent {
			p.fail("cedar_syntax_error:entity_namespace", true)
			return "", false
		}
		b.WriteString("::")
		b.WriteString(seg.text)
	}
	return b.String(), true
}

func (p *cedarParser) parseEntityRef() (Entity, bool) {
	typeName, ok := p.parseEntityType()
	if !ok {
		return Entity{}, false
	}
	if p.next().kind != cTokColonColon {
		p.fail("cedar_syntax_error:entity_coloncolon", true)
		return Entity{}, false
	}
	idTok := p.next()
	if idTok.kind != cTokString {
		p.fail("cedar_syntax_error:entity_id", true)
		return Entity{}, false
	}
	return Entity{Type: typeName, ID: idTok.text}, true
}

func (p *cedarParser) parseEntityList() ([]Entity, bool) {
	if p.next().kind != cTokLBracket {
		p.fail("cedar_syntax_error:expected_lbracket", true)
		return nil, false
	}
	var ents []Entity
	for p.peek().kind != cTokRBracket {
		if p.peek().kind == cTokQuestion {
			p.fail("cedar_template_slot", false)
			return nil, false
		}
		ent, ok := p.parseEntityRef()
		if !ok {
			return nil, false
		}
		ents = append(ents, ent)
		if p.peek().kind == cTokComma {
			p.next()
			continue
		}
		break
	}
	if p.next().kind != cTokRBracket {
		p.fail("cedar_syntax_error:expected_rbracket", true)
		return nil, false
	}
	return ents, true
}

type cedarTermKind int

const (
	cTermBool cedarTermKind = iota
	cTermLit
	cTermSlot
	cTermAttr
	cTermLitList
	cTermEntityList
)

type cedarTerm struct {
	kind     cedarTermKind
	boolVal  bool
	val      Value
	slot     Slot
	attrKey  string
	attrName string
	vals     []Value
	ents     []Entity
}

const maxPolicyExprDepth = 64

func (p *cedarParser) parseOr(depth int) (*expr, bool) {
	if depth > maxPolicyExprDepth {
		p.fail("cedar_syntax_error:nesting_depth", true)
		return nil, false
	}
	left, ok := p.parseAnd(depth + 1)
	if !ok {
		return nil, false
	}
	for p.peek().kind == cTokOrOr {
		p.next()
		right, ok := p.parseAnd(depth + 1)
		if !ok {
			return nil, false
		}
		left = &expr{Kind: exprOr, Left: left, Right: right}
	}
	return left, true
}

func (p *cedarParser) parseAnd(depth int) (*expr, bool) {
	left, ok := p.parseUnary(depth + 1)
	if !ok {
		return nil, false
	}
	for p.peek().kind == cTokAndAnd {
		p.next()
		right, ok := p.parseUnary(depth + 1)
		if !ok {
			return nil, false
		}
		left = &expr{Kind: exprAnd, Left: left, Right: right}
	}
	return left, true
}

func (p *cedarParser) parseUnary(depth int) (*expr, bool) {
	if depth > maxPolicyExprDepth {
		p.fail("cedar_syntax_error:nesting_depth", true)
		return nil, false
	}
	if p.peek().kind == cTokBang {
		p.next()
		// Cedar binds unary `!` tighter than relations (`==`, `!=`, `<`, `in`, `has`, `like`, `is`),
		// so unparenthesized relations after `!` must fail closed instead of negating the relation.
		inner, ok := p.parseNegatedOperand(depth + 1)
		if !ok {
			return nil, false
		}
		if isCedarRelationOrOther(p.peek()) {
			p.fail("cedar_unary_bang_precedence", false)
			return nil, false
		}
		return &expr{Kind: exprNot, Left: inner}, true
	}
	return p.parsePrimaryExpr(depth+1, true)
}

func (p *cedarParser) parseNegatedOperand(depth int) (*expr, bool) {
	if depth > maxPolicyExprDepth {
		p.fail("cedar_syntax_error:nesting_depth", true)
		return nil, false
	}
	if p.peek().kind == cTokBang {
		p.next()
		inner, ok := p.parseNegatedOperand(depth + 1)
		if !ok {
			return nil, false
		}
		return &expr{Kind: exprNot, Left: inner}, true
	}
	return p.parsePrimaryExpr(depth+1, false)
}

func isCedarRelationOrOther(tok cedarTok) bool {
	switch tok.kind {
	case cTokEqEq, cTokNeq, cTokOther:
		return true
	case cTokIdent:
		return tok.text == "in" || tok.text == "has" || tok.text == "like" || tok.text == "is"
	default:
		return false
	}
}

func cedarTermToBoolExpr(p *cedarParser, lhs cedarTerm) (*expr, bool) {
	switch lhs.kind {
	case cTermBool:
		return &expr{Kind: exprBool, BoolVal: lhs.boolVal}, true
	case cTermAttr:
		return &expr{Kind: exprAttrBareBool, AttrKey: lhs.attrKey}, true
	default:
		p.fail("cedar_unsupported_expr", false)
		return nil, false
	}
}

func (p *cedarParser) parsePrimaryExpr(depth int, allowRelation bool) (*expr, bool) {
	if p.peek().kind == cTokLParen {
		p.next()
		inner, ok := p.parseOr(depth + 1)
		if !ok {
			return nil, false
		}
		if p.next().kind != cTokRParen {
			p.fail("cedar_syntax_error:expected_rparen", true)
			return nil, false
		}
		return inner, true
	}
	if p.peek().kind == cTokIdent && p.peek().text == "if" {
		p.fail("cedar_if_then_else", false)
		return nil, false
	}
	lhs, ok := p.parseTerm()
	if !ok {
		return nil, false
	}
	tok := p.peek()
	if tok.kind == cTokDot && lhs.kind == cTermLitList {
		// Method calls bind tighter than unary `!`, so allow `![...].contains(attr)`.
		p.next()
		mTok := p.next()
		if mTok.kind == cTokIdent && mTok.text == "contains" && p.peek().kind == cTokLParen {
			p.next()
			arg, ok := p.parseTerm()
			if !ok {
				return nil, false
			}
			if p.next().kind != cTokRParen {
				p.fail("cedar_syntax_error:contains_rparen", true)
				return nil, false
			}
			if arg.kind != cTermAttr {
				p.fail("cedar_method:contains", false)
				return nil, false
			}
			return &expr{Kind: exprAttrIn, AttrKey: arg.attrKey, Values: lhs.vals}, true
		}
		p.fail("cedar_method:"+mTok.text, false)
		return nil, false
	}
	if !allowRelation {
		if isCedarRelationOrOther(tok) {
			p.fail("cedar_unary_bang_precedence", false)
			return nil, false
		}
		return cedarTermToBoolExpr(p, lhs)
	}
	switch {
	case tok.kind == cTokEqEq || tok.kind == cTokNeq:
		op := p.next().kind
		rhs, ok := p.parseTerm()
		if !ok {
			return nil, false
		}
		return buildCedarEqExpr(p, op == cTokEqEq, lhs, rhs)
	case tok.kind == cTokIdent && tok.text == "in":
		p.next()
		rhs, ok := p.parseTerm()
		if !ok {
			return nil, false
		}
		return buildCedarInExpr(p, lhs, rhs)
	case tok.kind == cTokIdent && tok.text == "has":
		p.next()
		attrTok := p.next()
		if attrTok.kind == cTokString || attrTok.kind == cTokIdent {
			if lhs.kind != cTermSlot {
				p.fail("cedar_unsupported_has_target", false)
				return nil, false
			}
			return &expr{Kind: exprAttrHas, AttrKey: encodeAttrKey([]string{string(lhs.slot), attrTok.text})}, true
		}
		p.fail("cedar_syntax_error:has_attr", true)
		return nil, false
	case tok.kind == cTokIdent && tok.text == "is":
		p.next()
		typeName, ok := p.parseEntityType()
		if !ok {
			return nil, false
		}
		if lhs.kind != cTermSlot {
			p.fail("cedar_unsupported_is_target", false)
			return nil, false
		}
		return &expr{Kind: exprSlotIs, Slot: lhs.slot, TypeName: typeName}, true
	case tok.kind == cTokIdent && tok.text == "like":
		p.fail("cedar_like_pattern", false)
		return nil, false
	case tok.kind == cTokOther:
		p.fail("cedar_ordering_or_arithmetic:"+tok.text, false)
		return nil, false
	default:
		return cedarTermToBoolExpr(p, lhs)
	}
}

func (p *cedarParser) parseTerm() (cedarTerm, bool) {
	tok := p.peek()
	switch tok.kind {
	case cTokQuestion:
		p.fail("cedar_template_slot", false)
		return cedarTerm{}, false
	case cTokString:
		p.next()
		return cedarTerm{kind: cTermLit, val: stringValue(tok.text)}, true
	case cTokInt:
		p.next()
		n, err := strconv.ParseInt(tok.text, 10, 64)
		if err != nil {
			p.fail("cedar_syntax_error:int_overflow", true)
			return cedarTerm{}, false
		}
		return cedarTerm{kind: cTermLit, val: intValue(n)}, true
	case cTokLBracket:
		return p.parseLiteralOrEntityList()
	case cTokIdent:
		switch tok.text {
		case "true":
			p.next()
			return cedarTerm{kind: cTermBool, boolVal: true, val: boolValue(true)}, true
		case "false":
			p.next()
			return cedarTerm{kind: cTermBool, boolVal: false, val: boolValue(false)}, true
		case "context":
			p.fail("cedar_context_expression", false)
			return cedarTerm{}, false
		case "principal", "action", "resource":
			slot := Slot(p.next().text)
			if p.peek().kind != cTokDot {
				return cedarTerm{kind: cTermSlot, slot: slot}, true
			}
			var parts []string
			parts = append(parts, string(slot))
			for p.peek().kind == cTokDot {
				p.next()
				fieldTok := p.next()
				if fieldTok.kind != cTokIdent {
					p.fail("cedar_syntax_error:attr_name", true)
					return cedarTerm{}, false
				}
				if p.peek().kind == cTokLParen {
					p.fail("cedar_extension:"+fieldTok.text, false)
					return cedarTerm{}, false
				}
				parts = append(parts, fieldTok.text)
			}
			return cedarTerm{
				kind:     cTermAttr,
				slot:     slot,
				attrName: parts[len(parts)-1],
				attrKey:  encodeAttrKey(parts),
			}, true
		default:
			if p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == cTokLParen {
				p.fail("cedar_extension:"+tok.text, false)
				return cedarTerm{}, false
			}
			if p.pos+1 < len(p.toks) && p.toks[p.pos+1].kind == cTokColonColon {
				ent, ok := p.parseEntityRef()
				if !ok {
					return cedarTerm{}, false
				}
				return cedarTerm{kind: cTermLit, val: entityValue(ent)}, true
			}
			p.fail("cedar_unknown_identifier:"+tok.text, false)
			return cedarTerm{}, false
		}
	default:
		p.fail("cedar_syntax_error:unexpected_term", true)
		return cedarTerm{}, false
	}
}

func (p *cedarParser) parseLiteralOrEntityList() (cedarTerm, bool) {
	if p.next().kind != cTokLBracket {
		p.fail("cedar_syntax_error:expected_lbracket", true)
		return cedarTerm{}, false
	}
	var vals []Value
	var ents []Entity
	allEnts := true
	for p.peek().kind != cTokRBracket {
		item, ok := p.parseTerm()
		if !ok || item.kind != cTermLit && item.kind != cTermBool {
			if ok {
				p.fail("cedar_unsupported_list_element", false)
			}
			return cedarTerm{}, false
		}
		vals = append(vals, item.val)
		if item.val.Kind == ValueEntity {
			ents = append(ents, item.val.Entity)
		} else {
			allEnts = false
		}
		if p.peek().kind == cTokComma {
			p.next()
			continue
		}
		break
	}
	if p.next().kind != cTokRBracket {
		p.fail("cedar_syntax_error:expected_rbracket", true)
		return cedarTerm{}, false
	}
	if len(vals) > 0 && allEnts {
		return cedarTerm{kind: cTermEntityList, vals: vals, ents: ents}, true
	}
	return cedarTerm{kind: cTermLitList, vals: vals}, true
}

func buildCedarEqExpr(p *cedarParser, eq bool, lhs, rhs cedarTerm) (*expr, bool) {
	isLit := func(t cedarTerm) bool { return t.kind == cTermLit || t.kind == cTermBool }
	if isLit(lhs) && !isLit(rhs) {
		lhs, rhs = rhs, lhs
	}
	switch {
	case lhs.kind == cTermAttr && isLit(rhs):
		k := exprAttrEq
		if !eq {
			k = exprAttrNeq
		}
		return &expr{Kind: k, AttrKey: lhs.attrKey, Value: rhs.val}, true
	case lhs.kind == cTermSlot && isLit(rhs) && rhs.val.Kind == ValueEntity:
		e := &expr{Kind: exprSlotEq, Slot: lhs.slot, Entity: rhs.val.Entity}
		if !eq {
			return &expr{Kind: exprNot, Left: e}, true
		}
		return e, true
	default:
		p.fail("cedar_attr_comparison", false)
		return nil, false
	}
}

func buildCedarInExpr(p *cedarParser, lhs, rhs cedarTerm) (*expr, bool) {
	switch {
	case lhs.kind == cTermSlot && rhs.kind == cTermLit && rhs.val.Kind == ValueEntity:
		return &expr{Kind: exprSlotIn, Slot: lhs.slot, Entities: []Entity{rhs.val.Entity}}, true
	case lhs.kind == cTermSlot && rhs.kind == cTermEntityList:
		return &expr{Kind: exprSlotIn, Slot: lhs.slot, Entities: rhs.ents}, true
	case lhs.kind == cTermSlot && rhs.kind == cTermLitList && len(rhs.vals) == 0:
		return &expr{Kind: exprSlotIn, Slot: lhs.slot, Entities: nil}, true
	case lhs.kind == cTermAttr && rhs.kind == cTermLit && rhs.val.Kind == ValueEntity:
		// Attribute-entity `in` depends on entity hierarchy not modeled in attribute domains.
		p.fail("cedar_attr_entity_hierarchy_in", false)
		return nil, false
	case lhs.kind == cTermAttr && rhs.kind == cTermEntityList:
		p.fail("cedar_attr_entity_hierarchy_in", false)
		return nil, false
	case lhs.kind == cTermAttr && rhs.kind == cTermLitList:
		// Cedar's `in` operator requires an entity on the LHS; literal-list membership uses `.contains()`.
		p.fail("cedar_attr_literal_list_in", false)
		return nil, false
	default:
		p.fail("cedar_unsupported_in_expr", false)
		return nil, false
	}
}
