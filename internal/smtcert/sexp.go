package smtcert

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	maxNestingDepth   = 1024
	maxTokens         = 2_000_000
	ctxCheckTokenMask = 1023
	maxSnippetRunes   = 240
)

type tokenKind uint8

const (
	tokLParen tokenKind = iota
	tokRParen
	tokAtom
)

type sexpToken struct {
	kind   tokenKind
	raw    string
	line   int
	quoted bool
	isStr  bool
}

type sexpNode struct {
	isList bool
	atom   string
	quoted bool
	isStr  bool
	line   int
	items  []sexpNode
}

func (n sexpNode) isSymbol(name string) bool {
	return !n.isList && !n.isStr && n.atom == name
}

func (n sexpNode) canonical() string {
	var b strings.Builder
	writeCanonical(&b, n)
	return b.String()
}

func writeCanonical(b *strings.Builder, n sexpNode) {
	if !n.isList {
		b.WriteString(n.atom)
		return
	}
	b.WriteByte('(')
	for i, child := range n.items {
		if i > 0 {
			b.WriteByte(' ')
		}
		writeCanonical(b, child)
	}
	b.WriteByte(')')
}

type sexpParser struct {
	data       []byte
	pos        int
	line       int
	tokenCount int
}

func newSexpParser(data []byte) (*sexpParser, error) {
	if idx := bytes.IndexByte(data, 0); idx >= 0 {
		return nil, fmt.Errorf("input contains NUL byte at offset %d", idx)
	}
	return &sexpParser{
		data: data,
		line: 1,
	}, nil
}

func (p *sexpParser) skipSpaceAndComments() {
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch c {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			p.pos++
			p.line++
		case ';':
			for p.pos < len(p.data) && p.data[p.pos] != '\n' {
				p.pos++
			}
		default:
			return
		}
	}
}

func (p *sexpParser) nextToken(ctx context.Context) (sexpToken, bool, error) {
	p.skipSpaceAndComments()
	if p.pos >= len(p.data) {
		return sexpToken{}, false, nil
	}
	p.tokenCount++
	if p.tokenCount&ctxCheckTokenMask == 0 {
		if err := checkContext(ctx); err != nil {
			return sexpToken{}, false, err
		}
	}
	if p.tokenCount > maxTokens {
		return sexpToken{}, false, fmt.Errorf("%w: S-expression exceeds max token count of %d", errBudgetExceeded, maxTokens)
	}

	startLine := p.line
	c := p.data[p.pos]
	switch c {
	case '(':
		p.pos++
		return sexpToken{kind: tokLParen, raw: "(", line: startLine}, true, nil
	case ')':
		p.pos++
		return sexpToken{kind: tokRParen, raw: ")", line: startLine}, true, nil
	case '"':
		// SMT-LIB 2.6 strings escape embedded quotes as "" rather than \".
		start := p.pos
		p.pos++
		for p.pos < len(p.data) {
			ch := p.data[p.pos]
			if ch == '\n' {
				p.line++
				p.pos++
				continue
			}
			if ch == '"' {
				if p.pos+1 < len(p.data) && p.data[p.pos+1] == '"' {
					p.pos += 2
					continue
				}
				p.pos++
				return sexpToken{kind: tokAtom, raw: string(p.data[start:p.pos]), line: startLine, isStr: true}, true, nil
			}
			p.pos++
		}
		return sexpToken{}, false, fmt.Errorf("line %d: unterminated string literal", startLine)
	case '|':
		start := p.pos
		p.pos++
		for p.pos < len(p.data) {
			ch := p.data[p.pos]
			if ch == '\n' {
				p.line++
				p.pos++
				continue
			}
			if ch == '|' {
				p.pos++
				return sexpToken{kind: tokAtom, raw: string(p.data[start:p.pos]), line: startLine, quoted: true}, true, nil
			}
			p.pos++
		}
		return sexpToken{}, false, fmt.Errorf("line %d: unterminated quoted symbol", startLine)
	default:
		start := p.pos
		for p.pos < len(p.data) {
			ch := p.data[p.pos]
			if isSexpDelimiter(ch) {
				break
			}
			p.pos++
		}
		return sexpToken{kind: tokAtom, raw: string(p.data[start:p.pos]), line: startLine}, true, nil
	}
}

func isSexpDelimiter(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '(', ')', ';', '"', '|':
		return true
	default:
		return false
	}
}

// nextForm parses one top-level S-expression iteratively so deeply nested inputs
// cannot overflow the Go call stack.
func (p *sexpParser) nextForm(ctx context.Context) (sexpNode, bool, error) {
	tok, ok, err := p.nextToken(ctx)
	if err != nil || !ok {
		return sexpNode{}, ok, err
	}
	switch tok.kind {
	case tokRParen:
		return sexpNode{}, false, fmt.Errorf("line %d: unexpected ')'", tok.line)
	case tokAtom:
		return sexpNode{atom: tok.raw, quoted: tok.quoted, isStr: tok.isStr, line: tok.line}, true, nil
	case tokLParen:
		stack := []sexpNode{{isList: true, line: tok.line}}
		for len(stack) > 0 {
			next, hasNext, nextErr := p.nextToken(ctx)
			if nextErr != nil {
				return sexpNode{}, false, nextErr
			}
			if !hasNext {
				return sexpNode{}, false, fmt.Errorf("line %d: unclosed '('", stack[len(stack)-1].line)
			}
			switch next.kind {
			case tokLParen:
				if len(stack) >= maxNestingDepth {
					return sexpNode{}, false, fmt.Errorf("%w: line %d: S-expression exceeds max nesting depth of %d", errBudgetExceeded, next.line, maxNestingDepth)
				}
				stack = append(stack, sexpNode{isList: true, line: next.line})
			case tokAtom:
				top := &stack[len(stack)-1]
				top.items = append(top.items, sexpNode{atom: next.raw, quoted: next.quoted, isStr: next.isStr, line: next.line})
			case tokRParen:
				done := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if len(stack) == 0 {
					return done, true, nil
				}
				parent := &stack[len(stack)-1]
				parent.items = append(parent.items, done)
			}
		}
	}
	return sexpNode{}, false, errors.New("unexpected parser state")
}

func unquoteIdent(n sexpNode) string {
	if n.isList {
		return ""
	}
	raw := n.atom
	if n.quoted && len(raw) >= 2 && raw[0] == '|' && raw[len(raw)-1] == '|' {
		return raw[1 : len(raw)-1]
	}
	if n.isStr && len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		return strings.ReplaceAll(raw[1:len(raw)-1], `""`, `"`)
	}
	return raw
}

var errUnsupportedProblem = errors.New("unsupported SMT-LIB2 command")

type parsedProblem struct {
	decls       []string
	asserts     []string
	hasCheckSat bool
	formCount   int
}

func parseSMTLIB2Problem(ctx context.Context, data []byte) (*parsedProblem, error) {
	p, err := newSexpParser(data)
	if err != nil {
		return nil, err
	}
	var prob parsedProblem
	for {
		form, ok, formErr := p.nextForm(ctx)
		if formErr != nil {
			return nil, formErr
		}
		if !ok {
			break
		}
		prob.formCount++
		if !form.isList || len(form.items) == 0 {
			continue
		}
		head := form.items[0]
		if head.isList || head.isStr {
			continue
		}
		switch head.atom {
		case "push", "pop", "reset-assertions", "reset", "check-sat-assuming":
			return nil, fmt.Errorf("%w: line %d: (%s ...) is not supported", errUnsupportedProblem, form.line, head.atom)
		case "declare-const", "define-const", "declare-fun", "define-fun", "define-fun-rec", "define-funs-rec",
			"declare-sort", "define-sort", "declare-datatype", "declare-datatypes",
			"set-logic", "set-option":
			if prob.hasCheckSat {
				return nil, fmt.Errorf("line %d: (%s ...) appears after (check-sat)", form.line, head.atom)
			}
			prob.decls = append(prob.decls, form.canonical())
		case "assert":
			if prob.hasCheckSat {
				return nil, fmt.Errorf("line %d: (assert ...) appears after (check-sat)", form.line)
			}
			if len(form.items) != 2 {
				return nil, fmt.Errorf("line %d: malformed (assert ...) form (expected 1 argument, got %d)", form.line, len(form.items)-1)
			}
			arg := form.items[1]
			if arg.isList && len(arg.items) == 0 {
				return nil, fmt.Errorf("line %d: empty assertion expression ()", form.line)
			}
			prob.asserts = append(prob.asserts, arg.canonical())
		case "check-sat":
			if len(form.items) != 1 {
				return nil, fmt.Errorf("line %d: malformed (check-sat) form (expected 0 arguments, got %d)", form.line, len(form.items)-1)
			}
			if prob.hasCheckSat {
				return nil, fmt.Errorf("line %d: multiple (check-sat) commands are not supported", form.line)
			}
			prob.hasCheckSat = true
		default:
			if strings.HasPrefix(head.atom, "define-") ||
				strings.HasPrefix(head.atom, "declare-") ||
				strings.HasPrefix(head.atom, "assert") {
				return nil, fmt.Errorf("%w: line %d: (%s ...) is not supported", errUnsupportedProblem, form.line, head.atom)
			}
		}
	}
	if prob.formCount == 0 {
		return nil, errors.New("problem file contains no SMT-LIB2 forms")
	}
	return &prob, nil
}

func validateProblemCompleteness(prob *parsedProblem) error {
	if prob == nil || len(prob.asserts) == 0 {
		return errors.New("SMT-LIB2 problem contains no (assert ...) forms")
	}
	if !prob.hasCheckSat {
		return errors.New("SMT-LIB2 problem is missing (check-sat)")
	}
	return nil
}

func diffCanonicalMultiset(baseItems, headItems []string, removedKind, changedKind, noun string) []DriftViolation {
	baseCounts := make(map[string]int, len(baseItems))
	for _, item := range baseItems {
		baseCounts[item]++
	}
	headCounts := make(map[string]int, len(headItems))
	for _, item := range headItems {
		headCounts[item]++
	}

	var missing []string
	for expr, want := range baseCounts {
		for range want - headCounts[expr] {
			missing = append(missing, expr)
		}
	}
	if len(missing) == 0 {
		return nil
	}

	var added []string
	for expr, got := range headCounts {
		for range got - baseCounts[expr] {
			added = append(added, expr)
		}
	}
	sort.Strings(missing)
	sort.Strings(added)

	violations := make([]DriftViolation, 0, len(missing))
	for i, baseExpr := range missing {
		v := DriftViolation{
			BaseAssert: truncateSnippet(baseExpr),
		}
		if i < len(added) {
			v.Kind = changedKind
			v.HeadAssert = truncateSnippet(added[i])
			v.Detail = fmt.Sprintf("base %s changed or weakened: %s -> %s", noun, v.BaseAssert, v.HeadAssert)
		} else {
			v.Kind = removedKind
			v.Detail = fmt.Sprintf("base %s removed: %s", noun, v.BaseAssert)
		}
		violations = append(violations, v)
	}
	return violations
}

func compareProblemAssertions(base, head *parsedProblem) []DriftViolation {
	violations := diffCanonicalMultiset(base.decls, head.decls, "declaration_removed", "declaration_changed", "declaration/option")
	violations = append(violations, diffCanonicalMultiset(base.asserts, head.asserts, "assertion_removed", "assertion_changed", "assertion")...)
	return violations
}

func truncateSnippet(s string) string {
	r := []rune(s)
	if len(r) <= maxSnippetRunes {
		return s
	}
	return string(r[:maxSnippetRunes]) + "..."
}
