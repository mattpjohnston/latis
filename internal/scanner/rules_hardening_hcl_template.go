package scanner

import (
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/odvcencio/gotreesitter"
)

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
