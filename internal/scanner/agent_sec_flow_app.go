package scanner

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/odvcencio/gotreesitter"
)

var (
	rePythonOpenSlice = regexp.MustCompile(`^(\d+)\s*:$`)
	rePythonFullSlice = regexp.MustCompile(`^(?:0|None)?:(?:None)?(?::(?:1|None)?)?$`)
	rePythonAfterAt   = regexp.MustCompile(`^(.+)\.r(?:find|index)\(\s*["']@["']\s*\)\s*\+\s*1\s*:`)
)

type appFlowLowerer struct {
	*flowFile
	lang             *gotreesitter.Language
	src              []byte
	staticBlockDepth int // class static blocks around the node being lowered
}

// lowerAppFlow lowers Python, JavaScript, and TypeScript, whose tree-sitter node kinds rarely
// overlap and mean the same thing where they do.
func lowerAppFlow(ext string, data []byte) *flowFile {
	tree, lang, src, _, _, ok := parseAppTree(ext, data, true)
	if !ok {
		return nil
	}
	l := &appFlowLowerer{flowFile: newFlowFile(), lang: lang, src: src}
	l.isPython = ext == ".py"
	if bytes.Contains(src, []byte("latis-exempt:")) {
		l.comments(tree.RootNode())
	}
	return l.finish(l.seq(tree.RootNode()))
}

func (l *appFlowLowerer) comments(root *gotreesitter.Node) {
	for stack := []*gotreesitter.Node{root}; len(stack) > 0; {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if n.Type(l.lang) == "comment" {
			l.noteExemption(mappedLine(n, nil), n.Text(l.src))
		}
		for i := 0; i < n.ChildCount(); i++ {
			stack = append(stack, n.Child(i))
		}
	}
}

// scoped marks a node whose declarations end with it.
func scoped(n *flowNode) *flowNode {
	n.scope = true
	return n
}

func (l *appFlowLowerer) field(n *gotreesitter.Node, name string) *gotreesitter.Node {
	return n.ChildByFieldName(name, l.lang)
}

func (l *appFlowLowerer) named(n *gotreesitter.Node) []*gotreesitter.Node {
	var out []*gotreesitter.Node
	for i := 0; i < n.ChildCount(); i++ {
		if c := n.Child(i); c.IsNamed() && c.Type(l.lang) != "comment" {
			out = append(out, c)
		}
	}
	return out
}

func (l *appFlowLowerer) all(nodes []*gotreesitter.Node) []*flowNode {
	out := make([]*flowNode, 0, len(nodes))
	for _, c := range nodes {
		if k := l.node(c); k != nil {
			out = append(out, k)
		}
	}
	return out
}

func (l *appFlowLowerer) seq(n *gotreesitter.Node) *flowNode {
	return flowOf(flowSeq, mappedLine(n, nil), l.all(l.named(n))...)
}

// first lowers the first named child, which may be missing in recovered syntax trees.
func (l *appFlowLowerer) first(n *gotreesitter.Node) *flowNode {
	if kids := l.named(n); len(kids) > 0 {
		return l.node(kids[0])
	}
	return nil
}

// op returns the operator token of a binary, unary, or assignment node.
func (l *appFlowLowerer) op(n *gotreesitter.Node, field string) string {
	if o := l.field(n, field); o != nil {
		return o.Type(l.lang)
	}
	return ""
}

func (l *appFlowLowerer) node(n *gotreesitter.Node) *flowNode {
	if n == nil || l.depth > maxFlowDepth {
		return nil
	}
	l.depth++
	l.steps++
	defer func() { l.depth-- }()
	line, kind := mappedLine(n, nil), n.Type(l.lang)
	switch kind {
	case "identifier", "this", "shorthand_property_identifier_pattern":
		return flowNamed(flowName, line, n.Text(l.src))
	case "import": // await import("module")
		return flowNamed(flowName, line, "require")
	case "undefined", "null", "none", "true", "false", "integer", "float", "number":
		return flowNamed(flowLiteral, line, n.Text(l.src))
	case "shorthand_property_identifier":
		return flowNamed(flowKeyword, line, n.Text(l.src), flowNamed(flowName, line, n.Text(l.src)))
	case "regex":
		return flowNamed(flowStr, line, l.text(l.field(n, "pattern")))
	case "string", "template_string", "concatenated_string":
		return l.str(n, line)
	case "import_statement", "import_from_statement":
		l.importStatement(n)
		if len(l.localImports) == 0 {
			return nil
		}
		out := flowOf(flowSeq, line, l.localImports...)
		l.localImports = nil
		return out
	case "attribute", "member_expression":
		key := l.field(n, "attribute")
		if key == nil {
			key = l.field(n, "property")
		}
		return flowNamed(flowMember, line, l.text(key), l.node(l.field(n, "object")))
	case "subscript", "subscript_expression":
		kids := l.named(n)
		if len(kids) < 2 {
			return flowNamed(flowSlice, line, "", l.first(n))
		}
		if bounds := kids[len(kids)-1]; bounds.Type(l.lang) == "slice" {
			return flowNamed(flowSlice, line, l.sliceStart(l.text(kids[0]), bounds), l.node(kids[0]))
		}
		return flowOf(flowIndex, line, l.node(kids[0]), l.node(kids[len(kids)-1]))
	case "call", "call_expression", "new_expression":
		return l.callNode(n, line)
	case "await", "await_expression", "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression":
		return flowOf(flowPass, line, l.first(n))
	case "type_assertion":
		if kids := l.all(l.named(n)); len(kids) > 0 { // type arguments lower to nothing
			return flowOf(flowPass, line, kids[len(kids)-1])
		}
		return nil
	case "list_splat", "dictionary_splat", "spread_element", "rest_pattern", "list_splat_pattern", "dictionary_splat_pattern":
		out := l.seq(n)
		out.op = flowSplat
		return out
	case "dictionary", "list", "tuple", "set", "expression_list", "object", "array":
		out := l.seq(n)
		out.op = flowList
		return out
	case "pattern_list", "tuple_pattern", "list_pattern", "object_pattern", "array_pattern":
		return l.pattern(n, line)
	case "assignment_pattern", "object_assignment_pattern":
		return l.node(l.field(n, "left"))
	case "pair", "keyword_argument", "pair_pattern":
		key := l.field(n, "key")
		if key == nil {
			key = l.field(n, "name")
		}
		value := l.node(l.field(n, "value"))
		if name := l.keyName(key); name != "" {
			return flowNamed(flowKeyword, line, name, value)
		}
		return flowOf(flowList, line, l.node(key), value)
	case "list_comprehension", "set_comprehension", "generator_expression", "dictionary_comprehension":
		kids := l.named(n)
		if len(kids) == 0 {
			return nil
		}
		return scoped(flowOf(flowList, line, append(l.all(kids[1:]), l.node(kids[0]))...))
	case "for_in_clause":
		clause := flowOf(flowAssign, line, l.node(l.field(n, "left")), l.node(l.field(n, "right")))
		clause.local = true
		return flowOf(flowSeq, line, clause)
	case "statement_block":
		return l.block(func() *flowNode { return scoped(l.seq(n)) })
	case "binary_operator", "binary_expression", "boolean_operator":
		return l.binary(n, line, l.op(n, "operator"), l.field(n, "left"), l.field(n, "right"))
	case "comparison_operator":
		if kids := l.named(n); len(kids) == 2 {
			return l.binary(n, line, l.op(n, "operators"), kids[0], kids[1])
		}
		return l.seq(n)
	case "not_operator":
		return flowOf(flowNot, line, l.node(l.field(n, "argument")))
	case "unary_operator":
		if arg := l.field(n, "argument"); l.op(n, "operator") == "-" && arg != nil && arg.Type(l.lang) == "integer" {
			return flowNamed(flowLiteral, line, "-"+l.text(arg))
		}
		return l.seq(n)
	case "unary_expression":
		arg := l.node(l.field(n, "argument"))
		if l.op(n, "operator") == "!" {
			return flowOf(flowNot, line, arg)
		}
		return flowOf(flowOther, line, arg)
	case "conditional_expression", "ternary_expression":
		kids := l.all(l.named(n))
		if len(kids) != 3 {
			return flowOf(flowSeq, line, kids...)
		}
		if kind == "conditional_expression" {
			kids[0], kids[1] = kids[1], kids[0]
		}
		return flowOf(flowCond, line, kids...)
	case "assignment", "assignment_expression", "variable_declarator", "named_expression", "augmented_assignment", "augmented_assignment_expression":
		return l.assignment(n, line)
	case "with_item":
		return l.node(l.field(n, "value"))
	case "as_pattern":
		if alias := l.field(n, "alias"); alias != nil && alias.ChildCount() > 0 {
			return flowOf(flowAssign, line, l.node(alias.Child(0)), l.first(n))
		}
		return l.first(n)
	case "decorated_definition":
		return l.decorated(n)
	case "function_definition", "function_declaration", "method_definition", "function_expression", "generator_function", "generator_function_declaration", "arrow_function", "lambda":
		return l.funcNode(n, line, kind)
	case "class_definition":
		out := l.enclose(true, func() *flowNode { return l.node(l.field(n, "body")) })
		if out != nil {
			out.name = l.text(l.field(n, "name"))
			out.decl, out.scope = true, true
			for _, k := range out.kids {
				k.local = k.local || k.op == flowAssign
			}
		}
		return out
	case "class_declaration", "class":
		out := l.block(func() *flowNode { return l.node(l.field(n, "body")) })
		if out != nil {
			out.decl, out.scope = kind == "class_declaration", true
		}
		return out
	case "class_static_block":
		l.staticBlockDepth++
		defer func() { l.staticBlockDepth-- }()
		return l.block(func() *flowNode {
			body := l.field(n, "body")
			return scoped(flowOf(flowSeq, line, append(l.hoistBlockVars(body), l.node(body))...))
		})
	case "field_definition", "public_field_definition":
		return l.classField(n, line)
	case "if_statement", "elif_clause":
		return l.ifNode(n, line)
	case "for_statement", "for_in_statement", "while_statement":
		if l.isPython {
			return l.loop(n, line)
		}
		return l.block(func() *flowNode { return l.loop(n, line) })
	case "try_statement":
		return l.try(n, line)
	case "match_statement":
		return l.switchNode(n, line)
	case "switch_statement":
		return l.block(func() *flowNode { return l.switchNode(n, line) })
	case "return_statement":
		out := l.seq(n)
		out.op = flowReturn
		return out
	case "raise_statement", "throw_statement":
		out := l.seq(n)
		out.op = flowExit
		return out
	case "break_statement", "continue_statement":
		if kind == "break_statement" {
			l.breaks++
		}
		return flowNamed(flowExit, line, kind)
	case "assert_statement":
		out := l.seq(n)
		out.op = flowAssert
		return out
	case "comment", "type_annotation", "type_arguments", "type_parameters", "interface_declaration", "type_alias_declaration", "type":
		return nil
	case "export_statement", "expression_statement":
		out := l.seq(n)
		if len(out.kids) == 1 {
			return out.kids[0] // keeps an exported function a deferrable declaration
		}
		return out
	default:
		return l.seq(n)
	}
}

// sliceStart returns the name of a flowSlice that cuts base with the given bounds.
func (l *appFlowLowerer) sliceStart(base string, bounds *gotreesitter.Node) string {
	text := l.text(bounds)
	if m := rePythonAfterAt.FindStringSubmatch(text); m != nil && m[1] == base {
		return "@"
	}
	if m := rePythonOpenSlice.FindStringSubmatch(text); m != nil {
		return m[1]
	}
	if rePythonFullSlice.MatchString(strings.Join(strings.Fields(text), "")) {
		return "full"
	}
	return ":"
}

func (l *appFlowLowerer) text(n *gotreesitter.Node) string {
	if n == nil {
		return ""
	}
	return strings.TrimSpace(n.Text(l.src))
}

func (l *appFlowLowerer) keyName(key *gotreesitter.Node) string {
	if key == nil {
		return ""
	}
	switch key.Type(l.lang) {
	case "property_identifier", "identifier":
		if parent := key.Parent(); parent != nil && parent.Type(l.lang) == "pair" && key.Type(l.lang) == "identifier" {
			return "" // a Python dict key that is a variable
		}
		return l.text(key)
	case "string":
		return l.str(key, 0).literal()
	default:
		return ""
	}
}

func (l *appFlowLowerer) str(n *gotreesitter.Node, line int) *flowNode {
	out := flowOf(flowJoin, line)
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			out.kids = append(out.kids, flowNamed(flowStr, line, lit.String()))
			lit.Reset()
		}
	}
	for _, c := range l.named(n) {
		switch c.Type(l.lang) {
		case "string_content", "string_fragment":
			lit.WriteString(c.Text(l.src))
		case "escape_sequence":
			raw := c.Text(l.src)
			if unescaped, ok := jsUnescapeSequence(raw); ok {
				raw = unescaped
			}
			lit.WriteString(raw)
		case "interpolation", "template_substitution":
			flush()
			if value := l.first(c); value != nil {
				out.kids = append(out.kids, value)
			}
		case "string":
			flush()
			out.kids = append(out.kids, l.str(c, line))
		}
	}
	if len(out.kids) == 0 {
		return flowNamed(flowStr, line, lit.String())
	}
	flush()
	return flowOf(flowJoin, line, out.kids...)
}

func (l *appFlowLowerer) callNode(n *gotreesitter.Node, line int) *flowNode {
	callee := l.field(n, "function")
	if callee == nil {
		callee = l.field(n, "constructor")
	}
	var args []*flowNode
	if a := l.field(n, "arguments"); a != nil {
		if a.Type(l.lang) == "argument_list" || a.Type(l.lang) == "arguments" {
			args = l.all(l.named(a))
		} else {
			args = l.all([]*gotreesitter.Node{a}) // print(x for x in y), tagged templates
		}
	}
	return l.call(line, l.node(callee), args)
}

func (l *appFlowLowerer) binary(n *gotreesitter.Node, line int, op string, left, right *gotreesitter.Node) *flowNode {
	a, b := l.node(left), l.node(right)
	switch op {
	case "+":
		return l.join(line, a, b)
	case "%":
		if a != nil && b != nil && a.op == flowStr {
			args := []*flowNode{b}
			if b.op == flowList {
				args = b.kids
			}
			return formatFlow(line, a.name, args)
		}
	case "/":
		return flowOf(flowPathDivide, line, a, b)
	case "and", "&&":
		return flowOf(flowAnd, line, a, b)
	case "or", "||", "??":
		return flowOf(flowOr, line, a, b)
	case "==", "===", "is":
		return l.equal(line, a, b)
	case "!=", "!==", "is not":
		return flowOf(flowNot, line, l.equal(line, a, b))
	case "in":
		if n.Type(l.lang) == "comparison_operator" {
			return flowOf(flowIn, line, a, b)
		}
	case "not in":
		return flowOf(flowNot, line, flowOf(flowIn, line, a, b))
	}
	return flowOf(flowOther, line, a, b)
}

func (l *appFlowLowerer) pattern(n *gotreesitter.Node, line int) *flowNode {
	out := l.seq(n)
	out.op = flowPattern
	if n.Type(l.lang) == "object_pattern" {
		for i, k := range out.kids {
			if k.op == flowName {
				out.kids[i] = flowNamed(flowKeyword, line, k.name, k)
			}
		}
	}
	return out
}

func (l *appFlowLowerer) assignment(n *gotreesitter.Node, line int) *flowNode {
	left, right := l.field(n, "left"), l.field(n, "right")
	if left == nil {
		left, right = l.field(n, "name"), l.field(n, "value")
	}
	target, value := l.node(left), l.node(right)
	parent := n.Parent()
	local := parent != nil && parent.Type(l.lang) == "lexical_declaration"
	if !l.noteRequire(target, value, local) {
		l.noteOrigin(target, l.provenance(value), local)
	}
	if strings.HasPrefix(n.Type(l.lang), "augmented") {
		value = l.join(line, l.node(left), value)
	}
	if value != nil && value.op == flowFunc && value.name == "" && target != nil {
		value.name = target.name // lets a registration refer to the function by its variable
	}
	if target != nil && value != nil && target.op == flowPattern && value.op == flowList && len(target.kids) > 0 && len(target.kids) == len(value.kids) && target.kids[0].op != flowKeyword {
		out := flowOf(flowSeq, line)
		for i, t := range target.kids {
			out.kids = append(out.kids, flowOf(flowAssign, line, t, value.kids[i]))
			out.kids[i].local = local
		}
		return out
	}
	out := flowOf(flowAssign, line, target, value)
	out.local = local
	return out
}

// noteRequire treats const sdk = require("module") like an import. Inside a function or block only its
// provenance matters here, because the engine evaluates the call itself.
func (l *appFlowLowerer) noteRequire(target, value *flowNode, local bool) bool {
	member := ""
	for value != nil && (value.op == flowPass || value.op == flowMember) {
		if value.op == flowMember {
			member = "." + value.name + member
		}
		value = value.kids[0]
	}
	if target == nil || value == nil || value.op != flowCall || value.kids[0].name != "require" || len(value.kids) < 2 {
		return false
	}
	module := value.kids[1].literal()
	if module == "" {
		return false
	}
	bind := l.importRef
	if l.nested > 0 || l.staticBlockDepth > 0 || (local && l.declared != nil) {
		l.importRef("", module)
		bind = func(name, ref string) {
			l.noteOrigin(flowNamed(flowName, 0, name), canonicalFlowRef(ref), local)
		}
	}
	switch target.op {
	case flowName:
		bind(target.name, module+member)
	case flowPattern:
		for _, k := range target.kids {
			if k.op == flowKeyword {
				bind(k.kids[0].name, module+member+"."+k.name)
			}
		}
	default:
		return false
	}
	return true
}

// classField lowers a field, whose computed name runs once with the class. An instance value runs per
// object, like a method body, so its assignments stay inside.
func (l *appFlowLowerer) classField(n *gotreesitter.Node, line int) *flowNode {
	for i := 0; i < n.ChildCount(); i++ {
		if n.Child(i).Type(l.lang) == "static" {
			return l.seq(n)
		}
	}
	var kids []*flowNode
	for i := 0; i < n.ChildCount(); i++ {
		c := n.Child(i)
		switch {
		case !c.IsNamed() || c.Type(l.lang) == "comment":
		case n.FieldNameForChild(i, l.lang) == "value":
			kids = append(kids, l.function(line, "", nil, func() *flowNode { return l.node(c) }))
		default:
			kids = append(kids, l.node(c))
		}
	}
	return flowOf(flowSeq, line, kids...)
}

// hoistBlockVars declares every var of a class static block up front, because the whole block is its
// scope however deeply the declaration is nested.
func (l *appFlowLowerer) hoistBlockVars(body *gotreesitter.Node) []*flowNode {
	if body == nil {
		return nil // recovered syntax tree
	}
	var out []*flowNode
	declare := func(name *gotreesitter.Node) {
		n := flowOf(flowAssign, mappedLine(name, nil), l.node(name), nil)
		n.local = true
		l.noteOrigin(n.kids[0], "", true)
		out = append(out, n)
	}
	for stack := l.named(body); len(stack) > 0; {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch n.Type(l.lang) {
		case "function_declaration", "function_expression", "generator_function", "generator_function_declaration", "arrow_function",
			"method_definition", "class", "class_declaration", "abstract_class_declaration", "class_static_block":
			continue
		case "variable_declaration":
			for _, d := range l.named(n) {
				if name := l.field(d, "name"); name != nil {
					declare(name)
				}
			}
		case "for_in_statement":
			if left := l.field(n, "left"); left != nil && l.text(l.field(n, "kind")) == "var" {
				declare(left)
			}
		}
		stack = append(stack, l.named(n)...)
	}
	return out
}

func (l *appFlowLowerer) decorated(n *gotreesitter.Node) *flowNode {
	def := l.node(l.field(n, "definition"))
	if def == nil || def.op != flowFunc {
		return def
	}
	for _, c := range l.named(n) {
		if c.Type(l.lang) != "decorator" {
			continue
		}
		deco := l.seq(c)
		if len(deco.kids) == 0 {
			continue
		}
		callee, args := deco.kids[0], []*flowNode(nil)
		if callee.op == flowCall {
			callee, args = callee.kids[0], callee.kids[1:]
		}
		if level := l.registrationLevel(callee, args); level > def.handler {
			def.handler = level
			def.tool = registeredToolName(args)
		}
	}
	return def
}

func (l *appFlowLowerer) funcNode(n *gotreesitter.Node, line int, kind string) *flowNode {
	list := l.field(n, "parameters")
	if list == nil {
		list = l.field(n, "parameter")
	}
	var params []flowParam
	if list != nil {
		nodes := l.named(list)
		if list.Type(l.lang) == "identifier" {
			nodes = []*gotreesitter.Node{list}
		}
		for i, p := range nodes {
			if param, ok := l.param(p, i == 0); ok {
				params = append(params, param)
			}
		}
	}
	body := l.field(n, "body")
	fn := l.function(line, l.text(l.field(n, "name")), params, func() *flowNode {
		out := l.node(body)
		if out != nil && body.Type(l.lang) != "block" && body.Type(l.lang) != "statement_block" {
			return flowOf(flowReturn, out.line, out)
		}
		return out
	})
	fn.decl = kind != "function_expression" && kind != "generator_function" && kind != "arrow_function" && kind != "lambda"
	return fn
}

func (l *appFlowLowerer) param(p *gotreesitter.Node, first bool) (flowParam, bool) {
	target := l.field(p, "pattern")
	if target == nil {
		target = l.field(p, "name")
	}
	switch p.Type(l.lang) {
	case "identifier", "object_pattern", "array_pattern", "assignment_pattern", "rest_pattern", "list_splat_pattern", "dictionary_splat_pattern":
		target = p
	case "typed_parameter":
		if kids := l.named(p); len(kids) > 0 {
			target = kids[0]
		}
	}
	typ := strings.TrimSpace(strings.TrimPrefix(l.text(l.field(p, "type")), ":"))
	node := l.node(target)
	if node == nil {
		return flowParam{}, false
	}
	if node.op == flowSplat && len(node.kids) == 1 {
		node = node.kids[0]
	}
	receiver := first && node.name == "this" && !l.isPython
	if first && l.inClass && (node.name == "self" || node.name == "cls") {
		receiver = typ != "str" // a static method can still use the name for an argument
	}
	return flowParam{target: node, typ: typ, receiver: receiver}, true
}

func (l *appFlowLowerer) ifNode(n *gotreesitter.Node, line int) *flowNode {
	var join originJoin
	out := l.ifArms(n, line, l.node(l.field(n, "condition")), &join)
	l.merge(&join)
	return out
}

// ifArms lowers an if with its whole else-if chain, whose arms meet in one join however long it is.
func (l *appFlowLowerer) ifArms(n *gotreesitter.Node, line int, cond *flowNode, join *originJoin) *flowNode {
	arm := func(c *gotreesitter.Node) *flowNode {
		start := l.fork()
		out := l.node(c)
		l.endBranch(join, start, !out.leaves())
		return out
	}
	out := flowOf(flowIf, line, cond, arm(l.field(n, "consequence")), nil)
	at := out
	for i := 0; i < n.ChildCount(); i++ {
		if n.FieldNameForChild(i, l.lang) != "alternative" {
			continue
		}
		var next *flowNode
		if nested := l.elseIf(n.Child(i)); nested == nil {
			next = arm(n.Child(i))
			join.exhaustive = true
		} else if l.depth < maxFlowDepth {
			l.depth += 2 // the else clause and the conditional in it
			l.steps++
			start := l.fork()
			test := l.node(l.field(nested, "condition"))
			l.skippable(start) // an earlier arm runs without it
			next = l.ifArms(nested, mappedLine(nested, nil), test, join)
			l.depth -= 2
		}
		if next == nil {
			continue
		}
		at.kids[2] = next
		at = next // elif clauses are siblings in the Python grammar
	}
	return out
}

// elseIf returns the conditional an alternative consists of, or nil for a plain else.
func (l *appFlowLowerer) elseIf(n *gotreesitter.Node) *gotreesitter.Node {
	if n.Type(l.lang) == "elif_clause" {
		return n
	}
	if kids := l.named(n); len(kids) == 1 && kids[0].Type(l.lang) == "if_statement" {
		return kids[0]
	}
	return nil
}

func (l *appFlowLowerer) loop(n *gotreesitter.Node, line int) *flowNode {
	iterated := l.field(n, "right")
	if iterated == nil {
		iterated = l.field(n, "condition")
	}
	kind := l.text(l.field(n, "kind"))
	local := kind == "const" || kind == "let"
	first, over, target := l.node(l.field(n, "initializer")), l.node(iterated), l.node(l.field(n, "left"))
	l.noteOrigin(target, l.provenance(over), local)
	loop := flowOf(flowLoop, line, over, l.node(l.field(n, "body")))
	loop.local = local
	if target != nil {
		loop.kids = append(loop.kids, target)
	}
	return scoped(flowOf(flowSeq, line, first, loop))
}

func (l *appFlowLowerer) try(n *gotreesitter.Node, line int) *flowNode {
	join := originJoin{exhaustive: true}
	success := l.fork()
	out := flowOf(flowTry, line, l.node(l.field(n, "body")))
	// An exception may come before or after any assignment in the body.
	var raised []originUndo
	for _, u := range l.changes(success.at) {
		raised = append(raised, originUndo{u.name, optionalOrigin(u.origin, l.origins[u.name])})
	}
	var handlers []*gotreesitter.Node
	var orElse, finally *flowNode
	for _, c := range l.named(n) {
		switch c.Type(l.lang) {
		case "except_clause", "catch_clause":
			handlers = append(handlers, c)
		case "else_clause":
			orElse = l.seq(c)
		}
	}
	l.endBranch(&join, success, !out.kids[0].leaves() && !orElse.leaves())
	if len(handlers) > 0 {
		failure := l.fork()
		for _, u := range raised {
			l.setOrigin(u.name, u.origin)
		}
		caught := originJoin{exhaustive: true}
		for _, c := range handlers {
			start := l.fork()
			handler := l.handler(c, line)
			out.kids = append(out.kids, handler)
			l.endBranch(&caught, start, !handler.leaves())
		}
		l.merge(&caught)
		l.endBranch(&join, failure, caught.reached > 0)
	}
	l.merge(&join)
	for _, c := range l.named(n) {
		if c.Type(l.lang) == "finally_clause" {
			finally = l.finally(c, success)
		}
	}
	if orElse != nil {
		out = flowOf(flowSeq, line, out, orElse)
	}
	if finally != nil {
		out = flowOf(flowSeq, line, out, finally)
	}
	return out
}

// finally lowers a clause that also runs when an exception struck before the try statement replaced an
// agent SDK object. Code after the statement only sees what the clause or the completed try assigned.
func (l *appFlowLowerer) finally(c *gotreesitter.Node, try originMark) *flowNode {
	type replacement struct{ name, base string }
	var replaced []replacement
	after := map[string]string{} // held origin, without its partial tag, to the one the completed try left behind
	for _, u := range l.changes(try.at) {
		if end := l.origins[u.name]; originRank(u.origin) > originRank(end) {
			// The tag tells the old object from an equal one the clause assigns.
			base := u.origin + heldOriginTag + u.name
			replaced, after[base] = append(replaced, replacement{u.name, base}), end
			held := base
			if end == "" || strings.HasSuffix(end, heldPartialTag) {
				held += heldPartialTag
			}
			l.setOrigin(u.name, held)
		}
	}
	clause := l.fork()
	out := l.seq(c)
	for _, u := range l.changes(clause.at) {
		base, partial := strings.CutSuffix(l.origins[u.name], heldPartialTag)
		end, alias := after[base]
		if !alias {
			continue
		}
		if originRank(u.origin) == 2 {
			end = u.origin // a loop that never ran leaves the variable's own agent SDK object in place
		} else if partial {
			end = ""
		}
		l.setOrigin(u.name, end)
	}
	for _, r := range replaced {
		if base, _ := strings.CutSuffix(l.origins[r.name], heldPartialTag); base == r.base {
			l.setOrigin(r.name, after[r.base])
		}
	}
	return out
}

func (l *appFlowLowerer) handler(c *gotreesitter.Node, line int) *flowNode {
	if c.Type(l.lang) == "except_clause" {
		return l.seq(c)
	}
	return l.block(func() *flowNode {
		caught := flowOf(flowAssign, line, l.node(l.field(c, "parameter")), nil)
		caught.local = true
		l.noteOrigin(caught.kids[0], "", true)
		return scoped(flowOf(flowSeq, line, caught, l.node(l.field(c, "body"))))
	})
}

func (l *appFlowLowerer) switchNode(n *gotreesitter.Node, line int) *flowNode {
	subject := l.field(n, "value")
	if subject == nil {
		subject = l.field(n, "subject")
	}
	out := flowOf(flowSwitch, line, l.node(subject))
	body := l.field(n, "body")
	if body == nil {
		return out
	}
	var join originJoin
	early, cases, arm := false, l.named(body), l.fork()
	for i, c := range cases {
		entry, breaks := l.fork(), l.breaks
		k := l.caseNode(c, line)
		out.kids = append(out.kids, k)
		join.exhaustive = join.exhaustive || l.isDefaultCase(c)
		stmts := k.kids[0]
		if stmts.terminates() && !stmts.leaves() {
			breaks++ // the one that ends the case
		}
		early = early || l.breaks > breaks
		if !l.isPython && i < len(cases)-1 && !stmts.terminates() {
			l.skippable(entry) // falls through to a case that can also be entered directly
			continue
		}
		l.endBranch(&join, arm, !stmts.leaves())
		arm = l.fork()
	}
	join.exhaustive = join.exhaustive && !early // a break inside a case skips the rest of it
	l.merge(&join)
	return out
}

func (l *appFlowLowerer) isDefaultCase(c *gotreesitter.Node) bool {
	if !l.isPython {
		return c.Type(l.lang) == "switch_default"
	}
	kids := l.named(c)
	return len(kids) == 2 && l.text(kids[0]) == "_" // a guard would be a third
}

func (l *appFlowLowerer) caseNode(c *gotreesitter.Node, line int) *flowNode {
	var stmts, conds []*flowNode
	for i := 0; i < c.ChildCount(); i++ {
		child := c.Child(i)
		if !child.IsNamed() {
			continue
		}
		k := l.node(child)
		if k == nil {
			continue
		}
		if c.FieldNameForChild(i, l.lang) == "value" || child.Type(l.lang) == "case_pattern" {
			if child.Type(l.lang) == "case_pattern" && len(k.kids) == 1 {
				k = k.kids[0]
			}
			l.noteMethod(k)
			conds = append(conds, k)
		} else {
			stmts = append(stmts, k)
		}
	}
	block := flowOf(flowSeq, line, stmts...)
	block.scope = !l.isPython
	return flowOf(flowCase, line, append([]*flowNode{block}, conds...)...)
}

func (l *appFlowLowerer) importStatement(n *gotreesitter.Node) {
	if source := l.field(n, "source"); source != nil {
		l.importClause(n, l.str(source, 0).literal())
		return
	}
	module := l.text(l.field(n, "module_name"))
	for _, c := range l.named(n) {
		if req := l.field(c, "source"); c.Type(l.lang) == "import_require_clause" && req != nil && c.ChildCount() > 0 {
			l.importRef(l.text(c.Child(0)), l.str(req, 0).literal())
			continue
		}
		name, local := l.text(c), ""
		if alias := l.field(c, "alias"); alias != nil {
			name, local = l.text(l.field(c, "name")), l.text(alias)
		}
		switch {
		case module != "" && name != module:
			if local == "" {
				local = name
			}
			l.importRef(local, module+"."+name)
		case module == "" && local != "":
			l.importRef(local, name)
		case module == "":
			root, _, _ := strings.Cut(name, ".")
			l.importRef("", name)
			l.importRef(root, root)
		}
	}
}

func (l *appFlowLowerer) importClause(n *gotreesitter.Node, module string) {
	for _, c := range l.named(n) {
		switch c.Type(l.lang) {
		case "import_clause", "named_imports":
			l.importClause(c, module)
		case "identifier":
			l.importRef(l.text(c), module)
		case "namespace_import":
			l.importRef(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(l.text(c), "*")), "as")), module)
		case "import_specifier":
			name, local := l.text(l.field(c, "name")), l.text(l.field(c, "alias"))
			if local == "" {
				local = name
			}
			l.importRef(local, module+"."+name)
		}
	}
}
