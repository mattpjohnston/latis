package scanner

import (
	"regexp"
	"slices"
	"strings"
)

type flowOp uint8

const (
	flowOther      flowOp = iota // evaluates its kids and yields nothing
	flowSeq                      // statement list, class body, or unmodeled syntax
	flowPass                     // yields its only kid (parentheses, await, casts)
	flowName                     // identifier
	flowStr                      // string constant held in name
	flowLiteral                  // any other constant
	flowMember                   // kids[0].name
	flowIndex                    // kids[0][kids[1]]
	flowSlice                    // part of kids[0]
	flowCall                     // kids[0](kids[1:]...)
	flowKeyword                  // name: kids[0]
	flowSplat                    // ...kids[0]
	flowAddress                  // &kids[0]
	flowList                     // list, tuple, map, or object literal
	flowJoin                     // concatenation, interpolation, or formatting
	flowPathDivide               // kids[0] / kids[1] on pathlib paths
	flowNot
	flowAnd
	flowOr
	flowEq
	flowIn      // kids[0] in kids[1]
	flowCond    // kids[0] ? kids[1] : kids[2]
	flowAssign  // targets..., value
	flowPattern // destructuring target
	flowFunc    // params, body
	flowIf      // cond, then, else
	flowLoop    // iterated value, body
	flowTry     // body, handlers...
	flowSwitch  // subject, cases...
	flowCase    // body, conditions...
	flowReturn
	flowExit // raise, throw, break, or a call that ends the process
	flowAssert
)

const (
	handlerWeak   uint8 = iota + 1 // a tool handler only if the file imports an agent SDK
	handlerStrong                  // unambiguous MCP or agent tool registration
)

// maxFlowDepth bounds nesting so adversarial sources cost neither stack nor quadratic merges.
const maxFlowDepth = 2000

// flowNode is the language-neutral syntax tree the taint engine interprets. Go, Python, and JS/TS
// lower into it, so sink, guard, and sanitizer rules have one definition.
type flowNode struct {
	op      flowOp
	decl    bool // declaration evaluated after its sibling statements
	rpc     bool // dispatches JSON-RPC tools/call itself
	handler uint8
	line    int
	name    string
	tool    string // registered tool name
	kids    []*flowNode
	params  []flowParam
	body    *flowNode
	val     *flowVal
}

type flowParam struct {
	target *flowNode
	typ    string
}

type flowFile struct {
	root        *flowNode
	imports     map[string]*flowVal
	isGo        bool
	agentImport bool
	hasHandler  bool
	funcs       []*flowNode
	registered  map[string]*flowNode // handler name to the marking registration
	dispatched  map[string]*flowNode // callee given the decoded tool arguments, to its caller
	current     *flowNode            // function being lowered
	depth       int
}

var (
	reFlowFormatVerb  = regexp.MustCompile(`%(?:\([^)]*\))?[-+# 0-9.*]*[a-zA-Z]|\{[^{}]*\}`)
	reFlowAgentModule = regexp.MustCompile(`^(?:mcp|fastmcp|agents|anthropic|claude_agent_sdk|langchain\w*|openai[-_.]agents)(?:[./]|$)|^@(?:modelcontextprotocol|langchain|anthropic-ai|openai/agents)(?:[/.]|$)|mark3labs/mcp-go|modelcontextprotocol/go-sdk`)
	reFlowHandlerName = regexp.MustCompile("(?i)^(?:handle|dispatch|process|on|execute|run)_?(?:mcp_?)?tools?_?calls?$|^(?:handle_?)?call_?tool$")
	flowInjectedNames = flowSet("self cls this ctx context extra session runtime run_manager callbacks config")
	flowScalarTypes   = flowSet("int float bool number boolean int32 int64 uint uint32 uint64 float64")
	flowExitCalls     = flowSet("panic os.Exit log.Fatal log.Fatalf sys.exit process.exit exit")
)

func newFlowFile() *flowFile {
	module := &flowNode{op: flowFunc, line: 1, tool: "main"}
	return &flowFile{root: module, current: module, imports: map[string]*flowVal{}, registered: map[string]*flowNode{}, dispatched: map[string]*flowNode{}, funcs: []*flowNode{module}}
}

// finish resolves handlers registered by name, which may precede or follow their declaration.
func (f *flowFile) finish(body *flowNode) *flowFile {
	f.root.body = body
	for _, fn := range f.funcs {
		if reg := f.registered[fn.name]; reg != nil && fn.name != "" {
			fn.handler = max(fn.handler, reg.handler)
			if fn.tool == "" {
				fn.tool = reg.tool
			}
		}
		if by := f.dispatched[fn.name]; by != nil && by.handler == handlerStrong && fn.handler == 0 {
			fn.handler = handlerStrong
		}
		f.hasHandler = f.hasHandler || fn.handler == handlerStrong || (fn.handler == handlerWeak && f.agentImport)
	}
	return f
}

func (f *flowFile) importRef(local, ref string) {
	f.agentImport = f.agentImport || reFlowAgentModule.MatchString(ref)
	if local != "" && local != "_" {
		f.imports[local] = &flowVal{ref: canonicalFlowRef(ref)}
	}
}

func flowOf(op flowOp, line int, kids ...*flowNode) *flowNode {
	for i, k := range kids {
		if k == nil {
			kids[i] = &flowNode{op: flowSeq, line: line}
		}
	}
	return &flowNode{op: op, line: line, kids: kids}
}

func flowNamed(op flowOp, line int, name string, kids ...*flowNode) *flowNode {
	n := flowOf(op, line, kids...)
	n.name = name
	return n
}

// join appends to an existing left operand so a long concatenation stays one flat node.
func (f *flowFile) join(line int, left, right *flowNode) *flowNode {
	if left != nil && left.op == flowJoin && right != nil {
		left.kids = append(left.kids, right)
		return left
	}
	return flowOf(flowJoin, line, left, right)
}

func (f *flowFile) equal(line int, a, b *flowNode) *flowNode {
	f.noteMethod(a)
	f.noteMethod(b)
	return flowOf(flowEq, line, a, b)
}

// noteMethod marks the enclosing function when it compares against the MCP tool invocation method.
func (f *flowFile) noteMethod(n *flowNode) {
	if n != nil && n.op == flowStr && n.name == "tools/call" {
		f.current.rpc = true
		f.current.handler = handlerStrong
	}
}

func (f *flowFile) function(line int, name string, params []flowParam, lowerBody func() *flowNode) *flowNode {
	fn := &flowNode{op: flowFunc, line: line, name: name, params: params}
	switch {
	case reFlowHandlerName.MatchString(name):
		fn.handler = handlerStrong
	case name == "_run" || name == "_arun" || name == "_call":
		fn.handler = handlerWeak
	}
	for _, p := range params {
		if strings.Contains(p.typ, "CallToolRequest") || strings.Contains(p.typ, "CallToolParams") {
			fn.handler = handlerStrong
		}
	}
	f.funcs = append(f.funcs, fn)
	outer := f.current
	f.current = fn
	fn.body = lowerBody()
	f.current = outer
	return fn
}

func (f *flowFile) call(line int, callee *flowNode, args []*flowNode) *flowNode {
	if callee == nil {
		callee = &flowNode{op: flowSeq, line: line}
	}
	n := flowOf(flowCall, line, append([]*flowNode{callee}, args...)...)
	args = n.kids[1:]
	if callee.name == "Sprintf" && len(args) > 0 && args[0].op == flowStr {
		return formatFlow(line, args[0].name, args[1:])
	}
	if callee.op == flowMember && callee.name == "format" && callee.kids[0].op == flowStr {
		return formatFlow(line, callee.kids[0].name, args)
	}
	if level := registrationLevel(callee, args); level != 0 {
		reg := &flowNode{handler: level, tool: registeredToolName(args)}
		for _, a := range args {
			f.register(a, reg, 0)
		}
	}
	for _, a := range args {
		if (a.op == flowMember || a.op == flowIndex) && strings.EqualFold(a.key(), "arguments") {
			f.dispatched[callee.name] = f.current
		}
	}
	text := callee.text()
	switch {
	case flowExitCalls[text]:
		return flowOf(flowExit, line, n)
	case (text == "assert" || text == "invariant") && len(args) > 0:
		return flowOf(flowAssert, line, args...)
	}
	return n
}

func registrationLevel(callee *flowNode, args []*flowNode) uint8 {
	switch callee.name {
	case "AddTool", "AddTools", "RegisterTool", "registerTool", "add_tool", "addTool", "register_tool":
		return handlerStrong
	case "tool", "call_tool":
		if callee.op == flowMember {
			return handlerStrong
		}
		return handlerWeak
	case "setRequestHandler":
		if len(args) > 0 && strings.Contains(args[0].name, "CallTool") {
			return handlerStrong
		}
	case "function_tool", "beta_tool", "beta_async_tool", "betaTool", "betaZodTool", "Tool", "FunctionTool",
		"StructuredTool", "DynamicTool", "DynamicStructuredTool", "from_function":
		return handlerWeak
	}
	return 0
}

func registeredToolName(args []*flowNode) string {
	for _, a := range args {
		switch a.op {
		case flowStr:
			return a.name
		case flowKeyword:
			if a.name == "name" {
				return a.kids[0].literal()
			}
		case flowList:
			if name := flowKeywordArg(a.kids, "name").literal(); name != "" {
				return name
			}
		default:
		}
	}
	return ""
}

// register marks functions passed to a tool registration, directly, by name, inside an options
// object, or through one wrapper call.
func (f *flowFile) register(n, reg *flowNode, depth int) {
	if depth > 3 {
		return
	}
	switch n.op {
	case flowFunc:
		n.handler = max(n.handler, reg.handler)
		n.tool = reg.tool
	case flowName, flowMember:
		f.registered[n.name] = reg
	case flowList, flowCall, flowKeyword, flowAddress, flowPass:
		kids := n.kids
		if n.op == flowCall {
			if n.kids[0].op == flowMember && !f.isGo {
				return // schema builders such as z.string().refine(fn)
			}
			kids = n.kids[1:]
		}
		for _, k := range kids {
			f.register(k, reg, depth+1)
		}
	default:
	}
}

func formatFlow(line int, format string, args []*flowNode) *flowNode {
	n := flowOf(flowJoin, line)
	at := 0
	for i, loc := range reFlowFormatVerb.FindAllStringIndex(format, -1) {
		if i >= len(args) {
			break
		}
		n.kids = append(n.kids, flowNamed(flowStr, line, format[at:loc[0]]), args[i])
		at = loc[1]
	}
	n.kids = append(n.kids, flowNamed(flowStr, line, format[at:]))
	if used := len(n.kids) / 2; used < len(args) {
		n.kids = append(n.kids, args[used:]...)
	}
	return n
}

// literal returns the constant string a node denotes, or "".
func (n *flowNode) literal() string {
	switch {
	case n == nil:
		return ""
	case n.op == flowStr:
		return n.name
	default:
		return n.val.literalText()
	}
}

func (v *flowVal) literalText() string {
	if v == nil {
		return ""
	}
	return v.lit
}

func (n *flowNode) valOrNil() *flowVal {
	if n == nil {
		return nil
	}
	return n.val
}

// key returns the constant member or subscript a node selects, or "".
func (n *flowNode) key() string {
	if n.op == flowIndex {
		return n.kids[1].literal()
	}
	return n.name
}

// dotted returns the binding key of a one-level member such as self.root or opts["path"].
func (n *flowNode) dotted() (string, bool) {
	key := n.key()
	if key == "" || n.kids[0].op != flowName {
		return "", false
	}
	return n.kids[0].name + "." + key, true
}

// text renders a callee for messages and matching.
func (n *flowNode) text() string {
	var parts []string
	for ; n != nil && len(parts) < 4; n = n.kids[0] {
		if n.op != flowMember && n.op != flowName {
			break
		}
		parts = append(parts, n.name)
		if n.op == flowName {
			break
		}
	}
	slices.Reverse(parts)
	return strings.Join(parts, ".")
}

func (n *flowNode) endsInSeparator() bool {
	if n.op == flowMember || n.op == flowName {
		if strings.EqualFold(n.name, "sep") || n.name == "Separator" {
			return true
		}
	}
	if n.op == flowCall && len(n.kids) == 2 {
		return n.kids[1].endsInSeparator() // string(filepath.Separator)
	}
	return n.val.has(traitSeparator)
}

// terminates reports whether control never continues past n.
func (n *flowNode) terminates() bool {
	if n == nil {
		return false
	}
	switch n.op {
	case flowReturn, flowExit:
		return true
	case flowSeq, flowPass:
		return len(n.kids) > 0 && n.kids[len(n.kids)-1].terminates()
	case flowIf:
		return n.kids[1].terminates() && n.kids[2].terminates()
	case flowTry:
		return !slices.ContainsFunc(n.kids, func(k *flowNode) bool { return !k.terminates() })
	default:
		return false
	}
}

// injected reports parameters supplied by the framework or limited to non-string scalars.
func (p flowParam) injected() bool {
	if p.target == nil || flowInjectedNames[strings.ToLower(strings.TrimLeft(p.target.name, "_"))] || flowScalarTypes[p.typ] {
		return true
	}
	return strings.HasPrefix(p.typ, "Literal[") || strings.Contains(p.typ, "Context") || strings.Contains(p.typ, "Session") || strings.Contains(p.typ, "Writer")
}
