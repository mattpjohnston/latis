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
	flowSlice                    // part of kids[0]; name is a constant start, "full" for [:], "@" after its last "@", ":" for the rest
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
	flowLoop    // iterated value, body, element target, index targets...
	flowTry     // body, handlers...
	flowSwitch  // subject, cases...
	flowCase    // body, conditions...
	flowReturn
	flowExit // raise, throw, or a call that ends the process; name is set for break and continue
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
	scope   bool // block whose declarations end with it
	local   bool // assignment or loop that declares its targets in the enclosing block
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
	target   *flowNode
	typ      string
	receiver bool // self or cls of a Python method, or a TypeScript this parameter
}

type originUndo struct{ name, origin string }

type flowFile struct {
	root         *flowNode
	imports      map[string]*flowVal
	isGo         bool
	isPython     bool
	agentImport  bool
	hasHandler   bool
	funcs        []*flowNode
	registered   map[string]*flowNode // handler name to the marking registration
	dispatched   map[string]*flowNode // callee given the decoded tool arguments, to its caller
	origins      map[string]string    // visible variable to the import its value was built from, absent when unknown
	originLog    []originUndo         // writes to origins that an enclosing function, class, or branch may revisit
	branches     int                  // conditional branches entered so far
	declared     map[string]int       // variables of the current JS/TS block to the branches entered before them
	breaks       int                  // break statements lowered so far
	nested       int                  // functions and classes around the node being lowered
	inClass      bool                 // lowering a Python class body, whose functions take a receiver
	localImports []*flowNode          // bindings of imports made inside a function or class
	rooted       map[string]bool      // struct fields that hold an *os.Root
	exempt       map[int]string       // line to the reason in its exemption comment
	current      *flowNode            // function being lowered
	depth        int
	steps        int // nodes lowered and evaluated plus undo records replayed, the unit scan cost is linear in
}

var (
	reFlowFormatVerb  = regexp.MustCompile(`%(?:\([^)]*\))?[-+# 0-9.*]*[a-zA-Z]|\{[^{}]*\}`)
	reFlowAgentModule = regexp.MustCompile(`^(?:mcp|fastmcp|agents|anthropic|claude_agent_sdk|langchain\w*|openai[-_.]agents|pydantic_ai)(?:[./]|$)|^@(?:modelcontextprotocol|langchain|anthropic-ai|openai/agents)(?:[/.]|$)|mark3labs/mcp-go|modelcontextprotocol/go-sdk`)
	reFlowHandlerName = regexp.MustCompile("(?i)^(?:handle|dispatch|process|on|execute|run)_?(?:mcp_?)?tools?_?calls?$|^(?:handle_?)?call_?tool$")
	reFlowServerName  = regexp.MustCompile("(?i)mcp|^(?:server|srv)$")
	reFlowInjected    = regexp.MustCompile(`^[*&]?(?:(?:Optional|Annotated)\[)?(?:\w+\.)*\w*(?:Context|ContextWrapper|Session|Writer|Runtime|RunnableConfig|CallbackManager|CallbackManagerForToolRun|Callbacks|RequestHandlerExtra)\b|\bInjected[A-Z]`)
	reFlowStringType  = regexp.MustCompile(`(?i)str|\bany\b|interface|rawmessage|byte`)
	reFlowExempt      = regexp.MustCompile(`(?:^|[\s#/*])latis-exempt:(.*)`)
	flowInjectedNames = flowSet("ctx context extra session runtime run_manager callbacks config")
	flowPythonContext = flowSet("ctx run_manager callbacks")
	flowScalarTypes   = flowSet("int float bool number boolean int32 int64 uint uint32 uint64 float64")
	flowExitCalls     = flowSet("panic os.Exit log.Fatal log.Fatalf sys.exit process.exit exit")
)

func newFlowFile() *flowFile {
	module := &flowNode{op: flowFunc, line: 1, tool: "main"}
	return &flowFile{root: module, current: module, imports: map[string]*flowVal{}, registered: map[string]*flowNode{}, dispatched: map[string]*flowNode{}, origins: map[string]string{}, rooted: map[string]bool{}, exempt: map[int]string{}, funcs: []*flowNode{module}}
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
	switch {
	case local == "" || local == "_":
	case f.nested > 0:
		f.setOrigin(local, canonicalFlowRef(ref))
		n := flowOf(flowAssign, 0, flowNamed(flowName, 0, local), flowOf(flowCall, 0, flowNamed(flowName, 0, "require"), flowNamed(flowStr, 0, ref)))
		n.local = true
		f.localImports = append(f.localImports, n)
	default:
		f.setOrigin(local, canonicalFlowRef(ref))
		f.imports[local] = &flowVal{ref: canonicalFlowRef(ref)}
	}
}

func (f *flowFile) setOrigin(name, origin string) {
	u := originUndo{name, f.origins[name]}
	if u.origin == origin {
		return // most variables hold nothing imported and never enter the log
	}
	f.originLog = append(f.originLog, u)
	f.restore(originUndo{name, origin})
}

// originMark is the start of a branch in the origin log.
type originMark struct{ at, branch int }

// originEnd is what branches that reach their join assigned to one variable.
type originEnd struct {
	origin   string
	branches int
}

// originJoin collects what alternative branches assigned. A variable that held an agent SDK object
// before them keeps that provenance only if some path to the join leaves it alone.
type originJoin struct {
	exhaustive bool // one of the branches always runs
	reached    int  // branches that continue at the join
	names      []string
	ends       map[string]originEnd
}

func (f *flowFile) fork() originMark {
	f.branches++
	return originMark{len(f.originLog), f.branches}
}

// changes returns the oldest log entry of each variable written since at and drops the later ones,
// which nobody needs to undo the writes.
func (f *flowFile) changes(at int) []originUndo {
	log := f.originLog[at:]
	f.steps += len(log)
	kept, seen := log[:0], map[string]bool{}
	for _, u := range log {
		if !seen[u.name] {
			seen[u.name] = true
			kept = append(kept, u)
		}
	}
	f.originLog = f.originLog[:at+len(kept)]
	return kept
}

func (f *flowFile) restore(u originUndo) {
	if u.origin == "" {
		delete(f.origins, u.name)
	} else {
		f.origins[u.name] = u.origin
	}
}

// declaredSince reports a variable the enclosing block declared inside the branch, as a switch case does.
func (f *flowFile) declaredSince(m originMark, name string) bool {
	return f.declared[name] >= m.branch
}

// skippable ends code that may not have run, so agent SDK objects it replaced may still be there.
func (f *flowFile) skippable(m originMark) {
	for _, u := range f.changes(m.at) {
		if !f.declaredSince(m, u.name) {
			f.restore(originUndo{u.name, optionalOrigin(u.origin, f.origins[u.name])})
		}
	}
}

// endBranch records what the branch assigned and undoes it, so its siblings start from the same state.
func (f *flowFile) endBranch(j *originJoin, m originMark, reaches bool) {
	if reaches {
		j.reached++
	}
	kept := f.originLog[:m.at]
	for _, u := range f.changes(m.at) {
		if f.declaredSince(m, u.name) {
			kept = append(kept, u)
			continue
		}
		if reaches {
			end, seen := j.ends[u.name]
			if !seen {
				j.names = append(j.names, u.name)
			}
			if cur := f.origins[u.name]; seen {
				end.origin = joinOrigins(end.origin, cur)
			} else {
				end.origin = cur
			}
			end.branches++
			if j.ends == nil {
				j.ends = map[string]originEnd{}
			}
			j.ends[u.name] = end
		}
		f.restore(u)
	}
	f.originLog = kept
}

func (f *flowFile) merge(j *originJoin) {
	for _, name := range j.names {
		end := j.ends[name]
		switch {
		case !j.exhaustive:
			end.origin = optionalOrigin(f.origins[name], end.origin)
		case end.branches < j.reached:
			// The other arms left it alone or assigned something unknown to a variable already unknown.
			end.origin = joinOrigins(f.origins[name], end.origin)
		}
		f.setOrigin(name, end.origin)
	}
}

const (
	heldOriginTag  = "/\x00before-try/" // marks an agent SDK object that a try statement may have replaced
	heldPartialTag = "\x00partial"      // marks a held object that is something unknown on another path
)

func isHeldOrigin(ref string) bool { return strings.Contains(ref, heldOriginTag) }

// originRank orders origins by how surely they hold an agent SDK object.
func originRank(ref string) int {
	switch {
	case !isAgentOrigin(ref):
		return 0
	case isHeldOrigin(ref):
		return 1
	default:
		return 2
	}
}

// joinOrigins returns the origin of a variable that holds a on one path and b on another. The likelier
// agent SDK object wins, and something unknown wins over an object of another package.
func joinOrigins(a, b string) string {
	if originRank(a) < originRank(b) {
		a, b = b, a
	}
	switch originRank(a) {
	case 0:
		if a == "" {
			return ""
		}
		return b
	case 1:
		if b == "" || strings.HasSuffix(b, heldPartialTag) {
			return strings.TrimSuffix(a, heldPartialTag) + heldPartialTag
		}
	}
	return a
}

// optionalOrigin joins an assignment that may not run with the state before it. A variable that was
// merely unset until then takes the assigned origin.
func optionalOrigin(before, assigned string) string {
	if before == "" && originRank(assigned) == 0 {
		return assigned
	}
	return joinOrigins(before, assigned)
}

func isAgentOrigin(ref string) bool {
	ref, _, _ = strings.Cut(ref, heldOriginTag)
	return reFlowAgentModule.MatchString(ref) || reFlowServerName.MatchString(ref)
}

// enclose lowers a function or class body, whose bindings are not visible after it.
func (f *flowFile) enclose(class bool, lower func() *flowNode) *flowNode {
	mark, declared, inClass := len(f.originLog), f.declared, f.inClass
	f.declared, f.inClass = nil, class
	f.nested++
	out := lower()
	f.steps += len(f.originLog) - mark
	for _, u := range slices.Backward(f.originLog[mark:]) {
		f.restore(u)
	}
	f.nested--
	f.originLog, f.declared, f.inClass = f.originLog[:mark], declared, inClass
	return out
}

// block lowers a JS/TS block, after which the names it declared mean what they did before.
func (f *flowFile) block(lower func() *flowNode) *flowNode {
	outer, mark := f.declared, len(f.originLog)
	f.declared = map[string]int{}
	out := lower()
	log, kept := f.originLog[mark:], f.originLog[:mark]
	f.steps += len(log)
	for _, u := range slices.Backward(log) {
		if _, local := f.declared[u.name]; local {
			f.restore(u)
		}
	}
	for _, u := range log {
		if _, local := f.declared[u.name]; !local {
			kept = append(kept, u) // enclosing branches have no use for the block's own variables
		}
	}
	f.originLog, f.declared = kept, outer
	return out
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
	fn.body = f.enclose(false, func() *flowNode {
		for _, p := range params {
			f.noteOrigin(p.target, "", false)
		}
		return lowerBody()
	})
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
	if level := f.registrationLevel(callee, args); level != 0 {
		reg := &flowNode{handler: level, tool: registeredToolName(args)}
		for _, a := range args {
			f.register(a, reg, 0)
		}
	}
	for _, a := range args {
		if f.isPython && a.op == flowKeyword && a.name == "on_call_tool" && f.provenance(callee) == "mcp.server.Server" {
			f.register(a, &flowNode{handler: handlerStrong}, 0)
		}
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

// provenance returns the import a callee or value was reached through, or "" when the file does not say.
func (f *flowFile) provenance(n *flowNode) string {
	for depth := 0; n != nil && depth < 8; depth++ {
		if n.op == flowName {
			return f.origins[n.name]
		}
		if n.op != flowMember && n.op != flowCall && n.op != flowPass {
			return ""
		}
		n = n.kids[0]
	}
	return ""
}

// noteOrigin remembers which import a variable was built from, as in server = FastMCP("notes"). A
// local declaration only does so until its block ends.
func (f *flowFile) noteOrigin(target *flowNode, origin string, local bool) {
	if target == nil {
		return
	}
	switch target.op {
	case flowName:
		if _, seen := f.declared[target.name]; local && f.declared != nil && !seen {
			f.declared[target.name] = f.branches
		}
		f.setOrigin(target.name, origin)
	case flowPattern, flowKeyword, flowSplat, flowPass:
		for _, k := range target.kids {
			f.noteOrigin(k, origin, local)
		}
	default:
	}
}

// registrationLevel decides whether a call registers tool handlers. The name alone is not enough when
// the file shows that the callee belongs to some other package.
func (f *flowFile) registrationLevel(callee *flowNode, args []*flowNode) uint8 {
	level := namedRegistration(callee, args)
	if level == 0 {
		return 0
	}
	ref, _, _ := strings.Cut(f.provenance(callee), heldOriginTag)
	receiver := ""
	if callee.op == flowMember {
		receiver = callee.kids[0].name
	}
	generic := callee.name == "tool" || callee.name == "call_tool"
	local := ref == "" || ref[0] == '.' || strings.HasPrefix(ref, "@/") || strings.HasPrefix(ref, "~/")
	switch {
	case reFlowAgentModule.MatchString(ref):
		return level
	case local || reFlowServerName.MatchString(ref):
		if generic && !reFlowServerName.MatchString(receiver) {
			return handlerWeak
		}
		return level
	case generic || level == handlerWeak:
		return 0
	default:
		return handlerWeak
	}
}

func namedRegistration(callee *flowNode, args []*flowNode) uint8 {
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
			for _, field := range a.kids {
				if field.op == flowKeyword && field.name == "name" && field.kids[0].op == flowStr {
					return field.kids[0].name
				}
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
	case flowList, flowCall, flowKeyword, flowAddress, flowPass, flowSplat:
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

// key returns the constant member or subscript a node selects, or "".
func (n *flowNode) key() string {
	if n.op == flowIndex {
		return n.kids[1].literal()
	}
	return n.name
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
func (n *flowNode) terminates() bool { return n.ends(true) }

// leaves reports whether control leaves the function at n. After a break or continue it goes on nearby.
func (n *flowNode) leaves() bool { return n.ends(false) }

func (n *flowNode) ends(jumps bool) bool {
	if n == nil {
		return false
	}
	switch n.op {
	case flowReturn:
		return true
	case flowExit:
		return jumps || n.name == ""
	case flowSeq, flowPass:
		return len(n.kids) > 0 && n.kids[len(n.kids)-1].ends(jumps)
	case flowIf:
		return n.kids[1].ends(jumps) && n.kids[2].ends(jumps)
	case flowTry:
		return !slices.ContainsFunc(n.kids, func(k *flowNode) bool { return !k.ends(jumps) })
	default:
		return false
	}
}

// injected reports parameters supplied by the framework or limited to non-string scalars. A name such
// as config or session only counts together with a framework type or the SDK's handler signature.
func (f *flowFile) injected(p flowParam, position int) bool {
	name := strings.ToLower(strings.TrimLeft(p.target.name, "_"))
	switch {
	case p.receiver, flowScalarTypes[p.typ], strings.HasPrefix(p.typ, "Literal["), reFlowInjected.MatchString(p.typ):
		return true
	case !flowInjectedNames[name]:
		return false
	case f.isGo:
		return !reFlowStringType.MatchString(p.typ)
	case f.isPython:
		return p.typ == "" && flowPythonContext[name]
	default:
		return (p.typ == "" || p.typ == "any" || p.typ == "unknown") && (position > 0 || name == "extra")
	}
}

// noteExemption records the canonical exemption marker of one comment. Text outside comments and
// markers without a reason do not exempt anything.
func (f *flowFile) noteExemption(line int, comment string) {
	for i, text := range strings.Split(comment, "\n") {
		if m := reFlowExempt.FindStringSubmatch(text); m != nil {
			if reason := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(m[1]), "*/")); reason != "" {
				f.exempt[line+i] = reason
			}
		}
	}
}

// exemptions renders the recorded comments as the source lines the shared exemption lookup reads.
func (f *flowFile) exemptions(count int) []string {
	if len(f.exempt) == 0 {
		return nil
	}
	lines := make([]string, count)
	for line, reason := range f.exempt {
		if line >= 1 && line <= count {
			lines[line-1] = "latis-exempt: " + reason
		}
	}
	return lines
}
