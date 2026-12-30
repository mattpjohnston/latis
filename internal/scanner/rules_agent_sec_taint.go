package scanner

import (
	"bytes"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// flowHazard is the set of sink families a value can still harm. Path escape is split in two
// because "reject .." and "reject absolute" are separate checks that are only safe together.
type flowHazard uint8

const (
	hazardCommand flowHazard = 1 << iota
	hazardURL
	hazardParent
	hazardAbsolute

	hazardPath = hazardParent | hazardAbsolute
	hazardAll  = hazardCommand | hazardURL | hazardPath
)

const (
	maxFlowSources     = 8
	maxFlowSourceDepth = 6
	fullEnvironment    = "the full process environment"
)

// flowFact records that hazards no longer apply to a source.
type flowFact struct {
	src    int
	hazard flowHazard
}

type flowSource struct {
	parent, depth int
	name          string
	live, cleared flowHazard
}

type flowSourceKey struct {
	parent int
	name   string
}

// flowUndo restores one binding (src < 0) or one source's live hazards.
type flowUndo struct {
	name string
	val  *flowVal
	had  bool
	src  int
	live flowHazard
}

// flowPending is a joined path or built request whose use may lie outside the handler.
type flowPending struct {
	rule   model.RuleID
	node   *flowNode
	val    *flowVal
	hazard flowHazard
}

type flowHit struct {
	rule model.RuleID
	src  int
}

type flowHandler struct {
	name     string
	rpc      bool
	pending  []flowPending
	hit      map[flowHit]bool   // sources already reported per rule
	confined map[*flowNode]bool // joins consumed by a rooted filesystem, longer join or helper return
	returned *flowVal           // joined paths returned by a direct Python helper
}

// flowScope records the bindings that declarations in one lexical block shadow.
type flowScope struct {
	outer    *flowScope
	shadowed []flowUndo
	names    map[string]bool
}

type flowHelper struct {
	fn    *flowNode
	calls int
}

// flowEngine interprets each lowered node a bounded number of times.
type flowEngine struct {
	em        *agentSecEmitter
	file      *flowFile
	env       map[string]*flowVal
	journal   []flowUndo
	scope     *flowScope
	sources   []flowSource
	interned  map[flowSourceKey]int
	handlers  int // handlers entered so far; keeps equal parameter names distinct
	handler   *flowHandler
	returning bool // return statements belong to the handler or helper, not a nested callback
	seen      map[string]int
	globals   map[string]*flowVal
	helpers   map[*flowVal]*flowHelper
}

var (
	flowActivationTokens = [][]byte{
		[]byte("mcp"), []byte("MCP"), []byte("modelcontextprotocol"), []byte("langchain"), []byte("agents"), []byte("anthropic"),
		[]byte("tools/call"), []byte("CallTool"), []byte("ToolsCall"), []byte("ToolCall"), []byte("tool_call"), []byte("tools_call"),
		[]byte("Tool("), []byte("_tool("), []byte(".tool"),
	}
	reFlowPinnedURL     = regexp.MustCompile(`^(?:(?:https?|wss?)://[^/?#]+[/?#]|/[^/\\])`)
	reFlowStrictPattern = regexp.MustCompile(`^\^(?:[^./\\]|\\[-wd])*\$$`)
	reFlowPathGuard     = regexp.MustCompile("(?i)confin|safe_?(?:join|path|resolve)|secure_?(?:join|path|filename)|(?:within|inside|under|outside|escapes?)_?(?:root|base|workspace|dir|allowed|repo)|(?:validate|check|assert|ensure|verify)_?(?:allowed_?|safe_?|repo_?|workspace_?|file_?|rel_?)*path|path_?(?:is_?)?(?:allowed|within|inside|safe|traversal)|is_?(?:sub_?path|allowed_?path)")
	reFlowURLGuard      = regexp.MustCompile("(?i)(?:private|internal|loopback|link_?local|metadata|reserved|blocked|denied|forbidden|unsafe|allow(?:ed|list)|whitelist|permitted|trusted|public|safe|validate|check|assert|ensure|verify)_?(?:outbound_?|remote_?|external_?|ipv?[46]?_?|target_?)*(?:ip|url|uri|host|hostname|addr|address|domain|origin|egress)|ssrf|^is_?(?:private|loopback|link_?local|reserved|unspecified|multicast)")
	reFlowDenyWord      = regexp.MustCompile("(?i)private|internal|loopback|link_?local|metadata|reserved|blocked|denied|forbidden|unsafe|unspecified|multicast|outside|escape|traversal")
	reFlowPredicate     = regexp.MustCompile("(?i)^(?:is|has|can|within|inside|path_?(?:is|allowed|within|inside|safe))")
	reFlowAccessor      = regexp.MustCompile("(?i)^(?:get|require|optional|param|arg|pop|value|string$|lookup)")
	reFlowResultWrapper = regexp.MustCompile("(?i)result|content|response|message|text|errorf")
	reFlowRequestVerb   = regexp.MustCompile("(?i)^(?:fetch|get|send|post|put|request|download|load|read)")
	reFlowTransmit      = regexp.MustCompile("(?i)^(?:do|send|fetch|execute|roundtrip|urlopen|dispatch)$")
	reFlowURLName       = regexp.MustCompile("(?i)(?:url|uri|href|link|endpoint|webhook)$")
	reFlowURLType       = regexp.MustCompile(`^(?:\*?url\.URL|(?:\w+\.)*(?:URL|(?:Any|AnyHttp|Http)Url))$`)
	reFlowLogger        = regexp.MustCompile("(?i)^_?(?:console|logging|logger|log|slog)$")

	// flowTransparent lists callees whose result still carries their arguments. Any other free
	// function is assumed to validate or fetch, which keeps findings precise at the cost of recall.
	flowTransparent = flowSet("str string bytes bytearray buffer dict list tuple set sorted path purepath posixpath url fspath " +
		"loads parse safeparse parseasync model_validate validate_python unmarshal decode unquote decodeuri decodeuricomponent from assign entries values " +
		"abs abspath realpath normpath normalize expanduser expandvars clean evalsymlinks fromslash toslash resolve join joinpath " +
		"trimspace trim trimprefix trimsuffix trimleft trimright tolower toupper replace replaceall split fields " +
		"newreader newbufferstring newdecoder newbuffer readall urljoin urlparse urlsplit parserequesturi relative relpath rel commonpath " +
		"lookupip lookuphost lookupnetip lookupaddr gethostbyname getaddrinfo lookup ip_address parseip parseaddr promisify append concat " +
		"parsestring parseargument stringify dumps marshal marshalindent sprint sprintln repr tostring")
	flowIdentity   = flowSet("str string strip trim trimspace tostring lower tolower casefold parsestring")
	flowDecoder    = flowSet("loads parse safeparse parseasync model_validate validate_python unmarshal decode dict list assign parsestring parseargument newreader newdecoder newbuffer newbufferstring readall append")
	flowNormalizer = flowSet("abs abspath realpath normpath normalize clean evalsymlinks resolve join")
	flowLeakMethod = flowSet("copy items values tostring strip trim encode decode replace join format")
	flowURLParsers = flowSet("url urlparse urlsplit parserequesturi")
	flowCutMethod  = flowSet("split rsplit partition rpartition")
	flowPathMethod = flowSet("open read_text read_bytes write_text write_bytes unlink iterdir mkdir rmdir touch")
	// flowClients maps constructors to the canonical name whose methods act on the result.
	flowClients = map[string]string{
		"os.OpenRoot": "os.Root", "os.Root.OpenRoot": "os.Root", "os.Root.FS": "os.Root",
		"httpx.AsyncClient": "httpx", "httpx.Client": "httpx", "requests.Session": "requests", "requests.session": "requests",
		"httpx2.AsyncClient": "httpx", "httpx2.Client": "httpx",
		"aiohttp.ClientSession": "aiohttp", "axios.create": "axios", "net/http.Client": "net/http.DefaultClient",
	}
	// flowRequests maps request constructors to the position of their URL.
	flowRequests = map[string]int{
		"net/http.NewRequest": 1, "net/http.NewRequestWithContext": 2, "requests.Request": 1, "httpx.Request": 1,
		"urllib.request.Request": 0, "Request": 0, "undici.Request": 0, "node-fetch.Request": 0,
	}
)

func flowSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// scanAgentToolSource reports tool-handler arguments that reach a shell, URL, or filesystem sink
// unguarded, and environment credentials that leave through a tool result, log, or request.
func scanAgentToolSource(relPath string, data []byte, lines []string, pol policy.Policy, fp *model.FilePosture) {
	if !pol.IncludesPack(model.PackAgentSec) {
		return
	}
	if !slices.ContainsFunc(flowActivationTokens, func(tok []byte) bool { return bytes.Contains(data, tok) }) {
		return
	}
	var file *flowFile
	switch ext := strings.ToLower(filepath.Ext(relPath)); ext {
	case ".go":
		file = lowerGoFlow(relPath, data)
	case ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx":
		file = lowerAppFlow(ext, data)
	}
	if file == nil || !file.hasHandler {
		return
	}
	e := &flowEngine{
		em:       &agentSecEmitter{fp: fp, relPath: relPath, exempts: newFileExemptionCache(file.exemptions(len(lines)))},
		file:     file,
		env:      file.imports,
		interned: map[flowSourceKey]int{},
		seen:     map[string]int{},
	}
	e.eval(file.root)
}

// --- state ---

func (e *flowEngine) set(name string, v *flowVal) {
	old, had := e.env[name]
	e.journal = append(e.journal, flowUndo{name: name, val: old, had: had, src: -1})
	e.env[name] = v
}

// declare binds a name for the rest of the current block only.
func (e *flowEngine) declare(name string, v *flowVal) {
	if s := e.scope; s != nil && !s.names[name] {
		old, had := e.env[name]
		s.shadowed = append(s.shadowed, flowUndo{name: name, val: old, had: had})
		if s.names == nil {
			s.names = map[string]bool{}
		}
		s.names[name] = true
	}
	e.set(name, v)
}

// leaveScope restores the bindings the innermost block shadowed.
func (e *flowEngine) leaveScope() {
	for _, u := range slices.Backward(e.scope.shadowed) {
		e.set(u.name, u.val)
		if !u.had {
			delete(e.env, u.name) // a global again, as before the block
		}
	}
	e.scope = e.scope.outer
}

func (e *flowEngine) apply(facts []flowFact) {
	for _, f := range facts {
		s := &e.sources[f.src]
		e.journal = append(e.journal, flowUndo{src: f.src, live: s.live})
		s.live &^= f.hazard
		s.cleared |= f.hazard
	}
}

// leave undoes everything since mark. With merge set the branch can fall through, so each changed
// binding becomes the join of both paths and each guard established only inside it lapses.
func (e *flowEngine) leave(mark int, merge bool) {
	type change struct {
		name     string
		val, old *flowVal
		has, had bool
	}
	var changes []change
	index := map[string]int{}
	e.file.steps += len(e.journal) - mark
	for i := len(e.journal) - 1; i >= mark; i-- {
		u := e.journal[i]
		if u.src >= 0 {
			e.sources[u.src].live = u.live
			continue
		}
		at, ok := index[u.name]
		if !ok {
			at = len(changes)
			index[u.name] = at
			val, has := e.env[u.name]
			changes = append(changes, change{name: u.name, val: val, has: has})
		}
		changes[at].old, changes[at].had = u.val, u.had
		if u.had {
			e.env[u.name] = u.val
		} else {
			delete(e.env, u.name)
		}
	}
	e.journal = e.journal[:mark]
	if merge {
		for _, c := range changes {
			if c.has && (c.val != c.old || !c.had) {
				e.set(c.name, mergeFlowVals(c.old, c.val))
			}
		}
	}
}

func (e *flowEngine) branch(body *flowNode, facts []flowFact) {
	mark := len(e.journal)
	e.apply(facts)
	e.eval(body)
	e.leave(mark, !body.terminates())
}

func (e *flowEngine) source(parent int, name string) *flowVal {
	depth, key := 0, flowSourceKey{-e.handlers, name}
	if parent >= 0 {
		depth, key.parent = e.sources[parent].depth+1, parent
	}
	id, ok := e.interned[key]
	switch {
	case depth > maxFlowSourceDepth:
		id = parent
	case !ok:
		id = len(e.sources)
		e.sources = append(e.sources, flowSource{parent: parent, depth: depth, name: name, live: hazardAll})
		e.interned[key] = id
	}
	return &flowVal{srcs: []int{id}, hazard: hazardAll, traits: traitExact | traitContainer}
}

// live returns the first source of v that can still trigger any of the wanted hazards, or -1.
func (e *flowEngine) live(v *flowVal, want flowHazard) int {
	if v == nil {
		return -1
	}
	for _, s := range v.srcs {
		h := v.hazard & want
		for at := s; at >= 0 && h != 0; at = e.sources[at].parent {
			h &= e.sources[at].live
		}
		if h != 0 {
			return s
		}
	}
	return -1
}

func (e *flowEngine) label(src int) string {
	var parts []string
	for ; src >= 0; src = e.sources[src].parent {
		if name := e.sources[src].name; name != "" {
			parts = append(parts, name)
		}
	}
	slices.Reverse(parts)
	return strings.Join(parts, ".")
}

// --- interpretation ---

func (e *flowEngine) eval(n *flowNode) *flowVal {
	if n == nil {
		return nil
	}
	e.file.steps++
	if n.scope {
		e.scope = &flowScope{outer: e.scope}
	}
	n.val = e.evalNode(n)
	if n.scope {
		e.leaveScope()
	}
	return n.val
}

func (e *flowEngine) evalKids(n *flowNode) *flowVal {
	var out *flowVal
	for _, k := range n.kids {
		v := e.eval(k)
		if leak := v.leaked(); leak != "" && v.leak == "" {
			v = &flowVal{leak: leak}
		}
		out = joinFlowVals(out, v)
	}
	return out
}

func (e *flowEngine) evalNode(n *flowNode) *flowVal {
	switch n.op {
	case flowName:
		if v, ok := e.env[n.name]; ok {
			return v
		}
		return &flowVal{ref: n.name}
	case flowStr:
		return &flowVal{lit: n.name, traits: literalTraits(n.name)}
	case flowLiteral:
		switch n.name {
		case "true", "True":
			return &flowVal{traits: traitTrue}
		case "false", "False":
			return &flowVal{traits: traitFalse}
		}
	case flowMember, flowIndex:
		return e.member(n)
	case flowPass, flowAddress:
		return e.eval(n.kids[0])
	case flowSlice:
		v := e.eval(n.kids[0])
		if v.has(traitUserinfo) {
			switch n.name {
			case "@":
				return v.with(hazardAll, 0, traitUserinfo)
			case "full", "0":
				return v
			default:
				return e.netlocText(v)
			}
		}
		if from, err := strconv.Atoi(n.name); err == nil && v != nil && v.items != nil {
			return v.tail(from)
		}
		return v.with(hazardAll, 0, traitExact|traitContainer|traitRelative|traitObject)
	case flowKeyword, flowSplat:
		return e.evalKids(n).with(hazardAll, 0, traitExact|traitContainer|traitRelative|traitObject)
	case flowList:
		v := e.evalKids(n)
		if n.scope { // the kids of a comprehension are clauses, not elements
			return v.with(hazardAll, 0, traitExact|traitContainer|traitRelative|traitObject)
		}
		return v.withItems(flowItems(n.kids))
	case flowPathDivide:
		left, right := e.eval(n.kids[0]), e.eval(n.kids[1])
		return joinFlowVals(left, right).with(hazardAll, traitPath, traitExact|traitContainer|traitResolved|traitRelative)
	case flowJoin:
		return e.concat(n)
	case flowAnd, flowOr:
		return e.shortCircuit(n)
	case flowCond:
		e.eval(n.kids[0])
		var out *flowVal
		for i, k := range n.kids[1:] {
			mark := len(e.journal)
			e.apply(e.facts(n.kids[0], i == 0))
			out = mergeFlowVals(out, e.eval(k))
			e.leave(mark, true)
		}
		return out
	case flowAssign:
		return e.assign(n)
	case flowCall:
		return e.call(n)
	case flowFunc:
		e.function(n, nil)
	case flowIf:
		e.eval(n.kids[0])
		then, other := n.kids[1], n.kids[2]
		yes, no := e.facts(n.kids[0], true), e.facts(n.kids[0], false)
		e.branch(then, yes)
		e.branch(other, no)
		if then.terminates() {
			e.apply(no)
		} else if other.terminates() {
			e.apply(yes)
		}
	case flowLoop:
		iter := e.eval(n.kids[0])
		mark := len(e.journal)
		if element := iter; len(n.kids) > 2 {
			if iter != nil && iter.items != nil {
				element = iter.withItems(nil)
			}
			e.bind(n.kids[2], element, n.local)
			for _, index := range n.kids[3:] {
				e.bind(index, nil, n.local)
			}
		}
		e.eval(n.kids[1])
		var checked []flowFact
		if iter != nil {
			// A guard applied to every element of a caller-supplied list covers the whole list.
			for _, s := range iter.srcs {
				checked = append(checked, flowFact{s, hazardAll &^ e.sources[s].live})
			}
		}
		e.leave(mark, true)
		e.apply(checked)
	case flowTry:
		mark := len(e.journal)
		e.eval(n.kids[0])
		escapes := false
		for _, h := range n.kids[1:] {
			e.branch(h, nil)
			escapes = escapes || !h.terminates()
		}
		if escapes {
			e.leave(mark, true)
		}
	case flowSwitch:
		e.eval(n.kids[0])
		for _, c := range n.kids[1:] {
			var facts []flowFact
			for _, cond := range c.kids[1:] {
				e.eval(cond)
				if len(c.kids) == 2 {
					facts = e.facts(cond, true)
				}
			}
			e.branch(c.kids[0], facts)
			if c.kids[0].terminates() {
				for _, cond := range c.kids[1:] {
					e.apply(e.facts(cond, false))
				}
			}
		}
	case flowReturn:
		v := e.evalKids(n)
		if e.returning && e.handler.returned != nil {
			if v != nil && v.join != nil && e.live(v, hazardPath) >= 0 {
				// Defer the joined path to this call site so a caller's guard can cover it.
				e.handler.confined[v.join] = true
				e.handler.returned = joinFlowVals(e.handler.returned, &flowVal{
					srcs: v.srcs, hazard: v.hazard & hazardPath, traits: v.traits & (traitPath | traitResolved),
				})
			}
		} else if e.returning && v.leaked() != "" {
			e.reportLeak(n.line, "its tool result", v.leaked())
		}
	case flowAssert:
		e.evalKids(n)
		e.apply(e.facts(n.kids[0], true))
	case flowSeq, flowExit:
		e.sequence(n)
	case flowNot, flowEq, flowIn, flowOther, flowPattern, flowCase:
		e.evalKids(n)
	}
	return nil
}

// sequence defers declarations so handlers see every constant of the enclosing scope.
func (e *flowEngine) sequence(n *flowNode) {
	module := e.file.isPython && n == e.file.root.body
	if module {
		e.helpers = map[*flowVal]*flowHelper{}
	}
	for _, k := range n.kids {
		if k != nil && k.name != "" && (k.op == flowFunc || k.op == flowSeq && k.decl && e.file.isPython) {
			v := &flowVal{}
			if module && k.op == flowFunc && k.handler == 0 {
				e.helpers[v] = &flowHelper{fn: k}
			}
			e.bind(flowNamed(flowName, k.line, k.name), v, n.scope)
		}
	}
	for _, deferred := range []bool{false, true} {
		if deferred && module {
			e.globals = maps.Clone(e.env)
		}
		for _, k := range n.kids {
			if k != nil && k.decl == deferred {
				e.eval(k)
			}
		}
	}
}

// Check direct Python helpers with the caller's actual arguments and the module's globals.
// Bound repeated calls and disable further descent so recursion and fan-out stay linear.
func (e *flowEngine) checkHelper(h *flowHelper, items []flowItem) *flowVal {
	if e.globals == nil || h.calls >= maxFlowSources || !slices.ContainsFunc(items, func(it flowItem) bool {
		return e.live(it.val, hazardAll) >= 0
	}) {
		return nil
	}
	h.calls++
	mark, env, helpers, returning, scope := len(e.journal), e.env, e.helpers, e.returning, e.scope
	caller := e.handler
	e.handler = &flowHandler{name: caller.name, rpc: caller.rpc, hit: caller.hit, confined: map[*flowNode]bool{}, returned: &flowVal{}}
	e.env, e.helpers, e.returning, e.scope = e.globals, nil, true, nil
	for i, p := range h.fn.params {
		e.bind(p.target, flowItemArg(items, i, p.target.name), false)
	}
	e.eval(h.fn.body)
	e.flushPending()
	result := e.handler.returned
	e.handler = caller
	e.leave(mark, false)
	e.env, e.helpers, e.returning, e.scope = env, helpers, returning, scope
	if len(result.srcs) == 0 {
		return nil
	}
	return result
}

func (e *flowEngine) shortCircuit(n *flowNode) *flowVal {
	// Flatten the left spine so long operator chains stay linear.
	operands := []*flowNode{n.kids[1]}
	left := n.kids[0]
	for ; left != nil && left.op == n.op; left = left.kids[0] {
		operands = append(operands, left.kids[1])
	}
	operands = append(operands, left)
	mark := len(e.journal)
	var out *flowVal
	for _, k := range slices.Backward(operands) {
		out = mergeFlowVals(out, e.eval(k))
		e.apply(e.facts(k, n.op == flowAnd))
	}
	e.leave(mark, true)
	return out
}

func (e *flowEngine) function(fn *flowNode, element *flowVal) {
	mark, outer, returning := len(e.journal), e.handler, e.returning
	isHandler := fn.handler == handlerStrong || (fn.handler == handlerWeak && e.file.agentImport)
	e.returning = isHandler
	if isHandler {
		name := fn.tool
		if name == "" {
			name = fn.name
		}
		e.handler = &flowHandler{name: name, rpc: fn.rpc, hit: map[flowHit]bool{}, confined: map[*flowNode]bool{}}
		e.handlers++
	}
	for i, p := range fn.params {
		v := &flowVal{}
		switch {
		case p.typ == "*os.Root":
			v.ref = "os.Root"
		case isHandler && !e.file.injected(p, i):
			if v = e.source(-1, p.target.name); reFlowURLType.MatchString(p.typ) {
				v.traits |= traitURL
			}
		case i == 0 && element != nil && len(element.srcs) > 0:
			v = element
		}
		e.bind(p.target, v, false)
	}
	e.eval(fn.body)
	if isHandler {
		e.flushPending()
	}
	e.leave(mark, false)
	e.handler, e.returning = outer, returning
}

func (e *flowEngine) assign(n *flowNode) *flowVal {
	last := len(n.kids) - 1
	v := e.eval(n.kids[last])
	for i, target := range n.kids[:last] {
		bound := v
		if i > 0 && v != nil {
			bound = &flowVal{vouch: v.vouch} // trailing Go results are errors or ok flags
		}
		e.bind(target, bound, n.local)
	}
	return v
}

func (e *flowEngine) bind(target *flowNode, v *flowVal, local bool) {
	if target == nil {
		return
	}
	switch target.op {
	case flowName:
		if local {
			e.declare(target.name, v)
		} else {
			e.set(target.name, v)
		}
	case flowMember, flowIndex:
		e.bindField(target, v)
	case flowKeyword:
		e.bind(target.kids[0], e.access(v, target.name), local)
	case flowPattern:
		positional := v != nil && v.items != nil && !slices.ContainsFunc(target.kids, func(k *flowNode) bool { return k.op == flowKeyword })
		for i, k := range target.kids {
			part := v
			if positional && k.op == flowSplat {
				part = v.tail(i)
			} else if element, ok := v.element(strconv.Itoa(i)); ok && positional {
				part = element
			}
			e.bind(k, part, local)
		}
	case flowPass, flowSplat, flowAddress:
		for _, k := range target.kids {
			e.bind(k, v, local)
		}
	default:
	}
}

// bindField updates one member of a named object. Fields stay apart from each other, so guarding or
// replacing one does not vouch for its siblings.
func (e *flowEngine) bindField(target *flowNode, v *flowVal) {
	base := target.kids[0]
	if base.op != flowName {
		return
	}
	old, bound := e.env[base.name]
	if !bound {
		old = &flowVal{ref: base.name}
	}
	out := &flowVal{}
	if old != nil {
		*out = *old
	}
	self := base.name == "self" || base.name == "this" || e.file.isGo
	if target.op == flowIndex && v != nil {
		*out = *joinFlowVals(out, v.with(hazardAll, 0, traitExact|traitContainer|traitObject))
	} else if leak := v.leaked(); leak != "" && !self {
		out.leak = leak
	}
	if old != nil {
		out.items = slices.Clone(old.items)
	}
	if key := target.key(); key != "" {
		out.items = addFlowItem(out.items, key, v)
	} else if out.items != nil {
		out.items = replaceFlowElement(out.items, target.kids[1].name, v)
	}
	e.set(base.name, out)
}

func (e *flowEngine) member(n *flowNode) *flowVal {
	base := e.eval(n.kids[0])
	key := n.name
	if n.op == flowIndex {
		idx := e.eval(n.kids[1])
		if key = n.kids[1].literal(); key == "" {
			if e.live(idx, hazardAll) >= 0 {
				if base.leaked() == fullEnvironment {
					return &flowVal{leak: "a caller-selected environment variable"}
				}
				if e.live(base, hazardAll) < 0 {
					return &flowVal{vouch: idx.membership()}
				}
			}
			if v, ok := base.element(n.kids[1].name); ok && n.kids[1].op == flowLiteral {
				return v
			}
			return base.with(hazardAll, 0, traitExact|traitContainer|traitObject)
		}
	}
	return e.access(base, key)
}

func (e *flowEngine) access(base *flowVal, key string) *flowVal {
	if v, ok := base.field(key); ok {
		return v
	}
	switch {
	case base == nil || len(base.srcs) == 0:
		switch {
		case e.handler != nil && e.handler.rpc && isRPCPayloadKey(key):
			return e.source(-1, key)
		case e.file.rooted[key]:
			return &flowVal{ref: "os.Root"}
		case base.leaked() == fullEnvironment && base.leak == "":
			return envVarValue(key)
		case base.refName() != "" && len(base.ref) < 256:
			return &flowVal{ref: canonicalFlowRef(base.ref + "." + key)}
		}
		return nil
	case isHostComponent(key) && e.isURL(base):
		traits := traitHost
		if key == "netloc" {
			traits |= traitUserinfo
		}
		return base.with(hazardAll, traits, traitExact|traitContainer|traitObject)
	case base.has(traitRequest):
		out := base.with(hazardAll, 0, traitRequest)
		if out.leak = ""; strings.EqualFold(key, "url") {
			out.traits |= traitURL
		}
		return out
	case base.has(traitContainer) && len(base.srcs) == 1:
		v := e.source(base.srcs[0], key)
		v.hazard = base.hazard
		return v
	default:
		return base.with(hazardAll, 0, traitExact|traitResolved|traitRelative|traitObject)
	}
}

// request builds the value of an unsent request. It carries the hazards of its URL and any credential
// among its arguments. Fields of an options object, or of a request it copies, become its own.
func (e *flowEngine) request(args []flowItem, at int) *flowVal {
	url := flowItemArg(args, at, "url")
	leak := ""
	items := make([]flowItem, 0, len(args)+1)
	for _, it := range args {
		if l := it.val.leaked(); l != "" && leak != fullEnvironment {
			leak = l
		}
		if it.name == "" && it.val != nil && it.val.items != nil {
			items = spreadFlowItems(items, it.val)
		} else {
			items = addFlowItem(items, it.name, it.val)
		}
	}
	key := "url"
	if e.file.isGo {
		key = "URL"
	}
	items = addFlowItem(items, key, url.with(hazardAll, traitURL, traitExact|traitContainer|traitRelative|traitRequest))
	out := url.withItems(items)
	out.traits |= traitRequest
	out.leak = leak
	return out
}

// isURL reports whether a host member of v is a component of the URL v holds, rather than a separate
// caller-supplied field that happens to be called host.
func (e *flowEngine) isURL(v *flowVal) bool {
	if v.has(traitObject) {
		return true
	}
	return v.has(traitContainer) && len(v.srcs) == 1 && reFlowURLName.MatchString(e.sources[v.srcs[0]].name)
}

func isRPCPayloadKey(key string) bool {
	return strings.EqualFold(key, "arguments") || strings.EqualFold(key, "params")
}

func isHostComponent(key string) bool {
	switch strings.ToLower(key) {
	case "host", "hostname", "netloc", "origin":
		return true
	default:
		return false
	}
}

func envVarValue(name string) *flowVal {
	if isSecretKeyName(name) || name == "AWS_ACCESS_KEY_ID" || name == "AWS_BEARER_TOKEN_BEDROCK" {
		return &flowVal{leak: name}
	}
	return nil
}

func canonicalFlowRef(ref string) string {
	ref = strings.TrimPrefix(ref, "node:")
	for _, alias := range []string{"fs/promises", "fs.promises", "fs-extra"} {
		if ref == alias || strings.HasPrefix(ref, alias+".") {
			return "fs" + ref[len(alias):]
		}
	}
	for _, global := range []string{"globalThis.", "window.", "builtins."} {
		ref = strings.TrimPrefix(ref, global)
	}
	return ref
}

// concat clears the URL hazard when constant text already fixes the scheme and host.
func (e *flowEngine) concat(n *flowNode) *flowVal {
	out := e.evalKids(n)
	if out == nil {
		return nil
	}
	hazard, prefix, cleanBase := hazardAll, "", false
	for i, k := range n.kids {
		if e.live(k.val, hazardURL) >= 0 {
			break
		}
		lit := k.literal()
		prefix += lit
		if reFlowPinnedURL.MatchString(prefix) || (cleanBase && lit != "" && strings.ContainsAny(lit[:1], "/?#")) {
			hazard &^= hazardURL
			break
		}
		if len(prefix) > maxAppConstStrLen {
			break
		}
		cleanBase = cleanBase || (lit == "" && (i == 0 || strings.HasSuffix(prefix, "://")))
	}
	if slices.ContainsFunc(n.kids, func(k *flowNode) bool { return k.val != nil && k.val.items != nil && k.op != flowStr }) {
		items := []flowItem{}
		for _, k := range n.kids {
			items = spreadFlowItems(items, k.val)
		}
		return out.withItems(items)
	}
	out = out.with(hazard, 0, traitExact|traitContainer|traitResolved|traitRelative|traitSeparator|traitObject)
	if n.kids[len(n.kids)-1].endsInSeparator() {
		out.traits |= traitSeparator
	}
	return out
}

func (e *flowEngine) call(n *flowNode) *flowVal {
	callee, args := n.kids[0], n.kids[1:]
	var recv *flowVal
	ref := ""
	if callee.op == flowMember {
		recv = e.eval(callee.kids[0])
		if field, ok := recv.field(callee.name); ok {
			ref = field.refName()
		} else if base := recv.refName(); base != "" {
			ref = canonicalFlowRef(base + "." + callee.name)
		}
	} else {
		ref = e.eval(callee).refName()
	}
	for _, a := range args {
		if a.op == flowFunc {
			e.function(a, recv)
		} else {
			e.eval(a)
		}
	}
	var joined *flowVal
	if e.handler != nil {
		if h := e.helpers[callee.val]; h != nil {
			joined = e.checkHelper(h, flowItems(args))
		}
		e.checkSinks(n, ref, recv, args)
	}
	if joined == nil {
		joined = e.result(n, ref, recv, args)
		if !isPathJoin(ref) {
			return joined
		}
	}
	if joined != nil && e.handler != nil {
		joined.join = n
		e.confineJoins(args)
		e.handler.pending = append(e.handler.pending, flowPending{policy.RuleAgentSecToolPathTraversal, n, joined, hazardPath})
	}
	return joined
}

func (e *flowEngine) result(n *flowNode, ref string, recv *flowVal, args []*flowNode) *flowVal {
	name := n.kids[0].name
	lower := strings.ToLower(name)
	var first *flowVal
	if len(args) > 0 {
		first = args[0].val
	}
	switch ref {
	case "require":
		return &flowVal{ref: canonicalFlowRef(first.literalText())}
	case "os.Environ":
		return &flowVal{leak: fullEnvironment}
	case "os.Getenv", "os.getenv", "os.LookupEnv", "os.environ.get", "Deno.env.get", "process.env.get":
		if e.live(first, hazardAll) >= 0 {
			return &flowVal{leak: "a caller-selected environment variable"}
		}
		return envVarValue(first.literalText())
	}
	if client := flowClients[ref]; client != "" {
		return &flowVal{ref: client}
	}
	if rule, _ := flowSinkFor(ref); rule == policy.RuleAgentSecToolSSRF {
		return nil // a response, not the request
	}
	if at, ok := flowRequests[ref]; ok {
		return e.request(flowItems(args), at)
	}
	if recv.has(traitRequest) && (name == "WithContext" || name == "Clone" || lower == "clone" || lower == "copy" || lower == "prepare") {
		return recv
	}

	var in *flowVal // union of arguments
	for _, a := range args {
		if a.op != flowFunc {
			in = joinFlowVals(in, a.val)
		}
	}
	if items, ok := e.listResult(n, ref, recv, args); ok {
		if items == nil {
			return nil
		}
		return joinFlowVals(recv, in).withItems(items)
	}
	leak := ""
	if flowTransparent[lower] || (reFlowResultWrapper.MatchString(name) && !reFlowRequestVerb.MatchString(name)) {
		for _, a := range args {
			if l := a.val.leaked(); l != "" && leak == "" {
				leak = l
			}
		}
	}
	if leak == "" && flowLeakMethod[lower] {
		leak = recv.leaked()
	}
	if vouch, known := e.validator(name, recv, in); known {
		if !e.file.isGo && !reFlowPredicate.MatchString(name) {
			e.apply(vouch) // Python and JS validators throw on failure
		}
		cleared := hazardPath
		if !reFlowPathGuard.MatchString(name) {
			cleared = hazardURL
		}
		out := in.with(hazardAll&^cleared, 0, traitExact|traitContainer)
		if out == nil {
			out = &flowVal{}
		}
		out.vouch, out.deny = vouch, reFlowDenyWord.MatchString(name)
		return out
	}

	var out *flowVal
	switch {
	case lower == "compile" || lower == "mustcompile":
		return &flowVal{lit: first.literalText()}
	case ref == "shlex.quote" || strings.HasSuffix(ref, "shellescape.Quote") || ref == "shell-quote.quote":
		out = in.with(hazardAll&^hazardCommand, 0, traitExact|traitContainer)
	case lower == "encodeuricomponent" || lower == "pathescape" || lower == "queryescape" || lower == "quote" || lower == "quote_plus" ||
		(lower == "joinpath" && ref == "net/url.JoinPath" && e.live(first, hazardURL) < 0):
		out = in.with(hazardAll&^hazardURL, 0, traitExact|traitContainer)
	case lower == "basename" || ref == "path/filepath.Base" || ref == "path.Base":
		out = in.with(hazardAll&^hazardPath, 0, traitExact|traitContainer)
	case recv != nil && len(recv.srcs) > 0:
		out = e.methodResult(n, recv, in, args)
	case e.helpers[n.kids[0].val] == nil && (flowTransparent[lower] ||
		(!e.file.isGo && slices.ContainsFunc(args, func(a *flowNode) bool { return a.op == flowSplat }))):
		out = e.transparentResult(ref, lower, in, first)
	}
	if strings.Contains(lower, "unmarshal") || strings.Contains(lower, "decode") || strings.Contains(lower, "bind") {
		for _, a := range args {
			if decoded := joinFlowVals(recv, in); a.op == flowAddress && decoded != nil {
				e.bind(a, decoded.with(hazardAll, traitContainer, traitExact), false)
			}
		}
	}
	if leak != "" {
		return joinFlowVals(out, &flowVal{leak: leak})
	}
	return out
}

// listResult models calls that build or extend a list, so an argument vector assembled in steps keeps
// its element positions.
func (e *flowEngine) listResult(n *flowNode, ref string, recv *flowVal, args []*flowNode) ([]flowItem, bool) {
	callee := n.kids[0]
	known := recv != nil && recv.items != nil && callee.op == flowMember
	switch lower := strings.ToLower(callee.name); {
	case ref == "append" && e.file.isGo && len(args) > 0:
		first := args[0].val
		if first == nil {
			return flowItems(args[1:]), true
		}
		if first.items == nil {
			return nil, false
		}
		items := slices.Clone(first.items)
		for _, it := range flowItems(args[1:]) {
			items = addFlowItem(items, "", it.val)
		}
		return items, true
	case known && !e.file.isGo && (lower == "append" || lower == "push" || lower == "extend"):
		items, list := slices.Clone(recv.items), recv
		added := flowItems(args)
		if lower == "extend" && len(args) == 1 {
			added = spreadFlowItems(nil, args[0].val)
		}
		for _, it := range added {
			list = joinFlowVals(list, it.val)
			items = addFlowItem(items, it.name, it.val)
		}
		e.bind(callee.kids[0], list.withItems(items), false)
		return nil, true
	case known && lower == "concat":
		items := slices.Clone(recv.items)
		for _, a := range args {
			items = spreadFlowItems(items, a.val)
		}
		return items, true
	case known && (lower == "copy" || (lower == "slice" && len(args) == 0)):
		return slices.Clone(recv.items), true
	case known && lower == "slice" && len(args) == 1 && args[0].op == flowLiteral:
		if from, err := strconv.Atoi(args[0].name); err == nil && from >= 0 {
			return recv.tail(from).items, true
		}
	case len(args) == 1 && args[0].val != nil && args[0].val.items != nil && (ref == "list" || ref == "tuple" || ref == "dict" || ref == "slices.Clone"):
		return slices.Clone(args[0].val.items), true
	}
	return nil, false
}

func (e *flowEngine) methodResult(n *flowNode, recv, in *flowVal, args []*flowNode) *flowVal {
	name := n.kids[0].name
	lower := strings.ToLower(name)
	switch {
	case len(args) > 0 && args[0].literal() != "" && recv.has(traitContainer) && reFlowAccessor.MatchString(name):
		return e.access(recv, args[0].literal())
	case isHostComponent(name):
		return e.access(recv, name)
	case len(args) == 0 && reFlowAccessor.MatchString(name), flowIdentity[lower]:
		return recv.with(hazardAll, 0, 0)
	case recv.has(traitUserinfo) && flowCutMethod[lower]:
		return e.cutNetloc(lower, recv, args)
	case flowNormalizer[lower]:
		return joinFlowVals(recv, in).with(hazardAll, traitResolved, traitExact)
	default:
		return joinFlowVals(recv, in).with(hazardAll, 0, traitExact|traitContainer|traitResolved|traitRelative|traitRequest)
	}
}

// netlocText is part of a netloc that may be userinfo. In http://api.example.com:x@evil.com/ the text
// before the colon is a user name, so checking it vouches for that text and not for the URL.
func (e *flowEngine) netlocText(netloc *flowVal) *flowVal {
	var out *flowVal
	for _, s := range netloc.srcs {
		out = joinFlowVals(out, e.source(s, "netloc"))
	}
	return out.with(netloc.hazard, traitHost, traitExact|traitContainer)
}

// cutNetloc models splitting a netloc. Only the text after its last "@" is sure to hold no userinfo,
// because a password may contain another one: http://x@api.example.com:y@evil.com/.
func (e *flowEngine) cutNetloc(method string, netloc *flowVal, args []*flowNode) *flowVal {
	sep := flowArgNode(args, 0, "sep").literal()
	switch {
	case strings.HasPrefix(sep, ":"):
		return e.netlocText(netloc)
	case sep != "@":
		return netloc.with(hazardAll, 0, 0)
	}
	// Without a limit the number of pieces is unknown, so only [-1] is taken for the last one.
	before, last := maxFlowItems-1, netloc
	fromRight, limit := method[0] == 'r', flowArgNode(args, 1, "maxsplit")
	switch {
	case strings.HasSuffix(method, "partition"):
		before = 2
	case limit == nil:
		fromRight = true
	default:
		n, err := strconv.Atoi(limit.name)
		fromRight = (fromRight && err == nil && n != 0) || n < 0
		if n > 0 {
			before = min(n, before)
		}
	}
	if fromRight {
		last = netloc.with(hazardAll, 0, traitUserinfo)
	}
	pieces := make([]flowItem, before, maxFlowItems)
	for i := range pieces {
		pieces[i].val = e.netlocText(netloc)
	}
	return netloc.withItems(append(pieces, flowItem{val: last}))
}

// flowArgNode returns the argument passed by keyword or at a position, or nil.
func flowArgNode(args []*flowNode, at int, keyword string) *flowNode {
	for i, a := range args {
		if a.op == flowKeyword && a.name == keyword {
			return a.kids[0]
		}
		if i == at && a.op != flowKeyword && a.op != flowSplat {
			return a
		}
	}
	return nil
}

func (e *flowEngine) transparentResult(ref, lower string, in, first *flowVal) *flowVal {
	if in == nil {
		return nil
	}
	if lower == "promisify" {
		return in
	}
	out := in.with(hazardAll, 0, traitRelative|traitSeparator|traitRequest)
	if !flowIdentity[lower] {
		out.traits &^= traitExact | traitURL
		if !flowDecoder[lower] {
			out.traits &^= traitContainer
		}
	}
	if flowNormalizer[lower] && lower != "join" {
		out.traits |= traitResolved
	}
	if flowURLParsers[lower] || ref == "net/url.Parse" || ref == "url.parse" || ref == "URL.parse" {
		out.traits |= traitURL
	}
	switch lower {
	case "rel", "relative", "relpath", "commonpath":
		out.traits |= traitRelative
	case "path", "purepath", "posixpath", "joinpath":
		out.traits |= traitPath
	case "join":
		// Go and Node joins normalize and keep an absolute argument below the base. Python's does
		// neither, and any other join is string assembly.
		if ref != "os.path.join" && isPathJoin(ref) {
			out.traits |= traitResolved
			if e.live(first, hazardPath) < 0 {
				out.hazard &^= hazardAbsolute
			}
		}
	}
	return out
}

// --- guards ---

func (v *flowVal) membership() []flowFact {
	switch {
	case v.has(traitExact):
		return v.facts(hazardAll)
	case v.has(traitHost):
		return v.facts(hazardURL)
	default:
		return nil
	}
}

// validator recognizes named confinement and egress helpers and returns the facts they establish.
func (e *flowEngine) validator(name string, recv, in *flowVal) ([]flowFact, bool) {
	switch {
	case name == "relative_to":
		if recv.has(traitResolved) {
			return recv.facts(hazardPath), true
		}
	case reFlowPathGuard.MatchString(name):
		return in.facts(hazardPath), true
	case reFlowURLGuard.MatchString(name):
		return joinFlowVals(recv, in).facts(hazardURL), true
	}
	return nil, false
}

// facts returns what is known to be safe once cond has evaluated to truth.
func (e *flowEngine) facts(cond *flowNode, truth bool) []flowFact {
	if cond == nil {
		return nil
	}
	switch cond.op {
	case flowPass, flowAssign:
		return e.facts(cond.kids[len(cond.kids)-1], truth)
	case flowNot:
		return e.facts(cond.kids[0], !truth)
	case flowAnd, flowOr:
		a, b := e.facts(cond.kids[0], truth), e.facts(cond.kids[1], truth)
		if (cond.op == flowAnd) == truth {
			return append(a, b...)
		}
		return intersectFlowFacts(a, b)
	case flowEq:
		return e.equalityFacts(cond.kids[0], cond.kids[1], truth)
	case flowIn:
		return e.containsFacts(cond.kids[1], cond.kids[0], truth)
	case flowCall:
		return e.callFacts(cond, truth)
	case flowMember:
		if reFlowURLGuard.MatchString(cond.name) && truth != reFlowDenyWord.MatchString(cond.name) {
			return cond.kids[0].val.facts(hazardURL)
		}
	default:
	}
	if cond.val != nil && truth != cond.val.deny {
		return cond.val.vouch
	}
	return nil
}

func intersectFlowFacts(a, b []flowFact) []flowFact {
	var out []flowFact
	for _, x := range a[:min(len(a), 64)] {
		for _, y := range b[:min(len(b), 64)] {
			if x.src == y.src && x.hazard&y.hazard != 0 {
				out = append(out, flowFact{x.src, x.hazard & y.hazard})
			}
		}
	}
	return out
}

func (e *flowEngine) equalityFacts(a, b *flowNode, truth bool) []flowFact {
	if a.op == flowLiteral {
		a, b = b, a
	}
	if b.op == flowLiteral {
		switch b.name {
		case "true", "True":
			return e.facts(a, truth)
		case "false", "False":
			return e.facts(a, !truth)
		case "nil", "None", "null", "undefined":
			if a.val != nil && truth == e.file.isGo {
				return a.val.vouch
			}
			return nil
		}
	}
	if !truth {
		return nil
	}
	if e.live(a.val, hazardAll) < 0 {
		a, b = b, a
	}
	if a.val == nil || e.live(b.val, hazardAll) >= 0 {
		return nil
	}
	if a.op == flowCall && strings.EqualFold(a.kids[0].name, "commonpath") {
		return a.val.facts(hazardPath)
	}
	if a.val.has(traitResolved) {
		return a.val.facts(hazardPath)
	}
	return a.val.membership()
}

func (e *flowEngine) containsFacts(haystack, needle *flowNode, truth bool) []flowFact {
	if strings.HasPrefix(needle.literal(), "..") {
		if truth {
			return nil
		}
		if haystack.val.has(traitRelative) {
			return haystack.val.facts(hazardPath)
		}
		return haystack.val.facts(hazardParent)
	}
	if truth && needle.val != nil && e.live(haystack.val, hazardAll) < 0 {
		return needle.val.membership()
	}
	return nil
}

func (e *flowEngine) callFacts(n *flowNode, truth bool) []flowFact {
	callee, args := n.kids[0], n.kids[1:]
	name := callee.name
	if callee.op == flowMember && !isGoStringHelper(callee) {
		args = append([]*flowNode{callee.kids[0]}, args...)
	}
	if len(args) == 0 {
		return nil
	}
	switch strings.ToLower(name) {
	case "startswith", "hasprefix":
		if len(args) == 2 {
			return e.prefixFacts(args[0], args[1], truth)
		}
	case "contains", "includes", "has":
		if len(args) == 2 {
			return e.containsFacts(args[0], args[1], truth)
		}
	case "is_relative_to":
		if truth && args[0].val.has(traitResolved) {
			return args[0].val.facts(hazardPath)
		}
		return nil
	case "islocal":
		if truth {
			return args[len(args)-1].val.facts(hazardPath)
		}
	case "isabs", "isabsolute", "is_absolute":
		if !truth {
			return joinFlowVals(args[0].val, args[len(args)-1].val).facts(hazardAbsolute)
		}
	case "test", "match", "fullmatch", "matchstring":
		if truth && len(args) >= 2 && reFlowStrictPattern.MatchString(args[len(args)-2].literal()) && !strings.Contains(args[len(args)-2].literal(), "[^") {
			return args[len(args)-1].val.membership()
		}
	default:
		if n.val != nil && truth != n.val.deny {
			return n.val.vouch
		}
	}
	return nil
}

// isGoStringHelper reports package-qualified helpers that take the subject as their first argument.
func isGoStringHelper(callee *flowNode) bool {
	switch callee.kids[0].name {
	case "strings", "slices", "filepath":
		return true
	default:
		return false
	}
}

func (e *flowEngine) prefixFacts(subject, prefix *flowNode, truth bool) []flowFact {
	v, lit := subject.val, prefix.literal()
	if prefix.op == flowJoin {
		lit = prefix.kids[0].literal() // ".." + string(filepath.Separator)
	}
	switch {
	case v == nil:
		return nil
	case strings.HasPrefix(lit, ".."):
		if !truth && v.traits&(traitRelative|traitResolved) != 0 {
			if v.has(traitRelative) {
				return v.facts(hazardPath)
			}
			return v.facts(hazardParent)
		}
	case lit == "/" && !truth:
		return v.facts(hazardAbsolute)
	case truth && strings.Contains(lit, "://"):
		if reFlowPinnedURL.MatchString(lit) {
			return v.facts(hazardURL)
		}
	case truth && v.has(traitResolved) && prefix.val.has(traitSeparator) && e.live(prefix.val, hazardPath) < 0:
		// A prefix without its separator also matches sibling directories such as /srv/app-evil.
		return v.facts(hazardPath)
	}
	return nil
}

// --- sinks ---

func (e *flowEngine) checkSinks(n *flowNode, ref string, recv *flowVal, args []*flowNode) {
	name := n.kids[0].name
	if ref == "print" || strings.HasPrefix(ref, "fmt.Print") || strings.HasPrefix(ref, "fmt.Fprint") || isLogCall(n.kids[0]) {
		for _, a := range args {
			if leak := a.val.leaked(); leak != "" {
				e.reportLeak(n.line, "a log via "+n.kids[0].text(), leak)
				break
			}
		}
	}
	if strings.HasPrefix(ref, "os.Root.") || ref == "os.OpenInRoot" || (strings.HasPrefix(ref, "io/fs.") && len(args) > 0 && args[0].val.refName() == "os.Root") {
		e.confineJoins(args)
		return
	}
	if recv.has(traitPath) && flowPathMethod[name] {
		e.reportFlow(policy.RuleAgentSecToolPathTraversal, n, name, recv, hazardPath)
		return
	}
	items := flowItems(args)
	if e.file.isPython && (ref == "File" || (strings.HasSuffix(ref, ".File") && reFlowAgentModule.MatchString(ref))) {
		e.reportFlow(policy.RuleAgentSecToolPathTraversal, n, ref, flowItemArg(items, 0, "path"), hazardPath)
		return
	}
	if script := shellScriptArg(ref, items); script != nil {
		e.reportFlow(policy.RuleAgentSecToolCommandTaint, n, ref, script, hazardCommand)
		return
	}
	switch rule, positions := flowSinkFor(ref); rule {
	case policy.RuleAgentSecToolPathTraversal:
		for _, i := range positions {
			e.reportFlow(rule, n, ref, flowItemArg(items, i, "file", "path", "name"), hazardPath)
		}
	case policy.RuleAgentSecToolSSRF:
		e.checkRequest(n, ref, flowItemArg(items, positions[0], "url"), items)
	default:
		for _, a := range args {
			if !a.val.has(traitRequest) || reFlowURLGuard.MatchString(name) {
				continue
			}
			if reFlowTransmit.MatchString(name) {
				e.checkRequest(n, n.kids[0].text(), a.val, []flowItem{{val: a.val}})
			} else {
				e.handler.pending = append(e.handler.pending, flowPending{policy.RuleAgentSecToolSSRF, n, a.val, hazardURL})
			}
		}
	}
}

func (e *flowEngine) confineJoins(args []*flowNode) {
	for _, a := range args {
		if a.val != nil && a.val.join != nil {
			e.handler.confined[a.val.join] = true
		}
	}
}

// checkRequest evaluates an outbound request where it is sent, so guards between building and sending
// it count.
func (e *flowEngine) checkRequest(n *flowNode, sink string, target *flowVal, items []flowItem) {
	e.reportFlow(policy.RuleAgentSecToolSSRF, n, sink, target, hazardURL)
	tainted := e.live(target, hazardURL) >= 0
	verb := strings.ToLower(n.kids[0].name)
	hasBody := verb == "post" || verb == "put" || verb == "patch"
	for i, it := range items {
		parts, options := []flowItem{it}, i != 1 || !hasBody || strings.HasPrefix(sink, "got.")
		if it.val.has(traitRequest) && it.val.items != nil {
			parts, options = it.val.items, false // its own fields, see request
		}
		for _, part := range parts {
			if leak := requestLeak(part, tainted, options); leak != "" {
				e.reportLeak(n.line, "an outbound request via "+sink, leak)
				return
			}
		}
	}
}

func isPathJoin(ref string) bool {
	return ref == "path.join" || ref == "path.Join" || ref == "path/filepath.Join" || ref == "os.path.join"
}

func isLogCall(callee *flowNode) bool {
	if callee.op != flowMember {
		return false
	}
	base := callee.kids[0]
	if strings.EqualFold(base.name, "ctx") {
		return slices.Contains([]string{"debug", "info", "warning", "error", "log"}, callee.name)
	}
	return reFlowLogger.MatchString(base.name)
}

// authorizes reports credentials in the auth header or auth option of a request, which is how they are
// meant to be used.
func (it flowItem) authorizes() bool {
	switch strings.ToLower(it.name) {
	case "headers", "header", "auth":
		return it.val.leaked() != fullEnvironment
	default:
		return false
	}
}

// requestLeak finds a credential in one request argument. Only a request whose destination the caller
// cannot choose may carry one, and only in an auth position of the call or of its options object.
func requestLeak(it flowItem, taintedHost, options bool) string {
	fields := []flowItem{it}
	if options && it.name == "" && it.val != nil && it.val.items != nil {
		fields = it.val.items
	}
	for _, f := range fields {
		if leak := f.val.leaked(); leak != "" && (taintedHost || !f.authorizes()) {
			return leak
		}
	}
	return ""
}

// flushPending reports joined paths and requests that never met a guard and never reached a reported
// sink, which covers values handed to code outside the handler.
func (e *flowEngine) flushPending() {
	for _, p := range e.handler.pending {
		if p.val == nil || e.handler.confined[p.node] {
			continue
		}
		for _, s := range p.val.srcs {
			if !e.handler.hit[flowHit{p.rule, s}] && p.val.hazard&p.hazard&^e.sources[s].cleared != 0 {
				e.reportSource(p.rule, p.node, p.node.kids[0].text(), s)
				break
			}
		}
	}
}

func (e *flowEngine) reportFlow(rule model.RuleID, n *flowNode, sink string, v *flowVal, hazard flowHazard) {
	if src := e.live(v, hazard); src >= 0 {
		e.reportSource(rule, n, sink, src)
	}
}

func (e *flowEngine) reportSource(rule model.RuleID, n *flowNode, sink string, src int) {
	detail := "without an argv boundary"
	switch rule {
	case policy.RuleAgentSecToolSSRF:
		detail = "without a host allowlist or private-address guard"
	case policy.RuleAgentSecToolPathTraversal:
		detail = "without a root-confinement check"
	}
	e.handler.hit[flowHit{rule, src}] = true
	label := e.label(src)
	e.report(rule, sink+":"+label, n.line, fmt.Sprintf("Tool handler %q passes caller-controlled %q to %s %s", e.handler.label(), label, sink, detail))
}

func (e *flowEngine) reportLeak(line int, dest, leak string) {
	e.report(policy.RuleAgentSecCredentialLeak, dest+":"+leak, line,
		fmt.Sprintf("Tool handler %q exposes %s through %s", e.handler.label(), leak, dest))
}

// report numbers repeats so a second identical flow in one handler is a new finding to the PR gate.
func (e *flowEngine) report(rule model.RuleID, key string, line int, msg string) {
	key = "tool-flow:" + e.handler.name + ":" + key
	count := string(rule) + key
	e.seen[count]++
	if e.seen[count] > 1 {
		key = fmt.Sprintf("%s#%d", key, e.seen[count])
	}
	e.em.emit(rule, key, line, msg)
}

func (h *flowHandler) label() string {
	if h.name == "" {
		return "anonymous"
	}
	return h.name
}

// flowSinkFor classifies a canonical callee and the argument positions that reach the sink.
func flowSinkFor(ref string) (model.RuleID, []int) {
	if _, unsent := flowRequests[ref]; unsent {
		return "", nil
	}
	dot := strings.LastIndex(ref, ".")
	mod, fn := ref[:max(dot, 0)], ref[dot+1:]
	switch mod {
	case "", "io", "aiofiles":
		switch fn {
		case "open":
			return policy.RuleAgentSecToolPathTraversal, []int{0}
		case "fetch", "axios", "node-fetch", "got":
			return policy.RuleAgentSecToolSSRF, []int{0}
		}
	case "os", "io/ioutil", "shutil":
		switch fn {
		case "Open", "OpenFile", "Create", "ReadFile", "WriteFile", "ReadDir", "Remove", "RemoveAll", "Mkdir", "MkdirAll",
			"remove", "unlink", "listdir", "scandir", "makedirs", "mkdir", "rmdir", "rmtree":
			return policy.RuleAgentSecToolPathTraversal, []int{0}
		case "Rename", "rename", "replace", "copy", "copyfile", "copytree", "move":
			return policy.RuleAgentSecToolPathTraversal, []int{0, 1}
		}
	case "fs":
		switch strings.TrimSuffix(fn, "Sync") {
		case "readFile", "writeFile", "appendFile", "createReadStream", "createWriteStream", "readdir", "mkdir", "unlink", "rm", "rmdir", "open":
			return policy.RuleAgentSecToolPathTraversal, []int{0}
		case "rename", "copyFile", "cp":
			return policy.RuleAgentSecToolPathTraversal, []int{0, 1}
		}
	case "requests", "httpx", "aiohttp", "axios", "got", "undici", "http", "https", "urllib.request", "net/http", "net/http.DefaultClient":
		switch strings.ToLower(fn) {
		case "get", "post", "put", "patch", "delete", "head", "options", "postform", "urlopen", "urlretrieve", "ws_connect", "fetch", "do", "send":
			return policy.RuleAgentSecToolSSRF, []int{0}
		case "request", "stream":
			if mod == "requests" || mod == "httpx" || mod == "aiohttp" {
				return policy.RuleAgentSecToolSSRF, []int{1}
			}
			return policy.RuleAgentSecToolSSRF, []int{0}
		}
	}
	return "", nil
}

// shellScriptArg returns the argument a shell or evaluator will interpret as code, or nil when the
// call passes a plain argv.
func shellScriptArg(ref string, items []flowItem) *flowVal {
	argv := positionalFlowItems(items)
	switch ref {
	case "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell",
		"child_process.exec", "child_process.execSync", "eval", "exec":
		return flowItemArg(items, 0, "command", "cmd")
	case "Function":
		if len(argv) > 0 {
			return argv[len(argv)-1]
		}
	case "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen":
		command := flowItemArg(items, 0, "args")
		if shell, _ := fieldOf(items, "shell"); shell.has(traitTrue) {
			return command
		}
		if command != nil {
			return shellDashC(positionalFlowItems(command.items))
		}
	case "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync":
		var command []*flowVal
		shell := false
		for i, v := range argv {
			if option, ok := v.field("shell"); ok {
				shell = shell || !option.has(traitFalse)
			} else if i < 2 && (v == nil || v.items == nil) {
				command = append(command, v)
			} else if i < 2 {
				command = append(command, positionalFlowItems(v.items)...)
			}
		}
		if !shell {
			return shellDashC(command)
		}
		var script *flowVal
		for _, v := range command {
			script = joinFlowVals(script, v)
		}
		return script
	case "os/exec.Command", "asyncio.create_subprocess_exec":
		return shellDashC(argv)
	case "os/exec.CommandContext":
		return shellDashC(argv[min(len(argv), 1):])
	}
	return nil
}

func shellDashC(argv []*flowVal) *flowVal {
	if len(argv) < 3 || !argv[0].has(traitShell) {
		return nil
	}
	for i, a := range argv[1 : len(argv)-1] {
		if a.has(traitShellFlag) {
			return argv[i+2]
		}
	}
	return nil
}
