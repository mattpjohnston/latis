package scanner

import (
	"bytes"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"slices"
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

type flowTrait uint8

const (
	traitExact     flowTrait = 1 << iota // the source itself, so an allowlist match vouches for it
	traitContainer                       // decoded argument map whose members are separate sources
	traitHost                            // host component of a URL
	traitResolved                        // lexically normalized path
	traitRelative                        // output of filepath.Rel, path.relative, or commonpath
	traitSeparator                       // ends in a path separator
	traitPath                            // pathlib.Path instance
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

// flowVal is an immutable abstract value; nil means clean and uninteresting.
type flowVal struct {
	srcs   []int
	hazard flowHazard
	traits flowTrait
	ref    string     // canonical import path of a module, function, or client
	lit    string     // constant string
	leak   string     // secret environment variable carried by the value
	vouch  []flowFact // facts that hold once this value is true (or a nil Go error)
	deny   bool       // vouch holds when the value is false instead, as for isPrivateIP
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

type flowHandler struct {
	name  string
	rpc   bool
	joins []*flowNode
	hit   map[int]bool // sources already reported for a filesystem sink
}

// flowEngine interprets each lowered node once, so cost stays linear in file size.
type flowEngine struct {
	em        *agentSecEmitter
	file      *flowFile
	env       map[string]*flowVal
	journal   []flowUndo
	sources   []flowSource
	interned  map[flowSourceKey]int
	handlers  int // handlers entered so far; keeps equal parameter names distinct
	handler   *flowHandler
	returning bool // return statements belong to the handler, not to a nested callback
	seen      map[string]int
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
	reFlowLogger        = regexp.MustCompile("(?i)^_?(?:console|logging|logger|log|slog)$")

	// flowTransparent lists callees whose result still carries their arguments. Any other free
	// function is assumed to validate or fetch, which keeps findings precise at the cost of recall.
	flowTransparent = flowSet("str string bytes bytearray buffer dict list tuple set sorted path purepath posixpath url request fspath " +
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
	flowPathMethod = flowSet("open read_text read_bytes write_text write_bytes unlink iterdir mkdir rmdir touch")
	flowClients    = map[string]string{
		"httpx.AsyncClient": "httpx", "httpx.Client": "httpx", "requests.Session": "requests", "requests.session": "requests",
		"aiohttp.ClientSession": "aiohttp", "axios.create": "axios", "net/http.Client": "net/http.DefaultClient",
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
		em:       &agentSecEmitter{fp: fp, relPath: relPath, exempts: newFileExemptionCache(lines)},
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
	}
	var changes []change
	index := map[string]int{}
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
			changes = append(changes, change{name: u.name, val: e.env[u.name]})
		}
		changes[at].old = u.val
		if u.had {
			e.env[u.name] = u.val
		} else {
			delete(e.env, u.name)
		}
	}
	e.journal = e.journal[:mark]
	if merge {
		for _, c := range changes {
			e.set(c.name, joinFlowVals(c.old, c.val))
		}
	}
}

func (e *flowEngine) branch(body *flowNode, facts []flowFact) {
	mark := len(e.journal)
	e.apply(facts)
	e.eval(body)
	e.leave(mark, !body.terminates())
}

func joinFlowVals(a, b *flowVal) *flowVal {
	if a == nil || a == b {
		return b
	}
	if b == nil {
		return a
	}
	out := &flowVal{srcs: slices.Clone(a.srcs), hazard: a.hazard | b.hazard, ref: a.ref, leak: a.leak, vouch: a.vouch}
	for _, s := range b.srcs {
		if len(out.srcs) < maxFlowSources && !slices.Contains(out.srcs, s) {
			out.srcs = append(out.srcs, s)
		}
	}
	switch {
	case len(a.srcs) == 0:
		out.traits = b.traits
	case len(b.srcs) == 0:
		out.traits = a.traits
	default:
		out.traits = a.traits & b.traits
	}
	out.traits |= (a.traits | b.traits) & traitSeparator
	if a.ref != b.ref {
		out.ref = ""
	}
	if a.lit == b.lit {
		out.lit = a.lit
	}
	if out.leak == "" {
		out.leak = b.leak
	}
	if out.deny = a.deny; a.deny != b.deny || !slices.Equal(a.vouch, b.vouch) {
		out.vouch = nil
	}
	return out
}

func (v *flowVal) with(hazard flowHazard, set, unset flowTrait) *flowVal {
	if v == nil {
		return nil
	}
	out := *v
	out.hazard &= hazard
	out.traits = out.traits&^unset | set
	out.lit, out.ref = "", ""
	return &out
}

func (v *flowVal) facts(hazard flowHazard) []flowFact {
	if v == nil {
		return nil
	}
	out := make([]flowFact, 0, len(v.srcs))
	for _, s := range v.srcs {
		out = append(out, flowFact{src: s, hazard: hazard})
	}
	return out
}

func (v *flowVal) has(t flowTrait) bool { return v != nil && v.traits&t != 0 }

func (v *flowVal) refName() string {
	if v == nil {
		return ""
	}
	return v.ref
}

func (v *flowVal) leaked() string {
	switch {
	case v == nil:
		return ""
	case v.ref == "process.env" || v.ref == "os.environ":
		return fullEnvironment
	default:
		return v.leak
	}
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
	n.val = e.evalNode(n)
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
		v := &flowVal{lit: n.name}
		if strings.HasSuffix(n.name, "/") || strings.HasSuffix(n.name, "\\") {
			v.traits = traitSeparator
		}
		return v
	case flowMember, flowIndex:
		return e.member(n)
	case flowPass, flowAddress:
		return e.eval(n.kids[0])
	case flowSlice:
		return e.eval(n.kids[0]).with(hazardAll, 0, traitExact|traitContainer|traitRelative)
	case flowKeyword, flowSplat, flowList:
		out := e.evalKids(n).with(hazardAll, 0, traitExact|traitContainer|traitRelative)
		if isAuthOption(n) && out.leaked() != fullEnvironment && out != nil {
			out.leak = "" // requestLeak inspects credentials in auth options itself
		}
		return out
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
			out = joinFlowVals(out, e.eval(k))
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
		if e.handler != nil && e.returning && v.leaked() != "" {
			e.reportLeak(n.line, "its tool result", v.leaked())
		}
	case flowAssert:
		e.evalKids(n)
		e.apply(e.facts(n.kids[0], true))
	case flowSeq, flowExit:
		e.sequence(n)
	case flowNot, flowEq, flowIn, flowOther, flowLiteral, flowPattern, flowCase:
		e.evalKids(n)
	}
	return nil
}

// sequence defers declarations so handlers see every constant of the enclosing scope.
func (e *flowEngine) sequence(n *flowNode) {
	for _, k := range n.kids {
		if k != nil && k.op == flowFunc && k.name != "" {
			e.set(k.name, &flowVal{})
		}
	}
	for _, deferred := range []bool{false, true} {
		for _, k := range n.kids {
			if k != nil && k.decl == deferred {
				e.eval(k)
			}
		}
	}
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
		out = joinFlowVals(out, e.eval(k))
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
		e.handler = &flowHandler{name: name, rpc: fn.rpc, hit: map[int]bool{}}
		e.handlers++
	}
	for i, p := range fn.params {
		v := &flowVal{}
		if isHandler && !p.injected() {
			v = e.source(-1, p.target.name)
		} else if i == 0 && element != nil && len(element.srcs) > 0 {
			v = element
		}
		e.bind(p.target, v)
	}
	e.eval(fn.body)
	if isHandler {
		e.flushJoins()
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
		e.bind(target, bound)
	}
	if value := n.kids[last]; value.op == flowList && n.kids[0].op == flowName {
		// Track object fields apart so guarding one does not vouch for its siblings.
		for _, field := range value.kids {
			if field.op == flowKeyword {
				e.set(n.kids[0].name+"."+field.name, field.kids[0].val)
			}
		}
	}
	return v
}

func (e *flowEngine) bind(target *flowNode, v *flowVal) {
	if target == nil {
		return
	}
	switch target.op {
	case flowName:
		e.set(target.name, v)
	case flowMember:
		if key, ok := target.dotted(); ok {
			e.set(key, v)
		}
	case flowIndex:
		if base := target.kids[0]; base.op == flowName && v != nil {
			e.set(base.name, joinFlowVals(e.env[base.name], v.with(hazardAll, 0, traitExact|traitContainer)))
		}
	case flowKeyword:
		e.bind(target.kids[0], e.access(v, target.name))
	case flowPattern, flowPass, flowSplat, flowAddress:
		for _, k := range target.kids {
			e.bind(k, v)
		}
	default:
	}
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
			return base.with(hazardAll, 0, traitExact|traitContainer)
		}
	}
	if dotted, ok := n.dotted(); ok {
		if v, bound := e.env[dotted]; bound {
			return v
		}
	}
	return e.access(base, key)
}

func (e *flowEngine) access(base *flowVal, key string) *flowVal {
	switch {
	case base == nil || len(base.srcs) == 0:
		switch {
		case e.handler != nil && e.handler.rpc && isRPCPayloadKey(key):
			return e.source(-1, key)
		case base.leaked() == fullEnvironment && base.leak == "":
			return envVarValue(key)
		case base.refName() != "" && len(base.ref) < 256:
			return &flowVal{ref: canonicalFlowRef(base.ref + "." + key)}
		}
		return nil
	case isHostComponent(key):
		return base.with(hazardAll, traitHost, traitExact|traitContainer)
	case base.has(traitContainer) && len(base.srcs) == 1:
		v := e.source(base.srcs[0], key)
		v.hazard = base.hazard
		return v
	default:
		return base.with(hazardAll, 0, traitExact|traitResolved|traitRelative)
	}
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
	upper := strings.ToUpper(name)
	awsConfig := strings.HasSuffix(upper, "REGION") || strings.HasSuffix(upper, "PROFILE") || strings.HasSuffix(upper, "OUTPUT")
	if isSecretKeyName(name) || (strings.HasPrefix(upper, "AWS_") && !awsConfig) {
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
		cleanBase = cleanBase || (i == 0 && lit == "")
	}
	out = out.with(hazard, 0, traitExact|traitContainer|traitResolved|traitRelative|traitSeparator)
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
		if dotted, ok := callee.dotted(); ok && e.env[dotted] != nil {
			ref = e.env[dotted].ref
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
	if e.handler != nil {
		e.checkSinks(n, ref, recv, args)
	}
	return e.result(n, ref, recv, args)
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

	var in *flowVal // union of arguments
	for _, a := range args {
		if a.op != flowFunc {
			in = joinFlowVals(in, a.val)
		}
	}
	leak := ""
	if flowTransparent[lower] || reFlowResultWrapper.MatchString(name) {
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
	case flowTransparent[lower] || slices.ContainsFunc(args, func(a *flowNode) bool { return a.op == flowSplat }):
		out = e.transparentResult(ref, lower, in, first)
	}
	if strings.Contains(lower, "unmarshal") || strings.Contains(lower, "decode") || strings.Contains(lower, "bind") {
		for _, a := range args {
			if decoded := joinFlowVals(recv, in); a.op == flowAddress && decoded != nil {
				e.bind(a, decoded.with(hazardAll, traitContainer, traitExact))
			}
		}
	}
	if leak != "" {
		return joinFlowVals(out, &flowVal{leak: leak})
	}
	return out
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
	case flowNormalizer[lower]:
		return joinFlowVals(recv, in).with(hazardAll, traitResolved, traitExact)
	default:
		return joinFlowVals(recv, in).with(hazardAll, 0, traitExact|traitContainer|traitResolved|traitRelative)
	}
}

func (e *flowEngine) transparentResult(ref, lower string, in, first *flowVal) *flowVal {
	if in == nil {
		return nil
	}
	if lower == "promisify" {
		return in
	}
	out := in.with(hazardAll, 0, traitRelative|traitSeparator)
	if !flowIdentity[lower] {
		out.traits &^= traitExact
		if !flowDecoder[lower] {
			out.traits &^= traitContainer
		}
	}
	if flowNormalizer[lower] && lower != "join" {
		out.traits |= traitResolved
	}
	switch lower {
	case "rel", "relative", "relpath", "commonpath":
		out.traits |= traitRelative
	case "path", "purepath", "posixpath", "joinpath":
		out.traits |= traitPath
	case "join":
		// Go and Node joins normalize and keep an absolute argument below the base. Python's does
		// neither, and any other join is string assembly.
		if ref == "path.join" || ref == "path.Join" || ref == "path/filepath.Join" {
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
	if recv.has(traitPath) && flowPathMethod[name] {
		e.reportFlow(policy.RuleAgentSecToolPathTraversal, n, name, recv, hazardPath)
		return
	}
	if script := shellScriptArg(ref, args); script != nil {
		e.reportFlow(policy.RuleAgentSecToolCommandTaint, n, ref, script.val, hazardCommand)
		return
	}
	rule, positions := flowSinkFor(ref)
	switch rule {
	case policy.RuleAgentSecToolPathTraversal:
		if positions == nil {
			e.handler.joins = append(e.handler.joins, n)
			return
		}
		for _, i := range positions {
			e.reportFlow(rule, n, ref, flowArg(args, i, "file", "path", "name").valOrNil(), hazardPath)
		}
	case policy.RuleAgentSecToolSSRF:
		target := flowArg(args, positions[0], "url")
		e.reportFlow(rule, n, ref, target.valOrNil(), hazardURL)
		tainted := e.live(target.valOrNil(), hazardURL) >= 0
		for _, a := range args {
			if leak := requestLeak(a, tainted); leak != "" {
				e.reportLeak(n.line, "an outbound request via "+ref, leak)
				break
			}
		}
	}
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

func isAuthOption(n *flowNode) bool {
	return n.op == flowKeyword && (strings.EqualFold(n.name, "headers") || strings.EqualFold(n.name, "auth"))
}

// requestLeak finds credentials in a request. A named secret in an auth header or auth option of a
// fixed host is how credentials are meant to be used, so only other positions count.
func requestLeak(n *flowNode, taintedHost bool) string {
	if n == nil {
		return ""
	}
	if n.op == flowList || n.op == flowKeyword {
		for _, k := range n.kids {
			if leak := requestLeak(k, taintedHost); leak != "" && (!isAuthOption(n) || taintedHost || leak == fullEnvironment) {
				return leak
			}
		}
		return ""
	}
	return n.val.leaked()
}

// flushJoins reports path joins that never met a guard and never reached a reported sink, which
// covers joined paths handed to code outside the handler.
func (e *flowEngine) flushJoins() {
	for _, n := range e.handler.joins {
		if n.val == nil {
			continue
		}
		for _, s := range n.val.srcs {
			if !e.handler.hit[s] && n.val.hazard&hazardPath&^e.sources[s].cleared != 0 {
				e.reportSource(policy.RuleAgentSecToolPathTraversal, n, n.kids[0].text(), s)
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
		e.handler.hit[src] = true
	}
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

// flowSinkFor classifies a canonical callee and the argument positions that reach the sink. Path
// joins return no positions because they only matter when nothing later confines the result.
func flowSinkFor(ref string) (model.RuleID, []int) {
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
	case "path", "path/filepath", "os.path":
		if fn == "join" || fn == "Join" {
			return policy.RuleAgentSecToolPathTraversal, nil
		}
	case "requests", "httpx", "aiohttp", "axios", "got", "undici", "http", "https", "urllib.request", "net/http", "net/http.DefaultClient":
		switch strings.ToLower(fn) {
		case "get", "post", "put", "patch", "delete", "head", "options", "postform", "urlopen", "urlretrieve", "ws_connect", "fetch":
			return policy.RuleAgentSecToolSSRF, []int{0}
		case "request", "stream":
			if mod == "requests" || mod == "httpx" || mod == "aiohttp" {
				return policy.RuleAgentSecToolSSRF, []int{1}
			}
			return policy.RuleAgentSecToolSSRF, []int{0}
		case "newrequest":
			return policy.RuleAgentSecToolSSRF, []int{1}
		case "newrequestwithcontext":
			return policy.RuleAgentSecToolSSRF, []int{2}
		}
	}
	return "", nil
}

// shellScriptArg returns the argument a shell or evaluator will interpret as code, or nil when the
// call passes a plain argv.
func shellScriptArg(ref string, args []*flowNode) *flowNode {
	switch ref {
	case "os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "asyncio.create_subprocess_shell",
		"child_process.exec", "child_process.execSync", "eval", "exec":
		return flowArg(args, 0, "command", "cmd")
	case "Function":
		if len(args) > 0 {
			return args[len(args)-1]
		}
	case "subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen":
		command := flowArg(args, 0, "args")
		if shell := flowKeywordArg(args, "shell"); shell != nil && shell.name == "True" {
			return command
		}
		if command != nil && command.op == flowList {
			return shellDashC(command.kids)
		}
	case "child_process.spawn", "child_process.spawnSync", "child_process.execFile", "child_process.execFileSync":
		argv := slices.Clone(args[:min(len(args), 1)])
		for _, a := range args[len(argv):] {
			if a.op != flowList {
				continue
			}
			if shell := flowKeywordArg(a.kids, "shell"); shell != nil && shell.name != "false" {
				return &flowNode{val: joinFlowVals(args[0].val, args[1].val)}
			}
			argv = append(argv, a.kids...)
		}
		return shellDashC(argv)
	case "os/exec.Command":
		return shellDashC(args)
	case "os/exec.CommandContext":
		return shellDashC(args[min(len(args), 1):])
	}
	return nil
}

func shellDashC(argv []*flowNode) *flowNode {
	if len(argv) < 3 || !argv[0].namesShell() {
		return nil
	}
	for i, a := range argv[1 : len(argv)-1] {
		flag := strings.ToLower(a.literal())
		if flag == "/c" || flag == "-command" || (strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.HasSuffix(flag, "c")) {
			return argv[i+2]
		}
	}
	return nil
}

func (n *flowNode) namesShell() bool {
	if n.op == flowCond {
		return n.kids[1].namesShell() || n.kids[2].namesShell()
	}
	base := path.Base(strings.ReplaceAll(strings.ToLower(n.literal()), "\\", "/"))
	return slices.Contains([]string{"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}, strings.TrimSuffix(base, ".exe"))
}

func flowKeywordArg(args []*flowNode, names ...string) *flowNode {
	for _, a := range args {
		if a != nil && a.op == flowKeyword && slices.Contains(names, a.name) {
			return a.kids[0]
		}
	}
	return nil
}

// flowArg resolves a positional argument, a keyword argument, or a member of a leading options object.
func flowArg(args []*flowNode, pos int, names ...string) *flowNode {
	if kw := flowKeywordArg(args, names...); kw != nil {
		return kw
	}
	if pos >= len(args) || args[pos].op == flowKeyword {
		return nil
	}
	if args[pos].op == flowList {
		if kw := flowKeywordArg(args[pos].kids, names...); kw != nil {
			return kw
		}
	}
	return args[pos]
}
