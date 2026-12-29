package scanner

import (
	"path"
	"slices"
	"strconv"
	"strings"
)

type flowTrait uint16

const (
	traitExact     flowTrait = 1 << iota // the source itself, so an allowlist match vouches for it
	traitContainer                       // decoded argument map whose members are separate sources
	traitURL                             // parsed URL, whose host component speaks for the whole URL
	traitRequest                         // unsent HTTP request carrying the hazards of its URL
	traitHost                            // host component of a URL
	traitResolved                        // lexically normalized path
	traitRelative                        // output of filepath.Rel, path.relative, or commonpath
	traitSeparator                       // ends in a path separator
	traitPath                            // pathlib.Path instance
	traitShell                           // may name a shell binary
	traitShellFlag                       // may be the shell flag that introduces a script
	traitTrue
	traitFalse
	traitUserinfo // netloc, whose text before a colon may be a user name instead of the host

	traitLiteral = traitShell | traitShellFlag | traitTrue | traitFalse
	traitObject  = traitURL | traitRequest
)

// maxFlowItems bounds the elements tracked per list or object; later ones share the last slot.
const maxFlowItems = 32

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
	items  []flowItem // elements of a list or fields of an object; nil when unknown
	join   *flowNode  // path join this value came from
}

// flowItem is a list element (no name) or an object field, keyword argument, or option.
type flowItem struct {
	name string
	val  *flowVal
}

func addFlowItem(items []flowItem, name string, v *flowVal) []flowItem {
	if name != "" {
		for i := range items {
			if items[i].name == name {
				items[i].val = v
				return items
			}
		}
	}
	if len(items) == maxFlowItems {
		items[len(items)-1] = flowItem{val: joinFlowVals(items[len(items)-1].val, v)}
		return items
	}
	return append(items, flowItem{name, v})
}

// spreadFlowItems appends the elements of v, or v itself when they are unknown.
func spreadFlowItems(items []flowItem, v *flowVal) []flowItem {
	if v == nil || v.items == nil {
		return addFlowItem(items, "", v)
	}
	for _, it := range v.items {
		items = addFlowItem(items, it.name, it.val)
	}
	return items
}

// flowItems collects evaluated arguments, list elements, or object fields, expanding spreads.
func flowItems(nodes []*flowNode) []flowItem {
	items := make([]flowItem, 0, min(len(nodes), maxFlowItems))
	for _, n := range nodes {
		switch {
		case n.op == flowKeyword:
			items = addFlowItem(items, n.name, n.kids[0].val)
		case n.op == flowSplat && len(n.kids) > 0:
			items = spreadFlowItems(items, n.kids[0].val)
		default:
			items = addFlowItem(items, "", n.val)
		}
	}
	return items
}

func positionalFlowItems(items []flowItem) []*flowVal {
	var out []*flowVal
	for _, it := range items {
		if it.name == "" {
			out = append(out, it.val)
		}
	}
	return out
}

// flowItemArg resolves a keyword argument, a positional argument, or a field of a positional
// options object.
func flowItemArg(items []flowItem, pos int, names ...string) *flowVal {
	for _, name := range names {
		if v, ok := fieldOf(items, name); ok {
			return v
		}
	}
	positional := positionalFlowItems(items)
	if pos >= len(positional) {
		return nil
	}
	for _, name := range names {
		if v, ok := positional[pos].field(name); ok {
			return v
		}
	}
	return positional[pos]
}

func fieldOf(items []flowItem, name string) (*flowVal, bool) {
	for _, it := range items {
		if it.name == name && name != "" {
			return it.val, true
		}
	}
	return nil, false
}

func (v *flowVal) field(name string) (*flowVal, bool) {
	if v == nil {
		return nil, false
	}
	return fieldOf(v.items, name)
}

// element returns the i-th list element when the list contents are known. A negative index counts from
// the end.
func (v *flowVal) element(index string) (*flowVal, bool) {
	i, err := strconv.Atoi(index)
	if err != nil || v == nil || v.items == nil {
		return nil, false
	}
	positional := positionalFlowItems(v.items)
	if i < 0 {
		i += len(positional)
	}
	if i < 0 || i >= len(positional) {
		return nil, false
	}
	return positional[i], true
}

// replaceFlowElement stores v at a constant list index, or as one more element when the index is unknown.
func replaceFlowElement(items []flowItem, index string, v *flowVal) []flowItem {
	at, err := strconv.Atoi(index)
	for i := range items {
		if items[i].name != "" || err != nil {
			continue
		}
		if at == 0 {
			items[i].val = v
			return items
		}
		at--
	}
	return addFlowItem(items, "", v)
}

// withItems returns v as a list or object with the given contents.
func (v *flowVal) withItems(items []flowItem) *flowVal {
	out := v.with(hazardAll, 0, traitExact|traitContainer|traitRelative|traitObject)
	if out == nil {
		out = &flowVal{}
	}
	out.items = items
	return out
}

// tail drops the first elements of a list whose contents are known.
func (v *flowVal) tail(from int) *flowVal {
	items := []flowItem{}
	for _, it := range v.items {
		if it.name == "" && from > 0 {
			from--
			continue
		}
		items = append(items, it)
	}
	return v.withItems(items)
}

func joinFlowVals(a, b *flowVal) *flowVal {
	if a == nil || a == b {
		return b
	}
	if b == nil {
		return a
	}
	out := &flowVal{srcs: slices.Clone(a.srcs), hazard: a.hazard | b.hazard, ref: a.ref, leak: a.leak, vouch: a.vouch, join: a.join}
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
	out.traits |= (a.traits | b.traits) & (traitSeparator | traitShell | traitShellFlag | traitUserinfo)
	if a.ref != b.ref {
		out.ref = ""
	}
	if a.lit == b.lit {
		out.lit = a.lit
	}
	if out.leak == "" || b.leak == fullEnvironment {
		out.leak = b.leak
	}
	if out.join == nil {
		out.join = b.join
	}
	if out.deny = a.deny; a.deny != b.deny || !slices.Equal(a.vouch, b.vouch) {
		out.vouch = nil
	}
	return out
}

// mergeFlowVals joins the values of two control-flow paths and keeps list and object contents. Nested
// contents are joined flat, which bounds the work however deeply values refer to each other.
func mergeFlowVals(a, b *flowVal) *flowVal {
	out := joinFlowVals(a, b)
	if a == nil || b == nil || a == b || (a.items == nil && b.items == nil) {
		return out
	}
	if a.items == nil || b.items == nil {
		known, unknown := a, b
		if a.items == nil {
			known, unknown = b, a
		}
		out.items = slices.Clone(known.items)
		if len(unknown.srcs) > 0 || unknown.leak != "" {
			out.items = addFlowItem(out.items, "", unknown)
		}
		return out
	}
	other, at := positionalFlowItems(b.items), 0
	items := make([]flowItem, 0, max(len(a.items), len(b.items)))
	for _, it := range a.items {
		match, ok := fieldOf(b.items, it.name)
		if !ok && it.name == "" && at < len(other) {
			match = other[at]
			at++
		}
		items = append(items, flowItem{it.name, joinFlowVals(it.val, match)})
	}
	for _, v := range other[at:] {
		items = addFlowItem(items, "", v)
	}
	for _, it := range b.items {
		if _, ok := fieldOf(items, it.name); !ok && it.name != "" {
			items = addFlowItem(items, it.name, it.val)
		}
	}
	out.items = items
	return out
}

func (v *flowVal) with(hazard flowHazard, set, unset flowTrait) *flowVal {
	if v == nil {
		return nil
	}
	out := *v
	out.hazard &= hazard
	out.traits = out.traits&^(unset|traitLiteral) | set
	out.lit, out.ref, out.items = "", "", nil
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

// literalTraits classifies constants that matter as elements of an argument vector.
func literalTraits(lit string) flowTrait {
	var t flowTrait
	if strings.HasSuffix(lit, "/") || strings.HasSuffix(lit, "\\") {
		t |= traitSeparator
	}
	lower := strings.ToLower(lit)
	base := strings.TrimSuffix(path.Base(strings.ReplaceAll(lower, "\\", "/")), ".exe")
	if slices.Contains([]string{"sh", "bash", "zsh", "dash", "ksh", "cmd", "powershell", "pwsh"}, base) {
		t |= traitShell
	}
	if lower == "/c" || lower == "-command" || (strings.HasPrefix(lower, "-") && !strings.HasPrefix(lower, "--") && strings.HasSuffix(lower, "c")) {
		t |= traitShellFlag
	}
	return t
}
