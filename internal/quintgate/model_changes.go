package quintgate

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

const (
	linkWild uint8 = iota + 1
	linkSelect
	linkAlias
	linkExpWild
	linkExpSelect
	linkExpAlias
)

type modLink struct {
	kind     uint8
	name     string
	targetMK string
	instNK   string
}

type resolveState struct {
	mk    string
	insts []string
}

// quintGraph indexes Quint declarations, module assumptions, and module links
// using NUL-delimited string keys ("relPath\x00module\x00name" and "relPath\x00module").
type quintGraph struct {
	decls   []Declaration
	byNode  map[string][]int
	assumes map[string][]string
	links   map[string][]modLink
}

// scanNormTokens splits a normalized Quint token string into tokens while
// preserving quoted string literals and collapsing `a :: b` into `a::b`.
func scanNormTokens(src string) []string {
	var raw []string
	for i := 0; i < len(src); {
		if src[i] == ' ' {
			i++
			continue
		}
		if src[i] == '"' {
			start := i
			for i++; i < len(src); i++ {
				if src[i] == '\\' && i+1 < len(src) {
					i++
				} else if src[i] == '"' {
					i++
					break
				}
			}
			raw = append(raw, src[start:i])
			continue
		}
		start := i
		for i < len(src) && src[i] != ' ' {
			i++
		}
		raw = append(raw, src[start:i])
	}
	if len(raw) < 3 {
		return raw
	}
	out := make([]string, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == "::" && len(out) > 0 && i+1 < len(raw) {
			out[len(out)-1] = out[len(out)-1] + "::" + raw[i+1]
			i++
			continue
		}
		out = append(out, raw[i])
	}
	return out
}

// extractBalancedInstArgs removes the first balanced `( ... )` module instantiation
// argument list from toks without slicing raw strings. Empty `()` returns hasInst=true
// with empty argToks; unbalanced parentheses return an error.
func extractBalancedInstArgs(toks []string) (header, argToks []string, hasInst bool, err error) {
	openIdx := -1
	depth := 0
	for i, t := range toks {
		switch t {
		case "(":
			if openIdx < 0 {
				openIdx = i
			}
			depth++
		case ")":
			if depth == 0 {
				return nil, nil, false, fmt.Errorf("unbalanced ')' in import/module statement")
			}
			depth--
			if depth == 0 && openIdx >= 0 {
				argToks = toks[openIdx+1 : i]
				header = make([]string, 0, len(toks)-(i-openIdx+1))
				header = append(header, toks[:openIdx]...)
				header = append(header, toks[i+1:]...)
				return header, argToks, true, nil
			}
		}
	}
	if depth != 0 {
		return nil, nil, false, fmt.Errorf("unbalanced '(' in import/module statement")
	}
	return toks, nil, false, nil
}

// extractInstArgBody extracts the RHS argument expressions from a parameterized
// module instantiation (e.g., `MAX = limit, MIN = lo` -> `limit , lo`) so dependency
// traversal traces identifiers evaluated in the declaring module's scope.
func extractInstArgBody(argToks []string) string {
	if len(argToks) == 0 {
		return ""
	}
	var out []string
	appendSeg := func(seg []string) {
		if len(seg) == 0 {
			return
		}
		depth := 0
		eqIdx := -1
		for i, t := range seg {
			switch t {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				if depth > 0 {
					depth--
				}
			case "=":
				if depth == 0 {
					eqIdx = i
				}
			}
			if eqIdx >= 0 {
				break
			}
		}
		rhs := seg
		if eqIdx >= 0 {
			rhs = seg[eqIdx+1:]
		}
		if len(rhs) == 0 {
			return
		}
		if len(out) > 0 {
			out = append(out, ",")
		}
		out = append(out, rhs...)
	}

	depth := 0
	segStart := 0
	for i, t := range argToks {
		switch t {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				appendSeg(argToks[segStart:i])
				segStart = i + 1
			}
		}
	}
	appendSeg(argToks[segStart:])
	return strings.Join(out, " ")
}

func buildQuintGraph(proj *loadedProject) (*quintGraph, error) {
	decls := proj.decls[:len(proj.decls):len(proj.decls)]
	g := &quintGraph{
		byNode:  make(map[string][]int, len(decls)),
		assumes: make(map[string][]string),
		links:   make(map[string][]modLink),
	}
	for i := range decls {
		d := &decls[i]
		mk := d.File + "\x00" + d.Module
		nk := mk + "\x00" + d.Name
		g.byNode[nk] = append(g.byNode[nk], i)
		if d.Kind == DeclAssume {
			g.assumes[mk] = append(g.assumes[mk], nk)
		}
	}
	for fi := range proj.files {
		f := &proj.files[fi]
		for _, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			fromPath, stmt, _ := strings.Cut(rest, "\x00")
			mk := f.relPath + "\x00" + owner

			tf := f.relPath
			if fromPath != "" {
				tf = path.Clean(path.Join(path.Dir(f.relPath), fromPath))
				if !strings.HasSuffix(tf, ".qnt") {
					tf += ".qnt"
				}
			}

			header, argToks, hasInst, err := extractBalancedInstArgs(scanNormTokens(stmt))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", f.relPath, err)
			}
			if len(header) < 2 {
				continue
			}

			isExport := header[0] == "export"
			src := header[1]
			alias := ""
			var kind uint8
			var linkName string
			switch {
			case header[0] == "module":
				if len(header) < 4 || header[2] != "=" {
					continue
				}
				alias = header[1]
				src = header[3]
				kind = linkAlias
				linkName = alias
			case len(header) >= 4 && header[2] == ".":
				if header[3] == "*" {
					kind = linkWild
					if isExport {
						kind = linkExpWild
					}
				} else {
					kind = linkSelect
					if isExport {
						kind = linkExpSelect
					}
					linkName = header[3]
				}
			case len(header) >= 4 && header[2] == "as":
				alias = header[3]
				kind = linkAlias
				if isExport {
					kind = linkExpAlias
				}
				linkName = alias
			default:
				kind = linkAlias
				if isExport {
					kind = linkExpAlias
				}
				linkName = src
			}

			targetMK := tf + "\x00" + src
			inheritedInst := ""
			if fromPath == "" {
				for j := len(g.links[mk]) - 1; j >= 0; j-- {
					l := g.links[mk][j]
					if l.kind == linkAlias && l.name == src {
						targetMK = l.targetMK
						inheritedInst = l.instNK
						tf, _, _ = strings.Cut(targetMK, "\x00")
						break
					}
				}
			}

			instNK := inheritedInst
			if hasInst && !isExport {
				target := src
				if alias != "" && alias != src {
					target = alias + "=" + src
				}
				qName := target
				if owner != "" {
					qName = owner + "." + target
				}
				sig := "()"
				if len(argToks) > 0 {
					sig = strings.Join(argToks, " ")
				}
				nk := mk + "\x00" + target + "\x01" + tf
				decls = append(decls, Declaration{
					File:                f.relPath,
					Module:              owner,
					Name:                target,
					FullName:            qName,
					BodyNormalized:      extractInstArgBody(argToks),
					SignatureNormalized: sig,
				})
				g.byNode[nk] = append(g.byNode[nk], len(decls)-1)
				instNK = nk
			}

			g.links[mk] = append(g.links[mk], modLink{
				kind:     kind,
				name:     linkName,
				targetMK: targetMK,
				instNK:   instNK,
			})
		}
	}
	g.decls = decls
	return g, nil
}

func appendStateInst(insts []string, inst string) []string {
	if inst == "" || slices.Contains(insts, inst) {
		return insts
	}
	return append(slices.Clone(insts), inst)
}

func resolveQuintRef(g *quintGraph, file, mod, rawRef string) (matches, usedInsts []string) {
	mk := file + "\x00" + mod
	parts := strings.Split(rawRef, "::")
	leaf := parts[len(parts)-1]
	var leafSeeds []resolveState

	if len(parts) == 1 {
		if local := mk + "\x00" + leaf; len(g.byNode[local]) > 0 {
			return []string{local}, nil
		}
		for scope := mk; ; scope = file + "\x00" {
			for _, l := range g.links[scope] {
				if l.kind == linkWild || (l.kind == linkSelect && l.name == leaf) {
					leafSeeds = append(leafSeeds, resolveState{
						mk:    l.targetMK,
						insts: appendStateInst(nil, l.instNK),
					})
				}
			}
			if scope == file+"\x00" {
				break
			}
		}
	} else {
		segs := parts[:len(parts)-1]
		if lit := mk + "\x00" + rawRef; len(g.byNode[lit]) > 0 {
			matches = append(matches, lit)
		}
		qualPrefix := strings.Join(segs, "::")

		// Resolve first namespace segment from explicit imports/aliases first so
		// instantiation links take precedence over implicit same-file module lookups.
		seg0 := segs[0]
		var frontier, wildQueue []resolveState
		for scope := mk; ; scope = file + "\x00" {
			for _, l := range g.links[scope] {
				switch l.kind {
				case linkAlias:
					if l.name == qualPrefix {
						leafSeeds = append(leafSeeds, resolveState{
							mk:    l.targetMK,
							insts: appendStateInst(nil, l.instNK),
						})
					}
					if l.name == seg0 {
						frontier = append(frontier, resolveState{
							mk:    l.targetMK,
							insts: appendStateInst(nil, l.instNK),
						})
					}
				case linkWild:
					wildQueue = append(wildQueue, resolveState{
						mk:    l.targetMK,
						insts: appendStateInst(nil, l.instNK),
					})
				}
			}
			if scope == file+"\x00" {
				break
			}
		}
		frontier = append(frontier, resolveState{mk: file + "\x00" + seg0})
		if mod != "" {
			frontier = append(frontier, resolveState{mk: file + "\x00" + mod + "." + seg0})
		}
		leafSeeds = append(leafSeeds, resolveState{mk: file + "\x00" + qualPrefix})
		if mod != "" {
			leafSeeds = append(leafSeeds, resolveState{mk: file + "\x00" + mod + "." + qualPrefix})
		}
		if len(wildQueue) > 0 {
			visitedWild := make(map[string]bool, len(wildQueue))
			for len(wildQueue) > 0 {
				cur := wildQueue[0]
				wildQueue = wildQueue[1:]
				if visitedWild[cur.mk] {
					continue
				}
				visitedWild[cur.mk] = true
				for _, l := range g.links[cur.mk] {
					switch l.kind {
					case linkExpAlias:
						if l.name == seg0 {
							frontier = append(frontier, resolveState{
								mk:    l.targetMK,
								insts: appendStateInst(cur.insts, l.instNK),
							})
						}
					case linkExpWild:
						wildQueue = append(wildQueue, resolveState{
							mk:    l.targetMK,
							insts: appendStateInst(cur.insts, l.instNK),
						})
					}
				}
			}
		}

		// Resolve each subsequent namespace segment across qualified and wildcard re-exports.
		for _, seg := range segs[1:] {
			var nextFrontier []resolveState
			visitedStep := make(map[string]bool, len(frontier))
			bfs := frontier
			for len(bfs) > 0 {
				cur := bfs[0]
				bfs = bfs[1:]
				if visitedStep[cur.mk] {
					continue
				}
				visitedStep[cur.mk] = true
				nextFrontier = append(nextFrontier, resolveState{
					mk:    cur.mk + "." + seg,
					insts: cur.insts,
				})
				for _, l := range g.links[cur.mk] {
					switch l.kind {
					case linkExpAlias:
						if l.name == seg {
							nextFrontier = append(nextFrontier, resolveState{
								mk:    l.targetMK,
								insts: appendStateInst(cur.insts, l.instNK),
							})
						}
					case linkExpWild:
						bfs = append(bfs, resolveState{
							mk:    l.targetMK,
							insts: appendStateInst(cur.insts, l.instNK),
						})
					}
				}
			}
			frontier = nextFrontier
		}
		leafSeeds = append(leafSeeds, frontier...)
	}

	if len(leafSeeds) > 0 {
		visitedLeaf := make(map[string]bool, len(leafSeeds))
		for len(leafSeeds) > 0 {
			cur := leafSeeds[0]
			leafSeeds = leafSeeds[1:]
			if visitedLeaf[cur.mk] {
				continue
			}
			visitedLeaf[cur.mk] = true
			if direct := cur.mk + "\x00" + leaf; len(g.byNode[direct]) > 0 {
				matches = append(matches, direct)
				usedInsts = append(usedInsts, cur.insts...)
			}
			for _, l := range g.links[cur.mk] {
				if l.kind == linkExpWild || (l.kind == linkExpSelect && l.name == leaf) {
					leafSeeds = append(leafSeeds, resolveState{
						mk:    l.targetMK,
						insts: appendStateInst(cur.insts, l.instNK),
					})
				}
			}
		}
	}
	if len(matches) > 1 {
		sort.Strings(matches)
		matches = compactStrings(matches)
	}
	if len(usedInsts) > 1 {
		sort.Strings(usedInsts)
		usedInsts = compactStrings(usedInsts)
	}
	return matches, usedInsts
}

func isIdentRef(t string) bool {
	if len(t) == 0 || t == "_" {
		return false
	}
	c := t[0]
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80
}

func mergeSortedTargets(dst, add []string) []string {
	if len(add) == 0 {
		return dst
	}
	dst = append(dst, add...)
	if len(dst) > 1 {
		sort.Strings(dst)
		dst = compactStrings(dst)
	}
	return dst
}

func traverseQuintGraph(g *quintGraph, roots []string, rootMods map[string]uint8) (map[string]bool, map[string][]string) {
	reachable := make(map[string]bool)
	bindings := make(map[string][]string)
	queue := append([]string(nil), roots...)

	for mk := range rootMods {
		f, m, _ := strings.Cut(mk, "\x00")
		for _, entry := range [2]string{"init", "step"} {
			ts, insts := resolveQuintRef(g, f, m, entry)
			if len(ts) > 0 {
				bk := "\x00" + mk + "\x00" + entry
				bindings[bk] = mergeSortedTargets(bindings[bk], ts)
				queue = append(queue, ts...)
				queue = append(queue, insts...)
			}
		}
	}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		idxs := g.byNode[cur]
		if len(idxs) == 0 || reachable[cur] {
			continue
		}
		reachable[cur] = true

		d0 := &g.decls[idxs[0]]
		queue = append(queue, g.assumes[d0.File+"\x00"+d0.Module]...)

		for _, idx := range idxs {
			d := &g.decls[idx]
			var params map[string]bool
			if d.ParamsNormalized != "" {
				params = make(map[string]bool)
				pToks := strings.Fields(d.ParamsNormalized)
				for i, pt := range pToks {
					if i == 0 || pToks[i-1] == "," || (i+1 < len(pToks) && pToks[i+1] == ":") {
						params[pt] = true
					}
				}
			}
			toks := scanNormTokens(d.BodyNormalized)
			skipNext := false
			for i, t := range toks {
				if skipNext {
					skipNext = false
					continue
				}
				if t == "val" || t == "def" || t == "nondet" {
					skipNext = true
					continue
				}
				if i+1 < len(toks) && toks[i+1] == ":" {
					continue
				}
				if isIdentRef(t) && !params[t] {
					ts, insts := resolveQuintRef(g, d.File, d.Module, t)
					if len(ts) > 0 {
						bk := cur + "\x00" + t
						bindings[bk] = mergeSortedTargets(bindings[bk], ts)
						queue = append(queue, ts...)
						queue = append(queue, insts...)
					}
				}
			}
		}
	}
	return reachable, bindings
}

func nodeSig(g *quintGraph, idxs []int) string {
	if len(idxs) == 0 {
		return ""
	}
	if len(idxs) == 1 {
		return g.decls[idxs[0]].SignatureNormalized
	}
	parts := make([]string, len(idxs))
	for i, idx := range idxs {
		d := &g.decls[idx]
		parts[i] = string(d.Kind) + " " + d.SignatureNormalized
	}
	sort.Strings(parts)
	return strings.Join(parts, " ; ")
}

func appendModelChange(out *[]ModelChange, kind string, ref *Declaration, baseFile, headFile, baseSig, headSig, detail string) {
	file := headFile
	if file == "" {
		file = baseFile
	}
	if detail == "" {
		detail = ref.FullName + " (" + file + "): " + kind
	}
	mc := ModelChange{
		Kind:          kind,
		QualifiedName: ref.FullName,
		DeclKind:      ref.Kind,
		BaseFile:      baseFile,
		HeadFile:      headFile,
		Detail:        detail,
	}
	if baseSig != "" {
		mc.BaseDigest = receipt.SHA256Digest([]byte(baseSig))
		mc.BaseSummary = model.TruncateUTF8(baseSig, maxModelSummaryBytes, "...")
	}
	if headSig != "" {
		mc.HeadDigest = receipt.SHA256Digest([]byte(headSig))
		mc.HeadSummary = model.TruncateUTF8(headSig, maxModelSummaryBytes, "...")
	}
	*out = append(*out, mc)
}

func bindingSourceLabel(sourceNode string, baseG, headG *quintGraph) string {
	if strings.HasPrefix(sourceNode, "\x00") {
		f, m, _ := strings.Cut(sourceNode[1:], "\x00")
		if m != "" {
			return m
		}
		return f
	}
	if hl := headG.byNode[sourceNode]; len(hl) > 0 {
		return headG.decls[hl[0]].FullName
	}
	if bl := baseG.byNode[sourceNode]; len(bl) > 0 {
		return baseG.decls[bl[0]].FullName
	}
	return sourceNode
}

func detectModelChanges(baseProj, headProj *loadedProject, invariants []string, inductiveInv string) ([]ModelChange, error) {
	trackedReq := normalizeNameList(append(append([]string(nil), invariants...), inductiveInv))
	explicitProps := len(invariants) > 0 || inductiveInv != ""

	baseG, err := buildQuintGraph(baseProj)
	if err != nil {
		return nil, fmt.Errorf("base graph: %w", err)
	}
	headG, err := buildQuintGraph(headProj)
	if err != nil {
		return nil, fmt.Errorf("head graph: %w", err)
	}

	rootMods := make(map[string]uint8)
	var sideRoots [2][]string
	for side, decls := range [2][]Declaration{baseProj.decls, headProj.decls} {
		for i := range decls {
			d := &decls[i]
			sel := d.Kind == DeclInvariant || d.Kind == DeclTemporal || (d.Kind == DeclVal && IsInvariantNamedVal(d.Name))
			if explicitProps {
				sel = matchesRequestedInvariant(d, trackedReq)
			}
			if sel {
				rootMods[d.File+"\x00"+d.Module] |= 1 << uint(side)
				sideRoots[side] = append(sideRoots[side], d.File+"\x00"+d.Module+"\x00"+d.Name)
			}
		}
	}

	reachBase, baseBindings := traverseQuintGraph(baseG, sideRoots[0], rootMods)
	reachHead, headBindings := traverseQuintGraph(headG, sideRoots[1], rootMods)

	var changes []ModelChange
	nodeChanged := make(map[string]bool)

	nodeSet := make(map[string]struct{}, len(reachBase)+len(reachHead))
	for nk := range reachBase {
		nodeSet[nk] = struct{}{}
	}
	for nk := range reachHead {
		nodeSet[nk] = struct{}{}
	}
	nodeKeys := make([]string, 0, len(nodeSet))
	for nk := range nodeSet {
		nodeKeys = append(nodeKeys, nk)
	}
	sort.Strings(nodeKeys)

	for _, nk := range nodeKeys {
		bl, hl := baseG.byNode[nk], headG.byNode[nk]
		var bd, hd *Declaration
		if len(bl) > 0 {
			bd = &baseG.decls[bl[0]]
		}
		if len(hl) > 0 {
			hd = &headG.decls[hl[0]]
		}
		if (bd == nil || isTrackedSpecDecl(bd, trackedReq)) && (hd == nil || isTrackedSpecDecl(hd, trackedReq)) {
			continue
		}
		ref := hd
		if ref == nil {
			ref = bd
		}
		bSig, hSig := nodeSig(baseG, bl), nodeSig(headG, hl)
		kind, bf, hf := "", ref.File, ref.File
		switch {
		case hd == nil:
			kind, hf = "deleted", ""
		case bd == nil:
			kind, bf = "added", ""
		case len(hl) > len(bl):
			kind = "shadowed"
		case len(bl) != len(hl) || bSig != hSig || bd.Kind != hd.Kind || bd.Pure != hd.Pure:
			kind = "modified"
		}
		if kind != "" {
			appendModelChange(&changes, kind, ref, bf, hf, bSig, hSig, "")
			nodeChanged[nk] = true
		}
	}

	bindingSet := make(map[string]struct{}, len(baseBindings)+len(headBindings))
	for bk := range baseBindings {
		bindingSet[bk] = struct{}{}
	}
	for bk := range headBindings {
		bindingSet[bk] = struct{}{}
	}
	bindingKeys := make([]string, 0, len(bindingSet))
	for bk := range bindingSet {
		bindingKeys = append(bindingKeys, bk)
	}
	sort.Strings(bindingKeys)

	for _, bk := range bindingKeys {
		lastSep := strings.LastIndexByte(bk, 0)
		if lastSep <= 0 {
			continue
		}
		sourceNode := bk[:lastSep]
		rawRef := bk[lastSep+1:]

		if strings.HasPrefix(sourceNode, "\x00") {
			if rootMods[sourceNode[1:]] != 3 {
				continue
			}
		} else if !reachBase[sourceNode] || !reachHead[sourceNode] || nodeChanged[sourceNode] {
			continue
		}

		bt := baseBindings[bk]
		ht := headBindings[bk]
		if slices.Equal(bt, ht) {
			continue
		}

		var added, removed []string
		for _, h := range ht {
			if !slices.Contains(bt, h) {
				added = append(added, h)
			}
		}
		for _, b := range bt {
			if !slices.Contains(ht, b) {
				removed = append(removed, b)
			}
		}

		srcLabel := bindingSourceLabel(sourceNode, baseG, headG)
		if len(added) > 0 {
			for _, h := range added {
				hl := headG.byNode[h]
				if len(hl) == 0 {
					continue
				}
				hd := &headG.decls[hl[0]]
				if isTrackedSpecDecl(hd, trackedReq) {
					continue
				}
				kind, bf, bSig, fromName := "rebound", "", "", ""
				for _, b := range removed {
					if bl := baseG.byNode[b]; len(bl) > 0 && baseG.decls[bl[0]].Name == hd.Name {
						kind = "shadowed"
						bf = baseG.decls[bl[0]].File
						bSig = nodeSig(baseG, bl)
						fromName = baseG.decls[bl[0]].FullName
						break
					}
				}
				if fromName == "" && len(removed) > 0 {
					if bl := baseG.byNode[removed[0]]; len(bl) > 0 {
						bf = baseG.decls[bl[0]].File
						bSig = nodeSig(baseG, bl)
						fromName = baseG.decls[bl[0]].FullName
					}
				}
				detail := fmt.Sprintf("%s (%s): %s for %s ref %s", hd.FullName, hd.File, kind, srcLabel, rawRef)
				if fromName != "" {
					detail += " (was " + fromName + ")"
				}
				appendModelChange(&changes, kind, hd, bf, hd.File, bSig, nodeSig(headG, hl), detail)
			}
			continue
		}

		for _, b := range removed {
			if nodeChanged[b] {
				continue
			}
			bl := baseG.byNode[b]
			if len(bl) == 0 {
				continue
			}
			bd := &baseG.decls[bl[0]]
			if isTrackedSpecDecl(bd, trackedReq) {
				continue
			}
			detail := fmt.Sprintf("%s (%s): unbound for %s ref %s", bd.FullName, bd.File, srcLabel, rawRef)
			appendModelChange(&changes, "unbound", bd, bd.File, "", nodeSig(baseG, bl), "", detail)
		}
	}

	sort.Slice(changes, func(i, j int) bool {
		a, b := &changes[i], &changes[j]
		if a.QualifiedName != b.QualifiedName {
			return a.QualifiedName < b.QualifiedName
		}
		if a.BaseFile != b.BaseFile {
			return a.BaseFile < b.BaseFile
		}
		if a.HeadFile != b.HeadFile {
			return a.HeadFile < b.HeadFile
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		return a.Detail < b.Detail
	})
	return changes, nil
}
