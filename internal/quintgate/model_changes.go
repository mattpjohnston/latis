package quintgate

import (
	"path"
	"slices"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

// quintGraph indexes Quint declarations and module links using NUL-delimited
// string keys ("relPath\x00module\x00name" and "relPath\x00module").
type quintGraph struct {
	decls  []Declaration
	byNode map[string][]int
	links  map[string][]string
}

func buildQuintGraph(proj *loadedProject) *quintGraph {
	decls := proj.decls[:len(proj.decls):len(proj.decls)]
	g := &quintGraph{
		byNode: make(map[string][]int, len(decls)),
		links:  make(map[string][]string),
	}
	for i := range decls {
		d := &decls[i]
		mk := d.File + "\x00" + d.Module
		nk := mk + "\x00" + d.Name
		g.byNode[nk] = append(g.byNode[nk], i)
		if d.Kind == DeclAssume {
			g.links[mk] = append(g.links[mk], "i\x00"+nk)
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

			stmt = strings.ReplaceAll(stmt, " :: ", "::")
			var instArg string
			if l := strings.Index(stmt, " ( "); l >= 0 {
				if r := strings.LastIndex(stmt, " )"); r > l {
					instArg = stmt[l+3 : r]
					stmt = stmt[:l] + stmt[r+2:]
				}
			}
			toks := strings.Fields(stmt)
			if len(toks) < 2 {
				continue
			}

			src, alias, sel := toks[1], "", ":"+toks[1]
			switch {
			case toks[0] == "module":
				if len(toks) < 4 || toks[2] != "=" {
					continue
				}
				src, alias, sel = toks[3], toks[1], ":"+toks[1]
			case len(toks) >= 4 && toks[2] == ".":
				sel = "." + toks[3]
			case len(toks) >= 4 && toks[2] == "as":
				alias, sel = toks[3], ":"+toks[3]
			}
			if toks[0] == "export" {
				sel = "e" + sel
			}

			targetMK := tf + "\x00" + src
			if fromPath == "" {
				prefix := ":" + src + "\x00"
				for j := len(g.links[mk]) - 1; j >= 0; j-- {
					if resolved, ok := strings.CutPrefix(g.links[mk][j], prefix); ok {
						targetMK = resolved
						break
					}
				}
			}
			g.links[mk] = append(g.links[mk], sel+"\x00"+targetMK)

			if instArg != "" && toks[0] != "export" {
				target := src
				if alias != "" && alias != src {
					target = alias + "=" + src
				}
				qName := target
				if owner != "" {
					qName = owner + "." + target
				}
				nk := mk + "\x00" + target + "\x01" + tf
				decls = append(decls, Declaration{
					File: f.relPath, Module: owner, Name: target, FullName: qName, SignatureNormalized: instArg,
				})
				g.byNode[nk] = append(g.byNode[nk], len(decls)-1)
				g.links[mk] = append(g.links[mk], "i\x00"+nk)
			}
		}
	}
	g.decls = decls
	return g
}

func resolveQuintRef(g *quintGraph, file, mod, rawRef string) []string {
	mk := file + "\x00" + mod
	var matches, seeds []string
	qual, name := "", rawRef
	if idx := strings.LastIndex(rawRef, "::"); idx >= 0 {
		qual, name = rawRef[:idx], rawRef[idx+2:]
		if lit := mk + "\x00" + rawRef; len(g.byNode[lit]) > 0 {
			matches = append(matches, lit)
		}
		seeds = append(seeds, file+"\x00"+qual)
		if mod != "" {
			seeds = append(seeds, file+"\x00"+mod+"."+qual)
		}
	} else if local := mk + "\x00" + name; len(g.byNode[local]) > 0 {
		return []string{local}
	}

	want := "." + name
	if qual != "" {
		want = ":" + qual
	}
	for scope := mk; ; scope = file + "\x00" {
		for _, link := range g.links[scope] {
			if sel, target, _ := strings.Cut(link, "\x00"); sel == want || (qual == "" && sel == ".*") {
				seeds = append(seeds, target)
			}
		}
		if scope == file+"\x00" {
			break
		}
	}

	if len(seeds) > 0 {
		wantExp := "e." + name
		visited := make(map[string]bool, len(seeds))
		for len(seeds) > 0 {
			cur := seeds[0]
			seeds = seeds[1:]
			if visited[cur] {
				continue
			}
			visited[cur] = true
			if direct := cur + "\x00" + name; len(g.byNode[direct]) > 0 {
				matches = append(matches, direct)
			}
			for _, link := range g.links[cur] {
				if sel, target, _ := strings.Cut(link, "\x00"); sel == "e.*" || sel == wantExp {
					seeds = append(seeds, target)
				}
			}
		}
	}
	if len(matches) > 1 {
		sort.Strings(matches)
		matches = compactStrings(matches)
	}
	return matches
}

func traverseQuintGraph(g *quintGraph, roots []string, rootMods map[string]uint8) (map[string]bool, map[string][]string) {
	reachable := make(map[string]bool)
	edges := make(map[string][]string)
	queue := append([]string(nil), roots...)

	for mk, mask := range rootMods {
		f, m, _ := strings.Cut(mk, "\x00")
		for _, entry := range [2]string{"init", "step"} {
			ts := resolveQuintRef(g, f, m, entry)
			if mask == 3 {
				edges["\x00"+mk+"\x00"+entry] = ts
			}
			queue = append(queue, ts...)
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
		for _, link := range g.links[d0.File+"\x00"+d0.Module] {
			if ik, ok := strings.CutPrefix(link, "i\x00"); ok {
				queue = append(queue, ik)
			}
		}
		var out []string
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
			src := strings.ReplaceAll(d.BodyNormalized, " :: ", "::")
			skipNext := false
			for i := 0; i < len(src); {
				c := src[i]
				if c == ' ' {
					i++
					continue
				}
				if c == '"' {
					for i++; i < len(src); i++ {
						if src[i] == '\\' && i+1 < len(src) {
							i++
						} else if src[i] == '"' {
							i++
							break
						}
					}
					skipNext = false
					continue
				}
				j := i
				for j < len(src) && src[j] != ' ' {
					j++
				}
				t := src[i:j]
				i = j
				if skipNext {
					skipNext = false
					continue
				}
				if t == "val" || t == "def" || t == "nondet" {
					skipNext = true
					continue
				}
				if i+2 <= len(src) && src[i:i+2] == " :" && (i+2 == len(src) || src[i+2] == ' ') {
					continue
				}
				if t != "_" && (c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80) && !params[t] {
					out = append(out, resolveQuintRef(g, d.File, d.Module, t)...)
				}
			}
		}
		if len(out) > 1 {
			sort.Strings(out)
			out = compactStrings(out)
		}
		edges[cur] = out
		queue = append(queue, out...)
	}
	return reachable, edges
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

func appendModelChange(out *[]ModelChange, kind string, ref *Declaration, baseFile, headFile, baseSig, headSig string) {
	file := headFile
	if file == "" {
		file = baseFile
	}
	mc := ModelChange{
		Kind:          kind,
		QualifiedName: ref.FullName,
		DeclKind:      ref.Kind,
		BaseFile:      baseFile,
		HeadFile:      headFile,
		Detail:        ref.FullName + " (" + file + "): " + kind,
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

func detectModelChanges(baseProj, headProj *loadedProject, invariants []string, inductiveInv string) []ModelChange {
	trackedReq := normalizeNameList(append(append([]string(nil), invariants...), inductiveInv))
	explicitProps := len(invariants) > 0 || inductiveInv != ""

	baseG := buildQuintGraph(baseProj)
	headG := buildQuintGraph(headProj)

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

	reachBase, baseEdges := traverseQuintGraph(baseG, sideRoots[0], rootMods)
	reachHead, headEdges := traverseQuintGraph(headG, sideRoots[1], rootMods)

	var changes []ModelChange
	reported := make(map[string]bool)

	for nk := range reachBase {
		reachHead[nk] = true
	}
	for nk := range reachHead {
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
			appendModelChange(&changes, kind, ref, bf, hf, bSig, hSig)
			reported[nk] = true
		}
	}

	for nk, ht := range headEdges {
		bt, ok := baseEdges[nk]
		if !ok || reported[nk] {
			continue
		}
		for _, h := range ht {
			if reported[h] || slices.Contains(bt, h) {
				continue
			}
			hl := headG.byNode[h]
			if len(hl) == 0 {
				continue
			}
			hd := &headG.decls[hl[0]]
			if isTrackedSpecDecl(hd, trackedReq) {
				continue
			}
			kind, bf, bSig := "rebound", "", ""
			for _, b := range bt {
				if !slices.Contains(ht, b) {
					if bl := baseG.byNode[b]; len(bl) > 0 && baseG.decls[bl[0]].Name == hd.Name {
						kind, bf, bSig = "shadowed", baseG.decls[bl[0]].File, nodeSig(baseG, bl)
						break
					}
				}
			}
			appendModelChange(&changes, kind, hd, bf, hd.File, bSig, nodeSig(headG, hl))
			reported[h] = true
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
		return a.HeadFile < b.HeadFile
	})
	return changes
}
