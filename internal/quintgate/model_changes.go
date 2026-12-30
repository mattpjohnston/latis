package quintgate

// Model-change detection uses a sound module-closure over-approximation:
// starting from every (file, module) containing checked properties (or
// init/step if none are discovered), Latis computes the transitive module
// import/export closure across both base and head and compares all non-spec
// declarations (val, def, action, const, var, type) and all module directives
// (import, export, module =) within that closure. Comments, whitespace, run
// tests, and unimported modules emit zero model_changes; requirement
// anti-drift (invariant, temporal, assume, invariant-named val, and explicitly
// requested properties) remains enforced separately by CompareSpecDeclarations.

import (
	"path"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

func reachableModules(proj *loadedProject, trackedReq []string, explicitProps bool) map[string]bool {
	idx := make(map[string][]string) // "f\x00file", "n\x00mod", "i\x00file\x00owner"
	exists := make(map[string]bool)
	for fi := range proj.files {
		f := &proj.files[fi]
		for _, mod := range f.parsed.modules {
			mk := f.relPath + "\x00" + mod
			exists[mk] = true
			idx["f\x00"+f.relPath] = append(idx["f\x00"+f.relPath], mk)
			idx["n\x00"+mod] = append(idx["n\x00"+mod], mk)
		}
		if len(f.parsed.modules) == 0 {
			mk := f.relPath + "\x00"
			exists[mk] = true
			idx["f\x00"+f.relPath] = append(idx["f\x00"+f.relPath], mk)
		}
		for _, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			idx["i\x00"+f.relPath+"\x00"+owner] = append(idx["i\x00"+f.relPath+"\x00"+owner], rest)
		}
	}

	var queue []string
	for i := range proj.decls {
		d := &proj.decls[i]
		sel := d.Kind == DeclInvariant || d.Kind == DeclTemporal || (d.Kind == DeclVal && IsInvariantNamedVal(d.Name))
		if explicitProps {
			sel = matchesRequestedInvariant(d, trackedReq)
		}
		if sel {
			queue = append(queue, d.File+"\x00"+d.Module)
		}
	}
	if len(queue) == 0 {
		for i := range proj.decls {
			if d := &proj.decls[i]; d.Name == "init" || d.Name == "step" {
				queue = append(queue, d.File+"\x00"+d.Module)
			}
		}
	}
	visited := make(map[string]bool, len(queue))
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur] {
			continue
		}
		visited[cur] = true
		curFile, owner, _ := strings.Cut(cur, "\x00")
		if owner != "" {
			for _, mk := range idx["f\x00"+curFile] {
				if strings.HasPrefix(mk, cur+".") {
					queue = append(queue, mk)
				}
			}
			if len(idx["i\x00"+curFile+"\x00"]) > 0 {
				queue = append(queue, curFile+"\x00")
			}
		}
		aliases := make(map[string][]string)
		for _, rest := range idx["i\x00"+cur] {
			fromPath, r1, _ := strings.Cut(rest, "\x00")
			src, r2, _ := strings.Cut(r1, "\x00")
			alias, _, _ := strings.Cut(r2, "\x00")
			if src == "" {
				continue
			}
			first, _, hasQual := strings.Cut(src, "::")
			names, nLen := [2]string{src, first}, 1
			if hasQual {
				nLen = 2
			}
			var targets []string
			if fromPath != "" {
				tf := path.Clean(path.Join(path.Dir(curFile), fromPath))
				if !strings.HasSuffix(tf, ".qnt") {
					tf += ".qnt"
				}
				for _, n := range names[:nLen] {
					if exists[tf+"\x00"+n] {
						targets = append(targets, tf+"\x00"+n)
					}
				}
				if len(targets) == 0 {
					targets = idx["f\x00"+tf]
				}
			} else {
				for _, n := range names[:nLen] {
					targets = append(targets, aliases[n]...)
					if exists[curFile+"\x00"+n] {
						targets = append(targets, curFile+"\x00"+n)
					}
					if owner != "" && exists[cur+"."+n] {
						targets = append(targets, cur+"."+n)
					}
				}
				if len(targets) == 0 {
					for _, n := range names[:nLen] {
						targets = append(targets, idx["n\x00"+n]...)
					}
				}
				if len(targets) == 0 {
					targets = idx["f\x00"+curFile]
				}
			}
			if len(targets) > 0 {
				if fromPath != "" {
					aliases[src] = append(aliases[src], targets...)
				}
				if alias != "" {
					aliases[alias] = append(aliases[alias], targets...)
					if aFirst, _, ok := strings.Cut(alias, "::"); ok {
						aliases[aFirst] = append(aliases[aFirst], targets...)
					}
				}
				queue = append(queue, targets...)
			}
		}
	}
	return visited
}

func collectClosureEntries(proj *loadedProject, closure map[string]bool, trackedReq []string) map[string][]string {
	out := make(map[string][]string)
	for i := range proj.decls {
		d := &proj.decls[i]
		if !closure[d.File+"\x00"+d.Module] || isTrackedSpecDecl(d, trackedReq) {
			continue
		}
		sig := d.SignatureNormalized
		if d.Pure {
			sig = "pure " + sig
		}
		k := d.File + "\x00" + d.Module + "\x00" + string(d.Kind) + "\x00" + d.Name
		out[k] = append(out[k], sig)
	}
	for fi := range proj.files {
		f := &proj.files[fi]
		for _, ex := range f.parsed.modelExtras {
			mod, r1, _ := strings.Cut(ex, "\x00")
			if !closure[f.relPath+"\x00"+mod] {
				continue
			}
			kind, r2, _ := strings.Cut(r1, "\x00")
			name, sig, _ := strings.Cut(r2, "\x00")
			k := f.relPath + "\x00" + mod + "\x00" + kind + "\x00" + name
			out[k] = append(out[k], sig)
		}
		for _, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			if !closure[f.relPath+"\x00"+owner] {
				continue
			}
			_, r1, _ := strings.Cut(rest, "\x00")
			_, r2, _ := strings.Cut(r1, "\x00")
			_, stmt, _ := strings.Cut(r2, "\x00")
			k := f.relPath + "\x00" + owner + "\x00\x00"
			out[k] = append(out[k], stmt)
		}
	}
	return out
}

func detectModelChanges(baseProj, headProj *loadedProject, invariants []string, inductiveInv string) []ModelChange {
	trackedReq := normalizeNameList(append(append([]string(nil), invariants...), inductiveInv))
	explicitProps := len(invariants) > 0 || inductiveInv != ""

	closure := reachableModules(baseProj, trackedReq, explicitProps)
	for mk := range reachableModules(headProj, trackedReq, explicitProps) {
		closure[mk] = true
	}

	baseEntries := collectClosureEntries(baseProj, closure, trackedReq)
	headEntries := collectClosureEntries(headProj, closure, trackedReq)
	keys := make([]string, 0, len(baseEntries)+len(headEntries))
	for k := range baseEntries {
		keys = append(keys, k)
	}
	for k := range headEntries {
		if _, ok := baseEntries[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	var changes []ModelChange
	for _, k := range keys {
		bl, hl := baseEntries[k], headEntries[k]
		sort.Strings(bl)
		sort.Strings(hl)
		bSig, hSig := strings.Join(bl, " ; "), strings.Join(hl, " ; ")
		file, r1, _ := strings.Cut(k, "\x00")
		mod, r2, _ := strings.Cut(r1, "\x00")
		dk, name, _ := strings.Cut(r2, "\x00")
		kind, bf, hf := "", file, file
		switch {
		case len(hl) == 0:
			kind, hf = "deleted", ""
		case len(bl) == 0:
			kind, bf = "added", ""
		case dk != "" && len(hl) > len(bl):
			kind = "shadowed"
		case len(bl) != len(hl) || bSig != hSig:
			kind = "modified"
		}
		if kind == "" {
			continue
		}
		qName, note := name, kind
		if mod != "" && name != "" {
			qName = mod + "." + name
		} else if qName == "" {
			qName = nonEmptyOr(mod, file)
		}
		if dk == "" {
			note = "module import/export " + kind
		}
		mc := ModelChange{
			Kind: kind, QualifiedName: qName, DeclKind: DeclarationKind(dk),
			BaseFile: bf, HeadFile: hf, Detail: qName + " (" + file + "): " + note,
		}
		if bSig != "" {
			mc.BaseDigest = receipt.SHA256Digest([]byte(bSig))
			mc.BaseSummary = model.TruncateUTF8(bSig, maxModelSummaryBytes, "...")
		}
		if hSig != "" {
			mc.HeadDigest = receipt.SHA256Digest([]byte(hSig))
			mc.HeadSummary = model.TruncateUTF8(hSig, maxModelSummaryBytes, "...")
		}
		changes = append(changes, mc)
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
	return changes
}
