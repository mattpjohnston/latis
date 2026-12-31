package quintgate

// Model-change detection uses a sound module-closure over-approximation:
// starting from every (file, module) containing checked properties (or
// init/step if none are discovered), Latis computes the transitive module
// import/export closure across both base and head and compares all non-spec
// declarations (val, def, action, const, var, type, observation) and all
// module directives (import, export, module =) within that closure. Comments,
// whitespace, braced or simple run tests, and unimported modules emit zero
// model_changes; requirement anti-drift (invariant, temporal, assume,
// invariant-named val, and explicitly requested properties) stays in
// CompareSpecDeclarations.

import (
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

func appendUniqueStrings(dst, add []string) []string {
	for _, s := range add {
		if !slices.Contains(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func reachableModules(proj *loadedProject, trackedReq []string, explicitProps bool) (map[string]bool, []string, map[string]string) {
	present := make(map[string]bool, len(proj.files))
	idx := make(map[string][]string) // "f\x00file", "n\x00mod", "i\x00file\x00owner"
	exists := make(map[string]bool)
	for fi := range proj.files {
		f := &proj.files[fi]
		present[f.relPath] = true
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
		for rawIdx, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			idx["i\x00"+f.relPath+"\x00"+owner] = append(idx["i\x00"+f.relPath+"\x00"+owner], strconv.Itoa(rawIdx)+"\x00"+rest)
		}
	}
	fileDeps := make(map[string][]string, len(proj.files))
	for fi := range proj.files {
		f := &proj.files[fi]
		for _, imp := range f.parsed.Imports {
			if tf, err := resolveSnapshotImportPath(f.relPath, imp, present); err == nil {
				fileDeps[f.relPath] = appendUniqueStrings(fileDeps[f.relPath], []string{tf})
			}
		}
	}

	expandFiles := func(seeds ...string) []string {
		seenF := make(map[string]bool, len(seeds))
		files := make([]string, 0, len(seeds))
		for _, s := range seeds {
			if s != "" && !seenF[s] {
				seenF[s] = true
				files = append(files, s)
			}
		}
		for fi := 0; fi < len(files); fi++ {
			for _, next := range fileDeps[files[fi]] {
				if !seenF[next] {
					seenF[next] = true
					files = append(files, next)
				}
			}
		}
		return files
	}

	rootsByFile := make(map[string][]string)
	for i := range proj.decls {
		d := &proj.decls[i]
		sel := d.Kind == DeclInvariant || d.Kind == DeclTemporal || (d.Kind == DeclVal && IsInvariantNamedVal(d.Name))
		if explicitProps {
			sel = matchesRequestedInvariant(d, trackedReq)
		}
		if sel {
			rootsByFile[d.File] = appendUniqueStrings(rootsByFile[d.File], []string{d.File + "\x00" + d.Module})
		}
	}
	if len(rootsByFile) == 0 {
		for i := range proj.decls {
			if d := &proj.decls[i]; d.Name == "init" || d.Name == "step" {
				rootsByFile[d.File] = appendUniqueStrings(rootsByFile[d.File], []string{d.File + "\x00" + d.Module})
			}
		}
	}
	rootFiles := make([]string, 0, len(rootsByFile))
	for rf := range rootsByFile {
		rootFiles = append(rootFiles, rf)
	}
	sort.Strings(rootFiles)

	allEnqueued := make(map[string]bool)
	resolved := make(map[string]string)
	for _, rootFile := range rootFiles {
		var queue []string
		enqueued := make(map[string]bool)
		enqueue := func(mks ...string) {
			for _, mk := range mks {
				if !enqueued[mk] {
					enqueued[mk] = true
					allEnqueued[mk] = true
					queue = append(queue, mk)
				}
			}
		}
		enqueue(rootsByFile[rootFile]...)

		for head := 0; head < len(queue); head++ {
			cur := queue[head]
			curFile, owner, _ := strings.Cut(cur, "\x00")
			if owner != "" {
				for _, mk := range idx["f\x00"+curFile] {
					if strings.HasPrefix(mk, cur+".") {
						enqueue(mk)
					}
				}
				if len(idx["i\x00"+curFile+"\x00"]) > 0 {
					enqueue(curFile + "\x00")
				}
			}
			loadedFiles := expandFiles(curFile, rootFile)
			aliases := make(map[string][]string)
			for _, entry := range idx["i\x00"+cur] {
				rawIdxStr, rest, _ := strings.Cut(entry, "\x00")
				fromPath, r1, _ := strings.Cut(rest, "\x00")
				src, r2, _ := strings.Cut(r1, "\x00")
				alias, _, _ := strings.Cut(r2, "\x00")
				if src == "" {
					continue
				}
				first, _, hasQual := strings.Cut(src, "::")
				names := []string{src}
				if hasQual {
					names = append(names, first)
				}
				var targets []string
				if fromPath != "" {
					if tf, err := resolveSnapshotImportPath(curFile, fromPath, present); err == nil {
						files := expandFiles(tf)
						for _, name := range names {
							for _, ff := range files {
								if exists[ff+"\x00"+name] {
									targets = appendUniqueStrings(targets, []string{ff + "\x00" + name})
									if ff == tf {
										break
									}
								}
							}
							if len(targets) > 0 {
								break
							}
						}
						if len(targets) == 0 {
							for _, ff := range files {
								targets = appendUniqueStrings(targets, idx["f\x00"+ff])
							}
						}
					}
				} else {
					// Prefer explicit aliases, then same-file modules, then modules in this
					// root's file-loader closure, before falling back to project-wide names.
					for _, name := range names {
						targets = appendUniqueStrings(targets, aliases[name])
						if len(targets) == 0 {
							if exists[curFile+"\x00"+name] {
								targets = append(targets, curFile+"\x00"+name)
							}
							if owner != "" && exists[cur+"."+name] {
								targets = appendUniqueStrings(targets, []string{cur + "." + name})
							}
						}
						if len(targets) == 0 {
							for _, ff := range loadedFiles {
								if exists[ff+"\x00"+name] {
									targets = appendUniqueStrings(targets, []string{ff + "\x00" + name})
								}
							}
						}
						if len(targets) == 0 {
							targets = appendUniqueStrings(targets, idx["n\x00"+name])
						}
						if len(targets) > 0 {
							break
						}
					}
					if len(targets) == 0 {
						targets = idx["f\x00"+curFile]
					}
				}
				if len(targets) > 0 {
					if fromPath != "" {
						aliases[src] = appendUniqueStrings(aliases[src], targets)
					}
					if alias != "" {
						aliases[alias] = appendUniqueStrings(aliases[alias], targets)
					}
					fmtTargets := make([]string, len(targets))
					for ti, tg := range targets {
						fmtTargets[ti] = strings.ReplaceAll(tg, "\x00", ":")
					}
					sort.Strings(fmtTargets)
					resolved[rootFile+"\x00"+curFile+"\x00"+owner+"\x00"+rawIdxStr] = strings.Join(fmtTargets, ",")
					enqueue(targets...)
				}
			}
		}
	}
	return allEnqueued, rootFiles, resolved
}

func collectClosureEntries(proj *loadedProject, closure map[string]bool, rootFiles []string, resolved map[string]string, trackedReq []string) map[string][]string {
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
		for rawIdx, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			if !closure[f.relPath+"\x00"+owner] {
				continue
			}
			_, r1, _ := strings.Cut(rest, "\x00")
			_, r2, _ := strings.Cut(r1, "\x00")
			_, stmt, _ := strings.Cut(r2, "\x00")
			rawIdxStr := strconv.Itoa(rawIdx)
			var resParts []string
			for _, rf := range rootFiles {
				if rt := resolved[rf+"\x00"+f.relPath+"\x00"+owner+"\x00"+rawIdxStr]; rt != "" {
					resParts = append(resParts, rf+"=>"+rt)
				}
			}
			if len(resParts) > 0 {
				stmt += " -> " + strings.Join(resParts, "; ")
			}
			k := f.relPath + "\x00" + owner + "\x00\x00"
			out[k] = append(out[k], stmt)
		}
	}
	return out
}

func detectModelChanges(baseProj, headProj *loadedProject, invariants []string, inductiveInv string) []ModelChange {
	trackedReq := normalizeNameList(append(append([]string(nil), invariants...), inductiveInv))
	explicitProps := len(invariants) > 0 || inductiveInv != ""

	closure, baseRoots, baseResolved := reachableModules(baseProj, trackedReq, explicitProps)
	headClosure, headRoots, headResolved := reachableModules(headProj, trackedReq, explicitProps)
	for mk := range headClosure {
		closure[mk] = true
	}

	baseEntries := collectClosureEntries(baseProj, closure, baseRoots, baseResolved, trackedReq)
	headEntries := collectClosureEntries(headProj, closure, headRoots, headResolved, trackedReq)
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
