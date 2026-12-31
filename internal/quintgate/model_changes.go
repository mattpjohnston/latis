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
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

func addUnique(dst []string, s string) []string {
	for _, v := range dst {
		if v == s {
			return dst
		}
	}
	return append(dst, s)
}

func appendUniqueStrings(dst, add []string) []string {
	for _, s := range add {
		dst = addUnique(dst, s)
	}
	return dst
}

func fileClosure(seed string, deps, cache map[string][]string) []string {
	if seed == "" {
		return nil
	}
	if cached, ok := cache[seed]; ok {
		return cached
	}
	seenF := map[string]bool{seed: true}
	files := []string{seed}
	for fi := 0; fi < len(files); fi++ {
		for _, next := range deps[files[fi]] {
			if !seenF[next] {
				seenF[next] = true
				files = append(files, next)
			}
		}
	}
	cache[seed] = files
	return files
}

func fileClosureSet(seed string, deps, cache map[string][]string, setCache map[string]map[string]bool) map[string]bool {
	if seed == "" {
		return nil
	}
	if cached, ok := setCache[seed]; ok {
		return cached
	}
	fc := fileClosure(seed, deps, cache)
	s := make(map[string]bool, len(fc))
	for _, ff := range fc {
		s[ff] = true
	}
	setCache[seed] = s
	return s
}

func pushUnique(queue []string, enqueued, allEnqueued map[string]bool, mks ...string) []string {
	for _, mk := range mks {
		if !enqueued[mk] {
			enqueued[mk] = true
			allEnqueued[mk] = true
			queue = append(queue, mk)
		}
	}
	return queue
}

func collectProjectRoots(proj *loadedProject, trackedReq []string, explicitProps bool) map[string][]string {
	roots := make(map[string][]string)
	for pass := range 2 {
		for i := range proj.decls {
			d := &proj.decls[i]
			var sel bool
			if pass == 0 {
				sel = d.Kind == DeclInvariant || d.Kind == DeclTemporal || (d.Kind == DeclVal && IsInvariantNamedVal(d.Name))
				if explicitProps {
					sel = matchesRequestedInvariant(d, trackedReq)
				}
			} else {
				sel = d.Name == "init" || d.Name == "step"
			}
			if sel {
				roots[d.File] = addUnique(roots[d.File], d.File+"\x00"+d.Module)
			}
		}
		if len(roots) > 0 {
			break
		}
	}
	return roots
}

func reachableModules(proj *loadedProject, unionRoots map[string][]string, rootFiles []string) (map[string]bool, map[string]bool, map[string]string) {
	present := make(map[string]bool, len(proj.files))
	idx := make(map[string][]string) // "f\x00file", "n\x00mod", "i\x00file\x00owner"
	exists := make(map[string]bool)
	for fi := range proj.files {
		f := &proj.files[fi]
		present[f.relPath] = true
		fp := f.relPath + "\x00"
		fk := "f\x00" + f.relPath
		mods := f.parsed.modules
		if len(mods) == 0 {
			mods = []string{""}
		}
		for _, mod := range mods {
			mk := fp + mod
			exists[mk] = true
			idx[fk] = append(idx[fk], mk)
			if mod != "" {
				nk := "n\x00" + mod
				idx[nk] = append(idx[nk], mk)
			}
		}
		for rawIdx, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			ik := "i\x00" + fp + owner
			idx[ik] = append(idx[ik], strconv.Itoa(rawIdx)+"\x00"+rest)
		}
	}
	hasAmbiguousPathless := false
	fileDeps := make(map[string][]string, len(proj.files))
	for fi := range proj.files {
		f := &proj.files[fi]
		for _, imp := range f.parsed.Imports {
			if tf, err := resolveSnapshotImportPath(f.relPath, imp, present); err == nil {
				fileDeps[f.relPath] = addUnique(fileDeps[f.relPath], tf)
			}
		}
		fp := f.relPath + "\x00"
		for _, raw := range f.parsed.rawImports {
			if hasAmbiguousPathless {
				break
			}
			owner, rest, _ := strings.Cut(raw, "\x00")
			if fromPath, r1, _ := strings.Cut(rest, "\x00"); fromPath == "" {
				src, _, _ := strings.Cut(r1, "\x00")
				if exists[fp+src] || (owner != "" && exists[fp+owner+"."+src]) {
					continue
				}
				first, _, hasQual := strings.Cut(src, "::")
				if len(idx["n\x00"+src]) > 1 || (hasQual && len(idx["n\x00"+first]) > 1) {
					hasAmbiguousPathless = true
				}
			}
		}
	}
	fileClosureCache := make(map[string][]string, len(proj.files))
	fileClosureSetCache := make(map[string]map[string]bool, len(proj.files))

	activeRoots := make(map[string]bool, len(rootFiles))
	var activeList []string
	var activeSeeds [][]string
	for _, rf := range rootFiles {
		var existing []string
		for _, mk := range unionRoots[rf] {
			if exists[mk] {
				existing = append(existing, mk)
			}
		}
		if len(existing) > 0 {
			activeRoots[rf] = true
			activeList = append(activeList, rf)
			activeSeeds = append(activeSeeds, existing)
		}
	}

	numPasses := len(activeList)
	if !hasAmbiguousPathless && numPasses > 0 {
		numPasses = 1
	}
	allEnqueued := make(map[string]bool)
	resolved := make(map[string]string)
	for pass := range numPasses {
		var rootFile string
		var queue []string
		enqueued := make(map[string]bool)
		if !hasAmbiguousPathless {
			for _, seeds := range activeSeeds {
				queue = pushUnique(queue, enqueued, allEnqueued, seeds...)
			}
		} else {
			rootFile = activeList[pass]
			queue = pushUnique(queue, enqueued, allEnqueued, activeSeeds[pass]...)
		}

		for head := 0; head < len(queue); head++ {
			cur := queue[head]
			curFile, owner, _ := strings.Cut(cur, "\x00")
			cfp := curFile + "\x00"
			if owner != "" {
				for _, mk := range idx["f\x00"+curFile] {
					if strings.HasPrefix(mk, cur+".") {
						queue = pushUnique(queue, enqueued, allEnqueued, mk)
					}
				}
				if len(idx["i\x00"+cfp]) > 0 {
					queue = pushUnique(queue, enqueued, allEnqueued, cfp)
				}
			}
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
				dirKey := "\x00" + cur + "\x00" + rawIdxStr
				var targets []string
				rootIndep := !hasAmbiguousPathless || fromPath != ""
				if fromPath != "" {
					if tf, err := resolveSnapshotImportPath(curFile, fromPath, present); err == nil {
						for _, name := range names {
							if mk := tf + "\x00" + name; exists[mk] {
								targets = []string{mk}
								break
							}
							for _, ff := range fileClosure(tf, fileDeps, fileClosureCache) {
								if mk := ff + "\x00" + name; exists[mk] {
									targets = addUnique(targets, mk)
								}
							}
							if len(targets) > 0 {
								break
							}
						}
						if len(targets) == 0 {
							for _, ff := range fileClosure(tf, fileDeps, fileClosureCache) {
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
							if mk := cfp + name; exists[mk] {
								targets = append(targets, mk)
							}
							if sub := cur + "." + name; owner != "" && exists[sub] {
								targets = addUnique(targets, sub)
							}
							if len(targets) > 0 {
								rootIndep = true
							}
						}
						if len(targets) == 0 {
							if cands := idx["n\x00"+name]; len(cands) == 1 {
								targets = cands
								rootIndep = true
							} else if len(cands) > 1 {
								curSet := fileClosureSet(curFile, fileDeps, fileClosureCache, fileClosureSetCache)
								var rootSet map[string]bool
								if rootFile != "" && rootFile != curFile {
									rootSet = fileClosureSet(rootFile, fileDeps, fileClosureCache, fileClosureSetCache)
								}
								for _, cand := range cands {
									cf, _, _ := strings.Cut(cand, "\x00")
									if curSet[cf] || rootSet[cf] {
										targets = addUnique(targets, cand)
									}
								}
								if len(targets) == 0 {
									targets = cands
								}
							}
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
					resKey := dirKey
					if !rootIndep {
						resKey = rootFile + dirKey
					}
					if _, already := resolved[resKey]; !already {
						fmtTargets := make([]string, len(targets))
						for ti, tg := range targets {
							fmtTargets[ti] = strings.ReplaceAll(tg, "\x00", ":")
						}
						sort.Strings(fmtTargets)
						resolved[resKey] = strings.Join(fmtTargets, ",")
					}
					queue = pushUnique(queue, enqueued, allEnqueued, targets...)
				}
			}
		}
	}
	return allEnqueued, activeRoots, resolved
}

func collectClosureEntries(
	proj *loadedProject,
	closure, commonClosure map[string]bool,
	sharedRootFiles, rootFiles []string,
	resolved map[string]string,
	trackedReq []string,
) map[string][]string {
	out := make(map[string][]string)
	for i := range proj.decls {
		d := &proj.decls[i]
		mk := d.File + "\x00" + d.Module
		if !closure[mk] || isTrackedSpecDecl(d, trackedReq) {
			continue
		}
		sig := d.SignatureNormalized
		if d.Pure {
			sig = "pure " + sig
		}
		k := mk + "\x00" + string(d.Kind) + "\x00" + d.Name
		out[k] = append(out[k], sig)
	}
	for fi := range proj.files {
		f := &proj.files[fi]
		for _, ex := range f.parsed.modelExtras {
			mod, r1, _ := strings.Cut(ex, "\x00")
			mk := f.relPath + "\x00" + mod
			if !closure[mk] {
				continue
			}
			kind, r2, _ := strings.Cut(r1, "\x00")
			name, sig, _ := strings.Cut(r2, "\x00")
			k := mk + "\x00" + kind + "\x00" + name
			out[k] = append(out[k], sig)
		}
		for rawIdx, raw := range f.parsed.rawImports {
			owner, rest, _ := strings.Cut(raw, "\x00")
			mk := f.relPath + "\x00" + owner
			if !closure[mk] {
				continue
			}
			fromPath, r1, _ := strings.Cut(rest, "\x00")
			_, r2, _ := strings.Cut(r1, "\x00")
			_, stmt, _ := strings.Cut(r2, "\x00")
			if commonClosure[mk] {
				dirKey := "\x00" + mk + "\x00" + strconv.Itoa(rawIdx)
				if rt := resolved[dirKey]; rt != "" {
					stmt += " -> " + rt
				} else if fromPath == "" {
					var parts []string
					firstTarget, allSame := "", true
					for _, rf := range sharedRootFiles {
						if rt := resolved[rf+dirKey]; rt != "" {
							if firstTarget == "" {
								firstTarget = rt
							} else if rt != firstTarget {
								allSame = false
							}
							parts = append(parts, rf+"=>"+rt)
						}
					}
					if len(parts) > 0 {
						if allSame {
							stmt += " -> " + firstTarget
						} else {
							stmt += " -> " + strings.Join(parts, "; ")
						}
					} else {
						for _, rf := range rootFiles {
							if rt := resolved[rf+dirKey]; rt != "" {
								parts = appendUniqueStrings(parts, strings.Split(rt, ","))
							}
						}
						if len(parts) > 0 {
							sort.Strings(parts)
							stmt += " -> " + strings.Join(parts, ",")
						}
					}
				}
			}
			k := mk + "\x00\x00"
			out[k] = append(out[k], stmt)
		}
	}
	return out
}

func detectModelChanges(baseProj, headProj *loadedProject, invariants []string, inductiveInv string) []ModelChange {
	trackedReq := normalizeNameList(append(append([]string(nil), invariants...), inductiveInv))
	explicitProps := len(invariants) > 0 || inductiveInv != ""

	unionRoots := collectProjectRoots(baseProj, trackedReq, explicitProps)
	for rf, mks := range collectProjectRoots(headProj, trackedReq, explicitProps) {
		unionRoots[rf] = appendUniqueStrings(unionRoots[rf], mks)
	}
	rootFiles := make([]string, 0, len(unionRoots))
	for rf, mks := range unionRoots {
		sort.Strings(mks)
		rootFiles = append(rootFiles, rf)
	}
	sort.Strings(rootFiles)

	closure, baseActiveRoots, baseResolved := reachableModules(baseProj, unionRoots, rootFiles)
	headClosure, headActiveRoots, headResolved := reachableModules(headProj, unionRoots, rootFiles)
	commonClosure := make(map[string]bool, len(closure))
	for mk := range headClosure {
		if closure[mk] {
			commonClosure[mk] = true
		}
		closure[mk] = true
	}
	var sharedRootFiles []string
	for _, rf := range rootFiles {
		if baseActiveRoots[rf] && headActiveRoots[rf] {
			sharedRootFiles = append(sharedRootFiles, rf)
		}
	}

	baseEntries := collectClosureEntries(baseProj, closure, commonClosure, sharedRootFiles, rootFiles, baseResolved, trackedReq)
	headEntries := collectClosureEntries(headProj, closure, commonClosure, sharedRootFiles, rootFiles, headResolved, trackedReq)
	keys := make([]string, 0, len(baseEntries)+len(headEntries))
	for k := range baseEntries {
		keys = append(keys, k)
	}
	for k := range headEntries {
		if _, ok := baseEntries[k]; !ok {
			keys = append(keys, k)
		}
	}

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
