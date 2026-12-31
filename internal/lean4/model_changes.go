package lean4

import (
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

type modelDecl struct {
	file          string
	kind          string
	qualifiedName string
	scopePrefix   string
	anonymous     bool
	bodyCanonical string
	bodyDisplay   string
}

type seqItem struct {
	key       string
	canonical string
	display   string
}

type theoremContext struct {
	file            string
	fullName        string
	isPrivate       bool
	sig             string
	enclosingNS     string
	directInDigest  string
	directInDisplay string
	seqEnd          int
	seqDigest       string
	tailDisplay     string
}

// isRootLakefilePath matches ONLY project-root lakefile.lean / lakefile.toml.
// Nested files such as Demo/lakefile.lean are ordinary importable Lean modules
// and MUST be tracked for model changes.
func isRootLakefilePath(relPath string) bool {
	norm := strings.ReplaceAll(relPath, "\\", "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = path.Clean(norm)
	return norm == "lakefile.lean" || norm == "lakefile.toml"
}

func modelDeclSeqKey(md modelDecl) string {
	if !md.anonymous {
		return md.kind + "\x00" + md.qualifiedName
	}
	return md.kind + "\x00" + md.scopePrefix + "\x00" + receipt.SHA256Digest([]byte(md.bodyCanonical))
}

func truncateModelSummary(raw string) string {
	s := model.SanitizeDisplayText(raw)
	if len(s) <= maxModelSummaryBytes {
		return s
	}
	const ellipsis = "..."
	return model.TruncateUTF8(s, maxModelSummaryBytes-len(ellipsis), ellipsis)
}

type fileModelState struct {
	namedDecls  map[string][]modelDecl // key: kind + "\x00" + qualifiedName
	anonGroups  map[string][]modelDecl // key: kind + "\x00" + scopePrefix
	importSpecs []string
	nonProofSeq []seqItem
}

func collectProjectModelState(proj *loadedProject) (map[string]*fileModelState, map[string][]theoremContext) {
	files := make(map[string]*fileModelState)
	thms := make(map[string][]theoremContext)
	if proj == nil {
		return files, thms
	}
	for fi := range proj.files {
		f := &proj.files[fi]
		if isRootLakefilePath(f.relPath) {
			continue
		}
		st := files[f.relPath]
		if st == nil {
			st = &fileModelState{
				namedDecls: make(map[string][]modelDecl),
				anonGroups: make(map[string][]modelDecl),
			}
			files[f.relPath] = st
		}
		for i := range f.parsed.modelDecls {
			md := f.parsed.modelDecls[i]
			if md.anonymous {
				gk := md.kind + "\x00" + md.scopePrefix
				st.anonGroups[gk] = append(st.anonGroups[gk], md)
			} else {
				nk := md.kind + "\x00" + md.qualifiedName
				st.namedDecls[nk] = append(st.namedDecls[nk], md)
			}
		}
		if len(f.parsed.importSpecs) > 0 {
			st.importSpecs = append(st.importSpecs, f.parsed.importSpecs...)
		} else if len(f.parsed.Imports) > 0 {
			for _, imp := range f.parsed.Imports {
				st.importSpecs = append(st.importSpecs, "import "+imp)
			}
		}
		st.nonProofSeq = append(st.nonProofSeq, f.parsed.nonProofSeq...)
		for i := range f.parsed.theoremContexts {
			tc := f.parsed.theoremContexts[i]
			thms[tc.fullName] = append(thms[tc.fullName], tc)
		}
	}
	for _, st := range files {
		if len(st.importSpecs) > 0 {
			sort.Strings(st.importSpecs)
			st.importSpecs = slices.Compact(st.importSpecs)
		}
	}
	return files, thms
}

func sortModelDecls(items []modelDecl) []modelDecl {
	out := slices.Clone(items)
	sort.Slice(out, func(i, j int) bool {
		if out[i].bodyCanonical != out[j].bodyCanonical {
			return out[i].bodyCanonical < out[j].bodyCanonical
		}
		if out[i].bodyDisplay != out[j].bodyDisplay {
			return out[i].bodyDisplay < out[j].bodyDisplay
		}
		return out[i].qualifiedName < out[j].qualifiedName
	})
	return out
}

func joinModelDecls(items []modelDecl) (canonical, display string) {
	if len(items) == 0 {
		return "", ""
	}
	sorted := sortModelDecls(items)
	canons := make([]string, len(sorted))
	disps := make([]string, len(sorted))
	for i, md := range sorted {
		canons[i] = md.bodyCanonical
		disps[i] = md.bodyDisplay
	}
	return strings.Join(canons, " ; "), strings.Join(disps, " ; ")
}

func compareAnonDeclGroup(file, kind, scopePrefix string, baseItems, headItems []modelDecl) []ModelChange {
	bSorted := sortModelDecls(baseItems)
	hSorted := sortModelDecls(headItems)
	bUsed := make([]bool, len(bSorted))
	hUsed := make([]bool, len(hSorted))

	// Match exact canonical bodies first so inserting one anonymous directive
	// (such as `open C`) does not cascade spurious diffs across unchanged siblings.
	for bi := range bSorted {
		for hi := range hSorted {
			if !hUsed[hi] && bSorted[bi].bodyCanonical == hSorted[hi].bodyCanonical {
				bUsed[bi] = true
				hUsed[hi] = true
				break
			}
		}
	}

	var remBase, remHead []modelDecl
	for bi, md := range bSorted {
		if !bUsed[bi] {
			remBase = append(remBase, md)
		}
	}
	for hi, md := range hSorted {
		if !hUsed[hi] {
			remHead = append(remHead, md)
		}
	}
	if len(remBase) == 0 && len(remHead) == 0 {
		return nil
	}

	labelFor := func(ord int) string {
		lbl := kind + "#" + strconv.Itoa(ord)
		if scopePrefix != "" {
			return scopePrefix + "." + lbl
		}
		return lbl
	}

	var out []ModelChange
	nPaired := min(len(remBase), len(remHead))
	ord := 0
	for i := range nPaired {
		ord++
		qName := labelFor(ord)
		b, h := remBase[i], remHead[i]
		detail := qName + " (" + file + "): modified"
		if b.bodyDisplay == h.bodyDisplay {
			detail += " (indentation changed)"
		}
		out = append(out, ModelChange{
			Kind:          "modified",
			QualifiedName: qName,
			DeclKind:      kind,
			BaseFile:      file,
			HeadFile:      file,
			BaseDigest:    receipt.SHA256Digest([]byte(b.bodyCanonical)),
			HeadDigest:    receipt.SHA256Digest([]byte(h.bodyCanonical)),
			BaseSummary:   truncateModelSummary(b.bodyDisplay),
			HeadSummary:   truncateModelSummary(h.bodyDisplay),
			Detail:        detail,
		})
	}
	for i := nPaired; i < len(remBase); i++ {
		ord++
		qName := labelFor(ord)
		b := remBase[i]
		out = append(out, ModelChange{
			Kind:          "deleted",
			QualifiedName: qName,
			DeclKind:      kind,
			BaseFile:      file,
			BaseDigest:    receipt.SHA256Digest([]byte(b.bodyCanonical)),
			BaseSummary:   truncateModelSummary(b.bodyDisplay),
			Detail:        qName + " (" + file + "): deleted",
		})
	}
	for i := nPaired; i < len(remHead); i++ {
		ord++
		qName := labelFor(ord)
		h := remHead[i]
		out = append(out, ModelChange{
			Kind:          "added",
			QualifiedName: qName,
			DeclKind:      kind,
			HeadFile:      file,
			HeadDigest:    receipt.SHA256Digest([]byte(h.bodyCanonical)),
			HeadSummary:   truncateModelSummary(h.bodyDisplay),
			Detail:        qName + " (" + file + "): added",
		})
	}
	return out
}

func keyMultisetCounts(items []seqItem) map[string]int {
	counts := make(map[string]int, len(items))
	for _, it := range items {
		counts[it.key]++
	}
	return counts
}

func buildSurvivingKeyPrefixDigests(items []seqItem, common map[string]int) []string {
	digests := make([]string, len(items)+1)
	for k, it := range items {
		if common[it.key] > 0 {
			digests[k+1] = receipt.SHA256Digest([]byte(digests[k] + "\x1e" + it.key))
		} else {
			digests[k+1] = digests[k]
		}
	}
	return digests
}

func survivingDigestAt(digests []string, idx int) string {
	if len(digests) == 0 {
		return ""
	}
	if idx < 0 {
		return digests[0]
	}
	if idx >= len(digests) {
		return digests[len(digests)-1]
	}
	return digests[idx]
}

func formatSeqDisplay(items []seqItem) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = it.display
	}
	return strings.Join(parts, " ; ")
}

func joinSeqCanonical(items []seqItem) string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = it.canonical
	}
	return strings.Join(parts, "\x1e")
}

func theoremContextEqual(a, b theoremContext) bool {
	return a.file == b.file &&
		a.isPrivate == b.isPrivate &&
		a.sig == b.sig &&
		a.enclosingNS == b.enclosingNS &&
		a.directInDigest == b.directInDigest &&
		a.seqDigest == b.seqDigest
}

func theoremContextDigest(tc theoremContext) string {
	return receipt.SHA256Digest([]byte(tc.file + "\x1d" + tc.enclosingNS + "\x1d" + tc.directInDigest + "\x1d" + tc.seqDigest))
}

func formatNamespaceLabel(ns string) string {
	if ns == "" {
		return "<root>"
	}
	return "namespace " + ns
}

func compareTheoremContexts(
	baseThms, headThms map[string][]theoremContext,
	baseSurvDigests, headSurvDigests map[string][]string,
	fileHadDeclChange map[string]bool,
) []ModelChange {
	var names []string
	for name := range baseThms {
		if len(headThms[name]) > 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	sortCtxs := func(in []theoremContext) []theoremContext {
		out := slices.Clone(in)
		sort.Slice(out, func(i, j int) bool {
			if out[i].file != out[j].file {
				return out[i].file < out[j].file
			}
			if out[i].isPrivate != out[j].isPrivate {
				return !out[i].isPrivate && out[j].isPrivate
			}
			if out[i].sig != out[j].sig {
				return out[i].sig < out[j].sig
			}
			if out[i].enclosingNS != out[j].enclosingNS {
				return out[i].enclosingNS < out[j].enclosingNS
			}
			if out[i].directInDigest != out[j].directInDigest {
				return out[i].directInDigest < out[j].directInDigest
			}
			return out[i].seqDigest < out[j].seqDigest
		})
		return out
	}

	var changes []ModelChange
	for _, name := range names {
		bList := sortCtxs(baseThms[name])
		hList := sortCtxs(headThms[name])
		bUsed := make([]bool, len(bList))
		hUsed := make([]bool, len(hList))

		// First match exact contexts across all fields.
		for bi, b := range bList {
			for hi, h := range hList {
				if !hUsed[hi] && theoremContextEqual(b, h) {
					bUsed[bi] = true
					hUsed[hi] = true
					break
				}
			}
		}

		// Pair remaining same-(isPrivate, sig) base theorems with head counterparts.
		for bi, b := range bList {
			if bUsed[bi] {
				continue
			}
			pairIdx := -1
			for hi, h := range hList {
				if !hUsed[hi] && h.file == b.file && h.isPrivate == b.isPrivate && h.sig == b.sig {
					pairIdx = hi
					break
				}
			}
			if pairIdx < 0 {
				for hi, h := range hList {
					if !hUsed[hi] && h.isPrivate == b.isPrivate && h.sig == b.sig {
						pairIdx = hi
						break
					}
				}
			}
			if pairIdx < 0 {
				continue
			}
			h := hList[pairIdx]
			bUsed[bi] = true
			hUsed[pairIdx] = true

			movedFile := b.file != h.file
			nsChanged := b.enclosingNS != h.enclosingNS
			inChanged := b.directInDigest != h.directInDigest
			ctxOrderChanged := !movedFile &&
				survivingDigestAt(baseSurvDigests[b.file], b.seqEnd) != survivingDigestAt(headSurvDigests[h.file], h.seqEnd)

			if !movedFile && !nsChanged && !inChanged && !ctxOrderChanged && fileHadDeclChange[b.file] {
				continue
			}

			var detail, bDisp, hDisp string
			switch {
			case inChanged:
				detail = name + " (" + h.file + "): theorem in-prefix changed"
				bDisp = b.directInDisplay
				if bDisp == "" {
					bDisp = "<none>"
				}
				hDisp = h.directInDisplay
				if hDisp == "" {
					hDisp = "<none>"
				}
			case nsChanged:
				detail = name + " (" + h.file + "): enclosing namespace changed"
				bDisp = formatNamespaceLabel(b.enclosingNS)
				hDisp = formatNamespaceLabel(h.enclosingNS)
			case movedFile:
				detail = name + " (" + b.file + " -> " + h.file + "): theorem moved across files"
				bDisp = b.tailDisplay
				hDisp = h.tailDisplay
			default:
				detail = name + " (" + h.file + "): theorem context changed"
				bDisp = b.tailDisplay
				hDisp = h.tailDisplay
			}
			if bDisp == "" {
				bDisp = "<file start>"
			}
			if hDisp == "" {
				hDisp = "<file start>"
			}

			changes = append(changes, ModelChange{
				Kind:          "modified",
				QualifiedName: name,
				DeclKind:      "theorem_context",
				BaseFile:      b.file,
				HeadFile:      h.file,
				BaseDigest:    theoremContextDigest(b),
				HeadDigest:    theoremContextDigest(h),
				BaseSummary:   truncateModelSummary(bDisp),
				HeadSummary:   truncateModelSummary(hDisp),
				Detail:        detail,
			})
		}
	}
	return changes
}

func detectModelChanges(baseProj, headProj *loadedProject) []ModelChange {
	baseFiles, baseThms := collectProjectModelState(baseProj)
	headFiles, headThms := collectProjectModelState(headProj)

	allFiles := make([]string, 0, len(baseFiles)+len(headFiles))
	for f := range baseFiles {
		allFiles = append(allFiles, f)
	}
	for f := range headFiles {
		if _, ok := baseFiles[f]; !ok {
			allFiles = append(allFiles, f)
		}
	}
	sort.Strings(allFiles)

	var changes []ModelChange
	fileHadDeclChange := make(map[string]bool, len(allFiles))
	baseSurvDigests := make(map[string][]string, len(allFiles))
	headSurvDigests := make(map[string][]string, len(allFiles))

	for _, file := range allFiles {
		bSt := baseFiles[file]
		hSt := headFiles[file]
		if bSt == nil {
			bSt = &fileModelState{}
		}
		if hSt == nil {
			hSt = &fileModelState{}
		}
		beforeCount := len(changes)

		// 1. Named model declarations.
		namedKeys := make([]string, 0, len(bSt.namedDecls)+len(hSt.namedDecls))
		for k := range bSt.namedDecls {
			namedKeys = append(namedKeys, k)
		}
		for k := range hSt.namedDecls {
			if _, ok := bSt.namedDecls[k]; !ok {
				namedKeys = append(namedKeys, k)
			}
		}
		sort.Strings(namedKeys)
		for _, k := range namedKeys {
			dk, qName, _ := strings.Cut(k, "\x00")
			bl := bSt.namedDecls[k]
			hl := hSt.namedDecls[k]
			bCanon, bDisp := joinModelDecls(bl)
			hCanon, hDisp := joinModelDecls(hl)

			kind, bf, hf := "", file, file
			switch {
			case len(hl) == 0:
				kind, hf = "deleted", ""
			case len(bl) == 0:
				kind, bf = "added", ""
			case len(bl) != len(hl) || bCanon != hCanon:
				kind = "modified"
			}
			if kind == "" {
				continue
			}
			detail := qName + " (" + file + "): " + kind
			if kind == "modified" && bDisp == hDisp {
				detail += " (indentation changed)"
			}
			mc := ModelChange{
				Kind:          kind,
				QualifiedName: qName,
				DeclKind:      dk,
				BaseFile:      bf,
				HeadFile:      hf,
				Detail:        detail,
			}
			if bCanon != "" {
				mc.BaseDigest = receipt.SHA256Digest([]byte(bCanon))
				mc.BaseSummary = truncateModelSummary(bDisp)
			}
			if hCanon != "" {
				mc.HeadDigest = receipt.SHA256Digest([]byte(hCanon))
				mc.HeadSummary = truncateModelSummary(hDisp)
			}
			changes = append(changes, mc)
		}

		// 2. Anonymous directives/instances matched by exact body first.
		anonKeys := make([]string, 0, len(bSt.anonGroups)+len(hSt.anonGroups))
		for k := range bSt.anonGroups {
			anonKeys = append(anonKeys, k)
		}
		for k := range hSt.anonGroups {
			if _, ok := bSt.anonGroups[k]; !ok {
				anonKeys = append(anonKeys, k)
			}
		}
		sort.Strings(anonKeys)
		for _, k := range anonKeys {
			dk, scopePrefix, _ := strings.Cut(k, "\x00")
			changes = append(changes, compareAnonDeclGroup(file, dk, scopePrefix, bSt.anonGroups[k], hSt.anonGroups[k])...)
		}

		// 3. Per-file header imports (including public/meta/all modifiers and module header).
		bImp := strings.Join(bSt.importSpecs, " ; ")
		hImp := strings.Join(hSt.importSpecs, " ; ")
		if bImp != hImp {
			kind, bf, hf := "modified", file, file
			switch {
			case hImp == "":
				kind, hf = "deleted", ""
			case bImp == "":
				kind, bf = "added", ""
			}
			mc := ModelChange{
				Kind:          kind,
				QualifiedName: file,
				DeclKind:      "import",
				BaseFile:      bf,
				HeadFile:      hf,
				Detail:        file + ": import " + kind,
			}
			if bImp != "" {
				mc.BaseDigest = receipt.SHA256Digest([]byte(bImp))
				mc.BaseSummary = truncateModelSummary(bImp)
			}
			if hImp != "" {
				mc.HeadDigest = receipt.SHA256Digest([]byte(hImp))
				mc.HeadSummary = truncateModelSummary(hImp)
			}
			changes = append(changes, mc)
		}

		hadDecl := len(changes) > beforeCount
		fileHadDeclChange[file] = hadDecl

		// 4. Per-file ordered non-proof model sequence (O(n) rolling digests for
		// surviving-key order check and theorem context order check).
		bCounts := keyMultisetCounts(bSt.nonProofSeq)
		hCounts := keyMultisetCounts(hSt.nonProofSeq)
		common := make(map[string]int, len(bCounts))
		for k, bc := range bCounts {
			if hc := hCounts[k]; hc > 0 {
				common[k] = min(bc, hc)
			}
		}
		bSurv := buildSurvivingKeyPrefixDigests(bSt.nonProofSeq, common)
		hSurv := buildSurvivingKeyPrefixDigests(hSt.nonProofSeq, common)
		baseSurvDigests[file] = bSurv
		headSurvDigests[file] = hSurv

		bSeqCanon := joinSeqCanonical(bSt.nonProofSeq)
		hSeqCanon := joinSeqCanonical(hSt.nonProofSeq)
		if bSeqCanon != hSeqCanon {
			orderChanged := bSurv[len(bSurv)-1] != hSurv[len(hSurv)-1]
			if !hadDecl || orderChanged {
				kind, bf, hf := "modified", file, file
				switch {
				case hSeqCanon == "":
					kind, hf = "deleted", ""
				case bSeqCanon == "":
					kind, bf = "added", ""
				}
				mc := ModelChange{
					Kind:          kind,
					QualifiedName: file,
					DeclKind:      "scope_order",
					BaseFile:      bf,
					HeadFile:      hf,
					Detail:        file + ": declaration/scope order " + kind,
				}
				if bSeqCanon != "" {
					mc.BaseDigest = receipt.SHA256Digest([]byte(bSeqCanon))
					mc.BaseSummary = truncateModelSummary(formatSeqDisplay(bSt.nonProofSeq))
				}
				if hSeqCanon != "" {
					mc.HeadDigest = receipt.SHA256Digest([]byte(hSeqCanon))
					mc.HeadSummary = truncateModelSummary(formatSeqDisplay(hSt.nonProofSeq))
				}
				changes = append(changes, mc)
			}
		}
	}

	// 5. Per-theorem ordered context, enclosing namespace, and direct `in`-prefix chain.
	changes = append(changes, compareTheoremContexts(baseThms, headThms, baseSurvDigests, headSurvDigests, fileHadDeclChange)...)

	sort.Slice(changes, func(i, j int) bool {
		a, b := &changes[i], &changes[j]
		if a.QualifiedName != b.QualifiedName {
			return a.QualifiedName < b.QualifiedName
		}
		if a.DeclKind != b.DeclKind {
			return a.DeclKind < b.DeclKind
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
