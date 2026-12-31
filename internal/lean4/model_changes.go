package lean4

import (
	"path"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const maxModelSummaryBytes = 160

type modelDecl struct {
	file           string
	kind           string
	qualifiedName  string
	bodyNormalized string
}

func isLakefilePath(relPath string) bool {
	base := path.Base(strings.ReplaceAll(relPath, "\\", "/"))
	return base == "lakefile.lean" || base == "lakefile.toml"
}

func truncateModelSummary(raw string) string {
	s := model.SanitizeDisplayText(raw)
	if len(s) <= maxModelSummaryBytes {
		return s
	}
	const ellipsis = "..."
	return model.TruncateUTF8(s, maxModelSummaryBytes-len(ellipsis), ellipsis)
}

func collectLeanModelEntries(proj *loadedProject) map[string][]string {
	out := make(map[string][]string)
	if proj == nil {
		return out
	}
	for fi := range proj.files {
		f := &proj.files[fi]
		if isLakefilePath(f.relPath) {
			continue
		}
		for i := range f.parsed.modelDecls {
			md := &f.parsed.modelDecls[i]
			k := f.relPath + "\x00" + md.kind + "\x00" + md.qualifiedName
			out[k] = append(out[k], md.bodyNormalized)
		}
		if len(f.parsed.Imports) > 0 {
			imps := make([]string, len(f.parsed.Imports))
			for i, imp := range f.parsed.Imports {
				imps[i] = "import " + imp
			}
			sort.Strings(imps)
			k := f.relPath + "\x00import\x00" + f.relPath
			out[k] = append(out[k], strings.Join(imps, " ; "))
		}
	}
	return out
}

func detectModelChanges(baseProj, headProj *loadedProject) []ModelChange {
	baseEntries := collectLeanModelEntries(baseProj)
	headEntries := collectLeanModelEntries(headProj)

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
		bl := append([]string(nil), baseEntries[k]...)
		hl := append([]string(nil), headEntries[k]...)
		sort.Strings(bl)
		sort.Strings(hl)
		bSig := strings.Join(bl, " ; ")
		hSig := strings.Join(hl, " ; ")

		file, rest, _ := strings.Cut(k, "\x00")
		dk, qName, _ := strings.Cut(rest, "\x00")

		kind, bf, hf := "", file, file
		switch {
		case len(hl) == 0:
			kind, hf = "deleted", ""
		case len(bl) == 0:
			kind, bf = "added", ""
		case len(bl) != len(hl) || bSig != hSig:
			kind = "modified"
		}
		if kind == "" {
			continue
		}

		detail := qName + " (" + file + "): " + kind
		if dk == "import" {
			detail = file + ": import " + kind
		}
		mc := ModelChange{
			Kind:          kind,
			QualifiedName: qName,
			DeclKind:      dk,
			BaseFile:      bf,
			HeadFile:      hf,
			Detail:        detail,
		}
		if bSig != "" {
			mc.BaseDigest = receipt.SHA256Digest([]byte(bSig))
			mc.BaseSummary = truncateModelSummary(bSig)
		}
		if hSig != "" {
			mc.HeadDigest = receipt.SHA256Digest([]byte(hSig))
			mc.HeadSummary = truncateModelSummary(hSig)
		}
		changes = append(changes, mc)
	}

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
