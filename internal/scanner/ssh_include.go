package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	// OpenSSH servconf.c defines MAX_INCLUDE_DEPTH 16.
	maxSSHIncludeDepth  = 16
	maxSSHIncludeVisits = 256
	maxSSHSymlinkHops   = 16
)

// SSHFileTree provides read-only, tree-confined file and symlink access for resolving
// OpenSSH Include directives strictly inside a verified repository tree.
type SSHFileTree interface {
	// ListPaths returns slash-normalized relative paths of regular files and symlinks
	// inside the verified tree.
	ListPaths() ([]string, error)
	// ReadEntry inspects a single slash-normalized path inside the verified tree without
	// following symlinks on the final path component. If the entry is a symlink it returns
	// isSymlink=true and the raw link target. Missing, unreadable, directory, or non-regular
	// entries return a non-nil error.
	ReadEntry(rel string) (data []byte, isSymlink bool, linkTarget string, err error)
}

// MapSSHTree implements SSHFileTree over an in-memory map (used by EvaluateFiles and tests).
type MapSSHTree struct {
	Files      map[string][]byte
	Symlinks   map[string]string
	Unreadable map[string]bool
}

// NewMapSSHTree wraps an in-memory path->bytes map as an SSHFileTree.
func NewMapSSHTree(files map[string][]byte) *MapSSHTree {
	norm := make(map[string][]byte, len(files))
	for k, v := range files {
		norm[strings.TrimPrefix(filepath.ToSlash(k), "./")] = v
	}
	return &MapSSHTree{Files: norm}
}

// ListPaths implements SSHFileTree.
func (m *MapSSHTree) ListPaths() ([]string, error) {
	seen := make(map[string]bool, len(m.Files)+len(m.Symlinks)+len(m.Unreadable))
	out := make([]string, 0, len(m.Files)+len(m.Symlinks)+len(m.Unreadable))
	for k := range m.Files {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for k := range m.Symlinks {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	for k := range m.Unreadable {
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out, nil
}

// ReadEntry implements SSHFileTree.
func (m *MapSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	rel = strings.TrimPrefix(filepath.ToSlash(rel), "./")
	if m.Unreadable[rel] {
		return nil, false, "", fmt.Errorf("file %s is unreadable", rel)
	}
	if target, ok := m.Symlinks[rel]; ok {
		return nil, true, target, nil
	}
	if data, ok := m.Files[rel]; ok {
		return data, false, "", nil
	}
	return nil, false, "", fmt.Errorf("file %s does not exist in verified tree", rel)
}

// RootSSHTree implements SSHFileTree over a directory on disk confined by os.OpenRoot.
type RootSSHTree struct {
	rootDir string
}

// NewRootSSHTree creates a directory-confined SSHFileTree rooted at rootDir.
func NewRootSSHTree(rootDir string) *RootSSHTree {
	return &RootSSHTree{rootDir: rootDir}
}

// ListPaths implements SSHFileTree.
func (r *RootSSHTree) ListPaths() ([]string, error) {
	var out []string
	err := filepath.WalkDir(r.rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// Skip unreadable subtrees only if they are unrelated; ReadEntry will fail closed
			// if an Include actually targets an unreadable path.
			if p == r.rootDir {
				return walkErr
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, relErr := filepath.Rel(r.rootDir, p)
		if relErr != nil {
			return relErr
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

// ReadEntry implements SSHFileTree using os.Lstat on every path component and os.OpenRoot
// for regular file reads so symlinks and non-regular files (such as FIFOs) can never escape
// or hang verification.
func (r *RootSSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(rel), "./"))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return nil, false, "", fmt.Errorf("path %q escapes verified tree", rel)
	}

	fullPath := filepath.Join(r.rootDir, filepath.FromSlash(clean))
	info, err := os.Lstat(fullPath)
	if err != nil {
		return nil, false, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, linkErr := os.Readlink(fullPath)
		if linkErr != nil {
			return nil, false, "", linkErr
		}
		return nil, true, target, nil
	}
	if !info.Mode().IsRegular() {
		return nil, false, "", fmt.Errorf("path %s is not a regular file", clean)
	}
	root, openErr := os.OpenRoot(r.rootDir)
	if openErr != nil {
		return nil, false, "", openErr
	}
	defer func() { _ = root.Close() }()
	data, readErr := root.ReadFile(filepath.FromSlash(clean))
	if readErr != nil {
		return nil, false, "", readErr
	}
	return data, false, "", nil
}

// ResolvedSSHFile represents one node in a validated, tree-confined SSH Include graph.
type ResolvedSSHFile struct {
	RelPath  string
	Data     []byte
	Lines    []string
	Includes map[int][]*ResolvedSSHFile
}

// ResolveSSHConfig validates and expands every OpenSSH Include directive starting from
// mainRel/mainData strictly within tree.
//
// Resolution rules (matching sshd_config(5) confined to the verified tree):
//   - sshRoot = path.Dir(mainRel) represents /etc/ssh inside the verified tree.
//   - Relative Include patterns resolve against sshRoot (even inside nested includes).
//     Patterns containing '..' that climb above sshRoot fail closed.
//   - Absolute Include patterns must clean under /etc/ssh/ and map to sshRoot/<suffix>
//     inside the verified tree. Any other host path (such as /etc/crypto-policies/ or /tmp/)
//     fails closed.
//   - Globs expand in sorted lexical order over regular files/symlinks in the verified tree.
//     Missing files, unreadable files, invalid globs, and globs matching zero files fail closed.
//   - Symlinks on any path component or target are checked: any absolute symlink, escape
//     outside sshRoot/tree, dangling target, or symlink loop fails closed.
//   - Cycles fail closed; depth is bounded by OpenSSH MAX_INCLUDE_DEPTH (16) and total
//     expanded file visits by 256.
func ResolveSSHConfig(mainRel string, mainData []byte, tree SSHFileTree) (*ResolvedSSHFile, error) {
	if tree == nil {
		return nil, fmt.Errorf("no verified tree available to resolve SSH Include directives")
	}
	normMain := strings.TrimPrefix(path.Clean(filepath.ToSlash(mainRel)), "./")
	sshRoot := path.Dir(normMain)

	allPaths, err := tree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("list verified tree for SSH Include: %w", err)
	}
	sort.Strings(allPaths)

	inStack := map[string]bool{normMain: true}
	visits := 0
	return resolveSSHFile(normMain, mainData, sshRoot, tree, allPaths, 0, inStack, &visits)
}

func resolveSSHFile(
	rel string,
	data []byte,
	sshRoot string,
	tree SSHFileTree,
	allPaths []string,
	depth int,
	inStack map[string]bool,
	visits *int,
) (*ResolvedSSHFile, error) {
	if depth > maxSSHIncludeDepth {
		return nil, fmt.Errorf("SSH Include depth limit (%d) exceeded at %s", maxSSHIncludeDepth, rel)
	}
	lines := strings.Split(string(data), "\n")
	node := &ResolvedSSHFile{
		RelPath:  rel,
		Data:     data,
		Lines:    lines,
		Includes: map[int][]*ResolvedSSHFile{},
	}

	for idx, line := range lines {
		kw, _, ok := parseSSHDirective(line)
		if !ok || kw != "include" {
			continue
		}
		if hasSSHControlChar(line) {
			return nil, fmt.Errorf("SSH Include line %s:%d contains unsafe control character", rel, idx+1)
		}
		patterns, patErr := parseSSHIncludePatterns(line)
		if patErr != nil {
			return nil, fmt.Errorf("invalid SSH Include directive at %s:%d: %w", rel, idx+1, patErr)
		}
		if len(patterns) == 0 {
			return nil, fmt.Errorf("empty SSH Include directive at %s:%d", rel, idx+1)
		}
		var children []*ResolvedSSHFile
		for _, rawPat := range patterns {
			treePat, mapErr := mapSSHIncludePattern(sshRoot, rawPat)
			if mapErr != nil {
				return nil, fmt.Errorf("%s:%d: %w", rel, idx+1, mapErr)
			}
			matchedPaths, expErr := expandSSHIncludePattern(treePat, allPaths)
			if expErr != nil {
				return nil, fmt.Errorf("%s:%d: %w", rel, idx+1, expErr)
			}
			for _, matchPath := range matchedPaths {
				canonPath, childData, readErr := readConfinedSSHEntry(tree, sshRoot, matchPath)
				if readErr != nil {
					return nil, fmt.Errorf("%s:%d: Include %q (%s): %w", rel, idx+1, rawPat, matchPath, readErr)
				}
				if inStack[canonPath] {
					return nil, fmt.Errorf("%s:%d: SSH Include cycle detected involving %s", rel, idx+1, canonPath)
				}
				*visits++
				if *visits > maxSSHIncludeVisits {
					return nil, fmt.Errorf("SSH Include expansion limit (%d files) exceeded", maxSSHIncludeVisits)
				}
				inStack[canonPath] = true
				child, childErr := resolveSSHFile(canonPath, childData, sshRoot, tree, allPaths, depth+1, inStack, visits)
				delete(inStack, canonPath)
				if childErr != nil {
					return nil, childErr
				}
				children = append(children, child)
			}
		}
		node.Includes[idx] = children
	}
	return node, nil
}

// parseSSHIncludePatterns extracts all whitespace-separated (or double-quoted) pattern
// arguments from an OpenSSH Include directive line.
func parseSSHIncludePatterns(line string) ([]string, error) {
	s := strings.TrimFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	i := 0
	for i < len(s) && !isSSHWhitespace(s[i]) && s[i] != '=' {
		i++
	}
	if i == 0 || !strings.EqualFold(s[:i], "include") {
		return nil, fmt.Errorf("not an Include directive")
	}
	rest := s[i:]
	j := 0
	for j < len(rest) && isSSHWhitespace(rest[j]) {
		j++
	}
	if j < len(rest) && rest[j] == '=' {
		j++
		for j < len(rest) && isSSHWhitespace(rest[j]) {
			j++
		}
	} else if j == 0 {
		return nil, fmt.Errorf("missing Include argument")
	}
	rest = rest[j:]

	var patterns []string
	for len(rest) > 0 {
		// Trim leading whitespace between tokens.
		k := 0
		for k < len(rest) && isSSHWhitespace(rest[k]) {
			k++
		}
		rest = rest[k:]
		if len(rest) == 0 || rest[0] == '#' {
			break
		}
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end < 0 {
				return nil, fmt.Errorf("unterminated quote in Include directive")
			}
			pat := rest[1 : 1+end]
			if pat == "" {
				return nil, fmt.Errorf("empty quoted pattern in Include directive")
			}
			patterns = append(patterns, pat)
			rest = rest[end+2:]
			continue
		}
		end := 0
		for end < len(rest) && !isSSHWhitespace(rest[end]) && rest[end] != '#' {
			end++
		}
		pat := rest[:end]
		if pat != "" {
			patterns = append(patterns, pat)
		}
		rest = rest[end:]
	}
	if len(patterns) == 0 {
		return nil, fmt.Errorf("include directive has no path arguments")
	}
	return patterns, nil
}

// mapSSHIncludePattern resolves an OpenSSH Include pattern against virtual /etc/ssh
// (represented by sshRoot inside the verified tree) and rejects host escapes or '..' traversal.
func mapSSHIncludePattern(sshRoot, rawPat string) (string, error) {
	if rawPat == "" {
		return "", fmt.Errorf("empty Include pattern")
	}
	if strings.Contains(rawPat, "\\") {
		return "", fmt.Errorf("SSH Include pattern %q contains unsupported backslash", rawPat)
	}
	if strings.HasPrefix(rawPat, "/") {
		cleaned := path.Clean(rawPat)
		if !strings.HasPrefix(cleaned, "/etc/ssh/") || cleaned == "/etc/ssh/" {
			return "", fmt.Errorf("SSH Include %q points outside /etc/ssh (host-dependent include rejected)", rawPat)
		}
		suffix := strings.TrimPrefix(cleaned, "/etc/ssh/")
		return joinSSHRoot(sshRoot, suffix), nil
	}
	cleaned := path.Clean("/etc/ssh/" + rawPat)
	if !strings.HasPrefix(cleaned, "/etc/ssh/") || cleaned == "/etc/ssh/" {
		return "", fmt.Errorf("SSH Include %q escapes SSH config root via path traversal", rawPat)
	}
	suffix := strings.TrimPrefix(cleaned, "/etc/ssh/")
	return joinSSHRoot(sshRoot, suffix), nil
}

func joinSSHRoot(sshRoot, suffix string) string {
	if sshRoot == "" || sshRoot == "." {
		return path.Clean(suffix)
	}
	return path.Clean(sshRoot + "/" + suffix)
}

func isWithinSSHRoot(sshRoot, candidate string) bool {
	clean := path.Clean(candidate)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return false
	}
	if sshRoot == "" || sshRoot == "." {
		return true
	}
	prefix := path.Clean(sshRoot) + "/"
	return strings.HasPrefix(clean, prefix)
}

func expandSSHIncludePattern(treePat string, allPaths []string) ([]string, error) {
	if !strings.ContainsAny(treePat, "*?[") {
		return []string{treePat}, nil
	}
	// Validate glob syntax even if allPaths is empty.
	for _, seg := range strings.Split(treePat, "/") {
		if _, err := path.Match(seg, ""); err != nil {
			return nil, fmt.Errorf("invalid SSH Include glob %q: %w", treePat, err)
		}
	}
	var matches []string
	for _, candidate := range allPaths {
		ok, err := matchSSHPathGlob(treePat, candidate)
		if err != nil {
			return nil, fmt.Errorf("invalid SSH Include glob %q: %w", treePat, err)
		}
		if ok {
			matches = append(matches, candidate)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("SSH Include glob %q matched no files in verified tree", treePat)
	}
	sort.Strings(matches)
	return matches, nil
}

func matchSSHPathGlob(pattern, candidate string) (bool, error) {
	patSegs := strings.Split(pattern, "/")
	candSegs := strings.Split(candidate, "/")
	if len(patSegs) != len(candSegs) {
		return false, nil
	}
	for i := range patSegs {
		// POSIX glob does not match leading '.' with '*' or '?' unless pattern starts with '.'.
		if strings.HasPrefix(candSegs[i], ".") && !strings.HasPrefix(patSegs[i], ".") {
			return false, nil
		}
		ok, err := path.Match(patSegs[i], candSegs[i])
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// readConfinedSSHEntry verifies that neither targetRel nor any parent directory component is
// a symlink escaping sshRoot/tree, follows safe in-root symlinks up to maxSSHSymlinkHops,
// and returns the canonical in-tree path and regular file bytes.
func readConfinedSSHEntry(tree SSHFileTree, sshRoot, targetRel string) (string, []byte, error) {
	cur := path.Clean(strings.TrimPrefix(filepath.ToSlash(targetRel), "./"))
	for hop := 0; hop <= maxSSHSymlinkHops; hop++ {
		if !isWithinSSHRoot(sshRoot, cur) {
			return "", nil, fmt.Errorf("resolved path %q escapes SSH config root %q", cur, sshRoot)
		}

		// Inspect every parent directory component for symlinks before reading cur.
		parts := strings.Split(cur, "/")
		rewroteParent := false
		for i := 0; i < len(parts)-1; i++ {
			prefix := strings.Join(parts[:i+1], "/")
			_, isLink, linkTarget, err := tree.ReadEntry(prefix)
			if err == nil && isLink {
				nextPrefix, linkErr := resolveConfinedSymlink(sshRoot, prefix, linkTarget)
				if linkErr != nil {
					return "", nil, linkErr
				}
				rest := strings.Join(parts[i+1:], "/")
				cur = path.Clean(nextPrefix + "/" + rest)
				rewroteParent = true
				break
			}
		}
		if rewroteParent {
			continue
		}

		data, isLink, linkTarget, err := tree.ReadEntry(cur)
		if err != nil {
			return "", nil, err
		}
		if !isLink {
			return cur, data, nil
		}
		next, linkErr := resolveConfinedSymlink(sshRoot, cur, linkTarget)
		if linkErr != nil {
			return "", nil, linkErr
		}
		cur = next
	}
	return "", nil, fmt.Errorf("SSH Include symlink loop or depth exceeded at %s", targetRel)
}

func resolveConfinedSymlink(sshRoot, linkPath, linkTarget string) (string, error) {
	if linkTarget == "" {
		return "", fmt.Errorf("empty symlink target at %s", linkPath)
	}
	if strings.HasPrefix(linkTarget, "/") {
		return "", fmt.Errorf("symlink %s -> %s points to absolute host path outside verified tree", linkPath, linkTarget)
	}
	baseDir := path.Dir(linkPath)
	var joined string
	if baseDir == "." {
		joined = path.Clean(linkTarget)
	} else {
		joined = path.Clean(baseDir + "/" + linkTarget)
	}
	if !isWithinSSHRoot(sshRoot, joined) {
		return "", fmt.Errorf("symlink %s -> %s escapes verified SSH config root", linkPath, linkTarget)
	}
	return joined, nil
}

// Materialize writes the resolved SSH config graph into dir with all Include directives
// rewritten to explicit materialized regular file paths inside dir, so `sshd -T` evaluates
// the exact effective configuration without ever touching the host filesystem or /etc/ssh.
func (r *ResolvedSSHFile) Materialize(dir string) (string, error) {
	counter := 0
	var writeNode func(node *ResolvedSSHFile) (string, error)
	writeNode = func(node *ResolvedSSHFile) (string, error) {
		id := counter
		counter++
		outPath := filepath.Join(dir, fmt.Sprintf("cfg_%04d.conf", id))

		rewritten := make([]string, len(node.Lines))
		for idx, line := range node.Lines {
			children, hasInc := node.Includes[idx]
			if !hasInc {
				rewritten[idx] = line
				continue
			}
			childPaths := make([]string, 0, len(children))
			for _, ch := range children {
				cp, err := writeNode(ch)
				if err != nil {
					return "", err
				}
				childPaths = append(childPaths, fmt.Sprintf("%q", cp))
			}
			rewritten[idx] = "Include " + strings.Join(childPaths, " ")
		}

		content := strings.Join(rewritten, "\n")
		if err := os.WriteFile(outPath, []byte(content), 0o600); err != nil {
			return "", fmt.Errorf("write materialized SSH config %s: %w", node.RelPath, err)
		}
		return outPath, nil
	}
	return writeNode(r)
}

// ScanResolvedSSHConfig evaluates a fully resolved SSH config Include graph using OpenSSH's
// effective-config semantics:
//   - First-value-wins for global KexAlgorithms, HostKeyAlgorithms, and PubkeyAcceptedAlgorithms.
//   - Match scoping matches OpenSSH: an Include inside a Match block inherits Match scope,
//     while a Match block inside an included file ends at EOF of that included file.
//   - Non-compliant directives anywhere in any included file (even inside a Match block or
//     following an earlier global directive) mark HasWeakAuth / HasClassicalOnlyKEX and emit
//     findings so included non-compliant configs always fail closed.
func ScanResolvedSSHConfig(root *ResolvedSSHFile, pol policy.Policy, assets *[]model.Asset) model.FilePosture {
	fp := model.FilePosture{File: root.RelPath}
	state := &sshEffectiveState{}
	scanResolvedSSHNode(root, 0, false, pol, state, &fp, assets)

	if state.hasAnySSHDirective && !state.hasGlobalPubkeyDirective && pol.RequireSSHPubkeyPinning &&
		strings.Contains(strings.ToLower(filepath.Base(root.RelPath)), "sshd_config") {
		fp.SSH.PubkeyOmitted = true
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, root.RelPath, "ssh-pubkey-omitted"),
			RuleID:      policy.RuleSSHAuth,
			File:        root.RelPath,
			Line:        1,
			Message:     "OpenSSH sshd_config omits PubkeyAcceptedAlgorithms (user-key authentication defaults to classical algorithms)",
			Remediation: "Add explicit `PubkeyAcceptedAlgorithms` once client fleet supports composite ML-DSA or P-384 user keys.",
			Severity:    model.SeverityNote,
			Posture:     model.PostureStopgap,
			IsTest:      isTestPath(root.RelPath),
		})
	}
	return fp
}

type sshEffectiveState struct {
	hasAnySSHDirective       bool
	hasGlobalPubkeyDirective bool
	seenGlobalKex            bool
	seenGlobalHostKey        bool
	seenGlobalPubkey         bool
}

func scanResolvedSSHNode(
	node *ResolvedSSHFile,
	depth int,
	parentInMatch bool,
	pol policy.Policy,
	state *sshEffectiveState,
	fp *model.FilePosture,
	assets *[]model.Asset,
) {
	inMatchBlock := parentInMatch
	isTest := isTestPath(node.RelPath)

	for idx, line := range node.Lines {
		lineNo := idx + 1
		lineHasCtrl := hasSSHControlChar(line)
		kw, val, ok := parseSSHDirective(line)
		if !ok {
			if lineHasCtrl && strings.TrimSpace(line) != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				fp.SSH.HasControlChar = true
			}
			continue
		}
		if lineHasCtrl {
			fp.SSH.HasControlChar = true
		}
		if kw == "match" {
			inMatchBlock = true
			continue
		}
		if kw == "include" {
			for _, child := range node.Includes[idx] {
				scanResolvedSSHNode(child, depth+1, inMatchBlock, pol, state, fp, assets)
			}
			continue
		}

		exempt, exemptNote := hasInlineExemption(line)
		allowPositive := !lineHasCtrl
		isIncluded := depth > 0

		switch kw {
		case "kexalgorithms":
			state.hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !state.seenGlobalKex
			if isFirstGlobal {
				state.seenGlobalKex = true
			}
			algos := strings.Split(val, ",")
			hasMLKEM := false
			hasSntrup := false
			for _, a := range algos {
				la := strings.ToLower(strings.TrimSpace(a))
				if strings.Contains(la, "mlkem") {
					hasMLKEM = true
				} else if strings.Contains(la, "sntrup761") {
					hasSntrup = true
				}
			}

			if hasMLKEM {
				if isFirstGlobal && allowPositive {
					fp.SSH.HasMLKEMKEX = true
					if assets != nil {
						*assets = append(*assets, model.Asset{
							BomRef:           fmt.Sprintf("alg:%s:%d:ssh-kex", node.RelPath, lineNo),
							Name:             val,
							AssetType:        "algorithm",
							Primitive:        "kem",
							File:             node.RelPath,
							Line:             lineNo,
							Posture:          model.PosturePQCReady,
							NISTQuantumLevel: 3,
						})
					}
				}
				if hasSntrup && !pol.AllowSntrupFallback && (isFirstGlobal || inMatchBlock || isIncluded) {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, node.RelPath, "ssh-sntrup:"+val),
						RuleID:      policy.RuleSSHKEX,
						File:        node.RelPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("OpenSSH KexAlgorithms includes non-NIST fallback sntrup761x25519-sha512 under strict policy: %s", val),
						Remediation: "Remove `sntrup761x25519-sha512` once all peers run OpenSSH >= 9.9 (`mlkem768x25519-sha256`).",
						Severity:    model.SeverityWarning,
						Posture:     model.PostureStopgap,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			} else if isFirstGlobal || inMatchBlock || isIncluded {
				fp.SSH.HasClassicalOnlyKEX = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("alg:%s:%d:ssh-kex", node.RelPath, lineNo),
						Name:      val,
						AssetType: "algorithm",
						Primitive: "key-agree",
						File:      node.RelPath,
						Line:      lineNo,
						Posture:   model.PostureQuantumVulnerable,
					})
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, node.RelPath, "ssh-kex:"+val),
					RuleID:      policy.RuleSSHKEX,
					File:        node.RelPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenSSH KexAlgorithms uses classical-only KEX: %s", val),
					Remediation: "Set `KexAlgorithms mlkem768x25519-sha256` (OpenSSH >= 9.9; optionally keep `sntrup761x25519-sha512` only for OpenSSH 9.0-9.8 transition peers).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}

		case "hostkeyalgorithms":
			state.hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !state.seenGlobalHostKey
			if isFirstGlobal {
				state.seenGlobalHostKey = true
			}
			if !inMatchBlock && !isFirstGlobal && !isIncluded {
				continue
			}
			d := pol.EvaluateSSHHostKey(val)
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:ssh-hostkey", node.RelPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "signature",
					File:      node.RelPath,
					Line:      lineNo,
					Posture:   d.Posture,
				})
			}
			if d.Reason != "" {
				fp.SSH.HasWeakAuth = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, node.RelPath, "ssh-hostkey:"+val),
					RuleID:      policy.RuleSSHAuth,
					File:        node.RelPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenSSH HostKeyAlgorithms permits %s", d.Reason),
					Remediation: "Migrate to OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`, or use `ecdsa-sha2-nistp384` / verified 3072-bit RSA stopgap where peers lag.",
					Severity:    model.SeverityWarning,
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if isFirstGlobal && allowPositive && pol.IsCompliantPosture(d.Posture) {
				fp.SSH.HasCompliantHostKey = true
			}

		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			state.hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !state.seenGlobalPubkey
			if isFirstGlobal {
				state.seenGlobalPubkey = true
				state.hasGlobalPubkeyDirective = true
			}
			if !inMatchBlock && !isFirstGlobal && !isIncluded {
				continue
			}
			d := pol.EvaluateSSHPubkey(val)
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:ssh-pubkey", node.RelPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "signature",
					File:      node.RelPath,
					Line:      lineNo,
					Posture:   d.Posture,
				})
			}
			if d.Reason != "" {
				fp.SSH.HasWeakAuth = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, node.RelPath, "ssh-pubkey:"+val),
					RuleID:      policy.RuleSSHAuth,
					File:        node.RelPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenSSH PubkeyAcceptedAlgorithms permits %s", d.Reason),
					Remediation: "Pin `PubkeyAcceptedAlgorithms` to composite ML-DSA (OpenSSH 10.6+) or `ecdsa-sha2-nistp384` interim stopgap.",
					Severity:    model.SeverityWarning,
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if isFirstGlobal && allowPositive && pol.IsCompliantPosture(d.Posture) {
				fp.SSH.HasCompliantPubkey = true
			}
		}
	}
}
