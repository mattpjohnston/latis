package scanner

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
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
	sshRoot := computeSSHRoot(normMain)

	allPaths, err := tree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("list verified tree for SSH Include: %w", err)
	}
	if !sort.StringsAreSorted(allPaths) {
		allPaths = slices.Clone(allPaths)
		sort.Strings(allPaths)
	}

	inStack := map[string]bool{normMain: true}
	visits := 0
	return resolveSSHFile(normMain, mainData, sshRoot, tree, allPaths, 0, inStack, &visits)
}

// ResolveSSHConfigFromTree resolves mainRel (following confined in-root symlinks)
// and expands all nested Include directives strictly within tree.
func ResolveSSHConfigFromTree(mainRel string, tree SSHFileTree) (*ResolvedSSHFile, error) {
	if tree == nil {
		return nil, fmt.Errorf("no verified tree available to resolve SSH Include directives")
	}
	normMain := strings.TrimPrefix(path.Clean(filepath.ToSlash(mainRel)), "./")
	sshRoot := computeSSHRoot(normMain)
	canonMain, mainData, err := readConfinedSSHEntry(tree, sshRoot, normMain)
	if err != nil {
		return nil, err
	}
	return ResolveSSHConfig(canonMain, mainData, tree)
}

// SSHIncludeGraph records structured include membership and per-branch errors
// while inspecting a candidate SSH config file inside an immutable tree.
type SSHIncludeGraph struct {
	CanonicalRoot string
	IncludedPaths map[string]bool
	ParentErr     error
	BranchErrors  []error
}

// InspectSSHIncludeGraph walks all Include branches reachable from mainRel inside tree
// without aborting on individual branch errors, preserving exact path membership and
// wrapped underlying errors so callers can classify I/O vs not-found vs policy errors.
func InspectSSHIncludeGraph(mainRel string, tree SSHFileTree) SSHIncludeGraph {
	if tree == nil {
		return SSHIncludeGraph{ParentErr: fmt.Errorf("no verified tree available to resolve SSH Include directives")}
	}
	normMain := strings.TrimPrefix(path.Clean(filepath.ToSlash(mainRel)), "./")
	sshRoot := computeSSHRoot(normMain)
	allPaths, err := tree.ListPaths()
	if err != nil {
		return SSHIncludeGraph{ParentErr: fmt.Errorf("list verified tree for SSH Include: %w", err)}
	}
	if !sort.StringsAreSorted(allPaths) {
		allPaths = slices.Clone(allPaths)
		sort.Strings(allPaths)
	}
	canonMain, mainData, err := readConfinedSSHEntry(tree, sshRoot, normMain)
	if err != nil {
		return SSHIncludeGraph{ParentErr: err}
	}

	graph := SSHIncludeGraph{
		CanonicalRoot: canonMain,
		IncludedPaths: map[string]bool{
			normMain:  true,
			canonMain: true,
		},
	}
	inStack := map[string]bool{canonMain: true}
	visits := 0
	inspectSSHIncludeBranches(canonMain, mainData, sshRoot, tree, allPaths, 0, inStack, &visits, &graph)
	return graph
}

func inspectSSHIncludeBranches(
	rel string,
	data []byte,
	sshRoot string,
	tree SSHFileTree,
	allPaths []string,
	depth int,
	inStack map[string]bool,
	visits *int,
	graph *SSHIncludeGraph,
) {
	if depth > maxSSHIncludeDepth {
		graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include depth limit (%d) exceeded at %s", maxSSHIncludeDepth, rel))
		return
	}
	lines := strings.Split(string(data), "\n")
	for idx, line := range lines {
		if !isSSHIncludeLine(line) {
			continue
		}
		if hasSSHControlChar(line) {
			graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include line %s:%d contains unsafe control character", rel, idx+1))
			continue
		}
		patterns, patErr := parseSSHIncludePatterns(line)
		if patErr != nil {
			graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("invalid SSH Include directive at %s:%d: %w", rel, idx+1, patErr))
			continue
		}
		if len(patterns) == 0 {
			graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("empty SSH Include directive at %s:%d", rel, idx+1))
			continue
		}
		for _, rawPat := range patterns {
			treePat, mapErr := mapSSHIncludePattern(sshRoot, rawPat)
			if mapErr != nil {
				graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: %w", rel, idx+1, mapErr))
				continue
			}
			matchedPaths, expErr := expandSSHIncludePattern(treePat, allPaths)
			if expErr != nil {
				graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: %w", rel, idx+1, expErr))
				continue
			}
			for _, matchPath := range matchedPaths {
				graph.IncludedPaths[matchPath] = true
				canonPath, childData, readErr := readConfinedSSHEntry(tree, sshRoot, matchPath)
				if readErr != nil {
					graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: Include %q (%s): %w", rel, idx+1, rawPat, matchPath, readErr))
					continue
				}
				graph.IncludedPaths[canonPath] = true
				if inStack[canonPath] {
					graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: SSH Include cycle detected involving %s", rel, idx+1, canonPath))
					continue
				}
				*visits++
				if *visits > maxSSHIncludeVisits {
					graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include expansion limit (%d files) exceeded", maxSSHIncludeVisits))
					continue
				}
				inStack[canonPath] = true
				inspectSSHIncludeBranches(canonPath, childData, sshRoot, tree, allPaths, depth+1, inStack, visits, graph)
				delete(inStack, canonPath)
			}
		}
	}
}

// computeSSHRoot maps the entry config path to its virtual /etc/ssh root inside the tree.
// If normMain lives inside a sshd_config.d/ or ssh_config.d/ drop-in directory (e.g.
// etc/ssh/sshd_config.d/00-entry.conf), sshRoot is the parent of the .d directory so
// relative Include patterns (like `Include sshd_config.d/nested/*.conf`) resolve the way
// OpenSSH resolves them relative to /etc/ssh.
func computeSSHRoot(normMain string) string {
	dir := path.Dir(normMain)
	if dir == "." || dir == "" {
		return "."
	}
	parts := strings.Split(dir, "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if strings.EqualFold(parts[i], "sshd_config.d") || strings.EqualFold(parts[i], "ssh_config.d") {
			if i == 0 {
				return "."
			}
			return strings.Join(parts[:i], "/")
		}
	}
	return dir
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
		if !isSSHIncludeLine(line) {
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
		k := 0
		for k < len(rest) && isSSHWhitespace(rest[k]) {
			k++
		}
		rest = rest[k:]
		if len(rest) == 0 {
			break
		}
		if rest[0] == '#' {
			return nil, fmt.Errorf("unquoted '#' is not permitted in Include directive")
		}
		if rest[0] == '\'' {
			return nil, fmt.Errorf("single-quoted arguments are not supported in Include directive")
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
			rest = rest[end+2:]
			if len(rest) > 0 && !isSSHWhitespace(rest[0]) {
				return nil, fmt.Errorf("unexpected trailing characters %q after quoted argument in Include directive", rest)
			}
			patterns = append(patterns, pat)
			continue
		}
		end := 0
		for end < len(rest) && !isSSHWhitespace(rest[end]) {
			switch rest[end] {
			case '#':
				return nil, fmt.Errorf("unquoted '#' is not permitted in Include directive")
			case '\'':
				return nil, fmt.Errorf("single-quoted arguments are not supported in Include directive")
			case '"':
				return nil, fmt.Errorf("mid-token double quote is not supported in Include directive")
			}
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
	// Validate glob syntax even when allPaths is empty.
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

		// Inspect every parent directory component for symlinks before reading cur so a
		// symlinked intermediate directory cannot escape sshRoot.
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
	state := &sshEvalState{}
	isServer := isSSHServerConfigPath(root.RelPath)
	var walk func(node *ResolvedSSHFile, depth int, parentInMatch, parentScopedHost bool)
	walk = func(node *ResolvedSSHFile, depth int, parentInMatch, parentScopedHost bool) {
		evalSSHDirectives(node.RelPath, node.Lines, parentInMatch, parentScopedHost, depth > 0, isServer, pol, state, &fp, assets, func(lineIdx int, inMatchBlock, inScopedHostBlock bool) {
			for _, child := range node.Includes[lineIdx] {
				walk(child, depth+1, inMatchBlock, inScopedHostBlock)
			}
		})
	}
	walk(root, 0, false, false)
	finalizeSSHPubkeyOmitted(root.RelPath, pol, state, &fp)
	return fp
}
