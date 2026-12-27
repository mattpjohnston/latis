package scanner

import (
	"errors"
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

var (
	errUnmatchedSSHIncludeGlob = errors.New("SSH Include glob matched no files in verified tree")
	errSSHNotDirectory         = errors.New("SSH path component is not a directory")
	errSSHUnsafePath           = errors.New("unsafe SSH config path")
)

type sshTreeIndex struct {
	dirs     map[string]bool
	paths    map[string]bool
	children map[string][]string
}

func buildSSHTreeIndex(allPaths []string) sshTreeIndex {
	dirs := make(map[string]bool, len(allPaths))
	paths := make(map[string]bool, len(allPaths))
	childSets := make(map[string]map[string]bool, len(allPaths))
	addChild := func(parent, name string) {
		if name == "" || name == "." {
			return
		}
		set := childSets[parent]
		if set == nil {
			set = map[string]bool{}
			childSets[parent] = set
		}
		set[name] = true
	}
	for _, p := range allPaths {
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./")
		if norm == "" || norm == "." {
			continue
		}
		paths[norm] = true
		cur := norm
		for {
			d := path.Dir(cur)
			name := path.Base(cur)
			if d == "." || d == "" {
				addChild("", name)
				break
			}
			addChild(d, name)
			if dirs[d] {
				break
			}
			dirs[d] = true
			cur = d
		}
	}
	children := make(map[string][]string, len(childSets))
	for parent, set := range childSets {
		list := make([]string, 0, len(set))
		for name := range set {
			list = append(list, name)
		}
		sort.Strings(list)
		children[parent] = list
	}
	return sshTreeIndex{
		dirs:     dirs,
		paths:    paths,
		children: children,
	}
}

func hasRemainingSegment(segs []string) bool {
	for _, s := range segs {
		if s != "" && s != "." {
			return true
		}
	}
	return false
}

func isWithinOrEqualSSHRoot(sshRoot, candidate string) bool {
	cleanRoot := path.Clean(sshRoot)
	if cleanRoot == "" || cleanRoot == "." {
		if candidate == "" || candidate == "." {
			return true
		}
		return candidate != ".." && !strings.HasPrefix(candidate, "../") && !strings.HasPrefix(candidate, "/")
	}
	return candidate == cleanRoot || strings.HasPrefix(candidate, cleanRoot+"/")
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
	sshRoot := computeSSHRoot(normMain)

	allPaths, err := tree.ListPaths()
	if err != nil {
		return nil, fmt.Errorf("list verified tree for SSH Include: %w", err)
	}
	if !sort.StringsAreSorted(allPaths) {
		allPaths = slices.Clone(allPaths)
		sort.Strings(allPaths)
	}

	idx := buildSSHTreeIndex(allPaths)
	isClient := !isSSHServerConfigPath(normMain)
	return resolveSSHConfigWithRoot(normMain, mainData, sshRoot, isClient, tree, idx)
}

func resolveSSHConfigWithRoot(entryRel string, entryData []byte, sshRoot string, isClient bool, tree SSHFileTree, idx sshTreeIndex) (*ResolvedSSHFile, error) {
	inStack := map[string]bool{entryRel: true}
	visits := 0
	return resolveSSHFile(entryRel, entryData, sshRoot, isClient, tree, idx, 0, inStack, &visits)
}

// ResolveSSHConfigFromTree resolves mainRel (following confined in-root symlinks)
// and expands all nested Include directives strictly within tree while preserving
// the original logical SSH config root.
func ResolveSSHConfigFromTree(mainRel string, tree SSHFileTree) (*ResolvedSSHFile, error) {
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
	idx := buildSSHTreeIndex(allPaths)
	canonMain, mainData, _, _, err := readConfinedSSHEntry(tree, sshRoot, normMain, idx.dirs)
	if err != nil {
		return nil, err
	}
	isClient := !isSSHServerConfigPath(normMain)
	return resolveSSHConfigWithRoot(canonMain, mainData, sshRoot, isClient, tree, idx)
}

// SSHIncludeGraph records structured include membership and per-branch errors
// while inspecting a candidate SSH config file inside an immutable tree.
type SSHIncludeGraph struct {
	CanonicalRoot string
	IncludedPaths map[string]bool
	DirDeps       map[string]bool
	ParentErr     error
	BranchErrors  []error
	Indeterminate bool
	Incomplete    bool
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
	treeIdx := buildSSHTreeIndex(allPaths)
	canonMain, mainData, mainTraversed, mainDirs, err := readConfinedSSHEntry(tree, sshRoot, normMain, treeIdx.dirs)
	if err != nil {
		return SSHIncludeGraph{ParentErr: err}
	}

	graph := SSHIncludeGraph{
		CanonicalRoot: canonMain,
		IncludedPaths: map[string]bool{
			normMain:  true,
			canonMain: true,
		},
		DirDeps: map[string]bool{},
	}
	for _, p := range mainTraversed {
		graph.IncludedPaths[p] = true
	}
	for _, d := range mainDirs {
		graph.DirDeps[d] = true
	}
	inStack := map[string]bool{canonMain: true}
	visits := 0
	isClient := !isSSHServerConfigPath(normMain)
	inspectSSHIncludeBranches(canonMain, mainData, sshRoot, isClient, tree, treeIdx, 0, inStack, &visits, &graph)
	return graph
}

func inspectSSHIncludeBranches(
	rel string,
	data []byte,
	sshRoot string,
	isClient bool,
	tree SSHFileTree,
	treeIdx sshTreeIndex,
	depth int,
	inStack map[string]bool,
	visits *int,
	graph *SSHIncludeGraph,
) {
	if graph.Incomplete {
		return
	}
	if depth > maxSSHIncludeDepth {
		graph.Indeterminate = true
		graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include depth limit (%d) exceeded at %s", maxSSHIncludeDepth, rel))
		return
	}
	lines := strings.Split(string(data), "\n")
	for idx, line := range lines {
		if graph.Incomplete {
			return
		}
		if !isSSHIncludeLine(line, isClient) {
			continue
		}
		if hasSSHControlChar(line) {
			graph.Indeterminate = true
			graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include line %s:%d contains unsafe control character", rel, idx+1))
			continue
		}
		patterns, patErr := parseSSHIncludePatterns(line, isClient)
		if patErr != nil {
			graph.Indeterminate = true
			graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("invalid SSH Include directive at %s:%d: %w", rel, idx+1, patErr))
			continue
		}
		if len(patterns) == 0 {
			graph.Indeterminate = true
			graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("empty SSH Include directive at %s:%d", rel, idx+1))
			continue
		}
		for _, rawPat := range patterns {
			if graph.Incomplete {
				return
			}
			if *visits >= maxSSHIncludeVisits {
				graph.Incomplete = true
				graph.Indeterminate = true
				graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include expansion limit (%d files) exceeded", maxSSHIncludeVisits))
				return
			}
			relPat, mapErr := mapSSHIncludePattern(rawPat)
			if mapErr != nil {
				graph.Indeterminate = true
				graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: %w", rel, idx+1, mapErr))
				continue
			}
			matchedPaths, expTraversed, expDirs, expErr := expandSSHIncludePattern(tree, sshRoot, relPat, treeIdx)
			for _, p := range expTraversed {
				graph.IncludedPaths[p] = true
			}
			unmatchedExp := expErr != nil && errors.Is(expErr, errUnmatchedSSHIncludeGlob)
			for _, d := range expDirs {
				if !unmatchedExp || !treeIdx.dirs[d] {
					graph.DirDeps[d] = true
				}
			}
			if expErr != nil {
				if !unmatchedExp {
					graph.Indeterminate = true
				}
				graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: %w", rel, idx+1, expErr))
				continue
			}
			for _, matchPath := range matchedPaths {
				if *visits >= maxSSHIncludeVisits {
					if !graph.Incomplete {
						graph.Incomplete = true
						graph.Indeterminate = true
						graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("SSH Include expansion limit (%d files) exceeded", maxSSHIncludeVisits))
					}
					return
				}
				*visits++
				graph.IncludedPaths[matchPath] = true
				canonPath, childData, readTraversed, readDirs, readErr := readConfinedSSHEntry(tree, sshRoot, matchPath, treeIdx.dirs)
				for _, p := range readTraversed {
					graph.IncludedPaths[p] = true
				}
				if readErr != nil {
					if errors.Is(readErr, errSSHUnsafePath) {
						graph.Indeterminate = true
						for _, d := range readDirs {
							graph.DirDeps[d] = true
						}
					} else {
						for _, d := range readDirs {
							if !treeIdx.dirs[d] {
								graph.DirDeps[d] = true
							}
						}
					}
					graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: Include %q (%s): %w", rel, idx+1, rawPat, matchPath, readErr))
					continue
				}
				for _, d := range readDirs {
					graph.DirDeps[d] = true
				}
				graph.IncludedPaths[canonPath] = true
				if inStack[canonPath] {
					graph.BranchErrors = append(graph.BranchErrors, fmt.Errorf("%s:%d: SSH Include cycle detected involving %s", rel, idx+1, canonPath))
					continue
				}
				inStack[canonPath] = true
				inspectSSHIncludeBranches(canonPath, childData, sshRoot, isClient, tree, treeIdx, depth+1, inStack, visits, graph)
				delete(inStack, canonPath)
				if graph.Incomplete {
					return
				}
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
	isClient bool,
	tree SSHFileTree,
	treeIdx sshTreeIndex,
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
		if !isSSHIncludeLine(line, isClient) {
			continue
		}
		if hasSSHControlChar(line) {
			return nil, fmt.Errorf("SSH Include line %s:%d contains unsafe control character", rel, idx+1)
		}
		patterns, patErr := parseSSHIncludePatterns(line, isClient)
		if patErr != nil {
			return nil, fmt.Errorf("invalid SSH Include directive at %s:%d: %w", rel, idx+1, patErr)
		}
		if len(patterns) == 0 {
			return nil, fmt.Errorf("empty SSH Include directive at %s:%d", rel, idx+1)
		}
		var children []*ResolvedSSHFile
		for _, rawPat := range patterns {
			if *visits >= maxSSHIncludeVisits {
				return nil, fmt.Errorf("SSH Include expansion limit (%d files) exceeded", maxSSHIncludeVisits)
			}
			relPat, mapErr := mapSSHIncludePattern(rawPat)
			if mapErr != nil {
				return nil, fmt.Errorf("%s:%d: %w", rel, idx+1, mapErr)
			}
			matchedPaths, _, _, expErr := expandSSHIncludePattern(tree, sshRoot, relPat, treeIdx)
			if expErr != nil {
				return nil, fmt.Errorf("%s:%d: %w", rel, idx+1, expErr)
			}
			for _, matchPath := range matchedPaths {
				if *visits >= maxSSHIncludeVisits {
					return nil, fmt.Errorf("SSH Include expansion limit (%d files) exceeded", maxSSHIncludeVisits)
				}
				*visits++
				canonPath, childData, _, _, readErr := readConfinedSSHEntry(tree, sshRoot, matchPath, treeIdx.dirs)
				if readErr != nil {
					return nil, fmt.Errorf("%s:%d: Include %q (%s): %w", rel, idx+1, rawPat, matchPath, readErr)
				}
				if inStack[canonPath] {
					return nil, fmt.Errorf("%s:%d: SSH Include cycle detected involving %s", rel, idx+1, canonPath)
				}
				inStack[canonPath] = true
				child, childErr := resolveSSHFile(canonPath, childData, sshRoot, isClient, tree, treeIdx, depth+1, inStack, visits)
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
func parseSSHIncludePatterns(line string, isClient bool) ([]string, error) {
	s := strings.TrimRightFunc(line, isSSHWhitespaceRune)
	kw, rest, quoted, ok := splitSSHKeyword(s, isClient)
	if !ok || !strings.EqualFold(kw, "include") {
		return nil, fmt.Errorf("not an Include directive")
	}
	j := 0
	for j < len(rest) && isSSHWhitespace(rest[j]) {
		j++
	}
	if j < len(rest) && rest[j] == '=' {
		j++
		for j < len(rest) && isSSHWhitespace(rest[j]) {
			j++
		}
	} else if j == 0 && !quoted {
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

// mapSSHIncludePattern validates an OpenSSH Include pattern against virtual /etc/ssh
// and returns only the relative suffix pattern (keeping sshRoot literal during globbing)
// while preserving raw path components and trailing slashes.
func mapSSHIncludePattern(rawPat string) (string, error) {
	if rawPat == "" {
		return "", fmt.Errorf("empty Include pattern")
	}
	if strings.Contains(rawPat, "\\") {
		return "", fmt.Errorf("SSH Include pattern %q contains unsupported backslash", rawPat)
	}
	var suffix string
	if strings.HasPrefix(rawPat, "/") {
		var segs []string
		for _, seg := range strings.Split(rawPat, "/") {
			if seg != "" {
				segs = append(segs, seg)
			}
		}
		if len(segs) < 3 || segs[0] != "etc" || segs[1] != "ssh" {
			return "", fmt.Errorf("SSH Include %q points outside /etc/ssh (host-dependent include rejected)", rawPat)
		}
		rem := segs[2:]
		firstMeaningful := ""
		for _, s := range rem {
			if s != "." {
				firstMeaningful = s
				break
			}
		}
		if firstMeaningful == "" {
			return "", fmt.Errorf("SSH Include %q points outside /etc/ssh (host-dependent include rejected)", rawPat)
		}
		if firstMeaningful == ".." {
			return "", fmt.Errorf("SSH Include %q escapes SSH config root via path traversal", rawPat)
		}
		suffix = strings.Join(rem, "/")
		if strings.HasSuffix(rawPat, "/") {
			suffix += "/"
		}
	} else {
		firstMeaningful := ""
		for _, s := range strings.Split(rawPat, "/") {
			if s != "" && s != "." {
				firstMeaningful = s
				break
			}
		}
		if firstMeaningful == "" {
			return "", fmt.Errorf("SSH Include %q escapes SSH config root via path traversal", rawPat)
		}
		if firstMeaningful == ".." {
			return "", fmt.Errorf("SSH Include %q escapes SSH config root via path traversal", rawPat)
		}
		suffix = rawPat
	}
	return suffix, nil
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

func joinLogical(dir, seg string) string {
	if dir == "" {
		return seg
	}
	return dir + "/" + seg
}

// resolveConfinedDirSymlink resolves a symlink appearing in a non-final path position
// strictly as literal path components (never glob patterns) while checking confinement
// and sharing the caller's cumulative symlink hop count.
func resolveConfinedDirSymlink(tree SSHFileTree, sshRoot, linkPath string, idx sshTreeIndex, hops int) (string, int, []string, []string, error) {
	cur := path.Dir(linkPath)
	if cur == "." {
		cur = ""
	}
	segs := []string{path.Base(linkPath)}
	var traversed []string
	var dirs []string
	for len(segs) > 0 {
		seg := segs[0]
		segs = segs[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if cur == "" {
				return "", hops, traversed, dirs, fmt.Errorf("%w: symlink %s escapes verified tree", errSSHUnsafePath, linkPath)
			}
			parent := path.Dir(cur)
			if parent == "." {
				parent = ""
			}
			if !isWithinOrEqualSSHRoot(sshRoot, parent) {
				return "", hops, traversed, dirs, fmt.Errorf("%w: symlink %s escapes SSH config root %q", errSSHUnsafePath, linkPath, sshRoot)
			}
			cur = parent
			continue
		}
		next := joinLogical(cur, seg)
		if idx.dirs[next] {
			dirs = append(dirs, next)
			cur = next
			continue
		}
		_, isLink, linkTarget, err := tree.ReadEntry(next)
		if err != nil {
			return "", hops, traversed, dirs, fmt.Errorf("%w: %w", errSSHUnsafePath, err)
		}
		if isLink {
			traversed = append(traversed, next)
			if hops >= maxSSHSymlinkHops {
				return "", hops, traversed, dirs, fmt.Errorf("%w: SSH Include symlink loop or depth exceeded at %s", errSSHUnsafePath, linkPath)
			}
			hops++
			if linkTarget == "" {
				return "", hops, traversed, dirs, fmt.Errorf("%w: empty symlink target at %s", errSSHUnsafePath, next)
			}
			if strings.HasPrefix(linkTarget, "/") {
				return "", hops, traversed, dirs, fmt.Errorf("%w: symlink %s -> %s points to absolute host path outside verified tree", errSSHUnsafePath, next, linkTarget)
			}
			if strings.Contains(linkTarget, "\\") {
				return "", hops, traversed, dirs, fmt.Errorf("%w: symlink %s -> %s contains unsupported backslash", errSSHUnsafePath, next, linkTarget)
			}
			targetSegs := strings.Split(filepath.ToSlash(linkTarget), "/")
			segs = append(targetSegs, segs...)
			continue
		}
		if len(segs) > 0 {
			return "", hops, traversed, dirs, fmt.Errorf("%w: %s is not a directory", errSSHUnsafePath, next)
		}
		if !isWithinSSHRoot(sshRoot, next) {
			return "", hops, traversed, dirs, fmt.Errorf("%w: symlink %s escapes SSH config root %q", errSSHUnsafePath, linkPath, sshRoot)
		}
		return "", hops, traversed, dirs, fmt.Errorf("%w: %s is not a directory", errSSHNotDirectory, next)
	}
	if cur != "" && !idx.dirs[cur] {
		return "", hops, traversed, dirs, fmt.Errorf("%w: %s is not a directory", errSSHUnsafePath, cur)
	}
	if !isWithinOrEqualSSHRoot(sshRoot, cur) {
		return "", hops, traversed, dirs, fmt.Errorf("%w: symlink %s escapes SSH config root %q", errSSHUnsafePath, linkPath, sshRoot)
	}
	return cur, hops, traversed, dirs, nil
}

func expandSSHIncludePattern(tree SSHFileTree, sshRoot, relPat string, idx sshTreeIndex) ([]string, []string, []string, error) {
	rootDir := path.Clean(sshRoot)
	if rootDir == "." {
		rootDir = ""
	}
	patLabel := joinLogical(rootDir, relPat)
	if !strings.ContainsAny(relPat, "*?[") {
		return []string{patLabel}, nil, nil, nil
	}
	// Validate glob syntax on the user-supplied suffix only (never on literal sshRoot).
	for _, seg := range strings.Split(relPat, "/") {
		if _, err := path.Match(seg, ""); err != nil {
			return nil, nil, nil, fmt.Errorf("invalid SSH Include glob %q: %w", patLabel, err)
		}
	}

	// Preserve ordered logical matches without canonical deduplication so Include
	// precedence and the per-expansion visit budget match OpenSSH; leaf symlinks
	// are validated once by readConfinedSSHEntry with cumulative hop accounting.
	// Track directory and wildcard-alias deps per branch so dead sibling branches
	// do not promote unrelated existing directories into dirDeps.
	var matches []string
	var traversed []string
	var dirDeps []string
	var expandGlob func(physDir, logDir string, remSegs []string, hops int, branchDirs, branchTraversed []string, underWildcard bool) error
	expandGlob = func(physDir, logDir string, remSegs []string, hops int, branchDirs, branchTraversed []string, underWildcard bool) error {
		if len(matches) > maxSSHIncludeVisits || len(remSegs) == 0 {
			return nil
		}
		seg := remSegs[0]
		rest := remSegs[1:]
		if seg == "" || seg == "." {
			return expandGlob(physDir, logDir, rest, hops, branchDirs, branchTraversed, underWildcard)
		}
		if seg == ".." {
			if physDir == "" {
				dirDeps = append(dirDeps, branchDirs...)
				traversed = append(traversed, branchTraversed...)
				return fmt.Errorf("SSH Include glob %q escapes verified tree", patLabel)
			}
			parent := path.Dir(physDir)
			if parent == "." {
				parent = ""
			}
			if !isWithinOrEqualSSHRoot(sshRoot, parent) {
				dirDeps = append(dirDeps, branchDirs...)
				traversed = append(traversed, branchTraversed...)
				return fmt.Errorf("SSH Include glob %q escapes SSH config root %q", patLabel, sshRoot)
			}
			return expandGlob(parent, joinLogical(logDir, ".."), rest, hops, branchDirs, branchTraversed, underWildcard)
		}
		if !strings.ContainsAny(seg, "*?[") {
			physNext := joinLogical(physDir, seg)
			logNext := joinLogical(logDir, seg)
			if len(rest) == 0 {
				if idx.paths[physNext] && isWithinSSHRoot(sshRoot, physNext) {
					matches = append(matches, logNext)
					dirDeps = append(dirDeps, branchDirs...)
					traversed = append(traversed, branchTraversed...)
				}
				return nil
			}
			if idx.dirs[physNext] {
				nextDirs := append(slices.Clip(branchDirs), physNext)
				return expandGlob(physNext, logNext, rest, hops, nextDirs, branchTraversed, underWildcard)
			}
			if idx.paths[physNext] {
				targetDir, nextHops, linkTraversed, linkDirs, err := resolveConfinedDirSymlink(tree, sshRoot, physNext, idx, hops)
				if !underWildcard {
					traversed = append(traversed, linkTraversed...)
				}
				if err != nil {
					if errors.Is(err, errSSHNotDirectory) {
						return nil
					}
					dirDeps = append(dirDeps, branchDirs...)
					dirDeps = append(dirDeps, linkDirs...)
					traversed = append(traversed, branchTraversed...)
					if underWildcard {
						traversed = append(traversed, linkTraversed...)
					}
					return err
				}
				nextDirs := append(slices.Clip(branchDirs), linkDirs...)
				nextTraversed := branchTraversed
				if underWildcard {
					nextTraversed = append(slices.Clip(branchTraversed), linkTraversed...)
				}
				return expandGlob(targetDir, logNext, rest, nextHops, nextDirs, nextTraversed, underWildcard)
			}
			if !underWildcard {
				dirDeps = append(dirDeps, physNext)
			}
			return nil
		}
		var matchedChildren []string
		for _, childName := range idx.children[physDir] {
			// POSIX glob does not match leading '.' with '*' or '?' unless pattern starts with '.'.
			if strings.HasPrefix(childName, ".") && !strings.HasPrefix(seg, ".") {
				continue
			}
			ok, err := path.Match(seg, childName)
			if err != nil {
				return fmt.Errorf("invalid SSH Include glob %q: %w", patLabel, err)
			}
			if ok {
				matchedChildren = append(matchedChildren, childName)
			}
		}
		if len(rest) > 0 {
			// Visit directory prefixes in LC_ALL=C full-path order ("a-/" before "a/")
			// so early truncation at maxSSHIncludeVisits+1 keeps the lexically earliest subset.
			slices.SortFunc(matchedChildren, func(a, b string) int {
				return strings.Compare(a+"/", b+"/")
			})
		}
		for _, childName := range matchedChildren {
			if len(matches) > maxSSHIncludeVisits {
				return nil
			}
			physNext := joinLogical(physDir, childName)
			logNext := joinLogical(logDir, childName)
			if len(rest) == 0 {
				if idx.paths[physNext] && isWithinSSHRoot(sshRoot, physNext) {
					matches = append(matches, logNext)
					dirDeps = append(dirDeps, branchDirs...)
					traversed = append(traversed, branchTraversed...)
				}
				continue
			}
			if idx.dirs[physNext] {
				nextDirs := append(slices.Clip(branchDirs), physNext)
				if err := expandGlob(physNext, logNext, rest, hops, nextDirs, branchTraversed, true); err != nil {
					return err
				}
			} else if idx.paths[physNext] {
				targetDir, nextHops, linkTraversed, linkDirs, err := resolveConfinedDirSymlink(tree, sshRoot, physNext, idx, hops)
				if err != nil {
					if errors.Is(err, errSSHNotDirectory) {
						continue
					}
					dirDeps = append(dirDeps, branchDirs...)
					dirDeps = append(dirDeps, linkDirs...)
					traversed = append(traversed, branchTraversed...)
					traversed = append(traversed, linkTraversed...)
					return err
				}
				nextDirs := append(slices.Clip(branchDirs), linkDirs...)
				nextTraversed := append(slices.Clip(branchTraversed), linkTraversed...)
				if err := expandGlob(targetDir, logNext, rest, nextHops, nextDirs, nextTraversed, true); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := expandGlob(rootDir, rootDir, strings.Split(relPat, "/"), 0, nil, nil, false); err != nil {
		return nil, traversed, dirDeps, err
	}
	if len(matches) == 0 {
		return nil, traversed, dirDeps, fmt.Errorf("%w: %q", errUnmatchedSSHIncludeGlob, patLabel)
	}
	sort.Strings(matches)
	return matches, traversed, dirDeps, nil
}

// readConfinedSSHEntry resolves targetRel left-to-right against the immutable tree,
// checking directory existence and following safe in-root symlinks before applying ".."
// segments so nonexistent prefixes or symlinked directories never resolve lexically.
func readConfinedSSHEntry(tree SSHFileTree, sshRoot, targetRel string, dirSet map[string]bool) (string, []byte, []string, []string, error) {
	slash := filepath.ToSlash(targetRel)
	if slash == "" {
		return "", nil, nil, nil, fmt.Errorf("%w: empty SSH config path", errSSHUnsafePath)
	}
	if strings.HasPrefix(slash, "/") {
		return "", nil, nil, nil, fmt.Errorf("%w: absolute SSH config path %q is outside verified tree", errSSHUnsafePath, targetRel)
	}
	if strings.Contains(slash, "\\") {
		return "", nil, nil, nil, fmt.Errorf("%w: SSH config path %q contains unsupported backslash", errSSHUnsafePath, targetRel)
	}

	cur := ""
	segs := strings.Split(slash, "/")
	hops := 0
	var traversed []string
	var dirs []string
	for len(segs) > 0 {
		seg := segs[0]
		segs = segs[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if cur == "" {
				return "", nil, traversed, dirs, fmt.Errorf("%w: resolved path for %q escapes verified tree", errSSHUnsafePath, targetRel)
			}
			parent := path.Dir(cur)
			if parent == "." {
				parent = ""
			}
			if !isWithinOrEqualSSHRoot(sshRoot, parent) {
				return "", nil, traversed, dirs, fmt.Errorf("%w: resolved path %q escapes SSH config root %q", errSSHUnsafePath, parent, sshRoot)
			}
			cur = parent
			continue
		}

		next := joinLogical(cur, seg)
		if dirSet[next] {
			if !hasRemainingSegment(segs) {
				return "", nil, traversed, dirs, fmt.Errorf("%w: %s is a directory, not a regular SSH config file", errSSHUnsafePath, next)
			}
			dirs = append(dirs, next)
			cur = next
			continue
		}

		data, isLink, linkTarget, err := tree.ReadEntry(next)
		if err != nil {
			if hops > 0 {
				return "", nil, traversed, dirs, fmt.Errorf("%w: %w", errSSHUnsafePath, err)
			}
			if len(segs) > 0 {
				dirs = append(dirs, next)
			}
			return "", nil, traversed, dirs, err
		}
		if isLink {
			traversed = append(traversed, next)
			if hops >= maxSSHSymlinkHops {
				return "", nil, traversed, dirs, fmt.Errorf("%w: SSH Include symlink loop or depth exceeded at %s", errSSHUnsafePath, targetRel)
			}
			hops++
			if linkTarget == "" {
				return "", nil, traversed, dirs, fmt.Errorf("%w: empty symlink target at %s", errSSHUnsafePath, next)
			}
			if strings.HasPrefix(linkTarget, "/") {
				return "", nil, traversed, dirs, fmt.Errorf("%w: symlink %s -> %s points to absolute host path outside verified tree", errSSHUnsafePath, next, linkTarget)
			}
			if strings.Contains(linkTarget, "\\") {
				return "", nil, traversed, dirs, fmt.Errorf("%w: symlink %s -> %s contains unsupported backslash", errSSHUnsafePath, next, linkTarget)
			}
			targetSegs := strings.Split(filepath.ToSlash(linkTarget), "/")
			segs = append(targetSegs, segs...)
			continue
		}
		if len(segs) > 0 {
			return "", nil, traversed, dirs, fmt.Errorf("%w: %s is not a directory", errSSHUnsafePath, next)
		}
		if !isWithinSSHRoot(sshRoot, next) {
			return "", nil, traversed, dirs, fmt.Errorf("%w: resolved path %q escapes SSH config root %q", errSSHUnsafePath, next, sshRoot)
		}
		return next, data, traversed, dirs, nil
	}
	return "", nil, traversed, dirs, fmt.Errorf("%w: %q resolved to a directory, not a regular SSH config file", errSSHUnsafePath, targetRel)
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
