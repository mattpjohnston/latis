package scanner

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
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
	mu      sync.Mutex
	loaded  bool
	paths   []string
}

// NewRootSSHTree creates a directory-confined SSHFileTree rooted at rootDir.
func NewRootSSHTree(rootDir string) *RootSSHTree {
	return &RootSSHTree{rootDir: rootDir}
}

// ListPaths implements SSHFileTree.
func (r *RootSSHTree) ListPaths() ([]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.loaded {
		return r.paths, nil
	}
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
			if p != r.rootDir && skipDirs[d.Name()] {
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
	r.paths = out
	r.loaded = true
	return r.paths, nil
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
