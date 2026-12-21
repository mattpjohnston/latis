// Package gitutil provides hook-free, replace-object-free git plumbing helpers shared across Latis packages.
package gitutil

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// ErrTreeIO indicates a git plumbing I/O failure while reading or listing an immutable tree.
var ErrTreeIO = errors.New("git tree I/O error")

// ErrNotFound indicates a requested path does not exist in the bound immutable git tree.
var ErrNotFound = errors.New("path not found in git tree")

// Command builds an exec.Cmd for git rooted at dir with repository hooks and replace objects disabled.
func Command(ctx context.Context, dir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+5)
	fullArgs = append(fullArgs, "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", dir)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

// ShowFile reads raw blob bytes at ref:relPath from repoRoot via git show.
func ShowFile(ctx context.Context, repoRoot, ref, relPath string) ([]byte, bool) {
	cmd := Command(ctx, repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

// ShortSHA truncates a git SHA to at most 12 characters.
func ShortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// SSHTree implements scanner.SSHFileTree over an immutable git tree or commit reference
// without reading the mutable working tree or host filesystem.
type SSHTree struct {
	ctx      context.Context
	repoRoot string
	treeRef  string
	loaded   bool
	modes    map[string]string
	paths    []string
}

// NewSSHTree creates a read-only SSHTree bound to treeRef inside repoRoot.
func NewSSHTree(ctx context.Context, repoRoot, treeRef string) *SSHTree {
	return &SSHTree{
		ctx:      ctx,
		repoRoot: repoRoot,
		treeRef:  treeRef,
	}
}

func (g *SSHTree) load() error {
	if g.loaded {
		return nil
	}
	cmd := Command(g.ctx, g.repoRoot, "ls-tree", "-r", "-z", g.treeRef)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("%w: git ls-tree %s: %w", ErrTreeIO, ShortSHA(g.treeRef), err)
	}
	g.modes = map[string]string{}
	g.paths = nil
	for _, entry := range bytes.Split(out, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		tabIdx := bytes.IndexByte(entry, '\t')
		if tabIdx <= 0 || tabIdx+1 >= len(entry) {
			continue
		}
		meta := strings.Fields(string(entry[:tabIdx]))
		if len(meta) < 2 || meta[1] != "blob" {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(string(entry[tabIdx+1:])), "./")
		if rel == "" {
			continue
		}
		g.modes[rel] = meta[0]
		g.paths = append(g.paths, rel)
	}
	slices.Sort(g.paths)
	g.loaded = true
	return nil
}

// ListPaths returns sorted slash-normalized relative paths of blobs and symlinks in the tree.
func (g *SSHTree) ListPaths() ([]string, error) {
	if err := g.load(); err != nil {
		return nil, err
	}
	return g.paths, nil
}

// ReadEntry inspects rel inside the bound git tree, preserving raw symlink target bytes for mode 120000.
func (g *SSHTree) ReadEntry(rel string) ([]byte, bool, string, error) {
	if err := g.load(); err != nil {
		return nil, false, "", err
	}
	norm := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	mode, ok := g.modes[norm]
	if !ok {
		return nil, false, "", fmt.Errorf("%w: %s in git ref %s", ErrNotFound, norm, ShortSHA(g.treeRef))
	}
	data, showOK := ShowFile(g.ctx, g.repoRoot, g.treeRef, norm)
	if !showOK {
		return nil, false, "", fmt.Errorf("%w: unable to read %s from git ref %s", ErrTreeIO, norm, ShortSHA(g.treeRef))
	}
	if mode == "120000" {
		return nil, true, string(data), nil
	}
	if mode != "100644" && mode != "100755" {
		return nil, false, "", fmt.Errorf("unsupported git mode %s for %s", mode, norm)
	}
	return data, false, "", nil
}
