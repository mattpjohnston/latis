package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// gitMetaSnapshot captures .git/config, .git/hooks, and refs/replace so agent tampering is detected and reverted.
type gitMetaSnapshot struct {
	commonDir   string
	configBytes []byte
	configMode  fs.FileMode
	hasConfig   bool
	hooks       map[string]hookEntry
	replaceRefs map[string]string
}

type hookEntry struct {
	isSymlink  bool
	linkTarget string
	data       []byte
	mode       fs.FileMode
}

func captureGitMetaSnapshot(ctx context.Context, repoRoot string) (gitMetaSnapshot, error) {
	commonDir, err := gitCommonDir(ctx, repoRoot)
	if err != nil {
		return gitMetaSnapshot{}, err
	}
	snap := gitMetaSnapshot{
		commonDir:   commonDir,
		hooks:       map[string]hookEntry{},
		replaceRefs: map[string]string{},
	}

	cfgPath := filepath.Join(commonDir, "config")
	if info, statErr := os.Stat(cfgPath); statErr == nil && info.Mode().IsRegular() {
		if data, readErr := os.ReadFile(cfgPath); readErr == nil {
			snap.hasConfig = true
			snap.configBytes = data
			snap.configMode = info.Mode().Perm()
		}
	}

	hooksDir := filepath.Join(commonDir, "hooks")
	if entries, walkErr := readHooksTree(hooksDir); walkErr == nil {
		snap.hooks = entries
	}
	if replRefs, replErr := gitListReplaceRefs(ctx, repoRoot); replErr == nil {
		snap.replaceRefs = replRefs
	}
	return snap, nil
}

func readHooksTree(hooksDir string) (map[string]hookEntry, error) {
	out := map[string]hookEntry{}
	info, err := os.Lstat(hooksDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("hooks path %s is not a directory", hooksDir)
	}
	root, openErr := os.OpenRoot(hooksDir)
	if openErr != nil {
		return nil, openErr
	}
	defer func() { _ = root.Close() }()

	err = filepath.WalkDir(hooksDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == hooksDir {
			return nil
		}
		rel, relErr := filepath.Rel(hooksDir, p)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			return nil
		}
		fi, infoErr := root.Lstat(rel)
		if infoErr != nil {
			return infoErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			target, _ := root.Readlink(rel)
			out[relSlash] = hookEntry{isSymlink: true, linkTarget: target, mode: fi.Mode().Perm()}
			return nil
		}
		data, readErr := root.ReadFile(rel)
		if readErr != nil {
			return readErr
		}
		out[relSlash] = hookEntry{data: data, mode: fi.Mode().Perm()}
		return nil
	})
	return out, err
}

func checkGitMetaSnapshot(ctx context.Context, repoRoot string, snap gitMetaSnapshot) string {
	if snap.commonDir == "" {
		return ""
	}
	if snap.hasConfig {
		cfgPath := filepath.Join(snap.commonDir, "config")
		curBytes, err := os.ReadFile(cfgPath)
		if err != nil || !bytes.Equal(curBytes, snap.configBytes) {
			return "agent modified shared .git/config"
		}
	}
	hooksDir := filepath.Join(snap.commonDir, "hooks")
	curHooks, err := readHooksTree(hooksDir)
	if err != nil {
		return fmt.Sprintf("agent tampered with shared .git/hooks: %v", err)
	}
	var changed []string
	for rel, cur := range curHooks {
		orig, ok := snap.hooks[rel]
		if !ok || orig.isSymlink != cur.isSymlink || orig.linkTarget != cur.linkTarget || orig.mode != cur.mode || !bytes.Equal(orig.data, cur.data) {
			changed = append(changed, rel)
		}
	}
	for rel := range snap.hooks {
		if _, ok := curHooks[rel]; !ok {
			changed = append(changed, rel)
		}
	}
	if len(changed) > 0 {
		sort.Strings(changed)
		return fmt.Sprintf("agent modified shared .git/hooks (%s)", strings.Join(changed, ", "))
	}

	curReplace, replErr := gitListReplaceRefs(ctx, repoRoot)
	if replErr != nil {
		return fmt.Sprintf("inspect refs/replace: %v", replErr)
	}
	var changedReplace []string
	for ref, sha := range curReplace {
		if origSHA, ok := snap.replaceRefs[ref]; !ok || origSHA != sha {
			changedReplace = append(changedReplace, ref)
		}
	}
	for ref := range snap.replaceRefs {
		if _, ok := curReplace[ref]; !ok {
			changedReplace = append(changedReplace, ref)
		}
	}
	if len(changedReplace) > 0 {
		sort.Strings(changedReplace)
		return fmt.Sprintf("agent modified refs/replace (%s)", strings.Join(changedReplace, ", "))
	}
	return ""
}

func restoreGitMetaSnapshot(ctx context.Context, repoRoot string, snap gitMetaSnapshot) error {
	if snap.commonDir == "" {
		return nil
	}
	var errs []string
	if snap.hasConfig {
		cfgPath := filepath.Join(snap.commonDir, "config")
		curBytes, err := os.ReadFile(cfgPath)
		if err != nil || !bytes.Equal(curBytes, snap.configBytes) {
			mode := snap.configMode
			if mode == 0 {
				mode = 0o600
			}
			if writeErr := os.WriteFile(cfgPath, snap.configBytes, mode); writeErr != nil {
				errs = append(errs, fmt.Sprintf("restore .git/config: %v", writeErr))
			}
		}
	}

	hooksDir := filepath.Join(snap.commonDir, "hooks")
	curHooks, err := readHooksTree(hooksDir)
	if err == nil {
		for rel := range curHooks {
			if _, ok := snap.hooks[rel]; !ok {
				_ = os.Remove(filepath.Join(hooksDir, filepath.FromSlash(rel)))
			}
		}
	}
	for rel, orig := range snap.hooks {
		targetPath := filepath.Join(hooksDir, filepath.FromSlash(rel))
		cur, exists := curHooks[rel]
		if exists && orig.isSymlink == cur.isSymlink && orig.linkTarget == cur.linkTarget && orig.mode == cur.mode && bytes.Equal(orig.data, cur.data) {
			continue
		}
		if mkErr := os.MkdirAll(filepath.Dir(targetPath), 0o750); mkErr != nil {
			errs = append(errs, fmt.Sprintf("restore hook dir %s: %v", rel, mkErr))
			continue
		}
		_ = os.Remove(targetPath)
		if orig.isSymlink {
			if linkErr := os.Symlink(orig.linkTarget, targetPath); linkErr != nil {
				errs = append(errs, fmt.Sprintf("restore hook symlink %s: %v", rel, linkErr))
			}
			continue
		}
		mode := orig.mode
		if mode == 0 {
			mode = 0o755
		}
		if writeErr := os.WriteFile(targetPath, orig.data, mode); writeErr != nil {
			errs = append(errs, fmt.Sprintf("restore hook %s: %v", rel, writeErr))
		}
	}

	curReplace, replErr := gitListReplaceRefs(ctx, repoRoot)
	if replErr != nil {
		errs = append(errs, fmt.Sprintf("inspect refs/replace during restore: %v", replErr))
	} else {
		for ref := range curReplace {
			if _, ok := snap.replaceRefs[ref]; !ok {
				if _, delErr := runGit(ctx, repoRoot, "update-ref", "-d", ref); delErr != nil {
					errs = append(errs, fmt.Sprintf("remove %s: %v", ref, delErr))
				}
			}
		}
		for ref, origSHA := range snap.replaceRefs {
			if curReplace[ref] != origSHA {
				if _, setErr := runGit(ctx, repoRoot, "update-ref", ref, origSHA); setErr != nil {
					errs = append(errs, fmt.Sprintf("restore %s: %v", ref, setErr))
				}
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
