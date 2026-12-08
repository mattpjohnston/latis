package migrate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/plan"
)

type gitFileChange struct {
	Status string // A, M, D, T, etc.
	Path   string
}

func gitCommand(ctx context.Context, repoRoot string, args ...string) *exec.Cmd {
	// Always disable repository git hooks and replace objects for Latis's own git commands so an
	// agent-planted hook or refs/replace entry can never execute or spoof verified blobs.
	fullArgs := make([]string, 0, len(args)+5)
	fullArgs = append(fullArgs, "--no-replace-objects", "-c", "core.hooksPath=/dev/null", "-C", repoRoot)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Env = append(os.Environ(), "GIT_NO_REPLACE_OBJECTS=1")
	return cmd
}

func runGit(ctx context.Context, repoRoot string, args ...string) (string, error) {
	cmd := gitCommand(ctx, repoRoot, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func gitStatusPorcelain(ctx context.Context, repoRoot string) (string, error) {
	return runGit(ctx, repoRoot, "status", "--porcelain")
}

func gitStatusTrackedPorcelain(ctx context.Context, repoRoot string) (string, error) {
	return runGit(ctx, repoRoot, "status", "--porcelain", "--untracked-files=no")
}

// gitListUntrackedFiles returns slash-normalized paths of non-ignored untracked files
// in repoRoot using NUL-delimited plumbing output.
func gitListUntrackedFiles(ctx context.Context, repoRoot string) (map[string]bool, error) {
	cmd := gitCommand(ctx, repoRoot, "ls-files", "--others", "--exclude-standard", "-z")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git ls-files --others: %w", err)
	}
	files := map[string]bool{}
	for _, raw := range bytes.Split(out, []byte{0}) {
		rel := strings.TrimPrefix(filepath.ToSlash(string(raw)), "./")
		if rel != "" {
			files[rel] = true
		}
	}
	return files, nil
}

func diffNewUntracked(current, initial map[string]bool) []string {
	var added []string
	for rel := range current {
		if !initial[rel] {
			added = append(added, rel)
		}
	}
	sort.Strings(added)
	return added
}

func gitVerifyRepoClean(ctx context.Context, repoRoot string) error {
	if _, err := runGit(ctx, repoRoot, "rev-parse", "--is-inside-work-tree"); err != nil {
		return fmt.Errorf("repository %s is not a git work tree: %w", repoRoot, err)
	}
	status, err := gitStatusTrackedPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("git working tree in %s is dirty; commit or stash tracked changes before running latis migrate", repoRoot)
	}
	return nil
}

// gitListLocalBranches returns a map of short branch name -> commit SHA for all refs/heads/*.
func gitListLocalBranches(ctx context.Context, repoRoot string) (map[string]string, error) {
	cmd := gitCommand(ctx, repoRoot, "for-each-ref", "--format=%(refname:short)%00%(objectname)%00", "refs/heads")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref refs/heads: %w", err)
	}
	refs := map[string]string{}
	parts := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		name := strings.TrimSpace(string(parts[i]))
		sha := strings.TrimSpace(string(parts[i+1]))
		if name != "" && sha != "" {
			refs[name] = sha
		}
	}
	return refs, nil
}

// gitListReplaceRefs returns a map of full ref name -> object SHA for all refs/replace/*.
func gitListReplaceRefs(ctx context.Context, repoRoot string) (map[string]string, error) {
	cmd := gitCommand(ctx, repoRoot, "for-each-ref", "--format=%(refname)%00%(objectname)%00", "refs/replace")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git for-each-ref refs/replace: %w", err)
	}
	refs := map[string]string{}
	parts := bytes.Split(out, []byte{0})
	for i := 0; i+1 < len(parts); i += 2 {
		name := strings.TrimSpace(string(parts[i]))
		sha := strings.TrimSpace(string(parts[i+1]))
		if name != "" && sha != "" {
			refs[name] = sha
		}
	}
	return refs, nil
}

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

func gitCommonDir(ctx context.Context, repoRoot string) (string, error) {
	raw, err := runGit(ctx, repoRoot, "rev-parse", "--git-common-dir")
	if err != nil {
		return "", err
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	return filepath.Clean(filepath.Join(repoRoot, raw)), nil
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

// primaryHeadState captures whether the primary checkout HEAD is symbolic or detached
// along with its resolved commit SHA.
type primaryHeadState struct {
	symbolicBranch string // local branch name when symbolic; "" when detached
	commitSHA      string
}

func (p primaryHeadState) describe() string {
	short := p.commitSHA
	if len(short) > 12 {
		short = short[:12]
	}
	if p.symbolicBranch != "" {
		if short == "" {
			return fmt.Sprintf("unborn branch %s", p.symbolicBranch)
		}
		return fmt.Sprintf("branch %s (%s)", p.symbolicBranch, short)
	}
	if short == "" {
		return "detached HEAD (unknown)"
	}
	return fmt.Sprintf("detached HEAD (%s)", short)
}

func gitCapturePrimaryHead(ctx context.Context, repoRoot string) primaryHeadState {
	branch, isSym := gitCurrentBranch(ctx, repoRoot)
	sha, _ := gitRevParse(ctx, repoRoot, "HEAD")
	if !isSym {
		branch = ""
	}
	return primaryHeadState{
		symbolicBranch: branch,
		commitSHA:      sha,
	}
}

func gitRestorePrimaryHead(ctx context.Context, repoRoot string, want primaryHeadState) error {
	cur := gitCapturePrimaryHead(ctx, repoRoot)
	if cur.symbolicBranch == want.symbolicBranch && cur.commitSHA == want.commitSHA {
		return nil
	}
	// Fail closed if primary working tree has dirty tracked uncommitted changes so we never
	// discard user work, while allowing untracked files (pre-existing user files or agent drops)
	// not to deadlock restoring HEAD back to the saved branch/commit.
	status, err := gitStatusTrackedPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	if status != "" {
		return fmt.Errorf("primary checkout has uncommitted changes; refusing to switch HEAD from %s to %s", cur.describe(), want.describe())
	}
	if want.symbolicBranch != "" {
		_, err = runGit(ctx, repoRoot, "checkout", "-q", want.symbolicBranch)
		return err
	}
	if want.commitSHA != "" {
		_, err = runGit(ctx, repoRoot, "checkout", "--detach", "-q", want.commitSHA)
		return err
	}
	return nil
}

// gitRestorePrimaryTrackedEdits preserves any tracked primary working-tree or index
// modifications under refs/latis/preserved/primary-dirty-<short> and restores tracked
// files back to HEAD without deleting untracked user files. If preservation fails, it
// refuses to discard the working-tree edits.
func gitRestorePrimaryTrackedEdits(ctx context.Context, repoRoot string, want primaryHeadState) string {
	cur := gitCapturePrimaryHead(ctx, repoRoot)
	if cur.symbolicBranch != want.symbolicBranch || cur.commitSHA != want.commitSHA || cur.commitSHA == "" {
		return ""
	}
	_, wtErr := runGit(ctx, repoRoot, "diff-index", "--quiet", "HEAD")
	_, idxErr := runGit(ctx, repoRoot, "diff-index", "--cached", "--quiet", "HEAD")
	if wtErr == nil && idxErr == nil {
		return ""
	}
	stashArgs := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		stashArgs = append(stashArgs, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		stashArgs = append(stashArgs, "-c", "user.email=latis@local")
	}
	stashArgs = append(stashArgs, "stash", "create", "latis-preserved-primary-dirty")
	stashSHA, stashErr := runGit(ctx, repoRoot, stashArgs...)
	if stashErr != nil || stashSHA == "" {
		return fmt.Sprintf("refused to restore tracked primary files because dirty edits could not be preserved: %v", stashErr)
	}
	preservedRef := "refs/latis/preserved/primary-dirty-" + shortSHA(stashSHA)
	if _, refErr := runGit(ctx, repoRoot, "update-ref", preservedRef, stashSHA); refErr != nil {
		return fmt.Sprintf("refused to restore tracked primary files because preservation ref %s could not be written: %v", preservedRef, refErr)
	}
	if _, resetErr := runGit(ctx, repoRoot, "reset", "-q", "HEAD"); resetErr != nil {
		return fmt.Sprintf("restore tracked primary index (dirty diff preserved at %s): %v", preservedRef, resetErr)
	}
	if _, coErr := runGit(ctx, repoRoot, "checkout", "--", "."); coErr != nil {
		return fmt.Sprintf("restore tracked primary files (dirty diff preserved at %s): %v", preservedRef, coErr)
	}
	return fmt.Sprintf("restored tracked primary files (dirty diff preserved at %s)", preservedRef)
}

// gitPreserveAndCleanPrimaryUntracked snapshots any untracked files created in the primary
// checkout during the run (excluding paths present in initialUntracked before the run) into
// a plumbing commit at refs/latis/preserved/primary-untracked-<short>, then removes only those
// preserved files from disk via a root-confined os.Root. Pre-existing user untracked files are
// never modified or deleted. Untracked directories (such as nested git repositories) and
// non-regular entries are reported as warnings without aborting quarantine of other regular
// files or symlinks. If git preservation fails, nothing is deleted.
func gitPreserveAndCleanPrimaryUntracked(ctx context.Context, repoRoot string, want primaryHeadState, initialUntracked map[string]bool) string {
	cur := gitCapturePrimaryHead(ctx, repoRoot)
	parentSHA := want.commitSHA
	if parentSHA == "" {
		parentSHA = cur.commitSHA
	}

	curUntracked, err := gitListUntrackedFiles(ctx, repoRoot)
	if err != nil {
		return fmt.Sprintf("inspect primary untracked files: %v", err)
	}
	newPaths := diffNewUntracked(curUntracked, initialUntracked)
	if len(newPaths) == 0 {
		return ""
	}

	root, openErr := os.OpenRoot(repoRoot)
	if openErr != nil {
		return fmt.Sprintf("refused to clean untracked primary files (%s): open root: %v", strings.Join(newPaths, ", "), openErr)
	}
	defer func() { _ = root.Close() }()

	tmpIdxDir, tmpErr := os.MkdirTemp("", "latis-untracked-idx-*")
	if tmpErr != nil {
		return fmt.Sprintf("refused to clean untracked primary files (%s): create temp index dir: %v", strings.Join(newPaths, ", "), tmpErr)
	}
	defer func() { _ = os.RemoveAll(tmpIdxDir) }()
	tmpIdxPath := filepath.Join(tmpIdxDir, "index")

	var preservedPaths []string
	var skippedWarnings []string

	for _, rel := range newPaths {
		cleanRel := strings.TrimSuffix(rel, "/")
		nativeRel := filepath.FromSlash(cleanRel)
		fi, lstatErr := root.Lstat(nativeRel)
		if lstatErr != nil {
			skippedWarnings = append(skippedWarnings, fmt.Sprintf("skipped untracked path %s (stat: %v)", rel, lstatErr))
			continue
		}
		var mode string
		var blobData []byte
		switch {
		case fi.Mode()&os.ModeSymlink != 0:
			target, linkErr := root.Readlink(nativeRel)
			if linkErr != nil {
				skippedWarnings = append(skippedWarnings, fmt.Sprintf("skipped untracked symlink %s (readlink: %v)", rel, linkErr))
				continue
			}
			mode = "120000"
			blobData = []byte(target)
		case fi.Mode().IsRegular():
			data, readErr := root.ReadFile(nativeRel)
			if readErr != nil {
				skippedWarnings = append(skippedWarnings, fmt.Sprintf("skipped untracked file %s (read: %v)", rel, readErr))
				continue
			}
			mode = "100644"
			if fi.Mode()&0o111 != 0 {
				mode = "100755"
			}
			blobData = data
		case fi.IsDir():
			skippedWarnings = append(skippedWarnings, fmt.Sprintf("skipped untracked directory %s (manual cleanup required)", rel))
			continue
		default:
			skippedWarnings = append(skippedWarnings, fmt.Sprintf("skipped non-regular untracked path %s (%s)", rel, fi.Mode().Type()))
			continue
		}

		blobSHA, hashErr := gitHashObjectBytes(ctx, repoRoot, blobData)
		if hashErr != nil {
			return fmt.Sprintf("refused to clean untracked primary files: hash %s: %v", cleanRel, hashErr)
		}
		updCmd := gitCommand(ctx, repoRoot, "update-index", "--add", "--cacheinfo", mode, blobSHA, cleanRel)
		updCmd.Env = append(updCmd.Env, "GIT_INDEX_FILE="+tmpIdxPath)
		if out, updErr := updCmd.CombinedOutput(); updErr != nil {
			return fmt.Sprintf("refused to clean untracked primary files: index %s: %v (%s)", cleanRel, updErr, strings.TrimSpace(string(out)))
		}
		preservedPaths = append(preservedPaths, cleanRel)
	}

	if len(preservedPaths) == 0 {
		return strings.Join(skippedWarnings, "; ")
	}

	writeTreeCmd := gitCommand(ctx, repoRoot, "write-tree")
	writeTreeCmd.Env = append(writeTreeCmd.Env, "GIT_INDEX_FILE="+tmpIdxPath)
	treeOut, treeErr := writeTreeCmd.CombinedOutput()
	if treeErr != nil {
		return fmt.Sprintf("refused to clean untracked primary files: write-tree: %v (%s)", treeErr, strings.TrimSpace(string(treeOut)))
	}
	treeSHA := strings.TrimSpace(string(treeOut))

	commitArgs := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		commitArgs = append(commitArgs, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		commitArgs = append(commitArgs, "-c", "user.email=latis@local")
	}
	commitArgs = append(commitArgs, "commit-tree", treeSHA)
	if parentSHA != "" {
		commitArgs = append(commitArgs, "-p", parentSHA)
	}
	commitArgs = append(commitArgs, "-m", "latis-preserved-primary-untracked")
	commitSHA, commitErr := runGit(ctx, repoRoot, commitArgs...)
	if commitErr != nil || commitSHA == "" {
		return fmt.Sprintf("refused to clean untracked primary files: commit-tree: %v", commitErr)
	}

	preservedRef := "refs/latis/preserved/primary-untracked-" + shortSHA(commitSHA)
	if _, refErr := runGit(ctx, repoRoot, "update-ref", preservedRef, commitSHA); refErr != nil {
		return fmt.Sprintf("refused to clean untracked primary files: update-ref %s: %v", preservedRef, refErr)
	}
	if gotSHA, revErr := gitRevParse(ctx, repoRoot, preservedRef); revErr != nil || gotSHA != commitSHA {
		return fmt.Sprintf("refused to clean untracked primary files: verify %s failed", preservedRef)
	}

	var removeErrs []string
	for _, rel := range preservedPaths {
		if initialUntracked[rel] {
			continue
		}
		nativeRel := filepath.FromSlash(rel)
		if remErr := root.Remove(nativeRel); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			removeErrs = append(removeErrs, fmt.Sprintf("%s: %v", rel, remErr))
			continue
		}
		// Prune empty parent directories strictly inside repoRoot.
		for dir := filepath.Dir(nativeRel); dir != "." && dir != "" && dir != string(filepath.Separator); dir = filepath.Dir(dir) {
			slashDir := filepath.ToSlash(dir)
			if slashDir == ".git" || strings.HasPrefix(slashDir, ".git/") {
				break
			}
			if err := root.Remove(dir); err != nil {
				break
			}
		}
	}

	var notes []string
	if len(removeErrs) > 0 {
		notes = append(notes, fmt.Sprintf("preserved untracked primary files at %s but failed to remove: %s", preservedRef, strings.Join(removeErrs, "; ")))
	} else {
		notes = append(notes, fmt.Sprintf("quarantined %d untracked primary file(s) at %s (%s)", len(preservedPaths), preservedRef, strings.Join(preservedPaths, ", ")))
	}
	notes = append(notes, skippedWarnings...)
	return strings.Join(notes, "; ")
}

func gitHashObjectBytes(ctx context.Context, repoRoot string, data []byte) (string, error) {
	cmd := gitCommand(ctx, repoRoot, "hash-object", "-w", "--stdin")
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git hash-object: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func gitHasRemote(ctx context.Context, repoRoot, remote string) bool {
	_, err := runGit(ctx, repoRoot, "remote", "get-url", remote)
	return err == nil
}

func gitLSRemoteBranch(ctx context.Context, repoRoot, remote, branch string) (string, bool) {
	ref := "refs/heads/" + branch
	out, err := runGit(ctx, repoRoot, "ls-remote", "--heads", remote, ref)
	if err != nil || out == "" {
		return "", false
	}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == ref {
			return fields[0], true
		}
	}
	return "", false
}

// gitPushCommitRef pushes an exact verified commit SHA to refs/heads/<branch> on remote.
func gitPushCommitRef(ctx context.Context, repoRoot, remote, commitSHA, branch string) error {
	if commitSHA == "" || branch == "" {
		return errors.New("commit SHA and branch name are required for push")
	}
	_, err := runGit(ctx, repoRoot, "push", "-u", remote, commitSHA+":refs/heads/"+branch)
	return err
}

func gitDeleteBranchRef(ctx context.Context, repoRoot, branch string) {
	if branch == "" {
		return
	}
	// Never delete a branch that primary checkout HEAD currently points at.
	if curBranch, isSym := gitCurrentBranch(ctx, repoRoot); isSym && curBranch == branch {
		return
	}
	_, _ = runGit(ctx, repoRoot, "update-ref", "-d", "refs/heads/"+branch)
}

// gitCurrentBranch returns the checked-out local branch name and true, or ("", false) on detached HEAD.
func gitCurrentBranch(ctx context.Context, repoRoot string) (string, bool) {
	branch, err := runGit(ctx, repoRoot, "symbolic-ref", "--short", "HEAD")
	if err != nil || branch == "" {
		return "", false
	}
	return branch, true
}

func gitRefExists(ctx context.Context, repoRoot, ref string) bool {
	_, err := runGit(ctx, repoRoot, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	return err == nil
}

func gitRevParse(ctx context.Context, repoRoot, ref string) (string, error) {
	return runGit(ctx, repoRoot, "rev-parse", "--verify", ref)
}

func gitIsAncestor(ctx context.Context, repoRoot, ancestor, descendant string) bool {
	_, err := runGit(ctx, repoRoot, "merge-base", "--is-ancestor", ancestor, descendant)
	return err == nil
}

func gitForceBranch(ctx context.Context, repoRoot, branch, sha string) error {
	if branch == "" || sha == "" {
		return nil
	}
	_, err := runGit(ctx, repoRoot, "update-ref", "refs/heads/"+branch, sha)
	return err
}

// gitSavePreservedRef saves sha at both refs/latis/preserved/<branch> (latest) and a unique
// collision-free refs/latis/preserved/<branch>-<shortSHA> so later runs never overwrite earlier user commits.
func gitSavePreservedRef(ctx context.Context, repoRoot, branch, sha string) string {
	if branch == "" || sha == "" {
		return ""
	}
	_, _ = runGit(ctx, repoRoot, "update-ref", "refs/latis/preserved/"+branch, sha)
	uniqueRef := "refs/latis/preserved/" + branch + "-" + shortSHA(sha)
	_, _ = runGit(ctx, repoRoot, "update-ref", uniqueRef, sha)
	return uniqueRef
}

func gitWorkingTreeMatchesCommit(ctx context.Context, repoRoot, sha string) bool {
	if sha == "" {
		return false
	}
	if _, err := runGit(ctx, repoRoot, "diff-index", "--quiet", sha); err != nil {
		return false
	}
	if _, err := runGit(ctx, repoRoot, "diff-index", "--cached", "--quiet", sha); err != nil {
		return false
	}
	untracked, err := runGit(ctx, repoRoot, "ls-files", "--others", "--exclude-standard")
	return err == nil && untracked == ""
}

func gitCommitTouchesPaths(ctx context.Context, repoRoot, wantSHA, gotSHA string, paths map[string]bool) bool {
	if len(paths) == 0 || gotSHA == "" || gotSHA == wantSHA {
		return false
	}
	changes, err := gitDiffNameStatus(ctx, repoRoot, wantSHA, gotSHA)
	if err != nil {
		// Fail safe: if the diff cannot be inspected, assume it may touch pre-existing
		// untracked paths so reset --mixed is used instead of reset --hard.
		return true
	}
	for _, ch := range changes {
		if paths[filepath.ToSlash(ch.Path)] {
			return true
		}
	}
	return false
}

func gitRestoreProtectedBranch(ctx context.Context, repoRoot, branch, wantSHA, gotSHA string, initialPrimaryUntracked map[string]bool) error {
	if branch == "" || wantSHA == "" {
		return nil
	}
	uniqueRef := ""
	if gotSHA != "" && gotSHA != wantSHA {
		uniqueRef = gitSavePreservedRef(ctx, repoRoot, branch, gotSHA)
	}
	curBranch, curSym := gitCurrentBranch(ctx, repoRoot)
	if !curSym || curBranch != branch {
		return gitForceBranch(ctx, repoRoot, branch, wantSHA)
	}
	// Primary checkout is currently on this protected base branch.
	if gitWorkingTreeMatchesCommit(ctx, repoRoot, wantSHA) {
		return gitForceBranch(ctx, repoRoot, branch, wantSHA)
	}
	status, err := gitStatusPorcelain(ctx, repoRoot)
	if err != nil {
		return err
	}
	touchesUserUntracked := gitCommitTouchesPaths(ctx, repoRoot, wantSHA, gotSHA, initialPrimaryUntracked)
	if status == "" && !touchesUserUntracked {
		_, err = runGit(ctx, repoRoot, "reset", "--hard", "-q", wantSHA)
		return err
	}
	// Primary checkout has uncommitted changes OR gotSHA committed a pre-existing user
	// untracked file: use mixed reset so refs/heads/<branch> AND the index return to wantSHA
	// (never leaving poisoned files staged in the index) without deleting working-tree files.
	if _, err := runGit(ctx, repoRoot, "reset", "--mixed", "-q", wantSHA); err != nil {
		return err
	}
	if uniqueRef == "" {
		uniqueRef = "refs/latis/preserved/" + branch
	}
	return fmt.Errorf("restored ref and index of %s to %s (preserved %s at %s) without deleting dirty primary working-tree files", branch, shortSHA(wantSHA), shortSHA(gotSHA), uniqueRef)
}

func shortSHA(sha string) string {
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

func gitAddWorktree(ctx context.Context, repoRoot, wtDir, branch, baseRef string) error {
	_, err := runGit(ctx, repoRoot, "worktree", "add", "--force", "-B", branch, wtDir, baseRef)
	return err
}

func gitRemoveWorktree(ctx context.Context, repoRoot, wtDir string) {
	_, _ = runGit(ctx, repoRoot, "worktree", "remove", "--force", wtDir)
	_, _ = runGit(ctx, repoRoot, "worktree", "prune")
}

func gitResetWorktreeToBranch(ctx context.Context, wtDir, branch, sha string) {
	_, _ = runGit(ctx, wtDir, "reset", "--hard")
	_, _ = runGit(ctx, wtDir, "clean", "-fd")
	if branch != "" && sha != "" {
		_, _ = runGit(ctx, wtDir, "checkout", "-B", branch, sha)
	}
}

func gitRestoreOrDeleteBranch(ctx context.Context, repoRoot, branch, priorBranchSHA string) {
	if branch == "" {
		return
	}
	if priorBranchSHA != "" {
		_, _ = runGit(ctx, repoRoot, "update-ref", "refs/heads/"+branch, priorBranchSHA)
	} else {
		_, _ = runGit(ctx, repoRoot, "branch", "-D", branch)
	}
}

func gitCommitWorkingTree(ctx context.Context, repoRoot, message string) (bool, error) {
	status, err := runGit(ctx, repoRoot, "status", "--porcelain")
	if err != nil {
		return false, err
	}
	if status == "" {
		return false, nil
	}
	if _, err := runGit(ctx, repoRoot, "add", "-A"); err != nil {
		return false, err
	}
	commitArgs := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		commitArgs = append(commitArgs, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		commitArgs = append(commitArgs, "-c", "user.email=latis@local")
	}
	commitArgs = append(commitArgs, "commit", "--no-verify", "-m", message)
	if _, err := runGit(ctx, repoRoot, commitArgs...); err != nil {
		return false, err
	}
	return true, nil
}

// gitSquashOntoBasePlumbing builds the squashed commit directly from the pre-verified
// verifiedTreeSHA using hook-free git plumbing (commit-tree + atomic compare-and-swap update-ref)
// against expectedStepSHA and asserts tree equality throughout.
func gitSquashOntoBasePlumbing(ctx context.Context, repoRoot, wtDir, branch, baseSHA, expectedStepSHA, verifiedTreeSHA, message string) (string, error) {
	if expectedStepSHA == "" || verifiedTreeSHA == "" {
		return "", errors.New("verified commit SHA and tree SHA are required before squash")
	}
	if expectedStepSHA == baseSHA {
		return "", errors.New("no commits above base branch to squash")
	}
	headSHA, err := gitRevParse(ctx, wtDir, "HEAD")
	if err != nil {
		return "", err
	}
	if headSHA != expectedStepSHA {
		return "", fmt.Errorf("worktree HEAD %s drifted from verified commit %s before squash", headSHA, expectedStepSHA)
	}
	branchSHA, err := gitRevParse(ctx, repoRoot, "refs/heads/"+branch)
	if err != nil {
		return "", err
	}
	if branchSHA != expectedStepSHA {
		return "", fmt.Errorf("step branch %s moved from verified commit %s to %s before squash", branch, expectedStepSHA, branchSHA)
	}
	curTree, err := gitRevParse(ctx, wtDir, expectedStepSHA+"^{tree}")
	if err != nil {
		return "", err
	}
	if curTree != verifiedTreeSHA {
		return "", fmt.Errorf("verified commit %s tree %s drifted from expected tree %s before squash", expectedStepSHA, curTree, verifiedTreeSHA)
	}

	commitArgs := []string{"-c", "commit.gpgsign=false"}
	if name, _ := runGit(ctx, repoRoot, "config", "user.name"); name == "" {
		commitArgs = append(commitArgs, "-c", "user.name=Latis")
	}
	if email, _ := runGit(ctx, repoRoot, "config", "user.email"); email == "" {
		commitArgs = append(commitArgs, "-c", "user.email=latis@local")
	}
	commitArgs = append(commitArgs, "commit-tree", verifiedTreeSHA, "-p", baseSHA, "-m", message)
	newSHA, err := runGit(ctx, repoRoot, commitArgs...)
	if err != nil {
		return "", err
	}

	squashedTree, err := gitRevParse(ctx, repoRoot, newSHA+"^{tree}")
	if err != nil {
		return "", err
	}
	if squashedTree != verifiedTreeSHA {
		return "", fmt.Errorf("squashed commit %s has tree %s, expected verified tree %s", newSHA, squashedTree, verifiedTreeSHA)
	}

	// Compare-and-swap update-ref refuses to overwrite refs/heads/<branch> if anything moved it
	// off expectedStepSHA between verification and squash.
	if _, err := runGit(ctx, repoRoot, "update-ref", "refs/heads/"+branch, newSHA, expectedStepSHA); err != nil {
		return "", fmt.Errorf("atomic branch update for %s failed (ref moved off %s): %w", branch, shortSHA(expectedStepSHA), err)
	}
	_, _ = runGit(ctx, wtDir, "reset", "--hard", "-q", newSHA)
	return newSHA, nil
}

func gitDiffNameStatus(ctx context.Context, repoRoot, baseRef, headRef string) ([]gitFileChange, error) {
	// -z and --no-renames give unambiguous NUL-delimited status and raw paths (including paths with spaces/metacharacters).
	cmd := gitCommand(ctx, repoRoot, "diff", "--name-status", "--no-renames", "-z", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --name-status %s..%s: %w", baseRef, headRef, err)
	}
	if len(out) == 0 {
		return []gitFileChange{}, nil
	}
	parts := bytes.Split(out, []byte{0})
	changes := []gitFileChange{}
	for i := 0; i+1 < len(parts); i += 2 {
		status := strings.TrimSpace(string(parts[i]))
		path := filepath.ToSlash(string(parts[i+1]))
		if status == "" || path == "" {
			continue
		}
		changes = append(changes, gitFileChange{Status: status, Path: path})
	}
	return changes, nil
}

func gitTreeEntryMode(ctx context.Context, repoRoot, ref, relPath string) (string, bool) {
	cmd := gitCommand(ctx, repoRoot, "ls-tree", "-z", ref, "--", filepath.ToSlash(relPath))
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return "", false
	}
	entry := bytes.SplitN(out, []byte{0}, 2)[0]
	tabIdx := bytes.IndexByte(entry, '\t')
	if tabIdx <= 0 {
		return "", false
	}
	meta := strings.Fields(string(entry[:tabIdx]))
	if len(meta) < 1 {
		return "", false
	}
	return meta[0], true
}

func gitShowFileBytes(ctx context.Context, repoRoot, ref, relPath string) ([]byte, bool) {
	cmd := gitCommand(ctx, repoRoot, "show", ref+":"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	return stdout.Bytes(), true
}

func gitDiffUnifiedZero(ctx context.Context, repoRoot, baseRef, headRef string) (string, error) {
	return runGit(ctx, repoRoot, "diff", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", baseRef+".."+headRef)
}

func gitDiffBinaryFiles(ctx context.Context, repoRoot, baseRef, headRef string) ([]string, error) {
	cmd := gitCommand(ctx, repoRoot, "diff", "--numstat", "--no-renames", "--no-ext-diff", "--no-textconv", "-z", baseRef+".."+headRef)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git diff --numstat %s..%s: %w", baseRef, headRef, err)
	}
	var binaries []string
	for _, raw := range bytes.Split(out, []byte{0}) {
		if len(raw) == 0 {
			continue
		}
		entry := string(raw)
		if !strings.HasPrefix(entry, "-\t-\t") {
			continue
		}
		rel := strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(entry, "-\t-\t")), "./")
		if rel != "" {
			binaries = append(binaries, rel)
		}
	}
	sort.Strings(binaries)
	return binaries, nil
}

// openPullRequest enforces that pull requests are only opened for deterministically verified steps
// whose exact verified commit and tree live on step.Branch above a verified or origin-matched base.
// verifiedBaseSHA is non-empty only when step.BaseBranch was verified in this run.
func openPullRequest(ctx context.Context, repoRoot string, step plan.Step, rep StepReport, verifiedBaseSHA string) (string, error) {
	if rep.Status != StatusVerified || !rep.Verified || rep.CommitSHA == "" || rep.VerifiedTreeSHA == "" {
		return "", fmt.Errorf("refusing to open PR for unverified step %s (status=%s)", step.ID, rep.Status)
	}
	if step.Branch == "" || step.BaseBranch == "" {
		return "", fmt.Errorf("step %s has no git branch metadata for PR creation", step.ID)
	}
	if len(rep.Attempts) == 0 || !rep.Attempts[len(rep.Attempts)-1].Passed {
		return "", fmt.Errorf("refusing to open PR for step %s: latest attempt did not pass", step.ID)
	}
	lastAttempt := rep.Attempts[len(rep.Attempts)-1]
	for _, chk := range lastAttempt.Checks {
		if !chk.Passed {
			return "", fmt.Errorf("refusing to open PR for step %s: check %s failed", step.ID, chk.Name)
		}
	}

	branchSHA, err := gitRevParse(ctx, repoRoot, "refs/heads/"+step.Branch)
	if err != nil {
		return "", fmt.Errorf("refusing to open PR for step %s: branch %s missing (%w)", step.ID, step.Branch, err)
	}
	if branchSHA != rep.CommitSHA {
		return "", fmt.Errorf("refusing to open PR for step %s: branch %s is at %s, expected verified commit %s", step.ID, step.Branch, branchSHA, rep.CommitSHA)
	}
	branchTreeSHA, err := gitRevParse(ctx, repoRoot, branchSHA+"^{tree}")
	if err != nil || branchTreeSHA != rep.VerifiedTreeSHA {
		return "", fmt.Errorf("refusing to open PR for step %s: commit %s tree %s does not match verified tree %s", step.ID, branchSHA, branchTreeSHA, rep.VerifiedTreeSHA)
	}
	baseSHA, err := gitRevParse(ctx, repoRoot, step.BaseBranch)
	if err != nil {
		return "", fmt.Errorf("refusing to open PR for step %s: base branch %s missing (%w)", step.ID, step.BaseBranch, err)
	}
	if branchSHA == baseSHA || !gitIsAncestor(ctx, repoRoot, baseSHA, branchSHA) {
		return "", fmt.Errorf("refusing to open PR for step %s: branch %s does not advance %s", step.ID, step.Branch, step.BaseBranch)
	}

	if gitHasRemote(ctx, repoRoot, "origin") {
		if verifiedBaseSHA != "" {
			if baseSHA != verifiedBaseSHA {
				return "", fmt.Errorf("refusing to push %s: verified base branch %s drifted from %s to %s", step.Branch, step.BaseBranch, shortSHA(verifiedBaseSHA), shortSHA(baseSHA))
			}
			if pushErr := gitPushCommitRef(ctx, repoRoot, "origin", verifiedBaseSHA, step.BaseBranch); pushErr != nil {
				return "", fmt.Errorf("push base branch %s before gh pr create: %w", step.BaseBranch, pushErr)
			}
		} else {
			// Refuse to push any step whose base branch was neither verified this run nor already
			// present on origin at the exact same commit (prevents unverified local commits from
			// reaching origin as ancestors of step.Branch).
			originBaseSHA, exists := gitLSRemoteBranch(ctx, repoRoot, "origin", step.BaseBranch)
			if !exists || originBaseSHA != baseSHA {
				return "", fmt.Errorf("refusing to push %s: base branch %s (%s) was neither verified in this run nor present on origin at the same commit", step.Branch, step.BaseBranch, shortSHA(baseSHA))
			}
		}
		if pushErr := gitPushCommitRef(ctx, repoRoot, "origin", rep.CommitSHA, step.Branch); pushErr != nil {
			return "", fmt.Errorf("push step branch %s before gh pr create: %w", step.Branch, pushErr)
		}
	}

	var body strings.Builder
	fmt.Fprintf(&body, "## Summary\n\n")
	fmt.Fprintf(&body, "Autonomous Latis post-quantum remediation for wave %d step `%s`.\n\n", step.Wave, step.ID)
	fmt.Fprintf(&body, "- Branch: `%s`\n", step.Branch)
	fmt.Fprintf(&body, "- Base branch: `%s`\n", step.BaseBranch)
	fmt.Fprintf(&body, "- Verified commit: `%s`\n", rep.CommitSHA)
	fmt.Fprintf(&body, "- Verified tree: `%s`\n", rep.VerifiedTreeSHA)
	fmt.Fprintf(&body, "- Target files: %s\n\n", strings.Join(step.Files, ", "))
	body.WriteString("## Deterministic verification\n\n")
	for _, chk := range lastAttempt.Checks {
		verdict := "failed"
		if chk.Passed {
			verdict = "passed"
		}
		fmt.Fprintf(&body, "- `%s`: %s\n", chk.Name, verdict)
	}

	title := fmt.Sprintf("pqc(wave-%d): %s", step.Wave, step.Title)
	cmd := exec.CommandContext(ctx, "gh", "pr", "create",
		"--base", step.BaseBranch,
		"--head", step.Branch,
		"--title", title,
		"--body", body.String(),
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gh pr create for %s failed: %w (%s)", step.ID, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func openGatePullRequest(ctx context.Context, repoRoot, baseBranch, gateBranch, gateCommitSHA string, files []string) (string, error) {
	if gitHasRemote(ctx, repoRoot, "origin") {
		if pushErr := gitPushCommitRef(ctx, repoRoot, "origin", gateCommitSHA, gateBranch); pushErr != nil {
			return "", fmt.Errorf("push gate branch %s before gh pr create: %w", gateBranch, pushErr)
		}
	}
	body := fmt.Sprintf("Installs the Latis post-quantum PR downgrade gate via `latis init`.\n\nFiles:\n- %s\n", strings.Join(files, "\n- "))
	cmd := exec.CommandContext(ctx, "gh", "pr", "create",
		"--base", baseBranch,
		"--head", gateBranch,
		"--title", "ci: install Latis PQC downgrade gate",
		"--body", body,
	)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("gh pr create for %s failed: %w (%s)", gateBranch, err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
