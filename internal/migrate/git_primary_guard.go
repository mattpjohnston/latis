package migrate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/gitutil"
)

// primaryHeadState captures whether the primary checkout HEAD is symbolic or detached
// along with its resolved commit SHA.
type primaryHeadState struct {
	symbolicBranch string // local branch name when symbolic; "" when detached
	commitSHA      string
}

func (p primaryHeadState) describe() string {
	short := gitutil.ShortSHA(p.commitSHA)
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
	stashArgs := append(gitCommitIdentityArgs(ctx, repoRoot), "stash", "create", "latis-preserved-primary-dirty")
	stashSHA, stashErr := runGit(ctx, repoRoot, stashArgs...)
	if stashErr != nil || stashSHA == "" {
		return fmt.Sprintf("refused to restore tracked primary files because dirty edits could not be preserved: %v", stashErr)
	}
	preservedRef := "refs/latis/preserved/primary-dirty-" + gitutil.ShortSHA(stashSHA)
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
		updCmd := gitutil.Command(ctx, repoRoot, "update-index", "--add", "--cacheinfo", mode, blobSHA, cleanRel)
		updCmd.Env = append(updCmd.Env, "GIT_INDEX_FILE="+tmpIdxPath)
		if out, updErr := updCmd.CombinedOutput(); updErr != nil {
			return fmt.Sprintf("refused to clean untracked primary files: index %s: %v (%s)", cleanRel, updErr, gitutil.RedactHelperOutput(strings.TrimSpace(string(out))))
		}
		preservedPaths = append(preservedPaths, cleanRel)
	}

	if len(preservedPaths) == 0 {
		return strings.Join(skippedWarnings, "; ")
	}

	writeTreeCmd := gitutil.Command(ctx, repoRoot, "write-tree")
	writeTreeCmd.Env = append(writeTreeCmd.Env, "GIT_INDEX_FILE="+tmpIdxPath)
	treeOut, treeErr := writeTreeCmd.CombinedOutput()
	if treeErr != nil {
		return fmt.Sprintf("refused to clean untracked primary files: write-tree: %v (%s)", treeErr, gitutil.RedactHelperOutput(strings.TrimSpace(string(treeOut))))
	}
	treeSHA := strings.TrimSpace(string(treeOut))

	commitArgs := append(gitCommitIdentityArgs(ctx, repoRoot), "commit-tree", treeSHA)
	if parentSHA != "" {
		commitArgs = append(commitArgs, "-p", parentSHA)
	}
	commitArgs = append(commitArgs, "-m", "latis-preserved-primary-untracked")
	commitSHA, commitErr := runGit(ctx, repoRoot, commitArgs...)
	if commitErr != nil || commitSHA == "" {
		return fmt.Sprintf("refused to clean untracked primary files: commit-tree: %v", commitErr)
	}

	preservedRef := "refs/latis/preserved/primary-untracked-" + gitutil.ShortSHA(commitSHA)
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
