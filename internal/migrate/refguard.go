package migrate

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/mattpjohnston/latis/internal/gitutil"
)

type repoRefSnapshot struct {
	primaryHead             primaryHeadState
	origBranch              string // local branch checked out in primary repo, "" if detached HEAD
	origBranchSHA           string
	baseBranch              string
	baseIsLocalRef          bool
	baseSHA                 string
	stepBranch              string
	priorStepSHA            string
	initialLocalRefs        map[string]string
	protectedBaseBranches   map[string]bool
	initialPrimaryUntracked map[string]bool
	gitMeta                 gitMetaSnapshot
}

func hasBranchIntegrityFailure(rep StepReport) bool {
	for _, att := range rep.Attempts {
		for _, chk := range att.Checks {
			if chk.Name == "git-branch-integrity" && !chk.Passed {
				return true
			}
		}
	}
	return false
}

func checkBranchBinding(ctx context.Context, repoRoot, wtDir string, snap repoRefSnapshot, expectedStepSHA, expectedTreeSHA string) string {
	curBranch, isSymbolic := gitCurrentBranch(ctx, wtDir)
	if !isSymbolic {
		return fmt.Sprintf("agent detached HEAD instead of staying on step branch %s", snap.stepBranch)
	}
	if curBranch != snap.stepBranch {
		return fmt.Sprintf("agent switched HEAD from step branch %s to %s", snap.stepBranch, curBranch)
	}
	if expectedStepSHA != "" {
		curStepRefSHA, refErr := gitRevParse(ctx, repoRoot, "refs/heads/"+snap.stepBranch)
		if refErr != nil || curStepRefSHA != expectedStepSHA {
			return fmt.Sprintf("step branch %s moved during verification (expected %s, now %s)", snap.stepBranch, gitutil.ShortSHA(expectedStepSHA), gitutil.ShortSHA(curStepRefSHA))
		}
		curWtHead, headErr := gitRevParse(ctx, wtDir, "HEAD")
		if headErr != nil || curWtHead != expectedStepSHA {
			return fmt.Sprintf("step worktree HEAD moved during verification (expected %s, now %s)", gitutil.ShortSHA(expectedStepSHA), gitutil.ShortSHA(curWtHead))
		}
		if expectedTreeSHA != "" {
			curTreeSHA, treeErr := gitRevParse(ctx, wtDir, curWtHead+"^{tree}")
			if treeErr != nil || curTreeSHA != expectedTreeSHA {
				return fmt.Sprintf("step worktree tree drifted during verification (expected %s, now %s)", gitutil.ShortSHA(expectedTreeSHA), gitutil.ShortSHA(curTreeSHA))
			}
		}
		if !gitWorkingTreeMatchesCommit(ctx, wtDir, expectedStepSHA) {
			return fmt.Sprintf("step worktree files changed during verification (expected clean %s)", gitutil.ShortSHA(expectedStepSHA))
		}
	}

	baseRef := snap.baseBranch
	if snap.baseIsLocalRef {
		baseRef = "refs/heads/" + snap.baseBranch
	}
	curBaseSHA, baseErr := gitRevParse(ctx, repoRoot, baseRef)
	if baseErr != nil {
		return fmt.Sprintf("agent deleted base branch %s (was %s)", snap.baseBranch, snap.baseSHA)
	}
	if curBaseSHA != snap.baseSHA {
		return fmt.Sprintf("agent mutated base branch %s (was %s, now %s)", snap.baseBranch, snap.baseSHA, curBaseSHA)
	}

	if snap.origBranch != "" && snap.origBranch != snap.stepBranch && snap.origBranch != snap.baseBranch && snap.origBranchSHA != "" {
		curOrigSHA, origErr := gitRevParse(ctx, repoRoot, "refs/heads/"+snap.origBranch)
		if origErr != nil {
			return fmt.Sprintf("agent deleted original branch %s (was %s)", snap.origBranch, snap.origBranchSHA)
		}
		if curOrigSHA != snap.origBranchSHA {
			return fmt.Sprintf("agent mutated original branch %s (was %s, now %s)", snap.origBranch, snap.origBranchSHA, curOrigSHA)
		}
	}

	currentRefs, listErr := gitListLocalBranches(ctx, repoRoot)
	if listErr != nil {
		return fmt.Sprintf("inspect local branches: %v", listErr)
	}
	var initialNames []string
	for name := range snap.initialLocalRefs {
		if name == snap.stepBranch {
			continue
		}
		initialNames = append(initialNames, name)
	}
	sort.Strings(initialNames)
	for _, name := range initialNames {
		wantSHA := snap.initialLocalRefs[name]
		gotSHA, ok := currentRefs[name]
		if !ok {
			return fmt.Sprintf("agent deleted branch %s (was %s)", name, wantSHA)
		}
		if gotSHA != wantSHA {
			return fmt.Sprintf("agent mutated branch %s (was %s, now %s)", name, wantSHA, gotSHA)
		}
	}

	var rogueNames []string
	for name := range currentRefs {
		if name == snap.stepBranch {
			continue
		}
		if _, existed := snap.initialLocalRefs[name]; !existed {
			rogueNames = append(rogueNames, name)
		}
	}
	sort.Strings(rogueNames)
	if len(rogueNames) > 0 {
		return fmt.Sprintf("agent created unexpected branch(es): %s", strings.Join(rogueNames, ", "))
	}

	if !gitIsAncestor(ctx, wtDir, snap.baseSHA, "HEAD") {
		return fmt.Sprintf("step branch %s history no longer descends from base commit %s", snap.stepBranch, snap.baseSHA)
	}

	curPrimaryHead := gitCapturePrimaryHead(ctx, repoRoot)
	if curPrimaryHead.symbolicBranch != snap.primaryHead.symbolicBranch || curPrimaryHead.commitSHA != snap.primaryHead.commitSHA {
		return fmt.Sprintf("agent changed primary checkout HEAD (was %s, now %s)", snap.primaryHead.describe(), curPrimaryHead.describe())
	}

	if metaViolation := checkGitMetaSnapshot(ctx, repoRoot, snap.gitMeta); metaViolation != "" {
		return metaViolation
	}

	if trackedStatus, statusErr := gitStatusTrackedPorcelain(ctx, repoRoot); statusErr != nil {
		return fmt.Sprintf("inspect primary checkout tracked status: %v", statusErr)
	} else if trackedStatus != "" {
		return fmt.Sprintf("agent modified primary checkout outside step worktree: %s", strings.ReplaceAll(trackedStatus, "\n", "; "))
	}
	if curUntracked, uErr := gitListUntrackedFiles(ctx, repoRoot); uErr != nil {
		return fmt.Sprintf("inspect primary checkout untracked files: %v", uErr)
	} else if added := diffNewUntracked(curUntracked, snap.initialPrimaryUntracked); len(added) > 0 {
		return fmt.Sprintf("agent left untracked file(s) in primary checkout: %s", strings.Join(added, ", "))
	}

	return ""
}

// restoreProtectedRefs recreates deleted branches, unconditionally restores any protected
// plan base branch (preserving its foreign tip at refs/latis/preserved/<branch> so no commit
// is lost), preserves concurrent user fast-forward commits on unrelated non-base branches,
// restores primary checkout HEAD first, and only then deletes rogue branches (never deleting
// the branch primary HEAD points at). Any restore refusal/error is returned so callers surface it.
func restoreProtectedRefs(ctx context.Context, repoRoot string, snap repoRefSnapshot, wtHeadSHA string) string {
	currentRefs, listErr := gitListLocalBranches(ctx, repoRoot)
	if listErr != nil {
		currentRefs = map[string]string{}
	}

	var errs []string
	handled := map[string]bool{}
	restoreOne := func(name, wantSHA string) {
		if name == "" || name == snap.stepBranch || wantSHA == "" || handled[name] {
			return
		}
		handled[name] = true
		gotSHA, exists := currentRefs[name]
		if !exists {
			if err := gitForceBranch(ctx, repoRoot, name, wantSHA); err != nil {
				errs = append(errs, err.Error())
			}
			return
		}
		if gotSHA == wantSHA {
			return
		}
		// Plan base branches (e.g. main or stacked pqc/* bases) MUST always be restored so a
		// failing or malicious step can never poison subsequent waves or pushes.
		if snap.protectedBaseBranches[name] || name == snap.baseBranch {
			if err := gitRestoreProtectedBranch(ctx, repoRoot, name, wantSHA, gotSHA, snap.initialPrimaryUntracked); err != nil {
				errs = append(errs, err.Error())
			}
			return
		}
		// Preserve concurrent user fast-forward commits on unrelated non-base branches when the
		// new tip is not part of the step worktree's commit history.
		isFastForward := gitIsAncestor(ctx, repoRoot, wantSHA, gotSHA)
		fromStepWorktree := wtHeadSHA != "" && gitIsAncestor(ctx, repoRoot, gotSHA, wtHeadSHA)
		if isFastForward && !fromStepWorktree {
			return
		}
		if err := gitForceBranch(ctx, repoRoot, name, wantSHA); err != nil {
			errs = append(errs, err.Error())
		}
	}

	if snap.baseIsLocalRef {
		restoreOne(snap.baseBranch, snap.baseSHA)
	}
	if snap.origBranch != "" {
		restoreOne(snap.origBranch, snap.origBranchSHA)
	}
	var names []string
	for name := range snap.initialLocalRefs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		restoreOne(name, snap.initialLocalRefs[name])
	}

	// Restore shared .git/config, .git/hooks, and refs/replace first so planted hooks or replace refs never persist.
	if err := restoreGitMetaSnapshot(ctx, repoRoot, snap.gitMeta); err != nil {
		errs = append(errs, err.Error())
	}

	// Restore primary checkout HEAD BEFORE removing any rogue branch so primary HEAD never dangles.
	if err := gitRestorePrimaryHead(ctx, repoRoot, snap.primaryHead); err != nil {
		errs = append(errs, err.Error())
	}
	if note := gitRestorePrimaryTrackedEdits(ctx, repoRoot, snap.primaryHead); note != "" {
		errs = append(errs, note)
	}
	if note := gitPreserveAndCleanPrimaryUntracked(ctx, repoRoot, snap.primaryHead, snap.initialPrimaryUntracked); note != "" {
		errs = append(errs, note)
	}

	// Refresh primary HEAD state before deleting rogue branches; gitDeleteBranchRef also refuses
	// to delete whatever branch primary HEAD currently points at.
	curPrimaryBranch, curPrimarySym := gitCurrentBranch(ctx, repoRoot)
	if refreshedRefs, err := gitListLocalBranches(ctx, repoRoot); err == nil {
		for name := range refreshedRefs {
			if name == snap.stepBranch {
				continue
			}
			if curPrimarySym && curPrimaryBranch == name {
				continue
			}
			if _, existed := snap.initialLocalRefs[name]; !existed {
				gitDeleteBranchRef(ctx, repoRoot, name)
			}
		}
	}

	return strings.Join(errs, "; ")
}
