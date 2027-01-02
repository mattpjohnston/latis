package fleet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

func wrapSyncWriter(w io.Writer) io.Writer {
	if w == nil {
		return nil
	}
	if _, ok := w.(*syncWriter); ok {
		return w
	}
	return &syncWriter{w: w}
}

// fleetCheckpointTx coordinates in-process checkpoint access (mu) and short-lived
// cross-process checkpoint transactions (stateDirLockRelPath), reloading and merging
// external lease state and non-negative usage deltas before every write.
// Lock order: stateDirRunLockRelPath -> tx.mu -> stateDirLockRelPath.
type fleetCheckpointTx struct {
	mu            sync.Mutex
	absStateDir   string
	ckpt          *Checkpoint
	lastDiskUsage BudgetUsage
	nowFn         func() time.Time
}

func addUsageDelta(cur, disk, last int, label string) (int, error) {
	if disk <= last {
		return cur, nil
	}
	delta := disk - last
	if cur > math.MaxInt-delta {
		return 0, fmt.Errorf("%w: %s usage overflow folding external delta", ErrBudgetExceeded, label)
	}
	return cur + delta, nil
}

func (tx *fleetCheckpointTx) syncExternalLeaseStateLocked(disk *Checkpoint) error {
	if disk == nil {
		return nil
	}
	if disk.Leases == nil {
		tx.ckpt.Leases = map[string]TaskLease{}
	} else {
		leases := make(map[string]TaskLease, len(disk.Leases))
		for k, v := range disk.Leases {
			leases[k] = v
		}
		tx.ckpt.Leases = leases
	}
	if disk.NextFencingToken > tx.ckpt.NextFencingToken {
		tx.ckpt.NextFencingToken = disk.NextFencingToken
	}
	if disk.StandalonePRsOpened > tx.ckpt.StandalonePRsOpened {
		tx.ckpt.StandalonePRsOpened = disk.StandalonePRsOpened
	}
	var err error
	if tx.ckpt.Usage.ReposMigrated, err = addUsageDelta(tx.ckpt.Usage.ReposMigrated, disk.Usage.ReposMigrated, tx.lastDiskUsage.ReposMigrated, "max_repos"); err != nil {
		return err
	}
	if tx.ckpt.Usage.StepsExecuted, err = addUsageDelta(tx.ckpt.Usage.StepsExecuted, disk.Usage.StepsExecuted, tx.lastDiskUsage.StepsExecuted, "max_steps"); err != nil {
		return err
	}
	if tx.ckpt.Usage.PRsOpened, err = addUsageDelta(tx.ckpt.Usage.PRsOpened, disk.Usage.PRsOpened, tx.lastDiskUsage.PRsOpened, "max_open_prs"); err != nil {
		return err
	}
	if tx.ckpt.Usage.ReposDeferred, err = addUsageDelta(tx.ckpt.Usage.ReposDeferred, disk.Usage.ReposDeferred, tx.lastDiskUsage.ReposDeferred, "repos_deferred"); err != nil {
		return err
	}
	// Advance baseline immediately so an aborted transaction never double-counts absorbed external deltas.
	tx.lastDiskUsage = disk.Usage
	return nil
}

func (tx *fleetCheckpointTx) reloadAndMergeExternalLocked() error {
	disk, loadErr := LoadCheckpoint(tx.absStateDir)
	if loadErr != nil {
		if errors.Is(loadErr, os.ErrNotExist) {
			return nil
		}
		return loadErr
	}
	return tx.syncExternalLeaseStateLocked(disk)
}

func (tx *fleetCheckpointTx) lockAndSync(ctx context.Context) (func(), *Checkpoint, error) {
	tx.mu.Lock()
	release, err := acquireStateDirLock(ctx, tx.absStateDir)
	if err != nil {
		tx.mu.Unlock()
		return nil, nil, err
	}
	if err := tx.reloadAndMergeExternalLocked(); err != nil {
		release()
		tx.mu.Unlock()
		return nil, nil, err
	}
	return func() {
		release()
		tx.mu.Unlock()
	}, tx.ckpt, nil
}

func (tx *fleetCheckpointTx) saveLocked() error {
	now := time.Now().UTC()
	if tx.nowFn != nil {
		now = tx.nowFn().UTC()
	}
	tx.ckpt.ReapExpiredLeases(now)
	if err := validateBudgetAgainstReservations(tx.ckpt, now); err != nil {
		return err
	}
	if err := tx.ckpt.Save(tx.absStateDir); err != nil {
		return err
	}
	tx.lastDiskUsage = tx.ckpt.Usage
	return nil
}

func (tx *fleetCheckpointTx) withLock(ctx context.Context, fn func(*Checkpoint) error) error {
	unlock, ckpt, err := tx.lockAndSync(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if fn != nil {
		if err := fn(ckpt); err != nil {
			return err
		}
	}
	return tx.saveLocked()
}

func cleanupLockContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

func newFleetOwnerPrefix() string {
	var nonce [4]byte
	_, _ = rand.Read(nonce[:])
	return fmt.Sprintf("fleet-pid%d-%s", os.Getpid(), hex.EncodeToString(nonce[:]))
}

type repoWork struct {
	target         RepoTarget
	pol            policy.Policy
	headSHA        string
	migKey         MigrationInputKey
	scanRes        *model.ScanResult
	remPlan        *plan.Plan
	repoSteps      []plan.Step
	liveSteps      []plan.Step
	rolloutPending bool
	skipped        bool
	hasError       bool
	priorStalled   bool
}

// sharedCheckpointSync bridges a worker's isolated checkpoint back to the shared
// fleet checkpoint transaction for crash-safe pre-create/pre-update PR persistence
// and disk-backed lease validation.
type sharedCheckpointSync struct {
	tx             *fleetCheckpointTx
	mu             *sync.Mutex
	ckpt           *Checkpoint
	absStateDir    string
	leaseTaskID    string
	ownerID        string
	fencingToken   uint64
	canonicalPath  string
	worktreePath   string
	persistedPRs   int
	persistedSteps int
	persistedRepos int
}

func (s *sharedCheckpointSync) lockAndSync(ctx context.Context) (func(), *Checkpoint, error) {
	if s.tx != nil {
		return s.tx.lockAndSync(ctx)
	}
	s.mu.Lock()
	return s.mu.Unlock, s.ckpt, nil
}

func (s *sharedCheckpointSync) saveLocked(ckpt *Checkpoint) error {
	if s.tx != nil {
		return s.tx.saveLocked()
	}
	return ckpt.Save(s.absStateDir)
}

func (s *sharedCheckpointSync) validateLeaseLocked(now time.Time) error {
	ckpt := s.ckpt
	if s.tx != nil {
		ckpt = s.tx.ckpt
	}
	cur, ok := ckpt.Leases[s.leaseTaskID]
	if !ok || cur.OwnerID != s.ownerID || cur.FencingToken != s.fencingToken || cur.isExpiredAt(now.UTC()) {
		return fmt.Errorf("%w: lease %s is expired or no longer owned by %q (token=%d)",
			ErrStaleFencingToken, s.leaseTaskID, s.ownerID, s.fencingToken)
	}
	return nil
}

func (s *sharedCheckpointSync) persistedCount() int {
	if s == nil {
		return 0
	}
	if s.tx != nil {
		s.tx.mu.Lock()
		defer s.tx.mu.Unlock()
		return s.persistedPRs
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistedPRs
}

func (s *sharedCheckpointSync) persistPendingPR(key string, pr TrackedPR, hadPending bool, nowFn func() time.Time) error {
	return s.persistPendingPRCtx(context.Background(), key, pr, hadPending, nowFn)
}

func (s *sharedCheckpointSync) persistPendingPRCtx(ctx context.Context, key string, pr TrackedPR, hadPending bool, nowFn func() time.Time) error {
	if s == nil {
		return nil
	}
	unlock, ckpt, lockErr := s.lockAndSync(ctx)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return err
	}

	prev, existed := ckpt.PRs[key]
	prevUpdatedAt := ckpt.UpdatedAt
	prevPRsOpened := ckpt.Usage.PRsOpened
	lease, hasLease := ckpt.Leases[s.leaseTaskID]
	prevLease := lease
	decrementedLeasePR := false
	incrementedPRsOpened := false

	sharedPR := cloneTrackedPRWithPathMatch(pr, s.worktreePath, s.canonicalPath)
	if !hadPending {
		if hasLease && lease.ReservedPRs > 0 {
			lease.ReservedPRs--
			ckpt.Leases[s.leaseTaskID] = lease
			decrementedLeasePR = true
		} else if ckpt.Budget.MaxOpenPRs > 0 {
			_, _, otherResPRs, sumErr := ckpt.sumLeaseReservations(s.leaseTaskID, nowUTC)
			if sumErr != nil {
				return sumErr
			}
			if err := checkBoundedSum("max_open_prs", ckpt.Budget.MaxOpenPRs, ckpt.activePRBudgetUsed(), otherResPRs, 1); err != nil {
				return err
			}
		}
		ckpt.Usage.PRsOpened++
		incrementedPRsOpened = true
	}
	ckpt.PRs[key] = sharedPR
	ckpt.UpdatedAt = nowUTC.Format(time.RFC3339)
	if err := s.saveLocked(ckpt); err != nil {
		if existed {
			ckpt.PRs[key] = prev
		} else {
			delete(ckpt.PRs, key)
		}
		if decrementedLeasePR {
			ckpt.Leases[s.leaseTaskID] = prevLease
		}
		if incrementedPRsOpened {
			ckpt.Usage.PRsOpened = prevPRsOpened
		}
		ckpt.UpdatedAt = prevUpdatedAt
		return err
	}
	if incrementedPRsOpened {
		s.persistedPRs++
	}
	return nil
}

func (s *sharedCheckpointSync) persistPendingUpdate(key, targetSHA string, workerPR TrackedPR, hasWorkerPR bool, nowFn func() time.Time) error {
	return s.persistPendingUpdateCtx(context.Background(), key, targetSHA, workerPR, hasWorkerPR, nowFn)
}

func (s *sharedCheckpointSync) persistPendingUpdateCtx(ctx context.Context, key, targetSHA string, workerPR TrackedPR, hasWorkerPR bool, nowFn func() time.Time) error {
	if s == nil || strings.TrimSpace(targetSHA) == "" {
		return nil
	}
	unlock, ckpt, lockErr := s.lockAndSync(ctx)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return err
	}

	prev, existed := ckpt.PRs[key]
	prevUpdatedAt := ckpt.UpdatedAt
	var next TrackedPR
	switch {
	case existed:
		next = prev
	case hasWorkerPR:
		next = cloneTrackedPRWithPathMatch(workerPR, s.worktreePath, s.canonicalPath)
	default:
		return nil
	}
	next.PendingUpdateSHA = strings.TrimSpace(targetSHA)
	next.UpdatedAt = nowUTC.Format(time.RFC3339)
	ckpt.PRs[key] = next
	ckpt.UpdatedAt = next.UpdatedAt
	if err := s.saveLocked(ckpt); err != nil {
		if existed {
			ckpt.PRs[key] = prev
		} else {
			delete(ckpt.PRs, key)
		}
		ckpt.UpdatedAt = prevUpdatedAt
		return err
	}
	return nil
}

func (s *sharedCheckpointSync) recordPushedOriginSHA(key, pushedSHA string, nowFn func() time.Time) {
	if s == nil || strings.TrimSpace(pushedSHA) == "" {
		return
	}
	ctx, cancel := cleanupLockContext(context.Background())
	defer cancel()
	unlock, ckpt, lockErr := s.lockAndSync(ctx)
	if lockErr != nil {
		return
	}
	defer unlock()
	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return
	}
	cur, ok := ckpt.PRs[key]
	if !ok || cur.PendingCreateSHA == "" {
		return
	}
	cur.OriginCommitSHA = strings.TrimSpace(pushedSHA)
	cur.UpdatedAt = nowUTC.Format(time.RFC3339)
	ckpt.PRs[key] = cur
	ckpt.UpdatedAt = cur.UpdatedAt
	_ = s.saveLocked(ckpt)
}

func (s *sharedCheckpointSync) consumeLeaseBudgetLocked(label string, limit int, used *int, otherRes, delta int, reserved *int) error {
	if delta <= 0 {
		return nil
	}
	fromLease := 0
	if reserved != nil && *reserved > 0 {
		fromLease = min(*reserved, delta)
	}
	extra := delta - fromLease
	if extra > 0 && limit > 0 {
		if err := checkBoundedSum(label, limit, *used, otherRes, extra); err != nil {
			return err
		}
	}
	if reserved != nil {
		*reserved -= fromLease
	}
	*used += delta
	return nil
}

func (s *sharedCheckpointSync) persistStepProgressCtx(ctx context.Context, prs []TrackedPR, newlyOpenedPRs, stepsDelta, reposDelta int, nowFn func() time.Time) error {
	if s == nil {
		return nil
	}
	unlock, ckpt, lockErr := s.lockAndSync(ctx)
	if lockErr != nil {
		return lockErr
	}
	defer unlock()

	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return err
	}

	type prevEntry struct {
		existed bool
		pr      TrackedPR
	}
	prevPRs := make(map[string]prevEntry, len(prs))
	for _, pr := range prs {
		p, ok := ckpt.PRs[pr.Key]
		prevPRs[pr.Key] = prevEntry{existed: ok, pr: p}
	}
	prevUsage := ckpt.Usage
	prevUpdatedAt := ckpt.UpdatedAt
	lease, hasLease := ckpt.Leases[s.leaseTaskID]
	prevLease := lease

	otherRepos, otherSteps, otherPRs, sumErr := ckpt.sumLeaseReservations(s.leaseTaskID, nowUTC)
	if sumErr != nil {
		return sumErr
	}
	for _, pr := range prs {
		ckpt.PRs[pr.Key] = cloneTrackedPRWithPathMatch(pr, s.worktreePath, s.canonicalPath)
	}
	var prResPtr, stepResPtr, repoResPtr *int
	if hasLease {
		prResPtr = &lease.ReservedPRs
		stepResPtr = &lease.ReservedSteps
		repoResPtr = &lease.ReservedRepos
	}
	prBase := ckpt.activePRBudgetUsed()
	if newlyOpenedPRs > 0 {
		fromLease := 0
		if prResPtr != nil && *prResPtr > 0 {
			fromLease = min(*prResPtr, newlyOpenedPRs)
		}
		extra := newlyOpenedPRs - fromLease
		if extra > 0 && ckpt.Budget.MaxOpenPRs > 0 {
			if err := checkBoundedSum("max_open_prs", ckpt.Budget.MaxOpenPRs, prBase, otherPRs, extra); err != nil {
				for k, pe := range prevPRs {
					if pe.existed {
						ckpt.PRs[k] = pe.pr
					} else {
						delete(ckpt.PRs, k)
					}
				}
				return err
			}
		}
		if prResPtr != nil {
			*prResPtr -= fromLease
		}
		ckpt.Usage.PRsOpened += newlyOpenedPRs
	}
	rollback := func() {
		for k, pe := range prevPRs {
			if pe.existed {
				ckpt.PRs[k] = pe.pr
			} else {
				delete(ckpt.PRs, k)
			}
		}
		if hasLease {
			ckpt.Leases[s.leaseTaskID] = prevLease
		}
		ckpt.Usage = prevUsage
		ckpt.UpdatedAt = prevUpdatedAt
	}
	if err := s.consumeLeaseBudgetLocked("max_steps", ckpt.Budget.MaxSteps, &ckpt.Usage.StepsExecuted, otherSteps, stepsDelta, stepResPtr); err != nil {
		rollback()
		return err
	}
	if err := s.consumeLeaseBudgetLocked("max_repos", ckpt.Budget.MaxRepos, &ckpt.Usage.ReposMigrated, otherRepos, reposDelta, repoResPtr); err != nil {
		rollback()
		return err
	}
	if hasLease {
		ckpt.Leases[s.leaseTaskID] = lease
	}
	ckpt.UpdatedAt = nowUTC.Format(time.RFC3339)
	if err := s.saveLocked(ckpt); err != nil {
		rollback()
		return err
	}
	s.persistedPRs += newlyOpenedPRs
	s.persistedSteps += stepsDelta
	s.persistedRepos += reposDelta
	return nil
}

func cloneTrackedPRWithPathMatch(pr TrackedPR, matchPath, replacePath string) TrackedPR {
	cp := pr
	if matchPath != "" && replacePath != "" && cp.RepoPath == matchPath {
		cp.RepoPath = replacePath
	}
	if pr.VerifiedInputs != nil {
		vi := *pr.VerifiedInputs
		vi.Targets = slices.Clone(vi.Targets)
		if matchPath != "" && replacePath != "" && vi.RepoPath == matchPath {
			vi.RepoPath = replacePath
		}
		cp.VerifiedInputs = &vi
	}
	if pr.HistoricalPRs != nil {
		cp.HistoricalPRs = slices.Clone(pr.HistoricalPRs)
	}
	return cp
}

func createTempRepoWorktree(ctx context.Context, repoPath, headSHA string) (tmpRoot, wtDir string, err error) {
	tmpRoot, err = os.MkdirTemp("", "latis-fleet-wt-*")
	if err != nil {
		return "", "", fmt.Errorf("create temp worktree dir: %w", err)
	}
	wtDir = filepath.Join(tmpRoot, "repo")
	cmd := gitutil.Command(ctx, repoPath, "worktree", "add", "--detach", wtDir, headSHA)
	if out, addErr := cmd.CombinedOutput(); addErr != nil {
		cleanupTempRepoWorktree(repoPath, tmpRoot, wtDir)
		return "", "", gitutil.FormatHelperError(fmt.Sprintf("git worktree add --detach %s", headSHA), addErr, string(out), gitutil.SafeGitCommand("worktree", "add", "--detach", wtDir, headSHA))
	}
	return tmpRoot, wtDir, nil
}

// cleanupTempRepoWorktree removes only the exact temporary worktree created by this worker,
// never invoking repository-wide `git worktree prune` so unrelated user worktrees stay registered.
func cleanupTempRepoWorktree(repoPath, tmpRoot, wtDir string) {
	if wtDir != "" {
		cmd := gitutil.Command(context.Background(), repoPath, "worktree", "remove", "--force", wtDir)
		if err := cmd.Run(); err != nil {
			removeOwnedWorktreeAdminEntry(context.Background(), repoPath, wtDir)
			_ = os.RemoveAll(wtDir)
		}
	}
	if tmpRoot != "" {
		_ = os.RemoveAll(tmpRoot)
	}
}

func removeOwnedWorktreeAdminEntry(ctx context.Context, repoRoot, wtDir string) {
	out, err := gitutil.Command(ctx, repoRoot, "rev-parse", "--git-common-dir").Output()
	if err != nil {
		return
	}
	commonDir := strings.TrimSpace(string(out))
	if commonDir == "" {
		return
	}
	if !filepath.IsAbs(commonDir) {
		commonDir = filepath.Join(repoRoot, commonDir)
	}
	worktreesDir := filepath.Join(commonDir, "worktrees")
	entries, readErr := os.ReadDir(worktreesDir)
	if readErr != nil {
		return
	}
	absWT, absErr := filepath.Abs(wtDir)
	if absErr != nil {
		absWT = wtDir
	}
	want := filepath.Clean(filepath.Join(absWT, ".git"))
	wantEval := ""
	if resolved, evalErr := filepath.EvalSymlinks(absWT); evalErr == nil {
		wantEval = filepath.Clean(filepath.Join(resolved, ".git"))
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		entryDir := filepath.Join(worktreesDir, entry.Name())
		raw, gErr := os.ReadFile(filepath.Join(entryDir, "gitdir"))
		if gErr != nil {
			continue
		}
		got := strings.TrimSpace(string(raw))
		if got == "" {
			continue
		}
		if !filepath.IsAbs(got) {
			got = filepath.Join(entryDir, got)
		}
		gotClean := filepath.Clean(got)
		gotEval := ""
		if resolved, evalErr := filepath.EvalSymlinks(filepath.Dir(gotClean)); evalErr == nil {
			gotEval = filepath.Clean(filepath.Join(resolved, filepath.Base(gotClean)))
		}
		if gotClean == want || (wantEval != "" && gotEval == wantEval) {
			_ = os.RemoveAll(entryDir)
			return
		}
	}
}

func applyRepoMigrationOutcomeLocked(
	ckpt *Checkpoint,
	w repoWork,
	priorRepos map[string]RepoCheckpoint,
	dryRun bool,
	absStateDir string,
	migSum *MigrateSummary,
	finalStatus RepoStatus,
	ranStep bool,
	detailMsg string,
	migErr error,
	nowFn func() time.Time,
) {
	rc := ckpt.Repos[w.target.ID]
	if w.priorStalled && !ranStep && migErr == nil && finalStatus == RepoBudgetDeferred {
		rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		ckpt.Repos[w.target.ID] = rc
		ckpt.UpdatedAt = rc.UpdatedAt
		return
	}
	if migSum != nil {
		rc.Migrate = migSum
	} else if migErr == nil && finalStatus == RepoCompleted && !dryRun && len(w.repoSteps) > 0 {
		needRebuild := rc.Migrate == nil ||
			rc.Migrate.DryRun ||
			rc.Migrate.StepsFailed > 0 ||
			rc.Migrate.StepsPlateau > 0 ||
			rc.Migrate.StepsVerified < len(w.repoSteps) ||
			(rc.Migrate.ReportPath != "" && !confinedArtifactMatchesDigest(absStateDir, rc.Migrate.ReportPath, rc.Migrate.ReportSHA256))
		if needRebuild {
			rebuilt := &MigrateSummary{
				StepsTotal:    len(w.repoSteps),
				StepsVerified: len(w.repoSteps),
			}
			if rc.Migrate != nil {
				rebuilt.Runner = rc.Migrate.Runner
				rebuilt.Challenger = rc.Migrate.Challenger
			} else if priorRC, hadPrior := priorRepos[w.target.ID]; hadPrior && priorRC.Migrate != nil {
				rebuilt.Runner = priorRC.Migrate.Runner
				rebuilt.Challenger = priorRC.Migrate.Challenger
			}
			rc.Migrate = rebuilt
		}
	}
	if migErr != nil {
		rc.Status = RepoFailed
		rc.Error = migErr.Error()
		rc.StalledHeadSHA = w.headSHA
	} else {
		if finalStatus == RepoCompleted && w.rolloutPending {
			finalStatus = RepoAwaitingRollout
		}
		rc.Status = finalStatus
		switch finalStatus {
		case RepoFailed, RepoPlateau:
			rc.StalledHeadSHA = w.headSHA
			rc.Error = detailMsg
		case RepoBudgetDeferred:
			rc.StalledHeadSHA = ""
			rc.Error = ""
			ckpt.Usage.ReposDeferred++
		case RepoAwaitingRollout:
			rc.StalledHeadSHA = ""
			if detailMsg != "" {
				rc.Error = detailMsg
			}
		default:
			rc.StalledHeadSHA = ""
			rc.Error = ""
		}
	}
	rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
	ckpt.Repos[w.target.ID] = rc
	ckpt.UpdatedAt = rc.UpdatedAt
}

func applyRepoMigrationOutcome(
	ckpt *Checkpoint,
	absStateDir string,
	w repoWork,
	priorRepos map[string]RepoCheckpoint,
	dryRun bool,
	migSum *MigrateSummary,
	finalStatus RepoStatus,
	ranStep bool,
	detailMsg string,
	migErr error,
	nowFn func() time.Time,
) error {
	applyRepoMigrationOutcomeLocked(ckpt, w, priorRepos, dryRun, absStateDir, migSum, finalStatus, ranStep, detailMsg, migErr, nowFn)
	return ckpt.Save(absStateDir)
}

func repoOpenPRCoverage(ckpt *Checkpoint, tgt RepoTarget, repoSteps []plan.Step, effMaxWave int, installGate bool, wantPack model.PackID) (hasAnyOpened, allInWaveOpened bool) {
	inWave := 0
	openedInWave := 0
	for _, s := range repoSteps {
		if s.Wave > effMaxWave {
			continue
		}
		inWave++
		if pr, ok := ckpt.PRs[PRKey(tgt.ID, s.ID)]; ok && pr.Status == PRStatusOpened &&
			(pr.RepoPath == "" || pr.RepoPath == tgt.Path) &&
			(pr.Branch == "" || pr.Branch == s.Branch) &&
			(pr.BaseBranch == "" || pr.BaseBranch == s.BaseBranch) {
			hasAnyOpened = true
			openedInWave++
		}
	}
	gateSatisfied := !installGate || inWave == 0
	if installGate && inWave > 0 {
		gateKey := installGatePRKey(tgt.ID, wantPack)
		wantGateBranch := installGateBranchForPack(wantPack)
		if pr, ok := ckpt.PRs[gateKey]; ok && pr.Status == PRStatusOpened &&
			(pr.RepoPath == "" || pr.RepoPath == tgt.Path) &&
			(pr.Branch == "" || pr.Branch == wantGateBranch) &&
			(pr.BaseBranch == "" || pr.BaseBranch == tgt.BaseBranch) {
			hasAnyOpened = true
			gateSatisfied = true
		}
	}
	return hasAnyOpened, (openedInWave == inWave && gateSatisfied)
}

func runConcurrentMigrations(
	ctx context.Context,
	opts Options,
	emitter *migrate.EventEmitter,
	tx *fleetCheckpointTx,
	candidates []repoWork,
	priorRepos map[string]RepoCheckpoint,
	resumed bool,
	concurrency int,
	useWorktree bool,
	nowFn func() time.Time,
) error {
	opts.Progress = wrapSyncWriter(opts.Progress)
	absStateDir := tx.absStateDir
	var (
		errMu       sync.Mutex
		firstErr    error
		pathMuMap   = map[string]*sync.Mutex{}
		wg          sync.WaitGroup
		sem         = make(chan struct{}, concurrency)
		liveLeases  = map[string]TaskLease{}
		ownerPrefix = newFleetOwnerPrefix()
	)
	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	defer func() {
		// Safety net: release any lease that was claimed but neither reconciled nor released.
		tx.mu.Lock()
		hasLive := len(liveLeases) > 0
		tx.mu.Unlock()
		if !hasLive {
			return
		}
		relCtx, cancelRel := cleanupLockContext(ctx)
		defer cancelRel()
		_ = tx.withLock(relCtx, func(ckpt *Checkpoint) error {
			now := nowFn()
			for id, lease := range liveLeases {
				_, _ = ckpt.ReleaseLease(ReleaseRequest{
					TaskID:       lease.TaskID,
					OwnerID:      lease.OwnerID,
					FencingToken: lease.FencingToken,
				}, now)
				delete(liveLeases, id)
			}
			return nil
		})
	}()

	getPathMu := func(repoPath string) *sync.Mutex {
		clean := filepath.Clean(repoPath)
		tx.mu.Lock()
		defer tx.mu.Unlock()
		mu, ok := pathMuMap[clean]
		if !ok {
			mu = &sync.Mutex{}
			pathMuMap[clean] = mu
		}
		return mu
	}

	// Process candidates strictly in deterministic sorted priority order on the dispatcher
	// goroutine so budget reservations and lease claims never race between sibling repos.
dispatchLoop:
	for i, w := range candidates {
		if runCtx.Err() != nil {
			break dispatchLoop
		}
		if len(w.repoSteps) == 0 {
			saveErr := tx.withLock(runCtx, func(ckpt *Checkpoint) error {
				rc := ckpt.Repos[w.target.ID]
				if w.rolloutPending {
					rc.Status = RepoAwaitingRollout
				} else {
					rc.Status = RepoCompleted
					rc.Error = ""
				}
				rc.StalledHeadSHA = ""
				rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
				ckpt.Repos[w.target.ID] = rc
				ckpt.UpdatedAt = rc.UpdatedAt
				return nil
			})
			if saveErr != nil {
				recordErr(saveErr)
				cancelRun()
				break dispatchLoop
			}
			continue
		}

		select {
		case sem <- struct{}{}:
		case <-runCtx.Done():
			break dispatchLoop
		}
		if runCtx.Err() != nil {
			<-sem
			break dispatchLoop
		}

		// Validate the original checkout before reserving a lease or creating a detached worktree.
		if useWorktree {
			if rootErr := gitutil.VerifyWorktreeRoot(runCtx, w.target.Path); rootErr != nil {
				saveErr := tx.withLock(runCtx, func(ckpt *Checkpoint) error {
					applyRepoMigrationOutcomeLocked(
						ckpt, w, priorRepos, opts.DryRun, absStateDir,
						nil, RepoFailed, false, "", fmt.Errorf("cannot migrate %s: %w", w.target.ID, rootErr), nowFn,
					)
					return nil
				})
				<-sem
				if saveErr != nil {
					recordErr(saveErr)
					cancelRun()
					break dispatchLoop
				}
				if opts.FailFast {
					cancelRun()
					break dispatchLoop
				}
				continue
			}
			dirty, ok := gitutil.WorkingTreeDirtyChecked(runCtx, w.target.Path)
			if !ok || dirty {
				msg := "working tree is dirty; commit or stash changes before concurrent migration"
				if !ok {
					msg = "cannot verify clean working tree before concurrent migration"
				}
				saveErr := tx.withLock(runCtx, func(ckpt *Checkpoint) error {
					applyRepoMigrationOutcomeLocked(
						ckpt, w, priorRepos, opts.DryRun, absStateDir,
						nil, RepoFailed, false, "", fmt.Errorf("cannot migrate %s: %s", w.target.ID, msg), nowFn,
					)
					return nil
				})
				<-sem
				if saveErr != nil {
					recordErr(saveErr)
					cancelRun()
					break dispatchLoop
				}
				if opts.FailFast {
					cancelRun()
					break dispatchLoop
				}
				continue
			}
		}

		effMaxWave := effectiveMaxWave(opts.Budget.MaxWave, w.target.Wave)
		inWaveSteps := 0
		for _, s := range w.repoSteps {
			if s.Wave <= effMaxWave {
				inWaveSteps++
			}
		}
		ownerID := fmt.Sprintf("%s-w%d-%s", ownerPrefix, i, w.target.ID)

		var (
			deferredMsg string
			deferred    bool
			lease       TaskLease
			snapshotPRs map[string]TrackedPR
			baseRepo    RepoCheckpoint
			ckptMeta    struct {
				version        string
				fleetName      string
				policy         string
				pack           model.PackID
				migrateEnabled bool
				dryRun         bool
				createdAt      string
				updatedAt      string
			}
		)
		skipDispatch, stopDispatch := func() (skip, stop bool) {
			unlock, ckpt, lockErr := tx.lockAndSync(runCtx)
			if lockErr != nil {
				<-sem
				recordErr(lockErr)
				cancelRun()
				return true, true
			}
			defer unlock()
			now := nowFn()
			ckpt.ReapExpiredLeases(now)
			// Stop dispatching on conflict without canceling unrelated in-flight repos.
			if conflict, hasConflict := ckpt.repoHasConflictingLease(w.target.ID, conflictCheckSteps(w.repoSteps, w.pol.EffectivePack()), now); hasConflict {
				<-sem
				recordErr(fmt.Errorf("%w: repo %s has active lease %s held by %q until %s (token=%d)",
					ErrLeaseConflict, w.target.ID, conflict.TaskID, conflict.OwnerID, conflict.ExpiresAt, conflict.FencingToken))
				return true, true
			}
			resRepos, resSteps, resPRs, sumErr := ckpt.sumLeaseReservations("", now)
			if sumErr != nil {
				<-sem
				recordErr(sumErr)
				cancelRun()
				return true, true
			}

			wantRepos := 1
			if opts.Budget.MaxRepos > 0 {
				remRepos := opts.Budget.MaxRepos - (ckpt.Usage.ReposMigrated + resRepos)
				if remRepos <= 0 {
					deferred = true
					deferredMsg = fmt.Sprintf("latis fleet: [%s] deferred (max_repos=%d reached)", w.target.ID, opts.Budget.MaxRepos)
					applyRepoMigrationOutcomeLocked(
						ckpt, w, priorRepos, opts.DryRun, absStateDir,
						nil, RepoBudgetDeferred, false, "", nil, nowFn,
					)
					saveErr := tx.saveLocked()
					<-sem
					if saveErr != nil {
						recordErr(saveErr)
						cancelRun()
						return true, true
					}
					return true, false
				}
				wantRepos = min(wantRepos, remRepos)
			}

			wantSteps := inWaveSteps
			if opts.Budget.MaxSteps > 0 {
				remSteps := opts.Budget.MaxSteps - (ckpt.Usage.StepsExecuted + resSteps)
				if remSteps <= 0 {
					deferred = true
					deferredMsg = fmt.Sprintf("latis fleet: [%s] deferred (max_steps=%d reached)", w.target.ID, opts.Budget.MaxSteps)
					applyRepoMigrationOutcomeLocked(
						ckpt, w, priorRepos, opts.DryRun, absStateDir,
						nil, RepoBudgetDeferred, false, "", nil, nowFn,
					)
					saveErr := tx.saveLocked()
					<-sem
					if saveErr != nil {
						recordErr(saveErr)
						cancelRun()
						return true, true
					}
					return true, false
				}
				wantSteps = min(wantSteps, remSteps)
			}

			wantPRs := 0
			if opts.OpenPRs && !opts.DryRun {
				wantPack := w.pol.EffectivePack()
				hasAnyOpened, allOpened := repoOpenPRCoverage(ckpt, w.target, w.repoSteps, effMaxWave, opts.InstallGate, wantPack)
				if allOpened {
					wantPRs = 0
				} else {
					wantPRs = wantSteps
					if opts.InstallGate && inWaveSteps > 0 {
						wantPRs++
					}
					if opts.Budget.MaxOpenPRs > 0 {
						remPRs := opts.Budget.MaxOpenPRs - (ckpt.activePRBudgetUsed() + resPRs)
						if remPRs <= 0 {
							if hasAnyOpened {
								// Allow in-place updates for already-opened PRs even when max_open_prs is full.
								wantPRs = 0
							} else {
								deferred = true
								deferredMsg = fmt.Sprintf("latis fleet: [%s] deferred (max_open_prs=%d reached)", w.target.ID, opts.Budget.MaxOpenPRs)
								applyRepoMigrationOutcomeLocked(
									ckpt, w, priorRepos, opts.DryRun, absStateDir,
									nil, RepoBudgetDeferred, false, "", nil, nowFn,
								)
								saveErr := tx.saveLocked()
								<-sem
								if saveErr != nil {
									recordErr(saveErr)
									cancelRun()
									return true, true
								}
								return true, false
							}
						} else {
							wantPRs = min(wantPRs, remPRs)
						}
					}
				}
			}

			var claimErr error
			lease, claimErr = ckpt.claimTaskWithOrigin(ClaimRequest{
				RepoID:        w.target.ID,
				StepID:        repoWideLeaseStepID,
				OwnerID:       ownerID,
				TTL:           fleetWorkerLeaseTTL,
				ReservedRepos: wantRepos,
				ReservedSteps: wantSteps,
				ReservedPRs:   wantPRs,
				WorktreePath:  w.target.Path,
			}, now, true)
			if claimErr != nil {
				<-sem
				recordErr(claimErr)
				if !errors.Is(claimErr, ErrLeaseConflict) {
					cancelRun()
				}
				return true, true
			}
			if saveErr := tx.saveLocked(); saveErr != nil {
				_, _ = ckpt.ReleaseLease(ReleaseRequest{
					TaskID:       lease.TaskID,
					OwnerID:      lease.OwnerID,
					FencingToken: lease.FencingToken,
				}, now)
				<-sem
				recordErr(saveErr)
				cancelRun()
				return true, true
			}
			liveLeases[lease.TaskID] = lease

			// Snapshot existing PRs belonging strictly to this repository.
			snapshotPRs = map[string]TrackedPR{}
			for key, pr := range ckpt.PRs {
				if pr.RepoID == w.target.ID {
					snapshotPRs[key] = pr
				}
			}
			baseRepo = ckpt.Repos[w.target.ID]
			ckptMeta.version = ckpt.Version
			ckptMeta.fleetName = ckpt.FleetName
			ckptMeta.policy = ckpt.Policy
			ckptMeta.pack = ckpt.Pack
			ckptMeta.migrateEnabled = ckpt.MigrateEnabled
			ckptMeta.dryRun = ckpt.DryRun
			ckptMeta.createdAt = ckpt.CreatedAt
			ckptMeta.updatedAt = ckpt.UpdatedAt
			return false, false
		}()
		if deferred {
			logFleetProgress(opts.Progress, "%s", deferredMsg)
		}
		if stopDispatch {
			break dispatchLoop
		}
		if skipDispatch {
			continue
		}

		work := w
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			pathMu := getPathMu(work.target.Path)
			pathMu.Lock()
			defer pathMu.Unlock()

			var (
				reconciled   bool
				workerDoneMu sync.Mutex
				workerDone   bool
				tmpRoot      string
				wtDir        = work.target.Path
				workerState  string
				migSum       *MigrateSummary
				finalStatus  RepoStatus
				ranStep      bool
				detailMsg    string
				migErr       error
				reportBytes  []byte
				workerCkpt   *Checkpoint
				hbErrMu      sync.Mutex
				hbErr        error
				hbDone       = make(chan struct{})
				hbStarted    bool
			)
			workerCtx, cancelWorker := context.WithCancel(runCtx)
			defer cancelWorker()

			stopHeartbeat := func() {
				if hbStarted {
					cancelWorker()
					<-hbDone
					hbStarted = false
				}
			}

			defer func() {
				if r := recover(); r != nil {
					migErr = fmt.Errorf("concurrent worker panic for %s: %v", work.target.ID, r)
					finalStatus = RepoFailed
				}
				// Ensure heartbeat stops cleanly and any un-reconciled lease is released.
				if !reconciled {
					workerDoneMu.Lock()
					workerDone = true
					workerDoneMu.Unlock()
					stopHeartbeat()
					relCtx, cancelRel := cleanupLockContext(ctx)
					defer cancelRel()
					saveErr := tx.withLock(relCtx, func(ckpt *Checkpoint) error {
						released := false
						if _, stillHeld := liveLeases[lease.TaskID]; stillHeld {
							_, relErr := ckpt.ReleaseLease(ReleaseRequest{
								TaskID:       lease.TaskID,
								OwnerID:      lease.OwnerID,
								FencingToken: lease.FencingToken,
							}, nowFn())
							delete(liveLeases, lease.TaskID)
							if relErr != nil {
								return relErr
							}
							released = true
						}
						if migErr != nil && released {
							applyRepoMigrationOutcomeLocked(
								ckpt, work, priorRepos, opts.DryRun, absStateDir,
								nil, RepoFailed, false, "", migErr, nowFn,
							)
						}
						return nil
					})
					if saveErr != nil {
						recordErr(saveErr)
						cancelRun()
					} else if migErr != nil && opts.FailFast {
						cancelRun()
					}
				} else {
					stopHeartbeat()
				}
				if useWorktree && work.headSHA != "" && tmpRoot != "" {
					cleanupTempRepoWorktree(work.target.Path, tmpRoot, wtDir)
				} else if tmpRoot != "" {
					_ = os.RemoveAll(tmpRoot)
				}
			}()

			// Start lease renewal before creating the temp worktree so slow checkouts cannot expire the lease.
			hbStarted = true
			go func() {
				defer close(hbDone)
				interval := max(fleetWorkerLeaseTTL/3, 50*time.Millisecond)
				ticker := time.NewTicker(interval)
				defer ticker.Stop()
				for {
					select {
					case <-workerCtx.Done():
						return
					case <-ticker.C:
						unlockHB, ckptHB, hbLockErr := tx.lockAndSync(workerCtx)
						if hbLockErr != nil {
							hbErrMu.Lock()
							hbErr = hbLockErr
							hbErrMu.Unlock()
							cancelWorker()
							return
						}
						workerDoneMu.Lock()
						done := workerDone
						workerDoneMu.Unlock()
						if done {
							unlockHB()
							return
						}
						_, rErr := ckptHB.RenewLease(RenewRequest{
							TaskID:       lease.TaskID,
							OwnerID:      lease.OwnerID,
							FencingToken: lease.FencingToken,
							TTL:          fleetWorkerLeaseTTL,
						}, nowFn())
						if rErr == nil {
							rErr = tx.saveLocked()
						}
						unlockHB()
						if rErr != nil {
							hbErrMu.Lock()
							hbErr = rErr
							hbErrMu.Unlock()
							cancelWorker()
							return
						}
					}
				}
			}()

			// Create isolated temp worktree (when concurrent non-dry-run) and private worker state dir.
			if useWorktree && work.headSHA != "" {
				var wtErr error
				tmpRoot, wtDir, wtErr = createTempRepoWorktree(workerCtx, work.target.Path, work.headSHA)
				if wtErr != nil {
					migErr = wtErr
					finalStatus = RepoFailed
					workerDoneMu.Lock()
					workerDone = true
					workerDoneMu.Unlock()
					stopHeartbeat()
					relCtx, cancelRel := cleanupLockContext(ctx)
					saveErr := tx.withLock(relCtx, func(ckpt *Checkpoint) error {
						_, relErr := ckpt.ReleaseLease(ReleaseRequest{
							TaskID:       lease.TaskID,
							OwnerID:      lease.OwnerID,
							FencingToken: lease.FencingToken,
						}, nowFn())
						delete(liveLeases, lease.TaskID)
						if relErr != nil {
							return relErr
						}
						applyRepoMigrationOutcomeLocked(
							ckpt, work, priorRepos, opts.DryRun, absStateDir,
							nil, RepoFailed, false, "", wtErr, nowFn,
						)
						return nil
					})
					cancelRel()
					reconciled = true
					if saveErr != nil {
						recordErr(saveErr)
						cancelRun()
					} else if opts.FailFast {
						cancelRun()
					}
					return
				}
				workerState = filepath.Join(tmpRoot, "state")
			} else {
				var mkErr error
				tmpRoot, mkErr = os.MkdirTemp("", "latis-fleet-state-*")
				if mkErr != nil {
					migErr = fmt.Errorf("create worker state dir: %w", mkErr)
					finalStatus = RepoFailed
					workerDoneMu.Lock()
					workerDone = true
					workerDoneMu.Unlock()
					stopHeartbeat()
					relCtx, cancelRel := cleanupLockContext(ctx)
					saveErr := tx.withLock(relCtx, func(ckpt *Checkpoint) error {
						_, relErr := ckpt.ReleaseLease(ReleaseRequest{
							TaskID:       lease.TaskID,
							OwnerID:      lease.OwnerID,
							FencingToken: lease.FencingToken,
						}, nowFn())
						delete(liveLeases, lease.TaskID)
						if relErr != nil {
							return relErr
						}
						applyRepoMigrationOutcomeLocked(
							ckpt, work, priorRepos, opts.DryRun, absStateDir,
							nil, RepoFailed, false, "", migErr, nowFn,
						)
						return nil
					})
					cancelRel()
					reconciled = true
					if saveErr != nil {
						recordErr(saveErr)
						cancelRun()
					} else if opts.FailFast {
						cancelRun()
					}
					return
				}
				workerState = filepath.Join(tmpRoot, "state")
			}

			// Prepare isolated worker checkpoint; only rewrite RepoPath for PRs matching this exact checkout.
			workerCkpt = &Checkpoint{
				Version:        ckptMeta.version,
				FleetName:      ckptMeta.fleetName,
				Policy:         ckptMeta.policy,
				Pack:           ckptMeta.pack,
				StateDir:       workerState,
				MigrateEnabled: ckptMeta.migrateEnabled,
				DryRun:         ckptMeta.dryRun,
				CreatedAt:      ckptMeta.createdAt,
				UpdatedAt:      ckptMeta.updatedAt,
				Repos:          map[string]RepoCheckpoint{work.target.ID: baseRepo},
				PRs:            map[string]TrackedPR{},
				Leases:         map[string]TaskLease{},
			}
			for key, pr := range snapshotPRs {
				workerCkpt.PRs[key] = cloneTrackedPRWithPathMatch(pr, work.target.Path, wtDir)
			}
			workerExistingActivePRs := workerCkpt.CountActiveBudgetPRs()

			workerOpts := opts
			workerOpts.StateDir = workerState
			workerOpts.Budget = Budget{
				MaxWave:  opts.Budget.MaxWave,
				MaxRepos: lease.ReservedRepos,
				MaxSteps: lease.ReservedSteps,
			}
			if opts.OpenPRs && !opts.DryRun && opts.Budget.MaxOpenPRs > 0 {
				workerOpts.Budget.MaxOpenPRs = workerExistingActivePRs + lease.ReservedPRs
			}
			workerCkpt.Budget = workerOpts.Budget

			sharedSync := &sharedCheckpointSync{
				tx:            tx,
				mu:            &tx.mu,
				ckpt:          tx.ckpt,
				absStateDir:   absStateDir,
				leaseTaskID:   lease.TaskID,
				ownerID:       lease.OwnerID,
				fencingToken:  lease.FencingToken,
				canonicalPath: work.target.Path,
				worktreePath:  wtDir,
			}

			workerTarget := work.target
			workerTarget.Path = wtDir
			workerMigKey := work.migKey
			workerMigKey.RepoPath = wtDir

			migSum, finalStatus, ranStep, detailMsg, migErr = executeBudgetedRepoMigrationWithSync(
				workerCtx, workerOpts, emitter, workerState, workerCkpt, sharedSync,
				workerTarget, work.pol, work.headSHA, work.scanRes, work.repoSteps, effMaxWave, workerMigKey, resumed, nowFn,
			)

			if migSum != nil && migSum.ReportPath != "" {
				if data, readErr := readConfinedArtifact(workerState, migSum.ReportPath, maxCheckpointBytes); readErr == nil {
					reportBytes = data
				} else if migErr == nil {
					migErr = fmt.Errorf("read worker report %s: %w", migSum.ReportPath, readErr)
					finalStatus = RepoFailed
				}
			}

			// Reconcile immediately under tx.mu + stateDirLockRelPath while the heartbeat stays
			// live until commit completes, eliminating any expiry window between execution and commit.
			// Validate the fencing token against freshly reloaded disk state before publishing
			// reportBytes so a stale/expired/stolen worker cannot overwrite shared migration evidence.
			recCtx, cancelRec := cleanupLockContext(ctx)
			recErr := func() error {
				unlockRec, ckptRec, recLockErr := tx.lockAndSync(recCtx)
				if recLockErr != nil {
					return recLockErr
				}
				defer unlockRec()
				workerDoneMu.Lock()
				workerDone = true
				workerDoneMu.Unlock()

				hbErrMu.Lock()
				renewErr := hbErr
				hbErrMu.Unlock()
				if migErr == nil && renewErr != nil {
					migErr = fmt.Errorf("lease renewal failed for %s: %w", work.target.ID, renewErr)
					finalStatus = RepoFailed
				}

				reconcileNow := nowFn()
				if valErr := sharedSync.validateLeaseLocked(reconcileNow); valErr != nil {
					delete(liveLeases, lease.TaskID)
					return fmt.Errorf("reconcile leased result for %s: %w", work.target.ID, valErr)
				}

				if reportBytes != nil && migSum != nil && migSum.ReportPath != "" {
					if writeErr := writeConfinedArtifact(absStateDir, migSum.ReportPath, reportBytes); writeErr != nil {
						_, _ = ckptRec.ReleaseLease(ReleaseRequest{
							TaskID:       lease.TaskID,
							OwnerID:      lease.OwnerID,
							FencingToken: lease.FencingToken,
						}, reconcileNow)
						delete(liveLeases, lease.TaskID)
						_ = tx.saveLocked()
						return writeErr
					}
				}

				reposToCommit := max(0, workerCkpt.Usage.ReposMigrated-sharedSync.persistedRepos)
				stepsToCommit := max(0, workerCkpt.Usage.StepsExecuted-sharedSync.persistedSteps)
				prsToCommit := max(0, workerCkpt.Usage.PRsOpened-sharedSync.persistedPRs)
				_, recTaskErr := ckptRec.ReconcileTaskResult(ReconcileRequest{
					TaskID:                lease.TaskID,
					OwnerID:               lease.OwnerID,
					FencingToken:          lease.FencingToken,
					ReposUsed:             reposToCommit,
					StepsUsed:             stepsToCommit,
					PRsUsed:               prsToCommit,
					SkipStandalonePRCount: true,
				}, reconcileNow)
				delete(liveLeases, lease.TaskID)
				if recTaskErr != nil {
					return fmt.Errorf("reconcile leased result for %s: %w", work.target.ID, recTaskErr)
				}

				// Restore canonical repo path strictly for PRs recorded against this worker's temp worktree.
				prKeys := make([]string, 0, len(workerCkpt.PRs))
				for k := range workerCkpt.PRs {
					prKeys = append(prKeys, k)
				}
				sort.Strings(prKeys)
				for _, k := range prKeys {
					ckptRec.PRs[k] = cloneTrackedPRWithPathMatch(workerCkpt.PRs[k], wtDir, work.target.Path)
				}
				applyRepoMigrationOutcomeLocked(
					ckptRec, work, priorRepos, opts.DryRun, absStateDir,
					migSum, finalStatus, ranStep, detailMsg, migErr, nowFn,
				)
				return tx.saveLocked()
			}()
			cancelRec()
			stopHeartbeat()
			reconciled = true

			if recErr != nil {
				recordErr(recErr)
				cancelRun()
				return
			}
			if opts.FailFast && (migErr != nil || finalStatus == RepoFailed || finalStatus == RepoPlateau) {
				cancelRun()
			}
		}()
	}

	wg.Wait()

	if firstErr != nil {
		return firstErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}
