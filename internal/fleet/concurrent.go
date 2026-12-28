package fleet

import (
	"context"
	"fmt"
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

// sharedCheckpointSync bridges a concurrent worker's isolated checkpoint back to the
// shared locked checkpoint for crash-safe pre-create/pre-update PR persistence.
type sharedCheckpointSync struct {
	mu            *sync.Mutex
	ckpt          *Checkpoint
	absStateDir   string
	leaseTaskID   string
	ownerID       string
	fencingToken  uint64
	canonicalPath string
	worktreePath  string
	persistedPRs  int
}

func (s *sharedCheckpointSync) validateLeaseLocked(now time.Time) error {
	cur, ok := s.ckpt.Leases[s.leaseTaskID]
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
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.persistedPRs
}

func (s *sharedCheckpointSync) persistPendingPR(key string, pr TrackedPR, hadPending bool, nowFn func() time.Time) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return err
	}

	prev, existed := s.ckpt.PRs[key]
	prevUpdatedAt := s.ckpt.UpdatedAt
	prevPRsOpened := s.ckpt.Usage.PRsOpened
	lease, hasLease := s.ckpt.Leases[s.leaseTaskID]
	prevLease := lease
	decrementedLeasePR := false
	incrementedPRsOpened := false

	sharedPR := cloneTrackedPRWithPathMatch(pr, s.worktreePath, s.canonicalPath)
	if !hadPending {
		if hasLease && lease.ReservedPRs > 0 {
			lease.ReservedPRs--
			s.ckpt.Leases[s.leaseTaskID] = lease
			decrementedLeasePR = true
		} else if s.ckpt.Budget.MaxOpenPRs > 0 {
			_, _, otherResPRs, sumErr := s.ckpt.sumLeaseReservations(s.leaseTaskID, nowUTC)
			if sumErr != nil {
				return sumErr
			}
			if err := checkBoundedSum("max_open_prs", s.ckpt.Budget.MaxOpenPRs, s.ckpt.activePRBudgetUsed(), otherResPRs, 1); err != nil {
				return err
			}
		}
		s.ckpt.Usage.PRsOpened++
		incrementedPRsOpened = true
	}
	s.ckpt.PRs[key] = sharedPR
	s.ckpt.UpdatedAt = nowUTC.Format(time.RFC3339)
	if err := s.ckpt.Save(s.absStateDir); err != nil {
		if existed {
			s.ckpt.PRs[key] = prev
		} else {
			delete(s.ckpt.PRs, key)
		}
		if decrementedLeasePR {
			s.ckpt.Leases[s.leaseTaskID] = prevLease
		}
		if incrementedPRsOpened {
			s.ckpt.Usage.PRsOpened = prevPRsOpened
		}
		s.ckpt.UpdatedAt = prevUpdatedAt
		return err
	}
	if incrementedPRsOpened {
		s.persistedPRs++
	}
	return nil
}

func (s *sharedCheckpointSync) persistPendingUpdate(key, targetSHA string, workerPR TrackedPR, hasWorkerPR bool, nowFn func() time.Time) error {
	if s == nil || strings.TrimSpace(targetSHA) == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return err
	}

	prev, existed := s.ckpt.PRs[key]
	prevUpdatedAt := s.ckpt.UpdatedAt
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
	s.ckpt.PRs[key] = next
	s.ckpt.UpdatedAt = next.UpdatedAt
	if err := s.ckpt.Save(s.absStateDir); err != nil {
		if existed {
			s.ckpt.PRs[key] = prev
		} else {
			delete(s.ckpt.PRs, key)
		}
		s.ckpt.UpdatedAt = prevUpdatedAt
		return err
	}
	return nil
}

func (s *sharedCheckpointSync) recordPushedOriginSHA(key, pushedSHA string, nowFn func() time.Time) {
	if s == nil || strings.TrimSpace(pushedSHA) == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	nowUTC := nowFn().UTC()
	if err := s.validateLeaseLocked(nowUTC); err != nil {
		return
	}
	cur, ok := s.ckpt.PRs[key]
	if !ok || cur.PendingCreateSHA == "" {
		return
	}
	cur.OriginCommitSHA = strings.TrimSpace(pushedSHA)
	cur.UpdatedAt = nowUTC.Format(time.RFC3339)
	s.ckpt.PRs[key] = cur
	s.ckpt.UpdatedAt = cur.UpdatedAt
	_ = s.ckpt.Save(s.absStateDir)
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
		return "", "", fmt.Errorf("git worktree add --detach %s: %w (%s)", headSHA, addErr, compactReason(string(out)))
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
	rc := ckpt.Repos[w.target.ID]
	if w.priorStalled && !ranStep && migErr == nil && finalStatus == RepoBudgetDeferred {
		rc.UpdatedAt = nowFn().UTC().Format(time.RFC3339)
		ckpt.Repos[w.target.ID] = rc
		ckpt.UpdatedAt = rc.UpdatedAt
		return ckpt.Save(absStateDir)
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
	absStateDir string,
	ckpt *Checkpoint,
	candidates []repoWork,
	priorRepos map[string]RepoCheckpoint,
	resumed bool,
	concurrency int,
	nowFn func() time.Time,
) error {
	var (
		ckptMu      sync.Mutex
		errMu       sync.Mutex
		firstErr    error
		pathMuMap   = map[string]*sync.Mutex{}
		wg          sync.WaitGroup
		sem         = make(chan struct{}, concurrency)
		liveLeases  = map[string]TaskLease{}
		ownerPrefix = fmt.Sprintf("fleet-pid%d", os.Getpid())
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
		ckptMu.Lock()
		if len(liveLeases) > 0 {
			now := nowFn()
			for id, lease := range liveLeases {
				_, _ = ckpt.ReleaseLease(ReleaseRequest{
					TaskID:       lease.TaskID,
					OwnerID:      lease.OwnerID,
					FencingToken: lease.FencingToken,
				}, now)
				delete(liveLeases, id)
			}
			_ = ckpt.Save(absStateDir)
		}
		ckptMu.Unlock()
	}()

	getPathMu := func(repoPath string) *sync.Mutex {
		clean := filepath.Clean(repoPath)
		ckptMu.Lock()
		defer ckptMu.Unlock()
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
			ckptMu.Lock()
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
			saveErr := ckpt.Save(absStateDir)
			ckptMu.Unlock()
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
		if !opts.DryRun {
			if rootErr := gitutil.VerifyWorktreeRoot(runCtx, w.target.Path); rootErr != nil {
				ckptMu.Lock()
				saveErr := applyRepoMigrationOutcome(
					ckpt, absStateDir, w, priorRepos, opts.DryRun,
					nil, RepoFailed, false, "", fmt.Errorf("cannot migrate %s: %w", w.target.ID, rootErr), nowFn,
				)
				ckptMu.Unlock()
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
				ckptMu.Lock()
				saveErr := applyRepoMigrationOutcome(
					ckpt, absStateDir, w, priorRepos, opts.DryRun,
					nil, RepoFailed, false, "", fmt.Errorf("cannot migrate %s: %s", w.target.ID, msg), nowFn,
				)
				ckptMu.Unlock()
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

		ckptMu.Lock()
		now := nowFn()
		ckpt.ReapExpiredLeases(now)
		// Reject executing a repo when another owner holds an active repo-wide or step lease.
		if conflict, hasConflict := ckpt.repoHasConflictingLease(w.target.ID, conflictCheckSteps(w.repoSteps, w.pol.EffectivePack()), now); hasConflict {
			ckptMu.Unlock()
			<-sem
			recordErr(fmt.Errorf("%w: repo %s has active lease %s held by %q until %s (token=%d)",
				ErrLeaseConflict, w.target.ID, conflict.TaskID, conflict.OwnerID, conflict.ExpiresAt, conflict.FencingToken))
			cancelRun()
			break dispatchLoop
		}
		resRepos, resSteps, resPRs, sumErr := ckpt.sumLeaseReservations("", now)
		if sumErr != nil {
			ckptMu.Unlock()
			<-sem
			recordErr(sumErr)
			cancelRun()
			break dispatchLoop
		}

		wantRepos := 1
		if opts.Budget.MaxRepos > 0 {
			remRepos := opts.Budget.MaxRepos - (ckpt.Usage.ReposMigrated + resRepos)
			if remRepos <= 0 {
				saveErr := applyRepoMigrationOutcome(
					ckpt, absStateDir, w, priorRepos, opts.DryRun,
					nil, RepoBudgetDeferred, false, "", nil, nowFn,
				)
				ckptMu.Unlock()
				<-sem
				logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_repos=%d reached)", w.target.ID, opts.Budget.MaxRepos)
				if saveErr != nil {
					recordErr(saveErr)
					cancelRun()
					break dispatchLoop
				}
				continue
			}
			wantRepos = min(wantRepos, remRepos)
		}

		wantSteps := inWaveSteps
		if opts.Budget.MaxSteps > 0 {
			remSteps := opts.Budget.MaxSteps - (ckpt.Usage.StepsExecuted + resSteps)
			if remSteps <= 0 {
				saveErr := applyRepoMigrationOutcome(
					ckpt, absStateDir, w, priorRepos, opts.DryRun,
					nil, RepoBudgetDeferred, false, "", nil, nowFn,
				)
				ckptMu.Unlock()
				<-sem
				logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_steps=%d reached)", w.target.ID, opts.Budget.MaxSteps)
				if saveErr != nil {
					recordErr(saveErr)
					cancelRun()
					break dispatchLoop
				}
				continue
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
							saveErr := applyRepoMigrationOutcome(
								ckpt, absStateDir, w, priorRepos, opts.DryRun,
								nil, RepoBudgetDeferred, false, "", nil, nowFn,
							)
							ckptMu.Unlock()
							<-sem
							logFleetProgress(opts.Progress, "latis fleet: [%s] deferred (max_open_prs=%d reached)", w.target.ID, opts.Budget.MaxOpenPRs)
							if saveErr != nil {
								recordErr(saveErr)
								cancelRun()
								break dispatchLoop
							}
							continue
						}
					} else {
						wantPRs = min(wantPRs, remPRs)
					}
				}
			}
		}

		lease, claimErr := ckpt.ClaimTask(ClaimRequest{
			RepoID:        w.target.ID,
			StepID:        repoWideLeaseStepID,
			OwnerID:       ownerID,
			TTL:           fleetWorkerLeaseTTL,
			ReservedRepos: wantRepos,
			ReservedSteps: wantSteps,
			ReservedPRs:   wantPRs,
			WorktreePath:  w.target.Path,
		}, now)
		if claimErr != nil {
			ckptMu.Unlock()
			<-sem
			recordErr(claimErr)
			cancelRun()
			break dispatchLoop
		}
		if saveErr := ckpt.Save(absStateDir); saveErr != nil {
			_, _ = ckpt.ReleaseLease(ReleaseRequest{
				TaskID:       lease.TaskID,
				OwnerID:      lease.OwnerID,
				FencingToken: lease.FencingToken,
			}, now)
			ckptMu.Unlock()
			<-sem
			recordErr(saveErr)
			cancelRun()
			break dispatchLoop
		}
		liveLeases[lease.TaskID] = lease

		// Snapshot existing PRs belonging strictly to this repository.
		snapshotPRs := map[string]TrackedPR{}
		for key, pr := range ckpt.PRs {
			if pr.RepoID == w.target.ID {
				snapshotPRs[key] = pr
			}
		}
		baseRepoCkpt := ckpt.Repos[w.target.ID]
		ckptMeta := struct {
			version        string
			fleetName      string
			policy         string
			pack           model.PackID
			migrateEnabled bool
			dryRun         bool
			createdAt      string
			updatedAt      string
		}{
			version:        ckpt.Version,
			fleetName:      ckpt.FleetName,
			policy:         ckpt.Policy,
			pack:           ckpt.Pack,
			migrateEnabled: ckpt.MigrateEnabled,
			dryRun:         ckpt.DryRun,
			createdAt:      ckpt.CreatedAt,
			updatedAt:      ckpt.UpdatedAt,
		}
		ckptMu.Unlock()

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
					ckptMu.Lock()
					if _, stillHeld := liveLeases[lease.TaskID]; stillHeld {
						_, _ = ckpt.ReleaseLease(ReleaseRequest{
							TaskID:       lease.TaskID,
							OwnerID:      lease.OwnerID,
							FencingToken: lease.FencingToken,
						}, nowFn())
						delete(liveLeases, lease.TaskID)
					}
					if migErr != nil {
						if saveErr := applyRepoMigrationOutcome(
							ckpt, absStateDir, work, priorRepos, opts.DryRun,
							nil, RepoFailed, false, "", migErr, nowFn,
						); saveErr != nil {
							recordErr(saveErr)
							cancelRun()
						} else if opts.FailFast {
							cancelRun()
						}
					} else {
						_ = ckpt.Save(absStateDir)
					}
					ckptMu.Unlock()
				} else {
					stopHeartbeat()
				}
				if !opts.DryRun && work.headSHA != "" && tmpRoot != "" {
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
						ckptMu.Lock()
						workerDoneMu.Lock()
						done := workerDone
						workerDoneMu.Unlock()
						if done {
							ckptMu.Unlock()
							return
						}
						_, rErr := ckpt.RenewLease(RenewRequest{
							TaskID:       lease.TaskID,
							OwnerID:      lease.OwnerID,
							FencingToken: lease.FencingToken,
							TTL:          fleetWorkerLeaseTTL,
						}, nowFn())
						if rErr == nil {
							rErr = ckpt.Save(absStateDir)
						}
						ckptMu.Unlock()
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

			// Create isolated temp worktree and worker state dir.
			if !opts.DryRun && work.headSHA != "" {
				var wtErr error
				tmpRoot, wtDir, wtErr = createTempRepoWorktree(workerCtx, work.target.Path, work.headSHA)
				if wtErr != nil {
					migErr = wtErr
					finalStatus = RepoFailed
					workerDoneMu.Lock()
					workerDone = true
					workerDoneMu.Unlock()
					stopHeartbeat()
					ckptMu.Lock()
					_, _ = ckpt.ReleaseLease(ReleaseRequest{
						TaskID:       lease.TaskID,
						OwnerID:      lease.OwnerID,
						FencingToken: lease.FencingToken,
					}, nowFn())
					delete(liveLeases, lease.TaskID)
					saveErr := applyRepoMigrationOutcome(
						ckpt, absStateDir, work, priorRepos, opts.DryRun,
						nil, RepoFailed, false, "", wtErr, nowFn,
					)
					ckptMu.Unlock()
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
					ckptMu.Lock()
					_, _ = ckpt.ReleaseLease(ReleaseRequest{
						TaskID:       lease.TaskID,
						OwnerID:      lease.OwnerID,
						FencingToken: lease.FencingToken,
					}, nowFn())
					delete(liveLeases, lease.TaskID)
					saveErr := applyRepoMigrationOutcome(
						ckpt, absStateDir, work, priorRepos, opts.DryRun,
						nil, RepoFailed, false, "", migErr, nowFn,
					)
					ckptMu.Unlock()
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
				Repos:          map[string]RepoCheckpoint{work.target.ID: baseRepoCkpt},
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
				mu:            &ckptMu,
				ckpt:          ckpt,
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

			// Reconcile immediately under ckptMu while the heartbeat stays live until commit
			// completes, eliminating any expiry window between execution completion and commit.
			// Validate the fencing token before publishing reportBytes so a stale/expired worker
			// cannot overwrite shared migration evidence.
			ckptMu.Lock()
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
				_ = ckpt.Save(absStateDir)
				ckptMu.Unlock()
				stopHeartbeat()
				reconciled = true
				recordErr(fmt.Errorf("reconcile leased result for %s: %w", work.target.ID, valErr))
				cancelRun()
				return
			}

			if reportBytes != nil && migSum != nil && migSum.ReportPath != "" {
				if writeErr := writeConfinedArtifact(absStateDir, migSum.ReportPath, reportBytes); writeErr != nil {
					_, _ = ckpt.ReleaseLease(ReleaseRequest{
						TaskID:       lease.TaskID,
						OwnerID:      lease.OwnerID,
						FencingToken: lease.FencingToken,
					}, reconcileNow)
					delete(liveLeases, lease.TaskID)
					_ = ckpt.Save(absStateDir)
					ckptMu.Unlock()
					stopHeartbeat()
					reconciled = true
					recordErr(writeErr)
					cancelRun()
					return
				}
			}

			prsToCommit := max(0, workerCkpt.Usage.PRsOpened-sharedSync.persistedPRs)
			_, recErr := ckpt.ReconcileTaskResult(ReconcileRequest{
				TaskID:                lease.TaskID,
				OwnerID:               lease.OwnerID,
				FencingToken:          lease.FencingToken,
				ReposUsed:             workerCkpt.Usage.ReposMigrated,
				StepsUsed:             workerCkpt.Usage.StepsExecuted,
				PRsUsed:               prsToCommit,
				SkipStandalonePRCount: true,
			}, reconcileNow)
			delete(liveLeases, lease.TaskID)
			if recErr != nil {
				_ = ckpt.Save(absStateDir)
				ckptMu.Unlock()
				stopHeartbeat()
				reconciled = true
				recordErr(fmt.Errorf("reconcile leased result for %s: %w", work.target.ID, recErr))
				cancelRun()
				return
			}

			// Restore canonical repo path strictly for PRs recorded against this worker's temp worktree.
			prKeys := make([]string, 0, len(workerCkpt.PRs))
			for k := range workerCkpt.PRs {
				prKeys = append(prKeys, k)
			}
			sort.Strings(prKeys)
			for _, k := range prKeys {
				ckpt.PRs[k] = cloneTrackedPRWithPathMatch(workerCkpt.PRs[k], wtDir, work.target.Path)
			}
			saveErr := applyRepoMigrationOutcome(
				ckpt, absStateDir, work, priorRepos, opts.DryRun,
				migSum, finalStatus, ranStep, detailMsg, migErr, nowFn,
			)
			ckptMu.Unlock()
			stopHeartbeat()
			reconciled = true

			if saveErr != nil {
				recordErr(saveErr)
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
