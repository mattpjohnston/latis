package fleet

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
)

func TestSharedCheckpointSyncAndPathProvenance(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	stateDir := t.TempDir()
	var mu sync.Mutex
	ckpt := NewCheckpoint("sync-fleet", "nsa-hybrid-2026", stateDir, Budget{MaxRepos: 1, MaxSteps: 1, MaxOpenPRs: 1}, t0)
	lease, err := ckpt.ClaimTask(ClaimRequest{
		RepoID:        "svc-a",
		StepID:        repoWideLeaseStepID,
		OwnerID:       "w0",
		TTL:           5 * time.Minute,
		ReservedRepos: 1,
		ReservedSteps: 1,
		ReservedPRs:   1,
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if saveErr := ckpt.Save(stateDir); saveErr != nil {
		t.Fatal(saveErr)
	}

	syncBridge := &sharedCheckpointSync{
		mu:            &mu,
		ckpt:          ckpt,
		absStateDir:   stateDir,
		leaseTaskID:   lease.TaskID,
		ownerID:       lease.OwnerID,
		fencingToken:  lease.FencingToken,
		canonicalPath: "/canonical/svc-a",
		worktreePath:  "/tmp/wt/repo",
	}

	// 1. Pre-create pending PR persists immediately to the shared checkpoint on disk
	//    with canonical RepoPath, moving the PR slot from lease.ReservedPRs to Usage.PRsOpened.
	pendingPR := TrackedPR{
		Key:              "svc-a/w2-tls-proxy",
		RepoID:           "svc-a",
		RepoPath:         "/tmp/wt/repo",
		StepID:           "w2-tls-proxy",
		Wave:             2,
		Branch:           "pqc/w2-tls-proxy",
		BaseBranch:       "main",
		PendingCreateSHA: "abcdef1234567890",
		Status:           PRStatusLocalBranch,
		VerifiedInputs:   &MigrationInputKey{RepoPath: "/tmp/wt/repo"},
		UpdatedAt:        t0.Format(time.RFC3339),
	}
	if pErr := syncBridge.persistPendingPR(pendingPR.Key, pendingPR, false, func() time.Time { return t0 }); pErr != nil {
		t.Fatalf("persistPendingPR: %v", pErr)
	}

	onDisk, loadErr := LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	gotPending, ok := onDisk.PRs[pendingPR.Key]
	if !ok || gotPending.PendingCreateSHA != "abcdef1234567890" || gotPending.RepoPath != "/canonical/svc-a" ||
		gotPending.VerifiedInputs == nil || gotPending.VerifiedInputs.RepoPath != "/canonical/svc-a" {
		t.Fatalf("unexpected shared pending PR on disk: %+v", gotPending)
	}
	if onDisk.Leases[lease.TaskID].ReservedPRs != 0 || onDisk.Usage.PRsOpened != 1 || syncBridge.persistedCount() != 1 {
		t.Fatalf("expected PR reservation moved without double-counting: lease=%+v usage=%+v persisted=%d",
			onDisk.Leases[lease.TaskID], onDisk.Usage, syncBridge.persistedCount())
	}

	// Reconciling with PRsUsed adjusted by persistedCount() succeeds at exact MaxOpenPRs == 1.
	prsToCommit := max(0, 1-syncBridge.persistedCount())
	if _, recErr := ckpt.ReconcileTaskResult(ReconcileRequest{
		TaskID:       lease.TaskID,
		OwnerID:      lease.OwnerID,
		FencingToken: lease.FencingToken,
		ReposUsed:    1,
		StepsUsed:    1,
		PRsUsed:      prsToCommit,
	}, t0.Add(10*time.Second)); recErr != nil {
		t.Fatalf("ReconcileTaskResult after shared pending PR sync failed: %v", recErr)
	}

	// 2. cloneTrackedPRWithPathMatch never relabels a PR from a different checkout.
	otherPR := TrackedPR{
		Key:            "svc-a/w1-runtime-floors",
		RepoID:         "svc-a",
		RepoPath:       "/other/checkout",
		StepID:         "w1-runtime-floors",
		VerifiedInputs: &MigrationInputKey{RepoPath: "/other/checkout"},
	}
	cloned := cloneTrackedPRWithPathMatch(otherPR, "/tmp/wt/repo", "/canonical/svc-a")
	if cloned.RepoPath != "/other/checkout" || cloned.VerifiedInputs.RepoPath != "/other/checkout" {
		t.Fatalf("cloneTrackedPRWithPathMatch relabeled foreign checkout PR: %+v", cloned)
	}

	// 3. repoOpenPRCoverage recognizes an already-opened PR so MaxOpenPRs=full allows in-place update.
	steps := []plan.Step{{ID: "w2-tls-proxy", Wave: 2, Branch: "pqc/w2-tls-proxy", BaseBranch: "main"}}
	ckpt.PRs["svc-a/w2-tls-proxy"] = TrackedPR{
		Key: "svc-a/w2-tls-proxy", RepoID: "svc-a", RepoPath: "/canonical/svc-a",
		StepID: "w2-tls-proxy", Branch: "pqc/w2-tls-proxy", BaseBranch: "main",
		Status: PRStatusOpened, PRURL: "https://example.invalid/pr/1",
	}
	hasAny, allOpened := repoOpenPRCoverage(ckpt, RepoTarget{ID: "svc-a", Path: "/canonical/svc-a", BaseBranch: "main"}, steps, 3, false, model.PackPQC)
	if !hasAny || !allOpened {
		t.Fatalf("expected repoOpenPRCoverage=(true,true), got (%v,%v)", hasAny, allOpened)
	}
}

func TestLockedLeaseSamplesClockAfterAcquiringLock(t *testing.T) {
	t.Parallel()

	stateDir := t.TempDir()
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	if mkErr := os.MkdirAll(absDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	tPre := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	tPost := tPre.Add(2 * time.Minute)
	var currentNano atomic.Int64
	currentNano.Store(tPre.UnixNano())

	release, lockErr := acquireStateDirLock(t.Context(), absDir)
	if lockErr != nil {
		t.Fatal(lockErr)
	}

	type claimRes struct {
		lease TaskLease
		err   error
	}
	ch := make(chan claimRes, 1)
	go func() {
		l, cErr := ClaimTask(t.Context(), absDir, ClaimRequest{
			RepoID:  "svc-a",
			StepID:  "w1",
			OwnerID: "worker-after-lock",
			TTL:     time.Minute,
		}, func() time.Time {
			return time.Unix(0, currentNano.Load()).UTC()
		})
		ch <- claimRes{l, cErr}
	}()

	time.Sleep(40 * time.Millisecond)
	currentNano.Store(tPost.UnixNano())
	release()

	got := <-ch
	if got.err != nil {
		t.Fatalf("ClaimTask: %v", got.err)
	}
	if got.lease.AcquiredAt != tPost.Format(time.RFC3339Nano) {
		t.Fatalf("expected post-lock timestamp %s, got %s", tPost.Format(time.RFC3339Nano), got.lease.AcquiredAt)
	}
}

func TestSharedCheckpointSyncRejectsExpiredOrStolenLease(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	stateDir := t.TempDir()
	var mu sync.Mutex
	ckpt := NewCheckpoint("sync-fence", "nsa-hybrid-2026", stateDir, Budget{MaxRepos: 1, MaxSteps: 1, MaxOpenPRs: 1}, t0)
	lease, err := ckpt.ClaimTask(ClaimRequest{
		RepoID:        "svc-a",
		StepID:        repoWideLeaseStepID,
		OwnerID:       "worker-1",
		TTL:           time.Minute,
		ReservedRepos: 1,
		ReservedSteps: 1,
		ReservedPRs:   1,
	}, t0)
	if err != nil {
		t.Fatal(err)
	}
	if saveErr := ckpt.Save(stateDir); saveErr != nil {
		t.Fatal(saveErr)
	}

	syncBridge := &sharedCheckpointSync{
		mu:            &mu,
		ckpt:          ckpt,
		absStateDir:   stateDir,
		leaseTaskID:   lease.TaskID,
		ownerID:       lease.OwnerID,
		fencingToken:  lease.FencingToken,
		canonicalPath: "/canonical/svc-a",
		worktreePath:  "/tmp/wt/repo",
	}
	pr := TrackedPR{
		Key:              "svc-a/w1",
		RepoID:           "svc-a",
		RepoPath:         "/tmp/wt/repo",
		StepID:           "w1",
		Branch:           "pqc/w1",
		BaseBranch:       "main",
		PendingCreateSHA: "abcdef1234567890",
		Status:           PRStatusLocalBranch,
		UpdatedAt:        t0.Format(time.RFC3339),
	}

	// Expired lease must reject both persistPendingPR and persistPendingUpdate before mutation.
	afterExpiry := t0.Add(2 * time.Minute)
	if pErr := syncBridge.persistPendingPR(pr.Key, pr, false, func() time.Time { return afterExpiry }); !errors.Is(pErr, ErrStaleFencingToken) {
		t.Fatalf("expected ErrStaleFencingToken from expired persistPendingPR, got %v", pErr)
	}
	if uErr := syncBridge.persistPendingUpdate(pr.Key, "deadbeef", pr, true, func() time.Time { return afterExpiry }); !errors.Is(uErr, ErrStaleFencingToken) {
		t.Fatalf("expected ErrStaleFencingToken from expired persistPendingUpdate, got %v", uErr)
	}
	if len(ckpt.PRs) != 0 {
		t.Fatalf("expired worker mutated shared PR tracker: %+v", ckpt.PRs)
	}

	// Stolen lease (reclaimed by worker-2 with higher fencing token) must also reject worker-1.
	reclaimed, rErr := ckpt.ClaimTask(ClaimRequest{
		RepoID:        "svc-a",
		StepID:        repoWideLeaseStepID,
		OwnerID:       "worker-2",
		TTL:           5 * time.Minute,
		ReservedRepos: 1,
		ReservedSteps: 1,
		ReservedPRs:   1,
	}, afterExpiry)
	if rErr != nil {
		t.Fatal(rErr)
	}
	if reclaimed.FencingToken <= lease.FencingToken {
		t.Fatalf("expected higher token on reclaim, got %d <= %d", reclaimed.FencingToken, lease.FencingToken)
	}
	if pErr := syncBridge.persistPendingPR(pr.Key, pr, false, func() time.Time { return afterExpiry.Add(time.Second) }); !errors.Is(pErr, ErrStaleFencingToken) {
		t.Fatalf("expected ErrStaleFencingToken from stolen persistPendingPR, got %v", pErr)
	}
	if uErr := syncBridge.persistPendingUpdate(pr.Key, "deadbeef", pr, true, func() time.Time { return afterExpiry.Add(time.Second) }); !errors.Is(uErr, ErrStaleFencingToken) {
		t.Fatalf("expected ErrStaleFencingToken from stolen persistPendingUpdate, got %v", uErr)
	}
	if len(ckpt.PRs) != 0 {
		t.Fatalf("stale worker mutated shared PR tracker after reclaim: %+v", ckpt.PRs)
	}
}

func TestRolloutDiagnosticPreservedWhenZeroStepAwaitingRollout(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	stateDir := t.TempDir()
	ckpt := NewCheckpoint("diag-fleet", "nsa-hybrid-2026", stateDir, Budget{}, t0)
	ckpt.Repos["edge"] = RepoCheckpoint{
		RepoID: "edge",
		Status: RepoAwaitingRollout,
		Error:  "1 of 1 live endpoint(s) unreachable",
	}
	w := repoWork{
		target:         RepoTarget{ID: "edge", Path: "/tmp/edge", BaseBranch: "main"},
		headSHA:        "0123456789abcdef0123456789abcdef01234567",
		rolloutPending: true,
	}
	if err := applyRepoMigrationOutcome(ckpt, stateDir, w, nil, false, nil, RepoCompleted, false, "", nil, func() time.Time { return t0 }); err != nil {
		t.Fatal(err)
	}
	got := ckpt.Repos["edge"]
	if got.Status != RepoAwaitingRollout || got.Error != "1 of 1 live endpoint(s) unreachable" {
		t.Fatalf("expected RepoAwaitingRollout with preserved diagnostic, got %+v", got)
	}
}

func TestSetupErrorSkipsRepoFailedWhenLeaseReclaimed(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repoDir := filepath.Join(root, "real-repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "clean.txt"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	ckpt := NewCheckpoint("setup-race", "nsa-hybrid-2026", stateDir, Budget{}, t0)
	ckpt.Repos["svc-race"] = RepoCheckpoint{
		RepoID:     "svc-race",
		RepoPath:   repoDir,
		BaseBranch: "main",
		Policy:     "nsa-hybrid-2026",
		Status:     RepoAwaitingRollout,
		UpdatedAt:  t0.Format(time.RFC3339),
	}
	if err := ckpt.Save(stateDir); err != nil {
		t.Fatal(err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := gitutil.Command(t.Context(), repoDir, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.invalid")
	runGit("add", ".")
	runGit("commit", "-m", "init")

	var calls atomic.Int32
	stolenClock := func() time.Time {
		n := calls.Add(1)
		// Dispatcher claim (1) and saveLocked (2) use t0; worker ReleaseLease after wtErr (>= 3)
		// sees expired TTL and fails closed with ErrStaleFencingToken.
		if n >= 3 {
			return t0.Add(10 * time.Minute)
		}
		return t0
	}
	tx := &fleetCheckpointTx{
		absStateDir: stateDir,
		ckpt:        ckpt,
		nowFn:       stolenClock,
	}
	work := repoWork{
		target:    RepoTarget{ID: "svc-race", Path: repoDir, BaseBranch: "main"},
		headSHA:   "000000000000000000000000000000000000dead",
		repoSteps: []plan.Step{{ID: "w1-runtime-floors", Wave: 1}},
	}
	err := runConcurrentMigrations(t.Context(), Options{StateDir: stateDir}, nil, tx, []repoWork{work}, nil, false, 1, true, stolenClock)
	if !errors.Is(err, ErrStaleFencingToken) {
		t.Fatalf("expected ErrStaleFencingToken when lease expired before setup-error cleanup, got %v", err)
	}
	after, loadErr := LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if got := after.Repos["svc-race"].Status; got != RepoAwaitingRollout {
		t.Fatalf("stale worker must not overwrite repo status on failed ReleaseLease, got %q", got)
	}
}
