package fleet_test

import (
	"errors"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/quintgate"
)

func TestFleetConcurrencyQuintSpecParsesAndNonVacuous(t *testing.T) {
	t.Parallel()

	specPath := filepath.Join("..", "..", "formal", "fleet_concurrency.qnt")
	data, err := os.ReadFile(specPath)
	if err != nil {
		t.Fatalf("read %s: %v", specPath, err)
	}
	parsed, err := quintgate.ParseSpec("formal/fleet_concurrency.qnt", data)
	if err != nil {
		t.Fatalf("ParseSpec(formal/fleet_concurrency.qnt) failed: %v", err)
	}
	if len(parsed.Declarations) < 12 {
		t.Fatalf("expected rich Quint declarations, got %d", len(parsed.Declarations))
	}

	requiredInvariants := []string{
		"mutualExclusionInv",
		"fencingMonotonicInv",
		"budgetConservationInv",
		"deploymentObservationOrderingInv",
		"crashRecoveryPreservesFencingInv",
		"safetyInv",
	}
	violations := quintgate.CheckVacuity(parsed.Declarations, requiredInvariants)
	if len(violations) > 0 {
		t.Fatalf("CheckVacuity reported violations on formal/fleet_concurrency.qnt: %+v", violations)
	}
}

func TestFleetClaimReapsExpiredSiblings(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	ckpt := fleet.NewCheckpoint("reap", "nsa-hybrid-2026", t.TempDir(), fleet.Budget{MaxSteps: 3}, now)
	req := fleet.ClaimRequest{StepID: "w1", OwnerID: "worker-1", TTL: time.Second, ReservedSteps: 1}
	for _, repo := range []string{"repo-a", "repo-b", "repo-c"} {
		req.RepoID = repo
		if repo == "repo-c" {
			req.TTL = 2 * time.Second
		}
		if _, err := ckpt.ClaimTask(req, now); err != nil {
			t.Fatal(err)
		}
	}

	// As in claimReapsExpiredTest, both A and B expire exactly at the next tick.
	// C stays live and its reservation still counts, even on a failed claim.
	now = now.Add(time.Second)
	before := maps.Clone(ckpt.Leases)
	req.RepoID, req.OwnerID, req.ReservedSteps = "repo-a", "worker-2", 3
	if _, err := ckpt.ClaimTask(req, now); !errors.Is(err, fleet.ErrBudgetExceeded) {
		t.Fatalf("over-budget claim: %v", err)
	}
	if !maps.Equal(ckpt.Leases, before) || ckpt.NextFencingToken != 3 {
		t.Fatalf("rejected claim changed leases or token: %+v, %d", ckpt.Leases, ckpt.NextFencingToken)
	}

	req.ReservedSteps = 2
	replacement, err := ckpt.ClaimTask(req, now)
	if err != nil {
		t.Fatal(err)
	}
	live := fleet.PRKey("repo-c", "w1")
	want := map[string]fleet.TaskLease{replacement.TaskID: replacement, live: before[live]}
	if !maps.Equal(ckpt.Leases, want) || replacement.FencingToken != 4 {
		t.Fatalf("expected replacement token 4 and unchanged live sibling, got %+v", ckpt.Leases)
	}
}

type refLease struct {
	taskID        string
	repoID        string
	stepID        string
	ownerID       string
	token         uint64
	expiresAt     time.Time
	reservedRepos int
	reservedSteps int
	reservedPRs   int
}

type refModel struct {
	maxRepos  int
	maxSteps  int
	maxPRs    int
	usedRepos int
	usedSteps int
	usedPRs   int
	nextToken uint64
	leases    map[string]refLease
	committed map[string]uint64
}

func (m *refModel) activeReserved(exclude string, now time.Time, skipExpired bool) (r, s, p int) {
	for id, l := range m.leases {
		if id == exclude {
			continue
		}
		if skipExpired && !now.Before(l.expiresAt) {
			continue
		}
		r += l.reservedRepos
		s += l.reservedSteps
		p += l.reservedPRs
	}
	return r, s, p
}

func (m *refModel) checkInvariants(t *testing.T, ckpt *fleet.Checkpoint, step int) {
	t.Helper()
	if err := ckpt.ValidateInvariants(); err != nil {
		t.Fatalf("step %d: ValidateInvariants failed: %v", step, err)
	}
	if ckpt.NextFencingToken != m.nextToken {
		t.Fatalf("step %d: NextFencingToken=%d, ref=%d", step, ckpt.NextFencingToken, m.nextToken)
	}
	if len(ckpt.Leases) != len(m.leases) {
		t.Fatalf("step %d: len(Leases)=%d, ref=%d", step, len(ckpt.Leases), len(m.leases))
	}
	var rr, rs, rp int
	seenTokens := map[uint64]string{}
	for id, rl := range m.leases {
		got, ok := ckpt.Leases[id]
		if !ok {
			t.Fatalf("step %d: missing lease %s in checkpoint", step, id)
		}
		wantExp := rl.expiresAt.UTC().Format(time.RFC3339Nano)
		if got.OwnerID != rl.ownerID ||
			got.FencingToken != rl.token ||
			got.ExpiresAt != wantExp ||
			got.ReservedRepos != rl.reservedRepos ||
			got.ReservedSteps != rl.reservedSteps ||
			got.ReservedPRs != rl.reservedPRs {
			t.Fatalf("step %d: lease %s field mismatch got=%+v ref=%+v wantExp=%s", step, id, got, rl, wantExp)
		}
		if got.FencingToken == 0 || got.FencingToken > ckpt.NextFencingToken {
			t.Fatalf("step %d: fencing token out of bounds: %d > %d", step, got.FencingToken, ckpt.NextFencingToken)
		}
		if prev, dup := seenTokens[got.FencingToken]; dup {
			t.Fatalf("step %d: duplicate active token %d on %s and %s", step, got.FencingToken, prev, id)
		}
		seenTokens[got.FencingToken] = id
		if got.FencingToken < m.committed[id] {
			t.Fatalf("step %d: active lease token %d < committed token %d for %s", step, got.FencingToken, m.committed[id], id)
		}
		rr += got.ReservedRepos
		rs += got.ReservedSteps
		rp += got.ReservedPRs
	}
	if ckpt.Usage.ReposMigrated != m.usedRepos || ckpt.Usage.StepsExecuted != m.usedSteps || ckpt.Usage.PRsOpened != m.usedPRs {
		t.Fatalf("step %d: usage mismatch got=%+v ref=(%d,%d,%d)", step, ckpt.Usage, m.usedRepos, m.usedSteps, m.usedPRs)
	}
	if m.maxRepos > 0 && m.usedRepos+rr > m.maxRepos {
		t.Fatalf("step %d: repos budget violated %d+%d>%d", step, m.usedRepos, rr, m.maxRepos)
	}
	if m.maxSteps > 0 && m.usedSteps+rs > m.maxSteps {
		t.Fatalf("step %d: steps budget violated %d+%d>%d", step, m.usedSteps, rs, m.maxSteps)
	}
	if m.maxPRs > 0 && m.usedPRs+rp > m.maxPRs {
		t.Fatalf("step %d: prs budget violated %d+%d>%d", step, m.usedPRs, rp, m.maxPRs)
	}
}

func errorClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, fleet.ErrStaleFencingToken):
		return "stale"
	case errors.Is(err, fleet.ErrLeaseConflict):
		return "conflict"
	case errors.Is(err, fleet.ErrBudgetExceeded):
		return "budget"
	default:
		return "other:" + err.Error()
	}
}

func pickTarget(rng *rand.Rand, ref *refModel, repos, steps, owners []string, knownTokens []uint64) (taskID, owner string, tok uint64) {
	// Bias 65% toward active leases so traces thoroughly exercise valid renew, complete,
	// explicit reconcile, and release transitions while 35% fuzz stale/wrong-owner/zero tokens.
	if len(ref.leases) > 0 && rng.IntN(100) < 65 {
		ids := make([]string, 0, len(ref.leases))
		for id := range ref.leases {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		l := ref.leases[ids[rng.IntN(len(ids))]]
		return l.taskID, l.ownerID, l.token
	}
	repo := repos[rng.IntN(len(repos))]
	stepID := steps[rng.IntN(len(steps))]
	return fleet.PRKey(repo, stepID), owners[rng.IntN(len(owners))], knownTokens[rng.IntN(len(knownTokens))]
}

func TestFleetConcurrencyModelDifferential(t *testing.T) {
	t.Parallel()

	repos := []string{"svc-a", "svc-b", "svc-c"}
	steps := []string{"w1-runtime-floors", "w2-tls-proxy"}
	owners := []string{"worker-1", "worker-2", "worker-3"}

	var (
		okClaim, okRenew, okComplete, okReconcile, okRelease, okReap, okCrashReload int
		errStale, errConflict, errBudget                                            int
	)

	recordOutcome := func(cls string) {
		switch cls {
		case "stale":
			errStale++
		case "conflict":
			errConflict++
		case "budget":
			errBudget++
		}
	}

	for seed := uint64(1); seed <= 4; seed++ {
		rng := rand.New(rand.NewPCG(seed, seed^0xa5a5a5a55a5a5a5a))
		stateDir := t.TempDir()
		now := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
		// Generous budget across 400 steps while still forcing budget denials and reclaims.
		budget := fleet.Budget{MaxRepos: 24, MaxSteps: 40, MaxOpenPRs: 24}

		ckpt := fleet.NewCheckpoint("diff-fleet", "nsa-hybrid-2026", stateDir, budget, now)
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatal(err)
		}
		ref := &refModel{
			maxRepos:  budget.MaxRepos,
			maxSteps:  budget.MaxSteps,
			maxPRs:    budget.MaxOpenPRs,
			leases:    map[string]refLease{},
			committed: map[string]uint64{},
		}
		knownTokens := []uint64{0}

		for iter := 0; iter < 400; iter++ {
			op := rng.IntN(9)

			switch op {
			case 0, 1, 2: // ClaimTask (including reclaim after expiry & double-claim attempts)
				repo := repos[rng.IntN(len(repos))]
				stepID := steps[rng.IntN(len(steps))]
				taskID := fleet.PRKey(repo, stepID)
				owner := owners[rng.IntN(len(owners))]
				ttl := time.Duration(1+rng.IntN(5)) * time.Second
				rr, rs, rp := rng.IntN(2), 1+rng.IntN(2), rng.IntN(2)
				wantClass := "ok"
				if cur, ok := ref.leases[taskID]; ok && now.Before(cur.expiresAt) {
					wantClass = "conflict"
				} else {
					ar, as, ap := ref.activeReserved(taskID, now, true)
					if ref.usedRepos+ar+rr > ref.maxRepos || ref.usedSteps+as+rs > ref.maxSteps || ref.usedPRs+ap+rp > ref.maxPRs {
						wantClass = "budget"
					}
				}
				gotLease, gotErr := ckpt.ClaimTask(fleet.ClaimRequest{
					RepoID:        repo,
					StepID:        stepID,
					OwnerID:       owner,
					TTL:           ttl,
					ReservedRepos: rr,
					ReservedSteps: rs,
					ReservedPRs:   rp,
				}, now)
				gotClass := errorClass(gotErr)
				if gotClass != wantClass {
					t.Fatalf("seed=%d iter=%d ClaimTask error=%s (%v), want=%s", seed, iter, gotClass, gotErr, wantClass)
				}
				if wantClass == "ok" {
					for id, l := range ref.leases {
						if !now.Before(l.expiresAt) {
							delete(ref.leases, id)
						}
					}
					ref.nextToken++
					ref.leases[taskID] = refLease{
						taskID: taskID, repoID: repo, stepID: stepID, ownerID: owner,
						token: ref.nextToken, expiresAt: now.Add(ttl),
						reservedRepos: rr, reservedSteps: rs, reservedPRs: rp,
					}
					knownTokens = append(knownTokens, gotLease.FencingToken)
					okClaim++
				} else {
					recordOutcome(gotClass)
				}

			case 3: // RenewLease
				taskID, owner, tok := pickTarget(rng, ref, repos, steps, owners, knownTokens)
				ttl := time.Duration(1+rng.IntN(5)) * time.Second
				wantClass := "ok"
				cur, ok := ref.leases[taskID]
				switch {
				case !ok || tok == 0 || tok != cur.token:
					wantClass = "stale"
				case cur.ownerID != owner:
					wantClass = "conflict"
				case !now.Before(cur.expiresAt):
					wantClass = "stale"
				}
				_, gotErr := ckpt.RenewLease(fleet.RenewRequest{
					TaskID: taskID, OwnerID: owner, FencingToken: tok, TTL: ttl,
				}, now)
				gotClass := errorClass(gotErr)
				if gotClass != wantClass {
					t.Fatalf("seed=%d iter=%d RenewLease error=%s (%v), want=%s", seed, iter, gotClass, gotErr, wantClass)
				}
				if wantClass == "ok" {
					cur.expiresAt = now.Add(ttl)
					ref.leases[taskID] = cur
					okRenew++
				} else {
					recordOutcome(gotClass)
				}

			case 4: // CompleteTask
				taskID, owner, tok := pickTarget(rng, ref, repos, steps, owners, knownTokens)
				wantClass := "ok"
				cur, ok := ref.leases[taskID]
				switch {
				case !ok || tok == 0 || tok != cur.token:
					wantClass = "stale"
				case cur.ownerID != owner:
					wantClass = "conflict"
				case !now.Before(cur.expiresAt):
					wantClass = "stale"
				default:
					otherRepos, otherSteps, otherPRs := ref.activeReserved(taskID, now, true)
					if ref.usedRepos+otherRepos+cur.reservedRepos > ref.maxRepos ||
						ref.usedSteps+otherSteps+cur.reservedSteps > ref.maxSteps ||
						ref.usedPRs+otherPRs+cur.reservedPRs > ref.maxPRs {
						wantClass = "budget"
					}
				}
				_, gotErr := ckpt.CompleteTask(fleet.CompleteRequest{
					TaskID: taskID, OwnerID: owner, FencingToken: tok,
				}, now)
				gotClass := errorClass(gotErr)
				if gotClass != wantClass {
					t.Fatalf("seed=%d iter=%d CompleteTask error=%s (%v), want=%s", seed, iter, gotClass, gotErr, wantClass)
				}
				if wantClass == "ok" {
					for id, l := range ref.leases {
						if id != taskID && !now.Before(l.expiresAt) {
							delete(ref.leases, id)
						}
					}
					delete(ref.leases, taskID)
					ref.usedRepos += cur.reservedRepos
					ref.usedSteps += cur.reservedSteps
					ref.usedPRs += cur.reservedPRs
					ref.committed[taskID] = tok
					okComplete++
				} else {
					recordOutcome(gotClass)
				}

			case 5: // ReconcileTaskResult (explicit actual usage, may exceed reservation)
				taskID, owner, tok := pickTarget(rng, ref, repos, steps, owners, knownTokens)
				ur, us, up := rng.IntN(2), rng.IntN(3), rng.IntN(2)
				wantClass := "ok"
				cur, ok := ref.leases[taskID]
				switch {
				case !ok || tok == 0 || tok != cur.token:
					wantClass = "stale"
				case cur.ownerID != owner:
					wantClass = "conflict"
				case !now.Before(cur.expiresAt):
					wantClass = "stale"
				default:
					otherRepos, otherSteps, otherPRs := ref.activeReserved(taskID, now, true)
					if ref.usedRepos+otherRepos+ur > ref.maxRepos ||
						ref.usedSteps+otherSteps+us > ref.maxSteps ||
						ref.usedPRs+otherPRs+up > ref.maxPRs {
						wantClass = "budget"
					}
				}
				_, gotErr := ckpt.ReconcileTaskResult(fleet.ReconcileRequest{
					TaskID: taskID, OwnerID: owner, FencingToken: tok,
					ReposUsed: ur, StepsUsed: us, PRsUsed: up,
				}, now)
				gotClass := errorClass(gotErr)
				if gotClass != wantClass {
					t.Fatalf("seed=%d iter=%d Reconcile error=%s (%v), want=%s", seed, iter, gotClass, gotErr, wantClass)
				}
				if wantClass == "ok" {
					for id, l := range ref.leases {
						if id != taskID && !now.Before(l.expiresAt) {
							delete(ref.leases, id)
						}
					}
					delete(ref.leases, taskID)
					ref.usedRepos += ur
					ref.usedSteps += us
					ref.usedPRs += up
					ref.committed[taskID] = tok
					okReconcile++
				} else {
					recordOutcome(gotClass)
				}

			case 6: // ReleaseLease (unexpired required)
				taskID, owner, tok := pickTarget(rng, ref, repos, steps, owners, knownTokens)
				wantClass := "ok"
				cur, ok := ref.leases[taskID]
				switch {
				case !ok || tok == 0 || tok != cur.token:
					wantClass = "stale"
				case cur.ownerID != owner:
					wantClass = "conflict"
				case !now.Before(cur.expiresAt):
					wantClass = "stale"
				}
				_, gotErr := ckpt.ReleaseLease(fleet.ReleaseRequest{
					TaskID: taskID, OwnerID: owner, FencingToken: tok,
				}, now)
				gotClass := errorClass(gotErr)
				if gotClass != wantClass {
					t.Fatalf("seed=%d iter=%d ReleaseLease error=%s (%v), want=%s", seed, iter, gotClass, gotErr, wantClass)
				}
				if wantClass == "ok" {
					delete(ref.leases, taskID)
					okRelease++
				} else {
					recordOutcome(gotClass)
				}

			case 7: // ReapExpiredLeases
				reaped := ckpt.ReapExpiredLeases(now)
				wantReaped := 0
				for id, l := range ref.leases {
					if !now.Before(l.expiresAt) {
						delete(ref.leases, id)
						wantReaped++
					}
				}
				if len(reaped) != wantReaped {
					t.Fatalf("seed=%d iter=%d ReapExpiredLeases=%d, ref=%d", seed, iter, len(reaped), wantReaped)
				}
				okReap += len(reaped)

			case 8: // Clock advance + simulated crash/restart checkpoint reload
				now = now.Add(time.Duration(1+rng.IntN(3)) * time.Second)
				if saveErr := ckpt.Save(stateDir); saveErr != nil {
					t.Fatalf("seed=%d iter=%d Save crash snapshot: %v", seed, iter, saveErr)
				}
				reloaded, loadErr := fleet.LoadCheckpoint(stateDir)
				if loadErr != nil {
					t.Fatalf("seed=%d iter=%d LoadCheckpoint recovery: %v", seed, iter, loadErr)
				}
				ckpt = reloaded
				okCrashReload++
			}

			ref.checkInvariants(t, ckpt, iter)
		}
	}

	t.Logf("differential totals: claim=%d renew=%d complete=%d reconcile=%d release=%d reap=%d crash_reload=%d stale=%d conflict=%d budget=%d",
		okClaim, okRenew, okComplete, okReconcile, okRelease, okReap, okCrashReload, errStale, errConflict, errBudget)
	if okClaim < 10 || okRenew < 10 || okComplete < 10 || okReconcile < 10 || okRelease < 10 || okReap < 10 || okCrashReload < 10 ||
		errStale < 10 || errConflict < 10 || errBudget < 10 {
		t.Fatalf("differential trace lacked coverage: claim=%d renew=%d complete=%d reconcile=%d release=%d reap=%d reload=%d stale=%d conflict=%d budget=%d",
			okClaim, okRenew, okComplete, okReconcile, okRelease, okReap, okCrashReload, errStale, errConflict, errBudget)
	}
}
