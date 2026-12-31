package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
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

// TestFleetConcurrencyTrace stays within the smaller domain of FleetConcurrency.step.
// One tick is one second. VerifyRollout reads real Git commits and persists
// decisions on disk, with the clock and clean endpoint response injected.
func TestFleetConcurrencyTrace(t *testing.T) {
	var data []byte
	if path := os.Getenv("LATIS_FLEET_TRACE_IN"); path != "" {
		var err error
		data, err = os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		data = recordFleetTrace(t)
	}
	coverage, err := replayTrace(data)
	if err != nil {
		t.Fatal(err)
	}
	// Replay the same trace with only the token on a successful renewal
	// changed to the token Go just rejected for this worker and task.
	control, step := staleRenewalTrace(t, data)
	_, mismatch := replayTrace(control)
	if mismatch == nil || mismatch.Error() != fmt.Sprintf("step %d renew: got ok, want stale", step) {
		t.Fatalf("expected stale-token transition failure, got %v", mismatch)
	}
	if path := os.Getenv("LATIS_FLEET_TRACE_OUT"); path != "" {
		if writeErr := os.WriteFile(path, data, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		if writeErr := os.WriteFile(path+".stale.ndjson", control, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		if os.Getenv("LATIS_FLEET_TRACE_QUINT") == "true" {
			writeQuintReplay(t, path+".qnt", data, coverage.MatchedSteps)
			writeQuintReplay(t, path+".stale.qnt", control, step)
		}
	}
	summary, err := json.Marshal(coverage)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(string(summary))
	t.Logf("passed_test: stale-token control rejected: %v", mismatch)
}

func TestFleetTraceCoverageReceiptMetadata(t *testing.T) {
	t.Parallel()

	data := recordFleetTrace(t)
	coverage, err := replayTrace(data)
	if err != nil {
		t.Fatalf("replayTrace: %v", err)
	}

	control, step := staleRenewalTrace(t, data)
	_, mismatch := replayTrace(control)
	if mismatch == nil || mismatch.Error() != fmt.Sprintf("step %d renew: got ok, want stale", step) {
		t.Fatalf("expected stale-token negative control failure, got %v", mismatch)
	}

	totalSteps := bytes.Count(data, []byte("\n"))
	if totalSteps <= 0 || coverage.MatchedSteps != totalSteps {
		t.Fatalf("expected all recorded steps to match: matched=%d total=%d", coverage.MatchedSteps, totalSteps)
	}

	// replayTrace checks the recorded NDJSON trace against the Go reference
	// state machine in internal/fleet/trace_replay_test.go (not Quint directly),
	// comparing every full canonical state line across all 12 projected Quint fields.
	fieldsTotal := len(initialTraceState().quintFields())
	fieldsChecked := len(coverage.FieldCoverage)
	if fieldsChecked != fieldsTotal || fieldsTotal != 12 {
		t.Fatalf("expected 12/12 projected state fields checked, got %d/%d", fieldsChecked, fieldsTotal)
	}

	expectedActions := []string{"advance_clock", "claim", "crash_recover", "observe_rollout", "reap", "reconcile", "release", "renew"}
	actionsCovered := make([]string, 0, len(coverage.ActionCoverage))
	for action, count := range coverage.ActionCoverage {
		if count > 0 {
			actionsCovered = append(actionsCovered, action)
		}
	}
	slices.Sort(actionsCovered)
	if !slices.Equal(actionsCovered, expectedActions) {
		t.Fatalf("covered actions = %v, want %v", actionsCovered, expectedActions)
	}

	const traceSubject = "internal/fleet/trace_replay_test.go"
	tc := receipt.TraceCoverage{
		Schema:           receipt.TraceCoverageSchemaVersion,
		EvidenceKind:     model.EvidencePassedTest,
		Subject:          traceSubject,
		TraceDigest:      receipt.SHA256Digest(data),
		MatchedSteps:     coverage.MatchedSteps,
		TotalSteps:       totalSteps,
		FieldsChecked:    fieldsChecked,
		FieldsTotal:      fieldsTotal,
		ActionsCovered:   actionsCovered,
		ActionsTotal:     len(expectedActions),
		NegativeControls: 1,
	}
	if invErr := tc.ValidateInvariants(); invErr != nil {
		t.Fatalf("TraceCoverage.ValidateInvariants: %v", invErr)
	}

	raw, err := json.Marshal(tc)
	if err != nil {
		t.Fatalf("marshal TraceCoverage: %v", err)
	}
	parsed, err := receipt.ParseTraceCoverage(raw)
	if err != nil {
		t.Fatalf("ParseTraceCoverage: %v", err)
	}
	if parsed.Schema != receipt.TraceCoverageSchemaVersion ||
		parsed.EvidenceKind != model.EvidencePassedTest ||
		parsed.Subject != traceSubject ||
		parsed.TraceDigest != tc.TraceDigest ||
		parsed.MatchedSteps != totalSteps ||
		parsed.TotalSteps != totalSteps ||
		parsed.FieldsChecked != fieldsChecked ||
		parsed.FieldsTotal != fieldsTotal ||
		!slices.Equal(parsed.ActionsCovered, expectedActions) ||
		parsed.ActionsTotal != len(expectedActions) ||
		parsed.NegativeControls != 1 {
		t.Fatalf("parsed TraceCoverage mismatch: got=%+v want=%+v", parsed, tc)
	}

	r := &receipt.Receipt{
		Schema:              receipt.SchemaVersion,
		ProvenanceClass:     model.ProvenanceIndependentlyVerified,
		EvaluationTimestamp: "2026-12-28T00:00:00Z",
		Policy:              "nsa-hybrid-2026",
		PolicyDigest:        receipt.SHA256Digest([]byte("nsa-hybrid-2026")),
		Pack:                model.PackPQC,
		BaseSHA:             strings.Repeat("1", 40),
		HeadCommitSHA:       strings.Repeat("2", 40),
		HeadTreeSHA:         strings.Repeat("3", 40),
		ExecutionContext: receipt.ExecutionContext{
			Mode:             "passive",
			SemanticsVersion: receipt.SemanticsVersion,
		},
		Checks: []receipt.CheckEntry{},
		Obligations: []receipt.ObligationEntry{
			{
				ID:              "fleet.concurrency.trace_replay",
				ProvenanceClass: model.ProvenanceIndependentlyVerified,
				Method:          model.MethodWorkingDirCommand,
				Outcome:         model.OutcomePassed,
				Engine:          receipt.ObligationEngine{Name: "go-test"},
				Coverage:        receipt.ObligationCoverage{CompleteForScope: true},
				Evidence: receipt.ObligationEvidence{
					Kind:   model.EvidencePassedTest,
					Digest: tc.TraceDigest,
				},
				TraceCoverage: &tc,
			},
		},
		Verdict: model.VerifyVerdictPassed,
	}
	if sealErr := receipt.NormalizeAndSeal(r); sealErr != nil {
		t.Fatalf("NormalizeAndSeal receipt with fleet trace_coverage: %v", sealErr)
	}
	if invErr := r.ValidateInvariants(); invErr != nil {
		t.Fatalf("Receipt.ValidateInvariants: %v", invErr)
	}
	sealedJSON, marshalReceiptErr := json.Marshal(r)
	if marshalReceiptErr != nil {
		t.Fatalf("marshal sealed receipt: %v", marshalReceiptErr)
	}
	parsedReceipt, parseReceiptErr := receipt.ParseReceipt(sealedJSON)
	if parseReceiptErr != nil {
		t.Fatalf("ParseReceipt sealed fleet trace_coverage: %v", parseReceiptErr)
	}
	if len(parsedReceipt.Obligations) != 1 || parsedReceipt.Obligations[0].TraceCoverage == nil ||
		parsedReceipt.Obligations[0].TraceCoverage.Subject != traceSubject ||
		parsedReceipt.Obligations[0].TraceCoverage.MatchedSteps != totalSteps {
		t.Fatalf("round-tripped receipt missing fleet trace_coverage: %+v", parsedReceipt.Obligations)
	}

	elevated := tc
	elevated.EvidenceKind = model.EvidenceImplementationLinkedProof
	if invErr := elevated.ValidateInvariants(); invErr == nil {
		t.Fatal("ValidateInvariants accepted elevated implementation_linked_proof tier")
	}
	elevatedRaw, marshalErr := json.Marshal(elevated)
	if marshalErr != nil {
		t.Fatalf("marshal elevated TraceCoverage: %v", marshalErr)
	}
	if _, parseErr := receipt.ParseTraceCoverage(elevatedRaw); parseErr == nil {
		t.Fatal("ParseTraceCoverage accepted elevated implementation_linked_proof tier")
	}
	r.Obligations[0].TraceCoverage = &elevated
	if invErr := r.ValidateInvariants(); invErr == nil {
		t.Fatal("Receipt.ValidateInvariants accepted elevated implementation_linked_proof trace_coverage")
	}
}

func staleRenewalTrace(t *testing.T, data []byte) ([]byte, int) {
	t.Helper()
	var prev traceRecord
	var buf bytes.Buffer
	for line := range bytes.Lines(data) {
		var r traceRecord
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		if r.Action == "renew" && r.Result == "ok" && prev.Action == "renew" && prev.Result == "stale" &&
			prev.Task == r.Task && prev.Owner == r.Owner && prev.Token > 0 && prev.Token < r.Token {
			r.Token = prev.Token
			offset := buf.Len() + len(line)
			if err := json.NewEncoder(&buf).Encode(r); err != nil {
				t.Fatal(err)
			}
			buf.Write(data[offset:])
			return buf.Bytes(), r.Step
		}
		buf.Write(line)
		prev = r
	}
	t.Fatal("missing stale renewal followed by successful renewal")
	return nil, 0
}

func recordFleetTrace(t *testing.T) []byte {
	t.Helper()
	dir := t.TempDir()
	epoch := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	at := func(tick int) time.Time { return epoch.Add(time.Duration(tick) * time.Second) }
	tickOf := func(ts string) int {
		when, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || when.Nanosecond() != 0 {
			t.Fatalf("invalid logical timestamp %q", ts)
		}
		return int(when.Sub(epoch) / time.Second)
	}
	now := at(1)
	ckpt := fleet.NewCheckpoint("trace", "nsa-hybrid-2026", dir, fleet.Budget{MaxRepos: 2, MaxSteps: 3, MaxOpenPRs: 1}, now)
	save := func() {
		if err := ckpt.Save(dir); err != nil {
			t.Fatal(err)
		}
	}
	reload := func() {
		var err error
		ckpt, err = fleet.LoadCheckpoint(dir)
		if err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	step := 0
	// Per-task token history is derived from returned leases. The checkpoint
	// persists the global counter, stored leases and actual usage.
	s := initialTraceState()
	do := func(r traceRequest) {
		t.Helper()
		step++
		id := r.Task
		repo, sid, _ := strings.Cut(id, "/")
		ttl := time.Duration(r.TTL) * time.Second
		var err error
		var lease fleet.TaskLease
		result := "ok"
		switch r.Action {
		case "claim":
			lease, err = ckpt.ClaimTask(fleet.ClaimRequest{
				RepoID: repo, StepID: sid, OwnerID: r.Owner, TTL: ttl,
				ReservedRepos: r.Cost.Repos, ReservedSteps: r.Cost.Steps, ReservedPRs: r.Cost.PRs,
			}, now)
			if err == nil {
				s.MaxIssuedPerTask[id] = lease.FencingToken
			}
		case "renew":
			_, err = ckpt.RenewLease(fleet.RenewRequest{TaskID: id, OwnerID: r.Owner, FencingToken: r.Token, TTL: ttl}, now)
		case "release":
			_, err = ckpt.ReleaseLease(fleet.ReleaseRequest{TaskID: id, OwnerID: r.Owner, FencingToken: r.Token}, now)
		case "advance_clock":
			now = now.Add(time.Second)
		case "crash_recover", "reap":
			if r.Action == "crash_recover" {
				save()
				reload()
				now = at(max(s.Clock+1, tickOf(ckpt.Leases[id].ExpiresAt)))
			}
			// Go reaps in bulk. Schedule exactly one expiry for these actions.
			if got := ckpt.ReapExpiredLeases(now); len(got) != 1 || got[0].TaskID != id {
				t.Fatalf("step %d %s reaped %+v, want %s", step, r.Action, got, id)
			}
		case "reconcile":
			lease, err = ckpt.ReconcileTaskResult(fleet.ReconcileRequest{
				TaskID: id, OwnerID: r.Owner, FencingToken: r.Token,
				ReposUsed: r.Cost.Repos, StepsUsed: r.Cost.Steps, PRsUsed: r.Cost.PRs,
			}, now)
			if err == nil {
				s.CommittedToken[id] = lease.FencingToken
				s.CommitTime[id] = tickOf(ckpt.UpdatedAt)
				// Bind the pending rollout to a real Git HEAD at the reconcile time.
				path := initGitRepo(t, t.TempDir(), map[string]string{"README": "fixture"})
				mustGitWithDate(t, path, ckpt.UpdatedAt, "commit", "--allow-empty", "-m", "deploy")
				ckpt.Repos[repo] = fleet.RepoCheckpoint{
					RepoID: repo, RepoPath: path, HeadSHA: mustGit(t, path, "rev-parse", "HEAD"),
					Status: fleet.RepoAwaitingRollout, AwaitingRolloutSteps: []string{sid},
					Probe: &fleet.ProbeSummary{TargetSpecs: []string{"tls://api.example.invalid:443"}},
				}
			}
		case "observe_rollout":
			save()
			result = observeTraceRollout(t, dir, repo, now, at(r.ObsTime), at(s.CommitTime[id]))
			reload()
		default:
			t.Fatalf("unhandled trace action %q", r.Action)
		}
		if err != nil {
			result = errorClass(err)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("step %d: %v", step, invErr)
		}
		s.Clock = int(now.Sub(epoch) / time.Second)
		s.NextFencingToken = ckpt.NextFencingToken
		s.UsedRepos, s.UsedSteps, s.UsedPRs = ckpt.Usage.ReposMigrated, ckpt.Usage.StepsExecuted, ckpt.Usage.PRsOpened
		clear(s.Leases)
		s.ActiveClaims = s.ActiveClaims[:0]
		s.RuntimeVerified = s.RuntimeVerified[:0]
		for _, task := range slices.Sorted(maps.Keys(ckpt.Leases)) {
			l := ckpt.Leases[task]
			s.Leases[task] = traceLease{l.OwnerID, l.FencingToken, tickOf(l.ExpiresAt), l.ReservedRepos, l.ReservedSteps, l.ReservedPRs}
			s.ActiveClaims = append(s.ActiveClaims, traceClaim{l.TaskID, l.OwnerID, l.FencingToken})
		}
		for _, name := range slices.Sorted(maps.Keys(ckpt.Repos)) {
			rc := ckpt.Repos[name]
			task := fleet.PRKey(name, "w1")
			if rc.Status == fleet.RepoRuntimeVerified {
				s.RuntimeVerified = append(s.RuntimeVerified, task)
				s.ObservedAt[task] = tickOf(rc.RolloutVerification.ObservedAt)
			}
		}
		if err := enc.Encode(traceRecord{step, r, result, s}); err != nil {
			t.Fatal(err)
		}
	}

	claim := func(id, worker string, cost traceCost) {
		do(traceRequest{Action: "claim", Task: id, Owner: worker, TTL: traceTTL, Cost: cost})
	}
	holder := func(action, id string) traceRequest {
		l := ckpt.Leases[id]
		return traceRequest{Action: action, Task: id, Owner: l.OwnerID, Token: l.FencingToken}
	}
	renew := func(id string) {
		r := holder("renew", id)
		r.TTL = traceTTL
		do(r)
	}
	reconcile := func(id string, cost traceCost) {
		r := holder("reconcile", id)
		r.Cost = cost
		do(r)
	}
	tick := func() { do(traceRequest{Action: "advance_clock"}) }
	claim(taskA, worker1, traceCosts[0])
	do(holder("release", taskA))
	claim(taskA, worker1, traceCosts[0])
	tick()
	do(traceRequest{Action: "renew", Task: taskA, Owner: worker1, Token: 1, TTL: traceTTL})
	renew(taskA)
	do(holder("release", taskA))

	// Cross every pair of reservation shapes, tasks and owners. When both
	// fit, charging the first reservation twice exceeds exactly one limit.
	var claims []traceRequest
	for _, id := range []string{taskA, taskB} {
		for _, worker := range []string{worker1, worker2} {
			for _, cost := range traceCosts {
				claims = append(claims, traceRequest{Action: "claim", Task: id, Owner: worker, TTL: traceTTL, Cost: cost})
			}
		}
	}
	for _, first := range claims {
		for _, second := range claims {
			if first.Task == second.Task {
				continue
			}
			do(first)
			do(second)
			tick()
			renew(first.Task)
			do(holder("release", first.Task))
			claim(first.Task, second.Owner, first.Cost)
			if _, held := ckpt.Leases[second.Task]; held {
				reconcile(second.Task, first.Cost)
				do(traceRequest{Action: "crash_recover", Task: second.Task})
			}
			do(holder("release", first.Task))
		}
	}

	// Exercise expiry, implicit sibling reaping and a commit costing more
	// than the reservation in two dimensions. Recover with usage on disk.
	claim(taskA, worker1, traceCosts[0])
	for range traceTTL {
		tick()
	}
	do(holder("release", taskA))
	do(traceRequest{Action: "reap", Task: taskA})
	claim(taskA, worker1, traceCosts[0])
	claim(taskA, worker2, traceCosts[0])
	for range traceTTL {
		tick()
	}
	claim(taskB, worker2, traceCosts[0])
	tick()
	claim(taskA, worker1, traceCosts[1])
	tick()
	tick()
	reconcile(taskA, traceCosts[0])
	claim(taskB, worker2, traceCosts[1])
	do(traceRequest{Action: "crash_recover", Task: taskB})
	claim(taskB, worker2, traceCosts[1])
	reconcile(taskB, traceCosts[1])
	for _, id := range []string{taskA, taskB} {
		for _, when := range []int{s.CommitTime[id] - 1, s.Clock + 1, s.CommitTime[id], s.Clock} {
			do(traceRequest{Action: "observe_rollout", Task: id, ObsTime: when})
		}
	}
	return buf.Bytes()
}

func observeTraceRollout(t *testing.T, dir, repo string, now, observed, committed time.Time) string {
	t.Helper()
	rep, probeErr := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
		StateDir: dir, RepoID: repo, Now: func() time.Time { return now },
		ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
			return &fleet.ProbeObservation{ObservedAt: observed, Report: &probe.Report{
				TargetsProbed: 1, Reachable: 1, Scan: &model.ScanResult{Repo: repo, Policy: string(pol.Profile), Pack: pol.EffectivePack()},
			}}, nil
		},
	})
	if probeErr != nil || len(rep.Outcomes) != 1 {
		t.Fatalf("VerifyRollout: %+v, %v", rep, probeErr)
	}
	out := rep.Outcomes[0]
	if out.RepoCommitTime != committed.Format(time.RFC3339Nano) || out.ObservedAt != observed.Format(time.RFC3339Nano) {
		t.Fatalf("unexpected observation binding: %+v", out)
	}
	switch {
	case out.Verified:
		return "ok"
	case strings.Contains(out.Reason, "predates repo commit"):
		return "stale"
	case strings.Contains(out.Reason, "in the future"):
		return "future"
	default:
		t.Fatalf("unexpected rollout rejection: %s", out.Reason)
		return ""
	}
}
