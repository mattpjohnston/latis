package fleet_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
)

func clockAt(t time.Time) func() time.Time {
	return func() time.Time { return t }
}

func TestTaskLeaseLifecycleAndGuards(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	t.Run("legacy_checkpoint_without_leases_round_trips", func(t *testing.T) {
		stateDir := t.TempDir()
		legacy := `{"version":"1","budget":{"max_repos":2,"max_steps":4},"usage":{},"repos":{},"prs":{}}`
		if err := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), []byte(legacy), 0o600); err != nil {
			t.Fatal(err)
		}
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint legacy: %v", err)
		}
		if ckpt.Leases == nil || len(ckpt.Leases) != 0 || ckpt.NextFencingToken != 0 {
			t.Fatalf("unexpected legacy lease fields: leases=%v next=%d", ckpt.Leases, ckpt.NextFencingToken)
		}
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatalf("Save legacy: %v", saveErr)
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, "checkpoint.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), `"leases"`) || strings.Contains(string(raw), `"next_fencing_token"`) {
			t.Fatalf("empty lease fields should remain omitted for backwards compatibility:\n%s", string(raw))
		}
	})

	t.Run("null_and_non_object_checkpoints_rejected", func(t *testing.T) {
		for _, bad := range []string{"", "null", "  null  ", "[]", `"str"`, "123"} {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "checkpoint.json"), []byte(bad), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := fleet.LoadCheckpoint(dir); err == nil {
				t.Fatalf("expected LoadCheckpoint to reject %q", bad)
			}
		}
	})

	t.Run("claim_conflict_expiry_reclaim_fencing_renew_complete_release", func(t *testing.T) {
		stateDir := t.TempDir()
		ctx := t.Context()

		budget := fleet.Budget{MaxRepos: 2, MaxSteps: 3, MaxOpenPRs: 2}
		lease1, err := fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:        "svc-a",
			StepID:        "w1-runtime-floors",
			OwnerID:       "worker-1",
			TTL:           2 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 2,
			ReservedPRs:   1,
			WorktreePath:  "/tmp/wt-a",
			DefaultBudget: &budget,
		}, clockAt(t0))
		if err != nil {
			t.Fatalf("ClaimTask lease1: %v", err)
		}
		if lease1.FencingToken != 1 || lease1.TaskID != "svc-a/w1-runtime-floors" {
			t.Fatalf("unexpected lease1: %+v", lease1)
		}

		// Double-claim on unexpired lease fails closed with ErrLeaseConflict (same or different owner).
		for _, owner := range []string{"worker-1", "worker-2"} {
			_, err = fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
				RepoID:        "svc-a",
				StepID:        "w1-runtime-floors",
				OwnerID:       owner,
				TTL:           2 * time.Minute,
				ReservedRepos: 1,
				ReservedSteps: 1,
			}, clockAt(t0.Add(30*time.Second)))
			if !errors.Is(err, fleet.ErrLeaseConflict) {
				t.Fatalf("expected ErrLeaseConflict for owner=%s, got %v", owner, err)
			}
		}

		// Repo-wide "repo" lease conflicts with active step lease in same repo.
		if _, err = fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:        "svc-a",
			StepID:        "repo",
			OwnerID:       "worker-2",
			TTL:           time.Minute,
			ReservedSteps: 1,
		}, clockAt(t0.Add(30*time.Second))); !errors.Is(err, fleet.ErrLeaseConflict) {
			t.Fatalf("expected ErrLeaseConflict claiming repo lease over step lease, got %v", err)
		}

		// Shared budget reservation blocks a second task exceeding MaxSteps (2 reserved + 2 requested > 3).
		_, err = fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:        "svc-b",
			StepID:        "w1-runtime-floors",
			OwnerID:       "worker-2",
			TTL:           2 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 2,
			ReservedPRs:   1,
		}, clockAt(t0.Add(30*time.Second)))
		if !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected ErrBudgetExceeded for max_steps, got %v", err)
		}

		// Failed budget claim must not bump NextFencingToken.
		ckptAfterDeny, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckptAfterDeny.NextFencingToken != 1 {
			t.Fatalf("failed claim mutated NextFencingToken: got %d, want 1", ckptAfterDeny.NextFencingToken)
		}

		// Renew requires exact owner, token, and unexpired lease.
		if _, err = fleet.RenewLease(ctx, stateDir, fleet.RenewRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-2",
			FencingToken: lease1.FencingToken,
			TTL:          3 * time.Minute,
		}, clockAt(t0.Add(time.Minute))); !errors.Is(err, fleet.ErrLeaseConflict) {
			t.Fatalf("expected ErrLeaseConflict on wrong owner renew, got %v", err)
		}
		if _, err = fleet.RenewLease(ctx, stateDir, fleet.RenewRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-1",
			FencingToken: 99,
			TTL:          3 * time.Minute,
		}, clockAt(t0.Add(time.Minute))); !errors.Is(err, fleet.ErrStaleFencingToken) {
			t.Fatalf("expected ErrStaleFencingToken on wrong token renew, got %v", err)
		}
		renewed, err := fleet.RenewLease(ctx, stateDir, fleet.RenewRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-1",
			FencingToken: lease1.FencingToken,
			TTL:          3 * time.Minute,
		}, clockAt(t0.Add(time.Minute)))
		if err != nil {
			t.Fatalf("RenewLease: %v", err)
		}
		if renewed.ExpiresAt != t0.Add(4*time.Minute).Format(time.RFC3339Nano) {
			t.Fatalf("unexpected renewed expiry %s", renewed.ExpiresAt)
		}

		// Expired lease fails renew, complete, AND release even before reaper runs.
		expiredAt := t0.Add(4 * time.Minute)
		if _, err = fleet.RenewLease(ctx, stateDir, fleet.RenewRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-1",
			FencingToken: lease1.FencingToken,
			TTL:          time.Minute,
		}, clockAt(expiredAt)); !errors.Is(err, fleet.ErrStaleFencingToken) {
			t.Fatalf("expected ErrStaleFencingToken on expired renew, got %v", err)
		}
		if _, err = fleet.CompleteTask(ctx, stateDir, fleet.CompleteRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-1",
			FencingToken: lease1.FencingToken,
		}, clockAt(expiredAt)); !errors.Is(err, fleet.ErrStaleFencingToken) {
			t.Fatalf("expected ErrStaleFencingToken on expired complete, got %v", err)
		}
		if _, err = fleet.ReleaseLease(ctx, stateDir, fleet.ReleaseRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-1",
			FencingToken: lease1.FencingToken,
		}, clockAt(expiredAt)); !errors.Is(err, fleet.ErrStaleFencingToken) {
			t.Fatalf("expected ErrStaleFencingToken on expired release, got %v", err)
		}

		// Reclaiming after expiry reaps lease1, frees its reservations, and allocates token 2.
		lease2, err := fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:        "svc-a",
			StepID:        "w1-runtime-floors",
			OwnerID:       "worker-2",
			TTL:           2 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 2,
			ReservedPRs:   1,
		}, clockAt(expiredAt))
		if err != nil {
			t.Fatalf("ClaimTask reclaim: %v", err)
		}
		if lease2.FencingToken <= lease1.FencingToken {
			t.Fatalf("fencing token did not increase: lease1=%d lease2=%d", lease1.FencingToken, lease2.FencingToken)
		}

		// Stale worker-1 attempting CompleteTask or ReconcileTaskResult fails closed with ErrStaleFencingToken.
		if _, err = fleet.CompleteTask(ctx, stateDir, fleet.CompleteRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-1",
			FencingToken: lease1.FencingToken,
		}, clockAt(expiredAt.Add(10*time.Second))); !errors.Is(err, fleet.ErrStaleFencingToken) {
			t.Fatalf("expected ErrStaleFencingToken for stale CompleteTask, got %v", err)
		}
		if _, err = fleet.ReconcileTaskResult(ctx, stateDir, fleet.ReconcileRequest{
			TaskID:       lease1.TaskID,
			OwnerID:      "worker-2",
			FencingToken: lease1.FencingToken,
			ReposUsed:    1,
			StepsUsed:    1,
		}, clockAt(expiredAt.Add(10*time.Second))); !errors.Is(err, fleet.ErrStaleFencingToken) {
			t.Fatalf("expected ErrStaleFencingToken for stale token on current owner, got %v", err)
		}

		// Exceeding budget on reconcile leaves the lease intact.
		if _, err = fleet.ReconcileTaskResult(ctx, stateDir, fleet.ReconcileRequest{
			TaskID:       lease2.TaskID,
			OwnerID:      "worker-2",
			FencingToken: lease2.FencingToken,
			ReposUsed:    1,
			StepsUsed:    4,
		}, clockAt(expiredAt.Add(10*time.Second))); !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected ErrBudgetExceeded on over-budget reconcile, got %v", err)
		}

		// Valid completion releases reservation and commits actual usage counters.
		if _, err = fleet.ReconcileTaskResult(ctx, stateDir, fleet.ReconcileRequest{
			TaskID:       lease2.TaskID,
			OwnerID:      "worker-2",
			FencingToken: lease2.FencingToken,
			ReposUsed:    1,
			StepsUsed:    1,
			PRsUsed:      1,
		}, clockAt(expiredAt.Add(10*time.Second))); err != nil {
			t.Fatalf("ReconcileTaskResult valid: %v", err)
		}

		// Claim, then ReleaseLease frees reservation without committing usage.
		lease3, err := fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:        "svc-b",
			StepID:        "w1-runtime-floors",
			OwnerID:       "worker-3",
			TTL:           2 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 2,
			ReservedPRs:   1,
		}, clockAt(expiredAt.Add(20*time.Second)))
		if err != nil {
			t.Fatalf("ClaimTask lease3: %v", err)
		}
		// Step lease conflicts with repo-wide "repo" lease in reverse direction too.
		if _, err = fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:        "svc-c",
			StepID:        "repo",
			OwnerID:       "worker-3",
			TTL:           2 * time.Minute,
			ReservedRepos: 0,
			ReservedSteps: 0,
		}, clockAt(expiredAt.Add(20*time.Second))); err != nil {
			t.Fatalf("ClaimTask svc-c/repo: %v", err)
		}
		if _, err = fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID:  "svc-c",
			StepID:  "w1-runtime-floors",
			OwnerID: "worker-4",
			TTL:     2 * time.Minute,
		}, clockAt(expiredAt.Add(20*time.Second))); !errors.Is(err, fleet.ErrLeaseConflict) {
			t.Fatalf("expected ErrLeaseConflict claiming step under repo-wide lease, got %v", err)
		}
		if _, err = fleet.ReleaseLease(ctx, stateDir, fleet.ReleaseRequest{
			TaskID:       lease3.TaskID,
			OwnerID:      "worker-2",
			FencingToken: lease3.FencingToken,
		}, clockAt(expiredAt.Add(25*time.Second))); !errors.Is(err, fleet.ErrLeaseConflict) {
			t.Fatalf("expected ErrLeaseConflict on wrong owner release, got %v", err)
		}
		if _, err = fleet.ReleaseLease(ctx, stateDir, fleet.ReleaseRequest{
			TaskID:       lease3.TaskID,
			OwnerID:      "worker-3",
			FencingToken: lease3.FencingToken,
		}, clockAt(expiredAt.Add(25*time.Second))); err != nil {
			t.Fatalf("ReleaseLease valid: %v", err)
		}

		ckptFinal, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(ckptFinal.Leases) != 1 || ckptFinal.NextFencingToken != 4 {
			t.Fatalf("unexpected final leases/token: leases=%d next=%d", len(ckptFinal.Leases), ckptFinal.NextFencingToken)
		}
		if ckptFinal.Usage != (fleet.BudgetUsage{ReposMigrated: 1, StepsExecuted: 1, PRsOpened: 1}) {
			t.Fatalf("unexpected final usage: %+v", ckptFinal.Usage)
		}
	})

	t.Run("active_budget_prs_expired_sibling_unlimited_overflow_and_nil_leases", func(t *testing.T) {
		// Failed claim on a zero-value Checkpoint with nil Leases must keep Leases nil.
		ckptNil := &fleet.Checkpoint{Budget: fleet.Budget{MaxSteps: 1}}
		if _, err := ckptNil.ClaimTask(fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute, ReservedSteps: 2,
		}, t0); !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected ErrBudgetExceeded, got %v", err)
		}
		if ckptNil.Leases != nil {
			t.Fatalf("failed claim initialized nil Leases map")
		}

		// Overflow must fail closed even when budget dimension is 0 (unlimited).
		ckptInf := fleet.NewCheckpoint("inf", "nsa-hybrid-2026", t.TempDir(), fleet.Budget{}, t0)
		ckptInf.Usage.StepsExecuted = math.MaxInt - 1
		if _, err := ckptInf.ClaimTask(fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute, ReservedSteps: 5,
		}, t0); !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected ErrBudgetExceeded on unlimited overflow, got %v", err)
		}

		// CountActiveBudgetPRs counts against MaxOpenPRs in both ClaimTask and ReconcileTaskResult.
		ckptPR := fleet.NewCheckpoint("prs", "nsa-hybrid-2026", t.TempDir(), fleet.Budget{MaxOpenPRs: 1}, t0)
		ckptPR.PRs["svc-x/w1"] = fleet.TrackedPR{
			Key: "svc-x/w1", RepoID: "svc-x", StepID: "w1", Status: fleet.PRStatusOpened, PRURL: "https://example.invalid/pr/1",
		}
		if _, err := ckptPR.ClaimTask(fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute, ReservedPRs: 1,
		}, t0); !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected ClaimTask to honor CountActiveBudgetPRs, got %v", err)
		}
		lZero, err := ckptPR.ClaimTask(fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute, ReservedPRs: 0,
		}, t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = ckptPR.ReconcileTaskResult(fleet.ReconcileRequest{
			TaskID: lZero.TaskID, OwnerID: lZero.OwnerID, FencingToken: lZero.FencingToken, PRsUsed: 1,
		}, t0.Add(10*time.Second)); !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected ReconcileTaskResult to honor CountActiveBudgetPRs, got %v", err)
		}

		// Expired sibling lease B must not block reconciliation (or Save/ValidateInvariants) of active lease A.
		sibDir := t.TempDir()
		sibBudget := fleet.Budget{MaxSteps: 2}
		if _, claimErr := fleet.ClaimTask(t.Context(), sibDir, fleet.ClaimRequest{
			RepoID: "svc-b", StepID: "w1", OwnerID: "w2", TTL: time.Minute, ReservedSteps: 1,
			DefaultBudget: &sibBudget,
		}, clockAt(t0)); claimErr != nil {
			t.Fatal(claimErr)
		}
		lA, err := fleet.ClaimTask(t.Context(), sibDir, fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: 5 * time.Minute, ReservedSteps: 1,
		}, clockAt(t0))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fleet.ReconcileTaskResult(t.Context(), sibDir, fleet.ReconcileRequest{
			TaskID: lA.TaskID, OwnerID: lA.OwnerID, FencingToken: lA.FencingToken, StepsUsed: 2,
		}, clockAt(t0.Add(2*time.Minute))); err != nil {
			t.Fatalf("expired sibling lease wrongly blocked active disk-backed reconcile: %v", err)
		}
		ckptSibAfter, err := fleet.LoadCheckpoint(sibDir)
		if err != nil {
			t.Fatal(err)
		}
		if len(ckptSibAfter.Leases) != 0 || ckptSibAfter.Usage.StepsExecuted != 2 {
			t.Fatalf("expected expired sibling reaped and steps=2, got leases=%+v usage=%+v", ckptSibAfter.Leases, ckptSibAfter.Usage)
		}

		// 1 existing opened TrackedPR + 1 standalone committed lease PR against MaxOpenPRs=2
		// must reject a 3rd reservation (no undercounting).
		combDir := t.TempDir()
		combCkpt := fleet.NewCheckpoint("comb", "nsa-hybrid-2026", combDir, fleet.Budget{MaxOpenPRs: 2}, t0)
		combCkpt.PRs["svc-x/w1"] = fleet.TrackedPR{
			Key: "svc-x/w1", RepoID: "svc-x", StepID: "w1", Status: fleet.PRStatusOpened, PRURL: "https://example.invalid/pr/1",
		}
		if saveErr := combCkpt.Save(combDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		lComb, err := fleet.ClaimTask(t.Context(), combDir, fleet.ClaimRequest{
			RepoID: "svc-y", StepID: "w1", OwnerID: "w1", TTL: 5 * time.Minute, ReservedPRs: 1,
		}, clockAt(t0))
		if err != nil {
			t.Fatalf("expected 2nd PR reservation to fit (1 tracked + 1 reserved <= 2): %v", err)
		}
		if _, err = fleet.ReconcileTaskResult(t.Context(), combDir, fleet.ReconcileRequest{
			TaskID: lComb.TaskID, OwnerID: lComb.OwnerID, FencingToken: lComb.FencingToken, PRsUsed: 1,
		}, clockAt(t0.Add(10*time.Second))); err != nil {
			t.Fatalf("expected standalone reconcile of 2nd PR to succeed: %v", err)
		}
		if _, err = fleet.ClaimTask(t.Context(), combDir, fleet.ClaimRequest{
			RepoID: "svc-z", StepID: "w1", OwnerID: "w2", TTL: 5 * time.Minute, ReservedPRs: 1,
		}, clockAt(t0.Add(20*time.Second))); !errors.Is(err, fleet.ErrBudgetExceeded) {
			t.Fatalf("expected 3rd PR reservation (1 tracked + 1 standalone + 1 reserved > 2) to fail with ErrBudgetExceeded, got %v", err)
		}
	})

	t.Run("post_lock_clock_sampled_inside_lock", func(t *testing.T) {
		stateDir := t.TempDir()
		var clockCalls atomic.Int32
		firstTime := t0
		postLockTime := t0.Add(90 * time.Second)

		// First call initializes and holds a lease at t0.
		if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: 30 * time.Second,
		}, func() time.Time {
			if clockCalls.Add(1) == 1 {
				return firstTime
			}
			return postLockTime
		}); err != nil {
			t.Fatal(err)
		}
		// Second call simulates a clock advancing before/inside lock; expired lease at t0+90s reclaims.
		l2, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w2", TTL: time.Minute,
		}, func() time.Time {
			return postLockTime
		})
		if err != nil {
			t.Fatal(err)
		}
		if l2.AcquiredAt != postLockTime.Format(time.RFC3339Nano) {
			t.Fatalf("expected post-lock AcquiredAt %s, got %s", postLockTime.Format(time.RFC3339Nano), l2.AcquiredAt)
		}
	})

	t.Run("reap_expired_leases_preserves_monotonic_token", func(t *testing.T) {
		stateDir := t.TempDir()
		ctx := t.Context()
		l1, err := fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute, ReservedSteps: 1,
		}, clockAt(t0))
		if err != nil {
			t.Fatal(err)
		}
		l2, err := fleet.ClaimTask(ctx, stateDir, fleet.ClaimRequest{
			RepoID: "svc-b", StepID: "w1", OwnerID: "w2", TTL: 5 * time.Minute, ReservedSteps: 1,
		}, clockAt(t0))
		if err != nil {
			t.Fatal(err)
		}
		reaped, err := fleet.ReapExpiredLeases(ctx, stateDir, clockAt(t0.Add(2*time.Minute)))
		if err != nil {
			t.Fatal(err)
		}
		if len(reaped) != 1 || reaped[0].TaskID != l1.TaskID {
			t.Fatalf("expected only %s reaped, got %+v", l1.TaskID, reaped)
		}
		active, err := fleet.LoadActiveLeases(stateDir, t0.Add(2*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if len(active) != 1 || active[0].TaskID != l2.TaskID {
			t.Fatalf("expected only %s active, got %+v", l2.TaskID, active)
		}
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckpt.NextFencingToken != 2 {
			t.Fatalf("reap must preserve NextFencingToken=2, got %d", ckpt.NextFencingToken)
		}
	})

	t.Run("symlink_state_dir_rejected", func(t *testing.T) {
		base := t.TempDir()
		realDir := filepath.Join(base, "real")
		if err := os.MkdirAll(realDir, 0o750); err != nil {
			t.Fatal(err)
		}
		linkDir := filepath.Join(base, "link")
		if err := os.Symlink(realDir, linkDir); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.ClaimTask(t.Context(), linkDir, fleet.ClaimRequest{
			RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute,
		}, clockAt(t0)); err == nil {
			t.Fatal("expected symlinked state dir to be rejected by ClaimTask")
		}
	})

	t.Run("invariants_reject_malformed_leases", func(t *testing.T) {
		cases := []struct {
			name string
			json string
		}{
			{"zero_token", `{"version":"1","next_fencing_token":1,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":0,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`},
			{"token_gt_next", `{"version":"1","next_fencing_token":1,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":2,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`},
			{"duplicate_token", `{"version":"1","next_fencing_token":2,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"},"b/w1":{"task_id":"b/w1","repo_id":"b","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`},
			{"inverted_timestamps", `{"version":"1","next_fencing_token":1,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:05:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`},
			{"negative_reservation", `{"version":"1","next_fencing_token":1,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_repos":-1}}}`},
			{"budget_exceeded", `{"version":"1","budget":{"max_repos":1},"usage":{"repos_migrated":1},"next_fencing_token":1,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","reserved_repos":1}}}`},
			{"mismatched_key", `{"version":"1","next_fencing_token":1,"leases":{"x/w1":{"task_id":"x/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`},
			{"slash_in_step", `{"version":"1","next_fencing_token":1,"leases":{"a/x/y":{"task_id":"a/x/y","repo_id":"a","step_id":"x/y","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z"}}}`},
			{"nul_worktree", `{"version":"1","next_fencing_token":1,"leases":{"a/w1":{"task_id":"a/w1","repo_id":"a","step_id":"w1","owner_id":"o","fencing_token":1,"acquired_at":"2026-12-28T00:00:00Z","expires_at":"2026-12-28T00:05:00Z","worktree_path":"/tmp/\u0000x"}}}`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				if err := os.WriteFile(filepath.Join(dir, "checkpoint.json"), []byte(tc.json), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := fleet.LoadCheckpoint(dir); err == nil {
					t.Fatalf("expected LoadCheckpoint to reject %s", tc.name)
				}
			})
		}
	})
}

func TestFleetRunBoundedConcurrency(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	makeRepo := func(name string) string {
		return initGitRepo(t, filepath.Join(root, name), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
	}
	repoA := makeRepo("svc-alpha")
	repoB := makeRepo("svc-beta")
	repoC := makeRepo("svc-gamma")

	manifestPath := filepath.Join(root, "fleet.json")
	m := fleet.Manifest{
		Version:    fleet.ManifestVersion,
		Name:       "concurrent-fleet",
		Policy:     string(policy.ProfileNSAHybrid2026),
		BaseBranch: "main",
		Repos: []fleet.RepoTarget{
			{ID: "svc-alpha", Path: repoA, Priority: 1},
			{ID: "svc-beta", Path: repoB, Priority: 10},
			{ID: "svc-gamma", Path: repoC, Priority: 5},
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	fixer := funcRunner{
		name: "concurrent-fixer",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
			return migrate.AgentResponse{Output: "ok"}, nil
		},
	}

	t.Run("invalid_concurrency_rejected", func(t *testing.T) {
		for _, bad := range []int{-1, fleet.MaxConcurrency + 1} {
			_, runErr := fleet.Run(t.Context(), fleet.Options{
				ManifestPath: manifestPath,
				StateDir:     t.TempDir(),
				Concurrency:  bad,
			})
			if runErr == nil {
				t.Fatalf("expected invalid concurrency %d to fail", bad)
			}
		}
	})

	t.Run("non_resume_preserves_fencing_tokens_and_active_leases", func(t *testing.T) {
		stateDir := filepath.Join(root, "non-resume-lease-state")
		now := fixedClock(1)
		l1, claimErr := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID: "svc-alpha", StepID: "w2-tls-proxy", OwnerID: "ext-worker", TTL: 10 * time.Minute, ReservedSteps: 1,
		}, now)
		if claimErr != nil {
			t.Fatal(claimErr)
		}
		// Non-resume inventory run must preserve NextFencingToken and active unexpired leases.
		if _, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Now:          now,
		}); runErr != nil {
			t.Fatalf("non-resume inventory run: %v", runErr)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if ckpt.NextFencingToken != l1.FencingToken || len(ckpt.Leases) != 1 {
			t.Fatalf("non-resume run dropped fencing token or active lease: next=%d leases=%+v", ckpt.NextFencingToken, ckpt.Leases)
		}
		// Non-resume migrate (both sequential and concurrent) must refuse conflicting active step lease.
		for _, conc := range []int{1, 2} {
			_, runErr := fleet.Run(t.Context(), fleet.Options{
				ManifestPath: manifestPath,
				StateDir:     stateDir,
				Migrate:      true,
				Concurrency:  conc,
				MaxRetries:   1,
				Runner:       fixer,
				Now:          now,
			})
			if !errors.Is(runErr, fleet.ErrLeaseConflict) {
				t.Fatalf("concurrency=%d expected ErrLeaseConflict on leased step, got %v", conc, runErr)
			}
		}

		// Externally leased install-gate step must also block both sequential and concurrent fleet.Run.
		gateStateDir := filepath.Join(root, "non-resume-gate-lease-state")
		if _, claimErr := fleet.ClaimTask(t.Context(), gateStateDir, fleet.ClaimRequest{
			RepoID: "svc-alpha", StepID: "install-gate", OwnerID: "ext-gate", TTL: 10 * time.Minute,
		}, now); claimErr != nil {
			t.Fatal(claimErr)
		}
		for _, conc := range []int{1, 2} {
			_, runErr := fleet.Run(t.Context(), fleet.Options{
				ManifestPath: manifestPath,
				StateDir:     gateStateDir,
				Migrate:      true,
				InstallGate:  true,
				Concurrency:  conc,
				MaxRetries:   1,
				Runner:       fixer,
				Now:          now,
			})
			if !errors.Is(runErr, fleet.ErrLeaseConflict) {
				t.Fatalf("concurrency=%d expected ErrLeaseConflict on leased install-gate, got %v", conc, runErr)
			}
		}
	})

	t.Run("bounded_parallel_isolated_worktrees_preserves_stale_user_worktree_and_resume", func(t *testing.T) {
		stateDir := filepath.Join(root, "conc-state")
		clock := fixedClock(1)

		// Add an unrelated prunable worktree entry on repoA to prove cleanup never runs `git worktree prune`.
		staleDir := filepath.Join(root, "stale-user-wt")
		if out, wtErr := gitutil.Command(t.Context(), repoA, "worktree", "add", "--detach", staleDir, "HEAD").CombinedOutput(); wtErr != nil {
			t.Fatalf("add stale worktree: %v (%s)", wtErr, string(out))
		}
		if err := os.RemoveAll(staleDir); err != nil {
			t.Fatal(err)
		}
		defer func() {
			_ = gitutil.Command(context.Background(), repoA, "worktree", "remove", "--force", staleDir).Run()
		}()

		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Concurrency:  2,
			MaxRetries:   1,
			Runner:       fixer,
			Now:          clock,
		})
		if runErr != nil {
			t.Fatalf("fleet.Run concurrency=2: %v", runErr)
		}
		if rep.Summary.TotalRepos != 3 || rep.Summary.Completed != 3 || rep.Summary.Failed != 0 || rep.Summary.LocalBranches != 3 {
			t.Fatalf("unexpected concurrent report summary: %+v", rep.Summary)
		}
		if rep.Usage.ReposMigrated != 3 || rep.Usage.StepsExecuted != 3 {
			t.Fatalf("unexpected concurrent budget usage: %+v", rep.Usage)
		}

		// Verify unrelated prunable worktree remained registered (no repo-wide prune).
		outA, errA := gitutil.Command(t.Context(), repoA, "worktree", "list", "--porcelain").Output()
		if errA != nil {
			t.Fatal(errA)
		}
		if !strings.Contains(string(outA), staleDir) {
			t.Fatalf("unrelated user worktree was pruned:\n%s", string(outA))
		}
		if count := strings.Count(string(outA), "worktree "); count != 2 {
			t.Fatalf("expected primary + unrelated stale worktree for svc-alpha, got:\n%s", string(outA))
		}

		// Verify canonical repo paths on PRs, zero leaked leases, and monotonic fencing tokens.
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if len(ckpt.Leases) != 0 || ckpt.NextFencingToken < 3 {
			t.Fatalf("unexpected checkpoint leases=%d next_fencing_token=%d", len(ckpt.Leases), ckpt.NextFencingToken)
		}
		wantPaths := map[string]string{"svc-alpha": repoA, "svc-beta": repoB, "svc-gamma": repoC}
		for _, pr := range rep.PRs {
			wantPath := wantPaths[pr.RepoID]
			if pr.RepoPath != wantPath {
				t.Fatalf("PR %s recorded temp RepoPath %q, want canonical %q", pr.Key, pr.RepoPath, wantPath)
			}
			if pr.VerifiedInputs == nil || pr.VerifiedInputs.RepoPath != wantPath {
				t.Fatalf("PR %s VerifiedInputs.RepoPath mismatch: %+v", pr.Key, pr.VerifiedInputs)
			}
		}

		// Resuming after concurrent run must cleanly reuse all 3 verified repos.
		rep2, runErr2 := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Concurrency:  2,
			MaxRetries:   1,
			Runner:       fixer,
			Now:          clock,
		})
		if runErr2 != nil {
			t.Fatalf("resumed fleet.Run concurrency=2: %v", runErr2)
		}
		if rep2.Summary.Resumed != 3 || rep2.Summary.Completed != 3 {
			t.Fatalf("expected all 3 repos resumed after concurrent run, got %+v", rep2.Summary)
		}
	})

	t.Run("dirty_and_subdir_checkout_rejected_before_detached_worktree", func(t *testing.T) {
		dirtyRepo := makeRepo("svc-dirty")
		writeRepoFile(t, dirtyRepo, "untracked.txt", "dirty\n")
		stateDir := filepath.Join(root, "conc-dirty-state")
		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{dirtyRepo},
			StateDir:    stateDir,
			Migrate:     true,
			Concurrency: 2,
			MaxRetries:  1,
			Runner:      fixer,
			Now:         fixedClock(1),
		})
		if runErr != nil {
			t.Fatalf("fleet.Run dirty repo: %v", runErr)
		}
		if rep.Summary.Failed != 1 || !strings.Contains(rep.Repos[0].Error, "dirty") {
			t.Fatalf("expected dirty checkout failure, got %+v", rep.Repos)
		}

		subRepo := makeRepo("svc-sub")
		subDir := filepath.Join(subRepo, "nginx")
		repSub, runErrSub := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{subDir},
			StateDir:    filepath.Join(root, "conc-sub-state"),
			Migrate:     true,
			Concurrency: 2,
			MaxRetries:  1,
			Runner:      fixer,
			Now:         fixedClock(1),
		})
		if runErrSub != nil {
			t.Fatalf("fleet.Run subdir repo: %v", runErrSub)
		}
		if repSub.Summary.Failed != 1 {
			t.Fatalf("expected subdirectory checkout failure, got %+v", repSub.Repos)
		}
	})

	t.Run("deterministic_priority_under_max_repos_1_and_canceled_ctx", func(t *testing.T) {
		stateDir := filepath.Join(root, "conc-prio-state")
		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Concurrency:  3,
			Budget:       fleet.Budget{MaxRepos: 1},
			MaxRetries:   1,
			Runner:       fixer,
			Now:          fixedClock(1),
		})
		if runErr != nil {
			t.Fatalf("fleet.Run max_repos=1: %v", runErr)
		}
		if rep.Usage.ReposMigrated != 1 || rep.Summary.Completed != 1 || rep.Summary.BudgetDeferred != 2 {
			t.Fatalf("unexpected priority report: usage=%+v summary=%+v", rep.Usage, rep.Summary)
		}
		for _, rc := range rep.Repos {
			if rc.RepoID == "svc-beta" && rc.Status != fleet.RepoCompleted {
				t.Fatalf("highest-priority svc-beta (priority=10) must win max_repos=1, got %s", rc.Status)
			}
		}

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := fleet.Run(canceledCtx, fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     filepath.Join(root, "conc-cancel-state"),
			Migrate:      true,
			Concurrency:  2,
			Runner:       fixer,
		}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("concurrent_worker_panic_recovered_and_lease_released", func(t *testing.T) {
		stateDir := filepath.Join(root, "conc-panic-state")
		panicker := funcRunner{
			name: "panicker",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				panic("simulated worker crash")
			},
		}
		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Concurrency:  2,
			MaxRetries:   0,
			Runner:       panicker,
			Now:          fixedClock(1),
		})
		if runErr != nil {
			t.Fatalf("expected panic to be recovered cleanly, got err=%v", runErr)
		}
		if rep.Summary.Failed != 3 {
			t.Fatalf("expected all 3 panicking repos marked failed, got %+v", rep.Summary)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if len(ckpt.Leases) != 0 {
			t.Fatalf("expected zero leaked leases after worker panics, got %+v", ckpt.Leases)
		}
	})

	t.Run("concurrent_dry_run_leaves_repos_clean", func(t *testing.T) {
		stateDir := filepath.Join(root, "conc-dry-state")
		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			DryRun:       true,
			Concurrency:  2,
			Now:          fixedClock(1),
		})
		if runErr != nil {
			t.Fatalf("fleet.Run concurrent dry-run: %v", runErr)
		}
		if rep.Summary.Completed != 3 || rep.Summary.Failed != 0 {
			t.Fatalf("unexpected concurrent dry-run summary: %+v", rep.Summary)
		}
	})

	t.Run("max_open_prs_defers_new_step_and_dependents_while_updating_independent_open_pr", func(t *testing.T) {
		repoMix := initGitRepo(t, filepath.Join(root, "svc-mix"), map[string]string{
			"go.mod": "module example.com/svcmix\n\ngo 1.22\n",
			"tls.go": "package svcmix\n\nimport \"crypto/tls\"\n\nfunc c() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}}\n}\n",
			"etc/ssh/sshd_config": strings.Join([]string{
				"KexAlgorithms curve25519-sha256",
				"HostKeyAlgorithms ecdsa-sha2-nistp384",
				"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
				"",
			}, "\n"),
		})
		initOriginRemote(t, repoMix)
		if out, err := gitutil.Command(t.Context(), repoMix, "branch", "pqc/w2-ssh-kex", "main").CombinedOutput(); err != nil {
			t.Fatalf("create branch: %v (%s)", err, string(out))
		}
		if out, err := gitutil.Command(t.Context(), repoMix, "push", "origin", "pqc/w2-ssh-kex").CombinedOutput(); err != nil {
			t.Fatalf("push branch: %v (%s)", err, string(out))
		}
		headOut, err := gitutil.Command(t.Context(), repoMix, "rev-parse", "HEAD").Output()
		if err != nil {
			t.Fatal(err)
		}
		baseSHA := strings.TrimSpace(string(headOut))
		originURL, err := gitutil.SanitizedOriginURL(t.Context(), repoMix)
		if err != nil {
			t.Fatal(err)
		}
		mixState := filepath.Join(root, "mix-state")
		now := fixedClock(1)
		ckpt := fleet.NewCheckpoint("mix", "nsa-hybrid-2026", mixState, fleet.Budget{MaxOpenPRs: 1}, now())
		ckpt.PRs["svc-mix/w2-ssh-kex"] = fleet.TrackedPR{
			Key: "svc-mix/w2-ssh-kex", RepoID: "svc-mix", RepoPath: repoMix,
			StepID: "w2-ssh-kex", Wave: 2, Branch: "pqc/w2-ssh-kex", BaseBranch: "main",
			CommitSHA: baseSHA, OriginCommitSHA: baseSHA, OriginRemoteURL: originURL,
			Status: fleet.PRStatusOpened, PRURL: "https://example.invalid/pr/1",
			UpdatedAt: now().UTC().Format(time.RFC3339),
		}
		if err := os.MkdirAll(mixState, 0o750); err != nil {
			t.Fatal(err)
		}
		registerFleetGHHook(t, repoMix, `#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '{"url":"https://example.invalid/pr/1","state":"OPEN","baseRefName":"main","headRefName":"pqc/w2-ssh-kex"}\n'
  exit 0
fi
exit 1
`)
		if err := ckpt.Save(mixState); err != nil {
			t.Fatal(err)
		}

		var ranSteps []string
		mixFixer := funcRunner{
			name: "mix-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				ranSteps = append(ranSteps, req.Step.ID)
				if req.Step.ID == "w2-ssh-kex" {
					writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
				}
				return migrate.AgentResponse{Output: "ok"}, nil
			},
		}
		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repoMix},
			StateDir:   mixState,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 0,
			Runner:     mixFixer,
			Now:        now,
		})
		if runErr != nil {
			t.Fatalf("fleet.Run mix: %v", runErr)
		}
		if len(ranSteps) != 1 || ranSteps[0] != "w2-ssh-kex" {
			t.Fatalf("expected only independent opened step w2-ssh-kex to run (deferring w1-runtime-floors and dependent w2-tls-go), got %v", ranSteps)
		}
		if rep.Summary.BudgetDeferred != 1 {
			t.Fatalf("expected repo marked budget_deferred due to deferred new-PR steps, got summary=%+v repo=%+v", rep.Summary, rep.Repos[0])
		}
	})

	t.Run("standalone_prs_preserved_across_resume_and_non_resume", func(t *testing.T) {
		stateDir := filepath.Join(root, "standalone-pr-persist-state")
		repo := filepath.Join(root, "standalone-pr-repo")
		initGitRepo(t, repo, map[string]string{"README.md": "clean\n"})
		baseTime := time.Date(2026, 12, 28, 19, 0, 0, 0, time.UTC)
		ckpt := fleet.NewCheckpoint("persist", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{MaxOpenPRs: 1}, baseTime)
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatal(err)
		}
		lease, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID:      "standalone-pr-repo",
			StepID:      "w1-runtime-floors",
			OwnerID:     "worker-a",
			TTL:         time.Minute,
			ReservedPRs: 1,
		}, func() time.Time { return baseTime })
		if err != nil {
			t.Fatalf("ClaimTask: %v", err)
		}
		if _, err := fleet.ReconcileTaskResult(t.Context(), stateDir, fleet.ReconcileRequest{
			TaskID:       lease.TaskID,
			OwnerID:      "worker-a",
			FencingToken: lease.FencingToken,
			PRsUsed:      1,
		}, func() time.Time { return baseTime.Add(5 * time.Second) }); err != nil {
			t.Fatalf("ReconcileTaskResult: %v", err)
		}

		for _, resume := range []bool{true, false} {
			if _, err := fleet.Run(t.Context(), fleet.Options{
				RepoPaths: []string{repo},
				StateDir:  stateDir,
				Resume:    resume,
				Budget:    fleet.Budget{MaxOpenPRs: 1},
				Now:       func() time.Time { return baseTime.Add(10 * time.Second) },
			}); err != nil {
				t.Fatalf("fleet.Run(resume=%t): %v", resume, err)
			}
			loaded, err := fleet.LoadCheckpoint(stateDir)
			if err != nil {
				t.Fatalf("LoadCheckpoint(resume=%t): %v", resume, err)
			}
			if loaded.StandalonePRsOpened != 1 {
				t.Fatalf("resume=%t lost StandalonePRsOpened: got %d, want 1", resume, loaded.StandalonePRsOpened)
			}
			if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
				RepoID:      "standalone-pr-repo",
				StepID:      "w2-tls-go",
				OwnerID:     "worker-b",
				TTL:         time.Minute,
				ReservedPRs: 1,
			}, func() time.Time { return baseTime.Add(15 * time.Second) }); !errors.Is(err, fleet.ErrBudgetExceeded) {
				t.Fatalf("resume=%t must reject over-budget claim, got err=%v", resume, err)
			}
			// Injecting an outstanding PR reservation alongside StandalonePRsOpened=1 under MaxOpenPRs=1 must fail ValidateInvariants.
			bad := *loaded
			bad.Leases = map[string]fleet.TaskLease{
				"standalone-pr-repo/w2-tls-go": {
					TaskID:       "standalone-pr-repo/w2-tls-go",
					RepoID:       "standalone-pr-repo",
					StepID:       "w2-tls-go",
					OwnerID:      "worker-b",
					FencingToken: loaded.NextFencingToken + 1,
					AcquiredAt:   baseTime.Add(15 * time.Second).Format(time.RFC3339Nano),
					ExpiresAt:    baseTime.Add(75 * time.Second).Format(time.RFC3339Nano),
					ReservedPRs:  1,
				},
			}
			bad.NextFencingToken = loaded.NextFencingToken + 1
			if err := bad.ValidateInvariants(); err == nil {
				t.Fatalf("resume=%t expected ValidateInvariants to reject ReservedPRs=1 when StandalonePRsOpened=1 and MaxOpenPRs=1", resume)
			}
			// 1 tracked open PR + 1 standalone PR + 1 reserved PR against MaxOpenPRs=2 must also fail ValidateInvariants.
			badCombo := bad
			badCombo.Budget.MaxOpenPRs = 2
			badCombo.PRs = map[string]fleet.TrackedPR{
				"svc-other/w1": {Key: "svc-other/w1", RepoID: "svc-other", StepID: "w1", Status: fleet.PRStatusOpened, PRURL: "https://example.invalid/pr/9"},
			}
			if err := badCombo.ValidateInvariants(); err == nil {
				t.Fatalf("resume=%t expected ValidateInvariants to reject 1 tracked + 1 standalone + 1 reserved under MaxOpenPRs=2", resume)
			}
		}
	})
}

func TestSequentialBudgetAndRolloutPreserveLeaseInvariants(t *testing.T) {
	t.Parallel()

	t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	t.Run("sequential_runner_defers_when_sibling_lease_reserves_budget", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "seq-budget-repo"), map[string]string{
			"go.mod": "module example.com/seq\n\ngo 1.22\n",
			"tls.go": "package seq\nimport \"crypto/tls\"\nfunc Cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n",
		})
		stateDir := t.TempDir()
		budget := fleet.Budget{MaxRepos: 2, MaxSteps: 1}
		if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID:        "sibling-svc",
			StepID:        "w1-runtime-floors",
			OwnerID:       "worker-sib",
			TTL:           5 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 1,
			DefaultBudget: &budget,
		}, clockAt(t0)); err != nil {
			t.Fatal(err)
		}

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Migrate:   true,
			DryRun:    true,
			Budget:    budget,
			Now:       clockAt(t0.Add(10 * time.Second)),
		})
		if err != nil {
			t.Fatalf("sequential fleet.Run with reserved MaxSteps=1: %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "seq-budget-repo")
		if rc.Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected seq-budget-repo deferred by active sibling lease reservation, got %+v", rc)
		}
	})

	t.Run("sequential_open_prs_defers_when_standalone_pr_exhausts_budget", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "seq-pr-repo"), map[string]string{
			"go.mod": "module example.com/seqpr\n\ngo 1.22\n",
			"tls.go": "package seqpr\nimport \"crypto/tls\"\nfunc Cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n",
		})
		stateDir := t.TempDir()
		budget := fleet.Budget{MaxOpenPRs: 1}
		lease, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID:        "other-svc",
			StepID:        "w1-runtime-floors",
			OwnerID:       "worker-pr",
			TTL:           5 * time.Minute,
			ReservedPRs:   1,
			DefaultBudget: &budget,
		}, clockAt(t0))
		if err != nil {
			t.Fatal(err)
		}
		if _, recErr := fleet.ReconcileTaskResult(t.Context(), stateDir, fleet.ReconcileRequest{
			TaskID:       lease.TaskID,
			OwnerID:      lease.OwnerID,
			FencingToken: lease.FencingToken,
			PRsUsed:      1,
		}, clockAt(t0.Add(5*time.Second))); recErr != nil {
			t.Fatal(recErr)
		}

		var runnerCalls atomic.Int32
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Migrate:   true,
			OpenPRs:   true,
			Budget:    budget,
			Runner: funcRunner{
				name: "reject-runner",
				fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
					runnerCalls.Add(1)
					return migrate.AgentResponse{}, errors.New("runner must not be called when StandalonePRsOpened fills MaxOpenPRs")
				},
			},
			Now: clockAt(t0.Add(10 * time.Second)),
		})
		if err != nil {
			t.Fatalf("sequential fleet.Run with exhausted standalone PR budget: %v", err)
		}
		if runnerCalls.Load() != 0 {
			t.Fatalf("expected 0 runner calls, got %d", runnerCalls.Load())
		}
		rc := findRepoCheckpoint(t, rep.Repos, "seq-pr-repo")
		if rc.Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected seq-pr-repo deferred due to StandalonePRsOpened=1/MaxOpenPRs=1, got %+v", rc)
		}
	})

	t.Run("resumed_run_reaps_expired_leases_before_saving_tighter_budget", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "reap-resume-repo"), map[string]string{
			"clean.go": "package clean\n",
		})
		stateDir := t.TempDir()
		wideBudget := fleet.Budget{MaxSteps: 4}
		if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID:        "stale-svc",
			StepID:        "w1",
			OwnerID:       "dead-worker",
			TTL:           time.Minute,
			ReservedSteps: 3,
			DefaultBudget: &wideBudget,
		}, clockAt(t0)); err != nil {
			t.Fatal(err)
		}
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Budget:    fleet.Budget{MaxSteps: 1},
			Now:       clockAt(t0.Add(5 * time.Minute)),
		})
		if err != nil {
			t.Fatalf("resumed fleet.Run with tighter budget after lease expiry failed: %v", err)
		}
		if rep.Summary.Completed != 1 {
			t.Fatalf("expected completed=1, got %+v", rep.Summary)
		}
		loaded, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if len(loaded.Leases) != 0 {
			t.Fatalf("expected expired lease reaped on resume, got %+v", loaded.Leases)
		}
	})

	t.Run("unreachable_rollout_state_and_diagnostic_survive_lease_conflict_and_resume", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "rollout-conflict-repo"), map[string]string{
			"go.mod":          "module example.com/rc\n\ngo 1.22\n",
			"tls.go":          "package rc\nimport \"crypto/tls\"\nfunc Cfg() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n",
			"nginx/live.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name live.example.invalid;\n    location / { return 200 \"ok\"; }\n  }\n}\n",
		})
		commitTS := repoCommitTimestamp(t, repo)
		stateDir := t.TempDir()
		if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
			RepoID:  "rollout-conflict-repo",
			StepID:  "repo",
			OwnerID: "other-worker",
			TTL:     5 * time.Minute,
		}, clockAt(commitTS)); err != nil {
			t.Fatal(err)
		}

		// PackHardening emits zero live-infra finding steps for an unreachable endpoint, yet Stage 1
		// must keep RepoPending (not RepoAwaitingRollout) while repo migrations remain unexecuted so
		// VerifyRollout cannot falsely promote to runtime_verified after ErrLeaseConflict.
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Pack:              model.PackHardening,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeTimeout:      200 * time.Millisecond,
			ProbeConcurrency:  1,
			Migrate:           true,
			DryRun:            true,
			Now:               clockAt(commitTS.Add(10 * time.Second)),
		}); !errors.Is(err, fleet.ErrLeaseConflict) {
			t.Fatalf("expected ErrLeaseConflict, got %v", err)
		}

		afterConflict, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc1 := afterConflict.Repos["rollout-conflict-repo"]
		if rc1.Status != fleet.RepoPending || !strings.Contains(rc1.Error, "unreachable") {
			t.Fatalf("expected RepoPending with unreachable diagnostic preserved across lease conflict, got %+v", rc1)
		}

		var probeCalls atomic.Int32
		cleanProbe := func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
			probeCalls.Add(1)
			return &fleet.ProbeObservation{
				ObservedAt: commitTS.Add(30 * time.Second),
				Report: &probe.Report{
					TargetsProbed: 1,
					Reachable:     1,
					Unreachable:   0,
					Scan: &model.ScanResult{
						Repo:           "rollout-conflict-repo",
						Policy:         string(pol.Profile),
						Pack:           pol.EffectivePack(),
						ActiveFindings: []model.Finding{},
						Assets:         []model.Asset{},
					},
				},
			}, nil
		}

		vRep1, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:  stateDir,
			MaxAge:    60 * time.Second,
			ProbeFunc: cleanProbe,
			Now:       clockAt(commitTS.Add(40 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout after lease conflict returned unexpected error: %v", err)
		}
		if !vRep1.HasFailures() || vRep1.ReposVerified != 0 {
			t.Fatalf("expected VerifyRollout to refuse promotion while repo migrations are pending, got %+v", vRep1)
		}
		if probeCalls.Load() != 0 {
			t.Fatalf("expected 0 probe calls for RepoPending, got %d", probeCalls.Load())
		}
		afterV1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rcAfterV1 := afterV1.Repos["rollout-conflict-repo"]
		if rcAfterV1.Status != fleet.RepoPending {
			t.Fatalf("expected repo to remain RepoPending after refused VerifyRollout, got %q", rcAfterV1.Status)
		}
		if !reflect.DeepEqual(rcAfterV1.Probe, rc1.Probe) {
			t.Fatalf("expected refused VerifyRollout to preserve rc.Probe verbatim:\ngot:  %+v\nwant: %+v", rcAfterV1.Probe, rc1.Probe)
		}

		// Subsequent non-migrating resume without --probe-live sets RepoAwaitingRollout and keeps diagnostic.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			Pack:              model.PackHardening,
			DiscoverEndpoints: true,
			ProbeLive:         false,
			Now:               clockAt(commitTS.Add(20 * time.Second)),
		})
		if err != nil {
			t.Fatalf("resumed run without --probe-live failed: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "rollout-conflict-repo")
		if rc2.Status != fleet.RepoAwaitingRollout || !strings.Contains(rc2.Error, "unreachable") {
			t.Fatalf("expected resumed run to preserve RepoAwaitingRollout and diagnostic, got %+v", rc2)
		}

		// Clean VerifyRollout on awaiting_rollout promotes to runtime_verified and clears stale Error.
		vRep2, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:  stateDir,
			MaxAge:    60 * time.Second,
			ProbeFunc: cleanProbe,
			Now:       clockAt(commitTS.Add(40 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout on awaiting_rollout failed: %v", err)
		}
		if vRep2.HasFailures() || vRep2.ReposVerified != 1 || probeCalls.Load() != 1 {
			t.Fatalf("expected clean VerifyRollout to promote RepoAwaitingRollout with 1 probe call, got rep=%+v calls=%d", vRep2, probeCalls.Load())
		}
		afterV2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rcV2 := afterV2.Repos["rollout-conflict-repo"]
		if rcV2.Status != fleet.RepoRuntimeVerified || rcV2.Error != "" {
			t.Fatalf("expected RepoRuntimeVerified with cleared Error, got %+v", rcV2)
		}
	})

	t.Run("budget_deferred_unreachable_probe_stays_pending_rollout", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "deferred-unreachable-repo"), map[string]string{
			"nginx/live.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name live.example.invalid;\n    location / { return 200 \"ok\"; }\n  }\n}\n",
		})
		commitTS := repoCommitTimestamp(t, repo)
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")
		stateDir := t.TempDir()
		deferredRC := fleet.RepoCheckpoint{
			RepoID:     "deferred-unreachable-repo",
			RepoPath:   repo,
			BaseBranch: "main",
			Policy:     string(policy.ProfileNSAHybrid2026),
			Pack:       model.PackHardening,
			HeadSHA:    headSHA,
			Status:     fleet.RepoBudgetDeferred,
			Probe: &fleet.ProbeSummary{
				EndpointsDiscovered:      1,
				TargetsProbed:            1,
				Reachable:                0,
				Unreachable:              1,
				Stale:                    true,
				ObservationMaxAgeSeconds: 120,
				TargetSpecs:              []string{"tls://live.example.invalid:443"},
			},
			UpdatedAt: commitTS.Add(5 * time.Second).Format(time.RFC3339),
		}
		rep := &fleet.Report{Repos: []fleet.RepoCheckpoint{deferredRC}}
		if !rep.HasPendingRollout() {
			t.Fatalf("expected Report.HasPendingRollout() == true for RepoBudgetDeferred with unreachable probe")
		}
		ckpt := fleet.NewCheckpoint("def-fleet", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, commitTS.Add(5*time.Second))
		ckpt.Repos[deferredRC.RepoID] = deferredRC
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatal(err)
		}
		var probeCalls atomic.Int32
		vRep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				probeCalls.Add(1)
				return &fleet.ProbeObservation{
					ObservedAt: commitTS.Add(10 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Unreachable:   0,
						Scan: &model.ScanResult{
							Repo:           "deferred-unreachable-repo",
							Policy:         string(pol.Profile),
							Pack:           pol.EffectivePack(),
							ActiveFindings: []model.Finding{},
							Assets:         []model.Asset{},
						},
					},
				}, nil
			},
			Now: clockAt(commitTS.Add(15 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout on budget_deferred unreachable repo failed: %v", err)
		}
		if vRep.ReposChecked != 1 || vRep.ReposVerified != 0 || !vRep.HasFailures() {
			t.Fatalf("expected VerifyRollout to inspect and refuse promoting deferred unreachable repo, got %+v", vRep)
		}
		if probeCalls.Load() != 0 {
			t.Fatalf("expected 0 probe calls for RepoBudgetDeferred, got %d", probeCalls.Load())
		}
		loaded, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if got := loaded.Repos[deferredRC.RepoID].Probe; !reflect.DeepEqual(got, deferredRC.Probe) {
			t.Fatalf("expected refused VerifyRollout to preserve deferred rc.Probe verbatim:\ngot:  %+v\nwant: %+v", got, deferredRC.Probe)
		}
	})
}
