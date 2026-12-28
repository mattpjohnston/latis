package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
)

type blockingFleetRunner struct {
	entered   chan struct{}
	enterOnce sync.Once
	release   <-chan struct{}
	onRun     func(repoRoot string)
}

func (r *blockingFleetRunner) Name() string { return "blocking-runner" }

func (r *blockingFleetRunner) Run(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	if r.enterOnce.Do(func() { close(r.entered) }); r.release != nil {
		select {
		case <-r.release:
		case <-ctx.Done():
			return migrate.AgentResponse{}, ctx.Err()
		}
	}
	if r.onRun != nil {
		r.onRun(req.RepoRoot)
	}
	target := filepath.Join(req.RepoRoot, "nginx", "site.conf")
	fixed := "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
	if err := os.WriteFile(target, []byte(fixed), 0o600); err != nil {
		return migrate.AgentResponse{}, err
	}
	return migrate.AgentResponse{Output: "fixed nginx config"}, nil
}

func TestFleetRunAllowsExternalLeaseOpsDuringSlowMigration(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name        string
		concurrency int
	}{
		{name: "sequential", concurrency: 1},
		{name: "concurrent", concurrency: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			stateDir := filepath.Join(root, "state")
			repo := initGitRepo(t, filepath.Join(root, "svc-a"), map[string]string{
				"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			})
			now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
			existing, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
				RepoID:        "svc-ext",
				StepID:        "w1-runtime-floors",
				OwnerID:       "ext-worker-1",
				TTL:           5 * time.Minute,
				ReservedRepos: 1,
				ReservedSteps: 1,
			}, clockAt(now))
			if err != nil {
				t.Fatalf("seed external lease: %v", err)
			}

			entered := make(chan struct{})
			release := make(chan struct{})
			runner := &blockingFleetRunner{entered: entered, release: release}

			runDone := make(chan error, 1)
			go func() {
				_, rErr := fleet.Run(t.Context(), fleet.Options{
					RepoPaths:   []string{repo},
					StateDir:    stateDir,
					Migrate:     true,
					Concurrency: tc.concurrency,
					MaxRetries:  1,
					Runner:      runner,
					Now:         clockAt(now),
				})
				runDone <- rErr
			}()

			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				close(release)
				t.Fatal("timed out waiting for fleet runner to enter")
			}

			// External RenewLease and ClaimTask must succeed immediately while fleet.Run is blocked in Runner.
			opCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			renewed, err := fleet.RenewLease(opCtx, stateDir, fleet.RenewRequest{
				RepoID:       "svc-ext",
				StepID:       "w1-runtime-floors",
				OwnerID:      existing.OwnerID,
				FencingToken: existing.FencingToken,
				TTL:          10 * time.Minute,
			}, clockAt(now.Add(10*time.Second)))
			if err != nil {
				close(release)
				t.Fatalf("external RenewLease blocked or failed during fleet.Run: %v", err)
			}
			claimed, err := fleet.ClaimTask(opCtx, stateDir, fleet.ClaimRequest{
				RepoID:        "svc-ext-2",
				StepID:        "w1-runtime-floors",
				OwnerID:       "ext-worker-2",
				TTL:           5 * time.Minute,
				ReservedRepos: 1,
				ReservedSteps: 1,
			}, clockAt(now.Add(10*time.Second)))
			if err != nil {
				close(release)
				t.Fatalf("external ClaimTask blocked or failed during fleet.Run: %v", err)
			}

			close(release)
			if runErr := <-runDone; runErr != nil {
				t.Fatalf("fleet.Run failed: %v", runErr)
			}

			ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			gotExt1, ok1 := ckpt.Leases[existing.TaskID]
			gotExt2, ok2 := ckpt.Leases[claimed.TaskID]
			if !ok1 || gotExt1.ExpiresAt != renewed.ExpiresAt || !ok2 || gotExt2.FencingToken != claimed.FencingToken {
				t.Fatalf("expected both external leases preserved after fleet.Run: leases=%+v", ckpt.Leases)
			}
			if _, stillActive := ckpt.Leases["svc-a/repo"]; stillActive {
				t.Fatalf("expected internal svc-a/repo lease released/reconciled, got %+v", ckpt.Leases)
			}
		})
	}
}

func TestVerifyRolloutAllowsExternalLeaseOpsAndGuardsMidProbeState(t *testing.T) {
	t.Parallel()

	t.Run("external_renew_succeeds_during_slow_probe", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "edge-rollout"), map[string]string{
			"nginx/edge.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name api.example.com;\n  }\n}\n",
		})
		ct := repoCommitTimestamp(t, repo)
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")
		stateDir := filepath.Join(root, "state")

		ckpt := fleet.NewCheckpoint("rollout-lock", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, ct.Add(5*time.Second))
		ckpt.Repos["edge-rollout"] = fleet.RepoCheckpoint{
			RepoID:               "edge-rollout",
			RepoPath:             repo,
			BaseBranch:           "main",
			Policy:               string(policy.ProfileNSAHybrid2026),
			Pack:                 model.PackPQC,
			HeadSHA:              headSHA,
			Status:               fleet.RepoAwaitingRollout,
			LivePlanSteps:        1,
			AwaitingRolloutSteps: []string{"w2-live-tls"},
			Probe: &fleet.ProbeSummary{
				EndpointsDiscovered:      1,
				TargetsProbed:            1,
				Reachable:                1,
				ActiveFindings:           1,
				ObservedAt:               ct.Add(5 * time.Second).Format(time.RFC3339Nano),
				ObservationMaxAgeSeconds: 60,
				Vantage:                  string(probe.VantageExternal),
				TargetSpecs:              []string{"tls://api.example.com:443"},
			},
			UpdatedAt: ct.Add(5 * time.Second).Format(time.RFC3339),
		}
		extLease, err := ckpt.ClaimTask(fleet.ClaimRequest{
			RepoID:        "other-svc",
			StepID:        "w1-runtime-floors",
			OwnerID:       "ext-worker",
			TTL:           5 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 1,
		}, ct.Add(5*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			rep, vErr := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
				StateDir: stateDir,
				MaxAge:   60 * time.Second,
				Now:      clockAt(ct.Add(30 * time.Second)),
				ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
					close(entered)
					<-release
					return &fleet.ProbeObservation{
						ObservedAt: ct.Add(25 * time.Second),
						Report: &probe.Report{
							TargetsProbed: 1,
							Reachable:     1,
							Scan: &model.ScanResult{
								Repo:           "edge-rollout",
								Policy:         string(pol.Profile),
								Pack:           pol.EffectivePack(),
								ActiveFindings: []model.Finding{},
							},
						},
					}, nil
				},
			})
			if vErr == nil && rep.HasFailures() {
				vErr = errors.New("unexpected rollout verification failure")
			}
			done <- vErr
		}()

		select {
		case <-entered:
		case <-time.After(10 * time.Second):
			close(release)
			t.Fatal("timed out waiting for VerifyRollout probe entry")
		}

		opCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		renewed, err := fleet.RenewLease(opCtx, stateDir, fleet.RenewRequest{
			RepoID:       "other-svc",
			StepID:       "w1-runtime-floors",
			OwnerID:      extLease.OwnerID,
			FencingToken: extLease.FencingToken,
			TTL:          10 * time.Minute,
		}, clockAt(ct.Add(15*time.Second)))
		if err != nil {
			close(release)
			t.Fatalf("external RenewLease blocked during VerifyRollout: %v", err)
		}
		ext2, err := fleet.ClaimTask(opCtx, stateDir, fleet.ClaimRequest{
			RepoID:        "third-svc",
			StepID:        "w1-runtime-floors",
			OwnerID:       "ext-worker-2",
			TTL:           5 * time.Minute,
			ReservedRepos: 1,
			ReservedSteps: 1,
		}, clockAt(ct.Add(15*time.Second)))
		if err != nil {
			close(release)
			t.Fatalf("external ClaimTask blocked during VerifyRollout: %v", err)
		}

		close(release)
		if vErr := <-done; vErr != nil {
			t.Fatalf("VerifyRollout failed: %v", vErr)
		}

		after, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if after.Repos["edge-rollout"].Status != fleet.RepoRuntimeVerified {
			t.Fatalf("expected runtime_verified, got %+v", after.Repos["edge-rollout"])
		}
		if after.Leases[extLease.TaskID].ExpiresAt != renewed.ExpiresAt || after.Leases[ext2.TaskID].FencingToken != ext2.FencingToken {
			t.Fatalf("expected external leases preserved across VerifyRollout, got %+v", after.Leases)
		}
	})

	t.Run("fails_closed_when_checkpoint_repo_status_changes_during_probe", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "edge-mut"), map[string]string{
			"nginx/edge.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name api.example.com;\n  }\n}\n",
		})
		ct := repoCommitTimestamp(t, repo)
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")
		stateDir := filepath.Join(root, "state")

		ckpt := fleet.NewCheckpoint("rollout-mut", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, ct.Add(5*time.Second))
		ckpt.Repos["edge-mut"] = fleet.RepoCheckpoint{
			RepoID:               "edge-mut",
			RepoPath:             repo,
			BaseBranch:           "main",
			Policy:               string(policy.ProfileNSAHybrid2026),
			Pack:                 model.PackPQC,
			HeadSHA:              headSHA,
			Status:               fleet.RepoAwaitingRollout,
			LivePlanSteps:        1,
			AwaitingRolloutSteps: []string{"w2-live-tls"},
			Probe: &fleet.ProbeSummary{
				EndpointsDiscovered:      1,
				TargetsProbed:            1,
				Reachable:                1,
				ActiveFindings:           1,
				ObservedAt:               ct.Add(5 * time.Second).Format(time.RFC3339Nano),
				ObservationMaxAgeSeconds: 60,
				Vantage:                  string(probe.VantageExternal),
				TargetSpecs:              []string{"tls://api.example.com:443"},
			},
			UpdatedAt: ct.Add(5 * time.Second).Format(time.RFC3339),
		}
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		_, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Now:      clockAt(ct.Add(30 * time.Second)),
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				disk, loadErr := fleet.LoadCheckpoint(stateDir)
				if loadErr != nil {
					return nil, loadErr
				}
				mut := disk.Repos["edge-mut"]
				mut.Status = fleet.RepoFailed
				disk.Repos["edge-mut"] = mut
				if saveErr := disk.Save(stateDir); saveErr != nil {
					return nil, saveErr
				}
				return &fleet.ProbeObservation{
					ObservedAt: ct.Add(25 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Scan: &model.ScanResult{
							Repo:           "edge-mut",
							Policy:         string(pol.Profile),
							Pack:           pol.EffectivePack(),
							ActiveFindings: []model.Finding{},
						},
					},
				}, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "changed in fleet checkpoint during rollout verification") {
			t.Fatalf("expected fail-closed error on concurrent checkpoint status change, got %v", err)
		}
	})
}

func TestFleetRunFoldsExternalReconcileUsageWithoutDoubleCounting(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-a"), map[string]string{
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	extLease, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
		RepoID:        "ext-repo",
		StepID:        "w1-runtime-floors",
		OwnerID:       "ext-worker",
		TTL:           5 * time.Minute,
		ReservedRepos: 1,
		ReservedSteps: 2,
		ReservedPRs:   1,
	}, clockAt(now))
	if err != nil {
		t.Fatal(err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	runner := &blockingFleetRunner{entered: entered, release: release}

	type runOut struct {
		rep *fleet.Report
		err error
	}
	done := make(chan runOut, 1)
	go func() {
		rep, rErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Migrate:     true,
			Concurrency: 2,
			MaxRetries:  1,
			Runner:      runner,
			Now:         clockAt(now),
		})
		done <- runOut{rep: rep, err: rErr}
	}()

	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("timed out waiting for runner entry")
	}

	if _, recErr := fleet.ReconcileTaskResult(t.Context(), stateDir, fleet.ReconcileRequest{
		RepoID:       "ext-repo",
		StepID:       "w1-runtime-floors",
		OwnerID:      extLease.OwnerID,
		FencingToken: extLease.FencingToken,
		ReposUsed:    1,
		StepsUsed:    2,
		PRsUsed:      1,
	}, clockAt(now.Add(5*time.Second))); recErr != nil {
		close(release)
		t.Fatalf("external ReconcileTaskResult failed during fleet.Run: %v", recErr)
	}

	close(release)
	res := <-done
	if res.err != nil {
		t.Fatalf("fleet.Run failed: %v", res.err)
	}
	ckpt, err := fleet.LoadCheckpoint(stateDir)
	if err != nil {
		t.Fatal(err)
	}
	// External (1 repo, 2 steps, 1 PR) + svc-a (1 repo, 1 step, 0 PR) == (2, 3, 1), never double-counted.
	if ckpt.Usage.ReposMigrated != 2 || ckpt.Usage.StepsExecuted != 3 || ckpt.Usage.PRsOpened != 1 || ckpt.StandalonePRsOpened != 1 {
		t.Fatalf("unexpected usage after folding external reconcile: usage=%+v standalone=%d", ckpt.Usage, ckpt.StandalonePRsOpened)
	}
	if len(ckpt.Leases) != 0 {
		t.Fatalf("expected all leases completed/released, got %+v", ckpt.Leases)
	}
}

func TestWorkerFailsClosedWithErrStaleFencingTokenOnExpiryOrSteal(t *testing.T) {
	t.Parallel()

	for _, conc := range []int{1, 2} {
		t.Run(map[int]string{1: "sequential", 2: "concurrent"}[conc], func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			stateDir := filepath.Join(root, "state")
			repo := initGitRepo(t, filepath.Join(root, "svc-stale"), map[string]string{
				"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			})
			t0 := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
			var clockNano atomic.Int64
			clockNano.Store(t0.UnixNano())
			nowFn := func() time.Time { return time.Unix(0, clockNano.Load()).UTC() }

			entered := make(chan struct{})
			release := make(chan struct{})
			runner := &blockingFleetRunner{entered: entered, release: release}

			done := make(chan error, 1)
			go func() {
				_, rErr := fleet.Run(t.Context(), fleet.Options{
					RepoPaths:   []string{repo},
					StateDir:    stateDir,
					Migrate:     true,
					Concurrency: conc,
					MaxRetries:  1,
					Runner:      runner,
					Now:         nowFn,
				})
				done <- rErr
			}()

			select {
			case <-entered:
			case <-time.After(10 * time.Second):
				close(release)
				t.Fatal("timed out waiting for worker entry")
			}

			// Advance past fleetWorkerLeaseTTL (5m) and let an external worker reclaim svc-stale/repo.
			expired := t0.Add(10 * time.Minute)
			clockNano.Store(expired.UnixNano())
			stolen, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
				RepoID:        "svc-stale",
				StepID:        "repo",
				OwnerID:       "external-taker",
				TTL:           5 * time.Minute,
				ReservedRepos: 1,
				ReservedSteps: 1,
			}, nowFn)
			if err != nil {
				close(release)
				t.Fatalf("external reclaim after expiry failed: %v", err)
			}

			close(release)
			runErr := <-done
			if !errors.Is(runErr, fleet.ErrStaleFencingToken) {
				t.Fatalf("concurrency=%d expected ErrStaleFencingToken, got %v", conc, runErr)
			}

			ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			got, ok := ckpt.Leases["svc-stale/repo"]
			if !ok || got.OwnerID != "external-taker" || got.FencingToken != stolen.FencingToken {
				t.Fatalf("stale worker overwrote external owner's lease: got=%+v want=%+v", got, stolen)
			}
			if _, statErr := os.Stat(filepath.Join(stateDir, "reports", "svc-stale-migrate.json")); statErr == nil {
				t.Fatal("stale worker must not publish shared migration report")
			}
		})
	}
}

func TestConcurrentProgressWriterAndCanonicalEventRepo(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repoA := initGitRepo(t, filepath.Join(root, "svc-ev-a"), map[string]string{
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	repoB := initGitRepo(t, filepath.Join(root, "svc-ev-b"), map[string]string{
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	fixer := &blockingFleetRunner{entered: make(chan struct{})}

	var progressBuf bytes.Buffer
	var eventBuf bytes.Buffer
	rep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:   []string{repoA, repoB},
		StateDir:    stateDir,
		Migrate:     true,
		Concurrency: 2,
		MaxRetries:  1,
		Runner:      fixer,
		Progress:    &progressBuf,
		EventWriter: &eventBuf,
		Now:         clockAt(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("fleet.Run concurrency=2: %v", err)
	}
	if rep.Summary.Completed != 2 || rep.Summary.Failed != 0 {
		t.Fatalf("unexpected report summary: %+v", rep.Summary)
	}
	if progressBuf.Len() == 0 {
		t.Fatal("expected non-empty synchronized progress output")
	}

	absA, _ := filepath.Abs(repoA)
	absB, _ := filepath.Abs(repoB)
	sawA, sawB := false, false
	for line := range strings.Lines(eventBuf.String()) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev migrate.Event
		if uErr := json.Unmarshal([]byte(line), &ev); uErr != nil {
			t.Fatalf("unmarshal event %q: %v", line, uErr)
		}
		if strings.Contains(ev.Repo, "latis-fleet-wt-") {
			t.Fatalf("nested event emitted ephemeral temp worktree path: %+v", ev)
		}
		if ev.Repo == absA {
			sawA = true
		}
		if ev.Repo == absB {
			sawB = true
		}
	}
	if !sawA || !sawB {
		t.Fatalf("expected events carrying canonical paths for both repos (sawA=%v sawB=%v):\n%s", sawA, sawB, eventBuf.String())
	}
}

func TestFleetRunRejectsBudgetBelowActiveLeaseReservations(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-budget"), map[string]string{
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
	})
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
		RepoID:        "svc-ext",
		StepID:        "w1-runtime-floors",
		OwnerID:       "ext-worker",
		TTL:           5 * time.Minute,
		ReservedRepos: 2,
		ReservedSteps: 3,
		ReservedPRs:   2,
	}, clockAt(now)); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name   string
		budget fleet.Budget
	}{
		{name: "max_repos", budget: fleet.Budget{MaxRepos: 1}},
		{name: "max_steps", budget: fleet.Budget{MaxSteps: 2}},
		{name: "max_open_prs", budget: fleet.Budget{MaxOpenPRs: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fleet.Run(t.Context(), fleet.Options{
				RepoPaths: []string{repo},
				StateDir:  stateDir,
				Budget:    tc.budget,
				Now:       clockAt(now),
			})
			if !errors.Is(err, fleet.ErrBudgetExceeded) {
				t.Fatalf("expected ErrBudgetExceeded for lowered %s, got %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), "active lease reservations") {
				t.Fatalf("expected clear budget conflict message, got %v", err)
			}
		})
	}
}

func TestFleetRunPreservesPendingRolloutAcrossFreshRunsAndStage1Errors(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-roll"), map[string]string{
		"nginx/live.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name live.example.invalid;\n    location / { return 200 \"ok\"; }\n  }\n}\n",
	})
	ts := repoCommitTimestamp(t, repo).Add(10 * time.Second)

	// Seed awaiting_rollout via unreachable live probe.
	rep1, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         true,
		ProbeTimeout:      200 * time.Millisecond,
		ProbeConcurrency:  1,
		Now:               clockAt(ts),
	})
	if err != nil {
		t.Fatalf("seed awaiting_rollout: %v", err)
	}
	rc1 := findRepoCheckpoint(t, rep1.Repos, "svc-roll")
	if rc1.Status != fleet.RepoAwaitingRollout {
		t.Fatalf("expected awaiting_rollout seed, got %+v", rc1)
	}

	// Scenario A: fresh non-resume run without --probe-live (same pack) must preserve awaiting_rollout.
	repFresh, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Resume:            false,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         false,
		Now:               clockAt(ts.Add(5 * time.Second)),
	})
	if err != nil {
		t.Fatalf("fresh non-resume run: %v", err)
	}
	rcFresh := findRepoCheckpoint(t, repFresh.Repos, "svc-roll")
	if rcFresh.Status != fleet.RepoAwaitingRollout || rcFresh.Probe == nil || !slices.Contains(rcFresh.Probe.TargetSpecs, "tls://live.example.invalid:443") || !repFresh.HasPendingRollout() {
		t.Fatalf("expected non-resume run without --probe-live to preserve awaiting_rollout and TargetSpecs, got %+v", rcFresh)
	}

	// Scenario B: Stage 1 error (discovery error via unreadable config dir) followed by --resume without --probe-live
	// must never drop pending rollout metadata or mark the repo completed.
	if os.Geteuid() == 0 {
		t.Skip("chmod 0o000 does not fail for uid 0")
	}
	nginxDir := filepath.Join(repo, "nginx")
	if chmodErr := os.Chmod(nginxDir, 0o000); chmodErr != nil {
		t.Fatal(chmodErr)
	}
	repErr, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Resume:            true,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         false,
		Now:               clockAt(ts.Add(10 * time.Second)),
	})
	_ = os.Chmod(nginxDir, 0o755)
	if err != nil {
		t.Fatalf("Stage 1 error pass returned fatal error: %v", err)
	}
	rcErr := findRepoCheckpoint(t, repErr.Repos, "svc-roll")
	if rcErr.Status != fleet.RepoFailed || rcErr.Probe == nil || !slices.Contains(rcErr.Probe.TargetSpecs, "tls://live.example.invalid:443") {
		t.Fatalf("expected Stage 1 error to fail repo while preserving Probe.TargetSpecs, got %+v", rcErr)
	}

	repResume, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Resume:            true,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         false,
		Now:               clockAt(ts.Add(15 * time.Second)),
	})
	if err != nil {
		t.Fatalf("resume after Stage 1 error: %v", err)
	}
	rcResume := findRepoCheckpoint(t, repResume.Repos, "svc-roll")
	if rcResume.Status != fleet.RepoAwaitingRollout || rcResume.Probe == nil || !slices.Contains(rcResume.Probe.TargetSpecs, "tls://live.example.invalid:443") {
		t.Fatalf("expected resume after Stage 1 error to stay awaiting_rollout, got %+v", rcResume)
	}
}
