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

func TestMidRunLeaseConflictLetsInFlightReposComplete(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	mkRepo := func(name string) string {
		return initGitRepo(t, filepath.Join(root, name), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
	}
	repoA := mkRepo("svc-a")
	repoB := mkRepo("svc-b")
	repoC := mkRepo("svc-c")

	var bothInFlight sync.WaitGroup
	bothInFlight.Add(2)
	var enteredCount atomic.Int32
	release := make(chan struct{})
	customRunner := &multiBlockingRunner{
		onEnter: func() {
			if enteredCount.Add(1) <= 2 {
				bothInFlight.Done()
			}
			<-release
		},
	}

	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	runDone := make(chan error, 1)
	go func() {
		_, rErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repoA, repoB, repoC},
			StateDir:    stateDir,
			Migrate:     true,
			Concurrency: 2,
			MaxRetries:  1,
			Runner:      customRunner,
			Now:         clockAt(now),
		})
		runDone <- rErr
	}()

	waitDone := make(chan struct{})
	go func() {
		bothInFlight.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("timed out waiting for two in-flight repos")
	}

	// Claim queued repo C externally while A and B are migrating.
	extC, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
		RepoID:        "svc-c",
		StepID:        "repo",
		OwnerID:       "ext-worker-c",
		TTL:           5 * time.Minute,
		ReservedRepos: 1,
		ReservedSteps: 1,
	}, clockAt(now.Add(5*time.Second)))
	if err != nil {
		close(release)
		t.Fatalf("external ClaimTask on svc-c: %v", err)
	}
	close(release)

	runErr := <-runDone
	if !errors.Is(runErr, fleet.ErrLeaseConflict) {
		t.Fatalf("expected ErrLeaseConflict from queued svc-c, got %v", runErr)
	}

	ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	for _, id := range []string{"svc-a", "svc-b"} {
		rc := ckpt.Repos[id]
		if rc.Status != fleet.RepoCompleted {
			t.Fatalf("expected in-flight %s to complete cleanly without cancellation, got %+v", id, rc)
		}
	}
	if gotC, ok := ckpt.Leases["svc-c/repo"]; !ok || gotC.FencingToken != extC.FencingToken {
		t.Fatalf("expected external lease on svc-c preserved, got %+v", ckpt.Leases)
	}
}

type multiBlockingRunner struct {
	onEnter func()
}

func (r *multiBlockingRunner) Name() string { return "multi-blocking-runner" }

func (r *multiBlockingRunner) Run(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	if r.onEnter != nil {
		r.onEnter()
	}
	target := filepath.Join(req.RepoRoot, "nginx", "site.conf")
	fixed := "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
	if err := os.WriteFile(target, []byte(fixed), 0o600); err != nil {
		return migrate.AgentResponse{}, err
	}
	return migrate.AgentResponse{Output: "fixed nginx config"}, nil
}

func TestSequentialMigrationPersistsEachStepBeforeRepoCompletion(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-seq"), map[string]string{
		"go.mod":          "module example.com/svcseq\n\ngo 1.22\n",
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	var midDisk *fleet.Checkpoint
	runner := &stepInspectRunner{
		stateDir: stateDir,
		onStep2: func(ckpt *fleet.Checkpoint) {
			midDisk = ckpt
		},
	}
	rep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:   []string{repo},
		StateDir:    stateDir,
		Migrate:     true,
		Concurrency: 1,
		MaxRetries:  1,
		Runner:      runner,
		Now:         clockAt(now),
	})
	if err != nil {
		t.Fatalf("sequential multi-step fleet.Run: %v", err)
	}
	if rep.HasFailures() || rep.Summary.Completed != 1 {
		t.Fatalf("unexpected report: %+v", rep.Summary)
	}
	if midDisk == nil {
		t.Fatal("expected step 2 to inspect checkpoint.json mid-repo")
	}
	if midDisk.Usage.StepsExecuted != 1 || midDisk.Usage.ReposMigrated != 1 {
		t.Fatalf("expected step 1 usage persisted on disk before step 2 finished, got %+v", midDisk.Usage)
	}
	if pr, ok := midDisk.PRs["svc-seq/w1-runtime-floors"]; !ok || pr.Status != fleet.PRStatusLocalBranch {
		t.Fatalf("expected step 1 local_branch PR persisted mid-repo, got %+v", midDisk.PRs)
	}
	final, loadErr := fleet.LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if final.Usage.StepsExecuted != 2 || final.Usage.ReposMigrated != 1 {
		t.Fatalf("expected exact final usage (steps=2 repos=1) without double-counting, got %+v", final.Usage)
	}
}

type stepInspectRunner struct {
	stateDir string
	onStep2  func(*fleet.Checkpoint)
}

func (r *stepInspectRunner) Name() string { return "step-inspect-runner" }

func (r *stepInspectRunner) Run(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	switch req.Step.ID {
	case "w1-runtime-floors":
		if err := os.WriteFile(filepath.Join(req.RepoRoot, "go.mod"), []byte("module example.com/svcseq\n\ngo 1.24\n"), 0o600); err != nil {
			return migrate.AgentResponse{}, err
		}
	case "w2-tls-proxy":
		if r.onStep2 != nil {
			if ckpt, err := fleet.LoadCheckpoint(r.stateDir); err == nil {
				r.onStep2(ckpt)
			}
		}
		if err := os.WriteFile(filepath.Join(req.RepoRoot, "nginx", "site.conf"), []byte("server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"), 0o600); err != nil {
			return migrate.AgentResponse{}, err
		}
	}
	return migrate.AgentResponse{Output: "updated " + req.Step.ID}, nil
}

func TestFleetRunReapsOnlyInternalLeasesOnRestart(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-int"), map[string]string{
		"nginx/site.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
	})
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	if mkErr := os.MkdirAll(stateDir, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	raw := `{
  "version": "1",
  "budget": {},
  "usage": {},
  "repos": {},
  "prs": {},
  "next_fencing_token": 2,
  "leases": {
    "svc-int/repo": {
      "task_id": "svc-int/repo",
      "repo_id": "svc-int",
      "step_id": "repo",
      "owner_id": "dead-fleet-run",
      "fencing_token": 1,
      "acquired_at": "2026-12-28T12:00:00Z",
      "expires_at": "2026-12-28T12:05:00Z",
      "reserved_repos": 1,
      "reserved_steps": 1,
      "internal": true
    },
    "svc-ext/w1-runtime-floors": {
      "task_id": "svc-ext/w1-runtime-floors",
      "repo_id": "svc-ext",
      "step_id": "w1-runtime-floors",
      "owner_id": "ext-worker",
      "fencing_token": 2,
      "acquired_at": "2026-12-28T12:00:00Z",
      "expires_at": "2026-12-28T12:05:00Z",
      "reserved_repos": 1,
      "reserved_steps": 1
    }
  }
}`
	if wErr := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), []byte(raw), 0o600); wErr != nil {
		t.Fatal(wErr)
	}

	if _, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Migrate:   true,
		Runner: funcRunner{
			name: "fake-reap-runner",
			fn: func(context.Context, migrate.AgentRequest) (migrate.AgentResponse, error) {
				return migrate.AgentResponse{}, errors.New("unexpected runner invocation")
			},
		},
		Now: clockAt(now.Add(10 * time.Second)),
	}); err != nil {
		t.Fatalf("fleet.Run should reap stale internal lease and succeed immediately: %v", err)
	}
	after, loadErr := fleet.LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if _, hasInternal := after.Leases["svc-int/repo"]; hasInternal {
		t.Fatalf("expected internal lease reaped, got %+v", after.Leases)
	}
	if _, hasExternal := after.Leases["svc-ext/w1-runtime-floors"]; !hasExternal {
		t.Fatalf("expected external lease preserved, got %+v", after.Leases)
	}
}

func TestNonResumePreservesSiblingPendingRolloutOnFailFast(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("chmod 0o000 does not fail for uid 0")
	}

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repoA := initGitRepo(t, filepath.Join(root, "svc-a"), map[string]string{
		"nginx/live.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name a.example.invalid;\n    location / { return 200 \"ok\"; }\n  }\n}\n",
	})
	repoB := initGitRepo(t, filepath.Join(root, "svc-b"), map[string]string{
		"nginx/live.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name b.example.invalid;\n    location / { return 200 \"ok\"; }\n  }\n}\n",
	})
	ts := repoCommitTimestamp(t, repoA).Add(10 * time.Second)
	if _, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repoA, repoB},
		StateDir:          stateDir,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         true,
		ProbeTimeout:      200 * time.Millisecond,
		ProbeConcurrency:  1,
		Now:               clockAt(ts),
	}); err != nil {
		t.Fatalf("seed pending rollout: %v", err)
	}

	nginxA := filepath.Join(repoA, "nginx")
	if err := os.Chmod(nginxA, 0o000); err != nil {
		t.Fatal(err)
	}
	_, runErr := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repoA, repoB},
		StateDir:          stateDir,
		Resume:            false,
		FailFast:          true,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         false,
		Now:               clockAt(ts.Add(5 * time.Second)),
	})
	_ = os.Chmod(nginxA, 0o755)
	if runErr != nil {
		t.Fatalf("unexpected fatal error: %v", runErr)
	}

	after, loadErr := fleet.LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	if rcB, ok := after.Repos["svc-b"]; !ok || rcB.Status != fleet.RepoAwaitingRollout || !rcB.RolloutPending {
		t.Fatalf("expected sibling svc-b pending rollout preserved after fail-fast on svc-a, got %+v", rcB)
	}

	// Default non-resume run without --tags must prune a repo removed from the manifest.
	if _, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repoA},
		StateDir:          stateDir,
		Resume:            false,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         false,
		Now:               clockAt(ts.Add(10 * time.Second)),
	}); err != nil {
		t.Fatalf("non-resume prune run: %v", err)
	}
	afterPrune, pruneLoadErr := fleet.LoadCheckpoint(stateDir)
	if pruneLoadErr != nil {
		t.Fatal(pruneLoadErr)
	}
	if _, stillExists := afterPrune.Repos["svc-b"]; stillExists {
		t.Fatalf("expected removed repo svc-b pruned on untagged non-resume run, got %+v", afterPrune.Repos)
	}
}

func TestRolloutPendingFlagSurvivesReachableFindingsAndRepoFailure(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-flag"), map[string]string{
		"nginx/edge.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name api.example.com;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n  }\n}\n",
	})
	ct := repoCommitTimestamp(t, repo)
	headSHA := mustGit(t, repo, "rev-parse", "HEAD")

	ckpt := fleet.NewCheckpoint("flag-fleet", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, ct.Add(5*time.Second))
	ckpt.Repos["svc-flag"] = fleet.RepoCheckpoint{
		RepoID:     "svc-flag",
		RepoPath:   repo,
		BaseBranch: "main",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackPQC,
		HeadSHA:    headSHA,
		Status:     fleet.RepoAwaitingRollout,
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
	if err := ckpt.Save(stateDir); err != nil {
		t.Fatal(err)
	}

	// Finding-bearing reachable failure must set RolloutPending: true.
	if _, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
		StateDir: stateDir,
		MaxAge:   60 * time.Second,
		Now:      clockAt(ct.Add(15 * time.Second)),
		ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
			return &fleet.ProbeObservation{
				ObservedAt: ct.Add(10 * time.Second),
				Report: &probe.Report{
					TargetsProbed: 1,
					Reachable:     1,
					Scan: &model.ScanResult{
						Repo:   "svc-flag",
						Policy: string(pol.Profile),
						Pack:   pol.EffectivePack(),
						ActiveFindings: []model.Finding{{
							Fingerprint: "fp-1", RuleID: policy.RuleTLSKEX, File: "tls://api.example.com:443", Line: 1,
							Message: "classical kex", Severity: model.SeverityError, EvidenceSource: model.EvidenceWire,
						}},
					},
				},
			}, nil
		},
	}); err != nil {
		t.Fatalf("VerifyRollout: %v", err)
	}
	mid, loadErr := fleet.LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatal(loadErr)
	}
	rc := mid.Repos["svc-flag"]
	if !rc.RolloutPending {
		t.Fatalf("expected RolloutPending=true after finding-bearing VerifyRollout, got %+v", rc)
	}
	// Simulate a subsequent RepoFailed while RolloutPending remains true and AwaitingRolloutSteps is empty.
	rc.Status = fleet.RepoFailed
	mid.Repos["svc-flag"] = rc
	if saveErr := mid.Save(stateDir); saveErr != nil {
		t.Fatal(saveErr)
	}
	st, stErr := fleet.Status(stateDir)
	if stErr != nil {
		t.Fatal(stErr)
	}
	if !st.HasPendingRollout() {
		t.Fatalf("expected HasPendingRollout=true for RepoFailed with RolloutPending=true, got %+v", st.Repos)
	}
	// VerifyRollout auto-selection must include it (even without --repo).
	vRep, vErr := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
		StateDir: stateDir,
		MaxAge:   60 * time.Second,
		Now:      clockAt(ct.Add(20 * time.Second)),
	})
	if vErr != nil || vRep.ReposChecked != 1 {
		t.Fatalf("expected VerifyRollout to select RolloutPending repo, got err=%v rep=%+v", vErr, vRep)
	}
	// Non-live fleet.Run must preserve awaiting_rollout rather than falsely marking RepoCompleted.
	runRep, runErr := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Resume:    true,
		Pack:      model.PackPQC,
		Now:       clockAt(ct.Add(25 * time.Second)),
	})
	if runErr != nil {
		t.Fatalf("fleet.Run after RepoFailed+RolloutPending: %v", runErr)
	}
	afterRun := findRepoCheckpoint(t, runRep.Repos, "svc-flag")
	if afterRun.Status != fleet.RepoAwaitingRollout || !afterRun.RolloutPending {
		t.Fatalf("expected awaiting_rollout with RolloutPending=true, got %+v", afterRun)
	}
}

func TestHardLinkedLockFilesRejected(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(stateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	txLock := filepath.Join(stateDir, ".latis-fleet.lock")
	runLock := filepath.Join(stateDir, ".latis-fleet.run.lock")
	if err := os.WriteFile(txLock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(txLock, runLock); err != nil {
		t.Skipf("hard links unsupported: %v", err)
	}
	if _, err := fleet.ClaimTask(t.Context(), stateDir, fleet.ClaimRequest{
		RepoID: "svc-a", StepID: "w1", OwnerID: "w1", TTL: time.Minute,
	}, clockAt(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))); err == nil || !strings.Contains(err.Error(), "hard-linked") {
		t.Fatalf("expected hard-linked lock rejection, got %v", err)
	}
}

func TestGateSkippedUpsertPersistsRepoUsageToSharedCheckpoint(t *testing.T) {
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
			repo := initGitRepo(t, filepath.Join(root, "svc-gate-sync"), map[string]string{
				"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			})
			now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

			const gateKey = "svc-gate-sync/install-gate"
			ckpt := fleet.NewCheckpoint("gate-usage-sync", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, now)
			ckpt.Repos["svc-gate-sync"] = fleet.RepoCheckpoint{
				RepoID:     "svc-gate-sync",
				RepoPath:   repo,
				BaseBranch: "main",
				Policy:     string(policy.ProfileNSAHybrid2026),
				Pack:       model.PackPQC,
				Status:     fleet.RepoPending,
				UpdatedAt:  now.Format(time.RFC3339),
			}
			ckpt.PRs[gateKey] = fleet.TrackedPR{
				Key:        gateKey,
				RepoID:     "svc-gate-sync",
				RepoPath:   repo,
				Policy:     string(policy.ProfileNSAHybrid2026),
				Pack:       model.PackPQC,
				StepID:     "install-gate",
				Wave:       0,
				Branch:     "pqc/ci-gate",
				BaseBranch: "release",
				CommitSHA:  strings.Repeat("a", 40),
				PRURL:      "https://github.com/org/repo/pull/99",
				Status:     fleet.PRStatusOpened,
				UpdatedAt:  now.Format(time.RFC3339),
			}
			if err := ckpt.Save(stateDir); err != nil {
				t.Fatalf("seed checkpoint: %v", err)
			}

			var midDisk *fleet.Checkpoint
			runner := funcRunner{
				name: "gate-sync-runner",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					loaded, loadErr := fleet.LoadCheckpoint(stateDir)
					if loadErr != nil {
						return migrate.AgentResponse{}, loadErr
					}
					midDisk = loaded
					target := filepath.Join(req.RepoRoot, "nginx", "site.conf")
					fixed := "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
					if err := os.WriteFile(target, []byte(fixed), 0o600); err != nil {
						return migrate.AgentResponse{}, err
					}
					return migrate.AgentResponse{Output: "fixed nginx config"}, nil
				},
			}

			rep, err := fleet.Run(t.Context(), fleet.Options{
				RepoPaths:   []string{repo},
				StateDir:    stateDir,
				Migrate:     true,
				Resume:      true,
				InstallGate: true,
				OpenPRs:     false,
				Concurrency: tc.concurrency,
				MaxRetries:  1,
				Runner:      runner,
				Now:         clockAt(now),
			})
			if err != nil {
				t.Fatalf("fleet.Run: %v", err)
			}
			if rep.HasFailures() {
				t.Fatalf("unexpected fleet failures: %+v", rep.Repos)
			}
			if midDisk == nil {
				t.Fatal("expected runner to capture mid-run checkpoint on disk")
			}
			if midDisk.Usage.ReposMigrated != 1 {
				t.Fatalf("expected ReposMigrated=1 persisted after skipped gate upsert, got %+v", midDisk.Usage)
			}
			midGate, ok := midDisk.PRs[gateKey]
			if !ok || midGate.BaseBranch != "release" || midGate.Status != fleet.PRStatusOpened || midGate.PRURL != "https://github.com/org/repo/pull/99" {
				t.Fatalf("expected conflicting gate receipt preserved mid-run, got %+v", midGate)
			}
			midLease, hasLease := midDisk.Leases["svc-gate-sync/repo"]
			if !hasLease || midLease.ReservedRepos != 0 {
				t.Fatalf("expected active internal lease with ReservedRepos=0 mid-run, got present=%v lease=%+v", hasLease, midLease)
			}

			final, loadErr := fleet.LoadCheckpoint(stateDir)
			if loadErr != nil {
				t.Fatal(loadErr)
			}
			if final.Usage.ReposMigrated != 1 || final.Usage.StepsExecuted != 1 {
				t.Fatalf("expected exact final usage (repos=1 steps=1), got %+v", final.Usage)
			}
			finalGate, ok := final.PRs[gateKey]
			if !ok || finalGate.BaseBranch != "release" || finalGate.Status != fleet.PRStatusOpened || finalGate.PRURL != "https://github.com/org/repo/pull/99" {
				t.Fatalf("expected conflicting gate receipt preserved after completion, got %+v", finalGate)
			}
		})
	}
}
