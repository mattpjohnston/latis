package fleet_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
)

type fleetFixerMode int

const (
	fleetFixClean fleetFixerMode = iota
	fleetFixPartialThenClean
	fleetFixPlateau
	fleetFixModeCount
)

type fleetSimScenario struct {
	seed         uint64
	priorities   map[string]int
	fixerByRepo  map[string]fleetFixerMode
	maxStepsPass []int
	maxReposPass []int
}

type fleetSimOutcome struct {
	passes       int
	finalStatus  map[string]fleet.RepoStatus
	prKeys       map[string]fleet.PRStatus
	passUsage    []fleet.BudgetUsage
	hasFailures  bool
	trackedCount int
}

func buildFleetSimScenario(seed uint64) fleetSimScenario {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	repoIDs := []string{"svc-edge", "svc-api", "svc-ssh"}

	sc := fleetSimScenario{
		seed:         seed,
		priorities:   make(map[string]int, len(repoIDs)),
		fixerByRepo:  make(map[string]fleetFixerMode, len(repoIDs)),
		maxStepsPass: make([]int, 6),
		maxReposPass: make([]int, 6),
	}
	for _, id := range repoIDs {
		sc.priorities[id] = rng.IntN(20)
		sc.fixerByRepo[id] = fleetFixerMode(rng.IntN(int(fleetFixModeCount)))
	}
	sc.maxStepsPass[0] = 1
	for i := 1; i < len(sc.maxStepsPass); i++ {
		if i >= 3 {
			// Guarantee at least 3 passes with MaxSteps=2 so a higher-priority
			// plateauing repo retried on --resume cannot starve sibling steps past 6 passes.
			sc.maxStepsPass[i] = 2
		} else {
			sc.maxStepsPass[i] = 1 + rng.IntN(2) // 1..2 steps per pass
		}
		if rng.IntN(2) == 0 {
			sc.maxReposPass[i] = 2
		}
	}

	// Ensure deterministic coverage of clean, partial-then-clean, and plateauing fixers across seeds 1..4.
	switch seed {
	case 1:
		sc.fixerByRepo["svc-edge"] = fleetFixClean
		sc.fixerByRepo["svc-api"] = fleetFixPartialThenClean
		sc.fixerByRepo["svc-ssh"] = fleetFixClean
	case 2:
		sc.fixerByRepo["svc-edge"] = fleetFixPartialThenClean
		sc.fixerByRepo["svc-api"] = fleetFixPlateau
		sc.fixerByRepo["svc-ssh"] = fleetFixClean
	case 3:
		sc.fixerByRepo["svc-edge"] = fleetFixPlateau
		sc.fixerByRepo["svc-api"] = fleetFixClean
		sc.fixerByRepo["svc-ssh"] = fleetFixPartialThenClean
	case 4:
		sc.fixerByRepo["svc-edge"] = fleetFixClean
		sc.fixerByRepo["svc-api"] = fleetFixClean
		sc.fixerByRepo["svc-ssh"] = fleetFixPlateau
	}
	return sc
}

func runFleetSimulation(t *testing.T, sc fleetSimScenario) fleetSimOutcome {
	t.Helper()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")

	edgeRepo := initGitRepo(t, filepath.Join(root, "svc-edge"), map[string]string{
		"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
		"nginx/site.conf":   "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	apiRepo := initGitRepo(t, filepath.Join(root, "svc-api"), map[string]string{
		"nginx/api.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})
	sshRepo := initGitRepo(t, filepath.Join(root, "svc-ssh"), map[string]string{
		"etc/ssh/sshd_config": strings.Join([]string{
			"KexAlgorithms curve25519-sha256",
			"HostKeyAlgorithms ecdsa-sha2-nistp384",
			"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
			"",
		}, "\n"),
	})

	manifestPath := filepath.Join(root, "fleet.json")
	m := fleet.Manifest{
		Version:    fleet.ManifestVersion,
		Name:       fmt.Sprintf("sim-fleet-%d", sc.seed),
		Policy:     string(policy.ProfileNSAHybrid2026),
		BaseBranch: "main",
		Repos: []fleet.RepoTarget{
			{ID: "svc-edge", Path: edgeRepo, Priority: sc.priorities["svc-edge"]},
			{ID: "svc-api", Path: apiRepo, Priority: sc.priorities["svc-api"]},
			{ID: "svc-ssh", Path: sshRepo, Priority: sc.priorities["svc-ssh"]},
		},
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	identifyRepo := func(worktreeRoot string) string {
		// Worktrees live in temp dirs; inspect target files present to map back to fixture repo ID.
		if _, statErr := os.Stat(filepath.Join(worktreeRoot, "deploy", "Dockerfile")); statErr == nil {
			return "svc-edge"
		}
		if _, statErr := os.Stat(filepath.Join(worktreeRoot, "nginx", "api.conf")); statErr == nil {
			return "svc-api"
		}
		return "svc-ssh"
	}

	runner := funcRunner{
		name: fmt.Sprintf("sim-fleet-fixer-%d", sc.seed),
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			repoID := identifyRepo(req.RepoRoot)
			mode := sc.fixerByRepo[repoID]

			switch req.Step.ID {
			case "w1-runtime-floors":
				switch mode {
				case fleetFixClean:
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
				case fleetFixPartialThenClean:
					if req.Attempt == 1 {
						writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile", "FROM alpine:3.22\nRUN apk add openssl=3.0.13-r0\n")
					} else {
						writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
					}
				case fleetFixPlateau:
					return migrate.AgentResponse{Output: "plateau w1"}, nil
				default:
					return migrate.AgentResponse{}, fmt.Errorf("unknown fixer mode %d", mode)
				}
			case "w2-tls-proxy":
				targetFile := "nginx/site.conf"
				if repoID == "svc-api" {
					targetFile = "nginx/api.conf"
				}
				switch mode {
				case fleetFixClean:
					writeRepoFile(t, req.RepoRoot, targetFile, "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				case fleetFixPartialThenClean:
					if req.Attempt == 1 {
						writeRepoFile(t, req.RepoRoot, targetFile, "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n")
					} else {
						writeRepoFile(t, req.RepoRoot, targetFile, "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
					}
				case fleetFixPlateau:
					return migrate.AgentResponse{Output: "plateau nginx"}, nil
				default:
					return migrate.AgentResponse{}, fmt.Errorf("unknown fixer mode %d", mode)
				}
			case "w2-ssh-kex":
				switch mode {
				case fleetFixClean:
					writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
				case fleetFixPartialThenClean:
					if req.Attempt == 1 {
						writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", "# partial pass\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
					} else {
						writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
					}
				case fleetFixPlateau:
					return migrate.AgentResponse{Output: "plateau ssh"}, nil
				default:
					return migrate.AgentResponse{}, fmt.Errorf("unknown fixer mode %d", mode)
				}
			default:
				return migrate.AgentResponse{}, fmt.Errorf("unexpected step %q", req.Step.ID)
			}
			return migrate.AgentResponse{Output: fmt.Sprintf("sim seed=%d repo=%s step=%s attempt=%d", sc.seed, repoID, req.Step.ID, req.Attempt)}, nil
		},
	}

	var outcome fleetSimOutcome
	var lastRep *fleet.Report
	clock := fixedClock(1)

	for pass := 0; pass < 6; pass++ {
		budget := fleet.Budget{
			MaxSteps: sc.maxStepsPass[pass],
			MaxRepos: sc.maxReposPass[pass],
		}
		rep, runErr := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       pass > 0,
			Migrate:      true,
			Budget:       budget,
			MaxRetries:   1,
			Runner:       runner,
			Now:          clock,
		})
		if runErr != nil {
			t.Fatalf("seed=%d pass=%d fleet.Run: %v", sc.seed, pass+1, runErr)
		}
		lastRep = rep
		outcome.passes = pass + 1
		outcome.passUsage = append(outcome.passUsage, rep.Usage)

		// Per-pass budget and checkpoint invariant checks.
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("seed=%d pass=%d LoadCheckpoint: %v", sc.seed, pass+1, loadErr)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("seed=%d pass=%d ValidateInvariants: %v", sc.seed, pass+1, invErr)
		}
		if budget.MaxSteps > 0 && rep.Usage.StepsExecuted > budget.MaxSteps {
			t.Fatalf("seed=%d pass=%d steps_executed=%d exceeds max_steps=%d", sc.seed, pass+1, rep.Usage.StepsExecuted, budget.MaxSteps)
		}
		if budget.MaxRepos > 0 && rep.Usage.ReposMigrated > budget.MaxRepos {
			t.Fatalf("seed=%d pass=%d repos_migrated=%d exceeds max_repos=%d", sc.seed, pass+1, rep.Usage.ReposMigrated, budget.MaxRepos)
		}

		// Zero duplicate PR keys and exact checkpoint projection.
		seenPR := make(map[string]bool, len(rep.PRs))
		for _, pr := range rep.PRs {
			if seenPR[pr.Key] {
				t.Fatalf("seed=%d pass=%d duplicate tracked PR key %q", sc.seed, pass+1, pr.Key)
			}
			seenPR[pr.Key] = true
		}
		if len(rep.PRs) != len(ckpt.PRs) {
			t.Fatalf("seed=%d pass=%d report PR count %d != checkpoint PR count %d", sc.seed, pass+1, len(rep.PRs), len(ckpt.PRs))
		}
		wantFail := rep.Summary.Failed > 0 || rep.Summary.Plateau > 0
		if rep.HasFailures() != wantFail {
			t.Fatalf("seed=%d pass=%d HasFailures()=%v, want %v", sc.seed, pass+1, rep.HasFailures(), wantFail)
		}

		// Converged when no repos remain budget-deferred or pending.
		if rep.Summary.BudgetDeferred == 0 && rep.Summary.Pending == 0 {
			break
		}
	}

	if lastRep == nil {
		t.Fatalf("seed=%d executed 0 passes", sc.seed)
	}
	if lastRep.Summary.BudgetDeferred != 0 || lastRep.Summary.Pending != 0 {
		t.Fatalf("seed=%d did not converge within 6 passes: summary=%+v", sc.seed, lastRep.Summary)
	}

	outcome.finalStatus = make(map[string]fleet.RepoStatus, len(lastRep.Repos))
	for _, rc := range lastRep.Repos {
		outcome.finalStatus[rc.RepoID] = rc.Status
		wantStatus := fleet.RepoCompleted
		if sc.fixerByRepo[rc.RepoID] == fleetFixPlateau {
			wantStatus = fleet.RepoPlateau
		}
		if rc.Status != wantStatus {
			t.Fatalf("seed=%d repo=%s final status=%s, want %s", sc.seed, rc.RepoID, rc.Status, wantStatus)
		}
	}
	outcome.prKeys = make(map[string]fleet.PRStatus, len(lastRep.PRs))
	for _, pr := range lastRep.PRs {
		outcome.prKeys[pr.Key] = pr.Status
	}
	outcome.hasFailures = lastRep.HasFailures()
	outcome.trackedCount = len(lastRep.PRs)
	return outcome
}

func TestDeterministicFleetSimulation(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("skipping multi-pass fleet simulation in -short mode")
	}
	for seed := uint64(1); seed <= 4; seed++ {
		sc := buildFleetSimScenario(seed)
		t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
			t.Parallel()
			if seed != 1 {
				out := runFleetSimulation(t, sc)
				if !out.hasFailures {
					t.Fatalf("seed %d has a plateauing repo and must report HasFailures()=true", seed)
				}
				return
			}

			// Run seed 1 and its independent determinism replay concurrently inside the same
			// selectable subtest so targeted `-run` filters never compare against a zero value.
			var (
				seed1First     fleetSimOutcome
				seed1Replay    fleetSimOutcome
				seed1FirstRan  bool
				seed1ReplayRan bool
			)
			t.Run("runs", func(t *testing.T) {
				t.Run("first", func(t *testing.T) {
					t.Parallel()
					seed1First = runFleetSimulation(t, sc)
					seed1FirstRan = true
					if seed1First.hasFailures || seed1First.trackedCount != 4 {
						t.Fatalf("seed 1 expected all clean with 4 tracked PRs, got hasFailures=%v prs=%d", seed1First.hasFailures, seed1First.trackedCount)
					}
				})
				t.Run("replay", func(t *testing.T) {
					t.Parallel()
					seed1Replay = runFleetSimulation(t, buildFleetSimScenario(1))
					seed1ReplayRan = true
				})
			})
			if t.Failed() || !seed1FirstRan || !seed1ReplayRan {
				return
			}
			if seed1Replay.passes != seed1First.passes || seed1Replay.trackedCount != seed1First.trackedCount || seed1Replay.hasFailures != seed1First.hasFailures {
				t.Fatalf("seed 1 replay diverged: first=%+v replay=%+v", seed1First, seed1Replay)
			}
			if len(seed1Replay.finalStatus) != len(seed1First.finalStatus) {
				t.Fatalf("seed 1 status map size diverged: %v vs %v", seed1First.finalStatus, seed1Replay.finalStatus)
			}
			for id, st := range seed1First.finalStatus {
				if seed1Replay.finalStatus[id] != st {
					t.Fatalf("seed 1 repo %s status diverged: first=%s replay=%s", id, st, seed1Replay.finalStatus[id])
				}
			}
			for k, st := range seed1First.prKeys {
				if seed1Replay.prKeys[k] != st {
					t.Fatalf("seed 1 PR %s status diverged: first=%s replay=%s", k, st, seed1Replay.prKeys[k])
				}
			}
			if len(seed1Replay.passUsage) != len(seed1First.passUsage) {
				t.Fatalf("seed 1 passUsage length diverged: %+v vs %+v", seed1First.passUsage, seed1Replay.passUsage)
			}
			for i := range seed1First.passUsage {
				if seed1Replay.passUsage[i] != seed1First.passUsage[i] {
					t.Fatalf("seed 1 pass %d usage diverged: first=%+v replay=%+v", i+1, seed1First.passUsage[i], seed1Replay.passUsage[i])
				}
			}
		})
	}
}
