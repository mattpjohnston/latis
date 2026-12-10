package migrate_test

import (
	"context"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

type simFixerMode int

const (
	simFixClean simFixerMode = iota
	simFixPartialThenClean
	simFixRepeatingBad
	simFixMaskingExemption
	simFixModeCount
)

type simChallengerMode int

const (
	simChalConfirm simChallengerMode = iota
	simChalRejectOnceThenConfirm
	simChalStubbornReject
	simChalInconclusive
	simChalModeCount
)

type simScenario struct {
	seed             uint64
	challengerActive bool
	fixerByStep      map[string]simFixerMode
	chalByStep       map[string]simChallengerMode
}

func buildSimScenario(seed uint64) simScenario {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	stepIDs := []string{"w1-runtime-floors", "w2-tls-proxy"}

	sc := simScenario{
		seed:             seed,
		challengerActive: true,
		fixerByStep:      make(map[string]simFixerMode, len(stepIDs)),
		chalByStep:       make(map[string]simChallengerMode, len(stepIDs)),
	}
	for _, id := range stepIDs {
		sc.fixerByStep[id] = simFixerMode(rng.IntN(int(simFixModeCount)))
		sc.chalByStep[id] = simChallengerMode(rng.IntN(int(simChalModeCount)))
	}
	// Guarantee deterministic exercise of every fixer and challenger mode across seeds 1..6.
	switch seed {
	case 1:
		sc.fixerByStep["w1-runtime-floors"] = simFixClean
		sc.chalByStep["w1-runtime-floors"] = simChalConfirm
		sc.fixerByStep["w2-tls-proxy"] = simFixPartialThenClean
		sc.chalByStep["w2-tls-proxy"] = simChalRejectOnceThenConfirm
	case 2:
		sc.fixerByStep["w1-runtime-floors"] = simFixClean
		sc.chalByStep["w1-runtime-floors"] = simChalConfirm
		sc.fixerByStep["w2-tls-proxy"] = simFixRepeatingBad
		sc.chalByStep["w2-tls-proxy"] = simChalConfirm
	case 3:
		sc.fixerByStep["w1-runtime-floors"] = simFixMaskingExemption
		sc.chalByStep["w1-runtime-floors"] = simChalConfirm
	case 4:
		sc.fixerByStep["w1-runtime-floors"] = simFixClean
		sc.chalByStep["w1-runtime-floors"] = simChalStubbornReject
	case 5:
		sc.fixerByStep["w1-runtime-floors"] = simFixClean
		sc.chalByStep["w1-runtime-floors"] = simChalInconclusive
	case 6:
		sc.challengerActive = false
		sc.fixerByStep["w1-runtime-floors"] = simFixPartialThenClean
		sc.fixerByStep["w2-tls-proxy"] = simFixClean
	}
	return sc
}

func runSimOnce(t *testing.T, sc simScenario) (string, *migrate.Report) {
	t.Helper()
	repo := initGitRepo(t, map[string]string{
		"deploy/Dockerfile.legacy": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
		"nginx/nginx-pqc.conf":     "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		"nginx/legacy.conf":        "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
	})

	runner := funcRunner{
		name: fmt.Sprintf("sim-fixer-%d", sc.seed),
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			mode := sc.fixerByStep[req.Step.ID]
			switch req.Step.ID {
			case "w1-runtime-floors":
				switch mode {
				case simFixClean:
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
				case simFixPartialThenClean:
					if req.Attempt == 1 {
						writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.22\nRUN apk add openssl=3.0.13-r0\n")
					} else {
						writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
					}
				case simFixRepeatingBad:
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n# unchanged legacy pin\n")
				case simFixMaskingExemption:
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.19 # pqc-exempt: masking bypass\nRUN apk add openssl=3.0.13-r0 # latis-exempt: masking bypass\n")
				default:
					t.Fatalf("unknown fixer mode %d", mode)
				}
			case "w2-tls-proxy":
				switch mode {
				case simFixClean:
					writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				case simFixPartialThenClean:
					if req.Attempt == 1 {
						writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n}\n")
					} else {
						writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
					}
				case simFixRepeatingBad:
					writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  # unchanged legacy tls\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
				case simFixMaskingExemption:
					writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2; # pqc-exempt: masking bypass\n  ssl_ecdh_curve prime256v1; # latis-exempt: masking bypass\n}\n")
				default:
					t.Fatalf("unknown fixer mode %d", mode)
				}
			default:
				t.Fatalf("unexpected step %q in simulation", req.Step.ID)
			}
			return migrate.AgentResponse{Output: fmt.Sprintf("sim seed=%d step=%s attempt=%d mode=%d", sc.seed, req.Step.ID, req.Attempt, mode)}, nil
		},
	}

	var chalRunner migrate.AgentRunner
	if sc.challengerActive {
		chalCalls := map[string]int{}
		chalRunner = funcRunner{
			name: fmt.Sprintf("sim-challenger-%d", sc.seed),
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				chalCalls[req.Step.ID]++
				callNum := chalCalls[req.Step.ID]
				mode := sc.chalByStep[req.Step.ID]
				switch mode {
				case simChalConfirm:
					return migrate.AgentResponse{
						Output: `{"verdict":"confirmed","summary":"simulated challenger confirmed fix","issues":[]}`,
					}, nil
				case simChalRejectOnceThenConfirm:
					if callNum == 1 {
						return migrate.AgentResponse{
							Output: `{"verdict":"rejected","summary":"first pass requires tightening","issues":[{"file":"nginx/legacy.conf","line":2,"issue":"tighten curve order","evidence":"ssl_ecdh_curve"}]}`,
						}, nil
					}
					return migrate.AgentResponse{
						Output: `{"verdict":"confirmed","summary":"second pass confirmed","issues":[]}`,
					}, nil
				case simChalStubbornReject:
					return migrate.AgentResponse{
						Output: `{"verdict":"rejected","summary":"persistent flaw","issues":[{"file":"deploy/Dockerfile.legacy","line":1,"issue":"unverified base image","evidence":"alpine:3.22"}]}`,
					}, nil
				case simChalInconclusive:
					return migrate.AgentResponse{
						Output: "Unable to produce structured JSON verdict for this diff.",
					}, nil
				default:
					return migrate.AgentResponse{}, fmt.Errorf("unknown challenger mode %d", mode)
				}
			},
		}
	}

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:         repo,
		Policy:           defaultPolicy(t),
		BaseBranch:       "main",
		MaxRetries:       3, // Up to 4 attempts so early plateau (at 2) is clearly distinguishable.
		Runner:           runner,
		ChallengerRunner: chalRunner,
	})
	if err != nil {
		t.Fatalf("seed %d: migrate.Run: %v", sc.seed, err)
	}
	return repo, rep
}

func assertCommittedTreeHasZeroTargetFindings(t *testing.T, repo string, step migrate.StepReport, pol policy.Policy) {
	t.Helper()
	rawList := mustGit(t, repo, "ls-tree", "-r", "--name-only", step.CommitSHA)
	treeFiles := map[string][]byte{}
	for _, rel := range strings.Split(rawList, "\n") {
		rel = strings.TrimSpace(rel)
		if rel == "" {
			continue
		}
		if !scanner.ShouldScanPath(rel) {
			continue
		}
		content := mustGit(t, repo, "show", step.CommitSHA+":"+rel)
		treeFiles[rel] = []byte(content + "\n")
	}

	scanRes := scanner.EvaluateFiles(repo, treeFiles, pol, nil, time.Now().UTC())
	if err := scanRes.ValidateInvariants(); err != nil {
		t.Fatalf("committed tree %s violated scan invariants: %v", step.CommitSHA, err)
	}
	for _, f := range scanRes.ActiveFindings {
		if slices.Contains(step.Files, f.File) {
			t.Fatalf("verified step %s still has active target finding on %s at commit %s: %+v",
				step.ID, f.File, step.CommitSHA, f)
		}
	}
}

func TestDeterministicMigrateSimulation(t *testing.T) {
	pol := defaultPolicy(t)

	var (
		sawVerified            atomic.Bool
		sawMaskingBlocked      atomic.Bool
		sawEarlyPlateau        atomic.Bool
		sawChalRejectRecovered atomic.Bool
		sawChalInconclusive    atomic.Bool
	)

	t.Run("seeds", func(t *testing.T) {
		for seed := uint64(1); seed <= 6; seed++ {
			t.Run(fmt.Sprintf("seed_%d", seed), func(t *testing.T) {
				t.Parallel()
				sc := buildSimScenario(seed)

				repo1, rep1 := runSimOnce(t, sc)
				_, rep2 := runSimOnce(t, sc)

				if rep1.Summary != rep2.Summary {
					t.Fatalf("seed %d: non-deterministic summary: run1=%+v run2=%+v", seed, rep1.Summary, rep2.Summary)
				}
				if len(rep1.Steps) != len(rep2.Steps) {
					t.Fatalf("seed %d: non-deterministic step count: run1=%d run2=%d", seed, len(rep1.Steps), len(rep2.Steps))
				}

				for i, step := range rep1.Steps {
					step2 := rep2.Steps[i]
					if step.ID != step2.ID ||
						step.Status != step2.Status ||
						step.Verified != step2.Verified ||
						step.Plateaued != step2.Plateaued ||
						len(step.Attempts) != len(step2.Attempts) {
						t.Fatalf("seed %d step %s: non-deterministic outcome:\nrun1: status=%s verified=%v plateaued=%v attempts=%d\nrun2: status=%s verified=%v plateaued=%v attempts=%d",
							seed, step.ID,
							step.Status, step.Verified, step.Plateaued, len(step.Attempts),
							step2.Status, step2.Verified, step2.Plateaued, len(step2.Attempts))
					}

					// Invariant: verified steps must be fully anchored and clean.
					if step.Verified {
						sawVerified.Store(true)
						if step.Status != migrate.StatusVerified {
							t.Fatalf("seed %d step %s: Verified=true but Status=%s", seed, step.ID, step.Status)
						}
						if step.CommitSHA == "" || step.VerifiedTreeSHA == "" {
							t.Fatalf("seed %d step %s: Verified=true with missing SHA (commit=%q tree=%q)",
								seed, step.ID, step.CommitSHA, step.VerifiedTreeSHA)
						}
						if sc.challengerActive {
							if len(step.Attempts) == 0 {
								t.Fatalf("seed %d step %s: Verified=true with 0 attempts", seed, step.ID)
							}
							lastAtt := step.Attempts[len(step.Attempts)-1]
							if lastAtt.Challenger == nil || lastAtt.Challenger.Verdict != migrate.VerdictConfirmed {
								t.Fatalf("seed %d step %s: Verified=true with challenger enabled, got challenger=%+v",
									seed, step.ID, lastAtt.Challenger)
							}
						}
						assertCommittedTreeHasZeroTargetFindings(t, repo1, step, pol)
					}

					// Invariant: masking exemption attempts must NEVER verify.
					if sc.fixerByStep[step.ID] == simFixMaskingExemption && len(step.Attempts) > 0 {
						sawMaskingBlocked.Store(true)
						if step.Verified || step.Status == migrate.StatusVerified {
							t.Fatalf("seed %d step %s: masking exemption attempt must NEVER be verified", seed, step.ID)
						}
					}

					// Invariant: challenger inconclusive must fail closed and never verify.
					if sc.challengerActive && sc.chalByStep[step.ID] == simChalInconclusive && len(step.Attempts) > 0 {
						sawChalInconclusive.Store(true)
						if step.Verified || step.Status == migrate.StatusVerified {
							t.Fatalf("seed %d step %s: inconclusive challenger output must fail closed", seed, step.ID)
						}
					}

					// Track reject-once-then-confirm recovery.
					if sc.challengerActive && sc.chalByStep[step.ID] == simChalRejectOnceThenConfirm && step.Verified {
						sawChalRejectRecovered.Store(true)
					}

					// Invariant: repeated identical failure fingerprint must trigger immediate StatusPlateau
					// without burning remaining retries.
					for j := 1; j < len(step.Attempts); j++ {
						prevFP := step.Attempts[j-1].FailureFingerprint
						curFP := step.Attempts[j].FailureFingerprint
						if prevFP != "" && curFP == prevFP {
							sawEarlyPlateau.Store(true)
							if step.Status != migrate.StatusPlateau || !step.Plateaued {
								t.Fatalf("seed %d step %s: repeated fingerprint %s at attempt %d did not plateau (status=%s plateaued=%v)",
									seed, step.ID, curFP, j+1, step.Status, step.Plateaued)
							}
							if len(step.Attempts) != j+1 {
								t.Fatalf("seed %d step %s: repeated fingerprint at attempt %d burned extra retries (total attempts=%d)",
									seed, step.ID, j+1, len(step.Attempts))
							}
							if len(step.Attempts) >= 1+rep1.MaxRetries {
								t.Fatalf("seed %d step %s: expected early plateau before max attempts (%d), got %d attempts",
									seed, step.ID, 1+rep1.MaxRetries, len(step.Attempts))
							}
						}
					}
				}
			})
		}
	})

	if !sawVerified.Load() || !sawMaskingBlocked.Load() || !sawEarlyPlateau.Load() || !sawChalRejectRecovered.Load() || !sawChalInconclusive.Load() {
		t.Fatalf("simulation did not exercise all expected paths: verified=%v masking=%v earlyPlateau=%v chalRejectRecovered=%v chalInconclusive=%v",
			sawVerified.Load(), sawMaskingBlocked.Load(), sawEarlyPlateau.Load(), sawChalRejectRecovered.Load(), sawChalInconclusive.Load())
	}
}
