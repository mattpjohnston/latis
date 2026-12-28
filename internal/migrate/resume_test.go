package migrate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	resumeBadNginx  = "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	resumeGoodNginx = "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n"
)

// resumeRunner fixes the two-wave fixture and records which steps invoked the agent.
func resumeRunner(t *testing.T, invoked *[]string) migrate.AgentRunner {
	return funcRunner{
		name: "resume-fixer",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			*invoked = append(*invoked, req.Step.ID)
			switch req.Step.ID {
			case "w1-runtime-floors":
				writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile.legacy", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
			case "w2-tls-proxy":
				writeRepoFile(t, req.RepoRoot, "nginx/legacy.conf", resumeGoodNginx)
			}
			return migrate.AgentResponse{Output: "fixed"}, nil
		},
	}
}

func TestMigrateResumeVerifiesExistingBranches(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) (string, migrate.Options, *[]string) {
		t.Helper()
		repo := initGitRepo(t, map[string]string{
			"deploy/Dockerfile.legacy": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
			"nginx/legacy.conf":        resumeBadNginx,
		})
		invoked := &[]string{}
		return repo, migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			Runner:     resumeRunner(t, invoked),
		}, invoked
	}
	run := func(t *testing.T, opts migrate.Options) *migrate.Report {
		t.Helper()
		rep, err := migrate.Run(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Summary.Verified != 2 || len(rep.Steps) != 2 {
			t.Fatalf("expected both waves verified, got %+v steps=%+v", rep.Summary, rep.Steps)
		}
		return rep
	}

	t.Run("verified_wave_1_advances_to_wave_2", func(t *testing.T) {
		t.Parallel()
		repo, opts, invoked := setup(t)
		first := opts
		first.StepID = "w1-runtime-floors"
		if _, err := migrate.Run(t.Context(), first); err != nil {
			t.Fatal(err)
		}
		w1SHA := mustGit(t, repo, "rev-parse", "pqc/w1-runtime-floors")
		*invoked = nil

		opts.Resume = true
		opts.ReceiptDir = t.TempDir()
		rep := run(t, opts)
		if len(*invoked) != 1 || (*invoked)[0] != "w2-tls-proxy" {
			t.Fatalf("agent invoked for %v, want only w2-tls-proxy", *invoked)
		}
		if !rep.Steps[0].Resumed || rep.Steps[0].CommitSHA != w1SHA || rep.Steps[1].Resumed {
			t.Fatalf("unexpected resume state: %+v", rep.Steps)
		}
		if got := mustGit(t, repo, "rev-parse", "pqc/w1-runtime-floors"); got != w1SHA {
			t.Fatalf("resume rewrote wave 1 branch: %s -> %s", w1SHA, got)
		}
		if got := mustGit(t, repo, "rev-parse", "pqc/w2-tls-proxy^"); got != w1SHA {
			t.Fatalf("wave 2 parent = %s, want resumed wave 1 tip %s", got, w1SHA)
		}
		if md := migrate.RenderMarkdown(rep); !strings.Contains(md, "- Resumed: existing branch verified; agent not invoked\n") {
			t.Fatalf("markdown does not disclose the resumed step:\n%s", md)
		}
		entries, err := os.ReadDir(opts.ReceiptDir)
		if err != nil || len(entries) != 2 {
			t.Fatalf("expected receipts for resumed and fresh steps, got %v (err=%v)", entries, err)
		}

		// A second resume has nothing left to do, so the agent never runs.
		*invoked = nil
		opts.ReceiptDir = t.TempDir()
		run(t, opts)
		if len(*invoked) != 0 {
			t.Fatalf("agent invoked for %v on a fully verified stack", *invoked)
		}
	})

	t.Run("without_resume_agent_reruns", func(t *testing.T) {
		t.Parallel()
		_, opts, invoked := setup(t)
		run(t, opts)
		*invoked = nil
		run(t, opts)
		if len(*invoked) != 2 {
			t.Fatalf("agent invoked for %v, want both steps", *invoked)
		}
	})

	t.Run("unverified_branch_is_preserved_and_remediated", func(t *testing.T) {
		t.Parallel()
		repo, opts, invoked := setup(t)
		commitFile(t, repo, "pqc/w1-runtime-floors", "deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.14-r0\n", "incomplete fix")
		badSHA := mustGit(t, repo, "rev-parse", "HEAD")
		mustGit(t, repo, "checkout", "main")

		var progress bytes.Buffer
		opts.Resume = true
		opts.Progress = &progress
		rep := run(t, opts)
		if len(*invoked) != 2 || rep.Steps[0].Resumed {
			t.Fatalf("expected agent to remediate the failing branch, invoked=%v step=%+v", *invoked, rep.Steps[0])
		}
		if got := mustGit(t, repo, "rev-parse", "refs/latis/preserved/pqc/w1-runtime-floors"); got != badSHA {
			t.Fatalf("preserved ref = %s, want %s", got, badSHA)
		}
		if !strings.Contains(progress.String(), "did not verify") {
			t.Fatalf("progress does not explain why resume fell back:\n%s", progress.String())
		}
	})

	t.Run("branch_diverged_from_base_is_not_resumed", func(t *testing.T) {
		t.Parallel()
		repo, opts, invoked := setup(t)
		run(t, opts)
		commitFile(t, repo, "main", "README.md", "moved base\n", "advance main")
		*invoked = nil
		opts.Resume = true
		run(t, opts)
		if len(*invoked) != 2 {
			t.Fatalf("agent invoked for %v, want both steps after base moved", *invoked)
		}
	})

	t.Run("challenger_still_reviews_resumed_branch", func(t *testing.T) {
		t.Parallel()
		_, opts, invoked := setup(t)
		run(t, opts)
		*invoked = nil
		opts.Resume = true
		opts.StepID = "w1-runtime-floors"
		reviews := 0
		opts.ChallengerRunner = funcRunner{
			name: "rejecting-challenger",
			fn: func(context.Context, migrate.AgentRequest) (migrate.AgentResponse, error) {
				reviews++
				return migrate.AgentResponse{Output: `{"verdict":"rejected","summary":"no","issues":[{"issue":"bad"}]}`}, nil
			},
		}
		rep, err := migrate.Run(t.Context(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if reviews == 0 || len(*invoked) == 0 || rep.Summary.Verified != 0 {
			t.Fatalf("rejected resume must not verify: reviews=%d invoked=%v summary=%+v", reviews, *invoked, rep.Summary)
		}
	})
}

func TestMigrateDryRunValidatesBaseBranchAndAgent(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{"nginx/legacy.conf": resumeBadNginx})
	noAgents := func(string) (string, error) { return "", os.ErrNotExist }
	base := migrate.Options{RepoRoot: repo, Policy: defaultPolicy(t), BaseBranch: "main", DryRun: true, LookPath: noAgents}

	for _, installGateOnly := range []bool{false, true} {
		missing := base
		missing.BaseBranch = "trunk"
		missing.InstallGateOnly = installGateOnly
		_, err := migrate.Run(t.Context(), missing)
		if err == nil || !strings.Contains(err.Error(), `base branch "trunk" does not exist`) || !strings.Contains(err.Error(), "pass --base <branch>") {
			t.Fatalf("installGateOnly=%v: expected missing-base error with --base hint, got %v", installGateOnly, err)
		}
	}

	for _, dryRun := range []bool{true, false} {
		unknown := base
		unknown.DryRun = dryRun
		unknown.Agent = "nope"
		_, err := migrate.Run(t.Context(), unknown)
		if !errors.Is(err, migrate.ErrInvalidOption) || !strings.Contains(err.Error(), `unknown --agent "nope"`) {
			t.Fatalf("dryRun=%v: expected ErrInvalidOption for unknown agent, got %v", dryRun, err)
		}
	}

	// A known agent that is not installed must not block a preview.
	known := base
	known.Agent = "Claude"
	if _, err := migrate.Run(t.Context(), known); err != nil {
		t.Fatalf("dry-run with a known but uninstalled agent: %v", err)
	}
}

func TestMigrateResumeWithoutAgentOnVerifiedStack(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{"nginx/legacy.conf": resumeBadNginx})
	dryRep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		DryRun:     true,
	})
	if err != nil || len(dryRep.Steps) == 0 {
		t.Fatalf("dry-run plan failed: err=%v steps=%d", err, len(dryRep.Steps))
	}
	mustGit(t, repo, "checkout", "-b", dryRep.Steps[0].Branch)
	writeRepoFile(t, repo, "nginx/legacy.conf", resumeGoodNginx)
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "fix nginx")
	mustGit(t, repo, "checkout", "main")

	noAgents := func(string) (string, error) { return "", os.ErrNotExist }
	emptyEnv := func(string) string { return "" }

	rep, runErr := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		Resume:     true,
		LookPath:   noAgents,
		Getenv:     emptyEnv,
	})
	if runErr != nil {
		t.Fatalf("expected resume without agent on verified stack to succeed, got %v", runErr)
	}
	if rep.Runner != "none" || len(rep.Steps) != 1 || !rep.Steps[0].Resumed || !rep.Steps[0].Verified {
		t.Fatalf("unexpected resume report: runner=%q steps=%+v", rep.Runner, rep.Steps)
	}

	_, badErr := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		Resume:     true,
		Agent:      "nope",
		LookPath:   noAgents,
		Getenv:     emptyEnv,
	})
	if !errors.Is(badErr, migrate.ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for unknown --agent with --resume, got %v", badErr)
	}
}

func TestMigrateResumeOpenPRsReusesExistingPR(t *testing.T) {
	root := t.TempDir()
	bare := filepath.Join(root, "origin.git")
	mustGit(t, root, "init", "--bare", bare)

	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": resumeBadNginx,
		"go.mod":            "module example.com/app\n\ngo 1.22\n",
		"tls.go":            "package app\n\nimport \"crypto/tls\"\n\nfunc C() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS12} }\n",
	})
	mustGit(t, repo, "remote", "add", "origin", bare)
	mustGit(t, repo, "push", "-u", "origin", "main")

	// Build a two-step plan and simulate step 1 already pushed with an open PR.
	planRes := planWithTwoSteps(t, repo)
	step1 := planRes.Steps[0]
	step2 := planRes.Steps[1]

	mustGit(t, repo, "checkout", "-b", step1.Branch)
	for _, f := range step1.Files {
		if f == "go.mod" {
			writeRepoFile(t, repo, f, "module example.com/app\n\ngo 1.24\n")
		} else {
			writeRepoFile(t, repo, f, resumeGoodNginx)
		}
	}
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "step 1 fixed")
	step1SHA := strings.TrimSpace(mustGit(t, repo, "rev-parse", "HEAD"))
	mustGit(t, repo, "push", "origin", step1.Branch)
	mustGit(t, repo, "checkout", "main")

	planBytes, err := json.Marshal(planRes)
	if err != nil {
		t.Fatal(err)
	}
	planPath := filepath.Join(root, "plan.json")
	if writeErr := os.WriteFile(planPath, planBytes, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	fakeBin := filepath.Join(root, "bin")
	if mkErr := os.MkdirAll(fakeBin, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	existingURL := "https://github.com/example/app/pull/11"
	newURL := "https://github.com/example/app/pull/12"
	ghLog := filepath.Join(root, "gh.log")
	ghScript := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %q
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  head=""
  while [ $# -gt 0 ]; do
    if [ "$1" = "--head" ]; then head="$2"; shift 2; continue; fi
    shift
  done
  if [ "$head" = %q ]; then
    printf '[{"url":"https://github.com/fork/app/pull/99","isCrossRepository":true,"headRefOid":%q},{"url":"https://github.com/example/app/pull/10","isCrossRepository":false,"headRefOid":"0000000000000000000000000000000000000000"},{"url":%q,"isCrossRepository":false,"headRefOid":%q}]\n'
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  printf '%%s\n' %q
  exit 0
fi
exit 1
`, ghLog, step1.Branch, step1SHA, existingURL, step1SHA, newURL)
	if writeErr := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(ghScript), 0o750); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	runner := funcRunner{
		name: "step2-fixer",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			if req.Step.ID == step1.ID {
				t.Fatalf("step 1 should have resumed without invoking agent")
			}
			writeRepoFile(t, req.RepoRoot, "tls.go", "package app\n\nimport \"crypto/tls\"\n\nfunc C() *tls.Config { return &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}} }\n")
			return migrate.AgentResponse{Output: "fixed step 2"}, nil
		},
	}
	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		PlanPath:   planPath,
		Resume:     true,
		OpenPRs:    true,
		Runner:     runner,
	})
	if err != nil || rep.HasFailures() {
		t.Fatalf("resume with open PR failed: err=%v rep=%+v", err, rep)
	}
	if len(rep.Steps) != 2 || !rep.Steps[0].Resumed || !rep.Steps[0].PRReused || rep.Steps[0].PRURL != existingURL {
		t.Fatalf("step 1 did not reuse existing PR %s: %+v", existingURL, rep.Steps[0])
	}
	if rep.Steps[1].ID != step2.ID || !rep.Steps[1].Verified || rep.Steps[1].PRReused || rep.Steps[1].PRURL != newURL {
		t.Fatalf("step 2 did not proceed and open %s: %+v", newURL, rep.Steps[1])
	}
	if rep.Summary.PRsOpened != 1 {
		t.Fatalf("Summary.PRsOpened = %d, want 1 (only newly opened step 2 PR)", rep.Summary.PRsOpened)
	}
}

func TestMigrateResumeInstallGateOpenPRsReusesExistingPR(t *testing.T) {
	root := t.TempDir()
	bare := filepath.Join(root, "origin.git")
	mustGit(t, root, "init", "--bare", bare)

	repo := initGitRepo(t, map[string]string{
		"nginx/legacy.conf": resumeBadNginx,
	})
	mustGit(t, repo, "remote", "add", "origin", bare)
	mustGit(t, repo, "push", "-u", "origin", "main")

	fakeBin := filepath.Join(root, "bin")
	if mkErr := os.MkdirAll(fakeBin, 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	gateURL := "https://github.com/example/app/pull/42"
	createCountFile := filepath.Join(root, "creates.txt")
	gateSHAFile := filepath.Join(root, "gate_sha.txt")
	ghScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  if [ -f %q ]; then
    sha=$(cat %q)
    printf '[{"url":%q,"isCrossRepository":false,"headRefOid":"%%s"}]\n' "$sha"
  else
    printf '[]\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  echo "create" >> %q
  printf '%%s\n' %q
  exit 0
fi
exit 1
`, gateSHAFile, gateSHAFile, gateURL, createCountFile, gateURL)
	if writeErr := os.WriteFile(filepath.Join(fakeBin, "gh"), []byte(ghScript), 0o750); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("PATH", fakeBin+string(os.PathListSeparator)+os.Getenv("PATH"))

	opts := migrate.Options{
		RepoRoot:        repo,
		Policy:          defaultPolicy(t),
		BaseBranch:      "main",
		InstallGate:     true,
		InstallGateOnly: true,
		OpenPRs:         true,
		Resume:          true,
		Getenv: func(k string) string {
			if k == "GIT_AUTHOR_DATE" || k == "GIT_COMMITTER_DATE" {
				return "2026-01-01T00:00:00Z"
			}
			return os.Getenv(k)
		},
	}
	rep1, err := migrate.Run(t.Context(), opts)
	if err != nil {
		t.Fatalf("pass 1 install-gate failed: %v", err)
	}
	if rep1.InstallGatePRURL != gateURL || rep1.InstallGatePRReused || rep1.Summary.PRsOpened != 1 {
		t.Fatalf("pass 1 unexpected gate report: %+v", rep1)
	}
	if writeErr := os.WriteFile(gateSHAFile, []byte(rep1.InstallGateCommitSHA), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}

	opts.Getenv = func(k string) string {
		if k == "GIT_AUTHOR_DATE" || k == "GIT_COMMITTER_DATE" {
			return "2026-01-02T00:00:00Z"
		}
		return os.Getenv(k)
	}
	rep2, err := migrate.Run(t.Context(), opts)
	if err != nil {
		t.Fatalf("pass 2 resume install-gate failed: %v", err)
	}
	if rep2.InstallGateCommitSHA != rep1.InstallGateCommitSHA || rep2.InstallGatePRURL != gateURL || !rep2.InstallGatePRReused || rep2.Summary.PRsOpened != 0 {
		t.Fatalf("pass 2 did not reuse identical gate commit and PR: pass1=%s pass2=%+v", rep1.InstallGateCommitSHA, rep2)
	}
	if tip := strings.TrimSpace(mustGit(t, repo, "rev-parse", "refs/heads/pqc/install-gate")); tip != rep1.InstallGateCommitSHA {
		t.Fatalf("refs/heads/pqc/install-gate = %s, want %s", tip, rep1.InstallGateCommitSHA)
	}
	creates, readErr := os.ReadFile(createCountFile)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if got := strings.Count(string(creates), "create"); got != 1 {
		t.Fatalf("gh pr create called %d times, want 1", got)
	}
}

func TestMigrateLoadedPlanClonesAndValidates(t *testing.T) {
	t.Parallel()
	repo := initGitRepo(t, map[string]string{"nginx/legacy.conf": resumeBadNginx})

	// Valid in-memory plan must not have caller slices or defaults mutated.
	caller := &plan.Plan{
		Steps: []plan.Step{{
			ID:    "w1-nginx",
			Wave:  1,
			Scope: plan.ScopeRepoKEX,
			Title: "fix nginx",
			Files: []string{"nginx/legacy.conf"},
		}},
	}
	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		DryRun:     true,
		LoadedPlan: caller,
	})
	if err != nil {
		t.Fatalf("migrate.Run with LoadedPlan: %v", err)
	}
	if len(rep.Steps) != 1 || rep.Steps[0].ID != "w1-nginx" {
		t.Fatalf("unexpected steps from LoadedPlan: %+v", rep.Steps)
	}
	if caller.BaseBranch != "" || caller.Steps[0].BaseBranch != "" || caller.Steps[0].Branch != "" || caller.Steps[0].DependsOn != nil {
		t.Fatalf("migrate.Run mutated caller LoadedPlan: %+v", caller)
	}

	// Structurally invalid hand-built LoadedPlan must be rejected with ErrInvalidOption.
	bad := &plan.Plan{
		Steps: []plan.Step{
			{ID: "dup", Files: []string{"nginx/legacy.conf"}},
			{ID: "dup", Files: []string{"nginx/legacy.conf"}},
		},
	}
	if _, badErr := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		DryRun:     true,
		LoadedPlan: bad,
	}); !errors.Is(badErr, migrate.ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for invalid LoadedPlan, got %v", badErr)
	}

	// InstallGateOnly must also validate LoadedPlan.
	if _, gateErr := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:        repo,
		Policy:          defaultPolicy(t),
		BaseBranch:      "main",
		DryRun:          true,
		InstallGateOnly: true,
		LoadedPlan:      bad,
	}); !errors.Is(gateErr, migrate.ErrInvalidOption) {
		t.Fatalf("expected ErrInvalidOption for invalid InstallGateOnly LoadedPlan, got %v", gateErr)
	}

	// Pack reconciliation must run for pathless LoadedPlan (infer hardening & reject conflicts).
	hardPlan := &plan.Plan{
		Pack: model.PackHardening,
		Steps: []plan.Step{{
			ID:         "w1-hard",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			Title:      "harden",
			Files:      []string{"nginx/legacy.conf"},
			VerifyCmds: []string{"true"},
		}},
	}
	unsetPol := defaultPolicy(t)
	unsetPol.Pack = ""
	hardRep, hardErr := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     unsetPol,
		BaseBranch: "main",
		DryRun:     true,
		LoadedPlan: hardPlan,
	})
	if hardErr != nil || hardRep.Pack != model.PackHardening {
		t.Fatalf("expected LoadedPlan to infer PackHardening, got pack=%q err=%v", hardRep.Pack, hardErr)
	}
	pqcPol := defaultPolicy(t)
	pqcPol.Pack = model.PackPQC
	if _, conflictErr := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     pqcPol,
		BaseBranch: "main",
		DryRun:     true,
		LoadedPlan: hardPlan,
	}); conflictErr == nil {
		t.Fatal("expected explicit PackPQC vs hardening LoadedPlan conflict error")
	}

	// Pathless LoadedPlan in RunVerifyStep must not emit a --plan-less retry command.
	mustGit(t, repo, "checkout", "-b", "fix")
	writeRepoFile(t, repo, "nginx/legacy.conf", resumeGoodNginx)
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "fix")
	mustGit(t, repo, "checkout", "main")
	vsRep, vsErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:   repo,
		Policy:     policy.Policy{Profile: policy.ProfileNSAHybrid2026, Pack: model.PackHardening},
		LoadedPlan: hardPlan,
		StepID:     "w1-hard",
		BaseRef:    "main",
		HeadRef:    "fix",
		NoExec:     true,
	})
	if vsErr != nil {
		t.Fatalf("RunVerifyStep with LoadedPlan: %v", vsErr)
	}
	if vsRep.RetryCommand != "" {
		t.Fatalf("pathless LoadedPlan must not emit RetryCommand, got %q", vsRep.RetryCommand)
	}
	if md := migrate.RenderVerifyStepMarkdown(vsRep); !strings.Contains(md, "with the original plan file") {
		t.Fatalf("expected original plan file guidance in Markdown:\n%s", md)
	}
}

func planWithTwoSteps(t *testing.T, repo string) *plan.Plan {
	t.Helper()
	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     defaultPolicy(t),
		BaseBranch: "main",
		DryRun:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Steps) < 2 {
		t.Fatalf("expected >= 2 steps, got %d", len(rep.Steps))
	}
	steps := make([]plan.Step, 2)
	for i := range 2 {
		s := rep.Steps[i]
		steps[i] = plan.Step{
			ID:         s.ID,
			Wave:       s.Wave,
			Scope:      s.Scope,
			Title:      s.Title,
			Branch:     s.Branch,
			BaseBranch: s.BaseBranch,
			DependsOn:  s.DependsOn,
			Files:      s.Files,
			VerifyCmds: s.VerifyCmds,
		}
	}
	return &plan.Plan{
		BaseBranch: "main",
		Steps:      steps,
	}
}
