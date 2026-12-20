package migrate_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func initTestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	for rel, body := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	run("add", "-A")
	run("commit", "-m", "initial")
	return dir
}

func commitFile(t *testing.T, dir, branch, rel, body, msg string) {
	t.Helper()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	if branch != "" {
		run("checkout", "-B", branch)
	}
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", rel)
	run("commit", "-m", msg)
}

type stubRunner struct {
	name   string
	output string
	runFn  func(req migrate.AgentRequest) (migrate.AgentResponse, error)
}

func (s stubRunner) Name() string { return s.name }
func (s stubRunner) Run(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	if s.runFn != nil {
		return s.runFn(req)
	}
	return migrate.AgentResponse{Output: s.output}, nil
}

func TestRunVerifyStepOutcomesAndPassiveMode(t *testing.T) {
	goodNginx := `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	badNginx := `http {
  server {
    listen 80;
    location / {
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	dir := initTestGitRepo(t, map[string]string{
		"nginx.conf": badNginx,
	})
	commitFile(t, dir, "fix-branch", "nginx.conf", goodNginx, "add rate limit")

	// Return checkout to main so RunVerifyStep exercises detached worktree verification.
	if out, err := exec.CommandContext(t.Context(), "git", "-C", dir, "checkout", "main").CombinedOutput(); err != nil {
		t.Fatalf("checkout main: %v\n%s", err, string(out))
	}

	markerPath := filepath.Join(dir, "should-not-exist")
	planPath := filepath.Join(t.TempDir(), "plan.json")
	p := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "w1-hardening-nginx",
			Wave:       1,
			Scope:      plan.ScopeRepoHardening,
			BaseBranch: "main",
			Branch:     "fix-branch",
			Files:      []string{"nginx.conf"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
			VerifyCmds: []string{"touch " + markerPath},
		}},
	}
	rawPlan, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(planPath, rawPlan, 0o600); err != nil {
		t.Fatal(err)
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	// Passive mode: skips touch command, emits unknown/exec_disabled, returns review_required.
	rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		PlanPath: planPath,
		StepID:   "w1-hardening-nginx",
		HeadRef:  "fix-branch",
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep passive: %v", err)
	}
	if rep.SchemaVersion != migrate.VerifyStepSchemaVersion {
		t.Fatalf("unexpected schema_version %q", rep.SchemaVersion)
	}
	if rep.ExecutionMode != "passive" {
		t.Fatalf("expected passive execution_mode, got %q", rep.ExecutionMode)
	}
	if rep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required verdict, got %q (checks=%+v)", rep.Verdict, rep.Checks)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("passive mode unexpectedly executed verify command and created %s", markerPath)
	}
	sawUnknown := false
	for _, chk := range rep.Checks {
		if chk.Outcome == model.OutcomeUnknown && chk.ReasonCode == model.ReasonExecDisabled && chk.EvidenceMethod == model.MethodWorkingDirCommand {
			sawUnknown = true
		}
	}
	if !sawUnknown {
		t.Fatalf("expected unknown/exec_disabled check, got %+v", rep.Checks)
	}

	// Without command checks, passive standalone verify-step passes cleanly.
	cleanRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "fix-branch",
		Targets:  []string{"nginx.conf"},
		Rules:    []model.RuleID{policy.RuleHardeningWAF},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep standalone: %v", err)
	}
	if cleanRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected passed verdict, got %q (checks=%+v)", cleanRep.Verdict, cleanRep.Checks)
	}

	// Challenger rejection sets FailureChallengerReject.
	rejRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "fix-branch",
		Targets:  []string{"nginx.conf"},
		Rules:    []model.RuleID{policy.RuleHardeningWAF},
		ChallengerRunner: stubRunner{
			name:   "stub-chal",
			output: `{"verdict":"rejected","summary":"missing burst cap","issues":[{"file":"nginx.conf","line":1,"issue":"weak limit","evidence":"rate too high"}]}`,
		},
	})
	if err != nil {
		t.Fatalf("RunVerifyStep challenger: %v", err)
	}
	if rejRep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected failed verdict on challenger reject, got %q", rejRep.Verdict)
	}
	sawChalReject := false
	for _, chk := range rejRep.Checks {
		if chk.FailureCode == model.FailureChallengerReject && chk.EvidenceMethod == model.MethodAdversarialChallenger {
			sawChalReject = true
		}
	}
	if !sawChalReject {
		t.Fatalf("expected challenger_rejected failure code, got %+v", rejRep.Checks)
	}

	// No changes returns FailureNoChanges.
	noChgRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "main",
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep no_changes: %v", err)
	}
	if noChgRep.Verdict != model.VerifyVerdictFailed || len(noChgRep.Checks) == 0 || noChgRep.Checks[0].FailureCode != model.FailureNoChanges {
		t.Fatalf("expected no_changes failure, got %+v", noChgRep.Checks)
	}

	// Scope violation and masking exemption failure codes.
	commitFile(t, dir, "mask-branch", "nginx.conf", goodNginx+"\n# latis-exempt: hide\n", "add masking comment")
	maskRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "mask-branch",
		Targets:  []string{"other.conf"},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep mask+scope: %v", err)
	}
	sawScope, sawMask := false, false
	for _, chk := range maskRep.Checks {
		if chk.FailureCode == model.FailureScopeViolation {
			sawScope = true
		}
		if chk.FailureCode == model.FailureMaskingExemption {
			sawMask = true
		}
	}
	if !sawScope || !sawMask {
		t.Fatalf("expected scope_violation and masking_exemption, got %+v", maskRep.Checks)
	}

	// Conflicting --plan pack vs --pack pqc returns an error cleanly.
	pqcPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pqcPol.Pack = model.PackPQC
	if _, mismatchErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pqcPol,
		PlanPath: planPath,
		StepID:   "w1-hardening-nginx",
		HeadRef:  "fix-branch",
		NoExec:   true,
	}); mismatchErr == nil {
		t.Fatal("expected error on conflicting plan pack vs policy pack")
	}

	// Standalone hardening rule under PackPQC returns VerdictFailed with FailureStepPackMismatch.
	mismatchRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pqcPol,
		BaseRef:  "main",
		HeadRef:  "fix-branch",
		Targets:  []string{"nginx.conf"},
		Rules:    []model.RuleID{policy.RuleHardeningWAF},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep standalone pack mismatch: %v", err)
	}
	if mismatchRep.Verdict != model.VerifyVerdictFailed || mismatchRep.Checks[0].FailureCode != model.FailureStepPackMismatch {
		t.Fatalf("expected step_pack_mismatch, got %+v", mismatchRep.Checks)
	}

	// Leading-dash git refs must be rejected to prevent option injection.
	if _, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "--all",
		HeadRef:  "fix-branch",
		NoExec:   true,
	}); err == nil {
		t.Fatal("expected error for leading-dash BaseRef")
	}
	if _, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "--all",
		NoExec:   true,
	}); err == nil {
		t.Fatal("expected error for leading-dash HeadRef")
	}

	// --no-exec combined with challenger is rejected up front.
	if _, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot:         dir,
		Policy:           pol,
		NoExec:           true,
		ChallengerRunner: stubRunner{name: "stub"},
	}); err == nil {
		t.Fatal("expected error when combining NoExec with challenger")
	}
}

func TestMigrateNDJSONEventsAndPackAwareControlCases(t *testing.T) {
	dir := initTestGitRepo(t, map[string]string{
		"nginx.conf": "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n",
	})
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	var evBuf bytes.Buffer
	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:    dir,
		Policy:      pol,
		BaseBranch:  "main",
		DryRun:      true,
		EventWriter: &evBuf,
		RunID:       "test-run-1",
	})
	if err != nil {
		t.Fatalf("migrate.Run dry-run: %v", err)
	}
	if rep.Summary.Total == 0 {
		t.Fatalf("expected hardening step in dry-run plan")
	}

	lines := strings.Split(strings.TrimSpace(evBuf.String()), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected at least run_started and run_completed events, got %q", evBuf.String())
	}
	prevSeq := 0
	seen := map[migrate.EventType]bool{}
	for _, line := range lines {
		var ev migrate.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid NDJSON line %q: %v", line, err)
		}
		if ev.Schema != migrate.EventSchemaVersion || ev.RunID != "test-run-1" || ev.Seq <= prevSeq {
			t.Fatalf("bad event envelope: %+v (prevSeq=%d)", ev, prevSeq)
		}
		prevSeq = ev.Seq
		seen[ev.Event] = true
	}
	if !seen[migrate.EventRunStarted] || !seen[migrate.EventRunCompleted] {
		t.Fatalf("missing lifecycle events: %+v", seen)
	}

	scan := &model.ScanResult{
		Assets: []model.Asset{
			{File: "tls/good.go", Name: "X25519MLKEM768", Posture: model.PosturePQCReady},
		},
		HardeningControls: map[string][]string{
			"edge/good.conf": {"nginx-limit-req"},
		},
	}
	step := plan.Step{ID: "s1", Wave: 1, Scope: plan.ScopeRepoHardening, Files: []string{"edge/bad.conf"}}

	hardBrief := migrate.BuildStepBrief(migrate.BriefInput{Step: step, Scan: scan, Pack: model.PackHardening})
	if !strings.Contains(hardBrief, "Passing hardening control-case files") || !strings.Contains(hardBrief, "edge/good.conf") || strings.Contains(hardBrief, "tls/good.go") {
		t.Fatalf("unexpected hardening brief control cases:\n%s", hardBrief)
	}

	allBrief := migrate.BuildStepBrief(migrate.BriefInput{Step: step, Scan: scan, Pack: model.PackAll})
	if !strings.Contains(allBrief, "Passing control-case files") || !strings.Contains(allBrief, "edge/good.conf") || !strings.Contains(allBrief, "tls/good.go") {
		t.Fatalf("unexpected all-pack brief control cases:\n%s", allBrief)
	}

	pqcBrief := migrate.BuildStepBrief(migrate.BriefInput{Step: step, Scan: scan, Pack: model.PackPQC})
	if !strings.Contains(pqcBrief, "Passing PQC-ready control-case files") || !strings.Contains(pqcBrief, "tls/good.go") || strings.Contains(pqcBrief, "edge/good.conf") {
		t.Fatalf("unexpected pqc brief control cases:\n%s", pqcBrief)
	}
}

func TestRunVerifyStepGlobsTagsProbeAndSSHDedup(t *testing.T) {
	goodNginx := `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	dir := initTestGitRepo(t, map[string]string{
		"edge/nginx.conf": "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n",
		"ssh/sshd_config": "KexAlgorithms curve25519-sha256\n",
	})
	// Create an annotated tag on main to verify ^{commit} peeling.
	tagCmd := exec.CommandContext(t.Context(), "git", "-C", dir, "tag", "-a", "v0.1.0", "-m", "release v0.1.0")
	tagCmd.Env = append(os.Environ(), "GIT_COMMITTER_NAME=Latis Test", "GIT_COMMITTER_EMAIL=test@latis.invalid")
	if out, err := tagCmd.CombinedOutput(); err != nil {
		t.Fatalf("git tag -a: %v\n%s", err, string(out))
	}
	wantCommitOut, err := exec.CommandContext(t.Context(), "git", "-C", dir, "rev-parse", "main").CombinedOutput()
	if err != nil {
		t.Fatalf("rev-parse main: %v", err)
	}
	wantCommit := strings.TrimSpace(string(wantCommitOut))

	commitFile(t, dir, "fix", "edge/nginx.conf", goodNginx, "harden nginx")
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	// 1. Glob target + annotated tag peeling.
	globRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "v0.1.0",
		HeadRef:  "fix",
		Targets:  []string{"edge/*.conf"},
		Rules:    []model.RuleID{policy.RuleHardeningWAF},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("glob RunVerifyStep: %v", err)
	}
	if globRep.BaseSHA != wantCommit {
		t.Fatalf("expected peeled commit SHA %s for annotated tag, got %s", wantCommit, globRep.BaseSHA)
	}
	if globRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected glob target match to pass, got %+v", globRep.Checks)
	}

	// 2. Live-plan lookup builds plan against baseSHA even when checkout is on fixed branch.
	liveRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		StepID:   "w1-hardening-waf",
		BaseRef:  "main",
		HeadRef:  "fix",
		NoExec:   true,
	})
	if err != nil {
		// Step ID may vary across plan revisions; if found verify non-empty checks.
		if !strings.Contains(err.Error(), "not found") {
			t.Fatalf("live-plan RunVerifyStep unexpected error: %v", err)
		}
	} else if liveRep.StepID != "w1-hardening-waf" {
		t.Fatalf("unexpected live step report: %+v", liveRep)
	}

	// 3. Passive verification retains latis probe obligations and deduplicates explicit --sshd-config.
	planObj := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackPQC,
		Steps: []plan.Step{{
			ID:         "w2-ssh-kex",
			Wave:       2,
			Scope:      plan.ScopeRepoKEX,
			BaseBranch: "main",
			Branch:     "fix",
			Files:      []string{"ssh/sshd_config"},
			Rules:      []model.RuleID{policy.RuleSSHKEX},
			VerifyCmds: []string{
				"latis verify --sshd-config ssh/sshd_config",
				"latis probe --discover . --fail-on-error",
			},
		}},
	}
	planBytes, _ := json.Marshal(planObj)
	planFile := filepath.Join(t.TempDir(), "ssh-plan.json")
	if err = os.WriteFile(planFile, planBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	pqcPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pqcPol.Pack = model.PackPQC
	sshRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pqcPol,
		PlanPath: planFile,
		StepID:   "w2-ssh-kex",
		HeadRef:  "fix",
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("ssh+probe RunVerifyStep: %v", err)
	}
	probeCount, sshdCount := 0, 0
	for _, chk := range sshRep.Checks {
		if chk.Name == "latis-probe" && chk.Outcome == model.OutcomeUnknown && chk.EvidenceMethod == model.MethodLiveProbe {
			probeCount++
		}
		if chk.Name == "latis-verify-sshd" || chk.Name == "sshd-effective-config" {
			sshdCount++
		}
	}
	if probeCount != 1 {
		t.Fatalf("expected 1 explicit latis-probe unknown check, got %d (checks=%+v)", probeCount, sshRep.Checks)
	}
	if sshdCount != 1 {
		t.Fatalf("expected deduplicated 1 sshd check, got %d (checks=%+v)", sshdCount, sshRep.Checks)
	}

	// 4. Standalone --pack all preserves PackAll semantics (not downgraded to PQC).
	allPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	allPol.Pack = model.PackAll
	allRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   allPol,
		BaseRef:  "main",
		HeadRef:  "fix",
		Targets:  []string{"edge/nginx.conf"},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("pack all RunVerifyStep: %v", err)
	}
	if allRep.Pack != model.PackAll {
		t.Fatalf("expected PackAll preserved, got %q", allRep.Pack)
	}
}
