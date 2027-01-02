package migrate_test

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func initTestGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	return initGitRepo(t, files)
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

func TestRunVerifyStepOutcomesAndPassiveMode(t *testing.T) {
	t.Parallel()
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
}

func TestRunVerifyStepGlobsTagsProbeAndSSHDedup(t *testing.T) {
	t.Parallel()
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
		"nginx.conf":      "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n",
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

	// 1. Glob target + annotated tag peeling + literal vs basename + repo-root targets.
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

	// Literal target ./nginx.conf or nginx.conf MUST NOT authorize edge/nginx.conf.
	for _, literalTarget := range []string{"./nginx.conf", "nginx.conf"} {
		litRep, litErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dir,
			Policy:   pol,
			BaseRef:  "main",
			HeadRef:  "fix",
			Targets:  []string{literalTarget},
			Rules:    []model.RuleID{policy.RuleHardeningWAF},
			NoExec:   true,
		})
		if litErr != nil {
			t.Fatalf("literal target %q RunVerifyStep: %v", literalTarget, litErr)
		}
		if litRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected literal target %q to reject edge/nginx.conf change, got %s (%+v)", literalTarget, litRep.Verdict, litRep.Checks)
		}
		sawScopeViolation := false
		for _, chk := range litRep.Checks {
			if chk.FailureCode == model.FailureScopeViolation {
				sawScopeViolation = true
			}
		}
		if !sawScopeViolation {
			t.Fatalf("expected scope_violation for literal target %q, got %+v", literalTarget, litRep.Checks)
		}
	}

	// Repository-root targets (., ./) and dir/glob targets authorize nested edge/nginx.conf.
	for _, okTarget := range []string{".", "./", "edge/", "*.conf"} {
		okRep, okErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dir,
			Policy:   pol,
			BaseRef:  "main",
			HeadRef:  "fix",
			Targets:  []string{okTarget},
			Rules:    []model.RuleID{policy.RuleHardeningWAF},
			NoExec:   true,
		})
		if okErr != nil {
			t.Fatalf("target %q RunVerifyStep: %v", okTarget, okErr)
		}
		if okRep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected target %q to pass on edge/nginx.conf change, got %s (%+v)", okTarget, okRep.Verdict, okRep.Checks)
		}
	}

	// 2. Live-plan lookup builds plan against baseSHA even when checkout is on fixed branch,
	// AND must not prune unrelated moved/prunable worktree registrations.
	staleWTDir := filepath.Join(t.TempDir(), "unrelated-wt")
	movedWTDir := filepath.Join(t.TempDir(), "unrelated-wt-moved")
	if out, wtErr := exec.CommandContext(t.Context(), "git", "-C", dir, "worktree", "add", "--detach", staleWTDir, "main").CombinedOutput(); wtErr != nil {
		t.Fatalf("add unrelated worktree: %v\n%s", wtErr, string(out))
	}
	if mvErr := os.Rename(staleWTDir, movedWTDir); mvErr != nil {
		t.Fatalf("move unrelated worktree: %v", mvErr)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(movedWTDir)
	})

	liveRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		StepID:   "w2-harden-edge",
		BaseRef:  "main",
		HeadRef:  "fix",
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("live-plan RunVerifyStep w2-harden-edge: %v", err)
	}
	if liveRep.StepID != "w2-harden-edge" {
		t.Fatalf("expected step ID w2-harden-edge, got %q", liveRep.StepID)
	}
	// w2-harden-edge covers both nginx.conf and edge/nginx.conf; edge/nginx.conf was hardened
	// while root nginx.conf stays unchanged so live-plan lookup succeeded without disappearing.
	if len(liveRep.Checks) == 0 {
		t.Fatalf("expected non-empty checks from live-plan lookup: %+v", liveRep)
	}
	wtListOut, wtListErr := exec.CommandContext(t.Context(), "git", "-C", dir, "worktree", "list").CombinedOutput()
	if wtListErr != nil {
		t.Fatalf("git worktree list: %v\n%s", wtListErr, string(wtListOut))
	}
	wtList := string(wtListOut)
	if !strings.Contains(wtList, staleWTDir) {
		t.Fatalf("RunVerifyStep pruned unrelated worktree registration %q:\n%s", staleWTDir, wtList)
	}
	if strings.Contains(wtList, "latis-verify-base-wt-") || strings.Contains(wtList, "latis-verify-step-wt-") {
		t.Fatalf("RunVerifyStep leaked temporary worktree registration:\n%s", wtList)
	}

	// 3. Passive verification retains latis probe obligations and deduplicates explicit --sshd-config
	// across repeated CSV paths, ./ prefix, and inferred step files.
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
				"latis verify --sshd-config ssh/sshd_config,ssh/sshd_config",
				"latis verify --sshd-config ./ssh/sshd_config",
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

	// Empty --sshd-config "" argument MUST fail in both passive and active modes (never silently pass).
	emptySSHPlan := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackPQC,
		Steps: []plan.Step{{
			ID:         "empty-ssh",
			Wave:       2,
			Scope:      plan.ScopeRepoKEX,
			BaseBranch: "main",
			Branch:     "fix",
			Files:      []string{"edge/nginx.conf"},
			VerifyCmds: []string{`latis verify --sshd-config ""`},
		}},
	}
	emptySSHBytes, _ := json.Marshal(emptySSHPlan)
	emptySSHFile := filepath.Join(t.TempDir(), "empty-ssh-plan.json")
	if err = os.WriteFile(emptySSHFile, emptySSHBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, noExec := range []bool{true, false} {
		emptyRep, emptyErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dir,
			Policy:   pqcPol,
			PlanPath: emptySSHFile,
			StepID:   "empty-ssh",
			HeadRef:  "fix",
			NoExec:   noExec,
		})
		if emptyErr != nil {
			t.Fatalf("empty --sshd-config (noExec=%v) unexpected error: %v", noExec, emptyErr)
		}
		if emptyRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected empty --sshd-config (noExec=%v) to fail, got %s (%+v)", noExec, emptyRep.Verdict, emptyRep.Checks)
		}
	}

	// 4. Standalone --pack all preserves PackAll semantics (real finding-resolution divergence vs --pack pqc).
	packDir := initTestGitRepo(t, map[string]string{
		"edge/nginx.conf": "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve prime256v1;\n    location / { proxy_pass http://127.0.0.1:8080; }\n  }\n}\n",
	})
	commitFile(t, packDir, "pqc-only", "edge/nginx.conf", "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_conf_command Groups X25519MLKEM768:X25519;\n    location / { proxy_pass http://127.0.0.1:8080; }\n  }\n}\n", "upgrade TLS only")

	pqcOnlyRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: packDir,
		Policy:   pqcPol,
		BaseRef:  "main",
		HeadRef:  "pqc-only",
		Targets:  []string{"edge/nginx.conf"},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("pack pqc RunVerifyStep: %v", err)
	}
	if pqcOnlyRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected --pack pqc to pass when PQC is fixed despite missing WAF/rate-limit, got %s (%+v)", pqcOnlyRep.Verdict, pqcOnlyRep.Checks)
	}

	allPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	allPol.Pack = model.PackAll
	allRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: packDir,
		Policy:   allPol,
		BaseRef:  "main",
		HeadRef:  "pqc-only",
		Targets:  []string{"edge/nginx.conf"},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("pack all RunVerifyStep: %v", err)
	}
	if allRep.Pack != model.PackAll {
		t.Fatalf("expected PackAll preserved, got %q", allRep.Pack)
	}
	if allRep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected --pack all to fail when hardening defect remains, got %s (%+v)", allRep.Verdict, allRep.Checks)
	}
	sawHardTargetFinding := false
	for _, chk := range allRep.Checks {
		if chk.Name == "target-findings" && !chk.Passed {
			for _, f := range chk.Findings {
				if f.RuleID == policy.RuleHardeningWAF {
					sawHardTargetFinding = true
				}
			}
		}
	}
	if !sawHardTargetFinding {
		t.Fatalf("expected --pack all to fail specifically on target-findings with %s, got %+v", policy.RuleHardeningWAF, allRep.Checks)
	}

	// 5. Unmatched directory selector in combined targets must not cause false integrity failure;
	// unmatched directory selector alone leaves scope empty and rejects changed files.
	comboDirRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "fix",
		Targets:  []string{"edge/nginx.conf", "other/"},
		Rules:    []model.RuleID{policy.RuleHardeningWAF},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("combined unmatched dir RunVerifyStep: %v", err)
	}
	if comboDirRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected edge/nginx.conf,other/ to pass, got %s (%+v)", comboDirRep.Verdict, comboDirRep.Checks)
	}
	onlyOtherDirRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "fix",
		Targets:  []string{"other/"},
		Rules:    []model.RuleID{policy.RuleHardeningWAF},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("only unmatched dir RunVerifyStep: %v", err)
	}
	sawOtherScopeErr := false
	for _, chk := range onlyOtherDirRep.Checks {
		if chk.FailureCode == model.FailureScopeViolation {
			sawOtherScopeErr = true
		}
	}
	if onlyOtherDirRep.Verdict != model.VerifyVerdictFailed || !sawOtherScopeErr {
		t.Fatalf("expected other/ alone to fail with scope_violation, got %s (%+v)", onlyOtherDirRep.Verdict, onlyOtherDirRep.Checks)
	}
}

func TestRunVerifyStepDiscoversSSHParentForChangedDropIn(t *testing.T) {
	t.Parallel()
	dir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, dir, "ssh-dropin", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "update drop-in with invalid directive")

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC

	// Passive mode must emit an unknown sshd-effective-config check for the unchanged parent ssh/sshd_config.
	passiveRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "ssh-dropin",
		Targets:  []string{"ssh/"},
		Rules:    []model.RuleID{policy.RuleSSHKEX},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("passive drop-in RunVerifyStep: %v", err)
	}
	if passiveRep.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required in passive mode for changed SSH drop-in, got %s (%+v)", passiveRep.Verdict, passiveRep.Checks)
	}
	sawParentCheck := false
	for _, chk := range passiveRep.Checks {
		if chk.Name == "sshd-effective-config" && chk.Outcome == model.OutcomeUnknown && strings.Contains(chk.Command, "ssh/sshd_config") {
			sawParentCheck = true
		}
	}
	if !sawParentCheck {
		t.Fatalf("expected sshd-effective-config check for parent ssh/sshd_config, got %+v", passiveRep.Checks)
	}

	// Active mode must execute sshd -T against parent ssh/sshd_config and fail on InvalidDirective.
	activeRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "ssh-dropin",
		Targets:  []string{"ssh/"},
		Rules:    []model.RuleID{policy.RuleSSHKEX},
		NoExec:   false,
	})
	if err != nil {
		t.Fatalf("active drop-in RunVerifyStep: %v", err)
	}
	if activeRep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected active mode to fail on invalid directive in SSH drop-in, got %s (%+v)", activeRep.Verdict, activeRep.Checks)
	}
}

func TestRunVerifyStepRootSSHIncludeUnrelatedOldAndDiscoveryError(t *testing.T) {
	t.Parallel()
	// 1. B6.1: Root sshd_config including ssh/sshd_config.d/*.conf must be discovered when only the nested drop-in changes.
	rootDir := initTestGitRepo(t, map[string]string{
		"sshd_config":               "Include ssh/sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, rootDir, "root-dropin", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid directive in nested include")

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC

	rootPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: rootDir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "root-dropin",
		Targets:  []string{"ssh/"},
		Rules:    []model.RuleID{policy.RuleSSHKEX},
		NoExec:   true,
	})
	if err != nil {
		t.Fatalf("root include passive RunVerifyStep: %v", err)
	}
	if rootPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("expected review_required for root sshd_config include graph, got %s (%+v)", rootPassive.Verdict, rootPassive.Checks)
	}
	sawRootParent := false
	for _, chk := range rootPassive.Checks {
		if chk.Name == "sshd-effective-config" && chk.Outcome == model.OutcomeUnknown && strings.Contains(chk.Command, "sshd_config") && !strings.Contains(chk.Command, "ssh/sshd_config") {
			sawRootParent = true
		}
	}
	if !sawRootParent {
		t.Fatalf("expected passive check targeting root sshd_config, got %+v", rootPassive.Checks)
	}

	rootActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: rootDir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "root-dropin",
		Targets:  []string{"ssh/"},
		Rules:    []model.RuleID{policy.RuleSSHKEX},
		NoExec:   false,
	})
	if err != nil {
		t.Fatalf("root include active RunVerifyStep: %v", err)
	}
	if rootActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("expected active failure for root sshd_config include graph, got %s (%+v)", rootActive.Verdict, rootActive.Checks)
	}

	// 2. Non-blocking: Unrelated ssh/sshd_config.old without an Include pointing to the drop-in must NOT fail remediation.
	oldDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.old":       "InvalidDirective yes\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, oldDir, "valid-dropin", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade drop-in KEX")
	oldRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: oldDir,
		Policy:   pol,
		BaseRef:  "main",
		HeadRef:  "valid-dropin",
		Targets:  []string{"ssh/"},
		Rules:    []model.RuleID{policy.RuleSSHKEX},
		NoExec:   false,
	})
	if err != nil {
		t.Fatalf("unrelated sshd_config.old RunVerifyStep: %v", err)
	}
	if oldRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("expected valid drop-in with unrelated ssh/sshd_config.old to pass, got %s (%+v)", oldRep.Verdict, oldRep.Checks)
	}

	// 3. B7: Unknown or empty rule IDs must be rejected explicitly before verification runs.
	for _, badRule := range []model.RuleID{"LATIS-HARD-01", ""} {
		if _, badErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: rootDir,
			Policy:   pol,
			BaseRef:  "main",
			HeadRef:  "root-dropin",
			Rules:    []model.RuleID{badRule},
			NoExec:   true,
		}); badErr == nil || !strings.Contains(badErr.Error(), "unknown rule ID") {
			t.Fatalf("expected unknown rule ID error for %q, got %v", badRule, badErr)
		}
	}
}

func TestRunVerifyStepSSHParentDiscoveryErrorFailsClosed(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("look up git: %v", err)
	}
	dir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, dir, "ssh-dropin", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid directive")
	treeOut, err := exec.CommandContext(t.Context(), realGit, "-C", dir, "rev-parse", "ssh-dropin^{tree}").Output()
	if err != nil {
		t.Fatalf("rev-parse head tree: %v", err)
	}
	headTreeSHA := strings.TrimSpace(string(treeOut))

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC

	for _, noExec := range []bool{true, false} {
		modeName := "active"
		if noExec {
			modeName = "passive"
		}
		t.Run(modeName, func(t *testing.T) {
			wrapDir := t.TempDir()
			counter := filepath.Join(wrapDir, "count")
			wrapper := "#!/usr/bin/env bash\n" +
				"set -euo pipefail\n" +
				"has_ls=0\n" +
				"has_tree=0\n" +
				"for arg in \"$@\"; do\n" +
				"  if [[ \"$arg\" == \"ls-tree\" ]]; then has_ls=1; fi\n" +
				"  if [[ \"$arg\" == \"" + headTreeSHA + "\" ]]; then has_tree=1; fi\n" +
				"done\n" +
				"if [[ $has_ls -eq 1 && $has_tree -eq 1 ]]; then\n" +
				"  n=0\n" +
				"  if [[ -f " + counter + " ]]; then n=$(cat " + counter + "); fi\n" +
				"  n=$((n + 1))\n" +
				"  echo \"$n\" > " + counter + "\n" +
				"  if [[ $n -ge 2 ]]; then\n" +
				"    echo \"injected ls-tree failure\" >&2\n" +
				"    exit 128\n" +
				"  fi\n" +
				"fi\n" +
				"exec " + realGit + " \"$@\"\n"
			wrapPath := filepath.Join(wrapDir, "git")
			if wErr := testutil.WriteExecutableFile(wrapPath, []byte(wrapper), 0o700); wErr != nil {
				t.Fatal(wErr)
			}
			t.Setenv("PATH", wrapDir+string(os.PathListSeparator)+os.Getenv("PATH"))

			rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
				RepoRoot: dir,
				Policy:   pol,
				BaseRef:  "main",
				HeadRef:  "ssh-dropin",
				Targets:  []string{"ssh/"},
				Rules:    []model.RuleID{policy.RuleSSHKEX},
				NoExec:   noExec,
			})
			if runErr != nil {
				t.Fatalf("RunVerifyStep unexpected error: %v", runErr)
			}
			if rep.Verdict != model.VerifyVerdictFailed {
				t.Fatalf("expected failed verdict on SSH parent discovery error (%s), got %s (%+v)", modeName, rep.Verdict, rep.Checks)
			}
			sawErrCheck := false
			for _, chk := range rep.Checks {
				if chk.Name == "sshd-parent-discovery" && chk.Outcome == model.OutcomeError && !chk.Passed {
					sawErrCheck = true
				}
			}
			if !sawErrCheck {
				t.Fatalf("expected sshd-parent-discovery OutcomeError check, got %+v", rep.Checks)
			}
		})
	}
}

func TestRunVerifyStepBrokenIncludeSymlinkParentBackupsAndPlanRules(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC

	// 1. B6.1 broken include graph: sibling missing.conf must not hide changed invalid drop-in.
	brokenDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\nInclude missing.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, brokenDir, "fix", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid drop-in")
	for _, noExec := range []bool{true, false} {
		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: brokenDir,
			Policy:   pol,
			BaseRef:  "main",
			HeadRef:  "fix",
			Targets:  []string{"ssh/"},
			Rules:    []model.RuleID{policy.RuleSSHKEX},
			NoExec:   noExec,
		})
		if runErr != nil {
			t.Fatalf("broken include (noExec=%v): %v", noExec, runErr)
		}
		want := model.VerifyVerdictFailed
		if noExec {
			want = model.VerifyVerdictReviewRequired
		}
		if rep.Verdict != want {
			t.Fatalf("broken include (noExec=%v) expected %s, got %s (%+v)", noExec, want, rep.Verdict, rep.Checks)
		}
	}

	// 2. B6.1 symlinked SSH parent config: in-tree symlink resolved; escaping symlink fails closed.
	symDir := initTestGitRepo(t, map[string]string{
		"ssh/base.conf":             "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("base.conf", filepath.Join(symDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	for _, args := range [][]string{{"-C", symDir, "add", "ssh/sshd_config"}, {"-C", symDir, "commit", "-m", "add symlinked parent"}} {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Latis Test", "GIT_AUTHOR_EMAIL=test@latis.invalid", "GIT_COMMITTER_NAME=Latis Test", "GIT_COMMITTER_EMAIL=test@latis.invalid")
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	commitFile(t, symDir, "sym-bad", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid drop-in via symlink")
	commitFile(t, symDir, "sym-good", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "valid drop-in via symlink")

	symPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: symDir, Policy: pol, BaseRef: "main", HeadRef: "sym-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || symPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("symlinked parent passive expected review_required, err=%v rep=%+v", err, symPassive)
	}
	symActiveBad, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: symDir, Policy: pol, BaseRef: "main", HeadRef: "sym-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || symActiveBad.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("symlinked parent active bad expected failed, err=%v rep=%+v", err, symActiveBad)
	}
	symActiveGood, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: symDir, Policy: pol, BaseRef: "main", HeadRef: "sym-good",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || symActiveGood.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("symlinked parent active good expected passed, err=%v rep=%+v", err, symActiveGood)
	}

	escDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("/etc/passwd", filepath.Join(escDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	for _, args := range [][]string{{"-C", escDir, "add", "ssh/sshd_config"}, {"-C", escDir, "commit", "-m", "add escaping parent"}} {
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Latis Test", "GIT_AUTHOR_EMAIL=test@latis.invalid", "GIT_COMMITTER_NAME=Latis Test", "GIT_COMMITTER_EMAIL=test@latis.invalid")
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	commitFile(t, escDir, "esc-fix", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "update drop-in")
	escRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: escDir, Policy: pol, BaseRef: "main", HeadRef: "esc-fix",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || escRep.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("escaping parent symlink expected failed verdict, err=%v rep=%+v", err, escRep)
	}

	// 3. N1: Unrelated backup referencing 10.conf.old or "unable to read.conf" must not trigger false failure or OutcomeError.
	bakDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.old":       "Include sshd_config.d/10.conf.old\nInclude \"unable to read.conf\"\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, bakDir, "bak-fix", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade valid drop-in")
	bakRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bakDir, Policy: pol, BaseRef: "main", HeadRef: "bak-fix",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || bakRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("unrelated backup config expected passed, err=%v rep=%+v", err, bakRep)
	}

	// 4. B7 custom plan rules & findings: whitespace-padded rule ID normalized and enforced;
	// unknown/empty rule IDs in steps or findings rejected even when opts.Rules overrides.
	writePlan := func(name string, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), name)
		if wErr := os.WriteFile(p, []byte(body), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		return p
	}
	paddedPlan := writePlan("padded.json", `{"pack":"pqc","steps":[{"id":"custom","files":["ssh/sshd_config.d/10.conf"],"rules":[" LATIS-SSH-001 "]}]}`)
	padPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: brokenDir, Policy: pol, PlanPath: paddedPlan, StepID: "custom", BaseRef: "main", HeadRef: "fix", NoExec: true,
	})
	if err != nil || padPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("padded plan rule passive expected review_required, err=%v rep=%+v", err, padPassive)
	}
	padActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: brokenDir, Policy: pol, PlanPath: paddedPlan, StepID: "custom", BaseRef: "main", HeadRef: "fix", NoExec: false,
	})
	if err != nil || padActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("padded plan rule active expected failed, err=%v rep=%+v", err, padActive)
	}

	for _, tc := range []struct {
		name string
		body string
		over []model.RuleID
	}{
		{"unknown_step_rule", `{"pack":"pqc","steps":[{"id":"custom","files":["ssh/sshd_config.d/10.conf"],"rules":["LATIS-HARD-01"]}]}`, []model.RuleID{policy.RuleSSHKEX}},
		{"empty_step_rule", `{"pack":"pqc","steps":[{"id":"custom","files":["ssh/sshd_config.d/10.conf"],"rules":[""]}]}`, nil},
		{"unknown_finding_rule", `{"pack":"pqc","steps":[{"id":"custom","files":["ssh/sshd_config.d/10.conf"],"findings":[{"file":"ssh/sshd_config.d/10.conf","rule_id":"LATIS-HARD-01"}]}]}`, nil},
	} {
		p := writePlan(tc.name+".json", tc.body)
		if _, pErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: brokenDir, Policy: pol, PlanPath: p, StepID: "custom", BaseRef: "main", HeadRef: "fix", Rules: tc.over, NoExec: true,
		}); pErr == nil || !strings.Contains(pErr.Error(), "unknown rule ID") {
			t.Fatalf("plan %s expected unknown rule ID error, got %v", tc.name, pErr)
		}
	}
}

func TestRunVerifyStepLoop7SSHSymlinksFindingsAndBackups(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitCommit := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}

	// 1. B6.1a: Nested parent symlink ssh/sshd_config -> profiles/base.conf must keep logical sshRoot="ssh".
	nestedDir := initTestGitRepo(t, map[string]string{
		"ssh/profiles/base.conf":             "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf":          "KexAlgorithms curve25519-sha256\n",
		"ssh/profiles/sshd_config.d/10.conf": "KexAlgorithms mlkem768x25519-sha256\n",
	})
	if sErr := os.Symlink("profiles/base.conf", filepath.Join(nestedDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	gitCommit(nestedDir, "add", "ssh/sshd_config")
	gitCommit(nestedDir, "commit", "-m", "add nested symlink parent")
	commitFile(t, nestedDir, "nested-bad", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid logical drop-in")

	nPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: nestedDir, Policy: pol, BaseRef: "main", HeadRef: "nested-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || nPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B6.1a passive expected review_required, err=%v rep=%+v", err, nPassive)
	}
	nActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: nestedDir, Policy: pol, BaseRef: "main", HeadRef: "nested-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || nActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B6.1a active expected failed on invalid ssh/sshd_config.d/10.conf, err=%v rep=%+v", err, nActive)
	}

	// Also confirm valid logical drop-in passes when ssh/profiles/sshd_config.d/10.conf does not exist.
	nestedCleanDir := initTestGitRepo(t, map[string]string{
		"ssh/profiles/base.conf":    "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("profiles/base.conf", filepath.Join(nestedCleanDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	gitCommit(nestedCleanDir, "add", "ssh/sshd_config")
	gitCommit(nestedCleanDir, "commit", "-m", "add nested symlink parent")
	commitFile(t, nestedCleanDir, "nested-good", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "valid logical drop-in")
	nGood, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: nestedCleanDir, Policy: pol, BaseRef: "main", HeadRef: "nested-good",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || nGood.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("B6.1a valid logical drop-in expected passed, err=%v rep=%+v", err, nGood)
	}

	// 2. B6.1b: Modifying symlink destination directly (1-hop and 2-hop) schedules logical parent ssh/sshd_config.
	destDir := initTestGitRepo(t, map[string]string{
		"ssh/base.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("base.conf", filepath.Join(destDir, "ssh", "link1")); sErr != nil {
		t.Fatal(sErr)
	}
	if sErr := os.Symlink("link1", filepath.Join(destDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	gitCommit(destDir, "add", "ssh/link1", "ssh/sshd_config")
	gitCommit(destDir, "commit", "-m", "add two-hop parent symlink")
	commitFile(t, destDir, "dest-bad", "ssh/base.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid destination")

	dPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: destDir, Policy: pol, BaseRef: "main", HeadRef: "dest-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || dPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B6.1b passive expected review_required, err=%v rep=%+v", err, dPassive)
	}
	dActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: destDir, Policy: pol, BaseRef: "main", HeadRef: "dest-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || dActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B6.1b active expected failed, err=%v rep=%+v", err, dActive)
	}

	// 3. B6.1c: Broken symlink missing/../base.conf fails closed; dirlink/../base.conf follows dirlink before "..".
	dangDir := initTestGitRepo(t, map[string]string{
		"ssh/base.conf":             "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("missing/../base.conf", filepath.Join(dangDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	gitCommit(dangDir, "add", "ssh/sshd_config")
	gitCommit(dangDir, "commit", "-m", "add dangling missing/../base.conf parent")
	commitFile(t, dangDir, "dang-fix", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade drop-in")
	for _, noExec := range []bool{true, false} {
		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: dangDir, Policy: pol, BaseRef: "main", HeadRef: "dang-fix",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: noExec,
		})
		if runErr != nil || rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("B6.1c missing/../base.conf (noExec=%v) expected failed, err=%v rep=%+v", noExec, runErr, rep)
		}
		sawDiscErr := false
		for _, chk := range rep.Checks {
			if chk.Name == "sshd-parent-discovery" && chk.Outcome == model.OutcomeError {
				sawDiscErr = true
			}
		}
		if !sawDiscErr {
			t.Fatalf("B6.1c missing/../base.conf expected sshd-parent-discovery OutcomeError, got %+v", rep.Checks)
		}
	}

	dirLinkDir := initTestGitRepo(t, map[string]string{
		"ssh/base.conf":             "Include sshd_config.d/*.conf\n",
		"ssh/sub/base.conf":         "Include sshd_config.d/*.conf\nInvalidDirective yes\n",
		"ssh/sub/nested/keep":       "ok\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("sub/nested", filepath.Join(dirLinkDir, "ssh", "dirlink")); sErr != nil {
		t.Fatal(sErr)
	}
	if sErr := os.Symlink("dirlink/../base.conf", filepath.Join(dirLinkDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	gitCommit(dirLinkDir, "add", "ssh/dirlink", "ssh/sshd_config")
	gitCommit(dirLinkDir, "commit", "-m", "add dirlink/../base.conf parent")
	commitFile(t, dirLinkDir, "dl-fix", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade drop-in")
	dlActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dirLinkDir, Policy: pol, BaseRef: "main", HeadRef: "dl-fix",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || dlActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B6.1c dirlink/../base.conf expected active failed on ssh/sub/base.conf, err=%v rep=%+v", err, dlActive)
	}
	sawInvalidDirective := false
	for _, chk := range dlActive.Checks {
		if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
			sawInvalidDirective = true
		}
	}
	if !sawInvalidDirective {
		t.Fatalf("B6.1c dirlink/../base.conf expected InvalidDirective/Bad configuration option failure, got %+v", dlActive.Checks)
	}

	// 4. B7a: Findings-only custom SSH plan schedules parent verification in both modes.
	findDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, findDir, "find-bad", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid drop-in")
	findPlan := filepath.Join(t.TempDir(), "finding.json")
	if wErr := os.WriteFile(findPlan, []byte(`{"pack":"pqc","steps":[{"id":"custom","files":["ssh/sshd_config.d/10.conf"],"findings":[{"file":"ssh/sshd_config.d/10.conf","rule_id":"LATIS-SSH-001"}]}]}`), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	fPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: findDir, Policy: pol, PlanPath: findPlan, StepID: "custom", BaseRef: "main", HeadRef: "find-bad", NoExec: true,
	})
	if err != nil || fPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B7a passive expected review_required, err=%v rep=%+v", err, fPassive)
	}
	fActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: findDir, Policy: pol, PlanPath: findPlan, StepID: "custom", BaseRef: "main", HeadRef: "find-bad", NoExec: false,
	})
	if err != nil || fActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B7a active expected failed, err=%v rep=%+v", err, fActive)
	}

	// 5. N1a: Unrelated ssh/sshd_config.old with unmatched glob or self-cycle must not fail valid drop-in remediation.
	n1aDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":           "Include sshd_config.d/*.conf\n",
		"ssh/sshd_config.old":       "Include archive/*.conf\nInclude sshd_config.old\n",
		"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, n1aDir, "n1a-fix", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "valid drop-in")
	n1aRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: n1aDir, Policy: pol, BaseRef: "main", HeadRef: "n1a-fix",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || n1aRep.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("N1a expected passed with unrelated malformed backup, err=%v rep=%+v", err, n1aRep)
	}
}

func TestRunVerifyStepLoop8SymlinkGlobsBudgetAndRootBroken(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(t *testing.T, dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	hasInvalidDirectiveErr := func(checks []migrate.CheckResult) bool {
		for _, chk := range checks {
			if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
				return true
			}
		}
		return false
	}

	// 1. B7.1: Include active/*.conf with ssh/active -> profiles symlinked directory.
	t.Run("b7_1_symlink_dir_glob", func(t *testing.T) {
		t.Parallel()
		globDir := initTestGitRepo(t, map[string]string{
			"ssh/sshd_config":      "Include active/*.conf\n",
			"ssh/profiles/10.conf": "KexAlgorithms curve25519-sha256\n",
		})
		if sErr := os.Symlink("profiles", filepath.Join(globDir, "ssh", "active")); sErr != nil {
			t.Fatal(sErr)
		}
		gitRun(t, globDir, "add", "ssh/active")
		gitRun(t, globDir, "commit", "-m", "add symlinked active directory")
		commitFile(t, globDir, "glob-bad", "ssh/profiles/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid symlink-glob drop-in")
		commitFile(t, globDir, "glob-good", "ssh/profiles/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "valid symlink-glob drop-in")

		gPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: globDir, Policy: pol, BaseRef: "main", HeadRef: "glob-bad",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
		})
		if err != nil || gPassive.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("B7.1 passive expected review_required, err=%v rep=%+v", err, gPassive)
		}
		gActiveBad, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: globDir, Policy: pol, BaseRef: "main", HeadRef: "glob-bad",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
		})
		if err != nil || gActiveBad.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(gActiveBad.Checks) {
			t.Fatalf("B7.1 active bad expected InvalidDirective failure, err=%v rep=%+v", err, gActiveBad)
		}
		gActiveGood, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: globDir, Policy: pol, BaseRef: "main", HeadRef: "glob-good",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
		})
		if err != nil || gActiveGood.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("B7.1 active good expected passed, err=%v rep=%+v", err, gActiveGood)
		}
	})

	// 2. B7.2: Root sshd_config exhausting 256-visit budget must still schedule root parent for nested ssh/ target.
	t.Run("b7_2_visit_budget_root_parent", func(t *testing.T) {
		t.Parallel()
		var budgetCfg strings.Builder
		for range 256 {
			budgetCfg.WriteString("Include same.conf\n")
		}
		budgetCfg.WriteString("Include ssh/sshd_config.d/*.conf\n")
		budgetDir := initTestGitRepo(t, map[string]string{
			"sshd_config":               budgetCfg.String(),
			"same.conf":                 "# harmless\n",
			"ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n",
		})
		commitFile(t, budgetDir, "budget-bad", "ssh/sshd_config.d/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid nested drop-in")
		bPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: budgetDir, Policy: pol, BaseRef: "main", HeadRef: "budget-bad",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
		})
		if err != nil || bPassive.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("B7.2 passive expected review_required, err=%v rep=%+v", err, bPassive)
		}
		bActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: budgetDir, Policy: pol, BaseRef: "main", HeadRef: "budget-bad",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
		})
		if err != nil || bActive.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("B7.2 active expected failed, err=%v rep=%+v", err, bActive)
		}
	})

	// 3. B7.3: Include dirlink/../base.conf must follow dirlink before applying "..".
	t.Run("b7_3_dirlink_dotdot", func(t *testing.T) {
		t.Parallel()
		incDir := initTestGitRepo(t, map[string]string{
			"ssh/sshd_config":     "Include dirlink/../base.conf\n",
			"ssh/base.conf":       "KexAlgorithms mlkem768x25519-sha256\n",
			"ssh/sub/base.conf":   "KexAlgorithms curve25519-sha256\n",
			"ssh/sub/nested/keep": "ok\n",
		})
		if sErr := os.Symlink("sub/nested", filepath.Join(incDir, "ssh", "dirlink")); sErr != nil {
			t.Fatal(sErr)
		}
		gitRun(t, incDir, "add", "ssh/dirlink")
		gitRun(t, incDir, "commit", "-m", "add dirlink symlink")
		commitFile(t, incDir, "inc-bad", "ssh/sub/base.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid real include target")

		iPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: incDir, Policy: pol, BaseRef: "main", HeadRef: "inc-bad",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
		})
		if err != nil || iPassive.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("B7.3 passive expected review_required, err=%v rep=%+v", err, iPassive)
		}
		iActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: incDir, Policy: pol, BaseRef: "main", HeadRef: "inc-bad",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
		})
		if err != nil || iActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(iActive.Checks) {
			t.Fatalf("B7.3 active expected InvalidDirective failure, err=%v rep=%+v", err, iActive)
		}
	})

	// 4. B7.4: Broken root symlink (missing/../ssh/base.conf) and 17-hop root symlink chain must fail closed.
	t.Run("b7_4_dangling_root_symlink", func(t *testing.T) {
		t.Parallel()
		brokenRootDir := initTestGitRepo(t, map[string]string{
			"ssh/base.conf": "KexAlgorithms curve25519-sha256\n",
		})
		if sErr := os.Symlink("missing/../ssh/base.conf", filepath.Join(brokenRootDir, "sshd_config")); sErr != nil {
			t.Fatal(sErr)
		}
		gitRun(t, brokenRootDir, "add", "sshd_config")
		gitRun(t, brokenRootDir, "commit", "-m", "add dangling root sshd_config symlink")
		commitFile(t, brokenRootDir, "root-fix", "ssh/base.conf", "KexAlgorithms mlkem768x25519-sha256\n", "update nested base.conf")
		for _, noExec := range []bool{true, false} {
			rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
				RepoRoot: brokenRootDir, Policy: pol, BaseRef: "main", HeadRef: "root-fix",
				Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: noExec,
			})
			if runErr != nil || rep.Verdict != model.VerifyVerdictFailed {
				t.Fatalf("B7.4 dangling root symlink (noExec=%v) expected failed, err=%v rep=%+v", noExec, runErr, rep)
			}
			sawDiscErr := false
			for _, chk := range rep.Checks {
				if chk.Name == "sshd-parent-discovery" && chk.Outcome == model.OutcomeError {
					sawDiscErr = true
				}
			}
			if !sawDiscErr {
				t.Fatalf("B7.4 dangling root symlink expected sshd-parent-discovery OutcomeError, got %+v", rep.Checks)
			}
		}
	})

	// N8.1: Exact 16-hop root symlink chain (15 intermediate links + sshd_config) must pass active mode.
	t.Run("n8_1_16_hop_root_symlink_passes", func(t *testing.T) {
		t.Parallel()
		hop16Dir := initTestGitRepo(t, map[string]string{
			"ssh/base.conf": "KexAlgorithms curve25519-sha256\n",
		})
		prevTarget16 := "ssh/base.conf"
		for i := 15; i >= 1; i-- {
			name := "l" + string(rune('a'+(i-1)))
			if sErr := os.Symlink(prevTarget16, filepath.Join(hop16Dir, name)); sErr != nil {
				t.Fatal(sErr)
			}
			prevTarget16 = name
		}
		if sErr := os.Symlink(prevTarget16, filepath.Join(hop16Dir, "sshd_config")); sErr != nil {
			t.Fatal(sErr)
		}
		gitRun(t, hop16Dir, "add", ".")
		gitRun(t, hop16Dir, "commit", "-m", "add 16-hop root sshd_config symlink")
		commitFile(t, hop16Dir, "hop16-fix", "ssh/base.conf", "KexAlgorithms mlkem768x25519-sha256\n", "update nested base.conf")
		h16Rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: hop16Dir, Policy: pol, BaseRef: "main", HeadRef: "hop16-fix",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
		})
		if err != nil || h16Rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("N8.1 16-hop root symlink expected passed, err=%v rep=%+v", err, h16Rep)
		}
		sawH16SSHD := false
		for _, chk := range h16Rep.Checks {
			if chk.Name == "latis-verify-sshd" && chk.Passed && strings.Contains(chk.Output, "kex=mlkem768x25519-sha256") {
				sawH16SSHD = true
			}
		}
		if !sawH16SSHD {
			t.Fatalf("N9.2 16-hop root symlink expected passing latis-verify-sshd with kex=mlkem768x25519-sha256, got %+v", h16Rep.Checks)
		}
	})

	// N8.1: Exact 17-hop root symlink chain (16 intermediate links + sshd_config) must fail both modes with sshd-parent-discovery OutcomeError.
	t.Run("n8_1_17_hop_root_symlink_fails", func(t *testing.T) {
		t.Parallel()
		hop17Dir := initTestGitRepo(t, map[string]string{
			"ssh/base.conf": "KexAlgorithms curve25519-sha256\n",
		})
		prevTarget17 := "ssh/base.conf"
		for i := 16; i >= 1; i-- {
			name := "l" + string(rune('a'+(i-1)))
			if sErr := os.Symlink(prevTarget17, filepath.Join(hop17Dir, name)); sErr != nil {
				t.Fatal(sErr)
			}
			prevTarget17 = name
		}
		if sErr := os.Symlink(prevTarget17, filepath.Join(hop17Dir, "sshd_config")); sErr != nil {
			t.Fatal(sErr)
		}
		gitRun(t, hop17Dir, "add", ".")
		gitRun(t, hop17Dir, "commit", "-m", "add 17-hop root sshd_config symlink")
		commitFile(t, hop17Dir, "hop17-fix", "ssh/base.conf", "KexAlgorithms mlkem768x25519-sha256\n", "update nested base.conf")
		for _, noExec := range []bool{true, false} {
			rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
				RepoRoot: hop17Dir, Policy: pol, BaseRef: "main", HeadRef: "hop17-fix",
				Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: noExec,
			})
			if runErr != nil || rep.Verdict != model.VerifyVerdictFailed {
				t.Fatalf("N8.1 17-hop root symlink (noExec=%v) expected failed, err=%v rep=%+v", noExec, runErr, rep)
			}
			sawDiscErr := false
			for _, chk := range rep.Checks {
				if chk.Name == "sshd-parent-discovery" && chk.Outcome == model.OutcomeError {
					sawDiscErr = true
				}
			}
			if !sawDiscErr {
				t.Fatalf("N8.1 17-hop root symlink (noExec=%v) expected sshd-parent-discovery OutcomeError, got %+v", noExec, rep.Checks)
			}
		}
	})
}

func TestRunVerifyStepLoop9GlobSymlinkSemantics(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	hasInvalidDirectiveErr := func(checks []migrate.CheckResult) bool {
		for _, chk := range checks {
			if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
				return true
			}
		}
		return false
	}

	// B8.1a: Dangling leaf symlink matched by glob must fail closed instead of disappearing.
	danglingLeafDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include */10.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if mkErr := os.MkdirAll(filepath.Join(danglingLeafDir, "ssh", "other"), 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if sErr := os.Symlink("missing", filepath.Join(danglingLeafDir, "ssh", "other", "10.conf")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(danglingLeafDir, "add", "ssh/other/10.conf")
	gitRun(danglingLeafDir, "commit", "-m", "add dangling leaf symlink")
	commitFile(t, danglingLeafDir, "leaf-fix", "ssh/profiles/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade profiles/10.conf")
	lPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: danglingLeafDir, Policy: pol, BaseRef: "main", HeadRef: "leaf-fix",
		Targets: []string{"ssh/profiles/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || lPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B8.1a passive expected review_required, err=%v rep=%+v", err, lPassive)
	}
	lActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: danglingLeafDir, Policy: pol, BaseRef: "main", HeadRef: "leaf-fix",
		Targets: []string{"ssh/profiles/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || lActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B8.1a active expected failed, err=%v rep=%+v", err, lActive)
	}

	// B8.1b: Dangling directory alias (missing/../profiles) must fail closed.
	danglingDirDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include active/*.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("missing/../profiles", filepath.Join(danglingDirDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(danglingDirDir, "add", "ssh/active")
	gitRun(danglingDirDir, "commit", "-m", "add dangling dir alias")
	commitFile(t, danglingDirDir, "dir-fix", "ssh/profiles/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade profiles/10.conf")
	dPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: danglingDirDir, Policy: pol, BaseRef: "main", HeadRef: "dir-fix",
		Targets: []string{"ssh/profiles/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || dPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B8.1b passive expected review_required, err=%v rep=%+v", err, dPassive)
	}
	dActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: danglingDirDir, Policy: pol, BaseRef: "main", HeadRef: "dir-fix",
		Targets: []string{"ssh/profiles/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || dActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B8.1b active expected failed, err=%v rep=%+v", err, dActive)
	}

	// B8.2: Literal glob metacharacters in directory symlink target must not be expanded as globs.
	metaDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":         "Include active/*.conf\n",
		"ssh/profiles[1]/10.conf": "KexAlgorithms curve25519-sha256\n",
		"ssh/profiles1/10.conf":   "KexAlgorithms mlkem768x25519-sha256\n",
	})
	if sErr := os.Symlink("profiles[1]", filepath.Join(metaDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(metaDir, "add", "ssh/active")
	gitRun(metaDir, "commit", "-m", "add symlink targeting profiles[1]")
	commitFile(t, metaDir, "meta-bad", "ssh/profiles[1]/10.conf", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "invalid directive in profiles[1]")
	mPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: metaDir, Policy: pol, BaseRef: "main", HeadRef: "meta-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || mPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B8.2 passive expected review_required, err=%v rep=%+v", err, mPassive)
	}
	mActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: metaDir, Policy: pol, BaseRef: "main", HeadRef: "meta-bad",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || mActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(mActive.Checks) {
		t.Fatalf("B8.2 active expected InvalidDirective failure, err=%v rep=%+v", err, mActive)
	}

	// B8.3a: Logical glob Include order must win over canonical target sort order (z.conf via live1 before a.conf via live2).
	orderDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config": "Include */10.conf\n",
		"ssh/z.conf":      "KexAlgorithms curve25519-sha256\n",
		"ssh/a.conf":      "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
	})
	for _, pair := range [][2]string{{"live1", "../z.conf"}, {"live2", "../a.conf"}} {
		if mkErr := os.MkdirAll(filepath.Join(orderDir, "ssh", pair[0]), 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if sErr := os.Symlink(pair[1], filepath.Join(orderDir, "ssh", pair[0], "10.conf")); sErr != nil {
			t.Fatal(sErr)
		}
	}
	gitRun(orderDir, "add", ".")
	gitRun(orderDir, "commit", "-m", "add ordered glob symlinks")
	commitFile(t, orderDir, "order-fix", "ssh/z.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade z.conf")
	oPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: orderDir, Policy: pol, BaseRef: "main", HeadRef: "order-fix",
		Targets: []string{"ssh/z.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || oPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B8.3a passive expected review_required, err=%v rep=%+v", err, oPassive)
	}
	oActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: orderDir, Policy: pol, BaseRef: "main", HeadRef: "order-fix",
		Targets: []string{"ssh/z.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || oActive.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("B8.3a active expected passed (z.conf wins before a.conf), err=%v rep=%+v", err, oActive)
	}
	sawKEX := false
	for _, chk := range oActive.Checks {
		if chk.Name == "latis-verify-sshd" && strings.Contains(chk.Output, "kex=mlkem768x25519-sha256") && !strings.Contains(chk.Output, "curve25519") {
			sawKEX = true
		}
	}
	if !sawKEX {
		t.Fatalf("B8.3a active expected effective kex=mlkem768x25519-sha256, got %+v", oActive.Checks)
	}

	// B8.4: Cumulative symlink hop budget spans directory + leaf links (1 dir link + 16 file links = 17 hops).
	cumDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config": "Include active/*.conf\n",
		"ssh/base.conf":   "KexAlgorithms curve25519-sha256\n",
	})
	if mkErr := os.MkdirAll(filepath.Join(cumDir, "ssh", "profiles"), 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if sErr := os.Symlink("profiles", filepath.Join(cumDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	prevCum := "../base.conf"
	for i := 15; i >= 1; i-- {
		name := fmt.Sprintf("link%d", i)
		if sErr := os.Symlink(prevCum, filepath.Join(cumDir, "ssh", "profiles", name)); sErr != nil {
			t.Fatal(sErr)
		}
		prevCum = name
	}
	if sErr := os.Symlink(prevCum, filepath.Join(cumDir, "ssh", "profiles", "10.conf")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(cumDir, "add", ".")
	gitRun(cumDir, "commit", "-m", "add 17-hop dir+leaf symlink chain")
	commitFile(t, cumDir, "cum-fix", "ssh/base.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade base.conf")
	cPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: cumDir, Policy: pol, BaseRef: "main", HeadRef: "cum-fix",
		Targets: []string{"ssh/base.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || cPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B8.4 passive expected review_required, err=%v rep=%+v", err, cPassive)
	}
	cActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: cumDir, Policy: pol, BaseRef: "main", HeadRef: "cum-fix",
		Targets: []string{"ssh/base.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || cActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B8.4 active expected failed, err=%v rep=%+v", err, cActive)
	}
	sawDepthErr := false
	for _, chk := range cActive.Checks {
		if strings.Contains(strings.ToLower(chk.Error), "symlink loop or depth exceeded") {
			sawDepthErr = true
		}
	}
	if !sawDepthErr {
		t.Fatalf("B8.4 active expected symlink depth exceeded error, got %+v", cActive.Checks)
	}
}

func TestRunVerifyStepLoop10SymlinkDiscoveryOrderAndBackups(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	hasInvalidDirectiveErr := func(checks []migrate.CheckResult) bool {
		for _, chk := range checks {
			if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
				return true
			}
		}
		return false
	}

	// B9.1a: Adding only a physical leaf symlink traversed via a directory alias must trigger SSH verification.
	leafAliasDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":   "Include active/*.conf\n",
		"ssh/profiles/keep": "# keep\n",
		"ssh/base.conf":     "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	if sErr := os.Symlink("profiles", filepath.Join(leafAliasDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(leafAliasDir, "add", "ssh/active")
	gitRun(leafAliasDir, "commit", "-m", "add active symlink")
	gitRun(leafAliasDir, "checkout", "-b", "add-leaf")
	if sErr := os.Symlink("../base.conf", filepath.Join(leafAliasDir, "ssh", "profiles", "10.conf")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(leafAliasDir, "add", "ssh/profiles/10.conf")
	gitRun(leafAliasDir, "commit", "-m", "add physical leaf symlink")
	laPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: leafAliasDir, Policy: pol, BaseRef: "main", HeadRef: "add-leaf",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || laPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B9.1a passive expected review_required, err=%v rep=%+v", err, laPassive)
	}
	laActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: leafAliasDir, Policy: pol, BaseRef: "main", HeadRef: "add-leaf",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || laActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(laActive.Checks) {
		t.Fatalf("B9.1a active expected InvalidDirective failure, err=%v rep=%+v", err, laActive)
	}

	// B9.1b: Adding only the directory alias itself must also trigger SSH verification.
	dirAliasDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include active/*.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	gitRun(dirAliasDir, "checkout", "-b", "add-alias")
	if sErr := os.Symlink("profiles", filepath.Join(dirAliasDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(dirAliasDir, "add", "ssh/active")
	gitRun(dirAliasDir, "commit", "-m", "add directory alias symlink")
	daPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dirAliasDir, Policy: pol, BaseRef: "main", HeadRef: "add-alias",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || daPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B9.1b passive expected review_required, err=%v rep=%+v", err, daPassive)
	}
	daActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dirAliasDir, Policy: pol, BaseRef: "main", HeadRef: "add-alias",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || daActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(daActive.Checks) {
		t.Fatalf("B9.1b active expected InvalidDirective failure, err=%v rep=%+v", err, daActive)
	}

	// B9.2: Full logical path sort in C byte order places ssh/a-/10.conf before ssh/a/10.conf.
	sortDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config": "Include */10.conf\n",
		"ssh/a/10.conf":   "KexAlgorithms curve25519-sha256\n",
		"ssh/a-/10.conf":  "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
	})
	commitFile(t, sortDir, "sort-fix", "ssh/a/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade a/10.conf")
	sortActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: sortDir, Policy: pol, BaseRef: "main", HeadRef: "sort-fix",
		Targets: []string{"ssh/a/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil {
		t.Fatalf("B9.2 active err: %v", err)
	}
	sawSortKEX := false
	for _, chk := range sortActive.Checks {
		if chk.Name == "latis-verify-sshd" && strings.Contains(chk.Output, "kex=mlkem768x25519-sha256,curve25519-sha256") {
			sawSortKEX = true
		}
	}
	if !sawSortKEX {
		t.Fatalf("B9.2 expected effective kex=mlkem768x25519-sha256,curve25519-sha256, got %+v", sortActive.Checks)
	}

	// B9.3: Valid file symlinks encountered by wildcard directory traversal must be skipped, not rejected.
	fileLinkDir := initTestGitRepo(t, map[string]string{
		"ssh/config":           "Include */10.conf\n",
		"ssh/notes":            "# harmless\n",
		"ssh/profiles/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	if sErr := os.Symlink("config", filepath.Join(fileLinkDir, "ssh", "sshd_config")); sErr != nil {
		t.Fatal(sErr)
	}
	if sErr := os.Symlink("notes", filepath.Join(fileLinkDir, "ssh", "current")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(fileLinkDir, "add", "ssh/sshd_config", "ssh/current")
	gitRun(fileLinkDir, "commit", "-m", "add valid file symlinks")
	commitFile(t, fileLinkDir, "fl-fix", "ssh/profiles/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade profiles/10.conf")
	flActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: fileLinkDir, Policy: pol, BaseRef: "main", HeadRef: "fl-fix",
		Targets: []string{"ssh/profiles/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || flActive.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("B9.3 expected passed, err=%v rep=%+v", err, flActive)
	}
	sawFLSSHD := false
	for _, chk := range flActive.Checks {
		if chk.Name == "latis-verify-sshd" && chk.Passed {
			sawFLSSHD = true
		}
	}
	if !sawFLSSHD {
		t.Fatalf("B9.3 expected passing latis-verify-sshd check, got %+v", flActive.Checks)
	}

	// B9.4: Unrelated backup referencing missing literal directory must not trigger verification.
	backupDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include profiles/*.conf\n",
		"ssh/sshd_config.old":  "Include archive/10.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms curve25519-sha256\n",
	})
	commitFile(t, backupDir, "bk-fix", "ssh/profiles/10.conf", "KexAlgorithms mlkem768x25519-sha256\n", "upgrade profiles/10.conf")
	bkActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: backupDir, Policy: pol, BaseRef: "main", HeadRef: "bk-fix",
		Targets: []string{"ssh/profiles/10.conf"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || bkActive.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("B9.4 expected passed without scheduling sshd_config.old, err=%v rep=%+v", err, bkActive)
	}
	for _, chk := range bkActive.Checks {
		if strings.Contains(chk.Command, "sshd_config.old") {
			t.Fatalf("B9.4 unexpected sshd_config.old verification: %+v", chk)
		}
	}
}

func TestRunVerifyStepLoop11LiteralFileAliasBracketRootAndDirActivation(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	hasInvalidDirectiveErr := func(checks []migrate.CheckResult) bool {
		for _, chk := range checks {
			if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
				return true
			}
		}
		return false
	}

	// B10.1: Adding only a literal directory symlink pointing to a regular file must trigger SSH verification.
	litFileDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config": "Include active/*.conf\n",
		"ssh/notes":       "# regular file\n",
	})
	gitRun(litFileDir, "checkout", "-b", "add-active-notes")
	if sErr := os.Symlink("notes", filepath.Join(litFileDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(litFileDir, "add", "ssh/active")
	gitRun(litFileDir, "commit", "-m", "add active symlink pointing to regular file")
	lfPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: litFileDir, Policy: pol, BaseRef: "main", HeadRef: "add-active-notes",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || lfPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B10.1 passive expected review_required, err=%v rep=%+v", err, lfPassive)
	}
	lfActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: litFileDir, Policy: pol, BaseRef: "main", HeadRef: "add-active-notes",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || lfActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B10.1 active expected failed, err=%v rep=%+v", err, lfActive)
	}

	// B10.2: Glob metacharacters in sshRoot (ssh[1]/) must stay literal during parent discovery.
	bracketRootDir := initTestGitRepo(t, map[string]string{
		"ssh[1]/sshd_config":      "Include active/*.conf\n",
		"ssh[1]/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	gitRun(bracketRootDir, "checkout", "-b", "add-bracket-active")
	if sErr := os.Symlink("profiles", filepath.Join(bracketRootDir, "ssh[1]", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(bracketRootDir, "add", "ssh[1]/active")
	gitRun(bracketRootDir, "commit", "-m", "add active symlink under ssh[1]")
	brPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bracketRootDir, Policy: pol, BaseRef: "main", HeadRef: "add-bracket-active",
		Targets: []string{"ssh[1]/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || brPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B10.2 passive expected review_required, err=%v rep=%+v", err, brPassive)
	}
	brActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bracketRootDir, Policy: pol, BaseRef: "main", HeadRef: "add-bracket-active",
		Targets: []string{"ssh[1]/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || brActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(brActive.Checks) {
		t.Fatalf("B10.2 active expected InvalidDirective failure, err=%v rep=%+v", err, brActive)
	}

	// B10.3: Creating an intermediate directory (ssh/archive/keep) activates Include archive/../profiles/10.conf,
	// while unrelated backup ssh/sshd_config.old (Include archive/10.conf) remains excluded.
	dirActDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include archive/../profiles/10.conf\n",
		"ssh/sshd_config.old":  "Include archive/10.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	commitFile(t, dirActDir, "add-archive", "ssh/archive/keep", "# activate archive dir\n", "create ssh/archive directory")
	daPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dirActDir, Policy: pol, BaseRef: "main", HeadRef: "add-archive",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || daPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B10.3 passive expected review_required, err=%v rep=%+v", err, daPassive)
	}
	for _, chk := range daPassive.Checks {
		if strings.Contains(chk.Command, "sshd_config.old") {
			t.Fatalf("B10.3 passive unexpected sshd_config.old verification: %+v", chk)
		}
	}
	daActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dirActDir, Policy: pol, BaseRef: "main", HeadRef: "add-archive",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || daActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(daActive.Checks) {
		t.Fatalf("B10.3 active expected InvalidDirective failure, err=%v rep=%+v", err, daActive)
	}
	for _, chk := range daActive.Checks {
		if strings.Contains(chk.Command, "sshd_config.old") {
			t.Fatalf("B10.3 active unexpected sshd_config.old verification: %+v", chk)
		}
	}
}

func TestRunVerifyStepLoop12WhitespaceWildcardBackupsAndDirDeletion(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	hasInvalidDirectiveErr := func(checks []migrate.CheckResult) bool {
		for _, chk := range checks {
			if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
				return true
			}
		}
		return false
	}

	// B11.1a: Wildcard directory alias ending in trailing whitespace must be discovered.
	wsWildDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include act*/*.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	gitRun(wsWildDir, "checkout", "-b", "add-ws-wild")
	if sErr := os.Symlink("profiles", filepath.Join(wsWildDir, "ssh", "active ")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(wsWildDir, "add", "ssh/active ")
	gitRun(wsWildDir, "commit", "-m", "add trailing-space directory alias")
	wwPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: wsWildDir, Policy: pol, BaseRef: "main", HeadRef: "add-ws-wild",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || wwPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B11.1a passive expected review_required, err=%v rep=%+v", err, wwPassive)
	}
	wwActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: wsWildDir, Policy: pol, BaseRef: "main", HeadRef: "add-ws-wild",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || wwActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(wwActive.Checks) {
		t.Fatalf("B11.1a active expected InvalidDirective failure, err=%v rep=%+v", err, wwActive)
	}

	// B11.1b: Quoted literal directory symlink ending in trailing whitespace pointing to a regular file must be discovered.
	wsLitDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config": "Include \"active /*.conf\"\n",
		"ssh/notes":       "# regular file\n",
	})
	gitRun(wsLitDir, "checkout", "-b", "add-ws-lit")
	if sErr := os.Symlink("notes", filepath.Join(wsLitDir, "ssh", "active ")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(wsLitDir, "add", "ssh/active ")
	gitRun(wsLitDir, "commit", "-m", "add trailing-space file symlink")
	wlPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: wsLitDir, Policy: pol, BaseRef: "main", HeadRef: "add-ws-lit",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || wlPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B11.1b passive expected review_required, err=%v rep=%+v", err, wlPassive)
	}
	wlActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: wsLitDir, Policy: pol, BaseRef: "main", HeadRef: "add-ws-lit",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || wlActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B11.1b active expected failed, err=%v rep=%+v", err, wlActive)
	}

	// B11.2: Creating an unrelated sibling directory (ssh/archive/keep) must not trigger backup ssh/sshd_config.old.
	bkWildDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "KexAlgorithms mlkem768x25519-sha256\n",
		"ssh/sshd_config.old":  "Include */10.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	commitFile(t, bkWildDir, "add-unrelated-archive", "ssh/archive/keep", "# unrelated\n", "create unrelated archive directory")
	bwPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bkWildDir, Policy: pol, BaseRef: "main", HeadRef: "add-unrelated-archive",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || bwPassive.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("B11.2 passive expected passed without scheduling sshd_config.old, err=%v rep=%+v", err, bwPassive)
	}
	bwActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bkWildDir, Policy: pol, BaseRef: "main", HeadRef: "add-unrelated-archive",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || bwActive.Verdict != model.VerifyVerdictPassed {
		t.Fatalf("B11.2 active expected passed without scheduling sshd_config.old, err=%v rep=%+v", err, bwActive)
	}
	for _, chk := range append(bwPassive.Checks, bwActive.Checks...) {
		if strings.Contains(chk.Command, "sshd_config.old") {
			t.Fatalf("B11.2 unexpected sshd_config.old verification: %+v", chk)
		}
	}

	// N11.2: Deleting ssh/archive/keep must still schedule ssh/sshd_config for wildcard arch*/../profiles/10.conf.
	delWildDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include arch*/../profiles/10.conf\n",
		"ssh/archive/keep":     "# exists in base\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\n",
	})
	gitRun(delWildDir, "checkout", "-b", "del-archive")
	gitRun(delWildDir, "rm", "ssh/archive/keep")
	if wErr := os.WriteFile(filepath.Join(delWildDir, "ssh", "unrelated.txt"), []byte("ok\n"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	gitRun(delWildDir, "add", "ssh/unrelated.txt")
	gitRun(delWildDir, "commit", "-m", "delete archive/keep and add unrelated file")
	dwPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: delWildDir, Policy: pol, BaseRef: "main", HeadRef: "del-archive",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil {
		t.Fatalf("N11.2 passive err: %v", err)
	}
	sawDWPassive := false
	for _, chk := range dwPassive.Checks {
		if chk.Name == "sshd-effective-config" && strings.Contains(chk.Command, "ssh/sshd_config") {
			sawDWPassive = true
		}
	}
	if !sawDWPassive {
		t.Fatalf("N11.2 passive expected sshd-effective-config for ssh/sshd_config, got %+v", dwPassive.Checks)
	}
	dwActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: delWildDir, Policy: pol, BaseRef: "main", HeadRef: "del-archive",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil {
		t.Fatalf("N11.2 active err: %v", err)
	}
	sawDWActive := false
	for _, chk := range dwActive.Checks {
		if chk.Name == "latis-verify-sshd" && strings.Contains(chk.Command, "ssh/sshd_config") && !chk.Passed {
			sawDWActive = true
		}
	}
	if !sawDWActive {
		t.Fatalf("N11.2 active expected failing latis-verify-sshd for ssh/sshd_config, got %+v", dwActive.Checks)
	}
}

func TestRunVerifyStepLoop13BackslashPathsDeletionOnlyAndAliasRetarget(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}

	// B12.1a: Direct target with a literal backslash in its filename must keep SSH eligibility.
	bsDirectDir := initTestGitRepo(t, map[string]string{
		"ssh/notes": "# baseline\n",
	})
	commitFile(t, bsDirectDir, "add-bs-target", "ssh/sshd_config\\alt", "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n", "add backslash sshd_config")
	bdPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bsDirectDir, Policy: pol, BaseRef: "main", HeadRef: "add-bs-target",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || bdPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B12.1a passive expected review_required, err=%v rep=%+v", err, bdPassive)
	}
	sawBDPassive := false
	for _, chk := range bdPassive.Checks {
		if chk.Name == "sshd-effective-config" && strings.Contains(chk.Command, "ssh/sshd_config\\alt") {
			sawBDPassive = true
		}
	}
	if !sawBDPassive {
		t.Fatalf("B12.1a passive expected sshd-effective-config for ssh/sshd_config\\alt, got %+v", bdPassive.Checks)
	}
	bdActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: bsDirectDir, Policy: pol, BaseRef: "main", HeadRef: "add-bs-target",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || bdActive.Verdict != model.VerifyVerdictFailed {
		t.Fatalf("B12.1a active expected failed, err=%v rep=%+v", err, bdActive)
	}
	sawBDActive := false
	for _, chk := range bdActive.Checks {
		if chk.Name == "latis-verify-sshd" && strings.Contains(chk.Command, "ssh/sshd_config\\alt") && !chk.Passed {
			sawBDActive = true
		}
	}
	if !sawBDActive {
		t.Fatalf("B12.1a active expected failing latis-verify-sshd for ssh/sshd_config\\alt, got %+v", bdActive.Checks)
	}

	// B12.1b: Unchanged parent with a literal backslash under a relevant target directory fails discovery closed.
	bsParentDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config\\alt": "Include active/*.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
	})
	gitRun(bsParentDir, "checkout", "-b", "add-bs-alias")
	if sErr := os.Symlink("profiles", filepath.Join(bsParentDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(bsParentDir, "add", "ssh/active")
	gitRun(bsParentDir, "commit", "-m", "add active symlink")
	for _, noExec := range []bool{true, false} {
		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: bsParentDir, Policy: pol, BaseRef: "main", HeadRef: "add-bs-alias",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: noExec,
		})
		if runErr != nil || rep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("B12.1b (noExec=%v) expected failed, err=%v rep=%+v", noExec, runErr, rep)
		}
		sawDiscErr := false
		for _, chk := range rep.Checks {
			if chk.Name == "sshd-parent-discovery" && chk.Outcome == model.OutcomeError {
				sawDiscErr = true
			}
		}
		if !sawDiscErr {
			t.Fatalf("B12.1b (noExec=%v) expected sshd-parent-discovery OutcomeError, got %+v", noExec, rep.Checks)
		}
	}

	// N12.1: Deletion-only change must still run parent discovery against base deletedDirs.
	delOnlyDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include arch*/../profiles/10.conf\n",
		"ssh/archive/keep":     "# exists in base\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\n",
	})
	gitRun(delOnlyDir, "checkout", "-b", "del-only")
	gitRun(delOnlyDir, "rm", "ssh/archive/keep")
	gitRun(delOnlyDir, "commit", "-m", "delete archive/keep only")
	doPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: delOnlyDir, Policy: pol, BaseRef: "main", HeadRef: "del-only",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil {
		t.Fatalf("N12.1 passive err: %v", err)
	}
	sawDOPassive := false
	for _, chk := range doPassive.Checks {
		if chk.Name == "sshd-effective-config" && strings.Contains(chk.Command, "ssh/sshd_config") {
			sawDOPassive = true
		}
	}
	if !sawDOPassive {
		t.Fatalf("N12.1 passive expected sshd-effective-config for ssh/sshd_config, got %+v", doPassive.Checks)
	}
	doActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: delOnlyDir, Policy: pol, BaseRef: "main", HeadRef: "del-only",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil {
		t.Fatalf("N12.1 active err: %v", err)
	}
	sawDOActive := false
	for _, chk := range doActive.Checks {
		if chk.Name == "latis-verify-sshd" && strings.Contains(chk.Command, "ssh/sshd_config") && !chk.Passed {
			sawDOActive = true
		}
	}
	if !sawDOActive {
		t.Fatalf("N12.1 active expected failing latis-verify-sshd for ssh/sshd_config, got %+v", doActive.Checks)
	}

	// N12.2: Retargeting a wildcard directory alias must still schedule its parent via baseGraph.IncludedPaths.
	retargetDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":      "Include act*/*.conf\n",
		"ssh/profiles/10.conf": "KexAlgorithms mlkem768x25519-sha256\n",
		"ssh/archive/keep":     "# existing dir\n",
	})
	if sErr := os.Symlink("profiles", filepath.Join(retargetDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(retargetDir, "add", "ssh/active")
	gitRun(retargetDir, "commit", "-m", "add active -> profiles")
	gitRun(retargetDir, "checkout", "-b", "retarget-alias")
	if rmErr := os.Remove(filepath.Join(retargetDir, "ssh", "active")); rmErr != nil {
		t.Fatal(rmErr)
	}
	if sErr := os.Symlink("archive", filepath.Join(retargetDir, "ssh", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(retargetDir, "add", "ssh/active")
	gitRun(retargetDir, "commit", "-m", "retarget active -> archive")
	rtPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: retargetDir, Policy: pol, BaseRef: "main", HeadRef: "retarget-alias",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil {
		t.Fatalf("N12.2 passive err: %v", err)
	}
	sawRTPassive := false
	for _, chk := range rtPassive.Checks {
		if chk.Name == "sshd-effective-config" && strings.Contains(chk.Command, "ssh/sshd_config") {
			sawRTPassive = true
		}
	}
	if !sawRTPassive {
		t.Fatalf("N12.2 passive expected sshd-effective-config for ssh/sshd_config, got %+v", rtPassive.Checks)
	}
	rtActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: retargetDir, Policy: pol, BaseRef: "main", HeadRef: "retarget-alias",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil {
		t.Fatalf("N12.2 active err: %v", err)
	}
	sawRTActive := false
	for _, chk := range rtActive.Checks {
		if chk.Name == "latis-verify-sshd" && strings.Contains(chk.Command, "ssh/sshd_config") && !chk.Passed {
			sawRTActive = true
		}
	}
	if !sawRTActive {
		t.Fatalf("N12.2 active expected failing latis-verify-sshd for ssh/sshd_config, got %+v", rtActive.Checks)
	}
}

func TestRunVerifyStepLoop14NestedWildcardAliasBackupAndControl(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC
	gitRun := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Latis Test",
			"GIT_AUTHOR_EMAIL=test@latis.invalid",
			"GIT_COMMITTER_NAME=Latis Test",
			"GIT_COMMITTER_EMAIL=test@latis.invalid",
		)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			t.Fatalf("git %v: %v\n%s", args, cErr, string(out))
		}
	}
	hasInvalidDirectiveErr := func(checks []migrate.CheckResult) bool {
		for _, chk := range checks {
			if strings.Contains(chk.Error, "InvalidDirective") || strings.Contains(chk.Error, "Bad configuration option") {
				return true
			}
		}
		return false
	}

	// B13.1 negative control: dead nested alias ssh/dead/active replaced with regular file must not schedule backup ssh/sshd_config.old.
	negDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config.old":     "Include */active/*.conf\n",
		"ssh/live/active/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
		"ssh/profiles/keep":       "#\n",
	})
	if mkErr := os.MkdirAll(filepath.Join(negDir, "ssh", "dead"), 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if sErr := os.Symlink("../profiles", filepath.Join(negDir, "ssh", "dead", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(negDir, "add", "ssh/dead/active")
	gitRun(negDir, "commit", "-m", "add dead nested alias")
	gitRun(negDir, "checkout", "-b", "replace-dead-alias")
	if rmErr := os.Remove(filepath.Join(negDir, "ssh", "dead", "active")); rmErr != nil {
		t.Fatal(rmErr)
	}
	if wErr := os.WriteFile(filepath.Join(negDir, "ssh", "dead", "active"), []byte("KexAlgorithms mlkem768x25519-sha256\n"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	gitRun(negDir, "add", "ssh/dead/active")
	gitRun(negDir, "commit", "-m", "replace dead alias with regular file")
	for _, noExec := range []bool{true, false} {
		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: negDir, Policy: pol, BaseRef: "main", HeadRef: "replace-dead-alias",
			Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: noExec,
		})
		if runErr != nil || rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("B13.1 negative (noExec=%v) expected passed, err=%v rep=%+v", noExec, runErr, rep)
		}
		for _, chk := range rep.Checks {
			if strings.Contains(chk.Command, "sshd_config.old") {
				t.Fatalf("B13.1 negative (noExec=%v) unexpected sshd_config.old check: %+v", noExec, chk)
			}
		}
	}

	// B13.1 positive control: when ssh/dead/active originally contributed a matching file, replacing it schedules ssh/sshd_config.
	posDir := initTestGitRepo(t, map[string]string{
		"ssh/sshd_config":         "Include */active/*.conf\n",
		"ssh/live/active/10.conf": "KexAlgorithms mlkem768x25519-sha256\nInvalidDirective yes\n",
		"ssh/profiles/10.conf":    "KexAlgorithms mlkem768x25519-sha256\n",
	})
	if mkErr := os.MkdirAll(filepath.Join(posDir, "ssh", "dead"), 0o750); mkErr != nil {
		t.Fatal(mkErr)
	}
	if sErr := os.Symlink("../profiles", filepath.Join(posDir, "ssh", "dead", "active")); sErr != nil {
		t.Fatal(sErr)
	}
	gitRun(posDir, "add", "ssh/dead/active")
	gitRun(posDir, "commit", "-m", "add matching nested alias")
	gitRun(posDir, "checkout", "-b", "replace-matching-alias")
	if rmErr := os.Remove(filepath.Join(posDir, "ssh", "dead", "active")); rmErr != nil {
		t.Fatal(rmErr)
	}
	if wErr := os.WriteFile(filepath.Join(posDir, "ssh", "dead", "active"), []byte("KexAlgorithms mlkem768x25519-sha256\n"), 0o600); wErr != nil {
		t.Fatal(wErr)
	}
	gitRun(posDir, "add", "ssh/dead/active")
	gitRun(posDir, "commit", "-m", "replace matching alias with regular file")
	posPassive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: posDir, Policy: pol, BaseRef: "main", HeadRef: "replace-matching-alias",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: true,
	})
	if err != nil || posPassive.Verdict != model.VerifyVerdictReviewRequired {
		t.Fatalf("B13.1 positive passive expected review_required, err=%v rep=%+v", err, posPassive)
	}
	sawPosPassive := false
	for _, chk := range posPassive.Checks {
		if chk.Name == "sshd-effective-config" && strings.Contains(chk.Command, "ssh/sshd_config") {
			sawPosPassive = true
		}
	}
	if !sawPosPassive {
		t.Fatalf("B13.1 positive passive expected sshd-effective-config for ssh/sshd_config, got %+v", posPassive.Checks)
	}
	posActive, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: posDir, Policy: pol, BaseRef: "main", HeadRef: "replace-matching-alias",
		Targets: []string{"ssh/"}, Rules: []model.RuleID{policy.RuleSSHKEX}, NoExec: false,
	})
	if err != nil || posActive.Verdict != model.VerifyVerdictFailed || !hasInvalidDirectiveErr(posActive.Checks) {
		t.Fatalf("B13.1 positive active expected InvalidDirective failure, err=%v rep=%+v", err, posActive)
	}
}

func TestVerifyStepApprovedVsEffectiveTargets(t *testing.T) {
	t.Parallel()
	dir := initTestGitRepo(t, map[string]string{
		"a.conf": "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n",
		"b.conf": "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n",
	})
	commitFile(t, dir, "fix", "a.conf", "http {\n  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n  server {\n    listen 80;\n    location / {\n      limit_req zone=api burst=20 nodelay;\n      proxy_pass http://127.0.0.1:8080;\n    }\n  }\n}\n", "harden a")
	planPath := filepath.Join(dir, "plan.json")
	planBody := `{"base_branch":"main","pack":"hardening","steps":[{"id":"w1-hardening","wave":1,"scope":"repo-hardening","base_branch":"main","branch":"fix","files":["a.conf","b.conf"],"rules":["LATIS-HARD-001"]}]}`
	if err := os.WriteFile(planPath, []byte(planBody), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	sameRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir, Policy: pol, PlanPath: planPath, StepID: "w1-hardening", BaseRef: "main", HeadRef: "fix", NoExec: true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep default targets: %v", err)
	}
	if sameRep.ScopeOverridden || strings.Join(sameRep.ApprovedTargets, ",") != "a.conf,b.conf" || strings.Join(sameRep.EffectiveTargets, ",") != "a.conf,b.conf" {
		t.Fatalf("expected un-overridden approved/effective targets, got approved=%v effective=%v overridden=%v",
			sameRep.ApprovedTargets, sameRep.EffectiveTargets, sameRep.ScopeOverridden)
	}

	overrideRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
		RepoRoot: dir, Policy: pol, PlanPath: planPath, StepID: "w1-hardening", BaseRef: "main", HeadRef: "fix", Targets: []string{"a.conf"}, NoExec: true,
	})
	if err != nil {
		t.Fatalf("RunVerifyStep overridden targets: %v", err)
	}
	if !overrideRep.ScopeOverridden || strings.Join(overrideRep.ApprovedTargets, ",") != "a.conf,b.conf" || strings.Join(overrideRep.EffectiveTargets, ",") != "a.conf" {
		t.Fatalf("expected ScopeOverridden=true with narrowed EffectiveTargets, got approved=%v effective=%v overridden=%v",
			overrideRep.ApprovedTargets, overrideRep.EffectiveTargets, overrideRep.ScopeOverridden)
	}
	sameMD := migrate.RenderVerifyStepMarkdown(sameRep)
	if strings.Contains(sameMD, "Scope overridden:") {
		t.Fatalf("non-overridden verify-step markdown must omit Scope overridden line:\n%s", sameMD)
	}
	overrideMD := migrate.RenderVerifyStepMarkdown(overrideRep)
	wantScopeLine := "- Scope overridden: approved `a.conf`, `b.conf`, effective `a.conf`"
	if !strings.Contains(overrideMD, wantScopeLine) {
		t.Fatalf("overridden verify-step markdown missing %q:\n%s", wantScopeLine, overrideMD)
	}
}

func TestBaseCompatFingerprintsSkipsIgnoredPathsAndSymlinks(t *testing.T) {
	t.Parallel()
	const pqcVulnHardeningNginx = `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	const pqcFixedHardeningNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://backend;
    }
  }
}
`
	const goodDockerfile = "FROM alpine:3.21\nRUN apk add openssl=3.5.0-r0\n"
	const legacyDockerfile = "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n"

	stepPlan := plan.Plan{
		BaseBranch: "main",
		Pack:       model.PackHardening,
		Steps: []plan.Step{{
			ID:         "w2-harden-edge",
			Wave:       2,
			Scope:      plan.ScopeRepoHardening,
			Title:      "Enforce edge WAF and rate-limiting controls",
			Branch:     "harden/w2-edge-waf-ratelimit",
			BaseBranch: "main",
			Files:      []string{"nginx/site.conf", "deploy/Dockerfile"},
			Rules:      []model.RuleID{policy.RuleHardeningWAF},
		}},
	}
	planBytes, err := json.Marshal(stepPlan)
	if err != nil {
		t.Fatal(err)
	}
	planFile := filepath.Join(t.TempDir(), "plan.json")
	if err = os.WriteFile(planFile, planBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	hasFailedDiff := func(checks []migrate.CheckResult) bool {
		for _, c := range checks {
			if c.Name == "latis-diff" && !c.Passed {
				return true
			}
		}
		return false
	}

	t.Run("ignored_path_vendor_dockerfile_cannot_mask_compat_regression", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"vendor/Dockerfile": legacyDockerfile,
			"deploy/Dockerfile": goodDockerfile,
			"nginx/site.conf":   pqcVulnHardeningNginx,
		})
		mustGit(t, repo, "checkout", "-b", "harden/w2-edge-waf-ratelimit")
		writeRepoFile(t, repo, "nginx/site.conf", pqcFixedHardeningNginx)
		writeRepoFile(t, repo, "deploy/Dockerfile", legacyDockerfile)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-m", "add rate limit while downgrading deploy/Dockerfile OpenSSL")

		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w2-harden-edge",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if runErr != nil {
			t.Fatalf("RunVerifyStep: %v", runErr)
		}
		if rep.Verdict != model.VerifyVerdictFailed || !hasFailedDiff(rep.Checks) {
			t.Fatalf("expected verify-step to FAIL on newly introduced LATIS-COMPAT-001 (vendor/Dockerfile must be ignored), got verdict=%s checks=%+v", rep.Verdict, rep.Checks)
		}
	})

	t.Run("git_symlink_120000_dockerfile_cannot_mask_compat_regression", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"deploy/Dockerfile": goodDockerfile,
			"nginx/site.conf":   pqcVulnHardeningNginx,
		})
		tmpBlob := filepath.Join(t.TempDir(), "legacy-dockerfile")
		if err := os.WriteFile(tmpBlob, []byte(legacyDockerfile), 0o600); err != nil {
			t.Fatal(err)
		}
		blobSHA := mustGit(t, repo, "hash-object", "-w", tmpBlob)
		mustGit(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+blobSHA+",other/Dockerfile")
		mustGit(t, repo, "commit", "-m", "add 120000 symlink other/Dockerfile on base")

		mustGit(t, repo, "checkout", "-b", "harden/w2-edge-waf-ratelimit")
		writeRepoFile(t, repo, "nginx/site.conf", pqcFixedHardeningNginx)
		writeRepoFile(t, repo, "deploy/Dockerfile", legacyDockerfile)
		mustGit(t, repo, "add", "nginx/site.conf", "deploy/Dockerfile")
		mustGit(t, repo, "commit", "-m", "add rate limit while downgrading deploy/Dockerfile OpenSSL")

		rep, runErr := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w2-harden-edge",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if runErr != nil {
			t.Fatalf("RunVerifyStep: %v", runErr)
		}
		if rep.Verdict != model.VerifyVerdictFailed || !hasFailedDiff(rep.Checks) {
			t.Fatalf("expected verify-step to FAIL on newly introduced LATIS-COMPAT-001 (120000 symlink must be ignored), got verdict=%s checks=%+v", rep.Verdict, rep.Checks)
		}
	})
}

func TestVerifyStepManifestGODEBUGRemediationPlanToVerify(t *testing.T) {
	t.Parallel()
	pol := defaultPolicy(t)

	findCheck := func(checks []migrate.CheckResult, name string) (migrate.CheckResult, bool) {
		for _, c := range checks {
			if c.Name == name {
				return c, true
			}
		}
		return migrate.CheckResult{}, false
	}

	t.Run("dockerfile_godebug_override_plan_to_verify_step_passes_and_gutted_fails", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			"Dockerfile": "FROM golang:1.24\nENV GODEBUG=tlsmlkem=0\n",
		})
		scanRes, err := scanner.ScanRepo(t.Context(), repo, pol)
		if err != nil {
			t.Fatalf("ScanRepo: %v", err)
		}
		remPlan := plan.Build(scanRes, "main")
		if len(remPlan.Steps) != 1 || remPlan.Steps[0].ID != "w1-runtime-floors" {
			t.Fatalf("expected single w1-runtime-floors step for Dockerfile GODEBUG override, got %+v", remPlan.Steps)
		}
		planBytes, err := json.Marshal(remPlan)
		if err != nil {
			t.Fatal(err)
		}
		planFile := filepath.Join(t.TempDir(), "plan.json")
		if err = os.WriteFile(planFile, planBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		commitFile(t, repo, "pqc/w1-runtime-floors", "Dockerfile", "FROM golang:1.24\n", "remove GODEBUG tlsmlkem=0")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w1-runtime-floors",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(Dockerfile fixed): %v", err)
		}
		if rep.Verdict != model.VerifyVerdictPassed {
			t.Fatalf("expected Dockerfile remediation to PASS under --no-exec, got verdict=%s checks=%+v", rep.Verdict, rep.Checks)
		}
		if ti, ok := findCheck(rep.Checks, "target-integrity"); !ok || !ti.Passed {
			t.Fatalf("expected target-integrity pass, got %+v", rep.Checks)
		}

		// Whitespace before a second key (`tlsmlkem=0, tlsmlkem=1`) leaves Go's
		// first tlsmlkem=0 setting active, so verification MUST fail.
		commitFile(t, repo, "pqc/w1-spaced-override", "Dockerfile", "FROM golang:1.24\nENV GODEBUG=\"tlsmlkem=0, tlsmlkem=1\"\n", "ineffective spaced GODEBUG override")
		spacedRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w1-runtime-floors",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(Dockerfile spaced override): %v", err)
		}
		if spacedRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected spaced GODEBUG override Dockerfile to FAIL, got verdict=%s checks=%+v", spacedRep.Verdict, spacedRep.Checks)
		}
		if ti, ok := findCheck(spacedRep.Checks, "target-integrity"); !ok || ti.Passed {
			t.Fatalf("expected target-integrity failure on spaced GODEBUG override Dockerfile, got %+v", spacedRep.Checks)
		}

		// Backslash line continuation splitting GODEBUG across lines still disables ML-KEM
		// in BuildKit and MUST fail verification.
		commitFile(t, repo, "pqc/w1-continued-disable", "Dockerfile", "FROM golang:1.24\nENV GODEBUG=\"x509sha1=1,\\\ntlsmlkem=0\"\n", "continued GODEBUG disablement")
		contRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w1-runtime-floors",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(Dockerfile continued disable): %v", err)
		}
		if contRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected continued GODEBUG disablement Dockerfile to FAIL, got verdict=%s checks=%+v", contRep.Verdict, contRep.Checks)
		}
		if ti, ok := findCheck(contRep.Checks, "target-integrity"); !ok || ti.Passed {
			t.Fatalf("expected target-integrity failure on continued GODEBUG disablement Dockerfile, got %+v", contRep.Checks)
		}

		// Gutting the Dockerfile (removing FROM) must still fail target-integrity.
		commitFile(t, repo, "pqc/w1-gutted", "Dockerfile", "# empty\n", "gut dockerfile")
		gutRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w1-runtime-floors",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(Dockerfile gutted): %v", err)
		}
		if gutRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected gutted Dockerfile to FAIL, got verdict=%s checks=%+v", gutRep.Verdict, gutRep.Checks)
		}
		if ti, ok := findCheck(gutRep.Checks, "target-integrity"); !ok || ti.Passed {
			t.Fatalf("expected target-integrity failure on gutted Dockerfile, got %+v", gutRep.Checks)
		}
	})

	t.Run("gomod_godebug_override_plan_to_verify_step_passes_integrity_and_gutted_fails", func(t *testing.T) {
		t.Parallel()
		repo := initGitRepo(t, map[string]string{
			"go.mod":  "module example.invalid/modfix\n\ngo 1.24\n\ngodebug tlsmlkem=0\n",
			"main.go": "package main\n\nfunc main() {}\n",
		})
		scanRes, err := scanner.ScanRepo(t.Context(), repo, pol)
		if err != nil {
			t.Fatalf("ScanRepo: %v", err)
		}
		remPlan := plan.Build(scanRes, "main")
		if len(remPlan.Steps) != 1 || remPlan.Steps[0].ID != "w1-runtime-floors" {
			t.Fatalf("expected single w1-runtime-floors step for go.mod GODEBUG override, got %+v", remPlan.Steps)
		}
		planBytes, err := json.Marshal(remPlan)
		if err != nil {
			t.Fatal(err)
		}
		planFile := filepath.Join(t.TempDir(), "plan.json")
		if err = os.WriteFile(planFile, planBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		commitFile(t, repo, "pqc/w1-runtime-floors", "go.mod", "module example.invalid/modfix\n\ngo 1.24\n", "remove godebug tlsmlkem=0")
		rep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w1-runtime-floors",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(go.mod fixed): %v", err)
		}
		// Under --no-exec, go.mod's w1-runtime-floors schedules `go build ./...` (exec_disabled -> review_required),
		// while target-integrity, target-findings, and latis-diff MUST all pass with zero failed checks.
		if rep.Verdict != model.VerifyVerdictReviewRequired {
			t.Fatalf("expected go.mod remediation under --no-exec to return review_required (pending go build), got verdict=%s checks=%+v", rep.Verdict, rep.Checks)
		}
		for _, chkName := range []string{"target-integrity", "target-findings", "latis-diff"} {
			if chk, ok := findCheck(rep.Checks, chkName); !ok || !chk.Passed {
				t.Fatalf("expected %s to PASS on fixed go.mod, got %+v", chkName, rep.Checks)
			}
		}

		// Gutting go.mod (missing module/go directive) must fail target-integrity.
		commitFile(t, repo, "pqc/w1-gutted", "go.mod", "// gutted\n", "gut go.mod")
		gutRep, err := migrate.RunVerifyStep(t.Context(), migrate.VerifyStepOptions{
			RepoRoot: repo, Policy: pol, PlanPath: planFile, StepID: "w1-runtime-floors",
			BaseRef: "main", HeadRef: "HEAD", NoExec: true,
		})
		if err != nil {
			t.Fatalf("RunVerifyStep(go.mod gutted): %v", err)
		}
		if gutRep.Verdict != model.VerifyVerdictFailed {
			t.Fatalf("expected gutted go.mod to FAIL, got verdict=%s checks=%+v", gutRep.Verdict, gutRep.Checks)
		}
		if ti, ok := findCheck(gutRep.Checks, "target-integrity"); !ok || ti.Passed {
			t.Fatalf("expected target-integrity failure on gutted go.mod, got %+v", gutRep.Checks)
		}
	})
}
