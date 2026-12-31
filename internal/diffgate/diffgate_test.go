package diffgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func TestDiffGateAllFourScenarios(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx := t.Context()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test")
	mustGit("config", "user.email", "test@latis.sh")

	write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	write("nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	write("ssh/sshd_config.pqc", "KexAlgorithms mlkem768x25519-sha256\n")
	write("deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	mustGit("checkout", "-b", "pr-tls-$(id)")
	write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve prime256v1:X25519;\n}\n")
	mustGit("commit", "-am", "downgrade tls")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-ssh-downgrade")
	write("ssh/sshd_config.pqc", "KexAlgorithms curve25519-sha256\n")
	mustGit("commit", "-am", "downgrade ssh")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-new-auth")
	write("python/token.py", "jwt.encode(c, k, algorithm=\"ES256\")\n")
	mustGit("add", "python/token.py")
	mustGit("commit", "-m", "add es256")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-upgrade-with-compat-risk")
	write("nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	mustGit("commit", "-am", "upgrade nginx without openssl bump")

	pol, _ := policy.Default("")

	r1, err := diffgate.EvaluateRange(ctx, dir, "main..pr-tls-$(id)", pol)
	if err != nil || r1.GateStatus != model.GateFail || len(r1.Regressions) != 1 || r1.Regressions[0].RuleID != policy.RuleGateTLSDowngrade {
		t.Fatalf("pr-tls-downgrade unexpected: err=%v res=%+v", err, r1)
	}

	testutil.CheckRepair(t, r1.Regressions[0], "reachable_violation", "diff ", "--range 'main..pr-tls-$(id)'")
	r2, err := diffgate.EvaluateRange(ctx, dir, "main..pr-ssh-downgrade", pol)
	if err != nil || r2.GateStatus != model.GateFail || len(r2.Regressions) != 1 || r2.Regressions[0].RuleID != policy.RuleGateSSHDowngrade {
		t.Fatalf("pr-ssh-downgrade unexpected: err=%v res=%+v", err, r2)
	}

	r3, err := diffgate.EvaluateRange(ctx, dir, "main..pr-new-auth", pol)
	if err != nil || r3.GateStatus != model.GateFail || len(r3.Regressions) != 1 || r3.Regressions[0].RuleID != policy.RuleGateNewClassical {
		t.Fatalf("pr-new-auth unexpected: err=%v res=%+v", err, r3)
	}
	if r3.BaseSHA == "" || r3.HeadSHA == "" || r3.Decision != model.GateFail {
		t.Fatalf("expected resolved BaseSHA/HeadSHA and Decision=FAIL on r3, got %+v", r3)
	}
	if r3.Regressions[0].SourceFingerprint == "" || !strings.HasPrefix(r3.Regressions[0].OccurrenceID, "occ-") {
		t.Fatalf("expected SourceFingerprint and OccurrenceID on RuleGateNewClassical, got %+v", r3.Regressions[0])
	}
	if invErr := r3.ValidateInvariants(); invErr != nil {
		t.Fatalf("r3 ValidateInvariants: %v", invErr)
	}

	r4, err := diffgate.EvaluateRange(ctx, dir, "main..pr-upgrade-with-compat-risk", pol)
	if err != nil || r4.GateStatus != model.GatePass || len(r4.Regressions) != 0 {
		t.Fatalf("pr-upgrade-with-compat-risk should pass downgrade gate: err=%v res=%+v", err, r4)
	}
	if r4.Decision != model.GatePass || r4.EvaluatedOptions == nil || r4.EvaluatedOptions.FailOnCompat {
		t.Fatalf("expected default r4 Decision=PASS with fail_on_compat=false, got %+v", r4)
	}
	if len(r4.CompatIssues) == 0 || r4.CompatIssues[0].RuleID != policy.RuleCompatMismatch {
		t.Fatalf("expected cross-file LATIS-COMPAT-001 warning on pr-4, got %+v", r4.CompatIssues)
	}
	if !strings.HasPrefix(r4.CompatIssues[0].OccurrenceID, "occ-") {
		t.Fatalf("expected OccurrenceID on compat issue, got %+v", r4.CompatIssues[0])
	}

	r4Strict, err := diffgate.EvaluateRangeWithOptions(ctx, dir, "main..pr-upgrade-with-compat-risk", pol, model.DiffEvalOptions{FailOnCompat: true})
	if err != nil || r4Strict.GateStatus != model.GatePass || r4Strict.Decision != model.GateFail {
		t.Fatalf("expected r4Strict GateStatus=PASS Decision=FAIL, err=%v res=%+v", err, r4Strict)
	}
	if len(r4Strict.BlockingReasons) != 1 || r4Strict.BlockingReasons[0] != "compat_issues" {
		t.Fatalf("expected blocking_reasons=[compat_issues], got %+v", r4Strict.BlockingReasons)
	}
	testutil.CheckRepair(t, r4Strict.CompatIssues[0], "reachable_violation", "--fail-on-compat")
	if invErr := r4Strict.ValidateInvariants(); invErr != nil {
		t.Fatalf("r4Strict ValidateInvariants: %v", invErr)
	}

	// TLS 1.3-only hybrid curve removal (keeps TLSv1.3 without reintroducing TLSv1.2) must still emit RuleGateTLSDowngrade.
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-tls13-drop-hybrid-kex")
	write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n")
	mustGit("commit", "-am", "drop hybrid KEX while keeping TLSv1.3")

	r5, err := diffgate.EvaluateRange(ctx, dir, "main..pr-tls13-drop-hybrid-kex", pol)
	if err != nil || r5.GateStatus != model.GateFail || len(r5.Regressions) != 1 || r5.Regressions[0].RuleID != policy.RuleGateTLSDowngrade {
		t.Fatalf("pr-tls13-drop-hybrid-kex unexpected: err=%v res=%+v", err, r5)
	}
}

func TestDiffGateInlineHardeningExemptionRequiresCommentRemovalForWaiver(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx := t.Context()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test",
			"GIT_AUTHOR_EMAIL=test@latis.sh",
			"GIT_COMMITTER_NAME=Test",
			"GIT_COMMITTER_EMAIL=test@latis.sh",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustGit("init", "-b", "main")
	write("README.md", "# test\n")
	mustGit("add", "README.md")
	mustGit("commit", "-m", "init")

	// Add an inline-exempted hardening violation on a feature branch to learn its source fingerprint.
	mustGit("checkout", "-b", "exempt-head")
	write("nginx.conf", "http {\n  server {\n    listen 80; # latis-exempt: temporary\n    location / { proxy_pass http://127.0.0.1:8080; }\n  }\n}\n")
	mustGit("add", "nginx.conf")
	mustGit("commit", "-m", "add inline exemption")

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackHardening

	resNoWaiver, err := diffgate.EvaluateRange(ctx, dir, "main..exempt-head", pol)
	if err != nil || resNoWaiver.GateStatus != model.GateFail || len(resNoWaiver.Regressions) == 0 {
		t.Fatalf("expected inline exemption regression, err=%v res=%+v", err, resNoWaiver)
	}
	srcFP := resNoWaiver.Regressions[0].SourceFingerprint
	if srcFP == "" {
		t.Fatalf("expected SourceFingerprint on inline exemption regression: %+v", resNoWaiver.Regressions[0])
	}

	// Commit a waiver for SourceFingerprint on main: while the inline comment remains in head, gate MUST still fail.
	mustGit("checkout", "main")
	ledger := &policy.FeedbackLedger{Version: "1"}
	if uErr := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: srcFP,
		RuleID:      policy.RuleHardeningWAF,
		File:        "nginx.conf",
		Status:      model.FeedbackFalsePos,
		ExpiresAt:   "2028-12-31",
		Reason:      "base waiver test",
	}); uErr != nil {
		t.Fatal(uErr)
	}
	if sErr := ledger.Save(dir); sErr != nil {
		t.Fatal(sErr)
	}
	mustGit("add", ".latis/feedback.json")
	mustGit("commit", "-m", "add base waiver")

	resWithInline, err := diffgate.EvaluateRange(ctx, dir, "main..exempt-head", pol)
	if err != nil || resWithInline.GateStatus != model.GateFail {
		t.Fatalf("expected base waiver NOT to suppress active inline exemption comment, err=%v res=%+v", err, resWithInline)
	}

	// Removing the inline comment while keeping the base waiver allows the gate to pass.
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "comment-removed")
	write("nginx.conf", "http {\n  server {\n    listen 80;\n    location / { proxy_pass http://127.0.0.1:8080; }\n  }\n}\n")
	mustGit("add", "nginx.conf")
	mustGit("commit", "-m", "remove inline exemption comment")

	resCommentRemoved, err := diffgate.EvaluateRange(ctx, dir, "main..comment-removed", pol)
	if err != nil || resCommentRemoved.GateStatus != model.GatePass {
		t.Fatalf("expected gate to pass once inline comment removed with base waiver, err=%v res=%+v", err, resCommentRemoved)
	}
}

func TestDiffGateSSHDropInOnlyRegressionFails(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx := t.Context()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test")
	mustGit("config", "user.email", "test@latis.sh")

	write("ssh/sshd_config", "Include sshd_config.d/*.conf\n")
	write("ssh/sshd_config.d/10-pqc.conf", "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base pqc ssh drop-in")

	// Branch 1: modify ONLY ssh/sshd_config.d/10-pqc.conf to weak crypto without touching ssh/sshd_config.
	mustGit("checkout", "-b", "pr-dropin-weaken")
	write("ssh/sshd_config.d/10-pqc.conf", "KexAlgorithms curve25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	mustGit("commit", "-am", "weaken drop-in only")

	// Branch 2: delete ssh/sshd_config.d/10-pqc.conf without touching ssh/sshd_config.
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-dropin-delete")
	mustGit("rm", "ssh/sshd_config.d/10-pqc.conf")
	mustGit("commit", "-m", "delete pqc drop-in")

	// Branch 3: add higher-priority weak drop-in without touching ssh/sshd_config or 10-pqc.conf.
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-dropin-override")
	write("ssh/sshd_config.d/00-override.conf", "KexAlgorithms curve25519-sha256\n")
	mustGit("add", "ssh/sshd_config.d/00-override.conf")
	mustGit("commit", "-m", "add weak override drop-in")

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	for _, branch := range []string{"pr-dropin-weaken", "pr-dropin-delete", "pr-dropin-override"} {
		t.Run(branch, func(t *testing.T) {
			res, evalErr := diffgate.EvaluateRange(ctx, dir, "main.."+branch, pol)
			if evalErr != nil {
				t.Fatalf("EvaluateRange(%s) error: %v", branch, evalErr)
			}
			if res.GateStatus != model.GateFail || len(res.Regressions) == 0 {
				t.Fatalf("expected %s to fail diffgate, got status=%s regressions=%+v", branch, res.GateStatus, res.Regressions)
			}
			hasParentDowngrade := false
			for _, r := range res.Regressions {
				if r.File == "ssh/sshd_config" && r.RuleID == policy.RuleGateSSHDowngrade {
					hasParentDowngrade = true
				}
			}
			if !hasParentDowngrade {
				t.Fatalf("expected parent ssh/sshd_config LATIS-GATE-002 downgrade finding for %s, got %+v", branch, res.Regressions)
			}
		})
	}
}

func TestDiffGatePQCFeedbackWaiverTrust(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pol.Pack = model.PackPQC

	weakNginx := "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n"
	var dummyAssets []model.Asset
	posture, _ := scanner.ScanFileBytes("nginx/site.conf", []byte(weakNginx), pol, &dummyAssets)
	if len(posture.Findings) == 0 {
		t.Fatal("expected classical TLS finding in fixture")
	}

	ledger := &policy.FeedbackLedger{Version: "1"}
	for _, f := range posture.Findings {
		if upsertErr := ledger.Upsert(policy.FeedbackEntry{
			Fingerprint: f.Fingerprint,
			RuleID:      f.RuleID,
			File:        f.File,
			Status:      model.FeedbackFalsePos,
			Reason:      "test PQC waiver",
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		}); upsertErr != nil {
			t.Fatalf("Upsert feedback: %v", upsertErr)
		}
	}

	t.Run("unstaged_and_pr_added_waivers_rejected_while_base_committed_waiver_passes", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# test\n")
		r.commitAll("base without waiver")

		r.branch("pr-self-waive")
		r.write("nginx/site.conf", weakNginx)
		if saveErr := ledger.Save(r.dir); saveErr != nil {
			t.Fatalf("Save PR feedback: %v", saveErr)
		}
		r.commitAll("add classical TLS with PR self-waiver")

		resPR := evalAndValidate(t, r.dir, "main..pr-self-waive", pol)
		if resPR.GateStatus != model.GateFail || len(resPR.Regressions) == 0 {
			t.Fatalf("expected PR-only PQC waiver to be rejected, got %+v", resPR)
		}

		// Working-tree uncommitted waiver on base checkout MUST also be rejected.
		r.git("checkout", "main")
		if saveErr := ledger.Save(r.dir); saveErr != nil {
			t.Fatalf("Save working-tree feedback: %v", saveErr)
		}
		resWorking := evalAndValidate(t, r.dir, "main..pr-self-waive", pol)
		if resWorking.GateStatus != model.GateFail || len(resWorking.Regressions) == 0 {
			t.Fatalf("expected unstaged working-tree PQC waiver to be rejected, got %+v", resWorking)
		}

		// Commit waiver on main (baseRef), then open branch adding waived config -> PASS.
		r.commitAll("commit trusted base PQC waiver")
		r.branch("pr-waived-from-base")
		r.write("nginx/site.conf", weakNginx)
		r.commitAll("add waived classical TLS")

		resBase := evalAndValidate(t, r.dir, "main..pr-waived-from-base", pol)
		if resBase.GateStatus != model.GatePass || len(resBase.Regressions) != 0 {
			t.Fatalf("expected base-ref committed PQC waiver to pass, got %+v", resBase)
		}
	})

	t.Run("malformed_base_ref_feedback_ledger_fails_closed", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(".latis/feedback.json", "{invalid-json")
		r.commitAll("base with malformed feedback ledger")

		r.branch("pr-change")
		r.write("README.md", "updated\n")
		r.commitAll("unrelated edit")

		if _, evalErr := diffgate.EvaluateRange(t.Context(), r.dir, "main..pr-change", pol); evalErr == nil {
			t.Fatal("expected malformed base-ref .latis/feedback.json to fail closed for PQC pack")
		}
	})
}

func TestDiffGateImmutableTreeIDsAgainstMovingBaseRef(t *testing.T) {
	realGit, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("look up git: %v", err)
	}

	polAll, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	polAll.Pack = model.PackAll

	weakNginx := "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve prime256v1;\n    location / { proxy_pass http://127.0.0.1:8080; }\n  }\n}\n"
	var dummyAssets []model.Asset
	posture, _ := scanner.ScanFileBytes("nginx/site.conf", []byte(weakNginx), polAll, &dummyAssets)
	if len(posture.Findings) == 0 {
		t.Fatal("expected findings for weakNginx")
	}

	ledger := &policy.FeedbackLedger{Version: "1"}
	for _, f := range posture.Findings {
		if uErr := ledger.Upsert(policy.FeedbackEntry{
			Fingerprint: f.Fingerprint,
			RuleID:      f.RuleID,
			File:        f.File,
			Status:      model.FeedbackFalsePos,
			Reason:      "moved base ref waiver",
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		}); uErr != nil {
			t.Fatalf("Upsert: %v", uErr)
		}
	}

	r := newGitTestRepo(t)
	r.write("README.md", "# base\n")
	r.commitAll("initial base")
	r.git("branch", "reviewbase")

	// Branch with the same unhardened classical TLS file (no waiver in original reviewbase).
	r.branch("feature")
	r.write("nginx/site.conf", weakNginx)
	r.commitAll("add weak nginx")

	// Separate commit containing a waiver ledger that we will advance reviewbase to mid-eval.
	r.git("checkout", "reviewbase")
	r.git("checkout", "-b", "reviewbase-waived")
	if sErr := ledger.Save(r.dir); sErr != nil {
		t.Fatalf("Save waiver: %v", sErr)
	}
	r.commitAll("commit waiver on replacement base")
	waivedOut, wErr := exec.CommandContext(t.Context(), realGit, "-C", r.dir, "rev-parse", "reviewbase-waived").Output()
	if wErr != nil {
		t.Fatalf("rev-parse reviewbase-waived: %v", wErr)
	}
	waivedSHA := strings.TrimSpace(string(waivedOut))

	// Create a PATH-prepended git wrapper that moves reviewbase to waivedSHA right before
	// ls-tree runs (after initial ref resolution), proving EvaluateRange never re-resolves reviewbase.
	wrapDir := t.TempDir()
	marker := filepath.Join(wrapDir, "moved")
	wrapper := "#!/usr/bin/env bash\n" +
		"set -euo pipefail\n" +
		"if [[ ! -f " + marker + " ]]; then\n" +
		"  for arg in \"$@\"; do\n" +
		"    if [[ \"$arg\" == \"ls-tree\" ]]; then\n" +
		"      touch " + marker + "\n" +
		"      " + realGit + " -C " + r.dir + " branch -f reviewbase " + waivedSHA + "\n" +
		"      break\n" +
		"    fi\n" +
		"  done\n" +
		"fi\n" +
		"exec " + realGit + " \"$@\"\n"
	wrapPath := filepath.Join(wrapDir, "git")
	if writeErr := testutil.WriteExecutableFile(wrapPath, []byte(wrapper), 0o700); writeErr != nil {
		t.Fatal(writeErr)
	}
	t.Setenv("PATH", wrapDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	res, evalErr := diffgate.EvaluateRange(t.Context(), r.dir, "reviewbase..feature", polAll)
	if evalErr != nil {
		t.Fatalf("EvaluateRange with moving reviewbase: %v", evalErr)
	}
	if _, statErr := os.Stat(marker); statErr != nil {
		t.Fatalf("expected git wrapper to trigger on ls-tree: %v", statErr)
	}
	if res.GateStatus != model.GateFail || len(res.Regressions) == 0 {
		t.Fatalf("expected moving reviewbase not to swap in replacement waiver ledger, got status=%s regs=%+v", res.GateStatus, res.Regressions)
	}
}

func TestDiffGateRootTestdataSuppressionMatchesNested(t *testing.T) {
	t.Parallel()
	polHard := policyWithPack(t, model.PackHardening)
	goodNginx := "http {\n  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n  server {\n    listen 80;\n    location / {\n      limit_req zone=api burst=20 nodelay;\n      proxy_pass http://127.0.0.1:8080;\n    }\n  }\n}\n"
	badNginx := "http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n"

	for _, rel := range []string{"testdata/nginx.conf", "other/testdata/nginx.conf"} {
		t.Run(rel, func(t *testing.T) {
			r := newGitTestRepo(t)
			r.write(rel, goodNginx)
			r.commitAll("add hardened fixture")
			r.branch("pr-edit")
			r.write(rel, badNginx)
			r.commitAll("weaken testdata fixture")

			res := evalAndValidate(t, r.dir, "main..pr-edit", polHard)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("expected %s regression to be suppressed as test path, got %+v", rel, res)
			}
		})
	}
}

func TestDiffGateOversizedChangedFileFailsClosedWithSizeSkipped(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	r := newGitTestRepo(t)
	r.write("README.md", "# base\n")
	r.commitAll("initial base")

	r.branch("pr-huge-nginx")
	oversizedNginx := "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1;\n  # " +
		strings.Repeat("a", 2300*1024) + "\n}\n"
	r.write("nginx.conf", oversizedNginx)
	// Non-scannable >2 MiB binary asset must not count as size-skipped.
	r.write("assets/hero.bin", strings.Repeat("b", 2100*1024))
	r.commitAll("add 2.3 MiB nginx.conf with TLSv1")

	res, err := diffgate.EvaluateRangeWithOptions(t.Context(), r.dir, "main..pr-huge-nginx", pol, model.DiffEvalOptions{})
	if err != nil {
		t.Fatalf("EvaluateRangeWithOptions: %v", err)
	}
	if invErr := res.ValidateInvariants(); invErr != nil {
		t.Fatalf("ValidateInvariants: %v", invErr)
	}
	if res.Decision != model.GateFail {
		t.Fatalf("expected Decision=FAIL when 2.3 MiB nginx.conf skipped unread, got Decision=%s GateStatus=%s", res.Decision, res.GateStatus)
	}
	if res.SizeSkipped != 1 || len(res.SizeSkippedFiles) != 1 || res.SizeSkippedFiles[0] != "nginx.conf" {
		t.Fatalf("expected SizeSkipped=1 ([nginx.conf]), got %d (%v)", res.SizeSkipped, res.SizeSkippedFiles)
	}
	if len(res.BlockingReasons) != 1 || res.BlockingReasons[0] != "size_skipped" {
		t.Fatalf("expected BlockingReasons=[size_skipped], got %v", res.BlockingReasons)
	}
}

func TestDiffGateOversizedBaseFileFailsClosed(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	oversizedPQC := "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n  # " +
		strings.Repeat("a", scanner.MaxFileBytes+64*1024) + "\n}\n"

	t.Run("symlink_replaces_oversized_base_pqc_nginx", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx.conf", oversizedPQC)
		r.commitAll("base with >2 MiB PQC nginx.conf")

		r.branch("pr-replace-with-symlink")
		if rmErr := os.Remove(filepath.Join(r.dir, "nginx.conf")); rmErr != nil {
			t.Fatal(rmErr)
		}
		if symErr := os.Symlink("other.conf", filepath.Join(r.dir, "nginx.conf")); symErr != nil {
			t.Fatal(symErr)
		}
		r.commitAll("replace >2 MiB nginx.conf with symlink")

		res, evalErr := diffgate.EvaluateRangeWithOptions(t.Context(), r.dir, "main..pr-replace-with-symlink", pol, model.DiffEvalOptions{})
		if evalErr != nil {
			t.Fatalf("EvaluateRangeWithOptions: %v", evalErr)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.Decision != model.GateFail {
			t.Fatalf("expected Decision=FAIL when >2 MiB base nginx.conf replaced by symlink, got Decision=%s GateStatus=%s", res.Decision, res.GateStatus)
		}
		if res.SizeSkipped != 1 || len(res.SizeSkippedFiles) != 1 || res.SizeSkippedFiles[0] != "nginx.conf" {
			t.Fatalf("expected SizeSkipped=1 ([nginx.conf]), got %d (%v)", res.SizeSkipped, res.SizeSkippedFiles)
		}
		if len(res.BlockingReasons) != 1 || res.BlockingReasons[0] != "size_skipped" {
			t.Fatalf("expected BlockingReasons=[size_skipped], got %v", res.BlockingReasons)
		}
	})

	t.Run("shrunk_oversized_base_pqc_nginx_drops_hybrid_kex", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx.conf", oversizedPQC)
		r.commitAll("base with >2 MiB PQC nginx.conf")

		r.branch("pr-shrink-drop-pqc")
		r.write("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n}\n")
		r.commitAll("shrink nginx.conf below 2 MiB and drop X25519MLKEM768")

		res, evalErr := diffgate.EvaluateRangeWithOptions(t.Context(), r.dir, "main..pr-shrink-drop-pqc", pol, model.DiffEvalOptions{})
		if evalErr != nil {
			t.Fatalf("EvaluateRangeWithOptions: %v", evalErr)
		}
		if invErr := res.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		if res.Decision != model.GateFail {
			t.Fatalf("expected Decision=FAIL when >2 MiB base nginx.conf shrunk below 2 MiB, got Decision=%s GateStatus=%s", res.Decision, res.GateStatus)
		}
		if res.SizeSkipped != 1 || len(res.SizeSkippedFiles) != 1 || res.SizeSkippedFiles[0] != "nginx.conf" {
			t.Fatalf("expected SizeSkipped=1 ([nginx.conf]), got %d (%v)", res.SizeSkipped, res.SizeSkippedFiles)
		}
	})
}

func TestDiffGateSSHDowngradeCarriesSourceFingerprintAndNonPQCPosture(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	t.Run("ssh_downgrade_joins_scan_diff_and_plan_even_when_waived", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")

		// Pre-commit a feedback waiver for the classical KEX fingerprint on main to prove
		// LATIS-GATE-002 still fails (non-waivable downgrade) while carrying SourceFingerprint.
		pol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		downgraded := "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n"
		headScan := scanner.EvaluateFiles("repo", map[string][]byte{"ssh/sshd_config": []byte(downgraded)}, pol, nil, time.Now().UTC())
		if len(headScan.ActiveFindings) != 1 || headScan.ActiveFindings[0].RuleID != policy.RuleSSHKEX {
			t.Fatalf("expected 1 LATIS-SSH-001 scan finding on downgraded config, got %+v", headScan.ActiveFindings)
		}
		scanFP := headScan.ActiveFindings[0].Fingerprint

		remPlan := plan.Build(headScan, "main")
		planHasFP := false
		for _, step := range remPlan.Steps {
			for _, f := range step.Findings {
				if f.Fingerprint == scanFP {
					planHasFP = true
				}
			}
		}
		if !planHasFP {
			t.Fatalf("expected plan steps to include scan fingerprint %s: %+v", scanFP, remPlan.Steps)
		}

		ledger := &policy.FeedbackLedger{Version: "1"}
		if upErr := ledger.Upsert(policy.FeedbackEntry{
			Fingerprint: scanFP,
			RuleID:      policy.RuleSSHKEX,
			File:        "ssh/sshd_config",
			Status:      model.FeedbackFalsePos,
			Reason:      "attempted waiver on base",
			ExpiresAt:   "2029-01-01",
		}); upErr != nil {
			t.Fatal(upErr)
		}
		if sErr := ledger.Save(r.dir); sErr != nil {
			t.Fatal(sErr)
		}
		r.commitAll("base with PQC sshd_config and feedback entry")

		r.branch("pr-downgrade-ssh")
		r.write("ssh/sshd_config", downgraded)
		r.commitAll("downgrade ssh KEX to classical")

		diffRes, err := diffgate.EvaluateRange(ctx, r.dir, "main..pr-downgrade-ssh", pol)
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if diffRes.GateStatus != model.GateFail || len(diffRes.Regressions) != 1 {
			t.Fatalf("expected non-waivable LATIS-GATE-002 GateFail, got %+v", diffRes)
		}
		reg := diffRes.Regressions[0]
		if reg.RuleID != policy.RuleGateSSHDowngrade {
			t.Fatalf("RuleID = %s, want %s", reg.RuleID, policy.RuleGateSSHDowngrade)
		}
		if reg.Posture != model.PostureQuantumVulnerable {
			t.Fatalf("LATIS-GATE-002 Posture = %q, want %q", reg.Posture, model.PostureQuantumVulnerable)
		}
		if reg.SourceFingerprint != scanFP {
			t.Fatalf("LATIS-GATE-002 SourceFingerprint = %q, want %q (matching scan & plan)", reg.SourceFingerprint, scanFP)
		}
	})

	t.Run("hardening_and_agent_sec_gate_regressions_use_non_compliant_posture", func(t *testing.T) {
		t.Parallel()
		r := newGitTestRepo(t)
		r.write("nginx/edge.conf", "http {\n  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n  server {\n    listen 80;\n    location / {\n      limit_req zone=api burst=20;\n      proxy_pass http://127.0.0.1:8080;\n    }\n  }\n}\n")
		r.write(".latis/agent-policy.json", `{"schema":"latis-agent-policy/v1","read_only":true,"allowed_tools":["read_file"]}`+"\n")
		r.commitAll("hardened base")

		r.branch("pr-regress-both")
		r.write("nginx/edge.conf", "http {\n  server {\n    listen 80;\n    location / {\n      proxy_pass http://127.0.0.1:8080;\n    }\n  }\n}\n")
		r.write(".mcp.json", `{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}`+"\n")
		r.write(".latis/agent-policy.json", `{"schema":"latis-agent-policy/v1","read_only":false,"allowed_tools":["read_file","edit_file"],"write_globs":["internal/**"]}`+"\n")
		r.commitAll("remove rate limit and expand agent authority")

		polAll, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		polAll.Pack = model.PackAll

		diffRes, err := diffgate.EvaluateRange(ctx, r.dir, "main..pr-regress-both", polAll)
		if err != nil {
			t.Fatalf("EvaluateRange: %v", err)
		}
		if invErr := diffRes.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
		var sawGate004, sawGate005 bool
		for _, reg := range diffRes.Regressions {
			switch reg.RuleID {
			case policy.RuleGateHardeningRegression:
				sawGate004 = true
				if reg.Posture != model.PostureNonCompliant {
					t.Errorf("LATIS-GATE-004 regression %+v has Posture=%q, want %q", reg, reg.Posture, model.PostureNonCompliant)
				}
			case policy.RuleGateAgentSecRegression:
				sawGate005 = true
				if reg.Posture != model.PostureNonCompliant {
					t.Errorf("LATIS-GATE-005 regression %+v has Posture=%q, want %q", reg, reg.Posture, model.PostureNonCompliant)
				}
			}
		}
		if !sawGate004 || !sawGate005 {
			t.Fatalf("expected both LATIS-GATE-004 and LATIS-GATE-005 regressions, got %+v", diffRes.Regressions)
		}
	})
}
