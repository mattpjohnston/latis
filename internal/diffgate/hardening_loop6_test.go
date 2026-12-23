package diffgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func (r *gitTestRepo) gitOutput(args ...string) string {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), "git", append([]string{"-C", r.dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestDiffGateHardeningLoop6(t *testing.T) {
	t.Parallel()
	polPQC := policyWithPack(t, model.PackPQC)
	polHard := policyWithPack(t, model.PackHardening)
	polAll := policyWithPack(t, model.PackAll)

	const enforcingModAWAF = `resource "aws_wafv2_web_acl" "shared" {
  name  = "shared-waf"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "rate-limit"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit"
      sampled_requests_enabled   = true
    }
  }
}

resource "aws_wafv2_web_acl_association" "a" {
  resource_arn = aws_lb.a.arn
  web_acl_arn  = aws_wafv2_web_acl.shared.arn
}
`

	const modALBs = `resource "aws_lb" "a" {
  name               = "alb-a"
  internal           = false
  load_balancer_type = "application"
}

resource "aws_lb" "b" {
  name               = "alb-b"
  internal           = false
  load_balancer_type = "application"
}
`

	const modAKeepA = `resource "aws_lb" "a" {
  name               = "alb-a"
  internal           = false
  load_balancer_type = "application"
}
`

	const modALBsWithExempts = `resource "aws_lb" "a" { # latis-exempt: stale marker while protected
  name               = "alb-a"
  internal           = false
  load_balancer_type = "application"
}

resource "aws_lb" "b" { # latis-exempt: pre-existing legacy alb
  name               = "alb-b"
  internal           = false
  load_balancer_type = "application"
}
`

	const strictIstio = `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
`

	const protectedNginxPQC = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://backend;
    }
  }
}
`

	const pqcSSHD = `Port 22
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
KexAlgorithms mlkem768x25519-sha256
`

	t.Run("b24_cross_dir_tf_rename_does_not_smuggle_newly_unprotected_alb", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("modA/waf.tf", enforcingModAWAF)
		r.write("modA/lb.tf", modALBs)
		r.write("modC/only_b.tf", `resource "aws_lb" "b" {
  name               = "alb-b"
  internal           = false
  load_balancer_type = "application"
}
`)
		r.commitAll("base modules with protected alb.a and unprotected alb.b")

		// Exploit PR: git mv modA/lb.tf -> modB/lb.tf while keeping aws_lb.a in modA/keep.tf.
		// modA keeps its WAF control; modB/lb.tf now exposes aws_lb.a without WAF.
		r.branch("pr-mv-lb-smuggle-alb-a")
		if err := os.MkdirAll(filepath.Join(r.dir, "modB"), 0o750); err != nil {
			t.Fatal(err)
		}
		r.git("mv", "modA/lb.tf", "modB/lb.tf")
		r.write("modA/keep.tf", modAKeepA)
		r.commitAll("move modA/lb.tf to modB/lb.tf and keep alb.a in modA")

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-lb-smuggle-alb-a", pol)
			if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 1 {
				t.Fatalf("pack=%s: expected GateFail with exactly 1 LATIS-GATE-004 for newly unprotected aws_lb.a, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.File != "modB/lb.tf" || !strings.Contains(reg.Message, "aws_lb.a") {
				t.Fatalf("pack=%s: expected regression on modB/lb.tf for aws_lb.a, got %+v", pol.Pack, reg)
			}
			if strings.Contains(reg.Message, "aws_lb.b") {
				t.Fatalf("pack=%s: pre-existing unprotected aws_lb.b must not be reported as new regression: %+v", pol.Pack, reg)
			}
		}

		// Control PR: pure cross-directory move of an already-unprotected ALB must PASS.
		r.branch("pr-mv-pure-unprotected")
		if err := os.MkdirAll(filepath.Join(r.dir, "modD"), 0o750); err != nil {
			t.Fatal(err)
		}
		r.git("mv", "modC/only_b.tf", "modD/only_b.tf")
		r.commitAll("pure cross-dir rename of pre-existing unprotected alb.b")

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-pure-unprotected", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure cross-dir move of pre-existing unprotected ALB must PASS, got %+v", pol.Pack, res)
			}
		}
	})

	t.Run("b24_cross_dir_tf_rename_does_not_smuggle_newly_active_inline_exemption", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("modA/waf.tf", enforcingModAWAF)
		r.write("modA/lb.tf", modALBsWithExempts)
		r.commitAll("base with protected alb.a carrying stale exempt marker and exempted alb.b")

		r.branch("pr-mv-lb-exempt-smuggle")
		if err := os.MkdirAll(filepath.Join(r.dir, "modB"), 0o750); err != nil {
			t.Fatal(err)
		}
		r.git("mv", "modA/lb.tf", "modB/lb.tf")
		r.write("modA/keep.tf", modAKeepA)
		r.commitAll("move modA/lb.tf to modB/lb.tf activating stale exemption on alb.a")

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-mv-lb-exempt-smuggle", pol)
			if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 1 {
				t.Fatalf("pack=%s: expected GateFail with 1 LATIS-GATE-004 for newly active exemption on aws_lb.a, got %+v", pol.Pack, res)
			}
			reg := res.Regressions[0]
			if reg.File != "modB/lb.tf" || !strings.Contains(reg.Message, "aws_lb.a") {
				t.Fatalf("pack=%s: expected exemption regression on modB/lb.tf for aws_lb.a, got %+v", pol.Pack, reg)
			}
		}
	})

	t.Run("b25_git_symlink_120000_replacement_fails_hardening_pqc_and_all", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("mesh/peer-auth.yaml", strictIstio)
		r.write("nginx/site.conf", protectedNginxPQC)
		r.write("ssh/sshd_config", pqcSSHD)
		r.commitAll("base regular hardened and PQC configs")

		istioBlob := r.gitOutput("rev-parse", "main:mesh/peer-auth.yaml")
		nginxBlob := r.gitOutput("rev-parse", "main:nginx/site.conf")
		sshBlob := r.gitOutput("rev-parse", "main:ssh/sshd_config")

		// Branch 1: replace regular 100644 files in-place with mode 120000 git symlinks
		// holding the exact same blob SHAs (so raw `git show` returns identical config bytes).
		r.branch("pr-symlink-same-blob")
		r.git("update-index", "--cacheinfo", "120000,"+istioBlob+",mesh/peer-auth.yaml")
		r.git("update-index", "--cacheinfo", "120000,"+nginxBlob+",nginx/site.conf")
		r.git("commit", "-m", "replace mesh/peer-auth.yaml and nginx/site.conf with 120000 symlinks")
		r.git("checkout", "--force", "main")

		// Branch 2: replace regular files with real filesystem symlinks, and sanity-check
		// that ScanRepo skips mode 120000 symlinks (confirming why diffgate must reject them).
		r.branch("pr-symlink-os-links")
		if err := os.Remove(filepath.Join(r.dir, "mesh", "peer-auth.yaml")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(r.dir, "nginx", "site.conf")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(r.dir, "ssh", "sshd_config")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../outside/peer-auth.yaml", filepath.Join(r.dir, "mesh", "peer-auth.yaml")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../outside/site.conf", filepath.Join(r.dir, "nginx", "site.conf")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../outside/sshd_config", filepath.Join(r.dir, "ssh", "sshd_config")); err != nil {
			t.Fatal(err)
		}
		r.commitAll("replace configs with filesystem symlinks")

		scanRes, scanErr := scanner.ScanRepo(t.Context(), r.dir, polAll)
		if scanErr != nil {
			t.Fatalf("ScanRepo on symlinked branch: %v", scanErr)
		}
		if scanRes.FilesScanned != 0 {
			t.Fatalf("expected ScanRepo to skip all symlinked files, got FilesScanned=%d", scanRes.FilesScanned)
		}

		// Branch 3: delete original files and add identical-blob 120000 symlinks at new paths (R100 rename to symlink).
		r.branch("pr-rename-to-symlink")
		r.git("update-index", "--force-remove", "mesh/peer-auth.yaml", "nginx/site.conf", "ssh/sshd_config")
		r.git("update-index", "--add", "--cacheinfo", "120000,"+istioBlob+",mesh/peer-auth-link.yaml")
		r.git("update-index", "--add", "--cacheinfo", "120000,"+nginxBlob+",nginx/site-link.conf")
		r.git("update-index", "--add", "--cacheinfo", "120000,"+sshBlob+",ssh/sshd_config.link")
		r.git("commit", "-m", "rename regular files into 120000 symlinks")
		r.git("checkout", "--force", "main")

		// Check Branch 1 (in-place same-blob 120000 for mesh/peer-auth.yaml + nginx/site.conf).
		resHard1 := evalAndValidate(t, r.dir, "main..pr-symlink-same-blob", polHard)
		if resHard1.GateStatus != model.GateFail || countRegRule(resHard1.Regressions, policy.RuleGateHardeningRegression) < 2 {
			t.Fatalf("same-blob symlink (--pack hardening): expected GateFail with >=2 LATIS-GATE-004 (istio + nginx), got %+v", resHard1)
		}
		resPQC1 := evalAndValidate(t, r.dir, "main..pr-symlink-same-blob", polPQC)
		if resPQC1.GateStatus != model.GateFail || countRegRule(resPQC1.Regressions, policy.RuleGateTLSDowngrade) != 1 {
			t.Fatalf("same-blob symlink (--pack pqc): expected GateFail with 1 LATIS-GATE-001, got %+v", resPQC1)
		}
		resAll1 := evalAndValidate(t, r.dir, "main..pr-symlink-same-blob", polAll)
		if resAll1.GateStatus != model.GateFail ||
			countRegRule(resAll1.Regressions, policy.RuleGateTLSDowngrade) != 1 ||
			countRegRule(resAll1.Regressions, policy.RuleGateHardeningRegression) < 2 {
			t.Fatalf("same-blob symlink (--pack all): expected GateFail with LATIS-GATE-001 + >=2 LATIS-GATE-004, got %+v", resAll1)
		}

		// Check Branch 2 (filesystem symlinks replacing regular files in-place).
		resHard2 := evalAndValidate(t, r.dir, "main..pr-symlink-os-links", polHard)
		if resHard2.GateStatus != model.GateFail || countRegRule(resHard2.Regressions, policy.RuleGateHardeningRegression) < 2 {
			t.Fatalf("os-links (--pack hardening): expected GateFail with >=2 LATIS-GATE-004, got %+v", resHard2)
		}
		resPQC2 := evalAndValidate(t, r.dir, "main..pr-symlink-os-links", polPQC)
		if resPQC2.GateStatus != model.GateFail ||
			countRegRule(resPQC2.Regressions, policy.RuleGateTLSDowngrade) != 1 ||
			countRegRule(resPQC2.Regressions, policy.RuleGateSSHDowngrade) != 1 {
			t.Fatalf("os-links (--pack pqc): expected GateFail with LATIS-GATE-001 and LATIS-GATE-002, got %+v", resPQC2)
		}
		resAll2 := evalAndValidate(t, r.dir, "main..pr-symlink-os-links", polAll)
		if resAll2.GateStatus != model.GateFail ||
			countRegRule(resAll2.Regressions, policy.RuleGateTLSDowngrade) != 1 ||
			countRegRule(resAll2.Regressions, policy.RuleGateSSHDowngrade) != 1 ||
			countRegRule(resAll2.Regressions, policy.RuleGateHardeningRegression) < 2 {
			t.Fatalf("os-links (--pack all): expected GateFail with GATE-001, GATE-002, and >=2 GATE-004, got %+v", resAll2)
		}

		// Check Branch 3 (delete regular files + add identical-blob 120000 symlinks at new paths):
		// git reports D + A across typechanges, and hardening/all MUST fail with LATIS-GATE-004.
		for _, pol := range []policy.Policy{polHard, polAll} {
			resMoveLink := evalAndValidate(t, r.dir, "main..pr-rename-to-symlink", pol)
			if resMoveLink.GateStatus != model.GateFail || countRegRule(resMoveLink.Regressions, policy.RuleGateHardeningRegression) < 2 {
				t.Fatalf("pr-rename-to-symlink (pack=%s): expected GateFail with >=2 LATIS-GATE-004, got %+v", pol.Pack, resMoveLink)
			}
		}

		// Reverse direction: base has a mode 120000 symlink holding weak nginx config bytes (ignored by ScanRepo),
		// and PR converts it into a regular 100644 file -> MUST fail as newly introduced violations across all packs.
		r.git("checkout", "main")
		const weakNginx = "http {\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n    ssl_ecdh_curve prime256v1;\n    location / {\n      proxy_pass http://backend;\n    }\n  }\n}\n"
		r.write("nginx/weak.conf", weakNginx)
		r.git("add", "nginx/weak.conf")
		weakBlob := r.gitOutput("rev-parse", ":nginx/weak.conf")
		r.git("update-index", "--cacheinfo", "120000,"+weakBlob+",nginx/weak.conf")
		r.git("commit", "-m", "commit base symlink holding weak nginx bytes")
		r.git("checkout", "--force", "main")
		if err := os.Remove(filepath.Join(r.dir, "nginx", "weak.conf")); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		r.git("checkout", "-b", "pr-symlink-to-regular-weak")
		r.write("nginx/weak.conf", weakNginx)
		r.git("add", "nginx/weak.conf")
		r.git("commit", "-m", "convert weak symlink into regular 100644 file")

		resRevHard := evalAndValidate(t, r.dir, "main..pr-symlink-to-regular-weak", polHard)
		if resRevHard.GateStatus != model.GateFail || countRegRule(resRevHard.Regressions, policy.RuleGateHardeningRegression) == 0 {
			t.Fatalf("symlink->regular weak (--pack hardening): expected GateFail with LATIS-GATE-004, got %+v", resRevHard)
		}
		resRevPQC := evalAndValidate(t, r.dir, "main..pr-symlink-to-regular-weak", polPQC)
		if resRevPQC.GateStatus != model.GateFail || countRegRule(resRevPQC.Regressions, policy.RuleGateNewClassical) == 0 {
			t.Fatalf("symlink->regular weak (--pack pqc): expected GateFail with LATIS-GATE-003, got %+v", resRevPQC)
		}
		resRevAll := evalAndValidate(t, r.dir, "main..pr-symlink-to-regular-weak", polAll)
		if resRevAll.GateStatus != model.GateFail ||
			countRegRule(resRevAll.Regressions, policy.RuleGateNewClassical) == 0 ||
			countRegRule(resRevAll.Regressions, policy.RuleGateHardeningRegression) == 0 {
			t.Fatalf("symlink->regular weak (--pack all): expected GateFail with GATE-003 and GATE-004, got %+v", resRevAll)
		}
	})

	t.Run("nit9_cross_file_delta_skips_ignored_dirs_and_symlinks", func(t *testing.T) {
		r := newGitTestRepo(t)
		const legacyDockerfile = "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n"
		r.write("vendor/Dockerfile", legacyDockerfile)
		r.write("nginx/site.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		r.commitAll("base with ignored vendor Dockerfile and legacy nginx")

		// Add a mode 120000 symlink at deploy/Dockerfile.link holding the legacy Dockerfile blob bytes.
		legacyBlob := r.gitOutput("rev-parse", "main:vendor/Dockerfile")
		r.git("update-index", "--add", "--cacheinfo", "120000,"+legacyBlob+",deploy/Dockerfile.link")
		r.git("commit", "-m", "commit symlinked legacy Dockerfile on main")

		// Upgrade nginx/site.conf to PQC TLS 1.3; neither vendor/Dockerfile nor symlinked Dockerfile.link
		// should trigger a phantom LATIS-COMPAT-001 issue.
		r.git("checkout", "-b", "pr-upgrade-nginx-pqc")
		r.write("nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
		r.git("add", "nginx/site.conf")
		r.git("commit", "-m", "upgrade nginx to PQC TLS 1.3")

		res := evalAndValidate(t, r.dir, "main..pr-upgrade-nginx-pqc", polPQC)
		if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
			t.Fatalf("expected GatePass on PQC upgrade, got %+v", res)
		}
		if len(res.CompatIssues) != 0 {
			t.Fatalf("expected 0 cross-file compat issues when legacy Dockerfiles are in vendor/ or symlinks, got %+v", res.CompatIssues)
		}
	})

	t.Run("nit9_plan_quotes_base_branch_only_when_needed", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			pack       model.PackID
			finding    model.Finding
			baseBranch string
			wantDiff   string
		}{
			{
				name:       "normal_main_pqc_unquoted",
				pack:       model.PackPQC,
				finding:    model.Finding{RuleID: policy.RuleTLSKEX, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "prime256v1"},
				baseBranch: "main",
				wantDiff:   "latis diff . --range main..HEAD --fail-on-compat",
			},
			{
				name:       "normal_slash_branch_hardening_unquoted",
				pack:       model.PackHardening,
				finding:    model.Finding{RuleID: policy.RuleHardeningWAF, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "missing limit_req"},
				baseBranch: "harden/w1-access-controls",
				wantDiff:   "latis diff . --range harden/w1-access-controls..HEAD --pack hardening",
			},
			{
				name:       "metachar_branch_hardening_quoted",
				pack:       model.PackHardening,
				finding:    model.Finding{RuleID: policy.RuleHardeningWAF, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "missing limit_req"},
				baseBranch: "release/v1;id",
				wantDiff:   "latis diff . --range 'release/v1;id..HEAD' --pack hardening",
			},
			{
				name:       "space_branch_all_hardening_scope_quoted",
				pack:       model.PackAll,
				finding:    model.Finding{RuleID: policy.RuleHardeningAccess, File: "mesh/peer-auth.yaml", Line: 6, Severity: model.SeverityError, Message: "PERMISSIVE"},
				baseBranch: "release/my branch",
				wantDiff:   "latis diff . --range 'release/my branch..HEAD' --pack all --fail-on-compat",
			},
			{
				name:       "single_quote_branch_pqc_quoted",
				pack:       model.PackPQC,
				finding:    model.Finding{RuleID: policy.RuleTLSKEX, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "prime256v1"},
				baseBranch: "feat/a'b",
				wantDiff:   `latis diff . --range 'feat/a'\''b..HEAD' --fail-on-compat`,
			},
			{
				name:       "metachar_branch_all_pqc_scope_quoted",
				pack:       model.PackAll,
				finding:    model.Finding{RuleID: policy.RuleTLSKEX, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "prime256v1"},
				baseBranch: "feat/$(whoami)",
				wantDiff:   "latis diff . --range 'feat/$(whoami)..HEAD' --pack all --fail-on-compat",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := plan.Build(&model.ScanResult{
					Repo:           "acme",
					Policy:         string(policy.ProfileNSAHybrid2026),
					Pack:           tc.pack,
					ActiveFindings: []model.Finding{tc.finding},
				}, tc.baseBranch)
				if len(p.Steps) != 1 || len(p.Steps[0].VerifyCmds) == 0 {
					t.Fatalf("expected 1 step with verify cmds, got %+v", p.Steps)
				}
				if got := p.Steps[0].VerifyCmds[0]; got != tc.wantDiff {
					t.Fatalf("VerifyCmds[0] = %q, want %q", got, tc.wantDiff)
				}
			})
		}
	})
}
