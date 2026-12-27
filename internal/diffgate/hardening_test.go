package diffgate_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

var diffgateGitSkelDir string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "latis-diffgate-fixtures-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp diffgate fixtures: %v\n", err)
		os.Exit(1)
	}
	skelDir := filepath.Join(tmpDir, "git-skeleton")
	if err := os.MkdirAll(skelDir, 0o750); err != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "mkdir diffgate git skeleton: %v\n", err)
		os.Exit(1)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Test"},
		{"config", "user.email", "test@latis.sh"},
		{"config", "commit.gpgsign", "false"},
		{"config", "maintenance.auto", "false"},
		{"config", "gc.auto", "0"},
	} {
		cmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", skelDir}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, gErr := cmd.CombinedOutput(); gErr != nil {
			_ = os.RemoveAll(tmpDir)
			fmt.Fprintf(os.Stderr, "init diffgate git skeleton %v: %v\n%s", args, gErr, out)
			os.Exit(1)
		}
	}
	diffgateGitSkelDir = skelDir
	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func copyDiffgateGitSkeleton(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}
		return os.WriteFile(target, data, perm)
	})
}

type gitTestRepo struct {
	t   *testing.T
	dir string
}

func newGitTestRepo(t *testing.T) *gitTestRepo {
	t.Helper()
	dir := t.TempDir()
	if err := copyDiffgateGitSkeleton(diffgateGitSkelDir, dir); err != nil {
		t.Fatalf("copy diffgate git skeleton: %v", err)
	}
	return &gitTestRepo{t: t, dir: dir}
}

func (r *gitTestRepo) git(args ...string) {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), "git", append([]string{"-C", r.dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		r.t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func (r *gitTestRepo) write(rel, content string) {
	r.t.Helper()
	p := filepath.Join(r.dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *gitTestRepo) commitAll(msg string) {
	r.t.Helper()
	r.git("add", "-A")
	r.git("commit", "-m", msg)
}

func (r *gitTestRepo) branch(name string) {
	r.t.Helper()
	r.git("checkout", "main")
	r.git("checkout", "-b", name)
}

func policyWithPack(t *testing.T, pack model.PackID) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = pack
	return pol
}

func evalAndValidate(t *testing.T, repoDir, gitRange string, pol policy.Policy) *model.DiffResult {
	t.Helper()
	res, err := diffgate.EvaluateRange(t.Context(), repoDir, gitRange, pol)
	if err != nil {
		t.Fatalf("EvaluateRange(%s, pack=%s) failed: %v", gitRange, pol.EffectivePack(), err)
	}
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("DiffResult(%s, pack=%s) failed ValidateInvariants: %v\nres=%+v", gitRange, pol.EffectivePack(), err, res)
	}
	if res.Pack != pol.EffectivePack() {
		t.Fatalf("DiffResult(%s).Pack = %q, want %q", gitRange, res.Pack, pol.EffectivePack())
	}
	return res
}

func countRegRule(findings []model.Finding, rule model.RuleID) int {
	n := 0
	for _, f := range findings {
		if f.RuleID == rule {
			n++
		}
	}
	return n
}

func TestDiffGateHardeningCoreScenarios(t *testing.T) {
	t.Parallel()
	r := newGitTestRepo(t)

	const protectedNginx = `http {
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
	const strictIstio = `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: STRICT
`
	const restrictedSG = `resource "aws_security_group" "ssh_admin" {
  name = "ssh-admin"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
	const strictOpenAPI = `openapi: 3.0.3
info:
  title: Payments API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /payments:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                amount:
                  type: integer
`

	r.write("nginx/site.conf", protectedNginx)
	r.write("mesh/peer-auth.yaml", strictIstio)
	r.write("infra/sg.tf", restrictedSG)
	r.write("api/openapi.yaml", strictOpenAPI)
	r.write("deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	r.commitAll("base hardened repo")

	// Branch 1: remove Nginx limit_req while keeping PQC TLS intact.
	r.branch("pr-nginx-drop-ratelimit")
	r.write("nginx/site.conf", `http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      proxy_pass http://backend;
    }
  }
}
`)
	r.commitAll("drop nginx limit_req")

	// Branch 2: weaken Istio PeerAuthentication STRICT -> PERMISSIVE.
	r.branch("pr-istio-permissive")
	r.write("mesh/peer-auth.yaml", `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
spec:
  mtls:
    mode: PERMISSIVE
`)
	r.commitAll("weaken istio mtls")

	// Branch 3: open AWS Security Group port 22 to 0.0.0.0/0.
	r.branch("pr-sg-open-ssh")
	r.write("infra/sg.tf", `resource "aws_security_group" "ssh_admin" {
  name = "ssh-admin"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
	r.commitAll("open port 22 to internet")

	// Branch 4a: relax OpenAPI by removing additionalProperties: false.
	r.branch("pr-openapi-drop-additional-props")
	r.write("api/openapi.yaml", `openapi: 3.0.3
info:
  title: Payments API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /payments:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                amount:
                  type: integer
`)
	r.commitAll("drop openapi additionalProperties")

	// Branch 4b: relax OpenAPI by dropping top-level security.
	r.branch("pr-openapi-drop-security")
	r.write("api/openapi.yaml", `openapi: 3.0.3
info:
  title: Payments API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
paths:
  /payments:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                amount:
                  type: integer
`)
	r.commitAll("drop openapi security")

	// Branch 5: introduce brand-new unhardened public Nginx server and wildcard IAM policy.
	r.branch("pr-new-unhardened")
	r.write("nginx/public_new.conf", `http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      proxy_pass http://app;
    }
  }
}
`)
	r.write("iam/wildcard.tf", `resource "aws_iam_policy" "admin" {
  name = "admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
`)
	r.commitAll("add unhardened nginx and wildcard iam")

	// Branch 6: simultaneous PQC TLS downgrade AND hardening limit_req removal on the same file.
	r.branch("pr-both-pqc-and-hardening")
	r.write("nginx/site.conf", `http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve prime256v1:X25519;
    location / {
      proxy_pass http://backend;
    }
  }
}
`)
	r.commitAll("downgrade both tls and limit_req")

	// Branch 7: PQC-only regression (new classical ES256 JWT, no hardening issues).
	r.branch("pr-pqc-only-new-classical")
	r.write("python/token.py", "jwt.encode(claims, key, algorithm=\"ES256\")\n")
	r.commitAll("add classical es256")

	// Branch 8: delete standalone strict Istio PeerAuthentication file.
	r.branch("pr-delete-istio-peer-auth")
	r.git("rm", "mesh/peer-auth.yaml")
	r.commitAll("delete strict peer auth")

	polPQC := policyWithPack(t, model.PackPQC)
	polHard := policyWithPack(t, model.PackHardening)
	polAll := policyWithPack(t, model.PackAll)

	t.Run("nginx_limit_req_removal_pack_gating", func(t *testing.T) {
		// Under PackHardening: FAIL with exactly 1 LATIS-GATE-004 (duplicate new LATIS-HARD-001 suppressed) and empty CompatIssues.
		resHard := evalAndValidate(t, r.dir, "main..pr-nginx-drop-ratelimit", polHard)
		if resHard.GateStatus != model.GateFail || len(resHard.Regressions) != 1 || resHard.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
			t.Fatalf("PackHardening expected 1 LATIS-GATE-004, got %+v", resHard)
		}
		if len(resHard.CompatIssues) != 0 {
			t.Fatalf("PackHardening must not emit PQC compat issues, got %+v", resHard.CompatIssues)
		}

		// Under PackAll: FAIL with 1 LATIS-GATE-004 (no LATIS-GATE-001/003 since PQC TLS stayed intact).
		resAll := evalAndValidate(t, r.dir, "main..pr-nginx-drop-ratelimit", polAll)
		if resAll.GateStatus != model.GateFail || len(resAll.Regressions) != 1 || resAll.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
			t.Fatalf("PackAll expected 1 LATIS-GATE-004, got %+v", resAll)
		}

		// Under PackPQC: PASS (hardening-only change is ignored).
		resPQC := evalAndValidate(t, r.dir, "main..pr-nginx-drop-ratelimit", polPQC)
		if resPQC.GateStatus != model.GatePass || len(resPQC.Regressions) != 0 {
			t.Fatalf("PackPQC expected PASS for hardening-only change, got %+v", resPQC)
		}
	})

	t.Run("istio_strict_to_permissive_and_sg_open_port_22", func(t *testing.T) {
		resIstio := evalAndValidate(t, r.dir, "main..pr-istio-permissive", polHard)
		if resIstio.GateStatus != model.GateFail || len(resIstio.Regressions) != 1 || resIstio.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
			t.Fatalf("expected 1 LATIS-GATE-004 for Istio STRICT->PERMISSIVE (duplicate suppressed), got %+v", resIstio)
		}

		resSG := evalAndValidate(t, r.dir, "main..pr-sg-open-ssh", polHard)
		if resSG.GateStatus != model.GateFail || len(resSG.Regressions) != 1 || resSG.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
			t.Fatalf("expected 1 LATIS-GATE-004 for AWS SG 0.0.0.0/0 port 22 (duplicate suppressed), got %+v", resSG)
		}
	})

	t.Run("openapi_relaxation_schema_and_security", func(t *testing.T) {
		for _, branch := range []string{"pr-openapi-drop-additional-props", "pr-openapi-drop-security"} {
			res := evalAndValidate(t, r.dir, "main.."+branch, polHard)
			if res.GateStatus != model.GateFail || len(res.Regressions) == 0 || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != len(res.Regressions) {
				t.Fatalf("%s: expected only LATIS-GATE-004 regressions, got %+v", branch, res)
			}
		}
	})

	t.Run("new_unhardened_nginx_and_wildcard_iam", func(t *testing.T) {
		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-new-unhardened", pol)
			if res.GateStatus != model.GateFail {
				t.Fatalf("pack=%s: expected FAIL, got %+v", pol.Pack, res)
			}
			if countRegRule(res.Regressions, policy.RuleGateNewClassical) != 0 {
				t.Fatalf("pack=%s: must not emit LATIS-GATE-003 for hardening findings, got %+v", pol.Pack, res.Regressions)
			}
			if countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 2 {
				t.Fatalf("pack=%s: expected 2 LATIS-GATE-004 regressions (nginx + iam), got %+v", pol.Pack, res.Regressions)
			}
		}
	})

	t.Run("pack_all_catches_both_pqc_tls_and_hardening_together", func(t *testing.T) {
		res := evalAndValidate(t, r.dir, "main..pr-both-pqc-and-hardening", polAll)
		if res.GateStatus != model.GateFail {
			t.Fatalf("expected FAIL, got %+v", res)
		}
		if countRegRule(res.Regressions, policy.RuleGateTLSDowngrade) != 1 {
			t.Fatalf("expected 1 LATIS-GATE-001, got %+v", res.Regressions)
		}
		if countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected 1 LATIS-GATE-004, got %+v", res.Regressions)
		}
		if len(res.Regressions) != 2 {
			t.Fatalf("expected exactly 2 regressions (no duplicate new-finding gate rules), got %+v", res.Regressions)
		}
	})

	t.Run("pack_hardening_does_not_emit_pqc_gate_003", func(t *testing.T) {
		res := evalAndValidate(t, r.dir, "main..pr-pqc-only-new-classical", polHard)
		if res.GateStatus != model.GatePass || len(res.Regressions) != 0 || len(res.CompatIssues) != 0 {
			t.Fatalf("PackHardening must pass PQC-only classical crypto change, got %+v", res)
		}
	})

	t.Run("deleted_standalone_hardening_file_fails_gate", func(t *testing.T) {
		res := evalAndValidate(t, r.dir, "main..pr-delete-istio-peer-auth", polHard)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
			t.Fatalf("expected deleted strict PeerAuthentication to fail with 1 LATIS-GATE-004, got %+v", res)
		}
		if res.Regressions[0].File != "mesh/peer-auth.yaml" {
			t.Fatalf("expected regression file mesh/peer-auth.yaml, got %+v", res.Regressions[0])
		}
	})
}

func TestDiffGateHardeningTerraformCrossFileWAF(t *testing.T) {
	t.Parallel()
	r := newGitTestRepo(t)

	const albBase = `resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
}

resource "aws_lb" "api" {
  name               = "api-alb"
  load_balancer_type = "application"
  internal           = false
}
`
	const wafBase = `resource "aws_wafv2_web_acl_association" "public" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}

resource "aws_wafv2_web_acl_association" "api" {
  resource_arn = aws_lb.api.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`

	r.write("infra/alb.tf", albBase)
	r.write("infra/waf.tf", wafBase)
	r.commitAll("base cross-file alb + waf")

	// Branch 1 (bypass attempt): delete infra/waf.tf without editing infra/alb.tf.
	r.branch("pr-delete-waf-tf")
	r.git("rm", "infra/waf.tf")
	r.commitAll("delete waf.tf")

	// Branch 2 (partial bypass attempt): strip only one association in infra/waf.tf while keeping the other.
	r.branch("pr-strip-one-waf-assoc")
	r.write("infra/waf.tf", `resource "aws_wafv2_web_acl_association" "public" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
	r.commitAll("strip api alb waf association")

	// Branch 3 (false-positive guard): unrelated edit to infra/alb.tf while infra/waf.tf still protects both ALBs.
	r.branch("pr-alb-unrelated-edit")
	r.write("infra/alb.tf", `resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
  enable_http2       = true
}

resource "aws_lb" "api" {
  name               = "api-alb"
  load_balancer_type = "application"
  internal           = false
}
`)
	r.commitAll("unrelated edit to alb.tf")

	// Branch 4 (false-positive guard): add a new ALB in infra/alb.tf AND protect it in infra/waf.tf in the same PR.
	r.branch("pr-add-protected-alb")
	r.write("infra/alb.tf", albBase+`
resource "aws_lb" "edge" {
  name               = "edge-alb"
  load_balancer_type = "application"
  internal           = false
}
`)
	r.write("infra/waf.tf", wafBase+`
resource "aws_wafv2_web_acl_association" "edge" {
  resource_arn = aws_lb.edge.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
	r.commitAll("add protected edge alb")

	polHard := policyWithPack(t, model.PackHardening)
	polAll := policyWithPack(t, model.PackAll)

	t.Run("deleting_waf_tf_fails_gate_with_alb_regressions", func(t *testing.T) {
		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-delete-waf-tf", pol)
			if res.GateStatus != model.GateFail {
				t.Fatalf("pack=%s: expected FAIL when waf.tf deleted, got %+v", pol.Pack, res)
			}
			if countRegRule(res.Regressions, policy.RuleGateHardeningRegression) == 0 {
				t.Fatalf("pack=%s: expected LATIS-GATE-004 regressions, got %+v", pol.Pack, res.Regressions)
			}
			if countRegRule(res.Regressions, policy.RuleGateNewClassical) != 0 {
				t.Fatalf("pack=%s: unexpected LATIS-GATE-003 on TF WAF deletion: %+v", pol.Pack, res.Regressions)
			}
			hasALBRegression := false
			for _, reg := range res.Regressions {
				if reg.File == "infra/alb.tf" && reg.RuleID == policy.RuleGateHardeningRegression {
					hasALBRegression = true
				}
			}
			if !hasALBRegression {
				t.Fatalf("pack=%s: expected cross-file LATIS-GATE-004 on infra/alb.tf, got %+v", pol.Pack, res.Regressions)
			}
		}
	})

	t.Run("partial_waf_association_strip_fails_gate", func(t *testing.T) {
		res := evalAndValidate(t, r.dir, "main..pr-strip-one-waf-assoc", polHard)
		if res.GateStatus != model.GateFail || len(res.Regressions) != 1 {
			t.Fatalf("expected 1 LATIS-GATE-004 for unprotected aws_lb.api, got %+v", res)
		}
		if res.Regressions[0].RuleID != policy.RuleGateHardeningRegression || res.Regressions[0].File != "infra/alb.tf" {
			t.Fatalf("unexpected regression: %+v", res.Regressions[0])
		}
	})

	t.Run("unrelated_alb_edit_with_sibling_waf_passes", func(t *testing.T) {
		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-alb-unrelated-edit", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: unrelated alb.tf edit with sibling waf.tf must PASS, got %+v", pol.Pack, res)
			}
		}
	})

	t.Run("adding_new_alb_with_sibling_waf_association_passes", func(t *testing.T) {
		res := evalAndValidate(t, r.dir, "main..pr-add-protected-alb", polHard)
		if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
			t.Fatalf("adding protected ALB + sibling WAF association must PASS, got %+v", res)
		}
	})
}

func TestDiffGateHardeningTerraformUnifiedModuleScopeAndRenames(t *testing.T) {
	t.Parallel()
	t.Run("intra_module_waf_refactor_from_lb_to_waf_tf_passes", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("infra/lb.tf", `resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
}

resource "aws_wafv2_web_acl_association" "public" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
		r.commitAll("base inline alb + waf")

		// Move aws_wafv2_web_acl_association from infra/lb.tf into infra/waf.tf in the SAME directory.
		r.branch("pr-refactor-waf-same-dir")
		r.write("infra/lb.tf", `resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
}
`)
		r.write("infra/waf.tf", `resource "aws_wafv2_web_acl_association" "public" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
		r.commitAll("split waf association into sibling waf.tf")

		for _, pack := range []model.PackID{model.PackHardening, model.PackAll} {
			res := evalAndValidate(t, r.dir, "main..pr-refactor-waf-same-dir", policyWithPack(t, pack))
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: intra-module WAF refactor must PASS with 0 regressions, got %+v", pack, res)
			}
		}
	})

	t.Run("cross_module_rename_of_waf_tf_exposes_old_dir_alb_and_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("modA/alb.tf", `resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
}
`)
		r.write("modA/waf.tf", `resource "aws_wafv2_web_acl_association" "public" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
		r.write("modB/placeholder.tf", "# modB\n")
		r.commitAll("base modA with alb + waf")

		// Pure rename modA/waf.tf -> modB/waf.tf without editing modA/alb.tf.
		r.branch("pr-move-waf-cross-module")
		r.git("mv", "modA/waf.tf", "modB/waf.tf")
		r.commitAll("move waf.tf from modA to modB")

		for _, pack := range []model.PackID{model.PackHardening, model.PackAll} {
			res := evalAndValidate(t, r.dir, "main..pr-move-waf-cross-module", policyWithPack(t, pack))
			if res.GateStatus != model.GateFail {
				t.Fatalf("pack=%s: expected FAIL when modA/waf.tf renamed to modB/waf.tf, got %+v", pack, res)
			}
			hasOldDirALBReg := false
			for _, reg := range res.Regressions {
				if reg.File == "modA/alb.tf" && reg.RuleID == policy.RuleGateHardeningRegression {
					hasOldDirALBReg = true
				}
			}
			if !hasOldDirALBReg {
				t.Fatalf("pack=%s: expected LATIS-GATE-004 on modA/alb.tf after cross-module rename, got %+v", pack, res.Regressions)
			}
		}
	})

	t.Run("deleting_all_positive_controls_in_terraform_module_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("infra/sg.tf", `resource "aws_security_group" "admin" {
  name = "admin"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`)
		r.write("infra/waf.tf", `resource "aws_wafv2_web_acl_association" "edge" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
		r.commitAll("base hardened terraform module")

		r.branch("pr-delete-all-tf-controls")
		r.git("rm", "infra/sg.tf", "infra/waf.tf")
		r.commitAll("delete hardened sg and waf files")

		res := evalAndValidate(t, r.dir, "main..pr-delete-all-tf-controls", policyWithPack(t, model.PackHardening))
		if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 2 {
			t.Fatalf("expected 2 LATIS-GATE-004 module posture removals (WAF + access), got %+v", res)
		}
	})

	t.Run("cancelled_context_fails_closed_with_error", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("infra/sg.tf", "# base\n")
		r.commitAll("base")
		r.branch("pr-edit")
		r.write("infra/sg.tf", "# changed\n")
		r.commitAll("edit")

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := diffgate.EvaluateRange(canceledCtx, r.dir, "main..pr-edit", policyWithPack(t, model.PackHardening)); err == nil {
			t.Fatal("expected EvaluateRange to fail closed on cancelled context")
		}
	})
}

func TestDiffGateHardeningFeedbackWaiverAndInlineExemptionTrust(t *testing.T) {
	t.Parallel()
	const unhardenedNginx = `http {
  server {
    listen 443 ssl;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	const inlineExemptedNginx = `http {
  server { # latis-exempt: self-approved bypass
    listen 443 ssl;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	const unhardenedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	const inlineExemptedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress { # latis-exempt: self-approved sg bypass
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	polHard := policyWithPack(t, model.PackHardening)

	var assets []model.Asset
	posture, _ := scanner.ScanFileBytes("nginx/site.conf", []byte(unhardenedNginx), polHard, &assets)
	if len(posture.Findings) != 1 {
		t.Fatalf("expected 1 hardening finding on nginx/site.conf, got %+v", posture.Findings)
	}
	targetFinding := posture.Findings[0]

	t.Run("pr_added_or_working_tree_waiver_is_rejected_while_base_committed_waiver_passes", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# test\n")
		r.commitAll("base without waiver")

		// Branch 1: PR introduces unhardened nginx AND tries to self-waive in .latis/feedback.json in the same PR.
		r.branch("pr-self-waive")
		r.write("nginx/site.conf", unhardenedNginx)
		ledger := &policy.FeedbackLedger{Version: "1"}
		if err := ledger.Upsert(policy.FeedbackEntry{
			Fingerprint: targetFinding.Fingerprint,
			RuleID:      targetFinding.RuleID,
			File:        targetFinding.File,
			Status:      model.FeedbackFalsePos,
			Reason:      "Self-waived inside PR",
			UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
		}); err != nil {
			t.Fatalf("Upsert feedback: %v", err)
		}
		if err := ledger.Save(r.dir); err != nil {
			t.Fatalf("Save feedback: %v", err)
		}
		r.commitAll("add unhardened nginx with PR self-waiver")

		// PR-only .latis/feedback.json waiver MUST be rejected (hardening trusts only baseRef ledger).
		resPRWaiver := evalAndValidate(t, r.dir, "main..pr-self-waive", polHard)
		if resPRWaiver.GateStatus != model.GateFail || countRegRule(resPRWaiver.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected PR-only feedback waiver to be REJECTED with 1 LATIS-GATE-004, got %+v", resPRWaiver)
		}

		// Working-tree uncommitted waiver on main checkout must ALSO be rejected.
		r.git("checkout", "main")
		if err := ledger.Save(r.dir); err != nil {
			t.Fatalf("Save working-tree feedback: %v", err)
		}
		resWorkingTree := evalAndValidate(t, r.dir, "main..pr-self-waive", polHard)
		if resWorkingTree.GateStatus != model.GateFail || countRegRule(resWorkingTree.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected uncommitted working-tree waiver to be REJECTED, got %+v", resWorkingTree)
		}

		// Commit the waiver on main (baseRef) and open a branch introducing the waived nginx config -> PASS.
		r.commitAll("commit trusted base waiver")
		r.branch("pr-waived-from-base")
		r.write("nginx/site.conf", unhardenedNginx)
		r.commitAll("add nginx waived on base")

		resBaseWaived := evalAndValidate(t, r.dir, "main..pr-waived-from-base", polHard)
		if resBaseWaived.GateStatus != model.GatePass || len(resBaseWaived.Regressions) != 0 {
			t.Fatalf("expected base-ref committed waiver to PASS, got %+v", resBaseWaived)
		}
	})

	t.Run("malformed_base_ref_feedback_ledger_fails_closed", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write(".latis/feedback.json", "{invalid-json")
		r.commitAll("base with malformed feedback ledger")

		r.branch("pr-change")
		r.write("README.md", "updated\n")
		r.commitAll("unrelated edit")

		if _, err := diffgate.EvaluateRange(t.Context(), r.dir, "main..pr-change", polHard); err == nil {
			t.Fatal("expected malformed base-ref .latis/feedback.json to return error")
		}
	})

	t.Run("new_inline_hardening_exemptions_rejected_in_nginx_and_terraform_while_base_exemptions_preserved", func(t *testing.T) {
		// Sanity-check that the scanner truly marks both fixtures as Exempted=true so
		// this test proves diffgate catches real inline-exemption bypass attempts.
		var checkAssets []model.Asset
		nginxExemptP, _ := scanner.ScanFileBytes("nginx/site.conf", []byte(inlineExemptedNginx), polHard, &checkAssets)
		if len(nginxExemptP.Findings) != 1 || !nginxExemptP.Findings[0].Exempted {
			t.Fatalf("expected inlineExemptedNginx to produce 1 Exempted finding, got %+v", nginxExemptP.Findings)
		}
		sgExemptP, _ := scanner.ScanFileBytes("infra/db_sg.tf", []byte(inlineExemptedSG), polHard, &checkAssets)
		if len(sgExemptP.Findings) != 1 || !sgExemptP.Findings[0].Exempted {
			t.Fatalf("expected inlineExemptedSG to produce 1 Exempted finding, got %+v", sgExemptP.Findings)
		}

		r := newGitTestRepo(t)
		r.write("nginx/preapproved.conf", `http {
  server { # latis-exempt: pre-approved on base
    listen 443 ssl;
    location / {
      proxy_pass http://backend;
    }
  }
}
`)
		r.write("infra/preapproved_sg.tf", `resource "aws_security_group" "legacy" {
  name = "legacy-sg"
  ingress { # latis-exempt: pre-approved legacy db
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
		r.commitAll("base with pre-approved inline exemptions")

		// Branch 1: Add brand-new unhardened nginx masked with inline # latis-exempt: -> FAIL.
		r.branch("pr-new-nginx-inline-exempt")
		r.write("nginx/site.conf", inlineExemptedNginx)
		r.commitAll("add nginx with inline exemption")

		resNginx := evalAndValidate(t, r.dir, "main..pr-new-nginx-inline-exempt", polHard)
		if resNginx.GateStatus != model.GateFail || countRegRule(resNginx.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected new inline nginx hardening exemption to FAIL with 1 LATIS-GATE-004, got %+v", resNginx)
		}
		if !strings.Contains(resNginx.Regressions[0].Message, "New inline hardening exemption") {
			t.Fatalf("expected new inline hardening exemption message, got %q", resNginx.Regressions[0].Message)
		}

		// Branch 2: Add brand-new wildcard SG in Terraform masked with inline # latis-exempt: -> FAIL.
		r.branch("pr-new-tf-inline-exempt")
		r.write("infra/db_sg.tf", inlineExemptedSG)
		r.commitAll("add terraform sg with inline exemption")

		resTF := evalAndValidate(t, r.dir, "main..pr-new-tf-inline-exempt", polHard)
		if resTF.GateStatus != model.GateFail || countRegRule(resTF.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected new inline Terraform hardening exemption to FAIL with 1 LATIS-GATE-004, got %+v", resTF)
		}
		if !strings.Contains(resTF.Regressions[0].Message, "New inline hardening exemption") {
			t.Fatalf("expected new inline hardening exemption message on TF, got %q", resTF.Regressions[0].Message)
		}

		// Branch 3: Unrelated edits to files whose inline exemptions were ALREADY on baseRef -> PASS.
		r.branch("pr-unrelated-edit-keep-base-exemptions")
		r.write("nginx/preapproved.conf", `http {
  # harmless comment
  server { # latis-exempt: pre-approved on base
    listen 443 ssl;
    location / {
      proxy_pass http://backend;
    }
  }
}
`)
		r.write("infra/preapproved_sg.tf", `# harmless comment
resource "aws_security_group" "legacy" {
  name = "legacy-sg"
  ingress { # latis-exempt: pre-approved legacy db
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
		r.commitAll("unrelated edit preserving base inline exemptions")

		resPreapproved := evalAndValidate(t, r.dir, "main..pr-unrelated-edit-keep-base-exemptions", polHard)
		if resPreapproved.GateStatus != model.GatePass || len(resPreapproved.Regressions) != 0 {
			t.Fatalf("expected pre-approved base inline exemptions to PASS on unrelated edit, got %+v", resPreapproved)
		}

		// Branch 4: Existing unexempted SG finding on baseRef masked in PR with inline # latis-exempt: -> FAIL.
		r.git("checkout", "main")
		r.write("infra/unexempted_sg.tf", unhardenedSG)
		r.commitAll("base with unexempted sg")
		r.branch("pr-mask-existing-sg")
		r.write("infra/unexempted_sg.tf", inlineExemptedSG)
		r.commitAll("mask existing sg with inline exemption")

		resMask := evalAndValidate(t, r.dir, "main..pr-mask-existing-sg", polHard)
		if resMask.GateStatus != model.GateFail || countRegRule(resMask.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected masking existing SG with new inline exemption to FAIL, got %+v", resMask)
		}
	})
}

func TestDiffGateBrokenOpenAPIFailsClosedAndDisclosesParseError(t *testing.T) {
	t.Parallel()
	polHard := policyWithPack(t, model.PackHardening)

	r := newGitTestRepo(t)
	r.write("README.md", "# base\n")
	r.commitAll("base")

	r.branch("pr-broken-openapi")
	r.write("openapi.json", `{"openapi":"3.0.3","paths":{broken`)
	r.commitAll("add broken openapi.json")

	res := evalAndValidate(t, r.dir, "main..pr-broken-openapi", polHard)
	if res.GateStatus != model.GateFail || res.Decision != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) != 1 {
		t.Fatalf("expected broken openapi.json to fail hardening diff gate, got %+v", res)
	}
	if res.ParseErrors != 1 || len(res.ParseErrorFiles) != 1 || res.ParseErrorFiles[0] != "openapi.json" {
		t.Fatalf("expected ParseErrors=1 ([openapi.json]), got %d (%v)", res.ParseErrors, res.ParseErrorFiles)
	}
}

func TestDiffGateOversizedBaseTerraformFileFailsClosed(t *testing.T) {
	t.Parallel()
	polHard := policyWithPack(t, model.PackHardening)

	oversizedBaseWAF := `resource "aws_wafv2_web_acl_association" "edge" {
  resource_arn = aws_lb.edge.arn
  web_acl_arn  = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/abc"
}
# ` + strings.Repeat("a", scanner.MaxFileBytes+64*1024) + "\n"

	albTF := `resource "aws_lb" "edge" {
  name               = "edge-alb"
  load_balancer_type = "application"
  internal           = false
}
`

	r := newGitTestRepo(t)
	r.write("infra/waf.tf", oversizedBaseWAF)
	r.write("infra/alb.tf", albTF)
	r.commitAll("base with >2 MiB waf.tf in terraform dir")

	// Shrink >2 MiB base waf.tf below 2 MiB while touching sibling alb.tf so
	// headSkipped is empty and baseSkipped in evaluateTerraformHardeningDelta
	// (plus evaluateRangeAt) must fail closed on the unread base .tf file.
	r.branch("pr-shrink-base-tf")
	r.write("infra/waf.tf", "# emptied waf.tf\n")
	r.write("infra/alb.tf", albTF+"# sibling edit\n")
	r.commitAll("shrink >2 MiB base waf.tf and edit sibling alb.tf")

	res := evalAndValidate(t, r.dir, "main..pr-shrink-base-tf", polHard)
	if res.Decision != model.GateFail {
		t.Fatalf("expected Decision=FAIL when >2 MiB base .tf file exists in changed dir, got Decision=%s GateStatus=%s", res.Decision, res.GateStatus)
	}
	if res.SizeSkipped < 1 {
		t.Fatalf("expected SizeSkipped >= 1 for >2 MiB base .tf file, got %d (%v)", res.SizeSkipped, res.SizeSkippedFiles)
	}
	foundWAF := false
	for _, p := range res.SizeSkippedFiles {
		if p == "infra/waf.tf" {
			foundWAF = true
			break
		}
	}
	if !foundWAF {
		t.Fatalf("expected infra/waf.tf in SizeSkippedFiles, got %v", res.SizeSkippedFiles)
	}
}
