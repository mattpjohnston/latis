package diffgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

type gitTestRepo struct {
	t   *testing.T
	dir string
}

func newGitTestRepo(t *testing.T) *gitTestRepo {
	t.Helper()
	r := &gitTestRepo{t: t, dir: t.TempDir()}
	r.git("init", "-b", "main")
	r.git("config", "user.name", "Test")
	r.git("config", "user.email", "test@latis.sh")
	return r
}

func (r *gitTestRepo) git(args ...string) {
	r.t.Helper()
	cmd := exec.CommandContext(r.t.Context(), "git", append([]string{"-C", r.dir}, args...)...)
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
			if res.GateStatus != model.GateFail || len(res.Regressions) != 1 || res.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
				t.Fatalf("%s: expected 1 LATIS-GATE-004 (duplicate suppressed), got %+v", branch, res)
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

func TestDiffGateHardeningFeedbackWaiverSuppressesNewFinding(t *testing.T) {
	r := newGitTestRepo(t)
	r.write("README.md", "# test\n")
	r.commitAll("base")

	r.branch("pr-new-nginx")
	r.write("nginx/site.conf", `http {
  server {
    listen 443 ssl;
    location / {
      proxy_pass http://backend;
    }
  }
}
`)
	r.commitAll("add unhardened nginx")

	polHard := policyWithPack(t, model.PackHardening)

	// Without waiver: fails with LATIS-GATE-004.
	resFail := evalAndValidate(t, r.dir, "main..pr-new-nginx", polHard)
	if resFail.GateStatus != model.GateFail || len(resFail.Regressions) != 1 {
		t.Fatalf("expected FAIL before waiver, got %+v", resFail)
	}

	// Waive the underlying LATIS-HARD-001 finding in .latis/feedback.json.
	const nginxCfg = `http {
  server {
    listen 443 ssl;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	var assets []model.Asset
	posture, _ := scanner.ScanFileBytes("nginx/site.conf", []byte(nginxCfg), polHard, &assets)
	if len(posture.Findings) != 1 {
		t.Fatalf("expected 1 hardening finding on nginx/site.conf, got %+v", posture.Findings)
	}
	ledger, err := policy.LoadFeedback(r.dir)
	if err != nil {
		t.Fatalf("LoadFeedback: %v", err)
	}
	if err := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: posture.Findings[0].Fingerprint,
		RuleID:      posture.Findings[0].RuleID,
		File:        posture.Findings[0].File,
		Status:      model.FeedbackFalsePos,
		Reason:      "Fronted by external Cloudflare WAF",
		UpdatedAt:   time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("Upsert feedback: %v", err)
	}
	if err := ledger.Save(r.dir); err != nil {
		t.Fatalf("Save feedback: %v", err)
	}

	resWaived := evalAndValidate(t, r.dir, "main..pr-new-nginx", polHard)
	if resWaived.GateStatus != model.GatePass || len(resWaived.Regressions) != 0 {
		t.Fatalf("expected waived new hardening finding to PASS, got %+v", resWaived)
	}
}
