package diffgate_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestDiffGateHardeningLoop5(t *testing.T) {
	t.Parallel()
	polPQC := policyWithPack(t, model.PackPQC)
	polHard := policyWithPack(t, model.PackHardening)
	polAll := policyWithPack(t, model.PackAll)

	const strictIstio = `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
`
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

	t.Run("b15_rename_non_tf_hardened_files_to_hcl_or_tf_fails_gate", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("mesh/peer-auth.yaml", strictIstio)
		r.write("nginx/site.conf", protectedNginx)
		r.write("api/openapi.yaml", strictOpenAPI)
		r.write("infra/sg.tf", restrictedSG)
		r.write("notes/dummy.txt", "placeholder\n")
		r.commitAll("base hardened configs")

		r.branch("pr-mv-istio-to-hcl")
		r.git("mv", "mesh/peer-auth.yaml", "mesh/peer-auth.hcl")
		r.commitAll("rename peer-auth.yaml to .hcl")

		r.branch("pr-mv-nginx-to-tf")
		r.git("mv", "nginx/site.conf", "infra/site.tf")
		r.commitAll("rename nginx/site.conf to infra/site.tf")

		r.branch("pr-mv-openapi-to-hcl")
		r.git("mv", "api/openapi.yaml", "api/openapi.hcl")
		r.commitAll("rename openapi.yaml to .hcl")

		r.branch("pr-mv-tf-to-hcl")
		r.git("mv", "infra/sg.tf", "infra/sg.hcl")
		r.commitAll("rename infra/sg.tf to .hcl")

		r.branch("pr-mv-force-overwrite")
		r.git("mv", "-f", "mesh/peer-auth.yaml", "notes/dummy.txt")
		r.commitAll("overwrite dummy.txt with peer-auth.yaml")

		for _, branch := range []string{
			"pr-mv-istio-to-hcl",
			"pr-mv-nginx-to-tf",
			"pr-mv-openapi-to-hcl",
			"pr-mv-tf-to-hcl",
			"pr-mv-force-overwrite",
		} {
			for _, pol := range []policy.Policy{polHard, polAll} {
				res := evalAndValidate(t, r.dir, "main.."+branch, pol)
				if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) == 0 {
					t.Fatalf("branch=%s pack=%s: expected GateFail with LATIS-GATE-004, got %+v", branch, pol.Pack, res)
				}
			}
		}
	})

	t.Run("b15_move_hardened_configs_into_ignored_or_test_paths_fails_gate", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("mesh/peer-auth.yaml", strictIstio)
		r.write("nginx/site.conf", protectedNginx)
		r.write("infra/sg.tf", restrictedSG)
		r.write("test/fixture.conf", protectedNginx)
		r.commitAll("base hardened configs and test fixture")

		mkdir := func(rel string) {
			t.Helper()
			if err := os.MkdirAll(filepath.Join(r.dir, filepath.FromSlash(rel)), 0o750); err != nil {
				t.Fatal(err)
			}
		}

		r.branch("pr-mv-istio-to-latis")
		mkdir(".latis")
		r.git("mv", "mesh/peer-auth.yaml", ".latis/peer-auth.yaml")
		r.commitAll("hide peer-auth in .latis/")

		r.branch("pr-mv-nginx-to-vendor")
		mkdir("vendor")
		r.git("mv", "nginx/site.conf", "vendor/site.conf")
		r.commitAll("hide nginx config in vendor/")

		r.branch("pr-mv-nginx-to-test")
		mkdir("test")
		r.git("mv", "nginx/site.conf", "test/site.conf")
		r.commitAll("hide nginx config in test/")

		r.branch("pr-mv-tf-to-vendor")
		mkdir("vendor")
		r.git("mv", "infra/sg.tf", "vendor/sg.tf")
		r.commitAll("hide sg.tf in vendor/")

		r.branch("pr-mv-tf-to-test-prefix")
		r.git("mv", "infra/sg.tf", "infra/test_sg.tf")
		r.commitAll("hide sg.tf behind test_ prefix in same dir")

		r.branch("pr-delete-existing-test-fixture")
		r.git("rm", "test/fixture.conf")
		r.commitAll("delete existing test fixture")

		for _, branch := range []string{
			"pr-mv-istio-to-latis",
			"pr-mv-nginx-to-vendor",
			"pr-mv-nginx-to-test",
			"pr-mv-tf-to-vendor",
			"pr-mv-tf-to-test-prefix",
		} {
			for _, pol := range []policy.Policy{polHard, polAll} {
				res := evalAndValidate(t, r.dir, "main.."+branch, pol)
				if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) == 0 {
					t.Fatalf("branch=%s pack=%s: expected GateFail with LATIS-GATE-004, got %+v", branch, pol.Pack, res)
				}
			}
		}

		// Deleting an already-test fixture under default !FlagTestFiles must not falsely fail.
		resFixture := evalAndValidate(t, r.dir, "main..pr-delete-existing-test-fixture", polHard)
		if resFixture.GateStatus != model.GatePass || len(resFixture.Regressions) != 0 {
			t.Fatalf("deleting test fixture under !FlagTestFiles must PASS, got %+v", resFixture)
		}

		// With FlagTestFiles=true, vendor/ is still out-of-scope (must fail), while test/ is in-scope (pure move passes).
		polHardTests := polHard
		polHardTests.FlagTestFiles = true
		resVendorWithTests := evalAndValidate(t, r.dir, "main..pr-mv-nginx-to-vendor", polHardTests)
		if resVendorWithTests.GateStatus != model.GateFail || countRegRule(resVendorWithTests.Regressions, policy.RuleGateHardeningRegression) == 0 {
			t.Fatalf("FlagTestFiles=true must still reject moving nginx config to vendor/, got %+v", resVendorWithTests)
		}
		resTestWithTests := evalAndValidate(t, r.dir, "main..pr-mv-nginx-to-test", polHardTests)
		if resTestWithTests.GateStatus != model.GatePass || len(resTestWithTests.Regressions) != 0 {
			t.Fatalf("FlagTestFiles=true pure move to test/ should PASS, got %+v", resTestWithTests)
		}
	})

	t.Run("b17_default_pqc_preserves_distinct_line_gate_003_regressions", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "# service\n")
		r.commitAll("base")

		r.branch("pr-two-es256-lines")
		r.write("auth.py", "import jwt\nt1 = jwt.encode({\"sub\": \"a\"}, key, algorithm=\"ES256\")\nt2 = jwt.encode({\"sub\": \"b\"}, key, algorithm=\"ES256\")\n")
		r.commitAll("add two ES256 jwt.encode calls")

		for _, pol := range []policy.Policy{polPQC, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-two-es256-lines", pol)
			if res.GateStatus != model.GateFail {
				t.Fatalf("pack=%s: expected GateFail, got %+v", pol.Pack, res)
			}
			gotCount := countRegRule(res.Regressions, policy.RuleGateNewClassical)
			if gotCount != 2 {
				t.Fatalf("pack=%s: expected 2 LATIS-GATE-003 regressions (lines 2 and 3), got %d: %+v", pol.Pack, gotCount, res.Regressions)
			}
			lines := map[int]bool{}
			for _, reg := range res.Regressions {
				if reg.RuleID == policy.RuleGateNewClassical {
					lines[reg.Line] = true
				}
			}
			if !lines[2] || !lines[3] {
				t.Fatalf("pack=%s: expected LATIS-GATE-003 on lines 2 and 3, got %+v", pol.Pack, res.Regressions)
			}
		}
	})

	t.Run("b7_terraform_cross_file_decoy_acl_revokes_waf_assoc_control", func(t *testing.T) {
		const enforcingACL = `resource "aws_wafv2_web_acl" "shared" {
  name  = "shared-waf"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "block-bad"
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
      metric_name                = "block-bad"
      sampled_requests_enabled   = true
    }
  }
}
`
		const decoyACL = `resource "aws_wafv2_web_acl" "shared" {
  name  = "shared-waf"
  scope = "REGIONAL"

  default_action {
    allow {}
  }
}
`
		const assocTF = `variable "prod_alb_arn" {
  type     = string
  nullable = false
  default  = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod/1234567890abcdef"
}

resource "aws_wafv2_web_acl_association" "prod" {
  resource_arn = var.prod_alb_arn
  web_acl_arn  = aws_wafv2_web_acl.shared.arn
}
`
		// Sanity-check that base earns a positive WAF control and decoy revokes it under ScanFileBytesInModule.
		var checkAssets []model.Asset
		baseFP, _ := scanner.ScanFileBytesInModule("wafonly/assoc.tf", map[string][]byte{
			"wafonly/acl.tf":   []byte(enforcingACL),
			"wafonly/assoc.tf": []byte(assocTF),
		}, polHard, &checkAssets)
		if !baseFP.Hardening.HasWAFOrRateLimit || len(baseFP.Hardening.WAFControls) == 0 {
			t.Fatalf("expected base wafonly/assoc.tf to earn positive WAF control, got %+v", baseFP.Hardening)
		}
		headFP, _ := scanner.ScanFileBytesInModule("wafonly/assoc.tf", map[string][]byte{
			"wafonly/acl.tf":   []byte(decoyACL),
			"wafonly/assoc.tf": []byte(assocTF),
		}, polHard, &checkAssets)
		if headFP.Hardening.HasWAFOrRateLimit || len(headFP.Hardening.WAFControls) != 0 {
			t.Fatalf("expected decoy wafonly/acl.tf to revoke wafonly/assoc.tf WAF control, got %+v", headFP.Hardening)
		}

		r := newGitTestRepo(t)
		r.write("wafonly/acl.tf", enforcingACL)
		r.write("wafonly/assoc.tf", assocTF)
		r.commitAll("base cross-file enforcing waf acl + assoc")

		// Strip all rules from wafonly/acl.tf without touching wafonly/assoc.tf.
		r.branch("pr-strip-acl-rules")
		r.write("wafonly/acl.tf", decoyACL)
		r.commitAll("strip rules from shared web acl into decoy")

		// Benign edit keeping rules intact must still pass.
		r.branch("pr-benign-acl-edit")
		r.write("wafonly/acl.tf", `# updated description
resource "aws_wafv2_web_acl" "shared" {
  name  = "shared-waf"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "block-bad"
    priority = 1
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = 2000
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "block-bad"
      sampled_requests_enabled   = true
    }
  }
}
`)
		r.commitAll("adjust rate limit while preserving enforcing rule")

		for _, pol := range []policy.Policy{polHard, polAll} {
			resStrip := evalAndValidate(t, r.dir, "main..pr-strip-acl-rules", pol)
			if resStrip.GateStatus != model.GateFail || countRegRule(resStrip.Regressions, policy.RuleGateHardeningRegression) == 0 {
				t.Fatalf("pack=%s: stripping rules from cross-file acl.tf must FAIL with LATIS-GATE-004, got %+v", pol.Pack, resStrip)
			}

			resBenign := evalAndValidate(t, r.dir, "main..pr-benign-acl-edit", pol)
			if resBenign.GateStatus != model.GatePass || len(resBenign.Regressions) != 0 {
				t.Fatalf("pack=%s: benign edit preserving enforcing rule must PASS, got %+v", pol.Pack, resBenign)
			}
		}
	})
}
