package diffgate_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestDiffGateHardeningLoop4(t *testing.T) {
	t.Parallel()
	polPQC := policyWithPack(t, model.PackPQC)
	polHard := policyWithPack(t, model.PackHardening)
	polAll := policyWithPack(t, model.PackAll)

	t.Run("b7_nginx_delete_ssl_verify_client_while_auth_request_remains", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("nginx/site.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    ssl_verify_client on;
    location / {
      limit_req zone=api burst=10 nodelay;
      proxy_pass http://svc-a;
    }
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    location / {
      limit_req zone=api burst=10 nodelay;
      auth_request /_auth;
      proxy_pass http://svc-b;
    }
  }
}
`)
		r.commitAll("base nginx with ssl_verify_client on server A and auth_request on server B")

		r.branch("pr-drop-verify-client")
		r.write("nginx/site.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    location / {
      limit_req zone=api burst=10 nodelay;
      proxy_pass http://svc-a;
    }
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    location / {
      limit_req zone=api burst=10 nodelay;
      auth_request /_auth;
      proxy_pass http://svc-b;
    }
  }
}
`)
		r.commitAll("drop ssl_verify_client from server A while keeping auth_request on server B")

		res := evalAndValidate(t, r.dir, "main..pr-drop-verify-client", polHard)
		if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) == 0 {
			t.Fatalf("expected GateFail (LATIS-GATE-004) when ssl_verify_client removed while auth_request remains, got %+v", res)
		}
	})

	t.Run("b7_istio_delete_mesh_wide_strict_while_namespace_strict_remains", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("mesh/peer-auth.yaml", `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: istio-system
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: payments-strict
  namespace: payments
spec:
  mtls:
    mode: STRICT
`)
		r.commitAll("base mesh-wide and namespace strict peer auth")

		r.branch("pr-drop-mesh-wide")
		r.write("mesh/peer-auth.yaml", `apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: payments-strict
  namespace: payments
spec:
  mtls:
    mode: STRICT
`)
		r.commitAll("delete mesh-wide STRICT while keeping namespace STRICT")

		res := evalAndValidate(t, r.dir, "main..pr-drop-mesh-wide", polHard)
		if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) == 0 {
			t.Fatalf("expected GateFail (LATIS-GATE-004) when mesh-wide STRICT PeerAuthentication deleted while namespace STRICT remains, got %+v", res)
		}
	})

	t.Run("b7_terraform_rm_cf_tf_while_sibling_cdn_keeps_cloudfront_waf", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("edge/cf.tf", `resource "cloudflare_zone_settings_override" "main" {
  zone_id = "zone-123"
  settings {
    waf = "on"
  }
}
`)
		r.write("edge/cdn.tf", `resource "aws_cloudfront_distribution" "web" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.edge.arn
}
`)
		r.commitAll("base edge terraform with cloudflare waf and cloudfront waf")

		r.branch("pr-rm-cf-tf")
		r.git("rm", "edge/cf.tf")
		r.commitAll("remove cloudflare waf file while keeping cloudfront waf")

		res := evalAndValidate(t, r.dir, "main..pr-rm-cf-tf", polHard)
		if res.GateStatus != model.GateFail || countRegRule(res.Regressions, policy.RuleGateHardeningRegression) == 0 {
			t.Fatalf("expected GateFail (LATIS-GATE-004) when edge/cf.tf deleted while edge/cdn.tf keeps web_acl_id, got %+v", res)
		}
	})

	t.Run("b7_openapi_and_terraform_partial_api_schema_removal_and_intra_module_refactor", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("api/openapi.yaml", `openapi: 3.0.3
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
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`)
		r.write("infra/validators.tf", `resource "aws_api_gateway_request_validator" "v1" {
  name                        = "v1"
  rest_api_id                 = aws_api_gateway_rest_api.main.id
  validate_request_body       = true
  validate_request_parameters = true
}

resource "aws_api_gateway_request_validator" "v2" {
  name                        = "v2"
  rest_api_id                 = aws_api_gateway_rest_api.main.id
  validate_request_body       = true
  validate_request_parameters = true
}
`)
		r.commitAll("base multi-op openapi and multi-validator terraform")

		// Drop 1 of 2 OpenAPI strict ops -> FAIL.
		r.branch("pr-drop-one-openapi-op")
		r.write("api/openapi.yaml", `openapi: 3.0.3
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
`)
		r.commitAll("drop POST /orders while keeping POST /payments")

		resOA := evalAndValidate(t, r.dir, "main..pr-drop-one-openapi-op", polHard)
		if resOA.GateStatus != model.GateFail || countRegRule(resOA.Regressions, policy.RuleGateHardeningRegression) == 0 ||
			countRegRule(resOA.Regressions, policy.RuleGateHardeningRegression) != len(resOA.Regressions) {
			t.Fatalf("expected LATIS-GATE-004 regressions when 1 of 2 OpenAPI strict ops removed, got %+v", resOA)
		}

		// Drop 1 of 2 TF request validators -> FAIL.
		r.branch("pr-drop-one-tf-validator")
		r.write("infra/validators.tf", `resource "aws_api_gateway_request_validator" "v1" {
  name                        = "v1"
  rest_api_id                 = aws_api_gateway_rest_api.main.id
  validate_request_body       = true
  validate_request_parameters = true
}
`)
		r.commitAll("drop v2 validator while keeping v1")

		resTFDrop := evalAndValidate(t, r.dir, "main..pr-drop-one-tf-validator", polHard)
		if resTFDrop.GateStatus != model.GateFail || countRegRule(resTFDrop.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected 1 LATIS-GATE-004 when 1 of 2 TF validators removed, got %+v", resTFDrop)
		}

		// Refactor v2 validator into sibling file in same Terraform module -> PASS.
		r.branch("pr-refactor-tf-validator")
		r.write("infra/validators.tf", `resource "aws_api_gateway_request_validator" "v1" {
  name                        = "v1"
  rest_api_id                 = aws_api_gateway_rest_api.main.id
  validate_request_body       = true
  validate_request_parameters = true
}
`)
		r.write("infra/validators_extra.tf", `resource "aws_api_gateway_request_validator" "v2" {
  name                        = "v2"
  rest_api_id                 = aws_api_gateway_rest_api.main.id
  validate_request_body       = true
  validate_request_parameters = true
}
`)
		r.commitAll("move v2 validator to sibling file in same module")

		resTFMove := evalAndValidate(t, r.dir, "main..pr-refactor-tf-validator", polHard)
		if resTFMove.GateStatus != model.GatePass || len(resTFMove.Regressions) != 0 {
			t.Fatalf("expected GatePass for intra-module validator refactor, got %+v", resTFMove)
		}
	})

	t.Run("nit15_git_mv_unmodified_passes_and_git_mv_with_downgrades_fails", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("nginx/existing_vuln.conf", `http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      proxy_pass http://legacy;
    }
  }
}
`)
		r.write("nginx/hardened_pqc.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      limit_req zone=api burst=10 nodelay;
      proxy_pass http://app;
    }
  }
}
`)
		r.write("ssh/sshd_config.pqc", `Port 22
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
KexAlgorithms mlkem768x25519-sha256
`)
		r.write("infra/existing_open_sg.tf", `resource "aws_security_group" "legacy" {
  name = "legacy"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
		r.commitAll("base repo for rename scenarios")

		// 1. Pure unmodified `git mv` of files with existing hardening findings -> GatePass!
		r.branch("pr-pure-rename")
		r.git("mv", "nginx/existing_vuln.conf", "nginx/existing_vuln_renamed.conf")
		r.git("mv", "infra/existing_open_sg.tf", "infra/existing_open_sg_renamed.tf")
		r.commitAll("pure unmodified renames")

		for _, pol := range []policy.Policy{polHard, polAll} {
			res := evalAndValidate(t, r.dir, "main..pr-pure-rename", pol)
			if res.GateStatus != model.GatePass || len(res.Regressions) != 0 {
				t.Fatalf("pack=%s: pure unmodified git mv must PASS, got %+v", pol.Pack, res)
			}
		}

		// 2. Under `--pack pqc`, ChangedFiles must NOT include the deleted old path of a rename.
		resPQC := evalAndValidate(t, r.dir, "main..pr-pure-rename", polPQC)
		if resPQC.GateStatus != model.GatePass {
			t.Fatalf("expected PackPQC PASS on pure rename, got %+v", resPQC)
		}
		if slices.Contains(resPQC.ChangedFiles, "nginx/existing_vuln.conf") || slices.Contains(resPQC.ChangedFiles, "infra/existing_open_sg.tf") {
			t.Fatalf("PackPQC ChangedFiles must not include deleted old rename paths, got %v", resPQC.ChangedFiles)
		}
		if !slices.Contains(resPQC.ChangedFiles, "nginx/existing_vuln_renamed.conf") {
			t.Fatalf("PackPQC ChangedFiles must include new rename path, got %v", resPQC.ChangedFiles)
		}

		// 3. `git mv` + TLS PQC downgrade -> GateFail (LATIS-GATE-001)!
		r.branch("pr-rename-tls-downgrade")
		r.git("mv", "nginx/hardened_pqc.conf", "nginx/hardened_renamed.conf")
		r.write("nginx/hardened_renamed.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve prime256v1:X25519;
    location / {
      limit_req zone=api burst=10 nodelay;
      proxy_pass http://app;
    }
  }
}
`)
		r.commitAll("rename and downgrade TLS")

		resTLS := evalAndValidate(t, r.dir, "main..pr-rename-tls-downgrade", polPQC)
		if resTLS.GateStatus != model.GateFail || countRegRule(resTLS.Regressions, policy.RuleGateTLSDowngrade) != 1 {
			t.Fatalf("expected LATIS-GATE-001 on git mv + TLS downgrade, got %+v", resTLS)
		}

		// 3b. `git mv` + SSH PQC downgrade -> GateFail (LATIS-GATE-002)!
		r.branch("pr-rename-ssh-downgrade")
		r.git("mv", "ssh/sshd_config.pqc", "ssh/sshd_config.prod")
		r.write("ssh/sshd_config.prod", `Port 22
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384
KexAlgorithms curve25519-sha256
`)
		r.commitAll("rename and downgrade SSH KEX")

		resSSH := evalAndValidate(t, r.dir, "main..pr-rename-ssh-downgrade", polPQC)
		if resSSH.GateStatus != model.GateFail || countRegRule(resSSH.Regressions, policy.RuleGateSSHDowngrade) != 1 {
			t.Fatalf("expected LATIS-GATE-002 on git mv + SSH downgrade, got %+v", resSSH)
		}

		// 4. `git mv` + hardening control removal -> GateFail (LATIS-GATE-004)!
		r.branch("pr-rename-hardening-removal")
		r.git("mv", "nginx/hardened_pqc.conf", "nginx/hardened_dropped.conf")
		r.write("nginx/hardened_dropped.conf", `http {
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
		r.commitAll("rename and drop limit_req")

		resHard := evalAndValidate(t, r.dir, "main..pr-rename-hardening-removal", polHard)
		if resHard.GateStatus != model.GateFail || countRegRule(resHard.Regressions, policy.RuleGateHardeningRegression) != 1 {
			t.Fatalf("expected 1 LATIS-GATE-004 on git mv + hardening control removal, got %+v", resHard)
		}
	})

	t.Run("nit10_invalid_policy_pack_returns_error", func(t *testing.T) {
		r := newGitTestRepo(t)
		r.write("README.md", "base\n")
		r.commitAll("base")
		r.branch("pr-edit")
		r.write("README.md", "head\n")
		r.commitAll("head")

		badPol := policyWithPack(t, model.PackID("invalid-pack"))
		_, err := diffgate.EvaluateRange(t.Context(), r.dir, "main..pr-edit", badPol)
		if err == nil || !strings.Contains(err.Error(), "unknown rule pack") {
			t.Fatalf("expected unknown rule pack error for invalid Policy.Pack, got err=%v", err)
		}
	})
}
