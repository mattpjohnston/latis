package scanner_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop17CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func TestHardeningAccessLoop17(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	accessRules := []model.RuleID{policy.RuleHardeningAccess}

	baseWildcardRolePolicy := `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
`

	t.Run("b1_tf_nested_template_work_bound_and_soundness", func(t *testing.T) {
		strictList1 := `[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::example/*\"}]`
		strictList2 := `[{\"Effect\":\"Allow\",\"Action\":\"s3:ListBucket\",\"Resource\":\"arn:aws:s3:::example\"}]`
		wildcardList := `[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]`

		buildWrapped := func(thenList, elseList string, depth int) string {
			tmpl := `"%{ if var.enabled }` + thenList + `%{ else }` + elseList + `%{ endif }"`
			for range depth {
				tmpl = `" ${` + tmpl + `} "`
			}
			return fmt.Sprintf(`
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<EOF
{"Version":"2012-10-17","Statement": ${%s}}
EOF
}
`, tmpl)
		}

		for _, depth := range []int{4, 7, 12, 16} {
			t.Run(fmt.Sprintf("astra_reproducer_depth_%d", depth), func(t *testing.T) {
				tf := buildWrapped(strictList1, strictList1, depth)
				start := time.Now()
				fp, _ := scanner.ScanFileBytes(fmt.Sprintf("infra/loop17_b1_depth_%d.tf", depth), []byte(tf), pol, nil)
				elapsed := time.Since(start)
				got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess)
				t.Logf("depth=%d inputBytes=%d elapsed=%v findings=%d hasWeak=%v", depth, len(tf), elapsed, got, fp.Hardening.HasWeakAccessControl)
				if elapsed >= 5*time.Second {
					t.Fatalf("depth=%d took %v (expected < 5s)", depth, elapsed)
				}
				if depth < 16 {
					if got != 0 {
						t.Fatalf("depth=%d strict branches: expected 0 LATIS-HARD-002 findings, got %d: %+v", depth, got, fp.Findings)
					}
					if fp.Hardening.HasWeakAccessControl {
						t.Fatalf("depth=%d strict branches: expected HasWeakAccessControl=false, got %+v", depth, fp.Hardening)
					}
				} else if got < 1 || !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("depth=%d exceeds max nesting depth: expected fail-closed LATIS-HARD-002 finding, got findings=%d hardening=%+v", depth, got, fp.Hardening)
				}
			})
		}

		t.Run("depth_12_strict_then_wildcard_else_caught", func(t *testing.T) {
			tf := buildWrapped(strictList1, wildcardList, 12)
			relPath := "infra/loop17_b1_depth12_wildcard.tf"
			start := time.Now()
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			elapsed := time.Since(start)
			t.Logf("depth=12 wildcard elapsed=%v findings=%d", elapsed, len(fp.Findings))
			if elapsed >= 5*time.Second {
				t.Fatalf("depth=12 wildcard took %v (expected < 5s)", elapsed)
			}
			if got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
				t.Fatalf("expected >=1 LATIS-HARD-002 finding, got %d (state=%+v)", got, fp.Hardening)
			}
			foundWildcard := false
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleHardeningAccess && strings.Contains(f.Message, `Action: "*"`) && strings.Contains(f.Message, `Resource: "*"`) {
					foundWildcard = true
					break
				}
			}
			if !foundWildcard {
				t.Fatalf("expected explicit Action/Resource wildcard finding for depth=12 else branch, got %+v", fp.Findings)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT depth=12 hidden wildcard")
			}
		})

		t.Run("depth_12_distinct_strict_branches_zero_findings", func(t *testing.T) {
			tf := buildWrapped(strictList1, strictList2, 12)
			start := time.Now()
			fp, _ := scanner.ScanFileBytes("infra/loop17_b1_depth12_strict_pair.tf", []byte(tf), pol, nil)
			elapsed := time.Since(start)
			t.Logf("depth=12 strict1/strict2 elapsed=%v findings=%d", elapsed, len(fp.Findings))
			if elapsed >= 5*time.Second {
				t.Fatalf("depth=12 strict1/strict2 took %v (expected < 5s)", elapsed)
			}
			if got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 LATIS-HARD-002 findings for valid strict1/strict2 depth=12 config, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=false, got %+v", fp.Hardening)
			}
		})

		t.Run("nested_template_20_independent_ifs_fail_closed_fast", func(t *testing.T) {
			var inner strings.Builder
			inner.WriteString(`"[`)
			for i := range 20 {
				if i > 0 {
					inner.WriteString(`,`)
				}
				fmt.Fprintf(&inner, `%%{ if var.f%d }{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::b%d/*\"}%%{ else }{\"Effect\":\"Allow\",\"Action\":\"s3:HeadObject\",\"Resource\":\"arn:aws:s3:::b%d/*\"}%%{ endif }`, i, i, i)
			}
			inner.WriteString(`]"`)
			tmpl := inner.String()
			for range 6 {
				tmpl = `" ${` + tmpl + `} "`
			}
			tf := fmt.Sprintf(`
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<EOF
{"Version":"2012-10-17","Statement": ${%s}}
EOF
}
`, tmpl)
			relPath := "infra/loop17_b1_20_nested_ifs.tf"
			start := time.Now()
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			elapsed := time.Since(start)
			t.Logf("20 nested ifs elapsed=%v findings=%d", elapsed, len(fp.Findings))
			if elapsed >= 5*time.Second {
				t.Fatalf("20 nested ifs took %v (expected < 5s)", elapsed)
			}
			if got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
				t.Fatalf("expected fail-closed LATIS-HARD-002 finding for 20 nested ifs, got %d", got)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT 20 nested ifs")
			}
		})

		t.Run("nested_template_else_branch_backslash_escape_in_sid_fails_closed", func(t *testing.T) {
			tf := `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Sid": "${"%{ if var.x }clean%{ else }a\\${var.y}%{ endif }"}",
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::example/*"
      }
    ]
  }
  EOF
}
`
			relPath := "infra/loop17_b1_nested_else_escape.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
				t.Fatalf("expected fail-closed LATIS-HARD-002 finding for nested else escape, got %d", got)
			}
			if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasWeak=true HasStrict=false, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT nested else escape")
			}
		})

		t.Run("nested_indented_heredoc_wildcard_and_strict", func(t *testing.T) {
			wildTF := `
resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = "${<<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "*",
        "Resource": "*"
      }]
    }
  EOF
  }"
}
`
			fpWild, _ := scanner.ScanFileBytes("infra/loop17_b1_indented_heredoc_wild.tf", []byte(wildTF), pol, nil)
			if got := loop17CountRule(fpWild.Findings, policy.RuleHardeningAccess); got < 1 {
				t.Fatalf("expected LATIS-HARD-002 finding for nested indented heredoc wildcard, got %d", got)
			}

			strictTF := `
resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = "${<<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::example/*"
      }]
    }
  EOF
  }"
}
`
			fpStrict, _ := scanner.ScanFileBytes("infra/loop17_b1_indented_heredoc_strict.tf", []byte(strictTF), pol, nil)
			if got := loop17CountRule(fpStrict.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings for strict nested indented heredoc, got %d: %+v", got, fpStrict.Findings)
			}
			if !fpStrict.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=true for strict nested indented heredoc, got %+v", fpStrict.Hardening)
			}
		})
	})

	t.Run("b2_tf_case_sensitive_object_keys", func(t *testing.T) {
		makeAstraCaseTF := func(lookupExpr string) string {
			return fmt.Sprintf(`
locals {
  policies = {
    prod = jsonencode({ Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      Resource = "arn:aws:s3:::example/*"
    }] })
    Prod = jsonencode({ Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }] })
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = %s
}
`, lookupExpr)
		}

		for name, expr := range map[string]string{
			"dot_prod":   "local.policies.prod",
			"index_prod": `local.policies["prod"]`,
		} {
			t.Run("strict_"+name, func(t *testing.T) {
				relPath := "infra/loop17_b2_" + name + ".tf"
				tf := makeAstraCaseTF(expr)
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
					t.Fatalf("expected 0 findings for %s, got %d: %+v", expr, got, fp.Findings)
				}
				if fp.Hardening.HasWeakAccessControl || !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=false HasStrict=true for %s, got %+v", expr, fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg != "" {
					t.Fatalf("expected VerifyFileRemediation to PASS for %s, got %q", expr, msg)
				}
			})
		}

		for name, expr := range map[string]string{
			"dot_Prod":   "local.policies.Prod",
			"index_Prod": `local.policies["Prod"]`,
		} {
			t.Run("wildcard_"+name, func(t *testing.T) {
				relPath := "infra/loop17_b2_" + name + ".tf"
				tf := makeAstraCaseTF(expr)
				fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
				if got := loop17CountRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
					t.Fatalf("expected 1 LATIS-HARD-002 finding for %s, got %d: %+v", expr, got, fp.Findings)
				}
				if !fp.Hardening.HasWeakAccessControl || fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("expected HasWeak=true HasStrict=false for %s, got %+v", expr, fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
					t.Fatalf("expected VerifyFileRemediation to REJECT %s", expr)
				}
			})
		}

		t.Run("quoted_whitespace_distinct_keys", func(t *testing.T) {
			tfClean := `
locals {
  policies = {
    "prod"  = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::example/*" }] })
    "prod " = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies["prod"]
}
`
			fpClean, _ := scanner.ScanFileBytes("infra/loop17_b2_ws_clean.tf", []byte(tfClean), pol, nil)
			if got := loop17CountRule(fpClean.Findings, policy.RuleHardeningAccess); got != 0 || !fpClean.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected 0 findings and HasStrict=true for exact key \"prod\", got findings=%d (%+v) hardening=%+v", got, fpClean.Findings, fpClean.Hardening)
			}

			tfWild := strings.Replace(tfClean, `local.policies["prod"]`, `local.policies["prod "]`, 1)
			fpWild, _ := scanner.ScanFileBytes("infra/loop17_b2_ws_wild.tf", []byte(tfWild), pol, nil)
			if got := loop17CountRule(fpWild.Findings, policy.RuleHardeningAccess); got != 1 || !fpWild.Hardening.HasWeakAccessControl {
				t.Fatalf("expected 1 finding for exact key \"prod \", got findings=%d hardening=%+v", got, fpWild.Hardening)
			}
		})

		t.Run("exact_duplicate_and_dynamic_keys_still_catch_wildcards", func(t *testing.T) {
			dupTF := `
locals {
  policies = {
    prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::example/*" }] })
    Prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:ListBucket", Resource = "arn:aws:s3:::example" }] })
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies.prod
}
`
			fpDup, _ := scanner.ScanFileBytes("infra/loop17_b2_exact_dup.tf", []byte(dupTF), pol, nil)
			if got := loop17CountRule(fpDup.Findings, policy.RuleHardeningAccess); got != 1 || !fpDup.Hardening.HasWeakAccessControl || fpDup.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected exact duplicate prod to catch shadowed wildcard, got findings=%d hardening=%+v", got, fpDup.Hardening)
			}

			dynTF := `
locals {
  policies = {
    (var.k) = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    prod    = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::example/*" }] })
  }
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.policies.prod
}
`
			fpDyn, _ := scanner.ScanFileBytes("infra/loop17_b2_dyn_key.tf", []byte(dynTF), pol, nil)
			if got := loop17CountRule(fpDyn.Findings, policy.RuleHardeningAccess); got != 1 || !fpDyn.Hardening.HasWeakAccessControl || fpDyn.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected dynamic (var.k) to still catch wildcard, got findings=%d hardening=%+v", got, fpDyn.Hardening)
			}
		})

		t.Run("multihop_projection_preserves_case_sensitivity", func(t *testing.T) {
			baseTF := `
locals {
  nested = {
    (var.k) = {
      prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::example/*" }] })
      Prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    }
    safe = {
      prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::example/*" }] })
      Prod = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    }
  }
  mid = local.nested.safe
}

resource "aws_iam_role_policy" "p" {
  name   = "p"
  role   = "app"
  policy = local.mid.%s
}
`
			fpProdLower, _ := scanner.ScanFileBytes("infra/loop17_b2_multihop_prod.tf", []byte(fmt.Sprintf(baseTF, "prod")), pol, nil)
			if got := loop17CountRule(fpProdLower.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 wildcard findings for local.mid.prod, got %d: %+v", got, fpProdLower.Findings)
			}
			fpProdUpper, _ := scanner.ScanFileBytes("infra/loop17_b2_multihop_Prod.tf", []byte(fmt.Sprintf(baseTF, "Prod")), pol, nil)
			if got := loop17CountRule(fpProdUpper.Findings, policy.RuleHardeningAccess); got < 1 {
				t.Fatalf("expected >=1 wildcard finding for local.mid.Prod, got %d", got)
			}
		})

		t.Run("iam_json_policy_fields_remain_case_insensitive_dup_checked", func(t *testing.T) {
			tf := `
resource "aws_iam_role_policy" "p" {
  name = "p"
  role = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:GetObject"
      action   = "*"
      Resource = "*"
    }]
  })
}
`
			relPath := "infra/loop17_b2_iam_ci_dup.tf"
			fp, _ := scanner.ScanFileBytes(relPath, []byte(tf), pol, nil)
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected IAM case-insensitive duplicate Action/action to withhold strict credit, got %+v", fp.Hardening)
			}
			if msg := scanner.VerifyFileRemediation(relPath, []byte(baseWildcardRolePolicy), []byte(tf), accessRules, pol); msg == "" {
				t.Fatal("expected VerifyFileRemediation to REJECT duplicate Action/action IAM keys")
			}
		})
	})

	t.Run("b3_and_nit3_envoy_access_raw_key_whitespace_and_versions", func(t *testing.T) {
		weakMTLSBase := `
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
              common_tls_context:
                tls_certificates:
                  - certificate_chain: { filename: /etc/envoy/server.crt }
                    private_key: { filename: /etc/envoy/server.key }
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.router
`

		makeExtAuthz := func(filterNameYAML, vhPFC, routePFC string) string {
			return fmt.Sprintf(`
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
%s                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
%s                http_filters:
                  - name: %s
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: authz
                  - name: envoy.filters.http.router
`, vhPFC, routePFC, filterNameYAML)
		}

		makeJWT := func(filterNameYAML, vhPFC, routePFC string) string {
			return fmt.Sprintf(`
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
%s                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
%s                http_filters:
                  - name: %s
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp:
                          issuer: https://idp.example.com
                          local_jwks: { filename: /etc/envoy/jwks.json }
                      requirement_map:
                        req1:
                          provider_name: idp
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`, vhPFC, routePFC, filterNameYAML)
		}

		vhDisableAuth := `                      typed_per_filter_config:
                        auth:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
`
		vhDisableAuthSpace := `                      typed_per_filter_config:
                        "auth ":
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
`
		vhDisableJWTAuth := `                      typed_per_filter_config:
                        auth:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                          disabled: true
`

		t.Run("ext_authz_quoted_whitespace_keys_do_not_clear_vh_disable", func(t *testing.T) {
			rejected := map[string]string{
				"trailing_space_route_key": makeExtAuthz("auth", vhDisableAuth, `                          typed_per_filter_config:
                            "auth ":
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
				"leading_space_route_key": makeExtAuthz("auth", vhDisableAuth, `                          typed_per_filter_config:
                            " auth":
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
				"uppercase_route_key": makeExtAuthz("auth", vhDisableAuth, `                          typed_per_filter_config:
                            "AUTH":
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
				"canonical_alias_route_key": makeExtAuthz("auth", vhDisableAuth, `                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
				"filter_has_trailing_space_route_key_trimmed": makeExtAuthz(`"auth "`, vhDisableAuthSpace, `                          typed_per_filter_config:
                            auth:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
				"whitespace_mismatched_disable_still_weakens": makeExtAuthz("auth", "", `                          typed_per_filter_config:
                            "auth ":
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              disabled: true
`),
			}
			for name, yml := range rejected {
				t.Run(name, func(t *testing.T) {
					relPath := "envoy/loop17_b3_" + name + ".yaml"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false and 0 AuthControls, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(weakMTLSBase), []byte(yml), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected VerifyFileRemediation to FAIL", name)
					}
				})
			}

			for name, yml := range map[string]string{
				"exact_auth": makeExtAuthz("auth", vhDisableAuth, `                          typed_per_filter_config:
                            auth:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
				"exact_auth_with_trailing_space": makeExtAuthz(`"auth "`, vhDisableAuthSpace, `                          typed_per_filter_config:
                            "auth ":
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}
`),
			} {
				t.Run("accept_"+name, func(t *testing.T) {
					fp, _ := scanner.ScanFileBytes("envoy/loop17_b3_ok_"+name+".yaml", []byte(yml), pol, nil)
					if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "envoy-ext-authz:api") {
						t.Fatalf("case %s: expected exact key match to enforce envoy-ext-authz:api, got %+v", name, fp.Hardening)
					}
				})
			}
		})

		t.Run("jwt_quoted_whitespace_keys_do_not_clear_vh_disable", func(t *testing.T) {
			for name, routeKey := range map[string]string{
				"trailing_space": `"auth "`,
				"leading_space":  `" auth"`,
				"uppercase":      `"AUTH"`,
			} {
				t.Run("reject_"+name, func(t *testing.T) {
					yml := makeJWT("auth", vhDisableJWTAuth, fmt.Sprintf(`                          typed_per_filter_config:
                            %s:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: req1
`, routeKey))
					fp, _ := scanner.ScanFileBytes("envoy/loop17_b3_jwt_reject_"+name+".yaml", []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false, got %+v", name, fp.Hardening)
					}
				})
			}

			exactJWT := makeJWT("auth", vhDisableJWTAuth, `                          typed_per_filter_config:
                            auth:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: req1
`)
			fp, _ := scanner.ScanFileBytes("envoy/loop17_b3_jwt_exact.yaml", []byte(exactJWT), pol, nil)
			if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "envoy-jwt:api") {
				t.Fatalf("expected exact jwt key to enforce envoy-jwt:api, got %+v", fp.Hardening)
			}
		})

		t.Run("nit3_canonical_5_version_allowlist_ext_authz_and_jwt", func(t *testing.T) {
			for _, ver := range []string{"v2", "v2alpha", "v2alpha1", "v3", "v3alpha"} {
				t.Run("accept_ext_authz_"+ver, func(t *testing.T) {
					yml := makeExtAuthz("auth", vhDisableAuth, fmt.Sprintf(`                          typed_per_filter_config:
                            auth:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.%s.ExtAuthzPerRoute
                              check_settings: {}
`, ver))
					fp, _ := scanner.ScanFileBytes("envoy/loop17_nit3_ext_"+ver+".yaml", []byte(yml), pol, nil)
					if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, "envoy-ext-authz:api") {
						t.Fatalf("version %s: expected canonical version to enforce envoy-ext-authz:api, got %+v", ver, fp.Hardening)
					}
				})
			}
			for _, ver := range []string{"v1", "v2beta1", "v3beta1", "v4"} {
				t.Run("reject_ext_authz_"+ver, func(t *testing.T) {
					yml := makeExtAuthz("auth", vhDisableAuth, fmt.Sprintf(`                          typed_per_filter_config:
                            auth:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.%s.ExtAuthzPerRoute
                              check_settings: {}
`, ver))
					fp, _ := scanner.ScanFileBytes("envoy/loop17_nit3_ext_reject_"+ver+".yaml", []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("version %s: expected non-canonical version to withhold strict credit, got %+v", ver, fp.Hardening)
					}
				})
			}
		})
	})

	t.Run("nit1_cfn_principal_outer_whitespace_rejected", func(t *testing.T) {
		makeRole := func(principalYAML string) string {
			return fmt.Sprintf(`
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  ServiceName: { Type: String }
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              %s
            Action: sts:AssumeRole
      Policies:
        - PolicyName: main-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-bucket/*"
`, principalYAML)
		}

		rejected := map[string]string{
			"plain_leading_space":           `Service: " ec2.amazonaws.com"`,
			"plain_trailing_space":          `Service: "ec2.amazonaws.com "`,
			"sub_leading_space":             `Service: !Sub " ec2.amazonaws.com"`,
			"sub_trailing_space":            `Service: !Sub "ec2.amazonaws.com "`,
			"sub_urlsuffix_leading_space":   `Service: !Sub " ec2.${AWS::URLSuffix}"`,
			"sub_urlsuffix_trailing_space":  `Service: !Sub "ec2.${AWS::URLSuffix} "`,
			"sub_raw_pattern_leading_space": `Service: !Sub [" ${Svc}.amazonaws.com", { Svc: !Ref ServiceName }]`,
			"sub_aws_arn_leading_space":     `AWS: !Sub " arn:aws:iam::${AWS::AccountId}:root"`,
			"sub_aws_arn_trailing_space":    `AWS: !Sub "arn:aws:iam::${AWS::AccountId}:root "`,
			"plain_aws_arn_leading_space":   `AWS: " arn:aws:iam::123456789012:root"`,
		}
		for name, prin := range rejected {
			t.Run("reject_role_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("cfn/loop17_nit1_reject_"+name+".yaml", []byte(makeRole(prin)), pol, nil)
				if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("case %s: expected outer-whitespace principal to withhold strict credit, got %+v", name, fp.Hardening)
				}
			})
		}

		accepted := map[string]string{
			"plain_ec2":         `Service: "ec2.amazonaws.com"`,
			"sub_ec2":           `Service: !Sub "ec2.amazonaws.com"`,
			"sub_ec2_urlsuffix": `Service: !Sub "ec2.${AWS::URLSuffix}"`,
			"sub_aws_arn":       `AWS: !Sub "arn:aws:iam::${AWS::AccountId}:root"`,
			"plain_aws_arn":     `AWS: "arn:aws:iam::123456789012:root"`,
		}
		for name, prin := range accepted {
			t.Run("accept_role_"+name, func(t *testing.T) {
				fp, _ := scanner.ScanFileBytes("cfn/loop17_nit1_accept_"+name+".yaml", []byte(makeRole(prin)), pol, nil)
				if !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("case %s: expected clean principal to earn strict credit, got %+v", name, fp.Hardening)
				}
			})
		}

		t.Run("bucket_policy_plain_principal_outer_whitespace", func(t *testing.T) {
			makeBucketPol := func(svc string) string {
				return fmt.Sprintf(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  LogsBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      Bucket: corp-logs
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal:
              Service: %q
            Action: s3:PutObject
            Resource: "arn:aws:s3:::corp-logs/*"
`, svc)
			}
			fpBad, _ := scanner.ScanFileBytes("cfn/loop17_nit1_bucket_ws.yaml", []byte(makeBucketPol(" ec2.amazonaws.com")), pol, nil)
			if fpBad.Hardening.HasStrictAuthOrMTLS || len(fpBad.Hardening.AuthControls) != 0 {
				t.Fatalf("expected outer-whitespace BucketPolicy principal to withhold strict credit, got %+v", fpBad.Hardening)
			}
			fpGood, _ := scanner.ScanFileBytes("cfn/loop17_nit1_bucket_ok.yaml", []byte(makeBucketPol("ec2.amazonaws.com")), pol, nil)
			if !fpGood.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected clean BucketPolicy principal to earn strict credit, got %+v", fpGood.Hardening)
			}
		})
	})
}
