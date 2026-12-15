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

func buildAccessLoop9EnvoyAliasBombYAML(levels int, leafMode string) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	switch leafMode {
	case "weak_mtls":
		b.WriteString("    - name: mtls_pub\n")
		b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n")
		b.WriteString("      filter_chains:\n")
		b.WriteString("        - transport_socket:\n")
		b.WriteString("            name: envoy.transport_sockets.tls\n")
		b.WriteString("            typed_config: &n0\n")
		b.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
		b.WriteString("              require_client_certificate: false\n")
	case "strict_jwt":
		b.WriteString("    - name: jwt_pub\n")
		b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
		b.WriteString("      filter_chains:\n")
		b.WriteString("        - filters:\n")
		b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
		b.WriteString("              typed_config: &n0\n")
		b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
		b.WriteString("                http_filters:\n")
		b.WriteString("                  - name: envoy.filters.http.jwt_authn\n")
		b.WriteString("                    typed_config:\n")
		b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication\n")
		b.WriteString("                      providers:\n")
		b.WriteString("                        idp: { issuer: \"https://idp.example.com/\" }\n")
		b.WriteString("                      rules:\n")
		b.WriteString("                        - match: { prefix: \"/\" }\n")
		b.WriteString("                          requires: { provider_name: idp }\n")
		b.WriteString("                  - name: envoy.filters.http.router\n")
	default: // router_only
		b.WriteString("    - name: pub\n")
		b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
		b.WriteString("      filter_chains:\n")
		b.WriteString("        - filters:\n")
		b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
		b.WriteString("              typed_config: &n0\n")
		b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
		b.WriteString("                http_filters:\n")
		b.WriteString("                  - name: envoy.filters.http.router\n")
	}
	b.WriteString("extra:\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func buildAccessLoop9EnvoyJWTReqBombYAML(levels int) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: jwt_req_bomb\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config:\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("                http_filters:\n")
	b.WriteString("                  - name: envoy.filters.http.jwt_authn\n")
	b.WriteString("                    typed_config:\n")
	b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication\n")
	b.WriteString("                      providers:\n")
	b.WriteString("                        idp: { issuer: \"https://idp.example.com/\" }\n")
	b.WriteString("                      requirement_map:\n")
	b.WriteString("                        r0: &r0\n")
	b.WriteString("                          provider_name: idp\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "                        r%d: &r%d\n", i, i)
		b.WriteString("                          requires_any:\n")
		fmt.Fprintf(&b, "                            requirements: [*r%d, *r%d]\n", i-1, i-1)
	}
	b.WriteString("                      rules:\n")
	b.WriteString("                        - match: { prefix: \"/\" }\n")
	fmt.Fprintf(&b, "                          requires: *r%d\n", levels)
	b.WriteString("                  - name: envoy.filters.http.router\n")
	return b.String()
}

func TestHardeningAccessLoop9(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b2_envoy_access_yaml_alias_bomb_bounded_fail_closed", func(t *testing.T) {
		for _, levels := range []int{12, 28} {
			for _, mode := range []string{"router_only", "weak_mtls", "strict_jwt"} {
				name := fmt.Sprintf("levels_%d_%s", levels, mode)
				t.Run(name, func(t *testing.T) {
					cfg := buildAccessLoop9EnvoyAliasBombYAML(levels, mode)
					start := time.Now()
					fp, _ := scanner.ScanFileBytes("envoy/access_bomb.yaml", []byte(cfg), pol, nil)
					elapsed := time.Since(start)
					if elapsed >= 500*time.Millisecond {
						t.Fatalf("Envoy access alias bomb (%s) took too long: %v (want <500ms)", name, elapsed)
					}
					accessFindings := countRule(fp.Findings, policy.RuleHardeningAccess)
					if accessFindings != 1 {
						t.Fatalf("Envoy access alias bomb (%s): expected exactly 1 bounded LATIS-HARD-002 finding, got %d (total=%d): %+v",
							name, accessFindings, len(fp.Findings), fp.Findings)
					}
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("Envoy access alias bomb (%s): expected HasStrictAuthOrMTLS=false and empty AuthControls, got %+v",
							name, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("Envoy access alias bomb (%s): expected HasWeakAccessControl=true", name)
					}
					for i, f := range fp.Findings {
						if err := f.ValidateInvariants(); err != nil {
							t.Fatalf("finding[%d] invariant failed: %v", i, err)
						}
					}
				})
			}
		}

		t.Run("jwt_requirements_dag_alias_bomb_fails_closed", func(t *testing.T) {
			cfg := buildAccessLoop9EnvoyJWTReqBombYAML(20)
			start := time.Now()
			fp, _ := scanner.ScanFileBytes("envoy/jwt_req_bomb.yaml", []byte(cfg), pol, nil)
			elapsed := time.Since(start)
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("Envoy JWT requirement_map alias bomb took too long: %v (want <500ms)", elapsed)
			}
			accessFindings := countRule(fp.Findings, policy.RuleHardeningAccess)
			if accessFindings != 1 {
				t.Fatalf("expected 1 bounded LATIS-HARD-002 finding for JWT requirement_map bomb, got %d: %+v",
					accessFindings, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected HasStrictAuthOrMTLS=false for JWT requirement_map bomb, got %+v", fp.Hardening)
			}
		})

		t.Run("multidoc_strict_then_bomb_fails_closed", func(t *testing.T) {
			strictDoc := `static_resources:
  listeners:
    - name: mtls_good
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
`
			multi := strictDoc + "---\n" + buildAccessLoop9EnvoyAliasBombYAML(20, "strict_jwt")
			start := time.Now()
			fp, _ := scanner.ScanFileBytes("envoy/multidoc_bomb.yaml", []byte(multi), pol, nil)
			elapsed := time.Since(start)
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("multi-doc Envoy alias bomb took too long: %v (want <500ms)", elapsed)
			}
			if got := countRule(fp.Findings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 bounded LATIS-HARD-002 finding on multi-doc bomb, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected multi-doc Envoy bomb to withhold all Envoy auth controls, got %+v", fp.Hardening)
			}
		})

		t.Run("loop3_8_shared_hcm_semantics_preserved", func(t *testing.T) {
			cfg := `
static_resources:
  listeners:
    - name: loopback_anchor
      address: { socket_address: { address: 127.0.0.1, port_value: 8080 } }
      filter_chains:
        - filters:
            - &shared_hcm
              name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: pub_one
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      filter_chains:
        - filters:
            - *shared_hcm
    - name: pub_two
      address: { socket_address: { address: 0.0.0.0, port_value: 8082 } }
      filter_chains:
        - filters:
            - *shared_hcm
`
			fp, res := scanHardeningSingle(t, "envoy/shared_loopback_and_public.yaml", cfg)
			if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 LATIS-HARD-002 findings for valid shared *shared_hcm listeners, got %+v", res.ActiveFindings)
			}
			for _, want := range []string{"envoy-jwt:loopback_anchor", "envoy-jwt:pub_one", "envoy-jwt:pub_two"} {
				if !slices.Contains(fp.Hardening.AuthControls, want) {
					t.Fatalf("expected auth control %q, got %v", want, fp.Hardening.AuthControls)
				}
			}
			if len(fp.Hardening.AuthControls) != 3 {
				t.Fatalf("expected exactly 3 auth controls, got %v", fp.Hardening.AuthControls)
			}
		})
	})

	t.Run("b9_tf_heredoc_cross_polarity_if_directives", func(t *testing.T) {
		t.Run("exact_reproducer_two_directive_cross_polarity", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "bad" {
  name = "bad"
  policy = <<-EOF
  {"Version":"2012-10-17","Statement":[{"Effect":%{if !var.lockdown}"Allow"%{else}"Deny"%{endif},"Action":%{if var.lockdown}"s3:GetObject"%{else}"*"%{endif},"Resource":"*"}]}
  EOF
}
`
			fp, res := scanHardeningSingle(t, "infra/iam_b9_repro.tf", tf)
			if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 1 {
				t.Fatalf("expected 1 LATIS-HARD-002 finding for 2-directive cross-polarity heredoc, got %d: %+v",
					got, res.ActiveFindings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected no strict IAM credit, got %+v", fp.Hardening)
			}
		})

		t.Run("three_directive_nested_and_static_folded_if_vectors", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "two_vars_cross" {
  name = "two-vars-cross"
  policy = <<-EOF
  {"Version":"2012-10-17","Statement":[{"Effect":%{if var.a}"Allow"%{else}"Deny"%{endif},"Action":%{if var.b}"s3:GetObject"%{else}"*"%{endif},"Resource":"*"}]}
  EOF
}

resource "aws_iam_policy" "three_directive_cross" {
  name = "three-dir-cross"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.allow_mode}"Allow"%{else}"Deny"%{endif},
      "Action": %{if var.narrow_action}"s3:GetObject"%{else}"*"%{endif},
      "Resource": %{if var.narrow_res}"arn:aws:s3:::corp/*"%{else}"*"%{endif}
    }]
  }
  EOF
}

resource "aws_iam_policy" "nested_dynamic_if" {
  name = "nested-dyn-if"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.outer}%{if !var.inner}"Allow"%{else}"Deny"%{endif}%{else}"Deny"%{endif},
      "Action": %{if var.inner}"s3:GetObject"%{else}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "static_dead_branch_does_not_exhaust_slots" {
  name = "static-dead-branch"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      %{if false}
        %{if var.dead1}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::a/*"},%{endif}
        %{if var.dead2}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/*"},%{endif}
        %{if var.dead3}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::c/*"},%{endif}
        %{if var.dead4}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::d/*"},%{endif}
        %{if var.dead5}{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::e/*"},%{endif}
      %{endif}
      {
        "Effect": %{if !false}%{if var.x}"Allow"%{else}"Deny"%{endif}%{else}"Deny"%{endif},
        "Action": %{if var.y}"s3:GetObject"%{else}"*"%{endif},
        "Resource": "*"
      }
    ]
  }
  EOF
}

resource "aws_iam_policy" "more_than_four_slots_polarity_fallback" {
  name = "five-plus-slots"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Sid": "%{if var.p1}a%{endif}%{if var.p2}b%{endif}%{if var.p3}c%{endif}%{if var.p4}d%{endif}",
      "Effect": %{if !var.lockdown}"Allow"%{else}"Deny"%{endif},
      "Action": %{if var.lockdown}"s3:GetObject"%{else}"*"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}
`
			fp, res := scanHardeningSingle(t, "infra/iam_b9_vectors.tf", tf)
			if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 5 {
				t.Fatalf("expected 5 LATIS-HARD-002 findings across cross-polarity/nested/static/fallback heredoc vectors, got %d: %+v",
					got, res.ActiveFindings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected no strict IAM credit, got %+v", fp.Hardening)
			}
		})

		t.Run("safe_clean_heredocs_with_if_no_false_positives", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "clean_single_if" {
  name = "clean-single-if"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": %{if var.read_only}"s3:GetObject"%{else}"s3:ListBucket"%{endif},
      "Resource": "arn:aws:s3:::corp-bucket/*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "clean_correlated_same_var_if" {
  name = "clean-correlated-same-var"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if var.lockdown}"Deny"%{else}"Allow"%{endif},
      "Action": %{if var.lockdown}"*"%{else}"s3:GetObject"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}

resource "aws_iam_policy" "clean_correlated_opposite_polarity_safe" {
  name = "clean-correlated-opposite-safe"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": %{if !var.lockdown}"Allow"%{else}"Deny"%{endif},
      "Action": %{if var.lockdown}"*"%{else}"s3:GetObject"%{endif},
      "Resource": "*"
    }]
  }
  EOF
}
`
			fp, res := scanHardeningSingle(t, "infra/iam_b9_clean.tf", tf)
			if got := countRule(res.ActiveFindings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 false-positive LATIS-HARD-002 findings on safe %%{if} heredocs, got %d: %+v",
					got, res.ActiveFindings)
			}
			if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
				t.Fatalf("expected heredoc %%{if} directives to continue withholding tf-iam-strict credit, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("nit1_envoy_path_separated_prefix_root_rejected", func(t *testing.T) {
		envoyInvalid := `
static_resources:
  listeners:
    - name: invalid_path_sep_root
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/healthz" }
                        - match: { path_separated_prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
    - name: invalid_camel_path_sep_root
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { pathSeparatedPrefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpBad, _ := scanHardeningSingle(t, "envoy/jwt_path_sep_invalid.yaml", envoyInvalid)
		if fpBad.Hardening.HasStrictAuthOrMTLS || len(fpBad.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO envoy-jwt credit for path_separated_prefix: \"/\", got %+v", fpBad.Hardening)
		}

		// Valid prefix: "/" catch-all with safe preceding /healthz rule still earns credit.
		envoyValid := `
static_resources:
  listeners:
    - name: valid_prefix_root
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers: { idp: { issuer: "https://idp.example.com/" } }
                      rules:
                        - match: { prefix: "/healthz" }
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpOK, resOK := scanHardeningSingle(t, "envoy/jwt_prefix_ok.yaml", envoyValid)
		if countRule(resOK.ActiveFindings, policy.RuleHardeningAccess) != 0 ||
			!slices.Contains(fpOK.Hardening.AuthControls, "envoy-jwt:valid_prefix_root") {
			t.Fatalf("expected envoy-jwt:valid_prefix_root credit, got findings=%+v controls=%v",
				resOK.ActiveFindings, fpOK.Hardening.AuthControls)
		}
	})

	t.Run("nit7_cloudwatch_logs_arn_wildcard_segment", func(t *testing.T) {
		wildLogs := `
resource "aws_iam_policy" "cw_star_stream" {
  name = "cw-star-stream"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:*:log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_prefix_star_stream" {
  name = "cw-prefix-star-stream"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/*:log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_empty_group_stream" {
  name = "cw-empty-group-stream"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group::log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_qmark_group_stream" {
  name = "cw-qmark-group-stream"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:?/app:log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_scoped_action_wild_group" {
  name = "cw-scoped-action-wild-group"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:*:log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_scoped_action_prefix_wild_group" {
  name = "cw-scoped-action-prefix-wild-group"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:/aws/*:log-stream:*"
    }]
  })
}

resource "aws_iam_policy" "cw_interp_wild_group" {
  name = "cw-interp-wild-group"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:PutLogEvents"]
      Resource = "arn:aws:logs:${var.region}:${var.account}:log-group:*:log-stream:*"
    }]
  })
}
`
		fpWild, resWild := scanHardeningSingle(t, "infra/cw_wild.tf", wildLogs)
		if got := countRule(resWild.ActiveFindings, policy.RuleHardeningAccess); got != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for Action=* with wildcard CloudWatch log-group ARNs, got %d: %+v",
				got, resWild.ActiveFindings)
		}
		if fpWild.Hardening.HasStrictAuthOrMTLS || len(fpWild.Hardening.AuthControls) != 0 {
			t.Fatalf("expected NO tf-iam-strict credit for wildcard CloudWatch log-group ARNs, got %+v", fpWild.Hardening)
		}

		// Genuinely scoped CloudWatch Logs ARNs remain accepted and earn strict credit.
		baseWild := `
resource "aws_iam_policy" "cw_ok" {
  name = "cw-ok"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "arn:aws:logs:us-east-1:123456789012:log-group:*:log-stream:*"
    }]
  })
}
`
		scopedLogs := `
resource "aws_iam_policy" "cw_ok" {
  name = "cw-ok"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = [
        "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/my-fn:*",
        "arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/my-fn:log-stream:*"
      ]
    }]
  })
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/cw_ok.tf", scopedLogs)
		if got := countRule(resOK.ActiveFindings, policy.RuleHardeningAccess); got != 0 {
			t.Fatalf("expected 0 findings for scoped CloudWatch Logs ARNs, got %+v", resOK.ActiveFindings)
		}
		if !fpOK.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fpOK.Hardening.AuthControls, "tf-iam-strict:aws_iam_policy.cw_ok") {
			t.Fatalf("expected tf-iam-strict:aws_iam_policy.cw_ok credit, got %+v", fpOK.Hardening)
		}
		if msg := scanner.VerifyFileRemediation("infra/cw_ok.tf", []byte(baseWild), []byte(scopedLogs), []model.RuleID{policy.RuleHardeningAccess}, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to PASS from log-group:*:log-stream:* to scoped log-group ARNs, got: %s", msg)
		}
	})
}
