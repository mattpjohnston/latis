package scanner_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func loop15CountRule(findings []model.Finding, ruleID model.RuleID) int {
	n := 0
	for _, f := range findings {
		if f.RuleID == ruleID {
			n++
		}
	}
	return n
}

func loop15EvalDiffGate(t *testing.T, relPath, baseContent, headContent string, pol policy.Policy) *model.DiffResult {
	t.Helper()
	dir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	writeFile := func(content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@latis.sh")
	writeFile(baseContent)
	runGit("add", "-A")
	runGit("commit", "-m", "base")
	runGit("checkout", "-b", "pr")
	writeFile(headContent)
	runGit("add", "-A")
	runGit("commit", "-m", "head")

	res, err := diffgate.EvaluateRange(t.Context(), dir, "main..HEAD", pol)
	if err != nil {
		t.Fatalf("diffgate.EvaluateRange failed: %v", err)
	}
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("DiffResult.ValidateInvariants failed: %v", err)
	}
	return res
}

func TestHardeningAccessLoop15(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)
	accessRules := []model.RuleID{policy.RuleHardeningAccess}

	t.Run("b1_tf_locals_stale_hasstr_after_rawanyvariants_promotion", func(t *testing.T) {
		t.Run("non_json_placeholder_plus_dynamic_key_wildcard_in_doc_list", func(t *testing.T) {
			cases := map[string]string{
				"exact_reproducer_jsonencode_dyn_key": `
locals {
  docs = {
    (var.dyn_key) = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    safe          = "placeholder"
  }
  doc_list = [local.docs["safe"]]
}

data "aws_iam_policy_document" "bypass" {
  source_policy_documents = local.doc_list
}
`,
				"raw_json_string_dyn_key_plus_placeholder": `
locals {
  docs = {
    (var.dyn_key) = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"*\",\"Resource\":\"*\"}]}"
    safe          = "placeholder"
  }
  doc_list = [local.docs["safe"]]
}

data "aws_iam_policy_document" "bypass" {
  source_policy_documents = local.doc_list
}
`,
				"valid_jsonencode_strict_plus_dyn_key_wildcard": `
locals {
  docs = {
    (var.dyn_key) = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    safe          = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })
  }
  doc_list = [local.docs["safe"]]
}

data "aws_iam_policy_document" "both" {
  source_policy_documents = local.doc_list
}
`,
				"valid_json_string_strict_plus_dyn_key_wildcard": `
locals {
  docs = {
    (var.dyn_key) = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    safe          = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::corp-bucket/*\"}]}"
  }
  doc_list = [local.docs["safe"]]
}

data "aws_iam_policy_document" "both_str" {
  source_policy_documents = local.doc_list
}
`,
				"list_val_strict_plus_dyn_key_wildcard": `
locals {
  docs = {
    (var.dyn_key) = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    safe          = [jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }] })]
  }
}

data "aws_iam_policy_document" "list_dyn" {
  source_policy_documents = local.docs["safe"]
}
`,
				"empty_list_plus_dyn_key_wildcard": `
locals {
  docs = {
    (var.dyn_key) = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
    safe          = []
  }
}

data "aws_iam_policy_document" "empty_list_dyn" {
  source_policy_documents = local.docs["safe"]
}
`,
			}

			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					fp, _ := scanner.ScanFileBytes("infra/b1_"+name+".tf", []byte(tf), pol, nil)
					if got := loop15CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("case %s: expected >=1 LATIS-HARD-004 finding, got %d (state=%+v)", name, got, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=true, got %+v", name, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false, got %+v", name, fp.Hardening)
					}
				})
			}
		})

		t.Run("positive_strict_doc_list_still_earns_credit", func(t *testing.T) {
			cases := map[string]string{
				"strict_jsonencode_doc_list": `
locals {
  docs = {
    safe = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-bucket/*" }]
    })
  }
  doc_list = [local.docs["safe"]]
}

data "aws_iam_policy_document" "strict" {
  source_policy_documents = local.doc_list
}
`,
				"strict_json_string_doc_list": `
locals {
  docs = {
    safe = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::corp-bucket/*\"}]}"
  }
  doc_list = [local.docs["safe"]]
}

data "aws_iam_policy_document" "strict_str" {
  source_policy_documents = local.doc_list
}
`,
			}

			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					fp, _ := scanner.ScanFileBytes("infra/b1_"+name+".tf", []byte(tf), pol, nil)
					if got := loop15CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
						t.Fatalf("case %s: expected 0 findings, got %d: %+v", name, got, fp.Findings)
					}
					if fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=false, got %+v", name, fp.Hardening)
					}
					if !fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=true, got %+v", name, fp.Hardening)
					}
				})
			}
		})
	})

	t.Run("b2_tf_nested_templates_desync_and_depth17_off_by_one", func(t *testing.T) {
		t.Run("1a_desync_breakout_in_sid_catches_trailing_if_wildcard", func(t *testing.T) {
			tf := `
locals {
  breakout = "\", \"Action\": \"s3:GetObject\", \"Resource\": \"arn:aws:s3:::b/*\" }, { \"Effect\": \"Allow\", \"Action\": \""
}

resource "aws_iam_policy" "desync" {
  name = "desync"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": "${"a${local.breakout}"}%{if var.c1}s3:GetObject%{else}*%{endif}",
        "Resource": "*"
      }
    ]
  }
  EOF
}
`
			fp, _ := scanner.ScanFileBytes("infra/b2_1a_desync.tf", []byte(tf), pol, nil)
			if got := loop15CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
				t.Fatalf("expected >=1 LATIS-HARD-004 finding for 1A nested-template desync, got %d (state=%+v)", got, fp.Hardening)
			}
			if !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=true for 1A desync, got %+v", fp.Hardening)
			}
			if fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("expected HasStrictAuthOrMTLS=false for 1A desync, got %+v", fp.Hardening)
			}
		})

		t.Run("1b_branch_value_breakout_in_sid_catches_else_wildcard", func(t *testing.T) {
			cases := map[string]string{
				"quoted_nested_template_in_else": `
locals {
  evil = "\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "branch_breakout" {
  name = "branch_breakout"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": %{if var.c1}"s1"%{else}"${"a${local.evil}"}"%{endif},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
				"unquoted_nested_template_in_else": `
locals {
  evil = "\", \"Action\": \"*\", \"Resource\": \"*\" }, { \"Effect\": \"Allow\", \"Sid\": \"y"
}

resource "aws_iam_policy" "branch_breakout_unquoted" {
  name = "branch_breakout_unquoted"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": %{if var.c1}"s1"%{else}${"\"a${local.evil}\""}%{endif},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`,
			}

			for name, tf := range cases {
				t.Run(name, func(t *testing.T) {
					fp, _ := scanner.ScanFileBytes("infra/b2_1b_"+name+".tf", []byte(tf), pol, nil)
					if got := loop15CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("case %s: expected >=1 LATIS-HARD-004 finding for 1B branch-value breakout, got %d (state=%+v)", name, got, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("case %s: expected HasWeakAccessControl=true, got %+v", name, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=false, got %+v", name, fp.Hardening)
					}
				})
			}
		})

		t.Run("exact_depths_14_through_20_wrapping_jsonencode_all_emit_finding", func(t *testing.T) {
			wrapSingleInterp := func(inner string, depth int) string {
				expr := inner
				for range depth {
					expr = fmt.Sprintf(`"${%s}"`, expr)
				}
				return expr
			}
			innerWildcard := `jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })`

			for depth := 14; depth <= 20; depth++ {
				t.Run(fmt.Sprintf("direct_depth_%d", depth), func(t *testing.T) {
					tf := fmt.Sprintf(`
resource "aws_iam_policy" "deep_%d" {
  name   = "deep_%d"
  policy = %s
}
`, depth, depth, wrapSingleInterp(innerWildcard, depth))
					fp, _ := scanner.ScanFileBytes(fmt.Sprintf("infra/b2_depth_%d.tf", depth), []byte(tf), pol, nil)
					if got := loop15CountRule(fp.Findings, policy.RuleHardeningAccess); got < 1 {
						t.Fatalf("depth %d: expected >=1 LATIS-HARD-004 finding, got %d (state=%+v)", depth, got, fp.Hardening)
					}
					if !fp.Hardening.HasWeakAccessControl {
						t.Fatalf("depth %d: expected HasWeakAccessControl=true, got %+v", depth, fp.Hardening)
					}
					if fp.Hardening.HasStrictAuthOrMTLS {
						t.Fatalf("depth %d: expected HasStrictAuthOrMTLS=false, got %+v", depth, fp.Hardening)
					}
				})
			}

			// Verify depth 17 also fails closed via locals indirection and inside jsonencode field interpolation.
			t.Run("local_depth_17_and_jsonencode_field_depth_17", func(t *testing.T) {
				tfLocal := fmt.Sprintf(`
locals {
  p = %s
}
resource "aws_iam_policy" "local_deep" {
  name   = "local_deep"
  policy = local.p
}
`, wrapSingleInterp(innerWildcard, 17))
				fpLocal, _ := scanner.ScanFileBytes("infra/b2_local_depth_17.tf", []byte(tfLocal), pol, nil)
				if got := loop15CountRule(fpLocal.Findings, policy.RuleHardeningAccess); got < 1 || !fpLocal.Hardening.HasWeakAccessControl {
					t.Fatalf("expected depth-17 local template to fail closed, got findings=%d state=%+v", got, fpLocal.Hardening)
				}

				tfField := fmt.Sprintf(`
locals {
  act = "*"
}
resource "aws_iam_policy" "field_deep" {
  name = "field_deep"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = %s
      Resource = "arn:aws:s3:::corp-bucket/*"
    }]
  })
}
`, wrapSingleInterp("local.act", 17))
				fpField, _ := scanner.ScanFileBytes("infra/b2_field_depth_17.tf", []byte(tfField), pol, nil)
				if got := loop15CountRule(fpField.Findings, policy.RuleHardeningAccess); got < 1 || !fpField.Hardening.HasWeakAccessControl {
					t.Fatalf("expected depth-17 jsonencode field interpolation to fail closed, got findings=%d state=%+v", got, fpField.Hardening)
				}

				tfNonSingle := fmt.Sprintf(`
resource "aws_iam_policy" "heredoc_depth_17" {
  name = "heredoc_depth_17"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": "${%s}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`, wrapSingleInterp("local.x", 16))
				fpNonSingle, _ := scanner.ScanFileBytes("infra/b2_heredoc_depth_17.tf", []byte(tfNonSingle), pol, nil)
				if got := loop15CountRule(fpNonSingle.Findings, policy.RuleHardeningAccess); got < 1 || !fpNonSingle.Hardening.HasWeakAccessControl {
					t.Fatalf("expected depth-17 nested interpolation inside heredoc to fail closed, got findings=%d state=%+v", got, fpNonSingle.Hardening)
				}
			})
		})

		t.Run("benign_sid_interpolations_and_metadata_ifs_have_zero_fp", func(t *testing.T) {
			tf := `
resource "aws_iam_policy" "benign_sid" {
  name = "benign_sid"
  policy = <<-EOF
  {
    "Version": "2012-10-17",
    "Statement": [
      {
        "Effect": "Allow",
        "Sid": "${var.prefix}-read",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": %{if var.c1}"s1"%{else}"s2"%{endif},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": %{if var.c2}"s3"%{else}"${"prefix-${var.env}"}"%{endif},
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": "%{if var.c3}a%{else}b%{endif}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": "%{if var.c4}a%{else}b%{endif}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": "%{if var.c5}a%{else}b%{endif}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": "%{if var.c6}a%{else}b%{endif}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      },
      {
        "Effect": "Allow",
        "Sid": "%{if var.c7}a%{else}b%{endif}",
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::corp-bucket/*"
      }
    ]
  }
  EOF
}
`
			fp, _ := scanner.ScanFileBytes("infra/b2_benign_sid.tf", []byte(tf), pol, nil)
			if got := loop15CountRule(fp.Findings, policy.RuleHardeningAccess); got != 0 {
				t.Fatalf("expected 0 findings for benign Sid interpolations/metadata ifs, got %d: %+v", got, fp.Findings)
			}
			if fp.Hardening.HasWeakAccessControl {
				t.Fatalf("expected HasWeakAccessControl=false for benign Sid policy, got %+v", fp.Hardening)
			}
		})
	})

	t.Run("b3_and_nit3_envoy_default_filter_chain_distinct_chain_key_and_ast_parity", func(t *testing.T) {
		t.Run("filter_chains_and_default_filter_chain_emit_distinct_mtls_controls_and_catch_pr_regression", func(t *testing.T) {
			baseEnvoy := `
static_resources:
  listeners:
    - name: public
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
          filters: []
      default_filter_chain:
        transport_socket:
          name: envoy.transport_sockets.tls
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
            require_client_certificate: true
        filters: []
`
			headEnvoy := `
static_resources:
  listeners:
    - name: public
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
          filters: []
      default_filter_chain:
        filters: []
`
			baseFP, _ := scanner.ScanFileBytes("envoy/b3_mtls.yaml", []byte(baseEnvoy), pol, nil)
			if !slices.Contains(baseFP.Hardening.AuthControls, "envoy-mtls:public") ||
				!slices.Contains(baseFP.Hardening.AuthControls, "envoy-mtls:public#default") {
				t.Fatalf("expected AuthControls to contain both envoy-mtls:public and envoy-mtls:public#default, got %+v", baseFP.Hardening.AuthControls)
			}

			headFP, _ := scanner.ScanFileBytes("envoy/b3_mtls.yaml", []byte(headEnvoy), pol, nil)
			if slices.Contains(headFP.Hardening.AuthControls, "envoy-mtls:public#default") {
				t.Fatalf("expected head AuthControls to lose envoy-mtls:public#default, got %+v", headFP.Hardening.AuthControls)
			}

			dg := loop15EvalDiffGate(t, "envoy/b3_mtls.yaml", baseEnvoy, headEnvoy, pol)
			if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
				t.Fatalf("expected diffgate FAIL with regressions when stripping transport_socket from default_filter_chain, got status=%s regs=%+v", dg.GateStatus, dg.Regressions)
			}
		})

		t.Run("camelCase_defaultFilterChain_and_shared_alias_ext_authz_distinct_keys", func(t *testing.T) {
			baseEnvoy := `
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - &shared_chain
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc:
                          cluster_name: authz
                  - name: envoy.filters.http.router
      defaultFilterChain: *shared_chain
`
			headEnvoy := strings.Replace(baseEnvoy, "defaultFilterChain: *shared_chain", "defaultFilterChain:\n        filters: []", 1)

			start := time.Now()
			baseFP, _ := scanner.ScanFileBytes("envoy/b3_ext_authz.yaml", []byte(baseEnvoy), pol, nil)
			if elapsed := time.Since(start); elapsed > 5*time.Second {
				t.Fatalf("Envoy alias scan took too long: %v", elapsed)
			}
			if !slices.Contains(baseFP.Hardening.AuthControls, "envoy-ext-authz:api") ||
				!slices.Contains(baseFP.Hardening.AuthControls, "envoy-ext-authz:api#default") {
				t.Fatalf("expected AuthControls to contain both envoy-ext-authz:api and envoy-ext-authz:api#default, got %+v", baseFP.Hardening.AuthControls)
			}

			dg := loop15EvalDiffGate(t, "envoy/b3_ext_authz.yaml", baseEnvoy, headEnvoy, pol)
			if dg.GateStatus != model.GateFail || len(dg.Regressions) == 0 {
				t.Fatalf("expected diffgate FAIL when removing ext_authz from defaultFilterChain, got status=%s regs=%+v", dg.GateStatus, dg.Regressions)
			}

			// Self-referential alias cycle on default_filter_chain must terminate cleanly.
			cyclicYAML := `
static_resources:
  listeners:
    - name: cyclic
      default_filter_chain: &loop
        default_filter_chain: *loop
`
			cycleStart := time.Now()
			_, _ = scanner.ScanFileBytes("envoy/b3_default_chain_cycle.yaml", []byte(cyclicYAML), pol, nil)
			if elapsed := time.Since(cycleStart); elapsed > 5*time.Second {
				t.Fatalf("cyclic default_filter_chain took too long: %v", elapsed)
			}
		})

		t.Run("standalone_default_filter_chain_passes_ast_prefilter_and_hcm_guard", func(t *testing.T) {
			cases := []struct {
				name       string
				yaml       string
				wantCtrl   string
				wantWeak   bool
				wantStrict bool
			}{
				{
					name: "standalone_snake_strict_mtls",
					yaml: `
default_filter_chain:
  transport_socket:
    name: envoy.transport_sockets.tls
    typed_config:
      require_client_certificate: true
  filters: []
`,
					wantCtrl:   "envoy-mtls:default",
					wantWeak:   false,
					wantStrict: true,
				},
				{
					name: "standalone_camel_weak_mtls",
					yaml: `
defaultFilterChain:
  transport_socket:
    name: envoy.transport_sockets.tls
    typed_config:
      require_client_certificate: false
  filters: []
`,
					wantWeak:   true,
					wantStrict: false,
				},
				{
					name: "listener_only_default_filter_chain_no_filter_chains",
					yaml: `
static_resources:
  listeners:
    - name: fallback_only
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      default_filter_chain:
        transport_socket:
          name: envoy.transport_sockets.tls
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
            require_client_certificate: true
        filters: []
`,
					wantCtrl:   "envoy-mtls:fallback_only#default",
					wantWeak:   false,
					wantStrict: true,
				},
				{
					name: "container_with_default_filter_chain_and_stray_http_filters_not_hcm",
					yaml: `
name: envoy.filters.network.http_connection_manager
default_filter_chain:
  filters: []
http_filters:
  - name: envoy.filters.http.ext_authz
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
      grpc_service:
        envoy_grpc:
          cluster_name: authz
  - name: envoy.filters.http.router
`,
					wantWeak:   false,
					wantStrict: false,
				},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					fp, _ := scanner.ScanFileBytes("envoy/nit3_"+tc.name+".yaml", []byte(tc.yaml), pol, nil)
					if fp.Hardening.HasWeakAccessControl != tc.wantWeak {
						t.Fatalf("case %s: HasWeakAccessControl=%v, want %v (findings=%+v)", tc.name, fp.Hardening.HasWeakAccessControl, tc.wantWeak, fp.Findings)
					}
					if fp.Hardening.HasStrictAuthOrMTLS != tc.wantStrict {
						t.Fatalf("case %s: HasStrictAuthOrMTLS=%v, want %v (controls=%+v)", tc.name, fp.Hardening.HasStrictAuthOrMTLS, tc.wantStrict, fp.Hardening.AuthControls)
					}
					if tc.wantCtrl != "" && !slices.Contains(fp.Hardening.AuthControls, tc.wantCtrl) {
						t.Fatalf("case %s: expected AuthControls to include %q, got %+v", tc.name, tc.wantCtrl, fp.Hardening.AuthControls)
					}
				})
			}
		})
	})

	t.Run("b4_envoy_per_filter_type_validation_against_auth_kind", func(t *testing.T) {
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
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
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

		makeExtAuthzYAML := func(routeOverride string) string {
			return fmt.Sprintf(`
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      typed_per_filter_config:
                        envoy.filters.http.ext_authz:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
%s
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      grpc_service:
                        envoy_grpc:
                          cluster_name: authz
                  - name: envoy.filters.http.router
`, routeOverride)
		}

		makeJWTYAML := func(routeOverride string) string {
			return fmt.Sprintf(`
static_resources:
  listeners:
    - name: api
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                route_config:
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      typed_per_filter_config:
                        envoy.filters.http.jwt_authn:
                          "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                          disabled: true
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: app }
                          typed_per_filter_config:
                            envoy.filters.http.jwt_authn:
%s
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp:
                          issuer: https://idp.example.com
                          remote_jwks:
                            http_uri: { uri: https://idp.example.com/.well-known/jwks.json, cluster: jwks, timeout: 5s }
                      requirement_map:
                        req1:
                          provider_name: idp
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`, routeOverride)
		}

		t.Run("bogus_and_mismatched_types_fail_closed_and_fail_remediation", func(t *testing.T) {
			bogusCases := map[string]string{
				"ext_authz_protobuf_struct": makeExtAuthzYAML(`                              "@type": type.googleapis.com/google.protobuf.Struct
                              check_settings: {}`),
				"ext_authz_typedstruct_bogus_type_url": makeExtAuthzYAML(`                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/google.protobuf.Struct
                              value:
                                check_settings: {}`),
				"ext_authz_filterconfig_bogus_inner": makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/google.protobuf.Struct
                                check_settings: {}`),
				"ext_authz_mismatched_jwt_perroute": makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              check_settings: {}`),
				"ext_authz_base_type_with_check_settings_only": makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                              check_settings: {}`),
				"jwt_protobuf_struct": makeJWTYAML(`                              "@type": type.googleapis.com/google.protobuf.Struct
                              requirement_name: req1`),
				"jwt_mismatched_ext_authz_perroute": makeJWTYAML(`                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              requirement_name: req1`),
				"jwt_filter_type_not_perroute": makeJWTYAML(`                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                              requirement_name: req1`),
				"jwt_spoofed_prefix_type": makeJWTYAML(`                              "@type": type.googleapis.com/evil.envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: req1`),
			}

			for name, yml := range bogusCases {
				t.Run(name, func(t *testing.T) {
					relPath := "envoy/b4_bogus_" + name + ".yaml"
					fp, _ := scanner.ScanFileBytes(relPath, []byte(yml), pol, nil)
					if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
						t.Fatalf("case %s: expected bogus/mismatched per-filter @type NOT to earn strict auth credit, got %+v", name, fp.Hardening)
					}
					if msg := scanner.VerifyFileRemediation(relPath, []byte(weakMTLSBase), []byte(yml), accessRules, pol); msg == "" {
						t.Fatalf("case %s: expected replacing weak mTLS listener with bogus per-filter @type to FAIL VerifyFileRemediation", name)
					}
				})
			}
		})

		t.Run("valid_perroute_and_wrapped_overrides_continue_to_enforce", func(t *testing.T) {
			validCases := map[string]struct {
				yml      string
				wantCtrl string
			}{
				"ext_authz_v3_perroute": {
					yml: makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              check_settings: {}`),
					wantCtrl: "envoy-ext-authz:api",
				},
				"ext_authz_v2_perroute": {
					yml: makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.config.filter.http.ext_authz.v2.ExtAuthzPerRoute
                              check_settings: {}`),
					wantCtrl: "envoy-ext-authz:api",
				},
				"ext_authz_v3_typedstruct_wrapped": {
					yml: makeExtAuthzYAML(`                              "@type": type.googleapis.com/xds.type.v3.TypedStruct
                              type_url: type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              value:
                                check_settings: {}`),
					wantCtrl: "envoy-ext-authz:api",
				},
				"ext_authz_filterconfig_wrapped": {
					yml: makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                check_settings: {}`),
					wantCtrl: "envoy-ext-authz:api",
				},
				"ext_authz_filterconfig_is_optional_false_perroute": {
					yml: makeExtAuthzYAML(`                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              is_optional: false
                              config:
                                "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                                check_settings: {}`),
					wantCtrl: "envoy-ext-authz:api",
				},
				"jwt_v3_perroute": {
					yml: makeJWTYAML(`                              "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                              requirement_name: req1`),
					wantCtrl: "envoy-jwt:api",
				},
				"jwt_v2alpha_perroute": {
					yml: makeJWTYAML(`                              "@type": type.googleapis.com/envoy.config.filter.http.jwt_authn.v2alpha.PerRouteConfig
                              requirement_name: req1`),
					wantCtrl: "envoy-jwt:api",
				},
				"jwt_filterconfig_typedstruct_wrapped": {
					yml: makeJWTYAML(`                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              config:
                                "@type": type.googleapis.com/xds.type.v3.TypedStruct
                                type_url: type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.PerRouteConfig
                                value:
                                  requirement_name: req1`),
					wantCtrl: "envoy-jwt:api",
				},
			}

			for name, tc := range validCases {
				t.Run(name, func(t *testing.T) {
					fp, _ := scanner.ScanFileBytes("envoy/b4_valid_"+name+".yaml", []byte(tc.yml), pol, nil)
					if !fp.Hardening.HasStrictAuthOrMTLS || !slices.Contains(fp.Hardening.AuthControls, tc.wantCtrl) {
						t.Fatalf("case %s: expected HasStrictAuthOrMTLS=true with %q, got %+v", name, tc.wantCtrl, fp.Hardening)
					}
				})
			}
		})
	})

	t.Run("nit1_cfn_principal_sub_map_key_and_suffix_consistency", func(t *testing.T) {
		makeRole := func(principalYAML, inlineAction, inlineResource string) string {
			return fmt.Sprintf(`
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  ServiceName: { Type: String }
  OidcProvider: { Type: String }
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
                Action: %s
                Resource: %s
`, principalYAML, inlineAction, inlineResource)
		}

		// Scoped principals consistent across .amazonaws.com and .${AWS::URLSuffix} and matched to Principal key.
		scopedPrincipals := map[string]string{
			"service_sub_amazonaws":      `Service: !Sub "${ServiceName}.amazonaws.com"`,
			"service_sub_urlsuffix_var":  `Service: !Sub "${ServiceName}.${AWS::URLSuffix}"`,
			"service_sub_urlsuffix_lit":  `Service: !Sub "ec2.${AWS::URLSuffix}"`,
			"aws_sub_partition_arn":      `AWS: !Sub "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"`,
			"federated_sub_oidc_arn":     `Federated: !Sub "arn:${AWS::Partition}:iam::${AWS::AccountId}:oidc-provider/${OidcProvider}"`,
			"federated_sub_cognito_urls": `Federated: !Sub "cognito-identity.${AWS::URLSuffix}"`,
		}
		for name, prin := range scopedPrincipals {
			t.Run("scoped_"+name, func(t *testing.T) {
				base := makeRole(prin, `"*"`, `"*"`)
				head := makeRole(prin, "s3:GetObject", `"arn:aws:s3:::corp-bucket/*"`)
				fp, _ := scanner.ScanFileBytes("cfn/nit1_"+name+".yaml", []byte(head), pol, nil)
				if !fp.Hardening.HasStrictAuthOrMTLS {
					t.Fatalf("case %s: expected HasStrictAuthOrMTLS=true for scoped Principal, got %+v", name, fp.Hardening)
				}
				if msg := scanner.VerifyFileRemediation("cfn/nit1_"+name+".yaml", []byte(base), []byte(head), accessRules, pol); msg != "" {
					t.Fatalf("case %s: expected VerifyFileRemediation to pass, got %q", name, msg)
				}
			})
		}

		// Mismatched Principal map keys or empty-prefix suffixes MUST be treated as opaque (withholding credit).
		opaquePrincipals := map[string]string{
			"aws_with_service_domain":          `AWS: !Sub "${ServiceName}.amazonaws.com"`,
			"aws_with_urlsuffix":               `AWS: !Sub "ec2.${AWS::URLSuffix}"`,
			"service_with_arn":                 `Service: !Sub "arn:aws:iam::${AWS::AccountId}:root"`,
			"service_with_empty_prefix_com":    `Service: !Sub ".amazonaws.com"`,
			"service_with_empty_prefix_suffix": `Service: !Sub ".${AWS::URLSuffix}"`,
			"canonical_user_with_arn":          `CanonicalUser: !Sub "arn:aws:iam::${AWS::AccountId}:root"`,
		}
		for name, prin := range opaquePrincipals {
			t.Run("opaque_"+name, func(t *testing.T) {
				head := makeRole(prin, "s3:GetObject", `"arn:aws:s3:::corp-bucket/*"`)
				fp, _ := scanner.ScanFileBytes("cfn/nit1_opaque_"+name+".yaml", []byte(head), pol, nil)
				if fp.Hardening.HasStrictAuthOrMTLS || len(fp.Hardening.AuthControls) != 0 {
					t.Fatalf("case %s: expected mismatched/malformed Principal !Sub to be opaque and withhold Role credit, got %+v", name, fp.Hardening)
				}
			})
		}
	})
}
