package scanner_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func buildRemLoop9EnvoyEdgeAliasBombYAML(levels int, withRateLimit bool) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: public_http\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config: &n0\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("                stat_prefix: ingress_http\n")
	b.WriteString("                http_filters:\n")
	if withRateLimit {
		b.WriteString("                  - name: envoy.filters.http.local_ratelimit\n")
		b.WriteString("                    typed_config:\n")
		b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit\n")
		b.WriteString("                      stat_prefix: http_local_rate_limiter\n")
		b.WriteString("                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }\n")
		b.WriteString("                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
		b.WriteString("                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
	}
	b.WriteString("                  - name: envoy.filters.http.router\n")
	b.WriteString("x_bomb:\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func buildRemLoop9EnvoyAccessAliasBombYAML(levels int, requireCert bool) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: public_https\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - transport_socket:\n")
	b.WriteString("            name: envoy.transport_sockets.tls\n")
	b.WriteString("            typed_config: &n0\n")
	b.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
	if requireCert {
		b.WriteString("              require_client_certificate: true\n")
		b.WriteString("              common_tls_context:\n")
		b.WriteString("                validation_context:\n")
		b.WriteString("                  trusted_ca: { filename: /etc/certs/ca.pem }\n")
		b.WriteString("                  trust_chain_verification: VERIFY_TRUST_CHAIN\n")
	} else {
		b.WriteString("              require_client_certificate: false\n")
	}
	b.WriteString("x_bomb:\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func TestHardeningRemediationLoop9(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b1_tf_iam_role_multifile_and_parameterized_policy_doc", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Case 1: Multi-file Terraform where data.aws_iam_policy_document.assume lives in another file (data.tf).
		baseMultiFile := `
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
}
`
		headMultiFileFixed := `
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
    })
  }
}
`
		headMultiFileDeleteAssume := `
resource "aws_iam_role" "app" {
  name = "app"
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
    })
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", []byte(baseMultiFile), []byte(headMultiFileFixed), rules, pol); msg != "" {
			t.Fatalf("expected multi-file data.aws_iam_policy_document remediation to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", []byte(baseMultiFile), []byte(headMultiFileDeleteAssume), rules, pol); msg == "" {
			t.Fatal("expected deleting external-file assume_role_policy during remediation to fail")
		}

		// Case 2: Clean same-file parameterized data.aws_iam_policy_document (0 findings, resources = [var.bucket_arn]).
		baseParamDoc := `
data "aws_iam_policy_document" "extra" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = [var.bucket_arn]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = data.aws_iam_policy_document.extra.json
  }
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
}
`
		headParamDocFixed := strings.Replace(
			baseParamDoc,
			`Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]`,
			`Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]`,
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/param_doc.tf", []byte(baseParamDoc), []byte(headParamDocFixed), rules, pol); msg != "" {
			t.Fatalf("expected remediation with clean same-file parameterized data.aws_iam_policy_document to pass, got: %s", msg)
		}

		// Case 3: Guardrail — same-file weak data doc referenced by inline_policy MUST still require strict posture on head.
		baseWeakSameFileDoc := `
data "aws_iam_policy_document" "weak_doc" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = data.aws_iam_policy_document.weak_doc.json
  }
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
}
`
		cheatOpaqueWeakRef := `
data "aws_iam_policy_document" "weak_doc" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::my-bucket/*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = var.opaque_policy
  }
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
    })
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/weak_doc_ref.tf", []byte(baseWeakSameFileDoc), []byte(cheatOpaqueWeakRef), rules, pol); msg == "" {
			t.Fatal("expected replacing a weak same-file data.aws_iam_policy_document reference with opaque var to fail remediation")
		}

		// Case 4: Guardrail — same-file strict data doc referenced by inline_policy MUST NOT be weakened to opaque var.
		baseStrictSameFileDoc := `
data "aws_iam_policy_document" "strict_doc" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::my-bucket/*"]
  }
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = data.aws_iam_policy_document.strict_doc.json
  }
  inline_policy {
    name = "bad"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
}
`
		cheatWeakenStrictRef := strings.Replace(
			strings.Replace(
				baseStrictSameFileDoc,
				`policy = data.aws_iam_policy_document.strict_doc.json`,
				`policy = var.opaque_policy`,
				1,
			),
			`Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]`,
			`Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]`,
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/strict_doc_ref.tf", []byte(baseStrictSameFileDoc), []byte(cheatWeakenStrictRef), rules, pol); msg == "" {
			t.Fatal("expected weakening a strict same-file data.aws_iam_policy_document reference to opaque var to fail remediation")
		}
	})

	t.Run("b2_nit6_envoy_yaml_alias_bomb_and_cycle_remediation", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		cleanWeakEdge := `
static_resources:
  listeners:
    - name: public_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: envoy.filters.http.router
`
		cleanStrictEdge := `
static_resources:
  listeners:
    - name: public_http
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: ingress_http
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                  - name: envoy.filters.http.router
`
		// 18 binary alias levels would expand to 2^18 = 262,144+ visits without a cap.
		headEdgeBomb := buildRemLoop9EnvoyEdgeAliasBombYAML(18, true)
		baseEdgeBomb := buildRemLoop9EnvoyEdgeAliasBombYAML(18, false)

		start := time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/edge_bomb_head.yaml", []byte(cleanWeakEdge), []byte(headEdgeBomb), wafRules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject Envoy WAF head YAML alias bomb fail-closed")
		}
		if msg := scanner.VerifyFileRemediation("envoy/edge_bomb_base.yaml", []byte(baseEdgeBomb), []byte(cleanStrictEdge), wafRules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to allow remediating Envoy WAF base YAML alias bomb to clean strict config, got: %q", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy WAF alias bomb verification took too long: %s", elapsed)
		}

		cleanWeakMTLS := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		cleanStrictMTLS := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
`
		headAccessBomb := buildRemLoop9EnvoyAccessAliasBombYAML(18, true)
		baseAccessBomb := buildRemLoop9EnvoyAccessAliasBombYAML(18, false)

		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/access_bomb_head.yaml", []byte(cleanWeakMTLS), []byte(headAccessBomb), accessRules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject Envoy access head YAML alias bomb fail-closed")
		}
		if msg := scanner.VerifyFileRemediation("envoy/access_bomb_base.yaml", []byte(baseAccessBomb), []byte(cleanStrictMTLS), accessRules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to allow remediating Envoy access base YAML alias bomb to clean strict config, got: %q", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy access alias bomb verification took too long: %s", elapsed)
		}

		// Alias bomb nested directly inside DownstreamTlsContext.common_tls_context exercises
		// envoyInventoryNodeHasAcceptUntrusted's shared visit counter.
		var nestedBomb strings.Builder
		nestedBomb.WriteString("static_resources:\n")
		nestedBomb.WriteString("  listeners:\n")
		nestedBomb.WriteString("    - name: public_https\n")
		nestedBomb.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n")
		nestedBomb.WriteString("      filter_chains:\n")
		nestedBomb.WriteString("        - transport_socket:\n")
		nestedBomb.WriteString("            name: envoy.transport_sockets.tls\n")
		nestedBomb.WriteString("            typed_config:\n")
		nestedBomb.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
		nestedBomb.WriteString("              require_client_certificate: true\n")
		nestedBomb.WriteString("              common_tls_context:\n")
		nestedBomb.WriteString("                validation_context:\n")
		nestedBomb.WriteString("                  trusted_ca: &tc0 { filename: /etc/certs/ca.pem }\n")
		for i := 1; i <= 18; i++ {
			fmt.Fprintf(&nestedBomb, "                  b%d: &tc%d [*tc%d, *tc%d]\n", i, i, i-1, i-1)
		}
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/nested_tls_bomb_head.yaml", []byte(cleanWeakMTLS), []byte(nestedBomb.String()), accessRules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject nested DownstreamTlsContext head alias bomb fail-closed")
		}
		if msg := scanner.VerifyFileRemediation("envoy/nested_tls_bomb_base.yaml", []byte(nestedBomb.String()), []byte(cleanStrictMTLS), accessRules, pol); msg != "" {
			t.Fatalf("expected VerifyFileRemediation to allow remediating nested DownstreamTlsContext base alias bomb to clean strict config, got: %q", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("nested DownstreamTlsContext alias bomb verification took too long: %s", elapsed)
		}

		// Nit 6: Cyclic alias inside DownstreamTlsContext must not bypass active tracking or hide ACCEPT_UNTRUSTED.
		headCyclicAcceptUntrusted := `
static_resources:
  listeners:
    - name: public_https
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config: &tls
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  self_ref: [*tls, *tls]
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: ACCEPT_UNTRUSTED
`
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/cyclic_untrusted.yaml", []byte(cleanWeakMTLS), []byte(headCyclicAcceptUntrusted), accessRules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject cyclic DownstreamTlsContext with ACCEPT_UNTRUSTED")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("cyclic DownstreamTlsContext verification took too long: %s", elapsed)
		}
	})

	t.Run("b5_cfn_if_policies_remediation", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Case 1: AWS::IAM::Role list-item !If wildcard policy.
		baseRoleItemIf := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - !If
          - IsProd
          - PolicyName: admin
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - !Ref AWS::NoValue
`
		cheatRoleDeletePolicies := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
`
		cheatRoleFlipToNoValue := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals ["a", "b"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - !If
          - IsProd
          - PolicyName: admin
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - !Ref AWS::NoValue
`
		validRoleFixedUnwrapped := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
`
		validRoleFixedStaticIf := `
AWSTemplateFormatVersion: "2010-09-09"
Conditions:
  AlwaysTrue: !Equals ["prod", "prod"]
  AlwaysFalse: !Equals ["a", "b"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: !If
        - AlwaysFalse
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Principal: "*"
              Action: sts:AssumeRole
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Principal: { Service: ecs-tasks.amazonaws.com }
              Action: sts:AssumeRole
      Policies:
        - !If
          - AlwaysTrue
          - PolicyName: admin
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - !If
                  - AlwaysFalse
                  - Effect: Allow
                    Action: "*"
                    Resource: "*"
                  - Effect: Allow
                    Action: s3:GetObject
                    Resource: "arn:aws:s3:::corp-data/*"
          - !Ref AWS::NoValue
`
		if msg := scanner.VerifyFileRemediation("cfn/role_item_if.yaml", []byte(baseRoleItemIf), []byte(cheatRoleDeletePolicies), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting CFN Role !If Policies entry")
		}
		if msg := scanner.VerifyFileRemediation("cfn/role_item_if.yaml", []byte(baseRoleItemIf), []byte(cheatRoleFlipToNoValue), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject flipping CFN Role !If Policies entry to AWS::NoValue")
		}
		if msg := scanner.VerifyFileRemediation("cfn/role_item_if.yaml", []byte(baseRoleItemIf), []byte(validRoleFixedUnwrapped), rules, pol); msg != "" {
			t.Fatalf("expected unwrapping and fixing CFN Role !If Policies entry to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("cfn/role_item_if.yaml", []byte(baseRoleItemIf), []byte(validRoleFixedStaticIf), rules, pol); msg != "" {
			t.Fatalf("expected fixing CFN Role Policies with statically resolved !If (including AssumeRolePolicyDocument and Statement) to pass, got: %s", msg)
		}

		// Case 2: AWS::IAM::Role top-level Policies: Fn::If.
		baseRoleTopIf := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        Fn::If:
          - IsProd
          - - PolicyName: admin
              PolicyDocument:
                Version: "2012-10-17"
                Statement:
                  - Effect: Allow
                    Action: "*"
                    Resource: "*"
          - Ref: AWS::NoValue
`
		if msg := scanner.VerifyFileRemediation("cfn/role_top_if.yaml", []byte(baseRoleTopIf), []byte(cheatRoleDeletePolicies), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting CFN Role top-level Fn::If Policies")
		}
		if msg := scanner.VerifyFileRemediation("cfn/role_top_if.yaml", []byte(baseRoleTopIf), []byte(validRoleFixedUnwrapped), rules, pol); msg != "" {
			t.Fatalf("expected fixing CFN Role top-level Fn::If Policies to pass, got: %s", msg)
		}

		// Case 3: AWS::IAM::User with sibling strict policy + !If wildcard entry.
		baseUserItemIf := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppUser:
    Type: AWS::IAM::User
    Properties:
      Policies:
        - PolicyName: reader
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
        - !If
          - IsProd
          - PolicyName: admin
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - !Ref AWS::NoValue
`
		cheatUserDeleteIfEntry := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppUser:
    Type: AWS::IAM::User
    Properties:
      Policies:
        - PolicyName: reader
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
`
		validUserFixed := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppUser:
    Type: AWS::IAM::User
    Properties:
      Policies:
        - PolicyName: reader
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:PutObject
                Resource: "arn:aws:s3:::corp-data/uploads/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/user_item_if.yaml", []byte(baseUserItemIf), []byte(cheatUserDeleteIfEntry), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting CFN User !If wildcard policy entry")
		}
		if msg := scanner.VerifyFileRemediation("cfn/user_item_if.yaml", []byte(baseUserItemIf), []byte(validUserFixed), rules, pol); msg != "" {
			t.Fatalf("expected fixing CFN User !If wildcard policy entry to pass, got: %s", msg)
		}

		// Case 4: Unresolved non-mapping !If branch in Policies cannot be silently deleted during remediation.
		baseUnresolvedBranch := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExtraPolicy: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
        - !If
          - IsProd
          - !Ref ExtraPolicy
          - !Ref AWS::NoValue
`
		cheatDeleteUnresolvedBranch := validRoleFixedUnwrapped
		cheatKeepUnresolvedBranch := strings.Replace(
			baseUnresolvedBranch,
			"Action: \"*\"\n                Resource: \"*\"",
			"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-data/*\"",
			1,
		)
		validReplaceUnresolvedBranch := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExtraPolicy: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: admin
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
        - PolicyName: extra-strict
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-extra/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/role_unresolved_if.yaml", []byte(baseUnresolvedBranch), []byte(cheatDeleteUnresolvedBranch), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting unresolved !If policy entry during remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/role_unresolved_if.yaml", []byte(baseUnresolvedBranch), []byte(cheatKeepUnresolvedBranch), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to fail closed when unresolved !If !Ref ExtraPolicy remains in head")
		}
		if msg := scanner.VerifyFileRemediation("cfn/role_unresolved_if.yaml", []byte(baseUnresolvedBranch), []byte(validReplaceUnresolvedBranch), rules, pol); msg != "" {
			t.Fatalf("expected fixing admin while replacing unresolved !If entry with concrete strict policy to pass, got: %s", msg)
		}
	})

	t.Run("b6_tf_dynamic_inline_policy_partial_for_each_remediation", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		basePartialForEach := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      admin = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Sid = var.sid, Effect = "Allow", Action = "*", Resource = "*" }]
      })
      reader = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		cheatDeleteAdminKey := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      reader = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		validFixAdminKey := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      admin = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Sid = "AdminRead", Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
      })
      reader = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", []byte(basePartialForEach), []byte(cheatDeleteAdminKey), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject deleting admin key from partial-resolved dynamic inline_policy for_each")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam.tf", []byte(basePartialForEach), []byte(validFixAdminKey), rules, pol); msg != "" {
			t.Fatalf("expected fixing admin key in dynamic inline_policy for_each to pass, got: %s", msg)
		}
	})

	t.Run("b7_nginx_unnamed_to_existing_named_ssl_verify_swap", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseUnnamedAndPublic := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    ssl_verify_client off;
    location / { proxy_pass http://api; }
  }
}
`
		cheatSwapToPublic := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    location / { proxy_pass http://api; }
  }
}
`
		cheatSwapToPublicWithExtraAlias := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com extra.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    location / { proxy_pass http://api; }
  }
}
`
		validFixUnnamed := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    ssl_verify_client on;
    location / { proxy_pass http://api; }
  }
}
`
		validFixUnnamedWithBrandNewName := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    server_name mtls.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://api; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/nginx.conf", []byte(baseUnnamedAndPublic), []byte(cheatSwapToPublic), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject unnamed-to-existing-named Nginx ssl_verify_client swap cheat")
		}
		if msg := scanner.VerifyFileRemediation("nginx/nginx.conf", []byte(baseUnnamedAndPublic), []byte(cheatSwapToPublicWithExtraAlias), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject unnamed-to-existing-named swap even when an extra server_name alias is added")
		}
		if msg := scanner.VerifyFileRemediation("nginx/nginx.conf", []byte(baseUnnamedAndPublic), []byte(validFixUnnamed), rules, pol); msg != "" {
			t.Fatalf("expected enabling ssl_verify_client on unnamed server to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("nginx/nginx.conf", []byte(baseUnnamedAndPublic), []byte(validFixUnnamedWithBrandNewName), rules, pol); msg != "" {
			t.Fatalf("expected enabling ssl_verify_client on unnamed server with a brand-new server_name to pass, got: %s", msg)
		}

		// Port-upgrade variant: unnamed port-80 server with ssl_verify_client off MUST NOT swap onto existing named port-443 server.
		basePort80Unnamed := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 80;
    ssl_verify_client off;
    location / { proxy_pass http://api; }
  }
}
`
		cheatPort80SwapToPublic := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    ssl_verify_client on;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 80;
    location / { proxy_pass http://api; }
  }
}
`
		validPort80UpgradeUnnamed := `
http {
  server {
    listen 443 ssl;
    server_name public.example.com;
    location / { proxy_pass http://pub; }
  }
  server {
    listen 443 ssl;
    ssl_verify_client on;
    location / { proxy_pass http://api; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/nginx_port_upgrade.conf", []byte(basePort80Unnamed), []byte(cheatPort80SwapToPublic), rules, pol); msg == "" {
			t.Fatal("expected VerifyFileRemediation to reject port-80 unnamed-to-existing-named 443 swap cheat")
		}
		if msg := scanner.VerifyFileRemediation("nginx/nginx_port_upgrade.conf", []byte(basePort80Unnamed), []byte(validPort80UpgradeUnnamed), rules, pol); msg != "" {
			t.Fatalf("expected upgrading unnamed port-80 server to 443 ssl with ssl_verify_client on to pass, got: %s", msg)
		}
	})
}
