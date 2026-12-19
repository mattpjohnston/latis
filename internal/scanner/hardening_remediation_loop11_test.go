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

func buildLoop11EnvoyPaymentsEdgeAliasBombYAML(levels int) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config: &n0\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("                stat_prefix: payments_http\n")
	b.WriteString("                http_filters:\n")
	b.WriteString("                  - name: envoy.filters.http.router\n")
	b.WriteString("x_bomb:\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func buildLoop11EnvoyPaymentsAccessAliasBombYAML(levels int, withStrictSibling bool) string {
	var b strings.Builder
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	if withStrictSibling {
		b.WriteString("    - name: admin_tls\n")
		b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 9443 } }\n")
		b.WriteString("      filter_chains:\n")
		b.WriteString("        - transport_socket:\n")
		b.WriteString("            name: envoy.transport_sockets.tls\n")
		b.WriteString("            typed_config:\n")
		b.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
		b.WriteString("              require_client_certificate: true\n")
		b.WriteString("              common_tls_context:\n")
		b.WriteString("                validation_context:\n")
		b.WriteString("                  trusted_ca: { filename: /etc/certs/ca.pem }\n")
		b.WriteString("                  trust_chain_verification: VERIFY_TRUST_CHAIN\n")
	}
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - transport_socket:\n")
	b.WriteString("            name: envoy.transport_sockets.tls\n")
	b.WriteString("            typed_config: &n0\n")
	b.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
	b.WriteString("              require_client_certificate: false\n")
	b.WriteString("x_bomb:\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func TestHardeningRemediationLoop11(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b3_cfn_if_policies_ref_smuggling_novalue_gating_and_no_sibling", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseUnconditional := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
		cheatSmuggleEvilRefElse := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - !If
          - IsProd
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - !Ref EvilPolicy
`
		cheatSmuggleEvilRefTrue := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - !If
          - IsProd
          - !Ref EvilPolicy
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
`
		cheatGateBehindNoValue := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - !If
          - IsProd
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - !Ref AWS::NoValue
`
		cheatGateTopPoliciesNoValue := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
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
      Policies: !If
        - IsProd
        - - PolicyName: base-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-base/*"
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
        - !Ref AWS::NoValue
`
		cheatGateTopPoliciesOmitBranch := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  EvilPolicy: { Type: String }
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
      Policies: !If
        - IsProd
        - - PolicyName: base-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-base/*"
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
        - - PolicyName: base-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-base/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/smuggle_else.yaml", []byte(baseUnconditional), []byte(cheatSmuggleEvilRefElse), rules, pol); msg == "" {
			t.Fatal("expected smuggling !Ref EvilPolicy in else branch of !If Policies to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/smuggle_true.yaml", []byte(baseUnconditional), []byte(cheatSmuggleEvilRefTrue), rules, pol); msg == "" {
			t.Fatal("expected smuggling !Ref EvilPolicy in true branch of !If Policies to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/gate_novalue.yaml", []byte(baseUnconditional), []byte(cheatGateBehindNoValue), rules, pol); msg == "" {
			t.Fatal("expected gating previously unconditional admin-policy behind !Ref AWS::NoValue to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/gate_top_novalue.yaml", []byte(baseUnconditional), []byte(cheatGateTopPoliciesNoValue), rules, pol); msg == "" {
			t.Fatal("expected gating previously unconditional Policies behind top-level !If AWS::NoValue to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/gate_top_omit.yaml", []byte(baseUnconditional), []byte(cheatGateTopPoliciesOmitBranch), rules, pol); msg == "" {
			t.Fatal("expected omitting previously unconditional admin-policy in top-level !If Policies branch to fail remediation")
		}

		// No-sibling !If remediation: Policies only contains a single !If [IsProd, prod-policy, dev-policy]
		// with concrete non-NoValue policies on both branches. Narrowing prod-policy to strict must pass.
		baseNoSiblingIf := `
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
          - PolicyName: prod-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - PolicyName: dev-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"
`
		headNoSiblingIfFixed := strings.Replace(
			baseNoSiblingIf,
			"Action: \"*\"\n                  Resource: \"*\"",
			"Action: s3:GetObject\n                  Resource: \"arn:aws:s3:::corp-prod/*\"",
			1,
		)
		if msg := scanner.VerifyFileRemediation("cfn/no_sibling_if.yaml", []byte(baseNoSiblingIf), []byte(headNoSiblingIfFixed), rules, pol); msg != "" {
			t.Fatalf("expected valid no-sibling !If remediation narrowing prod-policy to strict to pass, got: %s", msg)
		}

		// Shared condEval DoS protection: 16-level !And condition bomb referenced by 10-level !If alias DAG
		// must fail closed quickly during remediation verification without O(2^L * 20k) blowup.
		var condBomb strings.Builder
		condBomb.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
		condBomb.WriteString("Parameters:\n  Env: { Type: String }\n")
		condBomb.WriteString("Conditions:\n")
		condBomb.WriteString("  C0: &c0 !Equals [!Ref Env, \"prod\"]\n")
		for i := 1; i <= 16; i++ {
			fmt.Fprintf(&condBomb, "  C%d: &c%d !And [*c%d, *c%d]\n", i, i, i-1, i-1)
		}
		condBomb.WriteString("x-defs:\n")
		condBomb.WriteString("  p0: &p0\n")
		condBomb.WriteString("    PolicyName: admin-policy\n")
		condBomb.WriteString("    PolicyDocument:\n")
		condBomb.WriteString("      Version: \"2012-10-17\"\n")
		condBomb.WriteString("      Statement:\n")
		condBomb.WriteString("        - Effect: Allow\n")
		condBomb.WriteString("          Action: s3:GetObject\n")
		condBomb.WriteString("          Resource: \"arn:aws:s3:::corp-admin/*\"\n")
		for i := 1; i <= 10; i++ {
			fmt.Fprintf(&condBomb, "  p%d: &p%d !If [C16, *p%d, *p%d]\n", i, i, i-1, i-1)
		}
		condBomb.WriteString("Resources:\n")
		condBomb.WriteString("  AppRole:\n")
		condBomb.WriteString("    Type: AWS::IAM::Role\n")
		condBomb.WriteString("    Properties:\n")
		condBomb.WriteString("      AssumeRolePolicyDocument:\n")
		condBomb.WriteString("        Version: \"2012-10-17\"\n")
		condBomb.WriteString("        Statement:\n")
		condBomb.WriteString("          - Effect: Allow\n")
		condBomb.WriteString("            Principal: { Service: ecs-tasks.amazonaws.com }\n")
		condBomb.WriteString("            Action: sts:AssumeRole\n")
		condBomb.WriteString("      Policies:\n")
		condBomb.WriteString("        - PolicyName: base-policy\n")
		condBomb.WriteString("          PolicyDocument:\n")
		condBomb.WriteString("            Version: \"2012-10-17\"\n")
		condBomb.WriteString("            Statement:\n")
		condBomb.WriteString("              - Effect: Allow\n")
		condBomb.WriteString("                Action: s3:GetObject\n")
		condBomb.WriteString("                Resource: \"arn:aws:s3:::corp-base/*\"\n")
		condBomb.WriteString("        - *p10\n")
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("cfn/cond_bomb_head.yaml", []byte(baseUnconditional), []byte(condBomb.String()), rules, pol); msg == "" {
			t.Fatal("expected CFN head with !And condition bomb in !If Policies to fail closed")
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("CFN condition bomb remediation verification took too long: %s", elapsed)
		}
	})

	t.Run("b4_envoy_base_alias_bomb_blocks_cross_format_decoys_and_listener_drops", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		baseEdgeBomb := buildLoop11EnvoyPaymentsEdgeAliasBombYAML(15)
		baseAccessBomb := buildLoop11EnvoyPaymentsAccessAliasBombYAML(15, false)
		baseAccessBombWithStrict := buildLoop11EnvoyPaymentsAccessAliasBombYAML(15, true)

		decoyIstioPeerAuth := `
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: default
  namespace: prod
spec:
  mtls:
    mode: STRICT
`
		decoyCFNCloudFront := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  EdgeDist:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: "arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/00000000-0000-0000-0000-000000000000"
`
		cheatDropPaymentsEdge := `
static_resources:
  listeners:
    - name: dummy
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: dummy_http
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
		cheatDropStatPrefixEdge := strings.Replace(cheatDropPaymentsEdge, "name: dummy", "name: payments", 1)
		validDealiasPaymentsEdge := strings.Replace(cheatDropStatPrefixEdge, "stat_prefix: dummy_http", "stat_prefix: payments_http", 1)

		cheatDropPaymentsAccess := `
static_resources:
  listeners:
    - name: dummy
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
		validDealiasPaymentsAccess := strings.Replace(cheatDropPaymentsAccess, "name: dummy", "name: payments", 1)
		validDealiasBothAccess := `
static_resources:
  listeners:
    - name: admin_tls
      address: { socket_address: { address: 0.0.0.0, port_value: 9443 } }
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
    - name: payments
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

		// Access cheats: Istio decoy and dropping payments/admin_tls must all fail.
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBomb), []byte(decoyIstioPeerAuth), accessRules, pol); msg == "" {
			t.Fatal("expected replacing base Envoy access alias bomb with Istio PeerAuthentication decoy to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBomb), []byte(cheatDropPaymentsAccess), accessRules, pol); msg == "" {
			t.Fatal("expected dropping payments listener for dummy during base Envoy access alias bomb remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBombWithStrict), []byte(validDealiasPaymentsAccess), accessRules, pol); msg == "" {
			t.Fatal("expected dropping strict admin_tls sibling listener during base Envoy access alias bomb remediation to fail")
		}
		// Valid Access de-aliasing preserving discovered listeners must pass.
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBomb), []byte(validDealiasPaymentsAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing of base Envoy access alias bomb preserving payments to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBombWithStrict), []byte(validDealiasBothAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing of base Envoy access alias bomb preserving admin_tls and payments to pass, got: %s", msg)
		}

		// WAF cheats: CFN CloudFront decoy, dropping payments, and dropping stat_prefix must all fail.
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBomb), []byte(decoyCFNCloudFront), wafRules, pol); msg == "" {
			t.Fatal("expected replacing base Envoy WAF alias bomb with CFN CloudFront decoy to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBomb), []byte(cheatDropPaymentsEdge), wafRules, pol); msg == "" {
			t.Fatal("expected dropping payments listener for dummy during base Envoy WAF alias bomb remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBomb), []byte(cheatDropStatPrefixEdge), wafRules, pol); msg == "" {
			t.Fatal("expected dropping payments_http stat_prefix during base Envoy WAF alias bomb remediation to fail")
		}
		// Valid WAF de-aliasing preserving payments and payments_http must pass.
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBomb), []byte(validDealiasPaymentsEdge), wafRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing of base Envoy WAF alias bomb preserving payments to pass, got: %s", msg)
		}
	})

	t.Run("nit3_tf_dynamic_inline_policy_resolve_dynamic_content_name", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseDynamicName := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      a = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
      b = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-b/*" }]
      })
    }
    content {
      name   = "${var.prefix}-${inline_policy.key}"
      policy = inline_policy.value
    }
  }
}
`
		validResolveNameToKey := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      a = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-a/*" }]
      })
      b = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-b/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		validResolveNameWithStaticPrefix := strings.Replace(
			validResolveNameToKey,
			"name   = inline_policy.key",
			`name   = "prod-${inline_policy.key}"`,
			1,
		)
		cheatDeleteKeyA := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      b = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-b/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		cheatReplaceKeyAWithC := strings.Replace(
			validResolveNameToKey,
			"      a = jsonencode({",
			"      c = jsonencode({",
			1,
		)

		if msg := scanner.VerifyFileRemediation("infra/dyn_name.tf", []byte(baseDynamicName), []byte(validResolveNameToKey), rules, pol); msg != "" {
			t.Fatalf("expected resolving dynamic content.name on static for_each keys to inline_policy.key to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_name.tf", []byte(baseDynamicName), []byte(validResolveNameWithStaticPrefix), rules, pol); msg != "" {
			t.Fatalf("expected resolving dynamic content.name on static for_each keys to static prefix to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_name.tf", []byte(baseDynamicName), []byte(cheatDeleteKeyA), rules, pol); msg == "" {
			t.Fatal("expected deleting static for_each key a while resolving dynamic content.name to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_name.tf", []byte(baseDynamicName), []byte(cheatReplaceKeyAWithC), rules, pol); msg == "" {
			t.Fatal("expected replacing static for_each key a with unrelated key c while resolving dynamic content.name to fail remediation")
		}

		// Mixed partial set toset([var.extra, "a"]) with dynamic content.name:
		// resolving both var.extra and content.name passes, while dropping either fails.
		baseMixedSetDynName := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset([var.extra, "a"])
    content {
      name = "${var.prefix}-${inline_policy.key}"
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
  }
}
`
		validMixedSetResolved := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset(["extra", "a"])
    content {
      name = inline_policy.key
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::corp-a/*" }]
      })
    }
  }
}
`
		cheatMixedSetDropExtra := strings.Replace(validMixedSetResolved, `toset(["extra", "a"])`, `toset(["a"])`, 1)
		cheatMixedSetDropA := strings.Replace(validMixedSetResolved, `toset(["extra", "a"])`, `toset(["extra"])`, 1)

		if msg := scanner.VerifyFileRemediation("infra/dyn_name_mixed.tf", []byte(baseMixedSetDynName), []byte(validMixedSetResolved), rules, pol); msg != "" {
			t.Fatalf("expected resolving both var.extra and dynamic content.name to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_name_mixed.tf", []byte(baseMixedSetDynName), []byte(cheatMixedSetDropExtra), rules, pol); msg == "" {
			t.Fatal("expected dropping var.extra while resolving dynamic content.name to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/dyn_name_mixed.tf", []byte(baseMixedSetDynName), []byte(cheatMixedSetDropA), rules, pol); msg == "" {
			t.Fatal("expected dropping static key a while resolving dynamic content.name to fail remediation")
		}
	})
}
