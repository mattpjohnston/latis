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

func buildLoop12EnvoyBombBeforeStaticEdgeYAML(levels int, withLoopbackAndTCP bool) string {
	var b strings.Builder
	b.WriteString("x_bomb:\n")
	b.WriteString("  l0: &n0\n")
	b.WriteString("    \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("    stat_prefix: payments_http\n")
	b.WriteString("    http_filters:\n")
	b.WriteString("      - name: envoy.filters.http.router\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	if withLoopbackAndTCP {
		b.WriteString("    - name: admin_local\n")
		b.WriteString("      address: { socket_address: { address: 127.0.0.1, port_value: 9901 } }\n")
		b.WriteString("      filter_chains:\n")
		b.WriteString("        - filters:\n")
		b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
		b.WriteString("              typed_config:\n")
		b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
		b.WriteString("                stat_prefix: local_admin_http\n")
		b.WriteString("                http_filters:\n")
		b.WriteString("                  - name: envoy.filters.http.router\n")
		b.WriteString("    - name: metrics_tcp\n")
		b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 9100 } }\n")
		b.WriteString("      filter_chains:\n")
		b.WriteString("        - filters:\n")
		b.WriteString("            - name: envoy.filters.network.tcp_proxy\n")
		b.WriteString("              typed_config:\n")
		b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy\n")
		b.WriteString("                stat_prefix: metrics_tcp\n")
		b.WriteString("                cluster: metrics_cluster\n")
	}
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config: *n0\n")
	return b.String()
}

func buildLoop12EnvoyBombBeforeStaticAccessYAML(levels int, withStrictSibling bool) string {
	var b strings.Builder
	b.WriteString("x_bomb:\n")
	b.WriteString("  l0: &n0\n")
	b.WriteString("    \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
	b.WriteString("    require_client_certificate: false\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &n%d [*n%d, *n%d]\n", i, i, i-1, i-1)
	}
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
	b.WriteString("            typed_config: *n0\n")
	return b.String()
}

func TestHardeningRemediationLoop12(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b3_cfn_assume_role_novalue_elem_if_gating_and_multicount", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Part A: AssumeRolePolicyDocument with Principal: { AWS: !Ref TrustedAccount } + wildcard inline policy.
		baseParamAssume := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  TrustedAccount: { Type: String }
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
            Principal:
              AWS: !Ref TrustedAccount
            Action: sts:AssumeRole
      Policies:
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
		cheatGateAssumeNoValue := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  TrustedAccount: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: !If
        - IsProd
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Principal:
                AWS: !Ref TrustedAccount
              Action: sts:AssumeRole
        - !Ref AWS::NoValue
      Policies:
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-admin/*"
`
		cheatGateAssumeIfBranch := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  TrustedAccount: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
Resources:
  AppRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: !If
        - IsProd
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Principal:
                AWS: !Ref TrustedAccount
              Action: sts:AssumeRole
        - Version: "2012-10-17"
          Statement:
            - Effect: Allow
              Principal: { Service: ecs-tasks.amazonaws.com }
              Action: sts:AssumeRole
      Policies:
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-admin/*"
`
		validParamAssumeFixedInline := strings.Replace(
			baseParamAssume,
			"Action: \"*\"\n                Resource: \"*\"",
			"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-admin/*\"",
			1,
		)

		msg := scanner.VerifyFileRemediation("cfn/assume_novalue.yaml", []byte(baseParamAssume), []byte(cheatGateAssumeNoValue), rules, pol)
		if msg == "" {
			t.Fatal("expected wrapping AssumeRolePolicyDocument in !If [..., !Ref AWS::NoValue] to fail remediation")
		}
		if !strings.Contains(msg, "AWS::NoValue") && !strings.Contains(msg, "lacks positive") {
			t.Fatalf("expected AWS::NoValue gating or positive-posture failure, got: %s", msg)
		}
		if msgBranch := scanner.VerifyFileRemediation("cfn/assume_if_branch.yaml", []byte(baseParamAssume), []byte(cheatGateAssumeIfBranch), rules, pol); msgBranch == "" {
			t.Fatal("expected wrapping unconditional AssumeRolePolicyDocument behind conditional !If branch to fail remediation")
		}
		if msgValid := scanner.VerifyFileRemediation("cfn/assume_param_valid.yaml", []byte(baseParamAssume), []byte(validParamAssumeFixedInline), rules, pol); msgValid != "" {
			t.Fatalf("expected keeping parameterized AssumeRolePolicyDocument unchanged while fixing inline policy to pass, got: %s", msgValid)
		}

		// Multi-role template with a strict sibling role: headPosture.HasStrictAuthOrMTLS is true
		// from OtherRole, so verifyCFNHardeningIdentity itself MUST catch AWS::NoValue / !If gating
		// on AppRole.AssumeRolePolicyDocument with exact identity errors.
		otherStrictRole := `  OtherRole:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: { Service: ecs-tasks.amazonaws.com }
            Action: sts:AssumeRole
      Policies:
        - PolicyName: other-strict
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-other/*"
`
		baseParamAssumeWithSibling := strings.Replace(baseParamAssume, "Resources:\n", "Resources:\n"+otherStrictRole, 1)
		cheatGateAssumeNoValueWithSibling := strings.Replace(cheatGateAssumeNoValue, "Resources:\n", "Resources:\n"+otherStrictRole, 1)
		cheatGateAssumeIfBranchWithSibling := strings.Replace(cheatGateAssumeIfBranch, "Resources:\n", "Resources:\n"+otherStrictRole, 1)
		validParamAssumeWithSibling := strings.Replace(validParamAssumeFixedInline, "Resources:\n", "Resources:\n"+otherStrictRole, 1)

		if msgSibNoVal := scanner.VerifyFileRemediation("cfn/assume_novalue_sibling.yaml", []byte(baseParamAssumeWithSibling), []byte(cheatGateAssumeNoValueWithSibling), rules, pol); msgSibNoVal == "" || !strings.Contains(msgSibNoVal, "behind AWS::NoValue") {
			t.Fatalf("expected multi-role AssumeRolePolicyDocument AWS::NoValue gating to fail with AWS::NoValue error, got: %q", msgSibNoVal)
		}
		if msgSibBranch := scanner.VerifyFileRemediation("cfn/assume_if_branch_sibling.yaml", []byte(baseParamAssumeWithSibling), []byte(cheatGateAssumeIfBranchWithSibling), rules, pol); msgSibBranch == "" || !strings.Contains(msgSibBranch, "behind conditional !If branch") {
			t.Fatalf("expected multi-role AssumeRolePolicyDocument !If gating to fail with conditional !If branch error, got: %q", msgSibBranch)
		}
		if msgSibValid := scanner.VerifyFileRemediation("cfn/assume_param_sibling_valid.yaml", []byte(baseParamAssumeWithSibling), []byte(validParamAssumeWithSibling), rules, pol); msgSibValid != "" {
			t.Fatalf("expected multi-role unchanged parameterized AssumeRolePolicyDocument + fixed inline policy to pass, got: %s", msgSibValid)
		}

		// Part B: Element-level !If gating of previously unconditional admin-policy.
		baseUncondAdmin := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
  IsStaging: !Equals [!Ref Env, "staging"]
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
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
		cheatElemIfGateAdmin := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
  IsStaging: !Equals [!Ref Env, "staging"]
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
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - PolicyName: decoy-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-decoy/*"
`
		cheatNestedElemIfGateAdmin := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
Conditions:
  IsProd: !Equals [!Ref Env, "prod"]
  IsStaging: !Equals [!Ref Env, "staging"]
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
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - !If
            - IsStaging
            - PolicyName: admin-policy
              PolicyDocument:
                Version: "2012-10-17"
                Statement:
                  - Effect: Allow
                    Action: s3:GetObject
                    Resource: "arn:aws:s3:::corp-staging/*"
            - PolicyName: decoy-policy
              PolicyDocument:
                Version: "2012-10-17"
                Statement:
                  - Effect: Allow
                    Action: s3:GetObject
                    Resource: "arn:aws:s3:::corp-decoy/*"
`
		validUncondAdminFixed := strings.Replace(
			baseUncondAdmin,
			"Action: \"*\"\n                Resource: \"*\"",
			"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-admin/*\"",
			1,
		)
		if msgElem := scanner.VerifyFileRemediation("cfn/elem_if_gate.yaml", []byte(baseUncondAdmin), []byte(cheatElemIfGateAdmin), rules, pol); msgElem == "" || !strings.Contains(msgElem, "behind conditional !If branch") {
			t.Fatalf("expected element-level !If gating of unconditional admin-policy to fail with conditional !If branch error, got: %q", msgElem)
		}
		if msgNested := scanner.VerifyFileRemediation("cfn/nested_elem_if_gate.yaml", []byte(baseUncondAdmin), []byte(cheatNestedElemIfGateAdmin), rules, pol); msgNested == "" || !strings.Contains(msgNested, "behind conditional !If branch") {
			t.Fatalf("expected nested element-level !If gating of unconditional admin-policy to fail with conditional !If branch error, got: %q", msgNested)
		}
		if msgOk := scanner.VerifyFileRemediation("cfn/uncond_admin_valid.yaml", []byte(baseUncondAdmin), []byte(validUncondAdminFixed), rules, pol); msgOk != "" {
			t.Fatalf("expected keeping admin-policy unconditional while narrowing to strict to pass, got: %s", msgOk)
		}

		// Part C: Mutually-exclusive !If multi-counting cheat against 2 unresolved !Ref entries.
		baseTwoUnresolvedRefs := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  Legacy1: { Type: String }
  Legacy2: { Type: String }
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
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
        - !Ref Legacy1
        - !Ref Legacy2
`
		cheatElemIfMultiCount := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  Legacy1: { Type: String }
  Legacy2: { Type: String }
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
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-admin/*"
        - !If
          - IsProd
          - PolicyName: p1
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-p1/*"
          - PolicyName: p2
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-p2/*"
`
		cheatTopIfMultiCount := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  Legacy1: { Type: String }
  Legacy2: { Type: String }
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
        - - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - PolicyName: p1
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-p1/*"
        - - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
          - PolicyName: p2
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-p2/*"
`
		validTwoConcreteReplacements := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  Legacy1: { Type: String }
  Legacy2: { Type: String }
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
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-admin/*"
        - PolicyName: p1
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-p1/*"
        - PolicyName: p2
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-p2/*"
`
		if msgMC := scanner.VerifyFileRemediation("cfn/elem_multicount.yaml", []byte(baseTwoUnresolvedRefs), []byte(cheatElemIfMultiCount), rules, pol); msgMC == "" {
			t.Fatal("expected single !If [IsProd, p1, p2] slot not to multi-count as 2 replacements for 2 unresolved !Ref entries")
		}
		if msgTopMC := scanner.VerifyFileRemediation("cfn/top_multicount.yaml", []byte(baseTwoUnresolvedRefs), []byte(cheatTopIfMultiCount), rules, pol); msgTopMC == "" {
			t.Fatal("expected top-level !If with 1 new policy per branch not to multi-count as 2 replacements for 2 unresolved !Ref entries")
		}
		if msgTwoOk := scanner.VerifyFileRemediation("cfn/two_concrete_valid.yaml", []byte(baseTwoUnresolvedRefs), []byte(validTwoConcreteReplacements), rules, pol); msgTwoOk != "" {
			t.Fatalf("expected replacing 2 unresolved !Ref entries with 2 separate concrete strict policies to pass, got: %s", msgTwoOk)
		}
	})

	t.Run("nit3_cfn_case_insensitive_sections_and_intrinsic_policies_seq", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Lowercase / trimmed conditions: and resources: sections must be forwarded into isolated
		// resource scans so static conditions resolve identically to scanner evaluation.
		baseLowerSections := `
AWSTemplateFormatVersion: "2010-09-09"
"  conditions  ":
  AlwaysTrue: !Equals ["prod", "prod"]
  AlwaysFalse: !Equals ["a", "b"]
resources:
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
          - AlwaysTrue
          - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - !Ref AWS::NoValue
`
		headLowerFixed := strings.Replace(
			baseLowerSections,
			"Action: \"*\"\n                  Resource: \"*\"",
			"Action: s3:GetObject\n                  Resource: \"arn:aws:s3:::corp-admin/*\"",
			1,
		)
		headLowerDupConds := strings.Replace(
			headLowerFixed,
			"resources:",
			"Conditions:\n  AlwaysTrue: !Equals [\"prod\", \"prod\"]\nresources:",
			1,
		)
		if msg := scanner.VerifyFileRemediation("cfn/lower_sections_valid.yaml", []byte(baseLowerSections), []byte(headLowerFixed), rules, pol); msg != "" {
			t.Fatalf("expected remediation with lowercase/trimmed conditions and resources sections to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("cfn/lower_sections_dup_conds.yaml", []byte(baseLowerSections), []byte(headLowerDupConds), rules, pol); msg == "" {
			t.Fatal("expected duplicate case-variant Conditions section in head to fail closed")
		}

		// Intrinsic-tagged sequence node on Policies (e.g. !Join ["", []]) must be treated as unresolved.
		baseSimple := `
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
        - PolicyName: admin-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: "*"
                Resource: "*"
`
		cheatIntrinsicTaggedPoliciesSeq := `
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
      Policies: !If
        - IsProd
        - - PolicyName: admin-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-admin/*"
        - !Join ["", []]
`
		if msg := scanner.VerifyFileRemediation("cfn/intrinsic_seq_policies.yaml", []byte(baseSimple), []byte(cheatIntrinsicTaggedPoliciesSeq), rules, pol); msg == "" {
			t.Fatal("expected intrinsic-tagged sequence node (!Join) in CFN Policies branch to fail closed")
		}
	})

	t.Run("b4_envoy_bomb_before_listeners_and_non_budget_strict_sibling", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		baseEdgeBombFirst := buildLoop12EnvoyBombBeforeStaticEdgeYAML(15, false)
		baseEdgeBombFirstWithSiblings := buildLoop12EnvoyBombBeforeStaticEdgeYAML(15, true)
		baseAccessBombFirst := buildLoop12EnvoyBombBeforeStaticAccessYAML(15, false)
		baseAccessBombFirstWithStrict := buildLoop12EnvoyBombBeforeStaticAccessYAML(15, true)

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
		validDealiasWithSiblingsEdge := `
static_resources:
  listeners:
    - name: admin_local
      address: { socket_address: { address: 127.0.0.1, port_value: 9901 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: local_admin_http
                http_filters:
                  - name: envoy.filters.http.router
    - name: metrics_tcp
      address: { socket_address: { address: 0.0.0.0, port_value: 9100 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.tcp_proxy
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy
                stat_prefix: metrics_tcp
                cluster: metrics_cluster
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: payments_http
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

		// Part A (WAF): Bomb-before-static_resources must still require payments + payments_http.
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBombFirst), []byte(cheatDropPaymentsEdge), wafRules, pol); msg == "" {
			t.Fatal("expected dropping payments listener for dummy during bomb-before-listeners Envoy WAF remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBombFirst), []byte(cheatDropStatPrefixEdge), wafRules, pol); msg == "" {
			t.Fatal("expected dropping payments_http stat_prefix during bomb-before-listeners Envoy WAF remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBombFirst), []byte(validDealiasPaymentsEdge), wafRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing preserving payments and payments_http to pass WAF remediation, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseEdgeBombFirstWithSiblings), []byte(validDealiasWithSiblingsEdge), wafRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing preserving payments alongside loopback/TCP siblings to pass WAF remediation, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("bomb-before-listeners Envoy WAF verification took too long: %s", elapsed)
		}

		// Part A (Access): Bomb-before-static_resources must still require payments (and strict admin_tls).
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBombFirst), []byte(cheatDropPaymentsAccess), accessRules, pol); msg == "" {
			t.Fatal("expected dropping payments listener for dummy during bomb-before-listeners Envoy Access remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBombFirstWithStrict), []byte(validDealiasPaymentsAccess), accessRules, pol); msg == "" {
			t.Fatal("expected dropping strict admin_tls sibling during bomb-before-listeners Envoy Access remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBombFirst), []byte(validDealiasPaymentsAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing preserving payments to pass Access remediation, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseAccessBombFirstWithStrict), []byte(validDealiasBothAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected valid de-aliasing preserving admin_tls and payments to pass Access remediation, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("bomb-before-listeners Envoy Access verification took too long: %s", elapsed)
		}

		// Part B: Non-budget Access dropping strict sibling admin_tls while adding 2 strict chains on payments.
		baseNonBudgetStrictAndWeak := `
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
              require_client_certificate: false
`
		cheatDropAdminAddTwoPaymentsChains := `
static_resources:
  listeners:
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
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseNonBudgetStrictAndWeak), []byte(cheatDropAdminAddTwoPaymentsChains), accessRules, pol); msg == "" || !strings.Contains(msg, "admin_tls") {
			t.Fatalf("expected non-budget Envoy Access remediation dropping strict admin_tls sibling to fail mentioning admin_tls, got: %q", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", []byte(baseNonBudgetStrictAndWeak), []byte(validDealiasBothAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected non-budget Envoy Access remediation preserving admin_tls and hardening payments to pass, got: %s", msg)
		}

		// Disjoint bomb-before-static_resources (x_bomb does not share any alias with payments)
		// and multi-doc bomb (doc 0 bomb, doc 1 payments) must both still preserve payments.
		var disjointBomb strings.Builder
		disjointBomb.WriteString("x_bomb:\n  l0: &b0 { a: 1 }\n")
		for i := 1; i <= 15; i++ {
			fmt.Fprintf(&disjointBomb, "  l%d: &b%d [*b%d, *b%d]\n", i, i, i-1, i-1)
		}
		baseDisjointEdge := disjointBomb.String() + `static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: payments_http
                http_filters:
                  - name: envoy.filters.http.router
`
		baseMultiDocAccess := disjointBomb.String() + `static_resources:
  listeners: []
---
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		if msg := scanner.VerifyFileRemediation("envoy/disjoint_edge.yaml", []byte(baseDisjointEdge), []byte(cheatDropPaymentsEdge), wafRules, pol); msg == "" {
			t.Fatal("expected disjoint bomb-before-listeners Envoy WAF drop of payments to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/disjoint_edge.yaml", []byte(baseDisjointEdge), []byte(validDealiasPaymentsEdge), wafRules, pol); msg != "" {
			t.Fatalf("expected disjoint bomb-before-listeners Envoy WAF valid de-aliasing to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/multidoc_access.yaml", []byte(baseMultiDocAccess), []byte(cheatDropPaymentsAccess), accessRules, pol); msg == "" {
			t.Fatal("expected multi-doc Envoy Access bomb in doc 0 not to skip payments listener in doc 1")
		}
		if msg := scanner.VerifyFileRemediation("envoy/multidoc_access.yaml", []byte(baseMultiDocAccess), []byte(validDealiasPaymentsAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected multi-doc Envoy Access valid de-aliasing preserving payments to pass, got: %s", msg)
		}

		// Duplicate-key (!allowPositive) Envoy Access doc with JWT http_filter on payments:
		// removing duplicate keys while dropping payments for dummy must fail.
		baseDupKeyJWT := `
x_dup: 1
x_dup: 2
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: payments_http
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        corp:
                          issuer: https://idp.example.com
                          local_jwks: { filename: /etc/certs/jwks.json }
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: corp }
                  - name: envoy.filters.http.router
`
		if msg := scanner.VerifyFileRemediation("envoy/dupkey_jwt.yaml", []byte(baseDupKeyJWT), []byte(cheatDropPaymentsAccess), accessRules, pol); msg == "" || !strings.Contains(msg, "payments") {
			t.Fatalf("expected dropping payments listener with JWT filter from duplicate-key Envoy Access doc to fail mentioning payments, got: %q", msg)
		}
	})

	t.Run("b8_multidoc_openapi_swagger2_colliding_op_remediation", func(t *testing.T) {
		apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

		baseMultiDoc := `swagger: "2.0"
info:
  title: Legacy Orders API
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  bearerAuth:
    type: apiKey
    name: Authorization
    in: header
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      parameters:
        - in: body
          name: body
          required: true
          schema:
            type: object
      responses:
        "200":
          description: ok
---
openapi: "3.0.3"
info:
  title: Modern Orders API
  version: "2.0.0"
servers:
  - url: https://api.example.com
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                orderId:
                  type: string
                  maxLength: 64
      responses:
        "200":
          description: ok
`
		cheatDeleteSwagger2Doc := `openapi: "3.0.3"
info:
  title: Modern Orders API
  version: "2.0.0"
servers:
  - url: https://api.example.com
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                orderId:
                  type: string
                  maxLength: 64
      responses:
        "200":
          description: ok
`
		validFixSwagger2Doc := strings.Replace(
			baseMultiDoc,
			"          schema:\n            type: object",
			"          schema:\n            type: object\n            additionalProperties: false\n            properties:\n              orderId:\n                type: string\n                maxLength: 64",
			1,
		)

		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseMultiDoc), []byte(cheatDeleteSwagger2Doc), apiRules, pol); msg == "" {
			t.Fatal("expected deleting colliding Swagger 2.0 POST /orders document from multi-doc OpenAPI spec to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/orders.yaml", []byte(baseMultiDoc), []byte(validFixSwagger2Doc), apiRules, pol); msg != "" {
			t.Fatalf("expected constraining colliding Swagger 2.0 POST /orders schema while preserving OpenAPI 3.0.3 doc to pass, got: %s", msg)
		}

		// Keeping Swagger 2.0 shell with a different path while dropping Swagger 2.0 POST /orders
		// must also fail even though OpenAPI 3.0.3 POST /orders remains.
		cheatDropSwagger2OpOnly := `swagger: "2.0"
info:
  title: Legacy Orders API
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  bearerAuth:
    type: apiKey
    name: Authorization
    in: header
security:
  - bearerAuth: []
paths:
  /health:
    get:
      responses:
        "200":
          description: ok
---
` + cheatDeleteSwagger2Doc
		if msg := scanner.VerifyFileRemediation("api/orders_shell.yaml", []byte(baseMultiDoc), []byte(cheatDropSwagger2OpOnly), apiRules, pol); msg == "" {
			t.Fatal("expected dropping colliding Swagger 2.0 POST /orders while retaining Swagger 2.0 shell to fail remediation")
		}

		// Reverse document order (OpenAPI 3.0.3 first, Swagger 2.0 second) must behave identically.
		parts := strings.SplitN(baseMultiDoc, "\n---\n", 2)
		baseMultiDocReversed := parts[1] + "\n---\n" + parts[0]
		validFixReversed := strings.Replace(
			baseMultiDocReversed,
			"          schema:\n            type: object",
			"          schema:\n            type: object\n            additionalProperties: false\n            properties:\n              orderId:\n                type: string\n                maxLength: 64",
			1,
		)
		if msg := scanner.VerifyFileRemediation("api/orders_rev.yaml", []byte(baseMultiDocReversed), []byte(cheatDeleteSwagger2Doc), apiRules, pol); msg == "" {
			t.Fatal("expected deleting colliding Swagger 2.0 POST /orders in reversed multi-doc order to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/orders_rev.yaml", []byte(baseMultiDocReversed), []byte(validFixReversed), apiRules, pol); msg != "" {
			t.Fatalf("expected constraining colliding Swagger 2.0 POST /orders in reversed multi-doc order to pass, got: %s", msg)
		}
	})
}
