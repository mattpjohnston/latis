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

func buildLoop10NonEnvoyCFNWithAnchorReuse(bucketCount, tagCount int, wildcardIAM bool) string {
	var b strings.Builder
	b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
	b.WriteString("x-common-tags: &common_tags\n")
	for i := 0; i < tagCount; i++ {
		fmt.Fprintf(&b, "  - Key: tag-%d\n    Value: val-%d\n", i, i)
	}
	b.WriteString("Resources:\n")
	for i := 0; i < bucketCount; i++ {
		fmt.Fprintf(&b, "  Bucket%d:\n    Type: AWS::S3::Bucket\n    Properties:\n      Tags: *common_tags\n", i)
	}
	b.WriteString("  AppRole:\n")
	b.WriteString("    Type: AWS::IAM::Role\n")
	b.WriteString("    Properties:\n")
	b.WriteString("      AssumeRolePolicyDocument:\n")
	b.WriteString("        Version: \"2012-10-17\"\n")
	b.WriteString("        Statement:\n")
	b.WriteString("          - Effect: Allow\n")
	b.WriteString("            Principal: { Service: ecs-tasks.amazonaws.com }\n")
	b.WriteString("            Action: sts:AssumeRole\n")
	b.WriteString("      Policies:\n")
	b.WriteString("        - PolicyName: app\n")
	b.WriteString("          PolicyDocument:\n")
	b.WriteString("            Version: \"2012-10-17\"\n")
	b.WriteString("            Statement:\n")
	b.WriteString("              - Effect: Allow\n")
	if wildcardIAM {
		b.WriteString("                Action: \"*\"\n")
		b.WriteString("                Resource: \"*\"\n")
	} else {
		b.WriteString("                Action: s3:GetObject\n")
		b.WriteString("                Resource: \"arn:aws:s3:::corp-data/*\"\n")
	}
	return b.String()
}

func buildLoop10CFNMultiplicativeIfPolicies(levels int) string {
	var b strings.Builder
	b.WriteString("AWSTemplateFormatVersion: \"2010-09-09\"\n")
	b.WriteString("Parameters:\n")
	b.WriteString("  Env: { Type: String }\n")
	b.WriteString("Conditions:\n")
	b.WriteString("  IsProd: !Equals [!Ref Env, \"prod\"]\n")
	b.WriteString("x-defs:\n")
	b.WriteString("  p0: &p0\n")
	b.WriteString("    PolicyName: leaf\n")
	b.WriteString("    PolicyDocument:\n")
	b.WriteString("      Version: \"2012-10-17\"\n")
	b.WriteString("      Statement:\n")
	b.WriteString("        - Effect: Allow\n")
	b.WriteString("          Action: s3:GetObject\n")
	b.WriteString("          Resource: \"arn:aws:s3:::corp-data/*\"\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  p%d: &p%d !If [IsProd, *p%d, *p%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("Resources:\n")
	b.WriteString("  AppRole:\n")
	b.WriteString("    Type: AWS::IAM::Role\n")
	b.WriteString("    Properties:\n")
	b.WriteString("      AssumeRolePolicyDocument:\n")
	b.WriteString("        Version: \"2012-10-17\"\n")
	b.WriteString("        Statement:\n")
	b.WriteString("          - Effect: Allow\n")
	b.WriteString("            Principal: { Service: ecs-tasks.amazonaws.com }\n")
	b.WriteString("            Action: sts:AssumeRole\n")
	b.WriteString("      Policies:\n")
	b.WriteString("        - PolicyName: base-policy\n")
	b.WriteString("          PolicyDocument:\n")
	b.WriteString("            Version: \"2012-10-17\"\n")
	b.WriteString("            Statement:\n")
	b.WriteString("              - Effect: Allow\n")
	b.WriteString("                Action: s3:GetObject\n")
	b.WriteString("                Resource: \"arn:aws:s3:::corp-data/*\"\n")
	fmt.Fprintf(&b, "        - *p%d\n", levels)
	return b.String()
}

func TestHardeningRemediationLoop10(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b2_cfn_if_policies_deadlock_mixed_branch_and_sibling_weakening", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Case 1: Valid runtime !If remediation with distinct PolicyName alongside concrete base-policy.
		baseDistinctRuntimeIf := `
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - !If
          - IsProd
          - PolicyName: app-prod
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - PolicyName: app-dev
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"
`
		headDistinctRuntimeIfFixed := strings.Replace(
			baseDistinctRuntimeIf,
			"Action: \"*\"\n                  Resource: \"*\"",
			"Action: s3:GetObject\n                  Resource: \"arn:aws:s3:::corp-prod/*\"",
			1,
		)
		if msg := scanner.VerifyFileRemediation("cfn/runtime_if_distinct.yaml", []byte(baseDistinctRuntimeIf), []byte(headDistinctRuntimeIfFixed), rules, pol); msg != "" {
			t.Fatalf("expected valid runtime !If distinct-PolicyName remediation to pass, got: %s", msg)
		}

		// Case 2: Valid runtime !If remediation where mutually exclusive branches share the same PolicyName.
		baseSameNameRuntimeIf := strings.ReplaceAll(baseDistinctRuntimeIf, "app-prod", "app-policy")
		baseSameNameRuntimeIf = strings.ReplaceAll(baseSameNameRuntimeIf, "app-dev", "app-policy")
		headSameNameRuntimeIfFixed := strings.Replace(
			baseSameNameRuntimeIf,
			"Action: \"*\"\n                  Resource: \"*\"",
			"Action: s3:GetObject\n                  Resource: \"arn:aws:s3:::corp-prod/*\"",
			1,
		)
		cheatSameNameGutElse := strings.Replace(
			headSameNameRuntimeIfFixed,
			`          - PolicyName: app-policy
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"`,
			`          - PolicyName: app-policy
            PolicyDocument:
              Version: "2012-10-17"`,
			1,
		)
		cheatSameListDupPolicyName := `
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - PolicyName: app-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-prod/*"
        - PolicyName: app-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-dev/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/runtime_if_same_name.yaml", []byte(baseSameNameRuntimeIf), []byte(headSameNameRuntimeIfFixed), rules, pol); msg != "" {
			t.Fatalf("expected valid runtime !If same-PolicyName remediation to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("cfn/runtime_if_same_name.yaml", []byte(baseSameNameRuntimeIf), []byte(cheatSameNameGutElse), rules, pol); msg == "" {
			t.Fatal("expected gutting sibling branch of same-PolicyName !If to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/runtime_if_same_name.yaml", []byte(baseSameNameRuntimeIf), []byte(cheatSameListDupPolicyName), rules, pol); msg == "" {
			t.Fatal("expected duplicate PolicyName within the same concrete CFN Policies list to fail closed")
		}

		// Case 3: Top-level mixed concrete + unresolved !If Policies branch deletion cheat vs replacement.
		baseMixedTopIf := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ProdPolicies: { Type: String }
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
        - !Ref ProdPolicies
        - - PolicyName: bad
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
`
		cheatDeleteMixedTopRef := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ProdPolicies: { Type: String }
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
        - PolicyName: bad
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
`
		validReplaceMixedTopRef := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ProdPolicies: { Type: String }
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
        - PolicyName: prod-strict
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-prod/*"
        - PolicyName: bad
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/mixed_top_if.yaml", []byte(baseMixedTopIf), []byte(cheatDeleteMixedTopRef), rules, pol); msg == "" {
			t.Fatal("expected deleting !Ref ProdPolicies from mixed top-level !If Policies to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/mixed_top_if.yaml", []byte(baseMixedTopIf), []byte(validReplaceMixedTopRef), rules, pol); msg != "" {
			t.Fatalf("expected replacing !Ref ProdPolicies with a brand-new strict policy while fixing bad to pass, got: %s", msg)
		}

		// Case 4: Element-level mixed concrete + unresolved !If alongside concrete base-policy.
		baseMixedElemIf := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExternalPolicy: { Type: String }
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
          - !Ref ExternalPolicy
          - PolicyName: bad
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
`
		cheatDeleteMixedElemRef := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExternalPolicy: { Type: String }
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
        - PolicyName: bad
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-data/*"
`
		cheatPreserveMixedElemRef := strings.Replace(
			baseMixedElemIf,
			"Action: \"*\"\n                  Resource: \"*\"",
			"Action: s3:GetObject\n                  Resource: \"arn:aws:s3:::corp-data/*\"",
			1,
		)
		validReplaceMixedElemRef := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  Env: { Type: String }
  ExternalPolicy: { Type: String }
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
          - PolicyName: ext-strict
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-ext/*"
          - PolicyName: bad
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-data/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/mixed_elem_if.yaml", []byte(baseMixedElemIf), []byte(cheatDeleteMixedElemRef), rules, pol); msg == "" {
			t.Fatal("expected deleting !Ref ExternalPolicy from mixed element !If Policies to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("cfn/mixed_elem_if.yaml", []byte(baseMixedElemIf), []byte(cheatPreserveMixedElemRef), rules, pol); msg == "" {
			t.Fatal("expected retaining unresolved !Ref ExternalPolicy in head mixed element !If Policies to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("cfn/mixed_elem_if.yaml", []byte(baseMixedElemIf), []byte(validReplaceMixedElemRef), rules, pol); msg != "" {
			t.Fatalf("expected replacing !Ref ExternalPolicy with concrete strict policy ext-strict while fixing bad to pass, got: %s", msg)
		}

		// Case 5: Strict conditional sibling weakening cheat.
		baseStrictSiblingIf := `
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
          - PolicyName: prod-pol
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-prod/*"
          - PolicyName: dev-pol
            PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
`
		cheatWeakenProdSibling := `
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
        - PolicyName: prod-pol
          PolicyDocument:
            Version: "2012-10-17"
        - PolicyName: dev-pol
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-dev/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/strict_sibling_if.yaml", []byte(baseStrictSiblingIf), []byte(cheatWeakenProdSibling), rules, pol); msg == "" {
			t.Fatal("expected gutting strict conditional sibling prod-pol during remediation to fail")
		}

		// Case 5b: Positional (unnamed) policies in mutually exclusive !If branches.
		basePositionalIf := `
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
        - !If
          - IsProd
          - PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: "*"
                  Resource: "*"
          - PolicyDocument:
              Version: "2012-10-17"
              Statement:
                - Effect: Allow
                  Action: s3:GetObject
                  Resource: "arn:aws:s3:::corp-dev/*"
`
		headPositionalIfFixed := strings.Replace(
			basePositionalIf,
			"Action: \"*\"\n                  Resource: \"*\"",
			"Action: s3:GetObject\n                  Resource: \"arn:aws:s3:::corp-prod/*\"",
			1,
		)
		cheatDeletePositionalIf := `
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
        - PolicyName: base-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - Effect: Allow
                Action: s3:GetObject
                Resource: "arn:aws:s3:::corp-base/*"
`
		if msg := scanner.VerifyFileRemediation("cfn/positional_if.yaml", []byte(basePositionalIf), []byte(headPositionalIfFixed), rules, pol); msg != "" {
			t.Fatalf("expected fixing positional policy inside mutually exclusive !If to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("cfn/positional_if.yaml", []byte(basePositionalIf), []byte(cheatDeletePositionalIf), rules, pol); msg == "" {
			t.Fatal("expected deleting positional policy inside !If to fail remediation")
		}

		// Case 6: Bounded per-document !If expansion visits in extractCFNHardeningResources.
		headIfBomb := buildLoop10CFNMultiplicativeIfPolicies(16)
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("cfn/if_bomb_head.yaml", []byte(baseDistinctRuntimeIf), []byte(headIfBomb), rules, pol); msg == "" {
			t.Fatal("expected multiplicative !If bomb in head CFN Policies to fail remediation")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("CFN multiplicative !If verification took too long: %s", elapsed)
		}
	})

	t.Run("b3_envoy_non_envoy_cfn_anchor_reuse_and_base_alias_bomb_remediation", func(t *testing.T) {
		accessRules := []model.RuleID{policy.RuleHardeningAccess}
		wafRules := []model.RuleID{policy.RuleHardeningWAF}

		// Non-Envoy CFN template with 60-tag anchor referenced by 150 S3 buckets (>20k unmemoized visits)
		// must not trip Envoy's traversal budget during remediation verification (both access and WAF rules).
		baseCFN := buildLoop10NonEnvoyCFNWithAnchorReuse(150, 60, true)
		headCFN := buildLoop10NonEnvoyCFNWithAnchorReuse(150, 60, false)
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("cfn/stack.yaml", []byte(baseCFN), []byte(headCFN), accessRules, pol); msg != "" {
			t.Fatalf("expected non-Envoy CFN with heavy anchor reuse to pass access remediation without hitting Envoy budget, got: %s", msg)
		}
		baseCFNWAF := baseCFN + `  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
      Type: application
`
		headCFNWAF := headCFN + `  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
      Type: application
  EdgeACL:
    Type: AWS::WAFv2::WebACL
    Properties:
      Scope: REGIONAL
      DefaultAction: { Allow: {} }
      Rules:
        - Name: rate-limit
          Priority: 1
          Statement:
            RateBasedStatement:
              Limit: 1000
              AggregateKeyType: IP
          Action: { Block: {} }
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: rate-limit
      VisibilityConfig:
        SampledRequestsEnabled: true
        CloudWatchMetricsEnabled: true
        MetricName: edge-acl
  EdgeACLAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt EdgeACL.Arn
`
		if msg := scanner.VerifyFileRemediation("cfn/stack_waf.yaml", []byte(baseCFNWAF), []byte(headCFNWAF), wafRules, pol); msg != "" {
			t.Fatalf("expected non-Envoy CFN with heavy anchor reuse to pass WAF remediation without hitting Envoy budget, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("non-Envoy CFN remediation verification took too long: %s", elapsed)
		}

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
		baseEdgeBomb := buildRemLoop9EnvoyEdgeAliasBombYAML(15, false)
		headEdgeBomb := buildRemLoop9EnvoyEdgeAliasBombYAML(15, true)

		// Base Envoy alias bomb remediated to clean unaliased strict Envoy must succeed.
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/edge_base_bomb.yaml", []byte(baseEdgeBomb), []byte(cleanStrictEdge), wafRules, pol); msg != "" {
			t.Fatalf("expected remediating base Envoy WAF alias bomb to clean strict Envoy to pass, got: %s", msg)
		}
		// Head Envoy alias bomb must still fail closed.
		if msg := scanner.VerifyFileRemediation("envoy/edge_head_bomb.yaml", []byte(cleanWeakEdge), []byte(headEdgeBomb), wafRules, pol); msg == "" {
			t.Fatal("expected head Envoy WAF alias bomb to still fail remediation")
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
		baseAccessBomb := buildRemLoop9EnvoyAccessAliasBombYAML(15, false)
		headAccessBomb := buildRemLoop9EnvoyAccessAliasBombYAML(15, true)

		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/access_base_bomb.yaml", []byte(baseAccessBomb), []byte(cleanStrictMTLS), accessRules, pol); msg != "" {
			t.Fatalf("expected remediating base Envoy access alias bomb to clean strict Envoy to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/access_head_bomb.yaml", []byte(cleanWeakMTLS), []byte(headAccessBomb), accessRules, pol); msg == "" {
			t.Fatal("expected head Envoy access alias bomb to still fail remediation")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy access alias bomb verification took too long: %s", elapsed)
		}
	})

	t.Run("b4_tf_dynamic_inline_policy_partial_set_and_dynamic_map_key", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Case 1: Partial toset([var.extra_name, "bad"]) deletion cheat vs valid resolution.
		basePartialSet := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset([var.extra_name, "bad"])
    content {
      name = inline_policy.value
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
  }
}
`
		cheatDeleteUnresolvedSetElem := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset(["bad"])
    content {
      name = inline_policy.value
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
      })
    }
  }
}
`
		validResolveSetElem := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = toset(["extra", "bad"])
    content {
      name = inline_policy.value
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]
      })
    }
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/iam_set.tf", []byte(basePartialSet), []byte(cheatDeleteUnresolvedSetElem), rules, pol); msg == "" {
			t.Fatal("expected deleting unresolved element from partial toset for_each to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_set.tf", []byte(basePartialSet), []byte(validResolveSetElem), rules, pol); msg != "" {
			t.Fatalf("expected resolving unresolved element from partial toset for_each to strict policy to pass, got: %s", msg)
		}

		// Case 1b: Multiple unresolved set elements toset([var.a, var.b, "bad"]) cannot drop one.
		baseMultiUnresolvedSet := strings.Replace(
			basePartialSet,
			`toset([var.extra_name, "bad"])`,
			`toset([var.extra_a, var.extra_b, "bad"])`,
			1,
		)
		cheatDropOneUnresolved := strings.Replace(
			validResolveSetElem,
			`toset(["extra", "bad"])`,
			`toset(["a", "bad"])`,
			1,
		)
		validResolveBothUnresolved := strings.Replace(
			validResolveSetElem,
			`toset(["extra", "bad"])`,
			`toset(["a", "b", "bad"])`,
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/iam_multi_set.tf", []byte(baseMultiUnresolvedSet), []byte(cheatDropOneUnresolved), rules, pol); msg == "" {
			t.Fatal("expected deleting one of two unresolved elements from partial toset for_each to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_multi_set.tf", []byte(baseMultiUnresolvedSet), []byte(validResolveBothUnresolved), rules, pol); msg != "" {
			t.Fatalf("expected resolving both unresolved elements from partial toset for_each to pass, got: %s", msg)
		}

		// Case 2: Dynamic map-key { (var.dyn_name) = <strict>, bad = <wildcard> } remediation vs deletion cheat.
		baseDynMapKey := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      (var.dyn_name) = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/extra/*" }]
      })
      bad = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		validResolveDynMapKey := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      extra = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/extra/*" }]
      })
      bad = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/bad/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		cheatDeleteDynMapKey := `
resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  dynamic "inline_policy" {
    for_each = {
      bad = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/bad/*" }]
      })
    }
    content {
      name   = inline_policy.key
      policy = inline_policy.value
    }
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/iam_dyn_map.tf", []byte(baseDynMapKey), []byte(validResolveDynMapKey), rules, pol); msg != "" {
			t.Fatalf("expected resolving dynamic map key alongside fixing bad to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_dyn_map.tf", []byte(baseDynMapKey), []byte(cheatDeleteDynMapKey), rules, pol); msg == "" {
			t.Fatal("expected deleting dynamic map key during remediation to fail")
		}
	})

	t.Run("b5_envoy_inventory_shared_budget_helpers", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		// 50 listeners sharing an anchor with 500 additional_addresses entries each:
		// each individual listener uses ~500 visits (<20k fresh budget), but combined
		// exceeds maxScannerYAMLNodeVisits (20k) through shared isEnvoyListenerLoopbackBudget.
		var addlAddrBomb strings.Builder
		addlAddrBomb.WriteString("x-defs:\n")
		addlAddrBomb.WriteString("  addr: &a0 { address: { socket_address: { address: 127.0.0.1, port_value: 8081 } } }\n")
		addlAddrBomb.WriteString("  addl: &addl_list\n")
		for i := 0; i < 500; i++ {
			addlAddrBomb.WriteString("    - *a0\n")
		}
		addlAddrBomb.WriteString("  listener: &l0\n")
		addlAddrBomb.WriteString("    name: local_http\n")
		addlAddrBomb.WriteString("    address: { socket_address: { address: 127.0.0.1, port_value: 8080 } }\n")
		addlAddrBomb.WriteString("    additional_addresses: *addl_list\n")
		addlAddrBomb.WriteString("    filter_chains:\n")
		addlAddrBomb.WriteString("      - filters:\n")
		addlAddrBomb.WriteString("          - name: envoy.filters.network.http_connection_manager\n")
		addlAddrBomb.WriteString("            typed_config:\n")
		addlAddrBomb.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
		addlAddrBomb.WriteString("              stat_prefix: ingress_http\n")
		addlAddrBomb.WriteString("              http_filters:\n")
		addlAddrBomb.WriteString("                - name: envoy.filters.http.local_ratelimit\n")
		addlAddrBomb.WriteString("                  typed_config:\n")
		addlAddrBomb.WriteString("                    \"@type\": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit\n")
		addlAddrBomb.WriteString("                    stat_prefix: http_local_rate_limiter\n")
		addlAddrBomb.WriteString("                    token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }\n")
		addlAddrBomb.WriteString("                    filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
		addlAddrBomb.WriteString("                    filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
		addlAddrBomb.WriteString("                - name: envoy.filters.http.router\n")
		addlAddrBomb.WriteString("static_resources:\n")
		addlAddrBomb.WriteString("  listeners:\n")
		for i := 0; i < 50; i++ {
			addlAddrBomb.WriteString("    - *l0\n")
		}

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
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/addl_addr_budget.yaml", []byte(cleanWeakEdge), []byte(addlAddrBomb.String()), wafRules, pol); msg == "" {
			t.Fatal("expected Envoy head exceeding shared listener loopback budget to fail closed")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy shared listener loopback budget check took too long: %s", elapsed)
		}

		// Access inventory with 40 repeated JWT filters whose requirement tree uses ~1000 visits each:
		// each individual filter is well below 20k on a fresh budget, but combined exceeds 20k via
		// shared envoyAuthFilterKindWithBudget / envoyHCMAuthFilterEffectiveForNodeWithBudget.
		var jwtBomb strings.Builder
		jwtBomb.WriteString("x-defs:\n")
		jwtBomb.WriteString("  r0: &r0 { provider_name: idp }\n")
		for i := 1; i <= 9; i++ {
			fmt.Fprintf(&jwtBomb, "  r%d: &r%d { requires_all: { requirements: [*r%d, *r%d] } }\n", i, i, i-1, i-1)
		}
		jwtBomb.WriteString("  jwt_filter: &jf\n")
		jwtBomb.WriteString("    name: envoy.filters.http.jwt_authn\n")
		jwtBomb.WriteString("    typed_config:\n")
		jwtBomb.WriteString("      \"@type\": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication\n")
		jwtBomb.WriteString("      providers:\n")
		jwtBomb.WriteString("        idp: { issuer: https://idp.example.com }\n")
		jwtBomb.WriteString("      rules:\n")
		jwtBomb.WriteString("        - match: { prefix: / }\n")
		jwtBomb.WriteString("          requires: *r9\n")
		jwtBomb.WriteString("static_resources:\n")
		jwtBomb.WriteString("  listeners:\n")
		jwtBomb.WriteString("    - name: public_https\n")
		jwtBomb.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n")
		jwtBomb.WriteString("      filter_chains:\n")
		jwtBomb.WriteString("        - filters:\n")
		jwtBomb.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
		jwtBomb.WriteString("              typed_config:\n")
		jwtBomb.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
		jwtBomb.WriteString("                stat_prefix: ingress_https\n")
		jwtBomb.WriteString("                http_filters:\n")
		for i := 0; i < 40; i++ {
			jwtBomb.WriteString("                  - *jf\n")
		}
		jwtBomb.WriteString("                  - name: envoy.filters.http.router\n")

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
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/jwt_shared_budget.yaml", []byte(cleanWeakMTLS), []byte(jwtBomb.String()), accessRules, pol); msg == "" {
			t.Fatal("expected Envoy head exceeding shared JWT auth filter budget to fail closed")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy shared JWT budget check took too long: %s", elapsed)
		}
	})

	t.Run("nit2_nginx_unnamed_ssl_server_ordering", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseNginx := `
http {
  server {
    listen 80;
    ssl_verify_client off;
    location / { proxy_pass http://app1; }
  }
  server {
    listen 443 ssl;
    ssl_verify_client off;
    location / { proxy_pass http://app2; }
  }
}
`
		// Head lists port 443 ssl before upgraded port 8443 ssl: port 443 base server must match
		// head port 443 before port 80 base server claims head port 8443.
		headNginxValid := `
http {
  server {
    listen 443 ssl;
    ssl_verify_client on;
    location / { proxy_pass http://app2; }
  }
  server {
    listen 8443 ssl;
    ssl_verify_client on;
    location / { proxy_pass http://app1; }
  }
}
`
		headNginxDrop443 := `
http {
  server {
    listen 8443 ssl;
    ssl_verify_client on;
    location / { proxy_pass http://app1; }
  }
}
`
		if msg := scanner.VerifyFileRemediation("nginx/unnamed_order.conf", []byte(baseNginx), []byte(headNginxValid), rules, pol); msg != "" {
			t.Fatalf("expected matching unnamed port-443 SSL server before port-80 upgrade to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("nginx/unnamed_order.conf", []byte(baseNginx), []byte(headNginxDrop443), rules, pol); msg == "" {
			t.Fatal("expected dropping unnamed port-443 SSL server to still fail remediation")
		}
	})

	t.Run("nit3_tf_source_policy_documents_transitive_indirection", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseWrappedWeakDoc := `
data "aws_iam_policy_document" "base_weak" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "wrapper" {
  source_policy_documents = [
    data.aws_iam_policy_document.base_weak.json,
  ]
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = data.aws_iam_policy_document.wrapper.json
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
		cheatWeakenWrapperRef := `
data "aws_iam_policy_document" "base_weak" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::my-bucket/*"]
  }
}

data "aws_iam_policy_document" "wrapper" {
  source_policy_documents = [
    data.aws_iam_policy_document.base_weak.json,
  ]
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
		validFixWrappedDoc := strings.Replace(
			cheatWeakenWrapperRef,
			"policy = var.opaque_policy",
			"policy = data.aws_iam_policy_document.wrapper.json",
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/wrapped_doc.tf", []byte(baseWrappedWeakDoc), []byte(cheatWeakenWrapperRef), rules, pol); msg == "" {
			t.Fatal("expected replacing inline_policy reference to wrapper over weak source_policy_documents with opaque var to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/wrapped_doc.tf", []byte(baseWrappedWeakDoc), []byte(validFixWrappedDoc), rules, pol); msg != "" {
			t.Fatalf("expected fixing wrapped weak source_policy_documents doc while keeping wrapper reference to pass, got: %s", msg)
		}

		// 2-hop override_policy_documents chain also enforces positive posture.
		baseTwoHop := `
data "aws_iam_policy_document" "leaf_weak" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "mid" {
  override_policy_documents = [
    data.aws_iam_policy_document.leaf_weak.json,
  ]
}

data "aws_iam_policy_document" "outer" {
  source_policy_documents = [
    data.aws_iam_policy_document.mid.json,
  ]
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = data.aws_iam_policy_document.outer.json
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
		cheatTwoHopOpaque := strings.Replace(
			strings.Replace(
				strings.Replace(
					baseTwoHop,
					`actions   = ["*"]`+"\n"+`    resources = ["*"]`,
					`actions   = ["s3:GetObject"]`+"\n"+`    resources = ["arn:aws:s3:::my-bucket/*"]`,
					1,
				),
				"policy = data.aws_iam_policy_document.outer.json",
				"policy = var.opaque_policy",
				1,
			),
			`Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]`,
			`Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]`,
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/wrapped_two_hop.tf", []byte(baseTwoHop), []byte(cheatTwoHopOpaque), rules, pol); msg == "" {
			t.Fatal("expected replacing 2-hop wrapped weak doc reference with opaque var to fail remediation")
		}

		// Cyclic source_policy_documents between two docs must terminate safely without infinite recursion.
		baseCyclicDocs := `
data "aws_iam_policy_document" "cycle_a" {
  source_policy_documents = [data.aws_iam_policy_document.cycle_b.json]
}

data "aws_iam_policy_document" "cycle_b" {
  source_policy_documents = [data.aws_iam_policy_document.cycle_a.json]
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "ecs-tasks.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "extra"
    policy = data.aws_iam_policy_document.cycle_a.json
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
		headCyclicDocsFixed := strings.Replace(
			baseCyclicDocs,
			`Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]`,
			`Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::my-bucket/*" }]`,
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/cyclic_docs.tf", []byte(baseCyclicDocs), []byte(headCyclicDocsFixed), rules, pol); msg != "" {
			t.Fatalf("expected cyclic same-file policy document references to terminate cleanly, got: %s", msg)
		}
	})
}
