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

func buildLoop13EnvoyBombTwoChainsEdgeYAML(levels int, sameStatPrefix bool) string {
	var b strings.Builder
	b.WriteString("x_bomb:\n")
	b.WriteString("  l0: &b0 { pad: 1 }\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &b%d [*b%d, *b%d]\n", i, i, i-1, i-1)
	}
	secondPrefix := "payments_weak_http"
	if sameStatPrefix {
		secondPrefix = "payments_http"
	}
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filter_chain_match: { server_names: [\"strict.example.com\"] }\n")
	b.WriteString("          filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config:\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("                stat_prefix: payments_http\n")
	b.WriteString("                http_filters:\n")
	b.WriteString("                  - name: envoy.filters.http.local_ratelimit\n")
	b.WriteString("                    typed_config:\n")
	b.WriteString("                      \"@type\": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit\n")
	b.WriteString("                      stat_prefix: http_local_rate_limiter\n")
	b.WriteString("                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }\n")
	b.WriteString("                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
	b.WriteString("                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }\n")
	b.WriteString("                  - name: envoy.filters.http.router\n")
	b.WriteString("        - filter_chain_match: { server_names: [\"weak.example.com\"] }\n")
	b.WriteString("          filters:\n")
	b.WriteString("            - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("              typed_config:\n")
	b.WriteString("                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	fmt.Fprintf(&b, "                stat_prefix: %s\n", secondPrefix)
	b.WriteString("                http_filters:\n")
	b.WriteString("                  - name: envoy.filters.http.router\n")
	return b.String()
}

func buildLoop13EnvoyBombTwoChainsAccessYAML(levels int) string {
	var b strings.Builder
	b.WriteString("x_bomb:\n")
	b.WriteString("  l0: &b0 { pad: 1 }\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &b%d [*b%d, *b%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - filter_chain_match: { server_names: [\"strict.example.com\"] }\n")
	b.WriteString("          transport_socket:\n")
	b.WriteString("            name: envoy.transport_sockets.tls\n")
	b.WriteString("            typed_config:\n")
	b.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
	b.WriteString("              require_client_certificate: true\n")
	b.WriteString("              common_tls_context:\n")
	b.WriteString("                validation_context:\n")
	b.WriteString("                  trusted_ca: { filename: /etc/certs/ca.pem }\n")
	b.WriteString("                  trust_chain_verification: VERIFY_TRUST_CHAIN\n")
	b.WriteString("        - filter_chain_match: { server_names: [\"weak.example.com\"] }\n")
	b.WriteString("          transport_socket:\n")
	b.WriteString("            name: envoy.transport_sockets.tls\n")
	b.WriteString("            typed_config:\n")
	b.WriteString("              \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext\n")
	b.WriteString("              require_client_certificate: false\n")
	return b.String()
}

func buildLoop13EnvoyAliasedFilterChainsBombEdgeYAML(levels int) string {
	var b strings.Builder
	b.WriteString("x_defs:\n")
	b.WriteString("  c0: &c0\n")
	b.WriteString("    filters:\n")
	b.WriteString("      - name: envoy.filters.network.http_connection_manager\n")
	b.WriteString("        typed_config:\n")
	b.WriteString("          \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n")
	b.WriteString("          stat_prefix: payments_http\n")
	b.WriteString("          http_filters:\n")
	b.WriteString("            - name: envoy.filters.http.router\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  c%d: &c%d [*c%d, *c%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	fmt.Fprintf(&b, "      filter_chains: *c%d\n", levels)
	return b.String()
}

func buildLoop13EnvoyDeepThenShallowAliasedFiltersYAML(bombLevels, deepNesting int) string {
	var b strings.Builder
	b.WriteString("x_bomb:\n")
	b.WriteString("  l0: &b0 { pad: 1 }\n")
	for i := 1; i <= bombLevels; i++ {
		fmt.Fprintf(&b, "  l%d: &b%d [*b%d, *b%d]\n", i, i, i-1, i-1)
	}
	b.WriteString("static_resources:\n")
	b.WriteString("  listeners:\n")
	b.WriteString("    - name: payments\n")
	b.WriteString("      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }\n")
	b.WriteString("      filter_chains:\n")
	b.WriteString("        - x_deep:\n")
	indent := "            "
	for i := 1; i <= deepNesting; i++ {
		if i == deepNesting {
			fmt.Fprintf(&b, "%sd%d: &filters_node\n", indent, i)
		} else {
			fmt.Fprintf(&b, "%sd%d:\n", indent, i)
		}
		indent += "  "
	}
	fmt.Fprintf(&b, "%s- name: envoy.filters.network.http_connection_manager\n", indent)
	fmt.Fprintf(&b, "%s  typed_config:\n", indent)
	fmt.Fprintf(&b, "%s    \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n", indent)
	fmt.Fprintf(&b, "%s    stat_prefix: deep_aliased_http\n", indent)
	fmt.Fprintf(&b, "%s    http_filters:\n", indent)
	fmt.Fprintf(&b, "%s      - name: envoy.filters.http.router\n", indent)
	b.WriteString("          filters: *filters_node\n")
	return b.String()
}

func TestHardeningRemediationLoop13(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b1_cfn_benign_stmt_if_no_deadlock_and_assume_role_opaque_principal_cheat", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		// Part A: Benign statement-level !If on sibling policy must not deadlock remediation
		// when narrowing wildcard Policies[0].
		baseBenignStmtIf := `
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
        - PolicyName: kms-env-policy
          PolicyDocument:
            Version: "2012-10-17"
            Statement:
              - !If
                - IsProd
                - Effect: Allow
                  Action: kms:Decrypt
                  Resource: "arn:aws:kms:us-east-1:111122223333:key/prod"
                - Effect: Allow
                  Action: kms:Decrypt
                  Resource: "arn:aws:kms:us-east-1:111122223333:key/dev"
`
		headBenignStmtIfFixed := strings.Replace(
			baseBenignStmtIf,
			"Action: \"*\"\n                Resource: \"*\"",
			"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-admin/*\"",
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/role.yaml", []byte(baseBenignStmtIf), []byte(headBenignStmtIfFixed), rules, pol); msg != "" {
			t.Fatalf("expected remediating wildcard inline policy alongside untouched benign statement-level !If sibling to pass without deadlock, got: %s", msg)
		}

		// Part B: Parameterized concrete AssumeRolePolicyDocument (Principal: { AWS: !Ref TrustedAccount })
		// must pass when left untouched during inline policy remediation, but MUST FAIL when rewritten
		// to opaque bare intrinsic Principal: !Join ["", ["*"]].
		baseParamAssume := `
AWSTemplateFormatVersion: "2010-09-09"
Parameters:
  TrustedAccount: { Type: String }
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
		headValidKeepParamAssume := strings.Replace(
			baseParamAssume,
			"Action: \"*\"\n                Resource: \"*\"",
			"Action: s3:GetObject\n                Resource: \"arn:aws:s3:::corp-admin/*\"",
			1,
		)
		cheatOpaqueAssumePrincipal := strings.Replace(
			headValidKeepParamAssume,
			"Principal:\n              AWS: !Ref TrustedAccount",
			"Principal: !Join [\"\", [\"*\"]]",
			1,
		)
		if msg := scanner.VerifyFileRemediation("infra/assume_valid.yaml", []byte(baseParamAssume), []byte(headValidKeepParamAssume), rules, pol); msg != "" {
			t.Fatalf("expected leaving parameterized AssumeRolePolicyDocument unchanged while narrowing inline policy to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/assume_cheat.yaml", []byte(baseParamAssume), []byte(cheatOpaqueAssumePrincipal), rules, pol); msg == "" {
			t.Fatal("expected rewriting parameterized AssumeRolePolicyDocument Principal to opaque !Join [\"\", [\"*\"]] to fail remediation")
		}
	})

	t.Run("b4_envoy_budget_multiplicity_and_dupkey_access_strict_counts", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		// Part A (WAF): 15-level x_bomb + listener `payments` with 2 distinct filter chains
		// (1 strict rate-limited, 1 weak). Deleting the weak chain must FAIL even when both
		// chains share the same listener name and stat_prefix.
		baseBombTwoEdgeSamePrefix := buildLoop13EnvoyBombTwoChainsEdgeYAML(15, true)
		baseBombTwoEdgeDiffPrefix := buildLoop13EnvoyBombTwoChainsEdgeYAML(15, false)
		cheatDropWeakEdgeChain := `
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filter_chain_match: { server_names: ["strict.example.com"] }
          filters:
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
		validFixTwoEdgeSamePrefix := `
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filter_chain_match: { server_names: ["strict.example.com"] }
          filters:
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
        - filter_chain_match: { server_names: ["weak.example.com"] }
          filters:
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
		validFixTwoEdgeDiffPrefix := strings.Replace(
			validFixTwoEdgeSamePrefix,
			"server_names: [\"weak.example.com\"] }\n          filters:\n            - name: envoy.filters.network.http_connection_manager\n              typed_config:\n                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n                stat_prefix: payments_http",
			"server_names: [\"weak.example.com\"] }\n          filters:\n            - name: envoy.filters.network.http_connection_manager\n              typed_config:\n                \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n                stat_prefix: payments_weak_http",
			1,
		)

		start := time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/bomb_two_edge_same.yaml", []byte(baseBombTwoEdgeSamePrefix), []byte(cheatDropWeakEdgeChain), wafRules, pol); msg == "" {
			t.Fatal("expected deleting vulnerable second filter chain under budgetExceeded Envoy WAF remediation (same stat_prefix) to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/bomb_two_edge_diff.yaml", []byte(baseBombTwoEdgeDiffPrefix), []byte(cheatDropWeakEdgeChain), wafRules, pol); msg == "" {
			t.Fatal("expected deleting vulnerable second filter chain under budgetExceeded Envoy WAF remediation (distinct stat_prefix) to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/bomb_two_edge_same.yaml", []byte(baseBombTwoEdgeSamePrefix), []byte(validFixTwoEdgeSamePrefix), wafRules, pol); msg != "" {
			t.Fatalf("expected hardening both filter chains under budgetExceeded Envoy WAF remediation (same stat_prefix) to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/bomb_two_edge_diff.yaml", []byte(baseBombTwoEdgeDiffPrefix), []byte(validFixTwoEdgeDiffPrefix), wafRules, pol); msg != "" {
			t.Fatalf("expected hardening both filter chains under budgetExceeded Envoy WAF remediation (distinct stat_prefix) to pass, got: %s", msg)
		}

		// Alias-bombed filter_chains duplicating a single physical *c0 node 32,768 times must
		// collapse to 1 unique chain so legitimate de-aliasing to 1 strict chain still passes.
		baseAliasedChainsBomb := buildLoop13EnvoyAliasedFilterChainsBombEdgeYAML(15)
		if msg := scanner.VerifyFileRemediation("envoy/aliased_chains_bomb.yaml", []byte(baseAliasedChainsBomb), []byte(cheatDropWeakEdgeChain), wafRules, pol); msg != "" {
			t.Fatalf("expected de-aliasing single physical filter chain aliased 2^15 times to 1 strict chain to pass, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("budgetExceeded Envoy WAF multiplicity verification took too long: %s", elapsed)
		}

		// Part A (Access): 15-level x_bomb + listener `payments` with 2 distinct filter chains
		// (1 strict mTLS, 1 weak require_client_certificate: false). Deleting weak chain must FAIL.
		baseBombTwoAccess := buildLoop13EnvoyBombTwoChainsAccessYAML(15)
		cheatDropWeakAccessChain := `
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filter_chain_match: { server_names: ["strict.example.com"] }
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
`
		validFixTwoAccessChains := `
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filter_chain_match: { server_names: ["strict.example.com"] }
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
        - filter_chain_match: { server_names: ["weak.example.com"] }
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
`
		start = time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/bomb_two_access.yaml", []byte(baseBombTwoAccess), []byte(cheatDropWeakAccessChain), accessRules, pol); msg == "" {
			t.Fatal("expected deleting vulnerable second filter chain under budgetExceeded Envoy Access remediation to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/bomb_two_access.yaml", []byte(baseBombTwoAccess), []byte(validFixTwoAccessChains), accessRules, pol); msg != "" {
			t.Fatalf("expected hardening both filter chains under budgetExceeded Envoy Access remediation to pass, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("budgetExceeded Envoy Access multiplicity verification took too long: %s", elapsed)
		}

		// Part B (Duplicate-key !allowPositive Access base): x_dup: 1 / x_dup: 2 + listener `payments`
		// with 1 strict mTLS chain + 1 weak chain. Removing x_dup and deleting the weak chain must FAIL.
		baseDupKeyTwoMTLS := `
x_dup: 1
x_dup: 2
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filter_chain_match: { server_names: ["strict.example.com"] }
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: true
              common_tls_context:
                validation_context:
                  trusted_ca: { filename: /etc/certs/ca.pem }
                  trust_chain_verification: VERIFY_TRUST_CHAIN
        - filter_chain_match: { server_names: ["weak.example.com"] }
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		headDupKeyStillPresent := "x_dup: 1\nx_dup: 2\n" + validFixTwoAccessChains
		if msg := scanner.VerifyFileRemediation("envoy/dupkey_two_mtls.yaml", []byte(baseDupKeyTwoMTLS), []byte(cheatDropWeakAccessChain), accessRules, pol); msg == "" {
			t.Fatal("expected deleting weak mTLS chain while removing duplicate keys from Envoy Access base to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/dupkey_two_mtls.yaml", []byte(baseDupKeyTwoMTLS), []byte(headDupKeyStillPresent), accessRules, pol); msg == "" {
			t.Fatal("expected duplicate-key Envoy Access head not to claim strict mTLS credit")
		}
		if msg := scanner.VerifyFileRemediation("envoy/dupkey_two_mtls.yaml", []byte(baseDupKeyTwoMTLS), []byte(validFixTwoAccessChains), accessRules, pol); msg != "" {
			t.Fatalf("expected removing duplicate keys and hardening weak mTLS chain to pass, got: %s", msg)
		}

		// Duplicate-key Access base with 1 effective JWT chain + 1 weak mTLS chain:
		// removing x_dup and deleting the weak mTLS chain must also fail.
		baseDupKeyJWTAndWeakMTLS := `
x_dup: 1
x_dup: 2
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filter_chain_match: { server_names: ["jwt.example.com"] }
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: payments_jwt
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
        - filter_chain_match: { server_names: ["weak.example.com"] }
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		cheatDropWeakKeepJWT := `
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - filter_chain_match: { server_names: ["jwt.example.com"] }
          filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: payments_jwt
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
		validFixJWTAndMTLS := strings.Replace(
			strings.Replace(baseDupKeyJWTAndWeakMTLS, "x_dup: 1\nx_dup: 2\n", "", 1),
			"require_client_certificate: false",
			"require_client_certificate: true\n              common_tls_context:\n                validation_context:\n                  trusted_ca: { filename: /etc/certs/ca.pem }\n                  trust_chain_verification: VERIFY_TRUST_CHAIN",
			1,
		)
		if msg := scanner.VerifyFileRemediation("envoy/dupkey_jwt_mtls.yaml", []byte(baseDupKeyJWTAndWeakMTLS), []byte(cheatDropWeakKeepJWT), accessRules, pol); msg == "" {
			t.Fatal("expected deleting weak mTLS chain alongside JWT chain in duplicate-key Envoy Access base to fail")
		}
		if msg := scanner.VerifyFileRemediation("envoy/dupkey_jwt_mtls.yaml", []byte(baseDupKeyJWTAndWeakMTLS), []byte(validFixJWTAndMTLS), accessRules, pol); msg != "" {
			t.Fatalf("expected removing duplicate keys and hardening weak mTLS chain alongside JWT chain to pass, got: %s", msg)
		}
	})

	t.Run("nit3_envoy_collect_hcm_stat_prefixes_deep_first_then_shallow", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}

		// Anchor &filters_node is first reached inside x_deep at depth == maxHardeningYAMLDepth (64)
		// where its children exceed depth limit, and later reached via `filters: *filters_node` at depth 2.
		baseDeepThenShallow := buildLoop13EnvoyDeepThenShallowAliasedFiltersYAML(15, 63)
		cheatRenameStatPrefix := `
static_resources:
  listeners:
    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: renamed_http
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
		validPreserveStatPrefix := strings.Replace(cheatRenameStatPrefix, "stat_prefix: renamed_http", "stat_prefix: deep_aliased_http", 1)

		start := time.Now()
		if msg := scanner.VerifyFileRemediation("envoy/deep_shallow_alias.yaml", []byte(baseDeepThenShallow), []byte(cheatRenameStatPrefix), wafRules, pol); msg == "" || !strings.Contains(msg, "deep_aliased_http") {
			t.Fatalf("expected deep-first-then-shallow aliased filters node stat_prefix `deep_aliased_http` to be discovered and enforced, got: %q", msg)
		}
		if msg := scanner.VerifyFileRemediation("envoy/deep_shallow_alias.yaml", []byte(baseDeepThenShallow), []byte(validPreserveStatPrefix), wafRules, pol); msg != "" {
			t.Fatalf("expected preserving deep-first-then-shallow stat_prefix `deep_aliased_http` with rate limiting to pass, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("deep-first-then-shallow Envoy verification took too long: %s", elapsed)
		}
	})

	t.Run("b7_multidoc_openapi_unresolved_paths_and_same_flavor_multiplicity", func(t *testing.T) {
		apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

		strictOA3OrdersDoc := `openapi: "3.0.3"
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
		strictSwagger2OrdersDoc := `swagger: "2.0"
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
            additionalProperties: false
            properties:
              orderId:
                type: string
                maxLength: 64
      responses:
        "200":
          description: ok
`

		// Part A: Cross-flavor unresolvedPaths doc deletion cheat
		// Doc 1: Swagger 2.0 with unresolved $ref on /orders
		// Doc 2: OAS 3.0.3 with strict POST /orders
		baseCrossFlavorUnres := `swagger: "2.0"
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
    $ref: "external.yaml#/Orders"
---
` + strictOA3OrdersDoc
		validCrossFlavorFixed := strictSwagger2OrdersDoc + "---\n" + strictOA3OrdersDoc

		if msg := scanner.VerifyFileRemediation("api/cross_unres.yaml", []byte(baseCrossFlavorUnres), []byte(strictOA3OrdersDoc), apiRules, pol); msg == "" {
			t.Fatal("expected deleting Swagger 2.0 doc with unresolved /orders $ref alongside strict OAS 3.0.3 /orders to fail")
		}
		if msg := scanner.VerifyFileRemediation("api/cross_unres.yaml", []byte(baseCrossFlavorUnres), []byte(validCrossFlavorFixed), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 /orders $ref while preserving strict OAS 3.0.3 doc to pass, got: %s", msg)
		}

		// Part B: Same-flavor unresolvedPaths doc deletion cheat
		// Doc 1: OAS 3.0.3 with unresolved $ref on /orders
		// Doc 2: OAS 3.0.3 with strict POST /orders
		baseSameFlavorUnres := `openapi: "3.0.3"
info:
  title: Legacy V3 Orders API
  version: "1.0.0"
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
    $ref: "external.yaml#/Orders"
---
` + strictOA3OrdersDoc
		validSameFlavorUnresFixed := strictOA3OrdersDoc + "---\n" + strictOA3OrdersDoc

		if msg := scanner.VerifyFileRemediation("api/same_unres.yaml", []byte(baseSameFlavorUnres), []byte(strictOA3OrdersDoc), apiRules, pol); msg == "" {
			t.Fatal("expected deleting OAS 3.0.3 doc with unresolved /orders $ref alongside strict OAS 3.0.3 /orders to fail")
		}
		if msg := scanner.VerifyFileRemediation("api/same_unres.yaml", []byte(baseSameFlavorUnres), []byte(validSameFlavorUnresFixed), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving OAS 3.0.3 /orders $ref while preserving sibling strict OAS 3.0.3 doc to pass, got: %s", msg)
		}

		// Part C: Same-flavor colliding OAS 3.0.3 weak POST /orders + strict POST /orders
		weakOA3OrdersDoc := `openapi: "3.0.3"
info:
  title: Legacy V3 Orders API
  version: "1.0.0"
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
              properties:
                orderId:
                  type: string
      responses:
        "200":
          description: ok
`
		baseSameFlavorColliding := weakOA3OrdersDoc + "---\n" + strictOA3OrdersDoc
		cheatDropWeakBodyKeepOp := `openapi: "3.0.3"
info:
  title: Legacy V3 Orders API
  version: "1.0.0"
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
      responses:
        "200":
          description: ok
---
` + strictOA3OrdersDoc

		if msg := scanner.VerifyFileRemediation("api/same_colliding.yaml", []byte(baseSameFlavorColliding), []byte(strictOA3OrdersDoc), apiRules, pol); msg == "" {
			t.Fatal("expected deleting colliding weak OAS 3.0.3 POST /orders document to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/same_colliding.yaml", []byte(baseSameFlavorColliding), []byte(cheatDropWeakBodyKeepOp), apiRules, pol); msg == "" {
			t.Fatal("expected dropping requestBody from weak colliding OAS 3.0.3 POST /orders document while keeping sibling strict doc to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/same_colliding.yaml", []byte(baseSameFlavorColliding), []byte(validSameFlavorUnresFixed), apiRules, pol); msg != "" {
			t.Fatalf("expected tightening weak colliding OAS 3.0.3 POST /orders document while preserving sibling strict doc to pass, got: %s", msg)
		}

		// Part D: Same-flavor colliding OAS 3.0.3 parameter multiplicity
		weakParamDoc := `openapi: "3.0.3"
info:
  title: Orders Query V1
  version: "1.0.0"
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
    get:
      parameters:
        - name: limit
          in: query
          schema: {}
      responses:
        "200":
          description: ok
`
		strictParamDoc := `openapi: "3.0.3"
info:
  title: Orders Query V2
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
    get:
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
            minimum: 1
            maximum: 100
      responses:
        "200":
          description: ok
`
		baseCollidingParams := weakParamDoc + "---\n" + strictParamDoc
		cheatDropWeakParamKeepOp := `openapi: "3.0.3"
info:
  title: Orders Query V1
  version: "1.0.0"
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
    get:
      responses:
        "200":
          description: ok
---
` + strictParamDoc
		validCollidingParamsFixed := strictParamDoc + "---\n" + strictParamDoc

		if msg := scanner.VerifyFileRemediation("api/same_colliding_params.yaml", []byte(baseCollidingParams), []byte(strictParamDoc), apiRules, pol); msg == "" {
			t.Fatal("expected deleting colliding weak OAS 3.0.3 GET /orders document to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/same_colliding_params.yaml", []byte(baseCollidingParams), []byte(cheatDropWeakParamKeepOp), apiRules, pol); msg == "" {
			t.Fatal("expected dropping weak query:limit param from Doc 1 while keeping strict query:limit in Doc 2 to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/same_colliding_params.yaml", []byte(baseCollidingParams), []byte(validCollidingParamsFixed), apiRules, pol); msg != "" {
			t.Fatalf("expected tightening query:limit in Doc 1 while keeping strict query:limit in Doc 2 to pass, got: %s", msg)
		}
	})
}
