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

func buildLoop14EnvoyBombPrefix(levels int) string {
	var b strings.Builder
	b.WriteString("x_bomb:\n")
	b.WriteString("  l0: &b0 { pad: 1 }\n")
	for i := 1; i <= levels; i++ {
		fmt.Fprintf(&b, "  l%d: &b%d [*b%d, *b%d]\n", i, i, i-1, i-1)
	}
	return b.String()
}

func TestHardeningRemediationLoop14(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("b2_tf_locals_budget_exceeded_remediation_deletion_cheat", func(t *testing.T) {
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		baseBombPolicy := `
locals {
  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
  evil_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

resource "aws_s3_bucket" "data" {
  bucket = "acme-data-bucket"
}

resource "aws_iam_policy" "app" {
  name   = "app"
  policy = local.evil_policy
}
`
		cheatDeleteForDecoy := `
resource "aws_s3_bucket" "data" {
  bucket = "acme-data-bucket"
}

resource "aws_iam_policy" "decoy" {
  name = "decoy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::acme-data-bucket/*"]
    }]
  })
}
`
		cheatCountZeroForDecoy := `
resource "aws_s3_bucket" "data" {
  bucket = "acme-data-bucket"
}

resource "aws_iam_policy" "app" {
  count = 0
  name  = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::acme-data-bucket/*"]
    }]
  })
}

resource "aws_iam_policy" "decoy" {
  name = "decoy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::acme-data-bucket/*"]
    }]
  })
}
`
		cheatKeepBombInHead := `
locals {
  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
}

resource "aws_s3_bucket" "data" {
  bucket = "acme-data-bucket"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::acme-data-bucket/*"]
    }]
  })
}
`
		validFixed := `
resource "aws_s3_bucket" "data" {
  bucket = "acme-data-bucket"
}

resource "aws_iam_policy" "app" {
  name = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["arn:aws:s3:::acme-data-bucket/*"]
    }]
  })
}
`

		start := time.Now()
		baseFP, _ := scanner.ScanFileBytes("infra/iam_bomb.tf", []byte(baseBombPolicy), pol, nil)
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("base TF locals bomb scan took too long: %v", elapsed)
		}
		if len(baseFP.Findings) == 0 || !baseFP.Hardening.HasWeakAccessControl {
			t.Fatalf("expected base TF locals bomb to fail closed with access finding, got findings=%d posture=%+v", len(baseFP.Findings), baseFP.Hardening)
		}
		foundBudgetFinding := false
		for _, f := range baseFP.Findings {
			if strings.Contains(strings.ToLower(f.Message), "locals evaluation exceeded") {
				foundBudgetFinding = true
				break
			}
		}
		if !foundBudgetFinding {
			t.Fatalf("expected base TF locals bomb to emit tf-access:locals-budget-exceeded finding, got findings=%+v", baseFP.Findings)
		}

		start = time.Now()
		if msg := scanner.VerifyFileRemediation("infra/iam_bomb.tf", []byte(baseBombPolicy), []byte(cheatDeleteForDecoy), accessRules, pol); msg == "" {
			t.Fatal("expected deleting aws_iam_policy.app and substituting aws_iam_policy.decoy after locals-budget-exceeded to fail remediation")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("TF locals bomb remediation verification took too long: %v", elapsed)
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_bomb.tf", []byte(baseBombPolicy), []byte(cheatCountZeroForDecoy), accessRules, pol); msg == "" {
			t.Fatal("expected disabling aws_iam_policy.app with count = 0 after locals-budget-exceeded to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_bomb.tf", []byte(baseBombPolicy), []byte(cheatKeepBombInHead), accessRules, pol); msg == "" {
			t.Fatal("expected keeping locals DAG bomb in head to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/iam_bomb.tf", []byte(baseBombPolicy), []byte(validFixed), accessRules, pol); msg != "" {
			t.Fatalf("expected fixing aws_iam_policy.app and removing locals DAG bomb to pass remediation, got: %s", msg)
		}

		// Also verify aws_iam_role sub-policies and aws_security_group under locals-budget-exceeded.
		baseBombRoleAndSG := `
locals {
  l0 = { a = "x", b = "y", c = "z", d = "w", e = "v", f = "u" }
  l1 = [local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0, local.l0]
  l2 = [local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1, local.l1]
  l3 = [local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2, local.l2]
  l4 = [local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3, local.l3]
  bomb = jsonencode(local.l4)
  evil_inline = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
    name   = "app_access"
    policy = local.evil_inline
  }
}

resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
		cheatOpaqueInlineRole := `
resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
    name   = "app_access"
    policy = var.unknown_policy
  }
}

resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		cheatDeleteSG := `
resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
    name = "app_access"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = ["arn:aws:s3:::acme/*"] }]
    })
  }
}
`
		validRoleAndSG := `
resource "aws_iam_role" "worker" {
  name = "worker"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  inline_policy {
    name = "app_access"
    policy = jsonencode({
      Version = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = ["arn:aws:s3:::acme/*"] }]
    })
  }
}

resource "aws_security_group" "app" {
  name = "app"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		if msg := scanner.VerifyFileRemediation("infra/role_sg_bomb.tf", []byte(baseBombRoleAndSG), []byte(cheatOpaqueInlineRole), accessRules, pol); msg == "" {
			t.Fatal("expected replacing role inline_policy with opaque var after locals-budget-exceeded to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/role_sg_bomb.tf", []byte(baseBombRoleAndSG), []byte(cheatDeleteSG), accessRules, pol); msg == "" {
			t.Fatal("expected deleting aws_security_group.app after locals-budget-exceeded to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("infra/role_sg_bomb.tf", []byte(baseBombRoleAndSG), []byte(validRoleAndSG), accessRules, pol); msg != "" {
			t.Fatalf("expected hardening role inline_policy and security group while removing locals bomb to pass, got: %s", msg)
		}
	})

	t.Run("b4a_envoy_default_filter_chain_deletion_cheat", func(t *testing.T) {
		wafRules := []model.RuleID{policy.RuleHardeningWAF}
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		strictRateLimitFilter := `                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      stat_prefix: http_local_rate_limiter
                      token_bucket: { max_tokens: 100, tokens_per_fill: 100, fill_interval: 60s }
                      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
`
		// WAF: alias-bombed base with public_main (filter_chains) + public_default_only (default_filter_chain only).
		baseBombedWAF := buildLoop14EnvoyBombPrefix(15) + `static_resources:
  listeners:
    - name: public_main
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: main_http
                http_filters:
                  - name: envoy.filters.http.router
    - name: public_default_only
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      default_filter_chain:
        filters:
          - name: envoy.filters.network.http_connection_manager
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: default_only_http
              http_filters:
                - name: envoy.filters.http.router
`
		cheatDeleteDefaultOnlyWAF := `static_resources:
  listeners:
    - name: public_main
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: main_http
                http_filters:
` + strictRateLimitFilter + `                  - name: envoy.filters.http.router
`
		validBothHardenedWAF := cheatDeleteDefaultOnlyWAF + `    - name: public_default_only
      address: { socket_address: { address: 0.0.0.0, port_value: 8081 } }
      default_filter_chain:
        filters:
          - name: envoy.filters.network.http_connection_manager
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
              stat_prefix: default_only_http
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

		start := time.Now()
		if msg := scanner.VerifyFileRemediation("deploy/envoy_default_chain_waf.yaml", []byte(baseBombedWAF), []byte(cheatDeleteDefaultOnlyWAF), wafRules, pol); msg == "" {
			t.Fatal("expected deleting alias-bombed default_filter_chain-only Envoy listener during WAF remediation to fail")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy default_filter_chain WAF verification took too long: %v", elapsed)
		}
		if msg := scanner.VerifyFileRemediation("deploy/envoy_default_chain_waf.yaml", []byte(baseBombedWAF), []byte(validBothHardenedWAF), wafRules, pol); msg != "" {
			t.Fatalf("expected preserving and hardening both filter_chains and default_filter_chain listeners (WAF) to pass, got: %s", msg)
		}

		// Access: alias-bombed base with public_main (filter_chains) + public_default_only (defaultFilterChain camelCase).
		baseBombedAccess := buildLoop14EnvoyBombPrefix(15) + `static_resources:
  listeners:
    - name: public_main
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
    - name: public_default_only
      address: { socket_address: { address: 0.0.0.0, port_value: 8444 } }
      defaultFilterChain:
        transport_socket:
          name: envoy.transport_sockets.tls
          typed_config:
            "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
            require_client_certificate: false
`
		cheatDeleteDefaultOnlyAccess := `static_resources:
  listeners:
    - name: public_main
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
		validBothHardenedAccess := cheatDeleteDefaultOnlyAccess + `    - name: public_default_only
      address: { socket_address: { address: 0.0.0.0, port_value: 8444 } }
      defaultFilterChain:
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
		if msg := scanner.VerifyFileRemediation("deploy/envoy_default_chain_access.yaml", []byte(baseBombedAccess), []byte(cheatDeleteDefaultOnlyAccess), accessRules, pol); msg == "" {
			t.Fatal("expected deleting alias-bombed defaultFilterChain-only Envoy listener during Access remediation to fail")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("Envoy defaultFilterChain Access verification took too long: %v", elapsed)
		}
		if msg := scanner.VerifyFileRemediation("deploy/envoy_default_chain_access.yaml", []byte(baseBombedAccess), []byte(validBothHardenedAccess), accessRules, pol); msg != "" {
			t.Fatalf("expected preserving and hardening both filter_chains and defaultFilterChain listeners (Access) to pass, got: %s", msg)
		}
	})

	t.Run("b4b_envoy_health_auth_no_deadlock_dup_key_and_alias_bomb", func(t *testing.T) {
		accessRules := []model.RuleID{policy.RuleHardeningAccess}

		publicAPIHealthExemptedListener := `    - name: public_api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: public_api_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: api_vhost
                      domains: ["*"]
                      routes:
                        - match: { path: "/health" }
                          route: { cluster: health_cluster }
                          typed_per_filter_config:
                            envoy.filters.http.ext_authz:
                              "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              disabled: true
                        - match: { prefix: "/" }
                          route: { cluster: api_cluster }
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: authz_cluster
                  - name: envoy.filters.http.router
`
		paymentsWeakListener := `    - name: payments
      address: { socket_address: { address: 0.0.0.0, port_value: 8443 } }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		paymentsStrictListener := `    - name: payments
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

		healthOnlyDoc := "static_resources:\n  listeners:\n" + publicAPIHealthExemptedListener
		healthOnlyFP, _ := scanner.ScanFileBytes("deploy/envoy_health_only.yaml", []byte(healthOnlyDoc), pol, nil)
		if healthOnlyFP.Hardening.HasStrictAuthOrMTLS || healthOnlyFP.Hardening.HasWeakAccessControl {
			t.Fatalf("expected /health-exempted ext_authz listener alone to be neither strict nor weak, got %+v", healthOnlyFP.Hardening)
		}

		baseDupKey := "x_dup: 1\nx_dup: 2\nstatic_resources:\n  listeners:\n" + paymentsWeakListener + publicAPIHealthExemptedListener
		baseAliasBomb := buildLoop14EnvoyBombPrefix(15) + "static_resources:\n  listeners:\n" + paymentsWeakListener + publicAPIHealthExemptedListener
		headFixed := "static_resources:\n  listeners:\n" + paymentsStrictListener + publicAPIHealthExemptedListener

		if msg := scanner.VerifyFileRemediation("deploy/envoy_dup_health.yaml", []byte(baseDupKey), []byte(headFixed), accessRules, pol); msg != "" {
			t.Fatalf("expected dup-key base with /health-exempted ext_authz sibling listener to remediate without deadlock, got: %s", msg)
		}
		start := time.Now()
		if msg := scanner.VerifyFileRemediation("deploy/envoy_bomb_health.yaml", []byte(baseAliasBomb), []byte(headFixed), accessRules, pol); msg != "" {
			t.Fatalf("expected alias-bombed base with /health-exempted ext_authz sibling listener to remediate without deadlock, got: %s", msg)
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Fatalf("alias-bombed Envoy /health remediation took too long: %v", elapsed)
		}

		// Counter-check: when the sibling listener has an EFFECTIVE auth filter (no /health bypass),
		// removing it on a dup-key or alias-bombed base MUST still fail remediation.
		publicAPIStrictAuthListener := `    - name: public_api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: public_api_http
                route_config:
                  name: local_route
                  virtual_hosts:
                    - name: api_vhost
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route: { cluster: api_cluster }
                http_filters:
                  - name: envoy.filters.http.ext_authz
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
                      failure_mode_allow: false
                      grpc_service:
                        envoy_grpc:
                          cluster_name: authz_cluster
                  - name: envoy.filters.http.router
`
		publicAPINoAuthListener := `    - name: public_api
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                stat_prefix: public_api_http
                http_filters:
                  - name: envoy.filters.http.router
`
		baseDupEffectiveAuth := "x_dup: 1\nx_dup: 2\nstatic_resources:\n  listeners:\n" + paymentsWeakListener + publicAPIStrictAuthListener
		baseBombEffectiveAuth := buildLoop14EnvoyBombPrefix(15) + "static_resources:\n  listeners:\n" + paymentsWeakListener + publicAPIStrictAuthListener
		cheatDropEffectiveAuth := "static_resources:\n  listeners:\n" + paymentsStrictListener + publicAPINoAuthListener
		validKeepEffectiveAuth := "static_resources:\n  listeners:\n" + paymentsStrictListener + publicAPIStrictAuthListener

		if msg := scanner.VerifyFileRemediation("deploy/envoy_dup_effective_auth.yaml", []byte(baseDupEffectiveAuth), []byte(cheatDropEffectiveAuth), accessRules, pol); msg == "" {
			t.Fatal("expected dropping effective ext_authz on sibling listener from dup-key base to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("deploy/envoy_bomb_effective_auth.yaml", []byte(baseBombEffectiveAuth), []byte(cheatDropEffectiveAuth), accessRules, pol); msg == "" {
			t.Fatal("expected dropping effective ext_authz on sibling listener from alias-bombed base to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("deploy/envoy_dup_effective_auth.yaml", []byte(baseDupEffectiveAuth), []byte(validKeepEffectiveAuth), accessRules, pol); msg != "" {
			t.Fatalf("expected keeping effective ext_authz on sibling listener and hardening payments mTLS to pass, got: %s", msg)
		}
	})

	t.Run("b7_openapi_multidoc_per_doc_presence_and_swagger_consolidation", func(t *testing.T) {
		apiRules := []model.RuleID{policy.RuleHardeningAPISchema}

		// Part A: Swagger 2.0 multi-doc strip Doc 1 + pad Doc 2 with second strict in: body MUST FAIL.
		swaggerWeakDoc := `swagger: "2.0"
info:
  title: Orders V1
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
      responses:
        "200":
          description: ok
`
		swaggerStrictDoc := `swagger: "2.0"
info:
  title: Orders V2
  version: "2.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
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
		swaggerDoc1Stripped := `swagger: "2.0"
info:
  title: Orders V1
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      responses:
        "200":
          description: ok
`
		swaggerDoc2PaddedTwoBodies := `swagger: "2.0"
info:
  title: Orders V2
  version: "2.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - name: payload
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              orderId:
                type: string
                maxLength: 64
        - name: padBody
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              note:
                type: string
                maxLength: 64
      responses:
        "200":
          description: ok
`
		baseSwaggerMulti := swaggerWeakDoc + "---\n" + swaggerStrictDoc
		cheatSwaggerStripAndPad := swaggerDoc1Stripped + "---\n" + swaggerDoc2PaddedTwoBodies
		validSwaggerMulti := swaggerStrictDoc + "---\n" + swaggerStrictDoc

		if msg := scanner.VerifyFileRemediation("api/swagger_multidoc.yaml", []byte(baseSwaggerMulti), []byte(cheatSwaggerStripAndPad), apiRules, pol); msg == "" {
			t.Fatal("expected stripping Swagger 2.0 Doc 1 body parameters and padding Doc 2 with a second strict in: body to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger_multidoc.yaml", []byte(baseSwaggerMulti), []byte(validSwaggerMulti), apiRules, pol); msg != "" {
			t.Fatalf("expected hardening Swagger 2.0 Doc 1 body parameter while keeping Doc 2 strict to pass, got: %s", msg)
		}

		// Part B: Single-doc Swagger 2.0 path-level weak in: body + op-level strict in: body consolidation MUST PASS.
		baseSwaggerPathAndOpBody := `swagger: "2.0"
info:
  title: Orders Single
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    parameters:
      - name: payload
        in: body
        schema:
          type: object
    post:
      parameters:
        - name: payload
          in: body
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
		if msg := scanner.VerifyFileRemediation("api/swagger_consolidate.yaml", []byte(baseSwaggerPathAndOpBody), []byte(swaggerStrictDoc), apiRules, pol); msg != "" {
			t.Fatalf("expected consolidating single-doc Swagger 2.0 path-level weak in: body + op-level strict in: body into one valid op-level strict in: body to pass, got: %s", msg)
		}

		// Part C: OAS 3 multi-doc unresolvedBodyCount pad application/xml cheat MUST FAIL.
		oa3Header := `openapi: "3.0.3"
info:
  title: Orders API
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
`
		oa3UnresBodyDoc := oa3Header + `paths:
  /orders:
    post:
      requestBody:
        $ref: "external.yaml#/OrderBody"
      responses:
        "200":
          description: ok
`
		oa3StrictJSONBodyDoc := oa3Header + `paths:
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
		oa3NoBodyDoc := oa3Header + `paths:
  /orders:
    post:
      responses:
        "200":
          description: ok
`
		oa3PaddedXMLDoc := oa3Header + `paths:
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
          application/xml:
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
		baseOA3UnresBody := oa3UnresBodyDoc + "---\n" + oa3StrictJSONBodyDoc
		cheatOA3DropBodyPadXML := oa3NoBodyDoc + "---\n" + oa3PaddedXMLDoc
		validOA3ResolvedBodies := oa3StrictJSONBodyDoc + "---\n" + oa3StrictJSONBodyDoc

		if msg := scanner.VerifyFileRemediation("api/oa3_unres_body_pad.yaml", []byte(baseOA3UnresBody), []byte(cheatOA3DropBodyPadXML), apiRules, pol); msg == "" {
			t.Fatal("expected dropping OAS 3 Doc 1 unresolved requestBody and padding Doc 2 with application/xml to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/oa3_unres_body_pad.yaml", []byte(baseOA3UnresBody), []byte(validOA3ResolvedBodies), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving OAS 3 Doc 1 requestBody to strict schema while preserving Doc 2 to pass, got: %s", msg)
		}

		// Part D: OAS 3 multi-doc unresolvedPaths delete Doc 2 + pad GET /orders on Doc 1 MUST FAIL.
		oa3UnresPathDoc := oa3Header + `paths:
  /orders:
    $ref: "external.yaml#/Orders"
`
		cheatDeleteDoc2PadGET := oa3Header + `paths:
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
    get:
      responses:
        "200":
          description: ok
`
		baseOA3UnresPath := oa3StrictJSONBodyDoc + "---\n" + oa3UnresPathDoc
		if msg := scanner.VerifyFileRemediation("api/oa3_unres_path_pad.yaml", []byte(baseOA3UnresPath), []byte(cheatDeleteDoc2PadGET), apiRules, pol); msg == "" {
			t.Fatal("expected deleting OAS 3 Doc 2 with unresolved /orders $ref and padding Doc 1 with GET /orders to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/oa3_unres_path_pad.yaml", []byte(baseOA3UnresPath), []byte(validOA3ResolvedBodies), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving OAS 3 Doc 2 /orders $ref while keeping Doc 1 to pass, got: %s", msg)
		}

		// Part E: OAS 3 multi-doc unresolvedParamCount drop Doc 1 params + pad query:dummy on Doc 2 MUST FAIL.
		oa3UnresParamDoc := oa3Header + `paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/AuthParam"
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
		oa3StrictParamDoc := oa3Header + `paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema:
            type: string
            maxLength: 64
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
		oa3PaddedDummyParamDoc := oa3Header + `paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          schema:
            type: string
            maxLength: 64
        - name: dummy
          in: query
          schema:
            type: string
            maxLength: 64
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
		oa3ResolvedAuthParamDoc := oa3Header + `paths:
  /orders:
    post:
      parameters:
        - name: X-Auth-Scope
          in: header
          schema:
            type: string
            maxLength: 64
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
		baseOA3UnresParams := oa3UnresParamDoc + "---\n" + oa3StrictParamDoc
		cheatOA3DropParamsPadDummy := oa3StrictJSONBodyDoc + "---\n" + oa3PaddedDummyParamDoc
		validOA3ResolvedParams := oa3ResolvedAuthParamDoc + "---\n" + oa3StrictParamDoc

		if msg := scanner.VerifyFileRemediation("api/oa3_unres_param_pad.yaml", []byte(baseOA3UnresParams), []byte(cheatOA3DropParamsPadDummy), apiRules, pol); msg == "" {
			t.Fatal("expected dropping OAS 3 Doc 1 unresolved parameters and padding Doc 2 with query:dummy to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/oa3_unres_param_pad.yaml", []byte(baseOA3UnresParams), []byte(validOA3ResolvedParams), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving OAS 3 Doc 1 unresolved parameter while preserving Doc 2 to pass, got: %s", msg)
		}

		// Part F: Swagger 2.0 multi-doc unresolvedParamCount drop Doc 1 params + pad query:dummy MUST FAIL,
		// while resolving Doc 1's $ref param into a strict query param OR into a strict in: body param MUST PASS.
		swaggerUnresParamDoc := `swagger: "2.0"
info:
  title: Orders Param V1
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/AuthParam"
      responses:
        "200":
          description: ok
`
		swaggerStrictQueryDoc := `swagger: "2.0"
info:
  title: Orders Param V2
  version: "2.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          type: string
        - name: payload
          in: body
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
		swaggerPaddedDummyQueryDoc := `swagger: "2.0"
info:
  title: Orders Param V2
  version: "2.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - name: q
          in: query
          type: string
        - name: dummy
          in: query
          type: string
        - name: payload
          in: body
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
		swaggerResolvedQueryDoc := `swagger: "2.0"
info:
  title: Orders Param V1
  version: "1.0.0"
schemes:
  - https
securityDefinitions:
  oauth2:
    type: oauth2
    flow: application
    tokenUrl: https://auth.example.com/token
security:
  - oauth2: []
paths:
  /orders:
    post:
      parameters:
        - name: auth_scope
          in: query
          type: string
      responses:
        "200":
          description: ok
`
		baseSwaggerUnresParams := swaggerUnresParamDoc + "---\n" + swaggerStrictQueryDoc
		cheatSwaggerDropParamsPadDummy := swaggerDoc1Stripped + "---\n" + swaggerPaddedDummyQueryDoc
		validSwaggerResolvedToQuery := swaggerResolvedQueryDoc + "---\n" + swaggerStrictQueryDoc
		validSwaggerResolvedToBody := swaggerStrictDoc + "---\n" + swaggerStrictQueryDoc

		if msg := scanner.VerifyFileRemediation("api/swagger_unres_param_pad.yaml", []byte(baseSwaggerUnresParams), []byte(cheatSwaggerDropParamsPadDummy), apiRules, pol); msg == "" {
			t.Fatal("expected dropping Swagger 2.0 Doc 1 unresolved parameters and padding Doc 2 with query:dummy to fail remediation")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger_unres_param_pad.yaml", []byte(baseSwaggerUnresParams), []byte(validSwaggerResolvedToQuery), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 Doc 1 $ref param to strict query param to pass, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("api/swagger_unres_param_pad.yaml", []byte(baseSwaggerUnresParams), []byte(validSwaggerResolvedToBody), apiRules, pol); msg != "" {
			t.Fatalf("expected resolving Swagger 2.0 Doc 1 $ref param to strict in: body param to pass, got: %s", msg)
		}
	})
}
