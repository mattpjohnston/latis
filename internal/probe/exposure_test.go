package probe_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/verify"
)

func TestDiscoverDeclaredExposure(t *testing.T) {
	root := t.TempDir()

	// 1. Nginx: loopback/RFC1918 binds, server-level deny all private CIDRs, and public binds.
	writeDiscoverFixture(t, root, "nginx/exposure.conf", `
http {
  server {
    listen 127.0.0.1:443 ssl;
    server_name nginx-loopback.example.com;
  }
  server {
    listen [::1]:8443 ssl;
    server_name nginx-v6-loopback.example.com;
  }
  server {
    listen 10.20.30.40:443 ssl;
    server_name nginx-rfc1918.example.com;
  }
  server {
    listen 443 ssl;
    server_name nginx-acl-private.example.com;
    allow 10.0.0.0/8;
    allow 172.16.0.0/12;
    allow 192.168.0.0/16;
    allow 127.0.0.1;
    deny all;
  }
  server {
    listen 443 ssl;
    server_name nginx-acl-public-allow.example.com;
    allow 203.0.113.0/24;
    deny all;
  }
  server {
    listen 443 ssl;
    server_name nginx-public.example.com;
    location / {
      return 200;
    }
    location /metrics {
      allow 10.0.0.0/8;
      deny all;
    }
  }
}
`)

	// 2. HAProxy: RFC1918 vs public bind/server.
	writeDiscoverFixture(t, root, "haproxy/haproxy.cfg", `
frontend internal_in
  bind 10.0.1.5:443 ssl crt /etc/ssl/int.pem
  bind 203.0.113.15:8443 ssl crt /etc/ssl/pub.pem

backend app_servers
  server priv1 172.16.5.10:8443 ssl verify required
  server pub1 haproxy-pub.example.com:8443 ssl verify required
`)

	// 3. Envoy: private/RFC1918 vs public socket_address.
	writeDiscoverFixture(t, root, "envoy/envoy.yaml", `
static_resources:
  listeners:
    - name: priv_listener
      address:
        socket_address:
          address: 192.168.10.20
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
    - name: pub_listener
      address:
        socket_address:
          address: 203.0.113.25
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
  clusters:
    - name: priv_cluster
      transport_socket:
        name: envoy.transport_sockets.tls
      load_assignment:
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: db.internal
                      port_value: 9443
`)

	// 4. Traefik: YAML & TOML private entryPoints vs public routers.
	writeDiscoverFixture(t, root, "traefik/dynamic.yaml", `
entryPoints:
  mgmt:
    address: "127.0.0.1:8443"
  websecure:
    address: ":443"
http:
  routers:
    internal-api:
      entryPoints:
        - internal
      rule: "Host(`+"`traefik-priv.example.com`"+`)"
      tls: {}
    mgmt-api:
      entryPoints:
        - mgmt
      rule: "Host(`+"`traefik-mgmt.example.com`"+`)"
      tls: {}
    public-api:
      entryPoints:
        - websecure
      rule: "Host(`+"`traefik-pub.example.com`"+`)"
      tls: {}
`)
	writeDiscoverFixture(t, root, "traefik/routes.toml", `
[http.routers.priv_toml]
  entryPoints = ["internal"]
  rule = "Host(`+"`traefik-toml-priv.example.com`"+`)"

[http.routers.pub_toml]
  entryPoints = ["websecure"]
  rule = "Host(`+"`traefik-toml-pub.example.com`"+`)"
`)

	// 5. Kubernetes Ingress: internal annotations / ingressClassName vs internet-facing / public.
	writeDiscoverFixture(t, root, "k8s/ingress.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  rules:
    - host: k8s-alb-priv.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: aws-lb-internal
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-internal: "true"
spec:
  rules:
    - host: k8s-aws-priv.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gke-internal
  annotations:
    networking.gke.io/load-balancer-type: Internal
spec:
  rules:
    - host: k8s-gke-priv.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: class-internal
spec:
  ingressClassName: nginx-internal
  rules:
    - host: k8s-class-priv.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-public
  annotations:
    alb.ingress.kubernetes.io/scheme: internet-facing
spec:
  rules:
    - host: k8s-alb-pub.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: default-public
spec:
  rules:
    - host: k8s-default-pub.example.com
`)

	// 6. Terraform: internal = true vs internal = false (same file + cross-file module) + CloudFront/APIGW.
	writeDiscoverFixture(t, root, "infra/alb.tf", `
resource "aws_lb" "priv_alb" {
  name     = "priv-alb"
  internal = true
  dns_name = "tf-direct-priv.example.com"
}

resource "aws_lb" "pub_alb" {
  name     = "pub-alb"
  internal = false
}

resource "aws_route53_record" "pub_rec" {
  name = "tf-pub.example.com."
  type = "A"
  alias {
    name = aws_lb.pub_alb.dns_name
  }
}

resource "aws_cloudfront_distribution" "cdn" {
  aliases = ["tf-cdn.example.com"]
}

resource "aws_api_gateway_domain_name" "pub_api" {
  domain_name = "tf-apigw-pub.example.com"
}

resource "aws_api_gateway_domain_name" "priv_api" {
  domain_name = "tf-apigw-priv.example.com"
  endpoint_configuration {
    types = ["PRIVATE"]
  }
}
`)
	writeDiscoverFixture(t, root, "infra/dns.tf", `
resource "aws_route53_record" "priv_rec" {
  name = "tf-priv.example.com."
  type = "A"
  alias {
    name = aws_lb.priv_alb.dns_name
  }
}
`)

	// 7. CloudFormation: Scheme: internal vs Scheme: internet-facing + CloudFront/APIGW.
	writeDiscoverFixture(t, root, "cfn/stack.yaml", `
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  PrivateALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internal
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  PrivateDNS:
    Type: AWS::Route53::RecordSet
    Properties:
      Name: cfn-priv.example.com.
      Type: A
      AliasTarget:
        DNSName: !GetAtt PrivateALB.DNSName
  PublicDNS:
    Type: AWS::Route53::RecordSet
    Properties:
      Name: cfn-pub.example.com.
      Type: A
      AliasTarget:
        DNSName:
          Fn::GetAtt: [PublicALB, DNSName]
  EdgeCDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Aliases:
          - cfn-cdn.example.com
  EdgeAPI:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: cfn-apigw.example.com
`)

	// 8. SSH & JWKS: RFC1918 / .internal / .local / .corp vs public.
	writeDiscoverFixture(t, root, ".ssh/config", `
Host priv-ip
  HostName 10.1.2.3
Host priv-internal
  HostName jump.internal
Host priv-local
  HostName dev.local
Host priv-corp
  HostName admin.corp
Host pub-bastion
  HostName bastion.example.com
`)
	writeDiscoverFixture(t, root, "mesh/req-auth.yaml", `
apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: jwt-auth
spec:
  jwtRules:
    - jwksUri: https://idp.corp/jwks.json
    - jwksUri: https://idp.example.com/jwks.json
`)

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	gotExp := make(map[string]model.ExposureClass, len(got))
	for _, dt := range got {
		if !dt.DeclaredExposure.IsValid() {
			t.Fatalf("discovered target %s has invalid DeclaredExposure %q", dt.Target.String(), dt.DeclaredExposure)
		}
		gotExp[dt.Target.String()] = dt.DeclaredExposure
	}

	wantExp := map[string]model.ExposureClass{
		// Nginx
		"tls://nginx-loopback.example.com:443":         model.ExposurePrivate,
		"tls://nginx-v6-loopback.example.com:8443":     model.ExposurePrivate,
		"tls://nginx-rfc1918.example.com:443":          model.ExposurePrivate,
		"tls://nginx-acl-private.example.com:443":      model.ExposurePrivate,
		"tls://nginx-acl-public-allow.example.com:443": model.ExposurePublic,
		"tls://nginx-public.example.com:443":           model.ExposurePublic,
		// HAProxy
		"tls://10.0.1.5:443":                 model.ExposurePrivate,
		"tls://203.0.113.15:8443":            model.ExposurePublic,
		"tls://172.16.5.10:8443":             model.ExposurePrivate,
		"tls://haproxy-pub.example.com:8443": model.ExposurePublic,
		// Envoy
		"tls://192.168.10.20:8443": model.ExposurePrivate,
		"tls://203.0.113.25:8443":  model.ExposurePublic,
		"tls://db.internal:9443":   model.ExposurePrivate,
		// Traefik
		"tls://traefik-priv.example.com:443":      model.ExposurePrivate,
		"tls://traefik-mgmt.example.com:443":      model.ExposurePrivate,
		"tls://traefik-pub.example.com:443":       model.ExposurePublic,
		"tls://traefik-toml-priv.example.com:443": model.ExposurePrivate,
		"tls://traefik-toml-pub.example.com:443":  model.ExposurePublic,
		// K8s Ingress
		"tls://k8s-alb-priv.example.com:443":    model.ExposurePrivate,
		"tls://k8s-aws-priv.example.com:443":    model.ExposurePrivate,
		"tls://k8s-gke-priv.example.com:443":    model.ExposurePrivate,
		"tls://k8s-class-priv.example.com:443":  model.ExposurePrivate,
		"tls://k8s-alb-pub.example.com:443":     model.ExposurePublic,
		"tls://k8s-default-pub.example.com:443": model.ExposurePublic,
		// Terraform
		"tls://tf-direct-priv.example.com:443": model.ExposurePrivate,
		"tls://tf-priv.example.com:443":        model.ExposurePrivate,
		"tls://tf-pub.example.com:443":         model.ExposurePublic,
		"tls://tf-cdn.example.com:443":         model.ExposurePublic,
		"tls://tf-apigw-pub.example.com:443":   model.ExposurePublic,
		"tls://tf-apigw-priv.example.com:443":  model.ExposurePrivate,
		// CloudFormation
		"tls://cfn-priv.example.com:443":  model.ExposurePrivate,
		"tls://cfn-pub.example.com:443":   model.ExposurePublic,
		"tls://cfn-cdn.example.com:443":   model.ExposurePublic,
		"tls://cfn-apigw.example.com:443": model.ExposurePublic,
		// SSH
		"ssh://10.1.2.3:22":            model.ExposurePrivate,
		"ssh://jump.internal:22":       model.ExposurePrivate,
		"ssh://dev.local:22":           model.ExposurePrivate,
		"ssh://admin.corp:22":          model.ExposurePrivate,
		"ssh://bastion.example.com:22": model.ExposurePublic,
		// JWKS
		"jwks://idp.corp:443/jwks.json":        model.ExposurePrivate,
		"jwks://idp.example.com:443/jwks.json": model.ExposurePublic,
	}

	for target, want := range wantExp {
		gotVal, exists := gotExp[target]
		if !exists {
			t.Errorf("expected discovered target %s (exposure %s), not found in %v", target, want, gotExp)
			continue
		}
		if gotVal != want {
			t.Errorf("target %s: DeclaredExposure = %q, want %q", target, gotVal, want)
		}
	}
}

func TestDiscoverDeduplicationPreservesStricterExposure(t *testing.T) {
	root := t.TempDir()

	// Public declaration sorts alphabetically BEFORE private declaration.
	writeDiscoverFixture(t, root, "a-public.conf", `
server {
  listen 443 ssl;
  server_name shared.example.com;
}
`)
	writeDiscoverFixture(t, root, "z-private.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shared-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  rules:
    - host: shared.example.com
`)

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 deduplicated target, got %d: %+v", len(got), got)
	}
	if got[0].Target.String() != "tls://shared.example.com:443" {
		t.Fatalf("unexpected target: %+v", got[0])
	}
	if got[0].DeclaredExposure != model.ExposurePrivate {
		t.Fatalf("expected ExposurePrivate to win deduplication over ExposurePublic, got %q (%+v)", got[0].DeclaredExposure, got[0])
	}
	if got[0].SourceFile != "z-private.yaml" {
		t.Fatalf("expected stricter private declaration SourceFile z-private.yaml to be preserved, got %q", got[0].SourceFile)
	}
}

func TestDiffExposurePure(t *testing.T) {
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	pqcPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	pqcPol.Pack = model.PackPQC

	t.Run("private_reachable_emits_LATIS_HARD_004", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "PRIV.Example.COM"},
				SourceFile:       "infra/alb.tf",
				SourceKind:       "terraform",
				Line:             14,
				DeclaredExposure: model.ExposurePrivate,
			},
		}
		results := []probe.Result{
			{
				Target:    probe.Target{Kind: probe.TargetTLS, Addr: "priv.example.com:443"},
				Reachable: true,
				TLS: &verify.TLSProbeResult{
					Target:     "priv.example.com:443",
					TLSVersion: "TLS 1.3",
				},
			},
		}

		findings := probe.DiffExposure(discovered, results, hardPol)
		if len(findings) != 1 {
			t.Fatalf("expected 1 finding, got %d: %+v", len(findings), findings)
		}
		f := findings[0]
		if invErr := f.ValidateInvariants(); invErr != nil {
			t.Fatalf("finding violated invariants: %v (%+v)", invErr, f)
		}
		if f.RuleID != policy.RuleHardeningExposureDrift {
			t.Fatalf("RuleID = %s, want %s", f.RuleID, policy.RuleHardeningExposureDrift)
		}
		if f.Severity != model.SeverityError {
			t.Fatalf("Severity = %s, want %s", f.Severity, model.SeverityError)
		}
		if f.Posture != model.PostureQuantumVulnerable {
			t.Fatalf("Posture = %s, want %s", f.Posture, model.PostureQuantumVulnerable)
		}
		if f.File != "infra/alb.tf" || f.Line != 14 {
			t.Fatalf("File:Line = %s:%d, want infra/alb.tf:14", f.File, f.Line)
		}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, "tls://priv.example.com:443", "shadow-public-exposure")
		if f.Fingerprint != wantFP {
			t.Fatalf("Fingerprint = %s, want %s", f.Fingerprint, wantFP)
		}
		if !strings.Contains(f.Message, "infra/alb.tf") {
			t.Fatalf("expected message to cite infra/alb.tf, got %q", f.Message)
		}
	})

	t.Run("private_unreachable_emits_zero", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "priv.example.com:443"},
				SourceFile:       "infra/alb.tf",
				SourceKind:       "terraform",
				Line:             14,
				DeclaredExposure: model.ExposurePrivate,
			},
		}
		results := []probe.Result{
			{
				Target:    probe.Target{Kind: probe.TargetTLS, Addr: "priv.example.com:443"},
				Reachable: false,
				TLS: &verify.TLSProbeResult{
					Target: "priv.example.com:443",
					Error:  "dial tcp: i/o timeout",
				},
			},
		}
		if got := probe.DiffExposure(discovered, results, hardPol); len(got) != 0 {
			t.Fatalf("expected 0 findings for unreachable private endpoint, got %+v", got)
		}
	})

	t.Run("public_reachable_emits_zero", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "pub.example.com:443"},
				SourceFile:       "k8s/ingress.yaml",
				SourceKind:       "k8s-ingress",
				Line:             8,
				DeclaredExposure: model.ExposurePublic,
			},
		}
		results := []probe.Result{
			{
				Target:    probe.Target{Kind: probe.TargetTLS, Addr: "pub.example.com:443"},
				Reachable: true,
				TLS: &verify.TLSProbeResult{
					Target:     "pub.example.com:443",
					TLSVersion: "TLS 1.3",
				},
			},
		}
		if got := probe.DiffExposure(discovered, results, hardPol); len(got) != 0 {
			t.Fatalf("expected 0 drift findings for reachable public endpoint, got %+v", got)
		}
	})

	t.Run("pack_pqc_suppresses_hardening_drift", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "priv.example.com:443"},
				SourceFile:       "infra/alb.tf",
				SourceKind:       "terraform",
				Line:             14,
				DeclaredExposure: model.ExposurePrivate,
			},
		}
		results := []probe.Result{
			{
				Target:    probe.Target{Kind: probe.TargetTLS, Addr: "priv.example.com:443"},
				Reachable: true,
				TLS: &verify.TLSProbeResult{
					Target:     "priv.example.com:443",
					TLSVersion: "TLS 1.3",
				},
			},
		}
		if got := probe.DiffExposure(discovered, results, pqcPol); len(got) != 0 {
			t.Fatalf("expected 0 LATIS-HARD-004 findings under PackPQC, got %+v", got)
		}
	})

	t.Run("duplicate_discovered_prefers_private_over_public_and_unknown", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "dup.example.com:443"},
				SourceFile:       "a-unknown.conf",
				SourceKind:       "nginx",
				Line:             3,
				DeclaredExposure: model.ExposureUnknown,
			},
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "dup.example.com:443"},
				SourceFile:       "b-public.conf",
				SourceKind:       "nginx",
				Line:             5,
				DeclaredExposure: model.ExposurePublic,
			},
			{
				Target:           probe.Target{Kind: probe.TargetTLS, Addr: "dup.example.com:443"},
				SourceFile:       "z-private.tf",
				SourceKind:       "terraform",
				Line:             19,
				DeclaredExposure: model.ExposurePrivate,
			},
		}
		results := []probe.Result{
			{
				Target:    probe.Target{Kind: probe.TargetTLS, Addr: "dup.example.com:443"},
				Reachable: true,
				TLS:       &verify.TLSProbeResult{Target: "dup.example.com:443", TLSVersion: "TLS 1.3"},
			},
		}
		got := probe.DiffExposure(discovered, results, hardPol)
		if len(got) != 1 || got[0].File != "z-private.tf" || got[0].Line != 19 {
			t.Fatalf("expected ExposurePrivate from z-private.tf:19 to win, got %+v", got)
		}
	})

	t.Run("cleartext_tls_and_jwks_exposure_emit_LATIS_HARD_004", func(t *testing.T) {
		results := []probe.Result{
			{
				Target:    probe.Target{Kind: probe.TargetTLS, Addr: "plain-tls.example.com:443"},
				Reachable: true,
				TLS: &verify.TLSProbeResult{
					Target:     "plain-tls.example.com:443",
					TLSVersion: "",
				},
			},
			{
				Target:    probe.Target{Kind: probe.TargetJWKS, Addr: "idp.example.com:80/.well-known/jwks.json"},
				Reachable: true,
				JWKS: &probe.JWKSProbeResult{
					Target: "jwks://idp.example.com:80/.well-known/jwks.json",
					URL:    "http://idp.example.com:80/.well-known/jwks.json",
				},
			},
		}
		got := probe.DiffExposure(nil, results, hardPol)
		if len(got) != 2 {
			t.Fatalf("expected 2 cleartext findings, got %d: %+v", len(got), got)
		}
		for _, f := range got {
			if invErr := f.ValidateInvariants(); invErr != nil {
				t.Fatalf("cleartext finding violated invariants: %v (%+v)", invErr, f)
			}
			if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError {
				t.Fatalf("unexpected cleartext finding: %+v", f)
			}
		}
		// Verify deterministic sort order by (File, Line, Fingerprint).
		if got[0].File > got[1].File {
			t.Fatalf("findings not deterministically sorted by File: %s > %s", got[0].File, got[1].File)
		}
	})
}

func TestLiveLoopbackExposureDriftPacks(t *testing.T) {
	ctx := t.Context()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	target := probe.Target{
		Kind: probe.TargetTLS,
		Addr: srv.Listener.Addr().String(),
	}
	discovered := []probe.DiscoveredTarget{
		{
			Target:           target,
			SourceFile:       "infra/alb.tf",
			SourceKind:       "terraform",
			Line:             27,
			DeclaredExposure: model.ExposurePrivate,
		},
	}

	t.Run("pack_hardening_only_emits_LATIS_HARD_004_and_zero_pqc", func(t *testing.T) {
		pol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		pol.Pack = model.PackHardening

		rep, err := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "loopback-hardening",
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
			Concurrency:        1,
			Discovered:         discovered,
		}, pol)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if rep.Scan.Pack != model.PackHardening {
			t.Fatalf("Scan.Pack = %q, want %q", rep.Scan.Pack, model.PackHardening)
		}
		if rep.Reachable != 1 || rep.Unreachable != 0 {
			t.Fatalf("expected 1 reachable target, got reachable=%d unreachable=%d", rep.Reachable, rep.Unreachable)
		}
		if len(rep.Scan.ActiveFindings) != 1 {
			t.Fatalf("expected exactly 1 finding (LATIS-HARD-004) under PackHardening, got %d: %+v", len(rep.Scan.ActiveFindings), rep.Scan.ActiveFindings)
		}
		f := rep.Scan.ActiveFindings[0]
		if f.RuleID != policy.RuleHardeningExposureDrift {
			t.Fatalf("RuleID = %s, want %s", f.RuleID, policy.RuleHardeningExposureDrift)
		}
		if f.File != "infra/alb.tf" || !strings.Contains(f.Message, "infra/alb.tf") {
			t.Fatalf("expected LATIS-HARD-004 finding to reference infra/alb.tf, got file=%q msg=%q", f.File, f.Message)
		}
		if f.Severity != model.SeverityError {
			t.Fatalf("Severity = %s, want %s", f.Severity, model.SeverityError)
		}
	})

	t.Run("pack_all_emits_both_pqc_and_LATIS_HARD_004", func(t *testing.T) {
		pol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		pol.Pack = model.PackAll

		rep, err := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "loopback-all",
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
			Concurrency:        1,
			Discovered:         discovered,
		}, pol)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if rep.Scan.Pack != model.PackAll {
			t.Fatalf("Scan.Pack = %q, want %q", rep.Scan.Pack, model.PackAll)
		}

		hasDrift := false
		hasPQC := false
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleHardeningExposureDrift {
				hasDrift = true
				if f.File != "infra/alb.tf" {
					t.Fatalf("expected drift finding File=infra/alb.tf, got %q", f.File)
				}
			} else {
				hasPQC = true
			}
		}
		if !hasDrift {
			t.Fatalf("expected LATIS-HARD-004 finding under PackAll, got %+v", rep.Scan.ActiveFindings)
		}
		if !hasPQC {
			t.Fatalf("expected at least one PQC finding from httptest TLS server under PackAll, got %+v", rep.Scan.ActiveFindings)
		}
	})

	t.Run("pack_pqc_emits_zero_hardening_findings", func(t *testing.T) {
		pol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		pol.Pack = model.PackPQC

		rep, err := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "loopback-pqc",
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
			Concurrency:        1,
			Discovered:         discovered,
		}, pol)
		if err != nil {
			t.Fatalf("probe.Run: %v", err)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		for _, f := range rep.Scan.ActiveFindings {
			if f.RuleID == policy.RuleHardeningExposureDrift {
				t.Fatalf("unexpected LATIS-HARD-004 finding under PackPQC: %+v", f)
			}
		}
	})
}
