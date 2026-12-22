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
	t.Parallel()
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
	gotLayer := make(map[string]string, len(got))
	for _, dt := range got {
		if !dt.DeclaredExposure.IsValid() {
			t.Fatalf("discovered target %s has invalid DeclaredExposure %q", dt.Target.String(), dt.DeclaredExposure)
		}
		gotExp[dt.Target.String()] = dt.DeclaredExposure
		gotLayer[dt.Target.String()] = dt.ExposureLayer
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

	wantLayer := map[string]string{
		"tls://nginx-loopback.example.com:443":         probe.ExposureLayerTransport,
		"tls://nginx-v6-loopback.example.com:8443":     probe.ExposureLayerTransport,
		"tls://nginx-rfc1918.example.com:443":          probe.ExposureLayerTransport,
		"tls://nginx-acl-private.example.com:443":      probe.ExposureLayerHTTPACL,
		"tls://nginx-acl-public-allow.example.com:443": probe.ExposureLayerTransport,
		"tls://nginx-public.example.com:443":           probe.ExposureLayerTransport,
	}
	for target, want := range wantLayer {
		if gotLayer[target] != want {
			t.Errorf("target %s: ExposureLayer = %q, want %q", target, gotLayer[target], want)
		}
	}
}

func TestDiscoverDeduplicationPreservesStricterExposure(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestLiveLoopbackCleartextDetection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	t.Run("plain_http_server_emits_cleartext_LATIS_HARD_004", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		target := probe.Target{Kind: probe.TargetTLS, Addr: srv.Listener.Addr().String()}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:        "loopback-cleartext",
			Timeout:     3 * time.Second,
			Concurrency: 1,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if invErr := rep.Scan.ValidateInvariants(); invErr != nil {
			t.Fatalf("ScanResult violated invariants: %v", invErr)
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || !rep.TLSProbes[0].CleartextObserved {
			t.Fatalf("expected TCPConnected=true and CleartextObserved=true on plain HTTP server, got %+v", rep.TLSProbes)
		}
		if len(rep.Scan.ActiveFindings) != 1 {
			t.Fatalf("expected 1 cleartext LATIS-HARD-004 finding, got %d: %+v", len(rep.Scan.ActiveFindings), rep.Scan.ActiveFindings)
		}
		f := rep.Scan.ActiveFindings[0]
		if f.RuleID != policy.RuleHardeningExposureDrift || f.Severity != model.SeverityError {
			t.Fatalf("unexpected finding: %+v", f)
		}
		if f.AuditStatus != model.AuditConfirmed || f.EvidenceSource != model.EvidenceWire {
			t.Fatalf("expected confirmed wire finding, got status=%q source=%q", f.AuditStatus, f.EvidenceSource)
		}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, target.CanonicalKey(), "cleartext-exposure")
		if f.Fingerprint != wantFP {
			t.Fatalf("Fingerprint = %s, want %s", f.Fingerprint, wantFP)
		}
	})

	t.Run("plain_http_still_emits_cleartext_under_internal_vantage", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		target := probe.Target{Kind: probe.TargetTLS, Addr: srv.Listener.Addr().String()}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:        "loopback-cleartext-internal",
			Timeout:     3 * time.Second,
			Concurrency: 1,
			Vantage:     probe.VantageInternal,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.Scan.ActiveFindings) != 1 {
			t.Fatalf("expected cleartext finding even under internal vantage, got %+v", rep.Scan.ActiveFindings)
		}
		wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, target.CanonicalKey(), "cleartext-exposure")
		if rep.Scan.ActiveFindings[0].Fingerprint != wantFP {
			t.Fatalf("expected cleartext-exposure fingerprint %s, got %+v", wantFP, rep.Scan.ActiveFindings[0])
		}
	})

	t.Run("self_signed_tls_cert_verify_failure_does_not_emit_cleartext", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		target := probe.Target{Kind: probe.TargetTLS, Addr: srv.Listener.Addr().String()}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "loopback-self-signed",
			InsecureSkipVerify: false,
			Timeout:            3 * time.Second,
			Concurrency:        1,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.TLSProbes) != 1 || !rep.TLSProbes[0].TCPConnected || rep.TLSProbes[0].CleartextObserved {
			t.Fatalf("expected TCPConnected=true and CleartextObserved=false on cert verify failure, got %+v", rep.TLSProbes)
		}
		if len(rep.Scan.ActiveFindings) != 0 {
			t.Fatalf("expected 0 cleartext findings for self-signed TLS cert error, got %+v", rep.Scan.ActiveFindings)
		}
	})
}

func TestVantageAndExposureLayerDrift(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	target := probe.Target{Kind: probe.TargetTLS, Addr: srv.Listener.Addr().String()}

	t.Run("internal_vantage_suppresses_shadow_public_exposure", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           target,
				SourceFile:       "infra/alb.tf",
				SourceKind:       "terraform",
				Line:             12,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "vantage-internal",
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
			Concurrency:        1,
			Vantage:            probe.VantageInternal,
			Discovered:         discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.Scan.ActiveFindings) != 0 {
			t.Fatalf("expected 0 shadow-public-exposure findings under internal vantage, got %+v", rep.Scan.ActiveFindings)
		}
	})

	t.Run("external_vantage_emits_shadow_public_exposure_for_transport_private", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           target,
				SourceFile:       "infra/alb.tf",
				SourceKind:       "terraform",
				Line:             12,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerTransport,
			},
		}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "vantage-external",
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
			Concurrency:        1,
			Vantage:            probe.VantageExternal,
			Discovered:         discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.Scan.ActiveFindings) != 1 || rep.Scan.ActiveFindings[0].RuleID != policy.RuleHardeningExposureDrift {
			t.Fatalf("expected 1 shadow-public-exposure finding under external vantage, got %+v", rep.Scan.ActiveFindings)
		}
	})

	t.Run("invalid_vantage_fails_closed", func(t *testing.T) {
		if _, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Vantage: probe.Vantage("bogus"),
		}, hardPol); runErr == nil {
			t.Fatal("expected probe.Run to reject invalid vantage")
		}
		if probe.Vantage("bogus").IsValid() {
			t.Fatal("expected invalid Vantage.IsValid() == false")
		}
		if !probe.VantageExternal.IsValid() || !probe.VantageInternal.IsValid() {
			t.Fatal("expected external and internal vantages to be valid")
		}
		if probe.Vantage("").Effective() != probe.VantageExternal {
			t.Fatalf("expected empty vantage to default to external, got %q", probe.Vantage("").Effective())
		}
	})

	t.Run("http_acl_layer_does_not_emit_confirmed_shadow_public_from_tls_handshake", func(t *testing.T) {
		discovered := []probe.DiscoveredTarget{
			{
				Target:           target,
				SourceFile:       "nginx/admin.conf",
				SourceKind:       "nginx",
				Line:             5,
				DeclaredExposure: model.ExposurePrivate,
				ExposureLayer:    probe.ExposureLayerHTTPACL,
			},
		}
		rep, runErr := probe.Run(ctx, []probe.Target{target}, probe.Options{
			Name:               "http-acl-no-fp",
			InsecureSkipVerify: true,
			Timeout:            3 * time.Second,
			Concurrency:        1,
			Vantage:            probe.VantageExternal,
			Discovered:         discovered,
		}, hardPol)
		if runErr != nil {
			t.Fatalf("probe.Run: %v", runErr)
		}
		if len(rep.Scan.ActiveFindings) != 0 {
			t.Fatalf("expected 0 confirmed shadow-public-exposure findings for HTTP-ACL-only Nginx socket, got %+v", rep.Scan.ActiveFindings)
		}
	})

	t.Run("nginx_private_bind_with_acl_is_transport_layer_and_dedup_prefers_transport", func(t *testing.T) {
		root := t.TempDir()
		writeDiscoverFixture(t, root, "a-nginx.conf", `
server {
  listen 443 ssl;
  server_name dual.example.com;
  allow 10.0.0.0/8;
  deny all;
}
server {
  listen 127.0.0.1:443 ssl;
  server_name priv-bind-acl.example.com;
  allow 10.0.0.0/8;
  deny all;
}
`)
		writeDiscoverFixture(t, root, "z-ingress.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: dual-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  rules:
    - host: dual.example.com
`)
		got, discErr := probe.Discover(root)
		if discErr != nil {
			t.Fatalf("Discover: %v", discErr)
		}
		byTarget := make(map[string]probe.DiscoveredTarget, len(got))
		for _, dt := range got {
			byTarget[dt.Target.String()] = dt
		}
		dual, ok := byTarget["tls://dual.example.com:443"]
		if !ok {
			t.Fatalf("missing dual.example.com in %+v", got)
		}
		if dual.DeclaredExposure != model.ExposurePrivate || dual.ExposureLayer != probe.ExposureLayerTransport || dual.SourceFile != "z-ingress.yaml" {
			t.Fatalf("expected transport-layer private from z-ingress.yaml to win over http-acl, got %+v", dual)
		}
		privBind, ok := byTarget["tls://priv-bind-acl.example.com:443"]
		if !ok {
			t.Fatalf("missing priv-bind-acl.example.com in %+v", got)
		}
		if privBind.DeclaredExposure != model.ExposurePrivate || privBind.ExposureLayer != probe.ExposureLayerTransport {
			t.Fatalf("expected private bind + ACL to have ExposureLayer=transport, got %+v", privBind)
		}
	})
}

func TestDiscoverNginxCleartextHTTPListeners(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeDiscoverFixture(t, root, "nginx/http.conf", `
http {
  server {
    listen 80;
    server_name plain80.example.com;
  }
  server {
    listen 8080;
    server_name plain8080.example.com;
    location / {
      proxy_pass http://app:3000;
    }
  }
  server {
    listen 10.0.0.5:8080;
    server_name priv-http.example.com;
  }
  server {
    listen 80;
    server_name redir301.example.com;
    return 301 https://$host$request_uri;
  }
  server {
    listen 80;
    server_name redir308.example.com;
    return 308 https://redir308.example.com$request_uri;
  }
  server {
    listen 80;
    server_name acme-redir.example.com;
    location /.well-known/acme-challenge/ {
      root /var/www/certbot;
    }
    location / {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name partial-redir.example.com;
    location / {
      return 301 https://$host$request_uri;
    }
    location /api {
      proxy_pass http://app:3000;
    }
  }
  server {
    listen 80;
    listen 443 ssl;
    server_name dual-plain.example.com;
    location / {
      proxy_pass http://app:3000;
    }
  }
  server {
    listen 80;
    listen 443 ssl;
    server_name dual-redir.example.com;
    if ($scheme != "https") {
      return 301 https://$host$request_uri;
    }
  }
}
`)

	// Default Discover (PQC pack) keeps ignoring HTTP-only Nginx ports.
	pqcTargets, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover (default): %v", err)
	}
	gotPQC := make(map[string]bool, len(pqcTargets))
	for _, dt := range pqcTargets {
		gotPQC[dt.Target.String()] = true
	}
	if len(gotPQC) != 2 || !gotPQC["tls://dual-plain.example.com:443"] || !gotPQC["tls://dual-redir.example.com:443"] {
		t.Fatalf("default Discover should only include SSL ports, got %v", gotPQC)
	}

	// Hardening Discover includes explicit non-redirecting cleartext HTTP listeners.
	hardTargets, err := (probe.DiscoverOptions{Pack: model.PackHardening}).Discover(root)
	if err != nil {
		t.Fatalf("DiscoverOptions(hardening).Discover: %v", err)
	}
	gotHard := make(map[string]probe.DiscoveredTarget, len(hardTargets))
	for _, dt := range hardTargets {
		gotHard[dt.Target.String()] = dt
	}

	wantPresent := map[string]model.ExposureClass{
		"tls://plain80.example.com:80":       model.ExposurePublic,
		"tls://plain8080.example.com:8080":   model.ExposurePublic,
		"tls://priv-http.example.com:8080":   model.ExposurePrivate,
		"tls://partial-redir.example.com:80": model.ExposurePublic,
		"tls://dual-plain.example.com:443":   model.ExposurePublic,
		"tls://dual-plain.example.com:80":    model.ExposurePublic,
		"tls://dual-redir.example.com:443":   model.ExposurePublic,
	}
	if len(gotHard) != len(wantPresent) {
		t.Fatalf("hardening discovery target count = %d, want %d; got=%v", len(gotHard), len(wantPresent), gotHard)
	}
	for target, wantExp := range wantPresent {
		dt, ok := gotHard[target]
		if !ok {
			t.Errorf("expected hardening discovery to include %s", target)
			continue
		}
		if dt.DeclaredExposure != wantExp {
			t.Errorf("target %s: DeclaredExposure = %q, want %q", target, dt.DeclaredExposure, wantExp)
		}
	}
	for _, mustExclude := range []string{
		"tls://redir301.example.com:80",
		"tls://redir308.example.com:80",
		"tls://acme-redir.example.com:80",
		"tls://dual-redir.example.com:80",
	} {
		if _, exists := gotHard[mustExclude]; exists {
			t.Errorf("redirecting HTTP listener %s should not be discovered as cleartext", mustExclude)
		}
	}

	if _, badErr := (probe.DiscoverOptions{Pack: model.PackID("invalid")}).Discover(root); badErr == nil {
		t.Fatal("expected DiscoverOptions.Discover to reject invalid pack")
	}
}

func TestDiscoverK8sIngressAnnotationPrecedence(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeDiscoverFixture(t, root, "k8s/precedence.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-public-wins-over-class
  annotations:
    alb.ingress.kubernetes.io/scheme: internet-facing
spec:
  ingressClassName: alb-internal
  rules:
    - host: alb-pub-override.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-public-wins-over-legacy-class-annotation
  annotations:
    kubernetes.io/ingress.class: alb-internal
    alb.ingress.kubernetes.io/scheme: internet-facing
spec:
  rules:
    - host: alb-legacy-override.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: aws-lb-false-wins-over-class
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-internal: "false"
spec:
  ingressClassName: internal-nginx
  rules:
    - host: aws-false-override.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gke-external-wins-over-class
  annotations:
    networking.gke.io/load-balancer-type: External
spec:
  ingressClassName: gke-internal
  rules:
    - host: gke-ext-override.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-internal-wins-over-public-class
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: alb-public
  rules:
    - host: alb-priv-override.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: class-fallback-still-private
spec:
  ingressClassName: nginx-internal
  rules:
    - host: class-fallback.example.com
`)

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	gotExp := make(map[string]model.ExposureClass, len(got))
	for _, dt := range got {
		gotExp[dt.Target.String()] = dt.DeclaredExposure
	}

	want := map[string]model.ExposureClass{
		"tls://alb-pub-override.example.com:443":    model.ExposurePublic,
		"tls://alb-legacy-override.example.com:443": model.ExposurePublic,
		"tls://aws-false-override.example.com:443":  model.ExposurePublic,
		"tls://gke-ext-override.example.com:443":    model.ExposurePublic,
		"tls://alb-priv-override.example.com:443":   model.ExposurePrivate,
		"tls://class-fallback.example.com:443":      model.ExposurePrivate,
	}
	for target, wantExp := range want {
		if gotExp[target] != wantExp {
			t.Errorf("target %s: DeclaredExposure = %q, want %q", target, gotExp[target], wantExp)
		}
	}
}

func TestTargetCanonicalKeyAndNoJWKSCollision(t *testing.T) {
	t.Parallel()
	httpJWKS := probe.Target{Kind: probe.TargetJWKS, Addr: "http://auth.example.com:8443/.well-known/jwks.json"}
	httpsJWKS := probe.Target{Kind: probe.TargetJWKS, Addr: "https://auth.example.com:8443/.well-known/jwks.json"}
	bareJWKS := probe.Target{Kind: probe.TargetJWKS, Addr: "AUTH.Example.COM.:8443/.well-known/jwks.json"}

	if httpJWKS.CanonicalKey() == httpsJWKS.CanonicalKey() {
		t.Fatalf("HTTP and HTTPS JWKS targets on port 8443 collided: both produced %q", httpJWKS.CanonicalKey())
	}
	if httpJWKS.CanonicalKey() != "jwks://http/auth.example.com:8443/.well-known/jwks.json" {
		t.Fatalf("unexpected HTTP JWKS canonical key: %q", httpJWKS.CanonicalKey())
	}
	if httpsJWKS.CanonicalKey() != "jwks://https/auth.example.com:8443/.well-known/jwks.json" {
		t.Fatalf("unexpected HTTPS JWKS canonical key: %q", httpsJWKS.CanonicalKey())
	}
	if bareJWKS.CanonicalKey() != httpsJWKS.CanonicalKey() {
		t.Fatalf("bare JWKS key %q should equal explicit HTTPS key %q", bareJWKS.CanonicalKey(), httpsJWKS.CanonicalKey())
	}

	httpOIDC := probe.Target{Kind: probe.TargetOIDC, Addr: "http://auth.example.com:8443/.well-known/openid-configuration"}
	httpsOIDC := probe.Target{Kind: probe.TargetOIDC, Addr: "https://auth.example.com:8443/.well-known/openid-configuration"}
	if httpOIDC.CanonicalKey() == httpsOIDC.CanonicalKey() {
		t.Fatalf("HTTP and HTTPS OIDC targets on port 8443 collided: %q", httpOIDC.CanonicalKey())
	}

	tlsA := probe.Target{Kind: probe.TargetTLS, Addr: "API.Example.COM.:0443/ignored"}
	tlsB := probe.Target{Kind: probe.TargetTLS, Addr: "api.example.com"}
	if tlsA.CanonicalKey() != "tls://api.example.com:443" || tlsA.CanonicalKey() != tlsB.CanonicalKey() {
		t.Fatalf("TLS canonical keys mismatch: %q vs %q", tlsA.CanonicalKey(), tlsB.CanonicalKey())
	}

	v6A := probe.Target{Kind: probe.TargetTLS, Addr: "[2001:0db8::1]:443"}
	v6B := probe.Target{Kind: probe.TargetTLS, Addr: "2001:db8::1"}
	if v6A.CanonicalKey() != "tls://[2001:db8::1]:443" || v6A.CanonicalKey() != v6B.CanonicalKey() {
		t.Fatalf("IPv6 TLS canonical keys mismatch: %q vs %q", v6A.CanonicalKey(), v6B.CanonicalKey())
	}

	// Ensure DiffExposure does not collide private HTTPS JWKS with reachable HTTP JWKS on port 8443.
	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	discovered := []probe.DiscoveredTarget{
		{
			Target:           httpsJWKS,
			SourceFile:       "mesh/https-jwks.yaml",
			SourceKind:       "jwks",
			Line:             10,
			DeclaredExposure: model.ExposurePrivate,
		},
	}
	results := []probe.Result{
		{
			Target:    httpJWKS,
			Reachable: true,
			JWKS: &probe.JWKSProbeResult{
				Target: httpJWKS.String(),
				URL:    "http://auth.example.com:8443/.well-known/jwks.json",
			},
		},
	}
	findings := probe.DiffExposure(discovered, results, hardPol)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 cleartext-jwks-exposure finding (no false shadow-public collision with HTTPS target), got %+v", findings)
	}
	wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, httpJWKS.CanonicalKey(), "cleartext-jwks-exposure")
	if findings[0].Fingerprint != wantFP {
		t.Fatalf("Fingerprint = %s, want %s (finding=%+v)", findings[0].Fingerprint, wantFP, findings[0])
	}
}

func TestDiscoverNginxIfRedirectConditions(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeDiscoverFixture(t, root, "nginx/if-redirects.conf", `
http {
  # Inverted / unsafe / complex conditions MUST NOT be credited as HTTP->HTTPS redirects.
  server {
    listen 80;
    server_name inv-scheme-https.example.com;
    if ($scheme = https) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-scheme-ne-http.example.com;
    if ($scheme != http) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-xfp-http.example.com;
    if ($http_x_forwarded_proto = http) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-xfp-ne-https.example.com;
    if ($http_x_forwarded_proto != "https") {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-xfp-https.example.com;
    if ($http_x_forwarded_proto = https) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-https-on.example.com;
    if ($https = on) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-https-ne-empty.example.com;
    if ($https != "") {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-unanchored-regex.example.com;
    if ($scheme ~* http) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name inv-complex-cond.example.com;
    if ($scheme = http && $host = inv-complex-cond.example.com) {
      return 301 https://$host$request_uri;
    }
  }

  # Unambiguous plaintext HTTP conditions MUST be credited as redirecting.
  server {
    listen 80;
    server_name ok-scheme-http.example.com;
    if ($scheme = http) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-dquote.example.com;
    if ($scheme = "http") {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-squote.example.com;
    if ($scheme = 'http') {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-regex.example.com;
    if ($scheme ~* ^http$) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-ne-https.example.com;
    if ($scheme != https) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-empty-dq.example.com;
    if ($https = "") {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-empty-sq.example.com;
    if ($https = '') {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-ne-on.example.com;
    if ($https != on) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-ne-on-dq.example.com;
    if ($https != "on") {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-regex-case.example.com;
    if ($scheme ~ ^http$) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-not-regex-https.example.com;
    if ($scheme !~ ^https$) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-scheme-not-regex-icase-https.example.com;
    if ($scheme !~* ^https$) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-regex-empty.example.com;
    if ($https ~ ^$) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-not-regex-on.example.com;
    if ($https !~ ^on$) {
      return 301 https://$host$request_uri;
    }
  }
  server {
    listen 80;
    server_name ok-https-not-regex-icase-on.example.com;
    if ($https !~* ^on$) {
      return 301 https://$host$request_uri;
    }
  }
}
`)

	hardTargets, err := (probe.DiscoverOptions{Pack: model.PackHardening}).Discover(root)
	if err != nil {
		t.Fatalf("Discover(hardening): %v", err)
	}
	gotHard := make(map[string]probe.DiscoveredTarget, len(hardTargets))
	for _, dt := range hardTargets {
		gotHard[dt.Target.String()] = dt
	}

	mustDiscover := []string{
		"tls://inv-scheme-https.example.com:80",
		"tls://inv-scheme-ne-http.example.com:80",
		"tls://inv-xfp-http.example.com:80",
		"tls://inv-xfp-ne-https.example.com:80",
		"tls://inv-xfp-https.example.com:80",
		"tls://inv-https-on.example.com:80",
		"tls://inv-https-ne-empty.example.com:80",
		"tls://inv-unanchored-regex.example.com:80",
		"tls://inv-complex-cond.example.com:80",
	}
	for _, target := range mustDiscover {
		if _, ok := gotHard[target]; !ok {
			t.Errorf("expected inverted/complex/header-spoofable if-redirect listener %s to be discovered as cleartext HTTP under PackHardening", target)
		}
	}

	mustExclude := []string{
		"tls://ok-scheme-http.example.com:80",
		"tls://ok-scheme-dquote.example.com:80",
		"tls://ok-scheme-squote.example.com:80",
		"tls://ok-scheme-regex.example.com:80",
		"tls://ok-scheme-regex-case.example.com:80",
		"tls://ok-scheme-ne-https.example.com:80",
		"tls://ok-scheme-not-regex-https.example.com:80",
		"tls://ok-scheme-not-regex-icase-https.example.com:80",
		"tls://ok-https-empty-dq.example.com:80",
		"tls://ok-https-empty-sq.example.com:80",
		"tls://ok-https-ne-on.example.com:80",
		"tls://ok-https-ne-on-dq.example.com:80",
		"tls://ok-https-regex-empty.example.com:80",
		"tls://ok-https-not-regex-on.example.com:80",
		"tls://ok-https-not-regex-icase-on.example.com:80",
	}
	for _, target := range mustExclude {
		if _, exists := gotHard[target]; exists {
			t.Errorf("valid HTTP->HTTPS if-redirect listener %s should NOT be discovered as cleartext", target)
		}
	}
	if len(gotHard) != len(mustDiscover) {
		t.Fatalf("unexpected total discovered count = %d, want %d; got=%v", len(gotHard), len(mustDiscover), gotHard)
	}
}

func TestDiscoverNginxImplicitPort80Listeners(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeDiscoverFixture(t, root, "nginx/implicit.conf", `
http {
  server {
    server_name implicit-http.example.com;
    location / {
      proxy_pass http://app;
    }
  }
  server {
    server_name implicit-http-noloc.example.com;
    root /var/www/html;
  }
  server {
    server_name implicit-redir.example.com;
    return 301 https://$host$request_uri;
  }
  server {
    server_name implicit-ssl.example.com;
    ssl_certificate /etc/ssl/cert.pem;
    location / {
      proxy_pass http://app;
    }
  }
  server {
    listen unix:/var/run/app.sock;
    server_name unix-only.example.com;
    location / {
      return 200;
    }
  }
}

mail {
  server {
    server_name mail-only.example.com;
    protocol imap;
  }
}
`)
	writeDiscoverFixture(t, root, "nginx/conf.d/standalone.conf", `
server {
  server_name standalone-loc.example.com;
  location / {
    proxy_pass http://app;
  }
}
`)

	// PackPQC (default Discover) must remain unchanged: ONLY implicit-ssl on :443.
	pqcTargets, err := (probe.DiscoverOptions{Pack: model.PackPQC}).Discover(root)
	if err != nil {
		t.Fatalf("Discover(pqc): %v", err)
	}
	gotPQC := make(map[string]probe.DiscoveredTarget, len(pqcTargets))
	for _, dt := range pqcTargets {
		gotPQC[dt.Target.String()] = dt
	}
	if len(gotPQC) != 1 {
		t.Fatalf("PackPQC should only discover implicit SSL server on :443, got %v", gotPQC)
	}
	if _, ok := gotPQC["tls://implicit-ssl.example.com:443"]; !ok {
		t.Fatalf("PackPQC missing tls://implicit-ssl.example.com:443, got %v", gotPQC)
	}

	// PackHardening, PackAll, and explicit IncludeCleartextHTTP discover implicit :80 listeners
	// while excluding redirects, SSL-only servers (which stay :443 only), unix sockets, and mail blocks.
	for _, tc := range []struct {
		name string
		opts probe.DiscoverOptions
	}{
		{name: "pack_hardening", opts: probe.DiscoverOptions{Pack: model.PackHardening}},
		{name: "pack_all", opts: probe.DiscoverOptions{Pack: model.PackAll}},
		{name: "include_cleartext_flag", opts: probe.DiscoverOptions{IncludeCleartextHTTP: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			targets, discErr := tc.opts.Discover(root)
			if discErr != nil {
				t.Fatalf("Discover(%s): %v", tc.name, discErr)
			}
			got := make(map[string]probe.DiscoveredTarget, len(targets))
			for _, dt := range targets {
				got[dt.Target.String()] = dt
			}

			wantPresent := []string{
				"tls://implicit-http.example.com:80",
				"tls://implicit-http-noloc.example.com:80",
				"tls://standalone-loc.example.com:80",
				"tls://implicit-ssl.example.com:443",
			}
			if len(got) != len(wantPresent) {
				t.Fatalf("target count = %d, want %d; got=%v", len(got), len(wantPresent), got)
			}
			for _, target := range wantPresent {
				dt, ok := got[target]
				if !ok {
					t.Errorf("expected %s to be discovered", target)
					continue
				}
				if dt.DeclaredExposure != model.ExposurePublic {
					t.Errorf("target %s: DeclaredExposure = %q, want %q", target, dt.DeclaredExposure, model.ExposurePublic)
				}
				if dt.ExposureLayer != probe.ExposureLayerTransport {
					t.Errorf("target %s: ExposureLayer = %q, want %q", target, dt.ExposureLayer, probe.ExposureLayerTransport)
				}
			}
			for _, mustExclude := range []string{
				"tls://implicit-redir.example.com:80",
				"tls://implicit-ssl.example.com:80",
				"tls://unix-only.example.com:80",
				"tls://mail-only.example.com:80",
			} {
				if _, exists := got[mustExclude]; exists {
					t.Errorf("unexpected target %s discovered under %s", mustExclude, tc.name)
				}
			}
		})
	}
}

func TestDiscoverK8sIngressWhitelistSourceRangeLayer(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeDiscoverFixture(t, root, "k8s/whitelist.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: whitelist-only-omitted-class
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-whitelist-only.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: nginx-class-with-whitelist
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: nginx
  rules:
    - host: k8s-nginx-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: ingress-nginx-class-with-whitelist
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: ingress-nginx
  rules:
    - host: k8s-ingress-nginx-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy-nginx-annotation-with-whitelist
  annotations:
    kubernetes.io/ingress.class: nginx
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-legacy-nginx-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: crd-nginx-class-with-whitelist
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: corp-edge
  rules:
    - host: k8s-crd-nginx-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: corp-edge
spec:
  controller: k8s.io/ingress-nginx
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: not-nginx-substring-class
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: not-nginx
  rules:
    - host: k8s-not-nginx-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-class-with-whitelist
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: alb
  rules:
    - host: k8s-alb-class-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: conflict-class-with-whitelist
  annotations:
    kubernetes.io/ingress.class: nginx
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: alb
  rules:
    - host: k8s-conflict-class-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-internal-with-whitelist
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-alb-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: aws-internal-with-whitelist
  annotations:
    service.beta.kubernetes.io/aws-load-balancer-internal: "true"
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-aws-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: azure-internal-with-whitelist
  annotations:
    service.beta.kubernetes.io/azure-load-balancer-internal: "true"
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-azure-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: gke-internal-with-whitelist
  annotations:
    networking.gke.io/load-balancer-type: Internal
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-gke-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: class-internal-with-whitelist
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: nginx-internal
  rules:
    - host: k8s-class-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-public-with-whitelist
  annotations:
    alb.ingress.kubernetes.io/scheme: internet-facing
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  rules:
    - host: k8s-pub-whitelist.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-public-even-with-nginx-class
  annotations:
    alb.ingress.kubernetes.io/scheme: internet-facing
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: nginx
  rules:
    - host: k8s-pub-nginx-class-whitelist.example.com
`)
	// A same-file IngressClass named "nginx" with a non-NGINX controller overrides the alias and fails closed.
	writeDiscoverFixture(t, root, "k8s/whitelist-override.yaml", `
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: nginx
spec:
  controller: ingress.k8s.aws/alb
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: overridden-nginx-alias
  annotations:
    nginx.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/8"
spec:
  ingressClassName: nginx
  rules:
    - host: k8s-override-alb-whitelist.example.com
`)

	discovered, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	byTarget := make(map[string]probe.DiscoveredTarget, len(discovered))
	for _, dt := range discovered {
		byTarget[dt.Target.String()] = dt
	}

	want := map[string]struct {
		exp   model.ExposureClass
		layer string
	}{
		"tls://k8s-whitelist-only.example.com:443":            {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
		"tls://k8s-nginx-whitelist.example.com:443":           {exp: model.ExposurePrivate, layer: probe.ExposureLayerHTTPACL},
		"tls://k8s-ingress-nginx-whitelist.example.com:443":   {exp: model.ExposurePrivate, layer: probe.ExposureLayerHTTPACL},
		"tls://k8s-legacy-nginx-whitelist.example.com:443":    {exp: model.ExposurePrivate, layer: probe.ExposureLayerHTTPACL},
		"tls://k8s-crd-nginx-whitelist.example.com:443":       {exp: model.ExposurePrivate, layer: probe.ExposureLayerHTTPACL},
		"tls://k8s-not-nginx-whitelist.example.com:443":       {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
		"tls://k8s-alb-class-whitelist.example.com:443":       {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
		"tls://k8s-conflict-class-whitelist.example.com:443":  {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
		"tls://k8s-alb-whitelist.example.com:443":             {exp: model.ExposurePrivate, layer: probe.ExposureLayerTransport},
		"tls://k8s-aws-whitelist.example.com:443":             {exp: model.ExposurePrivate, layer: probe.ExposureLayerTransport},
		"tls://k8s-azure-whitelist.example.com:443":           {exp: model.ExposurePrivate, layer: probe.ExposureLayerTransport},
		"tls://k8s-gke-whitelist.example.com:443":             {exp: model.ExposurePrivate, layer: probe.ExposureLayerTransport},
		"tls://k8s-class-whitelist.example.com:443":           {exp: model.ExposurePrivate, layer: probe.ExposureLayerTransport},
		"tls://k8s-pub-whitelist.example.com:443":             {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
		"tls://k8s-pub-nginx-class-whitelist.example.com:443": {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
		"tls://k8s-override-alb-whitelist.example.com:443":    {exp: model.ExposurePublic, layer: probe.ExposureLayerTransport},
	}
	for target, w := range want {
		dt, ok := byTarget[target]
		if !ok {
			t.Fatalf("missing discovered target %s in %+v", target, byTarget)
		}
		if dt.DeclaredExposure != w.exp || dt.ExposureLayer != w.layer {
			t.Errorf("target %s: got (%q, %q), want (%q, %q)", target, dt.DeclaredExposure, dt.ExposureLayer, w.exp, w.layer)
		}
	}

	hardPol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	hardPol.Pack = model.PackHardening

	// External TCP/TLS reachability against verified NGINX whitelist-only Ingress (http-acl) must NOT emit
	// a false-positive confirmed shadow-public error, whereas alb-internal + whitelist (transport) MUST.
	results := []probe.Result{
		{
			Target:    byTarget["tls://k8s-nginx-whitelist.example.com:443"].Target,
			Reachable: true,
			Vantage:   probe.VantageExternal,
			TLS:       &verify.TLSProbeResult{Target: "k8s-nginx-whitelist.example.com:443", TLSVersion: "TLS 1.3"},
		},
		{
			Target:    byTarget["tls://k8s-crd-nginx-whitelist.example.com:443"].Target,
			Reachable: true,
			Vantage:   probe.VantageExternal,
			TLS:       &verify.TLSProbeResult{Target: "k8s-crd-nginx-whitelist.example.com:443", TLSVersion: "TLS 1.3"},
		},
		{
			Target:    byTarget["tls://k8s-alb-whitelist.example.com:443"].Target,
			Reachable: true,
			Vantage:   probe.VantageExternal,
			TLS:       &verify.TLSProbeResult{Target: "k8s-alb-whitelist.example.com:443", TLSVersion: "TLS 1.3"},
		},
	}

	findings := probe.DiffExposure(discovered, results, hardPol)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 shadow-public finding (for transport-layer internal ALB only), got %d: %+v", len(findings), findings)
	}
	wantFP := policy.Fingerprint(policy.RuleHardeningExposureDrift, "tls://k8s-alb-whitelist.example.com:443", "shadow-public-exposure")
	if findings[0].Fingerprint != wantFP {
		t.Fatalf("unexpected finding fingerprint %s, want %s (%+v)", findings[0].Fingerprint, wantFP, findings[0])
	}
}
