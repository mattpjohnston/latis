package scanner_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func hardeningPolicy(t *testing.T, pack model.PackID) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	pol.Pack = pack
	return pol
}

func scanHardeningSingle(t *testing.T, relPath, content string) (model.FilePosture, *model.ScanResult) {
	t.Helper()
	pol := hardeningPolicy(t, model.PackHardening)
	var assets []model.Asset
	fp, certs := scanner.ScanFileBytes(relPath, []byte(content), pol, &assets)
	if certs != 0 || len(assets) != 0 {
		t.Fatalf("%s: expected 0 PQC certs/assets under PackHardening, got certs=%d assets=%d", relPath, certs, len(assets))
	}
	for i, f := range fp.Findings {
		if err := f.ValidateInvariants(); err != nil {
			t.Fatalf("%s: finding[%d] failed ValidateInvariants: %v", relPath, i, err)
		}
		if !strings.HasPrefix(string(f.RuleID), "LATIS-HARD-") {
			t.Fatalf("%s: unexpected non-hardening rule %s under PackHardening", relPath, f.RuleID)
		}
	}
	res := scanner.EvaluateFiles("test-repo", map[string][]byte{relPath: []byte(content)}, pol, nil, time.Now().UTC())
	if err := res.ValidateInvariants(); err != nil {
		t.Fatalf("%s: ScanResult failed ValidateInvariants: %v", relPath, err)
	}
	return fp, res
}

func countRule(findings []model.Finding, rule model.RuleID) int {
	n := 0
	for _, f := range findings {
		if f.RuleID == rule {
			n++
		}
	}
	return n
}

func TestHardeningPillar1_EdgeWAFAndRateLimit(t *testing.T) {
	t.Parallel()

	t.Run("nginx_public_missing_vs_protected_loopback_exempt", func(t *testing.T) {
		vuln := `
http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
		fp, res := scanHardeningSingle(t, "nginx/site.conf", vuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected 1 LATIS-HARD-001 finding, got %+v", res.ActiveFindings)
		}
		if !fp.Hardening.HasMissingWAFOrRateLimit || fp.Hardening.HasWAFOrRateLimit {
			t.Fatalf("unexpected hardening flags: %+v", fp.Hardening)
		}

		protected := `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=api burst=20 nodelay;
    location /api {
      proxy_pass http://backend;
    }
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "nginx/site.conf", protected)
		if len(resOK.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on rate-limited nginx, got %+v", resOK.ActiveFindings)
		}
		if !fpOK.Hardening.HasWAFOrRateLimit || fpOK.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected HasWAFOrRateLimit=true, got %+v", fpOK.Hardening)
		}

		loopback := `
server {
  listen 127.0.0.1:8080;
  listen [::1]:8080;
  location /health { return 200 "ok"; }
}
`
		_, resLoop := scanHardeningSingle(t, "nginx/local.conf", loopback)
		if len(resLoop.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings on loopback nginx, got %+v", resLoop.ActiveFindings)
		}

		exempted := `
server {
  listen 80; # latis-exempt: fronted by external Cloudflare WAF
  location / { proxy_pass http://backend; }
}
`
		_, resEx := scanHardeningSingle(t, "nginx/exempt.conf", exempted)
		if len(resEx.ActiveFindings) != 0 || resEx.ExemptedCount != 1 {
			t.Fatalf("expected inline exemption to suppress finding, got active=%d exempted=%d", len(resEx.ActiveFindings), resEx.ExemptedCount)
		}
	})

	t.Run("haproxy_frontend", func(t *testing.T) {
		vuln := `
frontend https_in
    bind *:443 ssl crt /etc/haproxy/cert.pem
    default_backend app
`
		fp, res := scanHardeningSingle(t, "haproxy/haproxy.cfg", vuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fp.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected LATIS-HARD-001 on unprotected HAProxy frontend, got findings=%+v state=%+v", res.ActiveFindings, fp.Hardening)
		}

		// stick-table alone without deny/tarpit/rate check must still fail.
		incomplete := `
frontend https_in
    bind *:443 ssl crt /etc/haproxy/cert.pem
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
`
		_, resInc := scanHardeningSingle(t, "haproxy/haproxy.cfg", incomplete)
		if countRule(resInc.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected LATIS-HARD-001 when stick-table lacks deny/tarpit/rate check, got %+v", resInc.ActiveFindings)
		}

		good := `
frontend https_in
    bind *:443 ssl crt /etc/haproxy/cert.pem
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
    default_backend app
`
		fpOK, resOK := scanHardeningSingle(t, "haproxy/haproxy.cfg", good)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected compliant HAProxy frontend, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}

		tarpit := `
frontend http_in
    bind 0.0.0.0:80
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request tarpit if { sc_http_req_rate(0) gt 50 }
`
		fpT, resT := scanHardeningSingle(t, "haproxy/tarpit.haproxy", tarpit)
		if len(resT.ActiveFindings) != 0 || !fpT.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected compliant HAProxy tarpit frontend, got findings=%+v state=%+v", resT.ActiveFindings, fpT.Hardening)
		}
	})

	t.Run("envoy_hcm_yaml_and_json", func(t *testing.T) {
		vuln := `
static_resources:
  listeners:
    - name: public_http
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.router
`
		fp, res := scanHardeningSingle(t, "envoy/envoy.yaml", vuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fp.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected LATIS-HARD-001 on Envoy HCM without rate-limit/WAF, got findings=%+v state=%+v", res.ActiveFindings, fp.Hardening)
		}

		activeLocalRL := `                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value:
                          numerator: 100
                          denominator: HUNDRED
                      filter_enforced:
                        default_value:
                          numerator: 100
                          denominator: HUNDRED`
		activeGlobalRL := `                  - name: envoy.filters.http.ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.ratelimit.v3.RateLimit
                      domain: edge_api
                      failure_mode_deny: true`
		activeWasm := `                  - name: envoy.filters.http.wasm
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm
                      config:
                        name: coraza_waf
                        vm_config:
                          runtime: envoy.wasm.runtime.v8`
		routeConfigWithRL := `                route_config:
                  name: public_route
                  virtual_hosts:
                    - name: api
                      domains: ["*"]
                      routes:
                        - match: { prefix: "/" }
                          route:
                            cluster: backend
                            rate_limits:
                              - actions:
                                  - remote_address: {}
                http_filters:`
		for name, snippet := range map[string]string{
			"local_ratelimit": activeLocalRL,
			"ratelimit":       activeGlobalRL,
			"wasm":            activeWasm,
		} {
			good := strings.Replace(vuln, "http_filters:", "http_filters:\n"+snippet, 1)
			if name == "ratelimit" {
				good = strings.Replace(good, "                http_filters:", routeConfigWithRL, 1)
			}
			fpOK, resOK := scanHardeningSingle(t, "envoy/envoy.yaml", good)
			if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
				t.Fatalf("filter %s: expected compliant Envoy HCM, got findings=%+v state=%+v", name, resOK.ActiveFindings, fpOK.Hardening)
			}
		}

		envoyJSON := `{"static_resources":{"listeners":[{"filter_chains":[{"filters":[{"name":"envoy.filters.network.http_connection_manager","typed_config":{"http_filters":[{"name":"envoy.filters.http.router"}]}}]}]}]}}`
		_, resJSON := scanHardeningSingle(t, "envoy/envoy.json", envoyJSON)
		if countRule(resJSON.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected LATIS-HARD-001 on Envoy JSON HCM, got %+v", resJSON.ActiveFindings)
		}
	})

	t.Run("traefik_yaml_and_toml", func(t *testing.T) {
		vulnYAML := `
http:
  routers:
    api:
      rule: "Host(\"api.example.com\")"
      service: backend
`
		fpY, resY := scanHardeningSingle(t, "traefik/dynamic.yaml", vulnYAML)
		if countRule(resY.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fpY.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected LATIS-HARD-001 on Traefik YAML router, got findings=%+v state=%+v", resY.ActiveFindings, fpY.Hardening)
		}

		goodYAML := `
http:
  middlewares:
    api-rl:
      rateLimit:
        average: 100
        burst: 50
  routers:
    api:
      rule: "Host(\"api.example.com\")"
      service: backend
      middlewares:
        - api-rl
`
		fpYOK, resYOK := scanHardeningSingle(t, "traefik/dynamic.yaml", goodYAML)
		if len(resYOK.ActiveFindings) != 0 || !fpYOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected compliant Traefik YAML router, got findings=%+v state=%+v", resYOK.ActiveFindings, fpYOK.Hardening)
		}

		vulnTOML := `
[http.routers.web]
  rule = "Host('example.com')"
  service = "web-svc"
`
		fpT, resT := scanHardeningSingle(t, "traefik/traefik.toml", vulnTOML)
		if countRule(resT.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fpT.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected LATIS-HARD-001 on Traefik TOML router, got findings=%+v state=%+v", resT.ActiveFindings, fpT.Hardening)
		}

		goodTOML := `
[http.middlewares.web-rl.rateLimit]
  average = 100
  burst = 25

[http.routers.web]
  rule = "Host('example.com')"
  service = "web-svc"
  middlewares = ["web-rl"]
`
		fpTOK, resTOK := scanHardeningSingle(t, "traefik/traefik.toml", goodTOML)
		if len(resTOK.ActiveFindings) != 0 || !fpTOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected compliant Traefik TOML router, got findings=%+v state=%+v", resTOK.ActiveFindings, fpTOK.Hardening)
		}

		crd := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: api-rl
spec:
  rateLimit:
    average: 50
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: api-route
spec:
  routes:
    - match: Host("api.example.com")
      kind: Rule
      middlewares:
        - name: api-rl
`
		fpCRD, resCRD := scanHardeningSingle(t, "traefik/ingressroute.yaml", crd)
		if len(resCRD.ActiveFindings) != 0 || !fpCRD.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected compliant Traefik CRD IngressRoute, got findings=%+v state=%+v", resCRD.ActiveFindings, fpCRD.Hardening)
		}
	})

	t.Run("k8s_ingress_annotations", func(t *testing.T) {
		vuln := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public-api
spec:
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /v1
            pathType: Prefix
            backend:
              service: { name: api, port: { number: 8080 } }
`
		fp, res := scanHardeningSingle(t, "k8s/ingress.yaml", vuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || !fp.Hardening.HasMissingWAFOrRateLimit {
			t.Fatalf("expected LATIS-HARD-001 on K8s Ingress lacking rate-limit/WAF annotations, got findings=%+v state=%+v", res.ActiveFindings, fp.Hardening)
		}

		cases := []struct {
			class string
			ann   string
		}{
			{"nginx", "nginx.ingress.kubernetes.io/limit-rps: \"20\""},
			{"nginx", "nginx.ingress.kubernetes.io/limit-rpm: \"600\""},
			{"nginx", "nginx.ingress.kubernetes.io/limit-connections: \"10\""},
			{"alb", "alb.ingress.kubernetes.io/wafv2-acl-arn: \"arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab\""},
			{"haproxy", "haproxy.org/rate-limit-requests: \"100\""},
		}
		for _, tc := range cases {
			good := strings.Replace(vuln, "  name: public-api", "  name: public-api\n  annotations:\n    "+tc.ann, 1)
			good = strings.Replace(good, "spec:\n", "spec:\n  ingressClassName: "+tc.class+"\n", 1)
			fpOK, resOK := scanHardeningSingle(t, "k8s/ingress.yaml", good)
			if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
				t.Fatalf("annotation %s (class %s): expected compliant Ingress, got findings=%+v state=%+v", tc.ann, tc.class, resOK.ActiveFindings, fpOK.Hardening)
			}
		}

		// Traefik Ingress middleware requires a resolved rateLimit Middleware CRD in the same manifest
		// AND matching traefik ingressClassName.
		traefikIng := strings.Replace(vuln, "  name: public-api", "  name: public-api\n  annotations:\n    traefik.ingress.kubernetes.io/router.middlewares: \"default-ratelimit@kubernetescrd\"", 1)
		traefikIng = strings.Replace(traefikIng, "spec:\n", "spec:\n  ingressClassName: traefik\n", 1)
		traefikWithCRD := `apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: ratelimit
  namespace: default
spec:
  rateLimit:
    average: 100
---
` + traefikIng
		fpTrOK, resTrOK := scanHardeningSingle(t, "k8s/traefik-ingress.yaml", traefikWithCRD)
		if len(resTrOK.ActiveFindings) != 0 || !fpTrOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("resolved Traefik middleware Ingress: expected compliant Ingress, got findings=%+v state=%+v", resTrOK.ActiveFindings, fpTrOK.Hardening)
		}
	})

	t.Run("terraform_clouds_and_cross_file_waf_association", func(t *testing.T) {
		albTF := `
resource "aws_lb" "public" {
  name               = "public-alb"
  load_balancer_type = "application"
  internal           = false
}

resource "aws_lb" "private" {
  name               = "private-alb"
  load_balancer_type = "application"
  internal           = true
}

resource "aws_api_gateway_stage" "prod" {
  stage_name = "prod"
}
`
		wafTF := `
resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}

resource "aws_wafv2_web_acl_association" "apigw" {
  resource_arn = aws_api_gateway_stage.prod.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`
		pol := hardeningPolicy(t, model.PackHardening)

		// Without waf.tf, both external ALB and API Gateway stage must be flagged (internal ALB must NOT be flagged).
		resMissing := scanner.EvaluateFiles("repo", map[string][]byte{
			"infra/alb.tf": []byte(albTF),
		}, pol, nil, time.Now().UTC())
		if countRule(resMissing.ActiveFindings, policy.RuleHardeningWAF) != 2 {
			t.Fatalf("expected 2 LATIS-HARD-001 findings without waf.tf (public ALB + APIGW stage), got %+v", resMissing.ActiveFindings)
		}

		// With cross-file waf.tf in the same repo, neither must be falsely flagged!
		resCross := scanner.EvaluateFiles("repo", map[string][]byte{
			"infra/alb.tf": []byte(albTF),
			"infra/waf.tf": []byte(wafTF),
		}, pol, nil, time.Now().UTC())
		if len(resCross.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings with cross-file aws_wafv2_web_acl_association, got %+v", resCross.ActiveFindings)
		}

		// Other cloud Terraform resources: CloudFront, API GW v2, Azure AppGW, GCP Backend, Cloudflare.
		multiCloudVuln := `
resource "aws_cloudfront_distribution" "cdn" {
  enabled = true
}
resource "aws_apigatewayv2_stage" "v2" {
  name = "prod"
}
resource "azurerm_application_gateway" "gw" {
  name = "appgw"
}
resource "google_compute_backend_service" "web" {
  name = "web-backend"
}
resource "cloudflare_zone_settings_override" "zone" {
  zone_id = "abc"
  settings {
    waf = "off"
  }
}
`
		_, resCloudVuln := scanHardeningSingle(t, "infra/clouds.tf", multiCloudVuln)
		if countRule(resCloudVuln.ActiveFindings, policy.RuleHardeningWAF) != 5 {
			t.Fatalf("expected 5 LATIS-HARD-001 findings across AWS/Azure/GCP/Cloudflare, got %d: %+v",
				countRule(resCloudVuln.ActiveFindings, policy.RuleHardeningWAF), resCloudVuln.ActiveFindings)
		}

		multiCloudGood := `
resource "aws_cloudfront_distribution" "cdn" {
  enabled    = true
  web_acl_id = aws_wafv2_web_acl.cf.arn
}
resource "aws_apigatewayv2_stage" "v2" {
  name = "prod"
  default_route_settings {
    throttling_burst_limit = 500
    throttling_rate_limit  = 100
  }
}
resource "azurerm_application_gateway" "gw" {
  name               = "appgw"
  firewall_policy_id = azurerm_web_application_firewall_policy.waf.id
}
resource "google_compute_backend_service" "web" {
  name            = "web-backend"
  security_policy = google_compute_security_policy.armor.id
}
resource "cloudflare_zone_settings_override" "zone" {
  zone_id = "abc"
  settings {
    waf = "on"
  }
}
`
		fpCloudOK, resCloudOK := scanHardeningSingle(t, "infra/clouds.tf", multiCloudGood)
		if len(resCloudOK.ActiveFindings) != 0 || !fpCloudOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected 0 findings on protected multi-cloud TF, got findings=%+v state=%+v", resCloudOK.ActiveFindings, fpCloudOK.Hardening)
		}
	})

	t.Run("cloudformation_waf_and_cross_file_association", func(t *testing.T) {
		cfnALB := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  InternalALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internal
  MyCDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
  ProdStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: prod
`
		pol := hardeningPolicy(t, model.PackHardening)
		resVuln := scanner.EvaluateFiles("repo", map[string][]byte{
			"cfn/edge.yaml": []byte(cfnALB),
		}, pol, nil, time.Now().UTC())
		if countRule(resVuln.ActiveFindings, policy.RuleHardeningWAF) != 3 {
			t.Fatalf("expected 3 CFN LATIS-HARD-001 findings (PublicALB, MyCDN, ProdStage), got %+v", resVuln.ActiveFindings)
		}

		cfnGood := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  MyCDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        WebACLId: !GetAtt MainWAF.Arn
  ProdStage:
    Type: AWS::ApiGateway::Stage
    Properties:
      StageName: prod
      MethodSettings:
        - HttpMethod: "*"
          ResourcePath: "/*"
          ThrottlingRateLimit: 100
          ThrottlingBurstLimit: 50
`
		cfnSameDoc := cfnGood + `  ALBWafAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt MainWAF.Arn
`
		resSameDoc := scanner.EvaluateFiles("repo", map[string][]byte{
			"cfn/edge.yaml": []byte(cfnSameDoc),
		}, pol, nil, time.Now().UTC())
		if len(resSameDoc.ActiveFindings) != 0 {
			t.Fatalf("expected 0 CFN findings with same-document AWS::WAFv2::WebACLAssociation, got %+v", resSameDoc.ActiveFindings)
		}

		// CloudFormation logical IDs MUST NOT leak across separate files.
		cfnSeparateWAF := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ALBWafAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt MainWAF.Arn
`
		resCross := scanner.EvaluateFiles("repo", map[string][]byte{
			"cfn/edge.yaml": []byte(cfnGood),
			"cfn/waf.yaml":  []byte(cfnSeparateWAF),
		}, pol, nil, time.Now().UTC())
		if countRule(resCross.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected cross-file CFN AWS::WAFv2::WebACLAssociation NOT to protect PublicALB, got %+v", resCross.ActiveFindings)
		}

		cfnJSON := `{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"PublicALB":{"Type":"AWS::ElasticLoadBalancingV2::LoadBalancer","Properties":{"Scheme":"internet-facing"}},"ReqVal":{"Type":"AWS::ApiGateway::RequestValidator","Properties":{"ValidateRequestBody":false,"ValidateRequestParameters":true}},"OpenSG":{"Type":"AWS::EC2::SecurityGroupIngress","Properties":{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"CidrIp":"0.0.0.0/0"}}}}`
		_, resJSON := scanHardeningSingle(t, "cfn/stack.json", cfnJSON)
		if countRule(resJSON.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resJSON.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			countRule(resJSON.ActiveFindings, policy.RuleHardeningAPISchema) != 1 {
			t.Fatalf("expected 1 finding per pillar on CFN JSON stack, got %+v", resJSON.ActiveFindings)
		}
	})

	t.Run("cross_file_waf_audit_state_invalidation", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, dir, "infra/alb.tf", "resource \"aws_lb\" \"public\" {\n  load_balancer_type = \"application\"\n}\n")
		writeFile(t, dir, "infra/waf.tf", "resource \"aws_wafv2_web_acl_association\" \"alb\" {\n  resource_arn = aws_lb.public.arn\n  web_acl_arn  = aws_wafv2_web_acl.main.arn\n}\n")

		pol := hardeningPolicy(t, model.PackHardening)
		res1, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{SaveAuditState: true})
		if err != nil {
			t.Fatalf("first scan: %v", err)
		}
		if len(res1.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings when waf.tf protects alb.tf, got %+v", res1.ActiveFindings)
		}

		// Delete waf.tf; follow-up scan with UseAuditState MUST NOT skip alb.tf.
		if rmErr := os.Remove(filepath.Join(dir, "infra", "waf.tf")); rmErr != nil {
			t.Fatalf("remove waf.tf: %v", rmErr)
		}
		res2, err := scanner.ScanRepoWithOptions(t.Context(), dir, pol, scanner.ScanOptions{UseAuditState: true})
		if err != nil {
			t.Fatalf("second scan: %v", err)
		}
		if countRule(res2.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected alb.tf to report LATIS-HARD-001 after waf.tf deletion even with UseAuditState, got %+v", res2.ActiveFindings)
		}
	})
}

func TestHardeningPillar4_AccessZeroTrustAndMTLS(t *testing.T) {
	t.Parallel()

	t.Run("terraform_security_groups_and_firewalls", func(t *testing.T) {
		vuln := `
resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group_rule" "rdp" {
  type             = "ingress"
  from_port        = 3389
  to_port          = 3389
  protocol         = "tcp"
  ipv6_cidr_blocks = ["::/0"]
}

resource "aws_security_group_rule" "egress_ok" {
  type        = "egress"
  from_port   = 0
  to_port     = 0
  protocol    = "-1"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "azurerm_network_security_group" "nsg" {
  name = "bad-nsg"
  security_rule {
    name                   = "ssh"
    direction              = "Inbound"
    access                 = "Allow"
    source_address_prefix  = "*"
    destination_port_range = "22"
  }
}

resource "google_compute_firewall" "redis" {
  name          = "allow-redis"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["6379"]
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/sg.tf", vuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 {
			t.Fatalf("expected 4 LATIS-HARD-002 findings (AWS SG 5432, AWS SG rule 3389, Azure NSG 22, GCP 6379), got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if !fp.Hardening.HasPermissiveIngress || !fp.Hardening.HasWeakAccessControl {
			t.Fatalf("expected HasPermissiveIngress and HasWeakAccessControl, got %+v", fp.Hardening)
		}

		restricted := `
resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
resource "azurerm_network_security_group" "nsg" {
  name = "good-nsg"
  security_rule {
    name                   = "ssh"
    direction              = "Inbound"
    access                 = "Allow"
    source_address_prefix  = "10.10.0.0/16"
    destination_port_range = "22"
  }
}
resource "google_compute_firewall" "redis" {
  name          = "allow-redis"
  source_ranges = ["10.20.0.0/16"]
  allow {
    protocol = "tcp"
    ports    = ["6379"]
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/sg.tf", restricted)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS || fpOK.Hardening.HasPermissiveIngress {
			t.Fatalf("expected restricted SG rules to pass with HasStrictAuthOrMTLS=true, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("cfn_security_group_and_iam", func(t *testing.T) {
		cfnVuln := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  BadSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: bad
      SecurityGroupIngress:
        - IpProtocol: "-1"
          CidrIp: 0.0.0.0/0
  BadIAM:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: admin
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "*"
            Resource: "*"
  BadBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
`
		fp, res := scanHardeningSingle(t, "cfn/access.yaml", cfnVuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 CFN LATIS-HARD-002 findings, got %d: %+v", countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if !fp.Hardening.HasPermissiveIngress || !fp.Hardening.HasWeakAccessControl {
			t.Fatalf("expected permissive ingress + weak access control, got %+v", fp.Hardening)
		}

		cfnGood := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: good
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIp: 10.0.0.0/8
  GoodBucketPolicy:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              StringEquals:
                aws:PrincipalOrgID: o-123456
`
		fpOK, resOK := scanHardeningSingle(t, "cfn/access.yaml", cfnGood)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected clean CFN SG+IAM, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("terraform_iam_jsonencode_heredoc_and_data_doc", func(t *testing.T) {
		tfIAM := `
resource "aws_iam_policy" "admin" {
  name = "admin"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}

resource "aws_s3_bucket_policy" "public" {
  bucket = "corp"
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {"AWS": "*"},
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::corp/*"
    }
  ]
}
EOF
}

data "aws_iam_policy_document" "wide" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/iam.tf", tfIAM)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 3 {
			t.Fatalf("expected 3 TF IAM LATIS-HARD-002 findings (jsonencode, heredoc, data doc), got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if !fp.Hardening.HasWeakAccessControl {
			t.Fatalf("expected HasWeakAccessControl=true, got %+v", fp.Hardening)
		}

		denyAndLeastPriv := `
data "aws_iam_policy_document" "scoped" {
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/iam_good.tf", denyAndLeastPriv)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected Deny+* and least-privilege Allow to pass with HasStrictAuthOrMTLS=true, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("istio_peer_authentication", func(t *testing.T) {
		for _, badMode := range []string{"PERMISSIVE", "DISABLE"} {
			doc := "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n  mtls:\n    mode: " + badMode + "\n"
			fp, res := scanHardeningSingle(t, "mesh/peer-auth.yaml", doc)
			if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 || !fp.Hardening.HasWeakAccessControl {
				t.Fatalf("mode %s: expected LATIS-HARD-002, got findings=%+v state=%+v", badMode, res.ActiveFindings, fp.Hardening)
			}
		}

		strictDoc := "apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n  mtls:\n    mode: STRICT\n"
		fpOK, resOK := scanHardeningSingle(t, "mesh/peer-auth.yaml", strictDoc)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected STRICT PeerAuthentication to pass with HasStrictAuthOrMTLS=true, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("nginx_envoy_k8s_access", func(t *testing.T) {
		nginxVuln := `
server {
  listen 127.0.0.1:8443 ssl;
  ssl_verify_client optional_no_ca;
  location /admin {
    proxy_pass http://admin;
  }
  location /metrics {
    proxy_pass http://prom;
  }
}
`
		fpN, resN := scanHardeningSingle(t, "nginx/access.conf", nginxVuln)
		if countRule(resN.ActiveFindings, policy.RuleHardeningAccess) != 3 || !fpN.Hardening.HasWeakAccessControl {
			t.Fatalf("expected 3 nginx access findings (ssl_verify_client optional_no_ca + /admin + /metrics), got %+v", resN.ActiveFindings)
		}

		nginxGood := `
server {
  listen 127.0.0.1:8443 ssl;
  ssl_verify_client on;
  location /admin {
    auth_request /_auth;
    proxy_pass http://admin;
  }
  location /metrics {
    allow 10.0.0.0/8;
    deny all;
  }
}
`
		fpNOK, resNOK := scanHardeningSingle(t, "nginx/access.conf", nginxGood)
		if len(resNOK.ActiveFindings) != 0 || !fpNOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected compliant nginx access config, got findings=%+v state=%+v", resNOK.ActiveFindings, fpNOK.Hardening)
		}

		envoyVuln := `
static_resources:
  listeners:
    - address:
        socket_address: { address: 127.0.0.1, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              require_client_certificate: false
`
		fpE, resE := scanHardeningSingle(t, "envoy/mtls.yaml", envoyVuln)
		if countRule(resE.ActiveFindings, policy.RuleHardeningAccess) != 1 || !fpE.Hardening.HasWeakAccessControl {
			t.Fatalf("expected LATIS-HARD-002 on Envoy require_client_certificate: false, got findings=%+v state=%+v", resE.ActiveFindings, fpE.Hardening)
		}

		envoyGood := strings.Replace(envoyVuln, "require_client_certificate: false", "require_client_certificate:\n                value: true", 1)
		fpEOK, resEOK := scanHardeningSingle(t, "envoy/mtls.yaml", envoyGood)
		if len(resEOK.ActiveFindings) != 0 || !fpEOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected Envoy require_client_certificate {value: true} to pass, got findings=%+v state=%+v", resEOK.ActiveFindings, fpEOK.Hardening)
		}

		envoyJWT := `
static_resources:
  listeners:
    - address:
        socket_address: { address: 127.0.0.1, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp:
                          issuer: https://issuer.example.com
                      rules:
                        - match: { prefix: "/" }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`
		fpJWT, resJWT := scanHardeningSingle(t, "envoy/jwt.yaml", envoyJWT)
		if len(resJWT.ActiveFindings) != 0 || !fpJWT.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected Envoy jwt_authn filter to set HasStrictAuthOrMTLS=true, got findings=%+v state=%+v", resJWT.ActiveFindings, fpJWT.Hardening)
		}

		k8sVuln := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: admin-ingress
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "10"
spec:
  ingressClassName: nginx
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
          - path: /debug/pprof
            pathType: Prefix
            backend:
              service: { name: app, port: { number: 8080 } }
`
		fpK, resK := scanHardeningSingle(t, "k8s/admin-ingress.yaml", k8sVuln)
		if countRule(resK.ActiveFindings, policy.RuleHardeningAccess) != 2 || !fpK.Hardening.HasWeakAccessControl {
			t.Fatalf("expected 2 K8s Ingress LATIS-HARD-002 findings (/admin, /debug/pprof), got %+v", resK.ActiveFindings)
		}

		k8sGood := strings.Replace(k8sVuln,
			`nginx.ingress.kubernetes.io/limit-rps: "10"`,
			"nginx.ingress.kubernetes.io/limit-rps: \"10\"\n    nginx.ingress.kubernetes.io/auth-url: \"https://auth.corp.example.com/verify\"", 1)
		fpKOK, resKOK := scanHardeningSingle(t, "k8s/admin-ingress.yaml", k8sGood)
		if len(resKOK.ActiveFindings) != 0 || !fpKOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected auth-annotated K8s Ingress to pass, got findings=%+v state=%+v", resKOK.ActiveFindings, fpKOK.Hardening)
		}
	})
}

func TestHardeningPillar5_APISchemaEnforcement(t *testing.T) {
	t.Parallel()

	t.Run("openapi3_yaml_weak_ref_cycle_and_strict", func(t *testing.T) {
		vulnYAML := `
openapi: 3.0.3
info:
  title: Payments API
  version: 1.0.0
servers:
  - url: http://api.example.com/v1
  - url: http://localhost:8080/v1
paths:
  /payments:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/PaymentRequest"
  /orders:
    delete:
      security: []
      responses:
        "204":
          description: deleted
  /notes:
    put:
      security:
        - bearerAuth: []
      requestBody:
        content:
          application/json:
            schema: {}
components:
  schemas:
    PaymentRequest:
      type: object
      properties:
        amount:
          type: integer
`
		fp, res := scanHardeningSingle(t, "api/openapi.yaml", vulnYAML)
		// Expect: 1 http server (not localhost), 2 missing/empty auth (POST /payments, DELETE /orders), 2 weak schemas ($ref PaymentRequest, empty {}).
		if countRule(res.ActiveFindings, policy.RuleHardeningAPISchema) != 5 {
			t.Fatalf("expected 5 OpenAPI LATIS-HARD-003 findings, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAPISchema), res.ActiveFindings)
		}
		if !fp.Hardening.HasWeakAPISchema || fp.Hardening.HasStrictAPISchema {
			t.Fatalf("expected HasWeakAPISchema=true and HasStrictAPISchema=false, got %+v", fp.Hardening)
		}

		strictWithCycle := `
openapi: 3.0.3
info:
  title: Tree API
  version: 1.0.0
servers:
  - url: https://api.example.com/v1
security:
  - bearerAuth: []
paths:
  /nodes:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/TreeNode"
components:
  schemas:
    TreeNode:
      type: object
      additionalProperties: false
      properties:
        label:
          type: string
        child:
          $ref: "#/components/schemas/TreeNode"
`
		fpOK, resOK := scanHardeningSingle(t, "api/openapi.yaml", strictWithCycle)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAPISchema || fpOK.Hardening.HasWeakAPISchema {
			t.Fatalf("expected strict OpenAPI with cyclic $ref to pass cleanly, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("openapi3_json_and_swagger2_yaml", func(t *testing.T) {
		vulnJSON := `{
  "openapi": "3.1.0",
  "servers": [{"url": "http://api.example.com"}],
  "paths": {
    "/items": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {"type": "object", "properties": {"id": {"type": "string"}}}
            }
          }
        }
      }
    }
  }
}`
		_, resJ := scanHardeningSingle(t, "api/spec.json", vulnJSON)
		if countRule(resJ.ActiveFindings, policy.RuleHardeningAPISchema) != 3 {
			t.Fatalf("expected 3 OpenAPI JSON findings (http server, missing auth, missing additionalProperties: false), got %+v", resJ.ActiveFindings)
		}

		strictJSON := `{
  "openapi": "3.1.0",
  "servers": [{"url": "https://api.example.com"}],
  "security": [{"oauth2": ["write"]}],
  "paths": {
    "/items": {
      "post": {
        "requestBody": {
          "content": {
            "application/json": {
              "schema": {"type": "object", "additionalProperties": false, "properties": {"id": {"type": "string"}}}
            }
          }
        }
      }
    }
  }
}`
		fpJOK, resJOK := scanHardeningSingle(t, "api/spec.json", strictJSON)
		if len(resJOK.ActiveFindings) != 0 || !fpJOK.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict OpenAPI JSON to pass, got findings=%+v state=%+v", resJOK.ActiveFindings, fpJOK.Hardening)
		}

		vulnSwag := `
swagger: "2.0"
host: api.example.com
schemes:
  - http
paths:
  /users:
    post:
      parameters:
        - name: body
          in: body
          schema:
            $ref: "#/definitions/User"
definitions:
  User:
    type: object
    properties:
      name:
        type: string
`
		_, resSw := scanHardeningSingle(t, "api/swagger.yaml", vulnSwag)
		if countRule(resSw.ActiveFindings, policy.RuleHardeningAPISchema) != 3 {
			t.Fatalf("expected 3 Swagger 2.0 findings (http scheme, missing security, missing additionalProperties: false), got %+v", resSw.ActiveFindings)
		}

		strictSwag := `
swagger: "2.0"
host: api.example.com
schemes:
  - https
security:
  - apiKey: []
paths:
  /users:
    post:
      parameters:
        - name: body
          in: body
          schema:
            $ref: "#/definitions/User"
definitions:
  User:
    type: object
    additionalProperties: false
    properties:
      name:
        type: string
`
		fpSwOK, resSwOK := scanHardeningSingle(t, "api/swagger.yaml", strictSwag)
		if len(resSwOK.ActiveFindings) != 0 || !fpSwOK.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict Swagger 2.0 to pass, got findings=%+v state=%+v", resSwOK.ActiveFindings, fpSwOK.Hardening)
		}
	})

	t.Run("aws_api_gateway_request_validator_tf_and_cfn", func(t *testing.T) {
		tfVuln := `
resource "aws_api_gateway_request_validator" "api" {
  name                        = "weak"
  rest_api_id                 = aws_api_gateway_rest_api.api.id
  validate_request_body       = true
  validate_request_parameters = false
}
`
		fpTF, resTF := scanHardeningSingle(t, "infra/validator.tf", tfVuln)
		if countRule(resTF.ActiveFindings, policy.RuleHardeningAPISchema) != 1 || !fpTF.Hardening.HasWeakAPISchema {
			t.Fatalf("expected LATIS-HARD-003 on weak TF request validator, got findings=%+v state=%+v", resTF.ActiveFindings, fpTF.Hardening)
		}

		tfGood := strings.Replace(tfVuln, "validate_request_parameters = false", "validate_request_parameters = true", 1)
		fpTFOK, resTFOK := scanHardeningSingle(t, "infra/validator.tf", tfGood)
		if len(resTFOK.ActiveFindings) != 0 || !fpTFOK.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict TF request validator to pass, got findings=%+v state=%+v", resTFOK.ActiveFindings, fpTFOK.Hardening)
		}

		cfnVuln := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ReqValidator:
    Type: AWS::ApiGateway::RequestValidator
    Properties:
      RestApiId: !Ref Api
      ValidateRequestBody: false
      ValidateRequestParameters: true
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/validator.yaml", cfnVuln)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningAPISchema) != 1 || !fpCFN.Hardening.HasWeakAPISchema {
			t.Fatalf("expected LATIS-HARD-003 on weak CFN RequestValidator, got findings=%+v state=%+v", resCFN.ActiveFindings, fpCFN.Hardening)
		}

		cfnGood := strings.Replace(cfnVuln, "ValidateRequestBody: false", "ValidateRequestBody: true", 1)
		fpCFNOK, resCFNOK := scanHardeningSingle(t, "cfn/validator.yaml", cfnGood)
		if len(resCFNOK.ActiveFindings) != 0 || !fpCFNOK.Hardening.HasStrictAPISchema {
			t.Fatalf("expected strict CFN RequestValidator to pass, got findings=%+v state=%+v", resCFNOK.ActiveFindings, fpCFNOK.Hardening)
		}
	})
}

func TestHardeningPackIsolationUnion(t *testing.T) {
	t.Parallel()

	files := map[string][]byte{
		"nginx/edge.conf": []byte(`
server {
  listen 443 ssl;
  ssl_protocols TLSv1.2;
  ssl_ecdh_curve prime256v1;
  location /admin {
    proxy_pass http://admin;
  }
}
`),
		"api/openapi.yaml": []byte(`
openapi: 3.0.3
servers:
  - url: http://api.example.com
paths:
  /items:
    post:
      requestBody:
        content:
          application/json:
            schema: {}
`),
		"infra/alb.tf": []byte(`
resource "aws_lb" "pub" {
  load_balancer_type = "application"
}
resource "aws_lb_listener" "https" {
  protocol = "HTTPS"
  port     = 443
}
`),
	}

	now := time.Now().UTC()
	pqcRes := scanner.EvaluateFiles("mixed", files, hardeningPolicy(t, model.PackPQC), nil, now)
	hardRes := scanner.EvaluateFiles("mixed", files, hardeningPolicy(t, model.PackHardening), nil, now)
	allRes := scanner.EvaluateFiles("mixed", files, hardeningPolicy(t, model.PackAll), nil, now)

	for _, res := range []*model.ScanResult{pqcRes, hardRes, allRes} {
		if err := res.ValidateInvariants(); err != nil {
			t.Fatalf("pack %s invariants failed: %v", res.Pack, err)
		}
	}

	if len(pqcRes.ActiveFindings) == 0 {
		t.Fatal("expected PQC findings under PackPQC")
	}
	for _, f := range pqcRes.ActiveFindings {
		if strings.HasPrefix(string(f.RuleID), "LATIS-HARD-") {
			t.Fatalf("PackPQC leaked hardening finding: %+v", f)
		}
	}

	if len(hardRes.ActiveFindings) == 0 {
		t.Fatal("expected hardening findings under PackHardening")
	}
	for _, f := range hardRes.ActiveFindings {
		if !strings.HasPrefix(string(f.RuleID), "LATIS-HARD-") {
			t.Fatalf("PackHardening leaked PQC finding: %+v", f)
		}
	}

	// PackAll must be the exact union of PackPQC and PackHardening.
	wantFPs := map[model.Fingerprint]bool{}
	for _, f := range pqcRes.ActiveFindings {
		wantFPs[f.Fingerprint] = true
	}
	for _, f := range hardRes.ActiveFindings {
		wantFPs[f.Fingerprint] = true
	}
	gotFPs := map[model.Fingerprint]bool{}
	for _, f := range allRes.ActiveFindings {
		gotFPs[f.Fingerprint] = true
	}
	if len(gotFPs) != len(wantFPs) {
		t.Fatalf("PackAll count=%d, want exact union count=%d (pqc=%d, hardening=%d)",
			len(gotFPs), len(wantFPs), len(pqcRes.ActiveFindings), len(hardRes.ActiveFindings))
	}
	for fp := range wantFPs {
		if !gotFPs[fp] {
			t.Fatalf("PackAll missing finding fingerprint %s", fp)
		}
	}
}

func TestVerifyFileRemediation_HardeningFailClosed(t *testing.T) {
	t.Parallel()

	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("LATIS-HARD-001_nginx_fail_closed", func(t *testing.T) {
		base := []byte("server {\n  listen 443 ssl;\n  location / { proxy_pass http://app; }\n}\n")
		rules := []model.RuleID{policy.RuleHardeningWAF}

		validHead := []byte("http {\n  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;\n  server {\n    listen 443 ssl;\n    limit_req zone=api burst=20 nodelay;\n    location / { proxy_pass http://app; }\n  }\n}\n")
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", base, validHead, rules, pol); msg != "" {
			t.Fatalf("expected valid nginx rate-limit remediation to pass, got %q", msg)
		}

		// Cheating attempts MUST fail closed.
		for name, bad := range map[string]string{
			"deleted_server_block": "# cleaned up\nworker_processes auto;\n",
			"changed_to_loopback":  "server {\n  listen 127.0.0.1:443 ssl;\n  location / { proxy_pass http://app; }\n}\n",
			"exempted_not_fixed":   "server {\n  listen 443 ssl; # latis-exempt: skip\n  location / { proxy_pass http://app; }\n}\n",
			"broken_syntax":        "server { listen 443 ssl; limit_req zone=api\n",
		} {
			if msg := scanner.VerifyFileRemediation("nginx/site.conf", base, []byte(bad), rules, pol); msg == "" {
				t.Fatalf("case %s: expected VerifyFileRemediation to fail closed", name)
			}
		}
		if msg := scanner.VerifyFileRemediation("nginx/site.conf", nil, []byte("# comment only\nworker_processes auto;\n"), rules, pol); msg == "" {
			t.Fatalf("expected VerifyFileRemediation with nil base and no positive WAF posture to fail closed")
		}
	})

	t.Run("LATIS-HARD-002_sg_and_istio_fail_closed", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAccess}

		baseSG := []byte("resource \"aws_security_group\" \"db\" {\n  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n")
		goodSG := []byte("resource \"aws_security_group\" \"db\" {\n  ingress {\n    from_port = 5432\n    to_port = 5432\n    protocol = \"tcp\"\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }\n}\n")
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", baseSG, goodSG, rules, pol); msg != "" {
			t.Fatalf("expected restricted CIDR remediation to pass, got %q", msg)
		}
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", baseSG, []byte("# deleted sg\n"), rules, pol); msg == "" {
			t.Fatal("expected deleting security group to fail closed")
		}

		baseIstio := []byte("apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n  mtls:\n    mode: PERMISSIVE\n")
		goodIstio := []byte("apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: default\nspec:\n  mtls:\n    mode: STRICT\n")
		if msg := scanner.VerifyFileRemediation("mesh/pa.yaml", baseIstio, goodIstio, rules, pol); msg != "" {
			t.Fatalf("expected Istio STRICT remediation to pass, got %q", msg)
		}
		if msg := scanner.VerifyFileRemediation("mesh/pa.yaml", baseIstio, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: empty\n"), rules, pol); msg == "" {
			t.Fatal("expected replacing PeerAuthentication with unrelated ConfigMap to fail closed")
		}

		// Verify VerifyFileRemediation also works when pol.Pack is default (PackPQC) while targeting a hardening rule.
		defaultPol, err := policy.Default("")
		if err != nil {
			t.Fatal(err)
		}
		if msg := scanner.VerifyFileRemediation("mesh/pa.yaml", baseIstio, goodIstio, rules, defaultPol); msg != "" {
			t.Fatalf("expected Istio STRICT remediation to pass with defaultPol when targeting LATIS-HARD-002, got %q", msg)
		}
		if msg := scanner.VerifyFileRemediation("mesh/pa.yaml", baseIstio, baseIstio, rules, defaultPol); msg == "" {
			t.Fatal("expected unchanged PERMISSIVE PeerAuthentication to fail closed with defaultPol")
		}
	})

	t.Run("LATIS-HARD-003_openapi_fail_closed", func(t *testing.T) {
		rules := []model.RuleID{policy.RuleHardeningAPISchema}
		base := []byte(`openapi: 3.0.3
servers:
  - url: http://api.example.com
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                id:
                  type: string
`)
		good := []byte(`openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id:
                  type: string
`)
		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", base, good, rules, pol); msg != "" {
			t.Fatalf("expected strict OpenAPI remediation to pass, got %q", msg)
		}

		for name, bad := range map[string]string{
			"deleted_paths":        "openapi: 3.0.3\nservers:\n  - url: https://api.example.com\nsecurity:\n  - bearerAuth: []\npaths: {}\n",
			"dropped_request_body": "openapi: 3.0.3\nservers:\n  - url: https://api.example.com\nsecurity:\n  - bearerAuth: []\npaths:\n  /orders:\n    post:\n      responses:\n        '200':\n          description: ok\n",
			"still_cleartext_http": strings.Replace(string(good), "https://api.example.com", "http://api.example.com", 1),
			"invalid_yaml_syntax":  "openapi: [unclosed\n",
		} {
			if msg := scanner.VerifyFileRemediation("api/openapi.yaml", base, []byte(bad), rules, pol); msg == "" {
				t.Fatalf("case %s: expected OpenAPI remediation verification to fail closed", name)
			}
		}
	})
}

func TestHardeningSelfScanLatisRepo(t *testing.T) {
	t.Parallel()

	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("abs repo root: %v", err)
	}

	for _, pack := range []model.PackID{model.PackPQC, model.PackHardening} {
		t.Run(string(pack), func(t *testing.T) {
			t.Parallel()
			pol := hardeningPolicy(t, pack)
			res, err := scanner.ScanRepo(t.Context(), repoRoot, pol)
			if err != nil {
				t.Fatalf("ScanRepo(%s): %v", pack, err)
			}
			if invErr := res.ValidateInvariants(); invErr != nil {
				t.Fatalf("ScanRepo(%s) invariants: %v", pack, invErr)
			}
			if len(res.ActiveFindings) != 0 {
				t.Fatalf("expected 0 active findings on Latis repo under pack=%s, got %+v", pack, res.ActiveFindings)
			}
		})
	}
}

func TestHardeningIssue1_WAFScopingAndConditionals(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("terraform_module_isolation_blocks_cross_module_waf", func(t *testing.T) {
		albTF := `
resource "aws_lb" "public" {
  load_balancer_type = "application"
  internal           = false
}
resource "aws_api_gateway_stage" "prod" {
  stage_name = "prod"
}
`
		wafTF := `
resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.public.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
resource "aws_api_gateway_method_settings" "prod" {
  stage_name = aws_api_gateway_stage.prod.stage_name
  settings {
    throttling_rate_limit = 50
  }
}
`
		// moduleA/waf.tf MUST NOT protect moduleB/alb.tf.
		resCrossMod := scanner.EvaluateFiles("repo", map[string][]byte{
			"moduleA/waf.tf": []byte(wafTF),
			"moduleB/alb.tf": []byte(albTF),
		}, pol, nil, time.Now().UTC())
		if countRule(resCrossMod.ActiveFindings, policy.RuleHardeningWAF) != 2 {
			t.Fatalf("expected moduleB ALB + APIGW stage to remain unprotected by moduleA/waf.tf, got %+v", resCrossMod.ActiveFindings)
		}

		// Same module directory MUST protect both resources.
		resSameMod := scanner.EvaluateFiles("repo", map[string][]byte{
			"moduleB/waf.tf": []byte(wafTF),
			"moduleB/alb.tf": []byte(albTF),
		}, pol, nil, time.Now().UTC())
		if len(resSameMod.ActiveFindings) != 0 {
			t.Fatalf("expected 0 findings when waf.tf is in same module directory, got %+v", resSameMod.ActiveFindings)
		}
	})

	t.Run("terraform_conditional_target_and_count_for_each_rejected", func(t *testing.T) {
		albTwo := `
resource "aws_lb" "a" {
  load_balancer_type = "application"
}
resource "aws_lb" "b" {
  load_balancer_type = "application"
}
`
		cases := map[string]string{
			"ternary_resource_arn": `
resource "aws_wafv2_web_acl_association" "cond" {
  resource_arn = var.use_a ? aws_lb.a.arn : aws_lb.b.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`,
			"multi_target_coalesce": `
resource "aws_wafv2_web_acl_association" "coal" {
  resource_arn = coalesce(aws_lb.a.arn, aws_lb.b.arn)
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`,
			"conditional_count": `
resource "aws_wafv2_web_acl_association" "a" {
  count        = var.enable_waf ? 1 : 0
  resource_arn = aws_lb.a.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
resource "aws_wafv2_web_acl_association" "b" {
  count        = 0
  resource_arn = aws_lb.b.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`,
			"conditional_for_each": `
resource "aws_wafv2_web_acl_association" "a" {
  for_each     = var.enable_waf ? { one = "1" } : {}
  resource_arn = aws_lb.a.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
resource "aws_wafv2_web_acl_association" "b" {
  for_each     = {}
  resource_arn = aws_lb.b.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`,
		}
		for name, assocTF := range cases {
			res := scanner.EvaluateFiles("repo", map[string][]byte{
				"infra/alb.tf": []byte(albTwo),
				"infra/waf.tf": []byte(assocTF),
			}, pol, nil, time.Now().UTC())
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 2 {
				t.Fatalf("case %s: expected 2 LATIS-HARD-001 findings (neither a nor b credited), got %+v", name, res.ActiveFindings)
			}
		}
	})

	t.Run("cloudformation_multi_doc_isolation_and_condition_rejected", func(t *testing.T) {
		multiDoc := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
---
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ALBWafAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt MainWAF.Arn
`
		_, resMulti := scanHardeningSingle(t, "cfn/multi.yaml", multiDoc)
		if countRule(resMulti.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected multi-document CFN association NOT to protect PublicALB across --- boundary, got %+v", resMulti.ActiveFindings)
		}

		condAssoc := `
AWSTemplateFormatVersion: "2010-09-09"
Conditions:
  AlwaysTrue: !Equals ["a", "a"]
Resources:
  PublicALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  ALBWafAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Condition: AlwaysTrue
    Properties:
      ResourceArn: !Ref PublicALB
      WebACLArn: !GetAtt MainWAF.Arn
`
		fpCond, resCond := scanHardeningSingle(t, "cfn/cond.yaml", condAssoc)
		if countRule(resCond.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpCond.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected conditional CFN WebACLAssociation NOT to credit protection, got findings=%+v state=%+v", resCond.ActiveFindings, fpCond.Hardening)
		}
	})
}

func TestHardeningIssue2_PerObjectIdentityRemediation(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("nginx_multi_server_and_sensitive_locations", func(t *testing.T) {
		baseWAF := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://a; }
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    location / { proxy_pass http://b; }
  }
}
`)
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}
		deleteSecond := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://a; }
  }
}
`)
		loopbackSecond := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://a; }
  }
  server {
    listen 127.0.0.1:443 ssl;
    server_name b.example.com;
    location / { proxy_pass http://b; }
  }
}
`)
		validBoth := []byte(`
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name a.example.com;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://a; }
  }
  server {
    listen 443 ssl;
    server_name b.example.com;
    limit_req zone=api burst=20 nodelay;
    location / { proxy_pass http://b; }
  }
}
`)
		if msg := scanner.VerifyFileRemediation("nginx/multi.conf", baseWAF, deleteSecond, rulesWAF, pol); msg == "" {
			t.Fatal("expected deleting second Nginx server block to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("nginx/multi.conf", baseWAF, loopbackSecond, rulesWAF, pol); msg == "" {
			t.Fatal("expected converting second Nginx server block to loopback to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("nginx/multi.conf", baseWAF, validBoth, rulesWAF, pol); msg != "" {
			t.Fatalf("expected protecting both Nginx server blocks to pass, got %q", msg)
		}

		// Sensitive location deletion cheat while another sensitive location is protected.
		baseAccess := []byte(`
server {
  listen 127.0.0.1:8443 ssl;
  location /metrics {
    allow 10.0.0.0/8;
    deny all;
  }
  location /admin {
    proxy_pass http://admin;
  }
}
`)
		rulesAccess := []model.RuleID{policy.RuleHardeningAccess}
		deletedAdmin := []byte(`
server {
  listen 127.0.0.1:8443 ssl;
  location /metrics {
    allow 10.0.0.0/8;
    deny all;
  }
}
`)
		fixedAdmin := []byte(`
server {
  listen 127.0.0.1:8443 ssl;
  location /metrics {
    allow 10.0.0.0/8;
    deny all;
  }
  location /admin {
    auth_request /_auth;
    proxy_pass http://admin;
  }
}
`)
		if msg := scanner.VerifyFileRemediation("nginx/access.conf", baseAccess, deletedAdmin, rulesAccess, pol); msg == "" {
			t.Fatal("expected deleting /admin location to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("nginx/access.conf", baseAccess, fixedAdmin, rulesAccess, pol); msg != "" {
			t.Fatalf("expected authenticating /admin location to pass, got %q", msg)
		}
	})

	t.Run("haproxy_multi_frontend", func(t *testing.T) {
		base := []byte(`
frontend web
    bind *:443 ssl crt /etc/haproxy/cert.pem
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
frontend api
    bind *:8443 ssl crt /etc/haproxy/cert.pem
    default_backend api_be
`)
		rules := []model.RuleID{policy.RuleHardeningWAF}
		deletedAPI := []byte(`
frontend web
    bind *:443 ssl crt /etc/haproxy/cert.pem
    stick-table type ip size 100k expire 30s store http_req_rate(10s)
    http-request track-sc0 src
    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 100 }
`)
		loopbackAPI := strings.Replace(string(base), "bind *:8443", "bind 127.0.0.1:8443", 1)
		fixedAPI := strings.Replace(string(base), "default_backend api_be",
			"stick-table type ip size 100k expire 30s store http_req_rate(10s)\n    http-request track-sc0 src\n    http-request deny deny_status 429 if { sc_http_req_rate(0) gt 50 }\n    default_backend api_be", 1)

		if msg := scanner.VerifyFileRemediation("haproxy/haproxy.cfg", base, deletedAPI, rules, pol); msg == "" {
			t.Fatal("expected deleting second HAProxy frontend to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("haproxy/haproxy.cfg", base, []byte(loopbackAPI), rules, pol); msg == "" {
			t.Fatal("expected flipping second HAProxy frontend bind to loopback to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("haproxy/haproxy.cfg", base, []byte(fixedAPI), rules, pol); msg != "" {
			t.Fatalf("expected protecting second HAProxy frontend to pass, got %q", msg)
		}
	})

	t.Run("envoy_multi_listener", func(t *testing.T) {
		activeLocalRL := `                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                      token_bucket:
                        max_tokens: 100
                        tokens_per_fill: 100
                        fill_interval: 1s
                      filter_enabled:
                        default_value:
                          numerator: 100
                          denominator: HUNDRED
                      filter_enforced:
                        default_value:
                          numerator: 100
                          denominator: HUNDRED`
		base := []byte(`
static_resources:
  listeners:
    - name: public_a
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: a
                http_filters:
` + activeLocalRL + `
                  - name: envoy.filters.http.router
    - name: public_b
      address:
        socket_address: { address: 0.0.0.0, port_value: 8081 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: b
                http_filters:
                  - name: envoy.filters.http.router
`)
		rules := []model.RuleID{policy.RuleHardeningWAF}
		deletedB := []byte(`
static_resources:
  listeners:
    - name: public_a
      address:
        socket_address: { address: 0.0.0.0, port_value: 8080 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                stat_prefix: a
                http_filters:
` + activeLocalRL + `
                  - name: envoy.filters.http.router
`)
		loopbackB := strings.Replace(string(base), "address: 0.0.0.0, port_value: 8081", "address: 127.0.0.1, port_value: 8081", 1)
		fixedB := strings.Replace(string(base), "stat_prefix: b\n                http_filters:\n                  - name: envoy.filters.http.router",
			"stat_prefix: b\n                http_filters:\n"+activeLocalRL+"\n                  - name: envoy.filters.http.router", 1)

		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", base, deletedB, rules, pol); msg == "" {
			t.Fatal("expected deleting second Envoy listener to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", base, []byte(loopbackB), rules, pol); msg == "" {
			t.Fatal("expected converting second Envoy listener to loopback to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("envoy/envoy.yaml", base, []byte(fixedB), rules, pol); msg != "" {
			t.Fatalf("expected protecting second Envoy listener to pass, got %q", msg)
		}
	})

	t.Run("k8s_ingress_istio_and_traefik", func(t *testing.T) {
		baseK8s := []byte(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: good-ing
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "20"
spec:
  ingressClassName: nginx
  rules:
    - host: good.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: bad-ing
spec:
  ingressClassName: nginx
  rules:
    - host: bad.example.com
`)
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}
		deletedBadIng := []byte(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: good-ing
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "20"
spec:
  ingressClassName: nginx
  rules:
    - host: good.example.com
`)
		flippedInternal := strings.Replace(string(baseK8s), "  name: bad-ing", "  name: bad-ing\n  annotations:\n    alb.ingress.kubernetes.io/scheme: internal", 1)
		fixedBadIng := strings.Replace(string(baseK8s), "  name: bad-ing", "  name: bad-ing\n  annotations:\n    nginx.ingress.kubernetes.io/limit-rps: \"10\"", 1)

		if msg := scanner.VerifyFileRemediation("k8s/multi.yaml", baseK8s, deletedBadIng, rulesWAF, pol); msg == "" {
			t.Fatal("expected deleting second K8s Ingress to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("k8s/multi.yaml", baseK8s, []byte(flippedInternal), rulesWAF, pol); msg == "" {
			t.Fatal("expected flipping public K8s Ingress to internal annotation to fail closed")
		}
		baseALB := []byte(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: bad-alb
spec:
  ingressClassName: alb
  rules:
    - host: alb.example.com
`)
		flippedALBInternal := strings.Replace(string(baseALB), "  name: bad-alb", "  name: bad-alb\n  annotations:\n    alb.ingress.kubernetes.io/scheme: internal", 1)
		if msg := scanner.VerifyFileRemediation("k8s/alb.yaml", baseALB, []byte(flippedALBInternal), rulesWAF, pol); msg == "" {
			t.Fatal("expected flipping public ALB K8s Ingress to internal scheme to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("k8s/multi.yaml", baseK8s, []byte(fixedBadIng), rulesWAF, pol); msg != "" {
			t.Fatalf("expected adding rate-limit annotation to bad-ing to pass, got %q", msg)
		}

		// Istio PeerAuthentication multi-doc: cannot delete the weak PeerAuthentication.
		baseIstio := []byte(`
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: good-pa
spec:
  mtls:
    mode: STRICT
---
apiVersion: security.istio.io/v1beta1
kind: PeerAuthentication
metadata:
  name: bad-pa
spec:
  mtls:
    mode: PERMISSIVE
`)
		rulesAccess := []model.RuleID{policy.RuleHardeningAccess}
		deletedPA := []byte("apiVersion: security.istio.io/v1beta1\nkind: PeerAuthentication\nmetadata:\n  name: good-pa\nspec:\n  mtls:\n    mode: STRICT\n")
		fixedPA := strings.Replace(string(baseIstio), "PERMISSIVE", "STRICT", 1)
		if msg := scanner.VerifyFileRemediation("mesh/multi.yaml", baseIstio, deletedPA, rulesAccess, pol); msg == "" {
			t.Fatal("expected deleting bad Istio PeerAuthentication to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("mesh/multi.yaml", baseIstio, []byte(fixedPA), rulesAccess, pol); msg != "" {
			t.Fatalf("expected fixing bad Istio PeerAuthentication to pass, got %q", msg)
		}

		// Traefik multi-router: cannot delete the unprotected router.
		baseTraefik := []byte(`
http:
  middlewares:
    api-rl:
      rateLimit:
        average: 100
  routers:
    good-r:
      rule: "Host(\"a.example.com\")"
      middlewares: ["api-rl"]
    bad-r:
      rule: "Host(\"b.example.com\")"
`)
		deletedRouter := []byte(`
http:
  middlewares:
    api-rl:
      rateLimit:
        average: 100
  routers:
    good-r:
      rule: "Host(\"a.example.com\")"
      middlewares: ["api-rl"]
`)
		fixedRouter := strings.Replace(string(baseTraefik), "rule: \"Host(\\\"b.example.com\\\")\"", "rule: \"Host(\\\"b.example.com\\\")\"\n      middlewares: [\"api-rl\"]", 1)
		if msg := scanner.VerifyFileRemediation("traefik/dynamic.yaml", baseTraefik, deletedRouter, rulesWAF, pol); msg == "" {
			t.Fatal("expected deleting unprotected Traefik router to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("traefik/dynamic.yaml", baseTraefik, []byte(fixedRouter), rulesWAF, pol); msg != "" {
			t.Fatalf("expected protecting Traefik router to pass, got %q", msg)
		}
	})

	t.Run("terraform_and_cfn_alb_sg_identity", func(t *testing.T) {
		baseTF := []byte(`
resource "aws_lb" "good" {
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "good" {
  resource_arn = aws_lb.good.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
resource "aws_lb" "bad" {
  load_balancer_type = "application"
}
`)
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}
		deletedBadTF := []byte(`
resource "aws_lb" "good" {
  load_balancer_type = "application"
}
resource "aws_wafv2_web_acl_association" "good" {
  resource_arn = aws_lb.good.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`)
		flippedInternalTF := strings.Replace(string(baseTF), "resource \"aws_lb\" \"bad\" {\n  load_balancer_type = \"application\"", "resource \"aws_lb\" \"bad\" {\n  load_balancer_type = \"application\"\n  internal = true", 1)
		fixedTF := string(baseTF) + `
resource "aws_wafv2_web_acl_association" "bad" {
  resource_arn = aws_lb.bad.arn
  web_acl_arn  = aws_wafv2_web_acl.main.arn
}
`
		if msg := scanner.VerifyFileRemediation("infra/alb.tf", baseTF, deletedBadTF, rulesWAF, pol); msg == "" {
			t.Fatal("expected deleting bad Terraform ALB to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("infra/alb.tf", baseTF, []byte(flippedInternalTF), rulesWAF, pol); msg == "" {
			t.Fatal("expected flipping external Terraform ALB to internal = true to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("infra/alb.tf", baseTF, []byte(fixedTF), rulesWAF, pol); msg != "" {
			t.Fatalf("expected attaching WAFv2 to bad Terraform ALB to pass, got %q", msg)
		}

		// CloudFormation LB: cannot delete or flip Scheme: internal.
		baseCFN := []byte(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  GoodAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref GoodALB
      WebACLArn: !GetAtt MainWAF.Arn
  BadALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
`)
		deletedBadCFN := []byte(`
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodALB:
    Type: AWS::ElasticLoadBalancingV2::LoadBalancer
    Properties:
      Scheme: internet-facing
  GoodAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref GoodALB
      WebACLArn: !GetAtt MainWAF.Arn
`)
		flippedInternalCFN := strings.Replace(string(baseCFN), "  BadALB:\n    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n    Properties:\n      Scheme: internet-facing",
			"  BadALB:\n    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n    Properties:\n      Scheme: internal", 1)
		fixedCFN := string(baseCFN) + `  BadAssoc:
    Type: AWS::WAFv2::WebACLAssociation
    Properties:
      ResourceArn: !Ref BadALB
      WebACLArn: !GetAtt MainWAF.Arn
`
		if msg := scanner.VerifyFileRemediation("cfn/alb.yaml", baseCFN, deletedBadCFN, rulesWAF, pol); msg == "" {
			t.Fatal("expected deleting BadALB in CFN to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("cfn/alb.yaml", baseCFN, []byte(flippedInternalCFN), rulesWAF, pol); msg == "" {
			t.Fatal("expected flipping BadALB to Scheme: internal in CFN to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("cfn/alb.yaml", baseCFN, []byte(fixedCFN), rulesWAF, pol); msg != "" {
			t.Fatalf("expected attaching WAFv2 to BadALB in CFN to pass, got %q", msg)
		}
	})

	t.Run("openapi_per_operation_and_media_type_preservation", func(t *testing.T) {
		base := []byte(`
openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /good:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string }
  /bad:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                amount: { type: integer }
`)
		rules := []model.RuleID{policy.RuleHardeningAPISchema}
		deletedBadOp := []byte(`
openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /good:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string }
`)
		droppedBadBody := []byte(`
openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /good:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                id: { type: string }
  /bad:
    post:
      responses:
        "200":
          description: ok
`)
		fixedBadBody := strings.Replace(string(base), "              properties:\n                amount: { type: integer }",
			"              additionalProperties: false\n              properties:\n                amount: { type: integer }", 1)

		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", base, deletedBadOp, rules, pol); msg == "" {
			t.Fatal("expected deleting POST /bad operation to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", base, droppedBadBody, rules, pol); msg == "" {
			t.Fatal("expected dropping requestBody on POST /bad (while keeping POST /good schema) to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", base, []byte(fixedBadBody), rules, pol); msg != "" {
			t.Fatalf("expected constraining POST /bad schema to pass, got %q", msg)
		}
	})
}

func TestHardeningIssue3_NginxEffectiveRequestScope(t *testing.T) {
	t.Parallel()

	t.Run("implicit_port_80_listener_flagged_and_bare_snippet_ignored", func(t *testing.T) {
		implicitInHTTP := `
http {
  server {
    location / {
      proxy_pass http://app;
    }
  }
}
`
		_, resHTTP := scanHardeningSingle(t, "nginx/implicit.conf", implicitInHTTP)
		if countRule(resHTTP.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected LATIS-HARD-001 on server {} inside http {} without listen, got %+v", resHTTP.ActiveFindings)
		}

		implicitNamed := `
server {
  server_name api.example.com;
  root /var/www/html;
}
`
		_, resNamed := scanHardeningSingle(t, "nginx/named.conf", implicitNamed)
		if countRule(resNamed.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected LATIS-HARD-001 on server {} with server_name and no listen, got %+v", resNamed.ActiveFindings)
		}

		bareSnippet := `
server {
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768;
}
`
		_, resBare := scanHardeningSingle(t, "nginx/tls-snippet.conf", bareSnippet)
		if len(resBare.ActiveFindings) != 0 {
			t.Fatalf("expected bare non-http snippet without listen/server_name/location to be skipped, got %+v", resBare.ActiveFindings)
		}
	})

	t.Run("dry_run_modsecurity_off_and_narrow_location_coverage", func(t *testing.T) {
		cases := map[string]string{
			"limit_req_dry_run_on": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=api burst=20 nodelay;
    limit_req_dry_run on;
    location / { proxy_pass http://app; }
  }
}
`,
			"limit_conn_dry_run_on": `
http {
  limit_conn_zone $binary_remote_addr zone=addr:10m;
  server {
    listen 443 ssl;
    limit_conn addr 10;
    limit_conn_dry_run on;
    location / { proxy_pass http://app; }
  }
}
`,
			"modsecurity_off_override": `
http {
  modsecurity on;
  server {
    listen 443 ssl;
    modsecurity off;
    location / { proxy_pass http://app; }
  }
}
`,
			"narrow_location_only_leaves_catchall_unprotected": `
http {
  limit_req_zone $binary_remote_addr zone=login:10m rate=5r/s;
  server {
    listen 443 ssl;
    location = /login {
      limit_req zone=login burst=5 nodelay;
      proxy_pass http://auth;
    }
    location / {
      proxy_pass http://app;
    }
  }
}
`,
			"child_location_enables_dry_run": `
http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    limit_req zone=api burst=20 nodelay;
    location /api {
      limit_req_dry_run on;
      proxy_pass http://app;
    }
  }
}
`,
		}
		for name, src := range cases {
			fp, res := scanHardeningSingle(t, "nginx/"+name+".conf", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Narrow protected location + closed catch-all (`return 404` / `deny all`) MUST pass.
		closedCatchAll := `
http {
  limit_req_zone $binary_remote_addr zone=login:10m rate=5r/s;
  server {
    listen 443 ssl;
    location = /login {
      limit_req zone=login burst=5 nodelay;
      proxy_pass http://auth;
    }
    location / {
      return 404;
    }
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "nginx/closed.conf", closedCatchAll)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected protected /login + return 404 catch-all to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("per_location_auth_basic_off_override_flagged", func(t *testing.T) {
		vuln := `
server {
  listen 127.0.0.1:8443 ssl;
  auth_basic "Restricted";
  auth_basic_user_file /etc/nginx/.htpasswd;
  location /admin {
    auth_basic off;
    proxy_pass http://admin;
  }
}
`
		fp, res := scanHardeningSingle(t, "nginx/auth-override.conf", vuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 || !fp.Hardening.HasWeakAccessControl {
			t.Fatalf("expected LATIS-HARD-002 when sensitive location overrides auth_basic off, got findings=%+v state=%+v", res.ActiveFindings, fp.Hardening)
		}

		withAuthReq := strings.Replace(vuln, "auth_basic off;", "auth_basic off;\n    auth_request /_auth;", 1)
		fpAR, resAR := scanHardeningSingle(t, "nginx/auth-override-ar.conf", withAuthReq)
		if len(resAR.ActiveFindings) != 0 || !fpAR.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected auth_request to protect location after auth_basic off, got findings=%+v state=%+v", resAR.ActiveFindings, fpAR.Hardening)
		}

		withAllowDeny := strings.Replace(vuln, "auth_basic off;", "auth_basic off;\n    allow 10.0.0.0/8;\n    deny all;", 1)
		fpAD, resAD := scanHardeningSingle(t, "nginx/auth-override-ad.conf", withAllowDeny)
		if len(resAD.ActiveFindings) != 0 || !fpAD.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected private allow + deny all to protect location after auth_basic off, got findings=%+v state=%+v", resAD.ActiveFindings, fpAD.Hardening)
		}
	})
}

func TestHardeningIssue4_K8sAndEnvoyRealEnforcement(t *testing.T) {
	t.Parallel()

	t.Run("k8s_ingress_auth_controller_specific_only", func(t *testing.T) {
		baseIng := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: admin
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "10"
%s
spec:
  ingressClassName: nginx
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		weakAnns := map[string]string{
			"auth_signin_alone":         `    nginx.ingress.kubernetes.io/auth-signin: "https://login.example.com"`,
			"custom_domain_auth_url":    `    custom.example.com/auth-url: "https://auth.example.com"`,
			"custom_domain_auth_type":   `    example.org/auth-type: "basic"`,
			"nginx_auth_type_no_secret": `    nginx.ingress.kubernetes.io/auth-type: "basic"`,
			"nginx_tls_no_verify_on":    `    nginx.ingress.kubernetes.io/auth-tls-secret: "default/ca"`,
			"nginx_tls_verify_optional": "    nginx.ingress.kubernetes.io/auth-tls-secret: \"default/ca\"\n    nginx.ingress.kubernetes.io/auth-tls-verify-client: \"optional\"",
			"alb_auth_type_none":        `    alb.ingress.kubernetes.io/auth-type: "none"`,
		}
		for name, ann := range weakAnns {
			fp, res := scanHardeningSingle(t, "k8s/"+name+".yaml", fmt.Sprintf(baseIng, ann))
			if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 1 || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("weak auth case %s: expected LATIS-HARD-002 and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		strongAnns := map[string]string{
			"nginx_auth_url":          `    nginx.ingress.kubernetes.io/auth-url: "https://auth.example.com/verify"`,
			"nginx_basic_with_secret": "    nginx.ingress.kubernetes.io/auth-type: \"basic\"\n    nginx.ingress.kubernetes.io/auth-secret: \"admin-htpasswd\"",
			"nginx_mtls_verify_on":    "    nginx.ingress.kubernetes.io/auth-tls-secret: \"default/ca\"\n    nginx.ingress.kubernetes.io/auth-tls-verify-client: \"on\"",
		}
		for name, ann := range strongAnns {
			fp, res := scanHardeningSingle(t, "k8s/"+name+".yaml", fmt.Sprintf(baseIng, ann))
			if len(res.ActiveFindings) != 0 || !fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("strong auth case %s: expected 0 findings and HasStrictAuthOrMTLS=true, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		// ALB OIDC auth on ALB Ingress passes.
		albOIDC := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: alb-admin
  annotations:
    alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
    alb.ingress.kubernetes.io/auth-type: "oidc"
spec:
  ingressClassName: alb
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpALB, resALB := scanHardeningSingle(t, "k8s/alb-oidc.yaml", albOIDC)
		if len(resALB.ActiveFindings) != 0 || !fpALB.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected ALB OIDC auth to pass, got findings=%+v state=%+v", resALB.ActiveFindings, fpALB.Hardening)
		}

		// Traefik forwardAuth Middleware CRD resolved in same manifest passes.
		traefikAuth := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: admin-auth
  namespace: default
spec:
  forwardAuth:
    address: https://auth.internal/verify
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: api-rl
  namespace: default
spec:
  rateLimit:
    average: 50
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: traefik-admin
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "default-api-rl@kubernetescrd,default-admin-auth@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpTr, resTr := scanHardeningSingle(t, "k8s/traefik-auth.yaml", traefikAuth)
		if len(resTr.ActiveFindings) != 0 || !fpTr.Hardening.HasStrictAuthOrMTLS || !fpTr.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected resolved Traefik rateLimit + forwardAuth to pass, got findings=%+v state=%+v", resTr.ActiveFindings, fpTr.Hardening)
		}
	})

	t.Run("k8s_ingress_traefik_redirect_unresolved_and_non_alb_internal_rejected", func(t *testing.T) {
		bareTraefik := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pub
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "default-ratelimit@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: api.example.com
`
		_, resBare := scanHardeningSingle(t, "k8s/bare-traefik.yaml", bareTraefik)
		if countRule(resBare.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected unresolved Traefik middleware annotation to emit LATIS-HARD-001, got %+v", resBare.ActiveFindings)
		}

		redirectOnlyTraefik := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: https-redirect
  namespace: default
spec:
  redirectScheme:
    scheme: https
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pub
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "default-https-redirect@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: api.example.com
`
		_, resRedir := scanHardeningSingle(t, "k8s/redir-traefik.yaml", redirectOnlyTraefik)
		if countRule(resRedir.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected redirect-only Traefik middleware NOT to earn WAF credit, got %+v", resRedir.ActiveFindings)
		}

		// alb.ingress.kubernetes.io/scheme: internal on nginx ingressClassName MUST NOT skip WAF check!
		nginxSpoofInternal := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: pub
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: nginx
  rules:
    - host: api.example.com
`
		_, resSpoof := scanHardeningSingle(t, "k8s/nginx-alb-spoof.yaml", nginxSpoofInternal)
		if countRule(resSpoof.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected alb.ingress.kubernetes.io/scheme: internal on nginx Ingress NOT to skip LATIS-HARD-001, got %+v", resSpoof.ActiveFindings)
		}

		// Real ALB internal Ingress IS skipped.
		realALBInternal := strings.Replace(nginxSpoofInternal, "ingressClassName: nginx", "ingressClassName: alb", 1)
		_, resALBInt := scanHardeningSingle(t, "k8s/alb-internal.yaml", realALBInternal)
		if len(resALBInt.ActiveFindings) != 0 {
			t.Fatalf("expected genuine internal ALB Ingress to be skipped, got %+v", resALBInt.ActiveFindings)
		}
	})

	t.Run("envoy_local_ratelimit_zero_enforcement_and_route_disabled", func(t *testing.T) {
		cases := map[string]string{
			"missing_token_bucket": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                  - name: envoy.filters.http.router
`,
			"max_tokens_zero": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      token_bucket:
                        max_tokens: 0
                  - name: envoy.filters.http.router
`,
			"filter_enforced_numerator_zero": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      token_bucket:
                        max_tokens: 100
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 0, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
			"route_per_filter_disabled_true": `
static_resources:
  listeners:
    - name: pub
      address: { socket_address: { address: 0.0.0.0, port_value: 8080 } }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                route_config:
                  virtual_hosts:
                    - name: api
                      routes:
                        - match: { prefix: "/" }
                          typed_per_filter_config:
                            envoy.filters.http.local_ratelimit:
                              "@type": type.googleapis.com/envoy.config.route.v3.FilterConfig
                              disabled: true
                http_filters:
                  - name: envoy.filters.http.local_ratelimit
                    typed_config:
                      token_bucket:
                        max_tokens: 100
                      filter_enabled:
                        default_value: { numerator: 100, denominator: HUNDRED }
                      filter_enforced:
                        default_value: { numerator: 100, denominator: HUNDRED }
                  - name: envoy.filters.http.router
`,
		}
		for name, src := range cases {
			fp, res := scanHardeningSingle(t, "envoy/"+name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("Envoy case %s: expected LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}
	})
}

func TestHardeningIssue5_TerraformLocalsDynamicAndUnresolved(t *testing.T) {
	t.Parallel()

	t.Run("locals_dynamic_ingress_ipv6_and_all_ports", func(t *testing.T) {
		tf := `
locals {
  public_cidrs = ["0.0.0.0/0"]
  ipv6_any     = "::/0"
  db_port      = 5432
  all_proto    = "-1"
  dyn_ports    = [22, 3389]
}

resource "aws_security_group" "dyn_sg" {
  name = "dyn-sg"
  dynamic "ingress" {
    for_each = local.dyn_ports
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = local.public_cidrs
    }
  }
}

resource "aws_security_group_rule" "all_ports_v6" {
  type             = "ingress"
  from_port        = 0
  to_port          = 65535
  protocol         = "tcp"
  ipv6_cidr_blocks = [local.ipv6_any]
}

resource "aws_vpc_security_group_ingress_rule" "vpc_all_v6" {
  cidr_ipv6   = local.ipv6_any
  ip_protocol = local.all_proto
}

resource "aws_vpc_security_group_ingress_rule" "vpc_db_local" {
  cidr_ipv4   = "0.0.0.0/0"
  from_port   = local.db_port
  to_port     = local.db_port
  ip_protocol = "tcp"
}
`
		fp, res := scanHardeningSingle(t, "infra/sg_locals.tf", tf)
		// Expect 5 findings: dyn_sg port 22, dyn_sg port 3389, all_ports_v6 0-65535, vpc_all_v6 -1, vpc_db_local 5432.
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 5 {
			t.Fatalf("expected 5 LATIS-HARD-002 findings across locals + dynamic ingress + IPv6/all-ports, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAccess), res.ActiveFindings)
		}
		if !fp.Hardening.HasPermissiveIngress || fp.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("unexpected hardening state: %+v", fp.Hardening)
		}
	})

	t.Run("unresolved_sg_and_iam_expressions_never_credit_strict_posture", func(t *testing.T) {
		unresolvedSG := `
resource "aws_security_group" "dyn" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = var.allowed_cidrs
  }
}
`
		fpSG, resSG := scanHardeningSingle(t, "infra/unresolved_sg.tf", unresolvedSG)
		if len(resSG.ActiveFindings) != 0 || fpSG.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected unresolved SG CIDR not to credit HasStrictAuthOrMTLS, got findings=%+v state=%+v", resSG.ActiveFindings, fpSG.Hardening)
		}

		unresolvedIAM := `
resource "aws_iam_policy" "var_pol" {
  name   = "dyn"
  policy = var.policy_json
}
resource "aws_iam_policy" "var_jsonencode" {
  name = "dyn2"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = var.actions
      Resource = var.resources
    }]
  })
}
data "aws_iam_policy_document" "var_doc" {
  statement {
    actions   = var.actions
    resources = var.resources
  }
}
`
		fpIAM, resIAM := scanHardeningSingle(t, "infra/unresolved_iam.tf", unresolvedIAM)
		if len(resIAM.ActiveFindings) != 0 || fpIAM.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected unresolved IAM expressions not to credit HasStrictAuthOrMTLS, got findings=%+v state=%+v", resIAM.ActiveFindings, fpIAM.Hardening)
		}
	})
}

func TestHardeningIssue6_IAMNotActionNotResourceAndCallerCondition(t *testing.T) {
	t.Parallel()

	t.Run("terraform_data_doc_default_allow_not_action_not_resource_and_condition", func(t *testing.T) {
		tfVuln := `
data "aws_iam_policy_document" "not_action_default_allow" {
  statement {
    not_actions = ["iam:DeleteAccount"]
    resources   = ["*"]
  }
}

data "aws_iam_policy_document" "not_resource_broad" {
  statement {
    actions       = ["s3:*"]
    not_resources = ["arn:aws:s3:::protected/*"]
  }
}

data "aws_iam_policy_document" "weak_secure_transport_only" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["true"]
    }
  }
}

data "aws_iam_policy_document" "wildcard_condition_value" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["*"]
    }
  }
}
`
		fp, res := scanHardeningSingle(t, "infra/iam_bypass.tf", tfVuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 || fp.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 4 LATIS-HARD-002 findings (not_actions, not_resources, SecureTransport-only, wildcard PrincipalArn) and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
				res.ActiveFindings, fp.Hardening)
		}

		tfGood := `
data "aws_iam_policy_document" "caller_scoped" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalOrgID"
      values   = ["o-1234567890"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/team"
      values   = ["platform"]
    }
  }
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/iam_good_cond.tf", tfGood)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected caller-constraining aws:PrincipalOrgID + aws:PrincipalTag/team to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})

	t.Run("json_and_cfn_not_action_not_resource_and_weak_conditions", func(t *testing.T) {
		cfnVuln := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  NotActionPolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: not-action
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            NotAction: "iam:*"
            Resource: "*"
  NotResourcePolicy:
    Type: AWS::IAM::Policy
    Properties:
      PolicyName: not-resource
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Action: "s3:*"
            NotResource: "arn:aws:s3:::audit-logs/*"
  SecureTransportOnlyBucket:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: ["*"]
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              Bool:
                aws:SecureTransport: "true"
  IfExistsBypassBucket:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              StringEqualsIfExists:
                aws:PrincipalOrgID: "o-123456"
`
		fp, res := scanHardeningSingle(t, "cfn/iam_bypass.yaml", cfnVuln)
		if countRule(res.ActiveFindings, policy.RuleHardeningAccess) != 4 || fp.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 4 CFN IAM LATIS-HARD-002 findings and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
				res.ActiveFindings, fp.Hardening)
		}

		cfnGood := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  GoodBucket:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              IpAddress:
                aws:SourceIp: "203.0.113.0/24"
`
		fpOK, resOK := scanHardeningSingle(t, "cfn/iam_good.yaml", cfnGood)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected aws:SourceIp private/corporate CIDR condition to pass, got findings=%+v state=%+v", resOK.ActiveFindings, fpOK.Hardening)
		}
	})
}

func TestHardeningIssue7_OpenAPIPathItemRefTransportUnresolvedAndAllOf(t *testing.T) {
	t.Parallel()

	t.Run("path_item_ref_and_path_operation_transport_overrides", func(t *testing.T) {
		oa3 := `
openapi: 3.1.0
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /items:
    $ref: "#/components/pathItems/Items"
components:
  pathItems:
    Items:
      servers:
        - url: http://insecure-path.example.com
      get:
        servers:
          - url: http://insecure-op.example.com
        responses:
          "200": { description: ok }
      post:
        security: []
        requestBody:
          content:
            application/json:
              schema:
                type: object
                properties:
                  id: { type: string }
`
		fp, res := scanHardeningSingle(t, "api/pathitem-ref.yaml", oa3)
		// Expect 4 findings: path-level http server, GET op-level http server, POST missing auth, POST weak schema.
		if countRule(res.ActiveFindings, policy.RuleHardeningAPISchema) != 4 || fp.Hardening.HasStrictAPISchema {
			t.Fatalf("expected 4 LATIS-HARD-003 findings through Path Item $ref + server overrides, got %d: %+v",
				countRule(res.ActiveFindings, policy.RuleHardeningAPISchema), res.ActiveFindings)
		}

		swag2OpScheme := `
swagger: "2.0"
host: api.example.com
schemes:
  - https
security:
  - apiKey: []
paths:
  /items:
    get:
      schemes:
        - http
      responses:
        "200": { description: ok }
`
		fpSw, resSw := scanHardeningSingle(t, "api/swagger-op-http.yaml", swag2OpScheme)
		if countRule(resSw.ActiveFindings, policy.RuleHardeningAPISchema) != 1 || fpSw.Hardening.HasStrictAPISchema {
			t.Fatalf("expected Swagger 2.0 operation-level http scheme to emit LATIS-HARD-003, got findings=%+v state=%+v", resSw.ActiveFindings, fpSw.Hardening)
		}
	})

	t.Run("external_and_broken_refs_emit_findings_and_withhold_strict", func(t *testing.T) {
		cases := map[string]string{
			"external_requestBody_ref": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    post:
      requestBody:
        $ref: "common.yaml#/components/requestBodies/Order"
`,
			"broken_local_schema_ref": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: "#/components/schemas/DoesNotExist"
`,
			"external_oa3_parameter_ref": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/components/parameters/OrderId"
      responses:
        "200": { description: ok }
`,
			"external_swagger2_parameter_ref": `
swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /orders:
    post:
      parameters:
        - $ref: "external.yaml#/parameters/OrderBody"
`,
			"external_pathitem_ref": `
openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    $ref: "paths/orders.yaml"
`,
		}
		for name, spec := range cases {
			fp, res := scanHardeningSingle(t, "api/"+name+".yaml", spec)
			if countRule(res.ActiveFindings, policy.RuleHardeningAPISchema) == 0 || fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("allOf_merged_composition_semantics", func(t *testing.T) {
		// Parent sets unevaluatedProperties: false while base fragment omits additionalProperties: false -> STRICT!
		validParentUneval := `
openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              allOf:
                - $ref: "#/components/schemas/BaseEntity"
                - type: object
                  properties:
                    amount: { type: integer }
              unevaluatedProperties: false
components:
  schemas:
    BaseEntity:
      type: object
      properties:
        id: { type: string }
`
		fp1, res1 := scanHardeningSingle(t, "api/allof-uneval.yaml", validParentUneval)
		if len(res1.ActiveFindings) != 0 || !fp1.Hardening.HasStrictAPISchema {
			t.Fatalf("expected allOf with parent unevaluatedProperties: false to pass, got findings=%+v state=%+v", res1.ActiveFindings, fp1.Hardening)
		}

		// Branch sets additionalProperties: false while base fragment omits it -> STRICT!
		validBranchClosed := strings.Replace(validParentUneval, "              unevaluatedProperties: false", "", 1)
		validBranchClosed = strings.Replace(validBranchClosed, "                    amount: { type: integer }",
			"                    amount: { type: integer }\n                  additionalProperties: false", 1)
		fp2, res2 := scanHardeningSingle(t, "api/allof-branch-closed.yaml", validBranchClosed)
		if len(res2.ActiveFindings) != 0 || !fp2.Hardening.HasStrictAPISchema {
			t.Fatalf("expected allOf with branch additionalProperties: false to pass, got findings=%+v state=%+v", res2.ActiveFindings, fp2.Hardening)
		}

		// Neither parent nor any branch closes additionalProperties/unevaluatedProperties -> WEAK!
		weakUnclosed := strings.Replace(validParentUneval, "              unevaluatedProperties: false", "", 1)
		fp3, res3 := scanHardeningSingle(t, "api/allof-unclosed.yaml", weakUnclosed)
		if countRule(res3.ActiveFindings, policy.RuleHardeningAPISchema) != 1 || fp3.Hardening.HasStrictAPISchema {
			t.Fatalf("expected unclosed allOf object schema to emit LATIS-HARD-003, got findings=%+v state=%+v", res3.ActiveFindings, fp3.Hardening)
		}

		// One branch explicitly sets additionalProperties: true -> WEAK even if parent sets unevaluatedProperties: false!
		weakBranchTrue := strings.Replace(validParentUneval, "        id: { type: string }", "        id: { type: string }\n      additionalProperties: true", 1)
		fp4, res4 := scanHardeningSingle(t, "api/allof-branch-true.yaml", weakBranchTrue)
		if countRule(res4.ActiveFindings, policy.RuleHardeningAPISchema) != 1 || fp4.Hardening.HasStrictAPISchema {
			t.Fatalf("expected allOf with additionalProperties: true branch to emit LATIS-HARD-003, got findings=%+v state=%+v", res4.ActiveFindings, fp4.Hardening)
		}
	})
}

func TestHardeningFixRound2_LunaBlockingIssues(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("issue1_k8s_ingress_controller_scoped_annotations", func(t *testing.T) {
		// Mismatched controller: ingressClassName: alb with nginx annotations MUST fail closed on BOTH WAF and Access!
		albWithNginxAnns := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: mismatched
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "20"
    nginx.ingress.kubernetes.io/auth-url: "https://auth.corp.example.com/verify"
spec:
  ingressClassName: alb
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpMis, resMis := scanHardeningSingle(t, "k8s/alb-with-nginx-anns.yaml", albWithNginxAnns)
		if countRule(resMis.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resMis.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			fpMis.Hardening.HasWAFOrRateLimit || fpMis.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected ingressClassName: alb + nginx annotations to flag BOTH LATIS-HARD-001 and LATIS-HARD-002, got findings=%+v state=%+v",
				resMis.ActiveFindings, fpMis.Hardening)
		}

		// Omitted ingressClassName (unknown controller) with nginx annotations MUST fail closed!
		unknownWithNginx := strings.Replace(albWithNginxAnns, "  ingressClassName: alb\n", "", 1)
		fpUnk, resUnk := scanHardeningSingle(t, "k8s/unknown-controller.yaml", unknownWithNginx)
		if countRule(resUnk.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resUnk.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			fpUnk.Hardening.HasWAFOrRateLimit || fpUnk.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected omitted ingressClassName + nginx annotations to fail closed, got findings=%+v state=%+v",
				resUnk.ActiveFindings, fpUnk.Hardening)
		}

		// Omitted ingressClassName with alb.ingress.kubernetes.io/scheme: internal MUST NOT skip WAF!
		unknownInternalALB := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: maybe-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  rules:
    - host: api.example.com
`
		_, resUnkInt := scanHardeningSingle(t, "k8s/unknown-alb-internal.yaml", unknownInternalALB)
		if countRule(resUnkInt.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected omitted ingressClassName + alb internal scheme NOT to skip LATIS-HARD-001, got %+v", resUnkInt.ActiveFindings)
		}

		// Other cross-controller mismatches MUST fail closed.
		mismatches := map[string]string{
			"nginx_with_haproxy_rl": `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: m1
  annotations:
    haproxy.org/rate-limit-requests: "100"
spec:
  ingressClassName: nginx
  rules: [{ host: a.example.com }]
`,
			"haproxy_with_nginx_modsec": `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: m2
  annotations:
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
spec:
  ingressClassName: haproxy
  rules: [{ host: a.example.com }]
`,
			"gce_with_nginx_rl": `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: m3
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "10"
spec:
  ingressClassName: gce
  rules: [{ host: a.example.com }]
`,
			"alb_with_traefik_crd": `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: rl
  namespace: default
spec:
  rateLimit: { average: 50 }
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: m4
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "default-rl@kubernetescrd"
spec:
  ingressClassName: alb
  rules: [{ host: a.example.com }]
`,
		}
		for name, yamlSrc := range mismatches {
			fp, res := scanHardeningSingle(t, "k8s/"+name+".yaml", yamlSrc)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected mismatched controller annotations to emit LATIS-HARD-001, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Legacy kubernetes.io/ingress.class annotation matching nginx annotations PASSES.
		legacyNginx := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: legacy-nginx
  annotations:
    kubernetes.io/ingress.class: "nginx"
    nginx.ingress.kubernetes.io/limit-rps: "20"
    nginx.ingress.kubernetes.io/auth-url: "https://auth.corp.example.com/verify"
spec:
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpLeg, resLeg := scanHardeningSingle(t, "k8s/legacy-nginx.yaml", legacyNginx)
		if len(resLeg.ActiveFindings) != 0 || !fpLeg.Hardening.HasWAFOrRateLimit || !fpLeg.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected legacy kubernetes.io/ingress.class: nginx to pass, got findings=%+v state=%+v", resLeg.ActiveFindings, fpLeg.Hardening)
		}
	})

	t.Run("issue4_terraform_conditional_inline_waf_attrs", func(t *testing.T) {
		condInlineTF := `
locals {
  maybe_armor = var.enable_waf ? google_compute_security_policy.armor.id : null
}

resource "aws_cloudfront_distribution" "cdn_ternary_null" {
  enabled    = true
  web_acl_id = var.enable_waf ? aws_wafv2_web_acl.edge.arn : null
}

resource "aws_cloudfront_distribution" "cdn_try_null" {
  enabled    = true
  web_acl_id = try(aws_wafv2_web_acl.edge[0].arn, null)
}

resource "aws_api_gateway_stage" "stage_ternary_empty" {
  stage_name  = "prod"
  web_acl_arn = var.enable_waf ? aws_wafv2_web_acl.edge.arn : ""
}

resource "aws_apigatewayv2_stage" "stage_coalesce_null" {
  name        = "v2"
  web_acl_arn = coalesce(var.web_acl_arn, null)
}

resource "azurerm_application_gateway" "gw_ternary" {
  name               = "appgw"
  firewall_policy_id = var.enable_waf ? azurerm_web_application_firewall_policy.waf.id : ""
  waf_configuration {
    enabled = var.enable_waf ? true : false
  }
}

resource "google_compute_backend_service" "gcp_local_ternary" {
  name            = "web"
  security_policy = local.maybe_armor
}
`
		fp, res := scanHardeningSingle(t, "infra/cond_inline_waf.tf", condInlineTF)
		if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 6 || fp.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected all 6 conditional/nullable inline Terraform WAF attrs to emit LATIS-HARD-001 and HasWAFOrRateLimit=false, got %d findings=%+v state=%+v",
				countRule(res.ActiveFindings, policy.RuleHardeningWAF), res.ActiveFindings, fp.Hardening)
		}

		// Verify remediation also fails closed if attempting to "fix" CloudFront with a ternary expression.
		baseCF := []byte("resource \"aws_cloudfront_distribution\" \"cdn\" {\n  enabled = true\n}\n")
		badCondFix := []byte("resource \"aws_cloudfront_distribution\" \"cdn\" {\n  enabled    = true\n  web_acl_id = var.enable_waf ? aws_wafv2_web_acl.edge.arn : null\n}\n")
		goodFix := []byte("resource \"aws_cloudfront_distribution\" \"cdn\" {\n  enabled    = true\n  web_acl_id = aws_wafv2_web_acl.edge.arn\n}\n")
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}
		if msg := scanner.VerifyFileRemediation("infra/cdn.tf", baseCF, badCondFix, rulesWAF, pol); msg == "" {
			t.Fatal("expected conditional web_acl_id remediation on CloudFront to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("infra/cdn.tf", baseCF, goodFix, rulesWAF, pol); msg != "" {
			t.Fatalf("expected unconditional web_acl_id remediation on CloudFront to pass, got %q", msg)
		}

		// Unconditional local reference still passes.
		staticLocalTF := `
locals {
  edge_acl = aws_wafv2_web_acl.edge.arn
}
resource "aws_cloudfront_distribution" "cdn" {
  enabled    = true
  web_acl_id = local.edge_acl
}
`
		fpStatic, resStatic := scanHardeningSingle(t, "infra/static_local_waf.tf", staticLocalTF)
		if len(resStatic.ActiveFindings) != 0 || !fpStatic.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected unconditional local static ref to pass, got findings=%+v state=%+v", resStatic.ActiveFindings, fpStatic.Hardening)
		}
	})

	t.Run("issue5_equivalent_to_public_cidr_sets", func(t *testing.T) {
		splitCases := map[string]string{
			"tf_aws_sg_half_v4": `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/1", "128.0.0.0/1"]
  }
}
`,
			"tf_aws_sg_quarter_v4_single_rule": `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
  }
}
`,
			"tf_aws_sg_quarter_v4_multi_blocks": `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/2"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["64.0.0.0/2"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["128.0.0.0/2"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["192.0.0.0/2"]
  }
}
`,
			"tf_aws_sg_half_v6": `
resource "aws_security_group" "ssh" {
  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/1", "8000::/1"]
  }
}
`,
			"tf_aws_sg_quarter_v6": `
resource "aws_security_group" "ssh" {
  ingress {
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/2", "4000::/2", "8000::/2", "c000::/2"]
  }
}
`,
			"tf_vpc_sg_rule_half_v4": `
resource "aws_vpc_security_group_ingress_rule" "half" {
  cidr_ipv4   = "0.0.0.0/1"
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
}
`,
			"tf_azure_nsg_quarter_v4": `
resource "azurerm_network_security_group" "nsg" {
  security_rule {
    name                    = "ssh"
    direction               = "Inbound"
    access                  = "Allow"
    destination_port_range  = "22"
    source_address_prefixes = ["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"]
  }
}
`,
			"tf_gcp_fw_half_v4": `
resource "google_compute_firewall" "ssh" {
  source_ranges = ["0.0.0.0/1", "128.0.0.0/1"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
`,
		}
		for name, tfSrc := range splitCases {
			fp, res := scanHardeningSingle(t, "infra/"+name+".tf", tfSrc)
			if countRule(res.ActiveFindings, policy.RuleHardeningAccess) < 1 || !fp.Hardening.HasPermissiveIngress || fp.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("case %s: expected LATIS-HARD-002 + HasPermissiveIngress=true + HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
					name, res.ActiveFindings, fp.Hardening)
			}
		}

		// CloudFormation 4-quarter split across SecurityGroupIngress entries MUST also emit LATIS-HARD-002!
		cfnSplit := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  SplitSG:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: split-internet
      SecurityGroupIngress:
        - { IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 0.0.0.0/2 }
        - { IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 64.0.0.0/2 }
        - { IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 128.0.0.0/2 }
        - { IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 192.0.0.0/2 }
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/split_sg.yaml", cfnSplit)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess) != 1 || !fpCFN.Hardening.HasPermissiveIngress || fpCFN.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected CFN 4-quarter split SG to emit LATIS-HARD-002 and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
				resCFN.ActiveFindings, fpCFN.Hardening)
		}

		// Single overly broad CIDR (0.0.0.0/2) MUST NEVER earn HasStrictAuthOrMTLS and MUST fail remediation from 0.0.0.0/0.
		singleBroad := `
resource "aws_security_group" "db" {
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/2"]
  }
}
`
		fpBroad, _ := scanHardeningSingle(t, "infra/broad.tf", singleBroad)
		if fpBroad.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected single broad CIDR 0.0.0.0/2 NOT to earn HasStrictAuthOrMTLS=true, got %+v", fpBroad.Hardening)
		}
		baseSG := []byte(strings.Replace(singleBroad, "0.0.0.0/2", "0.0.0.0/0", 1))
		rulesAccess := []model.RuleID{policy.RuleHardeningAccess}
		if msg := scanner.VerifyFileRemediation("infra/sg.tf", baseSG, []byte(singleBroad), rulesAccess, pol); msg == "" {
			t.Fatal("expected narrowing 0.0.0.0/0 to 0.0.0.0/2 to fail remediation verification")
		}
	})

	t.Run("issue6_iam_wildcard_like_conditions", func(t *testing.T) {
		tfWildcardConds := `
data "aws_iam_policy_document" "stringlike_wildcard_acct" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::*:root"]
    }
  }
}

data "aws_iam_policy_document" "stringlike_wildcard_suffix" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringLike"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::123456789012:*"]
    }
  }
}

data "aws_iam_policy_document" "arnlike_wildcard_s3" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:aws:s3:::*"]
    }
  }
}

data "aws_iam_policy_document" "stringlike_qmark" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "StringLikeIgnoreCase"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::12345678901?:role/app"]
    }
  }
}
`
		fpTF, resTF := scanHardeningSingle(t, "infra/iam_glob_wildcards.tf", tfWildcardConds)
		if countRule(resTF.ActiveFindings, policy.RuleHardeningAccess) != 4 || fpTF.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 4 LATIS-HARD-002 findings for wildcard-bearing StringLike/ArnLike conditions and HasStrictAuthOrMTLS=false, got findings=%+v state=%+v",
				resTF.ActiveFindings, fpTF.Hardening)
		}

		// JSON / CFN bucket policies with wildcard ArnLike & split-internet IpAddress also fail closed.
		cfnWildcard := `
AWSTemplateFormatVersion: "2010-09-09"
Resources:
  WildcardArnLike:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              ArnLike:
                aws:SourceArn: "arn:aws:s3:::*"
  SplitIPBucket:
    Type: AWS::S3::BucketPolicy
    Properties:
      PolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Effect: Allow
            Principal: "*"
            Action: "s3:GetObject"
            Resource: "arn:aws:s3:::corp/*"
            Condition:
              IpAddress:
                aws:SourceIp:
                  - "0.0.0.0/2"
                  - "64.0.0.0/2"
                  - "128.0.0.0/2"
                  - "192.0.0.0/2"
`
		fpCFN, resCFN := scanHardeningSingle(t, "cfn/iam_glob_wildcards.yaml", cfnWildcard)
		if countRule(resCFN.ActiveFindings, policy.RuleHardeningAccess) != 2 || fpCFN.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected 2 LATIS-HARD-002 findings for CFN wildcard ArnLike and split-internet SourceIp, got findings=%+v state=%+v",
				resCFN.ActiveFindings, fpCFN.Hardening)
		}

		// Exact-match ArnEquals / zero-wildcard StringLike still earns strict credit.
		tfExact := `
data "aws_iam_policy_document" "exact_arn" {
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::corp/*"]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:PrincipalArn"
      values   = ["arn:aws:iam::123456789012:role/deploy"]
    }
  }
}
`
		fpEx, resEx := scanHardeningSingle(t, "infra/iam_exact.tf", tfExact)
		if len(resEx.ActiveFindings) != 0 || !fpEx.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected exact ArnEquals without wildcards to pass, got findings=%+v state=%+v", resEx.ActiveFindings, fpEx.Hardening)
		}
	})

	t.Run("issue7_openapi_arrays_without_items", func(t *testing.T) {
		weakArrays := map[string]string{
			"oa3_array_no_items": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /batch:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
`,
			"oa3_nested_prop_array_no_items": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /batch:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                tags:
                  type: array
`,
			"oa31_array_items_true": `
openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /batch:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              items: true
`,
			"oa31_array_items_empty": `
openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /batch:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              items: {}
`,
			"oa31_prefix_items_without_items_false": `
openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /tuple:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              prefixItems:
                - type: string
`,
			"swagger2_array_no_items": `
swagger: "2.0"
host: api.example.com
schemes: [https]
security: [{ apiKey: [] }]
paths:
  /batch:
    post:
      parameters:
        - name: body
          in: body
          schema:
            type: array
`,
		}
		for name, spec := range weakArrays {
			fp, res := scanHardeningSingle(t, "api/"+name+".yaml", spec)
			if countRule(res.ActiveFindings, policy.RuleHardeningAPISchema) != 1 || fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected LATIS-HARD-003 and HasStrictAPISchema=false, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}

		strictArrays := map[string]string{
			"oa3_array_string_items": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /batch:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              items:
                type: string
`,
			"oa3_array_strict_object_items": `
openapi: 3.0.3
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /batch:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              items:
                type: object
                additionalProperties: false
                properties:
                  id: { type: string }
`,
			"oa31_prefix_items_with_items_false": `
openapi: 3.1.0
servers: [{ url: https://api.example.com }]
security: [{ bearerAuth: [] }]
paths:
  /tuple:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: array
              prefixItems:
                - type: string
                - type: integer
              items: false
`,
		}
		for name, spec := range strictArrays {
			fp, res := scanHardeningSingle(t, "api/"+name+".yaml", spec)
			if len(res.ActiveFindings) != 0 || !fp.Hardening.HasStrictAPISchema {
				t.Fatalf("case %s: expected 0 findings and HasStrictAPISchema=true, got findings=%+v state=%+v", name, res.ActiveFindings, fp.Hardening)
			}
		}
	})

	t.Run("issue8_openapi_root_transport_protects_all_ops", func(t *testing.T) {
		rulesAPI := []model.RuleID{policy.RuleHardeningAPISchema}
		baseOA3 := []byte(`
openapi: 3.0.3
servers:
  - url: http://api.example.com
security:
  - bearerAuth: []
paths:
  /admin:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              properties:
                action: { type: string }
  /health:
    get:
      responses:
        "200": { description: ok }
`)
		// Cheat: fixes root server to https:// while deleting POST /admin and leaving GET /health.
		cheatOA3 := []byte(`
openapi: 3.0.3
servers:
  - url: https://api.example.com
security:
  - bearerAuth: []
paths:
  /health:
    get:
      responses:
        "200": { description: ok }
`)
		validOA3 := []byte(strings.Replace(string(baseOA3), "http://api.example.com", "https://api.example.com", 1))
		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", baseOA3, cheatOA3, rulesAPI, pol); msg == "" {
			t.Fatal("expected deleting POST /admin while fixing root http:// server to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("api/openapi.yaml", baseOA3, validOA3, rulesAPI, pol); msg != "" {
			t.Fatalf("expected preserving all operations while fixing root http:// server to pass, got %q", msg)
		}

		// Swagger 2.0 equivalent: root schemes: [http] protects POST /admin from deletion.
		baseSw2 := []byte(`
swagger: "2.0"
host: api.example.com
schemes: [http]
security:
  - apiKey: []
paths:
  /admin:
    post:
      parameters:
        - name: body
          in: body
          schema:
            type: object
            additionalProperties: false
            properties:
              action: { type: string }
  /health:
    get:
      responses:
        "200": { description: ok }
`)
		cheatSw2 := []byte(`
swagger: "2.0"
host: api.example.com
schemes: [https]
security:
  - apiKey: []
paths:
  /health:
    get:
      responses:
        "200": { description: ok }
`)
		validSw2 := []byte(strings.Replace(string(baseSw2), "schemes: [http]", "schemes: [https]", 1))
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", baseSw2, cheatSw2, rulesAPI, pol); msg == "" {
			t.Fatal("expected deleting POST /admin while fixing root Swagger http scheme to fail closed")
		}
		if msg := scanner.VerifyFileRemediation("api/swagger.yaml", baseSw2, validSw2, rulesAPI, pol); msg != "" {
			t.Fatalf("expected preserving all Swagger operations while fixing root http scheme to pass, got %q", msg)
		}
	})

	t.Run("issue9_traefik_remediation_routing_signature", func(t *testing.T) {
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}

		// 1. Traefik YAML dynamic router: keeping name `api` while altering rule/service/entryPoints MUST fail closed.
		baseYAML := []byte("http:\n  routers:\n    api:\n      rule: \"Host(`api.example.com`)\"\n      service: api-svc\n      entryPoints: [\"websecure\"]\n")
		goodYAML := []byte("http:\n  middlewares:\n    api-rl:\n      rateLimit:\n        average: 100\n  routers:\n    api:\n      rule: \"Host(`api.example.com`)\"\n      service: api-svc\n      entryPoints: [\"websecure\"]\n      middlewares: [\"api-rl\"]\n")
		if msg := scanner.VerifyFileRemediation("traefik/dynamic.yaml", baseYAML, goodYAML, rulesWAF, pol); msg != "" {
			t.Fatalf("expected preserving Traefik YAML router signature + adding rateLimit to pass, got %q", msg)
		}
		for name, bad := range map[string]string{
			"rewrote_host_rule":   strings.Replace(string(goodYAML), "api.example.com", "decoy.example.com", 1),
			"changed_service":     strings.Replace(string(goodYAML), "api-svc", "decoy-svc", 1),
			"changed_entrypoints": strings.Replace(string(goodYAML), `["websecure"]`, `["internal"]`, 1),
			"dropped_entrypoints": strings.Replace(string(goodYAML), "      entryPoints: [\"websecure\"]\n", "", 1),
		} {
			if msg := scanner.VerifyFileRemediation("traefik/dynamic.yaml", baseYAML, []byte(bad), rulesWAF, pol); msg == "" {
				t.Fatalf("traefik YAML case %s: expected VerifyFileRemediation to fail closed", name)
			}
		}

		// 2. Traefik TOML dynamic router: keeping name `api` while altering rule/service/entryPoints MUST fail closed.
		baseTOML := []byte("[http.routers.api]\nrule = \"Host(`api.example.com`)\"\nservice = \"api-svc\"\nentryPoints = [\"websecure\"]\n")
		goodTOML := []byte("[http.middlewares.api-rl.rateLimit]\naverage = 100\n[http.routers.api]\nrule = \"Host(`api.example.com`)\"\nservice = \"api-svc\"\nentryPoints = [\"websecure\"]\nmiddlewares = [\"api-rl\"]\n")
		if msg := scanner.VerifyFileRemediation("traefik/traefik.toml", baseTOML, goodTOML, rulesWAF, pol); msg != "" {
			t.Fatalf("expected preserving Traefik TOML router signature + adding rateLimit to pass, got %q", msg)
		}
		for name, bad := range map[string]string{
			"rewrote_host_rule":   strings.Replace(string(goodTOML), "api.example.com", "decoy.example.com", 1),
			"changed_service":     strings.Replace(string(goodTOML), "api-svc", "decoy-svc", 1),
			"changed_entrypoints": strings.Replace(string(goodTOML), `["websecure"]`, `["internal"]`, 1),
			"dropped_entrypoints": strings.Replace(string(goodTOML), "entryPoints = [\"websecure\"]\n", "", 1),
		} {
			if msg := scanner.VerifyFileRemediation("traefik/traefik.toml", baseTOML, []byte(bad), rulesWAF, pol); msg == "" {
				t.Fatalf("traefik TOML case %s: expected VerifyFileRemediation to fail closed", name)
			}
		}

		// 3. K8s Traefik IngressRoute CRD: altering match, services, entryPoints, or namespace MUST fail closed.
		baseIR := []byte(`
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: api-ir
  namespace: prod
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(` + "`api.example.com`" + `)
      kind: Rule
      services:
        - name: api-svc
          port: 8080
`)
		goodIR := []byte(`
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: api-rl
  namespace: prod
spec:
  rateLimit:
    average: 100
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: api-ir
  namespace: prod
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(` + "`api.example.com`" + `)
      kind: Rule
      services:
        - name: api-svc
          port: 8080
      middlewares:
        - name: api-rl
`)
		if msg := scanner.VerifyFileRemediation("traefik/ingressroute.yaml", baseIR, goodIR, rulesWAF, pol); msg != "" {
			t.Fatalf("expected preserving Traefik IngressRoute signature + adding rateLimit Middleware to pass, got %q", msg)
		}
		for name, bad := range map[string]string{
			"changed_match":       strings.Replace(string(goodIR), "api.example.com", "decoy.example.com", 1),
			"changed_svc_name":    strings.Replace(string(goodIR), "api-svc", "decoy-svc", 1),
			"changed_svc_port":    strings.Replace(string(goodIR), "port: 8080", "port: 9999", 1),
			"changed_entrypoints": strings.Replace(string(goodIR), "- websecure", "- internal", 1),
			"changed_namespace":   strings.Replace(string(goodIR), "  name: api-ir\n  namespace: prod", "  name: api-ir\n  namespace: decoy", 1),
		} {
			if msg := scanner.VerifyFileRemediation("traefik/ingressroute.yaml", baseIR, []byte(bad), rulesWAF, pol); msg == "" {
				t.Fatalf("traefik IngressRoute case %s: expected VerifyFileRemediation to fail closed", name)
			}
		}
	})
}

func TestHardeningFixRound3_LunaBlockingIssues(t *testing.T) {
	t.Parallel()
	pol := hardeningPolicy(t, model.PackHardening)

	t.Run("issue2_nullable_terraform_vars_and_unresolved_refs", func(t *testing.T) {
		// Exact Luna repro: nullable variable with default = null MUST emit LATIS-HARD-001.
		lunaRepro := `
variable "optional_acl" {
  type    = string
  default = null
}

resource "aws_cloudfront_distribution" "cdn" {
  enabled    = true
  web_acl_id = var.optional_acl
}
`
		fpRepro, resRepro := scanHardeningSingle(t, "infra/luna_var_null.tf", lunaRepro)
		if countRule(resRepro.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpRepro.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected nullable var.optional_acl to emit LATIS-HARD-001 and HasWAFOrRateLimit=false, got findings=%+v state=%+v",
				resRepro.ActiveFindings, fpRepro.Hardening)
		}

		// All unproven/nullable variable forms, module outputs, bare identifiers, and local indirections MUST fail closed.
		failClosedTF := `
variable "optional_acl" {
  type    = string
  default = null
}

variable "empty_acl" {
  type     = string
  nullable = false
  default  = ""
}

variable "nullable_by_default" {
  type    = string
  default = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/a1b2c3d4-5678-90ab-cdef-1234567890ab"
}

variable "no_default_acl" {
  type     = string
  nullable = false
}

locals {
  via_optional = var.optional_acl
  via_nullable = var.nullable_by_default
}

resource "aws_cloudfront_distribution" "cdn_empty_var" {
  enabled    = true
  web_acl_id = var.empty_acl
}

resource "aws_cloudfront_distribution" "cdn_nullable_default" {
  enabled    = true
  web_acl_id = var.nullable_by_default
}

resource "aws_cloudfront_distribution" "cdn_no_default" {
  enabled    = true
  web_acl_id = var.no_default_acl
}

resource "aws_cloudfront_distribution" "cdn_undeclared" {
  enabled    = true
  web_acl_id = var.undeclared_acl
}

resource "aws_cloudfront_distribution" "cdn_local_var" {
  enabled    = true
  web_acl_id = local.via_optional
}

resource "aws_cloudfront_distribution" "cdn_module" {
  enabled    = true
  web_acl_id = module.waf.acl_arn
}

resource "aws_cloudfront_distribution" "cdn_null_str" {
  enabled    = true
  web_acl_id = "null"
}

resource "aws_api_gateway_stage" "stage_var" {
  stage_name  = "prod"
  web_acl_arn = var.optional_acl
}

resource "aws_apigatewayv2_stage" "stage_v2_local" {
  name        = "v2"
  web_acl_arn = local.via_nullable
}

resource "azurerm_application_gateway" "gw_var" {
  name               = "appgw"
  firewall_policy_id = var.optional_acl
}

resource "google_compute_backend_service" "gcp_var" {
  name            = "web"
  security_policy = var.optional_acl
}

resource "aws_lb" "pub" {
  load_balancer_type = "application"
}

resource "aws_wafv2_web_acl_association" "pub_assoc" {
  resource_arn = aws_lb.pub.arn
  web_acl_arn  = var.optional_acl
}
`
		fpFail, resFail := scanHardeningSingle(t, "infra/nullable_vars_all.tf", failClosedTF)
		// Expect 12 LATIS-HARD-001 findings: 7 CloudFront + 2 APIGW stages + 1 Azure AppGW + 1 GCP backend + 1 ALB (unprotected by nullable assoc).
		if countRule(resFail.ActiveFindings, policy.RuleHardeningWAF) != 12 || fpFail.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected 12 LATIS-HARD-001 findings and HasWAFOrRateLimit=false, got %d findings=%+v state=%+v",
				countRule(resFail.ActiveFindings, policy.RuleHardeningWAF), resFail.ActiveFindings, fpFail.Hardening)
		}

		// Remediation verification MUST fail closed if attempting to fix CloudFront with a nullable var.
		baseCF := []byte("resource \"aws_cloudfront_distribution\" \"cdn\" {\n  enabled = true\n}\n")
		rulesWAF := []model.RuleID{policy.RuleHardeningWAF}
		if msg := scanner.VerifyFileRemediation("infra/cdn.tf", baseCF, []byte(lunaRepro), rulesWAF, pol); msg == "" {
			t.Fatal("expected remediating CloudFront with nullable var.optional_acl to fail closed")
		}

		// Proven non-nullable variable with non-empty default + unconditional resource/data refs MUST pass.
		provenTF := `
variable "required_acl" {
  type     = string
  nullable = false
  default  = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/a1b2c3d4-5678-90ab-cdef-1234567890ab"
}

variable "required_regional_acl" {
  type     = string
  nullable = false
  default  = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/api/b2c3d4e5-6789-01ab-cdef-1234567890ab"
}

locals {
  proven_acl = var.required_acl
}

resource "aws_cloudfront_distribution" "cdn_var" {
  enabled    = true
  web_acl_id = var.required_acl
}

resource "aws_cloudfront_distribution" "cdn_local" {
  enabled    = true
  web_acl_id = local.proven_acl
}

resource "aws_cloudfront_distribution" "cdn_data" {
  enabled    = true
  web_acl_id = data.aws_wafv2_web_acl.existing.arn
}

resource "aws_api_gateway_stage" "stage_var" {
  stage_name  = "prod"
  web_acl_arn = var.required_regional_acl
}

resource "aws_lb" "pub" {
  load_balancer_type = "application"
}

resource "aws_wafv2_web_acl_association" "pub" {
  resource_arn = aws_lb.pub.arn
  web_acl_arn  = data.aws_wafv2_web_acl.regional.arn
}
`
		fpOK, resOK := scanHardeningSingle(t, "infra/proven_vars_and_data.tf", provenTF)
		if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected proven nullable=false var + data source refs to pass, got findings=%+v state=%+v",
				resOK.ActiveFindings, fpOK.Hardening)
		}
		goodVarFix := []byte(`
variable "required_acl" {
  type     = string
  nullable = false
  default  = "arn:aws:wafv2:us-east-1:123456789012:global/webacl/edge/a1b2c3d4-5678-90ab-cdef-1234567890ab"
}

resource "aws_cloudfront_distribution" "cdn" {
  enabled    = true
  web_acl_id = var.required_acl
}
`)
		if msg := scanner.VerifyFileRemediation("infra/cdn.tf", baseCF, goodVarFix, rulesWAF, pol); msg != "" {
			t.Fatalf("expected remediating CloudFront with nullable=false non-empty default var to pass, got %q", msg)
		}
	})

	t.Run("issue3_traefik_namespace_and_provider_safe_resolution", func(t *testing.T) {
		// 1. K8s Ingress: cross-namespace bare name collision MUST FAIL CLOSED (both WAF and Auth).
		k8sCrossNS := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: api-rl
  namespace: other-ns
spec:
  rateLimit:
    average: 50
---
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: admin-auth
  namespace: other-ns
spec:
  forwardAuth:
    address: https://auth.internal/verify
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: app-ing
  namespace: app-ns
  annotations:
    traefik.ingress.kubernetes.io/router.middlewares: "api-rl@kubernetescrd,admin-auth@kubernetescrd"
spec:
  ingressClassName: traefik
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpCross, resCross := scanHardeningSingle(t, "k8s/traefik-cross-ns.yaml", k8sCrossNS)
		if countRule(resCross.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resCross.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			fpCross.Hardening.HasWAFOrRateLimit || fpCross.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected K8s Ingress cross-namespace bare Middleware refs to fail closed for BOTH WAF and Access, got findings=%+v state=%+v",
				resCross.ActiveFindings, fpCross.Hardening)
		}

		// Middleware omitting metadata.namespace defaults to "default" and MUST NOT match bare name from "app-ns".
		mwDefaultOmitted := strings.ReplaceAll(k8sCrossNS, "  namespace: other-ns\n", "")
		fpDef, resDef := scanHardeningSingle(t, "k8s/traefik-default-mw-to-appns.yaml", mwDefaultOmitted)
		if countRule(resDef.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resDef.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			fpDef.Hardening.HasWAFOrRateLimit || fpDef.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected Middleware in default ns NOT to match bare ref from app-ns Ingress, got findings=%+v state=%+v",
				resDef.ActiveFindings, fpDef.Hardening)
		}

		// Explicit <ns>-<name>@kubernetescrd targeting other-ns DOES resolve cleanly.
		explicitCrossNS := strings.Replace(k8sCrossNS,
			`"api-rl@kubernetescrd,admin-auth@kubernetescrd"`,
			`"other-ns-api-rl@kubernetescrd,other-ns-admin-auth@kubernetescrd"`, 1)
		fpExp, resExp := scanHardeningSingle(t, "k8s/traefik-explicit-ns.yaml", explicitCrossNS)
		if len(resExp.ActiveFindings) != 0 || !fpExp.Hardening.HasWAFOrRateLimit || !fpExp.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected explicit other-ns-<name>@kubernetescrd refs to pass, got findings=%+v state=%+v",
				resExp.ActiveFindings, fpExp.Hardening)
		}

		// 2. K8s Ingress: mismatched @provider (@file, @docker, @consul) MUST FAIL CLOSED.
		for _, badProv := range []string{"@file", "@docker", "@consul", "@"} {
			badProvYAML := strings.ReplaceAll(explicitCrossNS, "@kubernetescrd", badProv)
			fpP, resP := scanHardeningSingle(t, "k8s/traefik-bad-provider.yaml", badProvYAML)
			if countRule(resP.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
				countRule(resP.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
				fpP.Hardening.HasWAFOrRateLimit || fpP.Hardening.HasStrictAuthOrMTLS {
				t.Fatalf("provider %q: expected K8s Ingress to reject non-kubernetescrd provider, got findings=%+v state=%+v",
					badProv, resP.ActiveFindings, fpP.Hardening)
			}
		}

		// 3. K8s IngressRoute CRD: cross-namespace collision and mismatched provider MUST FAIL CLOSED.
		irCrossNS := `
apiVersion: traefik.io/v1alpha1
kind: Middleware
metadata:
  name: api-ratelimit
  namespace: other-ns
spec:
  rateLimit:
    average: 50
---
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: app-route
  namespace: app-ns
spec:
  routes:
    - match: Host("app.example.com")
      kind: Rule
      middlewares:
        - name: api-ratelimit
`
		fpIRCross, resIRCross := scanHardeningSingle(t, "traefik/ir-cross-ns.yaml", irCrossNS)
		if countRule(resIRCross.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpIRCross.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected IngressRoute omitting middleware namespace NOT to credit Middleware in other-ns, got findings=%+v state=%+v",
				resIRCross.ActiveFindings, fpIRCross.Hardening)
		}

		// IngressRoute with explicit matching namespace PASSES.
		irExplicitNS := strings.Replace(irCrossNS, "        - name: api-ratelimit", "        - name: api-ratelimit\n          namespace: other-ns", 1)
		fpIROK, resIROK := scanHardeningSingle(t, "traefik/ir-explicit-ns.yaml", irExplicitNS)
		if len(resIROK.ActiveFindings) != 0 || !fpIROK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected IngressRoute with matching explicit namespace to pass, got findings=%+v state=%+v",
				resIROK.ActiveFindings, fpIROK.Hardening)
		}

		// IngressRoute with @file provider suffix MUST FAIL CLOSED even in the same namespace.
		irWrongProv := strings.Replace(irExplicitNS, "name: api-ratelimit", "name: api-ratelimit@file", 1)
		fpIRProv, resIRProv := scanHardeningSingle(t, "traefik/ir-bad-provider.yaml", irWrongProv)
		if countRule(resIRProv.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpIRProv.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected IngressRoute with @file provider suffix to fail closed, got findings=%+v state=%+v",
				resIRProv.ActiveFindings, fpIRProv.Hardening)
		}

		// 4. Non-K8s Traefik dynamic YAML and TOML: reject @kubernetescrd / @docker; accept @file.
		dynYAMLBase := `
http:
  middlewares:
    api-rl:
      rateLimit:
        average: 100
  routers:
    api:
      rule: "Host(\"api.example.com\")"
      service: backend
      middlewares:
        - %s
`
		for _, badRef := range []string{"api-rl@kubernetescrd", "api-rl@docker", "ratelimit@docker", "api-rl@consul"} {
			fpDY, resDY := scanHardeningSingle(t, "traefik/dynamic.yaml", fmt.Sprintf(dynYAMLBase, badRef))
			if countRule(resDY.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpDY.Hardening.HasWAFOrRateLimit {
				t.Fatalf("dynamic YAML ref %q: expected non-@file provider to fail closed, got findings=%+v state=%+v",
					badRef, resDY.ActiveFindings, fpDY.Hardening)
			}
		}
		fpDYOK, resDYOK := scanHardeningSingle(t, "traefik/dynamic.yaml", fmt.Sprintf(dynYAMLBase, "api-rl@file"))
		if len(resDYOK.ActiveFindings) != 0 || !fpDYOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected dynamic YAML api-rl@file to pass, got findings=%+v state=%+v",
				resDYOK.ActiveFindings, fpDYOK.Hardening)
		}

		dynTOMLBad := `
[http.middlewares.web-rl.rateLimit]
  average = 100

[http.routers.web]
  rule = "Host('example.com')"
  service = "web-svc"
  middlewares = ["web-rl@kubernetescrd"]
`
		fpDTBad, resDTBad := scanHardeningSingle(t, "traefik/traefik.toml", dynTOMLBad)
		if countRule(resDTBad.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpDTBad.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected dynamic TOML @kubernetescrd ref to fail closed, got findings=%+v state=%+v",
				resDTBad.ActiveFindings, fpDTBad.Hardening)
		}
		dynTOMLFile := strings.Replace(dynTOMLBad, "@kubernetescrd", "@file", 1)
		fpDTOK, resDTOK := scanHardeningSingle(t, "traefik/traefik.toml", dynTOMLFile)
		if len(resDTOK.ActiveFindings) != 0 || !fpDTOK.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected dynamic TOML @file ref to pass, got findings=%+v state=%+v",
				resDTOK.ActiveFindings, fpDTOK.Hardening)
		}
	})

	t.Run("issue4_authoritative_ingressclass_and_no_substring_match", func(t *testing.T) {
		// Substring trap: `not-alb` MUST fail closed for WAF, Auth, and internal ALB scheme!
		notALB := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: spoof-alb
  annotations:
    alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
    alb.ingress.kubernetes.io/auth-type: "oidc"
spec:
  ingressClassName: not-alb
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpNotALB, resNotALB := scanHardeningSingle(t, "k8s/not-alb.yaml", notALB)
		if countRule(resNotALB.ActiveFindings, policy.RuleHardeningWAF) != 1 ||
			countRule(resNotALB.ActiveFindings, policy.RuleHardeningAccess) != 1 ||
			fpNotALB.Hardening.HasWAFOrRateLimit || fpNotALB.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected ingressClassName: not-alb to fail closed for BOTH WAF and Access, got findings=%+v state=%+v",
				resNotALB.ActiveFindings, fpNotALB.Hardening)
		}

		// Substring trap on internal scheme: `not-alb` + `scheme: internal` MUST NOT skip WAF!
		notALBInternal := `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: spoof-alb-internal
  annotations:
    alb.ingress.kubernetes.io/scheme: internal
spec:
  ingressClassName: not-alb
  rules:
    - host: api.example.com
`
		_, resNotALBInt := scanHardeningSingle(t, "k8s/not-alb-internal.yaml", notALBInternal)
		if countRule(resNotALBInt.ActiveFindings, policy.RuleHardeningWAF) != 1 {
			t.Fatalf("expected ingressClassName: not-alb with scheme: internal NOT to skip WAF, got %+v", resNotALBInt.ActiveFindings)
		}

		// Other substring non-aliases MUST fail closed.
		for _, badClass := range []string{"custom-nginx-fork", "alb-fake", "not-traefik", "haproxy-custom"} {
			src := fmt.Sprintf(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: sub-test
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "20"
    alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
    haproxy.org/rate-limit-requests: "100"
spec:
  ingressClassName: %s
  rules:
    - host: api.example.com
`, badClass)
			fpBad, resBad := scanHardeningSingle(t, "k8s/bad-class.yaml", src)
			if countRule(resBad.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpBad.Hardening.HasWAFOrRateLimit {
				t.Fatalf("class %q: expected non-alias substring class to fail closed, got findings=%+v state=%+v",
					badClass, resBad.ActiveFindings, fpBad.Hardening)
			}
		}

		// Authoritative kind: IngressClass (`corp-edge` -> `ingress.k8s.aws/alb`) IS accepted as "alb"!
		authIngressClassALB := `
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: corp-edge
spec:
  controller: ingress.k8s.aws/alb
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: corp-alb
  annotations:
    alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
    alb.ingress.kubernetes.io/auth-type: "oidc"
spec:
  ingressClassName: corp-edge
  rules:
    - host: corp.example.com
      http:
        paths:
          - path: /admin
            pathType: Prefix
            backend:
              service: { name: admin, port: { number: 8080 } }
`
		fpAuthALB, resAuthALB := scanHardeningSingle(t, "k8s/ingressclass-alb.yaml", authIngressClassALB)
		if len(resAuthALB.ActiveFindings) != 0 || !fpAuthALB.Hardening.HasWAFOrRateLimit || !fpAuthALB.Hardening.HasStrictAuthOrMTLS {
			t.Fatalf("expected authoritative IngressClass corp-edge (ingress.k8s.aws/alb) to pass WAF and Auth, got findings=%+v state=%+v",
				resAuthALB.ActiveFindings, fpAuthALB.Hardening)
		}

		// Authoritative IngressClass with unrecognized controller overrides alias name ("nginx") and FAILS CLOSED!
		overrideNginx := `
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: nginx
spec:
  controller: example.com/custom-controller
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: overridden
  annotations:
    nginx.ingress.kubernetes.io/limit-rps: "20"
spec:
  ingressClassName: nginx
  rules:
    - host: api.example.com
`
		fpOvr, resOvr := scanHardeningSingle(t, "k8s/override-nginx.yaml", overrideNginx)
		if countRule(resOvr.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpOvr.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected authoritative IngressClass with unknown controller to override alias and fail closed, got findings=%+v state=%+v",
				resOvr.ActiveFindings, fpOvr.Hardening)
		}
	})

	t.Run("issue6_k8s_waf_and_ratelimit_annotation_format_validation", func(t *testing.T) {
		badCases := []struct {
			name  string
			class string
			ann   string
		}{
			{"alb_malformed_wafv2_arn", "alb", `alb.ingress.kubernetes.io/wafv2-acl-arn: "not-an-arn"`},
			{"alb_short_account_wafv2_arn", "alb", `alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws:wafv2:us-east-1:123:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"`},
			{"alb_placeholder_wafv2_id", "alb", `alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/id"`},
			{"alb_classic_id_with_spaces", "alb", `alb.ingress.kubernetes.io/waf-acl-id: "not valid prose"`},
			{"alb_classic_id_too_short", "alb", `alb.ingress.kubernetes.io/waf-acl-id: "short"`},
			{"alb_classic_id_non_uuid_placeholder", "alb", `alb.ingress.kubernetes.io/waf-acl-id: "not-a-real-waf"`},
			{"nginx_limit_rps_zero", "nginx", `nginx.ingress.kubernetes.io/limit-rps: "0"`},
			{"nginx_limit_rps_negative", "nginx", `nginx.ingress.kubernetes.io/limit-rps: "-1"`},
			{"nginx_limit_rps_alpha", "nginx", `nginx.ingress.kubernetes.io/limit-rps: "abc"`},
			{"nginx_limit_rpm_zero", "nginx", `nginx.ingress.kubernetes.io/limit-rpm: "0"`},
			{"nginx_limit_conn_negative", "nginx", `nginx.ingress.kubernetes.io/limit-connections: "-5"`},
			{"nginx_modsecurity_false", "nginx", `nginx.ingress.kubernetes.io/enable-modsecurity: "false"`},
			{"nginx_modsecurity_zero", "nginx", `nginx.ingress.kubernetes.io/enable-modsecurity: "0"`},
			{"haproxy_rate_limit_zero", "haproxy", `haproxy.org/rate-limit-requests: "0"`},
			{"haproxy_rate_limit_alpha", "haproxy", `haproxy.org/rate-limit-requests: "unlimited"`},
		}
		for _, tc := range badCases {
			src := fmt.Sprintf(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: bad-ann
  annotations:
    %s
spec:
  ingressClassName: %s
  rules:
    - host: api.example.com
`, tc.ann, tc.class)
			fp, res := scanHardeningSingle(t, "k8s/"+tc.name+".yaml", src)
			if countRule(res.ActiveFindings, policy.RuleHardeningWAF) != 1 || fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected malformed/non-positive annotation to fail closed, got findings=%+v state=%+v",
					tc.name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Valid classic WAF ACL ID, ModSecurity true, and GovCloud WAFv2 ARN PASS.
		goodCases := []struct {
			name  string
			class string
			ann   string
		}{
			{"alb_wafv2_govcloud", "alb", `alb.ingress.kubernetes.io/wafv2-acl-arn: "arn:aws-us-gov:wafv2:us-gov-west-1:123456789012:regional/webacl/gov-prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"`},
			{"alb_classic_uuid", "alb", `alb.ingress.kubernetes.io/waf-acl-id: "a1b2c3d4-5678-90ab-cdef-1234567890ab"`},
			{"nginx_modsecurity_enforced", "nginx", "nginx.ingress.kubernetes.io/enable-modsecurity: \"true\"\n    nginx.ingress.kubernetes.io/enable-owasp-core-rules: \"true\"\n    nginx.ingress.kubernetes.io/modsecurity-snippet: \"SecRuleEngine On\""},
		}
		for _, tc := range goodCases {
			src := fmt.Sprintf(`
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: good-ann
  annotations:
    %s
spec:
  ingressClassName: %s
  rules:
    - host: api.example.com
`, tc.ann, tc.class)
			fp, res := scanHardeningSingle(t, "k8s/"+tc.name+".yaml", src)
			if len(res.ActiveFindings) != 0 || !fp.Hardening.HasWAFOrRateLimit {
				t.Fatalf("case %s: expected valid annotation to pass, got findings=%+v state=%+v",
					tc.name, res.ActiveFindings, fp.Hardening)
			}
		}

		// Terraform inline web_acl_arn literal validation: malformed ARN fails closed; valid WAFv2 ARN passes.
		tfBadARN := `
resource "aws_api_gateway_stage" "prod" {
  stage_name  = "prod"
  web_acl_arn = "not-an-arn"
}
`
		fpTFBad, resTFBad := scanHardeningSingle(t, "infra/bad_arn.tf", tfBadARN)
		if countRule(resTFBad.ActiveFindings, policy.RuleHardeningWAF) != 1 || fpTFBad.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected malformed literal web_acl_arn to emit LATIS-HARD-001, got findings=%+v state=%+v",
				resTFBad.ActiveFindings, fpTFBad.Hardening)
		}

		tfGoodARN := `
resource "aws_api_gateway_stage" "prod" {
  stage_name  = "prod"
  web_acl_arn = "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/prod/a1b2c3d4-5678-90ab-cdef-1234567890ab"
}
`
		fpTFGood, resTFGood := scanHardeningSingle(t, "infra/good_arn.tf", tfGoodARN)
		if len(resTFGood.ActiveFindings) != 0 || !fpTFGood.Hardening.HasWAFOrRateLimit {
			t.Fatalf("expected valid literal WAFv2 web_acl_arn to pass, got findings=%+v state=%+v",
				resTFGood.ActiveFindings, fpTFGood.Hardening)
		}
	})
}

func TestHardeningAccessPolicyThresholdsFromPolicyPackage(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	customPol := hardeningPolicy(t, model.PackHardening)
	customPol.HardeningSensitivePorts = []int{8443}
	customPol.HardeningSensitivePaths = []string{"/vault"}
	customPol.HardeningJWTSensitivePaths = []string{"/billing"}
	customPol.HardeningBroadIPv4MinBits = 24

	// 1. Terraform SG sensitive port override: 8443 flagged, 22 not flagged.
	tfPorts := map[string][]byte{
		"infra/sg.tf": []byte(`
resource "aws_security_group" "custom" {
  ingress {
    from_port   = 8443
    to_port     = 8443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
	}
	resTFPorts := scanner.EvaluateFiles("tf-ports", tfPorts, customPol, nil, now)
	var tfAccess []model.Finding
	for _, f := range resTFPorts.ActiveFindings {
		if f.RuleID == policy.RuleHardeningAccess {
			tfAccess = append(tfAccess, f)
		}
	}
	if len(tfAccess) != 1 || !strings.Contains(tfAccess[0].Message, "port 8443") {
		t.Fatalf("expected 1 LATIS-HARD-002 finding for custom port 8443 only, got %+v", resTFPorts.ActiveFindings)
	}

	// 2. Terraform SG CIDR breadth override: /20 withheld under MinBits=24; /24 credited.
	tfBroad := []byte(`
resource "aws_security_group" "mid" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/20"]
  }
}
`)
	tfNarrow := []byte(`
resource "aws_security_group" "narrow" {
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }
}
`)
	fpBroad, _ := scanner.ScanFileBytes("infra/sg_broad.tf", tfBroad, customPol, nil)
	fpNarrow, _ := scanner.ScanFileBytes("infra/sg_narrow.tf", tfNarrow, customPol, nil)
	if fpBroad.Hardening.HasStrictAuthOrMTLS {
		t.Fatalf("expected /20 not to receive restricted SG credit under HardeningBroadIPv4MinBits=24, got %+v", fpBroad.Hardening)
	}
	if !fpNarrow.Hardening.HasStrictAuthOrMTLS {
		t.Fatalf("expected /24 to receive restricted SG credit under HardeningBroadIPv4MinBits=24, got %+v", fpNarrow.Hardening)
	}

	// 3. Nginx sensitive path override: /vault flagged, /admin ignored.
	nginxFiles := map[string][]byte{
		"nginx/site.conf": []byte(`
http {
  server {
    listen 443 ssl;
    location /admin {
      proxy_pass http://admin;
    }
    location /vault {
      proxy_pass http://vault;
    }
  }
}
`),
	}
	resNginx := scanner.EvaluateFiles("nginx-paths", nginxFiles, customPol, nil, now)
	var nginxAccess []model.Finding
	for _, f := range resNginx.ActiveFindings {
		if f.RuleID == policy.RuleHardeningAccess {
			nginxAccess = append(nginxAccess, f)
		}
	}
	if len(nginxAccess) != 1 || !strings.Contains(nginxAccess[0].Message, "/vault") {
		t.Fatalf("expected 1 LATIS-HARD-002 finding for custom path /vault only, got %+v", resNginx.ActiveFindings)
	}

	// 4. Envoy JWT sensitive path override: preceding allow on /billing blocks credit; preceding allow on /api does not.
	envoyYAML := func(allowPath string) []byte {
		return []byte(fmt.Sprintf(`
static_resources:
  listeners:
    - name: pub
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - filters:
            - name: envoy.filters.network.http_connection_manager
              typed_config:
                "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
                http_filters:
                  - name: envoy.filters.http.jwt_authn
                    typed_config:
                      "@type": type.googleapis.com/envoy.extensions.filters.http.jwt_authn.v3.JwtAuthentication
                      providers:
                        idp:
                          issuer: https://issuer.example.com
                      rules:
                        - match: { prefix: %s }
                        - match: { prefix: / }
                          requires: { provider_name: idp }
                  - name: envoy.filters.http.router
`, allowPath))
	}
	fpEnvoyBilling, _ := scanner.ScanFileBytes("envoy/edge.yaml", envoyYAML("/billing"), customPol, nil)
	fpEnvoyAPI, _ := scanner.ScanFileBytes("envoy/edge.yaml", envoyYAML("/api"), customPol, nil)
	if fpEnvoyBilling.Hardening.HasStrictAuthOrMTLS {
		t.Fatalf("expected preceding unauthenticated /billing rule to block Envoy JWT credit under custom policy, got %+v", fpEnvoyBilling.Hardening)
	}
	if !fpEnvoyAPI.Hardening.HasStrictAuthOrMTLS {
		t.Fatalf("expected preceding unauthenticated /api rule to allow Envoy JWT credit when /api is removed from custom policy, got %+v", fpEnvoyAPI.Hardening)
	}
}

func TestHardeningAuditStateCacheInvalidationOnPolicyOverrides(t *testing.T) {
	t.Parallel()

	writeRepoFile := func(t *testing.T, dir, rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	countAccess := func(res *model.ScanResult) int {
		n := 0
		for _, f := range res.ActiveFindings {
			if f.RuleID == policy.RuleHardeningAccess {
				n++
			}
		}
		return n
	}

	cases := []struct {
		name      string
		pack      model.PackID
		relPath   string
		content   string
		customize func(*policy.Policy)
		// defIsClean=true tests default->custom (new finding appears); false tests custom->default.
		defIsClean bool
	}{
		{
			name:    "nginx_vault_default_to_custom_hardening",
			pack:    model.PackHardening,
			relPath: "nginx.conf",
			content: "http {\n  server {\n    listen 127.0.0.1:8080;\n    location /vault { proxy_pass http://app; }\n  }\n}\n",
			customize: func(p *policy.Policy) {
				p.HardeningSensitivePaths = []string{"/vault"}
			},
			defIsClean: true,
		},
		{
			name:    "nginx_vault_default_to_custom_all",
			pack:    model.PackAll,
			relPath: "nginx.conf",
			content: "http {\n  server {\n    listen 127.0.0.1:8080;\n    location /vault { proxy_pass http://app; }\n  }\n}\n",
			customize: func(p *policy.Policy) {
				p.HardeningSensitivePaths = []string{"/vault"}
			},
			defIsClean: true,
		},
		{
			name:    "nginx_admin_custom_to_default_hardening",
			pack:    model.PackHardening,
			relPath: "nginx.conf",
			content: "http {\n  server {\n    listen 127.0.0.1:8080;\n    location /admin { proxy_pass http://app; }\n  }\n}\n",
			customize: func(p *policy.Policy) {
				p.HardeningSensitivePaths = []string{"/vault"}
			},
			defIsClean: false,
		},
		{
			name:    "nginx_admin_custom_to_default_all",
			pack:    model.PackAll,
			relPath: "nginx.conf",
			content: "http {\n  server {\n    listen 127.0.0.1:8080;\n    location /admin { proxy_pass http://app; }\n  }\n}\n",
			customize: func(p *policy.Policy) {
				p.HardeningSensitivePaths = []string{"/vault"}
			},
			defIsClean: false,
		},
		{
			name:    "tf_port_8443_default_to_custom_hardening",
			pack:    model.PackHardening,
			relPath: "infra/sg.tf",
			content: "resource \"aws_security_group\" \"app\" {\n  ingress {\n    from_port   = 8443\n    to_port     = 8443\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
			customize: func(p *policy.Policy) {
				p.HardeningSensitivePorts = []int{8443}
			},
			defIsClean: true,
		},
		{
			name:    "tf_port_22_custom_to_default_hardening",
			pack:    model.PackHardening,
			relPath: "infra/sg.tf",
			content: "resource \"aws_security_group\" \"ssh\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
			customize: func(p *policy.Policy) {
				p.HardeningSensitivePorts = []int{8443}
			},
			defIsClean: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repoDir := t.TempDir()
			writeRepoFile(t, repoDir, tc.relPath, tc.content)

			defPol := hardeningPolicy(t, tc.pack)
			customPol := hardeningPolicy(t, tc.pack)
			tc.customize(&customPol)

			cleanPol, findingPol := defPol, customPol
			if !tc.defIsClean {
				cleanPol, findingPol = customPol, defPol
			}

			// 1. Save clean audit-state record under cleanPol.
			res1, err := scanner.ScanRepoWithOptions(t.Context(), repoDir, cleanPol, scanner.ScanOptions{SaveAuditState: true})
			if err != nil {
				t.Fatalf("initial scan: %v", err)
			}
			if res1.FilesScanned != 1 || res1.AuditSkipped != 0 || countAccess(res1) != 0 {
				t.Fatalf("initial clean scan mismatch: scanned=%d skipped=%d access=%d findings=%+v",
					res1.FilesScanned, res1.AuditSkipped, countAccess(res1), res1.ActiveFindings)
			}

			// 2. Rescanning with the same cleanPol reuses the cached clean-file skip.
			resSame, err := scanner.ScanRepoWithOptions(t.Context(), repoDir, cleanPol, scanner.ScanOptions{UseAuditState: true})
			if err != nil {
				t.Fatalf("same-policy cached scan: %v", err)
			}
			if resSame.FilesScanned != 0 || resSame.AuditSkipped != 1 {
				t.Fatalf("same-policy scan should skip clean file: scanned=%d skipped=%d", resSame.FilesScanned, resSame.AuditSkipped)
			}

			// 3. Rescanning with findingPol MUST NOT reuse cleanPol's cached clean record.
			resChanged, err := scanner.ScanRepoWithOptions(t.Context(), repoDir, findingPol, scanner.ScanOptions{UseAuditState: true})
			if err != nil {
				t.Fatalf("changed-policy cached scan: %v", err)
			}
			if resChanged.FilesScanned != 1 || resChanged.AuditSkipped != 0 || countAccess(resChanged) != 1 {
				t.Fatalf("changed-policy scan reused stale cache: scanned=%d skipped=%d access=%d findings=%+v",
					resChanged.FilesScanned, resChanged.AuditSkipped, countAccess(resChanged), resChanged.ActiveFindings)
			}
		})
	}
}
