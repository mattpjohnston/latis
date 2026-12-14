package scanner_test

import (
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
    location /api {
      limit_req zone=api burst=20 nodelay;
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

		for _, filterName := range []string{"envoy.filters.http.local_ratelimit", "envoy.filters.http.ratelimit", "envoy.filters.http.wasm"} {
			good := strings.Replace(vuln, "http_filters:", "http_filters:\n                  - name: "+filterName, 1)
			fpOK, resOK := scanHardeningSingle(t, "envoy/envoy.yaml", good)
			if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
				t.Fatalf("filter %s: expected compliant Envoy HCM, got findings=%+v state=%+v", filterName, resOK.ActiveFindings, fpOK.Hardening)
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

		annotations := []string{
			"nginx.ingress.kubernetes.io/limit-rps: \"20\"",
			"nginx.ingress.kubernetes.io/limit-rpm: \"600\"",
			"nginx.ingress.kubernetes.io/limit-connections: \"10\"",
			"alb.ingress.kubernetes.io/wafv2-acl-arn: \"arn:aws:wafv2:us-east-1:123:regional/webacl/prod/id\"",
			"traefik.ingress.kubernetes.io/router.middlewares: \"default-ratelimit@kubernetescrd\"",
			"haproxy.org/rate-limit-requests: \"100\"",
		}
		for _, ann := range annotations {
			good := strings.Replace(vuln, "  name: public-api", "  name: public-api\n  annotations:\n    "+ann, 1)
			fpOK, resOK := scanHardeningSingle(t, "k8s/ingress.yaml", good)
			if len(resOK.ActiveFindings) != 0 || !fpOK.Hardening.HasWAFOrRateLimit {
				t.Fatalf("annotation %s: expected compliant Ingress, got findings=%+v state=%+v", ann, resOK.ActiveFindings, fpOK.Hardening)
			}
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
		cfnWAF := `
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
			"cfn/waf.yaml":  []byte(cfnWAF),
		}, pol, nil, time.Now().UTC())
		if len(resCross.ActiveFindings) != 0 {
			t.Fatalf("expected 0 CFN findings with cross-file AWS::WAFv2::WebACLAssociation, got %+v", resCross.ActiveFindings)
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
                http_filters:
                  - name: envoy.filters.http.jwt_authn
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
	}
}
