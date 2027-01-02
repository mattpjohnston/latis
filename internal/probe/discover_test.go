package probe_test

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/probe"
)

func writeDiscoverFixture(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func TestDiscoverAllExtractorsAndNormalization(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// 1. Nginx
	writeDiscoverFixture(t, root, "nginx/sites.conf", `
http {
  server {
    listen 80;
    server_name plaintext-only.example.com;
  }
  server {
    listen 443 ssl http2;
    # server_name commented.example.com;
    server_name api.example.com www.example.com _ *.wild.example.com localhost $host ${NGINX_HOST};
  }
  server {
    listen [::]:8443 ssl;
    server_name admin.example.com;
  }
}
`)

	// 2. HAProxy
	writeDiscoverFixture(t, root, "haproxy/haproxy.cfg", `
frontend https_in
  bind *:443 ssl crt /etc/ssl/edge.pem
  bind 0.0.0.0:443 ssl crt /etc/ssl/edge.pem
  bind [::]:443 ssl crt /etc/ssl/edge.pem
  bind 127.0.0.1:443 ssl crt /etc/ssl/edge.pem
  bind 203.0.113.10:8443 ssl crt /etc/ssl/edge.pem
  # bind 203.0.113.99:443 ssl crt /etc/ssl/edge.pem

backend app_servers
  server app1 backend.example.com:8443 ssl verify required
  server plain plain-backend.example.com:8080
  # server commented commented-backend.example.com:443 ssl
`)

	// 3. Envoy
	writeDiscoverFixture(t, root, "envoy/envoy.yaml", `
static_resources:
  listeners:
    - name: tls_listener
      address:
        socket_address:
          address: 203.0.113.20
          port_value: 8443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context: {}
    - name: wildcard_tls_listener
      address:
        socket_address:
          address: 0.0.0.0
          port_value: 443
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
    - name: plain_listener
      address:
        socket_address:
          address: 203.0.113.21
          port_value: 80
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.raw_buffer
  clusters:
    - name: tls_upstream
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          common_tls_context: {}
      load_assignment:
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: upstream.example.com
                      port_value: 9443
    - name: plain_upstream
      load_assignment:
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address:
                      address: plain-upstream.example.com
                      port_value: 8080
`)

	// 4. Traefik (YAML + TOML)
	writeDiscoverFixture(t, root, "traefik/dynamic.yaml", `
http:
  routers:
    web:
      # rule: "Host(`+"`commented-traefik.example.com`"+`)"
      rule: "Host(`+"`traefik-yaml.example.com`"+`) || Host(`+"`traefik-alt.example.com`"+`)"
      tls: {}
tcp:
  routers:
    db:
      rule: "HostSNI(`+"`sni-yaml.example.com`"+`) || HostSNI(`+"`*`"+`)"
      tls:
        passthrough: true
`)
	writeDiscoverFixture(t, root, "traefik/routes.toml", `
[http.routers.api]
  # rule = "Host(`+"`commented-toml.example.com`"+`)"
  rule = "Host(`+"`traefik-toml.example.com`"+`, `+"`*.wild-toml.example.com`"+`)"
  [http.routers.api.tls]

[tcp.routers.pg]
  rule = 'HostSNI(`+"`sni-toml.example.com`"+`)'
  [tcp.routers.pg.tls]
    passthrough = true
`)

	// 5. Kubernetes Ingress (multi-doc + duplicate with nginx api.example.com)
	writeDiscoverFixture(t, root, "k8s/ingress.yaml", `
apiVersion: v1
kind: ConfigMap
metadata:
  name: ignore-me
data:
  host: ignored-cm.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: prod-ingress
spec:
  tls:
    - hosts:
        - k8s-tls.example.com
        - api.example.com
        - "*.wild-k8s.example.com"
        - "{{ .Values.host }}"
  rules:
    - host: k8s-tls.example.com
    - host: k8s-rule.example.com
    - host: localhost
`)

	// 6. Terraform (AWS + Azure + GCP)
	writeDiscoverFixture(t, root, "infra/main.tf", `
resource "aws_route53_record" "web" {
  name = "r53.example.com."
  type = "A"
}

resource "aws_route53_record" "txt_ignore" {
  name = "spf.example.com."
  type = "TXT"
}

resource "aws_route53_record" "dynamic_ignore" {
  name = "${var.env}.dynamic.example.com"
  type = "A"
}

resource "aws_cloudfront_distribution" "cdn" {
  aliases = ["cdn1.example.com", "cdn2.example.com.", "*.wild-cdn.example.com"]
}

resource "aws_api_gateway_domain_name" "v1" {
  domain_name = "apigw1.example.com"
}

resource "aws_apigatewayv2_domain_name" "v2" {
  domain_name = "apigw2.example.com"
}

resource "azurerm_cdn_frontdoor_custom_domain" "fd" {
  host_name = "az-fd.example.com"
}

resource "azurerm_application_gateway" "gw" {
  http_listener {
    name      = "l1"
    host_name = "az-gw1.example.com"
  }
  http_listener {
    name       = "l2"
    host_names = ["az-gw2.example.com", "az-gw3.example.com"]
  }
}

resource "google_dns_record_set" "gcp_dns" {
  name = "gcp-dns.example.com."
  type = "A"
}

resource "google_compute_managed_ssl_certificate" "gcp_ssl" {
  managed {
    domains = ["gcp-ssl.example.com."]
  }
}
`)

	// 7. CloudFormation (YAML + JSON)
	writeDiscoverFixture(t, root, "cfn/edge.yaml", `
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  EdgeDNS:
    Type: AWS::Route53::RecordSet
    Properties:
      Name: cfn-r53.example.com.
      Type: A
  DynamicDNS:
    Type: AWS::Route53::RecordSet
    Properties:
      Name: !Sub "${Subdomain}.example.com"
      Type: A
  EdgeCDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Aliases:
          - cfn-cdn.example.com
          - "*.wild-cfn.example.com"
  EdgeAPI:
    Type: AWS::ApiGateway::DomainName
    Properties:
      DomainName: cfn-api1.example.com
`)
	writeDiscoverFixture(t, root, "cfn/api.json", `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "V2Domain": {
      "Type": "AWS::ApiGatewayV2::DomainName",
      "Properties": {
        "DomainName": "cfn-api2.example.com"
      }
    },
    "JsonDNS": {
      "Type": "AWS::Route53::RecordSet",
      "Properties": {
        "Name": "cfn-json.example.com.",
        "Type": "CNAME"
      }
    }
  }
}`)

	// 8. SSH configs (client + server)
	writeDiscoverFixture(t, root, ".ssh/config", `
# Host commented
#   HostName commented-ssh.example.com

Host bastion
  HostName bastion.example.com
  Port 2222

Host app-prod
  HostName app-ssh.example.com

Host local-dev
  HostName localhost
  Port 22

Host dynamic
  HostName %h.internal.example.com
`)
	writeDiscoverFixture(t, root, "ssh/sshd_config", `
Port 2200
ListenAddress 0.0.0.0
ListenAddress ::
ListenAddress 127.0.0.1
ListenAddress 203.0.113.50
ListenAddress 203.0.113.51:2225
`)

	// Ignored directories and symlink outside root
	writeDiscoverFixture(t, root, "vendor/nginx.conf", "server { listen 443 ssl; server_name vendor.example.com; }\n")
	writeDiscoverFixture(t, root, "node_modules/nginx.conf", "server { listen 443 ssl; server_name nm.example.com; }\n")
	outside := t.TempDir()
	writeDiscoverFixture(t, outside, "secret.conf", "server { listen 443 ssl; server_name symlinked.example.com; }\n")
	if err := os.Symlink(filepath.Join(outside, "secret.conf"), filepath.Join(root, "nginx", "link.conf")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	wantTargets := []string{
		// SSH targets (sorted by Kind="ssh", then Addr)
		"ssh://203.0.113.50:2200",
		"ssh://203.0.113.51:2225",
		"ssh://app-ssh.example.com:22",
		"ssh://bastion.example.com:2222",
		// TLS targets (sorted by Kind="tls", then Addr)
		"tls://203.0.113.10:8443",
		"tls://203.0.113.20:8443",
		"tls://admin.example.com:8443",
		"tls://api.example.com:443",
		"tls://apigw1.example.com:443",
		"tls://apigw2.example.com:443",
		"tls://az-fd.example.com:443",
		"tls://az-gw1.example.com:443",
		"tls://az-gw2.example.com:443",
		"tls://az-gw3.example.com:443",
		"tls://backend.example.com:8443",
		"tls://cdn1.example.com:443",
		"tls://cdn2.example.com:443",
		"tls://cfn-api1.example.com:443",
		"tls://cfn-api2.example.com:443",
		"tls://cfn-cdn.example.com:443",
		"tls://cfn-json.example.com:443",
		"tls://cfn-r53.example.com:443",
		"tls://gcp-dns.example.com:443",
		"tls://gcp-ssl.example.com:443",
		"tls://k8s-rule.example.com:443",
		"tls://k8s-tls.example.com:443",
		"tls://r53.example.com:443",
		"tls://sni-toml.example.com:443",
		"tls://sni-yaml.example.com:443",
		"tls://traefik-alt.example.com:443",
		"tls://traefik-toml.example.com:443",
		"tls://traefik-yaml.example.com:443",
		"tls://upstream.example.com:9443",
		"tls://www.example.com:443",
	}

	gotTargets := make([]string, 0, len(got))
	kindsSeen := map[string]int{}
	for _, d := range got {
		gotTargets = append(gotTargets, d.Target.String())
		kindsSeen[d.SourceKind]++
		if d.SourceFile == "" || d.SourceKind == "" {
			t.Fatalf("discovered target missing metadata: %+v", d)
		}
	}

	if !reflect.DeepEqual(gotTargets, wantTargets) {
		t.Fatalf("Discover targets mismatch.\ngot  (%d): %v\nwant (%d): %v", len(gotTargets), gotTargets, len(wantTargets), wantTargets)
	}

	for _, wantKind := range []string{"nginx", "haproxy", "envoy", "traefik", "k8s-ingress", "terraform", "cloudformation", "ssh"} {
		if kindsSeen[wantKind] == 0 {
			t.Fatalf("expected at least one discovered target of source_kind %q, got counts: %v", wantKind, kindsSeen)
		}
	}
}

func TestDiscoverCyclicYAMLAliasesDoNotOverflow(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// Generic self-referential YAML anchor across YAML extractors (Envoy, Traefik, K8s, CFN).
	writeDiscoverFixture(t, root, "cyclic/basic.yaml", `
a: &a
  b: *a
`)

	// Envoy cyclic anchors inside listener TLS inspection and socket address walking.
	writeDiscoverFixture(t, root, "envoy/cyclic.yaml", `
static_resources:
  listeners:
    - &listener
      name: cyclic_tls_listener
      address: &addr
        loop: *addr
        socket_address:
          address: 203.0.113.60
          port_value: 8443
      filter_chains:
        - transport_socket: &ts
            name: custom_socket
            typed_config:
              loop: *ts
              common_tls_context: {}
      self: *listener
`)

	// Traefik cyclic YAML anchor alongside a valid router rule.
	writeDiscoverFixture(t, root, "traefik/cyclic.yaml", `
http:
  routers:
    loop: &loop
      next: *loop
      rule: "Host(`+"`cyclic-traefik.example.com`"+`)"
`)

	// Kubernetes self-referential List items.
	writeDiscoverFixture(t, root, "k8s/cyclic-list.yaml", `
apiVersion: v1
kind: List
items:
  - &list_item
    apiVersion: v1
    kind: List
    items:
      - *list_item
      - apiVersion: networking.k8s.io/v1
        kind: Ingress
        spec:
          rules:
            - host: cyclic-k8s.example.com
`)

	// CloudFormation template containing cyclic YAML anchors alongside a valid record.
	writeDiscoverFixture(t, root, "cfn/cyclic.yaml", `
AWSTemplateFormatVersion: '2010-09-09'
Metadata: &meta
  Loop: *meta
Resources:
  CyclicRef: &res
    Type: AWS::Route53::RecordSet
    Properties:
      Name: cyclic-cfn.example.com.
      Type: A
      Extra: *res
`)

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover with cyclic YAML failed: %v", err)
	}

	gotTargets := make([]string, 0, len(got))
	for _, d := range got {
		gotTargets = append(gotTargets, d.Target.String())
	}
	wantTargets := []string{
		"tls://203.0.113.60:8443",
		"tls://cyclic-cfn.example.com:443",
		"tls://cyclic-k8s.example.com:443",
		"tls://cyclic-traefik.example.com:443",
	}
	if !reflect.DeepEqual(gotTargets, wantTargets) {
		t.Fatalf("cyclic YAML Discover mismatch.\ngot:  %v\nwant: %v", gotTargets, wantTargets)
	}
}

func TestDiscoverRejectsLinkLocalAndMulticastIPs(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// Nginx
	writeDiscoverFixture(t, root, "nginx/ips.conf", `
server {
  listen 443 ssl;
  server_name 169.254.169.254 fe80::1 224.0.0.1 ff02::1 203.0.113.41;
}
`)

	// HAProxy
	writeDiscoverFixture(t, root, "haproxy/ips.cfg", `
frontend https_in
  bind 169.254.169.254:443 ssl crt /etc/ssl/edge.pem
  bind [fe80::1]:443 ssl crt /etc/ssl/edge.pem
  bind 224.0.0.1:443 ssl crt /etc/ssl/edge.pem
  bind [ff02::1]:443 ssl crt /etc/ssl/edge.pem
  bind 203.0.113.42:8443 ssl crt /etc/ssl/edge.pem
`)

	// Envoy
	writeDiscoverFixture(t, root, "envoy/ips.yaml", `
static_resources:
  clusters:
    - name: bad_ips
      transport_socket:
        name: envoy.transport_sockets.tls
      load_assignment:
        endpoints:
          - lb_endpoints:
              - endpoint:
                  address:
                    socket_address: { address: 169.254.169.254, port_value: 443 }
              - endpoint:
                  address:
                    socket_address: { address: "fe80::1", port_value: 443 }
              - endpoint:
                  address:
                    socket_address: { address: 224.0.0.1, port_value: 443 }
              - endpoint:
                  address:
                    socket_address: { address: "ff02::1", port_value: 443 }
              - endpoint:
                  address:
                    socket_address: { address: 203.0.113.43, port_value: 9443 }
`)

	// Traefik
	writeDiscoverFixture(t, root, "traefik/ips.yaml", `
http:
  routers:
    bad:
      rule: "Host(`+"`169.254.169.254`"+`) || Host(`+"`fe80::1`"+`) || Host(`+"`224.0.0.1`"+`) || Host(`+"`ff02::1`"+`) || Host(`+"`203.0.113.44`"+`)"
`)

	// K8s Ingress
	writeDiscoverFixture(t, root, "k8s/ips.yaml", `
apiVersion: networking.k8s.io/v1
kind: Ingress
spec:
  rules:
    - host: 169.254.169.254
    - host: "fe80::1"
    - host: 224.0.0.1
    - host: "ff02::1"
    - host: 203.0.113.45
`)

	// Terraform
	writeDiscoverFixture(t, root, "infra/ips.tf", `
resource "aws_cloudfront_distribution" "cdn" {
  aliases = ["169.254.169.254", "fe80::1", "224.0.0.1", "ff02::1", "203.0.113.46"]
}
`)

	// CloudFormation
	writeDiscoverFixture(t, root, "cfn/ips.yaml", `
AWSTemplateFormatVersion: '2010-09-09'
Resources:
  EdgeCDN:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Aliases:
          - 169.254.169.254
          - "fe80::1"
          - 224.0.0.1
          - "ff02::1"
          - 203.0.113.47
`)

	// SSH
	writeDiscoverFixture(t, root, "ssh/sshd_config", `
Port 22
ListenAddress 169.254.169.254
ListenAddress [fe80::1]:22
ListenAddress 224.0.0.1
ListenAddress [ff02::1]:22
ListenAddress 203.0.113.48
`)

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}

	gotTargets := make([]string, 0, len(got))
	for _, d := range got {
		gotTargets = append(gotTargets, d.Target.String())
	}
	wantTargets := []string{
		"ssh://203.0.113.48:22",
		"tls://203.0.113.41:443",
		"tls://203.0.113.42:8443",
		"tls://203.0.113.43:9443",
		"tls://203.0.113.44:443",
		"tls://203.0.113.45:443",
		"tls://203.0.113.46:443",
		"tls://203.0.113.47:443",
	}
	if !reflect.DeepEqual(gotTargets, wantTargets) {
		t.Fatalf("link-local/multicast filter mismatch.\ngot:  %v\nwant: %v", gotTargets, wantTargets)
	}
}

func TestDiscoverTraefikTOMLHygiene(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	// Cargo.toml and pyproject.toml must be ignored even if they contain a rule key.
	writeDiscoverFixture(t, root, "Cargo.toml", `
[package.metadata.example]
rule = "Host(`+"`ignored-cargo.example.com`"+`)"
`)
	writeDiscoverFixture(t, root, "sub/pyproject.toml", `
[tool.example]
rule = "Host(`+"`ignored-pyproject.example.com`"+`)"
`)

	// Line tracking across escaped newlines in TOML multiline strings.
	writeDiscoverFixture(t, root, "traefik/multiline.toml", ""+
		"[http.routers.first]\n"+ // line 1
		"desc = \"\"\"line two \\\n"+ // line 2 (escaped newline)
		"line three \\\n"+ // line 3 (escaped newline)
		"line four\"\"\"\n"+ // line 4
		"rule = \"Host(`multiline.example.com`)\"\n", // line 5
	)

	got, err := probe.Discover(root)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 discovered target, got %d: %+v", len(got), got)
	}
	if got[0].Target.String() != "tls://multiline.example.com:443" {
		t.Fatalf("unexpected target: %+v", got[0])
	}
	if got[0].Line != 5 {
		t.Fatalf("expected line 5 after multiline escaped newlines, got %d", got[0].Line)
	}
}

func TestDiscoverSkipsNonRegularFilesFIFOAndSocket(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX named pipes (mkfifo) are not applicable on Windows")
	}

	root := t.TempDir()
	writeDiscoverFixture(t, root, "nginx/good.conf", `
http {
  server {
    listen 443 ssl;
    server_name good-regular.example.com;
  }
}
`)

	fifoPath := filepath.Join(root, "nginx", "hang.conf")
	if out, err := exec.CommandContext(t.Context(), "mkfifo", fifoPath).CombinedOutput(); err != nil {
		t.Fatalf("mkfifo %s: %v (%s)", fifoPath, err, string(out))
	}

	sockDir := filepath.Join(root, "envoy")
	if err := os.MkdirAll(sockDir, 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", sockDir, err)
	}
	sockPath := filepath.Join(sockDir, "s.yaml")
	if len(sockPath) < 100 {
		ln, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sockPath)
		if err != nil {
			t.Fatalf("listen unix %s: %v", sockPath, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
	}

	type discRes struct {
		targets []probe.DiscoveredTarget
		err     error
	}
	done := make(chan discRes, 1)
	go func() {
		targets, err := probe.Discover(root)
		done <- discRes{targets: targets, err: err}
	}()

	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("Discover failed on directory containing FIFO/socket: %v", res.err)
		}
		if len(res.targets) != 1 || res.targets[0].Target.String() != "tls://good-regular.example.com:443" {
			t.Fatalf("unexpected discovered targets: %+v", res.targets)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Discover hung on non-regular FIFO file instead of skipping it before open")
	}
}

func TestDiscoverThroughSymlinkRoot(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	realRoot := filepath.Join(parent, "real-repo")
	writeDiscoverFixture(t, realRoot, "nginx/edge.conf", `
http {
  server {
    listen 443 ssl;
    server_name symlink-edge.example.com;
  }
}
`)
	linkRoot := filepath.Join(parent, "current-link")
	if err := os.Symlink(realRoot, linkRoot); err != nil {
		t.Fatalf("symlink %s -> %s: %v", linkRoot, realRoot, err)
	}

	got, err := probe.Discover(linkRoot)
	if err != nil {
		t.Fatalf("Discover through symlink root failed: %v", err)
	}
	if len(got) != 1 || got[0].Target.String() != "tls://symlink-edge.example.com:443" {
		t.Fatalf("expected 1 discovered target through symlink root, got %+v", got)
	}
}
