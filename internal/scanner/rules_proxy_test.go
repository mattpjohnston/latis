package scanner

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestHAProxyTLSScanning(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name           string
		relPath        string
		src            string
		wantTLS13      bool
		wantLegacy     bool
		wantHybridKEX  bool
		wantClassKEX   bool
		wantNeedOSSL35 bool
		wantRules      []model.RuleID
		wantExempted   int
		wantLines      map[model.RuleID]int
	}{
		{
			name:    "weak_global_and_bind_options",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.2
  ssl-default-bind-curves P-256:X25519
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 2,
				policy.RuleTLSKEX:     3,
			},
		},
		{
			name:    "weak_no_tlsv13_and_force_tlsv12",
			relPath: "proxy/haproxy-edge.cfg",
			src: `global
  ssl-default-bind-options no-tlsv13
  ssl-default-server-options force-tlsv12
  ssl-default-server-curves prime256v1:secp384r1
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSVersion, policy.RuleTLSKEX},
		},
		{
			name:    "weak_frontend_bind_options",
			relPath: "proxy/edge.haproxy",
			src: `frontend https_in
  bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.1 curves P-256:X25519
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 2,
				policy.RuleTLSKEX:     2,
			},
		},
		{
			name:    "generic_cfg_with_haproxy_sections",
			relPath: "deploy/edge.cfg",
			src: `listen https_lb
  bind *:443 ssl crt "/etc/ssl/cert#1.pem" ssl-min-ver TLSv1.3 curves X25519MLKEM768:SecP384r1MLKEM1024
`,
			wantTLS13:      true,
			wantHybridKEX:  true,
			wantNeedOSSL35: true,
		},
		{
			name:    "compliant_global_tls13_and_mlkem",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets
  ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024
`,
			wantTLS13:      true,
			wantHybridKEX:  true,
			wantNeedOSSL35: true,
		},
		{
			name:    "inline_exemptions_respected",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.2 # latis-exempt: legacy partner
  ssl-default-bind-curves P-256:X25519 # pqc-exempt: tracking ticket
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantExempted: 2,
		},
		{
			name:    "commented_spoof_rejected",
			relPath: "proxy/haproxy.cfg",
			src: `global
  # ssl-default-bind-options ssl-min-ver TLSv1.3
  # ssl-default-bind-curves X25519MLKEM768
frontend https_in
  # bind :443 ssl ssl-min-ver TLSv1.3 curves X25519MLKEM768
  http-request set-header X-Note "ssl-min-ver TLSv1.3 curves X25519MLKEM768"
`,
		},
		{
			name:    "contradictory_tls13_and_no_tlsv13_fails_closed",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.3 no-tlsv13
`,
			wantLegacy: true,
			wantRules:  []model.RuleID{policy.RuleTLSVersion},
		},
		{
			name:    "ssl_max_ver_tls12_alone_emits_legacy_finding",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-max-ver TLSv1.2
  ssl-default-server-options ssl-max-ver TLSv1.1
frontend https_in
  bind :443 ssl crt /etc/ssl/site.pem ssl-max-ver TLSv1.0
backend app_be
  default-server ssl-max-ver TLSv1.2
  server app1 10.0.0.1:443 ssl ssl-max-ver TLSv1.2
`,
			wantLegacy: true,
			wantRules: []model.RuleID{
				policy.RuleTLSVersion,
				policy.RuleTLSVersion,
				policy.RuleTLSVersion,
				policy.RuleTLSVersion,
				policy.RuleTLSVersion,
			},
		},
		{
			name:    "ssl_min_ver_tls13_with_ssl_max_ver_tls12_same_line_fails_closed",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.2
`,
			wantLegacy: true,
			wantRules:  []model.RuleID{policy.RuleTLSVersion},
			wantLines:  map[model.RuleID]int{policy.RuleTLSVersion: 2},
		},
		{
			name:    "ssl_min_ver_tls13_with_ssl_max_ver_tls12_same_block_fails_closed",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.3
  ssl-default-bind-options ssl-max-ver TLSv1.2
`,
			wantLegacy: true,
			wantRules:  []model.RuleID{policy.RuleTLSVersion},
			wantLines:  map[model.RuleID]int{policy.RuleTLSVersion: 3},
		},
		{
			name:    "ssl_min_ver_tls13_with_ssl_max_ver_tls13_compliant",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.3 ssl-max-ver TLSv1.3
`,
			wantTLS13: true,
		},
		{
			name:    "syntax_error_withholds_positive_keeps_weak",
			relPath: "proxy/haproxy.cfg",
			src: `global
  ssl-default-bind-options ssl-min-ver TLSv1.3
  ssl-default-bind-curves P-256:X25519
  description "unclosed quote
`,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSKEX},
		},
		{
			name:    "non_haproxy_setup_cfg_ignored",
			relPath: "setup.cfg",
			src: `[metadata]
name = example
version = 1.0.0
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := ScanFileBytes(tc.relPath, []byte(tc.src), hybrid, &assets)
			assertTLSPosture(t, tc.name, fp, tc.wantTLS13, tc.wantLegacy, tc.wantHybridKEX, tc.wantClassKEX)
			if fp.Needs.Has(model.NeedOpenSSL35) != tc.wantNeedOSSL35 {
				t.Fatalf("%s: NeedOpenSSL35=%v, want %v", tc.name, fp.Needs.Has(model.NeedOpenSSL35), tc.wantNeedOSSL35)
			}
			assertFindings(t, tc.name, fp.Findings, tc.wantRules, tc.wantExempted, tc.wantLines)
			if tc.wantTLS13 && !hasAssetTypePosture(assets, "protocol", model.PosturePQCReady) {
				t.Fatalf("%s: expected PQC-ready protocol asset, got %+v", tc.name, assets)
			}
			if tc.wantHybridKEX && !hasAssetPrimitivePosture(assets, "kem", model.PosturePQCReady) {
				t.Fatalf("%s: expected PQC-ready KEM asset, got %+v", tc.name, assets)
			}
		})
	}

	t.Run("remediation_verification", func(t *testing.T) {
		base := []byte("global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\n  ssl-default-bind-curves P-256:X25519\n")
		rules := []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX}
		good := []byte("global\n  ssl-default-bind-options ssl-min-ver TLSv1.3\n  ssl-default-bind-curves X25519MLKEM768:SecP384r1MLKEM1024\n")
		if msg := VerifyFileRemediation("proxy/haproxy.cfg", base, good, rules, hybrid); msg != "" {
			t.Fatalf("expected compliant HAProxy remediation to pass, got: %s", msg)
		}
		spoof := []byte("global\n  # ssl-default-bind-options ssl-min-ver TLSv1.3\n  # ssl-default-bind-curves X25519MLKEM768\n")
		if msg := VerifyFileRemediation("proxy/haproxy.cfg", base, spoof, rules, hybrid); msg == "" {
			t.Fatal("expected commented HAProxy spoof to be rejected")
		}
	})
}

func TestEnvoyYAMLAndJSONTLSScanning(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name          string
		relPath       string
		src           string
		wantTLS13     bool
		wantLegacy    bool
		wantHybridKEX bool
		wantClassKEX  bool
		wantRules     []model.RuleID
		wantExempted  int
		wantLines     map[model.RuleID]int
	}{
		{
			name:    "envoy_yaml_weak_tls12_and_sequence_curves",
			relPath: "proxy/envoy.yaml",
			src: `static_resources:
  listeners:
    - name: listener_0
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_2
                  ecdh_curves:
                    - P-256
                    - X25519
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 10,
				policy.RuleTLSKEX:     12,
			},
		},
		{
			name:    "envoy_yaml_weak_tls_auto_and_scalar_curve",
			relPath: "k8s/envoy-proxy.yml",
			src: `apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
spec:
  tls:
    minimumProtocolVersion: TLS_AUTO
    ecdhCurves: "P-256:P-384"
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 5,
				policy.RuleTLSKEX:     6,
			},
		},
		{
			name:    "envoy_yaml_compliant_tls13_and_mlkem",
			relPath: "proxy/envoy.yaml",
			src: `static_resources:
  listeners:
    - filter_chains:
        - transport_socket:
            typed_config:
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_3
                  ecdh_curves:
                    - X25519MLKEM768
                    - SecP384r1MLKEM1024
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "envoy_yaml_commented_spoof_rejected",
			relPath: "proxy/envoy.yaml",
			src: `static_resources:
  listeners: []
  # tls_minimum_protocol_version: TLSv1_3
  # ecdh_curves:
  #   - X25519MLKEM768
`,
		},
		{
			name:    "envoy_yaml_inline_exemption",
			relPath: "proxy/envoy.yaml",
			src: `common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_2 # latis-exempt: partner compatibility
    ecdh_curves: # pqc-exempt: waiting on envoy 1.34
      - P-256
      - X25519
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantExempted: 2,
		},
		{
			name:    "envoy_json_weak_tls12_and_curves",
			relPath: "proxy/envoy.json",
			src: `{
  "static_resources": {
    "listeners": [
      {
        "filter_chains": [
          {
            "transport_socket": {
              "typed_config": {
                "common_tls_context": {
                  "tls_params": {
                    "tls_minimum_protocol_version": "TLSv1_2",
                    "ecdh_curves": ["P-256", "X25519"]
                  }
                }
              }
            }
          }
        ]
      }
    ]
  }
}
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 11,
				policy.RuleTLSKEX:     12,
			},
		},
		{
			name:    "envoy_json_compliant_tls13_and_mlkem",
			relPath: "proxy/envoy.json",
			src: `{
  "static_resources": {
    "listeners": [
      {
        "filter_chains": [
          {
            "transport_socket": {
              "typed_config": {
                "common_tls_context": {
                  "tls_params": {
                    "tls_minimum_protocol_version": "TLSv1_3",
                    "ecdh_curves": ["X25519MLKEM768", "SecP384r1MLKEM1024"]
                  }
                }
              }
            }
          }
        ]
      }
    ]
  }
}
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "envoy_json_comment_spoof_invalid_json_rejected",
			relPath: "proxy/envoy.json",
			src: `# "tls_minimum_protocol_version": "TLSv1_3"
{
  "common_tls_context": {
    "tls_params": {
      "tls_minimum_protocol_version": "TLSv1_3",
      "ecdh_curves": ["X25519MLKEM768"]
    }
  }
}
`,
		},
		{
			name:    "envoy_json_string_spoof_rejected",
			relPath: "proxy/envoy.json",
			src: `{
  "note": "common_tls_context tls_minimum_protocol_version: TLSv1_3 ecdh_curves: X25519MLKEM768"
}
`,
		},
		{
			name:    "envoy_yaml_duplicate_keys_weak_then_compliant_fails_closed",
			relPath: "proxy/envoy.yaml",
			src: `common_tls_context:
  tls_params:
    tls_minimum_protocol_version: TLSv1_2
    tls_minimum_protocol_version: TLSv1_3
    ecdh_curves:
      - P-256
    ecdh_curves:
      - X25519MLKEM768
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 3,
				policy.RuleTLSKEX:     6,
			},
		},
		{
			name:    "envoy_json_duplicate_keys_weak_then_compliant_fails_closed",
			relPath: "proxy/envoy.json",
			src: `{
  "common_tls_context": {
    "tls_params": {
      "tls_minimum_protocol_version": "TLSv1_2",
      "tls_minimum_protocol_version": "TLSv1_3",
      "ecdh_curves": ["P-256", "X25519"],
      "ecdh_curves": ["X25519MLKEM768"]
    }
  }
}
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 4,
				policy.RuleTLSKEX:     6,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := ScanFileBytes(tc.relPath, []byte(tc.src), hybrid, &assets)
			assertTLSPosture(t, tc.name, fp, tc.wantTLS13, tc.wantLegacy, tc.wantHybridKEX, tc.wantClassKEX)
			assertFindings(t, tc.name, fp.Findings, tc.wantRules, tc.wantExempted, tc.wantLines)
			if tc.wantTLS13 && !hasAssetTypePosture(assets, "protocol", model.PosturePQCReady) {
				t.Fatalf("%s: expected PQC-ready protocol asset, got %+v", tc.name, assets)
			}
			if tc.wantHybridKEX && !hasAssetPrimitivePosture(assets, "kem", model.PosturePQCReady) {
				t.Fatalf("%s: expected PQC-ready KEM asset, got %+v", tc.name, assets)
			}
		})
	}
}

func TestTraefikYAMLCRDAndTOMLTLSScanning(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name          string
		relPath       string
		src           string
		wantTLS13     bool
		wantLegacy    bool
		wantHybridKEX bool
		wantClassKEX  bool
		wantRules     []model.RuleID
		wantExempted  int
		wantLines     map[model.RuleID]int
	}{
		{
			name:    "traefik_yaml_dynamic_weak",
			relPath: "traefik/dynamic.yaml",
			src: `tls:
  options:
    default:
      minVersion: VersionTLS12
      curvePreferences:
        - CurveP256
        - X25519
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 4,
				policy.RuleTLSKEX:     6,
			},
		},
		{
			name:    "traefik_yaml_dynamic_compliant",
			relPath: "traefik/dynamic.yaml",
			src: `tls:
  options:
    default:
      minVersion: VersionTLS13
      curvePreferences:
        - X25519MLKEM768
        - SecP384r1MLKEM1024
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "traefik_yaml_commented_spoof_rejected",
			relPath: "traefik/dynamic.yaml",
			src: `tls:
  options:
    default:
      # minVersion: VersionTLS13
      # curvePreferences:
      #   - X25519MLKEM768
      sniStrict: true
`,
		},
		{
			name:    "traefik_k8s_tlsoption_crd_weak",
			relPath: "k8s/tlsoption.yaml",
			src: `apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: legacy-tls
spec:
  minVersion: VersionTLS12
  curvePreferences:
    - CurveP256
    - CurveP384
    - X25519
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 6,
				policy.RuleTLSKEX:     8,
			},
		},
		{
			name:    "traefik_k8s_tlsoption_crd_compliant",
			relPath: "k8s/tlsoption.yaml",
			src: `apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: pqc-tls
spec:
  minVersion: VersionTLS13
  curvePreferences:
    - X25519MLKEM768
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "traefik_toml_weak_inline_and_multiline_array",
			relPath: "traefik.toml",
			src: `[tls.options.default]
  minVersion = "VersionTLS12"
  curvePreferences = ["CurveP256", "X25519"]
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 2,
				policy.RuleTLSKEX:     3,
			},
		},
		{
			name:    "traefik_toml_dynamic_non_traefik_filename_compliant",
			relPath: "dynamic/tls.toml",
			src: `[tls.options.default]
  minVersion = "VersionTLS13"
  curvePreferences = [
    # hybrid PQC group
    "X25519MLKEM768",
    "SecP384r1MLKEM1024",
  ]
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "traefik_toml_inline_table_compliant",
			relPath: "config/traefik-dynamic.toml",
			src: `[tls.options]
  default = { minVersion = "VersionTLS13", curvePreferences = ["X25519MLKEM768"] }
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "traefik_toml_comment_and_multiline_string_spoofs_rejected",
			relPath: "traefik.toml",
			src: `[http.middlewares.note]
  # [tls.options.default]
  # minVersion = "VersionTLS13"
  # curvePreferences = ["X25519MLKEM768"]
  description = """
[tls.options.default]
minVersion = "VersionTLS13"
curvePreferences = ["X25519MLKEM768"]
"""
`,
		},
		{
			name:    "traefik_toml_syntax_error_withholds_positive",
			relPath: "traefik.toml",
			src: `[tls.options.default]
  minVersion = "VersionTLS13"
  curvePreferences = ["X25519MLKEM768"
`,
		},
		{
			name:    "traefik_toml_inline_exemption",
			relPath: "traefik.toml",
			src: `[tls.options.legacy]
  minVersion = "VersionTLS12" # latis-exempt: legacy client
  curvePreferences = ["CurveP256", "X25519"] # pqc-exempt: migration Q3
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantExempted: 2,
		},
		{
			name:    "traefik_yaml_duplicate_keys_weak_then_compliant_fails_closed",
			relPath: "traefik/dynamic.yaml",
			src: `tls:
  options:
    default:
      minVersion: VersionTLS12
      minVersion: VersionTLS13
      curvePreferences:
        - CurveP256
      curvePreferences:
        - X25519MLKEM768
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 4,
				policy.RuleTLSKEX:     7,
			},
		},
		{
			name:    "traefik_k8s_crd_duplicate_keys_weak_then_compliant_fails_closed",
			relPath: "k8s/tlsoption.yaml",
			src: `apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: dup-tls
spec:
  minVersion: VersionTLS12
  minVersion: VersionTLS13
  curvePreferences:
    - CurveP256
  curvePreferences:
    - X25519MLKEM768
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 6,
				policy.RuleTLSKEX:     9,
			},
		},
		{
			name:    "traefik_toml_duplicate_keys_weak_then_compliant_fails_closed",
			relPath: "traefik.toml",
			src: `[tls.options.default]
  minVersion = "VersionTLS12"
  minVersion = "VersionTLS13"
  curvePreferences = ["CurveP256", "X25519"]
  curvePreferences = ["X25519MLKEM768"]
`,
			wantLegacy:   true,
			wantClassKEX: true,
			wantRules:    []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX},
			wantLines: map[model.RuleID]int{
				policy.RuleTLSVersion: 2,
				policy.RuleTLSKEX:     4,
			},
		},
		{
			name:    "traefik_toml_valid_bare_scalars_preserve_positive_posture",
			relPath: "traefik.toml",
			src: `[tls.options.default]
  minVersion = "VersionTLS13"
  curvePreferences = ["X25519MLKEM768"]
  sniStrict = true
  timeout = 30
  ratio = 1.5e+2
  hexVal = 0xdead_beef
  octVal = 0o755
  binVal = 0b1010_0101
  infVal = +inf
  nanVal = nan
  created = 2026-04-12T10:15:30Z
  localDate = 2026-04-12
  localTime = 10:15:30.125
`,
			wantTLS13:     true,
			wantHybridKEX: true,
		},
		{
			name:    "traefik_toml_invalid_bare_scalar_withholds_positive_posture",
			relPath: "traefik.toml",
			src: `[tls.options.default]
  minVersion = "VersionTLS13"
  broken = not valid toml
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := ScanFileBytes(tc.relPath, []byte(tc.src), hybrid, &assets)
			assertTLSPosture(t, tc.name, fp, tc.wantTLS13, tc.wantLegacy, tc.wantHybridKEX, tc.wantClassKEX)
			assertFindings(t, tc.name, fp.Findings, tc.wantRules, tc.wantExempted, tc.wantLines)
			if tc.wantTLS13 && !hasAssetTypePosture(assets, "protocol", model.PosturePQCReady) {
				t.Fatalf("%s: expected PQC-ready protocol asset, got %+v", tc.name, assets)
			}
			if tc.wantHybridKEX && !hasAssetPrimitivePosture(assets, "kem", model.PosturePQCReady) {
				t.Fatalf("%s: expected PQC-ready KEM asset, got %+v", tc.name, assets)
			}
		})
	}

	t.Run("traefik_toml_remediation_verification", func(t *testing.T) {
		base := []byte("[tls.options.default]\n  minVersion = \"VersionTLS12\"\n  curvePreferences = [\"CurveP256\", \"X25519\"]\n")
		rules := []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX}
		good := []byte("[tls.options.default]\n  minVersion = \"VersionTLS13\"\n  curvePreferences = [\"X25519MLKEM768\"]\n")
		if msg := VerifyFileRemediation("traefik.toml", base, good, rules, hybrid); msg != "" {
			t.Fatalf("expected compliant Traefik TOML remediation to pass, got: %s", msg)
		}
		spoof := []byte("# [tls.options.default]\n# minVersion = \"VersionTLS13\"\n# curvePreferences = [\"X25519MLKEM768\"]\n")
		if msg := VerifyFileRemediation("traefik.toml", base, spoof, rules, hybrid); msg == "" {
			t.Fatal("expected commented Traefik TOML spoof to be rejected")
		}
	})

	t.Run("traefik_curve_remediation_hint_consistent_with_verifier", func(t *testing.T) {
		var assets []model.Asset
		src := []byte("[tls.options.default]\n  curvePreferences = [\"CurveP256\", \"X25519\"]\n")
		fp, _ := ScanFileBytes("traefik.toml", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleTLSKEX {
			t.Fatalf("expected single %s finding, got %+v", policy.RuleTLSKEX, fp.Findings)
		}
		rem := fp.Findings[0].Remediation
		if !strings.Contains(rem, "X25519MLKEM768") || !strings.Contains(rem, "SecP384r1MLKEM1024") {
			t.Fatalf("expected remediation to recommend X25519MLKEM768 and SecP384r1MLKEM1024, got: %s", rem)
		}
		if strings.Contains(strings.ToLower(rem), "omit") {
			t.Fatalf("remediation must not suggest omitting curvePreferences, got: %s", rem)
		}
	})

	t.Run("traefik_toml_invalid_bare_scalar_and_duplicate_keys_fail_isValidProxyConfig", func(t *testing.T) {
		invalidBare := []byte("[tls.options.default]\n  minVersion = \"VersionTLS13\"\n  broken = not valid toml\n")
		if isValidProxyConfig("traefik.toml", invalidBare) {
			t.Fatal("expected broken bare scalar TOML to fail isValidProxyConfig")
		}
		var assets []model.Asset
		fp, _ := ScanFileBytes("traefik.toml", invalidBare, hybrid, &assets)
		if fp.TLS.HasTLS13 {
			t.Fatalf("expected malformed TOML with invalid bare scalar to withhold HasTLS13, got %+v", fp.TLS)
		}

		dupTOML := []byte("[tls.options.default]\n  minVersion = \"VersionTLS12\"\n  minVersion = \"VersionTLS13\"\n")
		if isValidProxyConfig("traefik.toml", dupTOML) {
			t.Fatal("expected duplicate-key TOML to fail isValidProxyConfig")
		}
	})
}

func TestProxyFileDiscoveryAndTOMLManifestNonRegression(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	for _, p := range []string{
		"haproxy.cfg",
		"proxy/haproxy-edge.cfg",
		"proxy/lb.haproxy",
		"traefik.toml",
		"dynamic/tls.toml",
		"Cargo.toml",
		"pyproject.toml",
	} {
		if !ShouldScanPath(p) {
			t.Fatalf("expected ShouldScanPath(%q) = true", p)
		}
	}

	// Cargo.toml continues routing cleanly to rules_infra.go without proxy interference.
	var cargoAssets []model.Asset
	cargoLegacy := []byte("[package]\nname = \"svc\"\n\n[dependencies]\nrustls = { version = \"0.23.20\", features = [\"ring\"] }\n")
	fpLegacy, _ := ScanFileBytes("rust/Cargo.toml", cargoLegacy, hybrid, &cargoAssets)
	if len(fpLegacy.Findings) != 2 {
		t.Fatalf("expected 2 rustls findings in legacy Cargo.toml, got %+v", fpLegacy.Findings)
	}
	for _, f := range fpLegacy.Findings {
		if f.RuleID != policy.RuleDepFloor {
			t.Fatalf("expected only %s findings in Cargo.toml, got %+v", policy.RuleDepFloor, f)
		}
	}

	var cargoPQCAssets []model.Asset
	cargoPQC := []byte("[package]\nname = \"svc\"\n\n[dependencies]\nrustls = \"0.23.27\"\n")
	fpClean, _ := ScanFileBytes("rust/Cargo.toml", cargoPQC, hybrid, &cargoPQCAssets)
	if len(fpClean.Findings) != 0 {
		t.Fatalf("expected 0 findings in compliant Cargo.toml, got %+v", fpClean.Findings)
	}

	// pyproject.toml scans cleanly with zero false positives.
	var pyAssets []model.Asset
	pyproject := []byte("[project]\nname = \"demo\"\nrequires-python = \">=3.12\"\ndependencies = [\"cryptography>=44.0\"]\n")
	fpPy, _ := ScanFileBytes("pyproject.toml", pyproject, hybrid, &pyAssets)
	if len(fpPy.Findings) != 0 || fpPy.TLS.HasTLS13 || fpPy.TLS.HasLegacyTLS || fpPy.TLS.HasHybridKEX || fpPy.TLS.HasClassicalOnlyKEX {
		t.Fatalf("expected clean pyproject.toml scan, got tls=%+v findings=%+v", fpPy.TLS, fpPy.Findings)
	}

	// CloudFormation JSON dispatch recognizes new resource types.
	for _, resourceType := range []string{
		"AWS::CloudFront::Distribution",
		"AWS::ApiGateway::DomainName",
		"AWS::ApiGatewayV2::DomainName",
		"AWS::Transfer::Server",
	} {
		if !isCloudFormationJSONContent(`{"Resources":{"R":{"Type":"` + resourceType + `"}}}`) {
			t.Fatalf("expected isCloudFormationJSONContent to recognize %s", resourceType)
		}
	}
}

func assertTLSPosture(t *testing.T, name string, fp model.FilePosture, wantTLS13, wantLegacy, wantHybridKEX, wantClassKEX bool) {
	t.Helper()
	if fp.TLS.HasTLS13 != wantTLS13 ||
		fp.TLS.HasLegacyTLS != wantLegacy ||
		fp.TLS.HasHybridKEX != wantHybridKEX ||
		fp.TLS.HasClassicalOnlyKEX != wantClassKEX {
		t.Fatalf("%s: TLS posture = %+v, want HasTLS13=%v HasLegacyTLS=%v HasHybridKEX=%v HasClassicalOnlyKEX=%v",
			name, fp.TLS, wantTLS13, wantLegacy, wantHybridKEX, wantClassKEX)
	}
}

func assertFindings(t *testing.T, name string, findings []model.Finding, wantRules []model.RuleID, wantExempted int, wantLines map[model.RuleID]int) {
	t.Helper()
	if len(findings) != len(wantRules) {
		t.Fatalf("%s: got %d findings (%+v), want %d (%v)", name, len(findings), findings, len(wantRules), wantRules)
	}
	wantCounts := map[model.RuleID]int{}
	for _, r := range wantRules {
		wantCounts[r]++
	}
	gotCounts := map[model.RuleID]int{}
	gotExempted := 0
	for _, f := range findings {
		gotCounts[f.RuleID]++
		if f.Exempted {
			gotExempted++
		}
		if wantLine, ok := wantLines[f.RuleID]; ok && f.Line != wantLine {
			t.Fatalf("%s: rule %s line = %d, want %d", name, f.RuleID, f.Line, wantLine)
		}
	}
	for r, c := range wantCounts {
		if gotCounts[r] != c {
			t.Fatalf("%s: rule %s count = %d, want %d (findings=%+v)", name, r, gotCounts[r], c, findings)
		}
	}
	if gotExempted != wantExempted {
		t.Fatalf("%s: exempted count = %d, want %d", name, gotExempted, wantExempted)
	}
}

func hasAssetTypePosture(assets []model.Asset, assetType string, posture model.Posture) bool {
	for _, a := range assets {
		if a.AssetType == assetType && a.Posture == posture {
			return true
		}
	}
	return false
}

func hasAssetPrimitivePosture(assets []model.Asset, primitive string, posture model.Posture) bool {
	for _, a := range assets {
		if a.Primitive == primitive && a.Posture == posture {
			return true
		}
	}
	return false
}
