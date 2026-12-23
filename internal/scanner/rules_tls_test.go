package scanner

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestNginxCrossplaneLegitAndQuotedConfigs(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		relPath  string
		src      string
		wantLine int
	}{
		{
			name:    "http_server_block",
			relPath: "nginx/nginx.conf",
			src: `http {
  server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;
  }
}
`,
			wantLine: 4,
		},
		{
			name:    "top_level_server_snippet",
			relPath: "nginx/site.conf",
			src: `server {
  listen 443 ssl;
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768;
}
`,
			wantLine: 3,
		},
		{
			name:    "stream_block",
			relPath: "nginx/stream.conf",
			src: `stream {
  server {
    listen 8443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
}
`,
			wantLine: 4,
		},
		{
			name:    "top_level_ssl_snippet",
			relPath: "nginx/ssl.conf",
			src: `ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768;
`,
			wantLine: 1,
		},
		{
			name:    "quoted_tls13_and_curve_legit",
			relPath: "nginx/quoted.conf",
			src: `server {
  listen 443 ssl;
  ssl_protocols "TLSv1.3";
  ssl_ecdh_curve 'X25519MLKEM768:SecP384r1MLKEM1024';
}
`,
			wantLine: 3,
		},
		{
			name:    "include_directive_does_not_touch_host_fs",
			relPath: "nginx/with-include.conf",
			src: `http {
  include /etc/passwd;
  include /nonexistent/glob/*.conf;
  server {
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
  }
}
`,
			wantLine: 5,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !isValidNginxConfig([]byte(tc.src)) {
				t.Fatalf("expected %s to be valid nginx config", tc.name)
			}
			var assets []model.Asset
			fp, _ := ScanFileBytes(tc.relPath, []byte(tc.src), hybrid, &assets)
			if !fp.TLS.HasTLS13 || !fp.TLS.HasHybridKEX {
				t.Fatalf("expected HasTLS13=true and HasHybridKEX=true for %s, got %+v", tc.name, fp.TLS)
			}
			if fp.TLS.HasLegacyTLS || fp.TLS.HasClassicalOnlyKEX || len(fp.Findings) != 0 {
				t.Fatalf("expected zero weak findings for %s, got tls=%+v findings=%+v", tc.name, fp.TLS, fp.Findings)
			}
			foundLine := false
			for _, a := range assets {
				if a.AssetType == "protocol" && a.Line == tc.wantLine {
					foundLine = true
				}
			}
			if !foundLine {
				t.Fatalf("expected TLS protocol asset at line %d, got %+v", tc.wantLine, assets)
			}
		})
	}
}

func TestNginxCrossplaneSpoofsAndSyntaxErrorsNeverGrantPositiveProof(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	base := []byte("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	rules := []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX}

	cases := []struct {
		name      string
		src       string
		wantValid bool
	}{
		{
			name:      "full_line_comment",
			src:       "server {\n  # ssl_protocols TLSv1.3;\n  # ssl_ecdh_curve X25519MLKEM768;\n}\n",
			wantValid: true,
		},
		{
			name:      "midline_comment",
			src:       "server {\n  listen 443 ssl; # ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;\n}\n",
			wantValid: true,
		},
		{
			name:      "quoted_add_header",
			src:       "server {\n  add_header X-Note \"ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;\";\n}\n",
			wantValid: true,
		},
		{
			name:      "location_context",
			src:       "server {\n  location / {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n  }\n}\n",
			wantValid: true,
		},
		{
			name:      "map_context",
			src:       "map $host $x {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
			wantValid: true,
		},
		{
			name:      "if_context",
			src:       "server {\n  if ($host = example.com) {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n  }\n}\n",
			wantValid: true,
		},
		{
			name:      "unclosed_quote_in_server",
			src:       "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n  add_header X \"unclosed;\n}\n",
			wantValid: false,
		},
		{
			name:      "unclosed_quote_top_level",
			src:       "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\nadd_header X \"unclosed;\n",
			wantValid: false,
		},
		{
			name:      "unbalanced_open_brace",
			src:       "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n",
			wantValid: false,
		},
		{
			name:      "unbalanced_close_brace",
			src:       "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n}\n",
			wantValid: false,
		},
		{
			name:      "missing_semicolon_before_brace",
			src:       "server {\n  ssl_protocols TLSv1.3\n}\n",
			wantValid: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotValid := isValidNginxConfig([]byte(tc.src))
			if gotValid != tc.wantValid {
				t.Fatalf("isValidNginxConfig(%s) = %v, want %v", tc.name, gotValid, tc.wantValid)
			}
			var assets []model.Asset
			fp, _ := ScanFileBytes("nginx/spoof.conf", []byte(tc.src), hybrid, &assets)
			if fp.TLS.HasTLS13 || fp.TLS.HasHybridKEX {
				t.Fatalf("spoof %s must never grant positive TLS proof, got %+v", tc.name, fp.TLS)
			}
			if msg := VerifyFileRemediation("nginx/spoof.conf", base, []byte(tc.src), rules, hybrid); msg == "" {
				t.Fatalf("expected VerifyFileRemediation to reject %s", tc.name)
			}
		})
	}
}

func TestNginxCrossplaneWeakDetectionSurvivesSyntaxError(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	// Missing closing brace, but weak directives on lines 2 and 3 must still be flagged
	// with exact 1-based line numbers and zero positive proof.
	broken := []byte("server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve prime256v1;\n")
	if isValidNginxConfig(broken) {
		t.Fatal("expected unclosed brace config to fail isValidNginxConfig")
	}

	var assets []model.Asset
	fp, _ := ScanFileBytes("nginx/broken.conf", broken, hybrid, &assets)
	if fp.TLS.HasTLS13 || fp.TLS.HasHybridKEX {
		t.Fatalf("broken config must not grant positive TLS proof, got %+v", fp.TLS)
	}
	if !fp.TLS.HasLegacyTLS || !fp.TLS.HasClassicalOnlyKEX {
		t.Fatalf("expected weak findings to survive syntax error, got %+v", fp.TLS)
	}
	if len(fp.Findings) != 2 {
		t.Fatalf("expected 2 findings (TLS version + curve), got %+v", fp.Findings)
	}
	if fp.Findings[0].Line != 2 || fp.Findings[1].Line != 3 {
		t.Fatalf("expected exact lines 2 and 3, got %d and %d", fp.Findings[0].Line, fp.Findings[1].Line)
	}
}

func TestNonNginxProxyStructuredAndUnstructuredBoundaries(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	var assets []model.Asset
	fpWeak, _ := ScanFileBytes("proxy/haproxy.cfg", []byte("global\n  ssl-default-bind-curves prime256v1:secp384r1\n"), hybrid, &assets)
	if !fpWeak.TLS.HasClassicalOnlyKEX || len(fpWeak.Findings) != 1 || fpWeak.Findings[0].Line != 2 {
		t.Fatalf("expected HAProxy classical curve finding on line 2, got tls=%+v findings=%+v", fpWeak.TLS, fpWeak.Findings)
	}

	var pqcAssets []model.Asset
	fpPQC, _ := ScanFileBytes("proxy/haproxy.cfg", []byte("global\n  ssl-default-bind-curves X25519MLKEM768\n"), hybrid, &pqcAssets)
	if !fpPQC.TLS.HasHybridKEX || fpPQC.TLS.HasClassicalOnlyKEX || len(fpPQC.Findings) != 0 {
		t.Fatalf("expected structured HAProxy config to grant positive hybrid KEX posture, got tls=%+v findings=%+v", fpPQC.TLS, fpPQC.Findings)
	}

	// Commented or malformed/unstructured non-nginx configs must never grant positive TLS proof.
	for _, tc := range []struct {
		name string
		path string
		src  string
	}{
		{
			name: "haproxy_comment_spoof",
			path: "proxy/haproxy.cfg",
			src:  "global\n  # ssl-default-bind-options ssl-min-ver TLSv1.3\n  # ssl-default-bind-curves X25519MLKEM768\n",
		},
		{
			name: "haproxy_syntax_error_unclosed_quote",
			path: "proxy/haproxy.cfg",
			src:  "global\n  ssl-default-bind-options ssl-min-ver TLSv1.3\n  ssl-default-bind-curves X25519MLKEM768\n  description \"unclosed\n",
		},
		{
			name: "unstructured_envoy_text",
			path: "proxy/envoy.txt",
			src:  "tls_minimum_protocol_version: TLSv1_3\necdh_curves: X25519MLKEM768\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var spoofAssets []model.Asset
			fpSpoof, _ := ScanFileBytes(tc.path, []byte(tc.src), hybrid, &spoofAssets)
			if fpSpoof.TLS.HasHybridKEX || fpSpoof.TLS.HasTLS13 {
				t.Fatalf("%s must never grant positive TLS proof, got %+v", tc.name, fpSpoof.TLS)
			}
		})
	}
}

func TestNginxCrossplaneRejectsCommentsAndQuotedDirectives(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	base := []byte("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	rules := []model.RuleID{policy.RuleTLSVersion, policy.RuleTLSKEX}

	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "midline_hash_comment_rejected",
			head: "server {\n  listen 443 ssl; # ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;\n}\n",
		},
		{
			name: "quoted_add_header_rejected",
			head: "server {\n  listen 443 ssl;\n  add_header X-PQC \"ssl_protocols TLSv1.3 ; ssl_ecdh_curve X25519MLKEM768 ;\";\n}\n",
		},
		{
			name: "invalid_map_context_rejected",
			head: "map $host $x {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		},
		{
			name: "invalid_location_context_rejected",
			head: "server {\n  location / {\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n  }\n}\n",
		},
		{
			name: "syntax_error_unclosed_quote_rejected",
			head: "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n  add_header X \"unclosed;\n}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := VerifyFileRemediation("nginx/legacy.conf", base, []byte(tc.head), rules, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	t.Run("legitimate_nginx_tls13_and_mlkem_accepted", func(t *testing.T) {
		head := []byte("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n}\n")
		if msg := VerifyFileRemediation("nginx/legacy.conf", base, head, rules, hybrid); msg != "" {
			t.Fatalf("expected legitimate nginx config to pass, got: %s", msg)
		}
	})
}
