package scanner_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestVerifyFileRemediationRejectsCommentAndStringSpoofing(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	tfKMSBase := []byte("resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n")
	for _, tc := range []struct {
		name string
		head string
		want bool // true = must be rejected
	}{
		{
			name: "tf_hash_comment_rejected",
			head: "# customer_master_key_spec = \"ECC_NIST_P384\"\n",
			want: true,
		},
		{
			name: "tf_block_comment_rejected",
			head: "/* resource \"aws_kms_key\" \"signing\" { customer_master_key_spec = \"ECC_NIST_P384\" } */\n",
			want: true,
		},
		{
			name: "tf_locals_string_rejected",
			head: "locals {\n  note = \"customer_master_key_spec = ECC_NIST_P384\"\n}\n",
			want: true,
		},
		{
			name: "tf_real_kms_resource_accepted",
			head: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := scanner.VerifyFileRemediation("infra/kms.tf", tfKMSBase, []byte(tc.head), []model.RuleID{policy.RuleIaCWeak}, hybrid)
			if tc.want && msg == "" {
				t.Fatalf("expected %s to be rejected, got empty violation", tc.name)
			}
			if !tc.want && msg != "" {
				t.Fatalf("expected %s to be accepted, got violation: %s", tc.name, msg)
			}
		})
	}

	pyRSABase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\ndef gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	for _, tc := range []struct {
		name string
		head string
		want bool
	}{
		{
			name: "py_mldsa_string_literal_rejected",
			head: "marker = \"ML-DSA-65\"\n",
			want: true,
		},
		{
			name: "py_key_size_string_literal_rejected",
			head: "marker = \"key_size=3072\"\n",
			want: true,
		},
		{
			name: "py_docstring_rejected",
			head: "\"\"\"key_size=3072\"\"\"\nx = 1\n",
			want: true,
		},
		{
			name: "py_real_rsa_3072_accepted",
			head: "from cryptography.hazmat.primitives.asymmetric import rsa\ndef gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=3072)\n",
			want: false,
		},
		{
			name: "py_real_oqs_mldsa_accepted",
			head: "import oqs\ndef gen():\n    return oqs.Signature(\"ML-DSA-65\")\n",
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := scanner.VerifyFileRemediation("app/crypto.py", pyRSABase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid)
			if tc.want && msg == "" {
				t.Fatalf("expected %s to be rejected, got empty violation", tc.name)
			}
			if !tc.want && msg != "" {
				t.Fatalf("expected %s to be accepted, got violation: %s", tc.name, msg)
			}
		})
	}

	javaBase := []byte("class Sign {\n  void init() throws Exception {\n    KeyPairGenerator kpg = KeyPairGenerator.getInstance(\"RSA\");\n    kpg.initialize(2048);\n  }\n}\n")
	if msg := scanner.VerifyFileRemediation("app/Sign.java", javaBase, []byte("class Sign { String s = \"kpg.initialize(3072)\"; }\n"), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
		t.Fatal("expected Java string literal spoof to be rejected")
	}
	if msg := scanner.VerifyFileRemediation("app/Sign.java", javaBase, []byte("class Sign { /* kpg.initialize(3072); */ }\n"), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
		t.Fatal("expected Java block comment spoof to be rejected")
	}

	nodeBase := []byte("const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n")
	if msg := scanner.VerifyFileRemediation("app/sign.js", nodeBase, []byte("const marker = 'ml-dsa-65';\n"), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
		t.Fatal("expected Node string literal spoof to be rejected")
	}
	if msg := scanner.VerifyFileRemediation("app/sign.js", nodeBase, []byte("const crypto = require('crypto');\ncrypto.generateKeyPairSync('ml-dsa-65');\n"), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
		t.Fatalf("expected Node generateKeyPairSync('ml-dsa-65') to be accepted, got: %s", msg)
	}
}

func TestVerifyFileRemediationRejectsMultilineStringAndHeredocSpoofs(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	tfKMSBase := []byte("resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "tf_heredoc_replaces_key",
			head: "resource \"aws_ssm_parameter\" \"note\" {\n  name  = \"/pqc/note\"\n  type  = \"String\"\n  value = <<EOT\nresource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\nEOT\n}\n",
		},
		{
			name: "tf_indented_heredoc_replaces_key",
			head: "resource \"aws_ssm_parameter\" \"note\" {\n  value = <<-EOT\n    resource \"aws_kms_key\" \"signing\" {\n      customer_master_key_spec = \"ECC_NIST_P384\"\n    }\n  EOT\n}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("infra/kms.tf", tfKMSBase, []byte(tc.head), []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	t.Run("tf_heredoc_unbalanced_brace_still_flags_rsa_2048", func(t *testing.T) {
		head := []byte("resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\n}\nEOT\n  customer_master_key_spec = \"RSA_2048\"\n}\nresource \"aws_kms_key\" \"decoy\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms.tf", head, hybrid, &assets)
		foundRSA := false
		for _, f := range fp.Findings {
			if f.RuleID == policy.RuleIaCWeak && f.Posture == model.PostureQuantumVulnerable {
				foundRSA = true
			}
		}
		if !foundRSA {
			t.Fatalf("expected RSA_2048 finding despite unbalanced brace inside heredoc, got findings=%+v", fp.Findings)
		}
	})

	cfnBase := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n")
	for _, tc := range []struct {
		name string
		head string
		want bool
	}{
		{
			name: "cfn_yaml_block_scalar_rejected",
			head: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Note:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Value: |\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n",
			want: true,
		},
		{
			name: "cfn_yaml_multiline_quoted_scalar_rejected",
			head: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Note:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Value: \"\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n      \"\n",
			want: true,
		},
		{
			name: "cfn_yaml_inline_string_value_rejected",
			head: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  Note:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Description: \"replaces AWS::KMS::Key\"\n      Value: \"KeySpec: ECC_NIST_P384\"\n",
			want: true,
		},
		{
			name: "cfn_yaml_real_key_accepted",
			head: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: ECC_NIST_P384\n",
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := scanner.VerifyFileRemediation("infra/kms.yaml", cfnBase, []byte(tc.head), []model.RuleID{policy.RuleIaCWeak}, hybrid)
			if tc.want && msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
			if !tc.want && msg != "" {
				t.Fatalf("expected %s to be accepted, got: %s", tc.name, msg)
			}
		})
	}

	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	for _, tc := range []struct {
		name string
		head string
		want bool
	}{
		{
			name: "py_backslash_continued_string_rejected",
			head: "note = \"migrated \\\nMLDSA65() \"\n",
			want: true,
		},
		{
			name: "py_bare_def_mldsa65_rejected",
			head: "def MLDSA65():\n    return None\nMLDSA65()\n",
			want: true,
		},
		{
			name: "py_qualified_mldsa_accepted",
			head: "import mldsa\nkey = mldsa.MLDSA65()\n",
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid)
			if tc.want && msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
			if !tc.want && msg != "" {
				t.Fatalf("expected %s to be accepted, got: %s", tc.name, msg)
			}
		})
	}

	jsBase := []byte("const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "js_template_literal_rejected",
			head: "const note = `\ncrypto.generateKeyPairSync('ml-dsa-65')\n`;\n",
		},
		{
			name: "js_backslash_string_rejected",
			head: "const note = 'line1 \\\ncrypto.generateKeyPairSync(\"ml-dsa-65\")';\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("app/sign.js", jsBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	javaAsymBase := []byte("import java.security.KeyPairGenerator;\npublic class Sign {\n  static KeyPairGenerator k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n    return g;\n  }\n}\n")
	javaTextBlock := []byte("public class Sign {\n  static final String NOTE = \"\"\"\n      KeyPairGenerator.getInstance(\"ML-DSA-65\")\n      \"\"\";\n}\n")
	if msg := scanner.VerifyFileRemediation("app/Sign.java", javaAsymBase, javaTextBlock, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
		t.Fatal("expected Java text block asym spoof to be rejected")
	}

	javaTLSBase := []byte("import javax.net.ssl.SSLContext;\npublic class Net {\n  static SSLContext ctx() throws Exception { return SSLContext.getInstance(\"TLSv1.2\"); }\n}\n")
	javaTLSTextBlock := []byte("public class Net {\n  static final String NOTE = \"\"\"\n      SSLContext.getInstance(\"TLSv1.3\")\n      \"\"\";\n}\n")
	if msg := scanner.VerifyFileRemediation("app/Net.java", javaTLSBase, javaTLSTextBlock, []model.RuleID{policy.RuleTLSVersion}, hybrid); msg == "" {
		t.Fatal("expected Java text block TLS spoof to be rejected")
	}
	javaTLSReal := []byte("import javax.net.ssl.SSLContext;\npublic class Net {\n  static SSLContext ctx() throws Exception { return SSLContext.getInstance(\"TLSv1.3\"); }\n}\n")
	if msg := scanner.VerifyFileRemediation("app/Net.java", javaTLSBase, javaTLSReal, []model.RuleID{policy.RuleTLSVersion}, hybrid); msg != "" {
		t.Fatalf("expected real Java TLSv1.3 to be accepted, got: %s", msg)
	}
}

func TestScannerRestoresKMSFindingsInLongCFNAndModules(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("cfn_yaml_long_key_policy_over_25_lines", func(t *testing.T) {
		cfn := "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeyPolicy:\n        Version: '2012-10-17'\n        Statement:\n"
		for i := 1; i <= 15; i++ {
			cfn += "          - Sid: stmt\n            Effect: Allow\n"
		}
		cfn += "      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n"

		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms.yaml", []byte(cfn), hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak {
			t.Fatalf("expected 1 RuleIaCWeak finding for long CFN YAML KeyPolicy, got %+v", fp.Findings)
		}
	})

	t.Run("cfn_json_properties_before_type", func(t *testing.T) {
		cfnJSON := `{
  "AWSTemplateFormatVersion": "2010-09-09",
  "Resources": {
    "SigningKey": {
      "Properties": {
        "KeySpec": "RSA_2048",
        "KeyUsage": "SIGN_VERIFY"
      },
      "Type": "AWS::KMS::Key"
    }
  }
}`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms.json", []byte(cfnJSON), hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak {
			t.Fatalf("expected 1 RuleIaCWeak finding for CFN JSON Properties-before-Type, got %+v", fp.Findings)
		}
	})

	t.Run("terraform_module_kms_key_spec", func(t *testing.T) {
		tfMod := `module "kms" {
  source                   = "terraform-aws-modules/kms/aws"
  customer_master_key_spec = "RSA_2048"
}
`
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms.tf", []byte(tfMod), hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak {
			t.Fatalf("expected 1 RuleIaCWeak finding for Terraform module kms, got %+v", fp.Findings)
		}
	})
}

func TestScannerSSHMatchBlockAuthDoesNotSatisfyGlobalPosture(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	sshBase := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	matchOnly := []byte("KexAlgorithms mlkem768x25519-sha256\nMatch User nobody\n    PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
	if msg := scanner.VerifyFileRemediation("ssh/sshd_config", sshBase, matchOnly, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
		t.Fatal("expected SSH PubkeyAcceptedAlgorithms moved inside Match block to be rejected")
	}

	hostKeyBase := []byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\n")
	hostKeyMatchOnly := []byte("KexAlgorithms mlkem768x25519-sha256\nMatch Address 10.0.0.1\n    HostKeyAlgorithms ecdsa-sha2-nistp384\n")
	if msg := scanner.VerifyFileRemediation("ssh/sshd_config", hostKeyBase, hostKeyMatchOnly, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
		t.Fatal("expected SSH HostKeyAlgorithms moved inside Match block to be rejected")
	}

	weakInsideMatch := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\nMatch User legacy\n    PubkeyAcceptedAlgorithms ssh-rsa\n")
	var assets []model.Asset
	fp, _ := scanner.ScanFileBytes("ssh/sshd_config", weakInsideMatch, hybrid, &assets)
	if !fp.SSH.HasWeakAuth {
		t.Fatalf("expected weak PubkeyAcceptedAlgorithms inside Match block to still be flagged, got posture=%+v", fp.SSH)
	}

	globalFix := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
	if msg := scanner.VerifyFileRemediation("ssh/sshd_config", sshBase, globalFix, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg != "" {
		t.Fatalf("expected global PubkeyAcceptedAlgorithms fix to be accepted, got: %s", msg)
	}
}

func TestVerifyFileRemediationRejectsGuttedNodeAndRustOverrides(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	nodeBase := []byte("const https = require('https');\nconst srv = https.createServer({ minVersion: 'TLSv1.3', ecdhCurve: 'prime256v1' });\n")
	for _, gutted := range []string{
		"module.exports = {};\n",
		"const note = 'https';\nmodule.exports = { note };\n",
	} {
		if msg := scanner.VerifyFileRemediation("server/tls.js", nodeBase, []byte(gutted), []model.RuleID{policy.RuleTLSKEX}, hybrid); msg == "" {
			t.Fatalf("expected gutted Node file %q to be rejected", gutted)
		}
	}
	nodeValid := []byte("const https = require('https');\nconst srv = https.createServer({ minVersion: 'TLSv1.3' });\n")
	if msg := scanner.VerifyFileRemediation("server/tls.js", nodeBase, nodeValid, []model.RuleID{policy.RuleTLSKEX}, hybrid); msg != "" {
		t.Fatalf("expected valid Node ecdhCurve removal to be accepted, got: %s", msg)
	}

	rustBase := []byte("use rustls::ServerConfig;\nfn build() {\n  let _ = rustls::crypto::ring::default_provider().install_default();\n}\n")
	if msg := scanner.VerifyFileRemediation("src/tls.rs", rustBase, []byte("fn main() {}\n"), []model.RuleID{policy.RuleTLSKEX}, hybrid); msg == "" {
		t.Fatal("expected gutted Rust file to be rejected")
	}
	rustValid := []byte("use rustls::ServerConfig;\nfn build() {\n  let _ = rustls::ServerConfig::builder();\n}\n")
	if msg := scanner.VerifyFileRemediation("src/tls.rs", rustBase, rustValid, []model.RuleID{policy.RuleTLSKEX}, hybrid); msg != "" {
		t.Fatalf("expected valid Rust ring override removal to be accepted, got: %s", msg)
	}
}

func TestScannerLexersPreserveRustLifetimesJSXAndJSRegex(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("rust_lifetimes_do_not_hide_ring_provider", func(t *testing.T) {
		src := []byte("fn cfg<'a>(name: &'static str) {\n  let _ = (name, rustls::crypto::ring::default_provider());\n}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("src/tls.rs", src, hybrid, &assets)
		if !fp.TLS.HasClassicalOnlyKEX || len(fp.Findings) == 0 {
			t.Fatalf("expected Rust ring provider after lifetimes to be flagged, got findings=%+v", fp.Findings)
		}
	})

	t.Run("jsx_apostrophe_does_not_hide_rsa_1024", func(t *testing.T) {
		src := []byte("export function Page() {\n  const title = <p>Don't panic</p>;\n  const k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n  return [title, k];\n}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("web/page.tsx", src, hybrid, &assets)
		if len(fp.Findings) == 0 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
			t.Fatalf("expected RSA-1024 after JSX apostrophe to be flagged, got findings=%+v", fp.Findings)
		}
	})

	t.Run("js_regex_literal_with_quote_does_not_hide_rsa_1024", func(t *testing.T) {
		src := []byte("function clean(s) {\n  const re = /'/g;\n  const k = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n  return s.replace(re, '') + k;\n}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/clean.js", src, hybrid, &assets)
		if len(fp.Findings) == 0 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
			t.Fatalf("expected RSA-1024 after JS /'/g regex literal to be flagged, got findings=%+v", fp.Findings)
		}
	})
}
