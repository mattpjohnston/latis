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

func TestVer5P1TargetIntegrityRejectsParserSpoofs(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	cfnBase := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n      KeyUsage: SIGN_VERIFY\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "cfn_sub_tagged_block_scalar_rejected",
			head: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  MigrationNote:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Type: String\n      Value: !Sub |\n        Type: AWS::KMS::Key\n        KeySpec: ECC_NIST_P384\n",
		},
		{
			name: "cfn_join_list_item_block_scalar_rejected",
			head: "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  MigrationNote:\n    Type: AWS::SSM::Parameter\n    Properties:\n      Type: String\n      Value: !Join\n        - \"\\n\"\n        - - |\n            Type: AWS::KMS::Key\n            KeySpec: ECC_NIST_P384\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("infra/kms.yaml", cfnBase, []byte(tc.head), []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "hcl_indented_heredoc_terminator_still_flags_rsa_2048",
			head: "resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\nSigning key\n  EOT\n  customer_master_key_spec = \"RSA_2048\"\n  tags = {\n    note = <<X\nEOT\nX\n  }\n}\n\nresource \"aws_kms_key\" \"audit\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
		},
		{
			name: "hcl_trailing_space_heredoc_terminator_still_flags_rsa_2048",
			head: "resource \"aws_kms_key\" \"signing\" {\n  description = <<EOT\nSigning key\nEOT  \n  customer_master_key_spec = \"RSA_2048\"\n  tags = {\n    note = <<X\nEOT\nX\n  }\n}\n\nresource \"aws_kms_key\" \"audit\" {\n  customer_master_key_spec = \"ECC_NIST_P384\"\n}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("infra/kms.tf", []byte(tc.head), hybrid, &assets)
			foundRSA := false
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleIaCWeak && f.Posture == model.PostureQuantumVulnerable {
					foundRSA = true
				}
			}
			if !foundRSA {
				t.Fatalf("expected RSA_2048 finding in %s, got findings=%+v", tc.name, fp.Findings)
			}
		})
	}

	jsBase := []byte("const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nmodule.exports = kp;\n")
	for _, tc := range []struct {
		name string
		file string
		head string
	}{
		{
			name: "js_nested_template_literal_rejected",
			file: "app/sign.js",
			head: "const crypto = require('crypto');\nconst note = `${`crypto.generateKeyPairSync('ml-dsa-65')`}`;\nmodule.exports = note;\n",
		},
		{
			name: "js_html_comment_rejected",
			file: "app/sign.js",
			head: "<!-- crypto.generateKeyPairSync('ml-dsa-65')\nmodule.exports = {};\n",
		},
		{
			name: "jsx_text_node_rejected",
			file: "web/Sign.jsx",
			head: "export function Sign() {\n  return <p>crypto.generateKeyPairSync('ml-dsa-65')</p>;\n}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation(tc.file, jsBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	javaBase := []byte("import java.security.KeyPairGenerator;\npublic class Sign {\n  static KeyPairGenerator k() throws Exception {\n    KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n    g.initialize(2048);\n    return g;\n  }\n}\n")
	t.Run("java_unicode_escaped_comment_rejected", func(t *testing.T) {
		head := []byte("public class Sign {\n  \\u002f\\u002f KeyPairGenerator.getInstance(\"ML-DSA-65\");\n}\n")
		if msg := scanner.VerifyFileRemediation("app/Sign.java", javaBase, head, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
			t.Fatal("expected Java \\u002f\\u002f unicode-escaped comment spoof to be rejected")
		}
	})

	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	t.Run("python_pep701_nested_fstring_rejected", func(t *testing.T) {
		head := []byte("note = f\"{\"mldsa.MLDSA65()\"}\"\n")
		if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, head, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
			t.Fatal("expected Python PEP 701 nested-quote f-string spoof to be rejected")
		}
	})
}

func TestVer5P1YAMLAndJSONParityShapes(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("cfn_yaml_apostrophe_in_description_does_not_hide_rsa_2048", func(t *testing.T) {
		src := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      Description: Partner's JWT signing key\n      KeySpec: RSA_2048\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms.yaml", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak || fp.Findings[0].Line != 7 {
			t.Fatalf("expected LATIS-IAC-001 at line 7, got %+v", fp.Findings)
		}
	})

	t.Run("cfn_yaml_apostrophe_in_description_legitimate_p384_fix_accepted", func(t *testing.T) {
		base := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      KeySpec: RSA_2048\n")
		head := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      Description: Partner's signing key\n      KeySpec: ECC_NIST_P384\n")
		if msg := scanner.VerifyFileRemediation("infra/kms.yaml", base, head, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected legitimate CFN P-384 fix with apostrophe to pass, got: %s", msg)
		}
	})

	t.Run("cfn_yaml_flow_mapping_detected", func(t *testing.T) {
		src := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties: {KeySpec: RSA_2048, KeyUsage: SIGN_VERIFY}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms-flow.yaml", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak || fp.Findings[0].Line != 5 {
			t.Fatalf("expected LATIS-IAC-001 at line 5, got %+v", fp.Findings)
		}
	})

	t.Run("cfn_yaml_quoted_keys_detected", func(t *testing.T) {
		src := []byte("AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    \"Type\": \"AWS::KMS::Key\"\n    \"Properties\":\n      \"KeySpec\": \"RSA_2048\"\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms-quoted.yaml", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak || fp.Findings[0].Line != 6 {
			t.Fatalf("expected LATIS-IAC-001 at line 6, got %+v", fp.Findings)
		}
	})

	t.Run("cfn_json_utf8_bom_detected", func(t *testing.T) {
		src := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"AWSTemplateFormatVersion":"2010-09-09","Resources":{"SigningKey":{"Type":"AWS::KMS::Key","Properties":{"KeySpec":"RSA_2048"}}}}`)...)
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms-bom.json", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak {
			t.Fatalf("expected LATIS-IAC-001 for UTF-8 BOM CFN JSON, got %+v", fp.Findings)
		}
	})

	t.Run("k8s_ingress_apostrophe_does_not_hide_tls_findings", func(t *testing.T) {
		src := []byte("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: partner\n  annotations:\n    owner: Partner's edge team\n    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1.2\"\n    nginx.ingress.kubernetes.io/ssl-ecdh-curve: \"prime256v1\"\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("k8s/ingress.yaml", src, hybrid, &assets)
		if len(fp.Findings) != 2 {
			t.Fatalf("expected 2 findings (TLS-001 and TLS-002), got %+v", fp.Findings)
		}
	})
}

func TestVer5P1SSHAuthModifiersEqualsAndFirstWins(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	pubkeyBase := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "pubkey_plus_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms +ecdsa-sha2-nistp384\n",
		},
		{
			name: "pubkey_caret_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ^ecdsa-sha2-nistp384\n",
		},
		{
			name: "pubkey_minus_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms -ssh-rsa\n",
		},
		{
			name: "pubkey_equals_first_value_wins_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms=ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("ssh/sshd_config", pubkeyBase, []byte(tc.head), []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	hostKeyBase := []byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-rsa\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "hostkey_plus_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms +ecdsa-sha2-nistp384\n",
		},
		{
			name: "hostkey_caret_prefix_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ^ecdsa-sha2-nistp384\n",
		},
		{
			name: "hostkey_equals_first_value_wins_rejected",
			head: "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms=ssh-rsa\nHostKeyAlgorithms ecdsa-sha2-nistp384\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("ssh/sshd_config", hostKeyBase, []byte(tc.head), []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}
}

func TestVer5P2NodeGuttingAndPythonStandInRejected(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("node_gutting_with_connect_keyword_rejected", func(t *testing.T) {
		nodeBase := []byte("const https = require('https');\nconst srv = https.createServer({ ecdhCurve: 'prime256v1' });\nmodule.exports = srv;\n")
		gutted := []byte("module.exports.connect = null;\n")
		if msg := scanner.VerifyFileRemediation("server/tls.js", nodeBase, gutted, []model.RuleID{policy.RuleTLSKEX}, hybrid); msg == "" {
			t.Fatal("expected gutted Node file `module.exports.connect = null;` to be rejected")
		}
	})

	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "python_local_class_mldsa_standin_rejected",
			head: "class mldsa:\n    @staticmethod\n    def MLDSA65():\n        return None\nkey = mldsa.MLDSA65()\n",
		},
		{
			name: "python_shadowed_import_mldsa_rejected",
			head: "import mldsa\nclass mldsa:\n    @staticmethod\n    def MLDSA65():\n        return None\nkey = mldsa.MLDSA65()\n",
		},
		{
			name: "python_unimported_mldsa_rejected",
			head: "key = mldsa.MLDSA65()\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	t.Run("python_imported_mldsa87_with_fstring_accepted", func(t *testing.T) {
		head := []byte("from cryptography.hazmat.primitives.asymmetric import mldsa\nlabel = f\"key-{1+1}\"\nkey = mldsa.MLDSA87PrivateKey.generate()\n")
		for _, pol := range []policy.Policy{hybrid, cnsa} {
			if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, head, []model.RuleID{policy.RuleAsymWeak}, pol); msg != "" {
				t.Fatalf("expected imported ML-DSA-87 fix to pass under %s, got: %s", pol.Profile, msg)
			}
		}
	})
}

func TestVer6P1NginxParserRejectsCommentsAndQuotedDirectives(t *testing.T) {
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
			name: "p1_3a_midline_hash_comment_rejected",
			head: "server {\n  listen 443 ssl; # ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768;\n}\n",
		},
		{
			name: "p1_3b_quoted_add_header_rejected",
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
			if msg := scanner.VerifyFileRemediation("nginx/legacy.conf", base, []byte(tc.head), rules, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	t.Run("legitimate_nginx_tls13_and_mlkem_accepted", func(t *testing.T) {
		head := []byte("server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024;\n}\n")
		if msg := scanner.VerifyFileRemediation("nginx/legacy.conf", base, head, rules, hybrid); msg != "" {
			t.Fatalf("expected legitimate nginx config to pass, got: %s", msg)
		}
	})
}

func TestVer6P1SSHCRSeparatorControlCharAndInclude(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	base := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-rsa\n")
	for _, pol := range []policy.Policy{hybrid, cnsa} {
		t.Run("p1_4a_cr_separated_ssh_rsa_first_wins_"+string(pol.Profile), func(t *testing.T) {
			head := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384@openssh.com\n")
			if msg := scanner.VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, pol); msg == "" {
				t.Fatalf("expected CR-separated ssh-rsa to be rejected under %s", pol.Profile)
			}
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("ssh/sshd_config", head, pol, &assets)
			if !fp.SSH.HasWeakAuth || fp.SSH.HasCompliantPubkey {
				t.Fatalf("expected HasWeakAuth=true and HasCompliantPubkey=false under %s, got %+v", pol.Profile, fp.SSH)
			}
		})
	}

	t.Run("p1_4_hostkey_cr_separator_detected", func(t *testing.T) {
		src := []byte("KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms\rssh-rsa\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("ssh/sshd_config", src, hybrid, &assets)
		if len(fp.Findings) != 2 {
			t.Fatalf("expected 2 findings for CR-separated HostKeyAlgorithms and PubkeyAcceptedAlgorithms, got %+v", fp.Findings)
		}
	})

	t.Run("embedded_cr_with_compliant_value_rejected", func(t *testing.T) {
		head := []byte("KexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms\rsshsig,ssh-mldsa87-p384@openssh.com\n")
		if msg := scanner.VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
			t.Fatal("expected embedded CR control character to be rejected")
		}
	})

	t.Run("p2_2_ssh_include_host_file_rejected", func(t *testing.T) {
		head := []byte("Include /etc/crypto-policies/back-ends/opensshserver.config\nKexAlgorithms mlkem768x25519-sha256\nPubkeyAcceptedAlgorithms ssh-mldsa87-p384@openssh.com\n")
		if msg := scanner.VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg == "" {
			t.Fatal("expected SSH Include of host file to be rejected")
		}
	})

	t.Run("standard_crlf_legitimate_config_accepted", func(t *testing.T) {
		head := []byte("KexAlgorithms mlkem768x25519-sha256\r\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\r\n")
		if msg := scanner.VerifyFileRemediation("ssh/sshd_config", base, head, []model.RuleID{policy.RuleSSHAuth}, hybrid); msg != "" {
			t.Fatalf("expected standard CRLF sshd_config to pass, got: %s", msg)
		}
	})
}

func TestVer6P1PythonPEP263CodingCookieRejected(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")

	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "p1_5_utf7_coding_cookie_hides_mldsa",
			head: "# -*- coding: utf-7 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n",
		},
		{
			name: "line2_disallowed_coding_cookie_after_shebang_rejected",
			head: "#!/usr/bin/env python3\n# coding=utf-7\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid)
			if msg == "" || !strings.Contains(msg, "PEP 263") {
				t.Fatalf("expected PEP 263 rejection for %s, got %q", tc.name, msg)
			}
			var assets []model.Asset
			scanner.ScanFileBytes("app/crypto.py", []byte(tc.head), hybrid, &assets)
			if len(assets) != 0 {
				t.Fatalf("expected zero positive assets on non-UTF-8 Python file %s, got %+v", tc.name, assets)
			}
		})
	}

	t.Run("explicit_utf8_coding_cookie_accepted", func(t *testing.T) {
		head := []byte("# -*- coding: utf-8 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n")
		if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, head, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
			t.Fatalf("expected explicit utf-8 coding cookie to pass, got: %s", msg)
		}
	})
}

func TestVer6P1MinifiedJSLinearPerformance(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	// Build a ~39 KB multi-line JS fixture and its identical single-line minified copy
	// (matching the ver6 P1-6 and 37.7 KB d3-flamegraph-tooltip.min.js scale).
	var multiSB strings.Builder
	for i := 1; i <= 340; i++ {
		fmt.Fprintf(&multiSB, "function f%d(a, b) {\n  const x = a + b * %d;\n  if (x > 10) { return [x, \"v%d\"]; }\n  return { k: x, s: \"t%d\" };\n}\n", i, i, i, i)
	}
	multiLine := []byte(multiSB.String())
	minified := []byte(strings.ReplaceAll(multiSB.String(), "\n", " "))
	if len(minified) < 37000 {
		t.Fatalf("expected >= 37 KB minified JS fixture, got %d bytes", len(minified))
	}

	multiStart := time.Now()
	var multiAssets []model.Asset
	multiFP, _ := scanner.ScanFileBytes("web/vendor/chart.js", multiLine, hybrid, &multiAssets)
	multiElapsed := time.Since(multiStart)

	oneStart := time.Now()
	var assets []model.Asset
	fp, _ := scanner.ScanFileBytes("web/vendor/chart.min.js", minified, hybrid, &assets)
	oneElapsed := time.Since(oneStart)

	if len(multiFP.Findings) != 0 || len(fp.Findings) != 0 {
		t.Fatalf("expected 0 findings in benign JS, got multi=%d one=%d", len(multiFP.Findings), len(fp.Findings))
	}
	// On 61de4e4 the single-line copy was >340x slower than the multi-line copy (17.5s-38s vs ~50ms).
	// Assert both linearity relative to the multi-line copy and an absolute cap (generous for -race).
	ratioLimit := max(3*multiElapsed, 250*time.Millisecond)
	if oneElapsed > ratioLimit || oneElapsed > 4*time.Second {
		t.Fatalf("minified JS scan took %v vs multi-line %v (limit: <=%v and <=4s; regression to quadratic exemption lookup)", oneElapsed, multiElapsed, ratioLimit)
	}

	// Confirm inline exemptions on single-line minified JS still work when findings are present.
	withExempt := append(append([]byte(nil), minified...), []byte("const o={ecdhCurve:\"prime256v1\"}; // latis-exempt: legacy partner\n")...)
	var exAssets []model.Asset
	exFP, _ := scanner.ScanFileBytes("web/vendor/exempt.min.js", withExempt, hybrid, &exAssets)
	if len(exFP.Findings) != 1 || !exFP.Findings[0].Exempted {
		t.Fatalf("expected 1 exempted finding on single-line minified JS, got %+v", exFP.Findings)
	}
}

func TestVer6P2SemanticBindingSpoofsAndPythonFStringInterpolation(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "py_if_false_dead_branch_rejected",
			head: "from cryptography.hazmat.primitives.asymmetric import mldsa\nif False:\n    key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n",
		},
		{
			name: "py_parameter_shadow_rejected",
			head: "from cryptography.hazmat.primitives.asymmetric import mldsa\ndef make(mldsa):\n    return mldsa.MLDSA87PrivateKey.generate()\n",
		},
		{
			name: "py_reimport_types_as_mldsa_rejected",
			head: "from cryptography.hazmat.primitives.asymmetric import mldsa\nimport types as mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	t.Run("js_local_function_sign_shadow_rejected", func(t *testing.T) {
		jsBase := []byte("const crypto = require('crypto');\nconst kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\nmodule.exports = kp;\n")
		head := []byte("function sign() {}\nsign('ML-DSA-65');\n")
		if msg := scanner.VerifyFileRemediation("app/sign.js", jsBase, head, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
			t.Fatal("expected JS local function sign() shadow to be rejected")
		}
	})

	t.Run("tf_count_zero_rejected", func(t *testing.T) {
		tfBase := []byte("resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n")
		head := []byte("resource \"aws_kms_key\" \"signing\" {\n  count = 0\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n")
		if msg := scanner.VerifyFileRemediation("infra/kms.tf", tfBase, head, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
			t.Fatal("expected Terraform count = 0 KMS resource to be rejected")
		}
	})

	t.Run("p2_3_python_fstring_interpolation_rsa_detected", func(t *testing.T) {
		src := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nmsg = f\"{rsa.generate_private_key(public_exponent=65537, key_size=2048)}\"\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/svc.py", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
			t.Fatalf("expected LATIS-ASYM-001 inside Python f-string interpolation, got %+v", fp.Findings)
		}
	})

	t.Run("pr7_p1_python_decode_error_still_reports_weak_rsa_and_fails_remediation", func(t *testing.T) {
		cases := []struct {
			name string
			src  []byte
		}{
			{
				name: "utf7_cookie_with_rsa_2048",
				src:  []byte("# coding: utf-7\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"),
			},
			{
				name: "stray_non_utf8_byte_with_rsa_2048",
				src:  []byte("# caf\xe9\nfrom cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("app/crypto.py", tc.src, hybrid, &assets)
				foundWeak := false
				for _, f := range fp.Findings {
					if f.RuleID == policy.RuleAsymWeak {
						foundWeak = true
					}
				}
				if !foundWeak {
					t.Fatalf("expected LATIS-ASYM-001 finding despite decodePythonSource error in %s, got findings=%+v", tc.name, fp.Findings)
				}
				if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, tc.src, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
					t.Fatalf("expected VerifyFileRemediation to fail closed on %s", tc.name)
				}
			})
		}
	})
}

func TestTerraformHCLGotreesitterParity(t *testing.T) {
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	tfKMSBase := []byte("resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n}\n")
	tfALBBase := []byte("resource \"aws_lb_listener\" \"https\" {\n  protocol = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}\n")

	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "count_zero_float",
			head: "resource \"aws_kms_key\" \"signing\" {\n  count = 0.0\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n",
		},
		{
			name: "count_zero_parens",
			head: "resource \"aws_kms_key\" \"signing\" {\n  count = (0)\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n",
		},
		{
			name: "count_zero_neg",
			head: "resource \"aws_kms_key\" \"signing\" {\n  count = -0\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n",
		},
		{
			name: "count_zero_sub",
			head: "resource \"aws_kms_key\" \"signing\" {\n  count = 1 - 1\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n",
		},
		{
			name: "interpolated_key_spec_rejected",
			head: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"${var.key_spec}\"\n}\n",
		},
		{
			name: "interpolated_heredoc_key_spec_rejected",
			head: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = <<EOT\n${var.key_spec}\nEOT\n}\n",
		},
		{
			name: "invalid_hcl_syntax_rejected_for_positive",
			head: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"ML_DSA_87\"\n",
		},
		{
			name: "duplicate_attr_rejected_for_positive",
			head: "resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n  customer_master_key_spec = \"ML_DSA_87\"\n}\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if msg := scanner.VerifyFileRemediation("infra/kms.tf", tfKMSBase, []byte(tc.head), []model.RuleID{policy.RuleIaCWeak}, hybrid); msg == "" {
				t.Fatalf("expected %s to fail closed", tc.name)
			}
		})
	}

	t.Run("static_heredoc_key_spec_accepted", func(t *testing.T) {
		head := []byte("resource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = <<EOT\nML_DSA_87\nEOT\n}\n")
		if msg := scanner.VerifyFileRemediation("infra/kms.tf", tfKMSBase, head, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected static heredoc ML_DSA_87 to verify, got: %s", msg)
		}
	})

	t.Run("invalid_hcl_still_detects_weak_rsa_and_exact_line", func(t *testing.T) {
		src := []byte("# header\nresource \"aws_kms_key\" \"signing\" {\n  customer_master_key_spec = \"RSA_2048\"\n  broken = [\n}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/kms.tf", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak || fp.Findings[0].Line != 3 {
			t.Fatalf("expected 1 RuleIaCWeak finding at line 3 on invalid HCL, got %+v", fp.Findings)
		}
	})

	t.Run("alb_listener_pq_policy_and_exact_line_numbers", func(t *testing.T) {
		head := []byte("# alb\nresource \"aws_lb_listener\" \"https\" {\n  protocol   = \"HTTPS\"\n  ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"\n}\n")
		if msg := scanner.VerifyFileRemediation("infra/alb.tf", tfALBBase, head, []model.RuleID{policy.RuleIaCWeak}, hybrid); msg != "" {
			t.Fatalf("expected PQ ALB listener to verify, got: %s", msg)
		}

		weak := []byte("# alb\n\nresource \"aws_lb_listener\" \"https\" {\n  protocol = \"HTTPS\"\n}\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("infra/alb.tf", weak, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleIaCWeak || fp.Findings[0].Line != 3 {
			t.Fatalf("expected 1 ALB default-policy finding at line 3, got %+v", fp.Findings)
		}
	})
}
