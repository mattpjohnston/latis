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
