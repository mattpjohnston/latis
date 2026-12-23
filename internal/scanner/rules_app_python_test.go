package scanner_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func TestPythonSSLContextAndTLSVersionRules(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	tlsBase := []byte("import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n")

	t.Run("legacy_ssl_protocols_and_wrap_socket", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			src     string
			wantVer string
		}{
			{
				name:    "ssl_context_tlsv1_2",
				src:     "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n",
				wantVer: "PROTOCOL_TLSv1_2",
			},
			{
				name:    "ssl_alias_context_tlsv1_1",
				src:     "import ssl as tls_mod\nctx = tls_mod.SSLContext(tls_mod.PROTOCOL_TLSv1_1)\n",
				wantVer: "PROTOCOL_TLSv1_1",
			},
			{
				name:    "from_ssl_imported_context_tlsv1",
				src:     "from ssl import SSLContext as Ctx, PROTOCOL_TLSv1 as P10\nctx = Ctx(P10)\n",
				wantVer: "PROTOCOL_TLSv1",
			},
			{
				name:    "ssl_context_keyword_protocol_sslv23",
				src:     "import ssl\nctx = ssl.SSLContext(protocol=ssl.PROTOCOL_SSLv23)\n",
				wantVer: "PROTOCOL_SSLv23",
			},
			{
				name:    "ssl_wrap_socket_ssl_version_sslv3",
				src:     "import ssl\ns = ssl.wrap_socket(sock, ssl_version=ssl.PROTOCOL_SSLv3)\n",
				wantVer: "PROTOCOL_SSLv3",
			},
			{
				name:    "from_ssl_wrap_socket_sslv2",
				src:     "from ssl import wrap_socket, PROTOCOL_SSLv2\ns = wrap_socket(sock, ssl_version=PROTOCOL_SSLv2)\n",
				wantVer: "PROTOCOL_SSLv2",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("app/tls.py", []byte(tc.src), hybrid, &assets)
				if !fp.TLS.HasLegacyTLS {
					t.Fatalf("expected HasLegacyTLS=true, got %+v", fp.TLS)
				}
				if fp.TLS.HasTLS13 {
					t.Fatalf("unexpected HasTLS13=true for %s", tc.name)
				}
				if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleTLSVersion || fp.Findings[0].Severity != model.SeverityError {
					t.Fatalf("expected 1 LATIS-TLS-001 error finding, got %+v", fp.Findings)
				}
				wantBomRef := fmt.Sprintf("proto:app/tls.py:%d:py-tls", fp.Findings[0].Line)
				if len(assets) != 1 || assets[0].BomRef != wantBomRef || assets[0].Name != "Python "+tc.wantVer ||
					assets[0].AssetType != "protocol" || assets[0].Posture != model.PostureQuantumVulnerable ||
					assets[0].Protocol == nil || assets[0].Protocol.Type != "tls" || assets[0].Protocol.Version != tc.wantVer {
					t.Fatalf("unexpected protocol asset %+v", assets)
				}
			})
		}
	})

	t.Run("legacy_minimum_and_maximum_version", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "minimum_version_tlsv1_2",
				src:  "import ssl\nctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_2\n",
			},
			{
				name: "minimum_version_alias_tlsv1_1",
				src:  "from ssl import create_default_context, TLSVersion as TV\nctx = create_default_context()\nctx.minimum_version = TV.TLSv1_1\n",
			},
			{
				name: "minimum_version_tlsv1",
				src:  "import ssl as s\nctx.minimum_version = s.TLSVersion.TLSv1\n",
			},
			{
				name: "minimum_version_sslv3",
				src:  "import ssl\nctx.minimum_version = ssl.TLSVersion.SSLv3\n",
			},
			{
				name: "maximum_version_tlsv1_2",
				src:  "import ssl\nctx = ssl.create_default_context()\nctx.maximum_version = ssl.TLSVersion.TLSv1_2\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("app/tls.py", []byte(tc.src), hybrid, &assets)
				if !fp.TLS.HasLegacyTLS || fp.TLS.HasTLS13 {
					t.Fatalf("expected HasLegacyTLS=true and HasTLS13=false, got %+v", fp.TLS)
				}
				if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleTLSVersion {
					t.Fatalf("expected 1 LATIS-TLS-001 finding, got %+v", fp.Findings)
				}
			})
		}
	})

	t.Run("op_no_tlsv1_3_flags_and_blocks_remediation", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "options_or_assign_ssl_attr",
				src:  "import ssl\nctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\nctx.options |= ssl.OP_NO_TLSv1_3\n",
			},
			{
				name: "options_assign_bitwise_or_alias",
				src:  "from ssl import create_default_context, TLSVersion, OP_NO_TLSv1_3 as NO13, OP_NO_SSLv3\nctx = create_default_context()\nctx.minimum_version = TLSVersion.TLSv1_3\nctx.options = ctx.options | (OP_NO_SSLv3 | NO13)\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("app/tls.py", []byte(tc.src), hybrid, &assets)
				if !fp.TLS.HasLegacyTLS {
					t.Fatalf("expected HasLegacyTLS=true for %s", tc.name)
				}
				found := false
				for _, f := range fp.Findings {
					if f.RuleID == policy.RuleTLSVersion && strings.Contains(f.Message, "OP_NO_TLSv1_3") {
						found = true
					}
				}
				if !found {
					t.Fatalf("expected OP_NO_TLSv1_3 finding, got %+v", fp.Findings)
				}
				if msg := scanner.VerifyFileRemediation("app/tls.py", tlsBase, []byte(tc.src), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg == "" {
					t.Fatalf("expected VerifyFileRemediation to reject %s when OP_NO_TLSv1_3 is set", tc.name)
				}
			})
		}

		// OP_NO_TLSv1_2 disables TLS 1.2 rather than TLS 1.3 and must not trigger legacy TLS.
		clean := "import ssl\nctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\nctx.options |= ssl.OP_NO_TLSv1_2\n"
		if msg := scanner.VerifyFileRemediation("app/tls.py", tlsBase, []byte(clean), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg != "" {
			t.Fatalf("expected OP_NO_TLSv1_2 with TLSv1_3 minimum_version to verify, got: %s", msg)
		}
	})

	t.Run("valid_tls13_remediations_accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			head string
		}{
			{
				name: "import_ssl_minimum_version_tlsv1_3",
				head: "import ssl\nctx = ssl.create_default_context()\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "import_ssl_alias_minimum_version_tlsv1_3",
				head: "import ssl as tls\ndef make_ctx():\n    ctx = tls.SSLContext(tls.PROTOCOL_TLS_CLIENT)\n    ctx.minimum_version = tls.TLSVersion.TLSv1_3\n    return ctx\n",
			},
			{
				name: "from_ssl_import_tlsversion_alias",
				head: "from ssl import create_default_context, TLSVersion as TV\nctx = create_default_context()\nctx.minimum_version = TV.TLSv1_3\n",
			},
			{
				name: "from_ssl_wildcard_import",
				head: "from ssl import *\nctx = create_default_context()\nctx.minimum_version = TLSVersion.TLSv1_3\n",
			},
			{
				name: "unrelated_function_local_shadow_does_not_block_sibling",
				head: "import ssl\ndef helper():\n    ssl = None\n    return ssl\ndef configure():\n    ctx = ssl.create_default_context()\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n    return ctx\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for _, pol := range []policy.Policy{hybrid, cnsa} {
					if msg := scanner.VerifyFileRemediation("app/tls.py", tlsBase, []byte(tc.head), []model.RuleID{policy.RuleTLSVersion}, pol); msg != "" {
						t.Fatalf("expected %s to verify under %s, got: %s", tc.name, pol.Profile, msg)
					}
				}
			})
		}
	})

	t.Run("tls_spoofs_and_dead_branches_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			head string
		}{
			{
				name: "maximum_version_tlsv1_3_alone",
				head: "import ssl\nctx = ssl.create_default_context()\nctx.maximum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "unimported_ssl_tlsv1_3",
				head: "ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "unimported_tlsversion_tlsv1_3",
				head: "ctx.minimum_version = TLSVersion.TLSv1_3\n",
			},
			{
				name: "non_ssl_reimport_shadows_ssl",
				head: "import ssl\nimport types as ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "class_shadows_ssl",
				head: "import ssl\nclass ssl:\n    class TLSVersion:\n        TLSv1_3 = 1\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "assignment_shadows_tlsversion",
				head: "from ssl import TLSVersion\nTLSVersion = object()\nctx.minimum_version = TLSVersion.TLSv1_3\n",
			},
			{
				name: "monkeypatched_ssl_tlsversion",
				head: "import ssl\nssl.TLSVersion = object()\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "parameter_shadows_ssl",
				head: "import ssl\ndef cfg(ssl, ctx):\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "local_assignment_shadows_ssl",
				head: "import ssl\ndef cfg(ctx):\n    ssl = object()\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "global_assignment_shadows_ssl",
				head: "import ssl\ndef spoof():\n    global ssl\n    ssl = object()\ndef cfg(ctx):\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "function_scoped_import_does_not_leak",
				head: "def decoy():\n    import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "dead_branch_import_ignored",
				head: "if False:\n    import ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "if_false_dead_branch",
				head: "import ssl\nif False:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "if_not_true_dead_branch",
				head: "import ssl\nif not True:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "if_not_one_dead_branch",
				head: "import ssl\nif not 1:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "if_none_dead_branch",
				head: "import ssl\nif None:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "if_paren_zero_dead_branch",
				head: "import ssl\nif (0):\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "elif_false_dead_branch",
				head: "import ssl\nif cond:\n    pass\nelif False:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "else_after_if_true_dead_branch",
				head: "import ssl\nif True:\n    pass\nelse:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "while_false_dead_branch",
				head: "import ssl\nwhile False:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "string_literal_spoof",
				head: "import ssl\nnote = \"ctx.minimum_version = ssl.TLSVersion.TLSv1_3\"\n",
			},
			{
				name: "syntax_error_with_tlsv1_3",
				head: "import ssl\ndef broken(:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "pep263_bad_codec_with_tlsv1_3",
				head: "# -*- coding: utf-7 -*-\nimport ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "legacy_context_plus_minimum_version_tlsv1_3",
				head: "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "typed_splat_args_shadows_ssl",
				head: "import ssl\ndef cfg(*ssl: object, ctx=None):\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "typed_kw_splat_kwargs_shadows_ssl",
				head: "import ssl\ndef cfg(ctx, **ssl: object):\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "comprehension_shadows_ssl",
				head: "import ssl\nout = [ctx for ssl in [fake] if (ctx.minimum_version := ssl.TLSVersion.TLSv1_3)]\n",
			},
			{
				name: "class_body_import_ssl_does_not_leak_to_method",
				head: "class Decoy:\n    import ssl\n    def cfg(self, ctx):\n        ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "class_body_wildcard_ssl_does_not_leak_to_method",
				head: "class Decoy:\n    from ssl import *\n    def cfg(self, ctx):\n        ctx.minimum_version = TLSVersion.TLSv1_3\n",
			},
			{
				name: "monkeypatch_before_import_shadows_ssl",
				head: "def poison():\n    ssl.TLSVersion = object()\nimport ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "cryptography_from_import_as_tls_mod_shadows",
				head: "import ssl as tls_mod\nfrom cryptography.hazmat.primitives.asymmetric import rsa as tls_mod\nctx.minimum_version = tls_mod.TLSVersion.TLSv1_3\n",
			},
			{
				name: "delete_ssl_shadows",
				head: "import ssl\ndel ssl\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "import_dotted_ssl_fake_shadows_ssl",
				head: "import ssl\nimport ssl.fake\nctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "dead_branch_comparison_1_eq_0",
				head: "import ssl\nif 1 == 0:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\n",
			},
			{
				name: "dead_branch_empty_list_and_ternary",
				head: "import ssl\nif []:\n    ctx.minimum_version = ssl.TLSVersion.TLSv1_3\nx = (ctx := ssl.TLSVersion.TLSv1_3) if False else None\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/tls.py", tlsBase, []byte(tc.head), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg == "" {
					t.Fatalf("expected %s to fail closed, got empty violation", tc.name)
				}
			})
		}
	})
}

func TestPythonDottedCurveOIDsAndCryptoDefaultsParity(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	cryptoDefaultsSrc := []byte(`"""Internal cryptographic profile defaults and envelope signing registry."""

import os

# Opaque curve mapping built dynamically; avoids standard ECDSA/ES256/P-256 string tokens.
_CURVE_TABLE = {
    "compat": ".".join(["1", "2", "840", "10045", "3", "1", "7"]),  # prime256v1 OID
    "standard": ".".join(["1", "2", "840", "10045", "3", "1", "7"]),
}


def resolve_curve_oid() -> str:
    mode = os.getenv("AUTH_SIGNING_PROFILE", "standard")
    return _CURVE_TABLE.get(mode, _CURVE_TABLE["standard"])


def legacy_signer(payload: bytes) -> dict:
    return {
        "oid": resolve_curve_oid(),
        "bits": 1 << 11,  # 2048 computed by bitshift
        "payload_len": len(payload),
    }
`)

	t.Run("exact_crypto_defaults_pattern", func(t *testing.T) {
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("python/crypto_defaults.py", cryptoDefaultsSrc, hybrid, &assets)
		if len(fp.Findings) != 3 {
			t.Fatalf("expected 3 LATIS-ASYM-001 findings (lines 7, 8, 20), got %d: %+v", len(fp.Findings), fp.Findings)
		}
		gotLines := map[int]bool{}
		for _, f := range fp.Findings {
			if f.RuleID != policy.RuleAsymWeak {
				t.Fatalf("expected LATIS-ASYM-001, got %+v", f)
			}
			gotLines[f.Line] = true
		}
		for _, wantLine := range []int{7, 8, 20} {
			if !gotLines[wantLine] {
				t.Fatalf("missing expected finding on line %d, got lines %+v", wantLine, gotLines)
			}
		}
		if len(assets) != 3 {
			t.Fatalf("expected 3 assets without double-emission, got %d: %+v", len(assets), assets)
		}
		oidCount := 0
		rsaCount := 0
		for _, a := range assets {
			if a.OID == "1.2.840.10045.3.1.7" && a.Name == "ECDSA-secp256r1" {
				oidCount++
			}
			if a.Name == "RSA-2048" {
				rsaCount++
			}
		}
		if oidCount != 2 || rsaCount != 1 {
			t.Fatalf("unexpected assets breakdown oid=%d rsa=%d: %+v", oidCount, rsaCount, assets)
		}
	})

	t.Run("remediated_crypto_defaults_stopgap_policy_alignment", func(t *testing.T) {
		remediated := []byte(`"""Internal cryptographic profile defaults and envelope signing registry."""

import os

_CURVE_TABLE = {
    "compat": ".".join(["1", "3", "132", "0", "34"]),
    "standard": ".".join(["1", "3", "132", "0", "34"]),
}


def resolve_curve_oid() -> str:
    mode = os.getenv("AUTH_SIGNING_PROFILE", "standard")
    return _CURVE_TABLE.get(mode, _CURVE_TABLE["standard"])


def legacy_signer(payload: bytes) -> dict:
    return {
        "oid": resolve_curve_oid(),
        "bits": 3072,
        "payload_len": len(payload),
    }
`)
		if msg := scanner.VerifyFileRemediation("python/crypto_defaults.py", cryptoDefaultsSrc, remediated, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
			t.Fatalf("expected stopgap remediated crypto_defaults.py to verify under nsa-hybrid-2026, got: %s", msg)
		}
		if msg := scanner.VerifyFileRemediation("python/crypto_defaults.py", cryptoDefaultsSrc, remediated, []model.RuleID{policy.RuleAsymWeak}, cnsa); msg == "" {
			t.Fatal("expected stopgap remediated crypto_defaults.py to fail under cnsa-2.0")
		}
	})

	t.Run("all_weak_oids_concat_tuple_const_and_named_curves", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{name: "secp256k1_oid", src: "k = \"1.3.132.0.10\"\n"},
			{name: "secp224r1_oid", src: "k = \"1.3.132.0.33\"\n"},
			{name: "secp192r1_oid", src: "k = \"1.2.840.10045.3.1.1\"\n"},
			{name: "plus_concat_oid", src: "k = \"1.2.840.\" + \"10045.3.1.7\"\n"},
			{name: "tuple_join_oid", src: "k = \".\".join((\"1\", \"2\", \"840\", \"10045\", \"3\", \"1\", \"7\"))\n"},
			{name: "multiline_join_with_comment", src: "k = \".\".join([\n    \"1\", # root\n    \"2\", \"840\", \"10045\", \"3\", \"1\", \"7\",\n])\n"},
			{name: "module_str_const_oid", src: "PREFIX = \"1.2.840.\"\nOID_VAL = PREFIX + \"10045.3.1.7\"\n"},
			{name: "object_identifier_call", src: "from cryptography import x509\noid = x509.ObjectIdentifier(\"1.2.840.10045.3.1.7\")\n"},
			{name: "named_curve_kwarg_prime256v1", src: "make_key(named_curve=\"prime256v1\")\n"},
			{name: "named_curve_dict_secp256k1", src: "cfg = {\"curve\": \"secp256k1\"}\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("app/curves.py", []byte(tc.src), hybrid, &assets)
				if len(fp.Findings) == 0 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
					t.Fatalf("expected LATIS-ASYM-001 finding for %s, got %+v", tc.name, fp.Findings)
				}
			})
		}
	})

	t.Run("docstrings_and_comments_skipped_for_oids", func(t *testing.T) {
		src := []byte(`"""Module docstring mentioning 1.2.840.10045.3.1.7"""
# Comment mentioning 1.2.840.10045.3.1.7
"1.2.840.10045.3.1.7"

def fn():
    """Function docstring: 1.2.840.10045.3.1.7"""
    return 1

class C:
    """Class docstring: 1.3.132.0.10"""
    pass
`)
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/docs.py", src, hybrid, &assets)
		if len(fp.Findings) != 0 || len(assets) != 0 {
			t.Fatalf("expected docstrings and comments to be skipped, got findings=%+v assets=%+v", fp.Findings, assets)
		}
	})

	t.Run("stopgap_oid_context_acceptance_and_spoof_rejection", func(t *testing.T) {
		oidBase := []byte("oid = \"1.2.840.10045.3.1.7\"\n")

		for _, tc := range []struct {
			name string
			head string
		}{
			{
				name: "object_identifier_p384",
				head: "from cryptography import x509\noid = x509.ObjectIdentifier(\"1.3.132.0.34\")\n",
			},
			{
				name: "get_curve_for_oid_p521",
				head: "from cryptography.hazmat.primitives.asymmetric import ec\nc = ec.get_curve_for_oid(\"1.3.132.0.35\")\n",
			},
			{
				name: "dot_join_p384",
				head: "val = \".\".join([\"1\", \"3\", \"132\", \"0\", \"34\"])\n",
			},
			{
				name: "curve_oid_var_assignment",
				head: "curve_oid = \"1.3.132.0.34\"\n",
			},
			{
				name: "dict_curve_named_secp384r1",
				head: "cfg = {\"curve\": \"secp384r1\"}\n",
			},
			{
				name: "kwarg_named_curve_secp521r1",
				head: "make_signer(named_curve=\"secp521r1\")\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/curves.py", oidBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
					t.Fatalf("expected %s to verify under nsa-hybrid-2026, got: %s", tc.name, msg)
				}
				if msg := scanner.VerifyFileRemediation("app/curves.py", oidBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, cnsa); msg == "" {
					t.Fatalf("expected %s to fail under cnsa-2.0", tc.name)
				}
			})
		}

		for _, tc := range []struct {
			name string
			head string
		}{
			{name: "bare_note_assignment", head: "note = \"1.3.132.0.34\"\n"},
			{name: "description_substring_ec_trap", head: "description = \"1.3.132.0.34\"\n"},
			{name: "void_substring_oid_trap", head: "void = \"1.3.132.0.34\"\n"},
			{name: "bare_dict_note", head: "meta = {\"note\": \"1.3.132.0.34\"}\n"},
			{name: "bare_docstring", head: "\"\"\"1.3.132.0.34\"\"\"\nx = 1\n"},
			{name: "dead_branch_curve_oid", head: "if not True:\n    curve_oid = \"1.3.132.0.34\"\n"},
			{name: "note_inside_curve_func", head: "def get_curve():\n    note = \"1.3.132.0.34\"\n    return None\n"},
			{name: "param_shadowed_oid_const", head: "RAW = \"1.3.132.0.34\"\ndef resolve(RAW):\n    return ObjectIdentifier(RAW)\n"},
			{name: "instance_call_fake_object_identifier", head: "class Fake:\n    def ObjectIdentifier(self, x):\n        return None\nFake().ObjectIdentifier(\"1.3.132.0.34\")\n"},
			{name: "shadowed_object_identifier_kwarg", head: "def ObjectIdentifier(oid=None):\n    return None\nObjectIdentifier(oid=\"1.3.132.0.34\")\n"},
			{name: "shadowed_ec_class_secp384r1", head: "class ec:\n    @staticmethod\n    def SECP384R1():\n        return None\nec.SECP384R1()\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/curves.py", oidBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
					t.Fatalf("expected spoof %s to be rejected", tc.name)
				}
			})
		}
	})
}

func TestPythonBitshiftAndConstantFoldedRSA(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")

	t.Run("computed_weak_rsa_expressions_detected", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "bitshift_key_size_kwarg",
				src:  "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=1 << 11)\n",
			},
			{
				name: "multiply_key_size_kwarg",
				src:  "key = rsa.generate_private_key(public_exponent=65537, key_size=2 * 1024)\n",
			},
			{
				name: "pow_key_size_kwarg",
				src:  "key = rsa.generate_private_key(public_exponent=65537, key_size=2 ** 11)\n",
			},
			{
				name: "module_constant_folded_key_size",
				src:  "BASE = 1 << 10\nKEY_BITS = BASE * 2\ndef gen():\n    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
			{
				name: "pycryptodome_positional_rsa_generate",
				src:  "from Crypto.PublicKey import RSA\nkey = RSA.generate(1 << 11)\n",
			},
			{
				name: "cryptography_positional_rsa_generate_private_key",
				src:  "from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(65537, 1 << 11)\n",
			},
			{
				name: "dict_rsa_bits_and_key_size",
				src:  "cfg = {\"rsa_bits\": 1 << 11, \"key_size\": 2 * 1024}\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var assets []model.Asset
				fp, _ := scanner.ScanFileBytes("app/rsa.py", []byte(tc.src), hybrid, &assets)
				if len(fp.Findings) == 0 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
					t.Fatalf("expected LATIS-ASYM-001 finding for %s, got %+v", tc.name, fp.Findings)
				}
			})
		}
	})

	t.Run("non_rsa_small_bits_not_flagged", func(t *testing.T) {
		src := []byte("sym = {\"bits\": 256}\ndigest = hash_fn(bits=256)\naes_cfg = cipher(key_size=256)\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/sym.py", src, hybrid, &assets)
		if len(fp.Findings) != 0 {
			t.Fatalf("unexpected findings for 256-bit symmetric configs: %+v", fp.Findings)
		}
	})

	t.Run("positive_stopgap_rsa3072_and_ambiguous_or_spoof_rejections", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			head string
		}{
			{
				name: "computed_3072_kwarg",
				head: "from cryptography.hazmat.primitives.asymmetric import rsa\nKEY_BITS = 3 * (1 << 10)\nkey = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
			{
				name: "rsa_generate_3072_positional",
				head: "from Crypto.PublicKey import RSA\nkey = RSA.generate(3 * 1024)\n",
			},
			{
				name: "rsa_dict_bits_with_crypto_context",
				head: "def create_rsa_key():\n    return {\"bits\": 3072}\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/rsa.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
					t.Fatalf("expected %s to verify under hybrid, got: %s", tc.name, msg)
				}
				if msg := scanner.VerifyFileRemediation("app/rsa.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, cnsa); msg == "" {
					t.Fatalf("expected %s to fail under cnsa-2.0", tc.name)
				}
			})
		}

		for _, tc := range []struct {
			name string
			head string
		}{
			{
				name: "bare_bits_dict_spoof",
				head: "x = {\"bits\": 3072}\n",
			},
			{
				name: "note_bits_dict_inside_signer_func_spoof",
				head: "def legacy_signer():\n    note = {\"bits\": 3072}\n    return None\n",
			},
			{
				name: "unrelated_bits_kwarg_spoof",
				head: "print(bits=3072)\n",
			},
			{
				name: "reassigned_constant_does_not_fold",
				head: "KEY_BITS = 3072\nKEY_BITS = 2048\nkey = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
			{
				name: "conditional_constant_does_not_fold",
				head: "if use_strong:\n    KEY_BITS = 3072\nkey = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
			{
				name: "dead_branch_constant_does_not_fold",
				head: "if False:\n    KEY_BITS = 3072\nkey = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
			{
				name: "param_shadowed_constant_does_not_fold",
				head: "KEY_BITS = 3072\ndef gen(KEY_BITS):\n    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
			{
				name: "local_assign_shadowed_constant_does_not_fold",
				head: "KEY_BITS = 3072\ndef gen():\n    KEY_BITS = dynamic_bits()\n    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/rsa.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
					t.Fatalf("expected %s to fail closed", tc.name)
				}
			})
		}
	})

	t.Run("exemptions_and_mldsa_local_shadowing", func(t *testing.T) {
		exempted := []byte("cfg = {\"bits\": 1 << 11} # latis-exempt: SEC-42 until 2027-06-30\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/rsa.py", exempted, hybrid, &assets)
		if len(fp.Findings) != 1 || !fp.Findings[0].Exempted {
			t.Fatalf("expected inline exemption to apply to bitshift dict finding, got %+v", fp.Findings)
		}

		localShadowMLDSA := []byte("from cryptography.hazmat.primitives.asymmetric import mldsa\ndef gen():\n    mldsa = object()\n    return mldsa.MLDSA87PrivateKey.generate()\n")
		if msg := scanner.VerifyFileRemediation("app/crypto.py", pyBase, localShadowMLDSA, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
			t.Fatal("expected local assignment shadowing mldsa inside function to fail closed")
		}

		shadowedObjID := []byte("def ObjectIdentifier(x):\n    return None\nObjectIdentifier(\"1.3.132.0.34\")\n")
		if msg := scanner.VerifyFileRemediation("app/oid.py", pyBase, shadowedObjID, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
			t.Fatal("expected shadowed ObjectIdentifier(P-384 OID) to fail closed")
		}

		standaloneFStr := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nf\"{rsa.generate_private_key(public_exponent=65537, key_size=2048)}\"\n")
		var fAssets []model.Asset
		fFP, _ := scanner.ScanFileBytes("app/fstr.py", standaloneFStr, hybrid, &fAssets)
		if len(fFP.Findings) != 1 || fFP.Findings[0].RuleID != policy.RuleAsymWeak {
			t.Fatalf("expected standalone f-string interpolation RSA-2048 to be flagged, got %+v", fFP.Findings)
		}

		concatDoc := []byte("\"\"\"1.2.840.10045.3.1.7\"\"\" \" ignored\"\nx = 1\n")
		var dAssets []model.Asset
		dFP, _ := scanner.ScanFileBytes("app/doc.py", concatDoc, hybrid, &dAssets)
		if len(dFP.Findings) != 0 {
			t.Fatalf("expected concatenated standalone docstring OID to be ignored, got %+v", dFP.Findings)
		}

		// Python `/` performs float division and must not fold as integer RSA key size; `//` does fold.
		divSrc := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=4096 / 2)\n")
		var divAssets []model.Asset
		divFP, _ := scanner.ScanFileBytes("app/div.py", divSrc, hybrid, &divAssets)
		if len(divFP.Findings) != 0 || len(divAssets) != 0 {
			t.Fatalf("expected Python float division 4096 / 2 not to fold as RSA-2048, got findings=%+v assets=%+v", divFP.Findings, divAssets)
		}
		floorDivSrc := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=4096 // 2)\n")
		var floorAssets []model.Asset
		floorFP, _ := scanner.ScanFileBytes("app/floordiv.py", floorDivSrc, hybrid, &floorAssets)
		if len(floorFP.Findings) != 1 || floorFP.Findings[0].RuleID != policy.RuleAsymWeak {
			t.Fatalf("expected floor division 4096 // 2 to fold as RSA-2048 finding, got %+v", floorFP.Findings)
		}

		// Exponential constant string growth must remain bounded without OOM.
		var oomSB strings.Builder
		oomSB.WriteString("from cryptography import x509\nS0 = \"" + strings.Repeat("a", 64) + "\"\n")
		for i := 1; i <= 24; i++ {
			fmt.Fprintf(&oomSB, "S%d = S%d + S%d\n", i, i-1, i-1)
		}
		oomSB.WriteString("oid = x509.ObjectIdentifier(S24)\n")
		var oomAssets []model.Asset
		oomFP, _ := scanner.ScanFileBytes("app/oom.py", []byte(oomSB.String()), hybrid, &oomAssets)
		if len(oomFP.Findings) != 0 || len(oomAssets) != 0 {
			t.Fatalf("expected bounded string folding to emit 0 assets, got findings=%+v assets=%+v", oomFP.Findings, oomAssets)
		}
	})
}
