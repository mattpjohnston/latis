package scanner

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func encodeUTF16WithBOM(s string, order binary.ByteOrder) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	if order == binary.LittleEndian {
		out[0], out[1] = 0xFF, 0xFE
	} else {
		out[0], out[1] = 0xFE, 0xFF
	}
	for i, u := range units {
		order.PutUint16(out[2+i*2:4+i*2], u)
	}
	return out
}

func TestPythonAllowedCharmapsAreASCIISupersets(t *testing.T) {
	t.Parallel()
	for name, cm := range pythonAllowedCharmaps {
		for b := byte(0); b < 0x80; b++ {
			if got := cm.DecodeByte(b); got != rune(b) {
				t.Fatalf("allowed charmap %q maps ASCII byte 0x%02x to U+%04X instead of identity", name, b, got)
			}
		}
	}
}

func TestPythonPEP263LegitEncodingsVerify(t *testing.T) {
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
	mldsaBody := "from cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"

	cases := []struct {
		name string
		head []byte
	}{
		{
			name: "latin1_with_non_ascii_comment_and_string",
			head: append([]byte("# -*- coding: latin-1 -*-\n# cl\xe9 de signature\nlabel = \"caf\xe9\"\n"), []byte(mldsaBody)...),
		},
		{
			name: "latin1_line2_after_shebang",
			head: append([]byte("#!/usr/bin/env python3\n# coding=latin-1\n# r\xe9sum\xe9\n"), []byte(mldsaBody)...),
		},
		{
			name: "cp1252_with_euro_sign",
			head: append([]byte("# -*- coding: cp1252 -*-\n# cost: 10\x80\n"), []byte(mldsaBody)...),
		},
		{
			name: "iso_8859_15_with_euro_sign",
			head: append([]byte("# coding: iso-8859-15\n# prix: 10\xa4\n"), []byte(mldsaBody)...),
		},
		{
			name: "koi8_r_legit_alias",
			head: append([]byte("# coding: koi8-r\n# \xc1\xc2\n"), []byte(mldsaBody)...),
		},
		{
			name: "koi8_u_legit_alias",
			head: append([]byte("# coding: koi8-u\n# \xc1\xc2\n"), []byte(mldsaBody)...),
		},
		{
			name: "us_ascii_legit_alias",
			head: []byte("# coding: us-ascii\n" + mldsaBody),
		},
		{
			name: "utf8_sig_cookie",
			head: []byte("# coding: utf-8-sig\n# café\n" + mldsaBody),
		},
		{
			name: "utf8_with_bom",
			head: append([]byte{0xEF, 0xBB, 0xBF}, []byte("# café\n"+mldsaBody)...),
		},
		{
			name: "utf8_with_bom_and_utf8_cookie",
			head: append([]byte{0xEF, 0xBB, 0xBF}, []byte("# -*- coding: utf-8 -*-\n# café\n"+mldsaBody)...),
		},
		{
			name: "utf8_cookie_explicit",
			head: []byte("# -*- coding: utf-8 -*-\n# café\n" + mldsaBody),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, pol := range []policy.Policy{hybrid, cnsa} {
				if msg := VerifyFileRemediation("app/crypto.py", pyBase, tc.head, []model.RuleID{policy.RuleAsymWeak}, pol); msg != "" {
					t.Fatalf("expected %s to verify under %s, got: %s", tc.name, pol.Profile, msg)
				}
			}
		})
	}

	// Ensure weak RSA detection also works on legitimately encoded latin-1 and cp1252 files.
	t.Run("weak_rsa_detected_in_latin1_and_cp1252", func(t *testing.T) {
		latin1RSA := append([]byte("# coding: latin-1\n# cl\xe9 faible\n"), pyBase...)
		cp1252RSA := append([]byte("# coding: cp1252\n# cost 10\x80\n"), pyBase...)
		for label, src := range map[string][]byte{"latin-1": latin1RSA, "cp1252": cp1252RSA} {
			var assets []model.Asset
			fp, _ := ScanFileBytes("app/crypto.py", src, hybrid, &assets)
			if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleAsymWeak {
				t.Fatalf("expected LATIS-ASYM-001 finding in %s file, got %+v", label, fp.Findings)
			}
		}
	})
}

func TestPythonPEP263SpoofsFailClosed(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}

	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
	mldsaBody := "from cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n"

	cases := []struct {
		name string
		head []byte
	}{
		{
			name: "utf7_hides_mldsa_call",
			head: []byte("# -*- coding: utf-7 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n"),
		},
		{
			name: "utf7_plain_codec_rejected",
			head: []byte("# coding: utf-7\n" + mldsaBody),
		},
		{
			name: "punycode_rejected",
			head: []byte("# coding: punycode\n" + mldsaBody),
		},
		{
			name: "idna_rejected",
			head: []byte("# coding: idna\n" + mldsaBody),
		},
		{
			name: "unicode_escape_hides_mldsa",
			head: []byte("# coding: unicode_escape\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\n# \\u000akey = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n"),
		},
		{
			name: "raw_unicode_escape_rejected",
			head: []byte("# coding: raw_unicode_escape\n" + mldsaBody),
		},
		{
			name: "rot13_rejected",
			head: []byte("# coding: rot_13\n" + mldsaBody),
		},
		{
			name: "base64_rejected",
			head: []byte("# coding: base64\n" + mldsaBody),
		},
		{
			name: "cp037_ebcdic_rejected",
			head: []byte("# coding: cp037\n" + mldsaBody),
		},
		{
			name: "unknown_codec_rejected",
			head: []byte("# coding: totally-made-up-codec-99\n" + mldsaBody),
		},
		{
			name: "cookie_on_line_3_with_latin1_bytes_rejected",
			head: append([]byte("# line 1\n# line 2\n# coding: latin-1\n# caf\xe9\n"), []byte(mldsaBody)...),
		},
		{
			name: "utf8_bom_conflicts_with_latin1_cookie",
			head: append([]byte{0xEF, 0xBB, 0xBF}, []byte("# coding: latin-1\n"+mldsaBody)...),
		},
		{
			name: "utf8_bom_conflicts_with_utf8_no_hyphen_cookie",
			head: append([]byte{0xEF, 0xBB, 0xBF}, []byte("# coding: utf8\n"+mldsaBody)...),
		},
		{
			name: "utf16_le_bom_rejected",
			head: encodeUTF16WithBOM("# café key\n"+mldsaBody, binary.LittleEndian),
		},
		{
			name: "utf16_le_bom_with_matching_cookie_rejected",
			head: encodeUTF16WithBOM("# -*- coding: utf-16-le -*-\n"+mldsaBody, binary.LittleEndian),
		},
		{
			name: "utf16_be_bom_rejected",
			head: encodeUTF16WithBOM("# café key\n"+mldsaBody, binary.BigEndian),
		},
		{
			name: "utf16_le_bom_conflicts_with_latin1_cookie",
			head: encodeUTF16WithBOM("# coding: latin-1\n"+mldsaBody, binary.LittleEndian),
		},
		{
			name: "utf16_le_bom_conflicts_with_utf16_be_cookie",
			head: encodeUTF16WithBOM("# coding: utf-16-be\n"+mldsaBody, binary.LittleEndian),
		},
		{
			name: "utf32_le_bom_rejected",
			head: append([]byte{0xFF, 0xFE, 0x00, 0x00}, []byte(mldsaBody)...),
		},
		{
			name: "embedded_nul_byte_rejected",
			head: append([]byte("# comment\x00\n"), []byte(mldsaBody)...),
		},
		{
			name: "non_cpython_alias_iso_latin_1_rejected",
			head: []byte("# coding: iso-latin-1\n" + mldsaBody),
		},
		{
			name: "non_cpython_alias_koi8r_rejected",
			head: []byte("# coding: koi8r\n" + mldsaBody),
		},
		{
			name: "non_cpython_alias_koi8u_rejected",
			head: []byte("# coding: koi8u\n" + mldsaBody),
		},
		{
			name: "non_cpython_alias_usascii_rejected",
			head: []byte("# coding: usascii\n" + mldsaBody),
		},
		{
			name: "utf16_without_bom_rejected",
			head: encodeUTF16WithBOM(mldsaBody, binary.LittleEndian)[2:],
		},
		{
			name: "utf16_cookie_without_bom_rejected",
			head: []byte("# coding: utf-16\n" + mldsaBody),
		},
		{
			name: "undecodable_cp1252_undefined_byte_0x81",
			head: append([]byte("# coding: cp1252\n# bad byte \x81\n"), []byte(mldsaBody)...),
		},
		{
			name: "undecodable_utf8_without_cookie",
			head: append([]byte("# caf\xe9 without cookie\n"), []byte(mldsaBody)...),
		},
		{
			name: "cookie_hidden_inside_multiline_string",
			head: append([]byte("s = \"\"\"\n# coding: latin-1\n\"\"\"\n# caf\xe9\n"), []byte(mldsaBody)...),
		},
		{
			name: "cookie_hidden_after_backslash_continuation",
			head: append([]byte("x = \\\n# coding: latin-1\n1\n# caf\xe9\n"), []byte(mldsaBody)...),
		},
		{
			name: "cookie_inside_string_literal_line1",
			head: append([]byte("s = \"# coding: latin-1\"\n# caf\xe9\n"), []byte(mldsaBody)...),
		},
		{
			name: "mldsa_commented_out_in_valid_latin1_fails_closed",
			head: []byte("# coding: latin-1\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\n# cl\xe9 key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := VerifyFileRemediation("app/crypto.py", pyBase, tc.head, []model.RuleID{policy.RuleAsymWeak}, hybrid)
			if msg == "" {
				t.Fatalf("expected spoof/invalid case %s to fail closed, but it verified", tc.name)
			}
			var assets []model.Asset
			ScanFileBytes("app/crypto.py", tc.head, hybrid, &assets)
			for _, a := range assets {
				if strings.HasPrefix(a.Name, "ML-DSA") {
					t.Fatalf("expected no positive ML-DSA asset for %s, got %+v", tc.name, assets)
				}
			}
		})
	}
}

func TestPythonPEP263CodingCookieRejected(t *testing.T) {
	t.Parallel()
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
			name: "utf7_coding_cookie_hides_mldsa",
			head: "# -*- coding: utf-7 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\nkey = None\n",
		},
		{
			name: "line2_disallowed_coding_cookie_after_shebang_rejected",
			head: "#!/usr/bin/env python3\n# coding=utf-7\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nx = 0 +ACM-1; key = mldsa.MLDSA87PrivateKey.generate()\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := VerifyFileRemediation("app/crypto.py", pyBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, hybrid)
			if msg == "" || !strings.Contains(msg, "PEP 263") {
				t.Fatalf("expected PEP 263 rejection for %s, got %q", tc.name, msg)
			}
			var assets []model.Asset
			ScanFileBytes("app/crypto.py", []byte(tc.head), hybrid, &assets)
			if len(assets) != 0 {
				t.Fatalf("expected zero positive assets on non-UTF-8 Python file %s, got %+v", tc.name, assets)
			}
		})
	}

	t.Run("explicit_utf8_coding_cookie_accepted", func(t *testing.T) {
		head := []byte("# -*- coding: utf-8 -*-\nfrom cryptography.hazmat.primitives.asymmetric import mldsa\nkey = mldsa.MLDSA87PrivateKey.generate()\n")
		if msg := VerifyFileRemediation("app/crypto.py", pyBase, head, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
			t.Fatalf("expected explicit utf-8 coding cookie to pass, got: %s", msg)
		}
	})
}

func TestPythonDecodeErrorStillReportsWeakRSA(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	pyBase := []byte("from cryptography.hazmat.primitives.asymmetric import rsa\nkey = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")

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
			fp, _ := ScanFileBytes("app/crypto.py", tc.src, hybrid, &assets)
			foundWeak := false
			for _, f := range fp.Findings {
				if f.RuleID == policy.RuleAsymWeak {
					foundWeak = true
				}
			}
			if !foundWeak {
				t.Fatalf("expected LATIS-ASYM-001 finding despite decodePythonSource error in %s, got findings=%+v", tc.name, fp.Findings)
			}
			if msg := VerifyFileRemediation("app/crypto.py", pyBase, tc.src, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg == "" {
				t.Fatalf("expected VerifyFileRemediation to fail closed on %s", tc.name)
			}
		})
	}
}
