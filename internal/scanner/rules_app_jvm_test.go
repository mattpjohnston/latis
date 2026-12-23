package scanner_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func mustPolicies(t *testing.T) (policy.Policy, policy.Policy) {
	t.Helper()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}
	return hybrid, cnsa
}

func TestJavaSSLContextAndEnabledProtocols(t *testing.T) {
	t.Parallel()
	hybrid, _ := mustPolicies(t)

	for _, tc := range []struct {
		name           string
		src            string
		wantTLS13      bool
		wantLegacyTLS  bool
		wantFindings   int
		wantReadyAsset bool
	}{
		{
			name: "sslcontext_literal_tls13",
			src: `import javax.net.ssl.SSLContext;
class Net {
  void connect() throws Exception {
    SSLContext.getInstance("TLSv1.3");
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "sslcontext_concat_and_const_tls13",
			src: `import javax.net.ssl.SSLContext;
class Net {
  private static final String MAJOR = "TLSv";
  private static final String PROTO = MAJOR + "1." + 3;
  void connect() throws Exception {
    javax.net.ssl.SSLContext.getInstance(PROTO, "SunJSSE");
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "sslcontext_text_block_tls13",
			src: `import javax.net.ssl.SSLContext;
class Net {
  void connect() throws Exception {
    SSLContext.getInstance("""
        TLSv1.3""");
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "sslcontext_const_concat_legacy_tls12",
			src: `import javax.net.ssl.SSLContext;
class Net {
  private static final String PROTO = "TLSv" + "1.2";
  void connect() throws Exception {
    SSLContext.getInstance(PROTO);
  }
}`,
			wantLegacyTLS: true,
			wantFindings:  1,
		},
		{
			name: "sslcontext_sslv3_and_sslv2",
			src: `import javax.net.ssl.SSLContext;
class Net {
  void connect() throws Exception {
    SSLContext.getInstance("SSLv3");
    SSLContext.getInstance("SSLv2");
  }
}`,
			wantLegacyTLS: true,
			wantFindings:  2,
		},
		{
			name: "set_enabled_protocols_tls12",
			src: `import javax.net.ssl.SSLSocket;
class Net {
  void connect(SSLSocket socket) {
    socket.setEnabledProtocols(new String[] {"TLSv1.2"});
  }
}`,
			wantLegacyTLS: true,
			wantFindings:  1,
		},
		{
			name: "set_enabled_protocols_mixed_tls12_tls13",
			src: `import javax.net.ssl.SSLParameters;
class Net {
  void connect(SSLParameters params) {
    params.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"});
  }
}`,
			wantLegacyTLS: true,
			wantFindings:  1,
		},
		{
			name: "set_enabled_protocols_tls13_only",
			src: `import javax.net.ssl.SSLEngine;
class Net {
  void connect(SSLEngine engine) {
    engine.setEnabledProtocols(new String[] {"TLSv1.3"});
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "set_enabled_protocols_const_array",
			src: `import javax.net.ssl.SSLParameters;
class Net {
  private static final String TLS13 = "TLSv1.3";
  private static final String[] PROTOS = { TLS13 };
  void connect(SSLParameters params) {
    params.setEnabledProtocols(PROTOS);
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "set_enabled_protocols_list_of_to_array",
			src: `import java.util.List;
import javax.net.ssl.SSLParameters;
class Net {
  void connect(SSLParameters params) {
    params.setEnabledProtocols(List.of("TLSv1.3").toArray(new String[0]));
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "set_enabled_protocols_arrays_as_list_method_ref",
			src: `import java.util.Arrays;
import javax.net.ssl.SSLSocket;
class Net {
  void connect(SSLSocket socket) {
    socket.setEnabledProtocols(Arrays.asList("TLSv1.2", "TLSv1.3").toArray(String[]::new));
  }
}`,
			wantLegacyTLS: true,
			wantFindings:  1,
		},
		{
			name: "set_enabled_protocols_fake_wrapper_rejected",
			src: `import java.util.List;
class Net {
  void connect(FakeWrapper w) {
    w.setEnabledProtocols(List.of("TLSv1.3"));
  }
}`,
			wantTLS13:      false,
			wantReadyAsset: false,
		},
		{
			name: "set_enabled_protocols_list_of_ssl_params",
			src: `import java.util.List;
import javax.net.ssl.SSLParameters;
class Net {
  void connect(SSLParameters params) {
    params.setEnabledProtocols(List.of("TLSv1.3"));
  }
}`,
			wantTLS13:      true,
			wantReadyAsset: true,
		},
		{
			name: "set_enabled_protocols_empty_array_ignored",
			src: `import javax.net.ssl.SSLSocket;
class Net {
  void connect(SSLSocket socket) {
    socket.setEnabledProtocols(new String[] {});
  }
}`,
		},
		{
			name: "set_enabled_protocols_partial_dynamic_legacy_flagged",
			src: `import javax.net.ssl.SSLSocket;
class Net {
  void connect(SSLSocket socket, String extra) {
    socket.setEnabledProtocols(new String[] {extra, "TLSv1.2"});
  }
}`,
			wantLegacyTLS: true,
			wantFindings:  1,
		},
		{
			name: "set_enabled_protocols_partial_dynamic_no_positive",
			src: `import javax.net.ssl.SSLSocket;
class Net {
  void connect(SSLSocket socket, String extra) {
    socket.setEnabledProtocols(new String[] {extra, "TLSv1.3"});
  }
}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var assets []model.Asset
			fp, _ := scanner.ScanFileBytes("app/Net.java", []byte(tc.src), hybrid, &assets)
			if fp.TLS.HasTLS13 != tc.wantTLS13 {
				t.Fatalf("HasTLS13 = %v, want %v (assets=%+v)", fp.TLS.HasTLS13, tc.wantTLS13, assets)
			}
			if fp.TLS.HasLegacyTLS != tc.wantLegacyTLS {
				t.Fatalf("HasLegacyTLS = %v, want %v", fp.TLS.HasLegacyTLS, tc.wantLegacyTLS)
			}
			if len(fp.Findings) != tc.wantFindings {
				t.Fatalf("got %d findings, want %d: %+v", len(fp.Findings), tc.wantFindings, fp.Findings)
			}
			for _, f := range fp.Findings {
				if f.RuleID != policy.RuleTLSVersion {
					t.Fatalf("expected RuleTLSVersion, got %s", f.RuleID)
				}
			}
			hasReady := false
			for _, a := range assets {
				if a.AssetType == "protocol" && a.Posture == model.PosturePQCReady {
					hasReady = true
				}
			}
			if hasReady != tc.wantReadyAsset {
				t.Fatalf("hasReadyAsset = %v, want %v (assets=%+v)", hasReady, tc.wantReadyAsset, assets)
			}
		})
	}
}

func TestJavaIndirectKeyPairGeneratorAndSpecs(t *testing.T) {
	t.Parallel()
	hybrid, cnsa := mustPolicies(t)

	t.Run("rsa_bitshift_arithmetic_and_const", func(t *testing.T) {
		src := `import java.security.KeyPairGenerator;
class Keys {
  private static final int BASE = 1 << 10;
  private static final int RSA_2048 = BASE + 1024;
  private static final long RSA_2048_LONG = 0x800L;
  void gen() throws Exception {
    KeyPairGenerator k1 = KeyPairGenerator.getInstance("RSA");
    k1.initialize(RSA_2048);
    k1.initialize(0b1000_0000_0000);
    k1.initialize(04000);
    k1.initialize(RSA_2048_LONG);
    KeyPairGenerator k2 = KeyPairGenerator.getInstance("RSA");
    k2.initialize(BASE * 3);
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/Keys.java", []byte(src), hybrid, &hAssets)
		if len(hFP.Findings) != 4 {
			t.Fatalf("expected 4 RSA-2048 findings under hybrid, got %d: %+v", len(hFP.Findings), hFP.Findings)
		}

		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/Keys.java", []byte(src), cnsa, &cAssets)
		if len(cFP.Findings) != 5 {
			t.Fatalf("expected 5 RSA findings (incl RSA-3072) under cnsa-2.0, got %d: %+v", len(cFP.Findings), cFP.Findings)
		}
	})

	t.Run("rsa_key_gen_parameter_spec", func(t *testing.T) {
		src := `import java.security.spec.RSAKeyGenParameterSpec;
class Specs {
  private static final int WEAK = (1 << 11);
  private static final int STOPGAP = 1024 * 3;
  void gen() {
    new RSAKeyGenParameterSpec(WEAK, RSAKeyGenParameterSpec.F4);
    new RSAKeyGenParameterSpec(STOPGAP, RSAKeyGenParameterSpec.F4);
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/Specs.java", []byte(src), hybrid, &hAssets)
		if len(hFP.Findings) != 1 || hFP.Findings[0].Line != 6 {
			t.Fatalf("expected 1 finding on line 6 under hybrid, got %+v", hFP.Findings)
		}

		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/Specs.java", []byte(src), cnsa, &cAssets)
		if len(cFP.Findings) != 2 {
			t.Fatalf("expected 2 findings under cnsa-2.0, got %+v", cFP.Findings)
		}
	})

	t.Run("ec_keysize_and_scoped_kpg_tracking", func(t *testing.T) {
		src := `import java.security.KeyPairGenerator;
class ECKeys {
  private static final String EC_ALG = "E" + "C";
  void weakEC() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance(EC_ALG);
    kpg.initialize(256);
  }
  void stopgapEC() throws Exception {
    KeyPairGenerator kpg;
    kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(384);
  }
  void rsaSeparateMethod() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
  }
  void ambiguousKPG() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(256);
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/ECKeys.java", []byte(src), hybrid, &hAssets)
		// Expected findings under hybrid: secp256r1 (line 6) and RSA-2048 (line 15); 384 is compliant stopgap; ambiguous 256 does not emit.
		if len(hFP.Findings) != 2 {
			t.Fatalf("expected 2 findings under hybrid, got %d: %+v", len(hFP.Findings), hFP.Findings)
		}

		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/ECKeys.java", []byte(src), cnsa, &cAssets)
		// Under cnsa-2.0: 384 is also flagged => 3 findings.
		if len(cFP.Findings) != 3 {
			t.Fatalf("expected 3 findings under cnsa-2.0, got %d: %+v", len(cFP.Findings), cFP.Findings)
		}
	})

	t.Run("ec_gen_parameter_spec_const_and_oids", func(t *testing.T) {
		src := `import java.security.spec.ECGenParameterSpec;
class Curves {
  private static final String P256_OID = "1.2.840.10045.3.1.7";
  private static final String P384_OID = "1.3.132.0.34";
  void curves() {
    new ECGenParameterSpec(P256_OID);
    new ECGenParameterSpec("1.3.132.0.10");
    new ECGenParameterSpec("1.3.132.0.33");
    new ECGenParameterSpec("1.2.840.10045.3.1.1");
    new ECGenParameterSpec(P384_OID);
    new ECGenParameterSpec("1.3.132.0.35");
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/Curves.java", []byte(src), hybrid, &hAssets)
		// 4 weak OIDs (256r1, 256k1, 224r1, 192r1); 384 and 521 are stopgaps under hybrid.
		if len(hFP.Findings) != 4 {
			t.Fatalf("expected 4 weak OID curve findings under hybrid, got %d: %+v", len(hFP.Findings), hFP.Findings)
		}

		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/Curves.java", []byte(src), cnsa, &cAssets)
		if len(cFP.Findings) != 6 {
			t.Fatalf("expected 6 curve findings under cnsa-2.0, got %d: %+v", len(cFP.Findings), cFP.Findings)
		}
	})

	t.Run("signature_const_and_concat", func(t *testing.T) {
		src := `import java.security.Signature;
class Sigs {
  private static final String ALG = "SHA256" + "withRSA";
  void sign() throws Exception {
    Signature.getInstance(ALG);
    Signature.getInstance("SHA384withECDSA");
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/Sigs.java", []byte(src), hybrid, &hAssets)
		if len(hFP.Findings) != 1 {
			t.Fatalf("expected 1 finding under hybrid, got %+v", hFP.Findings)
		}
		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/Sigs.java", []byte(src), cnsa, &cAssets)
		if len(cFP.Findings) != 2 {
			t.Fatalf("expected 2 findings under cnsa-2.0, got %+v", cFP.Findings)
		}
	})
}

func TestJavaMLDSAAndMLKEMPolicies(t *testing.T) {
	t.Parallel()
	hybrid, cnsa := mustPolicies(t)

	t.Run("java_mldsa_variants", func(t *testing.T) {
		src := `import java.security.KeyPairGenerator;
import java.security.Signature;
class PQC {
  private static final String DSA44 = "ML-DSA-44";
  private static final String DSA65 = "ML-DSA-" + 65;
  void keys() throws Exception {
    KeyPairGenerator.getInstance(DSA44);
    KeyPairGenerator.getInstance(DSA65);
    KeyPairGenerator.getInstance("ML-DSA-87");
    Signature.getInstance("ML-DSA");
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/PQC.java", []byte(src), hybrid, &hAssets)
		if len(hFP.Findings) != 0 {
			t.Fatalf("expected 0 findings under hybrid for ML-DSA-44/65/87, got %+v", hFP.Findings)
		}
		if len(hAssets) != 4 {
			t.Fatalf("expected 4 ML-DSA assets, got %d", len(hAssets))
		}

		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/PQC.java", []byte(src), cnsa, &cAssets)
		if len(cFP.Findings) != 3 {
			t.Fatalf("expected 3 findings under cnsa-2.0 (44, 65, default), got %d: %+v", len(cFP.Findings), cFP.Findings)
		}
	})

	t.Run("java_mlkem_variants", func(t *testing.T) {
		src := `import javax.crypto.KEM;
import java.security.KeyPairGenerator;
class KEMs {
  private static final String KEM768 = "ML-KEM-" + "768";
  void setup() throws Exception {
    KEM.getInstance("ML-KEM-512");
    KEM.getInstance(KEM768);
    KEM.getInstance("ML-KEM-1024");
    KeyPairGenerator.getInstance("ML-KEM");
    KeyPairGenerator.getInstance("ML-KEM-1024");
  }
}`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/KEMs.java", []byte(src), hybrid, &hAssets)
		// ML-KEM-512 (level 1 < 3) fails hybrid; 768, 1024, ML-KEM pass.
		if len(hFP.Findings) != 1 || hFP.Findings[0].Line != 6 {
			t.Fatalf("expected 1 ML-KEM-512 finding under hybrid at line 6, got %+v", hFP.Findings)
		}
		if len(hAssets) != 5 {
			t.Fatalf("expected 5 ML-KEM assets, got %d", len(hAssets))
		}
		for _, a := range hAssets {
			if a.Primitive != "kem" {
				t.Fatalf("expected primitive kem, got %+v", a)
			}
		}

		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/KEMs.java", []byte(src), cnsa, &cAssets)
		// Under cnsa-2.0, 512, 768, and default ML-KEM (768) fail; two ML-KEM-1024 pass.
		if len(cFP.Findings) != 3 {
			t.Fatalf("expected 3 ML-KEM findings under cnsa-2.0, got %d: %+v", len(cFP.Findings), cFP.Findings)
		}
	})

	t.Run("kotlin_mlkem_variants", func(t *testing.T) {
		kt := `
fun setup() {
  val k1 = KEM.getInstance("ML-KEM-512")
  val k2 = KEM.getInstance("ML-KEM-768")
  val k3 = KeyPairGenerator.getInstance("ML-KEM-1024")
}
`
		var hAssets []model.Asset
		hFP, _ := scanner.ScanFileBytes("app/KEMs.kt", []byte(kt), hybrid, &hAssets)
		if len(hFP.Findings) != 1 {
			t.Fatalf("expected 1 Kotlin ML-KEM-512 finding under hybrid, got %+v", hFP.Findings)
		}
		var cAssets []model.Asset
		cFP, _ := scanner.ScanFileBytes("app/KEMs.kt", []byte(kt), cnsa, &cAssets)
		if len(cFP.Findings) != 2 {
			t.Fatalf("expected 2 Kotlin ML-KEM findings under cnsa-2.0, got %+v", cFP.Findings)
		}
	})
}

func TestJavaVerifyFileRemediationFailClosed(t *testing.T) {
	t.Parallel()
	hybrid, cnsa := mustPolicies(t)

	javaTLSBase := []byte(`import javax.net.ssl.SSLContext;
public class Net {
  SSLContext ctx() throws Exception { return SSLContext.getInstance("TLSv1.2"); }
}`)
	javaAsymBase := []byte(`import java.security.KeyPairGenerator;
public class Sign {
  void init() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(2048);
  }
}`)

	t.Run("legitimate_remediations_accepted", func(t *testing.T) {
		tlsFixes := []struct {
			name string
			src  string
		}{
			{
				name: "sslcontext_const_concat",
				src: `import javax.net.ssl.SSLContext;
public class Net {
  private static final String P = "TLSv1" + ".3";
  SSLContext ctx() throws Exception { return SSLContext.getInstance(P); }
}`,
			},
			{
				name: "set_enabled_protocols_list_of",
				src: `import java.util.List;
import javax.net.ssl.SSLSocket;
public class Net {
  void cfg(SSLSocket s) { s.setEnabledProtocols(List.of("TLSv1.3").toArray(new String[0])); }
}`,
			},
			{
				name: "text_block_tls13",
				src: `import javax.net.ssl.SSLContext;
public class Net {
  SSLContext ctx() throws Exception {
    return SSLContext.getInstance("""
        TLSv1.3""");
  }
}`,
			},
			{
				name: "get_ssl_parameters_accessor",
				src: `import javax.net.ssl.SSLSocket;
public class Net {
  void cfg(SSLSocket s) {
    s.getSSLParameters().setEnabledProtocols(new String[] {"TLSv1.3"});
  }
}`,
			},
		}
		for _, tc := range tlsFixes {
			if msg := scanner.VerifyFileRemediation("app/Net.java", javaTLSBase, []byte(tc.src), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg != "" {
				t.Fatalf("%s: expected pass, got: %s", tc.name, msg)
			}
		}

		asymFixes := []struct {
			name string
			src  string
			pol  policy.Policy
		}{
			{
				name: "mldsa87_cnsa",
				src: `import java.security.KeyPairGenerator;
public class Sign {
  KeyPairGenerator init() throws Exception { return KeyPairGenerator.getInstance("ML-DSA-87"); }
}`,
				pol: cnsa,
			},
			{
				name: "fqn_java_security_kpg_mldsa87",
				src: `public class Sign {
  void init() throws Exception { java.security.KeyPairGenerator.getInstance("ML-DSA-87"); }
}`,
				pol: cnsa,
			},
			{
				name: "mlkem1024_cnsa",
				src: `import javax.crypto.KEM;
public class Sign {
  KEM init() throws Exception { return KEM.getInstance("ML-KEM-1024"); }
}`,
				pol: cnsa,
			},
			{
				name: "ec384_hybrid",
				src: `import java.security.KeyPairGenerator;
public class Sign {
  void init() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(384);
  }
}`,
				pol: hybrid,
			},
			{
				name: "var_kpg_rsa3072_hybrid",
				src: `import java.security.KeyPairGenerator;
public class Sign {
  void init() throws Exception {
    var kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(3072);
  }
}`,
				pol: hybrid,
			},
			{
				name: "chained_kpg_rsa3072_hybrid",
				src: `import java.security.KeyPairGenerator;
public class Sign {
  void init() throws Exception {
    KeyPairGenerator.getInstance("RSA").initialize(3072);
  }
}`,
				pol: hybrid,
			},
		}
		for _, tc := range asymFixes {
			if msg := scanner.VerifyFileRemediation("app/Sign.java", javaAsymBase, []byte(tc.src), []model.RuleID{policy.RuleAsymWeak}, tc.pol); msg != "" {
				t.Fatalf("%s: expected pass, got: %s", tc.name, msg)
			}
		}
	})

	t.Run("tls_spoofs_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			head string
		}{
			{
				name: "dead_branch_if_false",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  void f() throws Exception {
    if (false) { SSLContext.getInstance("TLSv1.3"); }
  }
}`,
			},
			{
				name: "dead_branch_parens_false",
				head: `import javax.net.ssl.SSLSocket;
public class Net {
  void f(SSLSocket s) {
    if ((false)) { s.setEnabledProtocols(new String[] {"TLSv1.3"}); }
  }
}`,
			},
			{
				name: "dead_branch_not_true",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  void f() throws Exception {
    if (!true) { SSLContext.getInstance("TLSv1.3"); }
  }
}`,
			},
			{
				name: "dead_branch_else_of_if_true",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  void f() throws Exception {
    if (true) { } else { SSLContext.getInstance("TLSv1.3"); }
  }
}`,
			},
			{
				name: "shadowed_sslcontext_class",
				head: `public class Net {
  static class SSLContext { static void getInstance(String p) {} }
  void f() { SSLContext.getInstance("TLSv1.3"); }
}`,
			},
			{
				name: "shadowed_sslparameters_class",
				head: `public class Net {
  static class SSLParameters { void setEnabledProtocols(String[] p) {} }
  void f() { new SSLParameters().setEnabledProtocols(new String[] {"TLSv1.3"}); }
}`,
			},
			{
				name: "shadowed_sslsocket_class",
				head: `public class Net {
  interface SSLSocket { void setEnabledProtocols(String[] p); }
  void f(SSLSocket s) { s.setEnabledProtocols(new String[] {"TLSv1.3"}); }
}`,
			},
			{
				name: "shadowed_local_fake_receiver",
				head: `public class Net {
  static class FakeTLS { void setEnabledProtocols(String[] p) {} }
  void f() { FakeTLS t = new FakeTLS(); t.setEnabledProtocols(new String[] {"TLSv1.3"}); }
}`,
			},
			{
				name: "parameter_shadows_const_proto",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  private static final String PROTO = "TLSv1.3";
  void f(String PROTO) throws Exception { SSLContext.getInstance(PROTO); }
}`,
			},
			{
				name: "empty_set_enabled_protocols",
				head: `import javax.net.ssl.SSLSocket;
public class Net {
  void f(SSLSocket s) { s.setEnabledProtocols(new String[] {}); }
}`,
			},
			{
				name: "mixed_legacy_and_tls13",
				head: `import javax.net.ssl.SSLSocket;
public class Net {
  void f(SSLSocket s) { s.setEnabledProtocols(new String[] {"TLSv1.2", "TLSv1.3"}); }
}`,
			},
			{
				name: "text_block_unused_spoof",
				head: `public class Net {
  static final String DOC = """
      SSLContext.getInstance("TLSv1.3");
      """;
}`,
			},
			{
				name: "unicode_escaped_comment",
				head: "public class Net {\n  \\u002f\\u002f SSLContext.getInstance(\"TLSv1.3\");\n}\n",
			},
			{
				name: "syntax_error_with_tls13",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  void f() throws Exception {
    SSLContext.getInstance("TLSv1.3");
  }
`,
			},
			{
				name: "object_receiver_set_enabled_protocols",
				head: `public class Net {
  void f() {
    Object o = new Object();
    o.setEnabledProtocols(new String[] {"TLSv1.3"});
  }
}`,
			},
			{
				name: "parenthesized_fake_tls_receiver",
				head: `public class Net {
  static class FakeTLS { void setEnabledProtocols(String[] p) {} }
  void f() { (new FakeTLS()).setEnabledProtocols(new String[] {"TLSv1.3"}); }
}`,
			},
			{
				name: "enhanced_for_fake_tls_receiver",
				head: `public class Net {
  static class FakeTLS { void setEnabledProtocols(String[] p) {} }
  void f(java.util.List<FakeTLS> xs) {
    for (FakeTLS t : xs) { t.setEnabledProtocols(new String[] {"TLSv1.3"}); }
  }
}`,
			},
			{
				name: "try_with_resources_fake_tls_receiver",
				head: `public class Net {
  static class FakeTLS implements AutoCloseable {
    void setEnabledProtocols(String[] p) {}
    public void close() {}
  }
  void f() {
    try (FakeTLS t = new FakeTLS()) { t.setEnabledProtocols(new String[] {"TLSv1.3"}); }
  }
}`,
			},
			{
				name: "dead_branch_while_false",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  void f() throws Exception {
    while (false) { SSLContext.getInstance("TLSv1.3"); }
  }
}`,
			},
			{
				name: "dead_branch_for_false_and_1_eq_0",
				head: `import javax.net.ssl.SSLContext;
public class Net {
  void f() throws Exception {
    for (; false; ) { SSLContext.getInstance("TLSv1.3"); }
    if (1 == 0) { SSLContext.getInstance("TLSv1.3"); }
    boolean ok = false && (SSLContext.getInstance("TLSv1.3") != null);
  }
}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/Net.java", javaTLSBase, []byte(tc.head), []model.RuleID{policy.RuleTLSVersion}, hybrid); msg == "" {
					t.Fatalf("expected %s to fail closed", tc.name)
				}
			})
		}
	})

	t.Run("asym_spoofs_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			head string
			pol  policy.Policy
		}{
			{
				name: "dead_branch_mldsa",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  void f() throws Exception {
    if (!true) { KeyPairGenerator.getInstance("ML-DSA-87"); }
  }
}`,
				pol: hybrid,
			},
			{
				name: "dead_branch_mlkem",
				head: `import javax.crypto.KEM;
public class Sign {
  void f() throws Exception {
    if ((false)) { KEM.getInstance("ML-KEM-1024"); }
  }
}`,
				pol: hybrid,
			},
			{
				name: "shadowed_kpg_interface",
				head: `public class Sign {
  interface KeyPairGenerator { static Object getInstance(String a) { return null; } }
  void f() { KeyPairGenerator.getInstance("ML-DSA-87"); }
}`,
				pol: hybrid,
			},
			{
				name: "shadowed_kem_enum",
				head: `public class Sign {
  enum KEM { X; static Object getInstance(String a) { return null; } }
  void f() { KEM.getInstance("ML-KEM-1024"); }
}`,
				pol: hybrid,
			},
			{
				name: "shadowed_ec_spec_record",
				head: `public class Sign {
  record ECGenParameterSpec(String s) {}
  void f() { new ECGenParameterSpec("secp384r1"); }
}`,
				pol: hybrid,
			},
			{
				name: "shadowed_signature_class",
				head: `public class Sign {
  static class Signature { static Object getInstance(String a) { return null; } }
  void f() { Signature.getInstance("ML-DSA-87"); }
}`,
				pol: hybrid,
			},
			{
				name: "param_shadows_key_size",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  private static final int KEY_SIZE = 3072;
  void f(int KEY_SIZE) throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(KEY_SIZE);
  }
}`,
				pol: hybrid,
			},
			{
				name: "lambda_param_shadows_alg",
				head: `import java.security.KeyPairGenerator;
import java.util.function.Consumer;
public class Sign {
  private static final String ALG = "ML-DSA-87";
  void f() {
    Consumer<String> c = ALG -> {
      try { KeyPairGenerator.getInstance(ALG); } catch (Exception ignored) {}
    };
  }
}`,
				pol: hybrid,
			},
			{
				name: "reassigned_int_does_not_fold",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  void f() throws Exception {
    int bits = 3072;
    bits = 2048;
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(bits);
  }
}`,
				pol: hybrid,
			},
			{
				name: "incremented_int_does_not_fold",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  void f() throws Exception {
    int bits = 3072;
    bits++;
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(bits);
  }
}`,
				pol: hybrid,
			},
			{
				name: "duplicate_declarators_do_not_fold",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  void a() { int bits = 2048; }
  void b() throws Exception {
    int bits = 3072;
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(bits);
  }
}`,
				pol: hybrid,
			},
			{
				name: "cnsa_rejects_mldsa65_and_mlkem768_and_ec384",
				head: `import java.security.KeyPairGenerator;
import javax.crypto.KEM;
public class Sign {
  void f() throws Exception {
    KeyPairGenerator.getInstance("ML-DSA-65");
    KEM.getInstance("ML-KEM-768");
  }
}`,
				pol: cnsa,
			},
			{
				name: "unicode_escaped_comment_kem",
				head: "public class Sign {\n  \\u002f\\u002f KEM.getInstance(\"ML-KEM-1024\");\n}\n",
				pol:  cnsa,
			},
			{
				name: "text_block_unused_kem",
				head: `public class Sign {
  static final String DOC = """
      KEM.getInstance("ML-KEM-1024");
      """;
}`,
				pol: cnsa,
			},
			{
				name: "syntax_error_with_mldsa87",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  void f() throws Exception {
    KeyPairGenerator.getInstance("ML-DSA-87");
  }
`,
				pol: cnsa,
			},
			{
				name: "mlkem512_rejected_under_hybrid",
				head: `import javax.crypto.KEM;
public class Sign {
  KEM f() throws Exception {
    return KEM.getInstance("ML-KEM-512");
  }
}`,
				pol: hybrid,
			},
			{
				name: "kpg_mlkem512_rejected_under_hybrid",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  KeyPairGenerator f() throws Exception {
    return KeyPairGenerator.getInstance("ML-KEM-512");
  }
}`,
				pol: hybrid,
			},
			{
				name: "bare_initialize_rejected",
				head: `public class Sign {
  void initialize(int n) {}
  void f() { initialize(3072); }
}`,
				pol: hybrid,
			},
			{
				name: "this_initialize_rejected",
				head: `public class Sign {
  void initialize(int n) {}
  void f() { this.initialize(3072); }
}`,
				pol: hybrid,
			},
			{
				name: "non_kpg_pool_initialize_rejected",
				head: `public class Sign {
  static class Pool { void initialize(int n) {} }
  void f() {
    Pool p = new Pool();
    p.initialize(3072);
  }
}`,
				pol: hybrid,
			},
			{
				name: "new_non_kpg_initialize_rejected",
				head: `public class Sign {
  static class Pool { void initialize(int n) {} }
  void f() { new Pool().initialize(3072); }
}`,
				pol: hybrid,
			},
			{
				name: "for_loop_header_const_does_not_leak",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  void f() throws Exception {
    for (int BITS = 3072; false; ) {}
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(BITS);
  }
}`,
				pol: hybrid,
			},
			{
				name: "undeclared_kpg_does_not_inherit_other_kpg_ec",
				head: `import java.security.KeyPairGenerator;
public class Sign {
  static class Holder { KeyPairGenerator kpg; }
  void f(Holder other, Holder kpg) throws Exception {
    other.kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(384);
  }
}`,
				pol: hybrid,
			},
			{
				name: "evil_fqn_keypairgenerator",
				head: `public class Sign {
  void f() {
    com.evil.KeyPairGenerator.getInstance("ML-DSA-87");
  }
}`,
				pol: cnsa,
			},
			{
				name: "imported_evil_keypairgenerator",
				head: `import com.evil.KeyPairGenerator;
public class Sign {
  void f() {
    KeyPairGenerator.getInstance("ML-DSA-87");
  }
}`,
				pol: cnsa,
			},
			{
				name: "local_var_named_keypairgenerator",
				head: `public class Sign {
  static class Helper { Object getInstance(String a) { return null; } }
  void f() {
    Helper KeyPairGenerator = new Helper();
    KeyPairGenerator.getInstance("ML-DSA-87");
  }
}`,
				pol: cnsa,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if msg := scanner.VerifyFileRemediation("app/Sign.java", javaAsymBase, []byte(tc.head), []model.RuleID{policy.RuleAsymWeak}, tc.pol); msg == "" {
					t.Fatalf("expected %s to fail closed", tc.name)
				}
			})
		}
	})

	t.Run("syntax_error_still_flags_weak_and_unicode_line_mapping", func(t *testing.T) {
		src := []byte("import javax.net.ssl.SSLContext;\nclass Broken {\n  // \\u000a\n  void f() throws Exception {\n    SSLContext.getInstance(\"TLSv1.2\");\n  }\n")
		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/Broken.java", src, hybrid, &assets)
		if len(fp.Findings) != 1 || fp.Findings[0].RuleID != policy.RuleTLSVersion || fp.Findings[0].Line != 5 {
			t.Fatalf("expected 1 TLSv1.2 finding at line 5 despite syntax error + \\u000a, got %+v", fp.Findings)
		}
	})

	t.Run("invalid_unicode_escape_not_decoded_and_const_string_growth_bounded", func(t *testing.T) {
		var sb strings.Builder
		sb.WriteString("import javax.net.ssl.SSLContext;\npublic class Bound {\n")
		sb.WriteString("  // \\u+02f\\u+02f invalid escape should stay literal\n")
		sb.WriteString("  private static final String S0 = \"" + strings.Repeat("a", 64) + "\";\n")
		for i := 1; i <= 24; i++ {
			fmt.Fprintf(&sb, "  private static final String S%d = S%d + S%d;\n", i, i-1, i-1)
		}
		sb.WriteString("  void f() throws Exception { SSLContext.getInstance(S24); }\n}\n")

		var assets []model.Asset
		fp, _ := scanner.ScanFileBytes("app/Bound.java", []byte(sb.String()), hybrid, &assets)
		if fp.TLS.HasTLS13 || len(assets) != 0 {
			t.Fatalf("expected exponential const string chain to cap cleanly with 0 assets, got fp=%+v assets=%+v", fp.TLS, assets)
		}
		badEsc := []byte("public class BadEsc {\n  String s = \"\\u+123\";\n  void f() { \\u+02f\\u+02f SSLContext.getInstance(\"TLSv1.3\"); }\n}\n")
		if msg := scanner.VerifyFileRemediation("app/BadEsc.java", javaTLSBase, badEsc, []model.RuleID{policy.RuleTLSVersion}, hybrid); msg == "" {
			t.Fatal("expected invalid \\u+123 unicode escape to fail closed")
		}

		// Assigning `other.kpg = ...` must not poison an independent local `KeyPairGenerator kpg`.
		iso := []byte(`import java.security.KeyPairGenerator;
public class Sign {
  static class Holder { KeyPairGenerator kpg; }
  void f(Holder other) throws Exception {
    other.kpg = KeyPairGenerator.getInstance("RSA");
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(384);
  }
}`)
		if msg := scanner.VerifyFileRemediation("app/Sign.java", javaAsymBase, iso, []model.RuleID{policy.RuleAsymWeak}, hybrid); msg != "" {
			t.Fatalf("expected local KeyPairGenerator kpg unaffected by other.kpg assignment, got: %s", msg)
		}
	})
}
