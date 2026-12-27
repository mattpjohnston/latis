package probe_test

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
	"github.com/mattpjohnston/latis/internal/verify"
)

func TestParseJWKSAndOIDCTargets(t *testing.T) {
	t.Parallel()
	t1, err := probe.ParseTarget("jwks://auth.example.com/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	if t1.Kind != probe.TargetJWKS || t1.String() != "jwks://auth.example.com:443/.well-known/jwks.json" {
		t.Fatalf("unexpected jwks target: %+v (%s)", t1, t1.String())
	}

	t2, err := probe.ParseTarget("oidc://auth.example.com/realms/prod")
	if err != nil {
		t.Fatal(err)
	}
	if t2.Kind != probe.TargetOIDC || t2.String() != "oidc://auth.example.com:443/realms/prod/.well-known/openid-configuration" {
		t.Fatalf("unexpected oidc target: %+v (%s)", t2, t2.String())
	}

	t3, err := probe.ParseJWKSTarget("https://idp.example.com/.well-known/openid-configuration")
	if err != nil {
		t.Fatal(err)
	}
	if t3.Kind != probe.TargetOIDC {
		t.Fatalf("expected TargetOIDC from openid-configuration URL, got %+v", t3)
	}

	if _, err := probe.ParseJWKSTarget("http://insecure.example.com/jwks.json"); err == nil {
		t.Fatal("expected ParseJWKSTarget to reject plaintext http:// URL")
	}
}

func TestLiveJWKSAndOIDCProbe(t *testing.T) {
	t.Parallel()
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	n2048 := base64.RawURLEncoding.EncodeToString(rsa2048.N.Bytes())

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"jwks_uri":                              srv.URL + "/jwks-mixed.json",
			"id_token_signing_alg_values_supported": []string{"RS256", "ES384", "ML-DSA-65"},
		})
	})
	mux.HandleFunc("/jwks-mixed.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": "legacy-rsa", "use": "sig", "alg": "RS256", "n": n2048, "e": "AQAB"},
				{"kty": "EC", "kid": "stopgap-ec", "use": "sig", "alg": "ES384", "crv": "P-384"},
				{"kty": "AKP", "kid": "pq-mldsa", "use": "sig", "alg": "ML-DSA-65"},
				{"kty": "RSA", "kid": "enc-only", "use": "enc", "alg": "RSA-OAEP", "n": n2048, "e": "AQAB"},
			},
		})
	})
	mux.HandleFunc("/jwks-pqc.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "AKP", "kid": "pq-only", "use": "sig", "alg": "ML-DSA-65"},
			},
		})
	})
	mux.HandleFunc("/jwks-empty.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
	mux.HandleFunc("/jwks-rsa-no-n.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "kid": "spoof-no-n", "use": "sig", "alg": "ML-DSA-65"},
			},
		})
	})
	mux.HandleFunc("/ssrf/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":   srv.URL,
			"jwks_uri": "https://169.254.169.254/latest/meta-data",
		})
	})

	srv = httptest.NewTLSServer(mux)
	defer srv.Close()

	hostPort := strings.TrimPrefix(srv.URL, "https://")
	oidcTarget, err := probe.ParseTarget("oidc://" + hostPort)
	if err != nil {
		t.Fatal(err)
	}
	pqcTarget, err := probe.ParseTarget("jwks://" + hostPort + "/jwks-pqc.json")
	if err != nil {
		t.Fatal(err)
	}

	hybrid, _ := policy.Default("nsa-hybrid-2026")
	ql2027, _ := policy.Default("quantum-leap-2027")

	repHybrid, err := probe.Run(t.Context(), []probe.Target{oidcTarget, pqcTarget}, probe.Options{
		Name:               "jwks-test",
		InsecureSkipVerify: true,
		Timeout:            3 * time.Second,
		Concurrency:        2,
	}, hybrid)
	if err != nil {
		t.Fatal(err)
	}
	if repHybrid.TargetsProbed != 2 || repHybrid.Reachable != 2 || len(repHybrid.JWKSProbes) != 2 {
		t.Fatalf("unexpected JWKS probe counts: %+v", repHybrid)
	}
	if !repHybrid.JWKSProbes[0].PQCAuthActive || !repHybrid.JWKSProbes[1].PQCAuthActive {
		t.Fatalf("expected PQCAuthActive=true on both probes, got %+v", repHybrid.JWKSProbes)
	}
	if len(repHybrid.JWKSProbes[0].Keys) != 3 {
		t.Fatalf("expected 3 signing keys (use=enc skipped), got %+v", repHybrid.JWKSProbes[0].Keys)
	}
	if repHybrid.JWKSProbes[0].Keys[0].RSABits != 2048 {
		t.Fatalf("expected RSA-2048 modulus detection, got %+v", repHybrid.JWKSProbes[0].Keys[0])
	}
	// Under hybrid: legacy RSA-2048 key = error, advertised RS256 = warning, P-384 stopgap = allowed, ML-DSA-65 = ready.
	var errCount, warnCount int
	for _, f := range repHybrid.Scan.ActiveFindings {
		if f.RuleID != policy.RuleAsymWeak {
			t.Fatalf("unexpected rule %s on JWKS finding: %+v", f.RuleID, f)
		}
		switch f.Severity {
		case model.SeverityError:
			errCount++
		case model.SeverityWarning:
			warnCount++
		case model.SeverityNote:
		}
	}
	if errCount != 1 || warnCount != 1 {
		t.Fatalf("under hybrid expected 1 error (RSA-2048) and 1 warning (RS256), got %d errors / %d warnings: %+v", errCount, warnCount, repHybrid.Scan.ActiveFindings)
	}

	// Under quantum-leap-2027: RSA-2048 + P-384 keys + advertised RS256 + advertised ES384 all become errors!
	repQL, err := probe.Run(t.Context(), []probe.Target{oidcTarget}, probe.Options{
		Name:               "jwks-ql",
		InsecureSkipVerify: true,
		Timeout:            3 * time.Second,
	}, ql2027)
	if err != nil {
		t.Fatal(err)
	}
	if len(repQL.Scan.ActiveFindings) != 4 {
		t.Fatalf("under quantum-leap-2027 expected 4 findings (RSA-2048, P-384, RS256, ES384), got %d: %+v", len(repQL.Scan.ActiveFindings), repQL.Scan.ActiveFindings)
	}
	for _, f := range repQL.Scan.ActiveFindings {
		if f.Severity != model.SeverityError {
			t.Fatalf("under quantum-leap-2027 all JWKS/OIDC findings should elevate to error, got %+v", f)
		}
	}

	// Empty {} JWKS must fail closed.
	emptyTarget, _ := probe.ParseTarget("jwks://" + hostPort + "/jwks-empty.json")
	repEmpty := probe.JWKS(t.Context(), emptyTarget, true, 3*time.Second, hybrid)
	if repEmpty.Error == "" {
		t.Fatal("expected empty {} JWKS document to fail closed with an error")
	}

	// kty: RSA missing modulus n must fail closed even if alg claims ML-DSA-65.
	noNTarget, _ := probe.ParseTarget("jwks://" + hostPort + "/jwks-rsa-no-n.json")
	repNoN := probe.JWKS(t.Context(), noNTarget, true, 3*time.Second, ql2027)
	if repNoN.Error != "" || len(repNoN.Keys) != 1 || repNoN.Keys[0].Posture != string(model.PostureQuantumVulnerable) {
		t.Fatalf("expected RSA key missing n to be quantum-vulnerable, got %+v", repNoN)
	}

	// OIDC jwks_uri targeting IMDS 169.254.169.254 must be refused.
	ssrfTarget, _ := probe.ParseTarget("oidc://" + hostPort + "/ssrf")
	repSSRF := probe.JWKS(t.Context(), ssrfTarget, true, 3*time.Second, hybrid)
	if repSSRF.Error == "" {
		t.Fatal("expected OIDC jwks_uri targeting IMDS 169.254.169.254 to be refused")
	}
}

func TestDiscoverJWKSTargets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	istioRA := `apiVersion: security.istio.io/v1
kind: RequestAuthentication
metadata:
  name: jwt-auth
spec:
  jwtRules:
    - issuer: https://auth.acme.example/realms/prod
      jwksUri: https://auth.acme.example/realms/prod/protocol/openid-connect/certs
    - issuer: http://insecure.acme.example
      jwksUri: https://169.254.169.254/latest/meta-data
    - jwksUri: https://localhost:8443/jwks.json
    - jwksUri: https://[fd00:ec2::254]/latest/meta-data
    - jwksUri: https://100.100.100.200/latest/meta-data
    - jwksUri: https://metadata.google.internal/computeMetadata/v1/
    - jwksUri: https://10.0.0.1/jwks.json
    - jwksUri: https://0.1.2.3/jwks.json
    - jwksUri: https://[64:ff9b::169.254.169.254]/jwks.json
    - jwksUri: https://198.18.0.1/jwks.json
`
	if err := os.MkdirAll(filepath.Join(dir, "mesh"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "mesh", "req-auth.yaml"), []byte(istioRA), 0o600); err != nil {
		t.Fatal(err)
	}
	// Cyclic YAML anchor graph must terminate cleanly without exponential recursion.
	if err := os.WriteFile(filepath.Join(dir, "mesh", "cyclic.yaml"), []byte("a: &a\n  x: *a\n  y: *a\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	discovered, err := probe.Discover(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(discovered) != 2 {
		t.Fatalf("expected 2 discovered JWKS/OIDC targets (rejecting http/localhost/IMDS), got %+v", discovered)
	}
	got := []string{discovered[0].Target.String(), discovered[1].Target.String()}
	want := []string{
		"jwks://auth.acme.example:443/realms/prod/protocol/openid-connect/certs",
		"oidc://auth.acme.example:443/realms/prod/.well-known/openid-configuration",
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("discovered[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
		}
	}
}

func TestJWKSWithOptionsBlocksLoopbackAndIMDS(t *testing.T) {
	t.Parallel()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}

	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":[{"kty":"AKP","kid":"pq-1","use":"sig","alg":"ML-DSA-65"}]}`))
	}))
	defer srv.Close()

	loopTarget, err := probe.ParseTarget("jwks://" + strings.TrimPrefix(srv.URL, "https://") + "/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	res := probe.JWKSWithOptions(t.Context(), loopTarget, true, time.Second, pol, verify.SSRFPolicy{
		BlockLoopback: true,
		BlockPrivate:  true,
	})
	if res.TCPConnected || !strings.Contains(res.Error, "refusing connection to disallowed IP") {
		t.Fatalf("expected BlockLoopback to refuse loopback JWKS target, got %+v", res)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 HTTP hits to loopback JWKS server, got %d", hits.Load())
	}

	for _, raw := range []string{
		"jwks://169.254.169.254/keys",
		"jwks://metadata.google.internal/keys",
	} {
		target, pErr := probe.ParseTarget(raw)
		if pErr != nil {
			t.Fatalf("ParseTarget(%q): %v", raw, pErr)
		}
		imdsRes := probe.JWKS(t.Context(), target, true, time.Second, pol)
		if imdsRes.TCPConnected || !strings.Contains(imdsRes.Error, "refusing connection") {
			t.Fatalf("expected IMDS JWKS target %q to be refused, got %+v", raw, imdsRes)
		}
	}
}
