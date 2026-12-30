package policy_test

import (
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestPolicyDecisionsByProfile(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	strict, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	if d := hybrid.EvaluateRSA(3072); d.Posture != model.PostureStopgap || d.Reason != "" {
		t.Fatalf("hybrid RSA-3072 should be allowed stopgap, got %+v", d)
	}
	if d := strict.EvaluateRSA(3072); d.Posture != model.PostureQuantumVulnerable || d.Reason == "" {
		t.Fatalf("cnsa-2.0 RSA-3072 should be disallowed, got %+v", d)
	}
	if d := hybrid.EvaluateECDSACurve("P-384"); d.Posture != model.PostureStopgap {
		t.Fatalf("hybrid P-384 should be stopgap, got %+v", d)
	}
	if d := strict.EvaluateECDSACurve("P-384"); d.Posture != model.PostureQuantumVulnerable {
		t.Fatalf("cnsa-2.0 P-384 should be disallowed, got %+v", d)
	}
	if d := hybrid.EvaluatePQCSig("ML-DSA-65", 3); d.Posture != model.PosturePQCReady {
		t.Fatalf("hybrid ML-DSA-65 should be ready, got %+v", d)
	}
	if d := strict.EvaluatePQCSig("ML-DSA-65", 3); d.Posture != model.PostureStopgap || d.Reason == "" {
		t.Fatalf("cnsa-2.0 ML-DSA-65 should warn below level 5, got %+v", d)
	}
	if d := hybrid.EvaluatePQCKEM("ML-KEM-512", 1); d.Posture != model.PostureQuantumVulnerable || d.Reason == "" || hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid ML-KEM-512 should be non-compliant quantum-vulnerable below level 3, got %+v", d)
	}
	if d := hybrid.EvaluatePQCKEM("ML-KEM-768", 3); d.Posture != model.PosturePQCReady || d.Reason != "" {
		t.Fatalf("hybrid ML-KEM-768 should be ready, got %+v", d)
	}
	if d := hybrid.EvaluatePQCKEM("ML-KEM-1024", 5); d.Posture != model.PosturePQCReady || d.Reason != "" {
		t.Fatalf("hybrid ML-KEM-1024 should be ready, got %+v", d)
	}
	if d := strict.EvaluatePQCKEM("ML-KEM-768", 3); d.Posture != model.PostureStopgap || d.Reason == "" {
		t.Fatalf("cnsa-2.0 ML-KEM-768 should warn below level 5, got %+v", d)
	}
	if d := strict.EvaluatePQCKEM("ML-KEM-1024", 5); d.Posture != model.PosturePQCReady || d.Reason != "" {
		t.Fatalf("cnsa-2.0 ML-KEM-1024 should be ready, got %+v", d)
	}
}

func TestFeedbackBoundaryParsingAndExpiry(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ledger, err := policy.LoadFeedback(dir)
	if err != nil {
		t.Fatal(err)
	}
	if badErr := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: "latis-bad",
		Status:      model.FeedbackFalsePos,
		ExpiresAt:   "not-a-date",
	}); badErr == nil {
		t.Fatal("expected invalid expires_at to be rejected at boundary")
	}

	if upErr := ledger.Upsert(policy.FeedbackEntry{
		Fingerprint: "latis-ok",
		RuleID:      policy.RuleAsymWeak,
		File:        "auth.py",
		Status:      model.FeedbackFalsePos,
		ExpiresAt:   "2027-01-01",
	}); upErr != nil {
		t.Fatal(upErr)
	}
	if saveErr := ledger.Save(dir); saveErr != nil {
		t.Fatal(saveErr)
	}

	reloaded, err := policy.LoadFeedback(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	after := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	if _, ok := reloaded.Lookup("latis-ok", before); !ok {
		t.Fatal("expected non-expired feedback entry to match")
	}
	if _, ok := reloaded.Lookup("latis-ok", after); ok {
		t.Fatal("expected expired feedback entry to be ignored")
	}

	parsed, err := policy.ParseFeedback([]byte(`{"entries":[{"fingerprint":"latis-raw","rule_id":"LATIS-HARD-001","file":"nginx/site.conf","status":"false_positive","expires_at":"2027-01-01"}]}`))
	if err != nil {
		t.Fatalf("ParseFeedback valid JSON failed: %v", err)
	}
	if parsed.Version != "1" {
		t.Fatalf("ParseFeedback default version = %q, want %q", parsed.Version, "1")
	}
	if _, ok := parsed.Lookup("latis-raw", before); !ok {
		t.Fatal("expected parsed entry to match before expiry")
	}
	if _, ok := parsed.Lookup("latis-raw", after); ok {
		t.Fatal("expected parsed entry to expire after expires_at")
	}
	if _, err := policy.ParseFeedback([]byte(`{not-json`)); err == nil {
		t.Fatal("expected ParseFeedback to reject malformed JSON")
	}
	if _, err := policy.ParseFeedback([]byte(`{"entries":[{"fingerprint":"latis-bad","status":"bogus"}]}`)); err == nil {
		t.Fatal("expected ParseFeedback to reject invalid status")
	}
}

func TestPolicyComplianceAndEvaluators(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	if !hybrid.IsCompliantPosture(model.PostureStopgap) {
		t.Fatal("hybrid profile should treat stopgap as compliant")
	}
	if cnsa.IsCompliantPosture(model.PostureStopgap) {
		t.Fatal("cnsa-2.0 profile must reject stopgap posture")
	}
	if !cnsa.IsCompliantPosture(model.PosturePQCReady) || !cnsa.IsCompliantPosture(model.PostureQuantumSafe) {
		t.Fatal("cnsa-2.0 must accept pqc-ready and quantum-safe postures")
	}

	if d := hybrid.EvaluateAWSKMSSpec("ECC_NIST_P384"); d.Reason != "" || !hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid should accept KMS ECC_NIST_P384 stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateAWSKMSSpec("ECC_NIST_P384"); d.Reason == "" || cnsa.IsCompliantPosture(d.Posture) {
		t.Fatalf("cnsa-2.0 must reject KMS ECC_NIST_P384 stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateAWSKMSSpec("ML_DSA_87"); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("cnsa-2.0 should accept KMS ML_DSA_87, got %+v", d)
	}

	if d := hybrid.EvaluateSSHPubkey("ecdsa-sha2-nistp384"); d.Reason != "" || !hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid should accept SSH pubkey nistp384 stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateSSHPubkey("ecdsa-sha2-nistp384"); d.Reason == "" || cnsa.IsCompliantPosture(d.Posture) {
		t.Fatalf("cnsa-2.0 must reject SSH pubkey nistp384 stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateSSHPubkey("ssh-mldsa87-p384"); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("cnsa-2.0 should accept SSH pubkey ssh-mldsa87-p384, got %+v", d)
	}
	if d := hybrid.EvaluateSSHPubkey("ecdsa-sha2-nistp384,ssh-rsa"); d.Reason == "" {
		t.Fatalf("mixed weak ssh-rsa must be rejected, got %+v", d)
	}

	if d := hybrid.EvaluateJWTAlg("ES384"); d.Reason != "" || !hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid should accept ES384 stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateJWTAlg("ES384"); d.Reason == "" || cnsa.IsCompliantPosture(d.Posture) {
		t.Fatalf("cnsa-2.0 must reject ES384 stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateJWTAlg("ML-DSA-87"); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("cnsa-2.0 should accept ML-DSA-87 JWT, got %+v", d)
	}

	if d := hybrid.EvaluateSSHHostKey("ssh-ed25519"); d.Reason != "" || !hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid should accept bare ssh-ed25519 host key, got %+v", d)
	}
	if d := hybrid.EvaluateSSHHostKey("rsa-sha2-512"); d.Reason != "" || !hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid should accept rsa-sha2-512 host key stopgap, got %+v", d)
	}
	if d := cnsa.EvaluateSSHHostKey("ssh-ed25519"); d.Reason == "" || cnsa.IsCompliantPosture(d.Posture) {
		t.Fatalf("cnsa-2.0 must reject bare ssh-ed25519 host key, got %+v", d)
	}
	if d := cnsa.EvaluateSSHHostKey("rsa-sha2-512"); d.Reason == "" || cnsa.IsCompliantPosture(d.Posture) {
		t.Fatalf("cnsa-2.0 must reject rsa-sha2-512 host key, got %+v", d)
	}
	if d := cnsa.EvaluateSSHHostKey("ssh-mldsa87-p384"); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("cnsa-2.0 should accept ssh-mldsa87-p384 host key, got %+v", d)
	}
	if d := hybrid.EvaluateSSHHostKey("bogus-alg"); hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("unrecognized host key algorithm must not be compliant, got %+v", d)
	}
}

func TestQuantumLeap2027PolicyProfile(t *testing.T) {
	t.Parallel()
	ql, err := policy.Default("quantum-leap-2027")
	if err != nil {
		t.Fatal(err)
	}
	if ql.Profile != policy.ProfileQuantumLeap2027 {
		t.Fatalf("profile = %q, want %q", ql.Profile, policy.ProfileQuantumLeap2027)
	}
	if !ql.ElevateAuthFindings {
		t.Fatal("quantum-leap-2027 must elevate auth findings")
	}
	if ql.AuthFindingSeverity(model.SeverityWarning) != model.SeverityError {
		t.Fatalf("expected warning to elevate to error under quantum-leap-2027")
	}
	if ql.AuthFindingSeverity(model.SeverityNote) != model.SeverityWarning {
		t.Fatalf("expected note to elevate to warning under quantum-leap-2027")
	}

	hybrid, _ := policy.Default("nsa-hybrid-2026")
	if hybrid.AuthFindingSeverity(model.SeverityWarning) != model.SeverityWarning {
		t.Fatalf("hybrid must keep warning severity unchanged")
	}

	if d := ql.EvaluateRSA(4096); d.Reason == "" || ql.IsCompliantPosture(d.Posture) {
		t.Fatalf("quantum-leap-2027 must reject classical RSA-4096 stopgap, got %+v", d)
	}
	if d := ql.EvaluateECDSACurve("P-384"); d.Reason == "" || ql.IsCompliantPosture(d.Posture) {
		t.Fatalf("quantum-leap-2027 must reject classical P-384 stopgap, got %+v", d)
	}
	if d := ql.EvaluatePQCSig("ML-DSA-44", 2); d.Reason == "" || ql.IsCompliantPosture(d.Posture) {
		t.Fatalf("quantum-leap-2027 must reject ML-DSA-44 (< level 3), got %+v", d)
	}
	if d := ql.EvaluatePQCSig("ML-DSA-65", 3); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("quantum-leap-2027 should accept ML-DSA-65, got %+v", d)
	}
	if d := ql.EvaluatePQCKEM("ML-KEM-768", 3); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("quantum-leap-2027 should accept ML-KEM-768, got %+v", d)
	}

	if d := ql.EvaluateSigningAlg("SLH-DSA-SHA2-192f"); d.Reason != "" || d.Posture != model.PosturePQCReady {
		t.Fatalf("quantum-leap-2027 should accept SLH-DSA-SHA2-192f, got %+v", d)
	}
	if d := ql.EvaluateSigningAlg("SLH-DSA-SHA2-128f"); d.Reason == "" || ql.IsCompliantPosture(d.Posture) {
		t.Fatalf("quantum-leap-2027 should reject SLH-DSA-SHA2-128f, got %+v", d)
	}
	if d := ql.EvaluateSigningAlg("ES384"); d.Reason == "" || ql.IsCompliantPosture(d.Posture) {
		t.Fatalf("quantum-leap-2027 should reject ES384, got %+v", d)
	}
	if d := hybrid.EvaluateSigningAlg("ES384"); d.Reason != "" || !hybrid.IsCompliantPosture(d.Posture) {
		t.Fatalf("hybrid should allow ES384 stopgap, got %+v", d)
	}

	if risk, warn := ql.EvaluateTLSFlightBytes(2500); risk != "low" || warn {
		t.Fatalf("2500B flight should be low risk, got (%q, %v)", risk, warn)
	}
	if risk, warn := ql.EvaluateTLSFlightBytes(5500); risk != "moderate" || !warn {
		t.Fatalf("5500B flight should be moderate risk, got (%q, %v)", risk, warn)
	}
	if risk, warn := ql.EvaluateTLSFlightBytes(12000); risk != "high" || !warn {
		t.Fatalf("12000B flight should be high risk, got (%q, %v)", risk, warn)
	}
}

func TestOpenSSH106PolicyEvaluators(t *testing.T) {
	t.Parallel()
	hybrid, err := policy.Default("nsa-hybrid-2026")
	if err != nil {
		t.Fatal(err)
	}
	ql, err := policy.Default("quantum-leap-2027")
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Default("cnsa-2.0")
	if err != nil {
		t.Fatal(err)
	}

	if policy.IsValidSSHMLDSA("ssh-mldsa44-ed25519@openssh.com") {
		t.Fatal("obsolete 10.4 @openssh.com ML-DSA name must not be valid")
	}
	if policy.IsValidSSHMLDSA("ssh-mldsa44-ed25519-cert-v01@openssh.com") {
		t.Fatal("obsolete 10.4 -cert-v01@openssh.com ML-DSA certificate name must not be valid")
	}
	if policy.IsValidSSHMLDSA("ssh-mldsa44-bogus") {
		t.Fatal("unrecognized mldsa substring outside the allowlist must not be valid")
	}
	if !policy.IsValidSSHMLDSA("ssh-mldsa44-ed25519") {
		t.Fatal("suffix-less 10.6 ssh-mldsa44-ed25519 must be valid")
	}
	if !policy.IsValidSSHMLDSA("ssh-mldsa44-ed25519-cert") {
		t.Fatal("suffix-less 10.6 ssh-mldsa44-ed25519-cert must be valid")
	}
	if policy.HasValidSSHMLDSA("ssh-mldsa44-ed25519,ssh-mldsa44-ed25519@openssh.com") {
		t.Fatal("mixed list with obsolete @openssh.com ML-DSA must fail closed")
	}
	if policy.HasValidSSHMLDSA("-ssh-mldsa44-ed25519") {
		t.Fatal("leading '-' removal list must not count as enabling ML-DSA")
	}
	if policy.HasValidSSHMLDSA("++ssh-mldsa44-ed25519") {
		t.Fatal("repeated '++' prefix must not count as valid ML-DSA")
	}
	if policy.HasValidSSHMLDSA("ssh-mldsa44-ed25519,ssh-mldsa44-bogus") {
		t.Fatal("mixed list with unrecognized ML-DSA must return false")
	}
	if d := hybrid.EvaluateSSHHostKey("-ssh-mldsa44-ed25519@openssh.com"); d.Severity == model.SeverityError {
		t.Fatalf("removal list -ssh-mldsa44-ed25519@openssh.com must not return obsolete error, got %+v", d)
	}
	if d := policy.EvaluateObsoleteSSHMLDSA("ssh-ed25519,ecdsa-sha2-nistp256"); d.Reason != "" {
		t.Fatalf("classical list must not trigger EvaluateObsoleteSSHMLDSA, got %+v", d)
	}
	if d := policy.EvaluateObsoleteSSHMLDSA("ssh-mldsa44-ed25519-cert-v01@openssh.com"); d.Reason == "" || d.Severity != model.SeverityError {
		t.Fatalf("obsolete cert name must trigger EvaluateObsoleteSSHMLDSA error, got %+v", d)
	}

	if policy.ParseSSHWarnWeakCrypto("yes") != policy.SSHWarnWeakCryptoEnabled ||
		policy.ParseSSHWarnWeakCrypto("TRUE") != policy.SSHWarnWeakCryptoEnabled {
		t.Fatal("yes/true must parse as SSHWarnWeakCryptoEnabled")
	}
	for _, off := range []string{"no", "false", "no-pq-kex", "NO-PQ-KEX", "False"} {
		if policy.ParseSSHWarnWeakCrypto(off) != policy.SSHWarnWeakCryptoDisabled {
			t.Fatalf("%q must parse as SSHWarnWeakCryptoDisabled", off)
		}
	}
	if policy.ParseSSHWarnWeakCrypto("bogus") != policy.SSHWarnWeakCryptoUnknown {
		t.Fatal("unrecognized WarnWeakCrypto value must parse as SSHWarnWeakCryptoUnknown")
	}

	if policy.IsSuppressedByKEXDowngradeGate(policy.RuleSSHKEX, model.SubkindSSHWarnWeakCrypto) {
		t.Fatal("WarnWeakCrypto subkind must not be suppressed by KEX downgrade gate")
	}
	if !policy.IsSuppressedByKEXDowngradeGate(policy.RuleSSHKEX, model.SubkindNone) {
		t.Fatal("plain LATIS-SSH-001 finding must remain suppressed when KEX downgrade gate already fired")
	}

	for _, pol := range []policy.Policy{hybrid, ql, cnsa} {
		for _, alg := range []string{
			"ssh-mldsa44-ed25519@openssh.com",
			"ssh-mldsa44-ed25519-cert-v01@openssh.com",
			"+ssh-mldsa44-ed25519@openssh.com",
			"ssh-mldsa44-ed25519,ssh-mldsa44-ed25519@openssh.com",
		} {
			if d := pol.EvaluateSSHHostKey(alg); d.Reason == "" || d.Severity != model.SeverityError || d.Posture != model.PostureQuantumVulnerable {
				t.Fatalf("%s EvaluateSSHHostKey(%q) = %+v, want error quantum-vulnerable", pol.Profile, alg, d)
			}
			if d := pol.EvaluateSSHPubkey(alg); d.Reason == "" || d.Severity != model.SeverityError || d.Posture != model.PostureQuantumVulnerable {
				t.Fatalf("%s EvaluateSSHPubkey(%q) = %+v, want error quantum-vulnerable", pol.Profile, alg, d)
			}
		}

		for _, on := range []string{"yes", "true"} {
			if d := pol.EvaluateSSHWarnWeakCrypto(on); d.Reason != "" {
				t.Fatalf("%s WarnWeakCrypto %s should not violate policy, got %+v", pol.Profile, on, d)
			}
		}
		wantSev := model.SeverityWarning
		if !pol.AllowClassicalStopgap {
			wantSev = model.SeverityError
		}
		for _, off := range []string{"no", "false", "no-pq-kex"} {
			dOff := pol.EvaluateSSHWarnWeakCrypto(off)
			if dOff.Reason == "" || dOff.Posture != model.PostureQuantumVulnerable || dOff.Severity != wantSev {
				t.Fatalf("%s EvaluateSSHWarnWeakCrypto(%s) = %+v, want severity %s quantum-vulnerable", pol.Profile, off, dOff, wantSev)
			}
		}

		// Unrecognized / non-allowlisted ML-DSA names must fail closed with error severity and non-empty Reason
		// both solo and mixed with an allowlisted ML-DSA algorithm.
		for _, badAlg := range []string{
			"ssh-mldsa44-bogus",
			"ssh-mldsa65-p256",
			"ssh-mldsa87-p384-cert",
			"ssh-mldsa44-ed25519@example.com",
			"ssh-mldsa87-p384,ssh-mldsa44-bogus",
		} {
			if d := pol.EvaluateSSHHostKey(badAlg); d.Reason == "" || d.Severity != model.SeverityError || d.Posture != model.PostureQuantumVulnerable {
				t.Fatalf("%s EvaluateSSHHostKey(%q) = %+v, want error quantum-vulnerable with non-empty reason", pol.Profile, badAlg, d)
			}
			if d := pol.EvaluateSSHPubkey(badAlg); d.Reason == "" || d.Severity != model.SeverityError || d.Posture != model.PostureQuantumVulnerable {
				t.Fatalf("%s EvaluateSSHPubkey(%q) = %+v, want error quantum-vulnerable with non-empty reason", pol.Profile, badAlg, d)
			}
		}

		// Non-allowlisted classical/other tokens must also fail closed with non-empty Reason (solo or mixed).
		for _, otherAlg := range []string{"ssh-ed448", "ssh-mldsa87-p384,ssh-ed448", ""} {
			if d := pol.EvaluateSSHHostKey(otherAlg); d.Reason == "" || d.Posture != model.PostureQuantumVulnerable {
				t.Fatalf("%s EvaluateSSHHostKey(%q) = %+v, want quantum-vulnerable with non-empty reason", pol.Profile, otherAlg, d)
			}
			if d := pol.EvaluateSSHPubkey(otherAlg); d.Reason == "" || d.Posture != model.PostureQuantumVulnerable {
				t.Fatalf("%s EvaluateSSHPubkey(%q) = %+v, want quantum-vulnerable with non-empty reason", pol.Profile, otherAlg, d)
			}
		}
	}

	// Mixed allowlisted ML-DSA levels must evaluate at the MINIMUM (weakest) permitted level.
	const mixedLevels = "ssh-mldsa87-p384,ssh-mldsa44-ed25519"
	if d := hybrid.EvaluateSSHHostKey(mixedLevels); d.Reason != "" || d.Posture != model.PosturePQCReady || d.NISTLevel != 2 {
		t.Fatalf("hybrid EvaluateSSHHostKey(%q) = %+v, want PQCReady level 2", mixedLevels, d)
	}
	for _, strict := range []policy.Policy{ql, cnsa} {
		if d := strict.EvaluateSSHHostKey(mixedLevels); d.Reason == "" || d.NISTLevel != 2 || strict.IsCompliantPosture(d.Posture) {
			t.Fatalf("%s EvaluateSSHHostKey(%q) = %+v, want non-compliant level 2 (< required %d)", strict.Profile, mixedLevels, d, strict.MinPQCSigLevel)
		}
		if d := strict.EvaluateSSHPubkey(mixedLevels); d.Reason == "" || d.NISTLevel != 2 || strict.IsCompliantPosture(d.Posture) {
			t.Fatalf("%s EvaluateSSHPubkey(%q) = %+v, want non-compliant level 2 (< required %d)", strict.Profile, mixedLevels, d, strict.MinPQCSigLevel)
		}
	}

	const wantCNSAMLDSAReason = "SSH-ML-DSA (NIST level 2 < cnsa-2.0 level 5)"
	if d := cnsa.EvaluateSSHHostKey("ssh-mldsa44-ed25519"); d.Reason != wantCNSAMLDSAReason {
		t.Fatalf("cnsa EvaluateSSHHostKey(ssh-mldsa44-ed25519) reason = %q, want %q", d.Reason, wantCNSAMLDSAReason)
	}
	if d := cnsa.EvaluateSSHPubkey("ssh-mldsa44-ed25519"); d.Reason != wantCNSAMLDSAReason {
		t.Fatalf("cnsa EvaluateSSHPubkey(ssh-mldsa44-ed25519) reason = %q, want %q", d.Reason, wantCNSAMLDSAReason)
	}
	for _, pol := range []policy.Policy{hybrid, ql, cnsa} {
		if pol.IsCompliantPosture(model.PostureNonCompliant) {
			t.Fatalf("%s IsCompliantPosture(PostureNonCompliant) = true, want false", pol.Profile)
		}
	}
}

func TestParsePackAndScopeKeys(t *testing.T) {
	t.Parallel()
	validCases := []struct {
		raw  string
		want model.PackID
	}{
		{"", model.PackPQC},
		{"   ", model.PackPQC},
		{"pqc", model.PackPQC},
		{"PQC", model.PackPQC},
		{"hardening", model.PackHardening},
		{" Hardening ", model.PackHardening},
		{"all", model.PackAll},
		{"ALL", model.PackAll},
	}
	for _, tc := range validCases {
		got, err := policy.ParsePack(tc.raw)
		if err != nil {
			t.Fatalf("ParsePack(%q) unexpected error: %v", tc.raw, err)
		}
		if got != tc.want {
			t.Fatalf("ParsePack(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	for _, bad := range []string{"invalid", "pqc+hardening", "none", "sec"} {
		if got, err := policy.ParsePack(bad); err == nil {
			t.Fatalf("ParsePack(%q) = %q, want error", bad, got)
		}
	}

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	if pol.Pack != model.PackPQC {
		t.Fatalf("Default().Pack = %q, want %q", pol.Pack, model.PackPQC)
	}
	if pol.EffectivePack() != model.PackPQC {
		t.Fatalf("EffectivePack() = %q, want %q", pol.EffectivePack(), model.PackPQC)
	}
	if got := pol.AuditScopeKey(); got != string(policy.ProfileNSAHybrid2026) {
		t.Fatalf("default PQC AuditScopeKey() = %q, want %q", got, policy.ProfileNSAHybrid2026)
	}

	pol.Pack = ""
	if pol.EffectivePack() != model.PackPQC {
		t.Fatalf("unset Pack EffectivePack() = %q, want %q", pol.EffectivePack(), model.PackPQC)
	}
	if got := pol.AuditScopeKey(); got != string(policy.ProfileNSAHybrid2026) {
		t.Fatalf("unset Pack AuditScopeKey() = %q, want %q", got, policy.ProfileNSAHybrid2026)
	}

	pol.Pack = model.PackHardening
	if pol.EffectivePack() != model.PackHardening {
		t.Fatalf("hardening EffectivePack() = %q, want %q", pol.EffectivePack(), model.PackHardening)
	}
	if got := pol.AuditScopeKey(); got != "nsa-hybrid-2026+hardening" {
		t.Fatalf("hardening AuditScopeKey() = %q, want %q", got, "nsa-hybrid-2026+hardening")
	}

	pol.Profile = policy.ProfileCNSA20
	pol.Pack = model.PackAll
	if got := pol.AuditScopeKey(); got != "cnsa-2.0+all-v4" {
		t.Fatalf("all AuditScopeKey() = %q, want %q", got, "cnsa-2.0+all-v4")
	}
}

func TestRuleCatalogPackAssignments(t *testing.T) {
	t.Parallel()
	catalog := policy.Rules()
	pqcCount := 0
	hardeningRules := map[model.RuleID]model.RuleMeta{}
	agentSecRules := map[model.RuleID]model.RuleMeta{}
	for _, r := range catalog {
		if !r.Pack.IsValid() {
			t.Errorf("rule %s has invalid Pack %q", r.ID, r.Pack)
		}
		switch r.Pack {
		case model.PackPQC:
			pqcCount++
		case model.PackHardening:
			hardeningRules[r.ID] = r
		case model.PackAgentSec:
			agentSecRules[r.ID] = r
		case model.PackSupplyChain:
			// Exact supply-chain assignments are checked separately.
		case model.PackAll:
			t.Errorf("rule %s must belong to a concrete pack, not %q", r.ID, r.Pack)
		default:
			t.Errorf("rule %s has unexpected Pack %q", r.ID, r.Pack)
		}
	}
	if pqcCount != 12 {
		t.Fatalf("expected 12 PQC rules, got %d", pqcCount)
	}
	if len(agentSecRules) != 11 {
		t.Fatalf("expected 11 agent-sec rules, got %d", len(agentSecRules))
	}
	wantHardening := []model.RuleID{
		policy.RuleHardeningWAF,
		policy.RuleHardeningAccess,
		policy.RuleHardeningAPISchema,
		policy.RuleHardeningExposureDrift,
		policy.RuleGateHardeningRegression,
	}
	if len(hardeningRules) != len(wantHardening) {
		t.Fatalf("expected %d hardening rules, got %d", len(wantHardening), len(hardeningRules))
	}
	for _, id := range wantHardening {
		meta, ok := hardeningRules[id]
		if !ok {
			t.Errorf("missing hardening rule %s from policy.Rules()", id)
			continue
		}
		if meta.DefaultSeverity != model.SeverityError {
			t.Errorf("hardening rule %s DefaultSeverity = %q, want %q", id, meta.DefaultSeverity, model.SeverityError)
		}
	}
}
