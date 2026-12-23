package policy_test

import (
	"math/rand"
	"strings"
	"testing"
	"testing/quick"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func implies(a, b bool) bool {
	return !a || b
}

func isCompliant(d policy.Decision) bool {
	return d.Reason == ""
}

func checkDecisionConsistent(pol policy.Policy, d policy.Decision) bool {
	return isCompliant(d) == pol.IsCompliantPosture(d.Posture)
}

func mustPolicy(t *testing.T, profile policy.ProfileName) policy.Policy {
	t.Helper()
	pol, err := policy.Default(string(profile))
	if err != nil {
		t.Fatalf("policy.Default(%q): %v", profile, err)
	}
	return pol
}

func TestPropertyPolicyStrictnessMonotonicity(t *testing.T) {
	t.Parallel()
	cnsa := mustPolicy(t, policy.ProfileCNSA20)
	ql27 := mustPolicy(t, policy.ProfileQuantumLeap2027)
	nsa26 := mustPolicy(t, policy.ProfileNSAHybrid2026)

	curves := []string{"P-256", "P-384", "P-521", "secp256k1", "unknown"}
	postures := []model.Posture{
		model.PosturePQCReady,
		model.PostureStopgap,
		model.PostureQuantumSafe,
		model.PostureQuantumVulnerable,
	}

	prop := func(rawBits uint16, rawSigLevel, rawKEMLevel, curveIdx, postureIdx uint8) bool {
		bits := int(rawBits) % 8193
		sigLevel := int(rawSigLevel) % 7
		kemLevel := int(rawKEMLevel) % 7
		curve := curves[int(curveIdx)%len(curves)]
		posture := postures[int(postureIdx)%len(postures)]

		dRSACNSA := cnsa.EvaluateRSA(bits)
		dRSAQL27 := ql27.EvaluateRSA(bits)
		dRSANSA26 := nsa26.EvaluateRSA(bits)
		if !checkDecisionConsistent(cnsa, dRSACNSA) || !checkDecisionConsistent(ql27, dRSAQL27) || !checkDecisionConsistent(nsa26, dRSANSA26) {
			return false
		}
		if !implies(isCompliant(dRSACNSA), isCompliant(dRSAQL27)) || !implies(isCompliant(dRSAQL27), isCompliant(dRSANSA26)) {
			return false
		}

		dSigCNSA := cnsa.EvaluatePQCSig("ML-DSA", sigLevel)
		dSigQL27 := ql27.EvaluatePQCSig("ML-DSA", sigLevel)
		dSigNSA26 := nsa26.EvaluatePQCSig("ML-DSA", sigLevel)
		if !checkDecisionConsistent(cnsa, dSigCNSA) || !checkDecisionConsistent(ql27, dSigQL27) || !checkDecisionConsistent(nsa26, dSigNSA26) {
			return false
		}
		if !implies(isCompliant(dSigCNSA), isCompliant(dSigQL27)) || !implies(isCompliant(dSigQL27), isCompliant(dSigNSA26)) {
			return false
		}

		dKEMCNSA := cnsa.EvaluatePQCKEM("ML-KEM", kemLevel)
		dKEMQL27 := ql27.EvaluatePQCKEM("ML-KEM", kemLevel)
		dKEMNSA26 := nsa26.EvaluatePQCKEM("ML-KEM", kemLevel)
		if !checkDecisionConsistent(cnsa, dKEMCNSA) || !checkDecisionConsistent(ql27, dKEMQL27) || !checkDecisionConsistent(nsa26, dKEMNSA26) {
			return false
		}
		if !implies(isCompliant(dKEMCNSA), isCompliant(dKEMQL27)) || !implies(isCompliant(dKEMQL27), isCompliant(dKEMNSA26)) {
			return false
		}

		dECCNSA := cnsa.EvaluateECDSACurve(curve)
		dECQL27 := ql27.EvaluateECDSACurve(curve)
		dECNSA26 := nsa26.EvaluateECDSACurve(curve)
		if !checkDecisionConsistent(cnsa, dECCNSA) || !checkDecisionConsistent(ql27, dECQL27) || !checkDecisionConsistent(nsa26, dECNSA26) {
			return false
		}
		if !implies(isCompliant(dECCNSA), isCompliant(dECQL27)) || !implies(isCompliant(dECQL27), isCompliant(dECNSA26)) {
			return false
		}

		pCNSA := cnsa.IsCompliantPosture(posture)
		pQL27 := ql27.IsCompliantPosture(posture)
		pNSA26 := nsa26.IsCompliantPosture(posture)
		return implies(pCNSA, pQL27) && implies(pQL27, pNSA26)
	}

	cfg := &quick.Config{
		MaxCount: 500,
		Rand:     rand.New(rand.NewSource(202601)),
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatalf("policy strictness monotonicity violated: %v", err)
	}
}

func TestPropertyRSABitSizeMonotonicity(t *testing.T) {
	t.Parallel()
	profiles := []policy.ProfileName{
		policy.ProfileNSAHybrid2026,
		policy.ProfileQuantumLeap2027,
		policy.ProfileCNSA20,
	}

	for idx, profile := range profiles {
		pol := mustPolicy(t, profile)
		t.Run(string(profile), func(t *testing.T) {
			prop := func(raw1, raw2 uint16) bool {
				b1 := int(raw1) % 16385
				b2 := int(raw2) % 16385
				if b1 > b2 {
					b1, b2 = b2, b1
				}
				return implies(isCompliant(pol.EvaluateRSA(b1)), isCompliant(pol.EvaluateRSA(b2)))
			}
			cfg := &quick.Config{
				MaxCount: 500,
				Rand:     rand.New(rand.NewSource(int64(202610 + idx))),
			}
			if err := quick.Check(prop, cfg); err != nil {
				t.Fatalf("RSA bit-size monotonicity violated for %s: %v", profile, err)
			}
		})
	}
}

func TestPropertyPQCLevelMonotonicity(t *testing.T) {
	t.Parallel()
	profiles := []policy.ProfileName{
		policy.ProfileNSAHybrid2026,
		policy.ProfileQuantumLeap2027,
		policy.ProfileCNSA20,
	}

	for idx, profile := range profiles {
		pol := mustPolicy(t, profile)
		t.Run(string(profile), func(t *testing.T) {
			prop := func(raw1, raw2 uint8) bool {
				l1 := int(raw1) % 7
				l2 := int(raw2) % 7
				if l1 > l2 {
					l1, l2 = l2, l1
				}
				sigOK := implies(
					isCompliant(pol.EvaluatePQCSig("ML-DSA", l1)),
					isCompliant(pol.EvaluatePQCSig("ML-DSA", l2)),
				)
				kemOK := implies(
					isCompliant(pol.EvaluatePQCKEM("ML-KEM", l1)),
					isCompliant(pol.EvaluatePQCKEM("ML-KEM", l2)),
				)
				return sigOK && kemOK
			}
			cfg := &quick.Config{
				MaxCount: 500,
				Rand:     rand.New(rand.NewSource(int64(202620 + idx))),
			}
			if err := quick.Check(prop, cfg); err != nil {
				t.Fatalf("PQC level monotonicity violated for %s: %v", profile, err)
			}
		})
	}
}

func TestPropertyFingerprintInvariants(t *testing.T) {
	t.Parallel()
	prop := func(ruleID, relPath, key string) bool {
		fp1 := policy.Fingerprint(model.RuleID(ruleID), relPath, key)
		fp2 := policy.Fingerprint(model.RuleID(ruleID), relPath, key)
		if fp1 != fp2 {
			return false
		}
		s := string(fp1)
		if !strings.HasPrefix(s, "latis-") || len(s) != 22 {
			return false
		}
		for _, ch := range s[6:] {
			isDigit := ch >= '0' && ch <= '9'
			isLowerHex := ch >= 'a' && ch <= 'f'
			if !isDigit && !isLowerHex {
				return false
			}
		}
		padded := policy.Fingerprint(model.RuleID(ruleID), relPath, " \t\n"+key+"\r\n ")
		return padded == fp1
	}

	cfg := &quick.Config{
		MaxCount: 500,
		Rand:     rand.New(rand.NewSource(202630)),
	}
	if err := quick.Check(prop, cfg); err != nil {
		t.Fatalf("Fingerprint invariants violated: %v", err)
	}
}
