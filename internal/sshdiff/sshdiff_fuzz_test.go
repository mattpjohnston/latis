package sshdiff_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/sshdiff"
)

func FuzzCompareSSHDEffective(f *testing.F) {
	seeds := []struct {
		base   string
		head   string
		strict bool
	}{
		{
			base:   "permitrootlogin no\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nlogingracetime 60\n",
			head:   "permitrootlogin no\nkexalgorithms mlkem768x25519-sha256\nlogingracetime 30\n",
			strict: false,
		},
		{
			base:   "permitrootlogin no\nallowtcpforwarding local\nlogingracetime 60\n",
			head:   "permitrootlogin yes\nallowtcpforwarding remote\nlogingracetime 0\n",
			strict: false,
		},
		{
			base:   "kexalgorithms curve25519-sha256\nhostkeyalgorithms ecdsa-sha2-nistp384\n",
			head:   "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\nhostkeyalgorithms ssh-mldsa44-ed25519\n",
			strict: true,
		},
		{
			base:   "warnweakcrypto yes\nstrictmodes yes\ngatewayports no\n",
			head:   "warnweakcrypto no-pq-kex\nstrictmodes no\ngatewayports clientspecified\n",
			strict: false,
		},
		{
			base:   "permitrootlogin unknown-value\n",
			head:   "maxauthtries -5\n",
			strict: false,
		},
	}
	for _, s := range seeds {
		f.Add(s.base, s.head, s.strict)
	}

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		f.Fatalf("load default policy: %v", err)
	}

	f.Fuzz(func(t *testing.T, baseRaw, headRaw string, strict bool) {
		baseModel, baseErr := sshdiff.ParseEffectiveOutput(baseRaw)
		headModel, headErr := sshdiff.ParseEffectiveOutput(headRaw)
		if baseErr != nil || headErr != nil {
			return
		}

		res := sshdiff.CompareEffectiveModels(baseModel, headModel, pol, sshdiff.CompareOptions{
			StrictAlgorithmSubset: strict,
		})
		if !res.Outcome.IsValid() {
			t.Fatalf("invalid outcome %q", res.Outcome)
		}
		if !res.ReasonCode.IsValid() {
			t.Fatalf("invalid reason code %q", res.ReasonCode)
		}

		if res.Outcome == model.OutcomeDisproven {
			if res.ReasonCode != model.ReasonCounterexampleFound {
				t.Fatalf("disproven outcome has reason %q, want %q", res.ReasonCode, model.ReasonCounterexampleFound)
			}
			if len(res.Regressions) == 0 {
				t.Fatal("disproven outcome returned zero regressions")
			}
			if res.Counterexample == nil {
				t.Fatal("disproven outcome returned nil counterexample")
			}
			if err := res.Counterexample.ValidateInvariants(); err != nil {
				t.Fatalf("invalid counterexample: %v", err)
			}
			if !res.Counterexample.ReproducibleInEvaluator {
				t.Fatal("counterexample must set ReproducibleInEvaluator=true")
			}
		} else if res.Counterexample != nil {
			t.Fatalf("non-disproven outcome %q returned non-nil counterexample %+v", res.Outcome, res.Counterexample)
		}
	})
}
