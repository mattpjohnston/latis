package smtcert_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/smtcert"
)

func FuzzInspectSMTCert(f *testing.F) {
	f.Add([]byte(validProblem), []byte(validAletheProof), []byte(validProblem))
	f.Add([]byte(validProblem), []byte(validCPCProof), []byte(validProblem))
	f.Add([]byte("(assert (> x 0))\n(check-sat)\n"), []byte("(step t1 (cl) :rule hole)\n"), []byte("(assert (>= x 0))\n(check-sat)\n"))
	f.Add([]byte("(assert (= s \"a\"\"b\"))\n(check-sat)\n"), []byte("(step t1 (cl) :rule |trust|)\n"), []byte{})
	f.Add([]byte("(declare-const |a (b)| Bool)\n(assert |a (b)|)\n(check-sat)\n"), []byte("(anchor :step t1)\n(step t1 (cl) :rule resolution)\n"), []byte{})
	f.Add([]byte("\x00"), []byte("\xff"), []byte("((("))

	f.Fuzz(func(t *testing.T, problemBytes, proofBytes, baseBytes []byte) {
		res := smtcert.VerifyBytes(problemBytes, proofBytes, smtcert.VerifyOptions{
			BaseProblem: baseBytes,
			NoExec:      true,
		})

		if res.Schema != smtcert.SchemaVersion {
			t.Fatalf("unexpected schema %q", res.Schema)
		}
		if res.Outcome == model.OutcomeProven {
			t.Fatalf("NoExec fuzz run must never return proven: %+v", res)
		}
		switch res.Outcome {
		case model.OutcomeFailed, model.OutcomeDisproven, model.OutcomeUnknown, model.OutcomeError:
		default:
			t.Fatalf("unexpected outcome %q", res.Outcome)
		}
		if res.Obligation.Outcome != res.Outcome {
			t.Fatalf("obligation outcome %q != result outcome %q", res.Obligation.Outcome, res.Outcome)
		}
		if res.Obligation.ReasonCode != res.ReasonCode {
			t.Fatalf("obligation reason %q != result reason %q", res.Obligation.ReasonCode, res.ReasonCode)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("non-proven fuzz result must have CompleteForScope=false")
		}
		if res.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
			t.Fatalf("non-proven fuzz result must use replayable_obligation, got %q", res.Obligation.Evidence.Kind)
		}
		if res.Outcome == model.OutcomeDisproven {
			if res.ReasonCode != model.ReasonSpecWeakened {
				t.Fatalf("disproven fuzz result must have reason spec_weakened, got %q", res.ReasonCode)
			}
			if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
				t.Fatalf("disproven fuzz result must populate reproducible counterexample")
			}
		}
	})
}
