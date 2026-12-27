package lrat_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/lrat"
	"github.com/mattpjohnston/latis/internal/model"
)

func FuzzVerifyLRAT(f *testing.F) {
	f.Add([]byte(pigeonholeCNF), []byte(pigeonholeLRAT))
	f.Add([]byte(ratSymmetryCNF), []byte(ratSymmetryLRAT))
	f.Add([]byte("p cnf 0 1\n0\n"), []byte("2 0 1 0\n"))
	f.Add([]byte("p cnf 1 2\n1 0\n-1 0\n"), []byte("3 0 1 2 0\n"))
	f.Add([]byte("p cnf 2 2\n1 -1 2 0\n-2 0\n"), []byte("3 0 1 2 0\n"))
	f.Add([]byte("p cnf 1 2\n1 0\n-1 0\n"), []byte("3 0 0\n"))
	f.Add([]byte("p cnf 1 2\n1 0\n-1 0\n"), []byte("3 0 -1 0\n"))
	f.Add([]byte("p cnf 1 2\n1 0\n-1 0\n"), []byte("1 0 1 2 0\n"))
	f.Add([]byte("p cnf 1000000 1000000\n"), []byte("1 d 1 0\n"))
	f.Add([]byte("p cnf 1 1\n-9223372036854775808 0\n"), []byte("2 0 -9223372036854775808 0\n"))
	f.Add([]byte("\x00"), []byte("\xff"))

	f.Fuzz(func(t *testing.T, cnfBytes, proofBytes []byte) {
		res := lrat.VerifyBytes(cnfBytes, proofBytes, lrat.VerifyOptions{MaxSteps: 1000})

		if res.Schema != lrat.SchemaVersion {
			t.Fatalf("unexpected schema %q", res.Schema)
		}
		switch res.Outcome {
		case model.OutcomeProven, model.OutcomeFailed, model.OutcomeUnknown:
		default:
			t.Fatalf("disallowed outcome %q (must never be disproven/passed/error)", res.Outcome)
		}

		if res.Obligation.Outcome != res.Outcome {
			t.Fatalf("obligation outcome %q != result outcome %q", res.Obligation.Outcome, res.Outcome)
		}
		if res.Obligation.ReasonCode != res.ReasonCode {
			t.Fatalf("obligation reason %q != result reason %q", res.Obligation.ReasonCode, res.ReasonCode)
		}
		if res.Obligation.Evidence.Kind != model.EvidenceCheckedProofCertificate {
			t.Fatalf("obligation evidence kind %q != checked_proof_certificate", res.Obligation.Evidence.Kind)
		}
		if res.Obligation.ProvenanceClass != model.ProvenanceIndependentlyVerified {
			t.Fatalf("obligation provenance %q != independently_verified", res.Obligation.ProvenanceClass)
		}
		if res.Obligation.Method != model.MethodSATSMT {
			t.Fatalf("obligation method %q != sat_smt", res.Obligation.Method)
		}

		if res.Outcome == model.OutcomeProven {
			if res.DerivedEmptyClauseID <= 0 {
				t.Fatalf("proven result must have DerivedEmptyClauseID > 0, got %d", res.DerivedEmptyClauseID)
			}
			if res.ReasonCode != model.ReasonNone {
				t.Fatalf("proven result must have ReasonNone, got %q", res.ReasonCode)
			}
			if !res.Obligation.Coverage.CompleteForScope {
				t.Fatalf("proven result must have CompleteForScope=true")
			}
			if res.Obligation.ObligationDigest == "" || res.Obligation.Evidence.Digest == "" {
				t.Fatalf("proven result must populate obligation and evidence digests")
			}
		} else {
			if res.Obligation.Coverage.CompleteForScope {
				t.Fatalf("non-proven result %q must have CompleteForScope=false", res.Outcome)
			}
			if res.ReasonCode == model.ReasonNone {
				t.Fatalf("non-proven result %q must have a non-empty ReasonCode", res.Outcome)
			}
		}
	})
}
