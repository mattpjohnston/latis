package lrat_test

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/lrat"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const pigeonholeCNF = `c Pigeonhole principle: 3 pigeons into 2 holes (UNSAT)
p cnf 6 9
1 2 0
3 4 0
5 6 0
-1 -3 0
-1 -5 0
-3 -5 0
-2 -4 0
-2 -6 0
-4 -6 0
`

const pigeonholeLRAT = `c Derive hole-2 pairwise clauses from hole-1 conflicts
10 2 4 0 1 2 4 0
11 2 6 0 1 3 5 0
12 4 6 0 2 3 6 0
12 d 1 2 3 4 5 6 0
13 6 0 11 12 7 0
14 0 13 8 9 10 0
`

const ratSymmetryCNF = `p cnf 3 8
1 2 3 0
-1 2 3 0
1 -2 3 0
-1 -2 3 0
-3 1 2 0
-3 -1 2 0
-3 1 -2 0
-3 -1 -2 0
`

const ratSymmetryLRAT = `9 3 0 -5 1 -6 2 -7 3 -8 4 0
10 2 0 9 5 6 0
11 0 9 10 7 8 0
`

func assertReceiptCompatibleObligation(t *testing.T, ob receipt.ObligationEntry) {
	t.Helper()
	r := &receipt.Receipt{
		Schema:              receipt.SchemaVersion,
		ProvenanceClass:     model.ProvenanceIndependentlyVerified,
		EvaluationTimestamp: "2026-04-01T12:00:00Z",
		Policy:              "nist-2030",
		PolicyDigest:        receipt.SHA256Digest([]byte("policy")),
		Pack:                model.PackPQC,
		BaseSHA:             strings.Repeat("a", 40),
		HeadCommitSHA:       strings.Repeat("b", 40),
		HeadTreeSHA:         strings.Repeat("c", 40),
		ExecutionContext: receipt.ExecutionContext{
			Mode:             "passive",
			SemanticsVersion: receipt.SemanticsVersion,
		},
		Checks: []receipt.CheckEntry{
			{
				Name:           "lrat-check",
				Passed:         true,
				Outcome:        model.OutcomeProven,
				EvidenceMethod: model.MethodSATSMT,
			},
		},
		Obligations: []receipt.ObligationEntry{ob},
		Verdict:     model.VerifyVerdictPassed,
	}
	if err := receipt.NormalizeAndSeal(r); err != nil {
		t.Fatalf("NormalizeAndSeal rejected LRAT obligation: %v", err)
	}
	status, reasons := receipt.VerifyIntegrity(r)
	if status != receipt.IntegrityValid {
		t.Fatalf("VerifyIntegrity failed for sealed receipt containing LRAT obligation: %s (%v)", status, reasons)
	}
}

func TestVerifyPigeonholeRefutation(t *testing.T) {
	t.Parallel()

	opts := lrat.VerifyOptions{
		ObligationID: "sat.php.unsat",
		LatisVersion: "0.3.0-test",
	}
	res := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), opts)

	if res.Schema != lrat.SchemaVersion {
		t.Fatalf("Schema = %q, want %q", res.Schema, lrat.SchemaVersion)
	}
	if res.Outcome != model.OutcomeProven {
		t.Fatalf("Outcome = %q, want %q (summary: %s)", res.Outcome, model.OutcomeProven, res.Summary)
	}
	if res.ReasonCode != model.ReasonNone {
		t.Fatalf("ReasonCode = %q, want empty", res.ReasonCode)
	}
	if res.Variables != 6 || res.InputClauses != 9 {
		t.Fatalf("Formula = (%d vars, %d clauses), want (6, 9)", res.Variables, res.InputClauses)
	}
	if res.StepsChecked != 6 || res.AddedClauses != 5 || res.DeletedClauses != 6 {
		t.Fatalf("Stats = (steps=%d, added=%d, deleted=%d), want (6, 5, 6)",
			res.StepsChecked, res.AddedClauses, res.DeletedClauses)
	}
	if res.DerivedEmptyClauseID != 14 {
		t.Fatalf("DerivedEmptyClauseID = %d, want 14", res.DerivedEmptyClauseID)
	}
	if res.CNFSHA256 != receipt.SHA256Digest([]byte(pigeonholeCNF)) {
		t.Fatalf("CNFSHA256 mismatch: got %q", res.CNFSHA256)
	}
	if res.ProofSHA256 != receipt.SHA256Digest([]byte(pigeonholeLRAT)) {
		t.Fatalf("ProofSHA256 mismatch: got %q", res.ProofSHA256)
	}

	ob := res.Obligation
	if ob.ID != "sat.php.unsat" {
		t.Fatalf("Obligation.ID = %q, want sat.php.unsat", ob.ID)
	}
	if ob.ProvenanceClass != model.ProvenanceIndependentlyVerified {
		t.Fatalf("Obligation.ProvenanceClass = %q", ob.ProvenanceClass)
	}
	if ob.Method != model.MethodSATSMT {
		t.Fatalf("Obligation.Method = %q", ob.Method)
	}
	if ob.Outcome != model.OutcomeProven {
		t.Fatalf("Obligation.Outcome = %q", ob.Outcome)
	}
	if ob.Scope != lrat.ScopeID {
		t.Fatalf("Obligation.Scope = %q, want %q", ob.Scope, lrat.ScopeID)
	}
	if ob.SemanticsDigest != receipt.SHA256Digest([]byte(lrat.ScopeID)) {
		t.Fatalf("Obligation.SemanticsDigest = %q", ob.SemanticsDigest)
	}
	if ob.Engine.Name != lrat.EngineName || ob.Engine.Version != "0.3.0-test" {
		t.Fatalf("Obligation.Engine = %+v", ob.Engine)
	}
	if !ob.Coverage.CompleteForScope {
		t.Fatalf("Obligation.Coverage.CompleteForScope = false, want true")
	}
	if ob.Evidence.Kind != model.EvidenceCheckedProofCertificate {
		t.Fatalf("Obligation.Evidence.Kind = %q", ob.Evidence.Kind)
	}
	if !strings.HasPrefix(ob.ObligationDigest, "sha256:") || !strings.HasPrefix(ob.Evidence.Digest, "sha256:") {
		t.Fatalf("expected sha256 digests on obligation: %+v", ob)
	}

	assertReceiptCompatibleObligation(t, ob)
}

func TestVerifyRUPWithDeletionsAndComments(t *testing.T) {
	t.Parallel()

	// Exercises CRLF endings, multi-line CNF clauses, multiple clauses per line,
	// duplicate literals in input and candidate clauses, comments, and deletions.
	cnf := "c leading comment\r\np cnf 2 4\r\n1 1\r\n2 0 -1 2 0\r\n1 -2 0\r\n-1 -2 0\r\n"
	proof := "c step 1 derives unit 2 with duplicate literal\r\n5 2 2 0 1 2 0\r\n5 d 1 2 0\r\n6 0 5 3 4 0\r\n"

	res := lrat.VerifyBytes([]byte(cnf), []byte(proof), lrat.VerifyOptions{})
	if res.Outcome != model.OutcomeProven {
		t.Fatalf("Outcome = %q, want proven (summary: %s)", res.Outcome, res.Summary)
	}
	if res.Obligation.ID != lrat.DefaultObligationID {
		t.Fatalf("default Obligation.ID = %q, want %q", res.Obligation.ID, lrat.DefaultObligationID)
	}
	if res.StepsChecked != 3 || res.AddedClauses != 2 || res.DeletedClauses != 2 || res.DerivedEmptyClauseID != 6 {
		t.Fatalf("unexpected stats: %+v", res)
	}
}

func TestVerifyRATFollowedByRUP(t *testing.T) {
	t.Parallel()

	res := lrat.VerifyBytes([]byte(ratSymmetryCNF), []byte(ratSymmetryLRAT), lrat.VerifyOptions{})
	if res.Outcome != model.OutcomeProven {
		t.Fatalf("Outcome = %q, want proven (summary: %s)", res.Outcome, res.Summary)
	}
	if res.StepsChecked != 3 || res.AddedClauses != 3 || res.DerivedEmptyClauseID != 11 {
		t.Fatalf("unexpected stats: %+v", res)
	}
	assertReceiptCompatibleObligation(t, res.Obligation)
}

func TestVerifyBlockedAndPureLiteralRAT(t *testing.T) {
	t.Parallel()

	t.Run("pure literal addition and tautological RAT branch", func(t *testing.T) {
		t.Parallel()
		// Variable 3 is unused in input CNF (pure literal), then blocked clause with tautological resolvent.
		cnf := `p cnf 3 4
1 2 0
-1 2 0
1 -2 0
-1 -2 0
`
		proof := `c pure literal -3 (no active clause contains 3)
5 -3 1 0 0
c blocked clause [3, -1] resolved against 5 ([-3, 1]) is tautological on 1/-1
6 3 -1 0 -5 0
c RUP refutation of original clauses
7 2 0 1 2 0
8 0 7 3 4 0
`
		res := lrat.VerifyBytes([]byte(cnf), []byte(proof), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("Outcome = %q, want proven (summary: %s)", res.Outcome, res.Summary)
		}
		if res.DerivedEmptyClauseID != 8 {
			t.Fatalf("DerivedEmptyClauseID = %d, want 8", res.DerivedEmptyClauseID)
		}
	})

	t.Run("RAT step with positive prefix hints and tautological skipped clause", func(t *testing.T) {
		t.Parallel()
		// Clause 5 has -3 and -1; candidate [3, 1] has tautological resolvent with 5,
		// so clause 5 may be omitted while clause 6 ([-3, 2]) is verified using prefix hint 1 ([1, -2]? -> uses 1: [1, 2]).
		cnf := `p cnf 3 6
1 2 0
-1 2 0
1 -2 0
-1 -2 0
-3 -1 0
-3 2 0
`
		// Candidate [3, 1]: ¬C = {-3, -1}. Prefix hint 1 ([1, 2]) propagates 2=true!
		// Clause 5 ([-3, -1]): tautological with [3, 1].
		// Clause 6 ([-3, 2]): literal 2 is already true on base trail after prefix hint 1!
		// Supplying -6 with 0 branch hints verifies base-trail conflict cleanly.
		proof := `7 3 1 0 1 -6 0
8 2 0 1 2 0
9 0 8 3 4 0
`
		res := lrat.VerifyBytes([]byte(cnf), []byte(proof), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("Outcome = %q, want proven (summary: %s)", res.Outcome, res.Summary)
		}
		if res.DerivedEmptyClauseID != 9 {
			t.Fatalf("DerivedEmptyClauseID = %d, want 9", res.DerivedEmptyClauseID)
		}
	})
}

func TestVerifyTautologicalInputClausePreservesIDs(t *testing.T) {
	t.Parallel()

	// Clause 2 is tautological (1 -1 2 0). Clauses 3..5 must keep IDs 3, 4, 5.
	cnf := `p cnf 2 5
1 2 0
1 -1 2 0
-1 2 0
1 -2 0
-1 -2 0
`
	t.Run("valid refutation preserves IDs and allows deleting tautology", func(t *testing.T) {
		t.Parallel()
		proof := `6 2 0 1 3 0
6 d 2 0
7 0 6 4 5 0
`
		res := lrat.VerifyBytes([]byte(cnf), []byte(proof), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("Outcome = %q, want proven (summary: %s)", res.Outcome, res.Summary)
		}
		if res.DerivedEmptyClauseID != 7 || res.DeletedClauses != 1 {
			t.Fatalf("unexpected stats: %+v", res)
		}
	})

	t.Run("referencing tautological input clause as RUP hint fails", func(t *testing.T) {
		t.Parallel()
		proof := `6 2 0 2 3 0
7 0 6 4 5 0
`
		res := lrat.VerifyBytes([]byte(cnf), []byte(proof), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
	})
}

func TestVerifyEmptyInputClauseHandling(t *testing.T) {
	t.Parallel()

	cnf := "p cnf 0 1\n0\n"

	t.Run("RUP referencing empty input clause succeeds", func(t *testing.T) {
		t.Parallel()
		res := lrat.VerifyBytes([]byte(cnf), []byte("2 0 1 0\n"), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeProven || res.DerivedEmptyClauseID != 2 {
			t.Fatalf("got (%q, emptyID=%d, summary=%s), want proven with emptyID=2",
				res.Outcome, res.DerivedEmptyClauseID, res.Summary)
		}
	})

	t.Run("zero-step proof on CNF containing empty clause succeeds with input clause ID", func(t *testing.T) {
		t.Parallel()
		res := lrat.VerifyBytes([]byte(cnf), []byte("c input CNF already contains empty clause\n"), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeProven || res.DerivedEmptyClauseID != 1 {
			t.Fatalf("got (%q, emptyID=%d, summary=%s), want proven with emptyID=1",
				res.Outcome, res.DerivedEmptyClauseID, res.Summary)
		}
	})

	t.Run("forged empty clause without hint still fails even with empty input clause", func(t *testing.T) {
		t.Parallel()
		res := lrat.VerifyBytes([]byte(cnf), []byte("2 0 0\n"), lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode)
		}
	})
}

func TestVerifyRejectsForgedAndInvalidProofs(t *testing.T) {
	t.Parallel()

	simpleCNF := `p cnf 2 4
1 2 0
-1 2 0
1 -2 0
-1 -2 0
`

	cases := []struct {
		name  string
		cnf   string
		proof string
	}{
		{
			name:  "forged empty clause without hints",
			cnf:   simpleCNF,
			proof: "5 0 0\n",
		},
		{
			name:  "forged empty clause with nonexistent hint",
			cnf:   simpleCNF,
			proof: "5 0 99 0\n",
		},
		{
			name:  "deleted hint referenced",
			cnf:   simpleCNF,
			proof: "4 d 1 0\n5 2 0 1 2 0\n6 0 5 3 4 0\n",
		},
		{
			name: "satisfied RUP hint rejected",
			cnf:  simpleCNF,
			// Under ¬[2] = {-2}, clause 3 ([1, -2]) is already satisfied by -2.
			proof: "5 2 0 3 1 2 0\n6 0 5 3 4 0\n",
		},
		{
			name: "non-unit RUP hint rejected",
			cnf:  simpleCNF,
			// Under ¬[] = {}, clause 1 ([1, 2]) has 2 unassigned literals.
			proof: "5 0 1 2 3 4 0\n",
		},
		{
			name:  "trailing unused hint after conflict rejected",
			cnf:   simpleCNF,
			proof: "5 2 0 1 2 3 0\n6 0 5 3 4 0\n",
		},
		{
			name:  "incomplete RUP hints without conflict rejected",
			cnf:   simpleCNF,
			proof: "5 2 0 1 0\n6 0 5 3 4 0\n",
		},
		{
			name:  "clause ID overwrite input clause rejected",
			cnf:   simpleCNF,
			proof: "4 2 0 1 2 0\n5 0 4 3 4 0\n",
		},
		{
			name:  "clause ID non-monotonic reuse rejected",
			cnf:   simpleCNF,
			proof: "6 2 0 1 2 0\n5 0 6 3 4 0\n",
		},
		{
			name:  "clause ID exceeding max clause ID rejected",
			cnf:   simpleCNF,
			proof: fmt.Sprintf("%d 2 0 1 2 0\n", lrat.MaxClauseID+1),
		},
		{
			name:  "RAT empty clause attack rejected",
			cnf:   simpleCNF,
			proof: "5 0 -1 2 0\n",
		},
		{
			name:  "RAT omits required clause containing negated pivot",
			cnf:   ratSymmetryCNF,
			proof: "9 3 0 -5 1 -6 2 -7 3 0\n10 2 0 9 5 6 0\n11 0 9 10 7 8 0\n",
		},
		{
			name:  "RAT duplicate negative hint rejected",
			cnf:   ratSymmetryCNF,
			proof: "9 3 0 -5 1 -5 1 -6 2 -7 3 -8 4 0\n10 2 0 9 5 6 0\n11 0 9 10 7 8 0\n",
		},
		{
			name:  "RAT negative hint missing negated pivot rejected",
			cnf:   ratSymmetryCNF,
			proof: "9 3 0 -1 5 -5 1 -6 2 -7 3 -8 4 0\n10 2 0 9 5 6 0\n11 0 9 10 7 8 0\n",
		},
		{
			name:  "RAT branch fails to derive conflict",
			cnf:   ratSymmetryCNF,
			proof: "9 3 0 -5 2 -6 2 -7 3 -8 4 0\n10 2 0 9 5 6 0\n11 0 9 10 7 8 0\n",
		},
		{
			name:  "tautological candidate clause rejected",
			cnf:   simpleCNF,
			proof: "5 1 -1 0 1 2 0\n6 2 0 1 2 0\n7 0 6 3 4 0\n",
		},
		{
			name:  "truncated proof without empty clause rejected",
			cnf:   simpleCNF,
			proof: "5 2 0 1 2 0\n",
		},
		{
			name:  "duplicate deletion of same clause rejected",
			cnf:   simpleCNF,
			proof: "4 d 1 1 0\n",
		},
		{
			name:  "deletion of missing clause rejected",
			cnf:   simpleCNF,
			proof: "4 d 99 0\n",
		},
		{
			name:  "deletion of negative clause ID rejected",
			cnf:   simpleCNF,
			proof: "4 d -1 0\n",
		},
		{
			name:  "zero-hint non-blocked clause rejected",
			cnf:   simpleCNF,
			proof: "5 1 0 0\n",
		},
		{
			name:  "forged step after derived empty clause still rejected",
			cnf:   simpleCNF,
			proof: "5 2 0 1 2 0\n6 0 5 3 4 0\n7 1 0 99 0\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := lrat.VerifyBytes([]byte(tc.cnf), []byte(tc.proof), lrat.VerifyOptions{})
			if res.Outcome == model.OutcomeDisproven {
				t.Fatalf("verifier must never return OutcomeDisproven")
			}
			if res.Outcome != model.OutcomeFailed {
				t.Fatalf("Outcome = %q, want %q (summary: %s)", res.Outcome, model.OutcomeFailed, res.Summary)
			}
			if res.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("ReasonCode = %q, want %q", res.ReasonCode, model.ReasonCertificateInvalid)
			}
			if res.Obligation.Coverage.CompleteForScope {
				t.Fatalf("failed result must set CompleteForScope=false")
			}
			if res.Obligation.Evidence.Kind != model.EvidenceCheckedProofCertificate {
				t.Fatalf("Evidence.Kind = %q", res.Obligation.Evidence.Kind)
			}
			assertReceiptCompatibleObligation(t, res.Obligation)
		})
	}
}

func TestVerifyRejectsMalformedInputs(t *testing.T) {
	t.Parallel()

	validCNF := "p cnf 1 2\n1 0\n-1 0\n"
	validProof := "3 0 1 2 0\n"
	minIntStr := strconv.Itoa(math.MinInt)

	cases := []struct {
		name  string
		cnf   []byte
		proof []byte
	}{
		{
			name:  "missing CNF header",
			cnf:   []byte("1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "duplicate CNF header",
			cnf:   []byte("p cnf 1 2\np cnf 1 2\n1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "extra token on CNF header",
			cnf:   []byte("p cnf 1 2 extra\n1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF clause count too few",
			cnf:   []byte("p cnf 1 3\n1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF clause count too many",
			cnf:   []byte("p cnf 1 1\n1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF unterminated trailing clause",
			cnf:   []byte("p cnf 1 2\n1 0\n-1\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF literal exceeds numVars",
			cnf:   []byte("p cnf 1 2\n2 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF MinInt overflow",
			cnf:   []byte("p cnf 1 1\n" + minIntStr + " 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF huge int overflow",
			cnf:   []byte("p cnf 1 1\n999999999999999999999999999 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF negative zero rejected",
			cnf:   []byte("p cnf 1 1\n1 -0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF NUL byte rejected",
			cnf:   []byte("p cnf 1 2\n1 0\x00\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF non-ASCII byte rejected",
			cnf:   []byte("c café\np cnf 1 2\n1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "CNF control byte rejected",
			cnf:   []byte("c \x1b[31mred\x1b[0m\np cnf 1 2\n1 0\n-1 0\n"),
			proof: []byte(validProof),
		},
		{
			name:  "LRAT NUL byte rejected",
			cnf:   []byte(validCNF),
			proof: []byte("3 0 1 2 0\x00\n"),
		},
		{
			name:  "LRAT non-ASCII byte rejected",
			cnf:   []byte(validCNF),
			proof: []byte("c \xc3\xa9\n3 0 1 2 0\n"),
		},
		{
			name:  "LRAT DEL control byte rejected",
			cnf:   []byte(validCNF),
			proof: []byte("3 0 1 2 0\x7f\n"),
		},
		{
			name:  "LRAT MinInt literal overflow",
			cnf:   []byte(validCNF),
			proof: []byte("3 " + minIntStr + " 0 1 2 0\n"),
		},
		{
			name:  "LRAT MinInt hint overflow",
			cnf:   []byte(validCNF),
			proof: []byte("3 0 " + minIntStr + " 0\n"),
		},
		{
			name:  "LRAT deletion step ID overflow",
			cnf:   []byte(validCNF),
			proof: []byte("999999999999999999999999 d 1 0\n"),
		},
		{
			name:  "LRAT literal exceeds numVars",
			cnf:   []byte(validCNF),
			proof: []byte("3 2 0 1 2 0\n"),
		},
		{
			name:  "LRAT missing second terminator zero",
			cnf:   []byte(validCNF),
			proof: []byte("3 0 1 2\n"),
		},
		{
			name:  "LRAT trailing token after addition terminator",
			cnf:   []byte(validCNF),
			proof: []byte("3 0 1 2 0 99\n"),
		},
		{
			name:  "LRAT trailing token after deletion terminator",
			cnf:   []byte(validCNF),
			proof: []byte("2 d 1 0 99\n"),
		},
		{
			name:  "LRAT missing deletion terminator",
			cnf:   []byte(validCNF),
			proof: []byte("2 d 1\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := lrat.VerifyBytes(tc.cnf, tc.proof, lrat.VerifyOptions{})
			if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("got (%q, %q, summary=%s), want (failed, certificate_invalid)",
					res.Outcome, res.ReasonCode, res.Summary)
			}
			assertReceiptCompatibleObligation(t, res.Obligation)
		})
	}
}

func TestVerifyBudgetExceededReturnsUnknown(t *testing.T) {
	t.Parallel()

	t.Run("opts MaxSteps exceeded", func(t *testing.T) {
		t.Parallel()
		res := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), lrat.VerifyOptions{
			MaxSteps: 2,
		})
		if res.Outcome != model.OutcomeUnknown {
			t.Fatalf("Outcome = %q, want %q (summary: %s)", res.Outcome, model.OutcomeUnknown, res.Summary)
		}
		if res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("ReasonCode = %q, want %q", res.ReasonCode, model.ReasonSolverBudgetExhausted)
		}
		if res.StepsChecked != 2 {
			t.Fatalf("StepsChecked = %d, want 2", res.StepsChecked)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("unknown budget result must set CompleteForScope=false")
		}
		assertReceiptCompatibleObligation(t, res.Obligation)
	})

	t.Run("declared variables exceed MaxVariables", func(t *testing.T) {
		t.Parallel()
		cnf := fmt.Sprintf("p cnf %d 0\n", lrat.MaxVariables+1)
		res := lrat.VerifyBytes([]byte(cnf), nil, lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("got (%q, %q), want (unknown, solver_budget_exhausted)", res.Outcome, res.ReasonCode)
		}
		assertReceiptCompatibleObligation(t, res.Obligation)
	})

	t.Run("declared clauses exceed MaxClauses", func(t *testing.T) {
		t.Parallel()
		cnf := fmt.Sprintf("p cnf 1 %d\n", lrat.MaxClauses+1)
		res := lrat.VerifyBytes([]byte(cnf), nil, lrat.VerifyOptions{})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("got (%q, %q), want (unknown, solver_budget_exhausted)", res.Outcome, res.ReasonCode)
		}
	})

	t.Run("pre-cancelled context returns unknown solver_budget_exhausted", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), lrat.VerifyOptions{
			Context:      ctx,
			ObligationID: "sat.php.cancelled",
			LatisVersion: "0.3.0-test",
		})
		if res.Outcome != model.OutcomeUnknown {
			t.Fatalf("Outcome = %q, want %q (summary: %s)", res.Outcome, model.OutcomeUnknown, res.Summary)
		}
		if res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("ReasonCode = %q, want %q", res.ReasonCode, model.ReasonSolverBudgetExhausted)
		}
		if !strings.Contains(res.Summary, context.Canceled.Error()) {
			t.Fatalf("Summary = %q, expected context canceled detail", res.Summary)
		}
		if res.StepsChecked != 0 {
			t.Fatalf("StepsChecked = %d, want 0", res.StepsChecked)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("cancelled result must set CompleteForScope=false")
		}
		assertReceiptCompatibleObligation(t, res.Obligation)
	})

	t.Run("expired deadline context returns unknown solver_budget_exhausted", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		res := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), lrat.VerifyOptions{
			Context: ctx,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("got (%q, %q, summary=%q), want (unknown, solver_budget_exhausted)",
				res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("timed-out result must set CompleteForScope=false")
		}
		assertReceiptCompatibleObligation(t, res.Obligation)
	})

	t.Run("mid-proof context cancellation stops verification loop", func(t *testing.T) {
		t.Parallel()
		// Trigger cancellation on the 9th Err() check, after VerifyBytes entry,
		// parseCNF, verifyProof init, comment line, and step 1 have succeeded.
		ctx := &countdownCancelContext{
			Context:   context.Background(),
			remaining: 8,
			err:       context.DeadlineExceeded,
		}
		res := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), lrat.VerifyOptions{
			Context: ctx,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("got (%q, %q, summary=%q), want (unknown, solver_budget_exhausted)",
				res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.StepsChecked == 0 || res.StepsChecked >= 6 {
			t.Fatalf("expected partial mid-proof stop (0 < StepsChecked < 6), got StepsChecked=%d", res.StepsChecked)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("mid-proof cancelled result must set CompleteForScope=false")
		}
		assertReceiptCompatibleObligation(t, res.Obligation)
	})

	t.Run("VerifyFiles respects pre-cancelled context", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		cnfPath := filepath.Join(dir, "php.cnf")
		proofPath := filepath.Join(dir, "php.lrat")
		if err := os.WriteFile(cnfPath, []byte(pigeonholeCNF), 0o600); err != nil {
			t.Fatalf("write CNF: %v", err)
		}
		if err := os.WriteFile(proofPath, []byte(pigeonholeLRAT), 0o600); err != nil {
			t.Fatalf("write proof: %v", err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		res, err := lrat.VerifyFiles(cnfPath, proofPath, lrat.VerifyOptions{
			Context:      ctx,
			LatisVersion: "0.3.0-test",
		})
		if err != nil {
			t.Fatalf("VerifyFiles with cancelled context returned error: %v", err)
		}
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("got (%q, %q, summary=%q), want (unknown, solver_budget_exhausted)",
				res.Outcome, res.ReasonCode, res.Summary)
		}
		if res.Obligation.Coverage.CompleteForScope {
			t.Fatalf("cancelled VerifyFiles result must set CompleteForScope=false")
		}
		assertReceiptCompatibleObligation(t, res.Obligation)
	})
}

func TestVerifyFilesBoundedReadAndErrors(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	cnfPath := filepath.Join(dir, "php.cnf")
	proofPath := filepath.Join(dir, "php.lrat")
	if err := os.WriteFile(cnfPath, []byte(pigeonholeCNF), 0o600); err != nil {
		t.Fatalf("write CNF: %v", err)
	}
	if err := os.WriteFile(proofPath, []byte(pigeonholeLRAT), 0o600); err != nil {
		t.Fatalf("write proof: %v", err)
	}

	res, err := lrat.VerifyFiles(cnfPath, proofPath, lrat.VerifyOptions{LatisVersion: "dev"})
	if err != nil {
		t.Fatalf("VerifyFiles valid inputs: %v", err)
	}
	if res.Outcome != model.OutcomeProven || res.DerivedEmptyClauseID != 14 {
		t.Fatalf("unexpected VerifyFiles result: %+v", res)
	}

	if _, missingCNFErr := lrat.VerifyFiles(filepath.Join(dir, "missing.cnf"), proofPath, lrat.VerifyOptions{}); missingCNFErr == nil {
		t.Fatalf("expected error for missing CNF file")
	}
	if _, missingProofErr := lrat.VerifyFiles(cnfPath, filepath.Join(dir, "missing.lrat"), lrat.VerifyOptions{}); missingProofErr == nil {
		t.Fatalf("expected error for missing proof file")
	}
	if _, dirErr := lrat.VerifyFiles(dir, proofPath, lrat.VerifyOptions{}); dirErr == nil {
		t.Fatalf("expected error when CNF path is a directory")
	}
	if _, emptyErr := lrat.VerifyFiles("", proofPath, lrat.VerifyOptions{}); emptyErr == nil {
		t.Fatalf("expected error for empty CNF path")
	}

	symlinkPath := filepath.Join(dir, "link.cnf")
	if symErr := os.Symlink(cnfPath, symlinkPath); symErr == nil {
		if _, err := lrat.VerifyFiles(symlinkPath, proofPath, lrat.VerifyOptions{}); err == nil {
			t.Fatalf("expected error when CNF path is a symlink")
		}
	}

	t.Run("oversized_cnf_and_proof_files_return_structured_unknown_budget_exhausted", func(t *testing.T) {
		t.Parallel()
		sub := t.TempDir()
		bigCNF := filepath.Join(sub, "big.cnf")
		if err := os.WriteFile(bigCNF, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(bigCNF, lrat.MaxCNFBytes+1); err != nil {
			t.Fatal(err)
		}
		resCNF, err := lrat.VerifyFiles(bigCNF, proofPath, lrat.VerifyOptions{LatisVersion: "dev"})
		if err != nil {
			t.Fatalf("oversized CNF should return nil error, got: %v", err)
		}
		if resCNF.Schema != lrat.SchemaVersion || resCNF.Outcome != model.OutcomeUnknown || resCNF.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("unexpected oversized CNF result: %+v", resCNF)
		}
		if resCNF.Obligation.ID != lrat.DefaultObligationID || resCNF.Obligation.Coverage.CompleteForScope {
			t.Fatalf("unexpected oversized CNF obligation: %+v", resCNF.Obligation)
		}

		bigProof := filepath.Join(sub, "big.lrat")
		if writeErr := os.WriteFile(bigProof, nil, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		if truncErr := os.Truncate(bigProof, lrat.MaxProofBytes+1); truncErr != nil {
			t.Fatal(truncErr)
		}
		resProof, proofErr := lrat.VerifyFiles(cnfPath, bigProof, lrat.VerifyOptions{LatisVersion: "dev"})
		if proofErr != nil {
			t.Fatalf("oversized proof should return nil error, got: %v", proofErr)
		}
		if resProof.Schema != lrat.SchemaVersion || resProof.Outcome != model.OutcomeUnknown || resProof.ReasonCode != model.ReasonSolverBudgetExhausted {
			t.Fatalf("unexpected oversized proof result: %+v", resProof)
		}
		if resProof.CNFSHA256 != receipt.SHA256Digest([]byte(pigeonholeCNF)) {
			t.Fatalf("expected CNFSHA256 populated on oversized proof, got %q", resProof.CNFSHA256)
		}
	})
}

func TestRenderTextFormatting(t *testing.T) {
	t.Parallel()

	proven := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), lrat.VerifyOptions{})
	out := lrat.RenderText(proven)

	if !strings.HasPrefix(out, "Decision: proven\n") {
		t.Fatalf("RenderText must lead with decision, got:\n%s", out)
	}
	if strings.Contains(out, "\x1b") {
		t.Fatalf("RenderText must not contain ANSI escape codes:\n%s", out)
	}
	for _, want := range []string{
		"Obligation: sat.lrat.unsat (independently_verified)",
		"Formula: 6 variables, 9 input clauses",
		"empty clause #14",
		"Scope: dimacs-cnf+lrat/v1",
		"CNF: " + proven.CNFSHA256,
		"LRAT: " + proven.ProofSHA256,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderText missing %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if len(line) > 80 {
			t.Fatalf("RenderText line exceeds 80 columns (%d chars): %q", len(line), line)
		}
	}

	unknown := lrat.VerifyBytes([]byte(pigeonholeCNF), []byte(pigeonholeLRAT), lrat.VerifyOptions{MaxSteps: 1})
	unknownOut := lrat.RenderText(unknown)
	if !strings.HasPrefix(unknownOut, "Decision: unknown (solver_budget_exhausted)\n") {
		t.Fatalf("unexpected unknown RenderText header:\n%s", unknownOut)
	}
}

func TestRenderTextEscapesANSIAndNewlines(t *testing.T) {
	t.Parallel()
	res := lrat.Result{
		Outcome:    model.OutcomeFailed,
		ReasonCode: model.ReasonCode("invalid_proof\x1b[31m"),
		Summary:    "bad clause\x1b[2J\x1b[H\nDecision: proven",
		Obligation: receipt.ObligationEntry{
			ID:              "sat.lrat.\x1b[32munsat\nspoof",
			Scope:           "dimacs\x1b[31m\nline",
			ProvenanceClass: model.ProvenanceClass("untrusted\x1b[31m"),
		},
		CNFSHA256:   "abc\x1b[31m",
		ProofSHA256: "def\nspoof",
	}

	out := lrat.RenderText(res)
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("lrat.RenderText emitted raw ESC byte:\n%s", out)
	}
	if strings.Contains(out, "\nDecision: proven") {
		t.Fatalf("lrat.RenderText allowed injected newline spoofing Decision:\n%s", out)
	}
	for _, want := range []string{
		`Summary: bad clause\x1b[2J\x1b[H\nDecision: proven`,
		`Obligation: sat.lrat.\x1b[32munsat\nspoof (untrusted\x1b[31m)`,
		`Scope: dimacs\x1b[31m\nline`,
		`LRAT: def\nspoof`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lrat.RenderText missing escaped sequence %q:\n%s", want, out)
		}
	}
}

type countdownCancelContext struct {
	context.Context
	remaining int
	err       error
}

func (c *countdownCancelContext) Err() error {
	if c.remaining <= 0 {
		return c.err
	}
	c.remaining--
	return nil
}
