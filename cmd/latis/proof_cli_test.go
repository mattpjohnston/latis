package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/lrat"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policydiff"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/rustproof"
	"github.com/mattpjohnston/latis/internal/smtcert"
	"github.com/mattpjohnston/latis/internal/sshdiff"
	"github.com/mattpjohnston/latis/internal/testutil"
	"github.com/mattpjohnston/latis/internal/tofudiff"
)

const (
	cliProofPHP32CNF = `p cnf 6 9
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
	cliProofPHP32LRAT = `10 2 4 0 1 2 4 0
11 2 6 0 1 3 5 0
12 4 6 0 2 3 6 0
12 d 1 2 3 4 5 6 0
13 6 0 11 12 7 0
14 0 13 8 9 10 0
`
	cliProofPHP32BadLRAT = `10 2 4 0 1 2 4 0
14 0 10 0
`
)

func TestCLIProofLRAT(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	cnfPath := writeTestFile(t, tmp, "php.cnf", cliProofPHP32CNF)
	goodProofPath := writeTestFile(t, tmp, "php.lrat", cliProofPHP32LRAT)
	badProofPath := writeTestFile(t, tmp, "bad.lrat", cliProofPHP32BadLRAT)
	obPath := filepath.Join(tmp, "out", "lrat-ob.json")

	// Help returns exit 0.
	helpRes := runLatis(t, tmp, "proof", "--help")
	assertExitCode(t, helpRes, 0)

	// Valid proof (default text output + --receipt-obligation).
	textRes := runLatis(t, tmp,
		"proof", "lrat",
		"--cnf", cnfPath,
		"--proof", goodProofPath,
		"--obligation-id", "sat.cli.php",
		"--receipt-obligation", obPath,
	)
	assertExitCode(t, textRes, 0)
	if !strings.Contains(textRes.stdout, "Decision: proven") || !strings.Contains(textRes.stdout, "sat.cli.php") {
		t.Fatalf("unexpected proof lrat text output:\n%s", textRes.stdout)
	}

	obRaw, err := os.ReadFile(obPath)
	if err != nil {
		t.Fatalf("read --receipt-obligation file: %v", err)
	}
	var ob receipt.ObligationEntry
	if err := json.Unmarshal(obRaw, &ob); err != nil {
		t.Fatalf("unmarshal obligation JSON: %v\n%s", err, obRaw)
	}
	if ob.ID != "sat.cli.php" || ob.Outcome != model.OutcomeProven || ob.Evidence.Kind != model.EvidenceCheckedProofCertificate {
		t.Fatalf("unexpected written obligation: %+v", ob)
	}

	// Valid proof with --json.
	jsonRes := runLatis(t, tmp, "proof", "lrat", "--cnf", cnfPath, "--proof", goodProofPath, "--json")
	assertExitCode(t, jsonRes, 0)
	var parsed lrat.Result
	if err := json.Unmarshal([]byte(jsonRes.stdout), &parsed); err != nil {
		t.Fatalf("unmarshal proof lrat JSON: %v\n%s", err, jsonRes.stdout)
	}
	if parsed.Outcome != model.OutcomeProven || parsed.DerivedEmptyClauseID != 14 {
		t.Fatalf("unexpected lrat JSON result: %+v", parsed)
	}

	// Forged proof exits 1 with certificate_invalid.
	badRes := runLatis(t, tmp, "proof", "lrat", "--cnf", cnfPath, "--proof", badProofPath, "--json")
	assertExitCode(t, badRes, 1)
	var badParsed lrat.Result
	if err := json.Unmarshal([]byte(badRes.stdout), &badParsed); err != nil {
		t.Fatalf("unmarshal forged lrat JSON: %v\n%s", err, badRes.stdout)
	}
	if badParsed.Outcome != model.OutcomeFailed || badParsed.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("unexpected forged lrat result: %+v", badParsed)
	}

	// Oversized CNF file exits 1 with structured JSON unknown/solver_budget_exhausted (not exit 2).
	bigCNFPath := filepath.Join(tmp, "oversized.cnf")
	if err := os.WriteFile(bigCNFPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(bigCNFPath, lrat.MaxCNFBytes+1); err != nil {
		t.Fatal(err)
	}
	overRes := runLatis(t, tmp, "proof", "lrat", "--cnf", bigCNFPath, "--proof", goodProofPath, "--json")
	assertExitCode(t, overRes, 1)
	var overParsed lrat.Result
	if err := json.Unmarshal([]byte(overRes.stdout), &overParsed); err != nil {
		t.Fatalf("unmarshal oversized lrat JSON: %v\n%s", err, overRes.stdout)
	}
	if overParsed.Outcome != model.OutcomeUnknown || overParsed.ReasonCode != model.ReasonSolverBudgetExhausted {
		t.Fatalf("unexpected oversized lrat JSON result: %+v", overParsed)
	}

	// Missing required flag or missing file exits 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "lrat", "--cnf", cnfPath), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "lrat", "--cnf", filepath.Join(tmp, "missing.cnf"), "--proof", goodProofPath), 2)
}

func TestCLIProofLean(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()

	// Non-git standalone directory with --no-exec exits 1 (unknown/exec_disabled) without crashing on missing git.
	standaloneDir := filepath.Join(tmp, "standalone-lean")
	writeTestFile(t, standaloneDir, "Demo.lean", "theorem id_eq (x : Nat) : x = x := rfl\n")

	noExecRes := runLatis(t, tmp, "proof", "lean", standaloneDir, "--no-exec", "--json")
	assertExitCode(t, noExecRes, 1)
	var noExecParsed lean4.Result
	if err := json.Unmarshal([]byte(noExecRes.stdout), &noExecParsed); err != nil {
		t.Fatalf("unmarshal lean no-exec JSON: %v\n%s", err, noExecRes.stdout)
	}
	if noExecParsed.Outcome != model.OutcomeUnknown || noExecParsed.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("unexpected lean no-exec result: %+v", noExecParsed)
	}
	testutil.CheckRepair(t, noExecParsed, "solver_unknown", "proof lean "+model.ShellArg(standaloneDir), "--no-exec")

	// Without lake on PATH, non-no-exec reports checker_unavailable (exit 1).
	if _, lookErr := exec.LookPath("lake"); lookErr != nil {
		unavailRes := runLatis(t, tmp, "proof", "lean", standaloneDir, "--json")
		assertExitCode(t, unavailRes, 1)
		var unavailParsed lean4.Result
		if err := json.Unmarshal([]byte(unavailRes.stdout), &unavailParsed); err != nil {
			t.Fatalf("unmarshal lean unavail JSON: %v\n%s", err, unavailRes.stdout)
		}
		if unavailParsed.Outcome != model.OutcomeUnknown || unavailParsed.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("unexpected lean unavailable result: %+v", unavailParsed)
		}
		testutil.CheckRepair(t, unavailParsed, "solver_unknown", "proof lean "+model.ShellArg(standaloneDir))
	}

	// Git repo anti-drift catches weakened theorem signature even under --no-exec.
	repo := filepath.Join(tmp, "lean-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "formal/Main.lean", "theorem commut (a b : Nat) : a + b = b + a := by\n  omega\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline theorem")
	mustGit("checkout", "-b", "weaken")
	writeTestFile(t, repo, "formal/Main.lean", "theorem commut (a b : Nat) : a + b = a + b := by\n  rfl\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "weaken theorem")
	mustGit("checkout", "main")

	driftRes := runLatis(t, tmp,
		"proof", "lean", "formal",
		"--repo", repo,
		"--base", "main",
		"--head", "weaken",
		"--no-exec",
		"--json",
	)
	assertExitCode(t, driftRes, 1)
	var driftParsed lean4.Result
	if err := json.Unmarshal([]byte(driftRes.stdout), &driftParsed); err != nil {
		t.Fatalf("unmarshal lean drift JSON: %v\n%s", err, driftRes.stdout)
	}
	if driftParsed.Outcome != model.OutcomeDisproven ||
		driftParsed.ReasonCode != model.ReasonSpecWeakened ||
		driftParsed.Counterexample == nil {
		t.Fatalf("expected disproven/spec_weakened with counterexample, got %+v", driftParsed)
	}
	testutil.CheckRepair(t, driftParsed, "spec_weakened",
		"proof lean "+model.ShellArg(filepath.Join(repo, "formal")),
		"--repo "+model.ShellArg(repo),
		"--no-exec",
	)

	// Full-tree import completeness: unimported Scratch.lean fails closed even under --no-exec.
	unimportedDir := filepath.Join(tmp, "unimported-lean")
	writeTestFile(t, unimportedDir, "lakefile.lean", "import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n")
	writeTestFile(t, unimportedDir, "Root.lean", "import Mid\ntheorem root_ok : True := trivial\n")
	writeTestFile(t, unimportedDir, "Mid.lean", "theorem mid_ok : True := trivial\n")
	writeTestFile(t, unimportedDir, "Scratch.lean", "theorem orphan_ok : True := trivial\n")

	unimpRes := runLatis(t, tmp, "proof", "lean", unimportedDir, "--no-exec", "--json")
	assertExitCode(t, unimpRes, 1)
	var unimpParsed lean4.Result
	if err := json.Unmarshal([]byte(unimpRes.stdout), &unimpParsed); err != nil {
		t.Fatalf("unmarshal unimported lean JSON: %v\n%s", err, unimpRes.stdout)
	}
	if unimpParsed.Outcome != model.OutcomeFailed || unimpParsed.ReasonCode != model.ReasonCertificateInvalid || len(unimpParsed.UnimportedModules) != 1 || unimpParsed.UnimportedModules[0].File != "Scratch.lean" {
		t.Fatalf("expected failed/certificate_invalid with Scratch.lean unimported, got %+v", unimpParsed)
	}
	testutil.CheckRepair(t, unimpParsed, "reachable_violation", "proof lean "+model.ShellArg(unimportedDir), "--no-exec")

	// Invalid --roots exits 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "lean", standaloneDir, "--roots", "bad-module", "--no-exec"), 2)

	// --require-witnesses fails closed when missing or premised, and passes static checks when unconditional witness exists.
	noWitnessRes := runLatis(t, tmp, "proof", "lean", standaloneDir, "--require-witnesses", "--no-exec", "--json")
	assertExitCode(t, noWitnessRes, 1)
	var noWitnessParsed lean4.Result
	if err := json.Unmarshal([]byte(noWitnessRes.stdout), &noWitnessParsed); err != nil {
		t.Fatalf("unmarshal missing witness JSON: %v\n%s", err, noWitnessRes.stdout)
	}
	if noWitnessParsed.Outcome != model.OutcomeFailed || noWitnessParsed.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid for missing witness, got %+v", noWitnessParsed)
	}

	premisedDir := filepath.Join(tmp, "premised-witness-lean")
	writeTestFile(t, premisedDir, "Demo.lean", "theorem witness_premised (h : True) : 1 + 1 = 2 := rfl\n")
	premisedRes := runLatis(t, tmp, "proof", "lean", premisedDir, "--require-witnesses", "--no-exec", "--json")
	assertExitCode(t, premisedRes, 1)
	var premisedParsed lean4.Result
	if err := json.Unmarshal([]byte(premisedRes.stdout), &premisedParsed); err != nil {
		t.Fatalf("unmarshal premised witness JSON: %v\n%s", err, premisedRes.stdout)
	}
	if premisedParsed.Outcome != model.OutcomeFailed || premisedParsed.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid for premised witness, got %+v", premisedParsed)
	}

	witnessDir := filepath.Join(tmp, "good-witness-lean")
	writeTestFile(t, witnessDir, "Root.lean", "import Leaf\ndef isPos (n : Nat) : Prop := n > 0\ntheorem witness_sep : isPos 1 ∧ ¬ isPos 0 := ⟨Nat.zero_lt_one, Nat.not_lt_zero 0⟩\n")
	writeTestFile(t, witnessDir, "Leaf.lean", "theorem leaf_ok (n : Nat) : n + 0 = n := Nat.add_zero n\n")
	witnessRes := runLatis(t, tmp, "proof", "lean", witnessDir, "--roots", "Root", "--require-witnesses", "--no-exec", "--json")
	assertExitCode(t, witnessRes, 1)
	var witnessParsed lean4.Result
	if err := json.Unmarshal([]byte(witnessRes.stdout), &witnessParsed); err != nil {
		t.Fatalf("unmarshal valid witness no-exec JSON: %v\n%s", err, witnessRes.stdout)
	}
	if witnessParsed.Outcome != model.OutcomeUnknown || witnessParsed.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("expected unknown/exec_disabled when unconditional witness and imports pass under --no-exec, got %+v", witnessParsed)
	}
	testutil.CheckRepair(t, witnessParsed, "solver_unknown",
		"proof lean "+model.ShellArg(witnessDir),
		"--roots Root",
		"--require-witnesses",
		"--no-exec",
	)

	// Directory path containing $(id) is shell-quoted in Verify.
	quotedLeanDir := filepath.Join(tmp, "lean;$(id)")
	writeTestFile(t, quotedLeanDir, "Demo.lean", "theorem id_eq (x : Nat) : x = x := rfl\n")
	quotedLeanRes := runLatis(t, tmp, "proof", "lean", quotedLeanDir, "--no-exec", "--json")
	assertExitCode(t, quotedLeanRes, 1)
	var quotedLeanParsed lean4.Result
	if err := json.Unmarshal([]byte(quotedLeanRes.stdout), &quotedLeanParsed); err != nil {
		t.Fatalf("unmarshal quoted lean JSON: %v\n%s", err, quotedLeanRes.stdout)
	}
	testutil.CheckRepair(t, quotedLeanParsed, "solver_unknown", "proof lean '"+quotedLeanDir+"'", "--no-exec")
}

func TestCLIProofQuint(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()

	// Help returns exit 0.
	assertExitCode(t, runLatis(t, tmp, "help", "proof", "quint"), 0)

	// Non-git standalone directory with --no-exec exits 1 (unknown/exec_disabled).
	standaloneDir := filepath.Join(tmp, "standalone-quint")
	writeTestFile(t, standaloneDir, "Spec.qnt", "module Spec { var count: int val safetyInv = count >= 0 action step = count' = count + 1 }\n")

	noExecRes := runLatis(t, tmp, "proof", "quint", standaloneDir, "--no-exec", "--json")
	assertExitCode(t, noExecRes, 1)
	var noExecParsed quintgate.Result
	if err := json.Unmarshal([]byte(noExecRes.stdout), &noExecParsed); err != nil {
		t.Fatalf("unmarshal quint no-exec JSON: %v\n%s", err, noExecRes.stdout)
	}
	if noExecParsed.Outcome != model.OutcomeUnknown || noExecParsed.ReasonCode != model.ReasonExecDisabled {
		t.Fatalf("unexpected quint no-exec result: %+v", noExecParsed)
	}
	testutil.CheckRepair(t, noExecParsed, "solver_unknown", "proof quint "+model.ShellArg(standaloneDir), "--no-exec")

	// Standalone vacuous invariant reports reachable_violation and quotes $(id) path.
	vacDir := filepath.Join(tmp, "quint;$(id)")
	writeTestFile(t, vacDir, "Spec.qnt", "module Spec { val safetyInv = true }\n")
	vacRes := runLatis(t, tmp, "proof", "quint", vacDir, "--no-exec", "--json")
	assertExitCode(t, vacRes, 1)
	var vacParsed quintgate.Result
	if err := json.Unmarshal([]byte(vacRes.stdout), &vacParsed); err != nil {
		t.Fatalf("unmarshal quint vacuous JSON: %v\n%s", err, vacRes.stdout)
	}
	testutil.CheckRepair(t, vacParsed, "reachable_violation", "proof quint '"+vacDir+"'", "--no-exec")

	// Without quint on PATH, non-no-exec reports checker_unavailable (exit 1).
	if _, lookErr := exec.LookPath("quint"); lookErr != nil {
		unavailRes := runLatis(t, tmp, "proof", "quint", standaloneDir, "--json")
		assertExitCode(t, unavailRes, 1)
		var unavailParsed quintgate.Result
		if err := json.Unmarshal([]byte(unavailRes.stdout), &unavailParsed); err != nil {
			t.Fatalf("unmarshal quint unavail JSON: %v\n%s", err, unavailRes.stdout)
		}
		if unavailParsed.Outcome != model.OutcomeUnknown || unavailParsed.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("unexpected quint unavailable result: %+v", unavailParsed)
		}
		testutil.CheckRepair(t, unavailParsed, "solver_unknown", "proof quint "+model.ShellArg(standaloneDir))
	}

	// Git repo anti-drift and vacuity catch weakened/vacuous invariants even under --no-exec.
	repo := filepath.Join(tmp, "quint-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "specs/Spec.qnt", "module Spec {\n  var count: int\n  val safetyInv = count >= 0\n  action step = count' = count + 1\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline spec")
	mustGit("checkout", "-b", "weaken")
	writeTestFile(t, repo, "specs/Spec.qnt", "module Spec {\n  var count: int\n  val safetyInv = count >= -1\n  action step = count' = count + 1\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "weaken invariant")
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "vacuous")
	writeTestFile(t, repo, "specs/Spec.qnt", "module Spec {\n  var count: int\n  val safetyInv = (true)\n  action step = count' = count + 1\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "vacuous true invariant")
	mustGit("checkout", "main")

	for _, branch := range []string{"weaken", "vacuous"} {
		res := runLatis(t, tmp,
			"proof", "quint", "specs",
			"--repo", repo,
			"--base", "main",
			"--head", branch,
			"--invariants", "safetyInv",
			"--no-exec",
			"--json",
		)
		assertExitCode(t, res, 1)
		var parsed quintgate.Result
		if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
			t.Fatalf("unmarshal quint %s JSON: %v\n%s", branch, err, res.stdout)
		}
		if parsed.Outcome != model.OutcomeDisproven ||
			parsed.ReasonCode != model.ReasonSpecWeakened ||
			parsed.Counterexample == nil {
			t.Fatalf("expected disproven/spec_weakened with counterexample for %s, got %+v", branch, parsed)
		}
		testutil.CheckRepair(t, parsed, "spec_weakened",
			"proof quint "+model.ShellArg(filepath.Join(repo, "specs")),
			"--invariants safetyInv",
			"--repo "+model.ShellArg(repo),
			"--no-exec",
		)
	}

	// verify-step wires --quint-dir / --quint-invariants / --quint-max-steps into ProofConfig and catches drift.
	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--base", "main",
		"--head", "weaken",
		"--no-exec",
		"--quint-dir", "specs",
		"--quint-invariants", "safetyInv",
		"--quint-max-steps", "10",
	)
	assertExitCode(t, vsRes, 1)
	if !strings.Contains(vsRes.stdout, `"quint-gate"`) || !strings.Contains(vsRes.stdout, `"spec_weakened"`) {
		t.Fatalf("expected quint-gate spec_weakened in verify-step output:\n%s", vsRes.stdout)
	}

	// Negative --max-steps exits 2 (invalid argument).
	assertExitCode(t, runLatis(t, tmp, "proof", "quint", standaloneDir, "--max-steps", "-1"), 2)
}

func TestCLIProofVerusAndKani(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()

	assertExitCode(t, runLatis(t, tmp, "help", "proof", "verus"), 0)
	assertExitCode(t, runLatis(t, tmp, "help", "proof", "kani"), 0)

	verusBase := "verus! {\npub open spec fn is_safe(x: int) -> bool { x >= 0 }\npub proof fn lemma_safe(x: int)\n    requires x >= 0\n    ensures is_safe(x)\n{\n    assert(x >= 0);\n}\n}\n"
	kaniBase := "pub fn safe_id(x: u8) -> u8 { x.wrapping_add(0) }\n#[kani::proof]\n#[kani::unwind(8)]\nfn check_add() {\n    let x: u8 = kani::any();\n    let y = safe_id(x);\n    kani::assert(y == x, \"identity\");\n}\n"

	repo := filepath.Join(tmp, "rustproof-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "verus/src/lib.rs", verusBase)
	writeTestFile(t, repo, "kani/src/lib.rs", kaniBase)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline rust proofs")

	for _, br := range []struct {
		name string
		file string
		src  string
	}{
		{"verus/weaken", "verus/src/lib.rs", strings.Replace(verusBase, "ensures is_safe(x)", "ensures true", 1)},
		{"verus/admit", "verus/src/lib.rs", strings.Replace(verusBase, "assert(x >= 0);", "admit();", 1)},
		{"verus/body", "verus/src/lib.rs", strings.Replace(verusBase, "assert(x >= 0);", "assert(x + 0 >= 0);", 1)},
		{"kani/weaken", "kani/src/lib.rs", strings.Replace(kaniBase, "unwind(8)", "unwind(4)", 1)},
		{"kani/stub", "kani/src/lib.rs", "#[kani::stub(a, b)]\n" + kaniBase},
		{"kani/body", "kani/src/lib.rs", strings.Replace(kaniBase, "x.wrapping_add(0)", "x + 0u8", 1)},
	} {
		mustGit("checkout", "-b", br.name, "main")
		writeTestFile(t, repo, br.file, br.src)
		mustGit("add", ".")
		mustGit("commit", "-m", br.name)
	}
	mustGit("checkout", "main")

	for _, tc := range []struct {
		subcmd     string
		subdir     string
		branch     string
		wantOut    model.CheckOutcome
		wantReason model.ReasonCode
	}{
		{"verus", "verus", "verus/weaken", model.OutcomeDisproven, model.ReasonSpecWeakened},
		{"verus", "verus", "verus/admit", model.OutcomeFailed, model.ReasonCertificateInvalid},
		{"verus", "verus", "verus/body", model.OutcomeUnknown, model.ReasonExecDisabled},
		{"kani", "kani", "kani/weaken", model.OutcomeDisproven, model.ReasonSpecWeakened},
		{"kani", "kani", "kani/stub", model.OutcomeFailed, model.ReasonCertificateInvalid},
		{"kani", "kani", "kani/body", model.OutcomeUnknown, model.ReasonExecDisabled},
	} {
		res := runLatis(t, tmp,
			"proof", tc.subcmd, tc.subdir,
			"--repo", repo,
			"--base", "main",
			"--head", tc.branch,
			"--no-exec",
			"--json",
		)
		assertExitCode(t, res, 1)
		var parsed rustproof.Result
		if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
			t.Fatalf("unmarshal %s %s JSON: %v\n%s", tc.subcmd, tc.branch, err, res.stdout)
		}
		if parsed.Outcome != tc.wantOut || parsed.ReasonCode != tc.wantReason {
			t.Fatalf("%s %s: got %s/%s, want %s/%s", tc.subcmd, tc.branch, parsed.Outcome, parsed.ReasonCode, tc.wantOut, tc.wantReason)
		}
		if !strings.Contains(parsed.Verify, "proof "+tc.subcmd+" "+model.ShellArg(filepath.Join(repo, tc.subdir))+" ") {
			t.Errorf("rerun must resolve the same crate from inside the checkout: %s", parsed.Verify)
		}
		if parsed.BaseSHA == "" || parsed.HeadSHA == "" || parsed.CratePath != tc.subdir {
			t.Fatalf("%s %s: expected git metadata BaseSHA/HeadSHA/CratePath=%q, got base=%q head=%q crate=%q",
				tc.subcmd, tc.branch, tc.subdir, parsed.BaseSHA, parsed.HeadSHA, parsed.CratePath)
		}
	}

	// verify-step wires --verus-dir / --verus-entries and --kani-dir / --kani-harnesses.
	vsVerus := runLatis(t, tmp,
		"verify-step", repo,
		"--base", "main",
		"--head", "verus/weaken",
		"--no-exec",
		"--verus-dir", "verus",
		"--verus-entries", "src/lib.rs",
	)
	assertExitCode(t, vsVerus, 1)
	if !strings.Contains(vsVerus.stdout, `"verus-gate"`) || !strings.Contains(vsVerus.stdout, `"spec_weakened"`) {
		t.Fatalf("expected verus-gate spec_weakened:\n%s", vsVerus.stdout)
	}
	vsKani := runLatis(t, tmp,
		"verify-step", repo,
		"--base", "main",
		"--head", "kani/weaken",
		"--no-exec",
		"--kani-dir", "kani",
		"--kani-harnesses", "check_add",
	)
	assertExitCode(t, vsKani, 1)
	if !strings.Contains(vsKani.stdout, `"kani-gate"`) || !strings.Contains(vsKani.stdout, `"spec_weakened"`) {
		t.Fatalf("expected kani-gate spec_weakened:\n%s", vsKani.stdout)
	}

	// Invalid --obligation-id and --entries exit 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "verus", filepath.Join(repo, "verus"), "--obligation-id", "kani.bad", "--no-exec"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "verus", filepath.Join(repo, "verus"), "--entries", "../escape.rs", "--no-exec"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "kani", filepath.Join(repo, "kani"), "--harnesses", "--bad", "--no-exec"), 2)
}

func TestCLIProofSSHDDiff(t *testing.T) {
	t.Parallel()
	if _, lookErr := exec.LookPath("sshd"); lookErr != nil {
		t.Skip("sshd binary not available on host")
	}

	tmp := t.TempDir()
	repo := filepath.Join(tmp, "ssh-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\nPermitRootLogin no\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline sshd")

	mustGit("checkout", "-b", "pqc-good")
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nPermitRootLogin no\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "add hybrid ML-KEM KEX")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "root-regress")
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\nPermitRootLogin yes\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "allow root login")
	mustGit("checkout", "main")

	// Clean PQC strengthening exits 0 (text + JSON).
	goodText := runLatis(t, tmp, "proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "pqc-good")
	assertExitCode(t, goodText, 0)
	if !strings.Contains(goodText.stdout, "PROVEN") {
		t.Fatalf("expected PROVEN in sshd-diff text output, got:\n%s", goodText.stdout)
	}

	goodJSON := runLatis(t, tmp, "proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "pqc-good", "--json")
	assertExitCode(t, goodJSON, 0)
	var goodParsed sshdiff.Result
	if err := json.Unmarshal([]byte(goodJSON.stdout), &goodParsed); err != nil {
		t.Fatalf("unmarshal good sshd-diff JSON: %v\n%s", err, goodJSON.stdout)
	}
	if goodParsed.Outcome != model.OutcomeProven || goodParsed.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
		t.Fatalf("unexpected good sshd-diff JSON: %+v", goodParsed)
	}

	// Regression exits 1 with disproven + counterexample.
	badJSON := runLatis(t, tmp, "proof", "sshd-diff", repo, "--config", "ssh/sshd_config", "--base", "main", "--head", "root-regress", "--json")
	assertExitCode(t, badJSON, 1)
	var badParsed sshdiff.Result
	if err := json.Unmarshal([]byte(badJSON.stdout), &badParsed); err != nil {
		t.Fatalf("unmarshal bad sshd-diff JSON: %v\n%s", err, badJSON.stdout)
	}
	if badParsed.Outcome != model.OutcomeDisproven || badParsed.Counterexample == nil {
		t.Fatalf("expected disproven with counterexample, got %+v", badParsed)
	}

	// Missing --config exits 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "sshd-diff", repo), 2)
}

func TestCLIVerifyStepLRATAndReceiptReplayAccepts(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", cliReceiptBadNginx)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline nginx")

	mustGit("checkout", "-b", "fix")
	writeTestFile(t, repo, "nginx.conf", cliReceiptGoodNginx)
	writeTestFile(t, repo, "proofs/php.cnf", cliProofPHP32CNF)
	writeTestFile(t, repo, "proofs/php.lrat", cliProofPHP32LRAT)
	mustGit("add", ".")
	mustGit("commit", "-m", "harden nginx and attach LRAT proof")
	mustGit("checkout", "main")

	rcptPath := filepath.Join(tmp, "step.receipt.json")
	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--pack", "hardening",
		"--base", "main",
		"--head", "fix",
		"--no-exec",
		"--lrat-cnf", "proofs/php.cnf",
		"--lrat-proof", "proofs/php.lrat",
		"--lrat-obligation-id", "sat.lrat.e2e.php",
		"--receipt", rcptPath,
	)
	assertExitCode(t, vsRes, 0)

	verRes := runLatis(t, tmp,
		"receipt", "verify", rcptPath,
		"--repo", repo,
		"--replay",
		"--require-verified",
	)
	assertExitCode(t, verRes, 0)
	if !strings.Contains(verRes.stdout, "Change accepted:    yes") ||
		!strings.Contains(verRes.stdout, "Replay:             matched") {
		t.Fatalf("expected Change accepted: yes and Replay: matched, got:\n%s", verRes.stdout)
	}
}

func TestCLIProofTofuDiffAndVerifyStepReplay(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()
	narrowJSON := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after_unknown":{}}}]}`
	widenJSON := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["0.0.0.0/0"]}]},"after_unknown":{}}}]}`
	unknownJSON := `{"format_version":"1.2","terraform_version":"1.13.13","resource_changes":[{"address":"aws_security_group.web","mode":"managed","type":"aws_security_group","name":"web","change":{"actions":["update"],"before":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443,"cidr_blocks":["10.0.0.0/8"]}]},"after":{"ingress":[{"protocol":"tcp","from_port":443,"to_port":443}]},"after_unknown":{"ingress":[{"cidr_blocks":true}]}}}]}`

	narrowPath := writeTestFile(t, tmp, "narrow.json", narrowJSON)
	widenPath := writeTestFile(t, tmp, "widen.json", widenJSON)
	unknownPath := writeTestFile(t, tmp, "unknown.json", unknownJSON)

	// Help returns exit 0.
	assertExitCode(t, runLatis(t, tmp, "help", "proof", "tofu-diff"), 0)

	// Missing required flags and missing file paths exit 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff", "--base-plan", narrowPath), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff", "--plan", filepath.Join(tmp, "does-not-exist.json")), 2)

	// Narrow plan exits 0 (proven) in both text and JSON modes.
	goodText := runLatis(t, tmp, "proof", "tofu-diff", "--plan", narrowPath)
	assertExitCode(t, goodText, 0)
	if !strings.Contains(goodText.stdout, "OpenTofu plan diff: PROVEN") {
		t.Fatalf("unexpected tofu-diff text:\n%s", goodText.stdout)
	}
	goodJSON := runLatis(t, tmp, "proof", "tofu-diff", "--plan", narrowPath, "--json")
	assertExitCode(t, goodJSON, 0)
	var goodParsed tofudiff.Result
	if err := json.Unmarshal([]byte(goodJSON.stdout), &goodParsed); err != nil {
		t.Fatalf("unmarshal good tofu-diff JSON: %v\n%s", err, goodJSON.stdout)
	}
	if goodParsed.Outcome != model.OutcomeProven || goodParsed.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
		t.Fatalf("unexpected good tofu-diff result: %+v", goodParsed)
	}

	// Widened plan exits 1 (disproven) with counterexample.
	badJSON := runLatis(t, tmp, "proof", "tofu-diff", "--plan", widenPath, "--json")
	assertExitCode(t, badJSON, 1)
	var badParsed tofudiff.Result
	if err := json.Unmarshal([]byte(badJSON.stdout), &badParsed); err != nil {
		t.Fatalf("unmarshal bad tofu-diff JSON: %v\n%s", err, badJSON.stdout)
	}
	if badParsed.Outcome != model.OutcomeDisproven || badParsed.Counterexample == nil || !badParsed.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("unexpected bad tofu-diff result: %+v", badParsed)
	}

	// after_unknown exits 1 (unknown/incomplete_inputs).
	unkJSON := runLatis(t, tmp, "proof", "tofu-diff", "--plan", unknownPath, "--json")
	assertExitCode(t, unkJSON, 1)
	var unkParsed tofudiff.Result
	if err := json.Unmarshal([]byte(unkJSON.stdout), &unkParsed); err != nil {
		t.Fatalf("unmarshal unknown tofu-diff JSON: %v\n%s", err, unkJSON.stdout)
	}
	if unkParsed.Outcome != model.OutcomeUnknown || unkParsed.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("unexpected unknown tofu-diff result: %+v", unkParsed)
	}

	// Committed plan wired through verify-step --no-exec + receipt verify --replay --require-verified.
	repo := filepath.Join(tmp, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", cliReceiptBadNginx)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline nginx")
	mustGit("checkout", "-b", "fix-tofu")
	writeTestFile(t, repo, "nginx.conf", cliReceiptGoodNginx)
	writeTestFile(t, repo, "infra/plan.json", narrowJSON)
	mustGit("add", ".")
	mustGit("commit", "-m", "harden nginx and attach tofu plan")
	mustGit("checkout", "main")

	rcptPath := filepath.Join(tmp, "tofu.receipt.json")
	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--pack", "hardening",
		"--base", "main",
		"--head", "fix-tofu",
		"--no-exec",
		"--tofu-plan", "infra/plan.json",
		"--tofu-obligation-id", "tofu.e2e.web",
		"--receipt", rcptPath,
	)
	assertExitCode(t, vsRes, 0)

	verRes := runLatis(t, tmp,
		"receipt", "verify", rcptPath,
		"--repo", repo,
		"--replay",
		"--require-verified",
	)
	assertExitCode(t, verRes, 0)
	if !strings.Contains(verRes.stdout, "Change accepted:    yes") ||
		!strings.Contains(verRes.stdout, "Replay:             matched") {
		t.Fatalf("expected Change accepted: yes and Replay: matched, got:\n%s", verRes.stdout)
	}

	// Git-mode missing plan path exits 2 (IO/git read error).
	assertExitCode(t, runLatis(t, tmp, "proof", "tofu-diff", "--repo", repo, "--base", "main", "--head", "fix-tofu", "--plan", "infra/does-not-exist.json"), 2)
}

func TestCLIProofSMTCert(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()

	helpRes := runLatis(t, tmp, "help", "proof", "smt-cert")
	assertExitCode(t, helpRes, 0)
	if !strings.Contains(helpRes.stdout, "Usage: latis proof smt-cert --problem") {
		t.Fatalf("unexpected help output:\n%s", helpRes.stdout)
	}

	prob := "(declare-const p Bool)\n(assert p)\n(assert (not p))\n(check-sat)\n"
	validAlethe := "(assume a1 p)\n(assume a2 (not p))\n(step t1 (cl) :rule resolution :premises (a1 a2))\n"
	holeAlethe := "(assume a1 p)\n(step t1 (cl) :rule hole :premises (a1))\n"

	probPath := writeTestFile(t, tmp, "p.smt2", prob)
	validPath := writeTestFile(t, tmp, "p.alethe", validAlethe)
	holePath := writeTestFile(t, tmp, "hole.alethe", holeAlethe)
	obPath := filepath.Join(tmp, "out", "smt-ob.json")

	// Passive mode returns unknown/exec_disabled and writes receipt obligation.
	noExecRes := runLatis(t, tmp,
		"proof", "smt-cert",
		"--problem", probPath,
		"--proof", validPath,
		"--obligation-id", "smt.cert.cli",
		"--receipt-obligation", obPath,
		"--no-exec",
		"--json",
	)
	assertExitCode(t, noExecRes, 1)
	var noExecParsed smtcert.Result
	if err := json.Unmarshal([]byte(noExecRes.stdout), &noExecParsed); err != nil {
		t.Fatalf("unmarshal smt-cert no-exec JSON: %v\n%s", err, noExecRes.stdout)
	}
	if noExecParsed.Outcome != model.OutcomeUnknown || noExecParsed.ReasonCode != model.ReasonExecDisabled || noExecParsed.Format != smtcert.FormatAlethe {
		t.Fatalf("unexpected smt-cert no-exec result: %+v", noExecParsed)
	}
	if !strings.Contains(noExecParsed.Verify, "--no-exec") || strings.Contains(noExecParsed.Verify, "--receipt-obligation") {
		t.Fatalf("rerun changed the execution or output scope: %s", noExecParsed.Verify)
	}
	obRaw, err := os.ReadFile(obPath)
	if err != nil {
		t.Fatalf("read written obligation: %v", err)
	}
	var ob receipt.ObligationEntry
	if err := json.Unmarshal(obRaw, &ob); err != nil {
		t.Fatalf("unmarshal obligation: %v", err)
	}
	if ob.ID != "smt.cert.cli" || ob.Evidence.Kind != model.EvidenceReplayableObligation {
		t.Fatalf("unexpected written obligation: %+v", ob)
	}

	// Trust hole rejected with certificate_invalid even under --no-exec.
	holeRes := runLatis(t, tmp, "proof", "smt-cert", "--problem", probPath, "--proof", holePath, "--no-exec", "--json")
	assertExitCode(t, holeRes, 1)
	var holeParsed smtcert.Result
	if err := json.Unmarshal([]byte(holeRes.stdout), &holeParsed); err != nil {
		t.Fatalf("unmarshal smt-cert hole JSON: %v\n%s", err, holeRes.stdout)
	}
	if holeParsed.Outcome != model.OutcomeFailed || holeParsed.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("unexpected smt-cert hole result: %+v", holeParsed)
	}

	// Base-ref anti-drift catches deleted assertion even under --no-exec.
	repo := filepath.Join(tmp, "smt-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "proofs/m.smt2", prob)
	writeTestFile(t, repo, "proofs/m.alethe", validAlethe)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline smt")
	mustGit("checkout", "-b", "drift")
	writeTestFile(t, repo, "proofs/m.smt2", "(declare-const p Bool)\n(assert p)\n(check-sat)\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "remove base assertion")
	mustGit("checkout", "main")

	driftRes := runLatis(t, tmp,
		"proof", "smt-cert",
		"--repo", repo,
		"--base", "main",
		"--head", "drift",
		"--problem", "proofs/m.smt2",
		"--proof", "proofs/m.alethe",
		"--no-exec",
		"--json",
	)
	assertExitCode(t, driftRes, 1)
	var driftParsed smtcert.Result
	if err := json.Unmarshal([]byte(driftRes.stdout), &driftParsed); err != nil {
		t.Fatalf("unmarshal smt-cert drift JSON: %v\n%s", err, driftRes.stdout)
	}
	if driftParsed.Outcome != model.OutcomeDisproven || driftParsed.ReasonCode != model.ReasonSpecWeakened || driftParsed.Counterexample == nil {
		t.Fatalf("unexpected smt-cert drift result: %+v", driftParsed)
	}

	// Working-tree symlink must not affect --head committed blob reads, and must be rejected when --head is omitted.
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "proofs", "sym.smt2")); err != nil {
		t.Fatal(err)
	}
	// Resolve relative paths from repo subdir when --repo is omitted.
	subDriftRes := runLatis(t, subDir,
		"proof", "smt-cert",
		"--base", "main",
		"--head", "drift",
		"--problem", "../proofs/m.smt2",
		"--proof", "../proofs/m.alethe",
		"--no-exec",
		"--json",
	)
	assertExitCode(t, subDriftRes, 1)
	var subDriftParsed smtcert.Result
	if err := json.Unmarshal([]byte(subDriftRes.stdout), &subDriftParsed); err != nil {
		t.Fatalf("unmarshal subdir smt-cert drift JSON: %v\n%s", err, subDriftRes.stdout)
	}
	if subDriftParsed.Outcome != model.OutcomeDisproven || subDriftParsed.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("unexpected subdir smt-cert drift result: %+v", subDriftParsed)
	}
	for _, part := range []string{"--problem proofs/m.smt2", "--proof proofs/m.alethe", "--base main", "--head drift", "--repo " + model.ShellArg(repo), "--no-exec"} {
		if !strings.Contains(subDriftParsed.Verify, part) {
			t.Errorf("subdirectory rerun missing %q: %s", part, subDriftParsed.Verify)
		}
	}
	// Symlinked working-tree parent dir with absolute --problem and --repo omitted must still resolve to repo root for --head reads.
	outsideDir := filepath.Join(tmp, "outside-symlink-target")
	if err := os.MkdirAll(outsideDir, 0o750); err != nil {
		t.Fatal(err)
	}
	symParent := filepath.Join(repo, "symdir")
	if err := os.Symlink(outsideDir, symParent); err != nil {
		t.Fatal(err)
	}
	mustGit("checkout", "drift")
	// Replace committed proofs/m.smt2 with a working-tree symlink to /etc/passwd and confirm --head drift ignores it.
	if err := os.Remove(filepath.Join(repo, "proofs", "m.smt2")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(repo, "proofs", "m.smt2")); err != nil {
		t.Fatal(err)
	}
	symHeadRes := runLatis(t, tmp,
		"proof", "smt-cert",
		"--base", "main",
		"--head", "drift",
		"--problem", filepath.Join(repo, "proofs", "m.smt2"),
		"--proof", filepath.Join(repo, "proofs", "m.alethe"),
		"--no-exec",
		"--json",
	)
	assertExitCode(t, symHeadRes, 1)
	var symHeadParsed smtcert.Result
	if err := json.Unmarshal([]byte(symHeadRes.stdout), &symHeadParsed); err != nil {
		t.Fatalf("unmarshal sym-head smt-cert drift JSON: %v\n%s", err, symHeadRes.stdout)
	}
	if symHeadParsed.Outcome != model.OutcomeDisproven || symHeadParsed.ReasonCode != model.ReasonSpecWeakened {
		t.Fatalf("expected disproven/spec_weakened ignoring working-tree symlink under --head, got %+v", symHeadParsed)
	}
	// Symlinked working-tree parent dir with absolute path under --head finds repo without following symdir.
	symParentRes := runLatis(t, tmp,
		"proof", "smt-cert",
		"--base", "main",
		"--head", "drift",
		"--problem", filepath.Join(symParent, "missing.smt2"),
		"--proof", filepath.Join(repo, "proofs", "m.alethe"),
		"--no-exec",
	)
	assertExitCode(t, symParentRes, 2)
	if !strings.Contains(symParentRes.stderr, "committed problem symdir/missing.smt2 not found") {
		t.Fatalf("expected repo-anchored missing blob error without following symdir, got stderr:\n%s", symParentRes.stderr)
	}
	mustGit("checkout", "-f", "main")
	// Symlink in working tree rejected when --head is omitted (confined os.OpenRoot read).
	assertExitCode(t, runLatis(t, tmp,
		"proof", "smt-cert",
		"--repo", repo,
		"--base", "main",
		"--problem", "proofs/sym.smt2",
		"--proof", "proofs/m.alethe",
		"--no-exec",
	), 2)

	// Invalid flags exit 2.
	assertExitCode(t, runLatis(t, tmp, "proof", "smt-cert", "--problem", probPath), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "smt-cert", "--problem", probPath, "--proof", validPath, "--format", "drat"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "smt-cert", "--problem", probPath, "--proof", validPath, "--obligation-id", "   "), 2)
}

func TestCLIProofPolicyDiffAndVerifyStep(t *testing.T) {
	t.Parallel()
	tmp := t.TempDir()

	assertExitCode(t, runLatis(t, tmp, "help", "proof", "policy-diff"), 0)
	assertExitCode(t, runLatis(t, tmp, "proof", "policy-diff"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "policy-diff", "--base-file", "a.cedar"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "policy-diff", "--path", "policies", "--format", "yaml"), 2)
	assertExitCode(t, runLatis(t, tmp, "proof", "policy-diff", "--path", "policies", "--obligation-id", "   "), 2)

	// Standalone --base-file / --head-file mode with --receipt-obligation output.
	baseCedar := filepath.Join(tmp, "base.cedar")
	headNarrow := filepath.Join(tmp, "narrow.cedar")
	headDrop := filepath.Join(tmp, "drop.cedar")
	headLike := filepath.Join(tmp, "like.cedar")
	obOut := filepath.Join(tmp, "policydiff-ob.json")
	writeFile := func(p, content string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(baseCedar, `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`+"\n"+`forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`+"\n")
	writeFile(headNarrow, `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1") when { principal.mfa == true };`+"\n"+`forbid(principal == User::"bob", action == Action::"read", resource == Doc::"1");`+"\n")
	writeFile(headDrop, `permit(principal in Group::"eng", action == Action::"read", resource == Doc::"1");`+"\n")
	writeFile(headLike, `permit(principal, action == Action::"read", resource == Doc::"1") when { principal.name like "admin*" };`+"\n")

	narrowRes := runLatis(t, tmp, "proof", "policy-diff", "--base-file", baseCedar, "--head-file", headNarrow, "--receipt-obligation", obOut, "--json")
	assertExitCode(t, narrowRes, 0)
	var narrowParsed policydiff.Result
	if err := json.Unmarshal([]byte(narrowRes.stdout), &narrowParsed); err != nil {
		t.Fatalf("unmarshal narrow JSON: %v\n%s", err, narrowRes.stdout)
	}
	if narrowParsed.Outcome != model.OutcomeProven || !narrowParsed.Obligation.Coverage.CompleteForScope {
		t.Fatalf("unexpected narrow result: %+v", narrowParsed)
	}
	if rawOb, err := os.ReadFile(obOut); err != nil || !strings.Contains(string(rawOb), `"latis-policy-diff"`) {
		t.Fatalf("expected receipt obligation written to %s, err=%v raw=%s", obOut, err, string(rawOb))
	}

	dropRes := runLatis(t, tmp, "proof", "policy-diff", "--base-file", baseCedar, "--head-file", headDrop, "--json")
	assertExitCode(t, dropRes, 1)
	var dropParsed policydiff.Result
	if err := json.Unmarshal([]byte(dropRes.stdout), &dropParsed); err != nil {
		t.Fatalf("unmarshal drop JSON: %v\n%s", err, dropRes.stdout)
	}
	if dropParsed.Outcome != model.OutcomeDisproven || dropParsed.Counterexample == nil || !dropParsed.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("unexpected drop result: %+v", dropParsed)
	}

	likeRes := runLatis(t, tmp, "proof", "policy-diff", "--base-file", baseCedar, "--head-file", headLike, "--json")
	assertExitCode(t, likeRes, 1)
	var likeParsed policydiff.Result
	if err := json.Unmarshal([]byte(likeRes.stdout), &likeParsed); err != nil {
		t.Fatalf("unmarshal like JSON: %v\n%s", err, likeRes.stdout)
	}
	if likeParsed.Outcome != model.OutcomeUnknown || likeParsed.ReasonCode != model.ReasonUnsupportedSemantics {
		t.Fatalf("unexpected like result: %+v", likeParsed)
	}

	// Git-mode verify-step + receipt replay round-trip.
	repo := filepath.Join(tmp, "policy-repo")
	if err := os.MkdirAll(filepath.Join(repo, "policies"), 0o750); err != nil {
		t.Fatal(err)
	}
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	mustGit("init", "-b", "main")
	writeFile(filepath.Join(repo, "policies", "authz.rego"), "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base rego")
	mustGit("checkout", "-b", "narrow-rego")
	writeFile(filepath.Join(repo, "policies", "authz.rego"), "package authz\nimport rego.v1\ndefault allow := false\nallow if {\n  input.role == \"eng\"\n  input.mfa == true\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "narrow rego")

	rcptPath := filepath.Join(tmp, "rego.receipt.json")
	vsRes := runLatis(t, tmp,
		"verify-step", repo,
		"--base", "main",
		"--head", "narrow-rego",
		"--no-exec",
		"--policy-diff-path", "policies/authz.rego",
		"--policy-diff-format", "rego",
		"--policy-diff-obligation-id", "policy-diff:authz-rego",
		"--receipt", rcptPath,
	)
	assertExitCode(t, vsRes, 0)
	rvRes := runLatis(t, tmp, "receipt", "verify", rcptPath, "--repo", repo, "--replay", "--require-verified", "--json")
	assertExitCode(t, rvRes, 0)
	if !strings.Contains(rvRes.stdout, `"change_accepted": true`) {
		t.Fatalf("expected change_accepted=true in receipt verify output:\n%s", rvRes.stdout)
	}
	// Text mode sanity check on git range.
	txtRes := runLatis(t, tmp, "proof", "policy-diff", repo, "--path", "policies", "--base", "main", "--head", "narrow-rego")
	assertExitCode(t, txtRes, 0)
	if !strings.Contains(txtRes.stdout, "PROVEN") {
		t.Fatalf("expected PROVEN in text output:\n%s", txtRes.stdout)
	}
}

func TestCLIProofQuintModelChangesDisclosureAndGating(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake quint requires POSIX sh")
	}

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o750); err != nil {
		t.Fatal(err)
	}
	fakeQuint := filepath.Join(binDir, "quint")
	fakeScript := "#!/bin/sh\nif [ \"$1\" = \"typecheck\" ]; then\n  echo \"typecheck ok\"\n  exit 0\nfi\nif [ \"$1\" = \"verify\" ]; then\n  echo \"[ok] No violation found\"\n  exit 0\nfi\nexit 2\n"
	if err := os.WriteFile(fakeQuint, []byte(fakeScript), 0o700); err != nil {
		t.Fatalf("write fake quint: %v", err)
	}

	runWithFakeQuint := func(args ...string) cliResult {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), latisBin, args...)
		cmd.Dir = tmp
		cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("exec latis %v failed unexpectedly: %v", args, err)
			}
			code = exitErr.ExitCode()
		}
		return cliResult{exitCode: code, stdout: stdout.String(), stderr: stderr.String()}
	}

	repo := filepath.Join(tmp, "quint-mc-repo")
	mustGit := initTestGitRepo(t, repo)
	baseSpec := "module Spec {\n  var count: int\n  action init = count' = 0\n  action claim = count' = count + 1\n  action tick = count' = count\n  action step = any { claim, tick }\n  val safetyInv = count >= 0\n}\n"
	guttedSpec := strings.Replace(baseSpec, "action step = any { claim, tick }", "action step = tick", 1)
	writeTestFile(t, repo, "specs/Spec.qnt", baseSpec)
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline spec")
	mustGit("checkout", "-b", "gutted")
	writeTestFile(t, repo, "specs/Spec.qnt", guttedSpec)
	mustGit("add", ".")
	mustGit("commit", "-m", "gut step")
	mustGit("checkout", "main")

	// Standalone `latis proof quint` preserves PROVEN exit 0, prints prominent warning banner, and emits model_changes[] + assumption in JSON.
	txtRes := runWithFakeQuint("proof", "quint", "specs", "--repo", repo, "--base", "main", "--head", "gutted", "--invariants", "safetyInv")
	assertExitCode(t, txtRes, 0)
	if !strings.Contains(txtRes.stdout, "Model changed since base (result covers head model only; owner review required)") {
		t.Fatalf("expected prominent model-changed banner in standalone text output:\n%s", txtRes.stdout)
	}
	for _, want := range []string{"  Triage: model_changed\n", "  Fix: ", "  Breaks: ", "  Verify: latis proof quint "} {
		if !strings.Contains(txtRes.stdout, want) {
			t.Errorf("standalone quint text output missing %q:\n%s", want, txtRes.stdout)
		}
	}
	jsonRes := runWithFakeQuint("proof", "quint", "specs", "--repo", repo, "--base", "main", "--head", "gutted", "--invariants", "safetyInv", "--json")
	assertExitCode(t, jsonRes, 0)
	var parsed quintgate.Result
	if err := json.Unmarshal([]byte(jsonRes.stdout), &parsed); err != nil {
		t.Fatalf("unmarshal standalone quint JSON: %v\n%s", err, jsonRes.stdout)
	}
	if parsed.Outcome != model.OutcomeProven || len(parsed.ModelChanges) == 0 || !slices.Contains(parsed.Obligation.Assumptions, receipt.ModelChangedAssumption) {
		t.Fatalf("unexpected standalone quint JSON result: %+v", parsed)
	}
	testutil.CheckRepair(t, parsed, "model_changed",
		"proof quint "+model.ShellArg(filepath.Join(repo, "specs")),
		"--invariants safetyInv",
		"--repo "+model.ShellArg(repo),
	)

	// `latis verify-step` fails closed (exit 1, verdict review_required) on gutted model without --approve-model-changes.
	rcptUnapproved := filepath.Join(tmp, "unapproved.receipt.json")
	vsFail := runWithFakeQuint("verify-step", repo, "--base", "main", "--head", "gutted", "--quint-dir", "specs", "--quint-invariants", "safetyInv", "--receipt", rcptUnapproved)
	assertExitCode(t, vsFail, 1)
	if !strings.Contains(vsFail.stdout, `"review_required"`) || !strings.Contains(vsFail.stdout, `"model_changes"`) {
		t.Fatalf("expected review_required and model_changes in verify-step output:\n%s", vsFail.stdout)
	}

	// `latis verify-step --approve-model-changes` passes (exit 0), but `latis receipt verify --require-verified` still fails closed without its own --approve-model-changes.
	rcptApproved := filepath.Join(tmp, "approved.receipt.json")
	vsApproved := runWithFakeQuint("verify-step", repo, "--base", "main", "--head", "gutted", "--quint-dir", "specs", "--quint-invariants", "safetyInv", "--approve-model-changes", "--receipt", rcptApproved)
	assertExitCode(t, vsApproved, 0)

	rvReject := runWithFakeQuint("receipt", "verify", rcptApproved, "--repo", repo, "--replay", "--allow-exec", "--require-verified", "--json")
	assertExitCode(t, rvReject, 1)
	if !strings.Contains(rvReject.stdout, `"change_accepted": false`) {
		t.Fatalf("expected change_accepted=false without --approve-model-changes:\n%s", rvReject.stdout)
	}

	rvAccept := runWithFakeQuint("receipt", "verify", rcptApproved, "--repo", repo, "--replay", "--allow-exec", "--approve-model-changes", "--require-verified", "--json")
	assertExitCode(t, rvAccept, 0)
	if !strings.Contains(rvAccept.stdout, `"change_accepted": true`) {
		t.Fatalf("expected change_accepted=true with --approve-model-changes:\n%s", rvAccept.stdout)
	}
}

func TestCLIProofLeanModelChangesDisclosureAndGating(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("shell fake lake/lean requires POSIX sh")
	}

	tmp := t.TempDir()
	binDir := filepath.Join(tmp, "bin")
	libDir := filepath.Join(tmp, "lean-lib")
	for _, d := range []string{binDir, libDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	escLib := strings.ReplaceAll(libDir, "'", "'\\''")
	lakeScript := "#!/bin/sh\nif [ \"$1\" = \"env\" ] || { [ \"$1\" = \"-R\" ] && [ \"$2\" = \"env\" ]; }; then\n  printf 'LEAN_PATH=%s\\n' '" + escLib + "'\n  exit 0\nfi\nif [ \"$1\" = \"build\" ] || { [ \"$1\" = \"-R\" ] && [ \"$2\" = \"build\" ]; }; then\n  echo 'Build completed successfully.'\n  exit 0\nfi\nexit 2\n"
	leanScript := "#!/bin/sh\nif [ \"$1\" = \"--print-libdir\" ]; then\n  printf '%s\\n' '" + escLib + "'\n  exit 0\nfi\nif [ \"$1\" = \"--stdin\" ]; then\n  in=$(cat)\n  echo \"'ok' does not depend on any axioms\"\n  if printf '%s\\n' \"$in\" | grep -q 'collectAxioms'; then\n    echo 'latis-audit-complete: modules=1 declarations=2'\n  fi\n  exit 0\nfi\nexit 2\n"
	if err := os.WriteFile(filepath.Join(binDir, "lake"), []byte(lakeScript), 0o700); err != nil {
		t.Fatalf("write fake lake: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "lean"), []byte(leanScript), 0o700); err != nil {
		t.Fatalf("write fake lean: %v", err)
	}

	runWithFakeLean := func(args ...string) cliResult {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), latisBin, args...)
		cmd.Dir = tmp
		cmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) {
				t.Fatalf("exec latis %v failed unexpectedly: %v", args, err)
			}
			code = exitErr.ExitCode()
		}
		return cliResult{exitCode: code, stdout: stdout.String(), stderr: stderr.String()}
	}

	repo := filepath.Join(tmp, "lean-mc-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "formal/lakefile.lean", "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n")
	writeTestFile(t, repo, "formal/Demo.lean", "def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by decide\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "baseline lean model")

	mustGit("checkout", "-b", "weak-def")
	writeTestFile(t, repo, "formal/Demo.lean", "def IsSafe (n : Nat) : Prop := True\ntheorem ok : IsSafe 5 := by trivial\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "weaken IsSafe def")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "proof-only")
	writeTestFile(t, repo, "formal/Demo.lean", "def IsSafe (n : Nat) : Prop := n < 10\ntheorem ok : IsSafe 5 := by\n  show 5 < 10\n  decide\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "proof body edit only")
	mustGit("checkout", "main")

	// Standalone `latis proof lean` preserves PROVEN exit 0, prints warning banner, and emits model_changes[] + assumption.
	txtRes := runWithFakeLean("proof", "lean", "formal", "--repo", repo, "--base", "main", "--head", "weak-def")
	assertExitCode(t, txtRes, 0)
	if !strings.Contains(txtRes.stdout, "WARNING: Model changed since base (result covers head model only; owner review required)") ||
		!strings.Contains(txtRes.stdout, "Model changes:") ||
		!strings.Contains(txtRes.stdout, "IsSafe") {
		t.Fatalf("expected warning banner and IsSafe in standalone text output:\n%s", txtRes.stdout)
	}
	for _, want := range []string{"  Triage: model_changed\n", "  Fix: ", "  Breaks: ", "  Verify: latis proof lean "} {
		if !strings.Contains(txtRes.stdout, want) {
			t.Errorf("standalone lean text output missing %q:\n%s", want, txtRes.stdout)
		}
	}
	jsonRes := runWithFakeLean("proof", "lean", "formal", "--repo", repo, "--base", "main", "--head", "weak-def", "--json")
	assertExitCode(t, jsonRes, 0)
	var parsed lean4.Result
	if err := json.Unmarshal([]byte(jsonRes.stdout), &parsed); err != nil {
		t.Fatalf("unmarshal standalone lean JSON: %v\n%s", err, jsonRes.stdout)
	}
	if parsed.Outcome != model.OutcomeProven || len(parsed.ModelChanges) != 1 || parsed.ModelChanges[0].QualifiedName != "IsSafe" ||
		!slices.Contains(parsed.Obligation.Assumptions, receipt.ModelChangedAssumption) {
		t.Fatalf("unexpected standalone lean JSON result: %+v", parsed)
	}
	testutil.CheckRepair(t, parsed, "model_changed",
		"proof lean "+model.ShellArg(filepath.Join(repo, "formal")),
		"--repo "+model.ShellArg(repo),
	)
	if strings.Contains(parsed.Verify, "latis-proof-lean-wt-") {
		t.Fatalf("standalone lean Verify leaked detached worktree path: %q", parsed.Verify)
	}

	// Proof-body-only edit emits zero model_changes.
	cleanRes := runWithFakeLean("proof", "lean", "formal", "--repo", repo, "--base", "main", "--head", "proof-only", "--json")
	assertExitCode(t, cleanRes, 0)
	var cleanParsed lean4.Result
	if err := json.Unmarshal([]byte(cleanRes.stdout), &cleanParsed); err != nil {
		t.Fatalf("unmarshal proof-only lean JSON: %v\n%s", err, cleanRes.stdout)
	}
	if cleanParsed.Outcome != model.OutcomeProven || len(cleanParsed.ModelChanges) != 0 {
		t.Fatalf("expected clean proven result with zero model_changes on proof-only edit, got %+v", cleanParsed)
	}
	testutil.CheckRepair(t, cleanParsed, "")

	// `latis verify-step` fails closed (exit 1, review_required) on weakened def without --approve-model-changes.
	rcptUnapproved := filepath.Join(tmp, "lean-unapproved.receipt.json")
	vsFail := runWithFakeLean("verify-step", repo, "--base", "main", "--head", "weak-def", "--lean-dir", "formal", "--receipt", rcptUnapproved)
	assertExitCode(t, vsFail, 1)
	if !strings.Contains(vsFail.stdout, `"review_required"`) || !strings.Contains(vsFail.stdout, `"model_changes"`) || !strings.Contains(vsFail.stdout, `"IsSafe"`) {
		t.Fatalf("expected review_required and IsSafe model_changes in verify-step output:\n%s", vsFail.stdout)
	}

	// `latis verify-step --approve-model-changes` passes (exit 0), and signed receipt verification requires
	// explicit owner --approve-model-changes to accept.
	rcptApproved := filepath.Join(tmp, "lean-approved.receipt.json")
	vsApproved := runWithFakeLean("verify-step", repo, "--base", "main", "--head", "weak-def", "--lean-dir", "formal", "--approve-model-changes", "--receipt", rcptApproved)
	assertExitCode(t, vsApproved, 0)

	privKey := filepath.Join(tmp, "producer.key")
	pubKey := filepath.Join(tmp, "producer.pub")
	assertExitCode(t, runWithFakeLean("receipt", "keygen", "--out-private", privKey, "--out-public", pubKey), 0)
	assertExitCode(t, runWithFakeLean("receipt", "sign", "--receipt", rcptApproved, "--key", privKey), 0)

	rvReject := runWithFakeLean("receipt", "verify", rcptApproved, "--public-key", pubKey, "--repo", repo, "--require-verified", "--json")
	assertExitCode(t, rvReject, 1)
	if !strings.Contains(rvReject.stdout, `"change_accepted": false`) {
		t.Fatalf("expected change_accepted=false without --approve-model-changes:\n%s", rvReject.stdout)
	}

	rvAccept := runWithFakeLean("receipt", "verify", rcptApproved, "--public-key", pubKey, "--repo", repo, "--approve-model-changes", "--require-verified", "--json")
	assertExitCode(t, rvAccept, 0)
	if !strings.Contains(rvAccept.stdout, `"change_accepted": true`) {
		t.Fatalf("expected change_accepted=true with --approve-model-changes:\n%s", rvAccept.stdout)
	}
}
