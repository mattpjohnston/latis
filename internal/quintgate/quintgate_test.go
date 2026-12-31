package quintgate_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func mustGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Latis Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Latis Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func gitRev(t *testing.T, dir, ref string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", "-C", dir, "rev-parse", ref)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("git rev-parse %s failed: %v", ref, err)
	}
	return strings.TrimSpace(string(out))
}

func writeFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func initSpecRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	mustGit(t, dir, "init", "-b", "main")
	for rel, content := range files {
		writeFile(t, dir, rel, content)
	}
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "baseline")
	return dir
}

func writeFakeQuint(t *testing.T, script string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake quint requires POSIX sh")
	}
	binDir := t.TempDir()
	path := filepath.Join(binDir, "quint")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script+"\n"), 0o700); err != nil {
		t.Fatalf("write fake quint: %v", err)
	}
	return path
}

func TestParseSpecExtractsModuleDeclarationsAndSkipsCommentsAndStrings(t *testing.T) {
	t.Parallel()
	src := `
// line comment with val fakeInv = true
/* block comment with { unmatched and assume a = true */
module Outer::Core {
  import defs::utils.* from "./defs.qnt"
  module Inner = Base(N = 3)
  var count: int
  pure val safetyInv: bool = count >= 0
  invariant nativeSafety = count >= 0
  val invBounded = count <= 10
  val state_inv = (count != -1)
  val helperNote = "val notADecl = \"quoted \\\" brace }\" and \u0041 \u{42} \x43 \\"
  pure def clamp(x: int): int = {
    val localTmp = if (x < 0) 0 else x
    def nested(y: int): int = y
    nested(localTmp)
  }
  action step = all {
    count' = clamp(count + 1),
    helperNote == helperNote,
  }
  temporal eventuallyDone = always(safetyInv)
  assume positiveLimit = 10 > 0
}
`
	parsed, err := quintgate.ParseSpec("specs/counter.qnt", []byte(src))
	if err != nil {
		t.Fatalf("ParseSpec: %v", err)
	}

	got := make([]string, 0, len(parsed.Declarations))
	for _, d := range parsed.Declarations {
		got = append(got, string(d.Kind)+":"+d.FullName)
	}
	want := []string{
		"val:Outer::Core.safetyInv",
		"invariant:Outer::Core.nativeSafety",
		"val:Outer::Core.invBounded",
		"val:Outer::Core.state_inv",
		"val:Outer::Core.helperNote",
		"def:Outer::Core.clamp",
		"action:Outer::Core.step",
		"temporal:Outer::Core.eventuallyDone",
		"assume:Outer::Core.positiveLimit",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("declarations mismatch:\n got: %v\nwant: %v", got, want)
	}
	if !slices.Equal(parsed.Imports, []string{"./defs.qnt"}) {
		t.Fatalf("unexpected imports: %v", parsed.Imports)
	}

	// Prime operator stays separate from identifier in normalized body.
	step := parsed.Declarations[6]
	if !strings.Contains(step.BodyNormalized, "count ' = clamp ( count + 1 )") {
		t.Fatalf("unexpected step normalized body: %q", step.BodyNormalized)
	}
	if !parsed.Declarations[0].Pure || parsed.Declarations[0].TypeNormalized != "bool" {
		t.Fatalf("expected pure bool val safetyInv, got %+v", parsed.Declarations[0])
	}
}

func TestParseSpecRejectsMalformedSyntax(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		src  []byte
	}{
		{"nul_byte", []byte("module M { val x = 1\x00 }")},
		{"invalid_utf8", []byte{0xff, 0xfe}},
		{"unclosed_block_comment", []byte("/* unclosed\nmodule M {}")},
		{"unclosed_string", []byte("module M { val s = \"unterminated }")},
		{"dangling_escape_in_string", []byte("module M { val s = \"abc\\")},
		{"invalid_string_escape", []byte("module M { val s = \"\\q\" }")},
		{"truncated_unicode_escape", []byte("module M { val s = \"\\u12\" }")},
		{"invalid_hex_escape", []byte("module M { val s = \"\\xZZ\" }")},
		{"unclosed_brace", []byte("module M { val x = 1")},
		{"extra_closing_brace", []byte("module M { val x = 1 }}")},
		{"mismatched_delimiter", []byte("module M { val x = (1 + 2] }")},
		{"missing_equals", []byte("module M { val safetyInv }")},
		{"empty_body", []byte("module M { val safetyInv = }")},
		{"wildcard_non_assume", []byte("module M { val _ = true }")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := quintgate.ParseSpec("bad.qnt", tc.src); err == nil {
				t.Fatalf("ParseSpec(%s) unexpectedly succeeded", tc.name)
			}
		})
	}
}

func TestVerifyProjectGitAntiDriftPriority(t *testing.T) {
	t.Parallel()

	baseSpec := `module Spec {
  var count: int
  val safetyInv = count >= 0
  invariant nativeInv = count >= 0
  val invCap = count <= 10
  val cap_inv = count != 99
  temporal liveProp = always(count >= 0)
  assume initBound = 10 > 0
  assume _ = count >= 0
  def helper(x: int): int = x + 1
  action step = count' = helper(count)
}
`
	cases := []struct {
		name        string
		headFiles   map[string]string
		invariants  []string
		inductive   string
		wantOutcome model.CheckOutcome
		wantReason  model.ReasonCode
		wantMethod  model.EvidenceMethod
		wantCE      bool
	}{
		{
			name: "weaken_suffix_Inv_val_caught_under_no_exec",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "val safetyInv = count >= 0", "val safetyInv = count >= -1", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "weaken_native_invariant_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "invariant nativeInv = count >= 0", "invariant nativeInv = count >= -2", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "weaken_prefix_inv_val_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "val invCap = count <= 10", "val invCap = count <= 100", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "weaken_snake_inv_val_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "val cap_inv = count != 99", "val cap_inv = count != 999", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "delete_temporal_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "  temporal liveProp = always(count >= 0)\n", "", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "change_assume_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "assume initBound = 10 > 0", "assume initBound = 10 >= 0", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "change_anonymous_assume_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "assume _ = count >= 0", "assume _ = count >= -5", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "change_val_kind_to_def_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "val safetyInv = count >= 0", "def safetyInv = count >= 0", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "move_invariant_to_other_file_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt":  strings.Replace(baseSpec, "  val safetyInv = count >= 0\n", "", 1),
				"specs/Other.qnt": "module Spec {\n  var count: int\n  val safetyInv = count >= 0\n}\n",
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "duplicate_shadow_declaration_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "val safetyInv = count >= 0", "val safetyInv = count >= 0\n  val safetyInv = count >= -99", 1),
			},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "change_explicit_invariant_def_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "def helper(x: int): int = x + 1", "def helper(x: int): int = x + 2", 1),
			},
			invariants:  []string{"Spec.helper"},
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "change_inductive_invariant_caught",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "def helper(x: int): int = x + 1", "def helper(x: int): int = x + 2", 1),
			},
			inductive:   "helper",
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name:        "delete_all_qnt_files_caught",
			headFiles:   nil,
			wantOutcome: model.OutcomeDisproven,
			wantReason:  model.ReasonSpecWeakened,
			wantMethod:  model.MethodDeterministicGitTree,
			wantCE:      true,
		},
		{
			name: "action_and_helper_def_edits_allowed",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(
					strings.Replace(baseSpec, "def helper(x: int): int = x + 1", "def helper(x: int): int = x + 2", 1),
					"action step = count' = helper(count)",
					"action step = count' = helper(count + 0) // comment",
					1,
				),
			},
			wantOutcome: model.OutcomeUnknown,
			wantReason:  model.ReasonExecDisabled,
			wantMethod:  model.MethodWorkingDirCommand,
		},
		{
			name: "comment_and_whitespace_only_allowed",
			headFiles: map[string]string{
				"specs/Spec.qnt": strings.Replace(baseSpec, "count >= 0", "count   >= /* ok */ 0", 1),
			},
			wantOutcome: model.OutcomeUnknown,
			wantReason:  model.ReasonExecDisabled,
			wantMethod:  model.MethodWorkingDirCommand,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			repo := initSpecRepo(t, map[string]string{"specs/Spec.qnt": baseSpec})
			baseSHA := gitRev(t, repo, "HEAD")

			mustGit(t, repo, "checkout", "-b", "head")
			if tc.headFiles == nil {
				mustGit(t, repo, "rm", "specs/Spec.qnt")
			} else {
				for rel, content := range tc.headFiles {
					writeFile(t, repo, rel, content)
				}
				mustGit(t, repo, "add", ".")
			}
			mustGit(t, repo, "commit", "-m", tc.name)
			headSHA := gitRev(t, repo, "HEAD")

			res := quintgate.VerifyProject(t.Context(), quintgate.Options{
				RepoRoot:           repo,
				RelDir:             "specs",
				BaseSHA:            baseSHA,
				HeadSHA:            headSHA,
				Invariants:         tc.invariants,
				InductiveInvariant: tc.inductive,
				NoExec:             true,
				LookPath: func(string) (string, error) {
					t.Fatal("LookPath must not be called when NoExec is true or anti-drift fires")
					return "", nil
				},
			})
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason || res.Obligation.Method != tc.wantMethod {
				t.Fatalf("got (%s, %s, method=%s, summary=%q), want (%s, %s, %s)",
					res.Outcome, res.ReasonCode, res.Obligation.Method, res.Summary, tc.wantOutcome, tc.wantReason, tc.wantMethod)
			}
			if tc.wantCE {
				if res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator {
					t.Fatalf("expected reproducible counterexample, got %+v", res.Counterexample)
				}
			}
			if res.Obligation.Evidence.Kind != model.EvidenceSolverResult {
				t.Fatalf("unexpected evidence kind: %+v", res.Obligation)
			}
			wantTriage := "solver_unknown"
			if tc.wantReason == model.ReasonSpecWeakened {
				wantTriage = "spec_weakened"
			}
			testutil.CheckRepair(t, res, wantTriage, "proof quint "+model.ShellArg(filepath.Join(repo, "specs")), "--repo "+model.ShellArg(repo), "--base "+baseSHA, "--head "+headSHA, "--no-exec")
		})
	}
}

func TestVerifyProjectVacuityAndMissingInvariantGuards(t *testing.T) {
	t.Parallel()

	deepParens := strings.Repeat("(", 200) + "true" + strings.Repeat(")", 200)
	cases := []struct {
		name        string
		spec        string
		invariants  []string
		wantOutcome model.CheckOutcome
		wantReason  model.ReasonCode
		wantCE      bool
	}{
		{"vacuous_true_val", "module M { val safetyInv = true }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_native_invariant_true", "module M { invariant ok = true }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_parenthesized_true", "module M { val safetyInv = (( true )) }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_deep_parens_linear", "module M { val safetyInv = " + deepParens + " }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_or_tautology", "module M { val safetyInv = true or false }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_not_false", "module M { val safetyInv = not(false) }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_implies", "module M { val safetyInv = false implies true }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_iff", "module M { val safetyInv = false iff false }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"vacuous_or_eq_precedence", "module M { val safetyInv = true or false == false }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"non_vacuous_and_eq_precedence", "module M { val safetyInv = false and true == false }", nil, model.OutcomeUnknown, model.ReasonExecDisabled, false},
		{"vacuous_temporal_true", "module M { temporal prop = (true) }", nil, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"missing_explicit_invariant", "module M { val safetyInv = 1 == 1 }", []string{"doesNotExistInv"}, model.OutcomeDisproven, model.ReasonSpecWeakened, true},
		{"conjunction_with_parenthesized_true_not_vacuous", "module M { var x: int val safetyInv = (true) and (x >= 0) }", nil, model.OutcomeUnknown, model.ReasonExecDisabled, false},
		{"no_properties_selected_fails_closed", "module M { val flag = true def alwaysTrue = true }", nil, model.OutcomeUnknown, model.ReasonIncompleteInputs, false},
		{"malformed_syntax_returns_failed_certificate_invalid", "module M { val safetyInv = (1 + 2 }", nil, model.OutcomeFailed, model.ReasonCertificateInvalid, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeFile(t, dir, "Spec.qnt", tc.spec)
			res := quintgate.VerifyProject(t.Context(), quintgate.Options{
				ProjectDir: dir,
				Invariants: tc.invariants,
				NoExec:     true,
			})
			if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason {
				t.Fatalf("got (%s, %s, summary=%q), want (%s, %s)", res.Outcome, res.ReasonCode, res.Summary, tc.wantOutcome, tc.wantReason)
			}
			if tc.wantCE && (res.Counterexample == nil || !res.Counterexample.ReproducibleInEvaluator) {
				t.Fatalf("expected reproducible counterexample, got %+v", res.Counterexample)
			}
			wantTriage := "solver_unknown"
			if len(res.VacuityViolations) > 0 {
				wantTriage = "reachable_violation"
			}
			testutil.CheckRepair(t, res, wantTriage, "proof quint "+model.ShellArg(dir), "--no-exec")
			if tc.wantReason == model.ReasonIncompleteInputs && !strings.Contains(res.Fix, "input, cancellation, or checker condition") {
				t.Errorf("%s: expected incomplete_inputs advice, got %q", tc.name, res.Fix)
			}
		})
	}
}

func TestVerifyProjectRejectsSymlinksAndUnsafeImportsAndAmbiguity(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires POSIX")
	}
	dir := t.TempDir()
	outside := writeFile(t, t.TempDir(), "escape.qnt", "module M { val safetyInv = 1 == 1 }")
	if err := os.Symlink(outside, filepath.Join(dir, "escape.qnt")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	res := quintgate.VerifyProject(t.Context(), quintgate.Options{ProjectDir: dir, NoExec: true})
	if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid for symlinked .qnt, got %+v", res)
	}

	// Escaping relative import rejected before exec.
	escDir := t.TempDir()
	writeFile(t, escDir, "Spec.qnt", "module M { import other.* from \"../secret.qnt\" val safetyInv = 1 == 1 }")
	escRes := quintgate.VerifyProject(t.Context(), quintgate.Options{ProjectDir: escDir, NoExec: true})
	if escRes.Outcome != model.OutcomeFailed || escRes.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid for escaping import, got %+v", escRes)
	}

	// Malformed import from clause and record args in module instantiation must not break parsing.
	if _, err := quintgate.ParseSpec("bad-imp.qnt", []byte("module M { import a.* from \"\\q\" }")); err == nil {
		t.Fatal("expected invalid import string escape to fail parsing")
	}
	instParsed, err := quintgate.ParseSpec("inst.qnt", []byte("module M {\n  import Base(cfg = { a: 1 }) from \"./base.qnt\"\n  val safetyInv = 1 == 1\n}\n"))
	if err != nil || !slices.Equal(instParsed.Imports, []string{"./base.qnt"}) || len(instParsed.Declarations) != 1 {
		t.Fatalf("expected import with record arg to preserve import and safetyInv, got parsed=%+v err=%v", instParsed, err)
	}

	// Unbraced local val chain inside def must stay inside def without swallowing the following decl,
	// including when followed by another semicolon before the next top-level invariant.
	localParsed, err := quintgate.ParseSpec("local.qnt", []byte("module M {\n  def foo(x: int): int = val y = x + 1; y * 2\n  val safetyInv = foo(1) == 4\n}\n"))
	if err != nil || len(localParsed.Declarations) != 2 || localParsed.Declarations[1].Name != "safetyInv" {
		t.Fatalf("expected unbraced local val to keep foo and safetyInv distinct, got %+v err=%v", localParsed, err)
	}
	localSemiParsed, err := quintgate.ParseSpec("local-semi.qnt", []byte("module M {\n  def f(x: int): int = val y = x; y; val safetyInv = false\n}\n"))
	if err != nil || len(localSemiParsed.Declarations) != 2 || localSemiParsed.Declarations[1].Name != "safetyInv" {
		t.Fatalf("expected trailing semicolon after local expr not to swallow safetyInv, got %+v err=%v", localSemiParsed, err)
	}

	// Missing directory returns OutcomeError so CLI exits 2.
	missingDirRes := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: filepath.Join(t.TempDir(), "does-not-exist"),
		NoExec:     true,
	})
	if missingDirRes.Outcome != model.OutcomeError {
		t.Fatalf("expected OutcomeError for missing directory, got %+v", missingDirRes)
	}

	// Ambiguous unqualified invariant across two modules rejected fail-closed.
	ambDir := t.TempDir()
	writeFile(t, ambDir, "A.qnt", "module A { var x: int val safetyInv = x >= 0 }")
	writeFile(t, ambDir, "B.qnt", "module B { var x: int val safetyInv = x >= 0 }")
	ambRes := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: ambDir,
		Invariants: []string{"safetyInv"},
		NoExec:     true,
	})
	if ambRes.Outcome != model.OutcomeFailed || ambRes.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid for ambiguous invariant, got %+v", ambRes)
	}
}

func TestVerifyProjectInjectableQuintExec(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "Spec.qnt", "module Spec {\n  var count: int\n  val safetyInv = count >= 0\n  temporal liveProp = always(count >= 0)\n  action step = count' = count + 1\n}\n")

	// Missing quint -> unknown / checker_unavailable (environmental).
	missing := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		LookPath:   func(string) (string, error) { return "", errors.New("not found") },
	})
	if missing.Outcome != model.OutcomeUnknown || missing.ReasonCode != model.ReasonCheckerUnavailable || missing.Obligation.Method != model.MethodWorkingDirCommand {
		t.Fatalf("expected environmental checker_unavailable, got %+v", missing)
	}
	testutil.CheckRepair(t, missing, "solver_unknown", "proof quint "+model.ShellArg(dir))

	// Default property selection passes --main and explicit --invariant / --temporal inside isolated snapshot.
	var calls [][]string
	var seenWorkDir string
	defaultRun := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, workDir, _ string, args ...string) (string, error) {
			seenWorkDir = workDir
			calls = append(calls, slices.Clone(args))
			return "[ok] No violation found (12ms).", nil
		},
	})
	if defaultRun.Outcome != model.OutcomeProven || defaultRun.Obligation.Method != model.MethodWorkingDirCommand {
		t.Fatalf("expected proven environmental run, got %+v", defaultRun)
	}
	testutil.CheckRepair(t, defaultRun, "")
	if seenWorkDir == "" || seenWorkDir == dir {
		t.Fatalf("expected isolated temp snapshot dir != %q, got %q", dir, seenWorkDir)
	}
	if _, statErr := os.Stat(seenWorkDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected snapshot dir %q to be cleaned up, statErr=%v", seenWorkDir, statErr)
	}
	assertVerifyCallWithITF := func(t *testing.T, got, wantPrefix []string, wantFile string) string {
		t.Helper()
		if len(got) != len(wantPrefix)+1 {
			t.Fatalf("verify args length mismatch:\n got: %v\nwant prefix + --out-itf: %v", got, wantPrefix)
		}
		if !slices.Equal(got[:len(wantPrefix)], wantPrefix) {
			t.Fatalf("verify args prefix mismatch:\n got: %v\nwant: %v", got[:len(wantPrefix)], wantPrefix)
		}
		outFlag := got[len(wantPrefix)]
		itfPath, ok := strings.CutPrefix(outFlag, "--out-itf=")
		if !ok || filepath.Base(itfPath) != wantFile {
			t.Fatalf("expected --out-itf=.../%s, got %q", wantFile, outFlag)
		}
		return filepath.Dir(itfPath)
	}

	wantDefault := [][]string{
		{"typecheck", "Spec.qnt"},
		{"verify", "Spec.qnt", "--main=Spec", "--backend=tlc", "--temporal=liveProp"},
		{"verify", "Spec.qnt", "--main=Spec", "--invariant=safetyInv"},
	}
	if len(calls) != len(wantDefault) {
		t.Fatalf("calls mismatch:\n got: %v\nwant: %v", calls, wantDefault)
	}
	if !slices.Equal(calls[0], wantDefault[0]) {
		t.Fatalf("call[0] = %v, want %v", calls[0], wantDefault[0])
	}
	itfDir0 := assertVerifyCallWithITF(t, calls[1], wantDefault[1], "trace-0.itf.json")
	itfDir1 := assertVerifyCallWithITF(t, calls[2], wantDefault[2], "trace-1.itf.json")
	if itfDir0 == "" || itfDir0 != itfDir1 || itfDir0 == seenWorkDir || itfDir0 == dir {
		t.Fatalf("expected shared isolated itfDir != snapDir/projectDir, got %q and %q", itfDir0, itfDir1)
	}
	if _, statErr := os.Stat(itfDir0); !os.IsNotExist(statErr) {
		t.Fatalf("expected itfDir %q to be cleaned up, statErr=%v", itfDir0, statErr)
	}

	// Bounded verify ok -> proven with solver_result and honest bounded assumptions.
	calls = nil
	bounded := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		MaxSteps:   12,
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			calls = append(calls, slices.Clone(args))
			return "ok: 0 violations found", nil
		},
	})
	if bounded.Outcome != model.OutcomeProven || bounded.Obligation.Evidence.Kind != model.EvidenceSolverResult || !bounded.Obligation.Coverage.CompleteForScope {
		t.Fatalf("unexpected bounded result: %+v", bounded)
	}
	testutil.CheckRepair(t, bounded, "")
	if !slices.Contains(bounded.Obligation.Assumptions, "mode:bounded_model_check") ||
		!slices.Contains(bounded.Obligation.Assumptions, "bounded_not_unbounded_proof") ||
		!slices.Contains(bounded.Obligation.Assumptions, "max_steps:12") {
		t.Fatalf("expected honest bounded assumptions, got %v", bounded.Obligation.Assumptions)
	}
	if len(calls) != 2 {
		t.Fatalf("unexpected bounded calls: %v", calls)
	}
	boundedITFDir := assertVerifyCallWithITF(t, calls[1], []string{"verify", "Spec.qnt", "--main=Spec", "--invariant=safetyInv", "--max-steps=12"}, "trace-0.itf.json")
	if _, statErr := os.Stat(boundedITFDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected bounded itfDir %q to be cleaned up, statErr=%v", boundedITFDir, statErr)
	}

	// Inductive invariant mode records honest inductive assumption metadata.
	calls = nil
	inductive := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir:         dir,
		InductiveInvariant: "safetyInv",
		LookPath:           func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			calls = append(calls, slices.Clone(args))
			return "inductive invariant holds", nil
		},
	})
	if inductive.Outcome != model.OutcomeProven || inductive.VerificationMode != "inductive" {
		t.Fatalf("expected proven inductive result, got %+v", inductive)
	}
	testutil.CheckRepair(t, inductive, "")
	if len(calls) != 2 {
		t.Fatalf("unexpected inductive calls: %v", calls)
	}
	inductiveITFDir := assertVerifyCallWithITF(t, calls[1], []string{"verify", "Spec.qnt", "--main=Spec", "--inductive-invariant=safetyInv"}, "trace-0.itf.json")
	if _, statErr := os.Stat(inductiveITFDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected inductive itfDir %q to be cleaned up, statErr=%v", inductiveITFDir, statErr)
	}

	// Violation WITH State 0 trace sets ReproducibleInEvaluator=true.
	viol := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "[violation] Found an issue\nState 0: count = 0\nState 1: count = -1", errors.New("exit status 1")
			}
			return "typecheck ok", nil
		},
	})
	if viol.Outcome != model.OutcomeDisproven || viol.ReasonCode != model.ReasonCounterexampleFound || viol.Counterexample == nil || !viol.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected reproducible disproven trace, got %+v", viol)
	}
	testutil.CheckRepair(t, viol, "reachable_violation", "proof quint "+model.ShellArg(dir), "--invariants safetyInv")

	// Violation WITHOUT parsed state trace sets ReproducibleInEvaluator=false.
	violNoTrace := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "Invariant violated: counterexample found", nil
			}
			return "typecheck ok", nil
		},
	})
	if violNoTrace.Outcome != model.OutcomeDisproven || violNoTrace.Counterexample == nil || violNoTrace.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected non-reproducible disproven result without State 0 trace, got %+v", violNoTrace)
	}

	// Deadlock is distinguished from invariant violation.
	deadlock := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "[violation] Found a deadlock\nState 0: count = 0", errors.New("exit status 1")
			}
			return "typecheck ok", nil
		},
	})
	if deadlock.Outcome != model.OutcomeDisproven || deadlock.Counterexample == nil || deadlock.Counterexample.HeadResult != "deadlock reached" {
		t.Fatalf("expected deadlock counterexample, got %+v", deadlock)
	}
	testutil.CheckRepair(t, deadlock, "reachable_violation", "proof quint "+model.ShellArg(dir), "--invariants safetyInv")

	// Timeout/inconclusive markers fail closed EVEN on exit 0.
	exit0Timeout := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "apalache timed out", nil
			}
			return "ok", nil
		},
	})
	if exit0Timeout.Outcome != model.OutcomeUnknown || exit0Timeout.ReasonCode != model.ReasonSolverBudgetExhausted {
		t.Fatalf("expected exit-0 timeout to report solver_budget_exhausted, got %+v", exit0Timeout)
	}
	testutil.CheckRepair(t, exit0Timeout, "solver_unknown", "proof quint "+model.ShellArg(dir), "--invariants safetyInv")

	exit0Unknown := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "all done", nil
			}
			return "ok", nil
		},
	})
	if exit0Unknown.Outcome != model.OutcomeUnknown || exit0Unknown.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected unrecognized exit-0 output to fail closed as unknown/incomplete_inputs, got %+v", exit0Unknown)
	}

	// "10 violations found" and "x0 violations found" on exit 0 must NEVER match "0 violations found" as proven.
	tenViols := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "10 violations found", nil
			}
			return "ok", nil
		},
	})
	if tenViols.Outcome == model.OutcomeProven || tenViols.Outcome != model.OutcomeDisproven || tenViols.Counterexample == nil || tenViols.Counterexample.ReproducibleInEvaluator {
		t.Fatalf("expected non-reproducible disproven on '10 violations found', got %+v", tenViols)
	}
	x0Viols := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "x0 violations found", nil
			}
			return "ok", nil
		},
	})
	if x0Viols.Outcome == model.OutcomeProven || x0Viols.Outcome != model.OutcomeUnknown {
		t.Fatalf("expected unknown (never proven) on 'x0 violations found', got %+v", x0Viols)
	}

	// Inconclusive output beats violation keywords (never misclassified as disproven).
	inconclusive := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "inconclusive: unable to generate counterexample", errors.New("exit status 1")
			}
			return "ok", nil
		},
	})
	if inconclusive.Outcome != model.OutcomeUnknown || inconclusive.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected inconclusive to report unknown/incomplete_inputs, got %+v", inconclusive)
	}

	for _, fakeOut := range []string{
		"[violation] reached a deadlock\nState 0",
		"[violation] reached a deadlock\nState 0: unavailable",
		"[violation] reached a deadlock\n[State 0] {}",
	} {
		bareState0 := quintgate.VerifyProject(t.Context(), quintgate.Options{
			ProjectDir: dir,
			Invariants: []string{"safetyInv"},
			LookPath:   func(string) (string, error) { return "/fake/quint", nil },
			ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
				if args[0] == "verify" {
					return fakeOut, errors.New("exit status 1")
				}
				return "ok", nil
			},
		})
		if bareState0.Outcome != model.OutcomeDisproven || bareState0.Counterexample == nil ||
			bareState0.Counterexample.HeadResult != "deadlock reached" ||
			bareState0.Counterexample.ReproducibleInEvaluator {
			t.Fatalf("expected non-reproducible deadlock for %q, got %+v", fakeOut, bareState0)
		}
	}

	// Typecheck error -> failed / certificate_invalid.
	tcFail := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, _ ...string) (string, error) {
			return "error: QNT000 type mismatch", errors.New("exit status 1")
		},
	})
	if tcFail.Outcome != model.OutcomeFailed || tcFail.ReasonCode != model.ReasonCertificateInvalid {
		t.Fatalf("expected failed/certificate_invalid on typecheck error, got %+v", tcFail)
	}
}

func TestVerifyProjectFakeQuintExecutableScriptAndProcessGroupCleanup(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeFile(t, dir, "Spec.qnt", "module Spec { var count: int val safetyInv = count >= 0 action step = count' = count + 1 }")

	okBin := writeFakeQuint(t, `
if [ "$1" = "typecheck" ]; then
  echo "typecheck passed"
  exit 0
fi
if [ "$1" = "verify" ]; then
  echo "[ok] No violation found"
  exit 0
fi
exit 2
`)
	okRes := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: dir,
		Invariants: []string{"safetyInv"},
		MaxSteps:   5,
		LookPath:   func(string) (string, error) { return okBin, nil },
	})
	if okRes.Outcome != model.OutcomeProven || okRes.Obligation.Evidence.Kind != model.EvidenceSolverResult {
		t.Fatalf("expected proven via fake script, got %+v", okRes)
	}
}

func TestShowFileBoundedRejectsOversizedGitBlob(t *testing.T) {
	t.Parallel()
	repo := initSpecRepo(t, map[string]string{
		"specs/big.qnt": strings.Repeat("a", 1024),
	})
	_, err := gitutil.ShowFileBounded(t.Context(), repo, "HEAD", "specs/big.qnt", 128)
	if !errors.Is(err, gitutil.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got err=%v", err)
	}
}

func TestRenderTextSanitizesAndFormatsSummary(t *testing.T) {
	t.Parallel()
	out := quintgate.RenderText(quintgate.Result{
		Schema:              quintgate.SchemaVersion,
		Outcome:             model.OutcomeDisproven,
		ReasonCode:          model.ReasonSpecWeakened,
		Summary:             "weakened\x1b[31m spec",
		VerificationMode:    "bounded",
		FilesChecked:        1,
		DeclarationsChecked: 2,
		DriftViolations: []quintgate.DriftViolation{{
			Kind:          "modified",
			Name:          "Spec.safetyInv",
			DeclKind:      quintgate.DeclVal,
			BaseFile:      "Spec.qnt",
			HeadFile:      "Spec.qnt",
			BaseSignature: "= count >= 0",
			HeadSignature: "= true",
			Detail:        "expression changed",
		}},
		Counterexample: &model.Counterexample{
			ObligationID:            quintgate.AntiDriftObligationID,
			Summary:                 "Spec.safetyInv weakened",
			BaseResult:              "= count >= 0",
			HeadResult:              "= true",
			ReproducibleInEvaluator: true,
		},
	})
	if strings.Contains(out, "\x1b") {
		t.Fatalf("RenderText leaked ANSI escape sequence: %q", out)
	}
	if !strings.Contains(out, "Quint Gate: DISPROVEN") || !strings.Contains(out, "Spec.safetyInv") {
		t.Fatalf("unexpected RenderText output:\n%s", out)
	}
}

func TestVerifyProjectRepairHintsInductiveQuotingAndRenderText(t *testing.T) {
	t.Parallel()

	spec := "module Spec {\n  var count: int\n  val safetyInv = count >= 0\n  val indInv = count >= 0\n  action init = count' = 0\n  action step = count' = count + 1\n}\n"

	// Standalone path containing shell metacharacters $(id) is POSIX-quoted verbatim.
	quotedDir := filepath.Join(t.TempDir(), "specs;$(id)")
	writeFile(t, quotedDir, "Spec.qnt", spec)

	// Inductive invariant counterexample MUST emit solver_unknown (never inductive_strengthening_needed
	// or "strengthen the invariant") and advise running a bounded check from init.
	indFail := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir:         quotedDir,
		InductiveInvariant: "indInv",
		MaxSteps:           7,
		ObligationID:       "quint.inductive.check",
		LookPath:           func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				return "[violation] Found an issue\nState 0: count = -1\nState 1: count = -2", errors.New("exit status 1")
			}
			return "typecheck ok", nil
		},
	})
	if indFail.Outcome != model.OutcomeDisproven || indFail.ReasonCode != model.ReasonCounterexampleFound {
		t.Fatalf("expected disproven/counterexample_found on inductive failure, got %+v", indFail)
	}
	testutil.CheckRepair(t, indFail, "solver_unknown",
		"proof quint "+model.ShellArg(quotedDir),
		"--max-steps 7",
		"--inductive-invariant indInv",
		"--obligation-id quint.inductive.check",
	)
	if !strings.Contains(indFail.Verify, "'"+quotedDir+"'") {
		t.Fatalf("expected POSIX single-quoted $(id) path in Verify, got %q", indFail.Verify)
	}
	if !strings.Contains(indFail.Fix, "--invariants indInv in place of --inductive-invariant indInv") {
		t.Fatalf("expected inductive failure Fix to name exact flag swap, got %q", indFail.Fix)
	}
	rendered := quintgate.RenderText(indFail)
	for _, want := range []string{"  Triage: solver_unknown\n", "  Fix: ", "  Breaks: ", "  Verify: latis proof quint "} {
		if !strings.Contains(rendered, want) {
			t.Errorf("RenderText missing %q:\n%s", want, rendered)
		}
	}

	// In inductive+bounded mode, passing the inductive check and failing the bounded invariant
	// MUST classify as reachable_violation.
	indPassBoundedFail := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir:         quotedDir,
		Invariants:         []string{"safetyInv"},
		InductiveInvariant: "indInv",
		LookPath:           func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, args ...string) (string, error) {
			if args[0] == "verify" {
				if slices.Contains(args, "--inductive-invariant=indInv") {
					return "inductive invariant holds", nil
				}
				return "[violation] Found an issue\nState 0: count = 0\nState 1: count = -1", errors.New("exit status 1")
			}
			return "typecheck ok", nil
		},
	})
	if indPassBoundedFail.Outcome != model.OutcomeDisproven || indPassBoundedFail.ReasonCode != model.ReasonCounterexampleFound {
		t.Fatalf("expected disproven/counterexample_found on bounded failure, got %+v", indPassBoundedFail)
	}
	testutil.CheckRepair(t, indPassBoundedFail, "reachable_violation",
		"proof quint "+model.ShellArg(quotedDir),
		"--invariants safetyInv",
		"--inductive-invariant indInv",
	)

	// NoExec with $(id) path preserves --no-exec and quotes path safely.
	noExecQuoted := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: quotedDir,
		Invariants: []string{"safetyInv"},
		NoExec:     true,
	})
	testutil.CheckRepair(t, noExecQuoted, "solver_unknown",
		"proof quint "+model.ShellArg(quotedDir),
		"--invariants safetyInv",
		"--no-exec",
	)

	// Clean proven result emits no repair lines in RenderText and omits all 4 JSON keys.
	clean := quintgate.VerifyProject(t.Context(), quintgate.Options{
		ProjectDir: quotedDir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(_ context.Context, _, _ string, _ ...string) (string, error) {
			return "[ok] No violation found", nil
		},
	})
	testutil.CheckRepair(t, clean, "")
	cleanText := quintgate.RenderText(clean)
	for _, unwanted := range []string{"  Triage:", "  Fix:", "  Breaks:", "  Verify:"} {
		if strings.Contains(cleanText, unwanted) {
			t.Errorf("clean RenderText should omit %q:\n%s", unwanted, cleanText)
		}
	}

	// Canceled context produces incomplete_inputs advice rather than blaming syntax.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	canceledRes := quintgate.VerifyProject(canceledCtx, quintgate.Options{
		ProjectDir: quotedDir,
		Invariants: []string{"safetyInv"},
		LookPath:   func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd: func(ctx context.Context, _, _ string, _ ...string) (string, error) {
			return "", ctx.Err()
		},
	})
	if canceledRes.Outcome != model.OutcomeError || canceledRes.ReasonCode != model.ReasonIncompleteInputs {
		t.Fatalf("expected error/incomplete_inputs on canceled context, got %+v", canceledRes)
	}
	testutil.CheckRepair(t, canceledRes, "solver_unknown", "proof quint "+model.ShellArg(quotedDir), "--invariants safetyInv")
	if !strings.Contains(canceledRes.Fix, "input, cancellation, or checker condition") {
		t.Errorf("expected incomplete_inputs advice on cancellation, got %q", canceledRes.Fix)
	}
}
