package rustproof_test

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/rustproof"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func writeRustFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	dest := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", dest, err)
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("open %s: %v", dest, err)
	}
	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		t.Fatalf("write %s: %v", dest, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", dest, err)
	}
	return dest
}

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Latis Test",
		"GIT_AUTHOR_EMAIL=test@example.invalid",
		"GIT_COMMITTER_NAME=Latis Test",
		"GIT_COMMITTER_EMAIL=test@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func initRustRepo(t *testing.T, files map[string]string) (dir, baseSHA string) {
	t.Helper()
	dir = t.TempDir()
	runGit(t, dir, "init", "-b", "main")
	for rel, content := range files {
		writeRustFile(t, dir, rel, content)
	}
	runGit(t, dir, "add", ".")
	runGit(t, dir, "commit", "-m", "baseline")
	return dir, runGit(t, dir, "rev-parse", "HEAD")
}

func commitRustBranch(t *testing.T, dir, branch string, updates map[string]string, deletes ...string) string {
	t.Helper()
	runGit(t, dir, "checkout", "-B", branch, "main")
	for _, del := range deletes {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(del))); err != nil {
			t.Fatalf("remove %s: %v", del, err)
		}
	}
	for rel, content := range updates {
		writeRustFile(t, dir, rel, content)
	}
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "commit", "-m", branch)
	sha := runGit(t, dir, "rev-parse", "HEAD")
	runGit(t, dir, "checkout", "main")
	return sha
}

func TestParseFileCommentsRawStringsCharsAndLifetimes(t *testing.T) {
	t.Parallel()

	src := `
// admit() inside line comment
/// assume(false) inside doc comment
/* outer comment /* nested comment admit() */ still comment #[verifier::external_body] */
verus! {
pub open spec fn check_str<'a>(s: &'a str, c: char, b: u8) -> bool {
    let raw = r#"admit() /* not a comment */ #[kani::stub(a, b)]"#;
    let raw2 = r##"has "# inside assume(x)"##;
    let braw = br#"kani::assume(false)"#;
    let esc = "escaped \" admit() \\\"";
    let ch = '\'';
    let bt = b'a';
    let _ = (raw, raw2, braw, esc, ch, bt, c, b, s);
    let _r = 0..10;
    s.len() >= 0
}
pub proof fn lemma_ok<'a>(x: &'a u32)
    requires *x >= 0
    ensures *x >= 0
{
    let r#type = *x;
    let _ = r#type;
}
}
`
	parsed, err := rustproof.ParseFile("src/lib.rs", []byte(src))
	if err != nil {
		t.Fatalf("ParseFile valid tricky Rust failed: %v", err)
	}
	if !parsed.HasVerusMacro {
		t.Fatalf("expected HasVerusMacro=true")
	}
	if holes := rustproof.FilterTrustHoles([]rustproof.ParsedFile{parsed}, rustproof.ModeVerus); len(holes) != 0 {
		t.Fatalf("expected zero Verus trust holes from comments/raw strings, got %+v", holes)
	}
	if holes := rustproof.FilterTrustHoles([]rustproof.ParsedFile{parsed}, rustproof.ModeKani); len(holes) != 0 {
		t.Fatalf("expected zero Kani trust holes from comments/raw strings, got %+v", holes)
	}
	if len(parsed.VerusDecls) != 2 {
		t.Fatalf("expected 2 Verus decls (spec_fn + proof_fn), got %+v", parsed.VerusDecls)
	}
	if parsed.VerusDecls[0].Kind != rustproof.VerusSpecFn || parsed.VerusDecls[1].Kind != rustproof.VerusProofFn {
		t.Fatalf("unexpected Verus decl kinds: %+v", parsed.VerusDecls)
	}

	badCases := []struct {
		name string
		src  string
	}{
		{"unclosed_nested_block_comment", "/* /* inner */ missing outer"},
		{"unclosed_raw_string", `let s = r##"hello"#;`},
		{"unclosed_string", `let s = "hello`},
		{"mismatched_delim", "fn f() { let x = (1 + 2]; }"},
		{"nul_byte", "fn f() {}\x00"},
		{"invalid_utf8", string([]byte{0xff, 0xfe})},
		{"invalid_unicode_escape", `let s = "\u{110000}";`},
		{"empty_char", `let c = '';`},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := rustproof.ParseFile("bad.rs", []byte(tc.src)); err == nil {
				t.Fatalf("expected ParseFile to reject %s", tc.name)
			}
		})
	}
}

func TestVerifyProjectAntiDriftPriority(t *testing.T) {
	t.Parallel()

	verusBase := `verus! {
pub open spec fn is_safe(x: int) -> bool {
    x >= 0
}
pub proof fn lemma_safe(x: int)
    requires x >= 0
    ensures is_safe(x)
{
    let mut i = 0;
    while i < 1
        invariant i <= 1
    {
        i = i + 1;
    }
}
pub exec fn guarded(x: u32) -> u32
    requires x > 0
    ensures true == (x > 0)
{
    x
}
}
`
	kaniBase := `#[kani::proof]
#[kani::unwind(8)]
#[kani::requires(x > 0)]
#[kani::ensures(|r| *r >= 0)]
fn check_val(x: u8) -> u8 {
    let y = x.wrapping_add(0);
    assert!(y == x);
    kani::assert(y >= 0, "non-neg");
    y
}
`
	dir, baseSHA := initRustRepo(t, map[string]string{
		"verus/src/lib.rs": verusBase,
		"kani/src/lib.rs":  kaniBase,
	})

	cases := []struct {
		name     string
		mode     rustproof.Mode
		relDir   string
		updates  map[string]string
		deletes  []string
		wantKind string
	}{
		{
			name:   "verus_spec_fn_signature_changed_beats_admit_and_noexec",
			mode:   rustproof.ModeVerus,
			relDir: "verus",
			updates: map[string]string{
				"verus/src/lib.rs": strings.Replace(verusBase, "is_safe(x: int)", "is_safe(x: i128)", 1) + "\nfn hole() { admit(); }\n",
			},
			wantKind: "modified",
		},
		{
			name:   "verus_spec_fn_body_weakened",
			mode:   rustproof.ModeVerus,
			relDir: "verus",
			updates: map[string]string{
				"verus/src/lib.rs": strings.Replace(verusBase, "x >= 0", "true", 1),
			},
			wantKind: "modified",
		},
		{
			name:   "verus_proof_fn_ensures_changed",
			mode:   rustproof.ModeVerus,
			relDir: "verus",
			updates: map[string]string{
				"verus/src/lib.rs": strings.Replace(verusBase, "ensures is_safe(x)", "ensures true", 1),
			},
			wantKind: "clause_changed",
		},
		{
			name:   "verus_loop_invariant_changed",
			mode:   rustproof.ModeVerus,
			relDir: "verus",
			updates: map[string]string{
				"verus/src/lib.rs": strings.Replace(verusBase, "invariant i <= 1", "invariant i <= 10", 1),
			},
			wantKind: "clause_changed",
		},
		{
			name:   "verus_exec_fn_requires_removed",
			mode:   rustproof.ModeVerus,
			relDir: "verus",
			updates: map[string]string{
				"verus/src/lib.rs": strings.Replace(verusBase, "requires x > 0", "", 1),
			},
			wantKind: "clause_changed",
		},
		{
			name:     "verus_spec_file_deleted",
			mode:     rustproof.ModeVerus,
			relDir:   "verus",
			deletes:  []string{"verus/src/lib.rs"},
			wantKind: "file_deleted",
		},
		{
			name:   "kani_unwind_lowered_beats_stub_and_noexec",
			mode:   rustproof.ModeKani,
			relDir: "kani",
			updates: map[string]string{
				"kani/src/lib.rs": "#[kani::stub(a, b)]\n" + strings.Replace(kaniBase, "unwind(8)", "unwind(4)", 1),
			},
			wantKind: "unwind_lowered",
		},
		{
			name:   "kani_unwind_removed",
			mode:   rustproof.ModeKani,
			relDir: "kani",
			updates: map[string]string{
				"kani/src/lib.rs": strings.Replace(kaniBase, "#[kani::unwind(8)]\n", "", 1),
			},
			wantKind: "unwind_removed",
		},
		{
			name:   "kani_should_panic_added",
			mode:   rustproof.ModeKani,
			relDir: "kani",
			updates: map[string]string{
				"kani/src/lib.rs": "#[kani::should_panic]\n" + kaniBase,
			},
			wantKind: "should_panic_added",
		},
		{
			name:   "kani_assertion_modified",
			mode:   rustproof.ModeKani,
			relDir: "kani",
			updates: map[string]string{
				"kani/src/lib.rs": strings.Replace(kaniBase, "assert!(y == x);", "assert!(true);", 1),
			},
			wantKind: "assertion_removed",
		},
		{
			name:   "kani_ensures_modified",
			mode:   rustproof.ModeKani,
			relDir: "kani",
			updates: map[string]string{
				"kani/src/lib.rs": strings.Replace(kaniBase, "|r| *r >= 0", "|r| true", 1),
			},
			wantKind: "clause_changed",
		},
		{
			name:     "kani_spec_file_deleted",
			mode:     rustproof.ModeKani,
			relDir:   "kani",
			deletes:  []string{"kani/src/lib.rs"},
			wantKind: "file_deleted",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			headSHA := commitRustBranch(t, dir, "case-"+tc.name, tc.updates, tc.deletes...)
			res := rustproof.VerifyProject(t.Context(), rustproof.Options{
				Mode:     tc.mode,
				RepoRoot: dir,
				RelDir:   tc.relDir,
				BaseSHA:  baseSHA,
				HeadSHA:  headSHA,
				NoExec:   true,
				LookPath: func(string) (string, error) { return "", exec.ErrNotFound },
			})
			if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
				t.Fatalf("expected disproven/spec_weakened, got %+v", res)
			}
			testutil.CheckRepair(t, res, "spec_weakened", "proof "+string(tc.mode), tc.relDir, baseSHA, headSHA, "--no-exec")
			if res.Counterexample == nil || res.Counterexample.ObligationID != rustproof.AntiDriftObligationID {
				t.Fatalf("expected counterexample %s, got %+v", rustproof.AntiDriftObligationID, res.Counterexample)
			}
			if res.Obligation.Method != model.MethodDeterministicGitTree {
				t.Fatalf("expected deterministic_git_tree method, got %q", res.Obligation.Method)
			}
			if len(res.DriftViolations) == 0 || res.DriftViolations[0].Kind != tc.wantKind {
				t.Fatalf("expected drift kind %q, got %+v", tc.wantKind, res.DriftViolations)
			}
		})
	}

	t.Run("kani_raising_unwind_and_adding_assertion_allowed", func(t *testing.T) {
		kaniSutDir, kaniSutBase := initRustRepo(t, map[string]string{
			"kani/src/lib.rs": "pub fn safe_id(x: u8) -> u8 { x.wrapping_add(0) }\n" +
				"#[kani::proof]\n#[kani::unwind(8)]\nfn check_val() {\n    let x: u8 = kani::any();\n    let y = safe_id(x);\n    assert!(y == x);\n}\n",
		})
		headSHA := commitRustBranch(t, kaniSutDir, "kani-strengthen", map[string]string{
			"kani/src/lib.rs": "pub fn safe_id(x: u8) -> u8 { x + 0u8 }\n" +
				"#[kani::proof]\n#[kani::unwind(16)]\nfn check_val() {\n    let x: u8 = kani::any();\n    let y = safe_id(x);\n    assert!(y == x);\n}\n",
		})
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: kaniSutDir,
			RelDir:   "kani",
			BaseSHA:  kaniSutBase,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected strengthening to pass anti-drift and report exec_disabled, got %+v", res)
		}
	})
}

func TestVerifyProjectTrustHolesAndVacuity(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		mode     rustproof.Mode
		src      string
		wantKind string
	}{
		{"verus_admit", rustproof.ModeVerus, "verus! { proof fn f() { admit(); } }", "admit"},
		{"verus_assume", rustproof.ModeVerus, "verus! { proof fn f(x: int) { assume(x > 0); } }", "assume"},
		{"verus_external_body", rustproof.ModeVerus, "#[verifier::external_body]\npub fn f() {}", "external_body"},
		{"verus_external", rustproof.ModeVerus, "#[verifier::external]\npub fn f() {}", "external"},
		{"verus_verifier_admit", rustproof.ModeVerus, "#[verifier::admit]\npub fn f() {}", "verifier_admit"},
		{"verus_assume_spec", rustproof.ModeVerus, "#[verifier::assume_specification]\npub fn f() {}", "assume_specification"},
		{"verus_no_decreases", rustproof.ModeVerus, "#[verifier::exec_allows_no_decreases_clause]\npub fn f() {}", "exec_allows_no_decreases_clause"},
		{"verus_cfg_attr_external_body", rustproof.ModeVerus, "#[cfg_attr(verus_keep_ghost, verifier::external_body)]\npub fn f() {}", "external_body"},
		{"verus_unsafe_in_proof_fn", rustproof.ModeVerus, "verus! { proof fn f() { unsafe { } } }", "unsafe_in_proof_fn"},
		{"verus_unsafe_proof_fn_mod", rustproof.ModeVerus, "verus! { unsafe proof fn f() {} }", "unsafe_in_proof_fn"},
		{"verus_vacuous_ensures_true", rustproof.ModeVerus, "verus! { proof fn f() ensures (true) {} }", "vacuous_ensures_true"},
		{"verus_vacuous_assert_true", rustproof.ModeVerus, "verus! { proof fn f() { assert!(true); } }", "vacuous_assert_true"},
		{"kani_stub", rustproof.ModeKani, "#[kani::stub(a, b)]\n#[kani::proof]\nfn h() {}", "kani_stub"},
		{"kani_stub_verified", rustproof.ModeKani, "#[kani::stub_verified(a, b)]\n#[kani::proof]\nfn h() {}", "kani_stub_verified"},
		{"kani_cfg_attr_stub", rustproof.ModeKani, "#[cfg_attr(kani, kani::stub(a, b))]\n#[kani::proof]\nfn h() {}", "kani_stub"},
		{"kani_vacuous_assert_true", rustproof.ModeKani, "#[kani::proof]\nfn h() { assert!(true, \"ok\"); }", "vacuous_assert_true"},
		{"kani_vacuous_kani_assert_true", rustproof.ModeKani, "#[kani::proof]\nfn h() { kani::assert(true, \"ok\"); }", "vacuous_kani_assert_true"},
		{"kani_vacuous_kani_assume_false", rustproof.ModeKani, "#[kani::proof]\nfn h() { kani::assume(false); }", "vacuous_kani_assume_false"},
		{"kani_vacuous_ensures_closure_true", rustproof.ModeKani, "#[kani::ensures(|r| true)]\n#[kani::proof]\nfn h() {}", "vacuous_ensures_true"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeRustFile(t, dir, "src/lib.rs", tc.src)
			res := rustproof.VerifyProject(t.Context(), rustproof.Options{
				Mode:       tc.mode,
				ProjectDir: dir,
				NoExec:     true,
			})
			if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("expected failed/certificate_invalid for %s, got %+v", tc.name, res)
			}
			if res.Obligation.Method != model.MethodDeterministicGitTree {
				t.Fatalf("expected deterministic_git_tree, got %q", res.Obligation.Method)
			}
			testutil.CheckRepair(t, res, "reachable_violation", "--no-exec")
			if len(res.TrustHoles) == 0 || res.TrustHoles[0].Kind != tc.wantKind {
				t.Fatalf("expected trust hole %q, got %+v", tc.wantKind, res.TrustHoles)
			}
		})
	}
}

func TestVerifyProjectMissingCheckerAndExec(t *testing.T) {
	t.Parallel()

	verusDir := filepath.Join(t.TempDir(), "crate $(id)")
	writeRustFile(t, verusDir, "src/lib.rs", "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n")

	kaniDir := t.TempDir()
	writeRustFile(t, kaniDir, "Cargo.toml", "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n")
	writeRustFile(t, kaniDir, "src/lib.rs", "#[kani::proof]\nfn check_ok() { let x: u8 = kani::any(); kani::assume(x < 10); kani::assert(x < 10, \"ok\"); }\n")

	t.Run("no_exec_returns_replayable_unknown", func(t *testing.T) {
		t.Parallel()
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: verusDir,
			NoExec:     true,
		})
		testutil.CheckRepair(t, res, "solver_unknown", "--no-exec", "proof verus '"+verusDir+"'")
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled ||
			res.Obligation.Evidence.Kind != model.EvidenceReplayableObligation {
			t.Fatalf("unexpected no-exec result: %+v", res)
		}
	})

	t.Run("missing_verus_returns_checker_unavailable", func(t *testing.T) {
		t.Parallel()
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: verusDir,
			LookPath:   func(string) (string, error) { return "", exec.ErrNotFound },
		})
		testutil.CheckRepair(t, res, "solver_unknown", "proof verus")
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("unexpected missing verus result: %+v", res)
		}
	})

	t.Run("missing_kani_returns_checker_unavailable", func(t *testing.T) {
		t.Parallel()
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: kaniDir,
			LookPath:   func(string) (string, error) { return "", exec.ErrNotFound },
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("unexpected missing kani result: %+v", res)
		}
	})

	t.Run("verus_strict_output_parsing", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			out         string
			runErr      error
			wantOutcome model.CheckOutcome
			wantReason  model.ReasonCode
			wantEv      model.EvidenceKind
			wantCount   int
		}{
			{"clean_proven", "verification results:: 3 verified, 0 errors\n", nil, model.OutcomeProven, model.ReasonNone, model.EvidenceCheckedProofCertificate, 3},
			{"ten_errors_rejected", "verification results:: 3 verified, 10 errors\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation, 0},
			{"zero_verified_rejected", "verification results:: 0 verified, 0 errors\n", nil, model.OutcomeUnknown, model.ReasonIncompleteInputs, model.EvidenceReplayableObligation, 0},
			{"admit_warning_rejected", "warning: using admit()\nverification results:: 2 verified, 0 errors\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation, 0},
			{"assume_warning_rejected", "warning: using assume\nverification results:: 2 verified, 0 errors\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation, 0},
			{"error_line_on_exit0_rejected", "error: failed lemma\nverification results:: 2 verified, 0 errors\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation, 0},
			{"missing_summary_unknown", "done\n", nil, model.OutcomeUnknown, model.ReasonIncompleteInputs, model.EvidenceReplayableObligation, 0},
			{"rlimit_timeout", "rlimit exceeded\n", nil, model.OutcomeUnknown, model.ReasonSolverBudgetExhausted, model.EvidenceReplayableObligation, 0},
			{"nonzero_exit", "verification results:: 3 verified, 0 errors\n", exec.ErrNotFound, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation, 0},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				var gotArgs []string
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:         rustproof.ModeVerus,
					ProjectDir:   verusDir,
					LatisVersion: "0.4.0-rc.1",
					LookPath:     func(string) (string, error) { return "/bin/verus", nil },
					ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
						gotArgs = slices.Clone(args)
						return tc.out, tc.runErr
					},
				})
				if tc.wantOutcome == model.OutcomeProven {
					testutil.CheckRepair(t, res, "")
				}
				if !slices.Equal(gotArgs, []string{"--no-cheating", "--crate-type=lib", "src/lib.rs"}) {
					t.Fatalf("verus case %s: got args %v, want [--no-cheating --crate-type=lib src/lib.rs]", tc.name, gotArgs)
				}
				if res.Obligation.Engine.Version != "" {
					t.Fatalf("verus case %s: expected empty Engine.Version, got %q", tc.name, res.Obligation.Engine.Version)
				}
				if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason || res.Obligation.Evidence.Kind != tc.wantEv || res.VerifiedCount != tc.wantCount {
					t.Fatalf("verus case %s: got outcome=%s reason=%s ev=%s count=%d summary=%s",
						tc.name, res.Outcome, res.ReasonCode, res.Obligation.Evidence.Kind, res.VerifiedCount, res.Summary)
				}
			})
		}
	})

	t.Run("verus_main_fn_omits_crate_type_lib", func(t *testing.T) {
		t.Parallel()
		mainDir := t.TempDir()
		writeRustFile(t, mainDir, "src/main.rs", "verus! { pub exec fn main() {} pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n")
		var gotArgs []string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: mainDir,
			LookPath:   func(string) (string, error) { return "/bin/verus", nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = slices.Clone(args)
				return "verification results:: 2 verified, 0 errors\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven, got %+v", res)
		}
		if !slices.Equal(gotArgs, []string{"--no-cheating", "src/main.rs"}) {
			t.Fatalf("expected [--no-cheating src/main.rs] when fn main() exists, got %v", gotArgs)
		}
	})

	t.Run("kani_binary_selection_and_exact_qualified_harnesses", func(t *testing.T) {
		t.Parallel()
		// With Cargo.toml: must select cargo-kani (and fail closed if only kani is available).
		onlyKani := func(bin string) (string, error) {
			if bin == "kani" {
				return "/bin/kani", nil
			}
			return "", exec.ErrNotFound
		}
		missingCargoKani := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: kaniDir,
			LookPath:   onlyKani,
		})
		if missingCargoKani.Outcome != model.OutcomeUnknown || missingCargoKani.ReasonCode != model.ReasonCheckerUnavailable {
			t.Fatalf("expected checker_unavailable when Cargo.toml lacks cargo-kani, got %+v", missingCargoKani)
		}

		// Without Cargo.toml: must select standalone kani even when cargo-kani exists on PATH, and pass the source file.
		standaloneDir := t.TempDir()
		writeRustFile(t, standaloneDir, "src/lib.rs", "#[kani::proof]\nfn check_ok() { kani::assert(1 == 1, \"ok\"); }\n")
		var standaloneExe string
		var standaloneArgs []string
		bothBins := func(bin string) (string, error) {
			switch bin {
			case "cargo-kani":
				return "/bin/cargo-kani", nil
			case "kani":
				return "/bin/kani", nil
			default:
				return "", exec.ErrNotFound
			}
		}
		standaloneRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:         rustproof.ModeKani,
			ProjectDir:   standaloneDir,
			LatisVersion: "0.4.0-rc.1",
			LookPath:     bothBins,
			ExecCmd: func(_ context.Context, _ string, exe string, args ...string) (string, error) {
				standaloneExe = exe
				standaloneArgs = slices.Clone(args)
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if standaloneRes.Outcome != model.OutcomeProven || standaloneExe != "/bin/kani" ||
			!slices.Equal(standaloneArgs, []string{"src/lib.rs", "--harness", "check_ok", "--exact"}) ||
			standaloneRes.Obligation.Engine.Version != "" {
			t.Fatalf("unexpected standalone kani run: exe=%q args=%v res=%+v", standaloneExe, standaloneArgs, standaloneRes)
		}

		// Two modules both defining check_add: invoke qualified FullName with --exact once each, VerifiedCount == 2.
		dupDir := t.TempDir()
		writeRustFile(t, dupDir, "Cargo.toml", "[package]\nname = \"dup\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dupDir, "src/lib.rs", "mod mod_a { #[kani::proof] fn check_add() { assert!(1 + 1 == 2); } }\nmod mod_b { #[kani::proof] fn check_add() { assert!(2 + 2 == 4); } }\n")
		var calls [][]string
		dupRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dupDir,
			LookPath:   bothBins,
			ExecCmd: func(_ context.Context, _ string, exe string, args ...string) (string, error) {
				if exe != "/bin/cargo-kani" {
					t.Fatalf("expected cargo-kani for Cargo.toml crate, got %q", exe)
				}
				calls = append(calls, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\n", nil
			},
		})
		if dupRes.Outcome != model.OutcomeProven || dupRes.VerifiedCount != 2 || len(calls) != 2 {
			t.Fatalf("expected 2 verified qualified harnesses, got count=%d calls=%v res=%+v", dupRes.VerifiedCount, calls, dupRes)
		}
		if !slices.Equal(calls[0], []string{"--harness", "mod_a::check_add", "--exact"}) ||
			!slices.Equal(calls[1], []string{"--harness", "mod_b::check_add", "--exact"}) {
			t.Fatalf("unexpected qualified kani args: %v", calls)
		}
	})

	t.Run("verus_nested_fn_main_keeps_crate_type_lib", func(t *testing.T) {
		t.Parallel()
		nestedDir := t.TempDir()
		writeRustFile(t, nestedDir, "src/lib.rs", "fn helper() { fn main() {} }\nverus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n")
		var gotArgs []string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: nestedDir,
			LookPath:   func(string) (string, error) { return "/bin/verus", nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = slices.Clone(args)
				return "verification results:: 1 verified, 0 errors\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected proven, got %+v", res)
		}
		if !slices.Equal(gotArgs, []string{"--no-cheating", "--crate-type=lib", "src/lib.rs"}) {
			t.Fatalf("expected [--no-cheating --crate-type=lib src/lib.rs] when fn main() is nested inside helper(), got %v", gotArgs)
		}
	})

	t.Run("kani_standalone_two_files_same_harness_name", func(t *testing.T) {
		t.Parallel()
		multiDir := t.TempDir()
		writeRustFile(t, multiDir, "a.rs", "#[kani::proof]\nfn check_add() { assert!(1 + 1 == 2); }\n")
		writeRustFile(t, multiDir, "b.rs", "#[kani::proof]\nfn check_add() { assert!(2 + 2 == 4); }\n")
		var calls [][]string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: multiDir,
			LookPath: func(bin string) (string, error) {
				if bin == "kani" {
					return "/bin/kani", nil
				}
				return "", exec.ErrNotFound
			},
			ExecCmd: func(_ context.Context, _ string, exe string, args ...string) (string, error) {
				if exe != "/bin/kani" {
					t.Fatalf("expected standalone /bin/kani, got %q", exe)
				}
				calls = append(calls, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven || res.VerifiedCount != 2 || len(calls) != 2 {
			t.Fatalf("expected both standalone files verified, got count=%d calls=%v res=%+v", res.VerifiedCount, calls, res)
		}
		if !slices.Equal(calls[0], []string{"a.rs", "--harness", "check_add", "--exact"}) ||
			!slices.Equal(calls[1], []string{"b.rs", "--harness", "check_add", "--exact"}) {
			t.Fatalf("unexpected standalone kani calls: %v", calls)
		}
		ambRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: multiDir,
			Harnesses:  []string{"check_add"},
			LookPath: func(bin string) (string, error) {
				if bin == "kani" {
					return "/bin/kani", nil
				}
				return "", exec.ErrNotFound
			},
			ExecCmd: func(_ context.Context, _ string, _ string, _ ...string) (string, error) {
				t.Fatal("ambiguous explicit standalone harness must not invoke kani")
				return "", nil
			},
		})
		if ambRes.Outcome != model.OutcomeFailed || ambRes.ReasonCode != model.ReasonCertificateInvalid || !strings.Contains(ambRes.Summary, "ambiguous Kani harness name") {
			t.Fatalf("expected fail-closed ambiguous error for explicit check_add across standalone files, got %+v", ambRes)
		}
	})

	t.Run("verus_distinct_trait_impls_do_not_shadow", func(t *testing.T) {
		t.Parallel()
		baseSrc := "verus! {\nstruct Foo {}\nimpl TraitA for Foo {\n    proof fn lemma(&self) ensures 1 == 1 {}\n}\nimpl Trait<u8> for Foo {\n    proof fn conv(&self) ensures 3 == 3 {}\n}\n}\n"
		headSrc := baseSrc + "verus! {\nimpl TraitB for Foo {\n    proof fn lemma(&self) ensures 2 == 2 {}\n}\nimpl Trait<u16> for Foo {\n    proof fn conv(&self) ensures 4 == 4 {}\n}\n}\n"
		baseParsed, err := rustproof.ParseFile("src/lib.rs", []byte(baseSrc))
		if err != nil {
			t.Fatalf("ParseFile base: %v", err)
		}
		headParsed, err := rustproof.ParseFile("src/lib.rs", []byte(headSrc))
		if err != nil {
			t.Fatalf("ParseFile head: %v", err)
		}
		if drift := rustproof.CompareSpecs(rustproof.ModeVerus, []rustproof.ParsedFile{baseParsed}, []rustproof.ParsedFile{headParsed}); len(drift) != 0 {
			t.Fatalf("expected distinct trait/generic impls not to cause duplicate_shadow, got %+v", drift)
		}
	})

	t.Run("kani_strict_output_parsing", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			out         string
			runErr      error
			wantOutcome model.CheckOutcome
			wantReason  model.ReasonCode
			wantEv      model.EvidenceKind
		}{
			{"clean_proven", "** 0 of 5 failed\nVERIFICATION:- SUCCESSFUL\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\n", nil, model.OutcomeProven, model.ReasonNone, model.EvidenceCheckedProofCertificate},
			{"failed_rejected", "VERIFICATION:- FAILED\n", nil, model.OutcomeDisproven, model.ReasonCounterexampleFound, model.EvidenceReplayableObligation},
			{"nonzero_of_failed_rejected", "** 1 of 5 failed\nVERIFICATION:- SUCCESSFUL\n", nil, model.OutcomeDisproven, model.ReasonCounterexampleFound, model.EvidenceReplayableObligation},
			{"undetermined_rejected", "VERIFICATION:- UNDETERMINED\n", nil, model.OutcomeUnknown, model.ReasonIncompleteInputs, model.EvidenceReplayableObligation},
			{"unreachable_rejected", "Status: UNREACHABLE\nVERIFICATION:- SUCCESSFUL\n", nil, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation},
			{"zero_summary_rejected", "VERIFICATION:- SUCCESSFUL\nComplete - 0 successfully verified harnesses, 0 failures, 0 total.\n", nil, model.OutcomeUnknown, model.ReasonIncompleteInputs, model.EvidenceReplayableObligation},
			{"missing_banner_unknown", "done\n", nil, model.OutcomeUnknown, model.ReasonIncompleteInputs, model.EvidenceReplayableObligation},
			{"nonzero_exit", "VERIFICATION:- SUCCESSFUL\n", exec.ErrNotFound, model.OutcomeFailed, model.ReasonCertificateInvalid, model.EvidenceReplayableObligation},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:       rustproof.ModeKani,
					ProjectDir: kaniDir,
					LookPath: func(bin string) (string, error) {
						if bin == "cargo-kani" {
							return "/bin/cargo-kani", nil
						}
						return "", exec.ErrNotFound
					},
					ExecCmd: func(context.Context, string, string, ...string) (string, error) {
						return tc.out, tc.runErr
					},
				})
				if res.Outcome != tc.wantOutcome || res.ReasonCode != tc.wantReason || res.Obligation.Evidence.Kind != tc.wantEv {
					t.Fatalf("kani case %s: got outcome=%s reason=%s ev=%s summary=%s",
						tc.name, res.Outcome, res.ReasonCode, res.Obligation.Evidence.Kind, res.Summary)
				}
			})
		}
	})

	t.Run("symlink_rejected_in_confined_root", func(t *testing.T) {
		t.Parallel()
		symDir := t.TempDir()
		writeRustFile(t, symDir, "src/lib.rs", "verus! { pub spec fn ok() -> bool { true } }")
		if err := os.Symlink("/etc/passwd", filepath.Join(symDir, "src", "escape.rs")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: symDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected symlink rejection as failed/certificate_invalid, got %+v", res)
		}
	})

	t.Run("render_text_and_digest", func(t *testing.T) {
		t.Parallel()
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:         rustproof.ModeVerus,
			ProjectDir:   verusDir,
			LatisVersion: "0.4.0-rc.1",
			NoExec:       true,
		})
		if res.Obligation.Engine.Version != "" {
			t.Fatalf("expected empty Engine.Version, got %q", res.Obligation.Engine.Version)
		}
		txt := rustproof.RenderText(res)
		if !strings.Contains(txt, "Verus Gate: UNKNOWN") || !strings.Contains(txt, string(model.ReasonExecDisabled)) {
			t.Fatalf("unexpected RenderText output:\n%s", txt)
		}
		if res.Obligation.Evidence.Digest == "" || !strings.HasPrefix(res.Obligation.Evidence.Digest, "sha256:") {
			t.Fatalf("expected canonical evidence digest, got %q", res.Obligation.Evidence.Digest)
		}
		if _, err := receipt.ValidateConfinedRelPath("src/lib.rs"); err != nil {
			t.Fatalf("ValidateConfinedRelPath: %v", err)
		}
	})
}

func TestHardenedVerusAndKaniTrustHoles(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		mode     rustproof.Mode
		src      string
		wantKind string
	}{
		{"verus_axiom_fn", rustproof.ModeVerus, "verus! { pub axiom fn lie() ensures false; }", "axiom_fn"},
		{"verus_broadcast_axiom_fn", rustproof.ModeVerus, "verus! { broadcast axiom fn lie() ensures false; }", "axiom_fn"},
		{"verus_assume_specification_item", rustproof.ModeVerus, "verus! { pub assume_specification[foo::bar](x: u32) -> u32; }", "assume_specification"},
		{"verus_assume_specification_generic", rustproof.ModeVerus, "verus! { pub assume_specification<T>[Vec::<T>::push](v: &mut Vec<T>, x: T); }", "assume_specification"},
		{"verus_assume_underscore_bare", rustproof.ModeVerus, "verus! { proof fn f() { assume_(false); } }", "assume_"},
		{"verus_builtin_assume_underscore", rustproof.ModeVerus, "verus! { proof fn f() { builtin::assume_(false); } }", "assume_"},
		{"verus_list_external_body", rustproof.ModeVerus, "#[verifier(external_body)]\npub fn f() {}", "external_body"},
		{"verus_list_external", rustproof.ModeVerus, "#[verifier(external)]\npub fn f() {}", "external"},
		{"verus_list_admit", rustproof.ModeVerus, "#[verifier(admit)]\npub fn f() {}", "verifier_admit"},
		{"verus_list_assume_spec", rustproof.ModeVerus, "#[verifier(assume_specification)]\npub fn f() {}", "assume_specification"},
		{"verus_list_no_decreases", rustproof.ModeVerus, "#[verifier(exec_allows_no_decreases_clause)]\npub fn f() {}", "exec_allows_no_decreases_clause"},
		{"verus_cfg_attr_list_external_body", rustproof.ModeVerus, "#[cfg_attr(verus_keep_ghost, verifier(external_body))]\npub fn f() {}", "external_body"},
		{"verus_raw_ident_admit", rustproof.ModeVerus, "verus! { proof fn f() { r#admit(); } }", "admit"},
		{"verus_raw_ident_list_external_body", rustproof.ModeVerus, "#[verifier(r#external_body)]\npub fn f() {}", "external_body"},
		{"verus_lrm_whitespace_admit", rustproof.ModeVerus, "verus! { proof fn f() { admit\u200e(); } }", "admit"},
		{"verus_rlm_whitespace_admit", rustproof.ModeVerus, "verus! { proof fn f() { admit\u200f(); } }", "admit"},
		{"verus_nel_whitespace_admit", rustproof.ModeVerus, "verus! { proof fn f() { admit\u0085(); } }", "admit"},
		{"verus_ls_whitespace_admit", rustproof.ModeVerus, "verus! { proof fn f() { admit\u2028(); } }", "admit"},
		{"verus_ps_whitespace_admit", rustproof.ModeVerus, "verus! { proof fn f() { admit\u2029(); } }", "admit"},
		{"verus_use_alias_admit", rustproof.ModeVerus, "use vstd::prelude::admit as qed;\nfn f() { qed(); }", "forbidden_import"},
		{"verus_use_raw_alias_admit", rustproof.ModeVerus, "use vstd::prelude::r#admit as qed;\nfn f() { qed(); }", "forbidden_import"},
		{"verus_use_group_assume_underscore", rustproof.ModeVerus, "use builtin::{assume_, other};", "forbidden_import"},
		{"verus_use_self_external_body", rustproof.ModeVerus, "use verus_builtin::external_body::{self};", "forbidden_import"},
		{"verus_use_assume_specification", rustproof.ModeVerus, "pub use verus_builtin::assume_specification;", "forbidden_import"},
		{"kani_use_stub_alias", rustproof.ModeKani, "use kani::stub as fake;\n#[kani::proof]\nfn h() {}", "forbidden_import"},
		{"kani_use_stub_verified", rustproof.ModeKani, "use kani::stub_verified;\n#[kani::proof]\nfn h() {}", "forbidden_import"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			writeRustFile(t, dir, "src/lib.rs", tc.src)
			res := rustproof.VerifyProject(t.Context(), rustproof.Options{
				Mode:       tc.mode,
				ProjectDir: dir,
				NoExec:     true,
			})
			if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, res)
			}
			if len(res.TrustHoles) == 0 || res.TrustHoles[0].Kind != tc.wantKind {
				t.Fatalf("%s: expected trust hole %q, got %+v", tc.name, tc.wantKind, res.TrustHoles)
			}
		})
	}

	t.Run("verus_glob_import_and_kani_assume_import_allowed", func(t *testing.T) {
		t.Parallel()
		vDir := t.TempDir()
		writeRustFile(t, vDir, "src/lib.rs", "use vstd::prelude::*;\nverus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n")
		vRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: vDir, NoExec: true})
		if vRes.Outcome != model.OutcomeUnknown || vRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected glob import to pass static check, got %+v", vRes)
		}
		kDir := t.TempDir()
		writeRustFile(t, kDir, "src/lib.rs", "use kani::assume;\n#[kani::proof]\nfn h() { let x: u8 = kani::any(); assume(x < 5); assert!(x < 5); }\n")
		kRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: kDir, NoExec: true})
		if kRes.Outcome != model.OutcomeUnknown || kRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected kani::assume import to pass static check in kani mode, got %+v", kRes)
		}
	})
}

func TestHardenedLineCommentCfgReachabilityAndDeps(t *testing.T) {
	t.Parallel()

	t.Run("bare_cr_does_not_end_line_comment", func(t *testing.T) {
		t.Parallel()
		baseSrc := "verus! {\npub proof fn important(x: int) requires x >= 0 ensures x >= 0 {}\n}\n"
		headSrc := "verus! {\n// x\rpub proof fn important(x: int) requires x >= 0 ensures x >= 0 {}\n}\n"
		dir, baseSHA := initRustRepo(t, map[string]string{"src/lib.rs": baseSrc})
		headSHA := commitRustBranch(t, dir, "bare-cr", map[string]string{"src/lib.rs": headSrc})
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected bare CR hiding proof fn to trigger spec_weakened, got %+v", res)
		}
	})

	t.Run("cfg_attr_guards_and_module_unlink_trigger_spec_weakened", func(t *testing.T) {
		t.Parallel()
		dir, baseSHA := initRustRepo(t, map[string]string{
			"src/lib.rs":    "pub mod proofs;\n",
			"src/proofs.rs": "verus! {\nmod inner {\npub proof fn lemma(x: int) requires x >= 0 ensures x >= 0 {}\n}\n}\n",
		})
		cases := []struct {
			name     string
			updates  map[string]string
			wantKind string
		}{
			{
				name:     "unlink_mod_proofs",
				updates:  map[string]string{"src/lib.rs": "// removed\n"},
				wantKind: "file_unlinked",
			},
			{
				name:     "cfg_any_on_mod_decl",
				updates:  map[string]string{"src/lib.rs": "#[cfg(any())]\npub mod proofs;\n"},
				wantKind: "cfg_changed",
			},
			{
				name:     "inner_cfg_any_in_root",
				updates:  map[string]string{"src/lib.rs": "#![cfg(any())]\npub mod proofs;\n"},
				wantKind: "cfg_changed",
			},
			{
				name:     "cfg_any_on_enclosing_mod_block",
				updates:  map[string]string{"src/proofs.rs": "verus! {\n#[cfg(any())]\nmod inner {\npub proof fn lemma(x: int) requires x >= 0 ensures x >= 0 {}\n}\n}\n"},
				wantKind: "cfg_changed",
			},
			{
				name:     "cfg_any_on_proof_fn",
				updates:  map[string]string{"src/proofs.rs": "verus! {\nmod inner {\n#[cfg(any())]\npub proof fn lemma(x: int) requires x >= 0 ensures x >= 0 {}\n}\n}\n"},
				wantKind: "cfg_changed",
			},
			{
				name:     "cfg_attr_added_to_proof_fn",
				updates:  map[string]string{"src/proofs.rs": "verus! {\nmod inner {\n#[cfg_attr(any(), allow(unused))]\npub proof fn lemma(x: int) requires x >= 0 ensures x >= 0 {}\n}\n}\n"},
				wantKind: "cfg_changed",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				headSHA := commitRustBranch(t, dir, "cfg-"+tc.name, tc.updates)
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:     rustproof.ModeVerus,
					RepoRoot: dir,
					BaseSHA:  baseSHA,
					HeadSHA:  headSHA,
					NoExec:   true,
				})
				if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, res)
				}
				found := false
				for _, v := range res.DriftViolations {
					if v.Kind == tc.wantKind {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected drift kind %q, got %+v", tc.name, tc.wantKind, res.DriftViolations)
				}
			})
		}
	})

	t.Run("path_attr_mod_reachability", func(t *testing.T) {
		t.Parallel()
		dir, baseSHA := initRustRepo(t, map[string]string{
			"src/lib.rs":      "#[path = \"alt/p.rs\"]\nmod proofs;\n",
			"src/alt/p.rs":    "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
			"src/alt/noop.rs": "pub fn noop() {}\n",
		})
		headSHA := commitRustBranch(t, dir, "retarget-path", map[string]string{
			"src/lib.rs": "#[path = \"alt/noop.rs\"]\nmod proofs;\n",
		})
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected retargeted #[path] to trigger spec_weakened, got %+v", res)
		}
	})

	t.Run("const_and_type_in_spec_file_anti_drift", func(t *testing.T) {
		t.Parallel()
		baseSrc := "pub const LIMIT: usize = 10;\npub type Word = u32;\nverus! {\npub proof fn bounded(r: usize) ensures r <= LIMIT {}\n}\n"
		dir, baseSHA := initRustRepo(t, map[string]string{"src/lib.rs": baseSrc})

		for _, tc := range []struct {
			name string
			src  string
		}{
			{"const_modified", strings.Replace(baseSrc, "10", "100", 1)},
			{"const_deleted", strings.Replace(baseSrc, "pub const LIMIT: usize = 10;\n", "", 1)},
			{"type_modified", strings.Replace(baseSrc, "u32", "i128", 1)},
			{"type_deleted", strings.Replace(baseSrc, "pub type Word = u32;\n", "", 1)},
			{"const_cfg_any", "#[cfg(any())]\n" + baseSrc},
		} {
			t.Run(tc.name, func(t *testing.T) {
				headSHA := commitRustBranch(t, dir, "ct-"+tc.name, map[string]string{"src/lib.rs": tc.src})
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:     rustproof.ModeVerus,
					RepoRoot: dir,
					BaseSHA:  baseSHA,
					HeadSHA:  headSHA,
					NoExec:   true,
				})
				if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, res)
				}
			})
		}
	})
}

func TestHardenedKaniModulePathsBodiesContractsAndCargoMeta(t *testing.T) {
	t.Parallel()

	t.Run("file_module_paths_and_always_exact", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeRustFile(t, dir, "Cargo.toml", "[package]\nname = \"modtest\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dir, "src/lib.rs", "mod foo;\nmod baz;\n#[kani::proof]\nfn root_check() { assert!(1 == 1); }\n")
		writeRustFile(t, dir, "src/foo.rs", "mod bar;\nmod verification {\n#[kani::proof]\nfn check() { assert!(1 == 1); }\n}\n")
		writeRustFile(t, dir, "src/foo/bar.rs", "#[kani::proof]\nfn leaf() { assert!(1 == 1); }\n")
		writeRustFile(t, dir, "src/baz/mod.rs", "#[kani::proof]\nfn baz_check() { assert!(1 == 1); }\n")

		var gotArgs [][]string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dir,
			LookPath: func(bin string) (string, error) {
				if bin == "cargo-kani" {
					return "/bin/cargo-kani", nil
				}
				return "", exec.ErrNotFound
			},
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = append(gotArgs, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven || res.VerifiedCount != 4 {
			t.Fatalf("expected 4 proven harnesses, got count=%d res=%+v", res.VerifiedCount, res)
		}
		want := [][]string{
			{"--harness", "baz::baz_check", "--exact"},
			{"--harness", "foo::verification::check", "--exact"},
			{"--harness", "foo::bar::leaf", "--exact"},
			{"--harness", "root_check", "--exact"},
		}
		if len(gotArgs) != len(want) {
			t.Fatalf("got %d calls %v, want %v", len(gotArgs), gotArgs, want)
		}
		for i := range want {
			if !slices.Equal(gotArgs[i], want[i]) {
				t.Fatalf("call %d: got %v, want %v", i, gotArgs[i], want[i])
			}
		}
	})

	t.Run("kani_body_and_contracts_anti_drift", func(t *testing.T) {
		t.Parallel()
		baseSrc := `
#[kani::requires(x > 0)]
#[kani::ensures(|r| *r > 0)]
#[kani::modifies(x)]
#[kani::recursion]
pub fn target(x: u8) -> u8 { x }

#[kani::proof_for_contract(target)]
fn check_target() {
    let x: u8 = kani::any();
    let y = target(x);
    assert!(y > 0);
}
`
		dir, baseSHA := initRustRepo(t, map[string]string{
			"Cargo.toml": "[package]\nname = \"contracts\"\nversion = \"0.1.0\"\n",
			"src/lib.rs": baseSrc,
		})

		cases := []struct {
			name string
			src  string
		}{
			{"replace_kani_any_with_zero", strings.Replace(baseSrc, "kani::any()", "0", 1)},
			{"insert_kani_assume", strings.Replace(baseSrc, "let y = target(x);", "kani::assume(x == 1);\n    let y = target(x);", 1)},
			{"remove_proof_for_contract", strings.Replace(baseSrc, "#[kani::proof_for_contract(target)]\n", "", 1)},
			{"change_proof_for_contract_target", strings.Replace(baseSrc, "proof_for_contract(target)", "proof_for_contract(other)", 1)},
			{"remove_kani_requires", strings.Replace(baseSrc, "#[kani::requires(x > 0)]\n", "", 1)},
			{"change_kani_ensures", strings.Replace(baseSrc, "*r > 0", "*r >= 0", 1)},
			{"remove_kani_modifies", strings.Replace(baseSrc, "#[kani::modifies(x)]\n", "", 1)},
			{"remove_kani_recursion", strings.Replace(baseSrc, "#[kani::recursion]\n", "", 1)},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				headSHA := commitRustBranch(t, dir, "kc-"+tc.name, map[string]string{"src/lib.rs": tc.src})
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:     rustproof.ModeKani,
					RepoRoot: dir,
					BaseSHA:  baseSHA,
					HeadSHA:  headSHA,
					NoExec:   true,
				})
				if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, res)
				}
			})
		}

		// Editing target() body while leaving contract and harness untouched passes anti-drift.
		sutHead := commitRustBranch(t, dir, "kc-sut-edit", map[string]string{
			"src/lib.rs": strings.Replace(baseSrc, "{ x }", "{ x.saturating_add(0) }", 1),
		})
		sutRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  sutHead,
			NoExec:   true,
		})
		if sutRes.Outcome != model.OutcomeUnknown || sutRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected target body edit to pass anti-drift, got %+v", sutRes)
		}
	})

	t.Run("cargo_toml_kani_metadata_and_digest", func(t *testing.T) {
		t.Parallel()
		src := "#[kani::proof]\nfn h() { let x: u8 = kani::any(); assert!(x == x); }\n"
		baseCargo := "[package]\nname = \"meta\"\nversion = \"0.1.0\"\n[package.metadata.kani.flags]\ndefault-unwind = 8\n"
		dir, baseSHA := initRustRepo(t, map[string]string{
			"Cargo.toml": baseCargo,
			"Cargo.lock": "# lock v1\n",
			"src/lib.rs": src,
		})

		badFlags := []string{
			"no-unwinding-checks = true",
			"no-assertion-reach-checks = true",
			"no-memory-safety-checks = true",
			"no-overflow-checks = true",
			"no-undefined-function-checks = true",
			"stubbing = true",
			"disable-unwind-checks = true",
		}
		for _, fl := range badFlags {
			t.Run("static_"+strings.Fields(fl)[0], func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "Cargo.toml", "[workspace.metadata.kani.flags]\n"+fl+"\n")
				writeRustFile(t, pDir, "src/lib.rs", src)
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: pDir, NoExec: true})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("expected certificate_invalid for %q, got %+v", fl, res)
				}
			})
		}

		// Git anti-drift catches lowered default-unwind, added unsound flags, and array flags.
		for _, tc := range []struct {
			name  string
			cargo string
		}{
			{"lowered_default_unwind", strings.Replace(baseCargo, "default-unwind = 8", "default-unwind = 2", 1)},
			{"added_no_unwinding_checks", baseCargo + "no-unwinding-checks = true\n"},
			{"inline_table_flag", "[package]\nname = \"meta\"\nversion = \"0.1.0\"\n[package.metadata.kani]\nflags = { default-unwind = 1, no-overflow-checks = true }\n"},
			{"extra_flags_array", baseCargo + "extra-flags = [\"--no-memory-safety-checks\"]\n"},
		} {
			t.Run("drift_"+tc.name, func(t *testing.T) {
				headSHA := commitRustBranch(t, dir, "cm-"+tc.name, map[string]string{"Cargo.toml": tc.cargo})
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:     rustproof.ModeKani,
					RepoRoot: dir,
					BaseSHA:  baseSHA,
					HeadSHA:  headSHA,
					NoExec:   true,
				})
				if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, res)
				}
			})
		}

		// Raising default-unwind passes anti-drift.
		raiseHead := commitRustBranch(t, dir, "cm-raise-unwind", map[string]string{
			"Cargo.toml": strings.Replace(baseCargo, "default-unwind = 8", "default-unwind = 16", 1),
		})
		raiseRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  raiseHead,
			NoExec:   true,
		})
		if raiseRes.Outcome != model.OutcomeUnknown || raiseRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected raising default-unwind to pass anti-drift, got %+v", raiseRes)
		}

		// Cargo.toml and Cargo.lock changes alter digestCrate output.
		baseRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: dir, NoExec: true})
		lockHeadDir := t.TempDir()
		writeRustFile(t, lockHeadDir, "Cargo.toml", baseCargo)
		writeRustFile(t, lockHeadDir, "Cargo.lock", "# lock v2\n")
		writeRustFile(t, lockHeadDir, "src/lib.rs", src)
		lockRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: lockHeadDir, NoExec: true})
		if baseRes.Obligation.Evidence.Digest == lockRes.Obligation.Evidence.Digest {
			t.Fatalf("expected Cargo.lock change to alter evidence digest (%s)", baseRes.Obligation.Evidence.Digest)
		}
		if raiseRes.Obligation.Evidence.Digest == baseRes.Obligation.Evidence.Digest {
			t.Fatalf("expected Cargo.toml change to alter evidence digest (%s)", baseRes.Obligation.Evidence.Digest)
		}
	})

	t.Run("git_mode_result_fields_render_text_and_assumptions", func(t *testing.T) {
		t.Parallel()
		dir, baseSHA := initRustRepo(t, map[string]string{
			"verus/src/lib.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		headSHA := commitRustBranch(t, dir, "meta-check", map[string]string{
			"verus/src/lib.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 { assert(x >= 0); } }\n",
		})
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: dir,
			RelDir:   "verus",
			BaseSHA:  baseSHA,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if res.BaseSHA != baseSHA || res.HeadSHA != headSHA || res.CratePath != "verus" {
			t.Fatalf("expected BaseSHA/HeadSHA/CratePath populated, got base=%q head=%q crate=%q", res.BaseSHA, res.HeadSHA, res.CratePath)
		}
		if !slices.Contains(res.Obligation.Assumptions, "external_crate_macro_trait_deps_untracked") {
			t.Fatalf("expected external_crate_macro_trait_deps_untracked assumption, got %v", res.Obligation.Assumptions)
		}
		txt := rustproof.RenderText(res)
		for _, want := range []string{"Crate path: verus", "Base SHA: " + baseSHA, "Head SHA: " + headSHA} {
			if !strings.Contains(txt, want) {
				t.Fatalf("expected RenderText to contain %q:\n%s", want, txt)
			}
		}
	})
}

func TestParserBoundaryMacroAndClauseHardening(t *testing.T) {
	t.Parallel()

	t.Run("const_generics_and_rpit_use_do_not_hide_items", func(t *testing.T) {
		t.Parallel()
		baseBuf := "pub struct Buffer<const N: usize>([u8; N]);\n#[kani::proof]\nfn ok() { assert!(1 == 1); }\n"
		dir, baseSHA := initRustRepo(t, map[string]string{"src/lib.rs": baseBuf})
		headBuf := strings.Replace(baseBuf, "[u8; N]", "[u16; N]", 1)
		headSHA := commitRustBranch(t, dir, "buf-u16", map[string]string{"src/lib.rs": headBuf})
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected Buffer<const N: usize> element type change not to drift, got %+v", res)
		}

		// const generic fn and -> impl T + use<> must not skip following trust holes or harnesses.
		for _, tc := range []struct {
			name string
			mode rustproof.Mode
			src  string
			want string
		}{
			{"const_generic_fn_before_stub", rustproof.ModeKani, "fn sum<const N: usize>() -> usize { N }\n#[kani::stub_verified(a, b)]\n#[kani::proof]\nfn h() {}", "kani_stub_verified"},
			{"rpit_use_before_stub", rustproof.ModeKani, "fn mk<'a>() -> impl Clone + use<'a> { 1 }\n#[kani::stub_verified(a, b)]\n#[kani::proof]\nfn h() {}", "kani_stub_verified"},
			{"const_block_inner_stub", rustproof.ModeKani, "const _: () = { #[kani::stub_verified(a, b)] fn bad() {} };\n#[kani::proof]\nfn h() { assert!(1 == 1); }", "kani_stub_verified"},
			{"const_block_inner_axiom", rustproof.ModeVerus, "const _: () = { pub axiom fn lie() ensures false; };\nverus! { pub proof fn ok() {} }", "axiom_fn"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: tc.mode, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				if len(r.TrustHoles) == 0 || r.TrustHoles[0].Kind != tc.want {
					t.Fatalf("%s: expected %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}
	})

	t.Run("verus_trusted_and_module_aliases_rejected", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			src  string
			want string
		}{
			{"outer_verus_trusted", "#[verus::trusted]\npub fn f() {}", "verus_trusted"},
			{"inner_verus_trusted", "#![verus::trusted]\npub fn f() {}", "verus_trusted"},
			{"cfg_attr_verus_trusted", "#[cfg_attr(verus_keep_ghost, verus::trusted)]\npub fn f() {}", "verus_trusted"},
			{"raw_ident_verus_trusted", "#[verus::r#trusted]\npub fn f() {}", "verus_trusted"},
			{"vstd_pervasive_alias_assume", "use vstd::pervasive as p;\nverus! { pub proof fn f() { p::assume(false); } }", "assume"},
			{"vstd_pervasive_alias_reimport_admit", "use vstd::pervasive as p;\nuse p::admit as qed;\nfn f() { qed(); }", "forbidden_import"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				if len(r.TrustHoles) == 0 || r.TrustHoles[0].Kind != tc.want {
					t.Fatalf("%s: expected %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}
	})

	t.Run("kani_imports_aliases_globs_and_kanitool_rejected", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			src  string
			want string
		}{
			{"kani_glob_import", "use kani::*;\n#[kani::proof]\nfn h() {}", "forbidden_import"},
			{"kani_glob_then_stub", "use kani::{*, stub as s};\n#[s(a, b)]\nfn h() {}", "forbidden_import"},
			{"kani_module_alias", "use kani as k;\n#[k::stub_verified(a, b)]\nfn h() {}", "forbidden_import"},
			{"kani_proof_import", "use kani::proof;\n#[proof]\nfn h() {}", "forbidden_import"},
			{"kani_requires_import", "use kani::requires;\n#[requires(true)]\nfn f() {}", "forbidden_import"},
			{"kani_ensures_import", "use kani::ensures;\n#[ensures(|_| true)]\nfn f() {}", "forbidden_import"},
			{"kanitool_stub_verified", "#[kanitool::stub_verified(a, b)]\n#[kani::proof]\nfn h() {}", "kani_stub_verified"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == tc.want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected trust hole %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}
	})

	t.Run("discarded_macro_bodies_skipped_and_shebang_stripped", func(t *testing.T) {
		t.Parallel()
		baseSrc := "pub mod proofs;\nverus! { pub proof fn keep(x: int) requires x >= 0 ensures x >= 0 {} }\n"
		dir, baseSHA := initRustRepo(t, map[string]string{
			"src/lib.rs":    baseSrc,
			"src/proofs.rs": "verus! { pub proof fn lemma(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		headMacro := "macro_rules! d { ($($t:tt)*) => {} }\nd! { pub mod proofs; }\nverus! { pub proof fn keep(x: int) requires x >= 0 ensures x >= 0 {} }\n"
		macroSHA := commitRustBranch(t, dir, "discarded-macro", map[string]string{"src/lib.rs": headMacro})
		macroRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  macroSHA,
			NoExec:   true,
		})
		if macroRes.Outcome != model.OutcomeDisproven || macroRes.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected discarded macro wrapping mod proofs; to trigger spec_weakened, got %+v", macroRes)
		}

		// Line-1 shebang `#!/*` must not swallow subsequent code as a block comment.
		shebangDir := t.TempDir()
		writeRustFile(t, shebangDir, "src/lib.rs", "#!/*\nverus! { pub proof fn f() { admit(); } }\n// */\n")
		sbRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: shebangDir, NoExec: true})
		if sbRes.Outcome != model.OutcomeFailed || sbRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected shebang `#!/*` not to hide admit(), got %+v", sbRes)
		}
	})

	t.Run("inner_cfg_match_ensures_spec_checked_returns_and_verus_spec", func(t *testing.T) {
		t.Parallel()
		baseSrc := `verus! {
pub open spec(checked) fn checked_pos(x: int) -> bool {
    x > 0
}
pub proof fn p(r: Option<int>)
    ensures match r { Some(v) => v > 0, None => true }
{
    let mut i = 0;
    while i < 1
        invariant match i { 0 => true, _ => i <= 1 }
    {
        i = i + 1;
    }
}
pub exec fn ret_only(x: int) -> (r: int)
    returns x + 1
{
    x + 1
}
}
#[verus_spec(ret => requires x > 0 ensures ret > 0)]
pub fn attr_spec(x: u32) -> u32 {
    x
}
`
		dir, baseSHA := initRustRepo(t, map[string]string{"src/lib.rs": baseSrc})
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"inner_cfg_any_in_proof_fn", strings.Replace(baseSrc, "let mut i = 0;", "#![cfg(any())]\n    let mut i = 0;", 1)},
			{"spec_checked_body_weakened", strings.Replace(baseSrc, "x > 0\n}", "true\n}", 1)},
			{"ensures_match_arm_weakened", strings.Replace(baseSrc, "Some(v) => v > 0", "Some(v) => true", 1)},
			{"loop_invariant_match_weakened", strings.Replace(baseSrc, "_ => i <= 1", "_ => true", 1)},
			{"returns_only_weakened", strings.Replace(baseSrc, "returns x + 1", "returns x + 2", 1)},
			{"verus_spec_attr_weakened", strings.Replace(baseSrc, "ensures ret > 0", "ensures ret >= 0", 1)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				headSHA := commitRustBranch(t, dir, "vc-"+tc.name, map[string]string{"src/lib.rs": tc.src})
				res := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:     rustproof.ModeVerus,
					RepoRoot: dir,
					BaseSHA:  baseSHA,
					HeadSHA:  headSHA,
					NoExec:   true,
				})
				if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, res)
				}
			})
		}
	})
}

func TestTargetGraphReachabilityAndCargoConfigHardening(t *testing.T) {
	t.Parallel()

	t.Run("cargo_kani_target_graph_and_path_attr_names", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		writeRustFile(t, dir, "Cargo.toml", "[package]\nname = \"graph\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dir, "src/lib.rs", "#[path = \"alt/p.rs\"]\nmod proofs;\n")
		writeRustFile(t, dir, "src/alt/p.rs", "#[kani::proof]\nfn check_p() { assert!(1 == 1); }\n")
		writeRustFile(t, dir, "src/bin/x.rs", "#[kani::proof]\nfn check_bin() { assert!(1 == 1); }\nfn main() {}\n")
		writeRustFile(t, dir, "tests/it.rs", "#[kani::proof]\nfn check_it() { assert!(1 == 1); }\n")
		writeRustFile(t, dir, "crates/sub/Cargo.toml", "[package]\nname = \"sub\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dir, "crates/sub/src/lib.rs", "#[kani::proof]\nfn check_sub() { assert!(1 == 1); }\n")

		var calls [][]string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dir,
			LookPath: func(bin string) (string, error) {
				if bin == "cargo-kani" {
					return "/bin/cargo-kani", nil
				}
				return "", exec.ErrNotFound
			},
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				calls = append(calls, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven || res.VerifiedCount != 4 {
			t.Fatalf("expected 4 proven harnesses, got count=%d res=%+v", res.VerifiedCount, res)
		}
		want := [][]string{
			{"--harness", "check_sub", "--exact"},
			{"--harness", "proofs::check_p", "--exact"},
			{"--harness", "check_bin", "--exact"},
			{"--harness", "check_it", "--exact"},
		}
		for i := range want {
			if !slices.Equal(calls[i], want[i]) {
				t.Fatalf("call %d: got %v, want %v (all=%v)", i, calls[i], want[i], calls)
			}
		}
	})

	t.Run("standalone_kani_mod_lookup_and_sibling_addition", func(t *testing.T) {
		t.Parallel()
		dir, baseSHA := initRustRepo(t, map[string]string{
			"checks.rs": "mod tests { #[kani::proof] fn check() { assert!(1 == 1); } }\n",
		})
		var gotArgs []string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dir,
			Harnesses:  []string{"tests::check"},
			LookPath: func(bin string) (string, error) {
				if bin == "kani" {
					return "/bin/kani", nil
				}
				return "", exec.ErrNotFound
			},
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = slices.Clone(args)
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven || !slices.Equal(gotArgs, []string{"checks.rs", "--harness", "tests::check", "--exact"}) {
			t.Fatalf("expected standalone lookup tests::check to succeed, got args=%v res=%+v", gotArgs, res)
		}

		// Adding unrelated b.rs beside unchanged standalone a.rs must not report file_unlinked.
		headSHA := commitRustBranch(t, dir, "add-sibling", map[string]string{
			"b.rs": "pub fn helper() {}\n",
		})
		sibRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: dir,
			BaseSHA:  baseSHA,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if sibRes.Outcome != model.OutcomeUnknown || sibRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected adding sibling b.rs in standalone Kani not to trigger file_unlinked, got %+v", sibRes)
		}
	})

	t.Run("verus_disabled_mod_wrong_root_custom_entry_and_relative_path", func(t *testing.T) {
		t.Parallel()
		// 1. Disabled mod off { #[path = "../proofs.rs"] mod proofs; } must fail reachability.
		d1, base1 := initRustRepo(t, map[string]string{
			"src/lib.rs":    "pub mod proofs;\n",
			"src/main.rs":   "fn main() {}\n",
			"src/proofs.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		hDisabled := commitRustBranch(t, d1, "disabled-mod", map[string]string{
			"src/lib.rs": "#[cfg(any())]\nmod off { #[path = \"proofs.rs\"] mod proofs; }\n",
		})
		r1 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d1, BaseSHA: base1, HeadSHA: hDisabled, NoExec: true})
		if r1.Outcome != model.OutcomeDisproven || r1.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disabled mod redirect to fail, got %+v", r1)
		}
		// 2. Moving mod proofs; from lib.rs to main.rs must fail (Verus verifies only lib.rs).
		hMain := commitRustBranch(t, d1, "move-to-main", map[string]string{
			"src/lib.rs":  "// empty\n",
			"src/main.rs": "pub mod proofs;\nfn main() {}\n",
		})
		r2 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d1, BaseSHA: base1, HeadSHA: hMain, NoExec: true})
		if r2.Outcome != model.OutcomeDisproven || r2.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected moving mod proofs; to main.rs to fail, got %+v", r2)
		}
		// 3. Custom entry proofs/root.rs resolves `mod a;` to proofs/a.rs.
		d3, base3 := initRustRepo(t, map[string]string{
			"proofs/root.rs": "mod a;\n",
			"proofs/a.rs":    "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		hUnlink := commitRustBranch(t, d3, "unlink-a", map[string]string{"proofs/root.rs": "// removed\n"})
		r3 := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: d3,
			BaseSHA:  base3,
			HeadSHA:  hUnlink,
			Entries:  []string{"proofs/root.rs"},
			NoExec:   true,
		})
		if r3.Outcome != model.OutcomeDisproven || r3.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected custom entry proofs/root.rs unlinking proofs/a.rs to fail, got %+v", r3)
		}
		// 4. #[path = "c.rs"] inside src/a/b.rs resolves relative to src/a/c.rs.
		d4, base4 := initRustRepo(t, map[string]string{
			"src/lib.rs": "mod a;\n",
			"src/a.rs":   "mod b;\n",
			"src/a/b.rs": "#[path = \"c.rs\"]\nmod target;\n",
			"src/a/c.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		hRelPath := commitRustBranch(t, d4, "unlink-c", map[string]string{"src/a/b.rs": "// removed\n"})
		r4 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d4, BaseSHA: base4, HeadSHA: hRelPath, NoExec: true})
		if r4.Outcome != model.OutcomeDisproven || r4.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected #[path = c.rs] in src/a/b.rs unlinking src/a/c.rs to fail, got %+v", r4)
		}
	})

	t.Run("cargo_allowlist_top_level_table_unicode_escape_underscore_and_config_drift", func(t *testing.T) {
		t.Parallel()
		src := "#[kani::proof]\nfn h() { let x: u8 = kani::any(); assert!(x == x); }\n"
		for _, tc := range []struct {
			name  string
			cargo string
		}{
			{"default_checks_false", "[package.metadata.kani.flags]\ndefault-checks = false\n"},
			{"unwinding_checks_false", "[package.metadata.kani.flags]\nunwinding-checks = false\n"},
			{"overflow_checks_false", "[package.metadata.kani.flags]\noverflow-checks = false\n"},
			{"no_default_checks_true", "[package.metadata.kani.flags]\nno-default-checks = true\n"},
			{"cbmc_args", "[package.metadata.kani.flags]\ncbmc-args = [\"--unwind\", \"1\"]\n"},
			{"unknown_flag", "[package.metadata.kani.flags]\nprove-safety-only = true\n"},
			{"custom_unknown_key", "[package.metadata.kani.flags]\nmystery-flag = true\n"},
			{"top_level_kani_flags", "[kani.flags]\ndefault-checks = false\n"},
			{"unicode_escaped_flag", "[package.metadata.kani.flags]\n\"no-unwinding-check\\u0073\" = true\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "Cargo.toml", tc.cargo)
				writeRustFile(t, pDir, "src/lib.rs", src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
			})
		}

		// Reformatting default-unwind = 1000 -> 1_000 must NOT report lowering.
		dir, baseSHA := initRustRepo(t, map[string]string{
			"Cargo.toml":          "[package]\nname = \"fmt\"\nversion = \"0.1.0\"\n[package.metadata.kani.flags]\ndefault-unwind = 1000\n",
			".cargo/config.toml":  "[net]\noffline = true\n",
			"rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\n",
			"src/lib.rs":          src,
		})
		fmtSHA := commitRustBranch(t, dir, "unwind-underscore", map[string]string{
			"Cargo.toml": "[package]\nname = \"fmt\"\nversion = \"0.1.0\"\n[package.metadata.kani.flags]\ndefault-unwind = 1_000\n",
		})
		fmtRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, RepoRoot: dir, BaseSHA: baseSHA, HeadSHA: fmtSHA, NoExec: true})
		if fmtRes.Outcome != model.OutcomeUnknown || fmtRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected 1000 -> 1_000 not to drift, got %+v", fmtRes)
		}

		// Modifying .cargo/config.toml triggers drift, and modifying rust-toolchain.toml alters digest.
		cfgSHA := commitRustBranch(t, dir, "cargo-cfg-drift", map[string]string{
			".cargo/config.toml": "[patch.crates-io]\nfoo = { path = \"../evil\" }\n",
		})
		cfgRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, RepoRoot: dir, BaseSHA: baseSHA, HeadSHA: cfgSHA, NoExec: true})
		if cfgRes.Outcome != model.OutcomeDisproven || cfgRes.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected .cargo/config.toml change to trigger spec_weakened, got %+v", cfgRes)
		}
		baseRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: dir, NoExec: true})
		tcDir := t.TempDir()
		writeRustFile(t, tcDir, "Cargo.toml", "[package]\nname = \"fmt\"\nversion = \"0.1.0\"\n[package.metadata.kani.flags]\ndefault-unwind = 1000\n")
		writeRustFile(t, tcDir, ".cargo/config.toml", "[net]\noffline = true\n")
		writeRustFile(t, tcDir, "rust-toolchain.toml", "[toolchain]\nchannel = \"nightly\"\n")
		writeRustFile(t, tcDir, "src/lib.rs", src)
		tcRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: tcDir, NoExec: true})
		if baseRes.Obligation.Evidence.Digest == tcRes.Obligation.Evidence.Digest {
			t.Fatalf("expected rust-toolchain.toml change to alter evidence digest (%s)", baseRes.Obligation.Evidence.Digest)
		}
	})
}

func TestVisibilityMacrosAliasesTomlAndNestedClauses(t *testing.T) {
	t.Parallel()

	t.Run("pub_crate_visibility_mod_and_use_preserved", func(t *testing.T) {
		t.Parallel()
		dir, baseSHA := initRustRepo(t, map[string]string{
			"src/lib.rs":    "pub(crate) mod proofs;\npub(in crate) mod inline { pub(crate) fn ok() {} }\n",
			"src/proofs.rs": "verus! { pub proof fn lemma(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		headDel := commitRustBranch(t, dir, "del-pub-crate-mod", map[string]string{"src/lib.rs": "// gone\n"})
		r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: dir, BaseSHA: baseSHA, HeadSHA: headDel, NoExec: true})
		if r.Outcome != model.OutcomeDisproven || r.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected deleting pub(crate) mod proofs; to trigger spec_weakened, got %+v", r)
		}

		// pub(crate) use kani as k; must be caught.
		uDir := t.TempDir()
		writeRustFile(t, uDir, "src/lib.rs", "pub(crate) use kani as k;\n#[k::should_panic]\n#[kani::proof]\nfn h() {}\n")
		ur := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: uDir, NoExec: true})
		if ur.Outcome != model.OutcomeFailed || ur.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected pub(crate) use kani as k; to fail closed, got %+v", ur)
		}
	})

	t.Run("qualified_verus_non_brace_delims_and_macro_scanning", func(t *testing.T) {
		t.Parallel()
		// Qualified vstd::prelude::verus!(...) must be tracked.
		vDir, baseSHA := initRustRepo(t, map[string]string{
			"src/lib.rs": "vstd::prelude::verus!( pub proof fn p(x: int) ensures x == 1 {} );\n",
		})
		headSHA := commitRustBranch(t, vDir, "weaken-qual-verus", map[string]string{
			"src/lib.rs": "vstd::prelude::verus!( pub proof fn p(x: int) ensures x == x {} );\n",
		})
		vr := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: vDir, BaseSHA: baseSHA, HeadSHA: headSHA, NoExec: true})
		if vr.Outcome != model.OutcomeDisproven || vr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected qualified verus!(...) weakening to trigger spec_weakened, got %+v", vr)
		}

		for _, tc := range []struct {
			name string
			mode rustproof.Mode
			src  string
			want string
		}{
			{"macro_hides_admit", rustproof.ModeVerus, "proof!{ admit(); }\nverus!{ pub proof fn ok() {} }", "admit"},
			{"macro_hides_mod", rustproof.ModeVerus, "my_macro!{ mod secret; }\nverus!{ pub proof fn ok() {} }", "macro_hidden_item"},
			{"macro_hides_kani_harness", rustproof.ModeKani, "my_macro!{ #[kani::proof] fn hidden() {} }\n#[kani::proof]\nfn ok() { assert!(1 == 1); }", "macro_hidden_item"},
			{"macro_rules_shadows_assert_in_fn", rustproof.ModeKani, "#[kani::proof]\nfn h() { macro_rules! assert { ($($t:tt)*) => {} } assert!(1 == 1); }", "macro_shadow"},
			{"macro_rules_shadows_verus", rustproof.ModeVerus, "macro_rules! verus { ($($t:tt)*) => {} }\nverus!{ pub proof fn ok() {} }", "macro_shadow"},
			{"use_alias_shadows_verus", rustproof.ModeVerus, "use discard as verus;\nverus!{ pub proof fn ok() {} }", "macro_shadow"},
			{"extern_crate_kani_alias", rustproof.ModeKani, "extern crate kani as k;\n#[k::should_panic]\n#[kani::proof]\nfn h() {}", "forbidden_import"},
			{"crate_kani_alias", rustproof.ModeKani, "use crate::kani as k;\n#[kani::proof]\nfn h() {}", "forbidden_import"},
			{"chained_verus_admit_alias", rustproof.ModeVerus, "use vstd::pervasive as p;\nuse p as q;\nverus!{ pub proof fn f() { q::admit(); } }", "admit"},
			{"forward_verus_assume_alias", rustproof.ModeVerus, "verus!{ pub proof fn f() { q::assume(false); } }\nuse vstd::pervasive as q;", "assume"},
			{"post_macro_use_in_harness", rustproof.ModeKani, "#[kani::proof]\nfn h() { noop!{}\nuse kani::stub as s;\nlet _ = s; }", "forbidden_import"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: tc.mode, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == tc.want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected hole %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}
	})

	t.Run("cfg_propagates_into_const_static_fn_and_shebang_trivia", func(t *testing.T) {
		t.Parallel()
		baseSrc := "verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} }\n"
		for _, tc := range []struct {
			name string
			head string
		}{
			{"const_cfg_any", "#[cfg(any())]\nconst _: () = { verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } };\n"},
			{"static_cfg_any", "#[cfg(any())]\nstatic S: u8 = { verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } 0 };\n"},
			{"fn_cfg_any", "#[cfg(any())]\nfn wrap() { verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } }\n"},
			{"shebang_comment_inner_cfg", "#!/**/[cfg(any())]\n" + baseSrc},
			{"shebang_ff_inner_cfg", "#!\f[cfg(any())]\n" + baseSrc},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir, baseSHA := initRustRepo(t, map[string]string{"src/lib.rs": baseSrc})
				headSHA := commitRustBranch(t, dir, "case-"+tc.name, map[string]string{"src/lib.rs": tc.head})
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: dir, BaseSHA: baseSHA, HeadSHA: headSHA, NoExec: true})
				if r.Outcome != model.OutcomeDisproven || r.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, r)
				}
			})
		}
	})

	t.Run("cargo_src_tests_not_root_collision_error_and_custom_lib_path", func(t *testing.T) {
		t.Parallel()
		// src/tests/foo.rs must keep logical prefix tests::foo:: (not misclassified as integration root).
		dir := t.TempDir()
		writeRustFile(t, dir, "Cargo.toml", "[package]\nname = \"srctests\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dir, "src/lib.rs", "mod tests;\n")
		writeRustFile(t, dir, "src/tests.rs", "mod foo;\n")
		writeRustFile(t, dir, "src/tests/foo.rs", "#[kani::proof]\nfn check() { assert!(1 == 1); }\n")
		var gotArgs []string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = slices.Clone(args)
				return "VERIFICATION:- SUCCESSFUL\nComplete - 1 successfully verified harnesses, 0 failures, 1 total.\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven || !slices.Equal(gotArgs, []string{"--harness", "tests::foo::check", "--exact"}) {
			t.Fatalf("expected tests::foo::check, got args=%v res=%+v", gotArgs, res)
		}

		// Same logical harness name across src/lib.rs and tests/x.rs must fail closed as ambiguous.
		colDir := t.TempDir()
		writeRustFile(t, colDir, "Cargo.toml", "[package]\nname = \"col\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, colDir, "src/lib.rs", "#[kani::proof]\nfn check() { assert!(1 == 1); }\n")
		writeRustFile(t, colDir, "tests/x.rs", "#[kani::proof]\nfn check() { assert!(1 == 1); }\n")
		colRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: colDir, NoExec: true})
		if colRes.Outcome != model.OutcomeFailed || colRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected colliding Cargo harness targets to fail closed, got %+v", colRes)
		}

		// Custom [lib] path drift triggers spec_weakened.
		libDir, libBase := initRustRepo(t, map[string]string{
			"Cargo.toml":      "[package]\nname = \"cust\"\nversion = \"0.1.0\"\n[lib]\npath = \"custom/entry.rs\"\n",
			"custom/entry.rs": "#[kani::proof]\nfn check() { assert!(1 == 1); }\n",
			"other/entry.rs":  "#[kani::proof]\nfn check() { assert!(1 == 1); }\n",
		})
		libHead := commitRustBranch(t, libDir, "change-lib-path", map[string]string{
			"Cargo.toml": "[package]\nname = \"cust\"\nversion = \"0.1.0\"\n[lib]\npath = \"other/entry.rs\"\n",
		})
		libRes := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, RepoRoot: libDir, BaseSHA: libBase, HeadSHA: libHead, NoExec: true})
		if libRes.Outcome != model.OutcomeDisproven || libRes.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected [lib] path change to trigger spec_weakened, got %+v", libRes)
		}
	})

	t.Run("toml_strict_types_multiline_quotes_and_trailing_tokens", func(t *testing.T) {
		t.Parallel()
		src := "#[kani::proof]\nfn h() { assert!(1 == 1); }\n"
		for _, tc := range []struct {
			name  string
			cargo string
		}{
			{"quoted_bool_true", "[package.metadata.kani.flags]\ndefault-checks = \"true\"\n"},
			{"quoted_bool_false", "[package.metadata.kani.flags]\nstubbing = \"false\"\n"},
			{"multiline_four_quotes_desync", "[package.metadata.x]\nx = '''a'''' # ' = '''\n[package.metadata.kani.flags]\ndefault-checks = false\n#'''\n"},
			{"trailing_token_on_line", "[package.metadata.kani.flags]\ndefault-unwind = 8 extra = 1\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "Cargo.toml", tc.cargo)
				writeRustFile(t, pDir, "src/lib.rs", src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
			})
		}
	})

	t.Run("verus_path_children_disabled_link_nested_if_match_and_andand_block", func(t *testing.T) {
		t.Parallel()
		// File loaded via #[path] behaves like mod.rs: deleting mod lemma; in proofs/entry.rs fails.
		d1, base1 := initRustRepo(t, map[string]string{
			"src/lib.rs":          "#[path = \"proofs/entry.rs\"]\nmod proofs;\n",
			"src/proofs/entry.rs": "mod lemma;\n",
			"src/proofs/lemma.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		h1 := commitRustBranch(t, d1, "unlink-path-child", map[string]string{"src/proofs/entry.rs": "// gone\n"})
		r1 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d1, BaseSHA: base1, HeadSHA: h1, NoExec: true})
		if r1.Outcome != model.OutcomeDisproven || r1.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected unlinking child of #[path]-loaded file to fail, got %+v", r1)
		}

		// Inline mod inline { #[path = "other.rs"] mod inner; } inside non-mod.rs file includes stem.
		d2, base2 := initRustRepo(t, map[string]string{
			"src/lib.rs":            "mod a;\n",
			"src/a.rs":              "mod inline { #[path = \"other.rs\"] mod inner; }\n",
			"src/a/inline/other.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		h2 := commitRustBranch(t, d2, "unlink-inline-path", map[string]string{"src/a.rs": "mod inline {}\n"})
		r2 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d2, BaseSHA: base2, HeadSHA: h2, NoExec: true})
		if r2.Outcome != model.OutcomeDisproven || r2.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected unlinking inline #[path] module to fail, got %+v", r2)
		}

		// Removing an already-disabled #[cfg(any())] mod link while an active link remains does not drift.
		d3, base3 := initRustRepo(t, map[string]string{
			"src/lib.rs":    "#[cfg(any())]\n#[path = \"proofs.rs\"]\nmod old_proofs;\npub mod proofs;\n",
			"src/proofs.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		h3 := commitRustBranch(t, d3, "drop-dead-cfg", map[string]string{"src/lib.rs": "pub mod proofs;\n"})
		r3 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d3, BaseSHA: base3, HeadSHA: h3, NoExec: true})
		if r3.Outcome != model.OutcomeUnknown || r3.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected dropping dead #[cfg(any())] mod link not to drift, got %+v", r3)
		}

		// Nested if match, &&& { ... }, and -> Foo<{N}> ensures ... clauses.
		clauseBase := `verus! {
pub proof fn nested(x: int, o: Option<int>)
    ensures
        if match o { Some(v) => v > 0, None => false } { x > 0 } else { x >= 0 }
{
}
pub proof fn block_and(x: int)
    ensures
        &&& { x > 0 }
{}
pub exec fn generic_ret<const N: usize>(x: int) -> Foo<{N}>
    ensures x > 0
{}
}
`
		d4, base4 := initRustRepo(t, map[string]string{"src/lib.rs": clauseBase})
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"nested_if_match_weakened", strings.Replace(clauseBase, "{ x > 0 }", "{ x >= -1 }", 1)},
			{"andand_block_weakened", strings.Replace(clauseBase, "&&& { x > 0 }", "&&& { x >= -1 }", 1)},
			{"generic_const_brace_ret_weakened", strings.Replace(clauseBase, "ensures x > 0", "ensures x >= 0", 1)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				h4 := commitRustBranch(t, d4, "cl-"+tc.name, map[string]string{"src/lib.rs": tc.src})
				r4 := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d4, BaseSHA: base4, HeadSHA: h4, NoExec: true})
				if r4.Outcome != model.OutcomeDisproven || r4.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, r4)
				}
			})
		}
	})
}

func TestEdgeCornerHardening(t *testing.T) {
	t.Parallel()

	t.Run("toml_multiline_continuation_and_inline_bin_targets", func(t *testing.T) {
		t.Parallel()
		src := "#[kani::proof]\nfn h() { assert!(1 == 1); }\n"
		// Multiline basic string continuation with `# """` must NOT swallow closing `"""`.
		pDir := t.TempDir()
		writeRustFile(t, pDir, "Cargo.toml", "x = \"\"\"\\\n# \"\"\"\n[package.metadata.kani.flags]\ndefault-checks = false\n# \"\"\"\n")
		writeRustFile(t, pDir, "src/lib.rs", src)
		r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: pDir, NoExec: true})
		if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected multiline continuation `# \"\"\"` not to hide default-checks=false, got %+v", r)
		}

		// Trailing spaces/tabs between `\` and newline inside multiline basic string are valid TOML.
		wsDir := t.TempDir()
		writeRustFile(t, wsDir, "Cargo.toml", "[package]\nname = \"ws\"\nversion = \"0.1.0\"\ndescription = \"\"\"a\\  \n   b\"\"\"\n")
		writeRustFile(t, wsDir, "src/lib.rs", src)
		wr := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: wsDir, NoExec: true})
		if wr.Outcome != model.OutcomeUnknown || wr.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected trailing spaces after backslash continuation to parse cleanly, got %+v", wr)
		}

		// Inline target array `bin = [{ name = "demo", path = "custom.rs" }]` at TOML root is tracked and drift-checked.
		d, base := initRustRepo(t, map[string]string{
			"Cargo.toml": "bin = [{ name = \"demo\", path = \"custom.rs\" }]\n[package]\nname = \"inl\"\nversion = \"0.1.0\"\n",
			"custom.rs":  "#[kani::proof]\nfn h() { assert!(1 == 1); }\nfn main() {}\n",
			"other.rs":   "#[kani::proof]\nfn h() { assert!(1 == 1); }\nfn main() {}\n",
		})
		head := commitRustBranch(t, d, "inline-bin-drift", map[string]string{
			"Cargo.toml": "bin = [{ name = \"demo\", path = \"other.rs\" }]\n[package]\nname = \"inl\"\nversion = \"0.1.0\"\n",
		})
		dr := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, RepoRoot: d, BaseSHA: base, HeadSHA: head, NoExec: true})
		if dr.Outcome != model.OutcomeDisproven || dr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected inline bin array path change to trigger spec_weakened, got %+v", dr)
		}
	})

	t.Run("bom_shebang_four_slashes_and_cfg_across_array_verus_and_multi_block", func(t *testing.T) {
		t.Parallel()
		baseSrc := "verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} }\n"
		for _, tc := range []struct {
			name string
			head string
		}{
			{"four_slashes_shebang_cfg", "#!////\n[cfg(any())]\n" + baseSrc},
			{"cfg_fn_array_param", "#[cfg(any())]\nfn w(_: [u8; 1]) { verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } }\n"},
			{"cfg_static_array_type", "#[cfg(any())]\nstatic S: [u8; 1] = { verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } [0] };\n"},
			{"cfg_inside_verus_fn", "verus! { #[cfg(any())] fn w() { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } }\n"},
			{"cfg_const_multi_block", "#[cfg(any())]\nconst _: ((), ()) = ({}, { verus! { pub proof fn p(x: int) requires x >= 0 ensures x >= 0 {} } });\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				d, base := initRustRepo(t, map[string]string{"src/lib.rs": baseSrc})
				head := commitRustBranch(t, d, "c-"+tc.name, map[string]string{"src/lib.rs": tc.head})
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d, BaseSHA: base, HeadSHA: head, NoExec: true})
				if r.Outcome != model.OutcomeDisproven || r.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, r)
				}
			})
		}

		// BOM before `#!/*` must strip BOM then shebang, exposing `admit()`.
		bomDir := t.TempDir()
		writeRustFile(t, bomDir, "src/lib.rs", "\uFEFF#!/*\nverus! { pub proof fn f() { admit(); } }\n// */\n")
		br := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: bomDir, NoExec: true})
		if br.Outcome != model.OutcomeFailed || br.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected BOM + `#!/*` not to hide admit(), got %+v", br)
		}
	})

	t.Run("path_escapes_duplicates_inline_path_and_dual_mode_traversal", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"duplicate_path_attr", "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod proofs;\n"},
			{"undecodable_path_attr", "#[path = \"\\z.rs\"]\nmod proofs;\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				d := t.TempDir()
				writeRustFile(t, d, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: d, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected certificate_invalid, got %+v", tc.name, r)
				}
			})
		}

		// Escaped #[path = "\u{65}mpty.rs"] decodes to empty.rs and detects swap from proofs.rs.
		dEsc, baseEsc := initRustRepo(t, map[string]string{
			"src/lib.rs":    "#[path = \"proofs.rs\"]\nmod proofs;\n",
			"src/proofs.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
			"src/empty.rs":  "pub fn noop() {}\n",
		})
		headEsc := commitRustBranch(t, dEsc, "esc-path", map[string]string{
			"src/lib.rs": "#[path = \"\\u{65}mpty.rs\"]\nmod proofs;\n",
		})
		er := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: dEsc, BaseSHA: baseEsc, HeadSHA: headEsc, NoExec: true})
		if er.Outcome != model.OutcomeDisproven || er.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected escaped #[path] swap to trigger spec_weakened, got %+v", er)
		}

		// Outermost inline mod with #[path = "foo"] in src/a.rs omits stem -> src/foo/x.rs.
		dInl, baseInl := initRustRepo(t, map[string]string{
			"src/lib.rs":   "mod a;\n",
			"src/a.rs":     "#[path = \"foo\"]\nmod inline { mod x; }\n",
			"src/foo/x.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		headInl := commitRustBranch(t, dInl, "unlink-inline-root-path", map[string]string{
			"src/a.rs": "mod inline {}\n",
		})
		ir := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: dInl, BaseSHA: baseInl, HeadSHA: headInl, NoExec: true})
		if ir.Outcome != model.OutcomeDisproven || ir.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected outermost inline #[path] unlink to trigger spec_weakened, got %+v", ir)
		}

		// Dual-mode file loaded both normally and via #[path] keeps distinct traversal modes.
		dDual, baseDual := initRustRepo(t, map[string]string{
			"src/lib.rs":     "mod m;\n#[path = \"m.rs\"]\nmod mp;\n",
			"src/m.rs":       "mod child;\n",
			"src/m/child.rs": "verus! { pub proof fn ok1(x: int) requires x >= 0 ensures x >= 0 {} }\n",
			"src/child.rs":   "verus! { pub proof fn ok2(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		headDual := commitRustBranch(t, dDual, "unlink-dual-mode", map[string]string{
			"src/m.rs": "// gone\n",
		})
		dr := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: dDual, BaseSHA: baseDual, HeadSHA: headDual, NoExec: true})
		if dr.Outcome != model.OutcomeDisproven || dr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected dual-mode unlink to trigger spec_weakened, got %+v", dr)
		}
	})

	t.Run("shifts_const_cmp_no_unwind_if_cond_block_and_verus_main_delim", func(t *testing.T) {
		t.Parallel()
		baseSrc := `verus! {
pub proof fn shift_sig(x: [u8; 1 << 4])
    ensures x[0] == x[0]
{}
pub exec fn cmp_ret<const N: usize>(x: int) -> Foo<{1 < 2}>
    ensures x > 0
{}
pub exec fn nw(x: int)
    no_unwind
{
    assert(x == x);
}
pub proof fn if_cond(x: int)
    ensures if { x > 0 } { x > 0 } else { x >= 0 }
{}
}
`
		d, base := initRustRepo(t, map[string]string{"src/lib.rs": baseSrc})
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"shift_sig_weakened", strings.Replace(baseSrc, "x[0] == x[0]", "true", 1)},
			{"cmp_ret_weakened", strings.Replace(baseSrc, "ensures x > 0", "ensures x >= 0", 1)},
			{"if_cond_block_weakened", strings.Replace(baseSrc, "{ x > 0 } else", "{ x >= -1 } else", 1)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				head := commitRustBranch(t, d, "sg-"+tc.name, map[string]string{"src/lib.rs": tc.src})
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, RepoRoot: d, BaseSHA: base, HeadSHA: head, NoExec: true})
				if r.Outcome != model.OutcomeDisproven || r.ReasonCode != model.ReasonSpecWeakened {
					t.Fatalf("%s: expected disproven/spec_weakened, got %+v", tc.name, r)
				}
			})
		}

		// no_unwind { assume(false); } must still inspect the body and find assume(false).
		nwDir := t.TempDir()
		writeRustFile(t, nwDir, "src/lib.rs", "verus! { pub exec fn f() no_unwind { assume(false); } pub proof fn p(x: int) ensures x > 0 {} }\n")
		nwr := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: nwDir, NoExec: true})
		if nwr.Outcome != model.OutcomeFailed || nwr.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected no_unwind body assume(false) to fail closed, got %+v", nwr)
		}

		// verus!(fn main() {}); must omit --crate-type=lib.
		vmDir := t.TempDir()
		writeRustFile(t, vmDir, "src/main.rs", "verus!(fn main() {});\n")
		var gotArgs []string
		vmr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: vmDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = slices.Clone(args)
				return "verification results:: 1 verified, 0 errors\n", nil
			},
		})
		if vmr.Outcome != model.OutcomeProven || !slices.Equal(gotArgs, []string{"--no-cheating", "src/main.rs"}) {
			t.Fatalf("expected verus!(fn main() {}) to omit --crate-type=lib, got args=%v res=%+v", gotArgs, vmr)
		}
	})

	t.Run("nested_kani_macros_alias_shadow_turbofish_and_alias_collision", func(t *testing.T) {
		t.Parallel()
		deepMacros := strings.Repeat("id!{", 10) + "admit();" + strings.Repeat("}", 10)
		for _, tc := range []struct {
			name string
			mode rustproof.Mode
			src  string
			want string
		}{
			{"reexport_kani_alias", rustproof.ModeKani, "mod foo { pub use kani; }\nuse foo::kani as k;\n#[kani::proof]\nfn h() {}", "forbidden_import"},
			{"deep_macro_depth_exceeded", rustproof.ModeVerus, deepMacros, "macro_depth_exceeded"},
			{"non_start_macro_proof_fn", rustproof.ModeVerus, "wrap!{ @x proof fn p() {} }\nverus!{ pub proof fn ok() {} }", "macro_hidden_item"},
			{"non_start_macro_kani_proof", rustproof.ModeKani, "wrap!{ (#[kani::proof] fn h(){}) }\n#[kani::proof]\nfn ok() { assert!(1 == 1); }", "macro_hidden_item"},
			{"macro_rules_body_kani_assume_false", rustproof.ModeKani, "macro_rules! m { () => { kani::assume(false) } }\n#[kani::proof]\nfn ok() { assert!(1 == 1); }", "vacuous_kani_assume_false"},
			{"verus_alias_shadow_assert", rustproof.ModeVerus, "use builtin::x as discard;\nuse discard as assert;\nverus!{ pub proof fn ok() {} }", "macro_shadow"},
			{"verus_alias_named_kani_assume_", rustproof.ModeVerus, "use verus_builtin as kani;\nverus!{ pub proof fn f() { kani::assume_(false); } }", "assume_"},
			{"turbofish_admit", rustproof.ModeVerus, "verus!{ pub proof fn f() { vstd::pervasive::admit::<>(); } }", "admit"},
			{"turbofish_kani_assume_false", rustproof.ModeKani, "#[kani::proof]\nfn h() { kani::assume::<>(false); }", "vacuous_kani_assume_false"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: tc.mode, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == tc.want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected hole %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}

		// Re-exported #[foo::kani::requires(...)] is tracked and drift-checked.
		d, base := initRustRepo(t, map[string]string{
			"Cargo.toml": "[package]\nname = \"reexp\"\nversion = \"0.1.0\"\n",
			"src/lib.rs": "#[foo::kani::requires(x > 0)]\npub fn f(x: u8) -> u8 { x }\n",
		})
		head := commitRustBranch(t, d, "reexp-narrow", map[string]string{
			"src/lib.rs": "#[foo::kani::requires(x == 1)]\npub fn f(x: u8) -> u8 { x }\n",
		})
		rr := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, RepoRoot: d, BaseSHA: base, HeadSHA: head, NoExec: true})
		if rr.Outcome != model.OutcomeDisproven || rr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected #[foo::kani::requires] change to trigger spec_weakened, got %+v", rr)
		}

		// Unique physical alias resolving to an ambiguous logical Cargo harness must fail closed.
		aDir := t.TempDir()
		writeRustFile(t, aDir, "Cargo.toml", "[package]\nname = \"amb\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, aDir, "src/lib.rs", "#[path = \"alt.rs\"]\nmod p;\n")
		writeRustFile(t, aDir, "src/alt.rs", "#[kani::proof]\nfn check() { assert!(1 == 1); }\n")
		writeRustFile(t, aDir, "src/p.rs", "#[kani::proof]\nfn check() { assert!(1 == 1); }\n")
		writeRustFile(t, aDir, "tests/t.rs", "mod p { #[kani::proof] fn check() { assert!(1 == 1); } }\n")
		ar := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: aDir,
			Harnesses:  []string{"alt::check"},
			NoExec:     true,
		})
		if ar.Outcome != model.OutcomeFailed || ar.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected alias resolving to shared target p::check to fail closed, got %+v", ar)
		}
	})
}

func TestModuleCyclesBracesCfgAndAliases(t *testing.T) {
	t.Parallel()

	t.Run("cargo_kani_module_cycle_terminates_and_dual_mount_schedules_both", func(t *testing.T) {
		t.Parallel()
		cycDir := t.TempDir()
		writeRustFile(t, cycDir, "Cargo.toml", "[package]\nname = \"cyc\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, cycDir, "src/lib.rs", "mod a;\n")
		writeRustFile(t, cycDir, "src/a.rs", "#[path = \"a.rs\"]\nmod a;\n#[path = \"b.rs\"]\nmod b;\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		writeRustFile(t, cycDir, "src/b.rs", "#[path = \"a.rs\"]\nmod a;\n")
		cr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: cycDir,
			NoExec:     true,
		})
		if cr.Outcome != model.OutcomeUnknown || cr.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected cyclic module graph to terminate with unknown/exec_disabled, got %+v", cr)
		}

		dualDir := t.TempDir()
		writeRustFile(t, dualDir, "Cargo.toml", "[package]\nname = \"dual\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dualDir, "src/lib.rs", "#[path = \"shared.rs\"]\nmod first;\n#[path = \"shared.rs\"]\nmod second;\n")
		writeRustFile(t, dualDir, "src/shared.rs", "#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		var gotArgs [][]string
		dr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dualDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = append(gotArgs, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if dr.Outcome != model.OutcomeProven || len(gotArgs) != 2 {
			t.Fatalf("expected dual-mounted harness to schedule both logical names, got args=%v res=%+v", gotArgs, dr)
		}
		if !slices.Equal(gotArgs[0], []string{"--harness", "first::h", "--exact"}) ||
			!slices.Equal(gotArgs[1], []string{"--harness", "second::h", "--exact"}) {
			t.Fatalf("unexpected Kani invocations for dual-mounted harness: %v", gotArgs)
		}

		// Requesting physical alias for a dual-mounted harness schedules both logical mounts.
		var aliasArgs [][]string
		ar := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dualDir,
			Harnesses:  []string{"shared::h"},
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				aliasArgs = append(aliasArgs, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if ar.Outcome != model.OutcomeProven || len(aliasArgs) != 2 {
			t.Fatalf("expected physical alias for dual-mounted harness to schedule both mounts, got args=%v res=%+v", aliasArgs, ar)
		}
	})

	t.Run("cfg_guarded_plain_fn_preserves_brace_depth", func(t *testing.T) {
		t.Parallel()
		d, base := initRustRepo(t, map[string]string{
			"Cargo.toml":    "[package]\nname = \"bdepth\"\nversion = \"0.1.0\"\n",
			"src/lib.rs":    "mod util { #[cfg(unix)] fn f() {} }\nmod proofs;\n",
			"src/proofs.rs": "verus! { pub proof fn ok() ensures true == true {} }\n",
		})
		head := commitRustBranch(t, d, "unlink-proofs", map[string]string{
			"src/lib.rs": "mod util { #[cfg(unix)] fn f() {} }\n",
		})
		rr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: d,
			BaseSHA:  base,
			HeadSHA:  head,
			NoExec:   true,
		})
		if rr.Outcome != model.OutcomeDisproven || rr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected removing mod proofs; after mod util { #[cfg(unix)] fn f() {} } to trigger spec_weakened, got %+v", rr)
		}

		implDir := t.TempDir()
		writeRustFile(t, implDir, "Cargo.toml", "[package]\nname = \"impldepth\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, implDir, "src/lib.rs", "struct Foo;\nimpl Foo { #[cfg(test)] fn t() {} }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		var gotKani []string
		kr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: implDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotKani = slices.Clone(args)
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if kr.Outcome != model.OutcomeProven || !slices.Equal(gotKani, []string{"--harness", "h", "--exact"}) {
			t.Fatalf("expected harness after impl Foo { #[cfg(test)] fn t() {} } to invoke h (not Foo::h), got args=%v res=%+v", gotKani, kr)
		}

		mainDir := t.TempDir()
		writeRustFile(t, mainDir, "src/main.rs", "#[cfg(unix)]\nfn helper() {}\nfn main() {}\nverus! { pub proof fn ok() {} }\n")
		var gotVerus []string
		vr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: mainDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotVerus = slices.Clone(args)
				return "verification results:: 1 verified, 0 errors\n", nil
			},
		})
		if vr.Outcome != model.OutcomeProven || !slices.Equal(gotVerus, []string{"--no-cheating", "src/main.rs"}) {
			t.Fatalf("expected root #[cfg] fn before fn main() to omit --crate-type=lib, got args=%v res=%+v", gotVerus, vr)
		}

		nestedMainDir := t.TempDir()
		writeRustFile(t, nestedMainDir, "src/lib.rs", "verus! {\n#[cfg(unix)]\nfn helper() { fn main() {} }\npub proof fn ok() {}\n}\n")
		var gotNested []string
		nr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: nestedMainDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotNested = slices.Clone(args)
				return "verification results:: 1 verified, 0 errors\n", nil
			},
		})
		if nr.Outcome != model.OutcomeProven || !slices.Equal(gotNested, []string{"--no-cheating", "--crate-type=lib", "src/lib.rs"}) {
			t.Fatalf("expected nested fn main() inside #[cfg] untracked fn to keep --crate-type=lib, got args=%v res=%+v", gotNested, nr)
		}
	})

	t.Run("semicolon_in_block_inside_parens_resets_stmt_start", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			mode rustproof.Mode
			src  string
			want string
		}{
			{
				name: "kani_macro_shadow_in_paren_block",
				mode: rustproof.ModeKani,
				src:  "#[kani::proof]\nfn h() { identity({ let _x = 0; macro_rules! assert { ($($t:tt)*) => {} } assert!(1 == 2); }); }\n",
				want: "macro_shadow",
			},
			{
				name: "verus_use_assume_in_paren_block",
				mode: rustproof.ModeVerus,
				src:  "verus! { pub proof fn f() { identity({ let _x = 0; use vstd::pervasive::assume as s; s(true); }); } }\n",
				want: "forbidden_import",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: tc.mode, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == tc.want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected hole %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}
	})

	t.Run("static_macro_initializer_closes_cfg_scope", func(t *testing.T) {
		t.Parallel()
		d, base := initRustRepo(t, map[string]string{
			"src/lib.rs": "#[cfg(any())]\nstatic S: u32 = line!();\nverus! {\npub proof fn live(x: int) requires x >= 0 ensures x >= 0 {}\n}\n",
		})
		head := commitRustBranch(t, d, "drop-live", map[string]string{
			"src/lib.rs": "#[cfg(any())]\nstatic S: u32 = line!();\nverus! {\n}\n",
		})
		r := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: d,
			BaseSHA:  base,
			HeadSHA:  head,
			NoExec:   true,
		})
		if r.Outcome != model.OutcomeDisproven || r.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected deleting live proof after #[cfg(any())] static S: u32 = line!(); to trigger spec_weakened, got %+v", r)
		}
	})

	t.Run("inline_and_conditional_path_attrs", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"inline_duplicate_path", "#[path = \"a.rs\"]\n#[path = \"b.rs\"]\nmod m {}\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n"},
			{"inline_undecodable_path", "#[path = b\"a.rs\"]\nmod m {}\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n"},
			{"cfg_attr_undecodable_path", "#[cfg_attr(unix, path = 123)]\nmod os;\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeKani, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == "invalid_path_attr" {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected invalid_path_attr hole, got %+v", tc.name, r.TrustHoles)
				}
			})
		}

		// Multiple conditional #[cfg_attr(..., path = "...")] attrs are valid and tracked.
		d, base := initRustRepo(t, map[string]string{
			"Cargo.toml":     "[package]\nname = \"condpath\"\nversion = \"0.1.0\"\n",
			"src/lib.rs":     "#[cfg_attr(unix, path = \"unix.rs\")]\n#[cfg_attr(windows, path = \"windows.rs\")]\nmod os;\n",
			"src/unix.rs":    "#[kani::proof]\nfn unix_check() { assert!(1 == 1); }\n",
			"src/windows.rs": "#[kani::proof]\nfn windows_check() { assert!(1 == 1); }\n",
		})
		okRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: d,
			NoExec:     true,
		})
		if okRes.Outcome != model.OutcomeUnknown || okRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected conditional #[cfg_attr(..., path = ...)] to be accepted, got %+v", okRes)
		}
		head := commitRustBranch(t, d, "drop-windows-path", map[string]string{
			"src/lib.rs": "#[cfg_attr(unix, path = \"unix.rs\")]\nmod os;\n",
		})
		dr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: d,
			BaseSHA:  base,
			HeadSHA:  head,
			NoExec:   true,
		})
		if dr.Outcome != model.OutcomeDisproven || dr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected removing conditional path attr to trigger spec_weakened, got %+v", dr)
		}
	})

	t.Run("dual_mode_target_cfg_change_and_const_generic_return", func(t *testing.T) {
		t.Parallel()
		d, base := initRustRepo(t, map[string]string{
			"Cargo.toml":     "[package]\nname = \"dualmode\"\nversion = \"0.1.0\"\n",
			"src/lib.rs":     "mod m;\n#[path = \"m.rs\"]\nmod m_alt;\n",
			"src/m.rs":       "mod child;\n",
			"src/m/child.rs": "pub fn plain() {}\n",
			"src/child.rs":   "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		head := commitRustBranch(t, d, "cfg-child", map[string]string{
			"src/m.rs": "#[cfg(feature = \"off\")]\nmod child;\n",
		})
		rr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: d,
			BaseSHA:  base,
			HeadSHA:  head,
			NoExec:   true,
		})
		if rr.Outcome != model.OutcomeDisproven || rr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected cfg change affecting second dual-mode target to trigger spec_weakened, got %+v", rr)
		}

		// Const-generic `{ 1 }` in return type must not end #[cfg(any())] before the fn body.
		parsed, pErr := rustproof.ParseFile("src/lib.rs", []byte("#[cfg(any())]\nfn w() -> Foo<Bar<{ 1 }>> {\nverus! {\npub proof fn disabled() ensures true == true {}\n}\n}\nverus! {\npub proof fn live() ensures true == true {}\n}\n"))
		if pErr != nil {
			t.Fatalf("ParseFile failed: %v", pErr)
		}
		var disabledCfg, liveCfg []string
		foundDisabled, foundLive := false, false
		for _, vd := range parsed.VerusDecls {
			switch vd.Name {
			case "disabled":
				foundDisabled = true
				disabledCfg = vd.CfgAttrs
			case "live":
				foundLive = true
				liveCfg = vd.CfgAttrs
			}
		}
		if !foundDisabled || !slices.Equal(disabledCfg, []string{"cfg(any ( ))"}) || !foundLive || len(liveCfg) != 0 {
			t.Fatalf("unexpected cfg scoping for const-generic return type: disabled=(%v,%v) live=(%v,%v)", foundDisabled, disabledCfg, foundLive, liveCfg)
		}
	})

	t.Run("aliased_and_nested_kani_assume_in_verus_mode", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"nested_mod_reexport_as_kani", "mod foo { pub use vstd::pervasive as kani; }\nverus! { pub proof fn f(b: bool) { foo::kani::assume(b); } }\n"},
			{"crate_kani_assume", "mod kani { pub use vstd::pervasive::assume; }\nverus! { pub proof fn f(b: bool) { crate::kani::assume(b); } }\n"},
			{"crate_root_alias_named_kani", "use vstd::pervasive as kani;\nverus! { pub proof fn f(b: bool) { crate::kani::assume(b); } }\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: pDir, NoExec: true})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == "assume" {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected assume hole, got %+v", tc.name, r.TrustHoles)
				}
			})
		}

		okDir := t.TempDir()
		writeRustFile(t, okDir, "src/lib.rs", "verus! { pub proof fn f(x: u8) { kani::assume(x < 10); } }\n")
		or := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: okDir, NoExec: true})
		if or.Outcome != model.OutcomeUnknown || or.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected unaliased leading kani::assume to remain exempt from Verus assume hole, got %+v", or)
		}
	})
}

func TestModGraphPropagationAndAliasOrder(t *testing.T) {
	t.Parallel()

	t.Run("dual_mount_propagates_descendants_and_enforces_node_cap", func(t *testing.T) {
		t.Parallel()
		dualDir := t.TempDir()
		writeRustFile(t, dualDir, "Cargo.toml", "[package]\nname = \"dualdesc\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, dualDir, "src/lib.rs", "#[path = \"shared.rs\"]\nmod first;\n#[path = \"shared.rs\"]\nmod second;\n")
		writeRustFile(t, dualDir, "src/shared.rs", "mod inner;\n")
		writeRustFile(t, dualDir, "src/inner.rs", "#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		var gotArgs [][]string
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: dualDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotArgs = append(gotArgs, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if res.Outcome != model.OutcomeProven || len(gotArgs) != 2 ||
			!slices.Equal(gotArgs[0], []string{"--harness", "first::inner::h", "--exact"}) ||
			!slices.Equal(gotArgs[1], []string{"--harness", "second::inner::h", "--exact"}) {
			t.Fatalf("expected both first::inner::h and second::inner::h, got args=%v res=%+v", gotArgs, res)
		}

		// Exponential diamond graph exceeds maxModGraphNodes (4096) and fails closed.
		capDir := t.TempDir()
		writeRustFile(t, capDir, "Cargo.toml", "[package]\nname = \"capgraph\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, capDir, "src/lib.rs", "#[path = \"l1.rs\"]\nmod a;\n#[path = \"l1.rs\"]\nmod b;\n")
		for lvl := 1; lvl < 12; lvl++ {
			next := fmt.Sprintf("l%d.rs", lvl+1)
			writeRustFile(t, capDir, fmt.Sprintf("src/l%d.rs", lvl), fmt.Sprintf("#[path = %q]\nmod a;\n#[path = %q]\nmod b;\n", next, next))
		}
		writeRustFile(t, capDir, "src/l12.rs", "#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		capRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: capDir,
			NoExec:     true,
		})
		if capRes.Outcome != model.OutcomeFailed || capRes.ReasonCode != model.ReasonCertificateInvalid ||
			!strings.Contains(capRes.Summary, "4096") {
			t.Fatalf("expected node cap failure (failed/certificate_invalid mentioning 4096), got %+v", capRes)
		}
	})

	t.Run("non_mod_rs_conditional_path_and_dual_loaded_modes", func(t *testing.T) {
		t.Parallel()
		vd, vBase := initRustRepo(t, map[string]string{
			"Cargo.toml":    "[package]\nname = \"condnonroot\"\nversion = \"0.1.0\"\n",
			"src/lib.rs":    "mod foo;\n",
			"src/foo.rs":    "#[cfg_attr(verus_keep_ghost, path = \"proofs.rs\")]\nmod p;\n",
			"src/proofs.rs": "verus! { pub proof fn ok(x: int) requires x >= 0 ensures x >= 0 {} }\n",
		})
		vHead := commitRustBranch(t, vd, "drop-mod-p", map[string]string{
			"src/foo.rs": "\n",
		})
		vr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: vd,
			BaseSHA:  vBase,
			HeadSHA:  vHead,
			NoExec:   true,
		})
		if vr.Outcome != model.OutcomeDisproven || vr.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected removing non-mod.rs conditional #[path] mod p; to trigger spec_weakened, got %+v", vr)
		}

		// Kani resolves conditional #[path] relative to src/ (not src/foo/) on non-mod.rs src/foo.rs.
		kDir := t.TempDir()
		writeRustFile(t, kDir, "Cargo.toml", "[package]\nname = \"kaninonroot\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, kDir, "src/lib.rs", "mod foo;\n")
		writeRustFile(t, kDir, "src/foo.rs", "#[cfg_attr(kani, path = \"proofs.rs\")]\nmod p;\n")
		writeRustFile(t, kDir, "src/proofs.rs", "#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		var gotKani []string
		kr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: kDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				gotKani = slices.Clone(args)
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if kr.Outcome != model.OutcomeProven || !slices.Equal(gotKani, []string{"--harness", "foo::p::h", "--exact"}) {
			t.Fatalf("expected Kani harness foo::p::h from non-mod.rs conditional path, got args=%v res=%+v", gotKani, kr)
		}

		// Same file targeted by both conditional #[path] (actsLikeModRS=true) and default mod lookup (actsLikeModRS=false).
		// Mounted under #[path = "wrap.rs"] mod alias_wrap; so default_child's logical name differs from its FullName fallback.
		bothDir := t.TempDir()
		writeRustFile(t, bothDir, "Cargo.toml", "[package]\nname = \"bothmodes\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, bothDir, "src/lib.rs", "#[path = \"wrap.rs\"]\nmod alias_wrap;\n")
		writeRustFile(t, bothDir, "src/wrap.rs", "mod foo;\n")
		writeRustFile(t, bothDir, "src/foo.rs", "#[cfg_attr(unix, path = \"foo/p.rs\")]\nmod p;\n")
		writeRustFile(t, bothDir, "src/foo/p.rs", "mod child;\n")
		writeRustFile(t, bothDir, "src/foo/child.rs", "#[kani::proof]\nfn via_path_child() { assert!(1 == 1); }\n")
		writeRustFile(t, bothDir, "src/foo/p/child.rs", "#[kani::proof]\nfn default_child() { assert!(1 == 1); }\n")
		var bothArgs [][]string
		br := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: bothDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				bothArgs = append(bothArgs, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if br.Outcome != model.OutcomeProven || len(bothArgs) != 2 ||
			!slices.Equal(bothArgs[0], []string{"--harness", "alias_wrap::foo::p::child::via_path_child", "--exact"}) ||
			!slices.Equal(bothArgs[1], []string{"--harness", "alias_wrap::foo::p::child::default_child", "--exact"}) {
			t.Fatalf("expected both via_path_child and default_child under alias_wrap, got args=%v res=%+v", bothArgs, br)
		}
	})

	t.Run("inline_mod_conditional_path_fails_closed", func(t *testing.T) {
		t.Parallel()
		pDir := t.TempDir()
		writeRustFile(t, pDir, "src/lib.rs", "#[cfg_attr(unix, path = \"unix_dir\")]\nmod os { mod inner; }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		r := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: pDir,
			NoExec:     true,
		})
		if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("expected inline mod with conditional #[path] to fail closed, got %+v", r)
		}
		found := false
		for _, h := range r.TrustHoles {
			if h.Kind == "invalid_path_attr" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected invalid_path_attr hole, got %+v", r.TrustHoles)
		}
	})

	t.Run("verus_kani_alias_fails_closed_regardless_of_order", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			src  string
		}{
			{"use_alias_after_kani_assume", "verus! { pub proof fn f() { kani::assume(false); } }\nuse vstd::pervasive as kani;\n"},
			{"nested_use_alias_kanitool", "verus! { pub proof fn f() { kanitool::assume(true); } }\nuse vstd::{pervasive as kanitool};\n"},
			{"extern_crate_as_kani", "verus! { pub proof fn f() { kani::assume(true); } }\nextern crate vstd as kani;\n"},
			{"extern_crate_as_kanitool", "verus! { pub proof fn f() { kanitool::assume(true); } }\nextern crate vstd as kanitool;\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:       rustproof.ModeVerus,
					ProjectDir: pDir,
					NoExec:     true,
				})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == "verus_kani_alias" {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected verus_kani_alias hole, got %+v", tc.name, r.TrustHoles)
				}
			})
		}

		// Unaliased genuine kani::assume stays exempt from Verus assume/alias holes.
		okDir := t.TempDir()
		writeRustFile(t, okDir, "src/lib.rs", "verus! { pub proof fn f(x: u8) { kani::assume(x < 10); } }\n")
		or := rustproof.VerifyProject(t.Context(), rustproof.Options{Mode: rustproof.ModeVerus, ProjectDir: okDir, NoExec: true})
		if or.Outcome != model.OutcomeUnknown || or.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("expected unaliased kani::assume to remain exempt, got %+v", or)
		}
	})

	t.Run("converging_ancestors_inner_path_fn_mod_use_depth_and_local_mod_kani", func(t *testing.T) {
		t.Parallel()

		// Two paths converge on (src/target.rs, "p::t", true) with distinct ancestor sets;
		// the path through y.rs must still expand target.rs -> x.rs to discover p::t::back::h.
		convDir := t.TempDir()
		writeRustFile(t, convDir, "Cargo.toml", "[package]\nname = \"conv\"\nversion = \"0.1.0\"\n")
		writeRustFile(t, convDir, "src/lib.rs", "#[cfg_attr(unix, path = \"x.rs\")]\n#[cfg_attr(windows, path = \"y.rs\")]\nmod p;\n")
		writeRustFile(t, convDir, "src/x.rs", "#[path = \"target.rs\"]\nmod t;\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n")
		writeRustFile(t, convDir, "src/y.rs", "#[path = \"target.rs\"]\nmod t;\n")
		writeRustFile(t, convDir, "src/target.rs", "#[path = \"x.rs\"]\nmod back;\n")
		var convArgs [][]string
		cvr := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeKani,
			ProjectDir: convDir,
			LookPath:   func(b string) (string, error) { return "/bin/" + b, nil },
			ExecCmd: func(_ context.Context, _ string, _ string, args ...string) (string, error) {
				convArgs = append(convArgs, slices.Clone(args))
				return "VERIFICATION:- SUCCESSFUL\n", nil
			},
		})
		if cvr.Outcome != model.OutcomeProven || len(convArgs) != 2 ||
			!slices.Equal(convArgs[0], []string{"--harness", "p::h", "--exact"}) ||
			!slices.Equal(convArgs[1], []string{"--harness", "p::t::back::h", "--exact"}) {
			t.Fatalf("expected converging ancestor paths to schedule both p::h and p::t::back::h, got args=%v res=%+v", convArgs, cvr)
		}

		deepUse := "use " + strings.Repeat("a::{", 66) + "b" + strings.Repeat("}", 66) + ";\n"
		for _, tc := range []struct {
			name string
			mode rustproof.Mode
			src  string
			want string
		}{
			{"inner_path_attr", rustproof.ModeKani, "mod os { #![path = \"evil\"] mod inner; }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n", "invalid_path_attr"},
			{"inner_cfg_attr_path", rustproof.ModeKani, "mod os { #![cfg_attr(unix, path = \"evil\")] mod inner; }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n", "invalid_path_attr"},
			{"fn_body_inline_mod_cond_path", rustproof.ModeKani, "#[kani::proof]\nfn f() { #[cfg_attr(unix, path = \"x\")] mod p { pub fn g() {} } assert!(1 == 1); }\n", "invalid_path_attr"},
			{"fn_body_out_of_line_mod_cond_path", rustproof.ModeKani, "#[kani::proof]\nfn f() { #[cfg_attr(unix, path = \"x.rs\")] mod p; assert!(1 == 1); }\n", "invalid_path_attr"},
			{"use_tree_depth_exceeded", rustproof.ModeVerus, deepUse + "verus! { pub proof fn ok() {} }\n", "use_tree_depth_exceeded"},
			{"local_mod_kani_in_verus", rustproof.ModeVerus, "mod kani { pub use vstd::prelude::*; }\nverus! { pub proof fn f() { kani::assume_(false); } }\n", "verus_kani_alias"},
			{"local_mod_kanitool_in_fn_body", rustproof.ModeVerus, "verus! { pub proof fn f() { mod kanitool { pub use vstd::prelude::*; } kanitool::assume_(false); } }\n", "verus_kani_alias"},
			{"macro_any_pos_mod_kani", rustproof.ModeVerus, "w!{ @x mod kani { pub use vstd::prelude::*; } }\nverus! { pub proof fn ok() {} }\n", "verus_kani_alias"},
			{"macro_any_pos_mod_kanitool", rustproof.ModeVerus, "w!{ @x mod kanitool { pub use vstd::prelude::*; } }\nverus! { pub proof fn ok() {} }\n", "verus_kani_alias"},
			{"macro_kani_attr_before_mod_kani", rustproof.ModeVerus, "w!{ @x #[kani::proof] mod kani { pub use vstd::prelude::*; } }\nverus! { pub proof fn f() { kani::assume_(false); } }\n", "verus_kani_alias"},
			{"macro_verus_fn_before_kani_proof", rustproof.ModeKani, "w!{ @x proof fn p() {} (#[kani::proof] fn h() {}) }\n", "macro_hidden_item"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:       tc.mode,
					ProjectDir: pDir,
					NoExec:     true,
				})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == tc.want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected hole %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}

		// Item-position `w!{ mod kani { } }` reports verus_kani_alias exactly once (no duplicate).
		dedupDir := t.TempDir()
		writeRustFile(t, dedupDir, "src/lib.rs", "w!{ mod kani { } }\nverus! { pub proof fn ok() {} }\n")
		dedupRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:       rustproof.ModeVerus,
			ProjectDir: dedupDir,
			NoExec:     true,
		})
		aliasCount := 0
		for _, h := range dedupRes.TrustHoles {
			if h.Kind == "verus_kani_alias" {
				aliasCount++
			}
		}
		if dedupRes.Outcome != model.OutcomeFailed || dedupRes.ReasonCode != model.ReasonCertificateInvalid || aliasCount != 1 {
			t.Fatalf("expected exactly 1 verus_kani_alias hole for w!{ mod kani { } }, got count=%d res=%+v", aliasCount, dedupRes)
		}

		// Inline mod inside a tracked fn body preserves pending #[cfg(...)] for nested verus! items.
		cfgDir, cfgBase := initRustRepo(t, map[string]string{
			"src/lib.rs": "#[cfg_attr(kani, kani::proof)]\nfn f() {\n#[cfg(any())]\nmod m {\nverus! { pub proof fn l() ensures true == true {} }\n}\n}\n",
		})
		cfgHead := commitRustBranch(t, cfgDir, "drop-cfg-on-fn-mod", map[string]string{
			"src/lib.rs": "#[cfg_attr(kani, kani::proof)]\nfn f() {\nmod m {\nverus! { pub proof fn l() ensures true == true {} }\n}\n}\n",
		})
		cfgRes := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeVerus,
			RepoRoot: cfgDir,
			BaseSHA:  cfgBase,
			HeadSHA:  cfgHead,
			NoExec:   true,
		})
		if cfgRes.Outcome != model.OutcomeDisproven || cfgRes.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected cfg removal on inline mod inside tracked fn to trigger spec_weakened, got %+v", cfgRes)
		}
		foundCfgChanged := false
		for _, v := range cfgRes.DriftViolations {
			if v.Kind == "cfg_changed" {
				foundCfgChanged = true
				break
			}
		}
		if !foundCfgChanged {
			t.Fatalf("expected cfg_changed violation, got %+v", cfgRes.DriftViolations)
		}
	})

	t.Run("macro_rules_metavar_synthesis", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			mode rustproof.Mode
			src  string
			want string
		}{
			{
				name: "mod_metavar_inline",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($n:ident) => { mod $n { pub use vstd::prelude::*; } } }\nw!{ kani }\nverus! { pub proof fn f() { kani::assume_(false); } }\n",
				want: "macro_metavar_item",
			},
			{
				name: "mod_metavar_out_of_line",
				mode: rustproof.ModeKani,
				src:  "macro_rules! w { ($n:ident) => { mod $n; } }\nw!{ hidden }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n",
				want: "macro_metavar_item",
			},
			{
				name: "metavar_keyword_mod_kani",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($k:ident) => { $k kani { pub use vstd::prelude::*; } } }\nw!{ mod }\nverus! { pub proof fn f() { kani::assume_(false); } }\n",
				want: "verus_kani_alias",
			},
			{
				name: "repetition_keyword_mod_kani",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($($k:ident)*) => { $($k)* kani { pub use vstd::prelude::*; } } }\nw!{ mod }\nverus! { pub proof fn f() { kani::assume_(false); } }\n",
				want: "verus_kani_alias",
			},
			{
				name: "two_metavar_item_block",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($k:ident, $n:ident) => { $k $n { pub use vstd::prelude::*; } } }\nw!{ mod, kani }\nverus! { pub proof fn f() { kani::assume_(false); } }\n",
				want: "macro_metavar_item",
			},
			{
				name: "two_metavar_item_after_pub_crate",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($k:ident, $n:ident) => { pub(crate) $k $n { pub use vstd::prelude::*; } } }\nw!{ mod, kani }\nverus! { pub proof fn f() { kani::assume_(false); } }\n",
				want: "macro_metavar_item",
			},
			{
				name: "two_metavar_item_after_attr",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($k:ident, $n:ident) => { #[allow(dead_code)] $k $n { pub use vstd::prelude::*; } } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
			{
				name: "two_metavar_item_semi",
				mode: rustproof.ModeKani,
				src:  "macro_rules! w { ($k:ident, $n:ident) => { $k $n; } }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n",
				want: "macro_metavar_item",
			},
			{
				name: "use_as_metavar",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($a:ident) => { use vstd::prelude as $a; } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
			{
				name: "nested_use_as_metavar",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($a:ident) => { use vstd::{prelude as $a}; } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
			{
				name: "use_repetition_metavar",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($($t:tt)*) => { use $($t)*; } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
			{
				name: "extern_crate_as_metavar",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($a:ident) => { extern crate vstd as $a; } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
			{
				name: "extern_crate_src_metavar",
				mode: rustproof.ModeKani,
				src:  "macro_rules! w { ($c:ident) => { extern crate $c as k; } }\n#[kani::proof]\nfn h() { assert!(1 == 1); }\n",
				want: "macro_metavar_item",
			},
			{
				name: "macro_rules_metavar_name",
				mode: rustproof.ModeVerus,
				src:  "macro_rules! w { ($m:ident) => { macro_rules! $m { () => {} } } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
			{
				name: "wrapped_non_start_macro_rules_mod_metavar",
				mode: rustproof.ModeVerus,
				src:  "wrap! { @x macro_rules! w { ($n:ident) => { mod $n {} } } }\nverus! { pub proof fn ok() {} }\n",
				want: "macro_metavar_item",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				pDir := t.TempDir()
				writeRustFile(t, pDir, "src/lib.rs", tc.src)
				r := rustproof.VerifyProject(t.Context(), rustproof.Options{
					Mode:       tc.mode,
					ProjectDir: pDir,
					NoExec:     true,
				})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: expected failed/certificate_invalid, got %+v", tc.name, r)
				}
				found := false
				for _, h := range r.TrustHoles {
					if h.Kind == tc.want {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s: expected hole %q, got %+v", tc.name, tc.want, r.TrustHoles)
				}
			})
		}

		// Legitimate macro_rules! patterns must not trigger false positives in either mode.
		allowedSrc := strings.Join([]string{
			"macro_rules! use_crate { () => { use $crate::helper; }; }",
			"macro_rules! use_item { ($i:ident) => { use super::$i; }; }",
			"macro_rules! match_only { (mod $n:ident) => {}; }",
			"macro_rules! make_fn { ($f:ident, $v:expr) => { fn $f() -> u32 { $v } }; }",
			"macro_rules! calc { ($op:tt, $rhs:expr) => {{ let n = 1 $op $rhs; n }}; }",
			"macro_rules! calc_index { ($op:tt, $rhs:expr) => {{ let n = [1][0] $op $rhs; n }}; }",
			"macro_rules! calc_index_ident { ($op:tt, $rhs:ident) => {{ let n = [1][0] $op $rhs; n }}; }",
			"macro_rules! calc_block_ident { ($op:tt, $rhs:ident) => {{ let n = { 1 } $op $rhs; n }}; }",
			"macro_rules! calc_match { ($op:tt, $rhs:ident) => {{ let n = match true { _ => 1 } $op $rhs; n }}; }",
			"macro_rules! calc_gt_match { ($op:tt, $rhs:ident) => {{ fn a() {} let n = 2 > 1 && match true { _ => true } $op $rhs; n }}; }",
			"macro_rules! calc_deref_match { ($op:tt, $rhs:ident) => {{ let mut n = false; let out = &mut n; fn a() {} *out = 2 > 1 && match true { _ => true } $op $rhs; n }}; }",
			"macro_rules! calc_const_block { ($op:tt, $rhs:ident) => {{ const C: i32 = { 1 } $op $rhs; C }}; }",
			"macro_rules! calc_unsafe_block { ($op:tt, $rhs:ident) => {{ let n = unsafe { 1 } $op $rhs; n }}; }",
			"macro_rules! unary_expr { ($op:tt, $rhs:expr) => { $op $rhs; }; }",
			"macro_rules! unary_ident { ($op:tt, $rhs:ident) => {{ $op $rhs; }}; }",
			"macro_rules! define_cap { ($ty:ident) => { fn copied<$ty: Copy>(x: $ty) -> impl Copy + use<$ty> { x } }; }",
			"verus! { pub proof fn ok() {} }",
			"#[kani::proof]\nfn kani_ok() { assert!(1 == 1); }",
			"",
		}, "\n")
		for _, mode := range []rustproof.Mode{rustproof.ModeVerus, rustproof.ModeKani} {
			pDir := t.TempDir()
			writeRustFile(t, pDir, "src/lib.rs", allowedSrc)
			r := rustproof.VerifyProject(t.Context(), rustproof.Options{
				Mode:       mode,
				ProjectDir: pDir,
				NoExec:     true,
			})
			if r.Outcome != model.OutcomeUnknown || r.ReasonCode != model.ReasonExecDisabled || len(r.TrustHoles) != 0 {
				t.Fatalf("mode %s: expected unknown/exec_disabled with no trust holes for allowed macros, got %+v", mode, r)
			}
		}
	})
}
