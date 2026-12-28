package rustproof_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/rustproof"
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
		headSHA := commitRustBranch(t, dir, "kani-strengthen", map[string]string{
			"kani/src/lib.rs": strings.Replace(
				strings.Replace(kaniBase, "unwind(8)", "unwind(16)", 1),
				"y\n}",
				"assert!(y == x);\n    y\n}",
				1,
			),
		})
		res := rustproof.VerifyProject(t.Context(), rustproof.Options{
			Mode:     rustproof.ModeKani,
			RepoRoot: dir,
			RelDir:   "kani",
			BaseSHA:  baseSHA,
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
			if len(res.TrustHoles) == 0 || res.TrustHoles[0].Kind != tc.wantKind {
				t.Fatalf("expected trust hole %q, got %+v", tc.wantKind, res.TrustHoles)
			}
		})
	}
}

func TestVerifyProjectMissingCheckerAndExec(t *testing.T) {
	t.Parallel()

	verusDir := t.TempDir()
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
				if !slices.Equal(gotArgs, []string{"--crate-type=lib", "src/lib.rs"}) {
					t.Fatalf("verus case %s: got args %v, want [--crate-type=lib src/lib.rs]", tc.name, gotArgs)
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
		if !slices.Equal(gotArgs, []string{"src/main.rs"}) {
			t.Fatalf("expected [src/main.rs] when fn main() exists, got %v", gotArgs)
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
			!slices.Equal(standaloneArgs, []string{"src/lib.rs", "--harness", "check_ok"}) ||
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
		if !slices.Equal(gotArgs, []string{"--crate-type=lib", "src/lib.rs"}) {
			t.Fatalf("expected [--crate-type=lib src/lib.rs] when fn main() is nested inside helper(), got %v", gotArgs)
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
		if !slices.Equal(calls[0], []string{"a.rs", "--harness", "check_add"}) ||
			!slices.Equal(calls[1], []string{"b.rs", "--harness", "check_add"}) {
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
