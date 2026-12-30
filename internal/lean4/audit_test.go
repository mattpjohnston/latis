package lean4_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/model"
)

func TestFullTreeModuleImportCompleteness(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("transitive import chain Root -> Mid -> Leaf passes cleanly", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lean-toolchain": "leanprover/lean4:v4.14.0\n",
			"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\n@[default_target]\nlean_lib Root\n",
			"Root.lean":      "import Mid\ntheorem root_ok : True := mid_ok\n",
			"Mid.lean":       "import Leaf\ntheorem mid_ok : True := leaf_ok\n",
			"Leaf.lean":      "theorem leaf_ok : True := trivial\n",
		})
		captureDir := t.TempDir()
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  exit 0
fi
if [ "$1" = "env" ] && [ "$2" = "lean" ] && [ "$3" = "--stdin" ]; then
  stdin_data=$(cat)
  if echo "$stdin_data" | grep -q "collectAxioms"; then
    printf "%s" "$stdin_data" > "`+filepath.Join(captureDir, "audit.lean")+`"
    echo "'leaf_ok' does not depend on any axioms"
    echo "'mid_ok' does not depend on any axioms"
    echo "'root_ok' does not depend on any axioms"
    echo "latis-audit-complete: modules=3 declarations=3"
    exit 0
  fi
  printf "%s" "$stdin_data" > "`+filepath.Join(captureDir, "public.lean")+`"
  echo "'leaf_ok' does not depend on any axioms"
  echo "'mid_ok' does not depend on any axioms"
  echo "'root_ok' does not depend on any axioms"
  exit 0
fi
exit 2
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("got (%q, %q, %q), want (proven, none)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !slices.Equal(res.RootModules, []string{"Root"}) {
			t.Errorf("RootModules = %v, want [Root]", res.RootModules)
		}
		if len(res.UnimportedModules) != 0 {
			t.Errorf("UnimportedModules = %+v, want empty", res.UnimportedModules)
		}
		if res.TheoremsChecked != 3 || res.DeclarationsAudited != 3 {
			t.Errorf("TheoremsChecked=%d DeclarationsAudited=%d, want 3 and 3", res.TheoremsChecked, res.DeclarationsAudited)
		}
		// Ensure ephemeral audit script was piped via stdin and NEVER written into projDir.
		entries, err := os.ReadDir(projDir)
		if err != nil {
			t.Fatalf("readdir projDir: %v", err)
		}
		for _, e := range entries {
			if strings.Contains(strings.ToLower(e.Name()), "audit") {
				t.Fatalf("ephemeral audit script leaked into repo dir: %s", e.Name())
			}
		}
		auditScript, err := os.ReadFile(filepath.Join(captureDir, "audit.lean"))
		if err != nil {
			t.Fatalf("read captured audit script: %v", err)
		}
		for _, want := range []string{"import Lean", "import Leaf", "import Mid", "import Root", "_root_.Lean.collectAxioms", "env.header.moduleData"} {
			if !strings.Contains(string(auditScript), want) {
				t.Errorf("audit script missing %q:\n%s", want, string(auditScript))
			}
		}
	})

	t.Run("transitive chain without lakefile infers unique root cleanly", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean": "public import Mid\ntheorem root_ok : True := mid_ok\n",
			"Mid.lean":  "module\nmeta import all Leaf\ntheorem mid_ok : True := leaf_ok\n",
			"Leaf.lean": "theorem leaf_ok : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("got (%q, %q, %q), want (unknown, exec_disabled)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !slices.Equal(res.RootModules, []string{"Root"}) {
			t.Errorf("RootModules = %v, want [Root]", res.RootModules)
		}
	})

	t.Run("unimported Scratch.lean containing sorry fails closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n",
			"Root.lean":     "import Leaf\ntheorem root_ok : True := leaf_ok\n",
			"Leaf.lean":     "theorem leaf_ok : True := trivial\n",
			"Scratch.lean":  "theorem sneaky : False := by\n  sorry\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.UnimportedModules) != 1 || res.UnimportedModules[0].File != "Scratch.lean" || res.UnimportedModules[0].Module != "Scratch" {
			t.Errorf("expected Scratch.lean in UnimportedModules, got %+v", res.UnimportedModules)
		}
	})

	t.Run("unimported Scratch.lean without sorry fails closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n",
			"Root.lean":     "import Mid\ntheorem root_ok : True := mid_ok\n",
			"Mid.lean":      "theorem mid_ok : True := trivial\n",
			"Scratch.lean":  "theorem orphan : True := trivial\n",
		})
		lakeCalled := false
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath: func(string) (string, error) {
				lakeCalled = true
				return "/nonexistent/lake", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if lakeCalled {
			t.Errorf("lake lookup should not run when module completeness fails statically")
		}
		if len(res.UnimportedModules) != 1 || res.UnimportedModules[0].File != "Scratch.lean" {
			t.Errorf("UnimportedModules = %+v, want [Scratch.lean]", res.UnimportedModules)
		}
		if !strings.Contains(res.Summary, "unimported") || !strings.Contains(res.Summary, "Scratch.lean") {
			t.Errorf("Summary = %q, want mention of unimported Scratch.lean", res.Summary)
		}
	})

	t.Run("disconnected files without lakefile fail closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean":    "import Leaf\ntheorem root_ok : True := leaf_ok\n",
			"Leaf.lean":    "theorem leaf_ok : True := trivial\n",
			"Scratch.lean": "theorem orphan : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.UnimportedModules) < 2 {
			t.Errorf("expected disconnected modules reported, got %+v", res.UnimportedModules)
		}
	})

	t.Run("comment, string, and post-declaration import cannot spoof completeness", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n",
			"Root.lean": strings.Join([]string{
				"-- import Scratch",
				"/- import Scratch -/",
				"def fake := \"import Scratch\"",
				"theorem root_ok : True := trivial",
				"import Scratch",
			}, "\n") + "\n",
			"Scratch.lean": "theorem orphan : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.UnimportedModules) != 1 || res.UnimportedModules[0].File != "Scratch.lean" {
			t.Errorf("UnimportedModules = %+v, want [Scratch.lean]", res.UnimportedModules)
		}
	})

	t.Run("lakefile.toml targets and srcDir infer roots and catch unimported files", func(t *testing.T) {
		t.Parallel()
		cleanDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": strings.Join([]string{
				`name = "demo"`,
				`srcDir = "src"`,
				``,
				`[[require]]`,
				`name = "std"`,
				``,
				`[[lean_lib]]`,
				`name = "Core"`,
				`roots = ["Core"]`,
				``,
				`[[lean_exe]]`,
				`name = "demo-cli"`,
				`root = "Main"`,
			}, "\n") + "\n",
			"src/Core.lean":      "import Core.Leaf\ntheorem core_ok : True := leaf_ok\n",
			"src/Core/Leaf.lean": "theorem leaf_ok : True := trivial\n",
			"src/Main.lean":      "import Core\ntheorem main_ok : True := core_ok\n",
		})
		cleanRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: cleanDir,
			NoExec:     true,
		})
		if cleanRes.Outcome != model.OutcomeUnknown || cleanRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("clean lakefile.toml project: got (%q, %q, %q), want (unknown, exec_disabled)", cleanRes.Outcome, cleanRes.ReasonCode, cleanRes.Summary)
		}
		if !slices.Equal(cleanRes.RootModules, []string{"Core", "Main"}) {
			t.Errorf("RootModules = %v, want [Core Main]", cleanRes.RootModules)
		}

		// Adding a stray .lean file outside srcDir must fail closed.
		if err := os.WriteFile(filepath.Join(cleanDir, "Scratch.lean"), []byte("theorem stray : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Scratch.lean: %v", err)
		}
		strayRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: cleanDir,
			NoExec:     true,
		})
		if strayRes.Outcome != model.OutcomeFailed || strayRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("stray file outside srcDir: got (%q, %q, %q), want (failed, certificate_invalid)", strayRes.Outcome, strayRes.ReasonCode, strayRes.Summary)
		}
		if len(strayRes.UnimportedModules) != 1 || strayRes.UnimportedModules[0].File != "Scratch.lean" {
			t.Errorf("UnimportedModules = %+v, want [Scratch.lean]", strayRes.UnimportedModules)
		}
	})

	t.Run("lakefile.lean lean_exe, explicit roots, srcDir, and inline lakefile.toml work cleanly", func(t *testing.T) {
		t.Parallel()
		leanCfgDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": strings.Join([]string{
				"import Lake",
				"open Lake DSL",
				"package «my-pkg» where",
				"  srcDir := \"src\"",
				"@[default_target]",
				"lean_lib Core where",
				"  roots := #[`Core, `Core.Extra]",
				"lean_exe «my-cli» where",
				"  root := `Main",
			}, "\n") + "\n",
			"src/Core.lean":       "import Core.Leaf\ntheorem core_ok : True := leaf_ok\n",
			"src/Core/Leaf.lean":  "theorem leaf_ok : True := trivial\n",
			"src/Core/Extra.lean": "theorem extra_ok : True := trivial\n",
			"src/Main.lean":       "import Core\ntheorem main_ok : True := core_ok\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: leanCfgDir, NoExec: true})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("lakefile.lean multi-target: got (%q, %q, %q), want (unknown, exec_disabled)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !slices.Equal(res.RootModules, []string{"Core", "Core.Extra", "Main"}) {
			t.Errorf("RootModules = %v, want [Core Core.Extra Main]", res.RootModules)
		}

		inlineDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\ndescription = \"\"\"\n[[lean_lib]]\nname = \"FakeRoot\"\n\"\"\"\nlean_lib = [{ name = \"Root\" }]\n",
			"Root.lean":     "import Leaf\ntheorem root_ok : True := leaf_ok\n",
			"Leaf.lean":     "theorem leaf_ok : True := trivial\n",
		})
		inlineRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: inlineDir, NoExec: true})
		if inlineRes.Outcome != model.OutcomeUnknown || inlineRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("inline lakefile.toml: got (%q, %q, %q), want (unknown, exec_disabled)", inlineRes.Outcome, inlineRes.ReasonCode, inlineRes.Summary)
		}
		if !slices.Equal(inlineRes.RootModules, []string{"Root"}) {
			t.Errorf("inline RootModules = %v, want [Root]", inlineRes.RootModules)
		}
	})

	t.Run("unsafe module filename, escaping srcDir, missing root, and git-tree unimported file fail closed", func(t *testing.T) {
		t.Parallel()

		badNameDir := writeLeanProjectFixture(t, map[string]string{
			"Bad-Module.lean": "theorem ok : True := trivial\n",
		})
		badNameRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: badNameDir, NoExec: true})
		if badNameRes.Outcome != model.OutcomeFailed || badNameRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("unsafe filename: got (%q, %q, %q), want (failed, certificate_invalid)", badNameRes.Outcome, badNameRes.ReasonCode, badNameRes.Summary)
		}

		escapeSrcDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\nsrcDir = \"../outside\"\n",
			"Demo.lean":     "theorem ok : True := trivial\n",
		})
		escapeRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: escapeSrcDir, NoExec: true})
		if escapeRes.Outcome != model.OutcomeFailed || escapeRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("escaping srcDir: got (%q, %q, %q), want (failed, certificate_invalid)", escapeRes.Outcome, escapeRes.ReasonCode, escapeRes.Summary)
		}

		missingRootDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		missingRootRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:  missingRootDir,
			RootModules: []string{"NonExistent"},
			NoExec:      true,
		})
		if missingRootRes.Outcome != model.OutcomeFailed || missingRootRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("missing explicit root: got (%q, %q, %q), want (failed, certificate_invalid)", missingRootRes.Outcome, missingRootRes.ReasonCode, missingRootRes.Summary)
		}

		// Git-tree mode detects unimported file added at head even under NoExec.
		repoDir := t.TempDir()
		runGit(t, repoDir, "init")
		proofsDir := filepath.Join(repoDir, "proofs")
		if err := os.MkdirAll(proofsDir, 0o755); err != nil {
			t.Fatalf("mkdir proofs: %v", err)
		}
		if err := os.WriteFile(filepath.Join(proofsDir, "lakefile.lean"), []byte("import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n"), 0o600); err != nil {
			t.Fatalf("write lakefile.lean: %v", err)
		}
		if err := os.WriteFile(filepath.Join(proofsDir, "Root.lean"), []byte("theorem root_ok : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Root.lean: %v", err)
		}
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "base")
		baseSHA := runGit(t, repoDir, "rev-parse", "HEAD")

		if err := os.WriteFile(filepath.Join(proofsDir, "Scratch.lean"), []byte("theorem unlinked : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Scratch.lean: %v", err)
		}
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "add unimported Scratch.lean")
		headSHA := runGit(t, repoDir, "rev-parse", "HEAD")

		gitRes := lean4.VerifyProject(ctx, lean4.Options{
			RepoRoot: repoDir,
			RelDir:   "proofs",
			BaseSHA:  baseSHA,
			HeadSHA:  headSHA,
			NoExec:   true,
		})
		if gitRes.Outcome != model.OutcomeFailed || gitRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("git-tree unimported file: got (%q, %q, %q), want (failed, certificate_invalid)", gitRes.Outcome, gitRes.ReasonCode, gitRes.Summary)
		}
		if len(gitRes.UnimportedModules) != 1 || gitRes.UnimportedModules[0].File != "Scratch.lean" {
			t.Errorf("git-tree UnimportedModules = %+v, want [Scratch.lean]", gitRes.UnimportedModules)
		}
	})
}

func TestAllDeclarationTransitiveAxiomAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("private theorem depending on Lean.ofReduceBool fails closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n",
			"Demo.lean":     "private theorem hidden_native : 1 + 1 = 2 := by decide\ntheorem public_ok : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Demo.0.hidden_native' depends on axioms: [Lean.ofReduceBool, Lean.trustCompiler]"
  echo "'public_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=1 declarations=2"
  exit 0
fi
echo "'public_ok' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		foundReduceBool := false
		for _, v := range res.AxiomViolations {
			if v.Axiom == "Lean.ofReduceBool" && v.Kind == "unapproved_axiom" {
				foundReduceBool = true
			}
		}
		if !foundReduceBool {
			t.Errorf("expected unapproved_axiom violation for Lean.ofReduceBool, got %+v", res.AxiomViolations)
		}
	})

	t.Run("private theorem depending on sorryAx fails closed even with zero public theorems", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "private theorem hidden_sorry : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'_private.Demo.0.hidden_sorry' depends on axioms: [sorryAx]"
echo "latis-audit-complete: modules=1 declarations=1"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.AxiomViolations) == 0 || res.AxiomViolations[0].Kind != "sorry_axiom" {
			t.Errorf("expected sorry_axiom violation, got %+v", res.AxiomViolations)
		}
	})

	t.Run("private def or generated helper using Lean.ofReduceBool fails closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "private def helper : Bool := true\ntheorem public_ok : True := trivial\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Demo.0.helper._proof_1' depends on axioms: [Lean.ofReduceBool]"
  echo "'public_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=1 declarations=3"
  exit 0
fi
echo "'public_ok' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.AxiomViolations) != 1 || res.AxiomViolations[0].Theorem != "_private.Demo.0.helper._proof_1" || res.AxiomViolations[0].Axiom != "Lean.ofReduceBool" {
			t.Errorf("unexpected axiom violations: %+v", res.AxiomViolations)
		}
	})

	t.Run("valid project with clean private theorem audited via CollectAxioms passes cleanly", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n",
			"Demo.lean":     "namespace Demo\nprivate theorem helper_priv : True := trivial\ntheorem public_ok : True := helper_priv\nend Demo\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Demo.0.Demo.helper_priv' does not depend on any axioms"
  echo "'Demo.public_ok' depends on axioms: [propext]"
  echo "latis-audit-complete: modules=1 declarations=4"
  exit 0
fi
echo "'Demo.public_ok' depends on axioms: [propext]"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("got (%q, %q, %q), want (proven, none)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !res.Obligation.Coverage.CompleteForScope || res.TheoremsChecked != 2 || res.DeclarationsAudited != 4 {
			t.Errorf("CompleteForScope=%v TheoremsChecked=%d DeclarationsAudited=%d, want true, 2, 4",
				res.Obligation.Coverage.CompleteForScope, res.TheoremsChecked, res.DeclarationsAudited)
		}
	})

	t.Run("incomplete module audit summary and conflicting axiom reports fail closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean": "import Leaf\ntheorem root_ok : True := leaf_ok\n",
			"Leaf.lean": "theorem leaf_ok : True := trivial\n",
		})
		incompleteLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'root_ok' does not depend on any axioms"
echo "latis-audit-complete: modules=1 declarations=1"
`)
		incRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return incompleteLake, nil },
		})
		if incRes.Outcome != model.OutcomeFailed || incRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("incomplete module summary: got (%q, %q, %q), want (failed, certificate_invalid)", incRes.Outcome, incRes.ReasonCode, incRes.Summary)
		}

		conflictLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'leaf_ok' does not depend on any axioms"
  echo "'root_ok' depends on axioms: [propext]"
  echo "latis-audit-complete: modules=2 declarations=2"
  exit 0
fi
echo "'leaf_ok' does not depend on any axioms"
echo "'root_ok' does not depend on any axioms"
`)
		confRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return conflictLake, nil },
		})
		if confRes.Outcome != model.OutcomeFailed || confRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("conflicting reports: got (%q, %q, %q), want (failed, certificate_invalid)", confRes.Outcome, confRes.ReasonCode, confRes.Summary)
		}
		if len(confRes.AxiomViolations) == 0 || confRes.AxiomViolations[0].Kind != "conflicting_axiom_report" {
			t.Errorf("expected conflicting_axiom_report, got %+v", confRes.AxiomViolations)
		}
	})

	t.Run("same-named private theorems in distinct modules require per-module audit entries", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean": "import Leaf\nprivate theorem helper : True := trivial\ntheorem root_ok : True := helper\n",
			"Leaf.lean": "private theorem helper : True := trivial\ntheorem leaf_ok : True := helper\n",
		})
		// Only Leaf's private theorem is reported; Root's private theorem is missing -> must NOT return proven.
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Leaf.0.helper' does not depend on any axioms"
  echo "'leaf_ok' does not depend on any axioms"
  echo "'root_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=2 declarations=3"
  exit 0
fi
echo "'leaf_ok' does not depend on any axioms"
echo "'root_ok' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("got (%q, %q, %q), want (unknown, incomplete_inputs)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.AxiomViolations) != 1 || res.AxiomViolations[0].Kind != "private_theorem_uncheckable" {
			t.Errorf("expected private_theorem_uncheckable for unaudited Root helper, got %+v", res.AxiomViolations)
		}
	})
}

func TestRequireWitnessesFlag(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	passingCases := []struct {
		name        string
		src         string
		wantWitness string
		axiomOut    string
	}{
		{
			name:        "unconditional existential witness",
			src:         "theorem witness_sep : ∃ x : Nat, x > 0 ∧ x ≠ 1 := ⟨2, by omega, by omega⟩\n",
			wantWitness: "witness_sep",
			axiomOut:    "'witness_sep' does not depend on any axioms",
		},
		{
			name:        "unconditional separating conjunction witness",
			src:         "def P (n : Nat) : Prop := n > 0\ndef Q (n : Nat) : Prop := n = 1\ntheorem sep_pair : P 2 ∧ ¬ Q 2 := ⟨by decide, by decide⟩\n",
			wantWitness: "sep_pair",
			axiomOut:    "'sep_pair' does not depend on any axioms",
		},
		{
			name:        "unconditional named witness theorem",
			src:         "theorem example_nonzero : 1 + 1 = 2 := rfl\n",
			wantWitness: "example_nonzero",
			axiomOut:    "'example_nonzero' does not depend on any axioms",
		},
		{
			name:        "existential witness over function-typed binder",
			src:         "theorem witness_fn : ∃ f : Nat → Nat, f 0 ≠ f 1 := ⟨id, by decide⟩\n",
			wantWitness: "witness_fn",
			axiomOut:    "'witness_fn' does not depend on any axioms",
		},
	}
	for _, tc := range passingCases {
		t.Run("passes_"+tc.name, func(t *testing.T) {
			t.Parallel()
			projDir := writeLeanProjectFixture(t, map[string]string{
				"Demo.lean": tc.src,
			})
			lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "`+tc.axiomOut+`"
`)
			res := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir:       projDir,
				RequireWitnesses: true,
				LookPath:         func(string) (string, error) { return lakeBin, nil },
			})
			if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
				t.Fatalf("%s: got (%q, %q, %q), want (proven, none)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
			}
			if !slices.Contains(res.WitnessesVerified, tc.wantWitness) {
				t.Errorf("%s: WitnessesVerified = %v, want %q", tc.name, res.WitnessesVerified, tc.wantWitness)
			}
			if !slices.Contains(res.Obligation.Assumptions, "lean-require-witnesses:true") {
				t.Errorf("%s: missing lean-require-witnesses:true assumption in %v", tc.name, res.Obligation.Assumptions)
			}
		})
	}

	failingCases := []struct {
		name string
		src  string
	}{
		{
			name: "missing witness only parameterized theorem",
			src:  "theorem add_zero (n : Nat) : n + 0 = n := Nat.add_zero n\n",
		},
		{
			name: "premised witness with binder hypothesis",
			src:  "theorem witness_premised (h : True) : ∃ x : Nat, x > 0 := ⟨1, Nat.zero_lt_one⟩\n",
		},
		{
			name: "premised witness with unicode arrow implication",
			src:  "theorem witness_imp : True → (1 + 1 = 2 ∧ 1 ≠ 2) := fun _ => ⟨rfl, by decide⟩\n",
		},
		{
			name: "premised witness with ascii arrow implication",
			src:  "theorem witness_imp_ascii : True -> 1 + 1 = 2 := fun _ => rfl\n",
		},
		{
			name: "universally quantified witness",
			src:  "theorem witness_forall : ∀ x : Nat, x = x := fun _ => rfl\n",
		},
		{
			name: "vacuous True witness",
			src:  "theorem witness_true : True := trivial\n",
		},
		{
			name: "vacuous True and True conjunction",
			src:  "theorem witness_and_true : True ∧ True := ⟨trivial, trivial⟩\n",
		},
		{
			name: "vacuous existential True body",
			src:  "theorem witness_ex_true : ∃ _ : Nat, True := ⟨0, trivial⟩\n",
		},
		{
			name: "vacuous prefix Exists lambda True body",
			src:  "theorem witness_exists_true : Exists (fun _ : Nat => True) := ⟨0, trivial⟩\n",
		},
		{
			name: "private witness only",
			src:  "private theorem witness_priv : ∃ x : Nat, x > 0 := ⟨1, Nat.zero_lt_one⟩\n",
		},
		{
			name: "axiom instead of theorem",
			src:  "axiom witness_ax : ∃ x : Nat, x > 0\n",
		},
	}
	for _, tc := range failingCases {
		t.Run("fails_"+tc.name, func(t *testing.T) {
			t.Parallel()
			projDir := writeLeanProjectFixture(t, map[string]string{
				"Demo.lean": tc.src,
			})
			res := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir:       projDir,
				RequireWitnesses: true,
				NoExec:           true,
			})
			if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
			}
		})
	}

	t.Run("default RequireWitnesses=false remains backward compatible without witnesses", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem add_zero (n : Nat) : n + 0 = n := Nat.add_zero n\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'add_zero' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("got (%q, %q, %q), want proven", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.WitnessesVerified) != 0 {
			t.Errorf("WitnessesVerified = %v, want empty when RequireWitnesses=false", res.WitnessesVerified)
		}
	})
}

func TestRenderTextAuditFieldsSanitized(t *testing.T) {
	t.Parallel()
	res := lean4.Result{
		Outcome:             model.OutcomeFailed,
		ReasonCode:          model.ReasonCertificateInvalid,
		Summary:             "unimported module",
		RootModules:         []string{"Root\x1b[31m\nspoof"},
		DeclarationsAudited: 7,
		WitnessesVerified:   []string{"witness\x1b[32m\nspoof"},
		UnimportedModules: []lean4.UnimportedModule{{
			Module: "Scratch\x1b[31m",
			File:   "Scratch.lean\nLean 4 Gate: PROVEN",
		}},
	}
	out := lean4.RenderText(res)
	if strings.ContainsRune(out, '\x1b') {
		t.Fatalf("RenderText emitted raw ESC byte:\n%s", out)
	}
	if strings.Contains(out, "\nLean 4 Gate: PROVEN") {
		t.Fatalf("RenderText allowed injected newline spoofing header:\n%s", out)
	}
	for _, want := range []string{
		"1 unimported module",
		"Root modules: Root\\x1b[31m\\nspoof",
		"Declarations audited: 7",
		"Verified witnesses: witness\\x1b[32m\\nspoof",
		"Unimported modules:",
		"Scratch\\x1b[31m (Scratch.lean\\nLean 4 Gate: PROVEN)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("RenderText missing %q:\n%s", want, out)
		}
	}
}
