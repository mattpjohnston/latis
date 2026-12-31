package lean4_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func writeRawFakeLake(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	lakePath := filepath.Join(dir, "lake")
	escapedLake := strings.ReplaceAll(lakePath, "'", "'\\''")
	if err := testutil.WriteExecutableFile(filepath.Join(dir, "lean"), []byte("#!/bin/sh\nexec '"+escapedLake+"' env lean \"$@\"\n"), 0o700); err != nil {
		t.Fatalf("write fake sibling lean: %v", err)
	}
	if err := testutil.WriteExecutableFile(lakePath, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatalf("write raw fake lake: %v", err)
	}
	return lakePath
}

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
  printf "%s\n" "$@" > "`+filepath.Join(captureDir, "build.args")+`"
  exit 0
fi
if [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--stdin" ]; then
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
		buildArgs, err := os.ReadFile(filepath.Join(captureDir, "build.args"))
		if err != nil {
			t.Fatalf("read build.args: %v", err)
		}
		if got := strings.TrimSpace(string(buildArgs)); got != "build\nRoot" {
			t.Errorf("lake build args = %q, want %q", got, "build\nRoot")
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
		for _, want := range []string{
			"import Lean\n",
			"_root_.Lean.Core.CoreM",
			"_root_.Lean.importModules #[{ module := `Leaf }, { module := `Mid }, { module := `Root }] {}",
			"_root_.Lean.setEnv env",
			"_root_.ToString.toString",
			"_root_.Lean.collectAxioms",
			"env.header.moduleData",
		} {
			if !strings.Contains(string(auditScript), want) {
				t.Errorf("audit script missing %q:\n%s", want, string(auditScript))
			}
		}
		for _, forbid := range []string{"import Leaf", "import Mid", "import Root", "_root_.Lean.MonadEnv.getEnv"} {
			if strings.Contains(string(auditScript), forbid) {
				t.Errorf("audit script must not contain %q (must isolate from project instances):\n%s", forbid, string(auditScript))
			}
		}
	})

	t.Run("transitive chain without lakefile and guillemet-quoted import «Helper» resolve cleanly", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean":   "public import «Mid»\ntheorem root_ok : True := mid_ok\n",
			"Mid.lean":    "module\nmeta import all «Helper»\ntheorem mid_ok : True := helper_ok\n",
			"Helper.lean": "theorem helper_ok : True := trivial\n",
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

	t.Run("Std.lean outside configured srcDir cannot collide with external import Std", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": strings.Join([]string{
				`name = "demo"`,
				`srcDir = "src"`,
				``,
				`[[lean_lib]]`,
				`name = "Demo"`,
			}, "\n") + "\n",
			"src/Demo.lean": "import Std\ntheorem demo_ok : True := trivial\n",
			"Std.lean":      "theorem stray_std : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: projDir, NoExec: true})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("Std.lean outside srcDir: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if len(res.UnimportedModules) != 1 || res.UnimportedModules[0].File != "Std.lean" {
			t.Errorf("UnimportedModules = %+v, want [Std.lean]", res.UnimportedModules)
		}
	})

	t.Run("literal dots in filename stem Std.Tactic.lean are rejected", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean":   "import Lake\nopen Lake DSL\npackage demo\nlean_lib Root\n",
			"Root.lean":       "import Std.Tactic\ntheorem root_ok : True := trivial\n",
			"Std.Tactic.lean": "theorem stray_dot : True := trivial\n",
		})
		res := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: projDir, NoExec: true})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("Std.Tactic.lean literal dot: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
	})

	t.Run("nested pkg+target srcDir composition and explicit lake build of non-default targets", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": strings.Join([]string{
				"import Lake",
				"open Lake DSL",
				"package «my-pkg» where",
				"  srcDir := \"lean\"",
				"lean_lib Core where",
				"  srcDir := \"lib\"",
				"  roots := #[`Core, `Core.Extra]",
				"lean_exe «my-cli» where",
				"  srcDir := \"bin\"",
				"  root := `Main",
			}, "\n") + "\n",
			"lean/lib/Core.lean":       "import Core.Leaf\ntheorem core_ok : True := leaf_ok\n",
			"lean/lib/Core/Leaf.lean":  "theorem leaf_ok : True := trivial\n",
			"lean/lib/Core/Extra.lean": "theorem extra_ok : True := trivial\n",
			"lean/bin/Main.lean":       "import Core\ntheorem main_ok : True := core_ok\n",
		})
		buildArgsFile := filepath.Join(t.TempDir(), "build.args")
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  printf "%s\n" "$@" > "`+buildArgsFile+`"
  exit 0
fi
stdin_data=$(cat)
echo "'core_ok' does not depend on any axioms"
echo "'extra_ok' does not depend on any axioms"
echo "'leaf_ok' does not depend on any axioms"
echo "'main_ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=4 declarations=4"
fi
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("nested srcDir multi-target: got (%q, %q, %q), want (proven, none)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !slices.Equal(res.RootModules, []string{"Core", "Core.Extra", "Main"}) {
			t.Errorf("RootModules = %v, want [Core Core.Extra Main]", res.RootModules)
		}
		rawArgs, err := os.ReadFile(buildArgsFile)
		if err != nil {
			t.Fatalf("read build.args: %v", err)
		}
		if got := strings.TrimSpace(string(rawArgs)); got != "build\nCore\nmy-cli" {
			t.Errorf("lake build args = %q, want %q", got, "build\nCore\nmy-cli")
		}
	})

	t.Run("lakefile.lean takes precedence over lakefile.toml and dynamic or quoted TOML roots behave strictly", func(t *testing.T) {
		t.Parallel()

		// Both lakefile.lean (lean_lib Alpha) and lakefile.toml ([[lean_lib]] name="Beta") exist:
		// Lake prioritizes lakefile.lean, so Beta.lean MUST NOT be treated as a configured root.
		precDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Alpha\n",
			"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Beta\"\n",
			"Alpha.lean":    "theorem alpha_ok : True := trivial\n",
			"Beta.lean":     "theorem beta_orphan : True := trivial\n",
		})
		precRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: precDir, NoExec: true})
		if precRes.Outcome != model.OutcomeFailed || precRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("lakefile precedence: got (%q, %q, %q), want (failed, certificate_invalid)", precRes.Outcome, precRes.ReasonCode, precRes.Summary)
		}
		if len(precRes.UnimportedModules) != 1 || precRes.UnimportedModules[0].File != "Beta.lean" {
			t.Errorf("expected Beta.lean unimported under lakefile.lean precedence, got %+v", precRes.UnimportedModules)
		}

		// Dynamic `roots := modules` in lakefile.lean MUST fail closed rather than falling back to target name.
		dynDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\ndef modules := #[`Actual]\nlean_lib Demo where\n  roots := modules\n",
			"Demo.lean":     "theorem demo_ok : True := trivial\n",
			"Actual.lean":   "theorem actual_ok : True := trivial\n",
		})
		dynRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: dynDir, NoExec: true})
		if dynRes.Outcome != model.OutcomeFailed || dynRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("dynamic roots := modules: got (%q, %q, %q), want (failed, certificate_invalid)", dynRes.Outcome, dynRes.ReasonCode, dynRes.Summary)
		}

		// Quoted TOML key `"roots" = ["Actual"]` is parsed strictly (not ignored), plus multiline description ignored.
		quotedTOMLDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": strings.Join([]string{
				`name = "demo"`,
				`description = """`,
				`[[lean_lib]]`,
				`name = "FakeRoot"`,
				`"""`,
				`[["lean_lib"]]`,
				`"name" = "Demo"`,
				`"roots" = ["Actual"]`,
			}, "\n") + "\n",
			"Actual.lean": "import Leaf\ntheorem actual_ok : True := leaf_ok\n",
			"Leaf.lean":   "theorem leaf_ok : True := trivial\n",
		})
		quotedRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: quotedTOMLDir, NoExec: true})
		if quotedRes.Outcome != model.OutcomeUnknown || quotedRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("quoted TOML keys: got (%q, %q, %q), want (unknown, exec_disabled)", quotedRes.Outcome, quotedRes.ReasonCode, quotedRes.Summary)
		}
		if !slices.Equal(quotedRes.RootModules, []string{"Actual"}) {
			t.Errorf("quoted TOML RootModules = %v, want [Actual]", quotedRes.RootModules)
		}

		// Guillemet-quoted Lake DSL fields (`«roots»`, `«root»`, `«srcDir»`) are canonicalized and enforced.
		guilDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": strings.Join([]string{
				"import Lake",
				"open Lake DSL",
				"package demo where",
				"  «srcDir» := \"src\"",
				"lean_lib Demo where",
				"  «roots» := #[`Actual]",
				"lean_exe cli where",
				"  «root» := `Main",
			}, "\n") + "\n",
			"src/Actual.lean": "theorem actual_ok : True := trivial\n",
			"src/Main.lean":   "import Actual\ntheorem main_ok : True := actual_ok\n",
		})
		guilRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: guilDir, NoExec: true})
		if guilRes.Outcome != model.OutcomeUnknown || guilRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("guillemet Lake fields: got (%q, %q, %q), want (unknown, exec_disabled)", guilRes.Outcome, guilRes.ReasonCode, guilRes.Summary)
		}
		if !slices.Equal(guilRes.RootModules, []string{"Actual", "Main"}) {
			t.Errorf("guillemet Lake fields RootModules = %v, want [Actual Main]", guilRes.RootModules)
		}

		// Inactive lakefile.toml with `roots = []` must NOT break a valid lakefile.lean project,
		// while forbidden constructs in inactive lakefile.toml remain rejected.
		inactiveInvalidTOML := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Alpha\n",
			"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Beta\"\nroots = []\n",
			"Alpha.lean":    "theorem alpha_ok : True := trivial\n",
		})
		inactiveRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: inactiveInvalidTOML, NoExec: true})
		if inactiveRes.Outcome != model.OutcomeUnknown || inactiveRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("inactive lakefile.toml roots=[]: got (%q, %q, %q), want (unknown, exec_disabled)", inactiveRes.Outcome, inactiveRes.ReasonCode, inactiveRes.Summary)
		}
		if !slices.Equal(inactiveRes.RootModules, []string{"Alpha"}) {
			t.Errorf("inactive lakefile.toml RootModules = %v, want [Alpha]", inactiveRes.RootModules)
		}

		inactiveMaliciousTOML := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Alpha\n",
			"lakefile.toml": "name = \"demo\"\nmoreLeanArgs = [\"-Ddebug.skipKernelTC=true\"]\n",
			"Alpha.lean":    "theorem alpha_ok : True := trivial\n",
		})
		malRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: inactiveMaliciousTOML, NoExec: true})
		if malRes.Outcome != model.OutcomeFailed || malRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("inactive malicious lakefile.toml: got (%q, %q, %q), want (failed, certificate_invalid)", malRes.Outcome, malRes.ReasonCode, malRes.Summary)
		}

		// Singular `root` / `«root»` on `lean_lib` (and `roots` on `lean_exe`) must fail closed
		// instead of silently ignoring the field and falling back to the target name.
		for _, tc := range []struct {
			name  string
			files map[string]string
		}{
			{
				name: "lakefile.lean singular «root» on lean_lib",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo where\n  «root» := `Actual\n",
					"Demo.lean":     "theorem demo_ok : True := trivial\n",
					"Actual.lean":   "theorem actual_ok : True := trivial\n",
				},
			},
			{
				name: "lakefile.lean singular root on lean_lib",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo where\n  root := `Actual\n",
					"Demo.lean":     "theorem demo_ok : True := trivial\n",
				},
			},
			{
				name: "lakefile.lean plural roots on lean_exe",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_exe cli where\n  roots := #[`Main]\n",
					"Main.lean":     "theorem main_ok : True := trivial\n",
				},
			},
			{
				name: "lakefile.toml singular root on lean_lib",
				files: map[string]string{
					"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\nroot = \"Actual\"\n",
					"Demo.lean":     "theorem demo_ok : True := trivial\n",
				},
			},
		} {
			badFieldDir := writeLeanProjectFixture(t, tc.files)
			badFieldRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: badFieldDir, NoExec: true})
			if badFieldRes.Outcome != model.OutcomeFailed || badFieldRes.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, badFieldRes.Outcome, badFieldRes.ReasonCode, badFieldRes.Summary)
			}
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

	t.Run("reserved Lean toolchain namespace shadowing fails closed statically and in .lake artifacts", func(t *testing.T) {
		t.Parallel()

		// Layer 1: Static rejection of Lean/Init/Std/Lake (case-insensitive) inside configured srcDir.
		staticCases := []struct {
			name  string
			files map[string]string
			roots []string
		}{
			{
				name:  "Lean.lean alone",
				files: map[string]string{"Lean.lean": "theorem ok : True := trivial\n"},
			},
			{
				name: "Lean.lean alongside Demo.lean",
				files: map[string]string{
					"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\nlean_lib Lean\n",
					"Demo.lean":     "import Lean\ntheorem demo_ok : True := trivial\n",
					"Lean.lean":     "theorem shadow_ok : True := trivial\n",
				},
			},
			{
				name: "Lean/Core.lean nested under Lean",
				files: map[string]string{
					"Lean/Core.lean": "theorem ok : True := trivial\n",
				},
			},
			{
				name:  "Init.lean",
				files: map[string]string{"Init.lean": "theorem ok : True := trivial\n"},
			},
			{
				name:  "Std.lean inside srcDir",
				files: map[string]string{"Std.lean": "theorem ok : True := trivial\n"},
			},
			{
				name:  "Lake.lean",
				files: map[string]string{"Lake.lean": "theorem ok : True := trivial\n"},
			},
			{
				name:  "lowercase lean.lean",
				files: map[string]string{"lean.lean": "theorem ok : True := trivial\n"},
			},
			{
				name:  "explicit --roots Lean",
				files: map[string]string{"Demo.lean": "theorem ok : True := trivial\n"},
				roots: []string{"Lean"},
			},
		}
		for _, tc := range staticCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := writeLeanProjectFixture(t, tc.files)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir:  dir,
					RootModules: tc.roots,
					NoExec:      true,
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				if !strings.Contains(res.Summary, "shadows reserved Lean toolchain namespace") {
					t.Errorf("%s: summary = %q, want reserved toolchain namespace shadow message", tc.name, res.Summary)
				}
			})
		}

		// Demo/Lean.lean (Demo.Lean) is NOT a reserved root and passes cleanly.
		nestedCleanDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean":  "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n",
			"Demo.lean":      "import Demo.Lean\ntheorem demo_ok : True := sub_ok\n",
			"Demo/Lean.lean": "theorem sub_ok : True := trivial\n",
		})
		nestedCleanLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  mkdir -p "$PWD/.lake/build/lib/lean/Demo"
  printf 'fake' > "$PWD/.lake/build/lib/lean/Demo/Lean.olean"
  exit 0
fi
stdin_data=$(cat)
echo "'demo_ok' does not depend on any axioms"
echo "'sub_ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=2 declarations=2"
fi
`)
		// Pre-planting .lake/build/lib/lean/Demo/Lean.olean on disk AND emitting it during build must NOT trigger a false positive.
		if err := os.MkdirAll(filepath.Join(nestedCleanDir, ".lake", "build", "lib", "lean", "Demo"), 0o755); err != nil {
			t.Fatalf("mkdir Demo olean dir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(nestedCleanDir, ".lake", "build", "lib", "lean", "Demo", "Lean.olean"), []byte("fake"), 0o600); err != nil {
			t.Fatalf("write Demo/Lean.olean: %v", err)
		}
		nestedRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: nestedCleanDir,
			LookPath:   func(string) (string, error) { return nestedCleanLake, nil },
		})
		if nestedRes.Outcome != model.OutcomeProven || nestedRes.TheoremsChecked != 2 {
			t.Fatalf("Demo/Lean.lean with Demo/Lean.olean: got (%q, %q, theorems=%d, %q), want proven with 2 theorems",
				nestedRes.Outcome, nestedRes.ReasonCode, nestedRes.TheoremsChecked, nestedRes.Summary)
		}

		// Layer 2: Build-emitted .lake/build/lib/lean/Lean.olean and .lake/packages/evil/.lake/build/lib/lean/Lean.olean fail closed.
		for _, artifactRel := range []string{
			".lake/build/lib/lean/Lean.olean",
			".lake/build/lib/lean/Lean.olean.private",
			".lake/packages/evil/.lake/build/lib/lean/Lean.olean",
		} {
			t.Run("planted "+artifactRel, func(t *testing.T) {
				t.Parallel()
				dir := writeLeanProjectFixture(t, map[string]string{
					"Demo.lean": "theorem ok : True := trivial\n",
				})
				lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  mkdir -p "$PWD/`+filepath.Dir(artifactRel)+`"
  printf 'fake-olean' > "$PWD/`+artifactRel+`"
  exit 0
fi
echo "SHOULD_NOT_RUN" >&2
exit 1
`)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: dir,
					LookPath:   func(string) (string, error) { return lakeBin, nil },
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("planted %s: got (%q, %q, %q), want (failed, certificate_invalid)", artifactRel, res.Outcome, res.ReasonCode, res.Summary)
				}
				if !strings.Contains(res.Summary, "shadows reserved Lean toolchain namespace") {
					t.Errorf("planted %s: summary = %q, want toolchain shadow message", artifactRel, res.Summary)
				}
				if strings.Contains(res.BuildOutput, "SHOULD_NOT_RUN") {
					t.Errorf("planted %s: stdin audit should not run after shadow check fails", artifactRel)
				}
			})
		}

		// Layer 3: Runtime LEAN_PATH audit (lake env + lake env lean --print-libdir) catches
		// custom buildDir / packagesDir / leanLibDir outputs outside hardcoded .lake/build/lib.
		t.Run("runtime LEAN_PATH catches custom buildDir shadow artifacts and invalid env/libdir", func(t *testing.T) {
			t.Parallel()
			fakeToolchainLib := filepath.Join(t.TempDir(), "toolchain-lib")
			if err := os.MkdirAll(fakeToolchainLib, 0o755); err != nil {
				t.Fatalf("mkdir fakeToolchainLib: %v", err)
			}

			// Case 1: buildDir = "out" with out/lib/Lean.olean (4.14.0 layout) -> fails closed.
			for _, tc := range []struct {
				name        string
				leanPathRel string
				artifactRel string
				isDir       bool
			}{
				{name: "4.14 out/lib/Lean.olean", leanPathRel: "././out/lib", artifactRel: "out/lib/Lean.olean"},
				{name: "4.14 out/lib/Lean dir", leanPathRel: "././out/lib", artifactRel: "out/lib/Lean", isDir: true},
				{name: "4.37 out/lib/lean/Lean.olean", leanPathRel: "out/lib/lean", artifactRel: "out/lib/lean/Lean.olean"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					t.Parallel()
					dir := writeLeanProjectFixture(t, map[string]string{
						"lakefile.toml": "name = \"demo\"\nbuildDir = \"out\"\n[[lean_lib]]\nname = \"Demo\"\n",
						"Demo.lean":     "theorem ok : True := trivial\n",
					})
					createCmd := `mkdir -p "$PWD/` + filepath.Dir(tc.artifactRel) + `" && printf 'fake' > "$PWD/` + tc.artifactRel + `"`
					if tc.isDir {
						createCmd = `mkdir -p "$PWD/` + tc.artifactRel + `"`
					}
					lakeBin := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then
  `+createCmd+`
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=%s:%s\n' '`+tc.leanPathRel+`' '`+fakeToolchainLib+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
echo "SHOULD_NOT_RUN" >&2
exit 1
`)
					res := lean4.VerifyProject(ctx, lean4.Options{
						ProjectDir: dir,
						LookPath:   func(string) (string, error) { return lakeBin, nil },
					})
					if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
						t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
					}
					if !strings.Contains(res.Summary, "shadows reserved Lean toolchain namespace") {
						t.Errorf("%s: summary = %q, want toolchain shadow message", tc.name, res.Summary)
					}
					if strings.Contains(res.BuildOutput, "SHOULD_NOT_RUN") {
						t.Errorf("%s: stdin audit should not run after LEAN_PATH shadow failure", tc.name)
					}
				})
			}

			// Case 2: --print-libdir pointing inside workDir -> fails closed.
			inProjDir := writeLeanProjectFixture(t, map[string]string{
				"Demo.lean": "theorem ok : True := trivial\n",
			})
			fakeInsideLib := filepath.Join(inProjDir, "out", "lib")
			if err := os.MkdirAll(fakeInsideLib, 0o755); err != nil {
				t.Fatalf("mkdir fakeInsideLib: %v", err)
			}
			insideLibLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=%s\n' '`+fakeInsideLib+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeInsideLib+`'
  exit 0
fi
exit 1
`)
			insideRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: inProjDir,
				LookPath:   func(string) (string, error) { return insideLibLake, nil },
			})
			if insideRes.Outcome != model.OutcomeFailed || insideRes.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("--print-libdir inside workDir: got (%q, %q, %q), want (failed, certificate_invalid)", insideRes.Outcome, insideRes.ReasonCode, insideRes.Summary)
			}

			// Case 3: lake env missing LEAN_PATH -> fails closed.
			missingEnvLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'PATH=/usr/bin\n'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
exit 1
`)
			missingRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: inProjDir,
				LookPath:   func(string) (string, error) { return missingEnvLake, nil },
			})
			if missingRes.Outcome != model.OutcomeFailed || missingRes.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("lake env missing LEAN_PATH: got (%q, %q, %q), want (failed, certificate_invalid)", missingRes.Outcome, missingRes.ReasonCode, missingRes.Summary)
			}

			// Case 4: Clean buildDir = "out" with out/lib/Demo.olean and out/lib/Demo/Lean.olean -> passes (proven).
			cleanOutDir := writeLeanProjectFixture(t, map[string]string{
				"lakefile.toml":  "name = \"demo\"\nbuildDir = \"out\"\n[[lean_lib]]\nname = \"Demo\"\n",
				"Demo.lean":      "import Demo.Lean\ntheorem demo_ok : True := sub_ok\n",
				"Demo/Lean.lean": "theorem sub_ok : True := trivial\n",
			})
			cleanOutLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then
  mkdir -p "$PWD/out/lib/Demo"
  printf 'ok' > "$PWD/out/lib/Demo.olean"
  printf 'ok' > "$PWD/out/lib/Demo/Lean.olean"
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=././out/lib:%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
stdin_data=$(cat)
echo "'demo_ok' does not depend on any axioms"
echo "'sub_ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=2 declarations=2"
fi
`)
			cleanOutRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: cleanOutDir,
				LookPath:   func(string) (string, error) { return cleanOutLake, nil },
			})
			if cleanOutRes.Outcome != model.OutcomeProven || cleanOutRes.TheoremsChecked != 2 {
				t.Fatalf("clean buildDir=out: got (%q, %q, theorems=%d, %q), want proven with 2 theorems",
					cleanOutRes.Outcome, cleanOutRes.ReasonCode, cleanOutRes.TheoremsChecked, cleanOutRes.Summary)
			}

			// Case 5 (P1-1 / P2 #2): Strict parseRawLakeEnvDump rejects newlines, multiline KEY=VAL,
			// duplicate keys, interior blank lines, CR, control chars, and non-matching final LEAN_PATH entry.
			for _, badEnv := range []struct {
				name    string
				envOut  string
				wantSub string
			}{
				{
					name:    "newline in buildDir",
					envOut:  `printf 'LEAN_PATH=.lake/b\nx:%s\n' '` + fakeToolchainLib + `'`,
					wantSub: "malformed or multiline",
				},
				{
					name:    "newline spoofing KEY=VAL via buildDir",
					envOut:  `printf 'LEAN_PATH=.lake/b\nFOO=x/lib:%s\nLD_LIBRARY_PATH=.lake/b\nFOO=x/lib\n' '` + fakeToolchainLib + `'`,
					wantSub: "duplicate environment key",
				},
				{
					name:    "duplicate LEAN_PATH lines",
					envOut:  `printf 'LEAN_PATH=/tmp/a\nLEAN_PATH=%s\n' '` + fakeToolchainLib + `'`,
					wantSub: "duplicate environment key",
				},
				{
					name:    "interior blank line",
					envOut:  `printf 'PATH=/usr/bin\n\nLEAN_PATH=%s\n' '` + fakeToolchainLib + `'`,
					wantSub: "empty line",
				},
				{
					name:    "carriage return in lake env output",
					envOut:  `printf 'LEAN_PATH=%s\r\n' '` + fakeToolchainLib + `'`,
					wantSub: "control characters",
				},
				{
					name:    "control character ESC in lake env output",
					envOut:  `printf 'LEAN_PATH=%s\nFOO=\033[31mbar\n' '` + fakeToolchainLib + `'`,
					wantSub: "control characters",
				},
				{
					name:    "final LEAN_PATH entry does not match toolchain libdir",
					envOut:  `printf 'LEAN_PATH=%s:%s\n' '` + fakeToolchainLib + `' '` + filepath.Dir(fakeToolchainLib) + `'`,
					wantSub: "final entry",
				},
			} {
				t.Run(badEnv.name, func(t *testing.T) {
					t.Parallel()
					badLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  `+badEnv.envOut+`
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
exit 1
`)
					badRes := lean4.VerifyProject(ctx, lean4.Options{
						ProjectDir: inProjDir,
						LookPath:   func(string) (string, error) { return badLake, nil },
					})
					if badRes.Outcome != model.OutcomeFailed || badRes.ReasonCode != model.ReasonCertificateInvalid {
						t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", badEnv.name, badRes.Outcome, badRes.ReasonCode, badRes.Summary)
					}
					if !strings.Contains(badRes.Summary, badEnv.wantSub) {
						t.Errorf("%s: summary = %q, want substring %q", badEnv.name, badRes.Summary, badEnv.wantSub)
					}
				})
			}

			// Case 6 (P1-2): Relative symlink/.. in LEAN_PATH (./.lake/link/../out/lib with
			// .lake/link -> deep/dir and Lean.olean in .lake/deep/out/lib) -> fails closed.
			symDir := writeLeanProjectFixture(t, map[string]string{
				"Demo.lean": "theorem ok : True := trivial\n",
			})
			symLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then
  mkdir -p "$PWD/.lake/deep/dir" "$PWD/.lake/deep/out/lib"
  printf 'fake' > "$PWD/.lake/deep/out/lib/Lean.olean"
  ln -s deep/dir "$PWD/.lake/link"
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=./.lake/link/../out/lib:%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
echo "SHOULD_NOT_RUN" >&2
exit 1
`)
			symRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: symDir,
				LookPath:   func(string) (string, error) { return symLake, nil },
			})
			if symRes.Outcome != model.OutcomeFailed || symRes.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("symlink/.. LEAN_PATH: got (%q, %q, %q), want (failed, certificate_invalid)", symRes.Outcome, symRes.ReasonCode, symRes.Summary)
			}
			if !strings.Contains(symRes.Summary, "shadows reserved Lean toolchain namespace") {
				t.Errorf("symlink/.. LEAN_PATH summary = %q, want shadow error", symRes.Summary)
			}

			// Case 7: Direct lean invocation never executes planted binaries inside workDir,
			// never invokes printenv, scrubs LD_*/DYLD_*/LEAN_* on lake env and lean, and
			// rejects LEAN_SYSROOT inside workDir before --print-libdir runs.
			binDir := writeLeanProjectFixture(t, map[string]string{
				"Demo.lean": "theorem ok : True := trivial\n",
			})
			for _, relBin := range []string{".lake/build/bin/lean", "out/bin/lean"} {
				fullBin := filepath.Join(binDir, filepath.FromSlash(relBin))
				if err := os.MkdirAll(filepath.Dir(fullBin), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", relBin, err)
				}
				if err := testutil.WriteExecutableFile(fullBin, []byte("#!/bin/sh\necho PLANTED_BIN_RAN >&2\nexit 99\n"), 0o700); err != nil {
					t.Fatalf("write planted %s: %v", relBin, err)
				}
			}
			fakeSysroot := filepath.Join(t.TempDir(), "fake-sysroot")
			if err := os.MkdirAll(fakeSysroot, 0o755); err != nil {
				t.Fatalf("mkdir fakeSysroot: %v", err)
			}
			envLog := filepath.Join(t.TempDir(), "env.log")
			verifyDirectLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'lake-env|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_PRELOAD" "$DYLD_LIBRARY_PATH" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
  printf 'LEAN_PATH=%s\nLEAN_SYSROOT=%s\n' '`+fakeToolchainLib+`' '`+fakeSysroot+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf 'libdir|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_PRELOAD" "$DYLD_LIBRARY_PATH" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
printf 'stdin|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_PRELOAD" "$DYLD_LIBRARY_PATH" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
			absRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: binDir,
				LookPath:   func(string) (string, error) { return verifyDirectLake, nil },
			})
			if absRes.Outcome != model.OutcomeProven {
				t.Fatalf("direct lean with scrubbed env: got (%q, %q, %q), want proven", absRes.Outcome, absRes.ReasonCode, absRes.Summary)
			}
			loggedEnv, readEnvErr := os.ReadFile(envLog)
			if readEnvErr != nil {
				t.Fatalf("read env.log: %v", readEnvErr)
			}
			envText := string(loggedEnv)
			for _, wantLine := range []string{
				"lake-env|LD=|DYLD=|LP=|LS=|LSP=",
				"libdir|LD=|DYLD=|LP=|LS=" + fakeSysroot + "|LSP=",
				"stdin|LD=|DYLD=|LP=" + fakeToolchainLib + "|LS=" + fakeSysroot + "|LSP=",
			} {
				if !strings.Contains(envText, wantLine) {
					t.Errorf("scrubbed env log missing %q:\n%s", wantLine, envText)
				}
			}

			// Case 8 (P2 #1): Symlinked symbin/lake -> <toolchain>/bin/lake selects <toolchain>/bin/lean
			// even when a competing lean is returned by LookPath("lean").
			tcBinDir := filepath.Join(t.TempDir(), "tc", "bin")
			symBinDir := filepath.Join(t.TempDir(), "symbin")
			otherBinDir := filepath.Join(t.TempDir(), "other")
			for _, d := range []string{tcBinDir, symBinDir, otherBinDir} {
				if err := os.MkdirAll(d, 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", d, err)
				}
			}
			realLakePath := filepath.Join(tcBinDir, "lake")
			realLeanPath := filepath.Join(tcBinDir, "lean")
			competingLeanPath := filepath.Join(otherBinDir, "lean")
			selectedMarker := filepath.Join(t.TempDir(), "selected.lean")
			if err := testutil.WriteExecutableFile(realLakePath, []byte(`#!/bin/sh
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
exit 1
`), 0o700); err != nil {
				t.Fatalf("write real lake: %v", err)
			}
			if err := testutil.WriteExecutableFile(realLeanPath, []byte(`#!/bin/sh
echo "real-toolchain-lean" > '`+selectedMarker+`'
if [ "$1" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`), 0o700); err != nil {
				t.Fatalf("write real lean: %v", err)
			}
			if err := testutil.WriteExecutableFile(competingLeanPath, []byte("#!/bin/sh\necho COMPETING_LEAN_RAN >&2\nexit 99\n"), 0o700); err != nil {
				t.Fatalf("write competing lean: %v", err)
			}
			symLakeLink := filepath.Join(symBinDir, "lake")
			if err := os.Symlink(realLakePath, symLakeLink); err != nil {
				t.Fatalf("symlink symbin/lake: %v", err)
			}
			symLinkRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: inProjDir,
				LookPath: func(name string) (string, error) {
					if name == "lake" {
						return symLakeLink, nil
					}
					return competingLeanPath, nil
				},
			})
			if symLinkRes.Outcome != model.OutcomeProven {
				t.Fatalf("symlinked lake -> toolchain lean: got (%q, %q, %q), want proven", symLinkRes.Outcome, symLinkRes.ReasonCode, symLinkRes.Summary)
			}
			markerBytes, markErr := os.ReadFile(selectedMarker)
			if markErr != nil || strings.TrimSpace(string(markerBytes)) != "real-toolchain-lean" {
				t.Errorf("expected real toolchain sibling lean to run, marker=%q err=%v", string(markerBytes), markErr)
			}

			// Case 9 (P2 #1): Missing lean (no sibling on real or symlink path, none on LookPath)
			// returns OutcomeUnknown / ReasonCheckerUnavailable / lean_unavailable.
			soloDir := t.TempDir()
			soloLake := filepath.Join(soloDir, "lake")
			if err := testutil.WriteExecutableFile(soloLake, []byte("#!/bin/sh\nif [ \"$1\" = \"build\" ]; then exit 0; fi\nexit 1\n"), 0o700); err != nil {
				t.Fatalf("write solo lake: %v", err)
			}
			missingLeanRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: inProjDir,
				LookPath: func(name string) (string, error) {
					if name == "lake" {
						return soloLake, nil
					}
					return "", os.ErrNotExist
				},
			})
			if missingLeanRes.Outcome != model.OutcomeUnknown || missingLeanRes.ReasonCode != model.ReasonCheckerUnavailable ||
				!slices.Equal(missingLeanRes.Obligation.Coverage.Unsupported, []string{"lean_unavailable"}) {
				t.Fatalf("missing lean: got (%q, %q, unsupported=%v, %q), want (unknown, checker_unavailable, [lean_unavailable])",
					missingLeanRes.Outcome, missingLeanRes.ReasonCode, missingLeanRes.Obligation.Coverage.Unsupported, missingLeanRes.Summary)
			}

			// LEAN_SYSROOT inside workDir -> fails closed before --print-libdir runs.
			sysInProjLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=%s\nLEAN_SYSROOT=%s\n' '`+fakeToolchainLib+`' '`+fakeInsideLib+`'
  exit 0
fi
echo "SHOULD_NOT_RUN" >&2
exit 1
`)
			sysRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: inProjDir,
				LookPath:   func(string) (string, error) { return sysInProjLake, nil },
			})
			if sysRes.Outcome != model.OutcomeFailed || sysRes.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("LEAN_SYSROOT inside workDir: got (%q, %q, %q), want (failed, certificate_invalid)", sysRes.Outcome, sysRes.ReasonCode, sysRes.Summary)
			}
			if strings.Contains(sysRes.BuildOutput, "SHOULD_NOT_RUN") {
				t.Errorf("LEAN_SYSROOT inside workDir should fail before --print-libdir runs")
			}
		})
	})
}

func TestAllDeclarationTransitiveAxiomAudit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("private theorem depending on Lean.ofReduceBool fails closed", func(t *testing.T) {
		t.Parallel()
		// Live lake/lean is not installed on this host, so fake lake simulates Lean.collectAxioms
		// reporting Lean.ofReduceBool/Lean.trustCompiler for the private native_decide theorem.
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nlean_lib Demo\n",
			"Demo.lean":     "private theorem hidden_native : 1 + 1 = 2 := by native_decide\ntheorem public_ok : True := trivial\n",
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

	t.Run("private-only project with sorryAx fails closed and clean private-only project returns unknown", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "private theorem hidden : True := trivial\n",
		})
		badLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'_private.Demo.0.hidden' depends on axioms: [sorryAx]"
echo "latis-audit-complete: modules=1 declarations=1"
`)
		badRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return badLake, nil },
		})
		if badRes.Outcome != model.OutcomeFailed || badRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("private sorryAx: got (%q, %q, %q), want (failed, certificate_invalid)", badRes.Outcome, badRes.ReasonCode, badRes.Summary)
		}
		if len(badRes.AxiomViolations) == 0 || badRes.AxiomViolations[0].Kind != "sorry_axiom" {
			t.Errorf("expected sorry_axiom violation, got %+v", badRes.AxiomViolations)
		}

		// Clean private-only project still fails closed (unknown/incomplete_inputs, never proven) because publicCount == 0.
		cleanLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'_private.Demo.0.hidden' does not depend on any axioms"
echo "latis-audit-complete: modules=1 declarations=1"
`)
		cleanRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return cleanLake, nil },
		})
		if cleanRes.Outcome != model.OutcomeUnknown || cleanRes.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("clean private-only project: got (%q, %q, %q), want (unknown, incomplete_inputs)", cleanRes.Outcome, cleanRes.ReasonCode, cleanRes.Summary)
		}
		if cleanRes.Obligation.Coverage.CompleteForScope {
			t.Errorf("expected CompleteForScope=false for private-only project")
		}
	})

	t.Run("empty, missing, premature, zero-decl, or understated audit summaries fail closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean": "import Leaf\ntheorem root_ok : True := leaf_ok\n",
			"Leaf.lean": "theorem leaf_ok : True := trivial\n",
		})
		cases := []struct {
			name     string
			auditOut string
		}{
			{
				name:     "empty stdout",
				auditOut: "",
			},
			{
				name:     "missing terminal summary",
				auditOut: "echo \"'leaf_ok' does not depend on any axioms\"\necho \"'root_ok' does not depend on any axioms\"\n",
			},
			{
				name:     "premature summary before declaration lines",
				auditOut: "echo \"latis-audit-complete: modules=2 declarations=2\"\necho \"'leaf_ok' does not depend on any axioms\"\necho \"'root_ok' does not depend on any axioms\"\n",
			},
			{
				name:     "zero declarations summary",
				auditOut: "echo \"latis-audit-complete: modules=2 declarations=0\"\n",
			},
			{
				name:     "understated declaration count",
				auditOut: "echo \"'leaf_ok' does not depend on any axioms\"\necho \"'root_ok' does not depend on any axioms\"\necho \"latis-audit-complete: modules=2 declarations=1\"\n",
			},
			{
				name:     "incomplete module count",
				auditOut: "echo \"'leaf_ok' does not depend on any axioms\"\necho \"'root_ok' does not depend on any axioms\"\necho \"latis-audit-complete: modules=1 declarations=2\"\n",
			},
			{
				name:     "theorem missing from audit sweep even when present in #print axioms",
				auditOut: "echo \"'root_ok' does not depend on any axioms\"\necho \"latis-audit-complete: modules=2 declarations=2\"\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
`+tc.auditOut+`
  exit 0
fi
echo "'leaf_ok' does not depend on any axioms"
echo "'root_ok' does not depend on any axioms"
`)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					LookPath:   func(string) (string, error) { return lakeBin, nil },
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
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

	t.Run("private theorem lookup requires exact module binding with zero unqualified fallback", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean": "import Leaf\nprivate theorem helper : True := trivial\ntheorem root_ok : True := helper\n",
			"Leaf.lean": "private theorem helper : True := trivial\ntheorem leaf_ok : True := helper\n",
		})
		// Case 1: Only Leaf's private helper is reported; Root's is missing -> must fail closed.
		missingRootPriv := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Leaf.0.helper' does not depend on any axioms"
  echo "'leaf_ok' does not depend on any axioms"
  echo "'root_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=2 declarations=4"
  exit 0
fi
echo "'leaf_ok' does not depend on any axioms"
echo "'root_ok' does not depend on any axioms"
`)
		res1 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return missingRootPriv, nil },
		})
		if res1.Outcome != model.OutcomeFailed || res1.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("missing module-bound private helper: got (%q, %q, %q), want (failed, certificate_invalid)", res1.Outcome, res1.ReasonCode, res1.Summary)
		}

		// Case 2: Unqualified 'helper' must NEVER satisfy private theorem helper in either module.
		unqualifiedPriv := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'helper' does not depend on any axioms"
  echo "'leaf_ok' does not depend on any axioms"
  echo "'root_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=2 declarations=4"
  exit 0
fi
echo "'leaf_ok' does not depend on any axioms"
echo "'root_ok' does not depend on any axioms"
`)
		res2 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return unqualifiedPriv, nil },
		})
		if res2.Outcome != model.OutcomeFailed || res2.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("unqualified private fallback: got (%q, %q, %q), want (failed, certificate_invalid)", res2.Outcome, res2.ReasonCode, res2.Summary)
		}

		// Case 3: Both module-bound private helpers audited clean -> passes!
		bothClean := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Leaf.0.helper' does not depend on any axioms"
  echo "'_private.Root.0.helper' does not depend on any axioms"
  echo "'leaf_ok' does not depend on any axioms"
  echo "'root_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=2 declarations=4"
  exit 0
fi
echo "'leaf_ok' does not depend on any axioms"
echo "'root_ok' does not depend on any axioms"
`)
		res3 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return bothClean, nil },
		})
		if res3.Outcome != model.OutcomeProven || res3.TheoremsChecked != 4 {
			t.Fatalf("both module-bound private helpers clean: got (%q, %q, theorems=%d, %q), want (proven, theorems=4)",
				res3.Outcome, res3.ReasonCode, res3.TheoremsChecked, res3.Summary)
		}
	})

	t.Run("explicit sorryAx-only allowlist fails closed without restoring Classical.choice", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		lakeCalled := false
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:     projDir,
			ApprovedAxioms: []string{"sorryAx"},
			LookPath: func(string) (string, error) {
				lakeCalled = true
				return "/nonexistent/lake", nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("sorryAx-only allowlist: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if lakeCalled {
			t.Errorf("lake lookup should not run when explicit approved_axioms is invalid/empty")
		}
		if len(res.ApprovedAxioms) != 0 {
			t.Errorf("ApprovedAxioms = %v, must NOT restore defaults like Classical.choice", res.ApprovedAxioms)
		}
	})

	t.Run("conflicting axiom reports fail closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Root.lean": "import Leaf\ntheorem root_ok : True := leaf_ok\n",
			"Leaf.lean": "theorem leaf_ok : True := trivial\n",
		})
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

	t.Run("Lean 4.37 generated private native_decide axiom populates structured AxiomViolations and cannot be allowlisted", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "private theorem hidden_native : 1 + 1 = 2 := by native_decide\ntheorem pub_ok : True := trivial\n",
		})
		genAx := "_private.Demo.0._aux_Demo_native_decide_1"
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Demo.0.hidden_native' depends on axioms: [`+genAx+`, Lean.ofReduceBool]"
  echo "'pub_ok' does not depend on any axioms"
  echo "latis-audit-complete: modules=1 declarations=3"
  exit 0
fi
echo "'pub_ok' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("generated private axiom: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		foundGen := false
		for _, v := range res.AxiomViolations {
			if v.Axiom == genAx && v.Kind == "unapproved_axiom" {
				foundGen = true
			}
		}
		if !foundGen {
			t.Errorf("expected structured unapproved_axiom for %q, got %+v", genAx, res.AxiomViolations)
		}

		// Caller-supplied ApprovedAxioms must still reject internal numeric-segment axiom names.
		allowRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:     projDir,
			ApprovedAxioms: []string{"propext", genAx},
			NoExec:         true,
		})
		if allowRes.Outcome != model.OutcomeFailed || allowRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("allowlisting generated private axiom: got (%q, %q, %q), want (failed, certificate_invalid)", allowRes.Outcome, allowRes.ReasonCode, allowRes.Summary)
		}
	})

	t.Run("Lean 4 module files track default-private visibility and public section scopes", func(t *testing.T) {
		t.Parallel()

		// Case 1: module file with default-private helper + public witness + public section +
		// public meta section + public nonrec theorem + attribute/doc-comment modifiers.
		mixedDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": strings.Join([]string{
				"module",
				"def isPos (n : Nat) : Prop := n > 0",
				"theorem hidden_helper : True := trivial",
				"public theorem witness_sep : isPos 1 ∧ ¬ isPos 0 := ⟨Nat.zero_lt_one, Nat.not_lt_zero 0⟩",
				"public nonrec theorem nonrec_pub : True := trivial",
				"public @[simp] /-- doc comment -/ nonrec theorem attr_pub : True := trivial",
				"public meta section",
				"  theorem meta_sec_pub : True := trivial",
				"end",
				"public section PubSec",
				"  theorem sec_pub : True := trivial",
				"  private theorem sec_priv : True := trivial",
				"end PubSec",
				"theorem after_sec_priv : True := trivial",
			}, "\n") + "\n",
		})
		pubScriptCapture := filepath.Join(t.TempDir(), "public.lean")
		mixedLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Demo.0.hidden_helper' does not depend on any axioms"
  echo "'_private.Demo.0.sec_priv' does not depend on any axioms"
  echo "'_private.Demo.0.after_sec_priv' does not depend on any axioms"
  echo "'witness_sep' does not depend on any axioms"
  echo "'nonrec_pub' does not depend on any axioms"
  echo "'attr_pub' does not depend on any axioms"
  echo "'meta_sec_pub' does not depend on any axioms"
  echo "'sec_pub' does not depend on any axioms"
  echo "latis-audit-witness: 'witness_sep'"
  echo "latis-audit-complete: modules=1 declarations=9"
  exit 0
fi
printf "%s\n" "$stdin_data" > "`+pubScriptCapture+`"
echo "'witness_sep' does not depend on any axioms"
echo "'nonrec_pub' does not depend on any axioms"
echo "'attr_pub' does not depend on any axioms"
echo "'meta_sec_pub' does not depend on any axioms"
echo "'sec_pub' does not depend on any axioms"
`)
		mixedRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:       mixedDir,
			RequireWitnesses: true,
			LookPath:         func(string) (string, error) { return mixedLake, nil },
		})
		if mixedRes.Outcome != model.OutcomeProven || mixedRes.TheoremsChecked != 8 || !slices.Equal(mixedRes.WitnessesVerified, []string{"witness_sep"}) {
			t.Fatalf("module mixed visibility: got (%q, %q, theorems=%d, witnesses=%v, %q), want proven with 8 theorems and [witness_sep]",
				mixedRes.Outcome, mixedRes.ReasonCode, mixedRes.TheoremsChecked, mixedRes.WitnessesVerified, mixedRes.Summary)
		}
		pubStdin, err := os.ReadFile(pubScriptCapture)
		if err != nil {
			t.Fatalf("read public stdin: %v", err)
		}
		wantPub := "import Demo\n#print axioms attr_pub\n#print axioms meta_sec_pub\n#print axioms nonrec_pub\n#print axioms sec_pub\n#print axioms witness_sep\n"
		if string(pubStdin) != wantPub {
			t.Errorf("#print axioms script = %q, want %q (default-private theorems must not be queried via #print axioms)", string(pubStdin), wantPub)
		}

		// Case 2: module file with ONLY default-private declarations fails closed as unknown/no_public_theorems.
		privOnlyDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "module\ntheorem default_priv : True := trivial\n",
		})
		privOnlyLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
cat >/dev/null
echo "'_private.Demo.0.default_priv' does not depend on any axioms"
echo "latis-audit-complete: modules=1 declarations=1"
`)
		privOnlyRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: privOnlyDir,
			LookPath:   func(string) (string, error) { return privOnlyLake, nil },
		})
		if privOnlyRes.Outcome != model.OutcomeUnknown || privOnlyRes.ReasonCode != model.ReasonIncompleteInputs {
			t.Fatalf("module default-private-only: got (%q, %q, %q), want (unknown, incomplete_inputs)",
				privOnlyRes.Outcome, privOnlyRes.ReasonCode, privOnlyRes.Summary)
		}
	})
}

func TestRequireWitnessesFlag(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("passes when Lean elaborated audit confirms unconditional separating-pair witness", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": strings.Join([]string{
				"def isPos (n : Nat) : Prop := n > 0",
				"theorem witness_a : isPos 1 ∧ ¬ isPos 0 := ⟨Nat.zero_lt_one, Nat.not_lt_zero 0⟩",
				"theorem witness_b : (∃ x : Nat, isPos x) ∧ (∃ y : Nat, ¬ isPos y) := ⟨⟨1, Nat.zero_lt_one⟩, ⟨0, Nat.not_lt_zero 0⟩⟩",
				"theorem witness_c : ∃ x : Nat, ∃ y : Nat, isPos x ∧ ¬ isPos y := ⟨1, 0, Nat.zero_lt_one, Nat.not_lt_zero 0⟩",
			}, "\n") + "\n",
		})
		auditCapture := filepath.Join(t.TempDir(), "audit.lean")
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  printf "%s" "$stdin_data" > "`+auditCapture+`"
  echo "'witness_a' does not depend on any axioms"
  echo "'witness_b' does not depend on any axioms"
  echo "'witness_c' does not depend on any axioms"
  echo "latis-audit-witness: 'witness_a'"
  echo "latis-audit-witness: 'witness_b'"
  echo "latis-audit-witness: 'witness_c'"
  echo "latis-audit-complete: modules=1 declarations=4"
  exit 0
fi
echo "'witness_a' does not depend on any axioms"
echo "'witness_b' does not depend on any axioms"
echo "'witness_c' does not depend on any axioms"
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:       projDir,
			RequireWitnesses: true,
			LookPath:         func(string) (string, error) { return lakeBin, nil },
		})
		if res.Outcome != model.OutcomeProven || res.ReasonCode != model.ReasonNone {
			t.Fatalf("got (%q, %q, %q), want (proven, none)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !slices.Equal(res.WitnessesVerified, []string{"witness_a", "witness_b", "witness_c"}) {
			t.Errorf("WitnessesVerified = %v, want [witness_a witness_b witness_c]", res.WitnessesVerified)
		}
		if !slices.Contains(res.Obligation.Assumptions, "lean-require-witnesses:true") {
			t.Errorf("missing lean-require-witnesses:true assumption in %v", res.Obligation.Assumptions)
		}
		// Verify the generated Lean audit script enforces the separating-pair contract
		// in Lean.Meta.MetaM (Shapes A/B/C) and skips only compiler-generated unsafe
		// proof-erasure helpers without globally approving lcProof.
		script, err := os.ReadFile(auditCapture)
		if err != nil {
			t.Fatalf("read audit script: %v", err)
		}
		for _, want := range []string{
			"import Lean\n",
			"_root_.Lean.Core.CoreM",
			"_root_.Lean.importModules #[{ module := `Demo }] {}",
			"_root_.Lean.setEnv env",
			"_root_.ToString.toString",
			"_root_.Lean.Meta.MetaM.run'",
			"_root_.Lean.Meta.whnf",
			"_root_.Lean.Meta.isDefEq",
			"_root_.Lean.Meta.inferType",
			"_root_.Lean.Meta.withLocalDeclD",
			"latisSplitNeg",
			"latisIsDirectPair",
			"latisIsExistsPair",
			"latisIsNestedExistsPair",
			"latisIsSeparatingWitness",
			"!fp.isConst || !fn.isConst",
			"isConn fpw || isConn fnw",
			"_LatisAudit.isCompilerUnsafe",
			`s == "_default" || s == "_inherited_default"`,
			"_root_.Lean.findDeclarationRanges?",
			"!n.isInternal || !n.isInternalDetail",
			"!_root_.Lean.isPrivateName constName && !constName.isInternal",
			"val.levelParams.isEmpty",
			"latis-audit-witness:",
		} {
			if !strings.Contains(string(script), want) {
				t.Errorf("witness audit script missing %q:\n%s", want, string(script))
			}
		}
		for _, forbid := range []string{
			"import Demo",
			"_root_.Lean.MonadEnv.getEnv",
			"latisMatchDirect (← _root_.Lean.Meta.whnf",
			"else latisIsDirectPair lhs rhs",
			`s.startsWith "_"`,
			"isCodegenSuffix",
			"hasSafeAncestor",
			"approved : _root_.List _root_.Lean.Name := [`Classical.choice, `Quot.sound, `lcProof",
		} {
			if strings.Contains(string(script), forbid) {
				t.Errorf("witness audit script must not contain %q:\n%s", forbid, string(script))
			}
		}
	})

	t.Run("forged compiler-suffix unsafe declarations and structure defaults fail closed while List.map/filterMap/hygiene pass cleanly", func(t *testing.T) {
		t.Parallel()
		forgedCases := []struct {
			name     string
			src      string
			declName string
			axName   string
		}{
			{
				name:     "private unsafe _foo",
				src:      "private unsafe def _foo : False := lcProof\ntheorem good : True := trivial\n",
				declName: "_private.Demo.0._foo",
				axName:   "lcProof",
			},
			{
				name:     "private unsafe _cstage1",
				src:      "private unsafe def _cstage1 : False := lcProof\ntheorem good : True := trivial\n",
				declName: "_private.Demo.0._cstage1",
				axName:   "lcProof",
			},
			{
				name:     "forged t._cstage1",
				src:      "theorem t : True := trivial\nunsafe def t._cstage1 : False := lcProof\n",
				declName: "t._cstage1",
				axName:   "lcProof",
			},
			{
				name:     "forged okFn._closed_1",
				src:      "def okFn : Nat := 1\nunsafe def okFn._closed_1 : False := lcProof\ntheorem good : True := trivial\n",
				declName: "okFn._closed_1",
				axName:   "lcProof",
			},
			{
				name:     "forged List.mapTR.loop._at.okFn._spec_1",
				src:      "def okFn : Nat := 1\nunsafe axiom List.mapTR.loop._at.okFn._spec_1 : False\ntheorem good : True := trivial\n",
				declName: "List.mapTR.loop._at.okFn._spec_1",
				axName:   "List.mapTR.loop._at.okFn._spec_1",
			},
			{
				name:     "unsafe structure default S.h._default",
				src:      "unsafe structure S where h : PLift False := ⟨lcProof⟩\ntheorem good : True := trivial\n",
				declName: "S.h._default",
				axName:   "lcProof",
			},
			{
				name:     "unsafe structure inherited default ChildS.h._inherited_default",
				src:      "unsafe structure ChildS where h : PLift False := ⟨lcProof⟩\ntheorem good : True := trivial\n",
				declName: "ChildS.h._inherited_default",
				axName:   "lcProof",
			},
			{
				name:     "escaped hygiene decl foo.«_@».bar with unapproved axiom fails closed",
				src:      "theorem good : True := trivial\n",
				declName: "foo.«_@».bar",
				axName:   "Lean.ofReduceBool",
			},
		}
		for _, tc := range forgedCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				projDir := writeLeanProjectFixture(t, map[string]string{
					"Demo.lean": tc.src,
				})
				pubThm := "good"
				if tc.declName == "t._cstage1" {
					pubThm = "t"
				}
				lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'`+tc.declName+`' depends on axioms: [`+tc.axName+`]"
  echo "'`+pubThm+`' does not depend on any axioms"
  echo "latis-audit-complete: modules=1 declarations=2"
  exit 0
fi
echo "'`+pubThm+`' does not depend on any axioms"
`)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					LookPath:   func(string) (string, error) { return lakeBin, nil },
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				found := false
				for _, v := range res.AxiomViolations {
					if v.Theorem == tc.declName && v.Axiom == tc.axName && v.Kind == "unapproved_axiom" {
						found = true
					}
				}
				if !found {
					t.Errorf("%s: expected structured unapproved_axiom violation (%s -> %s), got %+v", tc.name, tc.declName, tc.axName, res.AxiomViolations)
				}
			})
		}

		// Clean List.map / List.filterMap / recursive deriving project with both `_@` and `«_@»`
		// macro-hygiene helper names passes with OutcomeProven, while caller-supplied ApprovedAxioms
		// still strictly rejects `«_@»`.
		cleanDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": strings.Join([]string{
				"def bump (xs : List Nat) : List Nat := xs.map Nat.succ",
				"def keepPos (xs : List Nat) : List Nat := xs.filterMap (fun n => if n > 0 then some n else none)",
				"theorem empty_bump : bump [] = [] := rfl",
				"theorem empty_keep : keepPos [] = [] := rfl",
			}, "\n") + "\n",
		})
		cleanLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'empty_bump' does not depend on any axioms"
echo "'empty_keep' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'_private.Demo.0.beqColor._@.Demo._hyg.123' does not depend on any axioms"
  echo "'_private.Demo.0.beqT.«_@».Demo._hyg.25._sunfold' does not depend on any axioms"
  echo "latis-audit-complete: modules=1 declarations=6"
fi
`)
		cleanRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: cleanDir,
			LookPath:   func(string) (string, error) { return cleanLake, nil },
		})
		if cleanRes.Outcome != model.OutcomeProven || cleanRes.TheoremsChecked != 2 {
			t.Fatalf("clean List.map/filterMap/hygiene: got (%q, %q, theorems=%d, %q), want proven with 2 theorems",
				cleanRes.Outcome, cleanRes.ReasonCode, cleanRes.TheoremsChecked, cleanRes.Summary)
		}

		// Caller-supplied ApprovedAxioms MUST still reject `«_@»` segments (isSafeLeanQualifiedName).
		rejectEscapedAx := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:     cleanDir,
			ApprovedAxioms: []string{"propext", "foo.«_@».bar"},
			NoExec:         true,
		})
		if rejectEscapedAx.Outcome != model.OutcomeFailed || rejectEscapedAx.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("ApprovedAxioms with «_@»: got (%q, %q, %q), want (failed, certificate_invalid)",
				rejectEscapedAx.Outcome, rejectEscapedAx.ReasonCode, rejectEscapedAx.Summary)
		}
	})

	t.Run("injected, mixed, or unexpected witness records fail closed", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "def isPos (n : Nat) : Prop := n > 0\ntheorem pub : isPos 1 ∧ ¬ isPos 0 := ⟨Nat.zero_lt_one, Nat.not_lt_zero 0⟩\n",
		})
		// Case 1: Both #print axioms and audit inject undeclared 'other' + latis-audit-witness: 'other'.
		injectBoth := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'pub' does not depend on any axioms"
echo "'other' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-witness: 'other'"
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)
		res1 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:       projDir,
			RequireWitnesses: true,
			LookPath:         func(string) (string, error) { return injectBoth, nil },
		})
		if res1.Outcome != model.OutcomeFailed || res1.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("injected undeclared #print axioms + witness: got (%q, %q, %q), want (failed, certificate_invalid)", res1.Outcome, res1.ReasonCode, res1.Summary)
		}

		// Case 2: Only audit sweep injects 'other' + latis-audit-witness: 'other'.
		injectAuditOnly := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'pub' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "'other' does not depend on any axioms"
  echo "latis-audit-witness: 'other'"
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)
		res2 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:       projDir,
			RequireWitnesses: true,
			LookPath:         func(string) (string, error) { return injectAuditOnly, nil },
		})
		if res2.Outcome != model.OutcomeFailed || res2.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("injected audit-only witness: got (%q, %q, %q), want (failed, certificate_invalid)", res2.Outcome, res2.ReasonCode, res2.Summary)
		}

		// Case 3: Mixed genuine 'pub' AND unexpected 'other' witness records MUST fail closed (never silently skipped).
		mixedWitness := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'pub' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-witness: 'pub'"
  echo "latis-audit-witness: 'other'"
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)
		res3 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:       projDir,
			RequireWitnesses: true,
			LookPath:         func(string) (string, error) { return mixedWitness, nil },
		})
		if res3.Outcome != model.OutcomeFailed || res3.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("mixed valid+unexpected witness: got (%q, %q, %q), want (failed, certificate_invalid)", res3.Outcome, res3.ReasonCode, res3.Summary)
		}

		// Case 4: Any witness stdout record emitted when RequireWitnesses=false MUST fail closed.
		unexpectedDisabled := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'pub' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-witness: 'pub'"
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)
		res4 := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir:       projDir,
			RequireWitnesses: false,
			LookPath:         func(string) (string, error) { return unexpectedDisabled, nil },
		})
		if res4.Outcome != model.OutcomeFailed || res4.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("witness record when RequireWitnesses=false: got (%q, %q, %q), want (failed, certificate_invalid)", res4.Outcome, res4.ReasonCode, res4.Summary)
		}
	})

	t.Run("section variable/include h, reflexive, vacuous, and module-default-private witnesses fail closed when Lean emits no witness confirmation", func(t *testing.T) {
		t.Parallel()
		// Even when a theorem's surface syntax looks binderless to Go (e.g. premised via
		// `section; variable (h : False); include h`, reflexive `a = a`, `Or True _`,
		// `let x := 0; True`, or `module` default-private), Lean's elaborated Expr check
		// rejects it and emits no `latis-audit-witness:` record -> must NEVER return proven.
		cases := []struct {
			name string
			src  string
			thm  string
		}{
			{
				name: "section variable include h hypothesis",
				src:  "section\nvariable (h : False)\ninclude h\ntheorem witness_sec : ∃ x : Nat, x > 0 := ⟨1, Nat.zero_lt_one⟩\nend\n",
				thm:  "witness_sec",
			},
			{
				name: "reflexive equality witness a = a",
				src:  "theorem witness_refl : 0 = 0 := rfl\n",
				thm:  "witness_refl",
			},
			{
				name: "vacuous Or True witness",
				src:  "theorem witness_or_true : True ∨ False := Or.inl trivial\n",
				thm:  "witness_or_true",
			},
			{
				name: "vacuous letE wrapper around True",
				src:  "theorem witness_let_true : let x := 0; True := trivial\n",
				thm:  "witness_let_true",
			},
			{
				name: "module default-private theorem",
				src:  "module\ntheorem witness_mod_priv : ∃ x : Nat, x > 0 := ⟨1, Nat.zero_lt_one⟩\n",
				thm:  "witness_mod_priv",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				projDir := writeLeanProjectFixture(t, map[string]string{
					"Demo.lean": tc.src,
				})
				// Lean audit completes cleanly for axioms but emits zero `latis-audit-witness:` lines.
				lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'`+tc.thm+`' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir:       projDir,
					RequireWitnesses: true,
					LookPath:         func(string) (string, error) { return lakeBin, nil },
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				if len(res.WitnessesVerified) != 0 {
					t.Errorf("%s: WitnessesVerified = %v, want empty", tc.name, res.WitnessesVerified)
				}
			})
		}
	})

	t.Run("static pre-check rejects missing, premised, vacuous, private, and axiom-only witnesses under NoExec", func(t *testing.T) {
		t.Parallel()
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
				name: "private witness only",
				src:  "private theorem witness_priv : ∃ x : Nat, x > 0 := ⟨1, Nat.zero_lt_one⟩\n",
			},
			{
				name: "axiom instead of theorem",
				src:  "axiom witness_ax : ∃ x : Nat, x > 0\n",
			},
		}
		for _, tc := range failingCases {
			t.Run(tc.name, func(t *testing.T) {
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
	})

	t.Run("default RequireWitnesses=false remains backward compatible without witnesses", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem add_zero (n : Nat) : n + 0 = n := Nat.add_zero n\n",
		})
		lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
stdin_data=$(cat)
echo "'add_zero' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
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

// TestVerifyProjectScrubsInheritedLinkerAndLeanEnv injects real LD_*/DYLD_*/LEAN_*
// variables into the process environment (non-parallel due to t.Setenv) and verifies
// that lake env, direct lean --print-libdir, and direct lean --stdin all run with
// dynamic-linker and stale Lean path variables stripped.
func TestVerifyProjectScrubsInheritedLinkerAndLeanEnv(t *testing.T) {
	t.Setenv("LD_LIBRARY_PATH", "/nonexistent/poison-ld-lib")
	t.Setenv("LD_TEST_POISON", "poison-ld-var")
	t.Setenv("DYLD_LIBRARY_PATH", "/nonexistent/poison-dyld-lib")
	t.Setenv("DYLD_INSERT_LIBRARIES", "/nonexistent/poison.dylib")
	t.Setenv("LEAN_PATH", "/nonexistent/poison-lean-path")
	t.Setenv("LEAN_SYSROOT", "/nonexistent/poison-lean-sysroot")
	t.Setenv("LEAN_SRC_PATH", "/nonexistent/poison-lean-src")

	fakeToolchainLib := filepath.Join(t.TempDir(), "tc-lib")
	fakeSysroot := filepath.Join(t.TempDir(), "tc-sysroot")
	for _, d := range []string{fakeToolchainLib, fakeSysroot} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	projDir := writeLeanProjectFixture(t, map[string]string{
		"Demo.lean": "theorem ok : True := trivial\n",
	})
	envLog := filepath.Join(t.TempDir(), "scrubbed-env.log")
	lakeBin := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then
  printf 'lake-build|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_TEST_POISON" "$DYLD_LIBRARY_PATH$DYLD_INSERT_LIBRARIES" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
  exit 0
fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'lake-env|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_TEST_POISON" "$DYLD_LIBRARY_PATH$DYLD_INSERT_LIBRARIES" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
  printf 'LEAN_PATH=%s\nLEAN_SYSROOT=%s\nLD_LIBRARY_PATH=%s/out/lib\n' '`+fakeToolchainLib+`' '`+fakeSysroot+`' '`+projDir+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf 'libdir|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_TEST_POISON" "$DYLD_LIBRARY_PATH$DYLD_INSERT_LIBRARIES" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
printf 'stdin|LD=%s|DYLD=%s|LP=%s|LS=%s|LSP=%s\n' "$LD_LIBRARY_PATH$LD_TEST_POISON" "$DYLD_LIBRARY_PATH$DYLD_INSERT_LIBRARIES" "$LEAN_PATH" "$LEAN_SYSROOT" "$LEAN_SRC_PATH" >> '`+envLog+`'
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
	res := lean4.VerifyProject(context.Background(), lean4.Options{
		ProjectDir: projDir,
		LookPath:   func(string) (string, error) { return lakeBin, nil },
	})
	if res.Outcome != model.OutcomeProven {
		t.Fatalf("got (%q, %q, %q), want proven", res.Outcome, res.ReasonCode, res.Summary)
	}
	logged, err := os.ReadFile(envLog)
	if err != nil {
		t.Fatalf("read env log: %v", err)
	}
	text := string(logged)
	for _, want := range []string{
		"lake-build|LD=|DYLD=|LP=|LS=|LSP=",
		"lake-env|LD=|DYLD=|LP=|LS=|LSP=",
		"libdir|LD=|DYLD=|LP=|LS=" + fakeSysroot + "|LSP=",
		"stdin|LD=|DYLD=|LP=" + fakeToolchainLib + "|LS=" + fakeSysroot + "|LSP=",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("scrubbed env log missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "poison") || strings.Contains(text, "/out/lib") {
		t.Errorf("scrubbed env log leaked poisoned or lake-emitted LD/LEAN var:\n%s", text)
	}
}

func TestBuildSnapshotIsolationAndPreBuildWorkspaceHygiene(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("non-git mode rejects shared libraries even under NoExec while allowing benign names", func(t *testing.T) {
		t.Parallel()
		for _, relPath := range []string{
			"out/lib/libdl.so.2",
			"out/lib/plugin.so",
			"out/lib/PLUGIN.SO",
			"out/lib/libevil.dylib",
			"out/lib/libevil.dylib.1",
			"out/lib/evil.dll",
			"out/lib/EVIL.DLL",
			".lake/build/lib/libdl.so.2",
		} {
			t.Run(relPath, func(t *testing.T) {
				t.Parallel()
				projDir := writeLeanProjectFixture(t, map[string]string{
					"lakefile.toml": "name = \"demo\"\nbuildDir = \"out\"\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
					relPath:         "ELF-stub",
				})
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					NoExec:     true,
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s under NoExec: got (%q, %q, %q), want (failed, certificate_invalid)", relPath, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
		}

		// Clean docs like nist.ir.8547.md and empty-suffix lib.so. must not be falsely rejected.
		cleanDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml":   "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
			"Demo.lean":       "theorem ok : True := trivial\n",
			"nist.ir.8547.md": "# NIST IR 8547\n",
			"docs/lib.so.":    "not a versioned shared library\n",
			"docs/lib.dylib.": "not a versioned shared library\n",
		})
		cleanRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: cleanDir,
			NoExec:     true,
		})
		if cleanRes.Outcome != model.OutcomeUnknown || cleanRes.ReasonCode != model.ReasonExecDisabled {
			t.Fatalf("clean docs with nist.ir.8547.md: got (%q, %q, %q), want (unknown, exec_disabled)", cleanRes.Outcome, cleanRes.ReasonCode, cleanRes.Summary)
		}
	})

	t.Run("comments and strings mentioning require still execute in isolated clean snapshot", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name     string
			lakefile string
			content  string
		}{
			{
				name:     "lakefile.toml comment and multiline string require",
				lakefile: "lakefile.toml",
				content: strings.Join([]string{
					`# [[require]]`,
					`# name = "dep"`,
					`name = "demo"`,
					`buildDir = "out"`,
					`description = """`,
					`[[require]]`,
					`[require]`,
					`name = "fake"`,
					`"""`,
					`note = "require dep"`,
					`[[lean_lib]]`,
					`name = "Demo"`,
				}, "\n") + "\n",
			},
			{
				name:     "lakefile.lean comment and string require",
				lakefile: "lakefile.lean",
				content: strings.Join([]string{
					`import Lake`,
					`open Lake DSL`,
					`-- require dep from "../dep"`,
					`/-`,
					`require nested from "../nested"`,
					`-/`,
					`def note : String := "require dep from ../dep"`,
					`package demo`,
					`lean_lib Demo`,
				}, "\n") + "\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				projDir := writeLeanProjectFixture(t, map[string]string{
					tc.lakefile:               tc.content,
					"Demo.lean":               "theorem ok : True := trivial\n",
					"data/spec.txt":           "spec-v1\n",
					"out/lib/lean/Demo.olean": "stale-planted-artifact",
				})
				pwdLog := filepath.Join(t.TempDir(), "build.pwd")
				lakeBin := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  printf '%s' "$PWD" > '`+pwdLog+`'
  if [ -e "$PWD/out/lib/lean/Demo.olean" ]; then
    echo "STALE_ARTIFACT_LEAKED_INTO_SNAPSHOT" >&2
    exit 99
  fi
  if [ ! -f "$PWD/data/spec.txt" ]; then
    echo "EXTRA_DATA_FILE_MISSING_FROM_SNAPSHOT" >&2
    exit 98
  fi
  exit 0
fi
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					LookPath:   func(string) (string, error) { return lakeBin, nil },
				})
				if res.Outcome != model.OutcomeProven {
					t.Fatalf("%s: got (%q, %q, %q, buildOut=%q), want proven", tc.name, res.Outcome, res.ReasonCode, res.Summary, res.BuildOutput)
				}
				gotPWDBytes, err := os.ReadFile(pwdLog)
				if err != nil {
					t.Fatalf("read build.pwd: %v", err)
				}
				gotPWD := strings.TrimSpace(string(gotPWDBytes))
				if gotPWD == "" || gotPWD == projDir {
					t.Errorf("%s: expected isolated snapDir != %q, got %q", tc.name, projDir, gotPWD)
				}
				// Verify original pre-existing out/lib/lean/Demo.olean on disk was untouched.
				origBytes, err := os.ReadFile(filepath.Join(projDir, "out", "lib", "lean", "Demo.olean"))
				if err != nil || string(origBytes) != "stale-planted-artifact" {
					t.Errorf("%s: original out/ artifact was modified: %q, err=%v", tc.name, string(origBytes), err)
				}
			})
		}
	})

	t.Run("require workspace rejects pre-existing build artifacts and package shared libs while allowing clean workspace", func(t *testing.T) {
		t.Parallel()
		badCases := []struct {
			name        string
			lakefile    string
			lakeContent string
			plantedRel  string
		}{
			{
				name:        "toml require rejects out/lib/lean/Demo.olean",
				lakefile:    "lakefile.toml",
				lakeContent: "name = \"demo\"\nbuildDir = \"out\"\n[[require]]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n",
				plantedRel:  "out/lib/lean/Demo.olean",
			},
			{
				name:        "toml single-bracket require rejects .lake/build/lib/lean/Demo.olean",
				lakefile:    "lakefile.toml",
				lakeContent: "name = \"demo\"\n[require]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n",
				plantedRel:  ".lake/build/lib/lean/Demo.olean",
			},
			{
				name:        "lean require rejects .lake/build/lib/lean/Demo.olean",
				lakefile:    "lakefile.lean",
				lakeContent: "import Lake\nopen Lake DSL\npackage demo\nrequire dep from \"../dep\"\nlean_lib Demo\n",
				plantedRel:  ".lake/build/lib/lean/Demo.olean",
			},
			{
				name:        "require workspace rejects .lake/packages/dep/foo.so",
				lakefile:    "lakefile.toml",
				lakeContent: "name = \"demo\"\n[[require]]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n",
				plantedRel:  ".lake/packages/dep/foo.so",
			},
			{
				name:        "non-empty .lake/packages without require still runs pre-build clean check",
				lakefile:    "lakefile.toml",
				lakeContent: "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
				plantedRel:  "out/lib/lean/Demo.olean",
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				files := map[string]string{
					tc.lakefile:   tc.lakeContent,
					"Demo.lean":   "theorem ok : True := trivial\n",
					tc.plantedRel: "planted-artifact",
				}
				if strings.Contains(tc.name, "non-empty .lake/packages") {
					files[".lake/packages/dep/Dep.lean"] = "theorem dep_ok : True := trivial\n"
				}
				projDir := writeLeanProjectFixture(t, files)
				lakeBin := writeFakeLake(t, `
echo "LAKE_SHOULD_NOT_RUN" >&2
exit 99
`)
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: projDir,
					LookPath:   func(string) (string, error) { return lakeBin, nil },
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				if strings.Contains(res.BuildOutput, "LAKE_SHOULD_NOT_RUN") {
					t.Errorf("%s: lake should not run when pre-build check fails", tc.name)
				}
			})
		}

		// Clean require workspace with nist.ir.8547.md, pre-built .olean INSIDE .lake/packages/,
		// and Lake config caches (.lake/lakefile.olean, .lake/config/0/lakefile.olean, and
		// named-package .lake/config/mypkg/lakefile.olean) passes, runs in workDir, and passes -R
		// to both lake build and lake env.
		cleanDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.lean":                            "import Lake\nopen Lake DSL\npackage demo\nrequire dep from \"../dep\"\nlean_lib Demo\n",
			"Demo.lean":                                "theorem ok : True := trivial\n",
			"nist.ir.8547.md":                          "# NIST IR 8547\n",
			".lake/lakefile.olean":                     "stale-414-config-cache",
			".lake/lakefile.olean.trace":               "stale-414-config-trace",
			".lake/lakefile.olean.lock":                "",
			".lake/config/0/lakefile.olean":            "stale-437-config-cache-0",
			".lake/config/0/lakefile.olean.trace":      "stale-437-config-trace-0",
			".lake/config/0/lakefile.olean.lock":       "",
			".lake/config/1/lakefile.olean":            "stale-437-config-cache-1",
			".lake/config/mypkg/lakefile.olean":        "stale-428-config-cache-pkg",
			".lake/config/mypkg/lakefile.olean.trace":  "stale-428-config-trace-pkg",
			".lake/packages/dep/.lake/build/Dep.olean": "dep-olean",
		})
		pwdLog := filepath.Join(t.TempDir(), "ws.pwd")
		argsLog := filepath.Join(t.TempDir(), "ws.args")
		fakeToolchainLib := filepath.Join(t.TempDir(), "ws-tc-lib")
		if err := os.MkdirAll(fakeToolchainLib, 0o755); err != nil {
			t.Fatalf("mkdir fakeToolchainLib: %v", err)
		}
		cleanLake := writeRawFakeLake(t, `
printf '%s\n' "$*" >> '`+argsLog+`'
if [ "$1" = "-R" ] && [ "$2" = "build" ]; then
  printf '%s' "$PWD" > '`+pwdLog+`'
  exit 0
fi
if [ "$1" = "-R" ] && [ "$2" = "env" ] && [ "$#" -eq 2 ]; then
  printf 'LEAN_PATH=%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
		cleanRes := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: cleanDir,
			LookPath:   func(string) (string, error) { return cleanLake, nil },
		})
		if cleanRes.Outcome != model.OutcomeProven {
			t.Fatalf("clean require workspace: got (%q, %q, %q), want proven", cleanRes.Outcome, cleanRes.ReasonCode, cleanRes.Summary)
		}
		gotPWD, err := os.ReadFile(pwdLog)
		if err != nil {
			t.Fatalf("read ws.pwd: %v", err)
		}
		if strings.TrimSpace(string(gotPWD)) != cleanDir {
			t.Errorf("require workspace ran in %q, want %q", strings.TrimSpace(string(gotPWD)), cleanDir)
		}
		gotArgs, err := os.ReadFile(argsLog)
		if err != nil {
			t.Fatalf("read ws.args: %v", err)
		}
		for _, wantCmd := range []string{"-R build Demo", "-R env"} {
			if !strings.Contains(string(gotArgs), wantCmd) {
				t.Errorf("workspace lake invocations missing %q:\n%s", wantCmd, string(gotArgs))
			}
		}

		// Non-config .olean inside .lake/config/ and nested vendor/.git/ artifacts must still fail closed.
		for _, badCacheRel := range []string{
			".lake/config/0/Demo.olean",
			".lake/config/mypkg/Demo.olean",
			".lake/config/0/sub/lakefile.olean",
			".lake/config/mypkg/sub/lakefile.olean",
			"vendor/.git/out/Demo.olean",
		} {
			badCacheDir := writeLeanProjectFixture(t, map[string]string{
				"lakefile.lean": "import Lake\nopen Lake DSL\npackage demo\nrequire dep from \"../dep\"\nlean_lib Demo\n",
				"Demo.lean":     "theorem ok : True := trivial\n",
				badCacheRel:     "planted-olean",
			})
			badCacheRes := lean4.VerifyProject(ctx, lean4.Options{
				ProjectDir: badCacheDir,
				LookPath:   func(string) (string, error) { return cleanLake, nil },
			})
			if badCacheRes.Outcome != model.OutcomeFailed || badCacheRes.ReasonCode != model.ReasonCertificateInvalid {
				t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", badCacheRel, badCacheRes.Outcome, badCacheRes.ReasonCode, badCacheRes.Summary)
			}
			if !strings.Contains(badCacheRes.Summary, badCacheRel) || !strings.Contains(badCacheRes.Summary, "remove stale build artifacts") {
				t.Errorf("%s: summary = %q, want offending path and remediation hint", badCacheRel, badCacheRes.Summary)
			}
		}
	})

	t.Run("lakefile directory keys confine buildDir and sibling paths in TOML and Lean", func(t *testing.T) {
		t.Parallel()
		badDirCases := []struct {
			name     string
			lakefile string
			content  string
		}{
			{
				name:     "toml_absolute_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"/tmp/prebuilt\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_traversal_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"../prebuilt\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_target_traversal_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\nbuildDir = \"../prebuilt\"\n",
			},
			{
				name:     "toml_inline_target_traversal_leanLibDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nlean_lib = [{ name = \"Demo\", leanLibDir = \"../lib\" }]\n",
			},
			{
				name:     "toml_absolute_leanLibDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nleanLibDir = \"/abs/lib\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_traversal_nativeLibDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nnativeLibDir = \"../nlib\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_traversal_irDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nirDir = \"../ir\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_traversal_binDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbinDir = \"../bin\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_traversal_packagesDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\npackagesDir = \"../pkgs\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_nonstring_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = 123\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_multiline_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"\"\"\n../prebuilt\n\"\"\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "lean_absolute_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  buildDir := \"/tmp/prebuilt\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  buildDir := \"../prebuilt\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_guillemet_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  «buildDir» := \"../prebuilt\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_dynamic_filepath_mk_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  buildDir := System.FilePath.mk \"out\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_dynamic_ident_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef dirVar := \"../prebuilt\"\npackage demo where\n  buildDir := dirVar\nlean_lib Demo\n",
			},
			{
				name:     "lean_helper_struct_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef cfg : PackageConfig := { buildDir := \"../prebuilt\" }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_traversal_leanLibDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  leanLibDir := \"../lib\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_traversal_nativeLibDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  nativeLibDir := \"../nlib\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_traversal_irDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  irDir := \"../ir\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_traversal_binDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  binDir := \"../bin\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_traversal_packagesDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  packagesDir := \"../pkgs\"\nlean_lib Demo\n",
			},
			{
				name:     "toml_buildDir_into_lake_packages",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \".lake/packages/x\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_buildDir_into_nested_dotgit",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"vendor/.git/out\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_packagesDir_into_nested_dotgit",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\npackagesDir = \"vendor/.git/pkgs\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "lean_buildDir_into_lake_packages",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  buildDir := \".lake/packages/x\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_buildDir_into_nested_dotgit",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  buildDir := \"vendor/.git/out\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_attr_package_def_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\n@[«package»] def demoPkg : PackageConfig where\n  buildDir := \"../prebuilt\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_let_buildDir_and_shorthand",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef mkCfg : PackageConfig :=\n  let buildDir := (\"../prebuilt\" : System.FilePath)\n  { name := `demo, buildDir }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_shorthand_buildDir_safe_rhs",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef mkCfg (buildDir : System.FilePath) : PackageConfig :=\n  { name := `demo, buildDir }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_typed_buildDir_field",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef cfg : PackageConfig := { buildDir : System.FilePath := \"../prebuilt\" }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_script_followed_by_abbrev_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\nscript s do\n  return 0\nabbrev cfg : PackageConfig := { name := `demo, buildDir := \"../prebuilt\" }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "toml_multiline_inline_table_traversal_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nlean_lib = [{ name = \"Demo\", note = \"\"\"\n\"\"\", buildDir = \"../prebuilt\" }]\n",
			},
			{
				name:     "toml_triple_double_quoted_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"\"\"../prebuilt\"\"\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_triple_single_quoted_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = '''../prebuilt'''\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_concatenated_quoted_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"a\" .. \"b\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_workspace_require_triple_double_quoted_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"\"\"../prebuilt\"\"\"\n[[require]]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_workspace_require_triple_single_quoted_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = '''../prebuilt'''\n[[require]]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "toml_workspace_require_concatenated_quoted_buildDir",
				lakefile: "lakefile.toml",
				content:  "name = \"demo\"\nbuildDir = \"a\" .. \"b\"\n[[require]]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n",
			},
			{
				name:     "lean_newline_separated_fun_buildDir_shorthand",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef mkCfg : System.FilePath → PackageConfig :=\n  fun buildDir => {\n    name := `demo\n    buildDir\n  }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_workspace_require_newline_separated_fun_buildDir_shorthand",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef mkCfg : System.FilePath → PackageConfig :=\n  fun buildDir => {\n    name := `demo\n    buildDir\n  }\npackage demo\nrequire dep from \"../dep\"\nlean_lib Demo\n",
			},
			{
				name:     "lean_dotted_assignment_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef cfg : PackageConfig := { toPackageConfig.buildDir := \"../prebuilt\" }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_dotted_typed_brace_field_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef cfg : PackageConfig := { toPackageConfig.buildDir : System.FilePath := \"../prebuilt\" }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_dotted_def_typed_and_brace_shorthand_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\ndef toPackageConfig.buildDir : System.FilePath := \"../prebuilt\"\ndef cfg : PackageConfig := { name := `demo, toPackageConfig.buildDir }\npackage demo\nlean_lib Demo\n",
			},
			{
				name:     "lean_space_before_dot_assignment_traversal_buildDir",
				lakefile: "lakefile.lean",
				content:  "import Lake\nopen Lake DSL\npackage demo where\n  toPackageConfig .buildDir := \"../prebuilt\"\nlean_lib Demo\n",
			},
		}
		for _, tc := range badDirCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := writeLeanProjectFixture(t, map[string]string{
					tc.lakefile: tc.content,
					"Demo.lean": "theorem ok : True := trivial\n",
				})
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: dir,
					NoExec:     true,
				})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
		}

		// Valid confined relative directory keys pass in both TOML and Lean.
		for _, tc := range []struct {
			name     string
			lakefile string
			content  string
		}{
			{
				name:     "valid_toml_confined_dirs",
				lakefile: "lakefile.toml",
				content: strings.Join([]string{
					`name = "demo"`,
					`description = "Verified core for editor plugins"`,
					`buildDir = "out"`,
					`leanLibDir = "lib"`,
					`nativeLibDir = "nlib"`,
					`irDir = "ir"`,
					`binDir = "bin"`,
					`packagesDir = ".lake/packages"`,
					`[[lean_lib]]`,
					`name = "Demo"`,
				}, "\n") + "\n",
			},
			{
				name:     "valid_lean_confined_dirs_and_script_dot_buildDir_read",
				lakefile: "lakefile.lean",
				content: strings.Join([]string{
					`import Lake`,
					`open Lake DSL`,
					`def «my-helper» := 1`,
					`def docNote : String := "Verified core for editor plugins"`,
					`package demo where`,
					`  buildDir := "out"`,
					`  leanLibDir := "lib"`,
					`  nativeLibDir := "nlib"`,
					`  irDir := "ir"`,
					`  binDir := "bin"`,
					`  packagesDir := ".lake/packages"`,
					`script s do`,
					`  let dir := (← getRootPackage).buildDir`,
					`  IO.println dir`,
					`  pure 0`,
					`script info do`,
					`  let p ← getRootPackage`,
					`  IO.println p.buildDir`,
					`  return 0`,
					`script wsInfo do`,
					`  let ws ← getWorkspace`,
					`  IO.println ws.root.buildDir`,
					`  return 0`,
					`@[default_target]`,
					`lean_lib Demo`,
				}, "\n") + "\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := writeLeanProjectFixture(t, map[string]string{
					tc.lakefile: tc.content,
					"Demo.lean": "theorem ok : True := trivial\n",
				})
				res := lean4.VerifyProject(ctx, lean4.Options{
					ProjectDir: dir,
					NoExec:     true,
				})
				if res.Outcome != model.OutcomeUnknown || res.ReasonCode != model.ReasonExecDisabled {
					t.Fatalf("%s: got (%q, %q, %q), want (unknown, exec_disabled)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
			})
		}

		// Nested lakefiles (dep/lakefile.toml and dep/lakefile.lean) with escaping buildDir fail closed in both dir and git modes.
		for _, tc := range []struct {
			name      string
			nestedRel string
			content   string
		}{
			{
				name:      "nested_toml_traversal_buildDir",
				nestedRel: "dep/lakefile.toml",
				content:   "name = \"dep\"\nbuildDir = \"../../prebuilt\"\n[[lean_lib]]\nname = \"Dep\"\n",
			},
			{
				name:      "nested_lean_traversal_buildDir",
				nestedRel: "dep/lakefile.lean",
				content:   "import Lake\nopen Lake DSL\npackage dep where\n  buildDir := \"../../prebuilt\"\nlean_lib Dep\n",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				dir := writeLeanProjectFixture(t, map[string]string{
					"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
					"Demo.lean":     "theorem ok : True := trivial\n",
					tc.nestedRel:    tc.content,
				})
				dirRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: dir, NoExec: true})
				if dirRes.Outcome != model.OutcomeFailed || dirRes.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s (dir): got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, dirRes.Outcome, dirRes.ReasonCode, dirRes.Summary)
				}

				repoDir := t.TempDir()
				runGit(t, repoDir, "init")
				proofsDir := filepath.Join(repoDir, "proofs")
				if err := os.MkdirAll(filepath.Join(proofsDir, "dep"), 0o755); err != nil {
					t.Fatalf("mkdir proofs/dep: %v", err)
				}
				if err := os.WriteFile(filepath.Join(proofsDir, "lakefile.toml"), []byte("name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n"), 0o600); err != nil {
					t.Fatalf("write lakefile.toml: %v", err)
				}
				if err := os.WriteFile(filepath.Join(proofsDir, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
					t.Fatalf("write Demo.lean: %v", err)
				}
				if err := os.WriteFile(filepath.Join(proofsDir, filepath.FromSlash(tc.nestedRel)), []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write %s: %v", tc.nestedRel, err)
				}
				runGit(t, repoDir, "add", ".")
				runGit(t, repoDir, "commit", "-m", "nested lakefile")
				sha := runGit(t, repoDir, "rev-parse", "HEAD")

				gitRes := lean4.VerifyProject(ctx, lean4.Options{
					RepoRoot: repoDir,
					RelDir:   "proofs",
					BaseSHA:  sha,
					HeadSHA:  sha,
					NoExec:   true,
				})
				if gitRes.Outcome != model.OutcomeFailed || gitRes.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s (git): got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, gitRes.Outcome, gitRes.ReasonCode, gitRes.Summary)
				}
			})
		}

		// Nested vendor/.git/ artifacts in git mode and shared libraries in non-git mode fail closed.
		nestedGitRepo := t.TempDir()
		runGit(t, nestedGitRepo, "init")
		nestedProofs := filepath.Join(nestedGitRepo, "proofs")
		if err := os.MkdirAll(filepath.Join(nestedProofs, "vendor", ".git", "out"), 0o755); err != nil {
			t.Fatalf("mkdir vendor/.git/out: %v", err)
		}
		if err := os.WriteFile(filepath.Join(nestedProofs, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Demo.lean: %v", err)
		}
		if err := os.WriteFile(filepath.Join(nestedProofs, "vendor", ".git", "out", "libdl.so.2"), []byte("elf"), 0o600); err != nil {
			t.Fatalf("write nested .git libdl.so.2: %v", err)
		}
		nestedDirRes := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: nestedProofs, NoExec: true})
		if nestedDirRes.Outcome != model.OutcomeFailed || nestedDirRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("nested vendor/.git/out/libdl.so.2 (dir): got (%q, %q, %q), want (failed, certificate_invalid)", nestedDirRes.Outcome, nestedDirRes.ReasonCode, nestedDirRes.Summary)
		}
	})

	t.Run("standalone snapshot preserves non-Lean data files for include_str in dir and git modes", func(t *testing.T) {
		t.Parallel()
		// Non-git mode: editing data/spec.txt changes Evidence.Digest and snapshot receives data/spec.txt.
		dirA := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
			"Demo.lean":     "def spec : String := include_str \"data/spec.txt\"\ntheorem ok : spec = \"alpha\\n\" := rfl\n",
			"data/spec.txt": "alpha\n",
		})
		dirB := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
			"Demo.lean":     "def spec : String := include_str \"data/spec.txt\"\ntheorem ok : spec = \"alpha\\n\" := rfl\n",
			"data/spec.txt": "beta\n",
		})
		checkDataLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  if [ "$(cat "$PWD/data/spec.txt" 2>/dev/null)" != "alpha" ]; then
    echo "MISSING_OR_WRONG_DATA_SPEC" >&2
    exit 97
  fi
  exit 0
fi
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=2"
fi
`)
		resA := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: dirA,
			LookPath:   func(string) (string, error) { return checkDataLake, nil },
		})
		if resA.Outcome != model.OutcomeProven {
			t.Fatalf("dir include_str snapshot: got (%q, %q, %q), want proven", resA.Outcome, resA.ReasonCode, resA.Summary)
		}
		resNoExecA := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: dirA, NoExec: true})
		resNoExecB := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: dirB, NoExec: true})
		if resNoExecA.Obligation.Evidence.Digest == resNoExecB.Obligation.Evidence.Digest {
			t.Errorf("editing data/spec.txt should change Evidence.Digest, both were %q", resNoExecA.Obligation.Evidence.Digest)
		}

		// Git mode: tracked data/spec.txt is materialized into snapDir from head git tree.
		repoDir := t.TempDir()
		runGit(t, repoDir, "init")
		proofsDir := filepath.Join(repoDir, "proofs")
		if err := os.MkdirAll(filepath.Join(proofsDir, "data"), 0o755); err != nil {
			t.Fatalf("mkdir proofs/data: %v", err)
		}
		if err := os.WriteFile(filepath.Join(proofsDir, "lakefile.toml"), []byte("name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n"), 0o600); err != nil {
			t.Fatalf("write lakefile.toml: %v", err)
		}
		if err := os.WriteFile(filepath.Join(proofsDir, "Demo.lean"), []byte("def spec : String := include_str \"data/spec.txt\"\ntheorem ok : spec = \"alpha\\n\" := rfl\n"), 0o600); err != nil {
			t.Fatalf("write Demo.lean: %v", err)
		}
		if err := os.WriteFile(filepath.Join(proofsDir, "data", "spec.txt"), []byte("alpha\n"), 0o600); err != nil {
			t.Fatalf("write data/spec.txt: %v", err)
		}
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "initial")
		sha := runGit(t, repoDir, "rev-parse", "HEAD")

		gitRes := lean4.VerifyProject(ctx, lean4.Options{
			RepoRoot: repoDir,
			RelDir:   "proofs",
			BaseSHA:  sha,
			HeadSHA:  sha,
			LookPath: func(string) (string, error) { return checkDataLake, nil },
		})
		if gitRes.Outcome != model.OutcomeProven {
			t.Fatalf("git include_str snapshot: got (%q, %q, %q), want proven", gitRes.Outcome, gitRes.ReasonCode, gitRes.Summary)
		}

		// Oversized non-Lean input (> MaxLeanFileBytes) fails closed with an explicit error
		// in standalone, workspace (require), and git modes instead of silently omitting it.
		oversized := strings.Repeat("A", int(lean4.MaxLeanFileBytes)+1)
		for _, tc := range []struct {
			name     string
			lakefile string
		}{
			{name: "standalone_oversized_extra", lakefile: "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n"},
			{name: "workspace_oversized_extra", lakefile: "name = \"demo\"\n[[require]]\nname = \"dep\"\npath = \"../dep\"\n[[lean_lib]]\nname = \"Demo\"\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				bigDir := writeLeanProjectFixture(t, map[string]string{
					"lakefile.toml": tc.lakefile,
					"Demo.lean":     "def spec : String := include_str \"data/big.txt\"\ntheorem ok : True := trivial\n",
					"data/big.txt":  oversized,
				})
				res := lean4.VerifyProject(ctx, lean4.Options{ProjectDir: bigDir, NoExec: true})
				if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, res.Outcome, res.ReasonCode, res.Summary)
				}
				if !strings.Contains(res.Summary, "data/big.txt") || !strings.Contains(res.Summary, "exceeds max file size") {
					t.Errorf("%s: summary = %q, want file name and size limit", tc.name, res.Summary)
				}
			})
		}

		bigGitRepo := t.TempDir()
		runGit(t, bigGitRepo, "init")
		bigProofs := filepath.Join(bigGitRepo, "proofs")
		if err := os.MkdirAll(filepath.Join(bigProofs, "data"), 0o755); err != nil {
			t.Fatalf("mkdir big proofs/data: %v", err)
		}
		if err := os.WriteFile(filepath.Join(bigProofs, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Demo.lean: %v", err)
		}
		if err := os.WriteFile(filepath.Join(bigProofs, "data", "big.txt"), []byte(oversized), 0o600); err != nil {
			t.Fatalf("write big.txt: %v", err)
		}
		runGit(t, bigGitRepo, "add", ".")
		runGit(t, bigGitRepo, "commit", "-m", "oversized extra")
		bigSHA := runGit(t, bigGitRepo, "rev-parse", "HEAD")

		bigGitRes := lean4.VerifyProject(ctx, lean4.Options{
			RepoRoot: bigGitRepo,
			RelDir:   "proofs",
			BaseSHA:  bigSHA,
			HeadSHA:  bigSHA,
			NoExec:   true,
		})
		if bigGitRes.Outcome != model.OutcomeFailed || bigGitRes.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("git oversized extra: got (%q, %q, %q), want (failed, certificate_invalid)", bigGitRes.Outcome, bigGitRes.ReasonCode, bigGitRes.Summary)
		}
		if !strings.Contains(bigGitRes.Summary, "data/big.txt") || !strings.Contains(bigGitRes.Summary, "exceeds max file size") {
			t.Errorf("git oversized extra summary = %q, want file name and size limit", bigGitRes.Summary)
		}
	})

	t.Run("standalone runtime LEAN_PATH rejects entries outside isolated snapshot", func(t *testing.T) {
		t.Parallel()
		fakeToolchainLib := filepath.Join(t.TempDir(), "tc-lib")
		outsidePrebuilt := filepath.Join(t.TempDir(), "prebuilt")
		for _, d := range []string{fakeToolchainLib, outsidePrebuilt} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}
		if err := os.WriteFile(filepath.Join(outsidePrebuilt, "Demo.olean"), []byte("forged"), 0o600); err != nil {
			t.Fatalf("write outside Demo.olean: %v", err)
		}
		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": "name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n",
			"Demo.lean":     "theorem ok : True := trivial\n",
		})
		escapeLake := writeRawFakeLake(t, `
if [ "$1" = "build" ]; then exit 0; fi
if [ "$#" -eq 1 ] && [ "$1" = "env" ]; then
  printf 'LEAN_PATH=%s:%s\n' '`+outsidePrebuilt+`' '`+fakeToolchainLib+`'
  exit 0
fi
if [ "$#" -eq 3 ] && [ "$1" = "env" ] && [ "$(basename "$2")" = "lean" ] && [ "$3" = "--print-libdir" ]; then
  printf '%s\n' '`+fakeToolchainLib+`'
  exit 0
fi
echo "SHOULD_NOT_RUN" >&2
exit 1
`)
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath:   func(string) (string, error) { return escapeLake, nil },
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("outside LEAN_PATH in standalone snapshot: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !strings.Contains(res.Summary, "outside isolated build snapshot") {
			t.Errorf("summary = %q, want outside isolated build snapshot", res.Summary)
		}
		if strings.Contains(res.BuildOutput, "SHOULD_NOT_RUN") {
			t.Errorf("stdin audit should not run after LEAN_PATH confinement failure")
		}
	})

	t.Run("git mode skips tracked non-Lean doc symlinks while still rejecting tracked Lean and config symlinks", func(t *testing.T) {
		t.Parallel()
		repoDir := t.TempDir()
		runGit(t, repoDir, "init")
		if err := os.WriteFile(filepath.Join(repoDir, "AGENTS.md"), []byte("# Agents\n"), 0o600); err != nil {
			t.Fatalf("write AGENTS.md: %v", err)
		}
		if err := os.Symlink("AGENTS.md", filepath.Join(repoDir, "CLAUDE.md")); err != nil {
			t.Fatalf("symlink CLAUDE.md: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "lakefile.toml"), []byte("name = \"demo\"\n[[lean_lib]]\nname = \"Demo\"\n"), 0o600); err != nil {
			t.Fatalf("write lakefile.toml: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repoDir, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
			t.Fatalf("write Demo.lean: %v", err)
		}
		runGit(t, repoDir, "add", ".")
		runGit(t, repoDir, "commit", "-m", "doc symlink")
		docSymSHA := runGit(t, repoDir, "rev-parse", "HEAD")

		checkNoSymLake := writeFakeLake(t, `
if [ "$1" = "build" ]; then
  if [ -L "$PWD/CLAUDE.md" ] || [ -e "$PWD/CLAUDE.md" ]; then
    echo "SYMLINK_MATERIALIZED_INTO_SNAPSHOT" >&2
    exit 96
  fi
  exit 0
fi
stdin_data=$(cat)
echo "'ok' does not depend on any axioms"
if echo "$stdin_data" | grep -q "collectAxioms"; then
  echo "latis-audit-complete: modules=1 declarations=1"
fi
`)
		docRes := lean4.VerifyProject(ctx, lean4.Options{
			RepoRoot: repoDir,
			BaseSHA:  docSymSHA,
			HeadSHA:  docSymSHA,
			LookPath: func(string) (string, error) { return checkNoSymLake, nil },
		})
		if docRes.Outcome != model.OutcomeProven {
			t.Fatalf("git mode with CLAUDE.md -> AGENTS.md: got (%q, %q, %q), want proven", docRes.Outcome, docRes.ReasonCode, docRes.Summary)
		}

		// Tracked symlinks for .lean, lakefile.toml, and lean-toolchain must still fail closed.
		for _, tc := range []struct {
			name   string
			link   string
			target string
		}{
			{name: "lean_symlink", link: "Linked.lean", target: "Demo.lean"},
			{name: "lakefile_symlink", link: "lakefile.toml", target: "AGENTS.md"},
			{name: "toolchain_symlink", link: "lean-toolchain", target: "AGENTS.md"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				symRepo := t.TempDir()
				runGit(t, symRepo, "init")
				if err := os.WriteFile(filepath.Join(symRepo, "AGENTS.md"), []byte("leanprover/lean4:v4.14.0\n"), 0o600); err != nil {
					t.Fatalf("write AGENTS.md: %v", err)
				}
				if err := os.WriteFile(filepath.Join(symRepo, "Demo.lean"), []byte("theorem ok : True := trivial\n"), 0o600); err != nil {
					t.Fatalf("write Demo.lean: %v", err)
				}
				runGit(t, symRepo, "add", ".")
				runGit(t, symRepo, "commit", "-m", "base")
				bSHA := runGit(t, symRepo, "rev-parse", "HEAD")

				if err := os.Symlink(tc.target, filepath.Join(symRepo, tc.link)); err != nil {
					t.Fatalf("symlink %s: %v", tc.link, err)
				}
				runGit(t, symRepo, "add", ".")
				runGit(t, symRepo, "commit", "-m", "add "+tc.link)
				hSHA := runGit(t, symRepo, "rev-parse", "HEAD")

				r := lean4.VerifyProject(ctx, lean4.Options{
					RepoRoot: symRepo,
					BaseSHA:  bSHA,
					HeadSHA:  hSHA,
					NoExec:   true,
				})
				if r.Outcome != model.OutcomeFailed || r.ReasonCode != model.ReasonCertificateInvalid {
					t.Fatalf("%s: got (%q, %q, %q), want (failed, certificate_invalid)", tc.name, r.Outcome, r.ReasonCode, r.Summary)
				}
			})
		}
	})

	t.Run("resolveTrustedLeanPath rejects planted lean inside original ProjectDir even when running in snapshot", func(t *testing.T) {
		t.Parallel()
		projDir := writeLeanProjectFixture(t, map[string]string{
			"Demo.lean": "theorem ok : True := trivial\n",
		})
		plantedLean := filepath.Join(projDir, "out", "bin", "lean")
		if err := os.MkdirAll(filepath.Dir(plantedLean), 0o755); err != nil {
			t.Fatalf("mkdir planted lean dir: %v", err)
		}
		if err := testutil.WriteExecutableFile(plantedLean, []byte("#!/bin/sh\necho PLANTED_LEAN_RAN >&2\nexit 99\n"), 0o700); err != nil {
			t.Fatalf("write planted lean: %v", err)
		}
		soloLakeDir := t.TempDir()
		soloLake := filepath.Join(soloLakeDir, "lake")
		if err := testutil.WriteExecutableFile(soloLake, []byte("#!/bin/sh\nif [ \"$1\" = \"build\" ]; then exit 0; fi\nexit 1\n"), 0o700); err != nil {
			t.Fatalf("write solo lake: %v", err)
		}
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			LookPath: func(name string) (string, error) {
				if name == "lake" {
					return soloLake, nil
				}
				return plantedLean, nil
			},
		})
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("planted out/bin/lean via LookPath: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !strings.Contains(res.Summary, "refusing to execute lean inside project directory") {
			t.Errorf("summary = %q, want refusing to execute lean inside project directory", res.Summary)
		}
	})

	t.Run("deeply nested TOML inline tables fail closed rapidly", func(t *testing.T) {
		t.Parallel()
		const nestCount = 32000
		var b strings.Builder
		b.Grow(nestCount*4 + 64)
		b.WriteString("name = \"demo\"\nx = ")
		for range nestCount {
			b.WriteString("{a=")
		}
		b.WriteString("1")
		for range nestCount {
			b.WriteByte('}')
		}
		b.WriteString("\n[[lean_lib]]\nname = \"Demo\"\n")

		projDir := writeLeanProjectFixture(t, map[string]string{
			"lakefile.toml": b.String(),
			"Demo.lean":     "theorem ok : True := trivial\n",
		})
		start := time.Now()
		res := lean4.VerifyProject(ctx, lean4.Options{
			ProjectDir: projDir,
			NoExec:     true,
		})
		elapsed := time.Since(start)
		if res.Outcome != model.OutcomeFailed || res.ReasonCode != model.ReasonCertificateInvalid {
			t.Fatalf("deeply nested TOML: got (%q, %q, %q), want (failed, certificate_invalid)", res.Outcome, res.ReasonCode, res.Summary)
		}
		if !strings.Contains(res.Summary, "nesting depth") {
			t.Errorf("summary = %q, want nesting depth error", res.Summary)
		}
		if elapsed > time.Second {
			t.Errorf("deeply nested TOML took %v, want < 1s", elapsed)
		}
	})
}
