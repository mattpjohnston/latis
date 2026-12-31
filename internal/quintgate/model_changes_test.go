package quintgate_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
	"github.com/mattpjohnston/latis/internal/testutil"
)

func fakeQuintExecOK(_ context.Context, _, _ string, args ...string) (string, error) {
	if len(args) > 0 && args[0] == "typecheck" {
		return "typecheck ok", nil
	}
	return "[ok] No violation found (10ms).", nil
}

func runModelChangeCase(
	t *testing.T,
	baseFiles, headFiles map[string]string,
	invariants []string,
	inductiveInv string,
) quintgate.Result {
	t.Helper()
	repo := initSpecRepo(t, baseFiles)
	baseSHA := gitRev(t, repo, "HEAD")

	mustGit(t, repo, "checkout", "-b", "head")
	for rel := range baseFiles {
		if _, keep := headFiles[rel]; !keep {
			mustGit(t, repo, "rm", rel)
		}
	}
	for rel, content := range headFiles {
		writeFile(t, repo, rel, content)
	}
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "--allow-empty", "-m", "head")
	headSHA := gitRev(t, repo, "HEAD")

	return quintgate.VerifyProject(t.Context(), quintgate.Options{
		RepoRoot:           repo,
		RelDir:             "specs",
		BaseSHA:            baseSHA,
		HeadSHA:            headSHA,
		Invariants:         invariants,
		InductiveInvariant: inductiveInv,
		LookPath:           func(string) (string, error) { return "/fake/quint", nil },
		ExecCmd:            fakeQuintExecOK,
	})
}

func hasModelChange(changes []quintgate.ModelChange, kind, qualifiedName string) bool {
	for _, mc := range changes {
		if (kind == "" || mc.Kind == kind) && mc.QualifiedName == qualifiedName {
			return true
		}
	}
	return false
}

func TestVerifyProjectModelChangesGuttedStepAndFleetMutations(t *testing.T) {
	t.Parallel()

	fleetBase := `module FleetConcurrency {
  pure val MAX_REPOS: int = 2
  var clock: int
  var usedRepos: int

  def isWithinBudget(n: int): bool = n <= MAX_REPOS

  action init = all {
    clock' = 0,
    usedRepos' = 0,
  }

  action claim = all {
    isWithinBudget(usedRepos + 1),
    usedRepos' = usedRepos + 1,
    clock' = clock,
  }

  action tick = all {
    clock' = clock + 1,
    usedRepos' = usedRepos,
  }

  action doStep = any {
    claim,
    tick,
  }

  action step = doStep

  invariant safetyInv = isWithinBudget(usedRepos) and clock >= 0
}
`

	t.Run("gutted_step_to_ticking_clock", func(t *testing.T) {
		t.Parallel()
		gutted := strings.Replace(fleetBase, "action step = doStep", "action step = tick", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": gutted},
			[]string{"safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("standalone VerifyProject should preserve head PROVEN outcome, got %+v", res)
		}
		if len(res.DriftViolations) != 0 {
			t.Fatalf("expected zero drift violations for model edit, got %+v", res.DriftViolations)
		}
		if !hasModelChange(res.ModelChanges, "modified", "FleetConcurrency.step") {
			t.Fatalf("expected modified FleetConcurrency.step in model_changes, got %+v", res.ModelChanges)
		}
		if !slices.Contains(res.Obligation.Assumptions, receipt.ModelChangedAssumption) {
			t.Fatalf("expected %q in obligation.assumptions, got %v", receipt.ModelChangedAssumption, res.Obligation.Assumptions)
		}

		rendered := quintgate.RenderText(res)
		wantBanner := "Model changed since base (result covers head model only; owner review required)"
		if !strings.Contains(rendered, wantBanner) {
			t.Fatalf("expected RenderText warning banner %q, got:\n%s", wantBanner, rendered)
		}
		if !strings.Contains(rendered, "FleetConcurrency.step") {
			t.Fatalf("expected FleetConcurrency.step in RenderText:\n%s", rendered)
		}
		testutil.CheckRepair(t, res, "model_changed", "proof quint ", "--invariants safetyInv", "--repo ", "--base ", "--head ")
		if !strings.Contains(res.Fix, "verify-step --approve-model-changes") {
			t.Fatalf("expected model_changed Fix to mention verify-step --approve-model-changes, got %q", res.Fix)
		}
		for _, want := range []string{"  Triage: model_changed\n", "  Fix: ", "  Breaks: ", "  Verify: latis proof quint "} {
			if !strings.Contains(rendered, want) {
				t.Errorf("RenderText missing %q:\n%s", want, rendered)
			}
		}

		raw, err := json.Marshal(res)
		if err != nil {
			t.Fatalf("marshal result: %v", err)
		}
		if !strings.Contains(string(raw), `"model_changes"`) || !strings.Contains(string(raw), receipt.ModelChangedAssumption) {
			t.Fatalf("expected model_changes and assumption in JSON:\n%s", string(raw))
		}
	})

	t.Run("deleted_claim_call_from_step", func(t *testing.T) {
		t.Parallel()
		noClaimCall := strings.Replace(fleetBase, "  action doStep = any {\n    claim,\n    tick,\n  }", "  action doStep = tick", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": noClaimCall},
			nil,
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected standalone PROVEN, got %+v", res)
		}
		if !hasModelChange(res.ModelChanges, "modified", "FleetConcurrency.doStep") {
			t.Fatalf("expected modified FleetConcurrency.doStep, got %+v", res.ModelChanges)
		}
		if !slices.Contains(res.Obligation.Assumptions, receipt.ModelChangedAssumption) {
			t.Fatalf("expected %q assumption, got %v", receipt.ModelChangedAssumption, res.Obligation.Assumptions)
		}
	})

	t.Run("deleted_claim_action_and_call", func(t *testing.T) {
		t.Parallel()
		deletedClaim := strings.Replace(fleetBase,
			"  action claim = all {\n    isWithinBudget(usedRepos + 1),\n    usedRepos' = usedRepos + 1,\n    clock' = clock,\n  }\n\n",
			"", 1)
		deletedClaim = strings.Replace(deletedClaim, "  action doStep = any {\n    claim,\n    tick,\n  }", "  action doStep = tick", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": deletedClaim},
			nil,
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected standalone PROVEN, got %+v", res)
		}
		if !hasModelChange(res.ModelChanges, "deleted", "FleetConcurrency.claim") {
			t.Fatalf("expected deleted FleetConcurrency.claim, got %+v", res.ModelChanges)
		}
		if !hasModelChange(res.ModelChanges, "modified", "FleetConcurrency.doStep") {
			t.Fatalf("expected modified FleetConcurrency.doStep, got %+v", res.ModelChanges)
		}
	})

	t.Run("redirected_step_target_to_new_action", func(t *testing.T) {
		t.Parallel()
		redirected := strings.Replace(
			fleetBase,
			"  action step = doStep",
			"  action noopStep = all {\n    clock' = clock,\n    usedRepos' = usedRepos,\n  }\n  action step = noopStep",
			1,
		)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": redirected},
			[]string{"safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected standalone PROVEN, got %+v", res)
		}
		if !hasModelChange(res.ModelChanges, "modified", "FleetConcurrency.step") {
			t.Fatalf("expected modified FleetConcurrency.step, got %+v", res.ModelChanges)
		}
		if !hasModelChange(res.ModelChanges, "added", "FleetConcurrency.noopStep") {
			t.Fatalf("expected added FleetConcurrency.noopStep, got %+v", res.ModelChanges)
		}
	})

	t.Run("gutted_helper_called_by_invariant", func(t *testing.T) {
		t.Parallel()
		guttedHelper := strings.Replace(fleetBase, "def isWithinBudget(n: int): bool = n <= MAX_REPOS", "def isWithinBudget(n: int): bool = true", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": guttedHelper},
			[]string{"safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected standalone PROVEN, got %+v", res)
		}
		if !hasModelChange(res.ModelChanges, "modified", "FleetConcurrency.isWithinBudget") {
			t.Fatalf("expected modified FleetConcurrency.isWithinBudget, got %+v", res.ModelChanges)
		}
	})

	t.Run("unchanged_spec_and_comment_only_edit", func(t *testing.T) {
		t.Parallel()
		commented := "// explanatory header\n" + strings.Replace(fleetBase, "clock' = clock + 1", "clock'   =   clock + /* keep */ 1", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": commented},
			[]string{"safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected clean PROVEN, got %+v", res)
		}
		if len(res.ModelChanges) != 0 {
			t.Fatalf("expected empty model_changes on unchanged spec, got %+v", res.ModelChanges)
		}
		if slices.Contains(res.Obligation.Assumptions, receipt.ModelChangedAssumption) {
			t.Fatalf("did not expect %q assumption on unchanged spec, got %v", receipt.ModelChangedAssumption, res.Obligation.Assumptions)
		}
		if rendered := quintgate.RenderText(res); strings.Contains(rendered, "Model changed since base") {
			t.Fatalf("did not expect model-changed warning banner on unchanged spec:\n%s", rendered)
		}
		testutil.CheckRepair(t, res, "")
	})

	t.Run("weakened_invariant_stays_disproven_spec_weakened", func(t *testing.T) {
		t.Parallel()
		weakened := strings.Replace(fleetBase, "invariant safetyInv = isWithinBudget(usedRepos) and clock >= 0", "invariant safetyInv = clock >= -1", 1)
		weakened = strings.Replace(weakened, "action step = doStep", "action step = tick", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Fleet.qnt": fleetBase},
			map[string]string{"specs/Fleet.qnt": weakened},
			[]string{"safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("weakened invariant must remain disproven/spec_weakened, got %+v", res)
		}
		if len(res.DriftViolations) == 0 {
			t.Fatalf("expected non-empty drift_violations, got %+v", res)
		}
		testutil.CheckRepair(t, res, "spec_weakened", "proof quint ", "--invariants safetyInv")
	})
}

func TestVerifyProjectModelChangesModuleClosureAndDirectives(t *testing.T) {
	t.Parallel()

	t.Run("comments_run_tests_and_unimported_modules_emit_zero_model_changes", func(t *testing.T) {
		t.Parallel()
		mainBase := `module Main {
  var count: int
  val tag = "keep"
  def helper(x: int): int = x + 1
  action init = count' = 0
  action step = all {
    count' = helper(count),
    tag == "keep",
  }
  run smokeTest = init.then(all {
    step,
    assert(count >= 0),
  })
  val safetyInv = count >= 0
}
`
		mainHead := `// file comment added
module Main {
  var count: int
  val tag = "keep"
  def helper(x: int): int = x + /* inline */ 1
  action init = count' = 0
  action step = all {
    count' = helper(count),
    tag == "keep",
  }
  run smokeTest = init.then(all {
    step,
    step,
    assert(count >= 2),
  })
  run extraTest = init.then(step)
  val safetyInv = count >= 0
}
`
		otherBase := "module Other {\n  def helper(x: int): int = x + 10\n}\n"
		otherHead := "module Other {\n  def helper(x: int): int = x + 999\n}\n"
		res := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": mainBase, "specs/Other.qnt": otherBase},
			map[string]string{"specs/Main.qnt": mainHead, "specs/Other.qnt": otherHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected PROVEN, got %+v", res)
		}
		if len(res.ModelChanges) != 0 {
			t.Fatalf("expected zero model_changes for comments, run test edits, and unimported module edits, got %+v", res.ModelChanges)
		}
		testutil.CheckRepair(t, res, "")
	})

	t.Run("same_name_in_other_module_cannot_hide_edit_in_checked_module", func(t *testing.T) {
		t.Parallel()
		mainBase := `module Main {
  var count: int
  def helper(x: int): int = x + 1
  action init = count' = 0
  action step = count' = helper(count)
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "def helper(x: int): int = x + 1", "def helper(x: int): int = x", 1)
		otherSame := "module Other {\n  def helper(x: int): int = x + 1\n}\n"
		res := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": mainBase, "specs/Other.qnt": otherSame},
			map[string]string{"specs/Main.qnt": mainHead, "specs/Other.qnt": otherSame},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main.helper") {
			t.Fatalf("expected Main.helper modified despite identical Other.helper, got %+v", res.ModelChanges)
		}
	})

	t.Run("newly_shadowed_helper_in_imported_module", func(t *testing.T) {
		t.Parallel()
		libSrc := "module Lib {\n  def helper(x: int): int = x + 1\n}\n"
		otherBase := "module Other {\n  def unrelated(x: int): int = x\n}\n"
		otherHead := "module Other {\n  def unrelated(x: int): int = x\n  def helper(x: int): int = 0\n}\n"
		mainSrc := `module Main {
  import Lib.* from "./Lib.qnt"
  import Other.* from "./Other.qnt"
  var count: int
  action init = count' = 0
  action step = count' = helper(count)
  val safetyInv = count >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Other.qnt": otherBase, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Other.qnt": otherHead, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "added", "Other.helper") {
			t.Fatalf("expected newly added Other.helper in imported closure, got %+v", res.ModelChanges)
		}
	})

	t.Run("direct_instantiated_const_max_and_indirect_arg_edits", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  const MAX: int
}
`
		mainBase := `module Main {
  import Lib(MAX = 5).* from "./Lib.qnt"
  var n: int
  action init = n' = 0
  action step = n' = n + MAX
  val safetyInv = n >= 0
}
`
		mainHead := strings.Replace(mainBase, "import Lib(MAX = 5).*", "import Lib(MAX = 2).*", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected modified Main directive for direct const instantiation MAX 5->2, got %+v", res.ModelChanges)
		}

		indirectBase := `module Main {
  pure val limit: int = 5
  import Lib(MAX = limit).* from "./Lib.qnt"
  var n: int
  action init = n' = 0
  action step = n' = n + MAX
  val safetyInv = n >= 0
}
`
		indirectHead := strings.Replace(indirectBase, "pure val limit: int = 5", "pure val limit: int = 2", 1)
		resIndirect := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": indirectBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": indirectHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resIndirect.ModelChanges, "modified", "Main.limit") {
			t.Fatalf("expected modified Main.limit in checked module closure, got %+v", resIndirect.ModelChanges)
		}
	})

	t.Run("rebinding_invariant_named_val_detected", func(t *testing.T) {
		t.Parallel()
		aSrc := "module A {\n  val guardInv = true\n}\n"
		bSrc := "module B {\n  val guardInv = false\n}\n"
		mainBase := `module Main {
  import A as X from "./A.qnt"
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  invariant safetyInv = X::guardInv and n >= 0
}
`
		mainHead := strings.Replace(mainBase, `import A as X from "./A.qnt"`, `import B as X from "./B.qnt"`, 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected Main directive modification when rebinding X::guardInv, got %+v", res.ModelChanges)
		}
	})

	t.Run("qualified_pure_val_and_multisegment_export_alias_chain", func(t *testing.T) {
		t.Parallel()
		aBase := `module A {
  pure val X::inc: int = 1
  def inc(n: int): int = n + X::inc
}
`
		aHeadVal := strings.Replace(aBase, "pure val X::inc: int = 1", "pure val X::inc: int = 2", 1)
		fSrc := `module F {
  import A from "./A.qnt"
  export A as X::Z
}
`
		mainSrc := `module Main {
  import F from "./F.qnt"
  var n: int
  action init = n' = 0
  action step = n' = F::X::Z::inc(n)
  val safetyInv = n >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aBase, "specs/F.qnt": fSrc, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/A.qnt": aHeadVal, "specs/F.qnt": fSrc, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "A.X::inc") {
			t.Fatalf("expected modified A.X::inc across export A as X::Z chain, got %+v", res.ModelChanges)
		}
	})

	t.Run("var_const_type_edits_in_reachable_modules_detected", func(t *testing.T) {
		t.Parallel()
		typesBase := `module Types {
  type Counter = int
  const STEP: int
}
`
		mainBase := `module Main {
  import Types(STEP = 1).* from "./Types.qnt"
  var count: Counter
  action init = count' = 0
  action step = count' = count + STEP
  val safetyInv = count >= 0
}
`
		typesHead := strings.Replace(typesBase, "type Counter = int", "type Counter = str", 1)
		typesHead = strings.Replace(typesHead, "const STEP: int", "const STEP: str", 1)
		mainHead := strings.Replace(mainBase, "var count: Counter", "var count: int", 1)

		res := runModelChangeCase(t,
			map[string]string{"specs/Types.qnt": typesBase, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Types.qnt": typesHead, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		for _, want := range []string{"Types.Counter", "Types.STEP", "Main.count"} {
			if !hasModelChange(res.ModelChanges, "modified", want) {
				t.Fatalf("expected modified %s in model_changes, got %+v", want, res.ModelChanges)
			}
		}
	})

	t.Run("import_from_path_change_and_swapped_aliases_detected", func(t *testing.T) {
		t.Parallel()
		aSrc := "module Lib {\n  def inc(x: int): int = x + 1\n}\n"
		bSrc := "module Lib {\n  def inc(x: int): int = x + 9\n}\n"
		mainBase := `module Main {
  import Lib.* from "./a"
  var n: int
  action init = n' = 0
  action step = n' = inc(n)
  val safetyInv = n >= 0
}
`
		mainHead := strings.Replace(mainBase, `from "./a"`, `from "./b"`, 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/a.qnt": aSrc, "specs/b.qnt": bSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/a.qnt": aSrc, "specs/b.qnt": bSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected Main directive modification for from ./a -> ./b, got %+v", res.ModelChanges)
		}

		swapA := "module A {\n  def inc(x: int): int = x + 1\n}\n"
		swapB := "module B {\n  def inc(x: int): int = x + 2\n}\n"
		swapBase := `module Main {
  import A as X from "./A.qnt"
  import B as Y from "./B.qnt"
  var count: int
  action init = count' = 0
  action step = count' = X::inc(count) - Y::inc(count)
  val safetyInv = count >= 0
}
`
		swapHead := `module Main {
  import A as Y from "./A.qnt"
  import B as X from "./B.qnt"
  var count: int
  action init = count' = 0
  action step = count' = X::inc(count) - Y::inc(count)
  val safetyInv = count >= 0
}
`
		resSwap := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": swapA, "specs/B.qnt": swapB, "specs/Main.qnt": swapBase},
			map[string]string{"specs/A.qnt": swapA, "specs/B.qnt": swapB, "specs/Main.qnt": swapHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resSwap.ModelChanges, "modified", "Main") {
			t.Fatalf("expected swapped aliases to produce modified Main directive change, got %+v", resSwap.ModelChanges)
		}
	})

	t.Run("malformed_empty_instantiation_does_not_panic", func(t *testing.T) {
		t.Parallel()
		libSrc := "module Lib {\n  def ok(x: int): bool = x >= 0\n}\n"
		mainBase := `module Main {
  import Lib(MAX = 4).* from "./Lib.qnt"
  var count: int
  action init = count' = 0
  action step = count' = if (ok(count)) count + 1 else count
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "import Lib(MAX = 4).*", "import Lib().*", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected empty instantiation edit detected without panic, got %+v", res.ModelChanges)
		}
		resSame := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainHead},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(resSame.ModelChanges) != 0 {
			t.Fatalf("expected unchanged empty instantiation to emit zero model_changes without panic, got %+v", resSame.ModelChanges)
		}
	})

	t.Run("import_instantiation_in_checked_module_is_disclosed", func(t *testing.T) {
		t.Parallel()
		libSrc := "module Lib {\n  const MAX: int\n  def ok(x: int): bool = x <= MAX\n}\n"
		extraSrc := "module Extra {\n  const K: int\n  def other(x: int): int = x + K\n}\n"
		mainBase := `module Main {
  import Lib(MAX = 4).* from "./Lib.qnt"
  import Extra(K = 1).* from "./Extra.qnt"
  var count: int
  action init = count' = 0
  action step = count' = if (ok(count)) count + 1 else count
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "import Extra(K = 1).*", "import Extra(K = 77).*", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Extra.qnt": extraSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Extra.qnt": extraSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected module-closure contract to disclose modified import instantiation in Main, got %+v", res.ModelChanges)
		}
	})

	t.Run("added_named_and_anonymous_assumes_fail_antidrift", func(t *testing.T) {
		t.Parallel()
		baseSrc := `module Spec {
  var count: int
  assume _ = count >= 0
  action init = count' = 0
  action step = count' = count + 1
  invariant safetyInv = count >= 0
}
`
		addedNamed := strings.Replace(baseSrc, "  action init", "  assume extraBound = count <= 10\n  action init", 1)
		resNamed := runModelChangeCase(t,
			map[string]string{"specs/Spec.qnt": baseSrc},
			map[string]string{"specs/Spec.qnt": addedNamed},
			[]string{"safetyInv"},
			"",
		)
		if resNamed.Outcome != model.OutcomeDisproven || resNamed.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disproven/spec_weakened for newly added named assume, got %+v", resNamed)
		}
		if len(resNamed.DriftViolations) != 1 || resNamed.DriftViolations[0].Kind != "added" ||
			resNamed.DriftViolations[0].DeclKind != quintgate.DeclAssume || resNamed.DriftViolations[0].Name != "Spec.extraBound" {
			t.Fatalf("unexpected drift violation for added named assume: %+v", resNamed.DriftViolations)
		}

		addedAnon := strings.Replace(baseSrc, "  action init", "  assume _ = count <= 10\n  action init", 1)
		resAnon := runModelChangeCase(t,
			map[string]string{"specs/Spec.qnt": baseSrc},
			map[string]string{"specs/Spec.qnt": addedAnon},
			[]string{"safetyInv"},
			"",
		)
		if resAnon.Outcome != model.OutcomeDisproven || resAnon.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disproven/spec_weakened for additional anonymous assume, got %+v", resAnon)
		}
		if len(resAnon.DriftViolations) != 1 || resAnon.DriftViolations[0].Kind != "added" ||
			resAnon.DriftViolations[0].DeclKind != quintgate.DeclAssume || resAnon.DriftViolations[0].Name != "Spec._" {
			t.Fatalf("unexpected drift violation for added anonymous assume: %+v", resAnon.DriftViolations)
		}
	})

	t.Run("hundred_iteration_determinism", func(t *testing.T) {
		t.Parallel()
		aSrc := "module A {\n  def inc(x: int): int = x + 1\n}\n"
		bSrc := "module B {\n  def inc(x: int): int = x + 2\n}\n"
		cSrc := "module C {\n  def inc(x: int): int = x\n}\n"
		mainBase := `module Main {
  import A as X from "./A.qnt"
  import B as Y from "./B.qnt"
  var count: int
  action init = count' = 0
  action step = count' = X::inc(count) + Y::inc(count)
  val safetyInv = count >= 0
}
`
		mainHead := `module Main {
  import C as X from "./C.qnt"
  import C as Y from "./C.qnt"
  var count: int
  action init = count' = 0
  action step = count' = X::inc(count) + Y::inc(count)
  val safetyInv = count >= 0
}
`
		repo := initSpecRepo(t, map[string]string{
			"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/C.qnt": cSrc, "specs/Main.qnt": mainBase,
		})
		baseSHA := gitRev(t, repo, "HEAD")
		mustGit(t, repo, "checkout", "-b", "head")
		writeFile(t, repo, "specs/Main.qnt", mainHead)
		mustGit(t, repo, "add", ".")
		mustGit(t, repo, "commit", "-m", "redirect both aliases")
		headSHA := gitRev(t, repo, "HEAD")

		var baseline []byte
		for i := range 100 {
			res := quintgate.VerifyProject(t.Context(), quintgate.Options{
				RepoRoot:   repo,
				RelDir:     "specs",
				BaseSHA:    baseSHA,
				HeadSHA:    headSHA,
				Invariants: []string{"Main.safetyInv"},
				NoExec:     true,
			})
			if len(res.ModelChanges) == 0 {
				t.Fatalf("iter %d: expected non-empty model_changes, got empty", i)
			}
			raw, err := json.Marshal(res.ModelChanges)
			if err != nil {
				t.Fatalf("iter %d: marshal model_changes: %v", i, err)
			}
			if i == 0 {
				baseline = raw
			} else if string(raw) != string(baseline) {
				t.Fatalf("iter %d: nondeterministic model_changes:\n got: %s\nwant: %s", i, string(raw), string(baseline))
			}
		}
	})

	t.Run("inc_qnt_prefers_double_qnt_suffix_when_present", func(t *testing.T) {
		t.Parallel()
		oldSrc := "module Old {\n  pure val delta: int = 99\n}\n"
		aBase := "module A {\n  pure val delta: int = 2\n}\n"
		aHead := "module A {\n  pure val delta: int = 1\n}\n"
		mainSrc := `module Main {
  import A.* from "./inc.qnt"
  var n: int
  action init = n' = 0
  action step = n' = n + delta
  val safetyInv = n >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/inc.qnt": oldSrc, "specs/inc.qnt.qnt": aBase, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/inc.qnt": oldSrc, "specs/inc.qnt.qnt": aHead, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected PROVEN with valid inc.qnt.qnt import, got %+v", res)
		}
		if !hasModelChange(res.ModelChanges, "modified", "A.delta") {
			t.Fatalf("expected modified A.delta from inc.qnt.qnt, got %+v", res.ModelChanges)
		}
		if res.ModelChanges[0].HeadFile != "inc.qnt.qnt" {
			t.Fatalf("expected head_file=inc.qnt.qnt, got %+v", res.ModelChanges[0])
		}
	})

	t.Run("transitive_source_file_loading_finds_module_in_imported_file", func(t *testing.T) {
		t.Parallel()
		facadeSrc := `module Facade {
  import B from "./lib"
}
`
		libBase := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 2
}
`
		libHead := strings.Replace(libBase, "pure val delta: int = 2", "pure val delta: int = 1", 1)
		mainSrc := `module Main {
  import A.* from "./facade"
  var n: int
  action init = n' = 0
  action step = n' = n + delta
  val safetyInv = n >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/facade.qnt": facadeSrc, "specs/lib.qnt": libBase, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/facade.qnt": facadeSrc, "specs/lib.qnt": libHead, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "A.delta") {
			t.Fatalf("expected modified A.delta via transitive source-file closure facade -> lib, got %+v", res.ModelChanges)
		}
	})

	t.Run("observation_declarations_captured_at_start_after_import_and_after_run", func(t *testing.T) {
		t.Parallel()
		helperSrc := "module Helper {\n  pure val k: int = 1\n}\n"
		mainBase := `module Main {
  observation obsStart = count == 0
  import Helper.* from "./Helper"
  observation obsAfterImport = count + k > 0
  var count: int
  action init = count' = 0
  action step = count' = count + 1
  run smoke = init.then(step)
  observation obsAfterRun = count < 10
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "observation obsStart = count == 0", "observation obsStart = count >= 0", 1)
		mainHead = strings.Replace(mainHead, "observation obsAfterImport = count + k > 0", "observation obsAfterImport = count + k > 1", 1)
		mainHead = strings.Replace(mainHead, "observation obsAfterRun = count < 10", "observation obsAfterRun = count < 20", 1)

		res := runModelChangeCase(t,
			map[string]string{"specs/Helper.qnt": helperSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Helper.qnt": helperSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		for _, want := range []string{"Main.obsStart", "Main.obsAfterImport", "Main.obsAfterRun"} {
			found := false
			for _, mc := range res.ModelChanges {
				if mc.Kind == "modified" && mc.QualifiedName == want && mc.DeclKind == quintgate.DeclarationKind("observation") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("expected modified observation %s, got %+v", want, res.ModelChanges)
			}
		}
	})

	t.Run("observation_identifier_in_invariant_not_truncated_and_antidrift_caught", func(t *testing.T) {
		t.Parallel()
		baseSrc := `module Main {
  pure val observation = 0
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  val safetyInv = n >= observation
  observation canMove = n < 1
}
`
		headSrc := strings.Replace(baseSrc, "val safetyInv = n >= observation", "val safetyInv = n >= observation - 1", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseSrc},
			map[string]string{"specs/Main.qnt": headSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeDisproven || res.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("expected disproven/spec_weakened when invariant using identifier 'observation' is weakened, got %+v", res)
		}
	})

	t.Run("transitive_facade_redirect_detected_via_resolved_directive_targets", func(t *testing.T) {
		t.Parallel()
		libSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 2
}
`
		otherSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 1
}
`
		facadeBase := "module Facade {\n  import B from \"./lib\"\n}\n"
		facadeHead := "module Facade {\n  import B from \"./other\"\n}\n"
		mainSrc := `module Main {
  import A.* from "./facade"
  var n: int
  action init = n' = 0
  action step = n' = n + delta
  val safetyInv = n >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/facade.qnt": facadeBase, "specs/lib.qnt": libSrc, "specs/other.qnt": otherSrc, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/facade.qnt": facadeHead, "specs/lib.qnt": libSrc, "specs/other.qnt": otherSrc, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected modified Main directive when facade redirects ./lib -> ./other, got %+v", res.ModelChanges)
		}
		if !strings.Contains(res.ModelChanges[0].BaseSummary, "lib.qnt:A") || !strings.Contains(res.ModelChanges[0].HeadSummary, "other.qnt:A") {
			t.Fatalf("expected resolved targets lib.qnt:A -> other.qnt:A in directive summary, got %+v", res.ModelChanges[0])
		}
	})

	t.Run("repeated_imports_deduplicated_linear_time_and_memory", func(t *testing.T) {
		t.Parallel()
		aBase := "module A {\n  pure val delta: int = 1\n}\n"
		aHead := "module A {\n  pure val delta: int = 2\n}\n"
		var b strings.Builder
		b.WriteString("module Main {\n")
		b.WriteString("  import A from \"./A\"\n")
		for range 32 {
			b.WriteString("  import A\n")
		}
		b.WriteString("  var n: int\n  action init = n' = 0\n  action step = n' = n + A::delta\n  val safetyInv = n >= 0\n}\n")
		mainSrc := b.String()

		res := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aBase, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/A.qnt": aHead, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "A.delta") {
			t.Fatalf("expected modified A.delta with 32 repeated imports, got %+v", res.ModelChanges)
		}
	})

	t.Run("run_fail_closed_linear_boundaries_and_braced_locals", func(t *testing.T) {
		t.Parallel()
		// (a) Simple unbraced `run smokeTest = init.then(step)` followed by `val helper = 2;`:
		// editing the run body emits 0 model_changes, and editing helper emits model_changes.
		baseA := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + helper
  run smokeTest = init.then(step)
  val helper = 2;
  val safetyInv = n >= 0
}
`
		headARun := strings.Replace(baseA, "init.then(step)", "init.then(step).then(step)", 1)
		resARun := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseA},
			map[string]string{"specs/Main.qnt": headARun},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(resARun.ModelChanges) != 0 {
			t.Fatalf("(a) expected zero model_changes for editing simple unbraced run, got %+v", resARun.ModelChanges)
		}
		headA := strings.Replace(baseA, "val helper = 2;", "val helper = 1;", 1)
		resA := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseA},
			map[string]string{"specs/Main.qnt": headA},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resA.ModelChanges, "modified", "Main.helper") {
			t.Fatalf("(a) expected modified Main.helper after run without trailing semicolon, got %+v", resA.ModelChanges)
		}

		// (b) Simple unbraced `run smokeTest = init.then(step)` followed by `val firstInv = n >= 0;` -> `true;` emits spec_weakened.
		baseB := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  run smokeTest = init.then(step)
  val firstInv = n >= 0;
}
`
		headB := strings.Replace(baseB, "val firstInv = n >= 0;", "val firstInv = true;", 1)
		resB := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseB},
			map[string]string{"specs/Main.qnt": headB},
			[]string{"Main.firstInv"},
			"",
		)
		if resB.Outcome != model.OutcomeDisproven || resB.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("(b) expected disproven/spec_weakened for weakened firstInv after run, got %+v", resB)
		}

		// (c) Braced `run smokeTest = { val k = 1; init.then(n' = n + k) }` emits 0 model_changes when local val edited.
		baseC := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  run smokeTest = { val k = 1; init.then(n' = n + k) }
  val safetyInv = n >= 0
}
`
		headC := strings.Replace(baseC, "val k = 1;", "val k = 99;", 1)
		resC := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseC},
			map[string]string{"specs/Main.qnt": headC},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(resC.ModelChanges) != 0 {
			t.Fatalf("(c) expected zero model_changes for editing local binding inside braced run, got %+v", resC.ModelChanges)
		}

		// (d) Semicolon-terminated simple unbraced `run smokeTest = init.then(step);` emits 0 when run edited and catches helper edit.
		baseD := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + helper
  run smokeTest = init.then(step);
  val helper = 2;
  val safetyInv = n >= 0
}
`
		headDRun := strings.Replace(baseD, "init.then(step);", "init.then(step).then(step);", 1)
		resDRun := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseD},
			map[string]string{"specs/Main.qnt": headDRun},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(resDRun.ModelChanges) != 0 {
			t.Fatalf("(d) expected zero model_changes for editing semicolon-terminated simple run, got %+v", resDRun.ModelChanges)
		}
		headD := strings.Replace(baseD, "val helper = 2;", "val helper = 1;", 1)
		resD := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseD},
			map[string]string{"specs/Main.qnt": headD},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resD.ModelChanges, "modified", "Main.helper") {
			t.Fatalf("(d) expected modified Main.helper after semicolon-terminated run, got %+v", resD.ModelChanges)
		}

		// (e) Newline-continued parenthesized call after unbraced local `val k = (1)\n  (init.then(n' = n + k));`
		// must fail closed without swallowing following module-level helper or firstInv.
		baseE := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + helper
  val safetyInv = n >= -1
  run smokeTest = val k = (1)
    (init.then(n' = n + k));
  val helper = 2;
  val firstInv = n >= 0;
}
`
		headEHelper := strings.Replace(baseE, "val helper = 2;", "val helper = 1;", 1)
		resEHelper := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseE},
			map[string]string{"specs/Main.qnt": headEHelper},
			[]string{"Main.safetyInv", "Main.firstInv"},
			"",
		)
		if !hasModelChange(resEHelper.ModelChanges, "modified", "Main.helper") {
			t.Fatalf("(e) expected modified Main.helper after unbraced parenthesized-call run, got %+v", resEHelper.ModelChanges)
		}
		headEInv := strings.Replace(baseE, "val firstInv = n >= 0;", "val firstInv = true;", 1)
		resEInv := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseE},
			map[string]string{"specs/Main.qnt": headEInv},
			[]string{"Main.safetyInv", "Main.firstInv"},
			"",
		)
		if resEInv.Outcome != model.OutcomeDisproven || resEInv.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("(e) expected disproven/spec_weakened when firstInv weakened after unbraced parenthesized-call run, got %+v", resEInv)
		}

		// (f) Unary/binary minus ambiguity `val k = 1\n  -k;` must fail closed without swallowing helper or firstInv.
		baseF := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + helper
  val safetyInv = n >= -1
  run smokeTest = val k = 1
    -k;
  val helper = 2;
  val firstInv = n >= 0;
}
`
		headFHelper := strings.Replace(baseF, "val helper = 2;", "val helper = 1;", 1)
		resFHelper := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseF},
			map[string]string{"specs/Main.qnt": headFHelper},
			[]string{"Main.safetyInv", "Main.firstInv"},
			"",
		)
		if !hasModelChange(resFHelper.ModelChanges, "modified", "Main.helper") {
			t.Fatalf("(f) expected modified Main.helper after unbraced unary-minus run, got %+v", resFHelper.ModelChanges)
		}
		headFInv := strings.Replace(baseF, "val firstInv = n >= 0;", "val firstInv = true;", 1)
		resFInv := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseF},
			map[string]string{"specs/Main.qnt": headFInv},
			[]string{"Main.safetyInv", "Main.firstInv"},
			"",
		)
		if resFInv.Outcome != model.OutcomeDisproven || resFInv.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("(f) expected disproven/spec_weakened when firstInv weakened after unbraced unary-minus run, got %+v", resFInv)
		}

		// (g) Keyword-like call `if (true) or(false,true) else val k = 1;` fails closed and never swallows following module decls.
		baseG := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + helper
  val safetyInv = n >= -1
  run smokeTest = if (true) or(false,true) else val k = 1; k > 0;
  val helper = 2;
  val firstInv = n >= 0;
}
`
		headGHelper := strings.Replace(baseG, "val helper = 2;", "val helper = 1;", 1)
		resGHelper := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseG},
			map[string]string{"specs/Main.qnt": headGHelper},
			[]string{"Main.safetyInv", "Main.firstInv"},
			"",
		)
		if !hasModelChange(resGHelper.ModelChanges, "modified", "Main.helper") {
			t.Fatalf("(g) expected modified Main.helper after if/or/else-val run, got %+v", resGHelper.ModelChanges)
		}
		headGInv := strings.Replace(baseG, "val firstInv = n >= 0;", "val firstInv = true;", 1)
		resGInv := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseG},
			map[string]string{"specs/Main.qnt": headGInv},
			[]string{"Main.safetyInv", "Main.firstInv"},
			"",
		)
		if resGInv.Outcome != model.OutcomeDisproven || resGInv.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("(g) expected disproven/spec_weakened when firstInv weakened after if/or/else-val run, got %+v", resGInv)
		}
	})

	t.Run("sourceless_import_resolved_via_sibling_loader_file_closure", func(t *testing.T) {
		t.Parallel()
		libSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 2
}
`
		otherSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 1
}
`
		mainBase := `module Load {
  import B from "./lib"
}
module Main {
  import A.*
  var n: int
  action init = n' = 0
  action step = n' = n + delta
  val safetyInv = n >= 0
}
`
		mainHead := strings.Replace(mainBase, `import B from "./lib"`, `import B from "./other"`, 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/lib.qnt": libSrc, "specs/other.qnt": otherSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/lib.qnt": libSrc, "specs/other.qnt": otherSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main") {
			t.Fatalf("expected modified Main directive when sibling Load switches ./lib -> ./other, got %+v", res.ModelChanges)
		}
		if !strings.Contains(res.ModelChanges[0].BaseSummary, "lib.qnt:A") || !strings.Contains(res.ModelChanges[0].HeadSummary, "other.qnt:A") {
			t.Fatalf("expected resolved targets lib.qnt:A -> other.qnt:A in Main directive, got %+v", res.ModelChanges[0])
		}
	})

	t.Run("multi_root_swapped_sibling_loaders_do_not_cancel_out", func(t *testing.T) {
		t.Parallel()
		libSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 2
}
`
		otherSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 1
}
`
		mainBase := `module LoadMain {
  import B from "./lib"
}
module Main {
  import A.*
  var n: int
  action init = n' = 0
  action step = n' = n + delta
  val safetyInv = n >= 0
}
`
		secondBase := `module LoadSecond {
  import B from "./other"
}
module Second {
  import A.*
  var m: int
  action init = m' = 0
  action step = m' = m + delta
  val secondInv = m >= 0
}
`
		mainHead := strings.Replace(mainBase, `import B from "./lib"`, `import B from "./other"`, 1)
		secondHead := strings.Replace(secondBase, `import B from "./other"`, `import B from "./lib"`, 1)
		baseFiles := map[string]string{
			"specs/lib.qnt":    libSrc,
			"specs/other.qnt":  otherSrc,
			"specs/Main.qnt":   mainBase,
			"specs/Second.qnt": secondBase,
		}
		headFiles := map[string]string{
			"specs/lib.qnt":    libSrc,
			"specs/other.qnt":  otherSrc,
			"specs/Main.qnt":   mainHead,
			"specs/Second.qnt": secondHead,
		}
		res := runModelChangeCase(t, baseFiles, headFiles, []string{"Main.safetyInv", "Second.secondInv"}, "")
		if !hasModelChange(res.ModelChanges, "modified", "Main") || !hasModelChange(res.ModelChanges, "modified", "Second") {
			t.Fatalf("expected modified Main and Second directives when multi-root loaders swap ./lib <-> ./other, got %+v", res.ModelChanges)
		}
		var sawMain, sawSecond bool
		for _, mc := range res.ModelChanges {
			if mc.QualifiedName == "Main" && strings.Contains(mc.BaseSummary, "lib.qnt:A") && strings.Contains(mc.HeadSummary, "other.qnt:A") {
				sawMain = true
			}
			if mc.QualifiedName == "Second" && strings.Contains(mc.BaseSummary, "other.qnt:A") && strings.Contains(mc.HeadSummary, "lib.qnt:A") {
				sawSecond = true
			}
		}
		if !sawMain || !sawSecond {
			t.Fatalf("expected per-root target swaps for Main and Second, got %+v", res.ModelChanges)
		}
	})

	t.Run("exact_qualified_name_and_explicit_alias_shadowing_precision", func(t *testing.T) {
		t.Parallel()
		// (a) module A + module A::B with `import A::B.*`: editing A.unused emits 0 model_changes.
		qualBase := `module A {
  pure val unused: int = 1
}
module A::B {
  pure val delta: int = 1
}
module Main {
  import A::B.*
  var n: int
  action init = n' = 0
  action step = n' = n + delta
  val safetyInv = n >= 0
}
`
		qualHead := strings.Replace(qualBase, "pure val unused: int = 1", "pure val unused: int = 99", 1)
		resQual := runModelChangeCase(t,
			map[string]string{"specs/Spec.qnt": qualBase},
			map[string]string{"specs/Spec.qnt": qualHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(resQual.ModelChanges) != 0 {
			t.Fatalf("expected zero model_changes for prefix module A when only A::B is imported, got %+v", resQual.ModelChanges)
		}

		// (b) local module X shadowed by `import A as X; export X.*`: editing local X emits 0, editing A emits model_changes.
		aBase := "module A {\n  pure val delta: int = 1\n}\n"
		aHead := "module A {\n  pure val delta: int = 2\n}\n"
		shadowBase := `module X {
  pure val localOnly: int = 1
}
module Main {
  import A as X from "./A"
  export X.*
  var n: int
  action init = n' = 0
  action step = n' = n + X::delta
  val safetyInv = n >= 0
}
`
		shadowEditLocal := strings.Replace(shadowBase, "pure val localOnly: int = 1", "pure val localOnly: int = 99", 1)
		resLocal := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aBase, "specs/Main.qnt": shadowBase},
			map[string]string{"specs/A.qnt": aBase, "specs/Main.qnt": shadowEditLocal},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(resLocal.ModelChanges) != 0 {
			t.Fatalf("expected zero model_changes when editing shadowed local module X, got %+v", resLocal.ModelChanges)
		}
		resAlias := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aBase, "specs/Main.qnt": shadowBase},
			map[string]string{"specs/A.qnt": aHead, "specs/Main.qnt": shadowBase},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resAlias.ModelChanges, "modified", "A.delta") {
			t.Fatalf("expected modified A.delta through shadowed alias X, got %+v", resAlias.ModelChanges)
		}
	})

	t.Run("nested_unbraced_local_val_followed_by_semicolon_never_swallows_next_invariant", func(t *testing.T) {
		t.Parallel()
		unrelatedMain := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  val safetyInv = n >= 0
}
`
		// (a) Inside `run`: `run t = val a = val b = 1\n b\n init;\n val secondInv = m >= 0;`
		runBase := `module Second {
  var m: int
  action init = m' = 0
  action step = m' = m + 1
  run t = val a = val b = 1
    b
    init;
  val secondInv = m >= 0;
}
`
		runHead := strings.Replace(runBase, "val secondInv = m >= 0;", "val secondInv = true;", 1)
		resRun := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": unrelatedMain, "specs/Second.qnt": runBase},
			map[string]string{"specs/Main.qnt": unrelatedMain, "specs/Second.qnt": runHead},
			nil,
			"",
		)
		if resRun.Outcome != model.OutcomeDisproven || resRun.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("(a) expected disproven/spec_weakened when secondInv weakened after nested local val in run, got %+v", resRun)
		}

		// (b) Module-level (without run): `val a = val b = 1\n b;\n val secondInv = m >= 0;`
		modBase := `module Second {
  var m: int
  action init = m' = 0
  action step = m' = m + 1
  val a = val b = 1
    b;
  val secondInv = m >= 0;
}
`
		modHead := strings.Replace(modBase, "val secondInv = m >= 0;", "val secondInv = true;", 1)
		resMod := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": unrelatedMain, "specs/Second.qnt": modBase},
			map[string]string{"specs/Main.qnt": unrelatedMain, "specs/Second.qnt": modHead},
			nil,
			"",
		)
		if resMod.Outcome != model.OutcomeDisproven || resMod.ReasonCode != model.ReasonSpecWeakened {
			t.Fatalf("(b) expected disproven/spec_weakened when secondInv weakened after module-level nested local val, got %+v", resMod)
		}
	})

	t.Run("adding_invariants_or_spec_files_emits_no_spurious_root_label_model_changes", func(t *testing.T) {
		t.Parallel()
		// (a) Adding `val deltaInv = delta >= 1` to imported lib.qnt that has its own `import Defs.*`.
		libBase := `module Defs {
  pure val delta: int = 1
}
module Lib {
  import Defs.*
  pure val stepDelta: int = delta
}
`
		libHead := `module Defs {
  pure val delta: int = 1
}
module Lib {
  import Defs.*
  pure val stepDelta: int = delta
  val deltaInv = delta >= 1
}
`
		mainSrc := `module Main {
  import Lib.* from "./lib"
  var n: int
  action init = n' = 0
  action step = n' = n + stepDelta
  val safetyInv = n >= 0
}
`
		resAddInv := runModelChangeCase(t,
			map[string]string{"specs/lib.qnt": libBase, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/lib.qnt": libHead, "specs/Main.qnt": mainSrc},
			nil,
			"",
		)
		if len(resAddInv.ModelChanges) != 0 {
			t.Fatalf("(a) expected 0 model_changes when adding invariant to imported lib.qnt with pathless import, got %+v", resAddInv.ModelChanges)
		}

		// (b) Adding a new spec file Spec2.qnt importing ./lib must NOT mark Lib as modified.
		spec2Src := `module Spec2 {
  import Lib.* from "./lib"
  var m: int
  action init = m' = 0
  action step = m' = m + stepDelta
  val spec2Inv = m >= 0
}
`
		resAddSpec := runModelChangeCase(t,
			map[string]string{"specs/lib.qnt": libBase, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/lib.qnt": libBase, "specs/Main.qnt": mainSrc, "specs/Spec2.qnt": spec2Src},
			nil,
			"",
		)
		for _, mc := range resAddSpec.ModelChanges {
			if mc.QualifiedName == "Lib" || strings.HasPrefix(mc.QualifiedName, "Lib.") {
				t.Fatalf("(b) adding Spec2.qnt must not mark Lib as changed, got %+v", resAddSpec.ModelChanges)
			}
		}

		// (c) Adding the project's first invariant (leaving init/step fallback roots) emits 0 model_changes.
		firstBaseLib := `module Defs {
  pure val delta: int = 1
}
module Lib {
  import Defs.*
  var n: int
  action init = n' = 0
  action step = n' = n + delta
}
`
		firstBaseMain := `module Main {
  import Lib.* from "./lib"
}
`
		firstHeadMain := `module Main {
  import Lib.* from "./lib"
  val safetyInv = n >= 0
}
`
		resFirstInv := runModelChangeCase(t,
			map[string]string{"specs/lib.qnt": firstBaseLib, "specs/Main.qnt": firstBaseMain},
			map[string]string{"specs/lib.qnt": firstBaseLib, "specs/Main.qnt": firstHeadMain},
			nil,
			"",
		)
		if len(resFirstInv.ModelChanges) != 0 {
			t.Fatalf("(c) expected 0 model_changes when adding project's first invariant, got %+v", resFirstInv.ModelChanges)
		}
	})

	t.Run("scale_320kb_observation_linear_time_and_type_observation_decl", func(t *testing.T) {
		t.Parallel()
		// 320 KB repeated `observation a : ` inside `run` parses linearly well under 250ms,
		// and `type observation = int; observation x : observation = 1` still extracts cleanly.
		var obsStress strings.Builder
		obsStress.WriteString("module Stress {\n  run r = ")
		obsStress.WriteString(strings.Repeat("observation a : ", 20480))
		obsStress.WriteString("true\n  val safetyInv = true\n}\n")
		stressBytes := []byte(obsStress.String())
		startObs := time.Now()
		stressParsed, err := quintgate.ParseSpec("stress.qnt", stressBytes)
		obsElapsed := time.Since(startObs)
		t.Logf("320KB observation ParseSpec (%d bytes) elapsed: %s", len(stressBytes), obsElapsed)
		if err != nil {
			t.Fatalf("ParseSpec 320KB observation stress: %v", err)
		}
		if len(stressParsed.Declarations) != 1 || stressParsed.Declarations[0].Name != "safetyInv" {
			t.Fatalf("expected safetyInv extracted after 320KB observation stress run, got %+v", stressParsed.Declarations)
		}
		if obsElapsed >= 250*time.Millisecond {
			t.Fatalf("320KB observation ParseSpec took %s (want < 250ms)", obsElapsed)
		}

		obsTypeBase := `module Main {
  type observation = int
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  observation x : observation = 1
  val safetyInv = n >= 0
}
`
		obsTypeHead := strings.Replace(obsTypeBase, "observation x : observation = 1", "observation x : observation = 2", 1)
		obsTypeRes := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": obsTypeBase},
			map[string]string{"specs/Main.qnt": obsTypeHead},
			[]string{"Main.safetyInv"},
			"",
		)
		foundObs := false
		for _, mc := range obsTypeRes.ModelChanges {
			if mc.Kind == "modified" && mc.QualifiedName == "Main.x" && mc.DeclKind == quintgate.DeclarationKind("observation") {
				foundObs = true
				break
			}
		}
		if !foundObs {
			t.Fatalf("expected `observation x : observation = 1 -> 2` to extract cleanly as modified observation Main.x, got %+v", obsTypeRes.ModelChanges)
		}
	})

	t.Run("adding_invariant_while_repointing_loader_or_swapping_first_invariants_caught", func(t *testing.T) {
		t.Parallel()
		libSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 2
}
`
		otherSrc := `module B {
  pure val tag: int = 1
}
module A {
  pure val delta: int = 1
}
`
		mainSrc := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  val safetyInv = n >= 0
}
`
		// Reproducer #1: P1.qnt adds p1Inv while repointing LoadP1 from ./lib -> ./other.
		p1Base := `module LoadP1 {
  import B from "./lib"
}
module P1 {
  import A.*
  var m: int
  action init = m' = 0
  action step = m' = m + delta
}
`
		p1Head := `module LoadP1 {
  import B from "./other"
}
module P1 {
  import A.*
  var m: int
  action init = m' = 0
  action step = m' = m + delta
  val p1Inv = m >= 0
}
`
		base1 := map[string]string{
			"specs/Main.qnt":  mainSrc,
			"specs/lib.qnt":   libSrc,
			"specs/other.qnt": otherSrc,
			"specs/P1.qnt":    p1Base,
		}
		head1 := map[string]string{
			"specs/Main.qnt":  mainSrc,
			"specs/lib.qnt":   libSrc,
			"specs/other.qnt": otherSrc,
			"specs/P1.qnt":    p1Head,
		}
		for _, invs := range [][]string{nil, {"Main.safetyInv", "P1.p1Inv"}} {
			res := runModelChangeCase(t, base1, head1, invs, "")
			if !hasModelChange(res.ModelChanges, "modified", "P1") {
				t.Fatalf("reproducer #1 (invs=%v): expected modified P1 when adding p1Inv and repointing LoadP1, got %+v", invs, res.ModelChanges)
			}
			var sawRedirect bool
			for _, mc := range res.ModelChanges {
				if mc.QualifiedName == "P1" && strings.Contains(mc.BaseSummary, "lib.qnt:A") && strings.Contains(mc.HeadSummary, "other.qnt:A") {
					sawRedirect = true
				}
			}
			if !sawRedirect {
				t.Fatalf("reproducer #1 (invs=%v): expected lib.qnt:A -> other.qnt:A in P1 change, got %+v", invs, res.ModelChanges)
			}
		}

		// Reproducer #2: existing Q1.qnt and Q2.qnt gain their first invariants while
		// performing opposing loader swaps (./lib <-> ./other) — no union cancellation.
		q1Base := `module LoadQ1 {
  import B from "./lib"
}
module Q1 {
  import A.*
  var m: int
  action init = m' = 0
  action step = m' = m + delta
}
`
		q2Base := `module LoadQ2 {
  import B from "./other"
}
module Q2 {
  import A.*
  var k: int
  action init = k' = 0
  action step = k' = k + delta
}
`
		q1Head := `module LoadQ1 {
  import B from "./other"
}
module Q1 {
  import A.*
  var m: int
  action init = m' = 0
  action step = m' = m + delta
  val q1Inv = m >= 0
}
`
		q2Head := `module LoadQ2 {
  import B from "./lib"
}
module Q2 {
  import A.*
  var k: int
  action init = k' = 0
  action step = k' = k + delta
  val q2Inv = k >= 0
}
`
		resSwap := runModelChangeCase(t,
			map[string]string{"specs/lib.qnt": libSrc, "specs/other.qnt": otherSrc, "specs/Q1.qnt": q1Base, "specs/Q2.qnt": q2Base},
			map[string]string{"specs/lib.qnt": libSrc, "specs/other.qnt": otherSrc, "specs/Q1.qnt": q1Head, "specs/Q2.qnt": q2Head},
			nil,
			"",
		)
		if !hasModelChange(resSwap.ModelChanges, "modified", "Q1") || !hasModelChange(resSwap.ModelChanges, "modified", "Q2") {
			t.Fatalf("reproducer #2: expected modified Q1 and Q2 when gaining first invariants with opposing loader swap, got %+v", resSwap.ModelChanges)
		}
	})

	t.Run("unchanged_newly_reachable_or_dropped_module_not_marked_modified", func(t *testing.T) {
		t.Parallel()
		ySrc := "module Y {\n  pure val k: int = 1\n}\n"
		xSrc := "module X {\n  import Y.* from \"./y\"\n  pure val xVal: int = k\n}\n"
		mainWithoutX := `module Main {
  var n: int
  action init = n' = 0
  action step = n' = n + 1
  val safetyInv = n >= 0
}
`
		mainWithX := `module Main {
  import X.* from "./x"
  var n: int
  action init = n' = 0
  action step = n' = n + xVal
  val safetyInv = n >= 0
}
`
		spec2WithX := `module Spec2 {
  import X.* from "./x"
  var m: int
  action init = m' = 0
  action step = m' = m + xVal
  val spec2Inv = m >= 0
}
`
		// (a) Main adds `import X.* from "./x"`: only Main changes; unchanged X is not marked modified.
		resAdd := runModelChangeCase(t,
			map[string]string{"specs/y.qnt": ySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainWithoutX},
			map[string]string{"specs/y.qnt": ySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainWithX},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resAdd.ModelChanges, "added", "Main") && !hasModelChange(resAdd.ModelChanges, "modified", "Main") {
			t.Fatalf("(a) expected Main change when adding import X, got %+v", resAdd.ModelChanges)
		}
		for _, mc := range resAdd.ModelChanges {
			if mc.QualifiedName == "X" || strings.HasPrefix(mc.QualifiedName, "X.") || mc.QualifiedName == "Y" || strings.HasPrefix(mc.QualifiedName, "Y.") {
				t.Fatalf("(a) unchanged newly reachable X/Y must not be marked changed, got %+v", resAdd.ModelChanges)
			}
		}

		// (b) Main drops `import X.* from "./x"`: only Main changes; unchanged X is not marked modified.
		resDrop := runModelChangeCase(t,
			map[string]string{"specs/y.qnt": ySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainWithX},
			map[string]string{"specs/y.qnt": ySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainWithoutX},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(resDrop.ModelChanges, "deleted", "Main") && !hasModelChange(resDrop.ModelChanges, "modified", "Main") {
			t.Fatalf("(b) expected Main change when dropping import X, got %+v", resDrop.ModelChanges)
		}
		for _, mc := range resDrop.ModelChanges {
			if mc.QualifiedName == "X" || strings.HasPrefix(mc.QualifiedName, "X.") || mc.QualifiedName == "Y" || strings.HasPrefix(mc.QualifiedName, "Y.") {
				t.Fatalf("(b) unchanged dropped X/Y must not be marked changed, got %+v", resDrop.ModelChanges)
			}
		}

		// (c) New Spec2 imports previously unreachable X: only Spec2 changes; unchanged X is not marked modified.
		resNewSpec := runModelChangeCase(t,
			map[string]string{"specs/y.qnt": ySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainWithoutX},
			map[string]string{"specs/y.qnt": ySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainWithoutX, "specs/Spec2.qnt": spec2WithX},
			nil,
			"",
		)
		if !hasModelChange(resNewSpec.ModelChanges, "added", "Spec2") {
			t.Fatalf("(c) expected added Spec2, got %+v", resNewSpec.ModelChanges)
		}
		for _, mc := range resNewSpec.ModelChanges {
			if mc.QualifiedName != "Spec2" && !strings.HasPrefix(mc.QualifiedName, "Spec2.") {
				t.Fatalf("(c) adding Spec2 importing unchanged X must not mark X/Y/Main changed, got %+v", resNewSpec.ModelChanges)
			}
		}
	})

	t.Run("ambiguous_uniform_shared_root_targets_collapse_without_spurious_modified", func(t *testing.T) {
		t.Parallel()
		sharedSrc := "module SharedTag {\n  pure val tag: int = 1\n}\nmodule Shared {\n  pure val k: int = 1\n}\n"
		legacySrc := "module Shared {\n  pure val k: int = 99\n}\n"
		xSrc := `module LoadShared {
  import SharedTag from "./shared"
}
module X {
  import Shared.*
  pure val xVal: int = k
}
`
		mainSrc := `module Main {
  import X.* from "./x"
  var n: int
  action init = n' = 0
  action step = n' = n + xVal
  val safetyInv = n >= 0
}
`
		spec2WithoutX := `module Spec2 {
  var m: int
  action init = m' = 0
  action step = m' = m + 1
  val spec2Inv = m >= 0
}
`
		spec2WithX := `module Spec2 {
  import X.* from "./x"
  var m: int
  action init = m' = 0
  action step = m' = m + xVal
  val spec2Inv = m >= 0
}
`
		// Case A: adding or deleting an unimported legacy.qnt with duplicate module Shared emits 0 changes.
		withoutLegacy := map[string]string{"specs/shared.qnt": sharedSrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainSrc}
		withLegacy := map[string]string{"specs/shared.qnt": sharedSrc, "specs/legacy.qnt": legacySrc, "specs/x.qnt": xSrc, "specs/Main.qnt": mainSrc}
		if res := runModelChangeCase(t, withoutLegacy, withLegacy, []string{"Main.safetyInv"}, ""); len(res.ModelChanges) != 0 {
			t.Fatalf("Case A (add legacy): expected 0 model_changes, got %+v", res.ModelChanges)
		}
		if res := runModelChangeCase(t, withLegacy, withoutLegacy, []string{"Main.safetyInv"}, ""); len(res.ModelChanges) != 0 {
			t.Fatalf("Case A (delete legacy): expected 0 model_changes, got %+v", res.ModelChanges)
		}

		// Case B: with legacy.qnt present on both sides, existing Spec2 adding or dropping
		// `import X.* from "./x"` must report only Spec2, not unchanged X.
		bWithout := map[string]string{
			"specs/shared.qnt": sharedSrc, "specs/legacy.qnt": legacySrc,
			"specs/x.qnt": xSrc, "specs/Main.qnt": mainSrc, "specs/Spec2.qnt": spec2WithoutX,
		}
		bWith := map[string]string{
			"specs/shared.qnt": sharedSrc, "specs/legacy.qnt": legacySrc,
			"specs/x.qnt": xSrc, "specs/Main.qnt": mainSrc, "specs/Spec2.qnt": spec2WithX,
		}
		for label, pair := range map[string][2]map[string]string{
			"add_import_X":  {bWithout, bWith},
			"drop_import_X": {bWith, bWithout},
		} {
			res := runModelChangeCase(t, pair[0], pair[1], []string{"Main.safetyInv", "Spec2.spec2Inv"}, "")
			if len(res.ModelChanges) == 0 {
				t.Fatalf("Case B (%s): expected Spec2 change, got 0 model_changes", label)
			}
			for _, mc := range res.ModelChanges {
				if mc.QualifiedName != "Spec2" && !strings.HasPrefix(mc.QualifiedName, "Spec2.") {
					t.Fatalf("Case B (%s): unchanged X/Shared/Main must not be marked changed, got %+v", label, res.ModelChanges)
				}
			}
		}
	})
}
