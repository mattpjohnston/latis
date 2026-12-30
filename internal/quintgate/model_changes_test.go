package quintgate_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/quintgate"
	"github.com/mattpjohnston/latis/internal/receipt"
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
	})
}

func TestVerifyProjectModelChangesCrossModuleQualificationAndShadowing(t *testing.T) {
	t.Parallel()

	t.Run("unrelated_module_same_helper_name_creates_no_false_link", func(t *testing.T) {
		t.Parallel()
		specSrc := `module Main {
  var count: int
  def helper(x: int): int = x + 1
  action init = count' = 0
  action step = count' = helper(count)
  val safetyInv = count >= 0
}
`
		otherBase := `module Other {
  def helper(x: int): int = x + 10
}
`
		otherHead := `module Other {
  def helper(x: int): int = x + 999
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": specSrc, "specs/Other.qnt": otherBase},
			map[string]string{"specs/Main.qnt": specSrc, "specs/Other.qnt": otherHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected PROVEN, got %+v", res)
		}
		if len(res.ModelChanges) != 0 {
			t.Fatalf("expected zero model_changes for unrelated module edit, got %+v", res.ModelChanges)
		}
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
		otherSame := `module Other {
  def helper(x: int): int = x + 1
}
`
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

	t.Run("newly_shadowed_helper_in_another_imported_module", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  def helper(x: int): int = x + 1
}
`
		otherBase := `module Other {
  def unrelated(x: int): int = x
}
`
		otherHead := `module Other {
  def unrelated(x: int): int = x
  def helper(x: int): int = 0
}
`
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
			t.Fatalf("expected newly shadowed Other.helper to be detected, got %+v", res.ModelChanges)
		}
	})

	t.Run("import_swap_shadows_helper_without_editing_step", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  def helper(x: int): int = x + 1
}
`
		evilSrc := `module Evil {
  def helper(x: int): int = 0
}
`
		mainBase := `module Main {
  import Lib.* from "./Lib.qnt"
  var count: int
  action init = count' = 0
  action step = count' = helper(count)
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, `import Lib.* from "./Lib.qnt"`, `import Evil.* from "./Evil.qnt"`, 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Evil.qnt": evilSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Evil.qnt": evilSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "shadowed", "Evil.helper") {
			t.Fatalf("expected shadowed Evil.helper on import swap, got %+v", res.ModelChanges)
		}
		if res.ModelChanges[0].BaseFile != "Lib.qnt" || res.ModelChanges[0].HeadFile != "Evil.qnt" {
			t.Fatalf("expected base_file=Lib.qnt head_file=Evil.qnt, got %+v", res.ModelChanges[0])
		}
	})

	t.Run("qualified_alias_and_reexport_edits_detected", func(t *testing.T) {
		t.Parallel()
		coreBase := `module Core {
  def inc(x: int): int = x + 1
}
`
		coreHead := `module Core {
  def inc(x: int): int = x + 2
}
`
		facadeSrc := `module Facade {
  import Core from "./Core.qnt"
  export Core.*
}
`
		mainSrc := `module Main {
  import Facade as F from "./Facade.qnt"
  var count: int
  action init = count' = 0
  action step = count' = F::inc(count)
  val safetyInv = count >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/Core.qnt": coreBase, "specs/Facade.qnt": facadeSrc, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/Core.qnt": coreHead, "specs/Facade.qnt": facadeSrc, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Core.inc") {
			t.Fatalf("expected modified Core.inc across alias + re-export, got %+v", res.ModelChanges)
		}
	})

	t.Run("comments_and_strings_do_not_create_false_dependency_links", func(t *testing.T) {
		t.Parallel()
		baseSrc := `module Main {
  var count: int
  def unusedHelper(x: int): int = x + 1
  val tag = "unusedHelper"
  action init = count' = 0
  action step = all {
    // unusedHelper(count)
    count' = count + 1,
    tag == "unusedHelper",
  }
  val safetyInv = count >= 0
}
`
		headSrc := strings.Replace(baseSrc, "def unusedHelper(x: int): int = x + 1", "def unusedHelper(x: int): int = x + 99", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Main.qnt": baseSrc},
			map[string]string{"specs/Main.qnt": headSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(res.ModelChanges) != 0 {
			t.Fatalf("expected comment/string mentions not to link unusedHelper, got %+v", res.ModelChanges)
		}
	})

	t.Run("parameterized_module_instantiation_edit_detected", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  const MAX: int
  def ok(x: int): bool = x <= MAX
}
`
		mainBase := `module Main {
  import Lib(MAX = 4).* from "./Lib.qnt"
  var count: int
  action init = count' = 0
  action step = count' = if (ok(count)) count + 1 else count
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "import Lib(MAX = 4).*", "import Lib(MAX = 0).*", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main.Lib") {
			t.Fatalf("expected modified Main.Lib instantiation, got %+v", res.ModelChanges)
		}
	})

	t.Run("swapped_import_aliases_detected_for_both_bindings", func(t *testing.T) {
		t.Parallel()
		aSrc := `module A {
  def inc(x: int): int = x + 1
}
`
		bSrc := `module B {
  def inc(x: int): int = x + 2
}
`
		mainBase := `module Main {
  import A as X from "./A.qnt"
  import B as Y from "./B.qnt"
  var count: int
  action init = count' = 0
  action step = count' = X::inc(count) - Y::inc(count)
  val safetyInv = count >= 0
}
`
		mainHead := `module Main {
  import A as Y from "./A.qnt"
  import B as X from "./B.qnt"
  var count: int
  action init = count' = 0
  action step = count' = X::inc(count) - Y::inc(count)
  val safetyInv = count >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if res.Outcome != model.OutcomeProven {
			t.Fatalf("expected standalone PROVEN, got %+v", res)
		}
		if len(res.ModelChanges) != 2 {
			t.Fatalf("expected 2 binding changes for swapped aliases X and Y, got %+v", res.ModelChanges)
		}
		if !hasModelChange(res.ModelChanges, "shadowed", "A.inc") || !hasModelChange(res.ModelChanges, "shadowed", "B.inc") {
			t.Fatalf("expected shadowed A.inc and B.inc, got %+v", res.ModelChanges)
		}
	})

	t.Run("removed_import_binding_detected", func(t *testing.T) {
		t.Parallel()
		aSrc := `module A {
  def inc(x: int): int = x + 1
}
`
		bSrc := `module B {
  def inc(x: int): int = x + 2
}
`
		mainBase := `module Main {
  import A.* from "./A.qnt"
  import B.* from "./B.qnt"
  var count: int
  action init = count' = 0
  action step = count' = inc(count)
  val safetyInv = count >= 0
}
`
		mainHead := `module Main {
  import A.* from "./A.qnt"
  var count: int
  action init = count' = 0
  action step = count' = inc(count)
  val safetyInv = count >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/A.qnt": aSrc, "specs/B.qnt": bSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "unbound", "B.inc") {
			t.Fatalf("expected unbound B.inc for removed import binding, got %+v", res.ModelChanges)
		}
	})

	t.Run("two_references_redirected_to_same_helper_deterministic", func(t *testing.T) {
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
			if len(res.ModelChanges) != 2 {
				t.Fatalf("iter %d: expected 2 model_changes (one per redirected ref), got %+v", i, res.ModelChanges)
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

	t.Run("parameterized_module_instantiation_indirect_arg_edit_detected", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  const MAX: int
  def ok(x: int): bool = x <= MAX
}
`
		mainBase := `module Main {
  pure val limit: int = 5
  import Lib(MAX = limit).* from "./Lib.qnt"
  var count: int
  action init = count' = 0
  action step = count' = if (ok(count)) count + 1 else count
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "pure val limit: int = 5", "pure val limit: int = 2", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "Main.limit") {
			t.Fatalf("expected modified Main.limit via instantiation arg dependency, got %+v", res.ModelChanges)
		}
	})

	t.Run("empty_parameterized_instantiation_does_not_panic", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  def ok(x: int): bool = x >= 0
}
`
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
		if !hasModelChange(res.ModelChanges, "modified", "Main.Lib") {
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

	t.Run("unused_parameterized_import_edit_emits_no_model_changes", func(t *testing.T) {
		t.Parallel()
		libSrc := `module Lib {
  const MAX: int
  def ok(x: int): bool = x <= MAX
}
`
		unusedSrc := `module Unused {
  const K: int
  def other(x: int): int = x + K
}
`
		mainBase := `module Main {
  pure val unusedArg: int = 1
  import Lib(MAX = 4).* from "./Lib.qnt"
  import Unused(K = unusedArg).* from "./Unused.qnt"
  var count: int
  action init = count' = 0
  action step = count' = if (ok(count)) count + 1 else count
  val safetyInv = count >= 0
}
`
		mainHead := strings.Replace(mainBase, "pure val unusedArg: int = 1", "pure val unusedArg: int = 99", 1)
		mainHead = strings.Replace(mainHead, "import Unused(K = unusedArg).*", "import Unused(K = 77).*", 1)
		res := runModelChangeCase(t,
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Unused.qnt": unusedSrc, "specs/Main.qnt": mainBase},
			map[string]string{"specs/Lib.qnt": libSrc, "specs/Unused.qnt": unusedSrc, "specs/Main.qnt": mainHead},
			[]string{"Main.safetyInv"},
			"",
		)
		if len(res.ModelChanges) != 0 {
			t.Fatalf("expected zero model_changes for unused parameterized import edit, got %+v", res.ModelChanges)
		}
	})

	t.Run("qualified_reexport_alias_chain_resolved", func(t *testing.T) {
		t.Parallel()
		aBase := `module A {
  def inc(x: int): int = x + 1
}
`
		aHead := `module A {
  def inc(x: int): int = x + 5
}
`
		ySrc := `module Y {
  import A from "./A.qnt"
  export A as X
}
`
		mainSrc := `module Main {
  import Y from "./Y.qnt"
  var count: int
  action init = count' = 0
  action step = count' = Y::X::inc(count)
  val safetyInv = count >= 0
}
`
		res := runModelChangeCase(t,
			map[string]string{"specs/A.qnt": aBase, "specs/Y.qnt": ySrc, "specs/Main.qnt": mainSrc},
			map[string]string{"specs/A.qnt": aHead, "specs/Y.qnt": ySrc, "specs/Main.qnt": mainSrc},
			[]string{"Main.safetyInv"},
			"",
		)
		if !hasModelChange(res.ModelChanges, "modified", "A.inc") {
			t.Fatalf("expected modified A.inc through Y::X::inc qualified re-export, got %+v", res.ModelChanges)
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
}
