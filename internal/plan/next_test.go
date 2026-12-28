package plan_test

import (
	"slices"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
)

func stepIDs(steps []plan.Step) []string {
	out := make([]string, len(steps))
	for i, s := range steps {
		out[i] = s.ID
	}
	return out
}

func TestNextClaimableSteps(t *testing.T) {
	t.Parallel()

	p := &plan.Plan{
		Repo:       "svc-a",
		BaseBranch: "main",
		Steps: []plan.Step{
			{ID: "w3-repo-certs", Wave: 3, Scope: plan.ScopeRepoAuth, DependsOn: []string{"w1-runtime-floors"}},
			{ID: "w2-live-tls", Wave: 2, Scope: plan.ScopeLiveInfra, DependsOn: []string{}},
			{ID: "w2-tls-go", Wave: 2, Scope: plan.ScopeRepoKEX, DependsOn: []string{"w1-runtime-floors"}},
			{ID: "w1-runtime-floors", Wave: 1, Scope: plan.ScopeRepoRuntime, DependsOn: []string{}},
			{ID: "w1-harden-access", Wave: 1, Scope: plan.ScopeRepoHardening, DependsOn: []string{}, Files: []string{"infra/sg.tf"}},
		},
	}

	if got := plan.NextClaimableSteps(nil, nil, nil, false); len(got) != 0 {
		t.Fatalf("expected empty slice for nil plan, got %v", got)
	}
	if got := plan.NextClaimableSteps(&plan.Plan{}, nil, nil, true); len(got) != 0 {
		t.Fatalf("expected empty slice for empty plan, got %v", got)
	}

	// Initially only Wave 1 steps are ready (deterministic Wave ASC, ID ASC; live-infra excluded).
	got := plan.NextClaimableSteps(p, nil, nil, false)
	want := []string{"w1-harden-access", "w1-runtime-floors"}
	if !slices.Equal(stepIDs(got), want) {
		t.Fatalf("initial next steps = %v, want %v", stepIDs(got), want)
	}

	// Mutating returned slices must not mutate the source plan.
	got[0].Files[0] = "mutated.tf"
	if p.Steps[4].Files[0] != "infra/sg.tf" {
		t.Fatalf("mutating returned step leaked into source plan: %v", p.Steps[4].Files)
	}

	// Active lease excludes leased step without unblocking dependents.
	got = plan.NextClaimableSteps(p, nil, map[string]bool{"w1-runtime-floors": true}, false)
	want = []string{"w1-harden-access"}
	if !slices.Equal(stepIDs(got), want) {
		t.Fatalf("with active lease = %v, want %v", stepIDs(got), want)
	}

	// includeLive surfaces ready ScopeLiveInfra steps.
	got = plan.NextClaimableSteps(p, nil, map[string]bool{"w1-runtime-floors": true}, true)
	want = []string{"w1-harden-access", "w2-live-tls"}
	if !slices.Equal(stepIDs(got), want) {
		t.Fatalf("with includeLive = %v, want %v", stepIDs(got), want)
	}

	// Completing w1-runtime-floors unblocks Wave 2 and Wave 3 dependents in deterministic order.
	got = plan.NextClaimableSteps(p, map[string]bool{"w1-runtime-floors": true}, nil, false)
	want = []string{"w1-harden-access", "w2-tls-go", "w3-repo-certs"}
	if !slices.Equal(stepIDs(got), want) {
		t.Fatalf("after w1 completed = %v, want %v", stepIDs(got), want)
	}

	// Active lease on a newly unblocked dependent hides only that dependent.
	got = plan.NextClaimableSteps(p, map[string]bool{"w1-runtime-floors": true, "w1-harden-access": true}, map[string]bool{"w2-tls-go": true}, true)
	want = []string{"w2-live-tls", "w3-repo-certs"}
	if !slices.Equal(stepIDs(got), want) {
		t.Fatalf("after leasing w2-tls-go = %v, want %v", stepIDs(got), want)
	}

	// Verify returned steps retain rule metadata cleanly.
	p.Steps[3].Rules = []model.RuleID{"LATIS-DEP-001"}
	got = plan.NextClaimableSteps(p, nil, nil, false)
	if len(got) != 2 || len(got[1].Rules) != 1 || got[1].Rules[0] != "LATIS-DEP-001" {
		t.Fatalf("expected cloned step rules preserved, got %+v", got)
	}
}
