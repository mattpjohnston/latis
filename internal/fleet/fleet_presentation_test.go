package fleet_test

import (
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestFleetRenderMarkdownProvenance(t *testing.T) {
	t.Parallel()
	rep := &fleet.Report{
		FleetName: "edge-fleet",
		StateDir:  "/tmp/state",
		Policy:    string(policy.ProfileNSAHybrid2026),
		Pack:      model.PackPQC,
		Summary:   fleet.Summary{TotalRepos: 2, Completed: 1, Plateau: 1},
		Repos: []fleet.RepoCheckpoint{
			{
				RepoID:     "edge-a",
				BaseBranch: "main",
				HeadSHA:    "4c8def9a00000000000000000000000000000002",
				Status:     fleet.RepoCompleted,
				UpdatedAt:  "2026-12-21T12:00:00Z",
				Probe: &fleet.ProbeSummary{
					EndpointsDiscovered: 2,
					TargetsProbed:       2,
					Reachable:           1,
					Unreachable:         1,
				},
			},
			{
				RepoID:         "edge-b",
				BaseBranch:     "release",
				HeadSHA:        "f6a6037000000000000000000000000000000001",
				StalledHeadSHA: "f6a6037000000000000000000000000000000001",
				Status:         fleet.RepoPlateau,
				UpdatedAt:      "2026-12-20T08:30:00Z",
			},
		},
	}

	md := fleet.RenderMarkdown(rep)
	if strings.Contains(md, "``") {
		t.Fatalf("fleet markdown contains empty code span:\n%s", md)
	}
	for _, want := range []string{
		"# Latis Fleet Report (inventory)",
		"Summary: 1/2 completed, 0 failed, 1 plateau, 0 budget-deferred",
		"## Repository Provenance",
		"- **`edge-a`** (`completed`)",
		"  - Base branch: `main`",
		"  - Head: `4c8def9a00000000000000000000000000000002`",
		"  - Updated: `2026-12-21T12:00:00Z`",
		"  - Live probe: 2 probed (1 reachable, 1 unreachable)",
		"- **`edge-b`** (`plateau`)",
		"  - Base branch: `release`",
		"  - Stalled head: `f6a6037000000000000000000000000000000001`",
		"  - Updated: `2026-12-20T08:30:00Z`",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("fleet markdown missing %q:\n%s", want, md)
		}
	}

	// Empty provenance fields omit the Repository Provenance section.
	noProv := &fleet.Report{
		FleetName: "minimal",
		StateDir:  "/tmp/state",
		Policy:    string(policy.ProfileNSAHybrid2026),
		Summary:   fleet.Summary{TotalRepos: 1, Completed: 1},
		Repos: []fleet.RepoCheckpoint{
			{RepoID: "repo-only", Status: fleet.RepoCompleted},
		},
	}
	noProvMD := fleet.RenderMarkdown(noProv)
	if strings.Contains(noProvMD, "## Repository Provenance") {
		t.Fatalf("unexpected Repository Provenance section when no provenance fields set:\n%s", noProvMD)
	}

	// Special characters in provenance fields must be safely code-spanned without breaking lines.
	escRep := &fleet.Report{
		FleetName: "esc",
		StateDir:  "/tmp/state",
		Policy:    string(policy.ProfileNSAHybrid2026),
		Summary:   fleet.Summary{TotalRepos: 1, Completed: 1},
		Repos: []fleet.RepoCheckpoint{
			{
				RepoID:     "repo`1\nname",
				BaseBranch: "main`x\ny",
				HeadSHA:    "abc123",
				Status:     fleet.RepoCompleted,
			},
		},
	}
	escMD := fleet.RenderMarkdown(escRep)
	for _, want := range []string{
		"- **``repo`1 name``** (`completed`)",
		"- Base branch: ``main`x y``",
	} {
		if !strings.Contains(escMD, want) {
			t.Errorf("fleet provenance markdown missing %q:\n%s", want, escMD)
		}
	}
}
