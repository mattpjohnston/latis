package plan

import (
	"slices"
	"sort"
)

// NextClaimableSteps returns a deterministically ordered selection slice (Wave ASC, ID ASC) of
// steps from p whose dependencies are all present in completed, which are neither in
// completed nor in activeLeases, and which exclude ScopeLiveInfra unless includeLive is true.
// Because completed predecessor steps are omitted, depends_on entries may reference absent IDs;
// execution commands such as verify-step --plan require the original full plan.
func NextClaimableSteps(p *Plan, completed, activeLeases map[string]bool, includeLive bool) []Step {
	if p == nil || len(p.Steps) == 0 {
		return []Step{}
	}
	out := make([]Step, 0, len(p.Steps))
	for _, s := range p.Steps {
		if completed[s.ID] || activeLeases[s.ID] {
			continue
		}
		if !includeLive && s.Scope == ScopeLiveInfra {
			continue
		}
		ready := true
		for _, dep := range s.DependsOn {
			if !completed[dep] {
				ready = false
				break
			}
		}
		if !ready {
			continue
		}
		out = append(out, cloneStep(s))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Wave != out[j].Wave {
			return out[i].Wave < out[j].Wave
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func cloneStep(s Step) Step {
	s.DependsOn = slices.Clone(s.DependsOn)
	s.Files = slices.Clone(s.Files)
	s.Rules = slices.Clone(s.Rules)
	s.Findings = slices.Clone(s.Findings)
	s.VerifyCmds = slices.Clone(s.VerifyCmds)
	return s
}
