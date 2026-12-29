package diffgate

import (
	"maps"
	"slices"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

type supplyChainIdentity struct {
	fingerprint model.Fingerprint
	exempted    bool
}

func evaluateSupplyChainDelta(rel string, base, mappedBase, head model.FilePosture, ledger *policy.FeedbackLedger, now time.Time, flagTests bool) []model.Finding {
	var regressions []model.Finding
	available := supplyChainBaseline(rel, base, mappedBase, flagTests)
	// A narrower workflow grant changes the fingerprint. Credit only the
	// specific workflow writes, leaving job grants and new exemptions visible.
	if base.WorkflowPermissions[""].Writes["*"] != 0 && (flagTests || !scanner.IsTestPath(base.File)) {
		for permission := range head.WorkflowPermissions[""].Writes {
			if permission != "*" {
				fp := policy.Fingerprint(policy.RuleSupplyChainExcessiveTokenScope, rel, ":"+permission)
				available[supplyChainIdentity{fingerprint: fp}]++
			}
		}
	}
	for _, f := range head.Findings {
		if !isSupplyChainViolation(f, flagTests) {
			continue
		}
		key := supplyChainIdentity{fingerprint: f.Fingerprint, exempted: f.Exempted}
		if available[key] > 0 {
			available[key]--
			continue
		}
		if isWaivedInLedger(ledger, f.Fingerprint, now) {
			continue
		}
		if f.Exempted {
			regressions = append(regressions, newPackExemptionRegression(
				policy.RuleGateSupplyChainRegression,
				"supply-chain-new-exemption:",
				"supply-chain",
				"Remove the inline exemption and remediate the supply-chain violation, or use a waiver approved in the base feedback ledger.",
				f,
			))
			continue
		}
		regressions = append(regressions, newPackFindingRegression(policy.RuleGateSupplyChainRegression, "supply-chain", f))
	}
	return regressions
}

// Count occurrences so adding another use of an already unpinned dependency still fails.
func supplyChainBaseline(rel string, base, mappedBase model.FilePosture, flagTests bool) map[supplyChainIdentity]int {
	type scanLocation struct {
		line    int
		rule    model.RuleID
		kind    model.FindingSubkind
		exempt  bool
		message string
	}
	available := make(map[supplyChainIdentity]int)
	original := make(map[scanLocation]int)
	if base.File != rel {
		for _, f := range base.Findings {
			if isSupplyChainViolation(f, flagTests) {
				original[scanLocation{f.Line, f.RuleID, f.Subkind, f.Exempted, f.Message}]++
			}
		}
	}
	for _, f := range mappedBase.Findings {
		if !isSupplyChainViolation(f, flagTests) {
			continue
		}
		// A rename can activate a new scanner. Only match observations that
		// already existed when the source file was scanned at its actual path.
		if base.File != rel {
			location := scanLocation{f.Line, f.RuleID, f.Subkind, f.Exempted, f.Message}
			if original[location] == 0 {
				continue
			}
			original[location]--
		}
		available[supplyChainIdentity{fingerprint: f.Fingerprint, exempted: f.Exempted}]++
	}
	return available
}

func isSupplyChainViolation(f model.Finding, flagTests bool) bool {
	return policy.IsSupplyChainRule(f.RuleID) && (!f.IsTest || flagTests) && f.Severity != model.SeverityNote
}

// A job-specific permissions block overrides the workflow grants. Compare
// effective permissions so replacing inheritance with the same grant passes.
func evaluateSupplyChainPermissionWidening(rel string, base, head map[string]model.TokenPermissions, ledger *policy.FeedbackLedger, now time.Time) []model.Finding {
	baseWorkflow, headWorkflow := base[""], head[""]
	regressions := supplyChainReadWidening(rel, "", baseWorkflow, headWorkflow)
	for _, job := range slices.Sorted(maps.Keys(head)) {
		baseJob, existing := base[job]
		headJob := head[job]
		if job == "" || (!existing && len(headJob.Writes) == 0) {
			continue
		}
		if !baseJob.Explicit {
			baseJob = baseWorkflow
		}
		// An unspecified repository default is unknown. An explicit scope
		// cannot be shown to widen it.
		if !baseJob.Explicit {
			continue
		}
		if !headJob.Explicit && !headWorkflow.Explicit {
			if !headJob.UnscopedAction && baseJob.Writes["*"] == 0 {
				regressions = append(regressions, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleGateSupplyChainRegression, rel, "missing-limit:"+job),
					RuleID:      policy.RuleGateSupplyChainRegression,
					File:        rel,
					Line:        headJob.JobLine,
					Message:     "CI job lost its explicit token restriction (" + string(policy.RuleSupplyChainExcessiveTokenScope) + ").",
					Remediation: "Restore a restricted workflow or job permission set.",
					Severity:    model.SeverityError,
					Posture:     model.PostureNonCompliant,
				})
			}
			continue
		}
		if headJob.Explicit {
			for _, permission := range slices.Sorted(maps.Keys(headJob.Writes)) {
				// Explicit write-all is already a scanner violation.
				if permission != "*" && !hasTokenPermission(baseJob.Writes, permission) {
					regressions = append(regressions, newSupplyChainPermissionRegression(rel, job+":"+permission, "write", headJob.Writes[permission]))
				}
			}
			if existing {
				regressions = append(regressions, supplyChainReadWidening(rel, job, baseJob, headJob)...)
			}
			continue
		}
		if base[job].Explicit {
			regressions = append(regressions, supplyChainInheritanceWidening(rel, job, baseJob, headJob.JobLine, baseWorkflow, headWorkflow)...)
		}
	}
	return slices.DeleteFunc(regressions, func(f model.Finding) bool {
		return isWaivedInLedger(ledger, f.Fingerprint, now)
	})
}

func supplyChainReadWidening(rel, job string, base, head model.TokenPermissions) []model.Finding {
	if !base.Explicit {
		return nil
	}
	var regressions []model.Finding
	for _, permission := range slices.Sorted(maps.Keys(head.Reads)) {
		if !canRead(base, permission) {
			regressions = append(regressions, newSupplyChainPermissionRegression(rel, job+":"+permission, "read", head.Reads[permission]))
		}
	}
	return regressions
}

// A removed override can expose workflow grants with no absolute violation.
// Report each new access level once per job and leave new workflow grants to
// the workflow-level checks.
func supplyChainInheritanceWidening(rel, job string, restricted model.TokenPermissions, line int, base, head model.TokenPermissions) []model.Finding {
	var regressions []model.Finding
	for permission := range head.Writes {
		if hasTokenPermission(base.Writes, permission) && !hasTokenPermission(restricted.Writes, permission) {
			regressions = append(regressions, newSupplyChainPermissionRegression(rel, job+":inherited", "write", line))
			break
		}
	}
	for permission := range head.Reads {
		if (!base.Explicit || canRead(base, permission)) && !canRead(restricted, permission) {
			regressions = append(regressions, newSupplyChainPermissionRegression(rel, job+":inherited", "read", line))
			break
		}
	}
	return regressions
}

func canRead(scope model.TokenPermissions, permission string) bool {
	return hasTokenPermission(scope.Reads, permission) || hasTokenPermission(scope.Writes, permission)
}

func hasTokenPermission(grants map[string]int, permission string) bool {
	return grants[permission] != 0 || grants["*"] != 0
}

func newSupplyChainPermissionRegression(rel, key, access string, line int) model.Finding {
	return model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleGateSupplyChainRegression, rel, "new-permission:"+access+":"+key),
		RuleID:      policy.RuleGateSupplyChainRegression,
		File:        rel,
		Line:        line,
		Message:     "CI token permissions widened to grant " + access + " access (" + string(policy.RuleSupplyChainExcessiveTokenScope) + ")",
		Remediation: "Remove the added " + access + " permission or commit a time-bounded waiver for this fingerprint in .latis/feedback.json on the base branch.",
		Severity:    model.SeverityError,
		Posture:     model.PostureNonCompliant,
	}
}
