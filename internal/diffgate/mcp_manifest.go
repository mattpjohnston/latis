package diffgate

import (
	"errors"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func evaluateMCPManifest(base, head *gitutil.SSHTree, baseTarget, headTarget string) (*model.MCPManifestDiff, []model.Finding) {
	const rel = agentpolicy.MCPManifestPath
	read := func(tree *gitutil.SSHTree) []byte {
		raw, link, _, err := tree.ReadEntryBounded(rel, agentpolicy.MaxMCPManifestBytes)
		if errors.Is(err, gitutil.ErrNotFound) {
			return nil
		}
		if err != nil || link {
			return []byte{} // Invalid inputs must never be treated as absent.
		}
		return raw
	}
	b, h := read(base), read(head)
	if b == nil && h == nil {
		return nil, nil
	}
	summary, findings := agentpolicy.CompareMCPManifests(b, h)
	for i := range findings {
		f := &findings[i]
		f.Verify += " --range " + baseTarget + ".." + headTarget
		f.RuleID = policy.RuleGateAgentSecRegression
		f.File, f.Line = rel, 1
		f.Fingerprint = policy.Fingerprint(f.RuleID, rel, f.Message)
		f.Remediation = f.Fix
		f.Severity, f.Posture = model.SeverityError, model.PostureNonCompliant
		f.AuditStatus, f.EvidenceSource = model.AuditNeedsValidation, model.EvidenceStatic
	}
	return summary, findings
}
