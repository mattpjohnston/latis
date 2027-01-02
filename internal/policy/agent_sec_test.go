package policy_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestAgentSecPackSemilatticeAndParsing(t *testing.T) {
	t.Parallel()

	if !model.PackAgentSec.IsValid() {
		t.Fatal("PackAgentSec.IsValid() = false, want true")
	}

	includeCases := []struct {
		pack   model.PackID
		target model.PackID
		want   bool
	}{
		{"", model.PackPQC, true},
		{"", model.PackHardening, false},
		{"", model.PackAgentSec, false},
		{"", model.PackAll, false},
		{model.PackPQC, model.PackAgentSec, false},
		{model.PackHardening, model.PackAgentSec, false},
		{model.PackAgentSec, model.PackAgentSec, true},
		{model.PackAgentSec, model.PackPQC, false},
		{model.PackAgentSec, model.PackHardening, false},
		{model.PackAgentSec, model.PackAll, false},
		{model.PackAgentSec, "", false},
		{model.PackAgentSec, model.PackID("bogus"), false},
		{model.PackAll, model.PackPQC, true},
		{model.PackAll, model.PackHardening, true},
		{model.PackAll, model.PackAgentSec, true},
		{model.PackAll, model.PackAll, true},
	}
	for _, tc := range includeCases {
		if got := tc.pack.Includes(tc.target); got != tc.want {
			t.Errorf("PackID(%q).Includes(%q) = %v, want %v", tc.pack, tc.target, got, tc.want)
		}
	}

	for _, raw := range []string{"agent-sec", "AGENT-SEC", "  Agent-Sec  "} {
		got, err := policy.ParsePack(raw)
		if err != nil {
			t.Fatalf("ParsePack(%q) unexpected error: %v", raw, err)
		}
		if got != model.PackAgentSec {
			t.Fatalf("ParsePack(%q) = %q, want %q", raw, got, model.PackAgentSec)
		}
	}

	if _, err := policy.ParsePack("agentsec"); err == nil {
		t.Fatal("expected ParsePack(\"agentsec\") to fail")
	} else if !strings.Contains(err.Error(), "(valid: pqc, hardening, agent-sec, supply-chain, all)") {
		t.Fatalf("ParsePack error %q missing updated valid packs list", err.Error())
	}
}

func TestAgentSecAuditScopeKeyAndDiffSummaryOmitEmpty(t *testing.T) {
	t.Parallel()

	pol, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	if got := pol.AuditScopeKey(); got != "nsa-hybrid-2026+pqc-v2" {
		t.Fatalf("default PQC AuditScopeKey() = %q, want %q", got, "nsa-hybrid-2026+pqc-v2")
	}

	pol.Pack = model.PackAgentSec
	pol.HardeningSensitivePaths = []string{"/custom-vault"}
	if got := pol.EffectivePack(); got != model.PackAgentSec {
		t.Fatalf("EffectivePack() = %q, want %q", got, model.PackAgentSec)
	}
	if got := pol.AuditScopeKey(); got != "nsa-hybrid-2026+agent-sec-v2" {
		t.Fatalf("PackAgentSec AuditScopeKey() = %q, want %q", got, "nsa-hybrid-2026+agent-sec-v2")
	}

	pol.Profile = policy.ProfileCNSA20
	if got := pol.AuditScopeKey(); got != "cnsa-2.0+agent-sec-v2" {
		t.Fatalf("cnsa-2.0 PackAgentSec AuditScopeKey() = %q, want %q", got, "cnsa-2.0+agent-sec-v2")
	}

	allPol := pol
	allPol.Pack = model.PackAll
	allPol.HardeningSensitivePaths = nil
	if got := allPol.AuditScopeKey(); got != "cnsa-2.0+all-v5" {
		t.Fatalf("cnsa-2.0 PackAll AuditScopeKey() = %q, want %q", got, "cnsa-2.0+all-v5")
	}

	// IncludesPack and ExtraPacks normalize deterministically without changing nil-ExtraPacks digest.
	baseHard, err := policy.Default(string(policy.ProfileNSAHybrid2026))
	if err != nil {
		t.Fatalf("policy.Default: %v", err)
	}
	baseHard.Pack = model.PackHardening
	baseDigest := baseHard.CanonicalDigest()

	withRedundantExtra := baseHard
	withRedundantExtra.ExtraPacks = []model.PackID{model.PackHardening}
	if withRedundantExtra.CanonicalDigest() != baseDigest {
		t.Fatalf("redundant ExtraPacks altered CanonicalDigest: got %s, want %s", withRedundantExtra.CanonicalDigest(), baseDigest)
	}

	hardPlusPQC := baseHard
	hardPlusPQC.ExtraPacks = []model.PackID{model.PackPQC, model.PackPQC}
	if !hardPlusPQC.IncludesPack(model.PackHardening) || !hardPlusPQC.IncludesPack(model.PackPQC) || hardPlusPQC.IncludesPack(model.PackAgentSec) {
		t.Fatalf("unexpected IncludesPack for hardening+pqc: hard=%t pqc=%t agent=%t",
			hardPlusPQC.IncludesPack(model.PackHardening), hardPlusPQC.IncludesPack(model.PackPQC), hardPlusPQC.IncludesPack(model.PackAgentSec))
	}
	if got := hardPlusPQC.AuditScopeKey(); got != "nsa-hybrid-2026+hardening+pqc-v2" {
		t.Fatalf("hardening+pqc AuditScopeKey() = %q, want %q", got, "nsa-hybrid-2026+hardening+pqc-v2")
	}
	if hardPlusPQC.CanonicalDigest() == baseDigest {
		t.Fatal("adding ExtraPacks=[pqc] must change CanonicalDigest")
	}

	// Nil AgentPolicyDiff must be omitted completely from serialized DiffResult JSON.
	pqcDiff := model.DiffResult{
		Repo:       "acme/repo",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Range:      "main..HEAD",
		GateStatus: model.GatePass,
	}
	rawPQC, err := json.Marshal(pqcDiff)
	if err != nil {
		t.Fatalf("json.Marshal(pqcDiff): %v", err)
	}
	if strings.Contains(string(rawPQC), "agent_policy_diff") {
		t.Fatalf("nil AgentPolicyDiff leaked into JSON: %s", string(rawPQC))
	}

	agentDiff := model.DiffResult{
		Repo:       "acme/repo",
		Policy:     string(policy.ProfileNSAHybrid2026),
		Pack:       model.PackAgentSec,
		Range:      "main..HEAD",
		GateStatus: model.GateFail,
		Regressions: []model.Finding{
			{
				Fingerprint: "latis-1234567890abcdef",
				RuleID:      policy.RuleGateAgentSecRegression,
				File:        ".latis/agent-policy.json",
				Line:        1,
				Message:     "Agent policy expanded write_globs",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			},
		},
		AgentPolicyDiff: &model.AgentPolicyDiffSummary{
			Outcome:    model.OutcomeDisproven,
			ReasonCode: model.ReasonCounterexampleFound,
			Summary:    "write_globs expanded to include cmd/main.go",
			BaseDigest: "sha256:1111",
			HeadDigest: "sha256:2222",
			Counterexample: &model.Counterexample{
				ObligationID:            "agent.policy.non_expansion",
				Summary:                 "edit_file on cmd/main.go allowed in head, denied in base",
				Input:                   map[string]any{"tool": "edit_file", "path": "cmd/main.go"},
				BaseResult:              "deny",
				HeadResult:              "allow",
				ReproducibleInEvaluator: true,
			},
		},
	}
	if invErr := agentDiff.ValidateInvariants(); invErr != nil {
		t.Fatalf("agentDiff.ValidateInvariants(): %v", invErr)
	}
	rawAgent, err := json.Marshal(agentDiff)
	if err != nil {
		t.Fatalf("json.Marshal(agentDiff): %v", err)
	}
	if !strings.Contains(string(rawAgent), `"agent_policy_diff"`) || !strings.Contains(string(rawAgent), `"disproven"`) {
		t.Fatalf("expected agent_policy_diff in serialized JSON: %s", string(rawAgent))
	}
}

func TestAgentSecRulesInCatalog(t *testing.T) {
	t.Parallel()

	wantRules := []model.RuleID{
		policy.RuleAgentSecRemoteTransport,
		policy.RuleAgentSecSecretInConfig,
		policy.RuleAgentSecUnsafeSandbox,
		policy.RuleAgentSecPathScope,
		policy.RuleAgentSecCITrigger,
		policy.RuleAgentSecPolicyInvalid,
		policy.RuleAgentSecToolCommandTaint,
		policy.RuleAgentSecToolSSRF,
		policy.RuleAgentSecToolPathTraversal,
		policy.RuleAgentSecCredentialLeak,
		policy.RuleGateAgentSecRegression,
	}

	agentRules := map[model.RuleID]model.RuleMeta{}
	for _, r := range policy.Rules() {
		wantIsAgentSec := r.Pack == model.PackAgentSec
		if got := policy.IsAgentSecRule(r.ID); got != wantIsAgentSec {
			t.Errorf("IsAgentSecRule(%s) = %t, want %t (pack=%s)", r.ID, got, wantIsAgentSec, r.Pack)
		}
		if wantIsAgentSec {
			agentRules[r.ID] = r
		}
	}
	if policy.IsAgentSecRule(model.RuleID("LATIS-UNKNOWN-999")) {
		t.Error("IsAgentSecRule returned true for unknown rule ID")
	}

	if len(agentRules) != len(wantRules) {
		t.Fatalf("expected %d PackAgentSec rules in catalog, got %d (%v)", len(wantRules), len(agentRules), agentRules)
	}
	for _, id := range wantRules {
		meta, ok := agentRules[id]
		if !ok {
			t.Errorf("missing agent-sec rule %s from policy.Rules()", id)
			continue
		}
		if meta.DefaultSeverity != model.SeverityError {
			t.Errorf("rule %s DefaultSeverity = %q, want %q", id, meta.DefaultSeverity, model.SeverityError)
		}
		if strings.TrimSpace(meta.Name) == "" || strings.TrimSpace(meta.ShortDescription) == "" || strings.TrimSpace(meta.FullDescription) == "" {
			t.Errorf("rule %s has incomplete metadata: %+v", id, meta)
		}
	}
}
