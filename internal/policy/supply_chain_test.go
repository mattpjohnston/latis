package policy_test

import (
	"slices"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestSupplyChainPackIsolation(t *testing.T) {
	t.Parallel()

	packs := []model.PackID{model.PackPQC, model.PackHardening, model.PackAgentSec, "supply-chain", model.PackAll}
	tests := []struct {
		pack model.PackID
		want []model.PackID
	}{
		{"", []model.PackID{model.PackPQC}},
		{model.PackPQC, []model.PackID{model.PackPQC}},
		{model.PackHardening, []model.PackID{model.PackHardening}},
		{model.PackAgentSec, []model.PackID{model.PackAgentSec}},
		{"supply-chain", []model.PackID{"supply-chain"}},
		{model.PackAll, packs},
		{"unknown", nil},
	}
	for _, tt := range tests {
		for _, target := range append(packs, "", "unknown") {
			if got, want := tt.pack.Includes(target), slices.Contains(tt.want, target); got != want {
				t.Errorf("%q.Includes(%q) = %t, want %t", tt.pack, target, got, want)
			}
		}
	}
}

func TestSupplyChainPolicyScope(t *testing.T) {
	t.Parallel()

	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"supply-chain", " SUPPLY-CHAIN ", "Supply-Chain"} {
		pack, err := policy.ParsePack(raw)
		if err != nil || pack != model.PackID("supply-chain") {
			t.Fatalf("ParsePack(%q) = %q, %v", raw, pack, err)
		}
		pol.Pack = pack
		if !pol.IncludesPack(pack) || pol.IncludesPack(model.PackPQC) {
			t.Fatalf("policy selected incorrect packs for %q", raw)
		}
		if got := pol.AuditScopeKey(); got != "nsa-hybrid-2026+supply-chain-v2" {
			t.Errorf("supply-chain scope = %q", got)
		}
	}
	pol.Pack = model.PackAgentSec
	pol.ExtraPacks = []model.PackID{"supply-chain"}
	if got := pol.AuditScopeKey(); got != "nsa-hybrid-2026+agent-sec-v2+supply-chain-v2" {
		t.Errorf("combined scope = %q", got)
	}
	pol.Pack = model.PackAll
	if got := pol.AuditScopeKey(); got != "nsa-hybrid-2026+all-v5" {
		t.Errorf("all scope = %q", got)
	}
}

func TestSupplyChainRuleCatalog(t *testing.T) {
	t.Parallel()

	want := map[model.RuleID]struct {
		id  model.RuleID
		sev model.Severity
	}{
		"LATIS-SC-001":   {policy.RuleSupplyChainUnpinnedAction, model.SeverityError},
		"LATIS-SC-002":   {policy.RuleSupplyChainUnpinnedImage, model.SeverityError},
		"LATIS-SC-003":   {policy.RuleSupplyChainExcessiveTokenScope, model.SeverityError},
		"LATIS-SC-004":   {policy.RuleSupplyChainUnsafeRemoteExec, model.SeverityError},
		"LATIS-SC-005":   {policy.RuleSupplyChainTokenExposure, model.SeverityError},
		"LATIS-SC-006":   {policy.RuleSupplyChainTemplateInjection, model.SeverityError},
		"LATIS-SC-007":   {policy.RuleSupplyChainPersistedCredentials, model.SeverityWarning},
		"LATIS-GATE-006": {policy.RuleGateSupplyChainRegression, model.SeverityError},
	}
	for _, rule := range policy.Rules() {
		spec, isSupplyChain := want[rule.ID]
		if policy.IsSupplyChainRule(rule.ID) != isSupplyChain || (rule.Pack == model.PackSupplyChain) != isSupplyChain {
			t.Errorf("incorrect supply-chain membership for %s (pack %q)", rule.ID, rule.Pack)
		}
		if isSupplyChain {
			if rule.ID != spec.id || rule.DefaultSeverity != spec.sev {
				t.Errorf("incorrect metadata for %s: %+v", spec.id, rule)
			}
			delete(want, spec.id)
		}
	}
	if len(want) > 0 {
		t.Errorf("rules missing from catalog: %v", want)
	}
	if policy.IsSupplyChainRule("LATIS-SC-999") {
		t.Error("unknown rule classified as supply-chain")
	}
}
