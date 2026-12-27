package plan_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestBuildOrdersWavesAndStacksBranches(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "acme-edge",
		Policy: string(policy.ProfileNSAHybrid2026),
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleAsymWeak, File: "python/auth.py", Line: 12, Severity: model.SeverityError, Message: "ES256 JWT"},
			{RuleID: policy.RuleTLSVersion, File: "go/server.go", Line: 11, Severity: model.SeverityError, Message: "VersionTLS12"},
			{RuleID: policy.RuleTLSKEX, File: "nginx/nginx.conf", Line: 10, Severity: model.SeverityError, Message: "prime256v1"},
			{RuleID: policy.RuleSSHKEX, File: "ssh/sshd_config", Line: 5, Severity: model.SeverityError, Message: "curve25519"},
			{RuleID: policy.RuleSSHAuth, File: "ssh/sshd_config", Line: 6, Severity: model.SeverityWarning, Message: "rsa-sha2-256"},
			{RuleID: policy.RuleSSHAuth, File: "ssh/sshd_config", Line: 1, Severity: model.SeverityNote, Message: "pubkey omitted"},
			{RuleID: policy.RuleIaCWeak, File: "infra/alb.tf", Line: 8, Severity: model.SeverityError, Message: "default ssl_policy"},
			{RuleID: policy.RuleCertWeak, File: "certs/edge.pem", Line: 1, Severity: model.SeverityError, Message: "RSA-2048"},
			{RuleID: policy.RuleDepFloor, File: "go/go.mod", Line: 3, Severity: model.SeverityWarning, Message: "go 1.22"},
			{RuleID: policy.RuleDepFloor, File: "deploy/Dockerfile", Line: 2, Severity: model.SeverityWarning, Message: "openssl 3.0"},
			{RuleID: policy.RuleCompatMismatch, File: "go/server_pqc.go", Line: 1, Severity: model.SeverityError, Message: "Go 1.22 builder mismatch"},
		},
	}

	p := plan.Build(scan, "main")
	if p.TotalFindings != 10 {
		t.Fatalf("expected 10 actionable findings (excluding 1 note), got %d", p.TotalFindings)
	}
	if p.TotalSteps != 8 {
		t.Fatalf("expected 8 remediation steps, got %d", p.TotalSteps)
	}

	byID := map[string]plan.Step{}
	prevWave := 0
	for _, s := range p.Steps {
		if s.Wave < prevWave {
			t.Fatalf("steps out of wave order: %d after %d", s.Wave, prevWave)
		}
		prevWave = s.Wave
		byID[s.ID] = s
	}

	w1 := byID["w1-runtime-floors"]
	if w1.Wave != 1 || w1.BaseBranch != "main" || w1.Branch != "pqc/w1-runtime-floors" || len(w1.DependsOn) != 0 {
		t.Fatalf("unexpected Wave 1 step: %+v", w1)
	}

	goStep := byID["w2-tls-go"]
	if goStep.Wave != 2 || goStep.BaseBranch != "pqc/w1-runtime-floors" || len(goStep.DependsOn) != 1 || goStep.DependsOn[0] != "w1-runtime-floors" {
		t.Fatalf("expected w2-tls-go to stack on w1-runtime-floors, got %+v", goStep)
	}

	iacStep := byID["w2-cloud-iac"]
	if iacStep.Scope != plan.ScopeCloudIaC || iacStep.BaseBranch != "main" || len(iacStep.DependsOn) != 0 {
		t.Fatalf("expected cloud IaC step to be independent on main, got %+v", iacStep)
	}

	sshAuth := byID["w3-ssh-auth"]
	if sshAuth.BaseBranch != "pqc/w2-ssh-kex" || len(sshAuth.DependsOn) != 1 || sshAuth.DependsOn[0] != "w2-ssh-kex" {
		t.Fatalf("expected w3-ssh-auth to stack on w2-ssh-kex, got %+v", sshAuth)
	}

	md := plan.RenderMarkdown(p)
	for _, want := range []string{"# Latis PQC Remediation Plan", "w1-runtime-floors", "pqc/w2-tls-go", "latis diff . --range pqc/w1-runtime-floors..HEAD --fail-on-compat"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}

func TestBuildLiveInfraSteps(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "prod-live",
		Policy: string(policy.ProfileNSAHybrid2026),
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleTLSKEX, File: "tls://api.example.com:443", Severity: model.SeverityError, Message: "classical X25519"},
			{RuleID: policy.RuleCertWeak, File: "tls://api.example.com:443", Severity: model.SeverityError, Message: "ECDSA P-256"},
			{RuleID: policy.RuleSSHKEX, File: "ssh://bastion.example.com:22", Severity: model.SeverityError, Message: "classical KEX"},
			{RuleID: policy.RuleSSHAuth, File: "ssh://bastion.example.com:22", Severity: model.SeverityWarning, Message: "classical host keys"},
		},
	}

	p := plan.Build(scan, "main")
	if p.TotalSteps != 4 {
		t.Fatalf("expected 4 live-infra steps, got %d", p.TotalSteps)
	}
	for _, s := range p.Steps {
		if s.Scope != plan.ScopeLiveInfra {
			t.Fatalf("expected live-infra scope, got %s", s.Scope)
		}
		if s.Branch != "" || s.BaseBranch != "" {
			t.Fatalf("live-infra step should not emit git branches: %+v", s)
		}
		if len(s.VerifyCmds) == 0 || !strings.HasPrefix(s.VerifyCmds[0], "latis probe ") {
			t.Fatalf("expected latis probe verify cmd for live step, got %v", s.VerifyCmds)
		}
	}
}

func TestBuildCleanRepoEmptyPlan(t *testing.T) {
	p := plan.Build(&model.ScanResult{Repo: "clean", Policy: "nsa-hybrid-2026"}, "main")
	if p.TotalSteps != 0 || p.TotalFindings != 0 {
		t.Fatalf("expected empty plan, got %+v", p)
	}
	md := plan.RenderMarkdown(p)
	if !strings.Contains(md, "No actionable remediation steps required.") {
		t.Fatalf("unexpected clean markdown:\n%s", md)
	}
}

func TestBuildLiveJWKSPlanBucket(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "live-jwks",
		Policy: "quantum-leap-2027",
		ActiveFindings: []model.Finding{
			{
				RuleID:   policy.RuleAsymWeak,
				File:     "jwks://auth.acme.example:443/.well-known/jwks.json?a=1&b=2",
				Line:     1,
				Severity: model.SeverityError,
				Message:  "Live JWKS endpoint publishes RSA-2048 key",
			},
			{
				RuleID:   policy.RuleAsymWeak,
				File:     "oidc://auth.acme.example:443/.well-known/openid-configuration",
				Line:     1,
				Severity: model.SeverityError,
				Message:  "Live OIDC endpoint advertises RS256",
			},
		},
	}
	p := plan.Build(scan, "main")
	if p.TotalSteps != 1 {
		t.Fatalf("expected 1 live JWKS step, got %+v", p)
	}
	step := p.Steps[0]
	if step.ID != "w3-live-jwks" || step.Scope != plan.ScopeLiveInfra || step.Branch != "" {
		t.Fatalf("unexpected live JWKS step: %+v", step)
	}
	if len(step.VerifyCmds) == 0 || !strings.Contains(step.VerifyCmds[0], "'jwks://auth.acme.example:443/.well-known/jwks.json?a=1&b=2'") {
		t.Fatalf("expected shell-quoted JWKS URL in verify cmd, got %v", step.VerifyCmds)
	}
}

func TestBuildHardeningAllFourBucketsAndStacking(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "acme-hardened",
		Policy: string(policy.ProfileNSAHybrid2026),
		Pack:   model.PackHardening,
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleHardeningAPISchema, File: "api/openapi.yaml", Line: 20, Severity: model.SeverityError, Message: "missing additionalProperties: false"},
			{RuleID: policy.RuleHardeningWAF, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "missing limit_req"},
			{RuleID: policy.RuleHardeningAccess, File: "nginx/site.conf", Line: 9, Severity: model.SeverityError, Message: "unauthenticated /admin location"},
			{RuleID: policy.RuleHardeningAccess, File: "infra/sg.tf", Line: 12, Severity: model.SeverityError, Message: "0.0.0.0/0 port 22"},
			{RuleID: policy.RuleHardeningExposureDrift, File: "infra/alb.tf", Line: 1, Severity: model.SeverityError, Message: "internal ALB reachable publicly"},
		},
	}

	p := plan.Build(scan, "main")
	if p.Pack != model.PackHardening {
		t.Fatalf("expected Plan.Pack=%q, got %q", model.PackHardening, p.Pack)
	}
	if p.TotalFindings != 5 || p.TotalSteps != 4 {
		t.Fatalf("expected 4 steps and 5 findings, got steps=%d findings=%d", p.TotalSteps, p.TotalFindings)
	}

	wantOrder := []string{"w1-harden-access", "w2-harden-edge", "w2-harden-api-schema", "w3-live-exposure-drift"}
	gotOrder := make([]string, 0, len(p.Steps))
	byID := map[string]plan.Step{}
	prevWave := 0
	for _, s := range p.Steps {
		if s.Wave < prevWave {
			t.Fatalf("steps out of wave order: %d after %d", s.Wave, prevWave)
		}
		prevWave = s.Wave
		gotOrder = append(gotOrder, s.ID)
		byID[s.ID] = s
	}
	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("unexpected step order: got %v, want %v", gotOrder, wantOrder)
	}

	w1 := byID["w1-harden-access"]
	if w1.Wave != 1 || w1.Scope != plan.ScopeRepoHardening || w1.Branch != "harden/w1-access-controls" || w1.BaseBranch != "main" || len(w1.DependsOn) != 0 {
		t.Fatalf("unexpected w1-harden-access step: %+v", w1)
	}
	wantW1Verify := []string{
		"latis diff . --range main..HEAD --pack hardening",
		"latis verify-step . --step w1-harden-access --base main --head HEAD --pack hardening",
	}
	if !slices.Equal(w1.VerifyCmds, wantW1Verify) {
		t.Fatalf("unexpected w1 verify cmds: got %v, want %v", w1.VerifyCmds, wantW1Verify)
	}

	w2Edge := byID["w2-harden-edge"]
	if w2Edge.Wave != 2 || w2Edge.Scope != plan.ScopeRepoHardening || w2Edge.Branch != "harden/w2-edge-waf-ratelimit" ||
		w2Edge.BaseBranch != "harden/w1-access-controls" || !slices.Equal(w2Edge.DependsOn, []string{"w1-harden-access"}) {
		t.Fatalf("expected w2-harden-edge stacked on w1-harden-access, got %+v", w2Edge)
	}
	wantW2EdgeVerify := []string{
		"latis diff . --range harden/w1-access-controls..HEAD --pack hardening",
		"latis verify-step . --step w2-harden-edge --base harden/w1-access-controls --head HEAD --pack hardening",
	}
	if !slices.Equal(w2Edge.VerifyCmds, wantW2EdgeVerify) {
		t.Fatalf("unexpected w2-harden-edge verify cmds: got %v, want %v", w2Edge.VerifyCmds, wantW2EdgeVerify)
	}

	w2API := byID["w2-harden-api-schema"]
	if w2API.Wave != 2 || w2API.Scope != plan.ScopeRepoHardening || w2API.Branch != "harden/w2-api-schema" ||
		w2API.BaseBranch != "harden/w1-access-controls" || !slices.Equal(w2API.DependsOn, []string{"w1-harden-access"}) {
		t.Fatalf("expected w2-harden-api-schema stacked on w1-harden-access, got %+v", w2API)
	}
	wantW2APIVerify := []string{
		"latis diff . --range harden/w1-access-controls..HEAD --pack hardening",
		"latis verify-step . --step w2-harden-api-schema --base harden/w1-access-controls --head HEAD --pack hardening",
	}
	if !slices.Equal(w2API.VerifyCmds, wantW2APIVerify) {
		t.Fatalf("unexpected w2-harden-api-schema verify cmds: got %v, want %v", w2API.VerifyCmds, wantW2APIVerify)
	}

	w3Drift := byID["w3-live-exposure-drift"]
	if w3Drift.Wave != 3 || w3Drift.Scope != plan.ScopeLiveInfra || w3Drift.Branch != "" || w3Drift.BaseBranch != "" || len(w3Drift.DependsOn) != 0 {
		t.Fatalf("unexpected w3-live-exposure-drift step: %+v", w3Drift)
	}
	wantDriftDiscover := []string{"latis probe --discover . --pack hardening --fail-on-error"}
	if !slices.Equal(w3Drift.VerifyCmds, wantDriftDiscover) {
		t.Fatalf("expected --discover verify cmd for source-file exposure drift, got %v", w3Drift.VerifyCmds)
	}

	md := plan.RenderMarkdown(p)
	wantHeader := "- Policy: `nsa-hybrid-2026`\n- Pack: `hardening`\n- Base branch: `main`"
	if !strings.Contains(md, wantHeader) {
		t.Fatalf("markdown missing Pack header right after Policy:\n%s", md)
	}
}

func TestBuildHardeningWave2WithoutWave1AndLiveDriftURIs(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "edge-live-drift",
		Policy: string(policy.ProfileNSAHybrid2026),
		Pack:   model.PackHardening,
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleHardeningWAF, File: "nginx/site.conf", Line: 3, Severity: model.SeverityError, Message: "missing limit_req"},
			{RuleID: policy.RuleHardeningExposureDrift, File: "tls://internal-db.example.com:443", Line: 1, Severity: model.SeverityError, Message: "declared private endpoint reachable"},
			{RuleID: policy.RuleHardeningExposureDrift, File: "ssh://bastion.example.com:22?env=prod&role=ops", Line: 1, Severity: model.SeverityError, Message: "declared private SSH reachable"},
		},
	}

	p := plan.Build(scan, "develop")
	if p.TotalSteps != 2 {
		t.Fatalf("expected 2 steps, got %+v", p)
	}

	w2Edge := p.Steps[0]
	if w2Edge.ID != "w2-harden-edge" || w2Edge.BaseBranch != "develop" || len(w2Edge.DependsOn) != 0 {
		t.Fatalf("expected w2-harden-edge directly on develop when w1-harden-access absent, got %+v", w2Edge)
	}
	wantEdgeVerify := []string{
		"latis diff . --range develop..HEAD --pack hardening",
		"latis scan . --pack hardening --fail-on-error",
	}
	if !slices.Equal(w2Edge.VerifyCmds, wantEdgeVerify) {
		t.Fatalf("unexpected verify cmds: got %v, want %v", w2Edge.VerifyCmds, wantEdgeVerify)
	}

	w3Drift := p.Steps[1]
	if w3Drift.ID != "w3-live-exposure-drift" || w3Drift.Scope != plan.ScopeLiveInfra {
		t.Fatalf("unexpected drift step: %+v", w3Drift)
	}
	wantLiveVerify := []string{
		"latis probe 'ssh://bastion.example.com:22?env=prod&role=ops' tls://internal-db.example.com:443 --pack hardening --fail-on-error",
	}
	if !slices.Equal(w3Drift.VerifyCmds, wantLiveVerify) {
		t.Fatalf("expected direct probe verify cmd for URI exposure drift, got %v, want %v", w3Drift.VerifyCmds, wantLiveVerify)
	}

	// Mixed live URI + source IaC file must fall back to --discover.
	mixedScan := &model.ScanResult{
		Repo:   "mixed-drift",
		Policy: string(policy.ProfileNSAHybrid2026),
		Pack:   model.PackHardening,
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleHardeningExposureDrift, File: "tls://internal.example.com:443", Line: 1, Severity: model.SeverityError, Message: "reachable"},
			{RuleID: policy.RuleHardeningExposureDrift, File: "infra/alb.tf", Line: 10, Severity: model.SeverityError, Message: "declared internal"},
		},
	}
	pMixed := plan.Build(mixedScan, "main")
	if len(pMixed.Steps) != 1 || !slices.Equal(pMixed.Steps[0].VerifyCmds, []string{"latis probe --discover . --pack hardening --fail-on-error"}) {
		t.Fatalf("expected --discover fallback for mixed drift targets, got %+v", pMixed.Steps)
	}
}

func TestBuildPackAllCombinedPQCAndHardening(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "acme-combined",
		Policy: string(policy.ProfileNSAHybrid2026),
		Pack:   model.PackAll,
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleDepFloor, File: "go.mod", Line: 3, Severity: model.SeverityWarning, Message: "go 1.22"},
			{RuleID: policy.RuleTLSVersion, File: "cmd/server.go", Line: 15, Severity: model.SeverityError, Message: "TLS 1.2"},
			{RuleID: policy.RuleAsymWeak, File: "pkg/auth.go", Line: 22, Severity: model.SeverityError, Message: "RS256"},
			{RuleID: policy.RuleHardeningAccess, File: "mesh/peer-auth.yaml", Line: 6, Severity: model.SeverityError, Message: "PERMISSIVE mTLS"},
			{RuleID: policy.RuleHardeningWAF, File: "nginx/site.conf", Line: 5, Severity: model.SeverityError, Message: "missing limit_req"},
			{RuleID: policy.RuleHardeningAPISchema, File: "api/openapi.yaml", Line: 18, Severity: model.SeverityError, Message: "missing security"},
			{RuleID: policy.RuleHardeningExposureDrift, File: "infra/alb.tf", Line: 3, Severity: model.SeverityError, Message: "exposure drift"},
		},
	}

	p := plan.Build(scan, "main")
	if p.Pack != model.PackAll || p.TotalSteps != 7 || p.TotalFindings != 7 {
		t.Fatalf("unexpected combined plan summary: pack=%q steps=%d findings=%d", p.Pack, p.TotalSteps, p.TotalFindings)
	}

	prevWave := 0
	byID := map[string]plan.Step{}
	for _, s := range p.Steps {
		if s.Wave < prevWave {
			t.Fatalf("combined PackAll plan out of wave order: %s (wave %d) after wave %d", s.ID, s.Wave, prevWave)
		}
		prevWave = s.Wave
		byID[s.ID] = s
	}

	// Hardening repo steps under PackAll must pass --pack all --fail-on-compat and step-scoped verify-step.
	wantW1Harden := []string{
		"latis diff . --range main..HEAD --pack all --fail-on-compat",
		"latis verify-step . --step w1-harden-access --base main --head HEAD --pack all",
	}
	if !slices.Equal(byID["w1-harden-access"].VerifyCmds, wantW1Harden) {
		t.Fatalf("unexpected w1-harden-access verify cmds under PackAll: %v", byID["w1-harden-access"].VerifyCmds)
	}
	wantW2EdgeHarden := []string{
		"latis diff . --range harden/w1-access-controls..HEAD --pack all --fail-on-compat",
		"latis verify-step . --step w2-harden-edge --base harden/w1-access-controls --head HEAD --pack all",
	}
	if !slices.Equal(byID["w2-harden-edge"].VerifyCmds, wantW2EdgeHarden) {
		t.Fatalf("unexpected w2-harden-edge verify cmds under PackAll: %v", byID["w2-harden-edge"].VerifyCmds)
	}
	wantW2APIHarden := []string{
		"latis diff . --range harden/w1-access-controls..HEAD --pack all --fail-on-compat",
		"latis verify-step . --step w2-harden-api-schema --base harden/w1-access-controls --head HEAD --pack all",
	}
	if !slices.Equal(byID["w2-harden-api-schema"].VerifyCmds, wantW2APIHarden) {
		t.Fatalf("unexpected w2-harden-api-schema verify cmds under PackAll: %v", byID["w2-harden-api-schema"].VerifyCmds)
	}

	// PQC stacking stays independent on w1-runtime-floors.
	if byID["w2-tls-go"].BaseBranch != "pqc/w1-runtime-floors" || !slices.Equal(byID["w2-tls-go"].DependsOn, []string{"w1-runtime-floors"}) {
		t.Fatalf("unexpected PQC stacking under PackAll: %+v", byID["w2-tls-go"])
	}

	md := plan.RenderMarkdown(p)
	if !strings.Contains(md, "- Policy: `nsa-hybrid-2026`\n- Pack: `all`\n- Base branch: `main`") {
		t.Fatalf("PackAll markdown missing Pack line:\n%s", md)
	}
}

func TestBuildPQCBackwardCompatibilityMarkdownAndJSON(t *testing.T) {
	for _, pack := range []model.PackID{"", model.PackPQC} {
		scan := &model.ScanResult{
			Repo:   "acme-pqc",
			Policy: string(policy.ProfileNSAHybrid2026),
			Pack:   pack,
			ActiveFindings: []model.Finding{
				{RuleID: policy.RuleTLSKEX, File: "nginx/site.conf", Line: 4, Severity: model.SeverityError, Message: "prime256v1"},
			},
		}
		p := plan.Build(scan, "main")
		md := plan.RenderMarkdown(p)
		if strings.Contains(md, "- Pack:") {
			t.Fatalf("pack=%q: PQC markdown must omit '- Pack:' line for golden compatibility:\n%s", pack, md)
		}
		if len(p.Steps) != 1 || !slices.Equal(p.Steps[0].VerifyCmds, []string{
			"latis diff . --range main..HEAD --fail-on-compat",
			"latis scan . --fail-on-error",
		}) {
			t.Fatalf("pack=%q: unexpected PQC verify cmds: %+v", pack, p.Steps)
		}

		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if pack == "" && strings.Contains(string(raw), `"pack"`) {
			t.Fatalf("empty pack should omit JSON pack field, got %s", string(raw))
		}
		if pack == model.PackPQC && !strings.Contains(string(raw), `"pack":"pqc"`) {
			t.Fatalf("explicit PackPQC should serialize pack field, got %s", string(raw))
		}
	}
}

func TestBuildAgentSecWave1ClassificationAndMarkdown(t *testing.T) {
	scan := &model.ScanResult{
		Repo:   "acme-agent",
		Policy: string(policy.ProfileNSAHybrid2026),
		Pack:   model.PackAgentSec,
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleAgentSecRemoteTransport, File: ".mcp.json", Line: 4, Severity: model.SeverityError, Message: "http:// remote MCP transport"},
			{RuleID: policy.RuleAgentSecSecretInConfig, File: ".mcp.json", Line: 8, Severity: model.SeverityError, Message: "inline bearer token"},
			{RuleID: policy.RuleAgentSecUnsafeSandbox, File: ".claude/settings.json", Line: 3, Severity: model.SeverityError, Message: "sandbox disabled"},
			{RuleID: policy.RuleAgentSecPathScope, File: ".mcp.json", Line: 12, Severity: model.SeverityError, Message: "root path / granted"},
			{RuleID: policy.RuleAgentSecCITrigger, File: ".github/workflows/agent.yml", Line: 6, Severity: model.SeverityError, Message: "pull_request_target checkout"},
			{RuleID: policy.RuleAgentSecPolicyInvalid, File: ".latis/agent-policy.json", Line: 1, Severity: model.SeverityError, Message: "invalid write_globs"},
			{RuleID: policy.RuleGateAgentSecRegression, File: ".latis/agent-policy.json", Line: 2, Severity: model.SeverityError, Message: "policy authority expanded"},
		},
	}

	p := plan.Build(scan, "main")
	if p.Pack != model.PackAgentSec || p.TotalSteps != 1 || p.TotalFindings != 7 {
		t.Fatalf("unexpected agent-sec plan summary: pack=%q steps=%d findings=%d", p.Pack, p.TotalSteps, p.TotalFindings)
	}

	step := p.Steps[0]
	if step.ID != "w1-agent-sec" || step.Wave != 1 || step.Scope != plan.ScopeRepoAgentSec {
		t.Fatalf("unexpected agent-sec step metadata: %+v", step)
	}
	if step.Branch != "agent-sec/w1-agent-boundaries" || step.BaseBranch != "main" || len(step.DependsOn) != 0 {
		t.Fatalf("unexpected agent-sec branch/deps: %+v", step)
	}
	wantVerify := []string{
		"latis diff . --range main..HEAD --pack agent-sec",
		"latis scan . --pack agent-sec --fail-on-error",
	}
	if !slices.Equal(step.VerifyCmds, wantVerify) {
		t.Fatalf("unexpected agent-sec verify cmds: got %v, want %v", step.VerifyCmds, wantVerify)
	}

	md := plan.RenderMarkdown(p)
	for _, want := range []string{
		"# Latis Agent Security Remediation Plan",
		"- Policy: `nsa-hybrid-2026`\n- Pack: `agent-sec`\n- Base branch: `main`",
		"## Wave 1: Harden coding-agent, MCP, and CI workflow security boundaries (`w1-agent-sec`)",
		"- Scope: `repo-agent-sec`",
		"- Branch: `agent-sec/w1-agent-boundaries` (base: `main`)",
		"`latis diff . --range main..HEAD --pack agent-sec`",
		"`latis scan . --pack agent-sec --fail-on-error`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("agent-sec markdown missing %q:\n%s", want, md)
		}
	}

	// Under PackAll, w1-agent-sec verifies with --pack all --fail-on-compat and preserves PackAll title.
	allScan := &model.ScanResult{
		Repo:   "acme-all",
		Policy: string(policy.ProfileNSAHybrid2026),
		Pack:   model.PackAll,
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleAgentSecRemoteTransport, File: ".mcp.json", Line: 4, Severity: model.SeverityError, Message: "http:// remote MCP"},
			{RuleID: policy.RuleTLSKEX, File: "nginx/site.conf", Line: 5, Severity: model.SeverityError, Message: "prime256v1"},
		},
	}
	allPlan := plan.Build(allScan, "main")
	if allPlan.TotalSteps != 2 || allPlan.Steps[0].ID != "w1-agent-sec" {
		t.Fatalf("expected w1-agent-sec in Wave 1 under PackAll, got %+v", allPlan.Steps)
	}
	wantAllVerify := []string{
		"latis diff . --range main..HEAD --pack all --fail-on-compat",
		"latis verify-step . --step w1-agent-sec --base main --head HEAD --pack all",
	}
	if !slices.Equal(allPlan.Steps[0].VerifyCmds, wantAllVerify) {
		t.Fatalf("unexpected w1-agent-sec verify cmds under PackAll: %v", allPlan.Steps[0].VerifyCmds)
	}
	allMD := plan.RenderMarkdown(allPlan)
	if !strings.Contains(allMD, "# Latis PQC & Hardening Remediation Plan") {
		t.Fatalf("expected existing PackAll title preserved:\n%s", allMD)
	}
}

func TestBuildPreservesNonDefaultPolicyAndDisclosesSkippedFiles(t *testing.T) {
	t.Parallel()

	// 2-step linear hardening chain under cnsa-2.0: Wave 1 uses step-scoped verify-step with --policy,
	// while terminal Wave 2 step (covering all repo findings) uses latis scan with --policy.
	scan := &model.ScanResult{
		Repo:             "acme-cnsa",
		Policy:           string(policy.ProfileCNSA20),
		Pack:             model.PackHardening,
		SizeSkipped:      1,
		SizeSkippedFiles: []string{"huge/nginx.conf"},
		ActiveFindings: []model.Finding{
			{RuleID: policy.RuleHardeningAccess, File: "infra/sg.tf", Line: 4, Severity: model.SeverityError, Message: "0.0.0.0/0"},
			{RuleID: policy.RuleHardeningWAF, File: "nginx/site.conf", Line: 5, Severity: model.SeverityError, Message: "no rate limit"},
		},
	}
	p := plan.Build(scan, "main")
	if p.SizeSkipped != 1 || !slices.Equal(p.SizeSkippedFiles, []string{"huge/nginx.conf"}) {
		t.Fatalf("expected SizeSkipped propagated to Plan, got %d (%v)", p.SizeSkipped, p.SizeSkippedFiles)
	}
	if len(p.Steps) != 2 {
		t.Fatalf("expected 2 linear steps, got %+v", p.Steps)
	}
	wantStep0 := []string{
		"latis diff . --range main..HEAD --policy cnsa-2.0 --pack hardening",
		"latis verify-step . --step w1-harden-access --base main --head HEAD --policy cnsa-2.0 --pack hardening",
	}
	if !slices.Equal(p.Steps[0].VerifyCmds, wantStep0) {
		t.Fatalf("step 0 verify cmds = %v, want %v", p.Steps[0].VerifyCmds, wantStep0)
	}
	wantStep1 := []string{
		"latis diff . --range harden/w1-access-controls..HEAD --policy cnsa-2.0 --pack hardening",
		"latis scan . --policy cnsa-2.0 --pack hardening --fail-on-error",
	}
	if !slices.Equal(p.Steps[1].VerifyCmds, wantStep1) {
		t.Fatalf("step 1 verify cmds = %v, want %v", p.Steps[1].VerifyCmds, wantStep1)
	}
	md := plan.RenderMarkdown(p)
	if !strings.Contains(md, "- Skipped (>2 MiB): 1 (`huge/nginx.conf`)") {
		t.Fatalf("expected skipped file disclosure in plan markdown:\n%s", md)
	}

	// Zero-step plan with skipped >2 MiB files must NEVER claim "Clean: 0 steps".
	emptySkipped := plan.Build(&model.ScanResult{
		Repo:             "acme-oversized",
		Policy:           string(policy.ProfileQuantumLeap2027),
		SizeSkipped:      2,
		SizeSkippedFiles: []string{"a.conf", "b.conf"},
	}, "main")
	emptyMD := plan.RenderMarkdown(emptySkipped)
	if strings.Contains(emptyMD, "Clean: 0 steps") {
		t.Fatalf("plan with skipped >2 MiB files must not claim Clean:\n%s", emptyMD)
	}
	for _, want := range []string{
		"Incomplete coverage: 0 steps (0 actionable findings; 2 files skipped >2 MiB)",
		"- Skipped (>2 MiB): 2 (`a.conf`, `b.conf`)",
		"Warning: 2 files exceeded the 2 MiB static scan limit and could not be verified.",
	} {
		if !strings.Contains(emptyMD, want) {
			t.Fatalf("empty skipped plan markdown missing %q:\n%s", want, emptyMD)
		}
	}
}
