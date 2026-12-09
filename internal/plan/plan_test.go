package plan_test

import (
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
