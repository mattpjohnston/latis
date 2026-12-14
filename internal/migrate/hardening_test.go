package migrate_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/diffgate"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

const (
	vulnHardeningSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	fixedHardeningSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
	vulnHardeningNginx = `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	fixedHardeningNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://backend;
    }
  }
}
`
	vulnHardeningOpenAPI = `openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
servers:
  - url: http://api.example.com/v1
paths:
  /orders:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                id:
                  type: string
`
)

func hardeningPolicy(t *testing.T, pack model.PackID) policy.Policy {
	t.Helper()
	pol := defaultPolicy(t)
	pol.Pack = pack
	return pol
}

func TestMigrateHardeningDryRunWavesAndBrief(t *testing.T) {
	repo := initGitRepo(t, map[string]string{
		"infra/sg.tf":      vulnHardeningSG,
		"nginx/site.conf":  vulnHardeningNginx,
		"api/openapi.yaml": vulnHardeningOpenAPI,
	})

	rep, err := migrate.Run(t.Context(), migrate.Options{
		RepoRoot:   repo,
		Policy:     hardeningPolicy(t, model.PackHardening),
		BaseBranch: "main",
		DryRun:     true,
	})
	if err != nil {
		t.Fatalf("migrate.Run(hardening dry-run): %v", err)
	}
	if rep.Pack != model.PackHardening {
		t.Fatalf("rep.Pack = %q, want %q", rep.Pack, model.PackHardening)
	}
	if !rep.DryRun || rep.Summary.DryRun != 3 || len(rep.Steps) != 3 {
		t.Fatalf("expected 3 dry-run steps, got summary=%+v steps=%+v", rep.Summary, rep.Steps)
	}

	stepByID := map[string]migrate.StepReport{}
	for _, s := range rep.Steps {
		stepByID[s.ID] = s
	}

	w1, ok := stepByID["w1-harden-access"]
	if !ok {
		t.Fatalf("missing w1-harden-access step: %+v", rep.Steps)
	}
	if w1.Wave != 1 || w1.Scope != plan.ScopeRepoHardening || w1.Branch != "harden/w1-access-controls" || w1.BaseBranch != "main" {
		t.Fatalf("unexpected w1-harden-access metadata: %+v", w1)
	}

	w2Edge, ok := stepByID["w2-harden-edge"]
	if !ok {
		t.Fatalf("missing w2-harden-edge step: %+v", rep.Steps)
	}
	if w2Edge.Wave != 2 || w2Edge.Scope != plan.ScopeRepoHardening || w2Edge.Branch != "harden/w2-edge-waf-ratelimit" || w2Edge.BaseBranch != "harden/w1-access-controls" {
		t.Fatalf("unexpected w2-harden-edge metadata: %+v", w2Edge)
	}
	if !slices.Contains(w2Edge.DependsOn, "w1-harden-access") {
		t.Fatalf("expected w2-harden-edge to depend on w1-harden-access, got %v", w2Edge.DependsOn)
	}

	w2API, ok := stepByID["w2-harden-api-schema"]
	if !ok {
		t.Fatalf("missing w2-harden-api-schema step: %+v", rep.Steps)
	}
	if w2API.Wave != 2 || w2API.Scope != plan.ScopeRepoHardening || w2API.Branch != "harden/w2-api-schema" || w2API.BaseBranch != "harden/w1-access-controls" {
		t.Fatalf("unexpected w2-harden-api-schema metadata: %+v", w2API)
	}
	if !slices.Contains(w2API.DependsOn, "w1-harden-access") {
		t.Fatalf("expected w2-harden-api-schema to depend on w1-harden-access, got %v", w2API.DependsOn)
	}

	for _, s := range rep.Steps {
		if !strings.Contains(s.PromptPreview, "- Pack: `hardening`") {
			t.Errorf("step %s brief missing pack metadata:\n%s", s.ID, s.PromptPreview)
		}
		if !strings.Contains(s.PromptPreview, "skills/hardening-remediate/SKILL.md") {
			t.Errorf("step %s brief missing hardening-remediate skill section:\n%s", s.ID, s.PromptPreview)
		}
		if strings.Contains(s.PromptPreview, "skills/pqc-remediate/SKILL.md") {
			t.Errorf("step %s brief unexpectedly included pqc-remediate skill:\n%s", s.ID, s.PromptPreview)
		}
		if !strings.Contains(s.PromptPreview, "--pack hardening") || !strings.Contains(s.PromptPreview, "positive hardening posture") {
			t.Errorf("step %s brief missing hardening diff/posture expectations:\n%s", s.ID, s.PromptPreview)
		}
	}

	md := migrate.RenderMarkdown(rep)
	if !strings.Contains(md, "- Pack: `hardening`\n") {
		t.Fatalf("RenderMarkdown missing hardening pack line:\n%s", md)
	}
	if status := mustGit(t, repo, "status", "--porcelain"); status != "" {
		t.Fatalf("dry-run dirtied repository:\n%s", status)
	}
}

func TestMigrateHardeningLiveHermeticRemediation(t *testing.T) {
	t.Run("masking_bypass_and_deleted_server_rejected_then_verified_stacked", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/sg.tf":     vulnHardeningSG,
			"nginx/site.conf": vulnHardeningNginx,
		})

		var sawW1PriorTrace, sawW2PriorTrace bool
		runner := funcRunner{
			name: "fake-hardening-agent",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				switch req.Step.ID {
				case "w1-harden-access":
					if req.Attempt == 1 {
						// Bogus bypass: tries to mask the permissive CIDR with an inline exemption.
						bypass := strings.Replace(vulnHardeningSG, `["0.0.0.0/0"]`, `["0.0.0.0/0"] # latis-exempt: bypass`, 1)
						writeRepoFile(t, req.RepoRoot, "infra/sg.tf", bypass)
						return migrate.AgentResponse{Output: "added inline exemption"}, nil
					}
					if strings.Contains(req.Prompt, "masking-exemption-guard") {
						sawW1PriorTrace = true
					}
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedHardeningSG)
					return migrate.AgentResponse{Output: "restricted CIDR to 10.0.0.0/8"}, nil
				case "w2-harden-edge":
					if req.Attempt == 1 {
						// Bogus fix: deletes the server {} block entirely instead of adding rate limiting.
						writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "# removed server block\nworker_processes auto;\n")
						return migrate.AgentResponse{Output: "removed server block"}, nil
					}
					if strings.Contains(req.Prompt, "target-integrity") {
						sawW2PriorTrace = true
					}
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedHardeningNginx)
					return migrate.AgentResponse{Output: "added limit_req_zone and limit_req"}, nil
				default:
					t.Fatalf("unexpected step %s", req.Step.ID)
					return migrate.AgentResponse{}, nil
				}
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     hardeningPolicy(t, model.PackHardening),
			BaseBranch: "main",
			MaxRetries: 2,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run(hardening): %v", err)
		}
		if rep.HasFailures() || rep.Pack != model.PackHardening {
			t.Fatalf("expected verified hardening run, got pack=%q summary=%+v steps=%+v", rep.Pack, rep.Summary, rep.Steps)
		}
		if rep.Summary.Verified != 2 || len(rep.Steps) != 2 {
			t.Fatalf("expected 2 verified steps, got summary=%+v", rep.Summary)
		}
		if !sawW1PriorTrace {
			t.Fatal("expected w1-harden-access attempt 2 brief to include masking-exemption-guard failure trace")
		}
		if !sawW2PriorTrace {
			t.Fatal("expected w2-harden-edge attempt 2 brief to include target-integrity failure trace")
		}

		w1 := rep.Steps[0]
		if w1.ID != "w1-harden-access" || w1.Status != migrate.StatusVerified || !w1.Verified {
			t.Fatalf("unexpected w1 report: %+v", w1)
		}
		if len(w1.Attempts) != 2 || w1.Attempts[0].Passed || !w1.Attempts[1].Passed {
			t.Fatalf("expected w1 attempt 1 fail + attempt 2 pass, got %+v", w1.Attempts)
		}
		if !hasFailedCheck(w1.Attempts[0].Checks, "masking-exemption-guard") {
			t.Fatalf("expected masking-exemption-guard failure on w1 attempt 1, got %+v", w1.Attempts[0].Checks)
		}
		if diffCmd := findCheckCommand(w1.Attempts[1].Checks, "latis-diff"); !strings.Contains(diffCmd, "--pack hardening") || strings.Contains(diffCmd, "--fail-on-compat") {
			t.Fatalf("unexpected hardening latis-diff command label: %q", diffCmd)
		}

		w2 := rep.Steps[1]
		if w2.ID != "w2-harden-edge" || w2.Status != migrate.StatusVerified || !w2.Verified {
			t.Fatalf("unexpected w2 report: %+v", w2)
		}
		if len(w2.Attempts) != 2 || w2.Attempts[0].Passed || !w2.Attempts[1].Passed {
			t.Fatalf("expected w2 attempt 1 fail + attempt 2 pass, got %+v", w2.Attempts)
		}
		if !hasFailedCheck(w2.Attempts[0].Checks, "target-integrity") {
			t.Fatalf("expected target-integrity failure on w2 attempt 1, got %+v", w2.Attempts[0].Checks)
		}

		mainSHA := mustGit(t, repo, "rev-parse", "main")
		w1SHA := mustGit(t, repo, "rev-parse", "harden/w1-access-controls")
		w1Parent := mustGit(t, repo, "rev-parse", "harden/w1-access-controls^")
		w2SHA := mustGit(t, repo, "rev-parse", "harden/w2-edge-waf-ratelimit")
		w2Parent := mustGit(t, repo, "rev-parse", "harden/w2-edge-waf-ratelimit^")

		if w1Parent != mainSHA {
			t.Fatalf("harden/w1-access-controls parent = %s, want main (%s)", w1Parent, mainSHA)
		}
		if w2Parent != w1SHA {
			t.Fatalf("harden/w2-edge-waf-ratelimit parent = %s, want harden/w1-access-controls (%s)", w2Parent, w1SHA)
		}
		if w1Msg := mustGit(t, repo, "log", "-1", "--format=%s", w1SHA); !strings.HasPrefix(w1Msg, "harden(w1-harden-access):") {
			t.Fatalf("w1 commit subject = %q, want harden(w1-harden-access): ...", w1Msg)
		}
		if w2Msg := mustGit(t, repo, "log", "-1", "--format=%s", w2SHA); !strings.HasPrefix(w2Msg, "harden(w2-harden-edge):") {
			t.Fatalf("w2 commit subject = %q, want harden(w2-harden-edge): ...", w2Msg)
		}
		if cur := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); cur != "main" {
			t.Fatalf("expected primary checkout restored to main, got %q", cur)
		}
	})

	t.Run("deleting_sg_rule_rejected_by_target_integrity_then_repaired", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/sg.tf": vulnHardeningSG,
		})

		runner := funcRunner{
			name: "fake-sg-delete-then-fix",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Attempt == 1 {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", "# deleted security group\n")
					return migrate.AgentResponse{Output: "deleted sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedHardeningSG)
				return migrate.AgentResponse{Output: "restricted sg cidr"}, nil
			},
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     hardeningPolicy(t, model.PackHardening),
			BaseBranch: "main",
			MaxRetries: 2,
			Runner:     runner,
		})
		if err != nil {
			t.Fatalf("migrate.Run: %v", err)
		}
		if rep.HasFailures() || len(rep.Steps) != 1 || rep.Steps[0].Status != migrate.StatusVerified {
			t.Fatalf("expected verified recovery after SG deletion rejection, got %+v", rep.Steps)
		}
		if !hasFailedCheck(rep.Steps[0].Attempts[0].Checks, "target-integrity") {
			t.Fatalf("expected target-integrity rejection when SG rule deleted, got %+v", rep.Steps[0].Attempts[0].Checks)
		}
	})
}

func TestMigratePackAllAndPlanPackPropagation(t *testing.T) {
	t.Run("pack_all_brief_includes_both_skills", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  listen 127.0.0.1:443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			"infra/sg.tf":       vulnHardeningSG,
		})

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     hardeningPolicy(t, model.PackAll),
			BaseBranch: "main",
			DryRun:     true,
		})
		if err != nil {
			t.Fatalf("migrate.Run(pack=all dry-run): %v", err)
		}
		if rep.Pack != model.PackAll {
			t.Fatalf("rep.Pack = %q, want %q", rep.Pack, model.PackAll)
		}
		if len(rep.Steps) < 2 {
			t.Fatalf("expected both PQC and hardening steps under PackAll, got %+v", rep.Steps)
		}
		for _, s := range rep.Steps {
			for _, want := range []string{
				"- Pack: `all`",
				"skills/pqc-remediate/SKILL.md",
				"skills/hardening-remediate/SKILL.md",
				"--pack all --fail-on-compat",
				"positive post-quantum and hardening posture",
			} {
				if !strings.Contains(s.PromptPreview, want) {
					t.Errorf("step %s brief missing %q:\n%s", s.ID, want, s.PromptPreview)
				}
			}
		}

		md := migrate.RenderMarkdown(rep)
		if !strings.Contains(md, "- Pack: `all`\n") {
			t.Fatalf("RenderMarkdown(pack=all) missing pack line:\n%s", md)
		}
	})

	t.Run("plan_file_propagates_hardening_pack_when_policy_pack_unset", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/sg.tf": vulnHardeningSG,
		})
		custom := plan.Plan{
			Repo:       repo,
			Policy:     string(policy.ProfileNSAHybrid2026),
			Pack:       model.PackHardening,
			BaseBranch: "main",
			Steps: []plan.Step{
				{
					ID:    "custom-sg",
					Wave:  1,
					Scope: plan.ScopeRepoHardening,
					Title: "Restrict DB security group",
					Files: []string{"infra/sg.tf"},
					Rules: []model.RuleID{policy.RuleHardeningAccess},
				},
			},
		}
		raw, err := json.Marshal(custom)
		if err != nil {
			t.Fatal(err)
		}
		planPath := filepath.Join(t.TempDir(), "hardening-plan.json")
		if writeErr := os.WriteFile(planPath, raw, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot: repo,
			PlanPath: planPath,
			DryRun:   true,
		})
		if err != nil {
			t.Fatalf("migrate.Run(--plan hardening): %v", err)
		}
		if rep.Pack != model.PackHardening {
			t.Fatalf("rep.Pack = %q, want %q", rep.Pack, model.PackHardening)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].Branch != "harden/w1-custom-sg" {
			t.Fatalf("expected default harden/w1-custom-sg branch, got %+v", rep.Steps)
		}
		if !strings.Contains(rep.Steps[0].PromptPreview, "skills/hardening-remediate/SKILL.md") ||
			strings.Contains(rep.Steps[0].PromptPreview, "skills/pqc-remediate/SKILL.md") {
			t.Fatalf("unexpected skill layers in propagated hardening brief:\n%s", rep.Steps[0].PromptPreview)
		}
	})

	t.Run("default_pqc_backward_compatibility", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"nginx/legacy.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		layers, err := migrate.LoadPromptLayers(repo, "")
		if err != nil {
			t.Fatalf("LoadPromptLayers: %v", err)
		}
		if layers.EmbeddedSkill == "" || layers.HardeningSkill != "" {
			t.Fatalf("expected PQC-only embedded skill from LoadPromptLayers, got pqc=%d hardening=%d", len(layers.EmbeddedSkill), len(layers.HardeningSkill))
		}

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:   repo,
			Policy:     defaultPolicy(t),
			BaseBranch: "main",
			DryRun:     true,
		})
		if err != nil {
			t.Fatalf("migrate.Run(pqc dry-run): %v", err)
		}
		if rep.Pack != model.PackPQC {
			t.Fatalf("rep.Pack = %q, want %q", rep.Pack, model.PackPQC)
		}
		md := migrate.RenderMarkdown(rep)
		if strings.Contains(md, "- Pack:") {
			t.Fatalf("default PQC RenderMarkdown must remain unchanged and omit Pack line:\n%s", md)
		}
	})
}

func TestMigrateInstallGatePackAware(t *testing.T) {
	t.Run("hardening_pack_writes_pack_hardening_workflow_and_enforces_hardening_regressions", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/sg.tf":     fixedHardeningSG,
			"nginx/site.conf": fixedHardeningNginx,
		})

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:        repo,
			Policy:          hardeningPolicy(t, model.PackHardening),
			BaseBranch:      "main",
			InstallGate:     true,
			InstallGateOnly: true,
		})
		if err != nil {
			t.Fatalf("migrate.Run(--install-gate --pack hardening): %v", err)
		}
		if rep.InstallGateBranch != "harden/install-gate" {
			t.Fatalf("InstallGateBranch = %q, want %q", rep.InstallGateBranch, "harden/install-gate")
		}
		if rep.InstallGateCommitSHA == "" || len(rep.InstallGateFiles) == 0 {
			t.Fatalf("expected non-empty gate commit and files, got %+v", rep)
		}

		wf := mustGit(t, repo, "show", "harden/install-gate:.github/workflows/latis-pqc-gate.yml")
		if strings.Contains(wf, "__LATIS_") {
			t.Fatalf("unexpanded placeholder in generated workflow:\n%s", wf)
		}
		if !strings.Contains(wf, "--pack hardening") {
			t.Fatalf("expected --pack hardening in generated workflow:\n%s", wf)
		}
		if strings.Contains(wf, "--fail-on-compat") {
			t.Fatalf("unexpected --fail-on-compat in hardening-only workflow:\n%s", wf)
		}

		// Verify the diffgate invocation encoded in the workflow actually catches a hardening regression.
		mustGit(t, repo, "checkout", "-b", "pr-regress-sg", "main")
		writeRepoFile(t, repo, "infra/sg.tf", vulnHardeningSG)
		mustGit(t, repo, "add", "-A")
		mustGit(t, repo, "commit", "-m", "regress sg to 0.0.0.0/0")

		diffRes, diffErr := diffgate.EvaluateRange(t.Context(), repo, "main..pr-regress-sg", hardeningPolicy(t, model.PackHardening))
		if diffErr != nil {
			t.Fatalf("diffgate.EvaluateRange(--pack hardening): %v", diffErr)
		}
		if diffRes.GateStatus != model.GateFail || len(diffRes.Regressions) != 1 || diffRes.Regressions[0].RuleID != policy.RuleGateHardeningRegression {
			t.Fatalf("expected hardening diffgate to fail with 1 LATIS-GATE-004, got %+v", diffRes)
		}
	})

	t.Run("all_pack_writes_pack_all_with_fail_on_compat", func(t *testing.T) {
		repo := initGitRepo(t, map[string]string{
			"infra/sg.tf": fixedHardeningSG,
		})

		rep, err := migrate.Run(t.Context(), migrate.Options{
			RepoRoot:        repo,
			Policy:          hardeningPolicy(t, model.PackAll),
			BaseBranch:      "main",
			InstallGate:     true,
			InstallGateOnly: true,
		})
		if err != nil {
			t.Fatalf("migrate.Run(--install-gate --pack all): %v", err)
		}
		if rep.InstallGateBranch != "pqc/install-gate" {
			t.Fatalf("InstallGateBranch = %q, want %q", rep.InstallGateBranch, "pqc/install-gate")
		}
		wf := mustGit(t, repo, "show", "pqc/install-gate:.github/workflows/latis-pqc-gate.yml")
		if !strings.Contains(wf, "--pack all --fail-on-compat") {
			t.Fatalf("expected --pack all --fail-on-compat in PackAll workflow:\n%s", wf)
		}
	})
}

func hasFailedCheck(checks []migrate.CheckResult, name string) bool {
	for _, chk := range checks {
		if chk.Name == name && !chk.Passed {
			return true
		}
	}
	return false
}

func findCheckCommand(checks []migrate.CheckResult, name string) string {
	for _, chk := range checks {
		if chk.Name == name {
			return chk.Command
		}
	}
	return ""
}
