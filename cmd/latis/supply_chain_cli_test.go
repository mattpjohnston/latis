package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/adapters"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestSupplyChainCLIPinningAndPackIsolation(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	git := initTestGitRepo(t, repo)
	pin := "alpine:3.22@sha256:" + strings.Repeat("a", 64)
	writeTestFile(t, repo, "Dockerfile", "FROM "+pin+"\n")
	git("add", ".")
	git("commit", "-m", "pin container base")
	git("checkout", "-b", "mutable-image")
	writeTestFile(t, repo, "Dockerfile", "FROM alpine:3.22\n")
	writeTestFile(t, repo, ".npmrc", "strict-ssl=false\n")
	git("add", ".")
	git("commit", "-m", "change container and registry inputs")

	for _, pack := range []model.PackID{model.PackSupplyChain, model.PackAll, model.PackPQC, model.PackHardening, model.PackAgentSec} {
		t.Run(string(pack), func(t *testing.T) {
			want := pack.Includes(model.PackSupplyChain)
			res := runLatis(t, repo, "scan", ".", "--pack", string(pack))
			assertExitCode(t, res, 0)
			var scan model.ScanResult
			if err := json.Unmarshal([]byte(res.stdout), &scan); err != nil {
				t.Fatalf("parse scan JSON: %v", err)
			}
			if scan.Pack != pack {
				t.Fatalf("scan pack = %q, want %q", scan.Pack, pack)
			}
			for _, id := range []model.RuleID{policy.RuleSupplyChainUnpinnedImage, policy.RuleSupplyChainTokenExposure} {
				has := slices.ContainsFunc(scan.ActiveFindings, func(f model.Finding) bool { return f.RuleID == id })
				if has != want {
					t.Errorf("scan has %s = %t, want %t", id, has, want)
				}
			}
			res = runLatis(t, repo, "diff", ".", "--range", "main..HEAD", "--pack", string(pack))
			var diff model.DiffResult
			if err := json.Unmarshal([]byte(res.stdout), &diff); err != nil {
				t.Fatalf("parse diff JSON: %v", err)
			}
			has := slices.ContainsFunc(diff.Regressions, func(f model.Finding) bool {
				return f.RuleID == policy.RuleGateSupplyChainRegression
			})
			if has != want {
				t.Errorf("diff has %s = %t, want %t", policy.RuleGateSupplyChainRegression, has, want)
			}
			if pack == model.PackSupplyChain {
				assertExitCode(t, res, 1)
			}
		})
	}

	res := runLatis(t, repo, "plan", ".", "--pack", "supply-chain")
	assertExitCode(t, res, 0)
	var remediation plan.Plan
	if err := json.Unmarshal([]byte(res.stdout), &remediation); err != nil {
		t.Fatalf("parse plan JSON: %v", err)
	}
	if len(remediation.Steps) != 1 || remediation.Steps[0].Scope != plan.ScopeRepoSupplyChain {
		t.Fatalf("expected one supply-chain step, got %+v", remediation.Steps)
	}
	if got := remediation.Steps[0].Files; !slices.Equal(got, []string{".npmrc", "Dockerfile"}) {
		t.Fatalf("plan targets = %v, want .npmrc and Dockerfile", got)
	}
}

func TestSupplyChainCLIGeneratedGitHubGatePassesScan(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	res := runLatis(t, repo, "init", "--target", "github-actions", "--pack", "supply-chain",
		"--release-version", "0.4.0-rc.2")
	assertExitCode(t, res, 1)
	if !strings.Contains(res.stderr, adapters.MinSupplyChainReleaseVersion) {
		t.Fatalf("expected minimum installer version in error, got %q", res.stderr)
	}
	res = runLatis(t, repo, "init", "--target", "github-actions", "--pack", "supply-chain")
	assertExitCode(t, res, 0)
	path := filepath.Join(repo, ".github", "workflows", "latis-supply-chain-gate.yml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "--pack supply-chain") {
		t.Fatal("generated workflow does not invoke the supply-chain gate")
	}
	if !strings.Contains(string(raw), `LATIS_VERSION: "`+adapters.DefaultReleaseVersion+`"`) {
		t.Fatalf("generated workflow does not pin %s", adapters.DefaultReleaseVersion)
	}
	res = runLatis(t, repo, "scan", ".", "--pack", "supply-chain", "--fail-on-error")
	assertExitCode(t, res, 0)
	var scan model.ScanResult
	if err := json.Unmarshal([]byte(res.stdout), &scan); err != nil {
		t.Fatalf("parse generated workflow scan: %v", err)
	}
	if scan.FilesScanned != 1 || scan.ParseErrors != 0 || len(scan.ActiveFindings) != 0 {
		t.Fatalf("generated workflow did not scan cleanly: %+v", scan)
	}

	// Generated GitHub gate workflows for every pack must disable persisted checkout credentials.
	for _, pack := range []string{"pqc", "hardening", "agent-sec", "supply-chain", "all"} {
		t.Run("no_persisted_creds_"+pack, func(t *testing.T) {
			t.Parallel()
			packRepo := t.TempDir()
			initRes := runLatis(t, packRepo, "init", "--target", "github-actions", "--pack", pack)
			assertExitCode(t, initRes, 0)
			scanRes := runLatis(t, packRepo, "scan", ".", "--pack", "supply-chain")
			assertExitCode(t, scanRes, 0)
			var packScan model.ScanResult
			if err := json.Unmarshal([]byte(scanRes.stdout), &packScan); err != nil {
				t.Fatalf("parse scan JSON for pack %s: %v", pack, err)
			}
			for _, f := range packScan.ActiveFindings {
				if f.RuleID == policy.RuleSupplyChainPersistedCredentials {
					t.Fatalf("pack %s generated workflow triggered LATIS-SC-007: %+v", pack, f)
				}
			}
			if (pack == "supply-chain" || pack == "all") && len(packScan.ActiveFindings) != 0 {
				t.Fatalf("pack %s generated workflow had supply-chain findings: %+v", pack, packScan.ActiveFindings)
			}
		})
	}
}

func TestSupplyChainCLIPlanDryRunAndVerifyStep(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	git := initTestGitRepo(t, repo)
	const syntheticToken = "fixture-registry-credential"
	writeTestFile(t, repo, ".npmrc", "strict-ssl=false\n//registry.example.invalid/:_authToken="+syntheticToken+"\n")
	git("add", ".npmrc")
	git("commit", "-m", "configure registry client")

	res := runLatis(t, repo, "plan", ".", "--pack", "supply-chain")
	assertExitCode(t, res, 0)
	planPath := filepath.Join(t.TempDir(), "plan.json")
	if strings.Contains(res.stdout, syntheticToken) {
		t.Fatal("plan disclosed synthetic registry credential")
	}
	if err := os.WriteFile(planPath, []byte(res.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	res = runLatis(t, repo, "migrate", ".", "--plan", planPath, "--dry-run")
	assertExitCode(t, res, 0)
	if strings.Contains(res.stdout, syntheticToken) {
		t.Fatal("migration disclosed synthetic registry credential")
	}
	if !strings.Contains(res.stdout, "skills/supply-chain-remediate/SKILL.md") {
		t.Fatalf("expected supply-chain skill in migration dry run, got %q", res.stdout)
	}

	git("checkout", "-b", "verify-registry-tls")
	writeTestFile(t, repo, ".npmrc", "strict-ssl=true\n//registry.example.invalid/:_authToken=${NPM_TOKEN}\n")
	git("add", ".npmrc")
	git("commit", "-m", "enable registry certificate verification")

	res = runLatis(t, repo, "verify-step", ".", "--pack", "supply-chain", "--plan", planPath, "--step", "w1-supply-chain", "--base", "main", "--head", "HEAD")
	assertExitCode(t, res, 0)

	writeTestFile(t, repo, ".npmrc", "strict-ssl=true\n//registry.example.invalid/:_authToken="+syntheticToken+" # latis-exempt: registry rotation pending\n")
	git("add", ".npmrc")
	git("commit", "-m", "add a credential exemption")
	res = runLatis(t, repo, "verify-step", ".", "--pack", "supply-chain", "--plan", planPath, "--step", "w1-supply-chain", "--base", "main", "--head", "HEAD")
	if strings.Contains(res.stdout+res.stderr, syntheticToken) {
		t.Fatal("step verification disclosed synthetic registry credential")
	}
	assertExitCode(t, res, 1)
	if !strings.Contains(res.stdout, "added inline masking exemption") {
		t.Fatalf("added exemption did not fail the migration guard: %s", res.stdout)
	}
}
