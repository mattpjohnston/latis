package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
)

func TestCLIPlanNextAndFleetLeases(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	t.Run("plan_next_filters_completed_live_and_active_leases", func(t *testing.T) {
		repo := filepath.Join(workDir, "svc-plan")
		must := initTestGitRepo(t, repo)
		writeTestFile(t, repo, "go.mod", "module example.com/svcplan\n\ngo 1.22\n")
		writeTestFile(t, repo, "tls.go", "package svcplan\n\nimport \"crypto/tls\"\n\nfunc cfg() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519}}\n}\n")
		must("add", ".")
		must("commit", "-m", "initial")

		// Save a scan report containing a live-infra finding too.
		scanRes := runLatis(t, workDir, "scan", repo)
		assertExitCode(t, scanRes, 0)
		var scanMap map[string]any
		if err := json.Unmarshal([]byte(scanRes.stdout), &scanMap); err != nil {
			t.Fatal(err)
		}
		findings, _ := scanMap["findings"].([]any)
		findings = append(findings, map[string]any{
			"rule_id":  "LATIS-TLS-002",
			"severity": "error",
			"file":     "tls://api.example.com:443",
			"message":  "live classical TLS",
		})
		scanMap["findings"] = findings
		scanMap["repo"] = "svc-plan"
		scanPath := filepath.Join(workDir, "scan-with-live.json")
		rawScan, err := json.Marshal(scanMap)
		if err != nil {
			t.Fatal(err)
		}
		if wErr := os.WriteFile(scanPath, rawScan, 0o600); wErr != nil {
			t.Fatal(wErr)
		}

		// Flags requiring --next fail closed with exit 2.
		assertExitCode(t, runLatis(t, workDir, "plan", repo, "--completed", "w1-runtime-floors"), 2)
		assertExitCode(t, runLatis(t, workDir, "plan", repo, "--state-dir", filepath.Join(workDir, "s")), 2)
		assertExitCode(t, runLatis(t, workDir, "plan", repo, "--include-live"), 2)

		stateDir := filepath.Join(workDir, "plan-lease-state")
		// Claim a lease on svc-plan/w1-runtime-floors AND an unrelated sibling repo lease.
		assertExitCode(t, runLatis(t, workDir, "fleet", "claim",
			"--state-dir", stateDir, "--repo", "svc-plan", "--step", "w1-runtime-floors", "--owner", "w1", "--ttl", "5m"), 0)
		assertExitCode(t, runLatis(t, workDir, "fleet", "claim",
			"--state-dir", stateDir, "--repo", "other-svc", "--step", "w2-tls-go", "--owner", "w2", "--ttl", "5m"), 0)

		type nextResp struct {
			SchemaVersion    string   `json:"schema_version"`
			CommitSHA        string   `json:"commit_sha"`
			WorkingTreeDirty bool     `json:"working_tree_dirty"`
			SizeSkipped      int      `json:"size_skipped"`
			TotalSteps       int      `json:"total_steps"`
			ActiveLeases     []string `json:"active_leases"`
			Steps            []struct {
				ID string `json:"id"`
			} `json:"steps"`
		}

		// Without --completed, w1-runtime-floors is leased so 0 claimable steps (live-infra excluded).
		r1 := runLatis(t, workDir, "plan", "--input", scanPath, "--next", "--state-dir", stateDir)
		assertExitCode(t, r1, 0)
		var out1 nextResp
		if uErr := json.Unmarshal([]byte(r1.stdout), &out1); uErr != nil {
			t.Fatalf("parse nextResp: %v\n%s", uErr, r1.stdout)
		}
		if out1.SchemaVersion != "latis-plan-next/v1" || out1.CommitSHA == "" {
			t.Fatalf("expected schema_version and commit_sha in plan --next output, got %+v", out1)
		}
		if out1.TotalSteps != 0 || !slices.Equal(out1.ActiveLeases, []string{"w1-runtime-floors"}) {
			t.Fatalf("unexpected leased nextResp: %+v", out1)
		}

		// With --include-live, w2-live-tls is claimable while w1-runtime-floors stays excluded.
		rLive := runLatis(t, workDir, "plan", "--input", scanPath, "--next", "--state-dir", stateDir, "--include-live")
		assertExitCode(t, rLive, 0)
		var outLive nextResp
		if uErr := json.Unmarshal([]byte(rLive.stdout), &outLive); uErr != nil {
			t.Fatal(uErr)
		}
		if outLive.TotalSteps != 1 || outLive.Steps[0].ID != "w2-live-tls" {
			t.Fatalf("expected only w2-live-tls with --include-live, got %+v", outLive)
		}

		// With --completed w1-runtime-floors, w2-tls-go is unblocked (other-svc lease must not hide it).
		rComp := runLatis(t, workDir, "plan", "--input", scanPath, "--next", "--state-dir", stateDir, "--completed", "w1-runtime-floors")
		assertExitCode(t, rComp, 0)
		var outComp nextResp
		if uErr := json.Unmarshal([]byte(rComp.stdout), &outComp); uErr != nil {
			t.Fatal(uErr)
		}
		if outComp.TotalSteps != 1 || outComp.Steps[0].ID != "w2-tls-go" {
			t.Fatalf("expected w2-tls-go unblocked after completion, got %+v", outComp)
		}

		// Markdown mode emits readable header, revision, selection notice, and table.
		rMD := runLatis(t, workDir, "plan", "--input", scanPath, "--next", "--completed", "w1-runtime-floors", "--json=false")
		assertExitCode(t, rMD, 0)
		if !strings.Contains(rMD.stdout, "# Latis Next Claimable Steps") ||
			!strings.Contains(rMD.stdout, "Revision:") ||
			!strings.Contains(rMD.stdout, "latis-plan-next/v1") ||
			!strings.Contains(rMD.stdout, "`w2-tls-go`") {
			t.Fatalf("unexpected plan --next Markdown:\n%s", rMD.stdout)
		}

		// Real latis probe report shape (repo: "live-estate") with explicit positional path
		// must match the populated fleet checkpoint binding edge-gateway -> repo.
		probeReportPath := filepath.Join(workDir, "probe-live-estate.json")
		probePayload := map[string]any{
			"name": "live-estate",
			"scan": map[string]any{
				"repo":   "live-estate",
				"policy": "nsa-hybrid-2026",
				"pack":   "pqc",
				"findings": []any{
					map[string]any{
						"rule_id":         "LATIS-TLS-002",
						"severity":        "error",
						"file":            "tls://edge.example.com:443",
						"message":         "live classical TLS",
						"evidence_source": "wire",
					},
				},
			},
		}
		rawProbe, err := json.Marshal(probePayload)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(probeReportPath, rawProbe, 0o600); err != nil {
			t.Fatal(err)
		}
		probeState := filepath.Join(workDir, "probe-lease-state")
		if err := os.MkdirAll(probeState, 0o750); err != nil {
			t.Fatal(err)
		}
		probeCkpt := fleet.NewCheckpoint("probe-fleet", "nsa-hybrid-2026", probeState, fleet.Budget{}, time.Now().UTC())
		probeCkpt.Repos["edge-gateway"] = fleet.RepoCheckpoint{
			RepoID:   "edge-gateway",
			RepoPath: repo,
			Status:   fleet.RepoAwaitingRollout,
		}
		if _, err := probeCkpt.ClaimTask(fleet.ClaimRequest{
			RepoID:  "edge-gateway",
			StepID:  "w2-live-tls",
			OwnerID: "worker-probe",
			TTL:     5 * time.Minute,
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := probeCkpt.Save(probeState); err != nil {
			t.Fatal(err)
		}
		rProbe := runLatis(t, workDir, "plan", repo, "--input", probeReportPath, "--next", "--include-live", "--state-dir", probeState)
		assertExitCode(t, rProbe, 0)
		var outProbe nextResp
		if err := json.Unmarshal([]byte(rProbe.stdout), &outProbe); err != nil {
			t.Fatalf("parse probe nextResp: %v\n%s", err, rProbe.stdout)
		}
		if outProbe.TotalSteps != 0 || !slices.Equal(outProbe.ActiveLeases, []string{"w2-live-tls"}) {
			t.Fatalf("expected explicit path to match edge-gateway lease for live-estate probe input, got %+v", outProbe)
		}

		// Explicit nonexistent positional path with --input must fail directory check (exit 1).
		assertExitCode(t, runLatis(t, workDir, "plan", filepath.Join(workDir, "does-not-exist"), "--input", probeReportPath, "--next", "--include-live", "--state-dir", probeState), 1)

		// Unbound standalone lease on "live-estate" must NOT suppress claimable steps when an explicit
		// positional repo path is supplied.
		liveEstateState := filepath.Join(workDir, "live-estate-unbound-state")
		assertExitCode(t, runLatis(t, workDir, "fleet", "claim",
			"--state-dir", liveEstateState, "--repo", "live-estate", "--step", "w2-live-tls", "--owner", "ext-other", "--ttl", "5m"), 0)
		rUnbound := runLatis(t, workDir, "plan", repo, "--input", probeReportPath, "--next", "--include-live", "--state-dir", liveEstateState)
		assertExitCode(t, rUnbound, 0)
		var outUnbound nextResp
		if uErr := json.Unmarshal([]byte(rUnbound.stdout), &outUnbound); uErr != nil {
			t.Fatal(uErr)
		}
		if outUnbound.TotalSteps != 1 || len(outUnbound.ActiveLeases) != 0 {
			t.Fatalf("unrelated live-estate standalone lease must not suppress explicit repo path, got %+v", outUnbound)
		}

		// Corrupt lease owner persisted on disk must exit 1 (checkpoint error), not 2 (CLI usage error).
		corruptState := filepath.Join(workDir, "corrupt-lease-state")
		if mkErr := os.MkdirAll(corruptState, 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		corruptCkpt := `{"version":"1","budget":{},"usage":{},"repos":{},"prs":{},"next_fencing_token":1,"leases":{"svc-a/w1":{"task_id":"svc-a/w1","repo_id":"svc-a","step_id":"w1","owner_id":"bad owner","fencing_token":1,"acquired_at":"2026-12-28T12:00:00Z","expires_at":"2026-12-28T12:05:00Z"}}}`
		if wErr := os.WriteFile(filepath.Join(corruptState, "checkpoint.json"), []byte(corruptCkpt), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		assertExitCode(t, runLatis(t, workDir, "fleet", "renew",
			"--state-dir", corruptState, "--repo", "svc-a", "--step", "w1", "--owner", "valid-owner", "--token", "1"), 1)

		// Manifest-aliased repo ID matches via ckpt.Repos[id].RepoPath, and a repo-wide "repo"
		// lease excludes all steps in that repo.
		aliasState := filepath.Join(workDir, "alias-lease-state")
		if err := os.MkdirAll(aliasState, 0o750); err != nil {
			t.Fatal(err)
		}
		ckpt := fleet.NewCheckpoint("alias", "nsa-hybrid-2026", aliasState, fleet.Budget{}, time.Now().UTC())
		ckpt.Repos["edge-alias"] = fleet.RepoCheckpoint{
			RepoID:   "edge-alias",
			RepoPath: repo,
			Status:   fleet.RepoPending,
		}
		if _, err := ckpt.ClaimTask(fleet.ClaimRequest{
			RepoID:  "edge-alias",
			StepID:  "repo",
			OwnerID: "worker-alias",
			TTL:     5 * time.Minute,
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := ckpt.Save(aliasState); err != nil {
			t.Fatal(err)
		}
		rAlias := runLatis(t, workDir, "plan", repo, "--next", "--state-dir", aliasState, "--completed", "w1-runtime-floors")
		assertExitCode(t, rAlias, 0)
		var outAlias nextResp
		if err := json.Unmarshal([]byte(rAlias.stdout), &outAlias); err != nil {
			t.Fatal(err)
		}
		if outAlias.TotalSteps != 0 || !slices.Equal(outAlias.ActiveLeases, []string{"repo"}) {
			t.Fatalf("expected repo-wide manifest-aliased lease to block all steps, got %+v", outAlias)
		}

		// Two identically named checkouts (/a/app and /b/app): lease bound to /a/app must NOT
		// exclude /b/app's steps by basename fallback.
		repoA := filepath.Join(workDir, "dir-a", "app")
		mustA := initTestGitRepo(t, repoA)
		writeTestFile(t, repoA, "go.mod", "module example.com/app\n\ngo 1.22\n")
		mustA("add", ".")
		mustA("commit", "-m", "initial")

		repoB := filepath.Join(workDir, "dir-b", "app")
		mustB := initTestGitRepo(t, repoB)
		writeTestFile(t, repoB, "go.mod", "module example.com/app\n\ngo 1.22\n")
		mustB("add", ".")
		mustB("commit", "-m", "initial")

		sameBaseState := filepath.Join(workDir, "same-base-state")
		if err := os.MkdirAll(sameBaseState, 0o750); err != nil {
			t.Fatal(err)
		}
		ckptBase := fleet.NewCheckpoint("same-base", "nsa-hybrid-2026", sameBaseState, fleet.Budget{}, time.Now().UTC())
		ckptBase.Repos["app"] = fleet.RepoCheckpoint{
			RepoID:   "app",
			RepoPath: repoA,
			Status:   fleet.RepoPending,
		}
		if _, err := ckptBase.ClaimTask(fleet.ClaimRequest{
			RepoID: "app", StepID: "w1-runtime-floors", OwnerID: "worker-a", TTL: 5 * time.Minute,
		}, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		if err := ckptBase.Save(sameBaseState); err != nil {
			t.Fatal(err)
		}
		rB := runLatis(t, workDir, "plan", repoB, "--next", "--state-dir", sameBaseState)
		assertExitCode(t, rB, 0)
		var outB nextResp
		if err := json.Unmarshal([]byte(rB.stdout), &outB); err != nil {
			t.Fatal(err)
		}
		if outB.TotalSteps != 1 || outB.Steps[0].ID != "w1-runtime-floors" || len(outB.ActiveLeases) != 0 {
			t.Fatalf("lease for /dir-a/app must not exclude /dir-b/app by basename, got %+v", outB)
		}
	})

	t.Run("fleet_claim_renew_complete_release_cli_and_help", func(t *testing.T) {
		helpRes := runLatis(t, workDir, "fleet", "--help")
		assertExitCode(t, helpRes, 0)
		for _, want := range []string{"latis fleet claim", "latis fleet renew", "latis fleet complete", "latis fleet release"} {
			if !strings.Contains(helpRes.stdout, want) {
				t.Fatalf("fleet --help missing %q:\n%s", want, helpRes.stdout)
			}
		}

		stateDir := filepath.Join(workDir, "cli-lease-state")
		assertExitCode(t, runLatis(t, workDir, "fleet", "claim", "--state-dir", stateDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "renew", "--state-dir", stateDir, "--repo", "a", "--step", "w1", "--owner", "o"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "complete", "--state-dir", stateDir, "--repo", "a", "--step", "w1", "--owner", "o"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "release", "--state-dir", stateDir, "--repo", "a", "--step", "w1", "--owner", "o"), 2)

		// Malformed identifiers and negative counters must exit 2 across all lease subcommands.
		invalidCases := []struct {
			name string
			args []string
		}{
			{"claim_space_in_step", []string{"fleet", "claim", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1 bad", "--owner", "o"}},
			{"claim_slash_in_step", []string{"fleet", "claim", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1/bad", "--owner", "o"}},
			{"claim_bad_repo_id", []string{"fleet", "claim", "--state-dir", stateDir, "--repo", "../bad", "--step", "w1", "--owner", "o"}},
			{"claim_space_in_owner", []string{"fleet", "claim", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1", "--owner", "o bad"}},
			{"renew_space_in_step", []string{"fleet", "renew", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1 bad", "--owner", "o", "--token", "1"}},
			{"renew_bad_repo_id", []string{"fleet", "renew", "--state-dir", stateDir, "--repo", "../bad", "--step", "w1", "--owner", "o", "--token", "1"}},
			{"complete_space_in_owner", []string{"fleet", "complete", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1", "--owner", "o bad", "--token", "1"}},
			{"complete_negative_steps", []string{"fleet", "complete", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1", "--owner", "o", "--token", "1", "--steps-used", "-1"}},
			{"release_space_in_step", []string{"fleet", "release", "--state-dir", stateDir, "--repo", "svc-a", "--step", "w1 bad", "--owner", "o", "--token", "1"}},
			{"release_bad_repo_id", []string{"fleet", "release", "--state-dir", stateDir, "--repo", "../bad", "--step", "w1", "--owner", "o", "--token", "1"}},
		}
		for _, tc := range invalidCases {
			t.Run(tc.name, func(t *testing.T) {
				assertExitCode(t, runLatis(t, workDir, tc.args...), 2)
			})
		}

		claimRes := runLatis(t, workDir, "fleet", "claim",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-1", "--ttl", "2m",
			"--reserve-repos", "1", "--reserve-steps", "2", "--reserve-prs", "1")
		assertExitCode(t, claimRes, 0)
		var lease fleet.TaskLease
		if err := json.Unmarshal([]byte(claimRes.stdout), &lease); err != nil {
			t.Fatal(err)
		}
		if lease.FencingToken != 1 || lease.OwnerID != "worker-1" {
			t.Fatalf("unexpected claimed lease: %+v", lease)
		}

		// Conflicting claim exits 1.
		assertExitCode(t, runLatis(t, workDir, "fleet", "claim",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-2", "--ttl", "2m"), 1)

		tokStr := strconv.FormatUint(lease.FencingToken, 10)
		renewRes := runLatis(t, workDir, "fleet", "renew",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-1", "--token", tokStr, "--ttl", "5m")
		assertExitCode(t, renewRes, 0)
		var renewed fleet.TaskLease
		if err := json.Unmarshal([]byte(renewRes.stdout), &renewed); err != nil {
			t.Fatal(err)
		}
		expOld, _ := time.Parse(time.RFC3339Nano, lease.ExpiresAt)
		expNew, _ := time.Parse(time.RFC3339Nano, renewed.ExpiresAt)
		if !expNew.After(expOld) {
			t.Fatalf("expected renewed expiry %s > %s", renewed.ExpiresAt, lease.ExpiresAt)
		}

		// Wrong token fails closed with exit 1.
		assertExitCode(t, runLatis(t, workDir, "fleet", "renew",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-1", "--token", "99", "--ttl", "5m"), 1)
		assertExitCode(t, runLatis(t, workDir, "fleet", "complete",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-1", "--token", "99"), 1)
		assertExitCode(t, runLatis(t, workDir, "fleet", "release",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-1", "--token", "99"), 1)

		// Default complete commits reserved counters (1 repo, 2 steps, 1 PR).
		compRes := runLatis(t, workDir, "fleet", "complete",
			"--state-dir", stateDir, "--repo", "svc-a", "--step", "w1-runtime-floors", "--owner", "worker-1", "--token", tokStr, "--json=false")
		assertExitCode(t, compRes, 0)
		if !strings.Contains(compRes.stdout, "completed svc-a/w1-runtime-floors") {
			t.Fatalf("unexpected complete stdout: %s", compRes.stdout)
		}
		ckptAfterComp, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckptAfterComp.Usage.ReposMigrated != 1 || ckptAfterComp.Usage.StepsExecuted != 2 || ckptAfterComp.Usage.PRsOpened != 1 || ckptAfterComp.StandalonePRsOpened != 1 {
			t.Fatalf("unexpected checkpoint usage after default complete: usage=%+v standalone=%d", ckptAfterComp.Usage, ckptAfterComp.StandalonePRsOpened)
		}

		// Explicit usage flags on complete commit exact counters rather than reservations.
		claim2Res := runLatis(t, workDir, "fleet", "claim",
			"--state-dir", stateDir, "--repo", "svc-b", "--step", "w1-runtime-floors", "--owner", "worker-1", "--ttl", "2m",
			"--reserve-repos", "1", "--reserve-steps", "3", "--reserve-prs", "0")
		assertExitCode(t, claim2Res, 0)
		var lease2 fleet.TaskLease
		if uErr := json.Unmarshal([]byte(claim2Res.stdout), &lease2); uErr != nil {
			t.Fatal(uErr)
		}
		comp2Res := runLatis(t, workDir, "fleet", "complete",
			"--state-dir", stateDir, "--repo", "svc-b", "--step", "w1-runtime-floors", "--owner", "worker-1",
			"--token", strconv.FormatUint(lease2.FencingToken, 10),
			"--repos-used", "1", "--steps-used", "1", "--prs-used", "0")
		assertExitCode(t, comp2Res, 0)
		ckptAfterComp2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckptAfterComp2.Usage.ReposMigrated != 2 || ckptAfterComp2.Usage.StepsExecuted != 3 || ckptAfterComp2.Usage.PRsOpened != 1 {
			t.Fatalf("unexpected checkpoint usage after explicit complete: %+v", ckptAfterComp2.Usage)
		}

		// Claim and release without committing usage.
		claim3Res := runLatis(t, workDir, "fleet", "claim",
			"--state-dir", stateDir, "--repo", "svc-c", "--step", "w1-runtime-floors", "--owner", "worker-1", "--ttl", "2m")
		assertExitCode(t, claim3Res, 0)
		var lease3 fleet.TaskLease
		if uErr := json.Unmarshal([]byte(claim3Res.stdout), &lease3); uErr != nil {
			t.Fatal(uErr)
		}
		relRes := runLatis(t, workDir, "fleet", "release",
			"--state-dir", stateDir, "--repo", "svc-c", "--step", "w1-runtime-floors", "--owner", "worker-1",
			"--token", strconv.FormatUint(lease3.FencingToken, 10), "--json=false")
		assertExitCode(t, relRes, 0)
		if !strings.Contains(relRes.stdout, "released svc-c/w1-runtime-floors") {
			t.Fatalf("unexpected release stdout: %s", relRes.stdout)
		}
		ckptAfterRel, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckptAfterRel.Usage != ckptAfterComp2.Usage || len(ckptAfterRel.Leases) != 0 {
			t.Fatalf("release must not alter usage or leak leases: usage=%+v leases=%+v", ckptAfterRel.Usage, ckptAfterRel.Leases)
		}
	})

	t.Run("fleet_run_concurrency_cli", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--repos", workDir, "--concurrency", "0"), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--repos", workDir, "--concurrency", "65"), 2)

		repoA := filepath.Join(workDir, "cli-conc-a")
		mustA := initTestGitRepo(t, repoA)
		writeTestFile(t, repoA, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		mustA("add", ".")
		mustA("commit", "-m", "initial")

		repoB := filepath.Join(workDir, "cli-conc-b")
		mustB := initTestGitRepo(t, repoB)
		writeTestFile(t, repoB, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		mustB("add", ".")
		mustB("commit", "-m", "initial")

		stateDir := filepath.Join(workDir, "cli-conc-state")
		fixCmd := `printf 'server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n' > nginx/site.conf`
		res := runLatis(t, workDir, "fleet", "run",
			"--repos", repoA+","+repoB,
			"--state-dir", stateDir,
			"--migrate",
			"--concurrency", "2",
			"--max-retries", "1",
			"--agent-cmd", fixCmd,
		)
		assertExitCode(t, res, 0)
		var rep struct {
			Summary struct {
				Completed     int `json:"completed"`
				Failed        int `json:"failed"`
				LocalBranches int `json:"local_branches"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse concurrent CLI report: %v\n%s", err, res.stdout)
		}
		if rep.Summary.Completed != 2 || rep.Summary.Failed != 0 || rep.Summary.LocalBranches != 2 {
			t.Fatalf("unexpected concurrent CLI summary: %+v", rep.Summary)
		}
	})
}
