package fleet_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
)

type funcRunner struct {
	name string
	fn   func(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error)
}

func (f funcRunner) Name() string { return f.name }

func (f funcRunner) Run(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	return f.fn(ctx, req)
}

func writeRepoFile(t *testing.T, repo, rel, content string) string {
	t.Helper()
	full := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func mustGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, repo, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func initGitRepo(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("mkdir repo %s: %v", dir, err)
	}
	for rel, content := range files {
		writeRepoFile(t, dir, rel, content)
	}
	mustGit(t, dir, "init", "-b", "main")
	mustGit(t, dir, "config", "user.name", "Latis Fleet Test")
	mustGit(t, dir, "config", "user.email", "fleet-test@latis.invalid")
	mustGit(t, dir, "config", "commit.gpgsign", "false")
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "initial commit")
	return dir
}

func installFakeGH(t *testing.T) (counterFile, logFile string) {
	t.Helper()
	binDir := t.TempDir()
	counterFile = filepath.Join(t.TempDir(), "gh-counter")
	logFile = filepath.Join(t.TempDir(), "gh.log")
	script := fmt.Sprintf(`#!/bin/sh
n=0
if [ -f %q ]; then
  n=$(cat %q)
fi
n=$((n + 1))
printf '%%s' "$n" > %q
echo "$*" >> %q
echo "https://github.com/example/fleet/pull/$n"
`, counterFile, counterFile, counterFile, logFile)
	ghPath := filepath.Join(binDir, "gh")
	if err := os.WriteFile(ghPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake gh: %v", err)
	}
	t.Setenv("PATH", binDir+":"+os.Getenv("PATH"))
	return counterFile, logFile
}

func fixedClock(stepSeconds int) func() time.Time {
	base := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	tick := 0
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		ts := base.Add(time.Duration(tick*stepSeconds) * time.Second)
		tick++
		return ts
	}
}

func findRepoCheckpoint(t *testing.T, repos []fleet.RepoCheckpoint, id string) fleet.RepoCheckpoint {
	t.Helper()
	for _, rc := range repos {
		if rc.RepoID == id {
			return rc
		}
	}
	t.Fatalf("repo %q not found in report (%d repos)", id, len(repos))
	return fleet.RepoCheckpoint{}
}

func TestManifestAndDiscoveryResolution(t *testing.T) {
	t.Run("valid_manifest_tags_and_overrides", func(t *testing.T) {
		root := t.TempDir()
		repoAlpha := initGitRepo(t, filepath.Join(root, "repos", "alpha"), map[string]string{
			"README.md": "alpha\n",
		})
		repoBeta := initGitRepo(t, filepath.Join(root, "repos", "beta-svc"), map[string]string{
			"README.md": "beta\n",
		})

		manifestPath := filepath.Join(root, "fleet.json")
		manifestJSON := `{
  "version": "1",
  "name": "payments-fleet",
  "policy": "nsa-hybrid-2026",
  "base_branch": "main",
  "repos": [
    {
      "id": "alpha-edge",
      "path": "./repos/alpha",
      "priority": 10,
      "tags": [" Edge ", "tier-1", "edge"],
      "policy": "quantum-leap-2027",
      "wave": 2,
      "targets": ["nginx/"]
    },
    {
      "path": "repos/beta-svc",
      "priority": 1,
      "tags": ["backend"]
    }
  ]
}`
		if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		m, err := fleet.LoadManifest(manifestPath)
		if err != nil {
			t.Fatalf("LoadManifest: %v", err)
		}
		if m.Version != fleet.ManifestVersion || m.Name != "payments-fleet" || len(m.Repos) != 2 {
			t.Fatalf("unexpected manifest: %+v", m)
		}
		if m.Repos[0].Path != repoAlpha || m.Repos[1].Path != repoBeta {
			t.Fatalf("relative paths not resolved: got %q, %q", m.Repos[0].Path, m.Repos[1].Path)
		}
		if m.Repos[1].ID != "beta-svc" {
			t.Fatalf("expected implicit ID beta-svc, got %q", m.Repos[1].ID)
		}
		if len(m.Repos[0].Tags) != 2 || m.Repos[0].Tags[0] != "edge" || m.Repos[0].Tags[1] != "tier-1" {
			t.Fatalf("expected normalized deduplicated tags [edge tier-1], got %v", m.Repos[0].Tags)
		}

		// Resolve all targets + verify per-repo policy override preserved.
		name, polName, targets, err := fleet.ResolveTargets(fleet.Options{ManifestPath: manifestPath})
		if err != nil {
			t.Fatalf("ResolveTargets: %v", err)
		}
		if name != "payments-fleet" || polName != string(policy.ProfileNSAHybrid2026) || len(targets) != 2 {
			t.Fatalf("unexpected ResolveTargets output: name=%q pol=%q len=%d", name, polName, len(targets))
		}
		if targets[0].Policy != string(policy.ProfileQuantumLeap2027) || targets[1].Policy != string(policy.ProfileNSAHybrid2026) {
			t.Fatalf("unexpected per-repo policies: %+v", targets)
		}

		// --tags filter matches only matching repos.
		_, _, edgeOnly, err := fleet.ResolveTargets(fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"EDGE"},
		})
		if err != nil {
			t.Fatalf("ResolveTargets(tags=EDGE): %v", err)
		}
		if len(edgeOnly) != 1 || edgeOnly[0].ID != "alpha-edge" {
			t.Fatalf("expected only alpha-edge, got %+v", edgeOnly)
		}

		// Non-matching tag returns error.
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{
			ManifestPath: manifestPath,
			Tags:         []string{"nonexistent-tag"},
		}); err == nil {
			t.Fatal("expected error when no repos match tag filter")
		}
	})

	t.Run("repos_dir_discovery_and_explicit_repos_dedup", func(t *testing.T) {
		root := t.TempDir()
		reposDir := filepath.Join(root, "estate")
		svcB := initGitRepo(t, filepath.Join(reposDir, "svc-b"), map[string]string{"README.md": "b\n"})
		svcA := initGitRepo(t, filepath.Join(reposDir, "svc-a"), map[string]string{"README.md": "a\n"})
		// Dot-prefixed git repo and plain non-git dir and regular file must all be skipped.
		initGitRepo(t, filepath.Join(reposDir, ".hidden-repo"), map[string]string{"README.md": "hidden\n"})
		if err := os.MkdirAll(filepath.Join(reposDir, "not-a-repo"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(reposDir, "README.txt"), []byte("ignore\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		extraRepo := initGitRepo(t, filepath.Join(root, "standalone", "svc-c"), map[string]string{"README.md": "c\n"})

		discovered, err := fleet.DiscoverReposDir(reposDir)
		if err != nil {
			t.Fatalf("DiscoverReposDir: %v", err)
		}
		if len(discovered) != 2 || discovered[0].ID != "svc-a" || discovered[1].ID != "svc-b" {
			t.Fatalf("expected sorted [svc-a svc-b], got %+v", discovered)
		}

		// Combine --repos-dir and --repos with an overlapping path (svc-a) -> deduplicated cleanly.
		fleetName, polName, targets, err := fleet.ResolveTargets(fleet.Options{
			ReposDir:  reposDir,
			RepoPaths: []string{svcA, extraRepo, "   "},
		})
		if err != nil {
			t.Fatalf("ResolveTargets combined: %v", err)
		}
		if fleetName != "latis-fleet" || polName != string(policy.ProfileNSAHybrid2026) {
			t.Fatalf("unexpected defaults: name=%q policy=%q", fleetName, polName)
		}
		if len(targets) != 3 || targets[0].Path != svcA || targets[1].Path != svcB || targets[2].Path != extraRepo {
			t.Fatalf("unexpected resolved targets: %+v", targets)
		}

		// Two distinct directories with identical basename trigger duplicate repo ID error.
		dupC := initGitRepo(t, filepath.Join(root, "other", "svc-c"), map[string]string{"README.md": "dup\n"})
		if _, _, _, dupErr := fleet.ResolveTargets(fleet.Options{
			RepoPaths: []string{extraRepo, dupC},
		}); dupErr == nil {
			t.Fatal("expected duplicate repository id error across distinct paths with same basename")
		}
	})

	t.Run("boundary_rejections", func(t *testing.T) {
		root := t.TempDir()
		validRepo := initGitRepo(t, filepath.Join(root, "ok-repo"), map[string]string{"README.md": "ok\n"})

		writeManifest := func(name, body string) string {
			p := filepath.Join(root, name)
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			return p
		}

		manifestCases := []struct {
			name string
			json string
		}{
			{"unsupported_version", fmt.Sprintf(`{"version":"99","repos":[{"id":"ok","path":%q}]}`, validRepo)},
			{"duplicate_ids", fmt.Sprintf(`{"version":"1","repos":[{"id":"dup","path":%q},{"id":"dup","path":%q}]}`, validRepo, validRepo)},
			{"traversal_id_parent", fmt.Sprintf(`{"version":"1","repos":[{"id":"../evil","path":%q}]}`, validRepo)},
			{"traversal_id_slash", fmt.Sprintf(`{"version":"1","repos":[{"id":"a/b","path":%q}]}`, validRepo)},
			{"invalid_manifest_policy", fmt.Sprintf(`{"version":"1","policy":"bogus-policy","repos":[{"id":"ok","path":%q}]}`, validRepo)},
			{"invalid_repo_policy", fmt.Sprintf(`{"version":"1","repos":[{"id":"ok","path":%q,"policy":"bogus-policy"}]}`, validRepo)},
			{"invalid_wave_4", fmt.Sprintf(`{"version":"1","repos":[{"id":"ok","path":%q,"wave":4}]}`, validRepo)},
			{"invalid_wave_negative", fmt.Sprintf(`{"version":"1","repos":[{"id":"ok","path":%q,"wave":-1}]}`, validRepo)},
			{"empty_path", `{"version":"1","repos":[{"id":"ok","path":"   "}]}`},
		}
		for _, tc := range manifestCases {
			t.Run(tc.name, func(t *testing.T) {
				p := writeManifest(tc.name+".json", tc.json)
				if _, err := fleet.LoadManifest(p); err == nil {
					t.Fatalf("LoadManifest(%s): expected error, got nil", tc.name)
				}
			})
		}

		// Directory passed as manifest path must fail (non-regular file).
		if _, err := fleet.LoadManifest(root); err == nil {
			t.Fatal("expected error when manifest path is a directory")
		}

		// Non-existent repo dir in manifest fails in ResolveTargets.
		missingManifest := writeManifest("missing-dir.json", `{"version":"1","repos":[{"id":"missing","path":"./does-not-exist"}]}`)
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{ManifestPath: missingManifest}); err == nil {
			t.Fatal("expected error for non-existent repo directory")
		}

		// Missing --repos-dir fails cleanly.
		if _, err := fleet.DiscoverReposDir(filepath.Join(root, "no-such-dir")); err == nil {
			t.Fatal("expected error for missing repos-dir")
		}

		// Empty inputs fail cleanly.
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{}); err == nil {
			t.Fatal("expected error when no repos are specified")
		}
	})
}

func TestFleetInventoryDiscoverAndDuckDBRollup(t *testing.T) {
	root := t.TempDir()
	stateDir := filepath.Join(root, "fleet-state")

	// Repo 1: Clean PQC-ready repository.
	cleanRepo := initGitRepo(t, filepath.Join(root, "clean-pqc"), map[string]string{
		"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
	})

	// Repo 2: Legacy nginx TLS 1.2 + discovered external TLS endpoint.
	edgeRepo := initGitRepo(t, filepath.Join(root, "edge-nginx"), map[string]string{
		"nginx/edge.conf": strings.Join([]string{
			"server {",
			"  listen 443 ssl;",
			"  server_name api.example.com;",
			"  ssl_protocols TLSv1.2;",
			"  ssl_ecdh_curve prime256v1;",
			"}",
			"",
		}, "\n"),
	})

	// Repo 3: Legacy Go TLS 1.2 + Dockerfile OpenSSL 3.0 pin.
	goRepo := initGitRepo(t, filepath.Join(root, "app-go-runtime"), map[string]string{
		"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
		"go.mod":            "module example.com/app\n\ngo 1.26\n",
		"cmd/server/main.go": strings.Join([]string{
			"package main",
			"",
			"import \"crypto/tls\"",
			"",
			"func tlsConfig() *tls.Config {",
			"\treturn &tls.Config{MinVersion: tls.VersionTLS12}",
			"}",
			"",
		}, "\n"),
	})

	var progress bytes.Buffer
	rep, err := fleet.Run(t.Context(), fleet.Options{
		FleetName:         "acme-estate",
		RepoPaths:         []string{cleanRepo, edgeRepo, goRepo},
		StateDir:          stateDir,
		DiscoverEndpoints: true,
		Version:           "0.2.0-test",
		Progress:          &progress,
		Now:               fixedClock(1),
	})
	if err != nil {
		t.Fatalf("fleet.Run: %v", err)
	}
	if rep.HasFailures() {
		t.Fatalf("expected no failures in inventory run, got summary=%+v", rep.Summary)
	}
	if rep.Summary.TotalRepos != 3 || rep.Summary.Completed != 3 {
		t.Fatalf("expected 3 completed repos, got %+v", rep.Summary)
	}
	if rep.Summary.EndpointsDiscovered < 1 {
		t.Fatalf("expected at least 1 discovered endpoint (api.example.com), got %d", rep.Summary.EndpointsDiscovered)
	}
	if rep.Summary.TotalFindings == 0 {
		t.Fatalf("expected active findings across legacy repos, got %+v", rep.Summary)
	}

	// Verify per-repo CBOMs and SARIFs exist and are valid JSON.
	for _, id := range []string{"clean-pqc", "edge-nginx", "app-go-runtime"} {
		rc := findRepoCheckpoint(t, rep.Repos, id)
		if rc.Scan == nil {
			t.Fatalf("repo %s missing ScanSummary", id)
		}
		cbomPath := filepath.Join(stateDir, "cboms", id+".cbom.json")
		cbomRaw, readErr := os.ReadFile(cbomPath)
		if readErr != nil {
			t.Fatalf("read CBOM %s: %v", cbomPath, readErr)
		}
		var cbomDoc struct {
			BOMFormat string `json:"bomFormat"`
		}
		if unmarshalErr := json.Unmarshal(cbomRaw, &cbomDoc); unmarshalErr != nil || cbomDoc.BOMFormat != "CycloneDX" {
			t.Fatalf("invalid CBOM %s: err=%v format=%q", cbomPath, unmarshalErr, cbomDoc.BOMFormat)
		}

		sarifPath := filepath.Join(stateDir, "sarif", id+".sarif")
		sarifRaw, sarifReadErr := os.ReadFile(sarifPath)
		if sarifReadErr != nil {
			t.Fatalf("read SARIF %s: %v", sarifPath, sarifReadErr)
		}
		var sarifDoc map[string]any
		if unmarshalErr := json.Unmarshal(sarifRaw, &sarifDoc); unmarshalErr != nil {
			t.Fatalf("invalid SARIF %s: %v", sarifPath, unmarshalErr)
		}
	}

	cleanRC := findRepoCheckpoint(t, rep.Repos, "clean-pqc")
	if cleanRC.Scan.ActiveFindings != 0 || cleanRC.PlanSteps != 0 {
		t.Fatalf("expected clean-pqc to have 0 findings and 0 plan steps, got scan=%+v steps=%d", cleanRC.Scan, cleanRC.PlanSteps)
	}
	edgeRC := findRepoCheckpoint(t, rep.Repos, "edge-nginx")
	if edgeRC.Probe == nil || edgeRC.Probe.EndpointsDiscovered < 1 {
		t.Fatalf("expected edge-nginx discovered endpoints >= 1, got %+v", edgeRC.Probe)
	}
	goRC := findRepoCheckpoint(t, rep.Repos, "app-go-runtime")
	if goRC.PlanSteps < 2 || goRC.WaveCounts[1] < 1 || goRC.WaveCounts[2] < 1 {
		t.Fatalf("expected app-go-runtime to plan Wave 1 and Wave 2 steps, got steps=%d waves=%v", goRC.PlanSteps, goRC.WaveCounts)
	}

	// Verify DuckDB estate rollup artifacts and summary.
	if rep.Rollup == nil || rep.Rollup.Summary == nil {
		t.Fatalf("expected non-nil estate rollup, got %+v", rep.Rollup)
	}
	if rep.Rollup.Summary.TotalRepos != 3 {
		t.Fatalf("rep.Rollup.Summary.TotalRepos = %d, want 3", rep.Rollup.Summary.TotalRepos)
	}
	if rep.Rollup.Summary.TotalAssets == 0 || len(rep.Rollup.CBOMFiles) != 3 {
		t.Fatalf("unexpected rollup totals: assets=%d cboms=%v", rep.Rollup.Summary.TotalAssets, rep.Rollup.CBOMFiles)
	}
	ndjsonBytes, err := os.ReadFile(filepath.Join(stateDir, "estate-assets.ndjson"))
	if err != nil || len(bytes.TrimSpace(ndjsonBytes)) == 0 {
		t.Fatalf("expected non-empty estate-assets.ndjson: err=%v len=%d", err, len(ndjsonBytes))
	}
	sqlBytes, err := os.ReadFile(filepath.Join(stateDir, "estate.sql"))
	if err != nil || !strings.Contains(string(sqlBytes), "estate-assets.ndjson") {
		t.Fatalf("expected DuckDB estate.sql referencing estate-assets.ndjson: err=%v content=%s", err, string(sqlBytes))
	}
	summaryBytes, err := os.ReadFile(filepath.Join(stateDir, "estate-summary.json"))
	if err != nil {
		t.Fatalf("read estate-summary.json: %v", err)
	}
	var diskSummary struct {
		TotalRepos  int `json:"total_repos"`
		TotalAssets int `json:"total_assets"`
	}
	if unmarshalErr := json.Unmarshal(summaryBytes, &diskSummary); unmarshalErr != nil {
		t.Fatalf("parse estate-summary.json: %v", unmarshalErr)
	}
	if diskSummary.TotalRepos != 3 || diskSummary.TotalAssets != rep.Rollup.Summary.TotalAssets {
		t.Fatalf("disk estate-summary.json mismatch: disk=%+v report=%+v", diskSummary, rep.Rollup.Summary)
	}

	// Status(stateDir) must match Run summary and rollup.
	statusRep, err := fleet.Status(stateDir)
	if err != nil {
		t.Fatalf("fleet.Status: %v", err)
	}
	if statusRep.FleetName != rep.FleetName ||
		statusRep.Summary.TotalRepos != rep.Summary.TotalRepos ||
		statusRep.Summary.Completed != rep.Summary.Completed ||
		statusRep.Summary.TotalFindings != rep.Summary.TotalFindings ||
		statusRep.Summary.EndpointsDiscovered != rep.Summary.EndpointsDiscovered ||
		statusRep.Rollup == nil || statusRep.Rollup.Summary == nil ||
		statusRep.Rollup.Summary.TotalRepos != 3 {
		t.Fatalf("Status mismatch vs Run:\nstatus=%+v\nrun=%+v", statusRep.Summary, rep.Summary)
	}

	// RenderMarkdown and RenderPRsMarkdown output assertions.
	md := fleet.RenderMarkdown(rep)
	for _, want := range []string{
		"# Latis Fleet Report (inventory)",
		"acme-estate",
		"DuckDB estate SQL",
		"estate.sql",
		"`clean-pqc`",
		"`edge-nginx`",
		"`app-go-runtime`",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("RenderMarkdown missing %q:\n%s", want, md)
		}
	}
	if emptyPRMD := fleet.RenderPRsMarkdown(nil); !strings.Contains(emptyPRMD, "No tracked branches or pull requests.") {
		t.Fatalf("unexpected empty RenderPRsMarkdown: %q", emptyPRMD)
	}
	prMD := fleet.RenderPRsMarkdown([]fleet.TrackedPR{
		{
			Key:        "edge-nginx/w2-tls-proxy",
			RepoID:     "edge-nginx",
			StepID:     "w2-tls-proxy",
			Wave:       2,
			Branch:     "pqc/w2-tls-proxy",
			BaseBranch: "main",
			CommitSHA:  "0123456789abcdef",
			Status:     fleet.PRStatusLocalBranch,
		},
		{
			Key:        "app-go-runtime/w1-runtime-floors",
			RepoID:     "app-go-runtime",
			StepID:     "w1-runtime-floors",
			Wave:       1,
			Branch:     "pqc/w1-runtime-floors",
			BaseBranch: "main",
			PRURL:      "https://github.com/example/fleet/pull/42",
			Status:     fleet.PRStatusOpened,
		},
	})
	for _, want := range []string{
		"| Repo | Wave | Step | Branch -> Base | Status | PR / Commit |",
		"`app-go-runtime`",
		"https://github.com/example/fleet/pull/42",
		"`01234567`",
	} {
		if !strings.Contains(prMD, want) {
			t.Fatalf("RenderPRsMarkdown missing %q:\n%s", want, prMD)
		}
	}
	if strings.Index(prMD, "`app-go-runtime`") > strings.Index(prMD, "`edge-nginx`") {
		t.Fatalf("expected RenderPRsMarkdown sorted by RepoID:\n%s", prMD)
	}
}

func TestFleetWaveBudgetDeferralAndResumableCheckpoints(t *testing.T) {
	t.Run("priority_wave_step_budget_resume_and_head_invalidation", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")

		repoA := initGitRepo(t, filepath.Join(root, "repo-a"), map[string]string{
			"deploy/Dockerfile": "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n",
			"nginx/site.conf":   "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repoB := initGitRepo(t, filepath.Join(root, "repo-b"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repoC := initGitRepo(t, filepath.Join(root, "repo-c"), map[string]string{
			"etc/ssh/sshd_config": strings.Join([]string{
				"KexAlgorithms curve25519-sha256",
				"HostKeyAlgorithms ecdsa-sha2-nistp384",
				"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
				"",
			}, "\n"),
		})

		manifestPath := filepath.Join(root, "fleet.json")
		manifest := fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "wave-budget-fleet",
			Policy:     string(policy.ProfileNSAHybrid2026),
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "repo-a", Path: repoA, Priority: 0},
				{ID: "repo-b", Path: repoB, Priority: 10},
				{ID: "repo-c", Path: repoC, Priority: 0},
			},
		}
		rawManifest, err := json.MarshalIndent(manifest, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(manifestPath, rawManifest, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}

		var mu sync.Mutex
		calls := []string{}
		resetCalls := func() []string {
			mu.Lock()
			defer mu.Unlock()
			out := append([]string{}, calls...)
			calls = nil
			return out
		}

		runner := funcRunner{
			name: "fake-fleet-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				mu.Lock()
				calls = append(calls, req.Step.ID)
				mu.Unlock()
				switch req.Step.ID {
				case "w1-runtime-floors":
					writeRepoFile(t, req.RepoRoot, "deploy/Dockerfile", "FROM alpine:3.22\nRUN apk add openssl=3.5.0-r0\n")
				case "w2-tls-proxy":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				case "w2-ssh-kex":
					writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", strings.Join([]string{
						"KexAlgorithms mlkem768x25519-sha256",
						"HostKeyAlgorithms ecdsa-sha2-nistp384",
						"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
						"",
					}, "\n"))
				default:
					return migrate.AgentResponse{}, fmt.Errorf("unexpected step %q", req.Step.ID)
				}
				return migrate.AgentResponse{Output: "fixed " + req.Step.ID}, nil
			},
		}

		// Pass 1: MaxSteps=1 -> Priority=10 repo-b executes first and completes; repo-a and repo-c are budget-deferred.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1 fleet.Run: %v", err)
		}
		if rep1.HasFailures() {
			t.Fatalf("Pass 1 budget deferral must not be treated as failure: %+v", rep1.Summary)
		}
		if rep1.Usage.StepsExecuted != 1 || rep1.Usage.ReposMigrated != 1 || rep1.Usage.ReposDeferred != 2 {
			t.Fatalf("Pass 1 unexpected budget usage: %+v", rep1.Usage)
		}
		if findRepoCheckpoint(t, rep1.Repos, "repo-b").Status != fleet.RepoCompleted {
			t.Fatalf("Pass 1 expected Priority=10 repo-b completed, got %+v", rep1.Repos)
		}
		if findRepoCheckpoint(t, rep1.Repos, "repo-a").Status != fleet.RepoBudgetDeferred ||
			findRepoCheckpoint(t, rep1.Repos, "repo-c").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 1 expected repo-a and repo-c budget_deferred, got %+v", rep1.Repos)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 1 || gotCalls[0] != "w2-tls-proxy" {
			t.Fatalf("Pass 1 fixer calls = %v, want [w2-tls-proxy]", gotCalls)
		}

		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 1 LoadCheckpoint: %v", err)
		}
		if invErr := ckpt1.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 1 ValidateInvariants: %v", invErr)
		}
		prB, ok := ckpt1.PRs[fleet.PRKey("repo-b", "w2-tls-proxy")]
		if !ok || prB.Status != fleet.PRStatusLocalBranch || prB.CommitSHA == "" || prB.VerifiedTreeSHA == "" {
			t.Fatalf("Pass 1 expected tracked local_branch PR for repo-b, got ok=%v pr=%+v", ok, prB)
		}

		// Pass 2: Resume with MaxWave=1, MaxSteps=2 -> repo-b skipped from cache, repo-a runs Wave 1 and defers Wave 2, repo-c defers Wave 2.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxWave: 1, MaxSteps: 2},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 2 fleet.Run: %v", err)
		}
		if rep2.HasFailures() || !rep2.Resumed {
			t.Fatalf("Pass 2 unexpected failure/resume state: resumed=%v summary=%+v", rep2.Resumed, rep2.Summary)
		}
		rcB2 := findRepoCheckpoint(t, rep2.Repos, "repo-b")
		if !rcB2.ResumedFromCache || rcB2.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 2 expected repo-b ResumedFromCache=true, got %+v", rcB2)
		}
		rcA2 := findRepoCheckpoint(t, rep2.Repos, "repo-a")
		if rcA2.Status != fleet.RepoBudgetDeferred || rcA2.Migrate == nil || rcA2.Migrate.StepsVerified != 1 {
			t.Fatalf("Pass 2 expected repo-a Wave 1 verified and Wave 2 deferred, got %+v", rcA2)
		}
		if findRepoCheckpoint(t, rep2.Repos, "repo-c").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 2 expected repo-c deferred under MaxWave=1, got %+v", rep2.Repos)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 1 || gotCalls[0] != "w1-runtime-floors" {
			t.Fatalf("Pass 2 expected ONLY repo-a w1-runtime-floors call (repo-b must not re-run), got %v", gotCalls)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 2 LoadCheckpoint: %v", err)
		}
		if invErr := ckpt2.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 2 ValidateInvariants: %v", invErr)
		}
		if _, hasW1 := ckpt2.PRs[fleet.PRKey("repo-a", "w1-runtime-floors")]; !hasW1 {
			t.Fatalf("Pass 2 expected tracked PR for repo-a/w1-runtime-floors, got %+v", ckpt2.PRs)
		}

		// Pass 3: Resume with MaxWave=2 -> repo-b cached, repo-a skips already-verified Wave 1 and stacks Wave 2 on top, repo-c completes Wave 2.
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxWave: 2},
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 3 fleet.Run: %v", err)
		}
		if rep3.HasFailures() || rep3.Summary.Completed != 3 || rep3.Summary.BudgetDeferred != 0 {
			t.Fatalf("Pass 3 expected all 3 repos completed, got %+v", rep3.Summary)
		}
		if gotCalls := resetCalls(); len(gotCalls) != 2 {
			t.Fatalf("Pass 3 expected exactly 2 fixer calls (repo-a w2-tls-proxy + repo-c w2-ssh-kex, skipping repo-a w1 and repo-b), got %v", gotCalls)
		} else {
			for _, stepCalled := range gotCalls {
				if stepCalled == "w1-runtime-floors" {
					t.Fatalf("Pass 3 re-ran already-verified Wave 1 step: %v", gotCalls)
				}
			}
		}

		// Verify git stacking in repo-a: pqc/w2-tls-proxy parent commit MUST equal pqc/w1-runtime-floors.
		w1SHA := mustGit(t, repoA, "rev-parse", "pqc/w1-runtime-floors")
		w2ParentSHA := mustGit(t, repoA, "rev-parse", "pqc/w2-tls-proxy^")
		if w1SHA != w2ParentSHA {
			t.Fatalf("repo-a Wave 2 branch not stacked cleanly on Wave 1: w1=%s w2^=%s", w1SHA, w2ParentSHA)
		}
		if len(rep3.PRs) != 4 {
			t.Fatalf("Pass 3 expected 4 tracked PRs total, got %d (%+v)", len(rep3.PRs), rep3.PRs)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("Pass 3 LoadCheckpoint: %v", err)
		}
		if invErr := ckpt3.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 3 ValidateInvariants: %v", invErr)
		}

		// Pass 4: Advancing git HEAD on repo-b invalidates CanSkipRepo on --resume.
		oldHeadB := mustGit(t, repoB, "rev-parse", "HEAD")
		writeRepoFile(t, repoB, "README.md", "updated docs\n")
		mustGit(t, repoB, "add", "README.md")
		mustGit(t, repoB, "commit", "-m", "docs update")
		newHeadB := mustGit(t, repoB, "rev-parse", "HEAD")
		if newHeadB == oldHeadB {
			t.Fatal("expected repo-b HEAD to advance")
		}
		if ckpt3.CanSkipRepo("repo-b", newHeadB, string(policy.ProfileNSAHybrid2026), stateDir, true) {
			t.Fatal("CanSkipRepo must return false when git HEAD changed")
		}
		if !ckpt3.CanSkipRepo("repo-b", oldHeadB, string(policy.ProfileNSAHybrid2026), stateDir, true) {
			t.Fatal("CanSkipRepo should return true for matching unchanged HEAD")
		}
		if ckpt3.CanSkipRepo("repo-b", oldHeadB, string(policy.ProfileQuantumLeap2027), stateDir, true) {
			t.Fatal("CanSkipRepo must return false when policy changed")
		}

		rep4, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			MaxRetries:   1,
			Runner:       runner,
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 4 fleet.Run: %v", err)
		}
		if findRepoCheckpoint(t, rep4.Repos, "repo-b").ResumedFromCache {
			t.Fatal("Pass 4 expected repo-b ResumedFromCache=false after HEAD change")
		}
		if findRepoCheckpoint(t, rep4.Repos, "repo-b").HeadSHA != newHeadB {
			t.Fatalf("Pass 4 expected repo-b HeadSHA updated to %s, got %s", newHeadB, findRepoCheckpoint(t, rep4.Repos, "repo-b").HeadSHA)
		}
		if !findRepoCheckpoint(t, rep4.Repos, "repo-a").ResumedFromCache || !findRepoCheckpoint(t, rep4.Repos, "repo-c").ResumedFromCache {
			t.Fatalf("Pass 4 expected unchanged repo-a and repo-c resumed from cache: %+v", rep4.Repos)
		}
	})

	t.Run("max_repos_deferral", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		repo1 := initGitRepo(t, filepath.Join(root, "svc-1"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repo2 := initGitRepo(t, filepath.Join(root, "svc-2"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "nginx-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo1, repo2},
			StateDir:   stateDir,
			Migrate:    true,
			Budget:     fleet.Budget{MaxRepos: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run(MaxRepos=1): %v", err)
		}
		if rep.HasFailures() {
			t.Fatalf("MaxRepos deferral must not fail run: %+v", rep.Summary)
		}
		if rep.Usage.ReposMigrated != 1 || rep.Usage.ReposDeferred != 1 || rep.Summary.Completed != 1 || rep.Summary.BudgetDeferred != 1 {
			t.Fatalf("unexpected MaxRepos summary/usage: summary=%+v usage=%+v", rep.Summary, rep.Usage)
		}
	})

	t.Run("max_open_prs_deferral_and_lowered_budget_on_resume", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state")
		ghCounter, ghLog := installFakeGH(t)

		repo1 := initGitRepo(t, filepath.Join(root, "pr-repo-1"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repo2 := initGitRepo(t, filepath.Join(root, "pr-repo-2"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		repo3 := initGitRepo(t, filepath.Join(root, "pr-repo-3"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "pr-nginx-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}

		// Pass 1: OpenPRs with MaxOpenPRs=2 across 2 repos -> both open PRs (CountOpenedPRs == 2).
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo1, repo2},
			StateDir:   stateDir,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 1 OpenPRs: %v", err)
		}
		if rep1.HasFailures() || rep1.Usage.PRsOpened != 2 || rep1.Summary.OpenedPRs != 2 {
			t.Fatalf("Pass 1 expected 2 opened PRs, got usage=%+v summary=%+v", rep1.Usage, rep1.Summary)
		}

		// Pass 2: Resume with 3rd repo AND lowered MaxOpenPRs=1 (below existing 2 tracked opened PRs).
		// Cumulative CountOpenedPRs()==2 >= MaxOpenPRs(1) MUST defer pr-repo-3 immediately without opening a 3rd PR!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo1, repo2, repo3},
			StateDir:   stateDir,
			Resume:     true,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        fixedClock(1),
		})
		if err != nil {
			t.Fatalf("Pass 2 lowered MaxOpenPRs resume: %v", err)
		}
		if rep2.HasFailures() {
			t.Fatalf("Pass 2 deferral must not fail run: %+v", rep2.Summary)
		}
		if rep2.Usage.PRsOpened != 0 || rep2.Summary.OpenedPRs != 2 || rep2.Summary.BudgetDeferred != 1 {
			t.Fatalf("Pass 2 expected 0 newly opened PRs and 1 deferred repo, got usage=%+v summary=%+v", rep2.Usage, rep2.Summary)
		}
		if findRepoCheckpoint(t, rep2.Repos, "pr-repo-3").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("expected pr-repo-3 deferred by lowered MaxOpenPRs, got %+v", findRepoCheckpoint(t, rep2.Repos, "pr-repo-3"))
		}

		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint after lowered MaxOpenPRs: %v", err)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants after lowered MaxOpenPRs: %v", invErr)
		}
		if ckpt.CountOpenedPRs() != 2 {
			t.Fatalf("CountOpenedPRs = %d, want 2", ckpt.CountOpenedPRs())
		}

		// Verify fake gh was invoked exactly twice total (never for deferred pr-repo-3).
		counterRaw, err := os.ReadFile(ghCounter)
		if err != nil {
			t.Fatalf("read gh-counter: %v", err)
		}
		if strings.TrimSpace(string(counterRaw)) != "2" {
			t.Fatalf("expected exactly 2 gh invocations, got counter=%q", strings.TrimSpace(string(counterRaw)))
		}
		ghLogRaw, err := os.ReadFile(ghLog)
		if err != nil {
			t.Fatalf("read gh.log: %v", err)
		}
		if got := strings.Count(string(ghLogRaw), "pr create --base main --head pqc/w2-tls-proxy"); got != 2 {
			t.Fatalf("expected 2 gh pr create entries in gh.log, got %d:\n%s", got, string(ghLogRaw))
		}
	})
}

func TestFleetCheckpointSymlinkConfinementAndInvariants(t *testing.T) {
	t.Run("symlinked_state_dir_rejected", func(t *testing.T) {
		root := t.TempDir()
		outsideDir := t.TempDir()
		realInWorkspace := filepath.Join(root, "real-state")
		if err := os.MkdirAll(realInWorkspace, 0o750); err != nil {
			t.Fatal(err)
		}
		repo := initGitRepo(t, filepath.Join(root, "repo"), map[string]string{
			"README.md": "hello\n",
		})

		ckpt := fleet.NewCheckpoint("sym-test", string(policy.ProfileNSAHybrid2026), "", fleet.Budget{}, time.Now())

		for _, tc := range []struct {
			name   string
			target string
		}{
			{"outside_dir_symlink", outsideDir},
			{"in_workspace_symlink", realInWorkspace},
		} {
			t.Run(tc.name, func(t *testing.T) {
				linkStateDir := filepath.Join(root, tc.name)
				if err := os.Symlink(tc.target, linkStateDir); err != nil {
					t.Fatalf("symlink %s: %v", linkStateDir, err)
				}
				if _, err := fleet.LoadCheckpoint(linkStateDir); err == nil {
					t.Fatalf("LoadCheckpoint(%s): expected symlink rejection", tc.name)
				}
				if err := ckpt.Save(linkStateDir); err == nil {
					t.Fatalf("Save(%s): expected symlink rejection", tc.name)
				}
				if _, err := fleet.Run(t.Context(), fleet.Options{
					RepoPaths: []string{repo},
					StateDir:  linkStateDir,
				}); err == nil {
					t.Fatalf("Run(%s): expected symlink rejection", tc.name)
				}
			})
		}
	})

	t.Run("symlinked_checkpoint_json_in_dir_and_outside_rejected", func(t *testing.T) {
		validCkpt := fleet.NewCheckpoint("sym-ckpt", string(policy.ProfileNSAHybrid2026), "", fleet.Budget{}, time.Now())

		// Case 1: In-dir symlink checkpoint.json -> other.json (strictly exercises root.Lstat + Mode().IsRegular()).
		inDirState := filepath.Join(t.TempDir(), "state")
		if err := validCkpt.Save(inDirState); err != nil {
			t.Fatalf("seed Save: %v", err)
		}
		origPath := filepath.Join(inDirState, "checkpoint.json")
		otherPath := filepath.Join(inDirState, "other.json")
		if err := os.Rename(origPath, otherPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other.json", origPath); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.LoadCheckpoint(inDirState); err == nil {
			t.Fatal("LoadCheckpoint must reject in-dir symlink checkpoint.json -> other.json")
		}
		if err := validCkpt.Save(inDirState); err == nil {
			t.Fatal("Save must reject in-dir symlink checkpoint.json -> other.json")
		}

		// Case 2: Outside-dir symlink checkpoint.json -> outside/checkpoint.json.
		outsideDir := t.TempDir()
		if err := validCkpt.Save(outsideDir); err != nil {
			t.Fatalf("seed outside Save: %v", err)
		}
		outState := filepath.Join(t.TempDir(), "state-out")
		if err := os.MkdirAll(outState, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(outsideDir, "checkpoint.json"), filepath.Join(outState, "checkpoint.json")); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.LoadCheckpoint(outState); err == nil {
			t.Fatal("LoadCheckpoint must reject outside symlink checkpoint.json")
		}
		if err := validCkpt.Save(outState); err == nil {
			t.Fatal("Save must reject outside symlink checkpoint.json")
		}
	})

	t.Run("symlinked_cboms_subdir_rejected_by_run", func(t *testing.T) {
		root := t.TempDir()
		repo := initGitRepo(t, filepath.Join(root, "repo"), map[string]string{
			"nginx/pqc.conf": "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n",
		})
		for _, tc := range []struct {
			name        string
			inStateLink bool
		}{
			{"cboms_symlink_outside", false},
			{"cboms_symlink_inside", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stateDir := filepath.Join(root, "state-"+tc.name)
				if err := os.MkdirAll(stateDir, 0o750); err != nil {
					t.Fatal(err)
				}
				targetDir := t.TempDir()
				if tc.inStateLink {
					targetDir = filepath.Join(stateDir, "real-cboms")
					if err := os.MkdirAll(targetDir, 0o750); err != nil {
						t.Fatal(err)
					}
					targetDir = "real-cboms"
				}
				if err := os.Symlink(targetDir, filepath.Join(stateDir, "cboms")); err != nil {
					t.Fatal(err)
				}
				if _, err := fleet.Run(t.Context(), fleet.Options{
					RepoPaths: []string{repo},
					StateDir:  stateDir,
				}); err == nil {
					t.Fatalf("Run(%s): expected symlinked cboms subdir to be rejected", tc.name)
				}
			})
		}
	})

	t.Run("missing_checkpoint_returns_err_not_exist", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "does-not-exist")
		if _, err := fleet.LoadCheckpoint(missingDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("LoadCheckpoint(missing dir) err = %v, want os.ErrNotExist", err)
		}
		emptyDir := t.TempDir()
		if _, err := fleet.LoadCheckpoint(emptyDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("LoadCheckpoint(empty dir) err = %v, want os.ErrNotExist", err)
		}
	})

	t.Run("validators_and_invariants_exhaustive", func(t *testing.T) {
		// RepoStatus.IsValid
		for _, st := range []fleet.RepoStatus{
			fleet.RepoPending, fleet.RepoCompleted, fleet.RepoBudgetDeferred, fleet.RepoPlateau, fleet.RepoFailed,
		} {
			if !st.IsValid() {
				t.Fatalf("expected valid RepoStatus %q", st)
			}
		}
		if fleet.RepoStatus("").IsValid() || fleet.RepoStatus("unknown").IsValid() {
			t.Fatal("expected invalid RepoStatus to return false")
		}

		// PRStatus.IsValid
		for _, st := range []fleet.PRStatus{
			fleet.PRStatusLocalBranch, fleet.PRStatusOpened, fleet.PRStatusMerged, fleet.PRStatusClosed,
		} {
			if !st.IsValid() {
				t.Fatalf("expected valid PRStatus %q", st)
			}
		}
		if fleet.PRStatus("").IsValid() || fleet.PRStatus("draft").IsValid() {
			t.Fatal("expected invalid PRStatus to return false")
		}

		// Budget.Validate
		if err := (fleet.Budget{MaxWave: 0, MaxRepos: 0, MaxSteps: 0, MaxOpenPRs: 0}).Validate(); err != nil {
			t.Fatalf("zero budget should be valid: %v", err)
		}
		if err := (fleet.Budget{MaxWave: 3, MaxRepos: 2, MaxSteps: 5, MaxOpenPRs: 1}).Validate(); err != nil {
			t.Fatalf("bounded budget should be valid: %v", err)
		}
		for _, bad := range []fleet.Budget{
			{MaxWave: -1},
			{MaxWave: 4},
			{MaxRepos: -1},
			{MaxSteps: -1},
			{MaxOpenPRs: -1},
		} {
			if err := bad.Validate(); err == nil {
				t.Fatalf("expected Budget %+v to fail validation", bad)
			}
		}

		// ValidateRepoID
		for _, good := range []string{"a", "svc-api_01.prod", "Repo_2.0"} {
			if err := fleet.ValidateRepoID(good); err != nil {
				t.Fatalf("ValidateRepoID(%q) unexpected error: %v", good, err)
			}
		}
		for _, bad := range []string{"", " ", " a", "a ", ".", "..", "a..b", "../evil", "a/b", `a\b`, "a\x00b"} {
			if err := fleet.ValidateRepoID(bad); err == nil {
				t.Fatalf("ValidateRepoID(%q) expected error, got nil", bad)
			}
		}

		// Checkpoint.ValidateInvariants negative cases.
		var nilCkpt *fleet.Checkpoint
		if err := nilCkpt.ValidateInvariants(); err == nil {
			t.Fatal("nil Checkpoint must fail ValidateInvariants")
		}

		baseCkpt := func() *fleet.Checkpoint {
			c := fleet.NewCheckpoint("inv", string(policy.ProfileNSAHybrid2026), "/tmp/state", fleet.Budget{MaxWave: 3, MaxRepos: 2, MaxSteps: 2, MaxOpenPRs: 2}, time.Now())
			c.Repos["svc-a"] = fleet.RepoCheckpoint{
				RepoID: "svc-a",
				Status: fleet.RepoCompleted,
				Scan:   &fleet.ScanSummary{FilesScanned: 2, ActiveFindings: 1, ErrorFindings: 1, AssetsCount: 1},
				Probe:  &fleet.ProbeSummary{EndpointsDiscovered: 1},
				Migrate: &fleet.MigrateSummary{
					StepsTotal:    1,
					StepsVerified: 1,
				},
			}
			c.PRs["svc-a/w2-tls-proxy"] = fleet.TrackedPR{
				Key:    "svc-a/w2-tls-proxy",
				RepoID: "svc-a",
				StepID: "w2-tls-proxy",
				Wave:   2,
				Status: fleet.PRStatusLocalBranch,
			}
			return c
		}
		if err := baseCkpt().ValidateInvariants(); err != nil {
			t.Fatalf("valid base checkpoint failed ValidateInvariants: %v", err)
		}

		mutations := []struct {
			name   string
			mutate func(*fleet.Checkpoint)
		}{
			{"bad_version", func(c *fleet.Checkpoint) { c.Version = "99" }},
			{"bad_budget", func(c *fleet.Checkpoint) { c.Budget.MaxWave = 4 }},
			{"neg_usage", func(c *fleet.Checkpoint) { c.Usage.StepsExecuted = -1 }},
			{"exceed_max_repos", func(c *fleet.Checkpoint) { c.Usage.ReposMigrated = 3 }},
			{"exceed_max_steps", func(c *fleet.Checkpoint) { c.Usage.StepsExecuted = 3 }},
			{"exceed_max_open_prs", func(c *fleet.Checkpoint) { c.Usage.PRsOpened = 3 }},
			{"bad_repo_key", func(c *fleet.Checkpoint) { c.Repos["../bad"] = fleet.RepoCheckpoint{Status: fleet.RepoPending} }},
			{"mismatched_repo_id", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.RepoID = "svc-other"
				c.Repos["svc-a"] = rc
			}},
			{"bad_repo_status", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Status = "invalid"
				c.Repos["svc-a"] = rc
			}},
			{"neg_plan_steps", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.PlanSteps = -1
				c.Repos["svc-a"] = rc
			}},
			{"error_exceeds_active", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Scan = &fleet.ScanSummary{ActiveFindings: 1, ErrorFindings: 2}
				c.Repos["svc-a"] = rc
			}},
			{"neg_scan_counter", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Scan = &fleet.ScanSummary{FilesScanned: -1}
				c.Repos["svc-a"] = rc
			}},
			{"neg_probe_counter", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Probe = &fleet.ProbeSummary{Unreachable: -1}
				c.Repos["svc-a"] = rc
			}},
			{"neg_migrate_counter", func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Migrate = &fleet.MigrateSummary{StepsFailed: -1}
				c.Repos["svc-a"] = rc
			}},
			{"untrimmed_pr_key", func(c *fleet.Checkpoint) {
				c.PRs[" svc-a/w2-tls-proxy "] = c.PRs["svc-a/w2-tls-proxy"]
			}},
			{"mismatched_pr_map_key", func(c *fleet.Checkpoint) {
				c.PRs["wrong/w2-tls-proxy"] = c.PRs["svc-a/w2-tls-proxy"]
			}},
			{"mismatched_pr_entry_key", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Key = "other/key"
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
			{"invalid_pr_wave", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Wave = 4
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
			{"invalid_pr_status", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Status = "bogus"
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
			{"opened_without_url", func(c *fleet.Checkpoint) {
				pr := c.PRs["svc-a/w2-tls-proxy"]
				pr.Status = fleet.PRStatusOpened
				pr.PRURL = ""
				c.PRs["svc-a/w2-tls-proxy"] = pr
			}},
		}
		for _, tc := range mutations {
			t.Run("invariant_"+tc.name, func(t *testing.T) {
				c := baseCkpt()
				tc.mutate(c)
				if err := c.ValidateInvariants(); err == nil {
					t.Fatalf("mutation %s: expected ValidateInvariants error, got nil", tc.name)
				}
			})
		}
	})

	t.Run("list_prs_filtering", func(t *testing.T) {
		stateDir := filepath.Join(t.TempDir(), "state")
		ckpt := fleet.NewCheckpoint("pr-list", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, time.Now())
		entries := []fleet.TrackedPR{
			{RepoID: "repo-b", StepID: "w2-tls-proxy", Wave: 2, Branch: "pqc/w2-tls-proxy", BaseBranch: "main", Status: fleet.PRStatusLocalBranch},
			{RepoID: "repo-a", StepID: "w1-runtime-floors", Wave: 1, Branch: "pqc/w1-runtime-floors", BaseBranch: "main", PRURL: "https://github.com/ex/a/pull/1", Status: fleet.PRStatusOpened},
			{RepoID: "repo-a", StepID: "w2-tls-proxy", Wave: 2, Branch: "pqc/w2-tls-proxy", BaseBranch: "pqc/w1-runtime-floors", PRURL: "https://github.com/ex/a/pull/2", Status: fleet.PRStatusMerged},
			{RepoID: "repo-c", StepID: "w2-ssh-kex", Wave: 2, Branch: "pqc/w2-ssh-kex", BaseBranch: "main", Status: fleet.PRStatusClosed},
		}
		for _, e := range entries {
			if _, err := ckpt.UpsertPR(e); err != nil {
				t.Fatalf("UpsertPR(%+v): %v", e, err)
			}
		}
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatalf("Save: %v", err)
		}

		allPRs, err := fleet.ListPRs(stateDir, "all")
		if err != nil || len(allPRs) != 4 {
			t.Fatalf("ListPRs(all): err=%v len=%d", err, len(allPRs))
		}
		if allPRs[0].RepoID != "repo-a" || allPRs[0].Wave != 1 || allPRs[3].RepoID != "repo-c" {
			t.Fatalf("ListPRs(all) not sorted deterministically: %+v", allPRs)
		}

		localPRs, err := fleet.ListPRs(stateDir, "local_branch")
		if err != nil || len(localPRs) != 1 || localPRs[0].RepoID != "repo-b" {
			t.Fatalf("ListPRs(local_branch): err=%v prs=%+v", err, localPRs)
		}
		openedPRs, err := fleet.ListPRs(stateDir, "opened")
		if err != nil || len(openedPRs) != 1 || openedPRs[0].StepID != "w1-runtime-floors" {
			t.Fatalf("ListPRs(opened): err=%v prs=%+v", err, openedPRs)
		}
		mergedPRs, err := fleet.ListPRs(stateDir, "merged")
		if err != nil || len(mergedPRs) != 1 || mergedPRs[0].StepID != "w2-tls-proxy" {
			t.Fatalf("ListPRs(merged): err=%v prs=%+v", err, mergedPRs)
		}
		closedPRs, err := fleet.ListPRs(stateDir, "closed")
		if err != nil || len(closedPRs) != 1 || closedPRs[0].RepoID != "repo-c" {
			t.Fatalf("ListPRs(closed): err=%v prs=%+v", err, closedPRs)
		}
		if _, err := fleet.ListPRs(stateDir, "bogus"); err == nil {
			t.Fatal("ListPRs(bogus): expected error, got nil")
		}
	})
}

func TestFleetFailureAndPlateauIsolation(t *testing.T) {
	setupRepos := func(t *testing.T) (string, string, func(context.Context, migrate.AgentRequest) (migrate.AgentResponse, error), *[]string) {
		t.Helper()
		root := t.TempDir()
		brokenRepo := initGitRepo(t, filepath.Join(root, "alpha-broken"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		goodRepo := initGitRepo(t, filepath.Join(root, "beta-good"), map[string]string{
			"etc/ssh/sshd_config": strings.Join([]string{
				"KexAlgorithms curve25519-sha256",
				"HostKeyAlgorithms ecdsa-sha2-nistp384",
				"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
				"",
			}, "\n"),
		})
		manifestPath := filepath.Join(root, "fleet.json")
		m := fleet.Manifest{
			Version:    fleet.ManifestVersion,
			Name:       "isolation-fleet",
			BaseBranch: "main",
			Repos: []fleet.RepoTarget{
				{ID: "alpha-broken", Path: brokenRepo, Priority: 10},
				{ID: "beta-good", Path: goodRepo, Priority: 1},
			},
		}
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(manifestPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}

		var called []string
		fn := func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			called = append(called, req.Step.ID)
			switch req.Step.ID {
			case "w2-tls-proxy":
				// Stubborn fixer leaves legacy TLS 1.2 untouched -> triggers deterministic plateau.
				return migrate.AgentResponse{Output: "no-op"}, nil
			case "w2-ssh-kex":
				writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", strings.Join([]string{
					"KexAlgorithms mlkem768x25519-sha256",
					"HostKeyAlgorithms ecdsa-sha2-nistp384",
					"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
					"",
				}, "\n"))
				return migrate.AgentResponse{Output: "fixed ssh"}, nil
			default:
				return migrate.AgentResponse{}, fmt.Errorf("unexpected step %q", req.Step.ID)
			}
		}
		return manifestPath, filepath.Join(root, "state"), fn, &called
	}

	t.Run("isolates_plateau_and_completes_sibling", func(t *testing.T) {
		manifestPath, stateDir, fn, _ := setupRepos(t)
		rep, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			FailFast:     false,
			MaxRetries:   1,
			Runner:       funcRunner{name: "partial-fixer", fn: fn},
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run: %v", err)
		}
		if !rep.HasFailures() {
			t.Fatalf("expected HasFailures()=true when one repo plateaus: %+v", rep.Summary)
		}
		if rep.Summary.Plateau != 1 || rep.Summary.Completed != 1 {
			t.Fatalf("expected 1 plateau and 1 completed, got %+v", rep.Summary)
		}
		alpha := findRepoCheckpoint(t, rep.Repos, "alpha-broken")
		beta := findRepoCheckpoint(t, rep.Repos, "beta-good")
		if alpha.Status != fleet.RepoPlateau || alpha.Migrate == nil || alpha.Migrate.StepsPlateau != 1 {
			t.Fatalf("expected alpha-broken RepoPlateau, got %+v", alpha)
		}
		if beta.Status != fleet.RepoCompleted || beta.Migrate == nil || beta.Migrate.StepsVerified != 1 {
			t.Fatalf("expected beta-good RepoCompleted, got %+v", beta)
		}
		if len(rep.PRs) != 1 || rep.PRs[0].RepoID != "beta-good" {
			t.Fatalf("expected only beta-good tracked PR, got %+v", rep.PRs)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint: %v", loadErr)
		}
		if invErr := ckpt.ValidateInvariants(); invErr != nil {
			t.Fatalf("ValidateInvariants: %v", invErr)
		}
	})

	t.Run("fail_fast_stops_after_first_plateau", func(t *testing.T) {
		manifestPath, stateDir, fn, called := setupRepos(t)
		rep, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			FailFast:     true,
			MaxRetries:   1,
			Runner:       funcRunner{name: "fail-fast-fixer", fn: fn},
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("fleet.Run(FailFast=true): %v", err)
		}
		if !rep.HasFailures() {
			t.Fatalf("expected HasFailures()=true, got %+v", rep.Summary)
		}
		if rep.Summary.Plateau != 1 || rep.Summary.Pending != 1 || rep.Summary.Completed != 0 {
			t.Fatalf("expected FailFast to leave beta-good pending, got %+v", rep.Summary)
		}
		if findRepoCheckpoint(t, rep.Repos, "beta-good").Status != fleet.RepoPending {
			t.Fatalf("expected beta-good still pending after FailFast, got %+v", rep.Repos)
		}
		for _, stepID := range *called {
			if stepID == "w2-ssh-kex" {
				t.Fatalf("FailFast must not invoke fixer on sibling beta-good: calls=%v", *called)
			}
		}
	})

	t.Run("stalled_high_priority_repo_does_not_starve_deferred_sibling_on_resume", func(t *testing.T) {
		manifestPath, stateDir, fn, _ := setupRepos(t)

		// Pass 1 (MaxSteps=1): alpha-plateau (Priority=10) runs first and plateaus; beta-good (Priority=1) is deferred.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   1,
			Runner:       funcRunner{name: "starve-fixer", fn: fn},
			Now:          fixedClock(1),
		})
		if err != nil {
			t.Fatalf("pass 1 fleet.Run: %v", err)
		}
		if findRepoCheckpoint(t, rep1.Repos, "alpha-broken").Status != fleet.RepoPlateau {
			t.Fatalf("pass 1 expected alpha-broken=plateau, got %+v", rep1.Repos)
		}
		if findRepoCheckpoint(t, rep1.Repos, "beta-good").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("pass 1 expected beta-good=budget_deferred, got %+v", rep1.Repos)
		}

		// Pass 2 (Resume=true, MaxSteps=1): unchanged alpha-plateau yields priority so healthy beta-good completes.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Migrate:      true,
			Budget:       fleet.Budget{MaxSteps: 1},
			MaxRetries:   1,
			Runner:       funcRunner{name: "starve-fixer", fn: fn},
			Now:          fixedClock(2),
		})
		if err != nil {
			t.Fatalf("pass 2 fleet.Run: %v", err)
		}
		if findRepoCheckpoint(t, rep2.Repos, "beta-good").Status != fleet.RepoCompleted {
			t.Fatalf("pass 2 expected healthy beta-good to complete without starvation, got %+v", rep2.Repos)
		}
	})

	t.Run("run_option_boundary_rejections", func(t *testing.T) {
		repo := initGitRepo(t, filepath.Join(t.TempDir(), "r"), map[string]string{"README.md": "ok\n"})
		cases := []struct {
			name string
			opts fleet.Options
		}{
			{"negative_retries", fleet.Options{RepoPaths: []string{repo}, MaxRetries: -1}},
			{"save_audit_with_migrate", fleet.Options{RepoPaths: []string{repo}, SaveAuditState: true, Migrate: true}},
			{"challenger_and_cmd", fleet.Options{RepoPaths: []string{repo}, Challenger: "agy", ChallengerCmd: "cat"}},
			{"challenger_model_alone", fleet.Options{RepoPaths: []string{repo}, ChallengerModel: "m1"}},
			{"invalid_budget_wave", fleet.Options{RepoPaths: []string{repo}, Budget: fleet.Budget{MaxWave: 4}}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := fleet.Run(t.Context(), tc.opts); err == nil {
					t.Fatalf("fleet.Run(%s): expected error, got nil", tc.name)
				}
			})
		}
	})
}
