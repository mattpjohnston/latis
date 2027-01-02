package fleet_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/testutil"
)

type sarifReportFixture struct {
	Runs []struct {
		Tool struct {
			Driver struct {
				Rules []struct {
					ID string `json:"id"`
				} `json:"rules"`
			} `json:"driver"`
		} `json:"tool"`
		Results []struct {
			RuleID string `json:"ruleId"`
		} `json:"results"`
	} `json:"runs"`
}

func readSARIFDeclaredRules(t *testing.T, path string) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read SARIF %s: %v", path, err)
	}
	var doc sarifReportFixture
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse SARIF %s: %v", path, err)
	}
	rules := make(map[string]bool)
	for _, run := range doc.Runs {
		for _, r := range run.Tool.Driver.Rules {
			rules[r.ID] = true
		}
	}
	return rules
}

func readSARIFRuleCounts(t *testing.T, path string) map[string]int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read SARIF %s: %v", path, err)
	}
	var doc sarifReportFixture
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse SARIF %s: %v", path, err)
	}
	counts := make(map[string]int)
	for _, run := range doc.Runs {
		for _, res := range run.Results {
			counts[res.RuleID]++
		}
	}
	return counts
}

// startDiscoverableTLSServer starts an httptest TLS server whose host/port passes
// probe.Discover's host normalization (which filters bare 127.0.0.1 and localhost).
// It prefers a pure-loopback host alias resolving to 127.0.0.1 (e.g. localhost4),
// and falls back to binding a local unicast interface IP or resolvable hostname.
func startDiscoverableTLSServer(t *testing.T) (host, port string, cleanup func()) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// 1. Prefer pure loopback via localhost4 (present in /etc/hosts on Fedora/RHEL).
	if ips, err := net.DefaultResolver.LookupIP(t.Context(), "ip4", "localhost4"); err == nil {
		for _, ip := range ips {
			if ip.Equal(net.IPv4(127, 0, 0, 1)) {
				srv := httptest.NewTLSServer(handler)
				_, p, splitErr := net.SplitHostPort(srv.Listener.Addr().String())
				if splitErr == nil {
					return "localhost4", p, srv.Close
				}
				srv.Close()
			}
		}
	}

	// 2. Fallback: bind an unstarted httptest TLS server on a non-loopback local unicast IPv4/IPv6.
	if addrs, err := net.InterfaceAddrs(); err == nil {
		lc := &net.ListenConfig{}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
				continue
			}
			ln, listenErr := lc.Listen(t.Context(), "tcp", net.JoinHostPort(ip.String(), "0"))
			if listenErr != nil {
				continue
			}
			srv := httptest.NewUnstartedServer(handler)
			srv.Listener = ln
			srv.StartTLS()
			_, p, splitErr := net.SplitHostPort(srv.Listener.Addr().String())
			if splitErr == nil {
				return ip.String(), p, srv.Close
			}
			srv.Close()
		}
	}

	// 3. Fallback: try os.Hostname() if it resolves to a local bindable IP.
	if hn, err := os.Hostname(); err == nil && hn != "" && !strings.EqualFold(hn, "localhost") && !strings.HasSuffix(strings.ToLower(hn), ".localhost") {
		if ips, lErr := net.DefaultResolver.LookupIP(t.Context(), "ip", hn); lErr == nil {
			lc := &net.ListenConfig{}
			for _, ip := range ips {
				ln, listenErr := lc.Listen(t.Context(), "tcp", net.JoinHostPort(ip.String(), "0"))
				if listenErr != nil {
					continue
				}
				srv := httptest.NewUnstartedServer(handler)
				srv.Listener = ln
				srv.StartTLS()
				_, p, splitErr := net.SplitHostPort(srv.Listener.Addr().String())
				if splitErr == nil {
					return strings.ToLower(hn), p, srv.Close
				}
				srv.Close()
			}
		}
	}

	t.Fatal("could not find a discoverable local host/IP to bind httptest TLS server")
	return "", "", func() {}
}

func TestManifestAndCLIPackValidation(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	repoA := initGitRepo(t, filepath.Join(root, "repos", "repo-a"), map[string]string{
		"README.md": "a\n",
	})
	repoB := initGitRepo(t, filepath.Join(root, "repos", "repo-b"), map[string]string{
		"README.md": "b\n",
	})

	t.Run("valid_manifest_pack_default_and_per_repo_override", func(t *testing.T) {
		manifestPath := filepath.Join(root, "valid-pack-manifest.json")
		manifestJSON := `{
  "version": "1",
  "name": "pack-fleet",
  "pack": " HARDENING ",
  "repos": [
    {
      "id": "repo-a",
      "path": "./repos/repo-a"
    },
    {
      "id": "repo-b",
      "path": "./repos/repo-b",
      "pack": " ALL "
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
		if m.Pack != model.PackHardening {
			t.Fatalf("manifest Pack = %q, want %q", m.Pack, model.PackHardening)
		}
		if m.Repos[0].Pack != "" {
			t.Fatalf("repo-a raw manifest Pack = %q, want empty", m.Repos[0].Pack)
		}
		if m.Repos[1].Pack != model.PackAll {
			t.Fatalf("repo-b raw manifest Pack = %q, want %q", m.Repos[1].Pack, model.PackAll)
		}

		// Without CLI Pack override: repo-a inherits manifest default (hardening); repo-b keeps per-repo override (all).
		_, _, targets, err := fleet.ResolveTargets(fleet.Options{ManifestPath: manifestPath})
		if err != nil {
			t.Fatalf("ResolveTargets(manifest default): %v", err)
		}
		if len(targets) != 2 {
			t.Fatalf("expected 2 targets, got %d", len(targets))
		}
		if targets[0].Pack != model.PackHardening {
			t.Fatalf("repo-a resolved Pack = %q, want %q", targets[0].Pack, model.PackHardening)
		}
		if targets[1].Pack != model.PackAll {
			t.Fatalf("repo-b resolved Pack = %q, want %q", targets[1].Pack, model.PackAll)
		}

		// With CLI Pack override: repo-a gets CLI default (pqc); repo-b preserves explicit per-repo manifest override (all).
		_, _, overridden, err := fleet.ResolveTargets(fleet.Options{
			ManifestPath: manifestPath,
			Pack:         model.PackID(" PQC "),
		})
		if err != nil {
			t.Fatalf("ResolveTargets(cli override): %v", err)
		}
		if overridden[0].Pack != model.PackPQC {
			t.Fatalf("repo-a resolved Pack with CLI override = %q, want %q", overridden[0].Pack, model.PackPQC)
		}
		if overridden[1].Pack != model.PackAll {
			t.Fatalf("repo-b per-repo Pack override lost: got %q, want %q", overridden[1].Pack, model.PackAll)
		}
	})

	t.Run("default_pack_is_pqc_when_unset", func(t *testing.T) {
		_, _, targets, err := fleet.ResolveTargets(fleet.Options{
			RepoPaths: []string{repoA, repoB},
		})
		if err != nil {
			t.Fatalf("ResolveTargets: %v", err)
		}
		for _, tgt := range targets {
			if tgt.Pack != model.PackPQC {
				t.Fatalf("target %s Pack = %q, want default %q", tgt.ID, tgt.Pack, model.PackPQC)
			}
		}
	})

	t.Run("invalid_manifest_level_pack_fails_closed", func(t *testing.T) {
		p := filepath.Join(root, "bad-manifest-pack.json")
		body := `{"version":"1","pack":"invalid-pack","repos":[{"id":"repo-a","path":"./repos/repo-a"}]}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.LoadManifest(p); err == nil {
			t.Fatal("expected LoadManifest to reject invalid manifest pack")
		}
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{ManifestPath: p}); err == nil {
			t.Fatal("expected ResolveTargets to reject invalid manifest pack")
		}
	})

	t.Run("invalid_repo_level_pack_fails_closed", func(t *testing.T) {
		p := filepath.Join(root, "bad-repo-pack.json")
		body := `{"version":"1","repos":[{"id":"repo-a","path":"./repos/repo-a","pack":"bogus"}]}`
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := fleet.LoadManifest(p); err == nil {
			t.Fatal("expected LoadManifest to reject invalid repo pack")
		}
	})

	t.Run("invalid_cli_pack_fails_closed", func(t *testing.T) {
		if _, _, _, err := fleet.ResolveTargets(fleet.Options{
			RepoPaths: []string{repoA},
			Pack:      model.PackID("not-a-pack"),
		}); err == nil {
			t.Fatal("expected ResolveTargets to reject invalid CLI pack")
		}
		if _, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repoA},
			StateDir:  filepath.Join(root, "state-bad-pack"),
			Pack:      model.PackID("not-a-pack"),
		}); err == nil {
			t.Fatal("expected fleet.Run to reject invalid CLI pack")
		}
	})
}

func TestFleetInventoryHardeningAndAllPacks(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	mixedRepo := initGitRepo(t, filepath.Join(root, "edge-gw"), map[string]string{
		"nginx/site.conf": `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1;
    location / {
      proxy_pass http://backend;
    }
  }
}
`,
		"infra/sg.tf": `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
	})

	// 1. Default PQC pack: only PQC rules, no `- Pack:` line in Markdown.
	pqcState := filepath.Join(root, "state-pqc")
	pqcRep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{mixedRepo},
		FleetName: "pack-inventory",
		StateDir:  pqcState,
		Pack:      model.PackPQC,
		Now:       fixedClock(5),
	})
	if err != nil {
		t.Fatalf("fleet.Run(pqc): %v", err)
	}
	if pqcRep.Pack != model.PackPQC {
		t.Fatalf("pqc report Pack = %q, want %q", pqcRep.Pack, model.PackPQC)
	}
	pqcRC := findRepoCheckpoint(t, pqcRep.Repos, "edge-gw")
	if pqcRC.Pack != model.PackPQC {
		t.Fatalf("pqc rc.Pack = %q, want %q", pqcRC.Pack, model.PackPQC)
	}
	pqcRules := readSARIFRuleCounts(t, filepath.Join(pqcState, pqcRC.Scan.SARIFPath))
	if pqcRules[string(policy.RuleTLSVersion)] == 0 || pqcRules[string(policy.RuleTLSKEX)] == 0 {
		t.Fatalf("expected PQC TLS rules under PackPQC, got %v", pqcRules)
	}
	if pqcRules[string(policy.RuleHardeningWAF)] != 0 || pqcRules[string(policy.RuleHardeningAccess)] != 0 {
		t.Fatalf("unexpected hardening rules under PackPQC: %v", pqcRules)
	}
	pqcMD := fleet.RenderMarkdown(pqcRep)
	if strings.Contains(pqcMD, "- Pack:") {
		t.Fatalf("expected default PQC markdown to omit '- Pack:', got:\n%s", pqcMD)
	}

	// 2. Hardening pack: only LATIS-HARD-* rules, PlanSteps >= 1, Markdown includes `- Pack: \`hardening\``.
	hardState := filepath.Join(root, "state-hardening")
	hardRep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{mixedRepo},
		FleetName: "pack-inventory",
		StateDir:  hardState,
		Pack:      model.PackHardening,
		Now:       fixedClock(5),
	})
	if err != nil {
		t.Fatalf("fleet.Run(hardening): %v", err)
	}
	if hardRep.Pack != model.PackHardening {
		t.Fatalf("hardening report Pack = %q, want %q", hardRep.Pack, model.PackHardening)
	}
	hardRC := findRepoCheckpoint(t, hardRep.Repos, "edge-gw")
	if hardRC.Pack != model.PackHardening {
		t.Fatalf("hardening rc.Pack = %q, want %q", hardRC.Pack, model.PackHardening)
	}
	if hardRC.Scan == nil || hardRC.Scan.ActiveFindings < 2 {
		t.Fatalf("expected >=2 hardening findings, got %+v", hardRC.Scan)
	}
	if hardRC.PlanSteps < 1 {
		t.Fatalf("expected PlanSteps >= 1 under PackHardening, got %d", hardRC.PlanSteps)
	}
	hardRules := readSARIFRuleCounts(t, filepath.Join(hardState, hardRC.Scan.SARIFPath))
	if hardRules[string(policy.RuleHardeningWAF)] == 0 || hardRules[string(policy.RuleHardeningAccess)] == 0 {
		t.Fatalf("expected LATIS-HARD-001 and LATIS-HARD-002 in SARIF under PackHardening, got %v", hardRules)
	}
	if hardRules[string(policy.RuleTLSVersion)] != 0 || hardRules[string(policy.RuleTLSKEX)] != 0 {
		t.Fatalf("unexpected PQC rules in SARIF under PackHardening: %v", hardRules)
	}
	hardMD := fleet.RenderMarkdown(hardRep)
	wantHardLine := "- Policy: `" + hardRep.Policy + "`\n- Pack: `hardening`\n"
	if !strings.Contains(hardMD, wantHardLine) {
		t.Fatalf("expected hardening markdown to contain %q, got:\n%s", wantHardLine, hardMD)
	}

	// 3. All pack: exact union of PQC + hardening findings, PlanSteps >= 1, Markdown includes `- Pack: \`all\``.
	allState := filepath.Join(root, "state-all")
	allRep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{mixedRepo},
		FleetName: "pack-inventory",
		StateDir:  allState,
		Pack:      model.PackAll,
		Now:       fixedClock(5),
	})
	if err != nil {
		t.Fatalf("fleet.Run(all): %v", err)
	}
	if allRep.Pack != model.PackAll {
		t.Fatalf("all report Pack = %q, want %q", allRep.Pack, model.PackAll)
	}
	allRC := findRepoCheckpoint(t, allRep.Repos, "edge-gw")
	if allRC.Pack != model.PackAll {
		t.Fatalf("all rc.Pack = %q, want %q", allRC.Pack, model.PackAll)
	}
	if allRC.PlanSteps < 1 {
		t.Fatalf("expected PlanSteps >= 1 under PackAll, got %d", allRC.PlanSteps)
	}
	if allRC.Scan.ActiveFindings != pqcRC.Scan.ActiveFindings+hardRC.Scan.ActiveFindings {
		t.Fatalf("PackAll active findings (%d) != PackPQC (%d) + PackHardening (%d)",
			allRC.Scan.ActiveFindings, pqcRC.Scan.ActiveFindings, hardRC.Scan.ActiveFindings)
	}
	allRules := readSARIFRuleCounts(t, filepath.Join(allState, allRC.Scan.SARIFPath))
	if allRules[string(policy.RuleTLSVersion)] == 0 || allRules[string(policy.RuleHardeningWAF)] == 0 || allRules[string(policy.RuleHardeningAccess)] == 0 {
		t.Fatalf("expected both PQC and hardening rules in SARIF under PackAll, got %v", allRules)
	}
	allMD := fleet.RenderMarkdown(allRep)
	wantAllLine := "- Policy: `" + allRep.Policy + "`\n- Pack: `all`\n"
	if !strings.Contains(allMD, wantAllLine) {
		t.Fatalf("expected all markdown to contain %q, got:\n%s", wantAllLine, allMD)
	}
}

func TestResumeCacheInvalidationOnPackSwitch(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-edge"), map[string]string{
		"nginx/site.conf": `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1;
    location / {
      proxy_pass http://backend;
    }
  }
}
`,
		"infra/sg.tf": `resource "aws_security_group" "admin" {
  name = "admin-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`,
	})
	clk := fixedClock(10)

	// Pass 1: Initial run under PackPQC.
	rep1, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Pack:      model.PackPQC,
		Now:       clk,
	})
	if err != nil {
		t.Fatalf("Pass 1 (pqc): %v", err)
	}
	rc1 := findRepoCheckpoint(t, rep1.Repos, "svc-edge")
	if rc1.ResumedFromCache || rc1.Pack != model.PackPQC || rep1.Pack != model.PackPQC {
		t.Fatalf("Pass 1 unexpected state: rep.Pack=%q rc=%+v", rep1.Pack, rc1)
	}

	// Pass 2: Resume under same PackPQC -> MUST reuse checkpoint cache.
	rep2, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Resume:    true,
		Pack:      model.PackPQC,
		Now:       clk,
	})
	if err != nil {
		t.Fatalf("Pass 2 (resume pqc): %v", err)
	}
	rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-edge")
	if !rc2.ResumedFromCache || rep2.Summary.Resumed != 1 {
		t.Fatalf("Pass 2 expected cache hit on same pack: summary=%+v rc=%+v", rep2.Summary, rc2)
	}

	// Pass 3: Resume under PackHardening -> MUST invalidate cache and rescan.
	rep3, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Resume:    true,
		Pack:      model.PackHardening,
		Now:       clk,
	})
	if err != nil {
		t.Fatalf("Pass 3 (resume hardening): %v", err)
	}
	rc3 := findRepoCheckpoint(t, rep3.Repos, "svc-edge")
	if rc3.ResumedFromCache || rep3.Summary.Resumed != 0 {
		t.Fatalf("Pass 3 must NOT skip repo when switching pack from pqc to hardening: summary=%+v rc=%+v", rep3.Summary, rc3)
	}
	if rep3.Pack != model.PackHardening || rc3.Pack != model.PackHardening {
		t.Fatalf("Pass 3 expected PackHardening on report and repo checkpoint, got rep=%q rc=%q", rep3.Pack, rc3.Pack)
	}
	hardRules := readSARIFRuleCounts(t, filepath.Join(stateDir, rc3.Scan.SARIFPath))
	if hardRules[string(policy.RuleHardeningWAF)] == 0 || hardRules[string(policy.RuleHardeningAccess)] == 0 {
		t.Fatalf("Pass 3 SARIF not updated to hardening findings: %v", hardRules)
	}
	if hardRules[string(policy.RuleTLSVersion)] != 0 {
		t.Fatalf("Pass 3 SARIF retained stale PQC findings: %v", hardRules)
	}

	// Pass 4: Resume again under PackHardening -> now cached again.
	rep4, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Resume:    true,
		Pack:      model.PackHardening,
		Now:       clk,
	})
	if err != nil {
		t.Fatalf("Pass 4 (resume hardening cached): %v", err)
	}
	rc4 := findRepoCheckpoint(t, rep4.Repos, "svc-edge")
	if !rc4.ResumedFromCache || rep4.Summary.Resumed != 1 {
		t.Fatalf("Pass 4 expected cache hit under unchanged PackHardening: summary=%+v rc=%+v", rep4.Summary, rc4)
	}

	// Pass 5: Resume under PackAll -> MUST invalidate cache again and emit union.
	rep5, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Resume:    true,
		Pack:      model.PackAll,
		Now:       clk,
	})
	if err != nil {
		t.Fatalf("Pass 5 (resume all): %v", err)
	}
	rc5 := findRepoCheckpoint(t, rep5.Repos, "svc-edge")
	if rc5.ResumedFromCache || rep5.Summary.Resumed != 0 {
		t.Fatalf("Pass 5 must NOT skip repo when switching pack from hardening to all: summary=%+v rc=%+v", rep5.Summary, rc5)
	}
	if rep5.Pack != model.PackAll || rc5.Pack != model.PackAll {
		t.Fatalf("Pass 5 expected PackAll on report and repo checkpoint, got rep=%q rc=%q", rep5.Pack, rc5.Pack)
	}
	allRules := readSARIFRuleCounts(t, filepath.Join(stateDir, rc5.Scan.SARIFPath))
	if allRules[string(policy.RuleTLSVersion)] == 0 || allRules[string(policy.RuleHardeningWAF)] == 0 {
		t.Fatalf("Pass 5 SARIF missing combined PQC+hardening findings: %v", allRules)
	}

	// Persisted checkpoint reloaded via Status preserves PackAll.
	statusRep, err := fleet.Status(stateDir)
	if err != nil {
		t.Fatalf("fleet.Status: %v", err)
	}
	if statusRep.Pack != model.PackAll {
		t.Fatalf("Status report Pack = %q, want %q", statusRep.Pack, model.PackAll)
	}
}

func TestResumeMigratePackSwitchDoesNotTrustPriorPackPRs(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state")
	repo := initGitRepo(t, filepath.Join(root, "svc-migrate"), map[string]string{
		"nginx/site.conf": `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.2;
    ssl_ecdh_curve prime256v1;
    location / {
      proxy_pass http://backend;
    }
  }
}
`,
	})
	clk := fixedClock(10)

	// Pass 1: Run inventory under PackPQC, then seed a tracked PR for the same step ID
	// under PackPQC to verify switching to PackHardening does not skip it as already verified.
	rep1, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Pack:      model.PackPQC,
		Now:       clk,
	})
	if err != nil {
		t.Fatalf("Pass 1 (pqc): %v", err)
	}
	if rep1.Pack != model.PackPQC {
		t.Fatalf("Pass 1 Pack = %q, want %q", rep1.Pack, model.PackPQC)
	}

	// Run Pass 2 with --resume --migrate --dry-run under PackHardening and verify
	// dry-run executes hardening steps instead of skipping from PackPQC cache.
	runnerCalls := 0
	rep2, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths: []string{repo},
		StateDir:  stateDir,
		Resume:    true,
		Migrate:   true,
		DryRun:    true,
		Pack:      model.PackHardening,
		Now:       clk,
		Runner: funcRunner{
			name: "noop-runner",
			fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
				runnerCalls++
				return migrate.AgentResponse{}, nil
			},
		},
	})
	if err != nil {
		t.Fatalf("Pass 2 (resume migrate dry-run hardening): %v", err)
	}
	rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-migrate")
	if rc2.ResumedFromCache {
		t.Fatalf("Pass 2 must not resume from PQC cache when switching to PackHardening: %+v", rc2)
	}
	if rc2.Pack != model.PackHardening {
		t.Fatalf("Pass 2 rc.Pack = %q, want %q", rc2.Pack, model.PackHardening)
	}
	if rc2.Migrate == nil || rc2.Migrate.StepsDryRun < 1 {
		t.Fatalf("Pass 2 expected >=1 hardening dry-run step, got %+v", rc2.Migrate)
	}
	if runnerCalls != 0 {
		t.Fatalf("dry-run should not invoke agent runner, got %d calls", runnerCalls)
	}
}

func TestFleetLiveLoopbackExposureDrift(t *testing.T) {
	t.Parallel()
	host, port, cleanup := startDiscoverableTLSServer(t)
	defer cleanup()

	root := t.TempDir()
	// Declare listen on 127.0.0.1 (private exposure) while serving live TLS on host:port.
	repo := initGitRepo(t, filepath.Join(root, "priv-edge"), map[string]string{
		"nginx/private.conf": "http {\n  server {\n    listen 127.0.0.1:" + port + " ssl;\n    server_name " + host + ";\n    location / {\n      return 200 \"ok\";\n    }\n  }\n}\n",
	})

	t.Run("pack_hardening_detects_live_exposure_drift", func(t *testing.T) {
		stateDir := filepath.Join(root, "state-hardening-drift")
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Pack:              model.PackHardening,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     true,
			ProbeTimeout:      3 * time.Second,
			ProbeConcurrency:  1,
			Now:               fixedClock(5),
		})
		if err != nil {
			t.Fatalf("fleet.Run(hardening live drift): %v", err)
		}
		if rep.Pack != model.PackHardening {
			t.Fatalf("report Pack = %q, want %q", rep.Pack, model.PackHardening)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "priv-edge")
		if rc.Probe == nil {
			t.Fatalf("expected non-nil Probe summary on %+v", rc)
		}
		if rc.Probe.EndpointsDiscovered < 1 || rc.Probe.TargetsProbed < 1 || rc.Probe.Reachable < 1 {
			t.Fatalf("expected >=1 discovered/probed/reachable target, got %+v", rc.Probe)
		}
		if rc.Probe.DriftFindings < 1 {
			t.Fatalf("expected rc.Probe.DriftFindings >= 1 for live private exposure drift, got %+v", rc.Probe)
		}
		if rc.Probe.SARIFPath == "" {
			t.Fatalf("expected non-empty rc.Probe.SARIFPath for live probe output, got %+v", rc.Probe)
		}
		liveRules := readSARIFRuleCounts(t, filepath.Join(stateDir, rc.Probe.SARIFPath))
		if liveRules[string(policy.RuleHardeningExposureDrift)] < 1 {
			t.Fatalf("expected %s in live probe SARIF output, got %v", policy.RuleHardeningExposureDrift, liveRules)
		}
		if liveRules[string(policy.RuleTLSVersion)] != 0 || liveRules[string(policy.RuleTLSKEX)] != 0 || liveRules[string(policy.RuleCertWeak)] != 0 {
			t.Fatalf("unexpected PQC rules in live probe SARIF under PackHardening: %v", liveRules)
		}

		// Reload persisted checkpoint to confirm DriftFindings and SARIFPath survive round-trip and invariant validation.
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint: %v", loadErr)
		}
		if ckpt.Repos["priv-edge"].Probe.DriftFindings != rc.Probe.DriftFindings {
			t.Fatalf("persisted DriftFindings = %d, want %d", ckpt.Repos["priv-edge"].Probe.DriftFindings, rc.Probe.DriftFindings)
		}
	})

	t.Run("pack_pqc_suppresses_hardening_exposure_drift", func(t *testing.T) {
		stateDir := filepath.Join(root, "state-pqc-no-drift")
		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Pack:              model.PackPQC,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     true,
			ProbeTimeout:      3 * time.Second,
			ProbeConcurrency:  1,
			Now:               fixedClock(5),
		})
		if err != nil {
			t.Fatalf("fleet.Run(pqc live probe): %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "priv-edge")
		if rc.Probe == nil || rc.Probe.Reachable < 1 {
			t.Fatalf("expected reachable probe summary under PackPQC, got %+v", rc.Probe)
		}
		if rc.Probe.DriftFindings != 0 {
			t.Fatalf("expected 0 DriftFindings under PackPQC, got %+v", rc.Probe)
		}
		if rc.Probe.SARIFPath != "" {
			liveRules := readSARIFRuleCounts(t, filepath.Join(stateDir, rc.Probe.SARIFPath))
			if liveRules[string(policy.RuleHardeningExposureDrift)] != 0 {
				t.Fatalf("unexpected %s in live probe SARIF under PackPQC: %v", policy.RuleHardeningExposureDrift, liveRules)
			}
		}
	})
}

func TestCheckpointValidateInvariantsPackAndProbeDrift(t *testing.T) {
	t.Parallel()
	validBase := func() *fleet.Checkpoint {
		ckpt := fleet.NewCheckpoint("inv-fleet", string(policy.ProfileNSAHybrid2026), "/tmp/state", fleet.Budget{}, time.Unix(0, 0).UTC())
		ckpt.Pack = model.PackHardening
		ckpt.Repos["svc-a"] = fleet.RepoCheckpoint{
			RepoID:     "svc-a",
			RepoPath:   "/tmp/svc-a",
			BaseBranch: "main",
			Policy:     string(policy.ProfileNSAHybrid2026),
			Pack:       model.PackHardening,
			Status:     fleet.RepoCompleted,
			Probe: &fleet.ProbeSummary{
				EndpointsDiscovered: 1,
				TargetsProbed:       1,
				Reachable:           1,
				DriftFindings:       1,
				CBOMPath:            "cboms/live/svc-a.cbom.json",
				SARIFPath:           "sarif/live/svc-a.sarif",
			},
			UpdatedAt: "2026-12-14T00:00:00Z",
		}
		return ckpt
	}

	if err := validBase().ValidateInvariants(); err != nil {
		t.Fatalf("expected valid checkpoint to pass ValidateInvariants: %v", err)
	}

	// Empty Pack values remain valid for backward compatibility with legacy v1 checkpoints.
	legacy := validBase()
	legacy.Pack = ""
	rcLegacy := legacy.Repos["svc-a"]
	rcLegacy.Pack = ""
	legacy.Repos["svc-a"] = rcLegacy
	if err := legacy.ValidateInvariants(); err != nil {
		t.Fatalf("expected empty pack (legacy v1) to pass ValidateInvariants: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(c *fleet.Checkpoint)
	}{
		{
			name: "invalid_checkpoint_pack",
			mutate: func(c *fleet.Checkpoint) {
				c.Pack = model.PackID("tampered-pack")
			},
		},
		{
			name: "invalid_repo_pack",
			mutate: func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Pack = model.PackID("bogus")
				c.Repos["svc-a"] = rc
			},
		},
		{
			name: "negative_probe_drift_findings",
			mutate: func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Probe.DriftFindings = -1
				c.Repos["svc-a"] = rc
			},
		},
		{
			name: "traversal_probe_sarif_path",
			mutate: func(c *fleet.Checkpoint) {
				rc := c.Repos["svc-a"]
				rc.Probe.SARIFPath = "../escape.sarif"
				c.Repos["svc-a"] = rc
			},
		},
		{
			name: "invalid_tracked_pr_pack",
			mutate: func(c *fleet.Checkpoint) {
				c.PRs[fleet.PRKey("svc-a", "w1-harden-access")] = fleet.TrackedPR{
					Key:        fleet.PRKey("svc-a", "w1-harden-access"),
					RepoID:     "svc-a",
					RepoPath:   "/tmp/svc-a",
					Pack:       model.PackID("invalid-pack"),
					StepID:     "w1-harden-access",
					Wave:       1,
					Branch:     "harden/w1-access-controls",
					BaseBranch: "main",
					Status:     fleet.PRStatusLocalBranch,
					UpdatedAt:  "2026-12-14T00:00:00Z",
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validBase()
			tc.mutate(c)
			if err := c.ValidateInvariants(); err == nil {
				t.Fatalf("expected ValidateInvariants to reject %s", tc.name)
			}

			// Also verify LoadCheckpoint fails closed on the tampered persisted JSON.
			stateDir := t.TempDir()
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(stateDir, "checkpoint.json"), raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := fleet.LoadCheckpoint(stateDir); err == nil {
				t.Fatalf("expected LoadCheckpoint to reject tampered JSON for %s", tc.name)
			}
		})
	}
}

func TestFleetResumeLiveFreshnessAndPackBoundPRReceipts(t *testing.T) {
	t.Parallel()
	t.Run("static_completed_run_resumed_with_discover_and_probe_live_never_skips_and_detects_drift", func(t *testing.T) {
		host, port, cleanup := startDiscoverableTLSServer(t)
		defer cleanup()

		root := t.TempDir()
		stateDir := filepath.Join(root, "state-live-freshness")
		repo := initGitRepo(t, filepath.Join(root, "priv-live"), map[string]string{
			"nginx/private.conf": "http {\n  server {\n    listen 127.0.0.1:" + port + " ssl;\n    server_name " + host + ";\n    location / {\n      return 200 \"ok\";\n    }\n  }\n}\n",
		})
		clk := fixedClock(5)

		// Pass 1: Static-only completed hardening run (no endpoint discovery or live probe).
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Pack:      model.PackHardening,
			Now:       clk,
		})
		if err != nil {
			t.Fatalf("Pass 1 static hardening: %v", err)
		}
		rc1 := findRepoCheckpoint(t, rep1.Repos, "priv-live")
		if rc1.Status != fleet.RepoCompleted || rc1.Probe != nil {
			t.Fatalf("Pass 1 expected completed static run with nil Probe, got %+v", rc1)
		}
		// Clean static hardening SARIF must still declare the hardening rule catalog without PQC rules.
		declared := readSARIFDeclaredRules(t, filepath.Join(stateDir, rc1.Scan.SARIFPath))
		for _, want := range []model.RuleID{
			policy.RuleHardeningWAF,
			policy.RuleHardeningAccess,
			policy.RuleHardeningAPISchema,
			policy.RuleHardeningExposureDrift,
			policy.RuleGateHardeningRegression,
		} {
			if !declared[string(want)] {
				t.Fatalf("clean hardening SARIF missing declared rule %s: %v", want, declared)
			}
		}
		if declared[string(policy.RuleTLSVersion)] {
			t.Fatalf("clean hardening SARIF unexpectedly declared PQC rule %s", policy.RuleTLSVersion)
		}

		// Pass 2: Resume with DiscoverEndpoints=true (still offline) MUST NOT skip when prev.Probe == nil.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			Pack:              model.PackHardening,
			DiscoverEndpoints: true,
			Now:               clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 resume --discover: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "priv-live")
		if rc2.ResumedFromCache {
			t.Fatalf("Pass 2 must NOT skip repo when --discover is enabled over nil prior Probe: %+v", rc2)
		}
		if rc2.Probe == nil || rc2.Probe.EndpointsDiscovered < 1 || rc2.Probe.TargetsProbed != 0 {
			t.Fatalf("Pass 2 expected discovered endpoints without live probe, got %+v", rc2.Probe)
		}

		// Pass 3: Resume with ProbeLive=true MUST NOT skip — freshly probes live server and catches LATIS-HARD-004.
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			Pack:              model.PackHardening,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     true,
			ProbeTimeout:      3 * time.Second,
			ProbeConcurrency:  1,
			Now:               clk,
		})
		if err != nil {
			t.Fatalf("Pass 3 resume --probe-live: %v", err)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "priv-live")
		if rc3.ResumedFromCache {
			t.Fatalf("Pass 3 must NOT skip repo when --probe-live is enabled: %+v", rc3)
		}
		if rc3.Probe == nil || rc3.Probe.Reachable < 1 || rc3.Probe.DriftFindings < 1 {
			t.Fatalf("Pass 3 expected live probe drift detection, got %+v", rc3.Probe)
		}

		// Pass 4: Resuming AGAIN with ProbeLive=true STILL MUST NOT skip (live network state can drift at any time).
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:         []string{repo},
			StateDir:          stateDir,
			Resume:            true,
			Pack:              model.PackHardening,
			DiscoverEndpoints: true,
			ProbeLive:         true,
			ProbeInsecure:     true,
			ProbeTimeout:      3 * time.Second,
			ProbeConcurrency:  1,
			Now:               clk,
		})
		if err != nil {
			t.Fatalf("Pass 4 second resume --probe-live: %v", err)
		}
		rc4 := findRepoCheckpoint(t, rep4.Repos, "priv-live")
		if rc4.ResumedFromCache {
			t.Fatalf("Pass 4 must ALWAYS re-probe when --probe-live is enabled: %+v", rc4)
		}
	})

	t.Run("hardening_verified_pr_receipt_not_trusted_under_pack_all_after_scan_only_pass", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-pack-receipts")
		const vulnSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
		const fixedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		repo := initGitRepo(t, filepath.Join(root, "receipt-svc"), map[string]string{
			"infra/sg.tf": vulnSG,
		})
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")

		var stepCalls []string
		runner := funcRunner{
			name: "sg-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				stepCalls = append(stepCalls, req.Step.ID)
				writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSG)
				return migrate.AgentResponse{Output: "restricted sg cidr"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Verify w1-harden-access + install-gate under PackHardening.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackHardening,
			Migrate:     true,
			InstallGate: true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 (hardening migrate + install-gate) failed: err=%v rep=%+v", err, rep1)
		}
		if len(stepCalls) != 1 || stepCalls[0] != "w1-harden-access" {
			t.Fatalf("Pass 1 expected 1 call for w1-harden-access, got %v", stepCalls)
		}

		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 1: %v", err)
		}
		stepPR := ckpt1.PRs[fleet.PRKey("receipt-svc", "w1-harden-access")]
		if stepPR.Pack != model.PackHardening || stepPR.Policy != string(policy.ProfileNSAHybrid2026) || stepPR.BaseCommitSHA != headSHA {
			t.Fatalf("Pass 1 step PR missing bound metadata: %+v (want pack=hardening head=%s)", stepPR, headSHA)
		}
		gatePR := ckpt1.PRs[fleet.PRKey("receipt-svc", "install-gate:hardening")]
		if gatePR.Branch != "harden/install-gate" || gatePR.Pack != model.PackHardening || gatePR.BaseCommitSHA != headSHA {
			t.Fatalf("Pass 1 gate PR unexpected metadata: %+v", gatePR)
		}
		hardWF := mustGit(t, repo, "show", "harden/install-gate:.github/workflows/latis-hardening-gate.yml")
		if !strings.Contains(hardWF, "--pack hardening") {
			t.Fatalf("expected --pack hardening in harden/install-gate workflow:\n%s", hardWF)
		}

		// Pass 2: Scan-only resume under PackAll on the exact same HEAD (overwrites RepoCheckpoint.Pack to PackAll!).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Resume:    true,
			Pack:      model.PackAll,
			Migrate:   false,
			Now:       clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (scan-only PackAll) failed: err=%v rep=%+v", err, rep2)
		}
		if findRepoCheckpoint(t, rep2.Repos, "receipt-svc").Pack != model.PackAll {
			t.Fatalf("Pass 2 expected repo checkpoint Pack=all, got %+v", rep2.Repos)
		}

		// Pass 3: Resume migrate + install-gate under PackAll on the same HEAD.
		// Because prior TrackedPR receipts were verified ONLY under PackHardening,
		// NEITHER w1-harden-access NOR install-gate may be trusted under PackAll!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.3",
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 (resume migrate PackAll) failed: err=%v rep=%+v", err, rep3)
		}
		if len(stepCalls) != 2 {
			t.Fatalf("Pass 3 MUST NOT trust PackHardening PR receipt under PackAll; expected 2 total runner calls, got %d (%v)", len(stepCalls), stepCalls)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 3: %v", err)
		}
		stepPR3 := ckpt3.PRs[fleet.PRKey("receipt-svc", "w1-harden-access")]
		if stepPR3.Pack != model.PackAll || stepPR3.BaseCommitSHA != headSHA {
			t.Fatalf("Pass 3 step PR should be updated to PackAll: %+v", stepPR3)
		}
		gatePR3 := ckpt3.PRs[fleet.PRKey("receipt-svc", "install-gate:all")]
		if gatePR3.Branch != "security/install-gate" || gatePR3.Pack != model.PackAll || gatePR3.BaseCommitSHA != headSHA {
			t.Fatalf("Pass 3 gate PR should be reinstalled for PackAll on security/install-gate: %+v", gatePR3)
		}
		if priorHardGate, stillTracked := ckpt3.PRs[fleet.PRKey("receipt-svc", "install-gate:hardening")]; !stillTracked || priorHardGate.Branch != "harden/install-gate" {
			t.Fatalf("Pass 3 should preserve distinct hardening gate record alongside PackAll gate: %+v", ckpt3.PRs)
		}
		allWF := mustGit(t, repo, "show", "security/install-gate:.github/workflows/latis-security-gate.yml")
		if !strings.Contains(allWF, "--pack all --fail-on-compat") {
			t.Fatalf("expected --pack all --fail-on-compat in security/install-gate workflow:\n%s", allWF)
		}

		// Pass 4: Resume migrate + install-gate under PackAll again on the same HEAD -> now cleanly skips from cache.
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.3",
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep4.HasFailures() {
			t.Fatalf("Pass 4 (cached PackAll) failed: err=%v rep=%+v", err, rep4)
		}
		if !findRepoCheckpoint(t, rep4.Repos, "receipt-svc").ResumedFromCache || len(stepCalls) != 2 {
			t.Fatalf("Pass 4 expected cache hit with 0 new runner calls, got calls=%d repos=%+v", len(stepCalls), rep4.Repos)
		}

		// Pass 5: Resume with a newer --gate-release-version -> reinstalls ONLY the gate PR
		// without invalidating verified remediation steps (stepCalls stays 2).
		rep5, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.4",
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep5.HasFailures() {
			t.Fatalf("Pass 5 (updated GateReleaseVersion) failed: err=%v rep=%+v", err, rep5)
		}
		if findRepoCheckpoint(t, rep5.Repos, "receipt-svc").ResumedFromCache || len(stepCalls) != 2 {
			t.Fatalf("Pass 5 expected gate refresh with 0 new step runner calls, got calls=%d repos=%+v", len(stepCalls), rep5.Repos)
		}
		ckpt5, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 5: %v", err)
		}
		if got := ckpt5.PRs[fleet.PRKey("receipt-svc", "install-gate:all")].GateReleaseVersion; got != "0.3.0-rc.4" {
			t.Fatalf("Pass 5 GateReleaseVersion = %q, want 0.3.0-rc.4", got)
		}
		allWF5 := mustGit(t, repo, "show", "security/install-gate:.github/workflows/latis-security-gate.yml")
		if !strings.Contains(allWF5, `LATIS_VERSION: "0.3.0-rc.4"`) {
			t.Fatalf("Pass 5 expected LATIS_VERSION 0.3.0-rc.4 in security/install-gate workflow:\n%s", allWF5)
		}
	})

	t.Run("legacy_unset_pack_pr_receipt_not_trusted_under_pqc_resume", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-legacy-pr-pack")
		repo := initGitRepo(t, filepath.Join(root, "legacy-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		clk := fixedClock(5)

		calls := 0
		runner := funcRunner{
			name: "pqc-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "upgraded nginx TLS"}, nil
			},
		}

		// Pass 1: Verify PQC step normally.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackPQC,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() || calls != 1 {
			t.Fatalf("Pass 1 failed: err=%v calls=%d rep=%+v", err, calls, rep1)
		}

		// Rewrite persisted TrackedPR to simulate a legacy v1 receipt with empty Pack ("").
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint: %v", err)
		}
		key := fleet.PRKey("legacy-svc", "w2-tls-proxy")
		pr := ckpt.PRs[key]
		pr.Pack = ""
		ckpt.PRs[key] = pr
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatalf("Save legacy checkpoint: %v", saveErr)
		}

		// Pass 2: Resume under PackPQC MUST NOT trust the unpack-bound legacy PR receipt.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackPQC,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if findRepoCheckpoint(t, rep2.Repos, "legacy-svc").ResumedFromCache || calls != 2 {
			t.Fatalf("Pass 2 must NOT trust legacy PR receipt with empty Pack; expected 2 calls, got calls=%d repos=%+v", calls, rep2.Repos)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 2: %v", err)
		}
		if ckpt2.PRs[key].Pack != model.PackPQC {
			t.Fatalf("expected Pass 2 to stamp PackPQC on refreshed PR receipt, got %+v", ckpt2.PRs[key])
		}
	})
}

func TestFleetGatePRPackIsolationAndBudgetAccounting(t *testing.T) {
	t.Parallel()
	t.Run("two_pass_hardening_to_all_gate_pr_does_not_collide_or_bypass_max_open_prs", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-gate-b11")
		_, ghLog := installFakeGH(t, root)

		const vulnSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
		const fixedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		repo := initGitRepo(t, filepath.Join(root, "edge-gate"), map[string]string{
			"infra/sg.tf": vulnSG,
		})
		runner := funcRunner{
			name: "sg-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSG)
				return migrate.AgentResponse{Output: "restricted sg"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: --pack hardening --migrate --install-gate --open-prs with MaxOpenPRs=1.
		// Opens /pull/1 for harden/install-gate under pack-scoped key edge-gate/install-gate:hardening.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackHardening,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 (hardening gate open-prs) failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 1: %v", err)
		}
		hardKey := fleet.PRKey("edge-gate", "install-gate:hardening")
		hardGate, ok := ckpt1.PRs[hardKey]
		if !ok || hardGate.Status != fleet.PRStatusOpened || hardGate.Branch != "harden/install-gate" || hardGate.PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("Pass 1 expected opened hardening gate PR at %q (/pull/1), got %+v", hardKey, ckpt1.PRs)
		}
		if ckpt1.CountOpenedPRs() != 1 || rep1.Usage.PRsOpened != 1 {
			t.Fatalf("Pass 1 expected 1 opened PR, got count=%d usage=%d", ckpt1.CountOpenedPRs(), rep1.Usage.PRsOpened)
		}

		// Pass 2: --resume --pack all --migrate --install-gate (NO --open-prs).
		// Must create security/install-gate at distinct key edge-gate/install-gate:all with status=local_branch
		// and empty PRURL (MUST NOT falsely inherit /pull/1 or opened status from hardening gate!).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.3",
			OpenPRs:            false,
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (resume pack=all install-gate local) failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 2: %v", err)
		}
		allKey := fleet.PRKey("edge-gate", "install-gate:all")
		allGate, ok := ckpt2.PRs[allKey]
		if !ok {
			t.Fatalf("Pass 2 expected distinct PackAll gate PR key %q, got %+v", allKey, ckpt2.PRs)
		}
		if allGate.Branch != "security/install-gate" || allGate.Pack != model.PackAll {
			t.Fatalf("Pass 2 unexpected PackAll gate branch/pack: %+v", allGate)
		}
		if allGate.Status != fleet.PRStatusLocalBranch || allGate.PRURL != "" {
			t.Fatalf("Pass 2 MUST NOT inherit opened status or /pull/1 from hardening gate, got %+v", allGate)
		}
		if ckpt2.PRs[hardKey].PRURL != "https://github.com/example/fleet/pull/1" || ckpt2.CountOpenedPRs() != 1 {
			t.Fatalf("Pass 2 clobbered hardening gate PR or opened count: count=%d prs=%+v", ckpt2.CountOpenedPRs(), ckpt2.PRs)
		}

		// Pass 3: --resume --pack all --migrate --install-gate --open-prs --max-open-prs 1.
		// Because /pull/1 is already open (CountOpenedPRs == 1 == MaxOpenPRs), PackAll gate MUST defer!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.3",
			OpenPRs:            true,
			Budget:             fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 (budget-capped open-prs) failed: err=%v rep=%+v", err, rep3)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "edge-gate"); rc3.Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 3 expected RepoBudgetDeferred under MaxOpenPRs=1 (already 1 open), got %+v", rc3)
		}
		if rep3.Usage.PRsOpened != 0 {
			t.Fatalf("Pass 3 must not open additional PR when MaxOpenPRs=1 is full, got usage=%+v", rep3.Usage)
		}

		// Pass 4: --resume --pack all --migrate --install-gate --open-prs --max-open-prs 2.
		// Now has budget for 1 more PR: opens /pull/2 for security/install-gate and accurately increments Usage.PRsOpened & CountOpenedPRs!
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.3",
			OpenPRs:            true,
			Budget:             fleet.Budget{MaxOpenPRs: 2},
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep4.HasFailures() {
			t.Fatalf("Pass 4 (MaxOpenPRs=2 open-prs) failed: err=%v rep=%+v", err, rep4)
		}
		ckpt4, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 4: %v", err)
		}
		allGate4 := ckpt4.PRs[allKey]
		if allGate4.Status != fleet.PRStatusOpened || allGate4.PRURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("Pass 4 expected PackAll gate PR opened as /pull/2, got %+v", allGate4)
		}
		if rep4.Usage.PRsOpened != 1 || ckpt4.CountOpenedPRs() != 2 {
			t.Fatalf("Pass 4 expected Usage.PRsOpened=1 and CountOpenedPRs=2, got usage=%d count=%d", rep4.Usage.PRsOpened, ckpt4.CountOpenedPRs())
		}
		logRaw, err := os.ReadFile(ghLog)
		if err != nil {
			t.Fatalf("read gh.log: %v", err)
		}
		if !strings.Contains(string(logRaw), "--head harden/install-gate") || !strings.Contains(string(logRaw), "--head security/install-gate") {
			t.Fatalf("expected both harden/install-gate and security/install-gate PRs in gh.log:\n%s", string(logRaw))
		}
	})

	t.Run("two_pass_pqc_to_all_gate_pr_zero_branch_collision_with_origin_remote", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-pqc-to-all")
		ghCounter, ghLog := installFakeGH(t, root)

		bareOrigin := filepath.Join(root, "origin.git")
		if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
			t.Fatal(err)
		}
		mustGit(t, bareOrigin, "init", "--bare")

		repo := initGitRepo(t, filepath.Join(root, "svc-pqc-all"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-u", "origin", "main")

		runner := funcRunner{
			name: "tls-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "upgraded nginx tls"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: --pack pqc --migrate --install-gate --open-prs --max-open-prs 1
		// Opens /pull/1 on pqc/install-gate and pushes it to bare origin.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 (pqc install-gate): err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 1: %v", err)
		}
		pqcGate := ckpt1.PRs[fleet.PRKey("svc-pqc-all", "install-gate")]
		if pqcGate.Branch != "pqc/install-gate" || pqcGate.Status != fleet.PRStatusOpened || ckpt1.CountOpenedPRs() != 1 {
			t.Fatalf("Pass 1 expected opened pqc/install-gate PR, got count=%d prs=%+v", ckpt1.CountOpenedPRs(), ckpt1.PRs)
		}

		// Pass 2: --resume --pack all --migrate --install-gate --open-prs --max-open-prs 2
		// Must push distinct security/install-gate cleanly to bare origin (zero non-FF push failure!),
		// keep pqc/install-gate intact, and accurately track CountOpenedPRs() == 2!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:          []string{repo},
			StateDir:           stateDir,
			Resume:             true,
			Pack:               model.PackAll,
			Migrate:            true,
			InstallGate:        true,
			GateReleaseVersion: "0.3.0-rc.3",
			OpenPRs:            true,
			Budget:             fleet.Budget{MaxOpenPRs: 2},
			MaxRetries:         1,
			Runner:             runner,
			Now:                clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (resume pack=all install-gate with origin remote) failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatalf("LoadCheckpoint Pass 2: %v", err)
		}
		if invErr := ckpt2.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 2 ValidateInvariants failed: %v", invErr)
		}
		allGate := ckpt2.PRs[fleet.PRKey("svc-pqc-all", "install-gate:all")]
		if allGate.Branch != "security/install-gate" || allGate.Status != fleet.PRStatusOpened || allGate.PRURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("Pass 2 expected opened security/install-gate (/pull/2), got %+v", allGate)
		}
		if ckpt2.CountOpenedPRs() != 2 || rep2.Usage.PRsOpened != 1 {
			t.Fatalf("Pass 2 expected CountOpenedPRs=2 Usage.PRsOpened=1, got count=%d usage=%d", ckpt2.CountOpenedPRs(), rep2.Usage.PRsOpened)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("expected exactly 2 gh calls total, got %q", strings.TrimSpace(string(raw)))
		}
		logRaw, err := os.ReadFile(ghLog)
		if err != nil {
			t.Fatalf("read gh.log: %v", err)
		}
		if !strings.Contains(string(logRaw), "--head pqc/install-gate") || !strings.Contains(string(logRaw), "--head security/install-gate") {
			t.Fatalf("expected distinct pqc/install-gate and security/install-gate PRs in gh.log:\n%s", string(logRaw))
		}
		// Both gate branches must coexist cleanly on bare origin without clobbering each other.
		if pqcOrigin := mustGit(t, bareOrigin, "show", "pqc/install-gate:.github/workflows/latis-pqc-gate.yml"); strings.Contains(pqcOrigin, "--pack all") {
			t.Fatalf("Pass 2 clobbered pqc/install-gate on origin:\n%s", pqcOrigin)
		}
		if allOrigin := mustGit(t, bareOrigin, "show", "security/install-gate:.github/workflows/latis-security-gate.yml"); !strings.Contains(allOrigin, "--pack all --fail-on-compat") {
			t.Fatalf("Pass 2 security/install-gate on origin missing --pack all:\n%s", allOrigin)
		}
	})

	t.Run("three_pass_cross_pack_same_branch_preserves_opened_and_enforces_max_open_prs", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-cross-pack-max-prs")
		ghCounter, _ := installFakeGH(t, root)

		const vulnSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
		const fixedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
		initGitRepo(t, filepath.Join(root, "repos", "repo-a"), map[string]string{"infra/sg.tf": vulnSG})
		initGitRepo(t, filepath.Join(root, "repos", "repo-b"), map[string]string{"infra/sg.tf": vulnSG})

		manifestPath := filepath.Join(root, "fleet.json")
		manifestJSON := `{
  "version": "1",
  "name": "budget-fleet",
  "repos": [
    {"id": "repo-a", "path": "./repos/repo-a", "priority": 10, "tags": ["a"]},
    {"id": "repo-b", "path": "./repos/repo-b", "priority": 5,  "tags": ["b"]}
  ]
}`
		if err := os.WriteFile(manifestPath, []byte(manifestJSON), 0o600); err != nil {
			t.Fatal(err)
		}

		runner := funcRunner{
			name: "sg-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSG)
				return migrate.AgentResponse{Output: "restricted sg"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: --pack hardening --migrate --open-prs --max-open-prs 1
		// Opens /pull/1 on repo-a/w1-harden-access (branch harden/w1-access-controls) and defers repo-b.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Pack:         model.PackHardening,
			Migrate:      true,
			OpenPRs:      true,
			Budget:       fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		keyA := fleet.PRKey("repo-a", "w1-harden-access")
		if ckpt1.CountOpenedPRs() != 1 || ckpt1.PRs[keyA].Status != fleet.PRStatusOpened || ckpt1.PRs[keyA].PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("Pass 1 expected 1 opened PR on repo-a (/pull/1), got count=%d prs=%+v", ckpt1.CountOpenedPRs(), ckpt1.PRs)
		}
		if findRepoCheckpoint(t, rep1.Repos, "repo-b").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 1 expected repo-b deferred under MaxOpenPRs=1, got %+v", rep1.Repos)
		}

		// Pass 2: --resume --pack all --migrate --tags a (WITHOUT --open-prs).
		// Re-verifies repo-a/w1-harden-access on the exact same branch under PackAll.
		// MUST preserve Status=opened and PRURL=/pull/1 so CountOpenedPRs() stays 1!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Tags:         []string{"a"},
			Pack:         model.PackAll,
			Migrate:      true,
			OpenPRs:      false,
			MaxRetries:   1,
			Runner:       runner,
			Now:          clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		prA2 := ckpt2.PRs[keyA]
		if prA2.Status != fleet.PRStatusOpened || prA2.PRURL != "https://github.com/example/fleet/pull/1" || prA2.Pack != model.PackAll || ckpt2.CountOpenedPRs() != 1 {
			t.Fatalf("Pass 2 downgraded already-opened same-branch PR across pack switch: count=%d pr=%+v", ckpt2.CountOpenedPRs(), prA2)
		}

		// Pass 3: --resume --pack all --migrate --open-prs --max-open-prs 1 --tags b.
		// MUST see CountOpenedPRs()==1 == MaxOpenPRs and DEFER repo-b (cannot open /pull/2!).
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			ManifestPath: manifestPath,
			StateDir:     stateDir,
			Resume:       true,
			Tags:         []string{"b"},
			Pack:         model.PackAll,
			Migrate:      true,
			OpenPRs:      true,
			Budget:       fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:   1,
			Runner:       runner,
			Now:          clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 failed: err=%v rep=%+v", err, rep3)
		}
		if findRepoCheckpoint(t, rep3.Repos, "repo-b").Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 3 bypassed MaxOpenPRs=1 and did not defer repo-b: %+v", rep3.Repos)
		}
		if rep3.Usage.PRsOpened != 0 {
			t.Fatalf("Pass 3 expected Usage.PRsOpened=0, got %+v", rep3.Usage)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("expected exactly 1 gh pr create call across all 3 passes, got %q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("legacy_v1_opened_install_gate_does_not_duplicate_gh_pr_create", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-legacy-gate")
		ghCounter, _ := installFakeGH(t, root)

		repo := initGitRepo(t, filepath.Join(root, "legacy-gate-svc"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})
		runner := funcRunner{
			name: "pqc-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Open gate PR under PackPQC (/pull/1) with MaxOpenPRs=1.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Downgrade gate receipt to legacy v1 (Pack: "").
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		gateKey := fleet.PRKey("legacy-gate-svc", "install-gate")
		g := ckpt1.PRs[gateKey]
		g.Pack = ""
		ckpt1.PRs[gateKey] = g
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Pass 2: Resume with --install-gate --open-prs --max-open-prs 1.
		// Must refresh gate receipt with Pack=pqc and preserve /pull/1 WITHOUT re-invoking gh pr create!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("Pass 2 re-invoked gh pr create for already-opened legacy gate PR; gh calls=%q", strings.TrimSpace(string(raw)))
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		g2 := ckpt2.PRs[gateKey]
		if g2.Pack != model.PackPQC || g2.Status != fleet.PRStatusOpened || g2.PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("Pass 2 did not stamp Pack=pqc while preserving opened gate PR: %+v", g2)
		}
	})

	t.Run("upsert_pr_branch_keyed_inheritance_and_branch_uniqueness_invariant", func(t *testing.T) {
		ckpt := fleet.NewCheckpoint("upsert-branch-keyed", string(policy.ProfileNSAHybrid2026), "/tmp/state", fleet.Budget{}, time.Unix(0, 0).UTC())
		newly1, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "install-gate",
			Pack:       model.PackHardening,
			Branch:     "harden/install-gate",
			BaseBranch: "main",
			PRURL:      "https://github.com/example/fleet/pull/1",
			Status:     fleet.PRStatusOpened,
		})
		if err != nil || !newly1 {
			t.Fatalf("initial UpsertPR failed: newly=%v err=%v", newly1, err)
		}

		// Different head branch at same key with local_branch MUST NOT inherit opened status or /pull/1.
		newly2, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "install-gate",
			Pack:       model.PackHardening,
			Branch:     "pqc/install-gate",
			BaseBranch: "main",
			Status:     fleet.PRStatusLocalBranch,
		})
		if err != nil || newly2 {
			t.Fatalf("branch-changed local UpsertPR failed: newly=%v err=%v", newly2, err)
		}
		got := ckpt.PRs[fleet.PRKey("svc-a", "install-gate")]
		if got.Status != fleet.PRStatusLocalBranch || got.PRURL != "" {
			t.Fatalf("UpsertPR leaked stale status/URL across head branch change: %+v", got)
		}

		// Re-seed opened on harden/w1-access-controls -> main under hardening.
		if _, seedErr := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "w1-harden-access",
			Pack:       model.PackHardening,
			Branch:     "harden/w1-access-controls",
			BaseBranch: "main",
			PRURL:      "https://github.com/example/fleet/pull/10",
			Status:     fleet.PRStatusOpened,
		}); seedErr != nil {
			t.Fatalf("seed step PR: %v", seedErr)
		}

		// Same (Branch, BaseBranch) across a pack change (hardening -> all) MUST preserve opened status
		// and PRURL without downgrading or double-counting!
		newly3, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "w1-harden-access",
			Pack:       model.PackAll,
			Branch:     "harden/w1-access-controls",
			BaseBranch: "main",
			Status:     fleet.PRStatusLocalBranch,
		})
		if err != nil || newly3 {
			t.Fatalf("same-branch cross-pack local UpsertPR failed: newly=%v err=%v", newly3, err)
		}
		gotSameBranch := ckpt.PRs[fleet.PRKey("svc-a", "w1-harden-access")]
		if gotSameBranch.Status != fleet.PRStatusOpened || gotSameBranch.PRURL != "https://github.com/example/fleet/pull/10" || gotSameBranch.Pack != model.PackAll {
			t.Fatalf("UpsertPR failed to preserve opened status/URL on same branch across pack switch: %+v", gotSameBranch)
		}

		// Different BaseBranch (main -> release) at the same key MUST NOT inherit opened status or /pull/10.
		newly4, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "w1-harden-access",
			Pack:       model.PackAll,
			Branch:     "harden/w1-access-controls",
			BaseBranch: "release",
			Status:     fleet.PRStatusLocalBranch,
		})
		if err != nil || newly4 {
			t.Fatalf("base-branch-changed local UpsertPR failed: newly=%v err=%v", newly4, err)
		}
		gotBaseChanged := ckpt.PRs[fleet.PRKey("svc-a", "w1-harden-access")]
		if gotBaseChanged.Status != fleet.PRStatusLocalBranch || gotBaseChanged.PRURL != "" {
			t.Fatalf("UpsertPR leaked stale status/URL across base branch change: %+v", gotBaseChanged)
		}

		// Duplicate (RepoID, Branch) across two distinct PR keys MUST be rejected by BOTH UpsertPR and ValidateInvariants.
		if _, dupErr := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "install-gate:all",
			Pack:       model.PackAll,
			Branch:     "pqc/install-gate",
			BaseBranch: "main",
			Status:     fleet.PRStatusLocalBranch,
		}); dupErr == nil {
			t.Fatal("expected UpsertPR to reject duplicate (RepoID, Branch) across distinct PR keys")
		}

		// Local-branch upsert after PRStatusClosed or PRStatusMerged on the same branch MUST NOT
		// inherit stale PRURL or OriginCommitSHA from the closed/merged PR.
		for _, priorTerminal := range []fleet.PRStatus{fleet.PRStatusClosed, fleet.PRStatusMerged} {
			stepID := "w2-local-after-" + string(priorTerminal)
			branch := "pqc/" + stepID
			prURL := "https://github.com/example/fleet/pull/99"
			if _, err := ckpt.UpsertPR(fleet.TrackedPR{
				RepoID:          "svc-a",
				StepID:          stepID,
				Pack:            model.PackPQC,
				Branch:          branch,
				BaseBranch:      "main",
				CommitSHA:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				OriginCommitSHA: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				PRURL:           prURL,
				Status:          fleet.PRStatusOpened,
			}); err != nil {
				t.Fatalf("seed opened PR before %s: %v", priorTerminal, err)
			}
			if _, err := ckpt.UpsertPR(fleet.TrackedPR{
				RepoID:     "svc-a",
				StepID:     stepID,
				Pack:       model.PackPQC,
				Branch:     branch,
				BaseBranch: "main",
				Status:     priorTerminal,
			}); err != nil {
				t.Fatalf("transition PR to %s: %v", priorTerminal, err)
			}
			terminalPR := ckpt.PRs[fleet.PRKey("svc-a", stepID)]
			if terminalPR.Status != priorTerminal || terminalPR.PRURL != prURL || terminalPR.OriginCommitSHA != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" {
				t.Fatalf("expected %s transition to retain historical PRURL/OriginCommitSHA, got %+v", priorTerminal, terminalPR)
			}

			newlyLocal, err := ckpt.UpsertPR(fleet.TrackedPR{
				RepoID:     "svc-a",
				StepID:     stepID,
				Pack:       model.PackPQC,
				Branch:     branch,
				BaseBranch: "main",
				CommitSHA:  "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				Status:     fleet.PRStatusLocalBranch,
			})
			if err != nil || newlyLocal {
				t.Fatalf("fresh local_branch upsert after %s failed: newly=%v err=%v", priorTerminal, newlyLocal, err)
			}
			freshLocal := ckpt.PRs[fleet.PRKey("svc-a", stepID)]
			if freshLocal.Status != fleet.PRStatusLocalBranch || freshLocal.PRURL != "" || freshLocal.OriginCommitSHA != "" || freshLocal.CommitSHA != "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" {
				t.Fatalf("local_branch upsert after %s leaked stale remote metadata: %+v", priorTerminal, freshLocal)
			}
		}

		dupKey := fleet.PRKey("svc-a", "install-gate:all")
		ckpt.PRs[dupKey] = fleet.TrackedPR{
			Key:        dupKey,
			RepoID:     "svc-a",
			StepID:     "install-gate:all",
			Pack:       model.PackAll,
			Branch:     "pqc/install-gate",
			BaseBranch: "main",
			Status:     fleet.PRStatusLocalBranch,
		}
		if invErr := ckpt.ValidateInvariants(); invErr == nil {
			t.Fatal("expected ValidateInvariants to reject duplicate (RepoID, Branch) across distinct PR keys")
		}
	})
}

func TestFleetMarkdownShowsPerRepoPackOverrides(t *testing.T) {
	t.Parallel()
	rep := &fleet.Report{
		FleetName: "mixed-fleet",
		StateDir:  "/tmp/state",
		Policy:    string(policy.ProfileNSAHybrid2026),
		Pack:      model.PackPQC,
		Summary:   fleet.Summary{TotalRepos: 2, Completed: 2},
		Repos: []fleet.RepoCheckpoint{
			{RepoID: "repo-a", Status: fleet.RepoCompleted, Pack: model.PackPQC},
			{RepoID: "repo-b", Status: fleet.RepoCompleted, Pack: model.PackHardening, ResumedFromCache: true},
		},
	}
	md := fleet.RenderMarkdown(rep)
	if !strings.Contains(md, "- Pack overrides: `repo-b=hardening`\n") {
		t.Fatalf("expected fleet markdown header to list per-repo pack override:\n%s", md)
	}
	if !strings.Contains(md, "| `repo-b` | `completed` | 0 (0) | 0 | 0 | - | pack=hardening; resumed from checkpoint |") {
		t.Fatalf("expected repo-b row details to show pack=hardening override:\n%s", md)
	}
	if strings.Contains(md, "pack=pqc") {
		t.Fatalf("non-overriding repo-a should not emit pack override noise:\n%s", md)
	}
}

func TestFleetCrossPackStackedPRSyncWithOrigin(t *testing.T) {
	t.Parallel()
	const vulnSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	const fixedSGv1 = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`
	const fixedSGv2 = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
`
	// Compliant PQC TLS 1.3 + X25519MLKEM768 so --pack all keeps the exact 2-step
	// Wave 1 (w1-harden-access) -> Wave 2 (w2-harden-edge) stacked PR chain.
	const vulnEdgeNginx = `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      proxy_pass http://backend;
    }
  }
}
`
	const fixedEdgeNginx = `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://backend;
    }
  }
}
`

	initBackedRepo := func(t *testing.T, root, name string, files map[string]string) (repo, bareOrigin string) {
		t.Helper()
		bareOrigin = filepath.Join(root, name+"-origin.git")
		initBareOriginDir(t, bareOrigin)
		repo = initGitRepo(t, filepath.Join(root, name), files)
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-u", "origin", "main")
		return repo, bareOrigin
	}

	t.Run("identical_tree_fast_restores_origin_sha_and_unblocks_stacked_wave2", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-stacked-identical")
		ghCounter, ghLog := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-stacked", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		runnerCalls := 0
		runner := funcRunner{
			name: "stacked-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				runnerCalls++
				switch req.Step.ID {
				case "w1-harden-access":
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSGv1)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				case "w2-harden-edge":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
					return migrate.AgentResponse{Output: "fixed nginx rate limit"}, nil
				default:
					t.Fatalf("unexpected step %s", req.Step.ID)
					return migrate.AgentResponse{}, nil
				}
			},
		}
		clk := fixedClock(5)

		// Pass 1 (timestamp T0): --pack hardening --migrate --open-prs --max-open-prs 1.
		// Opens /pull/1 on harden/w1-access-controls, pushes it to bare origin, defers Wave 2.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "svc-stacked"); rc1.Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 1 expected RepoBudgetDeferred after opening Wave 1 PR, got %+v", rc1)
		}
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1Key := fleet.PRKey("svc-stacked", "w1-harden-access")
		w1PR1 := ckpt1.PRs[w1Key]
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		if w1PR1.Status != fleet.PRStatusOpened || w1PR1.PRURL != "https://github.com/example/fleet/pull/1" || w1PR1.CommitSHA != w1SHA1 {
			t.Fatalf("Pass 1 Wave 1 PR mismatch: pr=%+v originSHA=%s", w1PR1, w1SHA1)
		}

		// Pass 2 (timestamp T0 + 5s): --resume --pack all --migrate --open-prs --max-open-prs 2.
		// Re-verifies Wave 1 with byte-identical tree; must fast-restore local harden/w1-access-controls
		// back to w1SHA1 (matching origin with zero force-push) so stacked Wave 2 opens /pull/2!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (cross-pack stacked resume) failed: err=%v rep=%+v", err, rep2)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-stacked"); rc2.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 2 expected RepoCompleted, got %+v", rc2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if invErr := ckpt2.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 2 ValidateInvariants: %v", invErr)
		}
		w1PR2 := ckpt2.PRs[w1Key]
		w2Key := fleet.PRKey("svc-stacked", "w2-harden-edge")
		w2PR2 := ckpt2.PRs[w2Key]

		localW1SHA := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls")
		originW1SHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		if localW1SHA != w1SHA1 || originW1SHA != w1SHA1 || w1PR2.CommitSHA != w1SHA1 {
			t.Fatalf("Pass 2 should fast-restore original Wave 1 SHA %s without force-push; local=%s origin=%s ckpt=%s", w1SHA1, localW1SHA, originW1SHA, w1PR2.CommitSHA)
		}
		if w1PR2.Status != fleet.PRStatusOpened || w1PR2.PRURL != "https://github.com/example/fleet/pull/1" || w1PR2.Pack != model.PackAll {
			t.Fatalf("Pass 2 unexpected Wave 1 PR metadata: %+v", w1PR2)
		}
		if w2PR2.Status != fleet.PRStatusOpened || w2PR2.PRURL != "https://github.com/example/fleet/pull/2" || w2PR2.Pack != model.PackAll {
			t.Fatalf("Pass 2 expected stacked Wave 2 PR opened as /pull/2, got %+v", w2PR2)
		}
		originW2SHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit")
		originW2Parent := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit^")
		if originW2SHA != w2PR2.CommitSHA || originW2Parent != w1SHA1 {
			t.Fatalf("origin Wave 2 ancestry mismatch: w2=%s parent=%s want w2=%s parent=%s", originW2SHA, originW2Parent, w2PR2.CommitSHA, w1SHA1)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("expected exactly 2 gh pr create calls total, got %q", strings.TrimSpace(string(raw)))
		}
		logRaw, err := os.ReadFile(ghLog)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(logRaw), "--base harden/w1-access-controls --head harden/w2-edge-waf-ratelimit") {
			t.Fatalf("expected stacked Wave 2 gh pr create in gh.log:\n%s", string(logRaw))
		}

		// Pass 3: Identical resume must hit cache with 0 new runner or gh calls.
		callsBeforePass3 := runnerCalls
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 failed: err=%v rep=%+v", err, rep3)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "svc-stacked"); !rc3.ResumedFromCache || runnerCalls != callsBeforePass3 {
			t.Fatalf("Pass 3 expected cache hit with 0 new runner calls, got rc=%+v callsBefore=%d callsAfter=%d", rc3, callsBeforePass3, runnerCalls)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("Pass 3 unexpectedly invoked gh again: count=%q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("changed_tree_pushes_with_force_with_lease_and_unblocks_stacked_wave2", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-stacked-changed")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-changed", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		sgContent := fixedSGv1
		runner := funcRunner{
			name: "stacked-updater",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				switch req.Step.ID {
				case "w1-harden-access":
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", sgContent)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				case "w2-harden-edge":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
					return migrate.AgentResponse{Output: "fixed nginx"}, nil
				default:
					t.Fatalf("unexpected step %s", req.Step.ID)
					return migrate.AgentResponse{}, nil
				}
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on harden/w1-access-controls with fixedSGv1.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")

		// Pass 2: Wave 1 produces a DIFFERENT verified tree (fixedSGv2). Must push cleanly
		// via --force-with-lease to origin, update checkpoint CommitSHA, and open Wave 2 /pull/2!
		sgContent = fixedSGv2
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (tree-changed lease push) failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1PR2 := ckpt2.PRs[fleet.PRKey("svc-changed", "w1-harden-access")]
		w2PR2 := ckpt2.PRs[fleet.PRKey("svc-changed", "w2-harden-edge")]
		originW1SHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		if originW1SHA == w1SHA1 || originW1SHA != w1PR2.CommitSHA {
			t.Fatalf("expected origin Wave 1 updated via lease push to new SHA: old=%s origin=%s ckpt=%s", w1SHA1, originW1SHA, w1PR2.CommitSHA)
		}
		if originSG := mustGit(t, bareOrigin, "show", "refs/heads/harden/w1-access-controls:infra/sg.tf"); !strings.Contains(originSG, "10.20.0.0/16") {
			t.Fatalf("expected updated SG CIDR on origin Wave 1 branch, got:\n%s", originSG)
		}
		if w1PR2.PRURL != "https://github.com/example/fleet/pull/1" || w2PR2.PRURL != "https://github.com/example/fleet/pull/2" {
			t.Fatalf("unexpected PR URLs after lease push: w1=%+v w2=%+v", w1PR2, w2PR2)
		}
		originW2Parent := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit^")
		if originW2Parent != originW1SHA {
			t.Fatalf("Wave 2 parent on origin = %s, want updated Wave 1 SHA %s", originW2Parent, originW1SHA)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("expected 2 total gh pr create calls, got %q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("external_origin_push_fails_closed_on_lease_mismatch", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-lease-conflict")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-conflict", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		sgContent := fixedSGv1
		runner := funcRunner{
			name: "conflict-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.ID == "w1-harden-access" {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", sgContent)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 at w1SHA1.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")

		// Simulate a human reviewer pushing a commit directly onto origin/harden/w1-access-controls.
		reviewerClone := filepath.Join(root, "reviewer-clone")
		mustGit(t, root, "clone", "-q", bareOrigin, reviewerClone)
		mustGit(t, reviewerClone, "config", "user.name", "Reviewer")
		mustGit(t, reviewerClone, "config", "user.email", "reviewer@latis.invalid")
		mustGit(t, reviewerClone, "config", "commit.gpgsign", "false")
		mustGit(t, reviewerClone, "checkout", "-q", "harden/w1-access-controls")
		writeRepoFile(t, reviewerClone, "REVIEW_NOTE.txt", "human review commit\n")
		mustGit(t, reviewerClone, "add", "REVIEW_NOTE.txt")
		mustGit(t, reviewerClone, "commit", "-q", "-m", "human review edit")
		mustGit(t, reviewerClone, "push", "-q", "origin", "harden/w1-access-controls")
		humanSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")

		// Pass 2: Re-verifying Wave 1 under PackAll must fail closed on --force-with-lease,
		// preserving the human commit on origin and never recording a desynced local CommitSHA!
		sgContent = fixedSGv2
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-conflict")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "lease") {
			t.Fatalf("Pass 2 expected RepoFailed with lease error, got status=%s error=%q", rc2.Status, rc2.Error)
		}
		if gotOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls"); gotOrigin != humanSHA {
			t.Fatalf("Pass 2 clobbered external reviewer commit on origin: got %s, want %s", gotOrigin, humanSHA)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1PR2 := ckpt2.PRs[fleet.PRKey("svc-conflict", "w1-harden-access")]
		if w1PR2.CommitSHA != w1SHA1 {
			t.Fatalf("Pass 2 must NOT record unpushed local CommitSHA under PRStatusOpened: got %s, want %s", w1PR2.CommitSHA, w1SHA1)
		}
		if gotLocal := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls"); gotLocal != w1SHA1 {
			t.Fatalf("Pass 2 must CAS-restore local branch on sync failure: got %s, want %s", gotLocal, w1SHA1)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("Pass 2 must NOT open Wave 2 PR after Wave 1 lease push failed; gh count=%q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("external_origin_push_after_git_fetch_fails_closed_and_cas_restores_local_branch", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-fetch-clobber")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-fetch-clobber", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		sgContent := fixedSGv1
		runner := funcRunner{
			name: "fetch-clobber-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.ID == "w1-harden-access" {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", sgContent)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on harden/w1-access-controls at w1SHA1.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1Key := fleet.PRKey("svc-fetch-clobber", "w1-harden-access")
		if ckpt1.PRs[w1Key].OriginCommitSHA != w1SHA1 {
			t.Fatalf("Pass 1 expected OriginCommitSHA=%s, got %+v", w1SHA1, ckpt1.PRs[w1Key])
		}

		// Human reviewer pushes REVIEW_NOTE.txt to origin, and local repo runs `git fetch origin`
		// so refs/remotes/origin/harden/w1-access-controls advances to humanSHA.
		reviewerClone := filepath.Join(root, "reviewer-clone")
		mustGit(t, root, "clone", "-q", bareOrigin, reviewerClone)
		mustGit(t, reviewerClone, "config", "user.name", "Reviewer")
		mustGit(t, reviewerClone, "config", "user.email", "reviewer@latis.invalid")
		mustGit(t, reviewerClone, "config", "commit.gpgsign", "false")
		mustGit(t, reviewerClone, "checkout", "-q", "harden/w1-access-controls")
		writeRepoFile(t, reviewerClone, "REVIEW_NOTE.txt", "human review commit after fetch\n")
		mustGit(t, reviewerClone, "add", "REVIEW_NOTE.txt")
		mustGit(t, reviewerClone, "commit", "-q", "-m", "human review edit")
		mustGit(t, reviewerClone, "push", "-q", "origin", "harden/w1-access-controls")
		humanSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")

		mustGit(t, repo, "fetch", "origin")
		if gotTracking := mustGit(t, repo, "rev-parse", "refs/remotes/origin/harden/w1-access-controls"); gotTracking != humanSHA {
			t.Fatalf("expected fetched remote tracking ref %s, got %s", humanSHA, gotTracking)
		}

		// Pass 2: --resume --pack all --open-prs MUST fail closed against checkpoint OriginCommitSHA,
		// preserve humanSHA on origin, and CAS-restore local branch back to w1SHA1!
		sgContent = fixedSGv2
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-fetch-clobber")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "lease") {
			t.Fatalf("Pass 2 expected RepoFailed with lease error after git fetch, got status=%s error=%q", rc2.Status, rc2.Error)
		}
		if gotOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls"); gotOrigin != humanSHA {
			t.Fatalf("Pass 2 clobbered reviewer commit on origin after git fetch: got %s, want %s", gotOrigin, humanSHA)
		}
		if gotLocal := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls"); gotLocal != w1SHA1 {
			t.Fatalf("Pass 2 must CAS-restore local branch to %s on sync failure, got %s", w1SHA1, gotLocal)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if ckpt2.PRs[w1Key].CommitSHA != w1SHA1 || ckpt2.PRs[w1Key].OriginCommitSHA != w1SHA1 {
			t.Fatalf("Pass 2 altered checkpoint SHAs after failed sync: %+v", ckpt2.PRs[w1Key])
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("Pass 2 must not open Wave 2 PR after sync failure; gh count=%q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("cleared_origin_and_commit_sha_refuses_blind_force_push", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-no-lease")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-no-lease", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		sgContent := fixedSGv1
		runner := funcRunner{
			name: "no-lease-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.ID == "w1-harden-access" {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", sgContent)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}
		clk := fixedClock(5)

		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		w1SHA1 := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls")

		// Reviewer pushes commit onto origin; remove local tracking ref and clear both
		// OriginCommitSHA and CommitSHA in checkpoint to simulate missing lease anchor.
		reviewerClone := filepath.Join(root, "reviewer-clone")
		mustGit(t, root, "clone", "-q", bareOrigin, reviewerClone)
		mustGit(t, reviewerClone, "config", "user.name", "Reviewer")
		mustGit(t, reviewerClone, "config", "user.email", "reviewer@latis.invalid")
		mustGit(t, reviewerClone, "config", "commit.gpgsign", "false")
		mustGit(t, reviewerClone, "checkout", "-q", "harden/w1-access-controls")
		writeRepoFile(t, reviewerClone, "REVIEW_NOTE.txt", "do not blindly overwrite\n")
		mustGit(t, reviewerClone, "add", "REVIEW_NOTE.txt")
		mustGit(t, reviewerClone, "commit", "-q", "-m", "human commit")
		mustGit(t, reviewerClone, "push", "-q", "origin", "harden/w1-access-controls")
		humanSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")

		mustGit(t, repo, "update-ref", "-d", "refs/remotes/origin/harden/w1-access-controls")
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1Key := fleet.PRKey("svc-no-lease", "w1-harden-access")
		pr := ckpt1.PRs[w1Key]
		pr.CommitSHA = ""
		pr.OriginCommitSHA = ""
		ckpt1.PRs[w1Key] = pr
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		sgContent = fixedSGv2
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-no-lease")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "lease") {
			t.Fatalf("Pass 2 expected RepoFailed refusing blind push, got status=%s error=%q", rc2.Status, rc2.Error)
		}
		if gotOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls"); gotOrigin != humanSHA {
			t.Fatalf("Pass 2 blindly overwrote origin without recorded lease SHA: got %s, want %s", gotOrigin, humanSHA)
		}
		if gotLocal := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls"); gotLocal != w1SHA1 {
			t.Fatalf("Pass 2 must CAS-restore local branch to prior local SHA %s even when checkpoint CommitSHA is empty, got %s", w1SHA1, gotLocal)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("Pass 2 must not open additional PRs after blind push refusal; gh count=%q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("local_only_resume_with_changed_tree_preserves_origin_commit_sha", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-local-preserves-origin")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-local-origin", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		sgContent := fixedSGv1
		runner := funcRunner{
			name: "local-origin-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.ID == "w1-harden-access" {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", sgContent)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on harden/w1-access-controls at w1SHA1.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		w1Key := fleet.PRKey("svc-local-origin", "w1-harden-access")

		// Also verify legacy checkpoint upgrade path: clear OriginCommitSHA on opened PR before
		// Pass 2 local-only run; UpsertPR must preserve prev.CommitSHA (w1SHA1) as OriginCommitSHA.
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		legacyPR := ckpt1.PRs[w1Key]
		if legacyPR.OriginCommitSHA != w1SHA1 {
			t.Fatalf("Pass 1 expected OriginCommitSHA=%s, got %+v", w1SHA1, legacyPR)
		}
		legacyPR.OriginCommitSHA = ""
		ckpt1.PRs[w1Key] = legacyPR
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Pass 2: OpenPRs=false with changed tree (fixedSGv2) creates local commit w1SHA2 != w1SHA1.
		// Must preserve OriginCommitSHA == w1SHA1 instead of overwriting it with unpushed local SHA!
		sgContent = fixedSGv2
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    false,
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (local OpenPRs=false) failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1PR2 := ckpt2.PRs[w1Key]
		localW1SHA2 := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls")
		if w1PR2.Status != fleet.PRStatusOpened || w1PR2.CommitSHA != localW1SHA2 || localW1SHA2 == w1SHA1 {
			t.Fatalf("Pass 2 expected local CommitSHA updated to new commit %s (!= %s), got %+v", localW1SHA2, w1SHA1, w1PR2)
		}
		if w1PR2.OriginCommitSHA != w1SHA1 {
			t.Fatalf("Pass 2 OpenPRs=false must preserve OriginCommitSHA=%s (not overwrite with unpushed %s), got %+v", w1SHA1, localW1SHA2, w1PR2)
		}
		if gotOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls"); gotOrigin != w1SHA1 {
			t.Fatalf("Pass 2 OpenPRs=false must not push to origin: got %s, want %s", gotOrigin, w1SHA1)
		}

		// Pass 3: OpenPRs=true must detect origin != local, push cleanly using preserved lease w1SHA1,
		// update OriginCommitSHA to the pushed commit, and open stacked Wave 2 /pull/2!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:10Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 (OpenPRs=true sync after local pass) failed: err=%v rep=%+v", err, rep3)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1PR3 := ckpt3.PRs[w1Key]
		originW1SHA3 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		if originW1SHA3 == w1SHA1 || w1PR3.CommitSHA != originW1SHA3 || w1PR3.OriginCommitSHA != originW1SHA3 {
			t.Fatalf("Pass 3 expected origin and checkpoint synced to new commit: origin=%s pr=%+v", originW1SHA3, w1PR3)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("Pass 3 expected Wave 2 /pull/2 opened (total 2 gh calls), got %q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("deleted_remote_branch_fails_closed_without_resurrection", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-deleted-remote")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-deleted-remote", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		runner := funcRunner{
			name: "deleted-remote-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				if req.Step.ID == "w1-harden-access" {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSGv1)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on harden/w1-access-controls and pushes to origin.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")

		// Simulate PR merged/closed and remote branch deleted on origin.
		mustGit(t, bareOrigin, "update-ref", "-d", "refs/heads/harden/w1-access-controls")

		// Pass 2: --resume --open-prs MUST fail closed without resurrecting origin/harden/w1-access-controls!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-deleted-remote")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "resurrect") {
			t.Fatalf("Pass 2 expected RepoFailed refusing remote branch resurrection, got status=%s error=%q", rc2.Status, rc2.Error)
		}
		refCheck := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "rev-parse", "--verify", "--quiet", "refs/heads/harden/w1-access-controls")
		if refCheck.Run() == nil {
			t.Fatal("Pass 2 resurrected deleted remote branch refs/heads/harden/w1-access-controls on origin")
		}
		if gotLocal := mustGit(t, repo, "rev-parse", "refs/heads/harden/w1-access-controls"); gotLocal != w1SHA1 {
			t.Fatalf("Pass 2 must CAS-restore local branch to %s on sync failure, got %s", w1SHA1, gotLocal)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("Pass 2 must not open Wave 2 PR against deleted base branch; gh count=%q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("merged_install_gate_does_not_resurrect_remote_gate_branch", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-merged-gate")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-merged-gate", map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runnerCalls := 0
		runner := funcRunner{
			name: "pqc-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				runnerCalls++
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed tls"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on pqc/install-gate with MaxOpenPRs=1 (defers w2-tls-proxy).
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Merge pqc/install-gate into main, push main to origin, and delete origin/pqc/install-gate.
		mustGitWithDate(t, repo, "2026-12-14T12:00:02Z", "merge", "--no-ff", "-m", "merge pqc gate PR", "pqc/install-gate")
		mustGit(t, repo, "push", "origin", "main")
		mustGit(t, bareOrigin, "update-ref", "-d", "refs/heads/pqc/install-gate")
		mustGit(t, repo, "branch", "-D", "pqc/install-gate")
		mainMergedSHA := mustGit(t, repo, "rev-parse", "main")

		// Pass 2: --resume --install-gate --open-prs MUST NOT push mainSHA onto origin/pqc/install-gate;
		// it marks the gate PR as merged (freeing MaxOpenPRs=1) and opens w2-tls-proxy as /pull/2!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 (merged install-gate resume) failed: err=%v rep=%+v", err, rep2)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-merged-gate"); rc2.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 2 expected RepoCompleted, got %+v", rc2)
		}
		gateCheck := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "rev-parse", "--verify", "--quiet", "refs/heads/pqc/install-gate")
		if gateCheck.Run() == nil {
			t.Fatal("Pass 2 pushed/resurrected refs/heads/pqc/install-gate on origin after merge into main")
		}
		localGateCheck := exec.CommandContext(t.Context(), "git", "-C", repo, "rev-parse", "--verify", "--quiet", "refs/heads/pqc/install-gate")
		if localGateCheck.Run() == nil {
			t.Fatal("Pass 2 recreated deleted local branch refs/heads/pqc/install-gate after merge into main")
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if invErr := ckpt2.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 2 ValidateInvariants failed: %v", invErr)
		}
		gatePR2 := ckpt2.PRs[fleet.PRKey("svc-merged-gate", "install-gate")]
		if gatePR2.Status != fleet.PRStatusMerged || gatePR2.CommitSHA != mainMergedSHA || gatePR2.PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("Pass 2 expected merged gate PR anchored at %s preserving /pull/1, got %+v", mainMergedSHA, gatePR2)
		}
		if ckpt2.CountOpenedPRs() != 1 || rep2.Summary.MergedPRs != 1 {
			t.Fatalf("Pass 2 expected CountOpenedPRs=1 and MergedPRs=1, got open=%d summary=%+v", ckpt2.CountOpenedPRs(), rep2.Summary)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("Pass 2 expected w2-tls-proxy PR opened as /pull/2 (total 2 gh calls), got %q", strings.TrimSpace(string(raw)))
		}

		// Pass 3: Resuming again on the same merged mainSHA must cache-hit cleanly with 0 new runner/gh calls
		// and still never resurrect origin/pqc/install-gate.
		callsBeforePass3 := runnerCalls
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 failed: err=%v rep=%+v", err, rep3)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "svc-merged-gate"); !rc3.ResumedFromCache || runnerCalls != callsBeforePass3 {
			t.Fatalf("Pass 3 expected cache hit with 0 runner calls, got rc=%+v calls=%d/%d", rc3, runnerCalls, callsBeforePass3)
		}
		gateCheck3 := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "rev-parse", "--verify", "--quiet", "refs/heads/pqc/install-gate")
		if gateCheck3.Run() == nil {
			t.Fatal("Pass 3 unexpectedly resurrected refs/heads/pqc/install-gate on origin")
		}
	})

	t.Run("updated_wave1_evicts_cached_wave2_and_restacks_on_origin", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-evict-wave2")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-evict-w2", map[string]string{
			"infra/sg.tf":     vulnSG,
			"nginx/site.conf": vulnEdgeNginx,
		})

		sgContent := fixedSGv1
		var calledSteps []string
		runner := funcRunner{
			name: "evict-wave2-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calledSteps = append(calledSteps, req.Step.ID)
				if req.Step.ID == "w1-harden-access" {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", sgContent)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				}
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
				return migrate.AgentResponse{Output: "fixed nginx"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens Wave 1 (w1SHA1, /pull/1) + stacked Wave 2 (w2SHA1, /pull/2).
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "svc-evict-w2"); rc1.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 1 expected RepoCompleted, got %+v", rc1)
		}
		w1SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		w2SHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit")

		// Invalidate local Wave 1 branch so Pass 2 re-runs Wave 1 and produces w1SHA2 != w1SHA1.
		mustGit(t, repo, "branch", "-D", "harden/w1-access-controls")
		sgContent = fixedSGv2
		calledSteps = nil

		// Pass 2: Wave 1 produces w1SHA2; Wave 2 MUST be evicted from verifiedIDs, re-run on top
		// of w1SHA2, push updated Wave 2 to origin, and satisfy gitIsAncestor(w1SHA2, origin/w2)!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		if rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-evict-w2"); rc2.Status != fleet.RepoCompleted || rc2.ResumedFromCache {
			t.Fatalf("Pass 2 expected non-cached RepoCompleted, got %+v", rc2)
		}
		if len(calledSteps) != 2 || calledSteps[0] != "w1-harden-access" || calledSteps[1] != "w2-harden-edge" {
			t.Fatalf("Pass 2 expected both w1-harden-access and evicted w2-harden-edge to run, got %v", calledSteps)
		}

		w1SHA2 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w1-access-controls")
		w2SHA2 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit")
		if w1SHA2 == w1SHA1 || w2SHA2 == w2SHA1 {
			t.Fatalf("Pass 2 expected updated Wave 1 and Wave 2 SHAs on origin: w1=%s->%s w2=%s->%s", w1SHA1, w1SHA2, w2SHA1, w2SHA2)
		}
		ancCmd := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "merge-base", "--is-ancestor", w1SHA2, w2SHA2)
		if ancErr := ancCmd.Run(); ancErr != nil {
			t.Fatalf("expected w1SHA2 (%s) to be ancestor of origin Wave 2 (%s), merge-base failed: %v", w1SHA2, w2SHA2, ancErr)
		}
		if originW2Parent := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit^"); originW2Parent != w1SHA2 {
			t.Fatalf("origin Wave 2 parent = %s, want w1SHA2 %s", originW2Parent, w1SHA2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		w1PR2 := ckpt2.PRs[fleet.PRKey("svc-evict-w2", "w1-harden-access")]
		w2PR2 := ckpt2.PRs[fleet.PRKey("svc-evict-w2", "w2-harden-edge")]
		if w1PR2.CommitSHA != w1SHA2 || w1PR2.OriginCommitSHA != w1SHA2 || w2PR2.CommitSHA != w2SHA2 || w2PR2.OriginCommitSHA != w2SHA2 {
			t.Fatalf("Pass 2 checkpoint SHA mismatch: w1=%+v w2=%+v", w1PR2, w2PR2)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "2" {
			t.Fatalf("Pass 2 must reuse existing /pull/1 and /pull/2 without extra gh calls, got %q", strings.TrimSpace(string(raw)))
		}

		// Also verify ancestry check when Wave 2 is orphaned on an older Wave 1 commit while
		// Wave 1's local+origin+checkpoint all point at w1SHA2: Pass 3 MUST NOT skip and MUST re-stack Wave 2!
		mustGit(t, repo, "update-ref", "refs/heads/harden/w2-edge-waf-ratelimit", w2SHA1)
		mustGit(t, bareOrigin, "update-ref", "refs/heads/harden/w2-edge-waf-ratelimit", w2SHA1)
		mustGit(t, repo, "update-ref", "refs/remotes/origin/harden/w2-edge-waf-ratelimit", w2SHA1)
		w2PR2.CommitSHA = w2SHA1
		w2PR2.OriginCommitSHA = w2SHA1
		ckpt2.PRs[fleet.PRKey("svc-evict-w2", "w2-harden-edge")] = w2PR2
		if saveErr := ckpt2.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		calledSteps = nil
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:     gitDateGetenv("2026-12-14T12:00:10Z"),
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 (orphaned Wave 2 detection) failed: err=%v rep=%+v", err, rep3)
		}
		if rc3 := findRepoCheckpoint(t, rep3.Repos, "svc-evict-w2"); rc3.ResumedFromCache || rc3.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 3 must not skip repo when Wave 2 is orphaned off Wave 1, got %+v", rc3)
		}
		if len(calledSteps) != 1 || calledSteps[0] != "w2-harden-edge" {
			t.Fatalf("Pass 3 expected only orphaned w2-harden-edge to re-run, got %v", calledSteps)
		}
		w2SHA3 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit")
		if originW2Parent3 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/harden/w2-edge-waf-ratelimit^"); originW2Parent3 != w1SHA2 {
			t.Fatalf("Pass 3 origin Wave 2 parent = %s, want w1SHA2 %s (w2=%s)", originW2Parent3, w1SHA2, w2SHA3)
		}
	})

	t.Run("already_opened_gate_branch_syncs_with_origin_on_legacy_resume", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-gate-origin-sync")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-gate-sync", map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "pqc-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed tls"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1 (T0): Open gate PR on pqc/install-gate and push to bare origin.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		gateSHA1 := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate")

		// Simulate legacy v1 gate receipt (empty Pack) so Pass 2 re-runs InstallGateOnly with OpenPRs=false.
		ckpt1, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		gateKey := fleet.PRKey("svc-gate-sync", "install-gate")
		g := ckpt1.PRs[gateKey]
		g.Pack = ""
		ckpt1.PRs[gateKey] = g
		if saveErr := ckpt1.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Pass 2 (T0 + 5s): Must fast-restore local pqc/install-gate to gateSHA1 matching origin!
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		g2 := ckpt2.PRs[gateKey]
		localGateSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/install-gate")
		originGateSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate")
		if localGateSHA != gateSHA1 || originGateSHA != gateSHA1 || g2.CommitSHA != gateSHA1 {
			t.Fatalf("expected gate fast-restore to %s; local=%s origin=%s ckpt=%s", gateSHA1, localGateSHA, originGateSHA, g2.CommitSHA)
		}
		if g2.Pack != model.PackPQC || g2.Status != fleet.PRStatusOpened || g2.PRURL != "https://github.com/example/fleet/pull/1" {
			t.Fatalf("unexpected gate PR after sync: %+v", g2)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
			t.Fatalf("expected 1 gh call total, got %q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("detached_head_on_old_merged_gate_commit_does_not_skip_gate_when_base_branch_moves", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-detached-gate")
		ghCounter, _ := installFakeGH(t, root)
		repo, bareOrigin := initBackedRepo(t, root, "svc-detached-gate", map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
		})

		runner := funcRunner{
			name: "pqc-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
				return migrate.AgentResponse{Output: "fixed tls"}, nil
			},
		}
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on pqc/install-gate with MaxOpenPRs=1 (defers w2-tls-proxy).
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:00Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Merge pqc/install-gate into main (M1), push main, and delete gate branch locally & on origin.
		mustGitWithDate(t, repo, "2026-12-14T12:00:02Z", "merge", "--no-ff", "-m", "merge pqc gate PR", "pqc/install-gate")
		mustGit(t, repo, "push", "origin", "main")
		mustGit(t, bareOrigin, "update-ref", "-d", "refs/heads/pqc/install-gate")
		mustGit(t, repo, "branch", "-D", "pqc/install-gate")
		mergedM1 := mustGit(t, repo, "rev-parse", "main")

		// Pass 2: Marks gate PR as merged at M1 and opens w2-tls-proxy as /pull/2.
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:05Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		gateKey := fleet.PRKey("svc-detached-gate", "install-gate")
		if g2 := ckpt2.PRs[gateKey]; g2.Status != fleet.PRStatusMerged || g2.CommitSHA != mergedM1 {
			t.Fatalf("Pass 2 expected merged gate at M1 (%s), got %+v", mergedM1, g2)
		}

		// Advance main to M2 removing .github/workflows/latis-pqc-gate.yml, then detach HEAD back on M1.
		mustGit(t, repo, "rm", ".github/workflows/latis-pqc-gate.yml")
		mustGitWithDate(t, repo, "2026-12-14T12:00:08Z", "commit", "-m", "revert pqc gate workflow")
		mustGit(t, repo, "push", "origin", "main")
		revertedM2 := mustGit(t, repo, "rev-parse", "main")
		if revertedM2 == mergedM1 {
			t.Fatalf("expected M2 != M1, both %s", mergedM1)
		}
		mustGit(t, repo, "checkout", "--detach", mergedM1)
		if gotHead := mustGit(t, repo, "rev-parse", "HEAD"); gotHead != mergedM1 {
			t.Fatalf("expected detached HEAD at M1 (%s), got %s", mergedM1, gotHead)
		}

		// Pass 3: --resume --pack pqc --migrate --install-gate --open-prs MUST NOT skip --install-gate
		// despite detached HEAD == M1; it must install the gate workflow onto M2 and open a new PR!
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			Getenv:      gitDateGetenv("2026-12-14T12:00:12Z"),
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackPQC,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 2},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 (detached HEAD on M1, main at M2) failed: err=%v rep=%+v", err, rep3)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "svc-detached-gate")
		if rc3.ResumedFromCache || rc3.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 3 expected non-cached RepoCompleted, got %+v", rc3)
		}
		ckpt3, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		if invErr := ckpt3.ValidateInvariants(); invErr != nil {
			t.Fatalf("Pass 3 ValidateInvariants: %v", invErr)
		}
		gatePR3 := ckpt3.PRs[gateKey]
		localGateSHA := mustGit(t, repo, "rev-parse", "refs/heads/pqc/install-gate")
		originGateSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate")
		if gatePR3.Status != fleet.PRStatusOpened || gatePR3.CommitSHA != localGateSHA || originGateSHA != localGateSHA || gatePR3.OriginCommitSHA != localGateSHA {
			t.Fatalf("Pass 3 expected newly opened gate PR synced to origin, got pr=%+v local=%s origin=%s", gatePR3, localGateSHA, originGateSHA)
		}
		if gatePR3.CommitSHA == mergedM1 || gatePR3.CommitSHA == revertedM2 {
			t.Fatalf("Pass 3 gate commit must be a fresh commit on M2, got %s (M1=%s M2=%s)", gatePR3.CommitSHA, mergedM1, revertedM2)
		}
		if gateParent := mustGit(t, repo, "rev-parse", "refs/heads/pqc/install-gate^"); gateParent != revertedM2 {
			t.Fatalf("Pass 3 gate branch parent = %s, want M2 (%s)", gateParent, revertedM2)
		}
		if wf := mustGit(t, repo, "show", "refs/heads/pqc/install-gate:.github/workflows/latis-pqc-gate.yml"); !strings.Contains(wf, "latis") {
			t.Fatalf("Pass 3 gate branch missing workflow file: %q", wf)
		}
		if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "3" {
			t.Fatalf("Pass 3 expected new gate PR opened (/pull/3, total 3 gh calls), got %q", strings.TrimSpace(string(raw)))
		}
	})

	t.Run("absent_local_step_and_gate_branches_cas_deleted_on_sync_failure", func(t *testing.T) {
		t.Run("step_branch", func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			stateDir := filepath.Join(root, "state-absent-step")
			ghCounter, _ := installFakeGH(t, root)
			repo, bareOrigin := initBackedRepo(t, root, "svc-absent-step", map[string]string{
				"infra/sg.tf":     vulnSG,
				"nginx/site.conf": vulnEdgeNginx,
			})

			runner := funcRunner{
				name: "absent-step-fixer",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					if req.Step.ID == "w1-harden-access" {
						writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSGv1)
						return migrate.AgentResponse{Output: "fixed sg"}, nil
					}
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", fixedEdgeNginx)
					return migrate.AgentResponse{Output: "fixed nginx"}, nil
				},
			}
			clk := fixedClock(5)

			// Pass 1: Opens /pull/1 on harden/w1-access-controls.
			rep1, err := fleet.Run(t.Context(), fleet.Options{
				Getenv:     gitDateGetenv("2026-12-14T12:00:00Z"),
				RepoPaths:  []string{repo},
				StateDir:   stateDir,
				Pack:       model.PackHardening,
				Migrate:    true,
				OpenPRs:    true,
				Budget:     fleet.Budget{MaxOpenPRs: 1},
				MaxRetries: 1,
				Runner:     runner,
				Now:        clk,
			})
			if err != nil || rep1.HasFailures() {
				t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
			}

			// Delete local branch, remote-tracking ref, and prune old commit object locally (priorLocalSHA == ""),
			// and delete the remote branch on origin so sync fails closed.
			mustGit(t, repo, "branch", "-D", "harden/w1-access-controls")
			mustGit(t, repo, "update-ref", "-d", "refs/remotes/origin/harden/w1-access-controls")
			mustGit(t, repo, "reflog", "expire", "--expire=now", "--all")
			mustGit(t, repo, "gc", "--prune=now")
			mustGit(t, bareOrigin, "update-ref", "-d", "refs/heads/harden/w1-access-controls")

			// Pass 2: sync fails closed and MUST CAS-delete the newly created local branch (not leave it stranded!).
			rep2, err := fleet.Run(t.Context(), fleet.Options{
				Getenv:     gitDateGetenv("2026-12-14T12:00:05Z"),
				RepoPaths:  []string{repo},
				StateDir:   stateDir,
				Resume:     true,
				Pack:       model.PackAll,
				Migrate:    true,
				OpenPRs:    true,
				Budget:     fleet.Budget{MaxOpenPRs: 2},
				MaxRetries: 1,
				Runner:     runner,
				Now:        clk,
			})
			if err != nil {
				t.Fatalf("Pass 2 unexpected top-level error: %v", err)
			}
			rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-absent-step")
			if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "resurrect") {
				t.Fatalf("Pass 2 expected RepoFailed refusing remote resurrection, got status=%s error=%q", rc2.Status, rc2.Error)
			}
			localRefCheck := exec.CommandContext(t.Context(), "git", "-C", repo, "rev-parse", "--verify", "--quiet", "refs/heads/harden/w1-access-controls")
			if localRefCheck.Run() == nil {
				t.Fatal("Pass 2 left unpushed local branch refs/heads/harden/w1-access-controls stranded after sync failure")
			}
			originRefCheck := exec.CommandContext(t.Context(), "git", "-C", bareOrigin, "rev-parse", "--verify", "--quiet", "refs/heads/harden/w1-access-controls")
			if originRefCheck.Run() == nil {
				t.Fatal("Pass 2 resurrected deleted remote branch refs/heads/harden/w1-access-controls on origin")
			}
			if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
				t.Fatalf("Pass 2 must not open additional PRs; gh count=%q", strings.TrimSpace(string(raw)))
			}
		})

		t.Run("gate_branch", func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			stateDir := filepath.Join(root, "state-absent-gate")
			ghCounter, _ := installFakeGH(t, root)
			repo, bareOrigin := initBackedRepo(t, root, "svc-absent-gate", map[string]string{
				"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			})

			runner := funcRunner{
				name: "absent-gate-fixer",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
					return migrate.AgentResponse{Output: "fixed tls"}, nil
				},
			}
			clk := fixedClock(5)

			// Pass 1: Opens /pull/1 on pqc/install-gate.
			rep1, err := fleet.Run(t.Context(), fleet.Options{
				Getenv:      gitDateGetenv("2026-12-14T12:00:00Z"),
				RepoPaths:   []string{repo},
				StateDir:    stateDir,
				Pack:        model.PackPQC,
				Migrate:     true,
				InstallGate: true,
				OpenPRs:     true,
				Budget:      fleet.Budget{MaxOpenPRs: 1},
				MaxRetries:  1,
				Runner:      runner,
				Now:         clk,
			})
			if err != nil || rep1.HasFailures() {
				t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
			}

			// External reviewer pushes a commit onto origin/pqc/install-gate (lease mismatch), while local
			// pqc/install-gate branch and its commit object are deleted/pruned (priorGateLocalSHA == "").
			reviewerClone := filepath.Join(root, "reviewer-gate-clone")
			mustGit(t, root, "clone", "-q", bareOrigin, reviewerClone)
			mustGit(t, reviewerClone, "config", "user.name", "Reviewer")
			mustGit(t, reviewerClone, "config", "user.email", "reviewer@latis.invalid")
			mustGit(t, reviewerClone, "config", "commit.gpgsign", "false")
			mustGit(t, reviewerClone, "checkout", "-q", "pqc/install-gate")
			writeRepoFile(t, reviewerClone, "GATE_REVIEW.txt", "human edit on gate PR\n")
			mustGit(t, reviewerClone, "add", "GATE_REVIEW.txt")
			mustGit(t, reviewerClone, "commit", "-q", "-m", "human gate review edit")
			mustGit(t, reviewerClone, "push", "-q", "origin", "pqc/install-gate")
			humanGateSHA := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate")

			mustGit(t, repo, "branch", "-D", "pqc/install-gate")
			mustGit(t, repo, "update-ref", "-d", "refs/remotes/origin/pqc/install-gate")
			mustGit(t, repo, "reflog", "expire", "--expire=now", "--all")
			mustGit(t, repo, "gc", "--prune=now")

			// Pass 2: sync fails closed on lease mismatch and MUST CAS-delete local pqc/install-gate!
			rep2, err := fleet.Run(t.Context(), fleet.Options{
				Getenv:      gitDateGetenv("2026-12-14T12:00:05Z"),
				RepoPaths:   []string{repo},
				StateDir:    stateDir,
				Resume:      true,
				Pack:        model.PackPQC,
				Migrate:     true,
				InstallGate: true,
				OpenPRs:     true,
				Budget:      fleet.Budget{MaxOpenPRs: 2},
				MaxRetries:  1,
				Runner:      runner,
				Now:         clk,
			})
			if err != nil {
				t.Fatalf("Pass 2 unexpected top-level error: %v", err)
			}
			rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-absent-gate")
			if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "lease") {
				t.Fatalf("Pass 2 expected RepoFailed on gate lease mismatch, got status=%s error=%q", rc2.Status, rc2.Error)
			}
			localGateCheck := exec.CommandContext(t.Context(), "git", "-C", repo, "rev-parse", "--verify", "--quiet", "refs/heads/pqc/install-gate")
			if localGateCheck.Run() == nil {
				t.Fatal("Pass 2 left unpushed local gate branch refs/heads/pqc/install-gate stranded after sync failure")
			}
			if gotOrigin := mustGit(t, bareOrigin, "rev-parse", "refs/heads/pqc/install-gate"); gotOrigin != humanGateSHA {
				t.Fatalf("Pass 2 altered origin gate branch on lease mismatch: got %s, want %s", gotOrigin, humanGateSHA)
			}
			if raw, _ := os.ReadFile(ghCounter); strings.TrimSpace(string(raw)) != "1" {
				t.Fatalf("Pass 2 must not open additional PRs; gh count=%q", strings.TrimSpace(string(raw)))
			}
		})
	})

	t.Run("can_skip_repo_requires_all_planned_steps_represented", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-plan-steps")
		repo := initGitRepo(t, filepath.Join(root, "svc-two-steps"), map[string]string{
			"nginx/site.conf": "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n",
			"etc/ssh/sshd_config": strings.Join([]string{
				"KexAlgorithms curve25519-sha256",
				"HostKeyAlgorithms ecdsa-sha2-nistp384",
				"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
				"",
			}, "\n"),
		})

		var calledSteps []string
		runner := funcRunner{
			name: "two-step-fixer",
			fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
				calledSteps = append(calledSteps, req.Step.ID)
				switch req.Step.ID {
				case "w2-tls-proxy":
					writeRepoFile(t, req.RepoRoot, "nginx/site.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
					return migrate.AgentResponse{Output: "fixed tls"}, nil
				case "w2-ssh-kex":
					writeRepoFile(t, req.RepoRoot, "etc/ssh/sshd_config", strings.Join([]string{
						"KexAlgorithms mlkem768x25519-sha256",
						"HostKeyAlgorithms ecdsa-sha2-nistp384",
						"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
						"",
					}, "\n"))
					return migrate.AgentResponse{Output: "fixed ssh"}, nil
				default:
					t.Fatalf("unexpected step %s", req.Step.ID)
					return migrate.AgentResponse{}, nil
				}
			},
		}
		clk := fixedClock(5)

		// Pass 1 (MaxSteps=1): completes first unstacked step and defers second.
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackPQC,
			Migrate:    true,
			Budget:     fleet.Budget{MaxSteps: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}
		if rc1 := findRepoCheckpoint(t, rep1.Repos, "svc-two-steps"); rc1.PlanSteps != 2 || rc1.Status != fleet.RepoBudgetDeferred {
			t.Fatalf("Pass 1 expected PlanSteps=2 and RepoBudgetDeferred, got %+v", rc1)
		}

		// Pass 2: completes second step (rc2.PlanSteps==2 while rc2.Migrate.StepsVerified==1 for this pass).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackPQC,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep2.HasFailures() {
			t.Fatalf("Pass 2 failed: err=%v rep=%+v", err, rep2)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-two-steps")
		if rc2.Status != fleet.RepoCompleted || rc2.PlanSteps != 2 || rc2.Migrate == nil || rc2.Migrate.StepsVerified != 1 {
			t.Fatalf("Pass 2 expected RepoCompleted with PlanSteps=2 and StepsVerified=1, got %+v", rc2)
		}

		// Drop one of the two unstacked TrackedPRs from checkpoint: matchingNonGatePRs (1) == StepsVerified (1),
		// but < PlanSteps (2), so Pass 3 MUST NOT cache-skip the repository!
		ckpt2, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		delete(ckpt2.PRs, fleet.PRKey("svc-two-steps", "w2-ssh-kex"))
		if saveErr := ckpt2.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		calledSteps = nil
		rep3, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackPQC,
			Migrate:    true,
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep3.HasFailures() {
			t.Fatalf("Pass 3 failed: err=%v rep=%+v", err, rep3)
		}
		rc3 := findRepoCheckpoint(t, rep3.Repos, "svc-two-steps")
		if rc3.ResumedFromCache || rc3.Status != fleet.RepoCompleted {
			t.Fatalf("Pass 3 must NOT cache-skip when matchingNonGatePRs < PlanSteps, got %+v", rc3)
		}
		if len(calledSteps) != 1 || calledSteps[0] != "w2-ssh-kex" {
			t.Fatalf("Pass 3 expected missing w2-ssh-kex step to re-run, got %v", calledSteps)
		}
	})
}

func TestFleetRepoCheckpointRecordsFailureAndPlateauReasons(t *testing.T) {
	t.Parallel()
	const vulnSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	const fixedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`

	t.Run("plateau_populates_repo_checkpoint_error", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-plateau-err")
		repo := initGitRepo(t, filepath.Join(root, "svc-plateau"), map[string]string{
			"infra/sg.tf": vulnSG,
		})

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			MaxRetries: 1,
			Runner: funcRunner{
				name: "noop-plateau",
				fn: func(_ context.Context, _ migrate.AgentRequest) (migrate.AgentResponse, error) {
					return migrate.AgentResponse{Output: "made no changes"}, nil
				},
			},
			Now: fixedClock(5),
		})
		if err != nil {
			t.Fatalf("fleet.Run(plateau): %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "svc-plateau")
		if rc.Status != fleet.RepoPlateau {
			t.Fatalf("expected RepoPlateau, got %+v", rc)
		}
		if !strings.Contains(rc.Error, "w1-harden-access") || !strings.Contains(rc.Error, "plateaued") {
			t.Fatalf("expected non-empty plateau reason in RepoCheckpoint.Error, got %q", rc.Error)
		}

		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint: %v", loadErr)
		}
		if ckpt.Repos["svc-plateau"].Error != rc.Error {
			t.Fatalf("persisted checkpoint Error = %q, want %q", ckpt.Repos["svc-plateau"].Error, rc.Error)
		}
	})

	t.Run("failed_step_populates_repo_checkpoint_error", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-failed-err")
		repo := initGitRepo(t, filepath.Join(root, "svc-failed"), map[string]string{
			"infra/sg.tf": vulnSG,
		})

		// Install a fake gh CLI scoped to root that always fails so w1-harden-access verifies then fails gh-pr-create
		// (producing migrate.StatusFailed with a concrete FailureSummary).
		installFailingFakeGH(t, root, "simulated gh auth failure")

		rep, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			MaxRetries: 0,
			Runner: funcRunner{
				name: "sg-fixer",
				fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
					writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSG)
					return migrate.AgentResponse{Output: "fixed sg"}, nil
				},
			},
			Now: fixedClock(5),
		})
		if err != nil {
			t.Fatalf("fleet.Run(failed step): %v", err)
		}
		rc := findRepoCheckpoint(t, rep.Repos, "svc-failed")
		if rc.Status != fleet.RepoFailed {
			t.Fatalf("expected RepoFailed, got %+v", rc)
		}
		if !strings.Contains(rc.Error, "w1-harden-access") || !strings.Contains(rc.Error, "gh pr create") || !strings.Contains(rc.Error, "exit status 1") || strings.Contains(rc.Error, "simulated gh auth failure") {
			t.Fatalf("expected sanitized failure reason in RepoCheckpoint.Error, got %q", rc.Error)
		}

		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint: %v", loadErr)
		}
		if ckpt.Repos["svc-failed"].Error != rc.Error {
			t.Fatalf("persisted checkpoint Error = %q, want %q", ckpt.Repos["svc-failed"].Error, rc.Error)
		}
	})
}

func TestLoop9_Nit4_BranchDeleteRefusesCheckedOutHEAD(t *testing.T) {
	const vulnSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`
	const fixedSG = `resource "aws_security_group" "db" {
  name = "db-sg"
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
`

	initBacked := func(t *testing.T, root, name string) (repo, bareOrigin string) {
		t.Helper()
		bareOrigin = filepath.Join(root, name+"-origin.git")
		initBareOriginDir(t, bareOrigin)
		repo = initGitRepo(t, filepath.Join(root, name), map[string]string{
			"infra/sg.tf": vulnSG,
		})
		mustGit(t, repo, "remote", "add", "origin", bareOrigin)
		mustGit(t, repo, "push", "-u", "origin", "main")
		return repo, bareOrigin
	}

	runner := funcRunner{
		name: "nit4-sg-fixer",
		fn: func(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
			writeRepoFile(t, req.RepoRoot, "infra/sg.tf", fixedSG)
			return migrate.AgentResponse{Output: "fixed sg"}, nil
		},
	}

	t.Run("refuses_to_delete_currently_checked_out_head_branch", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-checked-out")
		installFakeGH(t, root)
		repo, bareOrigin := initBacked(t, root, "svc-head-guard")
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on harden/w1-access-controls.
		t.Setenv("GIT_AUTHOR_DATE", "2026-12-14T12:00:00Z")
		t.Setenv("GIT_COMMITTER_DATE", "2026-12-14T12:00:00Z")
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Delete local branch + prune + delete remote branch so Pass 2 has priorStepLocalSHA == ""
		// and triggers syncAlreadyOpenedBranchWithOrigin's CAS-delete rollback path.
		mustGit(t, repo, "branch", "-D", "harden/w1-access-controls")
		mustGit(t, repo, "update-ref", "-d", "refs/remotes/origin/harden/w1-access-controls")
		mustGit(t, repo, "reflog", "expire", "--expire=now", "--all")
		mustGit(t, repo, "gc", "--prune=now")
		mustGit(t, bareOrigin, "update-ref", "-d", "refs/heads/harden/w1-access-controls")

		// Wrap git so that right as syncAlreadyOpenedBranchWithOrigin runs ls-remote (after
		// migrate.Run has created harden/w1-access-controls and before rollback runs), a
		// concurrent user checks out harden/w1-access-controls in the primary worktree.
		realGit, lookErr := exec.LookPath("git")
		if lookErr != nil {
			t.Fatalf("LookPath(git): %v", lookErr)
		}
		wrapDir := t.TempDir()
		markerFile := filepath.Join(root, "checked-out.marker")
		wrapScript := `#!/bin/sh
if [ ! -f "$LATIS_TEST_MARKER" ]; then
  saw_ls_remote=0
  saw_target_ref=0
  for arg in "$@"; do
    case "$arg" in
      ls-remote) saw_ls_remote=1 ;;
      refs/heads/harden/w1-access-controls) saw_target_ref=1 ;;
    esac
  done
  if [ "$saw_ls_remote" -eq 1 ] && [ "$saw_target_ref" -eq 1 ]; then
    : > "$LATIS_TEST_MARKER"
    "$LATIS_TEST_REAL_GIT" -C "$LATIS_TEST_REPO" checkout -q harden/w1-access-controls
  fi
fi
exec "$LATIS_TEST_REAL_GIT" "$@"
`
		if writeErr := testutil.WriteExecutableFile(filepath.Join(wrapDir, "git"), []byte(wrapScript), 0o700); writeErr != nil {
			t.Fatal(writeErr)
		}
		t.Setenv("LATIS_TEST_REAL_GIT", realGit)
		t.Setenv("LATIS_TEST_REPO", repo)
		t.Setenv("LATIS_TEST_MARKER", markerFile)
		t.Setenv("PATH", wrapDir+":"+os.Getenv("PATH"))

		// Pass 2: Sync fails closed, rollback attempts CAS-delete, and the defensive HEAD guard
		// MUST refuse to delete the currently checked-out branch rather than corrupting HEAD.
		t.Setenv("GIT_AUTHOR_DATE", "2026-12-14T12:00:05Z")
		t.Setenv("GIT_COMMITTER_DATE", "2026-12-14T12:00:05Z")
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-head-guard")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "resurrect") {
			t.Fatalf("Pass 2 expected RepoFailed refusing remote resurrection, got status=%s error=%q", rc2.Status, rc2.Error)
		}
		if _, statErr := os.Stat(markerFile); statErr != nil {
			t.Fatalf("expected concurrent checkout hook to fire during ls-remote: %v", statErr)
		}
		if curBranch := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); curBranch != "harden/w1-access-controls" {
			t.Fatalf("expected HEAD to remain attached to harden/w1-access-controls, got %q", curBranch)
		}
		branchSHA := mustGit(t, repo, "rev-parse", "--verify", "refs/heads/harden/w1-access-controls")
		headSHA := mustGit(t, repo, "rev-parse", "--verify", "HEAD")
		if branchSHA == "" || branchSHA != headSHA {
			t.Fatalf("expected checked-out branch ref and HEAD to remain intact and equal: branch=%q head=%q", branchSHA, headSHA)
		}
	})

	t.Run("deletes_unchecked_out_branch_cleanly", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-unchecked-out")
		installFakeGH(t, root)
		repo, bareOrigin := initBacked(t, root, "svc-unchecked-out")
		clk := fixedClock(5)

		// Pass 1: Opens /pull/1 on harden/w1-access-controls.
		t.Setenv("GIT_AUTHOR_DATE", "2026-12-14T12:00:00Z")
		t.Setenv("GIT_COMMITTER_DATE", "2026-12-14T12:00:00Z")
		rep1, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Pack:       model.PackHardening,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 1},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil || rep1.HasFailures() {
			t.Fatalf("Pass 1 failed: err=%v rep=%+v", err, rep1)
		}

		// Delete local branch + prune + delete remote branch while HEAD stays on main.
		mustGit(t, repo, "branch", "-D", "harden/w1-access-controls")
		mustGit(t, repo, "update-ref", "-d", "refs/remotes/origin/harden/w1-access-controls")
		mustGit(t, repo, "reflog", "expire", "--expire=now", "--all")
		mustGit(t, repo, "gc", "--prune=now")
		mustGit(t, bareOrigin, "update-ref", "-d", "refs/heads/harden/w1-access-controls")

		// Pass 2: HEAD is on main (not harden/w1-access-controls), so rollback CAS-deletes cleanly.
		t.Setenv("GIT_AUTHOR_DATE", "2026-12-14T12:00:05Z")
		t.Setenv("GIT_COMMITTER_DATE", "2026-12-14T12:00:05Z")
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:  []string{repo},
			StateDir:   stateDir,
			Resume:     true,
			Pack:       model.PackAll,
			Migrate:    true,
			OpenPRs:    true,
			Budget:     fleet.Budget{MaxOpenPRs: 2},
			MaxRetries: 1,
			Runner:     runner,
			Now:        clk,
		})
		if err != nil {
			t.Fatalf("Pass 2 unexpected top-level error: %v", err)
		}
		rc2 := findRepoCheckpoint(t, rep2.Repos, "svc-unchecked-out")
		if rc2.Status != fleet.RepoFailed || !strings.Contains(rc2.Error, "resurrect") {
			t.Fatalf("Pass 2 expected RepoFailed refusing remote resurrection, got status=%s error=%q", rc2.Status, rc2.Error)
		}
		if curBranch := mustGit(t, repo, "symbolic-ref", "--short", "HEAD"); curBranch != "main" {
			t.Fatalf("expected HEAD to remain on main, got %q", curBranch)
		}
		refCheck := exec.CommandContext(t.Context(), "git", "-C", repo, "rev-parse", "--verify", "--quiet", "refs/heads/harden/w1-access-controls")
		if refCheck.Run() == nil {
			t.Fatal("expected unchecked-out local branch refs/heads/harden/w1-access-controls to be CAS-deleted on sync failure")
		}
	})
}
