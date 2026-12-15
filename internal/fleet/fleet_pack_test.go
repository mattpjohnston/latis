package fleet_test

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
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
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackAll,
			Migrate:     true,
			InstallGate: true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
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
		if gatePR3.Branch != "pqc/install-gate" || gatePR3.Pack != model.PackAll || gatePR3.BaseCommitSHA != headSHA {
			t.Fatalf("Pass 3 gate PR should be reinstalled for PackAll on pqc/install-gate: %+v", gatePR3)
		}
		if priorHardGate, stillTracked := ckpt3.PRs[fleet.PRKey("receipt-svc", "install-gate:hardening")]; !stillTracked || priorHardGate.Branch != "harden/install-gate" {
			t.Fatalf("Pass 3 should preserve distinct hardening gate record alongside PackAll gate: %+v", ckpt3.PRs)
		}
		allWF := mustGit(t, repo, "show", "pqc/install-gate:.github/workflows/latis-pqc-gate.yml")
		if !strings.Contains(allWF, "--pack all --fail-on-compat") {
			t.Fatalf("expected --pack all --fail-on-compat in pqc/install-gate workflow:\n%s", allWF)
		}

		// Pass 4: Resume migrate + install-gate under PackAll again on the same HEAD -> now cleanly skips from cache.
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackAll,
			Migrate:     true,
			InstallGate: true,
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
		})
		if err != nil || rep4.HasFailures() {
			t.Fatalf("Pass 4 (cached PackAll) failed: err=%v rep=%+v", err, rep4)
		}
		if !findRepoCheckpoint(t, rep4.Repos, "receipt-svc").ResumedFromCache || len(stepCalls) != 2 {
			t.Fatalf("Pass 4 expected cache hit with 0 new runner calls, got calls=%d repos=%+v", len(stepCalls), rep4.Repos)
		}
	})

	t.Run("legacy_unset_pack_pr_receipt_not_trusted_under_pqc_resume", func(t *testing.T) {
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
	t.Run("two_pass_hardening_to_all_gate_pr_does_not_collide_or_bypass_max_open_prs", func(t *testing.T) {
		root := t.TempDir()
		stateDir := filepath.Join(root, "state-gate-b11")
		_, ghLog := installFakeGH(t)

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
		// Must create pqc/install-gate at distinct key edge-gate/install-gate:all with status=local_branch
		// and empty PRURL (MUST NOT falsely inherit /pull/1 or opened status from hardening gate!).
		rep2, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackAll,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     false,
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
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
		if allGate.Branch != "pqc/install-gate" || allGate.Pack != model.PackAll {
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
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackAll,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 1},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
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
		// Now has budget for 1 more PR: opens /pull/2 for pqc/install-gate and accurately increments Usage.PRsOpened & CountOpenedPRs!
		rep4, err := fleet.Run(t.Context(), fleet.Options{
			RepoPaths:   []string{repo},
			StateDir:    stateDir,
			Resume:      true,
			Pack:        model.PackAll,
			Migrate:     true,
			InstallGate: true,
			OpenPRs:     true,
			Budget:      fleet.Budget{MaxOpenPRs: 2},
			MaxRetries:  1,
			Runner:      runner,
			Now:         clk,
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
		if !strings.Contains(string(logRaw), "--head harden/install-gate") || !strings.Contains(string(logRaw), "--head pqc/install-gate") {
			t.Fatalf("expected both harden/install-gate and pqc/install-gate PRs in gh.log:\n%s", string(logRaw))
		}
	})

	t.Run("upsert_pr_does_not_inherit_stale_url_or_status_across_branch_or_pack_change", func(t *testing.T) {
		ckpt := fleet.NewCheckpoint("upsert-b11", string(policy.ProfileNSAHybrid2026), "/tmp/state", fleet.Budget{}, time.Unix(0, 0).UTC())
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

		// Different branch at same key with local_branch MUST NOT inherit opened status or /pull/1.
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
			t.Fatalf("UpsertPR leaked stale status/URL across branch change: %+v", got)
		}

		// Re-seed opened under hardening, then change pack to all with a new PR URL -> newlyOpened MUST be true!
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
		newly3, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "w1-harden-access",
			Pack:       model.PackAll,
			Branch:     "harden/w1-access-controls",
			BaseBranch: "main",
			PRURL:      "https://github.com/example/fleet/pull/11",
			Status:     fleet.PRStatusOpened,
		})
		if err != nil || !newly3 {
			t.Fatalf("pack-changed opened UpsertPR must return newlyOpened=true: newly=%v err=%v", newly3, err)
		}
		// Local branch under a different pack MUST NOT inherit opened status or /pull/11.
		newly4, err := ckpt.UpsertPR(fleet.TrackedPR{
			RepoID:     "svc-a",
			StepID:     "w1-harden-access",
			Pack:       model.PackHardening,
			Branch:     "harden/w1-access-controls",
			BaseBranch: "main",
			Status:     fleet.PRStatusLocalBranch,
		})
		if err != nil || newly4 {
			t.Fatalf("pack-changed local UpsertPR failed: newly=%v err=%v", newly4, err)
		}
		gotStep := ckpt.PRs[fleet.PRKey("svc-a", "w1-harden-access")]
		if gotStep.Status != fleet.PRStatusLocalBranch || gotStep.PRURL != "" {
			t.Fatalf("UpsertPR leaked stale status/URL across pack change: %+v", gotStep)
		}
	})
}

func TestFleetMarkdownShowsPerRepoPackOverrides(t *testing.T) {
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
