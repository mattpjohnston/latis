package main_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type cliSARIFDoc struct {
	Runs []struct {
		Results []struct {
			RuleID string `json:"ruleId"`
		} `json:"results"`
	} `json:"runs"`
}

func readCLISARIFRuleCounts(t *testing.T, path string) map[string]int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read SARIF %s: %v", path, err)
	}
	var doc cliSARIFDoc
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse SARIF %s: %v\n%s", path, err, string(raw))
	}
	counts := make(map[string]int)
	for _, run := range doc.Runs {
		for _, r := range run.Results {
			counts[r.RuleID]++
		}
	}
	return counts
}

var testNonPublicPrivateSpacePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),     // RFC 1918
	netip.MustParsePrefix("172.16.0.0/12"),  // RFC 1918
	netip.MustParsePrefix("192.168.0.0/16"), // RFC 1918
	netip.MustParsePrefix("100.64.0.0/10"),  // RFC 6598 CGNAT / private mesh
	netip.MustParsePrefix("169.254.0.0/16"), // IPv4 link-local
	netip.MustParsePrefix("fc00::/7"),       // RFC 4193 ULA
	netip.MustParsePrefix("fe80::/10"),      // IPv6 link-local
}

func isTestNonPublicPrivateSpaceAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("").Unmap()
	for _, pfx := range testNonPublicPrivateSpacePrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func parseListenerAddr(listenerAddr string) (port string, boundIP netip.Addr, ok bool) {
	ap, err := netip.ParseAddrPort(listenerAddr)
	if err != nil {
		return "", netip.Addr{}, false
	}
	return strconv.Itoa(int(ap.Port())), ap.Addr().WithZone("").Unmap(), true
}

// startDiscoverableCLITLSServer starts a local httptest TLS server whose host
// passes probe.Discover host normalization (which filters bare 127.0.0.1 and localhost).
func startDiscoverableCLITLSServer(t *testing.T) (host, port string, boundIP netip.Addr, cleanup func()) {
	t.Helper()
	return startDiscoverableCLIServer(t, true)
}

func startDiscoverableCLIHTTPServer(t *testing.T) (host, port string, cleanup func()) {
	t.Helper()
	host, port, _, cleanup = startDiscoverableCLIServer(t, false)
	return host, port, cleanup
}

func startDiscoverableCLIServer(t *testing.T, useTLS bool) (host, port string, boundIP netip.Addr, cleanup func()) {
	t.Helper()
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	startServer := func(srv *httptest.Server) {
		if useTLS {
			srv.StartTLS()
		} else {
			srv.Start()
		}
	}

	if ips, err := net.DefaultResolver.LookupIP(t.Context(), "ip4", "localhost4"); err == nil {
		for _, ip := range ips {
			if ip.Equal(net.IPv4(127, 0, 0, 1)) {
				srv := httptest.NewUnstartedServer(handler)
				startServer(srv)
				if p, addr, parseOK := parseListenerAddr(srv.Listener.Addr().String()); parseOK {
					return "localhost4", p, addr, srv.Close
				}
				srv.Close()
			}
		}
	}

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
			_ = srv.Listener.Close()
			srv.Listener = ln
			startServer(srv)
			if p, boundAddr, parseOK := parseListenerAddr(srv.Listener.Addr().String()); parseOK {
				return boundAddr.String(), p, boundAddr, srv.Close
			}
			srv.Close()
		}
	}

	if hn, err := os.Hostname(); err == nil && hn != "" && !strings.EqualFold(hn, "localhost") && !strings.HasSuffix(strings.ToLower(hn), ".localhost") {
		if ips, lErr := net.DefaultResolver.LookupIP(t.Context(), "ip", hn); lErr == nil {
			lc := &net.ListenConfig{}
			for _, ip := range ips {
				ln, listenErr := lc.Listen(t.Context(), "tcp", net.JoinHostPort(ip.String(), "0"))
				if listenErr != nil {
					continue
				}
				srv := httptest.NewUnstartedServer(handler)
				_ = srv.Listener.Close()
				srv.Listener = ln
				startServer(srv)
				if p, boundAddr, parseOK := parseListenerAddr(srv.Listener.Addr().String()); parseOK {
					return strings.ToLower(hn), p, boundAddr, srv.Close
				}
				srv.Close()
			}
		}
	}

	t.Fatal("could not find a discoverable local host/IP to bind httptest server")
	return "", "", netip.Addr{}, func() {}
}

func TestCLIHardeningScan(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "hardening-repo")
	writeTestFile(t, repo, "nginx/edge.conf", strings.Join([]string{
		"http {",
		"  server {",
		"    listen 443 ssl;",
		"    ssl_protocols TLSv1.3;",
		"    ssl_ecdh_curve X25519MLKEM768;",
		"    location / {",
		"      proxy_pass http://backend;",
		"    }",
		"  }",
		"}",
		"",
	}, "\n"))
	writeTestFile(t, repo, "infra/sg.tf", strings.Join([]string{
		`resource "aws_security_group" "db" {`,
		`  name = "db-sg"`,
		`  ingress {`,
		`    from_port   = 5432`,
		`    to_port     = 5432`,
		`    protocol    = "tcp"`,
		`    cidr_blocks = ["0.0.0.0/0"]`,
		`  }`,
		`}`,
		"",
	}, "\n"))

	t.Run("hardening_pack_fails_on_error_and_writes_sarif", func(t *testing.T) {
		sarifPath := filepath.Join(workDir, "hardening.sarif")
		res := runLatis(t, workDir, "scan", repo, "--pack", "hardening", "--sarif", sarifPath, "--fail-on-error")
		assertExitCode(t, res, 1)

		var out struct {
			Pack     string `json:"pack"`
			Findings []struct {
				RuleID string `json:"rule_id"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse scan JSON: %v\n%s", err, res.stdout)
		}
		if out.Pack != "hardening" {
			t.Fatalf("scan Pack = %q, want %q", out.Pack, "hardening")
		}
		if len(out.Findings) < 2 {
			t.Fatalf("expected >=2 hardening findings, got %+v", out.Findings)
		}

		counts := readCLISARIFRuleCounts(t, sarifPath)
		if counts["LATIS-HARD-001"] == 0 || counts["LATIS-HARD-002"] == 0 {
			t.Fatalf("expected SARIF to contain LATIS-HARD-001 and LATIS-HARD-002, got %v", counts)
		}
	})

	t.Run("pqc_pack_exits_0_with_zero_findings_on_hardening_only_fixture", func(t *testing.T) {
		for _, args := range [][]string{
			{"scan", repo, "--pack", "pqc", "--fail-on-error"},
			{"scan", repo, "--fail-on-error"},
		} {
			res := runLatis(t, workDir, args...)
			assertExitCode(t, res, 0)
			var out struct {
				Pack     string `json:"pack"`
				Findings []any  `json:"findings"`
			}
			if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
				t.Fatalf("parse scan JSON (%v): %v\n%s", args, err, res.stdout)
			}
			if out.Pack != "pqc" || len(out.Findings) != 0 {
				t.Fatalf("expected pack=pqc with 0 findings for %v, got %+v", args, out)
			}
		}
	})

	t.Run("invalid_pack_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "scan", repo, "--pack", "bogus"), 2)
	})
}

func TestCLIHardeningDiff(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "diff-repo")
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, "nginx/site.conf", strings.Join([]string{
		"http {",
		"  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;",
		"  server {",
		"    listen 443 ssl;",
		"    ssl_protocols TLSv1.3;",
		"    ssl_ecdh_curve X25519MLKEM768;",
		"    location / {",
		"      limit_req zone=api burst=20 nodelay;",
		"      proxy_pass http://backend;",
		"    }",
		"  }",
		"}",
		"",
	}, "\n"))
	mustGit("add", ".")
	mustGit("commit", "-m", "base hardened nginx")

	mustGit("checkout", "-b", "drop-limit-req")
	writeTestFile(t, repo, "nginx/site.conf", strings.Join([]string{
		"http {",
		"  server {",
		"    listen 443 ssl;",
		"    ssl_protocols TLSv1.3;",
		"    ssl_ecdh_curve X25519MLKEM768;",
		"    location / {",
		"      proxy_pass http://backend;",
		"    }",
		"  }",
		"}",
		"",
	}, "\n"))
	mustGit("commit", "-am", "remove limit_req")

	t.Run("hardening_pack_fails_with_LATIS_GATE_004", func(t *testing.T) {
		res := runLatis(t, workDir, "diff", repo, "--range", "main..HEAD", "--pack", "hardening")
		assertExitCode(t, res, 1)

		var out struct {
			Pack        string `json:"pack"`
			GateStatus  string `json:"gate_status"`
			Regressions []struct {
				RuleID  string `json:"rule_id"`
				File    string `json:"file"`
				Message string `json:"message"`
			} `json:"regressions"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse diff JSON: %v\n%s", err, res.stdout)
		}
		if out.Pack != "hardening" || out.GateStatus != "FAIL" {
			t.Fatalf("expected pack=hardening gate_status=FAIL, got %+v", out)
		}
		if len(out.Regressions) != 1 || out.Regressions[0].RuleID != "LATIS-GATE-004" {
			t.Fatalf("expected 1 LATIS-GATE-004 regression, got %+v", out.Regressions)
		}
		if !strings.Contains(out.Regressions[0].Message, "WAF or rate-limiting hardening control") || !strings.Contains(out.Regressions[0].Message, "removed") {
			t.Fatalf("expected WAF/rate-limiting removal regression message, got %q", out.Regressions[0].Message)
		}
	})

	t.Run("pqc_pack_passes_hardening_only_change", func(t *testing.T) {
		for _, args := range [][]string{
			{"diff", repo, "--range", "main..HEAD", "--pack", "pqc"},
			{"diff", repo, "--range", "main..HEAD"},
		} {
			res := runLatis(t, workDir, args...)
			assertExitCode(t, res, 0)
			var out struct {
				Pack        string `json:"pack"`
				GateStatus  string `json:"gate_status"`
				Regressions []any  `json:"regressions"`
			}
			if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
				t.Fatalf("parse diff JSON (%v): %v\n%s", args, err, res.stdout)
			}
			if out.Pack != "pqc" || out.GateStatus != "PASS" || len(out.Regressions) != 0 {
				t.Fatalf("expected pack=pqc PASS with 0 regressions for %v, got %+v", args, out)
			}
		}
	})

	t.Run("invalid_pack_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "diff", repo, "--range", "main..HEAD", "--pack", "bogus"), 2)
	})

	t.Run("deleting_hardened_nginx_fails_with_LATIS_GATE_004", func(t *testing.T) {
		mustGit("checkout", "main")
		mustGit("checkout", "-b", "delete-hardened-nginx")
		mustGit("rm", "nginx/site.conf")
		mustGit("commit", "-m", "delete hardened nginx config")

		res := runLatis(t, workDir, "diff", repo, "--range", "main..HEAD", "--pack", "hardening")
		assertExitCode(t, res, 1)

		var out struct {
			GateStatus  string `json:"gate_status"`
			Regressions []struct {
				RuleID string `json:"rule_id"`
				File   string `json:"file"`
			} `json:"regressions"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse diff JSON: %v\n%s", err, res.stdout)
		}
		if out.GateStatus != "FAIL" || len(out.Regressions) != 1 || out.Regressions[0].RuleID != "LATIS-GATE-004" || out.Regressions[0].File != "nginx/site.conf" {
			t.Fatalf("expected FAIL with 1 LATIS-GATE-004 on nginx/site.conf, got %+v", out)
		}
	})
}

func TestCLIHardeningProbe(t *testing.T) {
	t.Parallel()
	host, port, boundIP, cleanup := startDiscoverableCLITLSServer(t)
	defer cleanup()

	workDir := t.TempDir()
	discDir := filepath.Join(workDir, "disc-repo")
	writeTestFile(t, discDir, "nginx/private.conf", strings.Join([]string{
		"http {",
		"  server {",
		"    listen 127.0.0.1:" + port + " ssl;",
		"    server_name " + host + ";",
		"    location / {",
		"      return 200 \"ok\";",
		"    }",
		"  }",
		"}",
		"",
	}, "\n"))

	t.Run("hardening_pack_detects_live_exposure_drift_LATIS_HARD_004", func(t *testing.T) {
		res := runLatis(t, workDir, "probe", "--discover", discDir, "--pack", "hardening", "--insecure", "--fail-on-error")
		assertExitCode(t, res, 1)

		var rep struct {
			Reachable int `json:"reachable"`
			TLSProbes []struct {
				DialedRemoteAddr string `json:"dialed_remote_addr"`
			} `json:"tls_probes"`
			Scan struct {
				Pack     string `json:"pack"`
				Findings []struct {
					RuleID         string `json:"rule_id"`
					File           string `json:"file"`
					Severity       string `json:"severity"`
					Message        string `json:"message"`
					AuditStatus    string `json:"audit_status"`
					EvidenceSource string `json:"evidence_source"`
				} `json:"findings"`
			} `json:"scan"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse probe JSON: %v\n%s", err, res.stdout)
		}
		if rep.Reachable != 1 || rep.Scan.Pack != "hardening" || len(rep.TLSProbes) != 1 {
			t.Fatalf("expected 1 reachable target and 1 TLS probe under pack=hardening, got %+v", rep)
		}
		dialedAP, err := netip.ParseAddrPort(rep.TLSProbes[0].DialedRemoteAddr)
		if err != nil {
			t.Fatalf("parse dialed_remote_addr %q: %v", rep.TLSProbes[0].DialedRemoteAddr, err)
		}
		if dialedAP.Addr().WithZone("").Unmap() != boundIP {
			t.Fatalf("dialed_remote_addr IP = %s, want boundIP %s", dialedAP.Addr().WithZone("").Unmap(), boundIP)
		}
		if len(rep.Scan.Findings) != 1 {
			t.Fatalf("expected exactly 1 LATIS-HARD-004 finding, got %+v", rep.Scan.Findings)
		}
		f := rep.Scan.Findings[0]
		expectPrivateSpace := isTestNonPublicPrivateSpaceAddr(boundIP)
		wantAuditStatus := "confirmed"
		if expectPrivateSpace {
			wantAuditStatus = "needs_validation"
		}
		if f.RuleID != "LATIS-HARD-004" || f.Severity != "error" || f.AuditStatus != wantAuditStatus || f.EvidenceSource != "wire" {
			t.Fatalf("unexpected LATIS-HARD-004 metadata (want audit_status=%q for boundIP=%s): %+v", wantAuditStatus, boundIP, f)
		}
		if f.File != "nginx/private.conf" || !strings.Contains(f.Message, "nginx/private.conf") {
			t.Fatalf("expected finding to cite nginx/private.conf, got file=%q msg=%q", f.File, f.Message)
		}
		if expectPrivateSpace {
			if !strings.Contains(f.Message, "non-public private IP space") || !strings.Contains(f.Message, boundIP.String()) {
				t.Fatalf("expected private-IP-space message mentioning %s, got %q", boundIP, f.Message)
			}
		} else if strings.Contains(f.Message, "non-public private IP space") {
			t.Fatalf("did not expect private-IP-space downgrade message for boundIP=%s, got %q", boundIP, f.Message)
		}
	})

	t.Run("internal_vantage_suppresses_private_tls_shadow_exposure", func(t *testing.T) {
		res := runLatis(t, workDir, "probe", "--discover", discDir, "--pack", "hardening", "--vantage", "internal", "--insecure", "--fail-on-error")
		assertExitCode(t, res, 0)

		var rep struct {
			Reachable int `json:"reachable"`
			Scan      struct {
				Pack     string `json:"pack"`
				Findings []struct {
					RuleID string `json:"rule_id"`
				} `json:"findings"`
			} `json:"scan"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse probe JSON: %v\n%s", err, res.stdout)
		}
		if rep.Reachable != 1 || rep.Scan.Pack != "hardening" || len(rep.Scan.Findings) != 0 {
			t.Fatalf("expected 1 reachable target and 0 findings under --vantage internal, got %+v", rep)
		}
	})

	t.Run("pqc_pack_emits_zero_LATIS_HARD_004_findings", func(t *testing.T) {
		res := runLatis(t, workDir, "probe", "--discover", discDir, "--pack", "pqc", "--insecure", "--fail-on-error")
		if res.exitCode != 0 && res.exitCode != 1 {
			t.Fatalf("expected exit 0 or 1 for PQC probe, got %d\nstdout:\n%s\nstderr:\n%s", res.exitCode, res.stdout, res.stderr)
		}

		var rep struct {
			Reachable int `json:"reachable"`
			Scan      struct {
				Pack     string `json:"pack"`
				Findings []struct {
					RuleID string `json:"rule_id"`
				} `json:"findings"`
			} `json:"scan"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse probe JSON: %v\n%s", err, res.stdout)
		}
		if rep.Reachable != 1 || rep.Scan.Pack != "pqc" {
			t.Fatalf("expected 1 reachable target under pack=pqc, got %+v", rep)
		}
		for _, f := range rep.Scan.Findings {
			if f.RuleID == "LATIS-HARD-004" {
				t.Fatalf("unexpected LATIS-HARD-004 finding under --pack pqc: %+v", rep.Scan.Findings)
			}
		}
	})

	t.Run("invalid_pack_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "--discover", discDir, "--pack", "bogus", "--insecure"), 2)
	})
}

func TestCLIHardeningPlanAndMigrate(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "plan-migrate-repo")
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, "nginx/site.conf", strings.Join([]string{
		"http {",
		"  server {",
		"    listen 443 ssl;",
		"    ssl_protocols TLSv1.3;",
		"    ssl_ecdh_curve X25519MLKEM768;",
		"    location / {",
		"      proxy_pass http://backend;",
		"    }",
		"  }",
		"}",
		"",
	}, "\n"))
	writeTestFile(t, repo, "infra/sg.tf", strings.Join([]string{
		`resource "aws_security_group" "ssh" {`,
		`  name = "ssh-sg"`,
		`  ingress {`,
		`    from_port   = 22`,
		`    to_port     = 22`,
		`    protocol    = "tcp"`,
		`    cidr_blocks = ["0.0.0.0/0"]`,
		`  }`,
		`}`,
		"",
	}, "\n"))
	mustGit("add", ".")
	mustGit("commit", "-m", "initial")

	t.Run("plan_hardening_emits_pack_and_hardening_steps", func(t *testing.T) {
		res := runLatis(t, workDir, "plan", repo, "--pack", "hardening", "--base", "main")
		assertExitCode(t, res, 0)

		var out struct {
			Pack       string `json:"pack"`
			TotalSteps int    `json:"total_steps"`
			Steps      []struct {
				ID string `json:"id"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse plan JSON: %v\n%s", err, res.stdout)
		}
		if out.Pack != "hardening" {
			t.Fatalf("plan Pack = %q, want %q", out.Pack, "hardening")
		}
		stepIDs := map[string]bool{}
		for _, s := range out.Steps {
			stepIDs[s.ID] = true
		}
		if !stepIDs["w1-harden-access"] || !stepIDs["w2-harden-edge"] {
			t.Fatalf("expected w1-harden-access and w2-harden-edge steps, got %+v", out.Steps)
		}
	})

	t.Run("migrate_hardening_dry_run_exits_0_and_keeps_repo_clean", func(t *testing.T) {
		res := runLatis(t, workDir, "migrate", repo, "--pack", "hardening", "--base", "main", "--dry-run")
		assertExitCode(t, res, 0)

		var rep struct {
			DryRun bool   `json:"dry_run"`
			Runner string `json:"runner"`
			Steps  []struct {
				ID            string `json:"id"`
				Status        string `json:"status"`
				PromptPreview string `json:"prompt_preview"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse migrate dry-run JSON: %v\n%s", err, res.stdout)
		}
		if !rep.DryRun || rep.Runner != "dry-run" {
			t.Fatalf("expected dry-run report, got %+v", rep)
		}
		stepIDs := map[string]bool{}
		for _, s := range rep.Steps {
			stepIDs[s.ID] = true
			if s.Status != "dry_run" || s.PromptPreview == "" {
				t.Fatalf("expected dry_run step with prompt preview, got %+v", s)
			}
		}
		if !stepIDs["w1-harden-access"] || !stepIDs["w2-harden-edge"] {
			t.Fatalf("expected w1-harden-access and w2-harden-edge dry-run steps, got %+v", rep.Steps)
		}

		gitStatusCmd := exec.CommandContext(t.Context(), "git", "-C", repo, "status", "--porcelain")
		statusOut, err := gitStatusCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git status failed: %v\n%s", err, statusOut)
		}
		if strings.TrimSpace(string(statusOut)) != "" {
			t.Fatalf("expected clean git working tree after --dry-run, got:\n%s", statusOut)
		}
	})

	t.Run("invalid_pack_exit_2_on_plan_and_migrate", func(t *testing.T) {
		scanOut := runLatis(t, workDir, "scan", repo, "--pack", "hardening")
		assertExitCode(t, scanOut, 0)
		scanPath := writeTestFile(t, workDir, "scan.json", scanOut.stdout)

		assertExitCode(t, runLatis(t, workDir, "plan", repo, "--pack", "bogus", "--base", "main"), 2)
		assertExitCode(t, runLatis(t, workDir, "plan", "--input", scanPath, "--pack", "bogus"), 2)
		assertExitCode(t, runLatis(t, workDir, "migrate", repo, "--pack", "bogus", "--base", "main", "--dry-run"), 2)
	})
}

func TestCLIHardeningFleet(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "fleet-hardening-repo")
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, "nginx/site.conf", strings.Join([]string{
		"http {",
		"  server {",
		"    listen 443 ssl;",
		"    ssl_protocols TLSv1.3;",
		"    ssl_ecdh_curve X25519MLKEM768;",
		"    location / {",
		"      proxy_pass http://backend;",
		"    }",
		"  }",
		"}",
		"",
	}, "\n"))
	writeTestFile(t, repo, "infra/sg.tf", strings.Join([]string{
		`resource "aws_security_group" "db" {`,
		`  name = "db-sg"`,
		`  ingress {`,
		`    from_port   = 5432`,
		`    to_port     = 5432`,
		`    protocol    = "tcp"`,
		`    cidr_blocks = ["0.0.0.0/0"]`,
		`  }`,
		`}`,
		"",
	}, "\n"))
	mustGit("add", ".")
	mustGit("commit", "-m", "initial")

	t.Run("fleet_run_hardening_pack_exit_0", func(t *testing.T) {
		stateDir := filepath.Join(workDir, "fleet-state")
		res := runLatis(t, workDir, "fleet", "run", "--repos", repo, "--pack", "hardening", "--state-dir", stateDir)
		assertExitCode(t, res, 0)

		var rep struct {
			Pack  string `json:"pack"`
			Repos []struct {
				RepoID string `json:"repo_id"`
				Pack   string `json:"pack"`
				Scan   *struct {
					ActiveFindings int    `json:"active_findings"`
					SARIFPath      string `json:"sarif_path"`
				} `json:"scan"`
			} `json:"repos"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse fleet JSON: %v\n%s", err, res.stdout)
		}
		if rep.Pack != "hardening" || len(rep.Repos) != 1 || rep.Repos[0].Pack != "hardening" {
			t.Fatalf("expected fleet and repo Pack=hardening, got %+v", rep)
		}
		if rep.Repos[0].Scan == nil || rep.Repos[0].Scan.ActiveFindings < 2 {
			t.Fatalf("expected >=2 hardening findings in fleet scan, got %+v", rep.Repos[0].Scan)
		}

		counts := readCLISARIFRuleCounts(t, filepath.Join(stateDir, rep.Repos[0].Scan.SARIFPath))
		if counts["LATIS-HARD-001"] == 0 || counts["LATIS-HARD-002"] == 0 {
			t.Fatalf("expected LATIS-HARD-001 and LATIS-HARD-002 in fleet SARIF, got %v", counts)
		}
	})

	t.Run("invalid_pack_exit_2", func(t *testing.T) {
		stateDir := filepath.Join(workDir, "fleet-state-bad")
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--repos", repo, "--pack", "bogus", "--state-dir", stateDir), 2)
		assertExitCode(t, runLatis(t, workDir, "fleet", "run", "--repos", repo, "--probe-vantage", "mars", "--state-dir", stateDir), 2)
	})
}

func TestCLIHardeningVantageCleartextSARIFAndInit(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	// 1. Clean --pack hardening --sarif emits the hardening rule catalog without PQC rules.
	t.Run("clean_hardening_sarif_declares_hardening_catalog", func(t *testing.T) {
		cleanRepo := filepath.Join(workDir, "clean-hardening-repo")
		writeTestFile(t, cleanRepo, "README.md", "# clean\n")
		sarifPath := filepath.Join(workDir, "clean-hardening.sarif")
		res := runLatis(t, workDir, "scan", cleanRepo, "--pack", "hardening", "--sarif", sarifPath, "--fail-on-error")
		assertExitCode(t, res, 0)

		raw, err := os.ReadFile(sarifPath)
		if err != nil {
			t.Fatalf("read sarif: %v", err)
		}
		var doc struct {
			Runs []struct {
				Tool struct {
					Driver struct {
						Rules []struct {
							ID string `json:"id"`
						} `json:"rules"`
					} `json:"driver"`
				} `json:"tool"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal sarif: %v", err)
		}
		ruleSet := map[string]bool{}
		for _, run := range doc.Runs {
			for _, r := range run.Tool.Driver.Rules {
				ruleSet[r.ID] = true
			}
		}
		if !ruleSet["LATIS-HARD-001"] || !ruleSet["LATIS-HARD-004"] || !ruleSet["LATIS-GATE-004"] {
			t.Fatalf("expected hardening rules in clean hardening SARIF catalog, got %v", ruleSet)
		}
		if ruleSet["LATIS-TLS-001"] {
			t.Fatalf("did not expect PQC rule LATIS-TLS-001 in clean hardening-only SARIF catalog: %v", ruleSet)
		}
	})

	// 2. Live cleartext HTTP server discovered by --discover --pack hardening and detected even under --vantage internal.
	t.Run("probe_vantage_and_live_cleartext_http_detection", func(t *testing.T) {
		host, port, cleanup := startDiscoverableCLIHTTPServer(t)
		defer cleanup()

		discDir := filepath.Join(workDir, "cleartext-disc")
		writeTestFile(t, discDir, "nginx/http.conf", strings.Join([]string{
			"http {",
			"  server {",
			"    listen 127.0.0.1:" + port + ";",
			"    server_name " + host + ";",
			"    location / {",
			"      return 200 \"ok\";",
			"    }",
			"  }",
			"}",
			"",
		}, "\n"))

		res := runLatis(t, workDir, "probe", "--discover", discDir, "--pack", "hardening", "--vantage", "internal", "--fail-on-error")
		assertExitCode(t, res, 1)
		if !strings.Contains(res.stdout, `"rule_id": "LATIS-HARD-004"`) || !strings.Contains(res.stdout, "cleartext") {
			t.Fatalf("expected live cleartext LATIS-HARD-004 finding under --vantage internal, got:\n%s", res.stdout)
		}
		assertExitCode(t, runLatis(t, workDir, "probe", "--discover", discDir, "--pack", "hardening", "--vantage", "bogus"), 2)
	})

	// 3. latis init --target github-actions --pack hardening emits --pack hardening in the PR gate workflow.
	t.Run("init_pack_hardening_emits_pack_flag_in_workflow", func(t *testing.T) {
		initDir := filepath.Join(workDir, "init-hardening")
		if err := os.MkdirAll(initDir, 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		res := runLatis(t, workDir, "init", initDir, "--target", "github-actions", "--pack", "hardening")
		assertExitCode(t, res, 0)
		wfBytes, err := os.ReadFile(filepath.Join(initDir, ".github", "workflows", "latis-hardening-gate.yml"))
		if err != nil {
			t.Fatalf("read generated workflow: %v", err)
		}
		if _, err := os.Stat(filepath.Join(initDir, ".github", "workflows", "latis-pqc-gate.yml")); !os.IsNotExist(err) {
			t.Fatalf("expected --pack hardening not to create/overwrite latis-pqc-gate.yml, stat err=%v", err)
		}
		wf := string(wfBytes)
		if !strings.Contains(wf, "--pack hardening") || strings.Contains(wf, "__LATIS_") {
			t.Fatalf("expected --pack hardening without raw placeholders in workflow:\n%s", wf)
		}
		assertExitCode(t, runLatis(t, workDir, "init", initDir, "--target", "github-actions", "--pack", "bogus"), 2)
	})
}
