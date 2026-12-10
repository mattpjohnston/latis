package main_test

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLIOpenSSH106ObsoleteAlgorithmScan(t *testing.T) {
	repo := t.TempDir()
	writeTestFile(t, repo, "sshd_config", strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ssh-mldsa44-ed25519@openssh.com",
		"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com",
		"",
	}, "\n"))
	writeTestFile(t, repo, "ssh_config", strings.Join([]string{
		"Host *",
		"    KexAlgorithms mlkem768x25519-sha256",
		"    HostKeyAlgorithms ssh-mldsa44-ed25519@openssh.com",
		"    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com",
		"",
	}, "\n"))

	res := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026", "--fail-on-error")
	assertExitCode(t, res, 1)

	var out struct {
		Findings []struct {
			RuleID   string `json:"rule_id"`
			File     string `json:"file"`
			Line     int    `json:"line"`
			Message  string `json:"message"`
			Severity string `json:"severity"`
			Posture  string `json:"posture"`
		} `json:"findings"`
		Assets []struct {
			Name    string `json:"name"`
			File    string `json:"file"`
			Line    int    `json:"line"`
			Posture string `json:"posture"`
		} `json:"assets"`
	}
	if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
		t.Fatalf("parse scan JSON: %v\n%s", err, res.stdout)
	}

	type fileLine struct {
		file string
		line int
	}
	wantLines := map[fileLine]bool{
		{file: "ssh_config", line: 3}:  false,
		{file: "ssh_config", line: 4}:  false,
		{file: "sshd_config", line: 2}: false,
		{file: "sshd_config", line: 3}: false,
	}
	for _, f := range out.Findings {
		if f.RuleID == "LATIS-SSH-002" && strings.Contains(f.Message, "@openssh.com") {
			key := fileLine{file: f.File, line: f.Line}
			if _, ok := wantLines[key]; ok {
				wantLines[key] = true
			}
			if f.Severity != "error" {
				t.Errorf("expected error severity on %s:%d, got %q", f.File, f.Line, f.Severity)
			}
		}
	}
	for fl, found := range wantLines {
		if !found {
			t.Errorf("missing LATIS-SSH-002 finding for obsolete @openssh.com line at %s:%d\n%s", fl.file, fl.line, res.stdout)
		}
	}

	obsoleteAssets := 0
	for _, a := range out.Assets {
		if strings.Contains(a.Name, "@openssh.com") {
			obsoleteAssets++
			if a.Posture == "pqc-ready" {
				t.Errorf("obsolete @openssh.com asset at %s:%d must not be pqc-ready", a.File, a.Line)
			}
		}
	}
	if obsoleteAssets != 4 {
		t.Fatalf("expected 4 @openssh.com assets, got %d\n%s", obsoleteAssets, res.stdout)
	}
}

func TestCLIOpenSSH106WarnWeakCryptoScan(t *testing.T) {
	t.Run("flags_warnweakcrypto_no_in_sshd_and_ssh_config", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "sshd_config", strings.Join([]string{
			"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
			"HostKeyAlgorithms ssh-mldsa44-ed25519",
			"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
			"WarnWeakCrypto no",
			"",
		}, "\n"))
		writeTestFile(t, repo, "ssh_config", strings.Join([]string{
			"Host *",
			"    WarnWeakCrypto no",
			"",
		}, "\n"))

		res := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026")
		assertExitCode(t, res, 0)

		var out struct {
			Findings []struct {
				RuleID   string `json:"rule_id"`
				File     string `json:"file"`
				Line     int    `json:"line"`
				Message  string `json:"message"`
				Severity string `json:"severity"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse scan JSON: %v\n%s", err, res.stdout)
		}

		sawSSHD, sawSSH := false, false
		for _, f := range out.Findings {
			if !strings.Contains(f.Message, "WarnWeakCrypto") {
				continue
			}
			if f.File == "sshd_config" && f.Line == 4 {
				sawSSHD = true
			}
			if f.File == "ssh_config" && f.Line == 2 {
				sawSSH = true
			}
		}
		if !sawSSHD || !sawSSH {
			t.Fatalf("expected WarnWeakCrypto findings on sshd_config:4 and ssh_config:2, got:\n%s", res.stdout)
		}
	})

	t.Run("no_finding_for_warnweakcrypto_yes_or_omitted", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "sshd_config", strings.Join([]string{
			"KexAlgorithms mlkem768x25519-sha256",
			"HostKeyAlgorithms ssh-mldsa44-ed25519",
			"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
			"WarnWeakCrypto yes",
			"",
		}, "\n"))
		writeTestFile(t, repo, "ssh_config", strings.Join([]string{
			"Host *",
			"    KexAlgorithms mlkem768x25519-sha256",
			"    HostKeyAlgorithms ssh-mldsa44-ed25519",
			"    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
			"",
		}, "\n"))

		res := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026", "--fail-on-error")
		assertExitCode(t, res, 0)
		var out struct {
			Findings []struct {
				Message string `json:"message"`
			} `json:"findings"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse scan JSON: %v\n%s", err, res.stdout)
		}
		for _, f := range out.Findings {
			if strings.Contains(f.Message, "WarnWeakCrypto") {
				t.Fatalf("unexpected WarnWeakCrypto finding when set to yes or omitted: %+v", f)
			}
		}
	})
}

func TestCLIOpenSSH106DiffGateRegressions(t *testing.T) {
	baseCfg := strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ssh-mldsa44-ed25519",
		"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
		"",
	}, "\n")

	t.Run("fails_on_obsolete_openssh_suffix", func(t *testing.T) {
		repo := t.TempDir()
		mustGit := initTestGitRepo(t, repo)
		writeTestFile(t, repo, "sshd_config", baseCfg)
		mustGit("add", "sshd_config")
		mustGit("commit", "-m", "base valid 10.6 config")

		writeTestFile(t, repo, "sshd_config", strings.Join([]string{
			"KexAlgorithms mlkem768x25519-sha256",
			"HostKeyAlgorithms ssh-mldsa44-ed25519@openssh.com",
			"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com",
			"",
		}, "\n"))
		mustGit("add", "sshd_config")
		mustGit("commit", "-m", "regress to obsolete 10.4 @openssh.com name")

		res := runLatis(t, repo, "diff", ".", "--range", "HEAD~1..HEAD", "--fail-on-compat")
		assertExitCode(t, res, 1)
		if !strings.Contains(res.stdout, `"gate_status": "FAIL"`) || !strings.Contains(res.stdout, "ssh-mldsa44-ed25519@openssh.com") {
			t.Fatalf("expected FAIL with regression naming ssh-mldsa44-ed25519@openssh.com, got:\n%s", res.stdout)
		}
	})

	t.Run("fails_on_warnweakcrypto_no", func(t *testing.T) {
		repo := t.TempDir()
		mustGit := initTestGitRepo(t, repo)
		writeTestFile(t, repo, "sshd_config", baseCfg)
		mustGit("add", "sshd_config")
		mustGit("commit", "-m", "base valid 10.6 config")

		writeTestFile(t, repo, "sshd_config", baseCfg+"WarnWeakCrypto no\n")
		mustGit("add", "sshd_config")
		mustGit("commit", "-m", "disable WarnWeakCrypto")

		res := runLatis(t, repo, "diff", ".", "--range", "HEAD~1..HEAD", "--fail-on-compat")
		assertExitCode(t, res, 1)
		if !strings.Contains(res.stdout, `"gate_status": "FAIL"`) || !strings.Contains(res.stdout, "WarnWeakCrypto") {
			t.Fatalf("expected FAIL with regression naming WarnWeakCrypto, got:\n%s", res.stdout)
		}
	})
}

func TestCLIOpenSSH106CrossFileCompat(t *testing.T) {
	sshdCfg := strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ssh-mldsa44-ed25519",
		"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
		"WarnWeakCrypto yes",
		"",
	}, "\n")

	t.Run("flags_openssh_below_10_6_pin", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "Dockerfile", "FROM alpine:3.22\nRUN apk add --no-cache openssh=9.9_p2-r0\n")
		writeTestFile(t, repo, "sshd_config", sshdCfg)

		res := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026", "--fail-on-error")
		assertExitCode(t, res, 1)
		if !strings.Contains(res.stdout, `"rule_id": "LATIS-COMPAT-001"`) {
			t.Fatalf("expected LATIS-COMPAT-001 for openssh=9.9 pin vs 10.6 sshd_config, got:\n%s", res.stdout)
		}
	})

	t.Run("passes_when_openssh_10_6_or_later_pinned", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "Dockerfile", "FROM alpine:3.22\nRUN apk add --no-cache openssh=10.6_p2-r0\n")
		writeTestFile(t, repo, "sshd_config", sshdCfg)

		res := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026", "--fail-on-error")
		assertExitCode(t, res, 0)
		if strings.Contains(res.stdout, "LATIS-COMPAT-001") {
			t.Fatalf("unexpected LATIS-COMPAT-001 when OpenSSH 10.6 is pinned:\n%s", res.stdout)
		}
	})
}

func TestCLIOpenSSH106PlanSteps(t *testing.T) {
	t.Run("schedules_step_for_obsolete_openssh_suffix", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "sshd_config", strings.Join([]string{
			"KexAlgorithms mlkem768x25519-sha256",
			"HostKeyAlgorithms ssh-mldsa44-ed25519@openssh.com",
			"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com",
			"",
		}, "\n"))
		res := runLatis(t, repo, "plan", ".", "--policy", "nsa-hybrid-2026")
		assertExitCode(t, res, 0)

		var out struct {
			TotalSteps int `json:"total_steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse plan JSON: %v\n%s", err, res.stdout)
		}
		if out.TotalSteps < 1 {
			t.Fatalf("expected at least 1 planned step for obsolete @openssh.com config, got:\n%s", res.stdout)
		}
	})

	t.Run("schedules_step_for_warnweakcrypto_no", func(t *testing.T) {
		repo := t.TempDir()
		writeTestFile(t, repo, "sshd_config", strings.Join([]string{
			"KexAlgorithms mlkem768x25519-sha256,curve25519-sha256",
			"HostKeyAlgorithms ssh-mldsa44-ed25519",
			"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
			"WarnWeakCrypto no",
			"",
		}, "\n"))
		writeTestFile(t, repo, "ssh_config", "Host *\n    WarnWeakCrypto no\n")

		res := runLatis(t, repo, "plan", ".", "--policy", "nsa-hybrid-2026")
		assertExitCode(t, res, 0)

		var out struct {
			TotalSteps int `json:"total_steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse plan JSON: %v\n%s", err, res.stdout)
		}
		if out.TotalSteps < 1 {
			t.Fatalf("expected at least 1 planned step for WarnWeakCrypto no config, got:\n%s", res.stdout)
		}
	})
}

func TestCLIOpenSSH106MigrateRejectsObsoleteTarget(t *testing.T) {
	repo := t.TempDir()
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "sshd_config", strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ssh-rsa",
		"PubkeyAcceptedAlgorithms ssh-rsa",
		"",
	}, "\n"))
	mustGit("add", "sshd_config")
	mustGit("commit", "-m", "base weak sshd_config")

	targetDir := t.TempDir()
	targetCfg := filepath.Join(targetDir, "sshd_config.104")
	writeTestFile(t, targetDir, "sshd_config.104", strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ssh-mldsa44-ed25519@openssh.com",
		"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519@openssh.com",
		"",
	}, "\n"))

	res := runLatis(t, repo, "migrate", ".", "--base", "main", "--step", "w3-ssh-auth", "--max-retries", "0", "--agent-cmd", "cp '"+targetCfg+"' sshd_config")
	if res.exitCode == 0 {
		t.Fatalf("expected migrate with obsolete @openssh.com target to exit non-zero, got:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, `"status": "verified"`) || strings.Contains(res.stdout, `"verified": true`) {
		t.Fatalf("migrate with obsolete @openssh.com target must not end verified:\n%s", res.stdout)
	}
}

func TestCLIOpenSSH106ProbeObsoleteAndValid(t *testing.T) {
	startMockSSH := func(t *testing.T, banner, kex, hostKeys string) string {
		t.Helper()
		var lc net.ListenConfig
		ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen mock ssh: %v", err)
		}
		t.Cleanup(func() { _ = ln.Close() })

		go func() {
			for {
				conn, acceptErr := ln.Accept()
				if acceptErr != nil {
					return
				}
				go func(c net.Conn) {
					defer func() { _ = c.Close() }()
					_ = c.SetDeadline(time.Now().Add(3 * time.Second))
					_, _ = c.Write([]byte(banner + "\r\n"))
					_, _ = bufio.NewReader(c).ReadString('\n')

					var payload bytes.Buffer
					payload.WriteByte(20) // SSH_MSG_KEXINIT
					payload.Write(make([]byte, 16))
					writeNL := func(s string) {
						var l [4]byte
						binary.BigEndian.PutUint32(l[:], uint32(len(s)))
						payload.Write(l[:])
						payload.WriteString(s)
					}
					writeNL(kex)
					writeNL(hostKeys)
					for range 8 {
						writeNL("none")
					}
					payload.WriteByte(0)
					payload.Write(make([]byte, 4))

					padLen := 8 - ((1 + payload.Len()) % 8)
					if padLen < 4 {
						padLen += 8
					}
					pktLen := uint32(1 + payload.Len() + padLen)
					var hdr [5]byte
					binary.BigEndian.PutUint32(hdr[:4], pktLen)
					hdr[4] = byte(padLen)
					_, _ = c.Write(hdr[:])
					_, _ = c.Write(payload.Bytes())
					_, _ = c.Write(make([]byte, padLen))
				}(conn)
			}
		}()
		return ln.Addr().String()
	}

	workDir := t.TempDir()

	t.Run("obsolete_openssh_suffix_fails_closed", func(t *testing.T) {
		addr := startMockSSH(t, "SSH-2.0-OpenSSH_10.4p1", "mlkem768x25519-sha256", "ssh-mldsa44-ed25519@openssh.com")
		res := runLatis(t, workDir, "probe", "ssh://"+addr, "--policy", "nsa-hybrid-2026", "--fail-on-error")
		assertExitCode(t, res, 1)

		var out struct {
			Scan struct {
				Findings []struct {
					RuleID   string `json:"rule_id"`
					Severity string `json:"severity"`
					Message  string `json:"message"`
				} `json:"findings"`
				Assets []struct {
					Name    string `json:"name"`
					Posture string `json:"posture"`
				} `json:"assets"`
			} `json:"scan"`
			SSHProbes []struct {
				PQCHostKeyActive bool `json:"pqc_host_key_active"`
			} `json:"ssh_probes"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse probe JSON: %v\n%s", err, res.stdout)
		}
		if len(out.Scan.Findings) == 0 || out.Scan.Findings[0].RuleID != "LATIS-SSH-002" || out.Scan.Findings[0].Severity != "error" {
			t.Fatalf("expected LATIS-SSH-002 error finding on obsolete @openssh.com probe, got:\n%s", res.stdout)
		}
		if len(out.SSHProbes) != 1 || out.SSHProbes[0].PQCHostKeyActive {
			t.Fatalf("expected pqc_host_key_active=false for obsolete @openssh.com host key, got:\n%s", res.stdout)
		}
		for _, a := range out.Scan.Assets {
			if strings.Contains(a.Name, "@openssh.com") && a.Posture == "pqc-ready" {
				t.Fatalf("obsolete @openssh.com host key asset must not be pqc-ready:\n%s", res.stdout)
			}
		}
	})

	t.Run("valid_openssh_10_6_preserves_existing_controls", func(t *testing.T) {
		addr := startMockSSH(t, "SSH-2.0-OpenSSH_10.6p2", "mlkem768x25519-sha256", "ssh-mldsa44-ed25519")
		resHybrid := runLatis(t, workDir, "probe", "ssh://"+addr, "--policy", "nsa-hybrid-2026", "--fail-on-error")
		assertExitCode(t, resHybrid, 0)
		if !strings.Contains(resHybrid.stdout, `"pqc_host_key_active": true`) || !strings.Contains(resHybrid.stdout, `"nist_quantum_level": 2`) {
			t.Fatalf("unexpected valid 10.6 probe output under nsa-hybrid-2026:\n%s", resHybrid.stdout)
		}

		resCNSA := runLatis(t, workDir, "probe", "ssh://"+addr, "--policy", "cnsa-2.0", "--fail-on-error")
		assertExitCode(t, resCNSA, 1)
		if !strings.Contains(resCNSA.stdout, `"rule_id": "LATIS-SSH-002"`) || !strings.Contains(resCNSA.stdout, "NIST level 2") {
			t.Fatalf("expected LATIS-SSH-002 NIST level 2 finding under cnsa-2.0, got:\n%s", resCNSA.stdout)
		}
	})
}

func TestCLIOpenSSH106ValidScanControls(t *testing.T) {
	repo := t.TempDir()
	writeTestFile(t, repo, "sshd_config", strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ssh-mldsa44-ed25519",
		"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
		"",
	}, "\n"))
	writeTestFile(t, repo, "ssh_config", strings.Join([]string{
		"Host *",
		"    KexAlgorithms mlkem768x25519-sha256",
		"    HostKeyAlgorithms ssh-mldsa44-ed25519",
		"    PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519",
		"",
	}, "\n"))

	resHybrid := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026", "--fail-on-error")
	assertExitCode(t, resHybrid, 0)
	if !strings.Contains(resHybrid.stdout, `"findings": []`) {
		t.Fatalf("expected 0 findings on valid 10.6 config under nsa-hybrid-2026, got:\n%s", resHybrid.stdout)
	}

	resCNSA := runLatis(t, repo, "scan", ".", "--policy", "cnsa-2.0", "--fail-on-error")
	assertExitCode(t, resCNSA, 1)
	if strings.Count(resCNSA.stdout, `"rule_id": "LATIS-SSH-002"`) != 4 || !strings.Contains(resCNSA.stdout, "NIST level 2") {
		t.Fatalf("expected 4 LATIS-SSH-002 NIST level 2 findings under cnsa-2.0, got:\n%s", resCNSA.stdout)
	}
}
