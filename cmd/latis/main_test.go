package main_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/testutil"
)

var (
	latisBin      string
	cliGitSkelDir string
)

type cliResult struct {
	exitCode int
	stdout   string
	stderr   string
}

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "latis-cli-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mktemp for latis binary: %v\n", err)
		os.Exit(1)
	}

	binPath := filepath.Join(tmpDir, "latis")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}

	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", binPath, ".")
	if out, buildErr := buildCmd.CombinedOutput(); buildErr != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "build latis binary: %v\n%s", buildErr, out)
		os.Exit(1)
	}

	skelDir := filepath.Join(tmpDir, "git-skeleton")
	if err := os.MkdirAll(skelDir, 0o750); err != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "mkdir git skeleton: %v\n", err)
		os.Exit(1)
	}
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Latis Test"},
		{"config", "user.email", "test@latis.invalid"},
		{"config", "commit.gpgsign", "false"},
		{"config", "maintenance.auto", "false"},
		{"config", "gc.auto", "0"},
	} {
		gitCmd := exec.CommandContext(context.Background(), "git", append([]string{"-C", skelDir}, args...)...)
		gitCmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, gErr := gitCmd.CombinedOutput(); gErr != nil {
			_ = os.RemoveAll(tmpDir)
			fmt.Fprintf(os.Stderr, "init cli git skeleton %v: %v\n%s", args, gErr, out)
			os.Exit(1)
		}
	}

	latisBin = binPath
	cliGitSkelDir = skelDir
	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func copyCLIGitSkeleton(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		perm := info.Mode().Perm()
		if perm == 0 {
			perm = 0o600
		}
		return os.WriteFile(target, data, perm)
	})
}

func runLatis(t *testing.T, workDir string, args ...string) cliResult {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), latisBin, args...)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("exec latis %v failed unexpectedly: %v", args, err)
		}
		code = exitErr.ExitCode()
	}
	return cliResult{
		exitCode: code,
		stdout:   stdout.String(),
		stderr:   stderr.String(),
	}
}

func assertExitCode(t *testing.T, res cliResult, want int) {
	t.Helper()
	if res.exitCode != want {
		t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", res.exitCode, want, res.stdout, res.stderr)
	}
}

func writeTestFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func initTestGitRepo(t *testing.T, repo string) func(args ...string) {
	t.Helper()
	if err := copyCLIGitSkeleton(cliGitSkelDir, repo); err != nil {
		t.Fatalf("copy cached git skeleton: %v", err)
	}
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	return mustGit
}

func generateLoopbackCert(t *testing.T, curve elliptic.Curve, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
}

func startLoopbackTLS(t *testing.T, cert tls.Certificate, curves []tls.CurveID) net.Listener {
	t.Helper()
	ctx := t.Context()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	if err != nil {
		t.Fatalf("tls.Listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			if tc, ok := conn.(*tls.Conn); ok {
				_ = tc.HandshakeContext(ctx)
			}
			_ = conn.Close()
		}
	}()
	return ln
}

func TestCLITopLevelExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	t.Run("no_args_usage_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir), 2)
	})
	t.Run("unknown_command_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "nonexistent-cmd"), 2)
	})
	t.Run("version_exit_0", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "version"), 0)
	})
	t.Run("help_exit_0", func(t *testing.T) {
		res := runLatis(t, workDir, "help")
		assertExitCode(t, res, 0)
		if !strings.Contains(res.stdout, "planner") || !strings.Contains(res.stdout, "migration") {
			t.Fatalf("expected usage banner to mention planner and migration, got:\n%s", res.stdout)
		}
	})
	t.Run("subcommand_help_exit_0_clean", func(t *testing.T) {
		for _, sub := range []string{"scan", "migrate", "plan"} {
			res := runLatis(t, workDir, sub, "--help")
			assertExitCode(t, res, 0)
			if strings.Contains(res.stderr, "flag: help requested") {
				t.Fatalf("latis %s --help leaked flag.ErrHelp error:\n%s", sub, res.stderr)
			}
		}
	})
}

func TestCLIScanExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	cleanRepo := filepath.Join(workDir, "clean")
	writeTestFile(t, cleanRepo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")

	vulnRepo := filepath.Join(workDir, "vulnerable")
	writeTestFile(t, vulnRepo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")

	t.Run("clean_repo_fail_on_error_exit_0", func(t *testing.T) {
		cbomPath := filepath.Join(workDir, "clean.cbom.json")
		sarifPath := filepath.Join(workDir, "clean.sarif")
		res := runLatis(t, workDir, "scan", cleanRepo, "--fail-on-error", "--cbom", cbomPath, "--sarif", sarifPath)
		assertExitCode(t, res, 0)
		if _, err := os.Stat(cbomPath); err != nil {
			t.Fatalf("expected CBOM output at %s: %v", cbomPath, err)
		}
		if _, err := os.Stat(sarifPath); err != nil {
			t.Fatalf("expected SARIF output at %s: %v", sarifPath, err)
		}
	})

	t.Run("vulnerable_repo_without_fail_on_error_exit_0", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "scan", vulnRepo), 0)
	})

	t.Run("vulnerable_repo_with_fail_on_error_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "scan", vulnRepo, "--fail-on-error"), 1)
	})

	t.Run("missing_repo_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "scan", filepath.Join(workDir, "does-not-exist")), 1)
	})

	t.Run("invalid_policy_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "scan", cleanRepo, "--policy", "invalid-policy"), 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "scan", "--unknown-flag"), 2)
	})
}

func TestCLIDiffExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	writeTestFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	writeTestFile(t, repo, "deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	mustGit("checkout", "-b", "pr-clean")
	writeTestFile(t, repo, "nginx/extra.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	mustGit("add", "nginx/extra.conf")
	mustGit("commit", "-m", "add pqc config")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-downgrade")
	writeTestFile(t, repo, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve prime256v1:X25519;\n}\n")
	mustGit("commit", "-am", "downgrade tls")

	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-compat")
	writeTestFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	mustGit("commit", "-am", "upgrade without openssl bump")

	t.Run("clean_range_exit_0", func(t *testing.T) {
		sarifPath := filepath.Join(workDir, "diff.sarif")
		mdPath := filepath.Join(workDir, "diff.md")
		res := runLatis(t, workDir, "diff", repo, "--range", "main..pr-clean", "--sarif", sarifPath, "--pr-comment", mdPath)
		assertExitCode(t, res, 0)
		if _, err := os.Stat(sarifPath); err != nil {
			t.Fatalf("expected SARIF output at %s: %v", sarifPath, err)
		}
		if _, err := os.Stat(mdPath); err != nil {
			t.Fatalf("expected PR comment output at %s: %v", mdPath, err)
		}
	})

	t.Run("downgrade_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "diff", repo, "--range", "main..pr-downgrade"), 1)
	})

	t.Run("compat_risk_without_flag_exit_0", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "diff", repo, "--range", "main..pr-compat"), 0)
	})

	t.Run("compat_risk_with_fail_on_compat_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "diff", repo, "--range", "main..pr-compat", "--fail-on-compat"), 1)
	})

	t.Run("invalid_range_exit_2", func(t *testing.T) {
		res := runLatis(t, workDir, "diff", repo, "--range", "main..nonexistent-ref")
		assertExitCode(t, res, 2)
		if !strings.Contains(res.stderr, "--range base..head") {
			t.Fatalf("expected bad ref error to suggest --range, got:\n%s", res.stderr)
		}
	})

	t.Run("missing_repo_exit_2_reports_path_before_git", func(t *testing.T) {
		res := runLatis(t, workDir, "diff", filepath.Join(workDir, "does-not-exist"))
		assertExitCode(t, res, 2)
		if !strings.Contains(res.stderr, "does not exist") || strings.Contains(res.stderr, "rev-parse") {
			t.Fatalf("expected path-first error, got:\n%s", res.stderr)
		}
	})

	t.Run("invalid_policy_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "diff", repo, "--range", "main..pr-clean", "--policy", "invalid-policy"), 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "diff", "--unknown-flag"), 2)
	})
}

func TestCLIVerifyExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	p384Cert := generateLoopbackCert(t, elliptic.P384(), "verify-pqc.local")
	pqcLn := startLoopbackTLS(t, p384Cert, []tls.CurveID{tls.X25519MLKEM768})
	classicLn := startLoopbackTLS(t, p384Cert, []tls.CurveID{tls.X25519})

	t.Run("loopback_exit_0", func(t *testing.T) {
		res := runLatis(t, workDir, "verify", "--loopback")
		assertExitCode(t, res, 0)
		var report struct {
			LoopbackPQC *struct {
				PQCKEXActive bool `json:"pqc_kex_active"`
			} `json:"loopback_pqc"`
			LoopbackClassic *struct {
				PQCKEXActive bool `json:"pqc_kex_active"`
			} `json:"loopback_classical_downgrade"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &report); err != nil {
			t.Fatalf("parse verify JSON output: %v\n%s", err, res.stdout)
		}
		if report.LoopbackPQC == nil || !report.LoopbackPQC.PQCKEXActive {
			t.Fatalf("expected loopback PQC probe active, got %+v", report.LoopbackPQC)
		}
		if report.LoopbackClassic == nil || report.LoopbackClassic.PQCKEXActive {
			t.Fatalf("expected loopback classic probe inactive, got %+v", report.LoopbackClassic)
		}
	})

	t.Run("tls_pqc_loopback_exit_0", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "verify", "--tls", pqcLn.Addr().String(), "--insecure"), 0)
	})

	t.Run("tls_classical_loopback_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "verify", "--tls", classicLn.Addr().String(), "--insecure"), 1)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "verify", "--unknown-flag"), 2)
	})
}

func TestCLIProbeExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	p384Cert := generateLoopbackCert(t, elliptic.P384(), "probe-pqc.local")
	p256Cert := generateLoopbackCert(t, elliptic.P256(), "probe-classic.local")
	pqcLn := startLoopbackTLS(t, p384Cert, []tls.CurveID{tls.X25519MLKEM768})
	classicLn := startLoopbackTLS(t, p256Cert, []tls.CurveID{tls.X25519})

	t.Run("pqc_loopback_fail_on_error_exit_0", func(t *testing.T) {
		cbomPath := filepath.Join(workDir, "probe.cbom.json")
		sarifPath := filepath.Join(workDir, "probe.sarif")
		res := runLatis(t, workDir, "probe", "tls://"+pqcLn.Addr().String(), "--insecure", "--fail-on-error", "--cbom", cbomPath, "--sarif", sarifPath)
		assertExitCode(t, res, 0)
		if _, err := os.Stat(cbomPath); err != nil {
			t.Fatalf("expected CBOM output at %s: %v", cbomPath, err)
		}
		if _, err := os.Stat(sarifPath); err != nil {
			t.Fatalf("expected SARIF output at %s: %v", sarifPath, err)
		}
	})

	t.Run("classical_loopback_without_fail_on_error_exit_0", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "tls://"+classicLn.Addr().String(), "--insecure"), 0)
	})

	t.Run("classical_loopback_with_fail_on_error_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "tls://"+classicLn.Addr().String(), "--insecure", "--fail-on-error"), 1)
	})

	t.Run("missing_targets_exit_2", func(t *testing.T) {
		res := runLatis(t, workDir, "probe")
		assertExitCode(t, res, 2)
		if !strings.Contains(res.stderr, "--discover") {
			t.Fatalf("expected missing targets error to mention --discover, got:\n%s", res.stderr)
		}
	})

	t.Run("invalid_scheme_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "http://127.0.0.1:1"), 2)
	})

	t.Run("invalid_policy_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "tls://"+pqcLn.Addr().String(), "--policy", "invalid-policy"), 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "--unknown-flag"), 2)
	})
}

func TestCLIInitExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	targetRepo := filepath.Join(workDir, "target-repo")
	if err := os.MkdirAll(targetRepo, 0o750); err != nil {
		t.Fatal(err)
	}

	t.Run("valid_target_exit_0", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "init", targetRepo, "--target", "github-actions"), 0)
		gatePath := filepath.Join(targetRepo, ".github", "workflows", "latis-pqc-gate.yml")
		if _, err := os.Stat(gatePath); err != nil {
			t.Fatalf("expected generated workflow at %s: %v", gatePath, err)
		}
	})

	t.Run("invalid_target_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "init", targetRepo, "--target", "nonexistent"), 1)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "init", "--unknown-flag"), 2)
	})
}

func TestCLIRollupExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repoDir := filepath.Join(workDir, "repo")
	writeTestFile(t, repoDir, "nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")

	cbomDir := filepath.Join(workDir, "cboms")
	if err := os.MkdirAll(cbomDir, 0o750); err != nil {
		t.Fatal(err)
	}
	cbomPath := filepath.Join(cbomDir, "repo.cbom.json")
	assertExitCode(t, runLatis(t, workDir, "scan", repoDir, "--cbom", cbomPath), 0)

	t.Run("valid_cbom_dir_exit_0", func(t *testing.T) {
		ndjsonPath := filepath.Join(workDir, "estate.ndjson")
		sqlPath := filepath.Join(workDir, "estate.sql")
		assertExitCode(t, runLatis(t, workDir, "rollup", "--dir", cbomDir, "--ndjson", ndjsonPath, "--sql", sqlPath), 0)
		if _, err := os.Stat(ndjsonPath); err != nil {
			t.Fatalf("expected NDJSON output at %s: %v", ndjsonPath, err)
		}
		if _, err := os.Stat(sqlPath); err != nil {
			t.Fatalf("expected DuckDB SQL output at %s: %v", sqlPath, err)
		}
	})

	t.Run("missing_dir_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "rollup", "--dir", filepath.Join(workDir, "missing-dir")), 1)
	})

	t.Run("no_inputs_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "rollup"), 2)
	})

	t.Run("malformed_cbom_exit_2", func(t *testing.T) {
		badPath := writeTestFile(t, workDir, "bad.cbom.json", "{not-valid-json")
		assertExitCode(t, runLatis(t, workDir, "rollup", badPath), 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "rollup", "--unknown-flag"), 2)
	})
}

func TestCLIFeedbackExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repoDir := filepath.Join(workDir, "repo")
	if err := os.MkdirAll(repoDir, 0o750); err != nil {
		t.Fatal(err)
	}

	t.Run("valid_set_exit_0", func(t *testing.T) {
		res := runLatis(t, workDir,
			"feedback", "set",
			"--repo", repoDir,
			"--fingerprint", "latis-abc1234500000000",
			"--status", "false_positive",
			"--rule", "LATIS-TLS-001",
			"--file", "nginx/legacy.conf",
			"--reason", "external client requires fallback",
			"--expires", "2027-06-30",
		)
		assertExitCode(t, res, 0)
		ledgerPath := filepath.Join(repoDir, ".latis", "feedback.json")
		if _, err := os.Stat(ledgerPath); err != nil {
			t.Fatalf("expected feedback ledger at %s: %v", ledgerPath, err)
		}
	})

	t.Run("corrupt_ledger_exit_1", func(t *testing.T) {
		brokenRepo := filepath.Join(workDir, "broken-repo")
		writeTestFile(t, brokenRepo, ".latis/feedback.json", "{corrupt-json")
		res := runLatis(t, workDir,
			"feedback", "set",
			"--repo", brokenRepo,
			"--fingerprint", "latis-abc1234500000000",
			"--status", "useful",
		)
		assertExitCode(t, res, 1)
	})

	t.Run("missing_subcommand_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "feedback"), 2)
	})

	t.Run("missing_required_flags_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "feedback", "set", "--repo", repoDir), 2)
	})

	t.Run("invalid_status_exit_2", func(t *testing.T) {
		res := runLatis(t, workDir,
			"feedback", "set",
			"--repo", repoDir,
			"--fingerprint", "latis-abc1234500000000",
			"--status", "not-a-valid-status",
		)
		assertExitCode(t, res, 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "feedback", "set", "--unknown-flag"), 2)
	})
}

func TestCLIPlanExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repoDir := filepath.Join(workDir, "repo")
	writeTestFile(t, repoDir, "go/go.mod", "module example.com/app\n\ngo 1.22\n")
	writeTestFile(t, repoDir, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")

	t.Run("scan_and_plan_repo_exit_0", func(t *testing.T) {
		mdPath := filepath.Join(workDir, "plan.md")
		res := runLatis(t, workDir, "plan", repoDir, "--base", "main", "--markdown", mdPath)
		assertExitCode(t, res, 0)
		var parsed struct {
			TotalSteps int `json:"total_steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &parsed); err != nil {
			t.Fatalf("parse plan JSON: %v\n%s", err, res.stdout)
		}
		if parsed.TotalSteps < 2 {
			t.Fatalf("expected at least 2 wave steps, got %d", parsed.TotalSteps)
		}
		if _, err := os.Stat(mdPath); err != nil {
			t.Fatalf("expected markdown plan at %s: %v", mdPath, err)
		}
	})

	t.Run("plan_from_probe_json_exit_0", func(t *testing.T) {
		p256Cert := generateLoopbackCert(t, elliptic.P256(), "legacy.local")
		ln := startLoopbackTLS(t, p256Cert, []tls.CurveID{tls.X25519}) // latis-exempt: classical loopback test fixture
		probeRes := runLatis(t, workDir, "probe", "tls://"+ln.Addr().String(), "--insecure")
		assertExitCode(t, probeRes, 0)

		probeJSONPath := writeTestFile(t, workDir, "probe.json", probeRes.stdout)
		planRes := runLatis(t, workDir, "plan", "--input", probeJSONPath, "--json=false")
		assertExitCode(t, planRes, 0)
	})

	t.Run("bad_input_exit_1", func(t *testing.T) {
		badPath := writeTestFile(t, workDir, "bad-plan-input.json", "{}")
		assertExitCode(t, runLatis(t, workDir, "plan", "--input", badPath), 1)
	})

	t.Run("invalid_policy_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "plan", repoDir, "--policy", "unknown"), 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "plan", "--unknown-flag"), 2)
	})
}

func TestCLIMigrateExitCodes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	initRepo := func(t *testing.T, name string) string {
		t.Helper()
		repo := filepath.Join(workDir, name)
		mustGit := initTestGitRepo(t, repo)
		writeTestFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
		writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms curve25519-sha256\n")
		mustGit("add", ".")
		mustGit("commit", "-m", "base")
		return repo
	}

	t.Run("dry_run_and_filters_exit_0", func(t *testing.T) {
		repo := initRepo(t, "dry-run-repo")
		res := runLatis(t, workDir, "migrate", repo, "--dry-run", "--wave", "2", "--targets", "nginx/")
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
		if !rep.DryRun || rep.Runner != "dry-run" || len(rep.Steps) != 1 || rep.Steps[0].ID != "w2-tls-proxy" {
			t.Fatalf("unexpected dry-run report: %+v", rep)
		}
		if rep.Steps[0].PromptPreview == "" {
			t.Fatal("expected non-empty factual-tier prompt preview in dry-run output")
		}
	})

	t.Run("custom_agent_cmd_verified_exit_0", func(t *testing.T) {
		repo := initRepo(t, "agent-cmd-repo")
		agentScript := filepath.Join(workDir, "fix-nginx.sh")
		if err := testutil.WriteExecutableFile(agentScript,
			[]byte("#!/bin/sh\ncat <<'EOF' > nginx/legacy.conf\nserver {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\nEOF\n"), 0o700); err != nil {
			t.Fatal(err)
		}

		res := runLatis(t, workDir, "migrate", repo, "--step", "w2-tls-proxy", "--agent-cmd", agentScript)
		assertExitCode(t, res, 0)

		var rep struct {
			Summary struct {
				Verified int `json:"verified"`
			} `json:"summary"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse migrate JSON: %v\n%s", err, res.stdout)
		}
		if rep.Summary.Verified != 1 {
			t.Fatalf("expected 1 verified step, got %+v", rep.Summary)
		}
	})

	t.Run("plateau_abort_exit_1", func(t *testing.T) {
		repo := initRepo(t, "plateau-repo")
		res := runLatis(t, workDir, "migrate", repo, "--step", "w2-tls-proxy", "--max-retries", "3", "--agent-cmd", "true")
		assertExitCode(t, res, 1)

		var rep struct {
			Steps []struct {
				Status    string `json:"status"`
				Verified  bool   `json:"verified"`
				Plateaued bool   `json:"plateaued"`
				Attempts  []any  `json:"attempts"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse plateau JSON: %v\n%s", err, res.stdout)
		}
		if len(rep.Steps) != 1 || rep.Steps[0].Status != "plateau" || rep.Steps[0].Verified || !rep.Steps[0].Plateaued {
			t.Fatalf("expected plateau step never marked verified, got %+v", rep.Steps)
		}
		if len(rep.Steps[0].Attempts) != 2 {
			t.Fatalf("expected early plateau abort at 2 attempts before max-retries=3, got %d", len(rep.Steps[0].Attempts))
		}
	})

	t.Run("invalid_wave_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "migrate", workDir, "--wave", "9"), 2)
	})

	t.Run("invalid_policy_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "migrate", workDir, "--policy", "unknown"), 2)
	})

	t.Run("missing_plan_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "migrate", workDir, "--dry-run", "--plan", filepath.Join(workDir, "missing.json")), 1)
	})

	t.Run("report_flag_and_markdown_failure_evidence", func(t *testing.T) {
		repo := initRepo(t, "report-md-repo")
		reportPath := filepath.Join(workDir, "migrate-report.json")
		res := runLatis(t, workDir, "migrate", repo, "--step", "w2-tls-proxy", "--max-retries", "1", "--json=false", "--report", reportPath, "--agent-cmd", "true")
		assertExitCode(t, res, 1)

		if !strings.Contains(res.stdout, "# Latis PQC Migration Report") || !strings.Contains(res.stdout, "## Failure & Plateau Evidence") {
			t.Fatalf("expected Markdown report with failure evidence on stdout, got:\n%s", res.stdout)
		}
		if !strings.Contains(res.stderr, "latis migrate: step w2-tls-proxy") {
			t.Fatalf("expected progress output on stderr, got:\n%s", res.stderr)
		}

		raw, err := os.ReadFile(reportPath)
		if err != nil {
			t.Fatalf("read --report %s: %v", reportPath, err)
		}
		var rep struct {
			Steps []struct {
				ID       string `json:"id"`
				Status   string `json:"status"`
				Attempts []struct {
					FailureFingerprint string `json:"failure_fingerprint"`
				} `json:"attempts"`
			} `json:"steps"`
		}
		if err := json.Unmarshal(raw, &rep); err != nil {
			t.Fatalf("parse --report JSON: %v\n%s", err, string(raw))
		}
		if len(rep.Steps) != 1 || rep.Steps[0].ID != "w2-tls-proxy" || rep.Steps[0].Status != "plateau" || len(rep.Steps[0].Attempts) == 0 || rep.Steps[0].Attempts[0].FailureFingerprint == "" {
			t.Fatalf("unexpected --report JSON contents: %+v", rep)
		}
	})

	t.Run("agent_timeout_flag_cancels_hanging_command", func(t *testing.T) {
		repo := initRepo(t, "timeout-repo")
		res := runLatis(t, workDir, "migrate", repo, "--step", "w2-tls-proxy", "--max-retries", "0", "--agent-timeout", "150ms", "--agent-cmd", "sleep 10")
		assertExitCode(t, res, 1)
		if !strings.Contains(res.stdout, "timed out") {
			t.Fatalf("expected timeout error in migrate JSON output, got:\n%s", res.stdout)
		}
	})

	t.Run("targets_csv_splits_cleanly", func(t *testing.T) {
		repo := initRepo(t, "targets-csv-repo")
		res := runLatis(t, workDir, "migrate", repo, "--dry-run", "--targets", "nginx/, ssh/")
		assertExitCode(t, res, 0)
		var rep struct {
			Steps []struct {
				ID string `json:"id"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse migrate JSON: %v\n%s", err, res.stdout)
		}
		if len(rep.Steps) != 2 {
			t.Fatalf("expected 2 steps matched by CSV --targets, got %+v", rep.Steps)
		}
	})

	t.Run("invalid_agent_timeout_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "migrate", workDir, "--agent-timeout", "0s"), 2)
	})

	t.Run("unknown_flag_exit_2", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "migrate", "--unknown-flag"), 2)
	})
}

func TestCLIDiffGateFailsYAMLShapes(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "yaml-shapes-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "README.md", "base\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	mustGit("checkout", "-b", "feature")
	writeTestFile(t, repo, "infra/kms.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties:\n      Description: Partner's JWT signing key\n      KeySpec: RSA_2048\n")
	writeTestFile(t, repo, "infra/kms-flow.yaml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  SigningKey:\n    Type: AWS::KMS::Key\n    Properties: {KeySpec: RSA_2048, KeyUsage: SIGN_VERIFY}\n")
	writeTestFile(t, repo, "k8s/ingress.yaml", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: partner\n  annotations:\n    owner: Partner's edge team\n    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1.2\"\n    nginx.ingress.kubernetes.io/ssl-ecdh-curve: \"prime256v1\"\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "add weak yaml")

	diffRes := runLatis(t, workDir, "diff", repo, "--range", "main..feature")
	assertExitCode(t, diffRes, 1)
	var diffOut struct {
		GateStatus  string `json:"gate_status"`
		Regressions []any  `json:"regressions"`
	}
	if err := json.Unmarshal([]byte(diffRes.stdout), &diffOut); err != nil {
		t.Fatalf("parse diff JSON: %v\n%s", err, diffRes.stdout)
	}
	if diffOut.GateStatus != "FAIL" || len(diffOut.Regressions) != 4 {
		t.Fatalf("expected gate_status=FAIL with 4 regressions, got %+v", diffOut)
	}

	scanRes := runLatis(t, workDir, "scan", repo)
	assertExitCode(t, scanRes, 0)
	var scanOut struct {
		Findings []any `json:"findings"`
	}
	if err := json.Unmarshal([]byte(scanRes.stdout), &scanOut); err != nil {
		t.Fatalf("parse scan JSON: %v\n%s", err, scanRes.stdout)
	}
	if len(scanOut.Findings) != 4 {
		t.Fatalf("expected 4 scan findings on feature, got %d", len(scanOut.Findings))
	}
}

func TestCLIDiffGateFailsSSHCRSeparator(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "ssh-cr-repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "README.md", "base\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	mustGit("checkout", "-b", "feature")
	writeTestFile(t, repo, "ssh/sshd_config", "KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms\rssh-rsa\nPubkeyAcceptedAlgorithms\rssh-rsa\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "add cr separated ssh-rsa")

	diffRes := runLatis(t, workDir, "diff", repo, "--range", "main..feature")
	assertExitCode(t, diffRes, 1)
	var diffOut struct {
		GateStatus  string `json:"gate_status"`
		Regressions []any  `json:"regressions"`
	}
	if err := json.Unmarshal([]byte(diffRes.stdout), &diffOut); err != nil {
		t.Fatalf("parse diff JSON: %v\n%s", err, diffRes.stdout)
	}
	if diffOut.GateStatus != "FAIL" || len(diffOut.Regressions) != 2 {
		t.Fatalf("expected gate_status=FAIL with 2 regressions, got %+v", diffOut)
	}
}

func TestCLIProbeDiscover(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	discDir := filepath.Join(workDir, "infra-repo")
	writeTestFile(t, discDir, "nginx/edge.conf", "server {\n  listen 443 ssl;\n  server_name edge.example.com _ *.wild.example.com;\n}\n")
	writeTestFile(t, discDir, "infra/dns.tf", "resource \"aws_route53_record\" \"api\" {\n  name = \"api.example.com.\"\n  type = \"A\"\n}\n")
	writeTestFile(t, discDir, ".ssh/config", "Host bastion\n  HostName bastion.example.com\n  Port 2222\n")

	t.Run("discover_only_json_exit_0", func(t *testing.T) {
		res := runLatis(t, workDir, "probe", "--discover", discDir, "--discover-only")
		assertExitCode(t, res, 0)

		var out struct {
			Count      int `json:"count"`
			Discovered []struct {
				Target struct {
					Kind string `json:"kind"`
					Addr string `json:"addr"`
				} `json:"target"`
				SourceFile string `json:"source_file"`
				SourceKind string `json:"source_kind"`
			} `json:"discovered"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &out); err != nil {
			t.Fatalf("parse --discover-only JSON: %v\n%s", err, res.stdout)
		}
		if out.Count != 3 || len(out.Discovered) != 3 {
			t.Fatalf("expected 3 discovered targets, got %+v", out)
		}
		got := []string{
			out.Discovered[0].Target.Kind + "://" + out.Discovered[0].Target.Addr,
			out.Discovered[1].Target.Kind + "://" + out.Discovered[1].Target.Addr,
			out.Discovered[2].Target.Kind + "://" + out.Discovered[2].Target.Addr,
		}
		want := []string{
			"ssh://bastion.example.com:2222",
			"tls://api.example.com:443",
			"tls://edge.example.com:443",
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("discovered[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
			}
		}
	})

	t.Run("discover_only_plain_text_exit_0", func(t *testing.T) {
		res := runLatis(t, workDir, "probe", "--discover", discDir, "--discover-only", "--json=false")
		assertExitCode(t, res, 0)
		for _, want := range []string{"ssh://bastion.example.com:2222", "tls://api.example.com:443", "tls://edge.example.com:443"} {
			if !strings.Contains(res.stdout, want) {
				t.Fatalf("expected plain text discover output to contain %q, got:\n%s", want, res.stdout)
			}
		}
	})

	t.Run("discover_combined_with_live_loopback_tls_probes_cleanly", func(t *testing.T) {
		emptyDiscDir := filepath.Join(workDir, "local-only-repo")
		writeTestFile(t, emptyDiscDir, "nginx/local.conf", "server {\n  listen 443 ssl;\n  server_name localhost;\n}\n")

		p384Cert := generateLoopbackCert(t, elliptic.P384(), "discover-pqc.local")
		pqcLn := startLoopbackTLS(t, p384Cert, []tls.CurveID{tls.X25519MLKEM768})
		addr := "tls://" + pqcLn.Addr().String()

		res := runLatis(t, workDir, "probe", "--discover", emptyDiscDir, "--target", addr+","+addr, "--insecure", "--fail-on-error")
		assertExitCode(t, res, 0)

		var rep struct {
			TargetsProbed int `json:"targets_probed"`
			Reachable     int `json:"reachable"`
			TLSProbes     []struct {
				PQCKEXActive          bool `json:"pqc_kex_active"`
				TLS12DowngradeAllowed bool `json:"tls12_downgrade_allowed"`
				PeerCertChain         []struct {
					Position int `json:"position"`
				} `json:"peer_cert_chain"`
			} `json:"tls_probes"`
		}
		if err := json.Unmarshal([]byte(res.stdout), &rep); err != nil {
			t.Fatalf("parse probe JSON: %v\n%s", err, res.stdout)
		}
		if rep.TargetsProbed != 1 || rep.Reachable != 1 || len(rep.TLSProbes) != 1 {
			t.Fatalf("expected 1 deduplicated reachable TLS probe, got %+v", rep)
		}
		if !rep.TLSProbes[0].PQCKEXActive || rep.TLSProbes[0].TLS12DowngradeAllowed || len(rep.TLSProbes[0].PeerCertChain) != 1 {
			t.Fatalf("unexpected TLS probe metadata: %+v", rep.TLSProbes[0])
		}
	})

	t.Run("discover_missing_dir_exit_1", func(t *testing.T) {
		assertExitCode(t, runLatis(t, workDir, "probe", "--discover", filepath.Join(workDir, "missing-dir"), "--discover-only"), 1)
	})
}

func TestCLIQuantumLeap2027PolicyEscalation(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	writeTestFile(t, repo, "etc/ssh/sshd_config", strings.Join([]string{
		"KexAlgorithms mlkem768x25519-sha256",
		"HostKeyAlgorithms ecdsa-sha2-nistp384",
		"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384",
		"",
	}, "\n"))

	// Under nsa-hybrid-2026, P-384 SSH auth is an allowed stopgap.
	resHybrid := runLatis(t, repo, "scan", ".", "--policy", "nsa-hybrid-2026", "--fail-on-error")
	assertExitCode(t, resHybrid, 0)

	// Under quantum-leap-2027, P-384 SSH auth is disallowed and elevated to error.
	resQL := runLatis(t, repo, "scan", ".", "--policy", "quantum-leap-2027", "--fail-on-error")
	assertExitCode(t, resQL, 1)
	if !strings.Contains(resQL.stdout, `"severity": "error"`) || !strings.Contains(resQL.stdout, `"rule_id": "LATIS-SSH-002"`) {
		t.Fatalf("expected elevated LATIS-SSH-002 error under quantum-leap-2027, got:\n%s", resQL.stdout)
	}
}

func TestCLIAuditStateAndChallengerWorkflow(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	mustGit := initTestGitRepo(t, repo)

	writeTestFile(t, repo, "pkg/clean.go", "package pkg\n\nfunc Hello() string { return \"ok\" }\n")
	writeTestFile(t, repo, "etc/ssh/sshd_config", "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "initial")

	// 1. First scan saves audit state.
	res1 := runLatis(t, repo, "scan", ".", "--save-audit-state")
	assertExitCode(t, res1, 0)
	var scan1 struct {
		FilesScanned int `json:"files_scanned"`
		AuditSkipped int `json:"audit_skipped"`
		Findings     []struct {
			Fingerprint    string `json:"fingerprint"`
			AuditStatus    string `json:"audit_status"`
			EvidenceSource string `json:"evidence_source"`
		} `json:"findings"`
	}
	if err := json.Unmarshal([]byte(res1.stdout), &scan1); err != nil {
		t.Fatalf("parse scan1 JSON: %v\n%s", err, res1.stdout)
	}
	if len(scan1.Findings) != 1 || scan1.Findings[0].AuditStatus != "needs_validation" || scan1.Findings[0].EvidenceSource != "static" {
		t.Fatalf("expected 1 static needs_validation finding, got %+v", scan1.Findings)
	}

	// 2. Follow-up scan with --use-audit-state skips clean pkg/clean.go.
	res2 := runLatis(t, repo, "scan", ".", "--use-audit-state")
	assertExitCode(t, res2, 0)
	var scan2 struct {
		FilesScanned int `json:"files_scanned"`
		AuditSkipped int `json:"audit_skipped"`
	}
	if err := json.Unmarshal([]byte(res2.stdout), &scan2); err != nil {
		t.Fatalf("parse scan2 JSON: %v\n%s", err, res2.stdout)
	}
	if scan2.AuditSkipped != 1 {
		t.Fatalf("expected 1 skipped clean file, got %+v", scan2)
	}

	// 3. `latis audit set` updates finding provenance and `latis audit status` summarizes it.
	fp := scan1.Findings[0].Fingerprint
	assertExitCode(t, runLatis(t, repo, "audit", "set", "--repo", ".", "--fingerprint", fp, "--status", "confirmed", "--evidence", "runtime", "--reason", "verified via sshd -T"), 0)

	statusRes := runLatis(t, repo, "audit", "status", ".")
	assertExitCode(t, statusRes, 0)
	if !strings.Contains(statusRes.stdout, `"confirmed": 1`) ||
		!strings.Contains(statusRes.stdout, `"skippable_files": 1`) ||
		!strings.Contains(statusRes.stdout, `"manual_assertions": 1`) ||
		!strings.Contains(statusRes.stdout, `"epistemic_note":`) ||
		!strings.Contains(statusRes.stdout, `"findings":`) {
		t.Fatalf("unexpected audit status JSON:\n%s", statusRes.stdout)
	}

	// Positional path from outside directory must read the specified repo, not CWD, and disclose manual assertion + origin SHA.
	outsideDir := t.TempDir()
	posStatusRes := runLatis(t, outsideDir, "audit", "status", repo, "--json=false")
	assertExitCode(t, posStatusRes, 0)
	if !strings.Contains(posStatusRes.stdout, "1 confirmed") ||
		!strings.Contains(posStatusRes.stdout, "1 manual assertion") ||
		!strings.Contains(posStatusRes.stdout, "(manual assertion) @ ") {
		t.Fatalf("expected positional repo path and manual assertion provenance in audit status, got:\n%s", posStatusRes.stdout)
	}

	// Follow-up human scan renders (manual assertion) + origin SHA and dirty working tree label when a real edit exists
	// (untracked .latis/audit-state.json and .latis/.ledger.lock alone do not mark the checkout dirty).
	cleanLedgerOnlyScan := runLatis(t, repo, "scan", ".", "--json=false")
	assertExitCode(t, cleanLedgerOnlyScan, 0)
	if strings.Contains(cleanLedgerOnlyScan.stdout, "(working tree dirty)") {
		t.Fatalf("expected .latis/ ledger files alone not to mark working tree dirty, got:\n%s", cleanLedgerOnlyScan.stdout)
	}
	writeTestFile(t, repo, "untracked.txt", "dirty\n")
	humanScanAfterAudit := runLatis(t, repo, "scan", ".", "--json=false")
	assertExitCode(t, humanScanAfterAudit, 0)
	if !strings.Contains(humanScanAfterAudit.stdout, "(manual assertion) @ ") ||
		!strings.Contains(humanScanAfterAudit.stdout, "(working tree dirty)") {
		t.Fatalf("expected manual assertion provenance and dirty working tree label in scan --json=false, got:\n%s", humanScanAfterAudit.stdout)
	}

	// SARIF artifact written by scan includes properties.commit_sha and working_tree_dirty.
	sarifPath := filepath.Join(outsideDir, "scan.sarif.json")
	assertExitCode(t, runLatis(t, repo, "scan", ".", "--sarif", sarifPath), 0)
	sarifRaw, sarifErr := os.ReadFile(sarifPath)
	if sarifErr != nil {
		t.Fatalf("read scan SARIF: %v", sarifErr)
	}
	if !strings.Contains(string(sarifRaw), `"commit_sha":`) || !strings.Contains(string(sarifRaw), `"working_tree_dirty": true`) {
		t.Fatalf("expected revision metadata in scan SARIF:\n%s", string(sarifRaw))
	}

	// --challenger-model without --challenger or --challenger-cmd fails at boundary (exit 2).
	assertExitCode(t, runLatis(t, repo, "migrate", ".", "--dry-run", "--challenger-model", "gemini-4-neon-high"), 2)
	// --challenger and --challenger-cmd together are mutually exclusive (exit 2).
	assertExitCode(t, runLatis(t, repo, "migrate", ".", "--dry-run", "--challenger", "agy", "--challenger-cmd", "cat"), 2)
	// audit status rejects positional + --repo conflict, extra positional args, empty leading arg, and missing directories (exit 2).
	assertExitCode(t, runLatis(t, outsideDir, "audit", "status", repo, "--repo", outsideDir), 2)
	assertExitCode(t, runLatis(t, outsideDir, "audit", "status", "", "--repo", outsideDir), 2)
	assertExitCode(t, runLatis(t, outsideDir, "audit", "status", ""), 2)
	assertExitCode(t, runLatis(t, outsideDir, "audit", "status", repo, outsideDir), 2)
	assertExitCode(t, runLatis(t, outsideDir, "audit", "status", filepath.Join(outsideDir, "does-not-exist")), 2)
	assertExitCode(t, runLatis(t, outsideDir, "audit", "set", "--repo", filepath.Join(outsideDir, "does-not-exist"), "--fingerprint", fp, "--status", "confirmed"), 2)
	// probe --save-audit-state rejects --discover-only conflict and missing directories before dialing (exit 2).
	assertExitCode(t, runLatis(t, outsideDir, "probe", "--discover", repo, "--discover-only", "--save-audit-state", repo), 2)
	assertExitCode(t, runLatis(t, outsideDir, "probe", "tls://127.0.0.1:1", "--save-audit-state", filepath.Join(outsideDir, "does-not-exist")), 2)

	// 4. `latis migrate --agent-cmd ... --challenger-cmd ...` invokes challenger after deterministic checks pass.
	// Note: remove untracked .latis/audit-state.json first so migrate starts from a clean repo.
	if err := os.RemoveAll(filepath.Join(repo, ".latis")); err != nil {
		t.Fatal(err)
	}
	fixCmd := `printf 'KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n' > etc/ssh/sshd_config`
	chalCmd := `printf '{"verdict":"confirmed","summary":"verified ML-KEM KEX on sshd_config","issues":[]}\n'`
	migRes := runLatis(t, repo, "migrate", ".", "--base", "main", "--agent-cmd", fixCmd, "--challenger-cmd", chalCmd)
	assertExitCode(t, migRes, 0)
	if !strings.Contains(migRes.stdout, `"verdict": "confirmed"`) || !strings.Contains(migRes.stdout, `"challenger": "challenger-cmd"`) {
		t.Fatalf("expected confirmed challenger verdict in migrate JSON, got:\n%s", migRes.stdout)
	}
}
