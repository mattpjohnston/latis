package diffgate_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/latis-sh/latis/internal/diffgate"
	"github.com/latis-sh/latis/internal/policy"
)

func TestDiffGateAllFourScenarios(t *testing.T) {
	dir := t.TempDir()
	mustGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	write := func(rel, content string) {
		t.Helper()
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	mustGit("init", "-b", "main")
	mustGit("config", "user.name", "Test")
	mustGit("config", "user.email", "test@latis.sh")

	write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	write("nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	write("ssh/sshd_config.pqc", "KexAlgorithms mlkem768x25519-sha256\n")
	write("deploy/Dockerfile.legacy", "FROM alpine:3.19\nRUN apk add openssl=3.0.13-r0\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	// 1. TLS downgrade branch
	mustGit("checkout", "-b", "pr-tls-downgrade")
	write("nginx/pqc.conf", "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve prime256v1:X25519;\n}\n")
	mustGit("commit", "-am", "downgrade tls")

	// 2. SSH downgrade branch
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-ssh-downgrade")
	write("ssh/sshd_config.pqc", "KexAlgorithms curve25519-sha256\n")
	mustGit("commit", "-am", "downgrade ssh")

	// 3. New classical auth branch
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-new-auth")
	write("python/token.py", "jwt.encode(c, k, algorithm=\"ES256\")\n")
	mustGit("add", "python/token.py")
	mustGit("commit", "-m", "add es256")

	// 4. Benign upgrade that triggers cross-file OpenSSL 3.0 compat warning
	mustGit("checkout", "main")
	mustGit("checkout", "-b", "pr-upgrade-with-compat-risk")
	write("nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.3;\n  ssl_ecdh_curve X25519MLKEM768;\n}\n")
	mustGit("commit", "-am", "upgrade nginx without openssl bump")

	cfg, _ := policy.DefaultConfig("")

	r1, err := diffgate.EvaluateRange(dir, "main..pr-tls-downgrade", cfg)
	if err != nil || r1.GateStatus != "FAIL" || len(r1.Regressions) != 1 || r1.Regressions[0].RuleID != "LATIS-GATE-001" {
		t.Fatalf("pr-tls-downgrade unexpected: err=%v res=%+v", err, r1)
	}

	r2, err := diffgate.EvaluateRange(dir, "main..pr-ssh-downgrade", cfg)
	if err != nil || r2.GateStatus != "FAIL" || len(r2.Regressions) != 1 || r2.Regressions[0].RuleID != "LATIS-GATE-002" {
		t.Fatalf("pr-ssh-downgrade unexpected: err=%v res=%+v", err, r2)
	}

	r3, err := diffgate.EvaluateRange(dir, "main..pr-new-auth", cfg)
	if err != nil || r3.GateStatus != "FAIL" || len(r3.Regressions) != 1 || r3.Regressions[0].RuleID != "LATIS-GATE-003" {
		t.Fatalf("pr-new-auth unexpected: err=%v res=%+v", err, r3)
	}

	r4, err := diffgate.EvaluateRange(dir, "main..pr-upgrade-with-compat-risk", cfg)
	if err != nil || r4.GateStatus != "PASS" || len(r4.Regressions) != 0 {
		t.Fatalf("pr-upgrade-with-compat-risk should pass downgrade gate: err=%v res=%+v", err, r4)
	}
	if len(r4.CompatIssues) == 0 || r4.CompatIssues[0].RuleID != "LATIS-COMPAT-001" {
		t.Fatalf("expected cross-file LATIS-COMPAT-001 warning on pr-4, got %+v", r4.CompatIssues)
	}
}
