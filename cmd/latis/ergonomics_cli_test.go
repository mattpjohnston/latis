package main_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

const validTestFingerprint = "latis-0123456789abcdef"

func assertStderrContains(t *testing.T, res cliResult, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("stderr missing %q:\n%s", want, res.stderr)
		}
	}
}

func TestCLIHelpGoesToStdoutForEveryCommand(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"help"}, "latis help [command]"},
		{[]string{"help", "scan"}, "Usage: latis scan [path] [flags]"},
		{[]string{"help", "audit"}, "latis audit set [flags]"},
		{[]string{"help", "feedback"}, "latis feedback set [flags]"},
		{[]string{"help", "proof", "sshd-diff"}, "Usage: latis proof sshd-diff"},
		{[]string{"proof", "tofu-diff", "help"}, "Usage: latis proof tofu-diff"},
		{[]string{"proof", "--help"}, "latis proof sshd-diff"},
		{[]string{"help", "proof", "tofu-diff"}, "Usage: latis proof tofu-diff"},
		{[]string{"receipt", "--help"}, "latis receipt verify <path> [flags]"},
		{[]string{"receipt", "verify", "-h"}, "Usage: latis receipt verify <path> [flags]"},
		{[]string{"audit", "-h"}, "latis audit status [path] [flags]"},
		{[]string{"audit", "status", "--help"}, "Usage: latis audit status [path] [flags]"},
		{[]string{"feedback", "--help"}, "latis feedback set [flags]"},
		{[]string{"diff", "-h"}, "Usage: latis diff [path] [flags]"},
		{[]string{"verify", "-h"}, "Usage: latis verify [flags]"},
		{[]string{"verify-step", "-h"}, "Usage: latis verify-step [path] [flags]"},
		{[]string{"probe", "-h"}, "Usage: latis probe [targets...] [flags]"},
		{[]string{"plan", "-h"}, "Usage: latis plan [path] [flags]"},
		{[]string{"init", "-h"}, "Usage: latis init [path] [flags]"},
		{[]string{"mcp", "-h"}, "Usage: latis mcp [flags]"},
	} {
		t.Run(strings.Join(tc.args, "_"), func(t *testing.T) {
			res := runLatis(t, workDir, tc.args...)
			assertExitCode(t, res, 0)
			if !strings.Contains(res.stdout, tc.want) {
				t.Errorf("stdout missing %q:\n%s", tc.want, res.stdout)
			}
			if res.stderr != "" {
				t.Errorf("help wrote to stderr:\n%s", res.stderr)
			}
		})
	}

	t.Run("flag_type_names_are_not_replaced_by_command_examples", func(t *testing.T) {
		for cmd, want := range map[string]string{"plan": "  -input string\n", "verify-step": "  -plan string\n"} {
			if res := runLatis(t, workDir, cmd, "--help"); !strings.Contains(res.stdout, want) {
				t.Errorf("%s --help missing %q:\n%s", cmd, want, res.stdout)
			}
		}
	})

	t.Run("top_level_help_fits_80_columns_and_names_every_area", func(t *testing.T) {
		res := runLatis(t, workDir, "--help")
		for _, line := range strings.Split(res.stdout, "\n") {
			if utf8.RuneCountInString(line) > 80 {
				t.Errorf("line exceeds 80 columns: %s", line)
			}
		}
		tagline, _, _ := strings.Cut(res.stdout, "\n\n")
		for _, want := range []string{"agent-sec", "proofs", "receipts"} {
			if !strings.Contains(tagline, want) {
				t.Errorf("tagline missing %q: %s", want, tagline)
			}
		}
	})

	t.Run("parse_errors_stay_on_stderr", func(t *testing.T) {
		res := runLatis(t, workDir, "scan", "--unknown-flag")
		assertExitCode(t, res, 2)
		assertStderrContains(t, res, "Usage: latis scan [path] [flags]", "unknown-flag")
		if res.stdout != "" {
			t.Errorf("parse error wrote to stdout:\n%s", res.stdout)
		}
		assertExitCode(t, runLatis(t, workDir, "help", "nonexistent"), 2)
	})
}

func TestCLILedgerWritesRejectUnmatchableInput(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)

	for _, ledger := range []struct{ cmd, status string }{{"feedback", "useful"}, {"audit", "confirmed"}} {
		set := func(extra ...string) cliResult {
			return runLatis(t, repo, append([]string{ledger.cmd, "set", "--status", ledger.status}, extra...)...)
		}
		for fp, want := range map[string]string{
			"latis-xxxxxxxx":          "placeholder",
			"LATIS-GATE-001":          "rule ID",
			"LATIS-TLS-002":           "rule ID",
			"LATIS-AGENT-006":         "rule ID",
			"latis-1234":              "16 lowercase hex",
			"latis-0123456789ABCDEF":  "16 lowercase hex",
			"latis-0123456789abcdef0": "16 lowercase hex",
			"0123456789abcdef":        "16 lowercase hex",
		} {
			res := set("--fingerprint", fp)
			assertExitCode(t, res, 2)
			assertStderrContains(t, res, want)
		}
		res := set("--fingerprint", validTestFingerprint, "--repo", filepath.Join(repo, "missing"))
		assertExitCode(t, res, 2)
		assertStderrContains(t, res, "does not exist")

		file := writeTestFile(t, t.TempDir(), "plain-file", "x")
		assertExitCode(t, set("--fingerprint", validTestFingerprint, "--repo", file), 2)
		assertExitCode(t, set("--fingerprint", validTestFingerprint, "stray"), 2)
	}

	for _, expired := range []string{yesterday, yesterday + "T00:00:00Z"} {
		res := runLatis(t, repo, "feedback", "set", "--fingerprint", validTestFingerprint, "--status", "useful", "--expires", expired)
		assertExitCode(t, res, 2)
		assertStderrContains(t, res, "in the past")
	}
	if _, err := os.Stat(filepath.Join(repo, ".latis")); !os.IsNotExist(err) {
		t.Fatalf("rejected input must not create a ledger: %v", err)
	}

	tomorrow := time.Now().UTC().AddDate(0, 0, 1).Format(time.DateOnly)
	assertExitCode(t, runLatis(t, repo, "feedback", "set", "--fingerprint", validTestFingerprint, "--status", "useful", "--expires", tomorrow), 0)
}

func TestCLIAuditStatusLabelsMissingLedgerOnly(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	if res := runLatis(t, repo, "audit", "status", "--json=false"); !strings.Contains(res.stdout, "latis audit (no ledger):") {
		t.Fatalf("expected missing ledger label:\n%s", res.stdout)
	}
	assertExitCode(t, runLatis(t, repo, "audit", "set", "--fingerprint", validTestFingerprint, "--status", "confirmed"), 0)
	res := runLatis(t, repo, "audit", "status", "--json=false")
	assertExitCode(t, res, 0)
	if strings.Contains(res.stdout, "no ledger") || !strings.Contains(res.stdout, "1 findings (1 confirmed") {
		t.Fatalf("ledger with an empty policy must not be reported as missing:\n%s", res.stdout)
	}
}

func TestCLIRejectsCollidingOutputPaths(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "a.txt", "a\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")
	out := filepath.Join(t.TempDir(), "out.json")
	spelled := filepath.Dir(out) + "/./out.json"

	for _, args := range [][]string{
		{"scan", repo, "--cbom", out, "--sarif", spelled},
		{"diff", repo, "--sarif", out, "--pr-comment", spelled},
		{"probe", "tls://127.0.0.1:1", "--cbom", out, "--sarif", spelled},
	} {
		res := runLatis(t, repo, args...)
		assertExitCode(t, res, 2)
		assertStderrContains(t, res, "must not point to the same file")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("colliding output must not be written: %v", err)
	}
}

func TestCLIPathErrorsComeBeforeGitErrors(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	missing := filepath.Join(workDir, "missing")
	file := writeTestFile(t, workDir, "plain-file", "x")

	for cmd, wantExit := range map[string]int{"scan": 1, "plan": 1, "diff": 2, "verify-step": 2} {
		for _, path := range []string{missing, file} {
			res := runLatis(t, workDir, cmd, path)
			assertExitCode(t, res, wantExit)
			assertStderrContains(t, res, cmd+" path", path)
			if strings.Contains(res.stderr, "rev-parse") {
				t.Errorf("%s leaked a git error for a bad path:\n%s", cmd, res.stderr)
			}
		}
	}

	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)
	mustGit("commit", "--allow-empty", "-m", "base")
	res := runLatis(t, workDir, "verify-step", repo, "--base", "nope", "--no-exec")
	assertExitCode(t, res, 2)
	assertStderrContains(t, res, "--base and --head")
	assertExitCode(t, runLatis(t, workDir, "diff", repo, "--range", "main"), 2)
}

func TestCLIPlanFileValidation(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	for name, tc := range map[string]struct{ body, want string }{
		"duplicate":   {`{"steps":[{"id":"a","files":["x"]},{"id":"a","files":["y"]}]}`, "duplicate step ID"},
		"unknown_dep": {`{"steps":[{"id":"a","files":["x"],"depends_on":["b"]}]}`, "unknown step"},
		"escape":      {`{"steps":[{"id":"a","files":["nginx/../../etc/passwd"]}]}`, "escapes the repository root"},
	} {
		planPath := writeTestFile(t, workDir, name+".json", tc.body)
		res := runLatis(t, workDir, "verify-step", repo, "--plan", planPath, "--step", "a", "--no-exec")
		assertExitCode(t, res, 2)
		assertStderrContains(t, res, tc.want)
	}

	planRes := runLatis(t, workDir, "plan", repo)
	assertExitCode(t, planRes, 0)
	planPath := writeTestFile(t, workDir, "plan.json", planRes.stdout)
	var pl struct {
		Steps []struct {
			ID string `json:"id"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(planRes.stdout), &pl); err != nil || len(pl.Steps) == 0 {
		t.Fatalf("expected non-empty plan JSON, err=%v out=%s", err, planRes.stdout)
	}
	fresh := runLatis(t, workDir, "verify-step", repo, "--plan", planPath, "--step", pl.Steps[0].ID, "--base", "main", "--head", "HEAD", "--no-exec")
	assertExitCode(t, fresh, 1)
	if strings.Contains(fresh.stderr, "was built at commit") {
		t.Fatalf("unexpected revision warning for a current plan:\n%s", fresh.stderr)
	}
	mustGit("commit", "--allow-empty", "-m", "move head")
	stale := runLatis(t, workDir, "verify-step", repo, "--plan", planPath, "--step", pl.Steps[0].ID, "--base", "main", "--head", "HEAD", "--no-exec")
	assertExitCode(t, stale, 1)
	assertStderrContains(t, stale, "was built at commit")
}

func TestCLIHumanSummaries(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()

	t.Run("verify_loopback", func(t *testing.T) {
		res := runLatis(t, workDir, "verify", "--loopback", "--json=false")
		assertExitCode(t, res, 0)
		if !strings.HasPrefix(res.stdout, "latis verify: PASS") {
			t.Fatalf("expected leading PASS verdict:\n%s", res.stdout)
		}
	})

	t.Run("verify_failure", func(t *testing.T) {
		res := runLatis(t, workDir, "verify", "--sshd-config", filepath.Join(workDir, "missing"), "--json=false")
		assertExitCode(t, res, 1)
		if !strings.HasPrefix(res.stdout, "latis verify: FAIL") {
			t.Fatalf("expected leading FAIL verdict:\n%s", res.stdout)
		}
	})

	t.Run("probe_discovery", func(t *testing.T) {
		empty := t.TempDir()
		res := runLatis(t, workDir, "probe", "--discover", empty, "--discover-only", "--json=false")
		assertExitCode(t, res, 0)
		if res.stdout != "Discovered 0 endpoints\n" {
			t.Fatalf("unexpected empty discovery output: %q", res.stdout)
		}
	})
}

func TestREADMEConfigExamplesParse(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join("..", "..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	parsed := map[string]int{}
	for _, part := range strings.Split(string(raw), "```json\n")[1:] {
		body, _, _ := strings.Cut(part, "\n```")
		switch {
		case strings.Contains(body, "latis-agent-policy/v1"):
			_, err = agentpolicy.ParseStrict([]byte(body))
			parsed["agent-policy"]++
		case strings.Contains(body, "latis-required-checks/v1"):
			_, err = receipt.ParseRequiredManifest([]byte(body))
			parsed["required-checks"]++
		default:
			continue
		}
		if err != nil {
			t.Errorf("README example does not parse: %v\n%s", err, body)
		}
	}
	for _, name := range []string{"agent-policy", "required-checks"} {
		if parsed[name] != 1 {
			t.Errorf("README has %d %s examples, want 1", parsed[name], name)
		}
	}
}

func TestCLIInitForceAndHooksAndMigrateFlags(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	wfPath := filepath.Join(repo, ".github", "workflows", "latis-pqc-gate.yml")
	writeTestFile(t, repo, ".github/workflows/latis-pqc-gate.yml", "name: Custom Gate\n")

	skipRes := runLatis(t, workDir, "init", repo, "--target", "github-actions", "--hooks")
	assertExitCode(t, skipRes, 0)
	if !strings.Contains(skipRes.stdout, "skipped 1 existing differing file (re-run with --force to overwrite):") ||
		!strings.Contains(skipRes.stdout, ".github/workflows/latis-pqc-gate.yml") ||
		!strings.Contains(skipRes.stdout, "activate pre-commit hook:") ||
		!strings.Contains(skipRes.stdout, "ln -sf ../../.latis/hooks/pre-commit-verify.sh .git/hooks/pre-commit") {
		t.Fatalf("unexpected init skip/hooks output:\n%s", skipRes.stdout)
	}
	got, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "name: Custom Gate\n" {
		t.Fatalf("init without --force overwrote existing workflow: %q", string(got))
	}

	forceRes := runLatis(t, workDir, "init", repo, "--target", "github-actions", "--force")
	assertExitCode(t, forceRes, 0)
	if !strings.Contains(forceRes.stdout, "latis init (github-actions): wrote 1 file") {
		t.Fatalf("unexpected init --force output:\n%s", forceRes.stdout)
	}
	gotAfter, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gotAfter), "Latis") {
		t.Fatalf("init --force did not write generated workflow:\n%s", string(gotAfter))
	}
}

func TestCLIHelpDispatchRejectsExtraArgs(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	bad := runLatis(t, repo, "help", "scan", "--sarif")
	assertExitCode(t, bad, 2)
	assertStderrContains(t, bad, "invalid help target")
	if _, err := os.Stat(filepath.Join(repo, "--help")); !os.IsNotExist(err) {
		t.Fatalf("latis help scan --sarif created --help file or failed stat: %v", err)
	}

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"help", "receipt", "verify"}, "Usage: latis receipt verify"},
		{[]string{"help", "proof", "sshd-diff"}, "Usage: latis proof sshd-diff"},
		{[]string{"help", "version"}, "Usage: latis version"},
	} {
		res := runLatis(t, repo, tc.args...)
		assertExitCode(t, res, 0)
		if !strings.Contains(res.stdout, tc.want) {
			t.Errorf("latis %v stdout missing %q:\n%s", tc.args, tc.want, res.stdout)
		}
	}
}

func TestCLIInitProtectedMCPAndHookMessages(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	initTestGitRepo(t, repo)
	writeTestFile(t, repo, ".mcp.json", `{"mcpServers":{"keep":{}}}`+"\n")
	writeTestFile(t, repo, ".latis/hooks/pre-commit-verify.sh", "#!/bin/sh\necho custom\n")

	res := runLatis(t, workDir, "init", repo, "--target", "github-actions", "--hooks")
	assertExitCode(t, res, 0)
	if !strings.Contains(res.stdout, "preserved existing .mcp.json") {
		t.Fatalf("expected protected .mcp.json notice:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, "re-run with --force to overwrite):\n  - .mcp.json") ||
		strings.Contains(res.stdout, "  - .mcp.json\n") {
		t.Fatalf(".mcp.json must not be listed under --force overwrite hint:\n%s", res.stdout)
	}
	if strings.Contains(res.stdout, "activate pre-commit hook:") {
		t.Fatalf("must not advertise activation hint for skipped hook:\n%s", res.stdout)
	}
}

func TestCLIPlanReadOnceSupportsStdinPipe(t *testing.T) {
	t.Parallel()
	workDir := t.TempDir()
	repo := filepath.Join(workDir, "repo")
	mustGit := initTestGitRepo(t, repo)
	writeTestFile(t, repo, "nginx/legacy.conf", "server {\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve prime256v1;\n}\n")
	mustGit("add", ".")
	mustGit("commit", "-m", "base")

	if _, err := os.Stat("/dev/stdin"); err != nil {
		t.Skipf("/dev/stdin unavailable: %v", err)
	}

	planRes := runLatis(t, workDir, "plan", repo, "--base", "main")
	assertExitCode(t, planRes, 0)
	var pl struct {
		Steps []struct {
			ID string `json:"id"`
		} `json:"steps"`
	}
	if err := json.Unmarshal([]byte(planRes.stdout), &pl); err != nil || len(pl.Steps) == 0 {
		t.Fatalf("expected non-empty plan JSON, err=%v out=%s", err, planRes.stdout)
	}

	runWithStdin := func(input string, args ...string) cliResult {
		t.Helper()
		pr, pw, pipeErr := os.Pipe()
		if pipeErr != nil {
			t.Fatal(pipeErr)
		}
		go func() {
			_, _ = pw.WriteString(input)
			_ = pw.Close()
		}()
		cmd := exec.CommandContext(t.Context(), latisBin, args...)
		cmd.Dir = workDir
		cmd.Stdin = pr
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		runErr := cmd.Run()
		_ = pr.Close()
		code := 0
		if runErr != nil {
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) {
				t.Fatalf("exec %v: %v", args, runErr)
			}
			code = exitErr.ExitCode()
		}
		return cliResult{stdout: outBuf.String(), stderr: errBuf.String(), exitCode: code}
	}

	vsPipe := runWithStdin(planRes.stdout, "verify-step", repo, "--plan", "/dev/stdin", "--step", pl.Steps[0].ID, "--base", "main", "--head", "HEAD", "--no-exec")
	// Unchanged HEAD fails verification (exit 1), never EOF / parse error (exit 2).
	assertExitCode(t, vsPipe, 1)
	var vsRep struct {
		StepID string `json:"step_id"`
	}
	if err := json.Unmarshal([]byte(vsPipe.stdout), &vsRep); err != nil || vsRep.StepID != pl.Steps[0].ID {
		t.Fatalf("verify-step --plan /dev/stdin returned unexpected JSON: err=%v out=%s", err, vsPipe.stdout)
	}

	badJSON := runWithStdin("{bad", "verify-step", repo, "--plan", "/dev/stdin", "--step", "a", "--no-exec")
	assertExitCode(t, badJSON, 2)
	if strings.Contains(badJSON.stderr, "unexpected end of JSON input") || !strings.Contains(badJSON.stderr, "parse --plan /dev/stdin") {
		t.Fatalf("expected real JSON parse error on /dev/stdin, got:\n%s", badJSON.stderr)
	}

	dupPipe := runWithStdin(`{"steps":[{"id":"a","files":["nginx/legacy.conf"]},{"id":"a","files":["nginx/legacy.conf"]}]}`, "verify-step", repo, "--plan", "/dev/stdin", "--step", "a", "--no-exec")
	assertExitCode(t, dupPipe, 2)
	assertStderrContains(t, dupPipe, "duplicate step ID")
}
