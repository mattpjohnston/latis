package evals_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

const maxSkillBytes = 6500

var (
	latisBinPath  string
	evalRepoRoot  string
	reLatisRuleID = regexp.MustCompile(`\bLATIS-[A-Z0-9-]+\b`)
	reHelpFlag    = regexp.MustCompile(`(?m)^\s*-([a-zA-Z0-9][a-zA-Z0-9_-]*)`)
	reInlineCode  = regexp.MustCompile("`([^`\n]+)`")
)

func TestMain(m *testing.M) {
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "evals TestMain getwd: %v\n", err)
		os.Exit(2)
	}
	evalRepoRoot = filepath.Clean(filepath.Join(cwd, ".."))

	tmpDir, err := os.MkdirTemp("", "latis-skill-evals-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "evals TestMain mkdtemp: %v\n", err)
		os.Exit(2)
	}

	latisBinPath = filepath.Join(tmpDir, "latis")
	buildCmd := exec.CommandContext(context.Background(), "go", "build", "-o", latisBinPath, "./cmd/latis")
	buildCmd.Dir = evalRepoRoot
	if out, buildErr := buildCmd.CombinedOutput(); buildErr != nil {
		fmt.Fprintf(os.Stderr, "evals TestMain go build ./cmd/latis failed: %v\n%s\n", buildErr, string(out))
		_ = os.RemoveAll(tmpDir)
		os.Exit(2)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func discoverSkillFiles(t *testing.T) []string {
	t.Helper()
	pattern := filepath.Join(evalRepoRoot, "skills", "*", "SKILL.md")
	matches, err := filepath.Glob(pattern)
	if err != nil {
		t.Fatalf("glob skills: %v", err)
	}
	sort.Strings(matches)
	if len(matches) == 0 {
		t.Fatalf("no skill files matched %s", pattern)
	}
	return matches
}

func parseFrontmatter(content string) (map[string]string, error) {
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	if !strings.HasPrefix(norm, "---\n") {
		return nil, errors.New("missing opening YAML frontmatter delimiter '---'")
	}
	rest := norm[len("---\n"):]
	endIdx := strings.Index(rest, "\n---\n")
	if endIdx < 0 {
		return nil, errors.New("missing closing YAML frontmatter delimiter '---'")
	}
	block := rest[:endIdx]
	fields := map[string]string{}
	for _, line := range strings.Split(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		colon := strings.IndexByte(trimmed, ':')
		if colon <= 0 {
			return nil, fmt.Errorf("malformed frontmatter line: %q", line)
		}
		key := strings.TrimSpace(trimmed[:colon])
		val := strings.TrimSpace(trimmed[colon+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		fields[key] = val
	}
	return fields, nil
}

func TestSkillFrontmatterAndTokenBudgets(t *testing.T) {
	skillFiles := discoverSkillFiles(t)
	seenSkills := map[string]bool{}

	for _, skillPath := range skillFiles {
		dirName := filepath.Base(filepath.Dir(skillPath))
		seenSkills[dirName] = true

		t.Run(dirName, func(t *testing.T) {
			raw, err := os.ReadFile(skillPath)
			if err != nil {
				t.Fatalf("read %s: %v", skillPath, err)
			}
			content := string(raw)

			fm, err := parseFrontmatter(content)
			if err != nil {
				t.Fatalf("frontmatter error in %s: %v", skillPath, err)
			}
			if fm["name"] != dirName {
				t.Errorf("frontmatter name = %q, want %q", fm["name"], dirName)
			}
			if strings.TrimSpace(fm["description"]) == "" {
				t.Errorf("frontmatter description must be non-empty")
			}

			approxTokens := (len(raw) + 3) / 4
			t.Logf("%s: %d bytes (~%d tokens, budget <= %d bytes)", dirName, len(raw), approxTokens, maxSkillBytes)
			if len(raw) > maxSkillBytes {
				t.Errorf("%s exceeds token-efficiency budget: %d bytes > %d bytes", dirName, len(raw), maxSkillBytes)
			}

			if ruleMatch := reLatisRuleID.FindString(content); ruleMatch != "" {
				t.Errorf("%s must not copy LATIS-* rule catalogs (found %q)", dirName, ruleMatch)
			}
			if strings.Contains(content, "LATIS-") {
				t.Errorf("%s contains raw LATIS- rule prefix; keep rule catalogs in binary/docs, not skills", dirName)
			}
		})
	}

	for _, req := range []string{"pqc-audit", "pqc-review", "pqc-remediate", "hardening-remediate", "agent-sec-remediate"} {
		if !seenSkills[req] {
			t.Errorf("expected required skill %q under skills/", req)
		}
	}
}

type extractedCmd struct {
	source string
	line   string
}

func stripTrailingShellClause(line string) string {
	inQuote := byte(0)
	inAnglePlaceholder := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			if c == '\\' && inQuote == '"' && i+1 < len(line) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if inAnglePlaceholder {
			if c == '>' || c == ' ' || c == '\t' {
				inAnglePlaceholder = false
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case '<':
			// Angle-bracket doc placeholder like <targets...> or <path> has no space after '<'.
			if i+1 < len(line) && line[i+1] != ' ' && line[i+1] != '\t' && strings.IndexByte(line[i+1:], '>') > 0 {
				inAnglePlaceholder = true
				continue
			}
			return strings.TrimSpace(line[:i])
		case '|', ';', '>':
			return strings.TrimSpace(line[:i])
		case '&':
			if i+1 < len(line) && line[i+1] == '&' {
				return strings.TrimSpace(line[:i])
			}
		case '#':
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return strings.TrimSpace(line[:i])
			}
		default:
			if c >= '0' && c <= '9' && i+1 < len(line) && line[i+1] == '>' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

func extractLatisCommands(markdown string) []extractedCmd {
	norm := strings.ReplaceAll(markdown, "\r\n", "\n")
	lines := strings.Split(norm, "\n")

	var out []extractedCmd
	inBashFence := false
	inAnyFence := false
	var pendingBash strings.Builder

	flushBash := func() {
		if pendingBash.Len() == 0 {
			return
		}
		cmd := stripTrailingShellClause(pendingBash.String())
		pendingBash.Reset()
		if strings.HasPrefix(cmd, "latis ") {
			out = append(out, extractedCmd{source: "fenced-bash", line: cmd})
		}
	}

	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			flushBash()
			if !inAnyFence {
				inAnyFence = true
				lang := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "```")))
				inBashFence = lang == "bash" || lang == "sh" || lang == "shell"
			} else {
				inAnyFence = false
				inBashFence = false
			}
			continue
		}
		if inBashFence {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				flushBash()
				continue
			}
			continued := strings.HasSuffix(trimmed, "\\")
			part := strings.TrimSpace(strings.TrimSuffix(trimmed, "\\"))
			if pendingBash.Len() > 0 {
				pendingBash.WriteByte(' ')
			}
			pendingBash.WriteString(part)
			if !continued {
				flushBash()
			}
			continue
		}
		if !inAnyFence {
			for _, m := range reInlineCode.FindAllStringSubmatch(line, -1) {
				code := stripTrailingShellClause(m[1])
				if strings.HasPrefix(code, "latis ") {
					out = append(out, extractedCmd{source: "inline-code", line: code})
				}
			}
		}
	}
	flushBash()
	return out
}

func tokenizeCommand(cmdLine string) []string {
	var tokens []string
	var cur strings.Builder
	inQuote := byte(0)

	for i := 0; i < len(cmdLine); i++ {
		c := cmdLine[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case ' ', '\t':
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func splitSubcommandAndRest(tokens []string) ([]string, []string) {
	if len(tokens) < 2 {
		return nil, nil
	}
	sub := tokens[1]
	if (sub == "audit" || sub == "feedback" || sub == "receipt" || sub == "proof") && len(tokens) >= 3 && !strings.HasPrefix(tokens[2], "-") {
		return []string{sub, tokens[2]}, tokens[3:]
	}
	return []string{sub}, tokens[2:]
}

func TestSkillDocumentedCommandsValidAgainstCLI(t *testing.T) {
	skillFiles := discoverSkillFiles(t)
	helpFlagCache := map[string]map[string]bool{}

	loadSubcommandFlags := func(t *testing.T, sub []string) map[string]bool {
		t.Helper()
		key := strings.Join(sub, " ")
		if cached, ok := helpFlagCache[key]; ok {
			return cached
		}
		args := append(append([]string{}, sub...), "--help")
		cmd := exec.CommandContext(t.Context(), latisBinPath, args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("latis %s --help failed (unknown or broken subcommand): %v\n%s", key, err, string(out))
		}
		flags := map[string]bool{}
		for _, m := range reHelpFlag.FindAllStringSubmatch(string(out), -1) {
			flags[m[1]] = true
		}
		helpFlagCache[key] = flags
		return flags
	}

	for _, skillPath := range skillFiles {
		dirName := filepath.Base(filepath.Dir(skillPath))
		t.Run(dirName, func(t *testing.T) {
			raw, err := os.ReadFile(skillPath)
			if err != nil {
				t.Fatalf("read %s: %v", skillPath, err)
			}
			cmds := extractLatisCommands(string(raw))
			if len(cmds) == 0 {
				t.Fatalf("no latis CLI commands extracted from %s", skillPath)
			}

			for _, item := range cmds {
				tokens := tokenizeCommand(item.line)
				sub, rest := splitSubcommandAndRest(tokens)
				if len(sub) == 0 {
					t.Errorf("could not parse subcommand from %q (%s)", item.line, item.source)
					continue
				}
				validFlags := loadSubcommandFlags(t, sub)
				for _, tok := range rest {
					if !strings.HasPrefix(tok, "-") || tok == "-" || tok == "--" {
						continue
					}
					flagName := strings.TrimLeft(tok, "-")
					if eq := strings.IndexByte(flagName, '='); eq >= 0 {
						flagName = flagName[:eq]
					}
					if flagName == "" {
						continue
					}
					if !validFlags[flagName] {
						t.Errorf("command %q (%s) cites flag --%s which is not accepted by `latis %s --help` (known: %v)",
							item.line, item.source, flagName, strings.Join(sub, " "), validFlags)
					}
				}
			}
		})
	}
}

func runCLI(t *testing.T, dir string, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), latisBinPath, args...)
	cmd.Dir = dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode()
		}
		t.Fatalf("exec latis %v failed: %v", args, err)
	}
	return outBuf.String(), errBuf.String(), 0
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return string(out)
}

func writeFixtureFile(t *testing.T, dir, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

func initGitRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mustGit(t, dir, "init", "-b", "main")
	mustGit(t, dir, "config", "user.name", "Latis Eval")
	mustGit(t, dir, "config", "user.email", "eval@latis.sh")
	return dir
}

func TestSkillWorkflowScenariosEndToEnd(t *testing.T) {
	t.Run("pqc-audit", func(t *testing.T) {
		repo := initGitRepo(t)
		writeFixtureFile(t, repo, "go.mod", "module example.com/auditdemo\n\ngo 1.22\n")
		writeFixtureFile(t, repo, "clean.go", "package auditdemo\n\nfunc Health() string { return \"ok\" }\n")
		writeFixtureFile(t, repo, "tls.go", "package auditdemo\n\nimport \"crypto/tls\"\n\nfunc LegacyTLS() *tls.Config {\n\treturn &tls.Config{MinVersion: tls.VersionTLS12}\n}\n")
		mustGit(t, repo, "add", ".")
		mustGit(t, repo, "commit", "-m", "initial audit fixture")

		// Step 1: scan with audit state + CBOM + SARIF.
		stdout, stderr, code := runCLI(t, repo, "scan", ".", "--use-audit-state", "--save-audit-state", "--cbom", "latis-cbom.json", "--sarif", "latis-scan.sarif")
		if code != 0 {
			t.Fatalf("latis scan exited %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
		}
		var scanRes model.ScanResult
		if err := json.Unmarshal([]byte(stdout), &scanRes); err != nil {
			t.Fatalf("parse scan JSON: %v\n%s", err, stdout)
		}
		if len(scanRes.ActiveFindings) == 0 {
			t.Fatalf("expected active findings in legacy audit fixture, got 0")
		}
		for _, artifact := range []string{"latis-cbom.json", "latis-scan.sarif", ".latis/audit-state.json"} {
			if _, err := os.Stat(filepath.Join(repo, filepath.FromSlash(artifact))); err != nil {
				t.Fatalf("expected artifact %s to exist: %v", artifact, err)
			}
		}

		// Step 1b: follow-up scan reuses audit-state to skip unchanged clean files.
		stdout2, stderr2, code2 := runCLI(t, repo, "scan", ".", "--use-audit-state", "--save-audit-state")
		if code2 != 0 {
			t.Fatalf("follow-up latis scan exited %d\nstderr:\n%s", code2, stderr2)
		}
		var scanRes2 model.ScanResult
		if err := json.Unmarshal([]byte(stdout2), &scanRes2); err != nil {
			t.Fatalf("parse follow-up scan JSON: %v", err)
		}
		if scanRes2.AuditSkipped < 1 {
			t.Fatalf("expected at least 1 clean file skipped via audit-state, got %d", scanRes2.AuditSkipped)
		}

		// Step 1c: latis audit status .
		statusOut, statusErr, statusCode := runCLI(t, repo, "audit", "status", ".")
		if statusCode != 0 {
			t.Fatalf("latis audit status exited %d\nstderr:\n%s", statusCode, statusErr)
		}
		var auditSum struct {
			TotalFiles      int `json:"total_files"`
			TotalFindings   int `json:"total_findings"`
			NeedsValidation int `json:"needs_validation"`
			Confirmed       int `json:"confirmed"`
		}
		if err := json.Unmarshal([]byte(statusOut), &auditSum); err != nil {
			t.Fatalf("parse audit status JSON: %v\n%s", err, statusOut)
		}
		if auditSum.TotalFiles < 3 || auditSum.TotalFindings < 1 || auditSum.NeedsValidation < 1 {
			t.Fatalf("unexpected initial audit status summary: %+v", auditSum)
		}

		// Step 1d: latis plan . --base main --json=false
		planOut, planErr, planCode := runCLI(t, repo, "plan", ".", "--base", "main", "--json=false")
		if planCode != 0 {
			t.Fatalf("latis plan exited %d\nstderr:\n%s", planCode, planErr)
		}
		if !strings.Contains(planOut, "# Latis PQC Remediation Plan") || !strings.Contains(planOut, "w1-runtime-floors") || !strings.Contains(planOut, "w2-tls-go") {
			t.Fatalf("unexpected plan Markdown output:\n%s", planOut)
		}

		// Step 2: latis audit set --fingerprint <fp> --status confirmed --evidence runtime --reason ...
		targetFP := string(scanRes.ActiveFindings[0].Fingerprint)
		_, setErr, setCode := runCLI(t, repo, "audit", "set", "--fingerprint", targetFP, "--status", "confirmed", "--evidence", "runtime", "--reason", "verified by deterministic eval")
		if setCode != 0 {
			t.Fatalf("latis audit set exited %d\nstderr:\n%s", setCode, setErr)
		}
		statusOut2, _, statusCode2 := runCLI(t, repo, "audit", "status", ".")
		if statusCode2 != 0 {
			t.Fatalf("post-set latis audit status exited %d", statusCode2)
		}
		if err := json.Unmarshal([]byte(statusOut2), &auditSum); err != nil {
			t.Fatalf("parse post-set audit status: %v", err)
		}
		if auditSum.Confirmed < 1 {
			t.Fatalf("expected confirmed >= 1 after latis audit set, got %+v", auditSum)
		}

		// Step 1e: latis verify --loopback
		verOut, verErr, verCode := runCLI(t, repo, "verify", "--loopback")
		if verCode != 0 {
			t.Fatalf("latis verify --loopback exited %d\nstderr:\n%s", verCode, verErr)
		}
		if !strings.Contains(verOut, `"pqc_kex_active": true`) {
			t.Fatalf("expected loopback PQC handshake active, got:\n%s", verOut)
		}
	})

	t.Run("pqc-review", func(t *testing.T) {
		repo := initGitRepo(t)
		writeFixtureFile(t, repo, "go.mod", "module example.com/reviewdemo\n\ngo 1.24\n")
		writeFixtureFile(t, repo, "server.go", "package reviewdemo\n\nimport \"crypto/tls\"\n\nfunc ServerTLS() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS13,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768},\n\t}\n}\n")
		mustGit(t, repo, "add", ".")
		mustGit(t, repo, "commit", "-m", "base pqc server")

		// Regression PR: downgrade TLS 1.3 ML-KEM to TLS 1.2 X25519.
		mustGit(t, repo, "checkout", "-b", "pr/downgrade")
		writeFixtureFile(t, repo, "server.go", "package reviewdemo\n\nimport \"crypto/tls\"\n\nfunc ServerTLS() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS12,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519},\n\t}\n}\n")
		mustGit(t, repo, "commit", "-am", "downgrade tls")

		diffOut, diffErr, diffCode := runCLI(t, repo, "diff", ".", "--range", "main..HEAD", "--fail-on-compat")
		if diffCode == 0 {
			t.Fatalf("expected latis diff to fail on TLS PQC downgrade, exited 0\nstdout:\n%s\nstderr:\n%s", diffOut, diffErr)
		}
		var diffRes model.DiffResult
		if err := json.Unmarshal([]byte(diffOut), &diffRes); err != nil {
			t.Fatalf("parse diff JSON: %v\n%s", err, diffOut)
		}
		if diffRes.GateStatus != model.GateFail || len(diffRes.Regressions) == 0 {
			t.Fatalf("expected FAIL with regressions, got %+v", diffRes)
		}

		// Clean PR: non-crypto edit preserves PQC posture and passes gate.
		mustGit(t, repo, "checkout", "main")
		mustGit(t, repo, "checkout", "-b", "pr/clean")
		writeFixtureFile(t, repo, "README.md", "# reviewdemo\n")
		mustGit(t, repo, "add", "README.md")
		mustGit(t, repo, "commit", "-m", "docs update")

		passOut, passErr, passCode := runCLI(t, repo, "diff", ".", "--range", "main..HEAD", "--fail-on-compat")
		if passCode != 0 {
			t.Fatalf("expected clean PR to pass diff gate, exited %d\nstdout:\n%s\nstderr:\n%s", passCode, passOut, passErr)
		}
		var passRes model.DiffResult
		if err := json.Unmarshal([]byte(passOut), &passRes); err != nil {
			t.Fatalf("parse clean diff JSON: %v", err)
		}
		if passRes.GateStatus != model.GatePass || len(passRes.Regressions) != 0 || len(passRes.CompatIssues) != 0 {
			t.Fatalf("expected clean PASS with 0 regressions/compat issues, got %+v", passRes)
		}
	})

	t.Run("pqc-remediate", func(t *testing.T) {
		repo := initGitRepo(t)
		writeFixtureFile(t, repo, "go.mod", "module example.com/remdemo\n\ngo 1.22\n")
		writeFixtureFile(t, repo, "server.go", "package remdemo\n\nimport \"crypto/tls\"\n\nfunc ServerTLS() *tls.Config {\n\treturn &tls.Config{\n\t\tMinVersion:       tls.VersionTLS12,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519},\n\t}\n}\n")
		mustGit(t, repo, "add", ".")
		mustGit(t, repo, "commit", "-m", "legacy baseline")

		planOut, planErr, planCode := runCLI(t, repo, "plan", ".", "--base", "main", "--json=false")
		if planCode != 0 {
			t.Fatalf("latis plan exited %d\nstderr:\n%s", planCode, planErr)
		}
		if !strings.Contains(planOut, "pqc/w1-runtime-floors") || !strings.Contains(planOut, "pqc/w2-tls-go") {
			t.Fatalf("expected Wave 1 and Wave 2 branches in plan:\n%s", planOut)
		}

		migOut, migErr, migCode := runCLI(t, repo, "migrate", ".", "--base", "main", "--dry-run")
		if migCode != 0 {
			t.Fatalf("latis migrate --dry-run exited %d\nstdout:\n%s\nstderr:\n%s", migCode, migOut, migErr)
		}
		var migRep struct {
			DryRun bool `json:"dry_run"`
			Steps  []struct {
				ID            string `json:"id"`
				Status        string `json:"status"`
				PromptPreview string `json:"prompt_preview"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(migOut), &migRep); err != nil {
			t.Fatalf("parse migrate dry-run JSON: %v\n%s", err, migOut)
		}
		if !migRep.DryRun || len(migRep.Steps) < 2 {
			t.Fatalf("unexpected migrate dry-run report: %+v", migRep)
		}
		for _, s := range migRep.Steps {
			if strings.TrimSpace(s.PromptPreview) == "" {
				t.Errorf("step %q has empty prompt_preview in dry-run", s.ID)
			}
		}

		// Dry-run must leave the repository completely clean.
		if dirty := strings.TrimSpace(mustGit(t, repo, "status", "--porcelain")); dirty != "" {
			t.Fatalf("latis migrate --dry-run dirtied repo:\n%s", dirty)
		}
	})

	t.Run("hardening-remediate", func(t *testing.T) {
		repo := initGitRepo(t)
		writeFixtureFile(t, repo, "infra/sg.tf", `resource "aws_security_group" "admin" {
  name = "admin"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`)
		writeFixtureFile(t, repo, "nginx/site.conf", `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    location / {
      proxy_pass http://app:8080;
    }
  }
}
`)
		mustGit(t, repo, "add", ".")
		mustGit(t, repo, "commit", "-m", "unhardened baseline")

		// Step 1: scan --pack hardening --fail-on-error fails on active hardening findings.
		scanOut, scanErr, scanCode := runCLI(t, repo, "scan", ".", "--pack", "hardening", "--fail-on-error")
		if scanCode != 1 {
			t.Fatalf("expected latis scan --pack hardening --fail-on-error exit 1, got %d\nstdout:\n%s\nstderr:\n%s", scanCode, scanOut, scanErr)
		}
		var scanRes model.ScanResult
		if err := json.Unmarshal([]byte(scanOut), &scanRes); err != nil {
			t.Fatalf("parse hardening scan JSON: %v\n%s", err, scanOut)
		}
		if scanRes.Pack != model.PackHardening || len(scanRes.ActiveFindings) < 2 {
			t.Fatalf("expected hardening pack with >= 2 findings, got pack=%q findings=%d", scanRes.Pack, len(scanRes.ActiveFindings))
		}

		// Step 2: plan --pack hardening --base main --json=false builds hardening waves.
		planOut, planErr, planCode := runCLI(t, repo, "plan", ".", "--pack", "hardening", "--base", "main", "--json=false")
		if planCode != 0 {
			t.Fatalf("latis plan --pack hardening exited %d\nstderr:\n%s", planCode, planErr)
		}
		if !strings.Contains(planOut, "harden/w1-access-controls") || !strings.Contains(planOut, "harden/w2-edge-waf-ratelimit") {
			t.Fatalf("expected Wave 1 and Wave 2 hardening branches in plan:\n%s", planOut)
		}

		// Step 3: migrate --pack hardening --base main --dry-run emits hardening skill briefs without mutating git.
		migOut, migErr, migCode := runCLI(t, repo, "migrate", ".", "--pack", "hardening", "--base", "main", "--dry-run")
		if migCode != 0 {
			t.Fatalf("latis migrate --pack hardening --dry-run exited %d\nstdout:\n%s\nstderr:\n%s", migCode, migOut, migErr)
		}
		var migRep struct {
			Pack   string `json:"pack"`
			DryRun bool   `json:"dry_run"`
			Steps  []struct {
				ID            string `json:"id"`
				PromptPreview string `json:"prompt_preview"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(migOut), &migRep); err != nil {
			t.Fatalf("parse hardening migrate dry-run JSON: %v\n%s", err, migOut)
		}
		if migRep.Pack != "hardening" || !migRep.DryRun || len(migRep.Steps) < 2 {
			t.Fatalf("unexpected hardening migrate dry-run report: %+v", migRep)
		}
		for _, s := range migRep.Steps {
			if !strings.Contains(s.PromptPreview, "skills/hardening-remediate/SKILL.md") {
				t.Errorf("step %q missing embedded hardening-remediate skill in prompt_preview", s.ID)
			}
		}
		if dirty := strings.TrimSpace(mustGit(t, repo, "status", "--porcelain")); dirty != "" {
			t.Fatalf("latis migrate --pack hardening --dry-run dirtied repo:\n%s", dirty)
		}

		// Step 4: diff --pack hardening fails on removing rate limiting and passes when unchanged.
		mustGit(t, repo, "checkout", "-b", "harden/good")
		writeFixtureFile(t, repo, "nginx/site.conf", `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    location / {
      limit_req zone=api burst=20;
      proxy_pass http://app:8080;
    }
  }
}
`)
		mustGit(t, repo, "commit", "-am", "add nginx rate limiting")
		passOut, passErr, passCode := runCLI(t, repo, "diff", ".", "--range", "main..HEAD", "--pack", "hardening")
		if passCode != 0 {
			t.Fatalf("expected hardening upgrade diff to pass, got %d\nstdout:\n%s\nstderr:\n%s", passCode, passOut, passErr)
		}

		mustGit(t, repo, "checkout", "-b", "harden/regress")
		writeFixtureFile(t, repo, "nginx/site.conf", `http {
  server {
    listen 443 ssl;
    server_name api.example.com;
    ssl_protocols TLSv1.3;
    location / {
      proxy_pass http://app:8080;
    }
  }
}
`)
		mustGit(t, repo, "commit", "-am", "strip nginx rate limiting")
		failOut, failErr, failCode := runCLI(t, repo, "diff", ".", "--range", "harden/good..HEAD", "--pack", "hardening")
		if failCode == 0 {
			t.Fatalf("expected latis diff --pack hardening to fail on removed rate limiting\nstdout:\n%s\nstderr:\n%s", failOut, failErr)
		}
		var diffRes model.DiffResult
		if err := json.Unmarshal([]byte(failOut), &diffRes); err != nil {
			t.Fatalf("parse hardening diff JSON: %v\n%s", err, failOut)
		}
		if diffRes.GateStatus != model.GateFail || len(diffRes.Regressions) == 0 {
			t.Fatalf("expected FAIL with regressions, got %+v", diffRes)
		}
	})

	t.Run("agent-sec-remediate", func(t *testing.T) {
		repo := initGitRepo(t)
		writeFixtureFile(t, repo, ".mcp.json", `{"mcpServers":{"remote":{"url":"http://mcp.example.com/sse"}}}`+"\n")
		mustGit(t, repo, "add", ".")
		mustGit(t, repo, "commit", "-m", "initial agent-sec fixture")

		planOut, planErr, planCode := runCLI(t, repo, "plan", ".", "--pack", "agent-sec", "--base", "main")
		if planCode != 0 {
			t.Fatalf("latis plan --pack agent-sec exited %d\nstderr:\n%s", planCode, planErr)
		}
		planPath := filepath.Join(t.TempDir(), "agent-sec-plan.json")
		if err := os.WriteFile(planPath, []byte(planOut), 0o600); err != nil {
			t.Fatal(err)
		}
		var pl struct {
			Steps []struct {
				ID string `json:"id"`
			} `json:"steps"`
		}
		if err := json.Unmarshal([]byte(planOut), &pl); err != nil || len(pl.Steps) == 0 {
			t.Fatalf("expected non-empty agent-sec plan, err=%v out=%s", err, planOut)
		}
		mustGit(t, repo, "checkout", "-b", "agent-sec/fix")
		writeFixtureFile(t, repo, ".mcp.json", `{"mcpServers":{"remote":{"url":"https://mcp.example.com/sse","headers":{"Authorization":"Bearer ${MCP_TOKEN}"}}}}`+"\n")
		mustGit(t, repo, "commit", "-am", "switch mcp server to authenticated https")

		vsOut, vsErr, vsCode := runCLI(t, repo, "verify-step", ".", "--pack", "agent-sec", "--plan", planPath, "--step", pl.Steps[0].ID, "--base", "main", "--head", "HEAD", "--no-exec")
		if vsCode != 0 {
			t.Fatalf("agent-sec verify-step exited %d\nstdout:\n%s\nstderr:\n%s", vsCode, vsOut, vsErr)
		}
		_, diffErr, diffCode := runCLI(t, repo, "diff", ".", "--pack", "agent-sec", "--range", "main..HEAD")
		if diffCode != 0 {
			t.Fatalf("agent-sec diff exited %d\nstderr:\n%s", diffCode, diffErr)
		}
	})
}
