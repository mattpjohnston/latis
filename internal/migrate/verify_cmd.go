package migrate

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mattpjohnston/latis/internal/plan"
)

// parseGoVerifyCmd parses structured shell-free Go build/test commands:
//   - "go build ./..."
//   - "go test ./..."
//   - "go build ./... && go test ./..."
//   - "cd <dir> && go build ./..."
//   - "cd <dir> && go test ./..."
//   - "cd <dir> && go build ./... && go test ./..."
func parseGoVerifyCmd(cmdStr string) (dir string, runBuild bool, runTest bool, ok bool) {
	segments, splitOK := splitShellAndSegments(cmdStr)
	if !splitOK || len(segments) == 0 || len(segments) > 3 {
		return "", false, false, false
	}

	dir = "."
	idx := 0
	firstArgs, err := splitCommandArgs(segments[0])
	if err != nil || len(firstArgs) == 0 {
		return "", false, false, false
	}
	if firstArgs[0] == "cd" {
		if len(firstArgs) != 2 || strings.TrimSpace(firstArgs[1]) == "" {
			return "", false, false, false
		}
		dir = firstArgs[1]
		idx = 1
	}
	if idx >= len(segments) {
		return "", false, false, false
	}

	for ; idx < len(segments); idx++ {
		args, parseErr := splitCommandArgs(segments[idx])
		if parseErr != nil || len(args) != 3 || args[0] != "go" || args[2] != "./..." {
			return "", false, false, false
		}
		switch args[1] {
		case "build":
			if runBuild {
				return "", false, false, false
			}
			runBuild = true
		case "test":
			if runTest {
				return "", false, false, false
			}
			runTest = true
		default:
			return "", false, false, false
		}
	}
	return dir, runBuild, runTest, runBuild || runTest
}

// splitShellAndSegments splits s on unquoted "&&" tokens without invoking a shell.
func splitShellAndSegments(s string) ([]string, bool) {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			}
			cur.WriteByte(c)
		case inDouble:
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '"' {
				inDouble = false
			}
			cur.WriteByte(c)
		default:
			if c == '\'' {
				inSingle = true
				cur.WriteByte(c)
				continue
			}
			if c == '"' {
				inDouble = true
				cur.WriteByte(c)
				continue
			}
			if c == '\\' && i+1 < len(s) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == '&' && i+1 < len(s) && s[i+1] == '&' {
				seg := strings.TrimSpace(cur.String())
				if seg == "" {
					return nil, false
				}
				segments = append(segments, seg)
				cur.Reset()
				i++
				continue
			}
			cur.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	last := strings.TrimSpace(cur.String())
	if last == "" {
		return nil, false
	}
	segments = append(segments, last)
	return segments, true
}

func runGoVerifyInDir(ctx context.Context, repoRoot, relDir string, runBuild, runTest bool) []CheckResult {
	workDir, err := resolveSafeSubdir(repoRoot, relDir)
	if err != nil {
		return []CheckResult{{
			Name:    "build-test",
			Command: formatGoCmdLabel(relDir, "go build ./..."),
			Passed:  false,
			Error:   err.Error(),
		}}
	}
	results := make([]CheckResult, 0, 2)
	if runBuild {
		results = append(results, execDirectCmd(ctx, workDir, formatGoCmdLabel(relDir, "go build ./..."), "go", "build", "./..."))
	}
	if runTest {
		results = append(results, execDirectCmd(ctx, workDir, formatGoCmdLabel(relDir, "go test ./..."), "go", "test", "./..."))
	}
	return results
}

func hasGoModInStep(files []string) bool {
	for _, f := range files {
		if strings.ToLower(path.Base(filepath.ToSlash(f))) == "go.mod" {
			return true
		}
	}
	return false
}

func runStepGoVerify(ctx context.Context, repoRoot string, step plan.Step, includeTest bool) []CheckResult {
	dirs := resolveStepGoDirs(step)
	if len(dirs) == 0 {
		dirs = []string{"."}
	}

	results := make([]CheckResult, 0, len(dirs)*2)
	for _, relDir := range dirs {
		results = append(results, runGoVerifyInDir(ctx, repoRoot, relDir, true, includeTest)...)
	}
	return results
}

func resolveStepGoDirs(step plan.Step) []string {
	dirs := []string{}
	for _, f := range step.Files {
		norm := filepath.ToSlash(f)
		if strings.ToLower(path.Base(norm)) == "go.mod" {
			d := path.Dir(norm)
			if !slices.Contains(dirs, d) {
				dirs = append(dirs, d)
			}
		}
	}
	if len(dirs) > 0 {
		return dirs
	}
	goDirs := []string{}
	for _, f := range step.Files {
		norm := filepath.ToSlash(f)
		if strings.HasSuffix(strings.ToLower(norm), ".go") {
			d := path.Dir(norm)
			if !slices.Contains(goDirs, d) {
				goDirs = append(goDirs, d)
			}
		}
	}
	if len(goDirs) == 1 {
		return goDirs
	}
	return []string{"."}
}

func resolveSafeSubdir(repoRoot, relDir string) (string, error) {
	if relDir == "" || relDir == "." {
		return repoRoot, nil
	}
	safeRel, err := sanitizeRepoRelPath(relDir)
	if err != nil {
		return "", err
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absRoot, safeRel)
	relCheck, err := filepath.Rel(absRoot, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("directory %q escapes repository root", relDir)
	}
	return target, nil
}

func formatGoCmdLabel(relDir, goCmd string) string {
	if relDir == "" || relDir == "." {
		return goCmd
	}
	return fmt.Sprintf("(%s) %s", relDir, goCmd)
}

func runDirectVerifyCmd(ctx context.Context, repoRoot, cmdStr string) CheckResult {
	if hasUnsafeShellMeta(cmdStr) {
		return CheckResult{
			Name:    "build-test",
			Command: cmdStr,
			Passed:  false,
			Error:   "refusing verify command containing shell metacharacters; provide direct executable arguments (or 'cd <dir> && go build/test ./...')",
		}
	}
	argv, err := splitCommandArgs(cmdStr)
	if err != nil || len(argv) == 0 {
		msg := "empty verify command"
		if err != nil {
			msg = err.Error()
		}
		return CheckResult{
			Name:    "build-test",
			Command: cmdStr,
			Passed:  false,
			Error:   msg,
		}
	}
	return execDirectCmd(ctx, repoRoot, cmdStr, argv[0], argv[1:]...)
}

func execDirectCmd(ctx context.Context, workDir, label, name string, args ...string) CheckResult {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	raw := string(out)
	outStr := truncateText(raw, 4096)
	if err != nil {
		return CheckResult{
			Name:      "build-test",
			Command:   label,
			Passed:    false,
			Output:    outStr,
			rawOutput: raw,
			Error:     err.Error(),
		}
	}
	return CheckResult{
		Name:      "build-test",
		Command:   label,
		Passed:    true,
		Output:    outStr,
		rawOutput: raw,
	}
}

func hasUnsafeShellMeta(s string) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle {
			continue
		}
		switch c {
		case ';', '|', '&', '$', '`', '<', '>', '(', ')', '\n', '\r':
			return true
		}
	}
	return false
}

func splitCommandArgs(s string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	inToken := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			switch {
			case c == '\\' && i+1 < len(s):
				i++
				cur.WriteByte(s[i])
			case c == '"':
				inDouble = false
			default:
				cur.WriteByte(c)
			}
		default:
			switch c {
			case ' ', '\t', '\n', '\r':
				if inToken {
					args = append(args, cur.String())
					cur.Reset()
					inToken = false
				}
			case '\'':
				inSingle = true
				inToken = true
			case '"':
				inDouble = true
				inToken = true
			case '\\':
				if i+1 >= len(s) {
					return nil, errors.New("trailing backslash in verify command")
				}
				i++
				cur.WriteByte(s[i])
				inToken = true
			default:
				cur.WriteByte(c)
				inToken = true
			}
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated quote in verify command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	return args, nil
}

func sanitizeRepoRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path is required")
	}
	if strings.HasPrefix(trimmed, "/") || filepath.IsAbs(trimmed) {
		return "", fmt.Errorf("absolute path %q is not allowed", raw)
	}
	cleaned := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", fmt.Errorf("path %q escapes repository root", raw)
	}
	if cleaned == ".git" || strings.HasPrefix(cleaned, ".git/") {
		return "", fmt.Errorf("modifying .git path %q is not allowed", raw)
	}
	return filepath.FromSlash(cleaned), nil
}

func truncateText(s string, maxLen int) string {
	trimmed := strings.TrimSpace(s)
	if maxLen <= 0 {
		return ""
	}
	if len(trimmed) <= maxLen {
		return trimmed
	}
	const sep = "\n... (truncated) ...\n"
	if maxLen <= len(sep)+2 {
		start := len(trimmed) - maxLen
		for start < len(trimmed) && !utf8.RuneStart(trimmed[start]) {
			start++
		}
		return trimmed[start:]
	}
	headLen := (maxLen - len(sep)) / 2
	tailLen := maxLen - len(sep) - headLen
	for headLen > 0 && !utf8.RuneStart(trimmed[headLen]) {
		headLen--
	}
	tailStart := len(trimmed) - tailLen
	for tailStart < len(trimmed) && !utf8.RuneStart(trimmed[tailStart]) {
		tailStart++
	}
	return trimmed[:headLen] + sep + trimmed[tailStart:]
}
