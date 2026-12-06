package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	fs.SetOutput(stderr)
	expectedPath := fs.String("expected", filepath.Join("testdata", "bench", "expected.json"), "path to pinned expected benchmark results JSON")
	benchDir := fs.String("bench-dir", os.Getenv("LATIS_BENCH_DIR"), "override path to an existing local clone of the benchmark repository (read-only)")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	spec, err := loadSpec(*expectedPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	benchRepo, sourceLabel, cleanupRepo, err := prepareBenchRepo(ctx, spec, strings.TrimSpace(*benchDir))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer cleanupRepo()

	latisBin, cleanupBin, err := buildLatisBinary(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer cleanupBin()

	reports := make([]caseReport, 0, len(spec.Cases))
	for _, c := range spec.Cases {
		actual, runErr := runLatisDiff(ctx, latisBin, benchRepo, spec, c)
		if runErr != nil {
			_, _ = fmt.Fprintf(stderr, "error: pr #%d (%s): %v\n", c.PR, c.Branch, runErr)
			return 1
		}
		reports = append(reports, evaluateCase(c, actual))
	}

	_, _ = io.WriteString(stdout, formatReport(spec, sourceLabel, reports))
	_, _, _, failCount := summarize(reports)
	if failCount > 0 {
		return 1
	}
	return 0
}

func prepareBenchRepo(ctx context.Context, spec benchSpec, overrideDir string) (repoPath, sourceLabel string, cleanup func(), err error) {
	noop := func() {}
	shas := requiredSHAs(spec)

	if overrideDir != "" {
		absDir, absErr := filepath.Abs(overrideDir)
		if absErr != nil {
			return "", "", noop, fmt.Errorf("resolve LATIS_BENCH_DIR %q: %w", overrideDir, absErr)
		}
		info, statErr := os.Stat(absDir)
		if statErr != nil || !info.IsDir() {
			return "", "", noop, fmt.Errorf("LATIS_BENCH_DIR %q is not an accessible directory", overrideDir)
		}
		if verifyErr := verifyCommitsPresent(ctx, absDir, shas, false); verifyErr != nil {
			return "", "", noop, fmt.Errorf("LATIS_BENCH_DIR %q: %w", overrideDir, verifyErr)
		}
		return absDir, "LATIS_BENCH_DIR", noop, nil
	}

	tmpDir, mkErr := os.MkdirTemp("", "latis-bench-repo-*")
	if mkErr != nil {
		return "", "", noop, fmt.Errorf("create temp dir for bench clone: %w", mkErr)
	}
	cleanupFn := func() {
		_ = os.RemoveAll(tmpDir)
	}
	cloneDir := filepath.Join(tmpDir, "repo.git")
	if cloneErr := cloneBareRepo(ctx, spec.Repo, cloneDir); cloneErr != nil {
		cleanupFn()
		return "", "", noop, cloneErr
	}
	if verifyErr := verifyCommitsPresent(ctx, cloneDir, shas, true); verifyErr != nil {
		cleanupFn()
		return "", "", noop, fmt.Errorf("cloned bench repo: %w", verifyErr)
	}
	return cloneDir, "fresh-clone", cleanupFn, nil
}

func requiredSHAs(spec benchSpec) []string {
	shas := make([]string, 0, 1+len(spec.Cases))
	shas = append(shas, spec.BaseSHA)
	for _, c := range spec.Cases {
		shas = append(shas, c.HeadSHA)
	}
	return shas
}

func cloneBareRepo(ctx context.Context, repo, dst string) error {
	var cmd *exec.Cmd
	if _, err := exec.LookPath("gh"); err == nil {
		cmd = exec.CommandContext(ctx, "gh", "repo", "clone", repo, dst, "--", "--bare", "--quiet")
	} else {
		url := "https://github.com/" + repo + ".git"
		cmd = exec.CommandContext(ctx, "git", "clone", "--bare", "--quiet", url, dst)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("clone %s: %w: %s", repo, err, strings.TrimSpace(out.String()))
	}
	return nil
}

func verifyCommitsPresent(ctx context.Context, repoDir string, shas []string, allowFetch bool) error {
	for _, sha := range shas {
		if hasCommit(ctx, repoDir, sha) {
			continue
		}
		if allowFetch {
			fetchCmd := exec.CommandContext(ctx, "git", "fetch", "--quiet", "origin", sha)
			fetchCmd.Dir = repoDir
			if err := fetchCmd.Run(); err == nil && hasCommit(ctx, repoDir, sha) {
				continue
			}
		}
		return fmt.Errorf("pinned commit %s not found in repository", sha)
	}
	return nil
}

func hasCommit(ctx context.Context, repoDir, sha string) bool {
	cmd := exec.CommandContext(ctx, "git", "cat-file", "-e", sha+"^{commit}")
	cmd.Dir = repoDir
	return cmd.Run() == nil
}

func buildLatisBinary(ctx context.Context) (binPath string, cleanup func(), err error) {
	noop := func() {}
	tmpDir, mkErr := os.MkdirTemp("", "latis-bench-bin-*")
	if mkErr != nil {
		return "", noop, fmt.Errorf("create temp dir for latis build: %w", mkErr)
	}
	cleanupFn := func() {
		_ = os.RemoveAll(tmpDir)
	}
	outBin := filepath.Join(tmpDir, "latis")
	cmd := exec.CommandContext(ctx, "go", "build", "-o", outBin, "./cmd/latis")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if buildErr := cmd.Run(); buildErr != nil {
		cleanupFn()
		return "", noop, fmt.Errorf("build ./cmd/latis: %w: %s", buildErr, strings.TrimSpace(out.String()))
	}
	return outBin, cleanupFn, nil
}

func runLatisDiff(ctx context.Context, latisBin, benchRepo string, spec benchSpec, c caseSpec) (actualDiff, error) {
	cmdArgs := make([]string, 0, 6+len(spec.Flags))
	cmdArgs = append(cmdArgs,
		"diff",
		".",
		"--policy", spec.Policy,
		"--range", spec.BaseSHA+".."+c.HeadSHA,
	)
	cmdArgs = append(cmdArgs, spec.Flags...)

	cmd := exec.CommandContext(ctx, latisBin, cmdArgs...)
	cmd.Dir = benchRepo
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	exitCode := 0
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return actualDiff{}, fmt.Errorf("exec latis diff: %w", err)
		}
	}

	var parsed actualDiff
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		return actualDiff{}, fmt.Errorf("parse latis diff JSON (exit=%d, stderr=%q): %w", exitCode, strings.TrimSpace(stderr.String()), err)
	}
	parsed.ExitCode = exitCode
	return parsed, nil
}
