package migrate_test

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/policy"
)

type funcRunner struct {
	name string
	fn   func(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error)
}

func (f funcRunner) Name() string { return f.name }
func (f funcRunner) Run(ctx context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	return f.fn(ctx, req)
}

func initGitRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o750); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		writeRepoFile(t, repo, rel, content)
	}
	mustGit(t, repo, "init", "-b", "main")
	mustGit(t, repo, "config", "user.name", "Latis Test")
	mustGit(t, repo, "config", "user.email", "test@latis.invalid")
	mustGit(t, repo, "config", "commit.gpgsign", "false")
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "initial commit")
	return repo
}

func initBareOrigin(t *testing.T, bareOrigin, repo string) {
	t.Helper()
	if err := os.MkdirAll(bareOrigin, 0o750); err != nil {
		t.Fatal(err)
	}
	mustGit(t, bareOrigin, "init", "--bare")
	mustGit(t, repo, "remote", "add", "origin", bareOrigin)
	mustGit(t, repo, "push", "-q", "-u", "origin", "main")
}

func installFakeGH(t *testing.T) string {
	t.Helper()
	ghBinDir := t.TempDir()
	ghLog := filepath.Join(t.TempDir(), "gh.log")
	writeFakeExecutable(t, ghBinDir, "gh",
		"#!/bin/sh\necho \"$*\" >> "+ghLog+"\necho 'https://github.com/example/repo/pull/101'\n")
	t.Setenv("PATH", ghBinDir+":"+os.Getenv("PATH"))
	return ghLog
}

func writeRepoFile(t *testing.T, repo, rel, content string) {
	t.Helper()
	full := filepath.Join(repo, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mustGit(t *testing.T, repo string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "git", append([]string{"-C", repo}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func defaultPolicy(t *testing.T) policy.Policy {
	t.Helper()
	pol, err := policy.Default("")
	if err != nil {
		t.Fatal(err)
	}
	return pol
}

func encodeUTF16LEWithBOM(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 2+len(units)*2)
	out[0], out[1] = 0xFF, 0xFE
	for i, u := range units {
		binary.LittleEndian.PutUint16(out[2+i*2:4+i*2], u)
	}
	return out
}
