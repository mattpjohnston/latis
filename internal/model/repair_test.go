package model_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
)

func TestShellArg(t *testing.T) {
	for _, tc := range []struct{ arg, want string }{
		{"", "''"},
		{"path/to/a-b_1.txt", "path/to/a-b_1.txt"},
		{"-dash", "-dash"},
		{"--pr-comment=/tmp/foo", "'--pr-comment=/tmp/foo'"},
		{"user's $(file)", `'user'\''s $(file)'`},
	} {
		if got := model.ShellArg(tc.arg); got != tc.want {
			t.Errorf("ShellArg(%q) = %q, want %q", tc.arg, got, tc.want)
		}
	}
}

func TestProofCommandRerun(t *testing.T) {
	for _, tc := range []struct{ path, want string }{
		{"-dash", "latis proof sshd-diff ./-dash"},
		{"help", "latis proof sshd-diff ./help"},
		{"--pr-comment=/tmp/foo", "latis proof sshd-diff './--pr-comment=/tmp/foo'"},
	} {
		cmd := model.ProofCommand{Name: "sshd-diff", Path: tc.path}
		if got := cmd.Rerun(); got != tc.want {
			t.Errorf("Rerun with path %q = %q, want %q", tc.path, got, tc.want)
		}
	}

	cmd := model.ProofCommand{Name: "tofu-diff", Repo: "my repo", Base: "main", Head: "HEAD", ObligationID: "tofu.effective_plan.non_regression", NoExec: true}
	want := "latis proof tofu-diff --plan 'my plan.json' --repo 'my repo' --base main --head HEAD --obligation-id tofu.effective_plan.non_regression --no-exec"
	if got := cmd.Rerun("--plan", "my plan.json"); got != want {
		t.Errorf("Rerun() = %q, want %q", got, want)
	}
}
