package policy_test

import (
	"testing"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func TestDiffCommand(t *testing.T) {
	for _, tc := range []struct{ repo, want string }{
		{"", "latis diff ."},
		{"-dash", "latis diff ./-dash"},
		{"help", "latis diff ./help"},
		{"--pr-comment=/tmp/foo", "latis diff './--pr-comment=/tmp/foo'"},
	} {
		if got := policy.DiffCommand(tc.repo, "nsa-hybrid-2026", model.PackPQC, "main..HEAD"); got != tc.want {
			t.Errorf("DiffCommand with repo %q = %q, want %q", tc.repo, got, tc.want)
		}
	}

	got := policy.DiffCommand("my repo", "cnsa-2.0", model.PackAll, "release..HEAD~1")
	want := "latis diff 'my repo' --range 'release..HEAD~1' --policy cnsa-2.0 --pack all"
	if got != want {
		t.Errorf("DiffCommand() = %q, want %q", got, want)
	}
}
