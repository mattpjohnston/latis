package main_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/skills"
)

func TestCLISkill(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	names := []string{"agent-sec-remediate", "hardening-remediate", "pqc-audit", "pqc-remediate", "pqc-review", "supply-chain-remediate"}
	list := runLatis(t, dir, "skill")
	assertExitCode(t, list, 0)
	explicit := runLatis(t, dir, "skill", "list")
	assertExitCode(t, explicit, 0)
	if explicit.stdout != list.stdout {
		t.Error("skill and skill list disagree")
	}
	raw := runLatis(t, dir, "skill", "list", "--json")
	assertExitCode(t, raw, 0)
	var items []struct{ Name, Description string }
	if err := json.Unmarshal([]byte(raw.stdout), &items); err != nil || len(items) != len(names) {
		t.Fatalf("invalid skill list (%v): %s", err, raw.stdout)
	}
	implicit := runLatis(t, dir, "skill", "--json")
	assertExitCode(t, implicit, 0)
	if implicit.stdout != raw.stdout {
		t.Error("skill --json and skill list --json disagree")
	}

	remaining := strings.Join(strings.Fields(list.stdout), " ")
	for i, name := range names {
		want, err := skills.FS.ReadFile(name + "/SKILL.md")
		if err != nil {
			t.Fatal(err)
		}
		item := items[i]
		if item.Name != name || item.Description == "" || !strings.Contains(string(want), "description: \""+item.Description+"\"") {
			t.Errorf("unexpected metadata for %s: %+v", name, item)
		}
		var found bool
		_, remaining, found = strings.Cut(remaining, name+" "+item.Description)
		if !found {
			t.Fatalf("missing or out-of-order entry for %s:\n%s", name, list.stdout)
		}
		got := runLatis(t, dir, "skill", name)
		assertExitCode(t, got, 0)
		if got.stdout != string(want) || got.stderr != "" {
			t.Errorf("%s output differs from embedded SKILL.md", name)
		}
	}

	help := runLatis(t, dir, "help", "skill")
	assertExitCode(t, help, 0)
	if !strings.Contains(help.stdout, "Usage: latis skill") || !strings.Contains(help.stdout, "--json") || help.stderr != "" {
		t.Errorf("unexpected skill help: %+v", help)
	}
	for _, args := range [][]string{{""}, {"unknown"}, {".."}, {"../go.mod"}, {"pqc-audit/SKILL.md"}, {`pqc-audit\SKILL.md`}, {"list", "extra"}, {"pqc-audit", "extra"}, {"pqc-audit", "--json"}} {
		got := runLatis(t, dir, append([]string{"skill"}, args...)...)
		assertExitCode(t, got, 2)
		assertStderrContains(t, got, "latis help skill")
		assertStderrContains(t, got, names...)
		if got.stdout != "" {
			t.Errorf("skill %q wrote to stdout", args)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("expected empty working directory, got %v (%v)", entries, err)
	}
}
