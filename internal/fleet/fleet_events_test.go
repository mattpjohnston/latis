package fleet_test

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
)

func TestFleetEventsShareMonotonicSequenceAcrossNestedMigrate(t *testing.T) {
	makeRepo := func(name string) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), name)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		run := func(args ...string) {
			t.Helper()
			cmd := exec.CommandContext(t.Context(), "git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(),
				"GIT_AUTHOR_NAME=Latis Test",
				"GIT_AUTHOR_EMAIL=test@latis.invalid",
				"GIT_COMMITTER_NAME=Latis Test",
				"GIT_COMMITTER_EMAIL=test@latis.invalid",
			)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, string(out))
			}
		}
		run("init", "-b", "main")
		run("add", "nginx.conf")
		run("commit", "-m", "init")
		return dir
	}

	r1 := makeRepo("repo-a")
	r2 := makeRepo("repo-b")
	stateDir := filepath.Join(t.TempDir(), "state")

	var evBuf bytes.Buffer
	_, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:   []string{r1, r2},
		StateDir:    stateDir,
		Pack:        model.PackHardening,
		BaseBranch:  "main",
		Migrate:     true,
		DryRun:      true,
		EventWriter: &evBuf,
		RunID:       "fleet-seq-test",
	})
	if err != nil {
		t.Fatalf("fleet.Run: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(evBuf.String()), "\n")
	if len(lines) < 4 {
		t.Fatalf("expected fleet + nested migrate events, got:\n%s", evBuf.String())
	}
	prevSeq := 0
	sawFleetStart, sawFleetEnd, sawNestedMigrate := false, false, false
	for _, line := range lines {
		var ev migrate.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid NDJSON event %q: %v", line, err)
		}
		if ev.Seq <= prevSeq {
			t.Fatalf("event sequence restarted or repeated: got seq=%d after prev=%d (event=%s line=%s)", ev.Seq, prevSeq, ev.Event, line)
		}
		prevSeq = ev.Seq
		if payload, ok := ev.Payload.(map[string]any); ok {
			if payload["scope"] == "fleet" && ev.Event == migrate.EventRunStarted {
				sawFleetStart = true
			}
			if payload["scope"] == "fleet" && ev.Event == migrate.EventRunCompleted && payload["status"] == "ok" {
				sawFleetEnd = true
			}
			if payload["scope"] == "migrate" && payload["nested"] == true {
				sawNestedMigrate = true
			}
		}
	}
	if !sawFleetStart || !sawFleetEnd || !sawNestedMigrate {
		t.Fatalf("missing expected fleet/nested lifecycle events (fleetStart=%v fleetEnd=%v nested=%v):\n%s",
			sawFleetStart, sawFleetEnd, sawNestedMigrate, evBuf.String())
	}
}
