package fleet_test

import (
	"bytes"
	"context"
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

type hardenNginxRunner struct{}

func (hardenNginxRunner) Name() string { return "stub-harden" }

func (hardenNginxRunner) Run(_ context.Context, req migrate.AgentRequest) (migrate.AgentResponse, error) {
	good := `http {
  limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s;
  server {
    listen 80;
    location / {
      limit_req zone=api burst=20 nodelay;
      proxy_pass http://127.0.0.1:8080;
    }
  }
}
`
	if err := os.WriteFile(filepath.Join(req.RepoRoot, "nginx.conf"), []byte(good), 0o600); err != nil {
		return migrate.AgentResponse{}, err
	}
	return migrate.AgentResponse{Output: "hardened nginx.conf"}, nil
}

func TestFleetEventsShareMonotonicSequenceAcrossNestedMigrate(t *testing.T) {
	t.Parallel()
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
	streamCompleteCount := 0
	streamCompleteIdx := -1
	for i, line := range lines {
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
				if ev.Event == migrate.EventRunCompleted && payload["stream_complete"] != false {
					t.Fatalf("nested migrate run_completed must set stream_complete=false, got: %s", line)
				}
			}
			if payload["stream_complete"] == true {
				streamCompleteCount++
				streamCompleteIdx = i
			}
		}
	}
	if !sawFleetStart || !sawFleetEnd || !sawNestedMigrate {
		t.Fatalf("missing expected fleet/nested lifecycle events (fleetStart=%v fleetEnd=%v nested=%v):\n%s",
			sawFleetStart, sawFleetEnd, sawNestedMigrate, evBuf.String())
	}
	if streamCompleteCount != 1 || streamCompleteIdx != len(lines)-1 {
		t.Fatalf("expected exactly one stream_complete=true on last event (count=%d idx=%d len=%d):\n%s",
			streamCompleteCount, streamCompleteIdx, len(lines), evBuf.String())
	}
}

func TestFleetEventsPairInstallGateLifecycleEvents(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "repo-gate")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("http { server { listen 80; location / { proxy_pass http://127.0.0.1:8080; } } }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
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
	runGit("init", "-b", "main")
	runGit("add", "nginx.conf")
	runGit("commit", "-m", "init")

	stateDir := filepath.Join(t.TempDir(), "state")
	var evBuf bytes.Buffer
	rep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:   []string{dir},
		StateDir:    stateDir,
		Pack:        model.PackHardening,
		BaseBranch:  "main",
		Migrate:     true,
		InstallGate: true,
		Runner:      hardenNginxRunner{},
		EventWriter: &evBuf,
		RunID:       "fleet-gate-pair-test",
	})
	if err != nil {
		t.Fatalf("fleet.Run with InstallGate: %v", err)
	}
	if rep.HasFailures() {
		t.Fatalf("unexpected fleet failures: %+v", rep)
	}

	lines := strings.Split(strings.TrimSpace(evBuf.String()), "\n")
	prevSeq := 0
	openRuns := map[string]int{}
	sawInstallGateStart := false
	sawInstallGateEnd := false
	streamCompleteCount := 0
	streamCompleteIdx := -1
	for i, line := range lines {
		var ev migrate.Event
		if uErr := json.Unmarshal([]byte(line), &ev); uErr != nil {
			t.Fatalf("invalid NDJSON event %q: %v", line, uErr)
		}
		if ev.Seq <= prevSeq {
			t.Fatalf("event sequence restarted or repeated: got seq=%d after prev=%d (line=%s)", ev.Seq, prevSeq, line)
		}
		prevSeq = ev.Seq
		payload, _ := ev.Payload.(map[string]any)
		scope, _ := payload["scope"].(string)
		nested, _ := payload["nested"].(bool)
		if payload["stream_complete"] == true {
			streamCompleteCount++
			streamCompleteIdx = i
		}
		key := scope + "|" + ev.Repo
		if nested {
			key += "|nested"
		}
		switch ev.Event {
		case migrate.EventRunStarted:
			openRuns[key]++
			if scope == "migrate" && nested && payload["install_gate_only"] == true {
				sawInstallGateStart = true
			}
		case migrate.EventRunCompleted:
			if openRuns[key] <= 0 {
				t.Fatalf("unpaired run_completed without matching run_started for %q:\n%s", key, evBuf.String())
			}
			openRuns[key]--
			if scope == "migrate" && nested && payload["stream_complete"] != false {
				t.Fatalf("nested migrate run_completed must set stream_complete=false, got: %s", line)
			}
			if scope == "migrate" && nested && payload["status"] == "ok" && sawInstallGateStart {
				sawInstallGateEnd = true
			}
		default:
			// Ignore step-level events for run lifecycle pairing.
		}
	}
	for k, n := range openRuns {
		if n != 0 {
			t.Fatalf("unclosed run_started count %d for %q:\n%s", n, k, evBuf.String())
		}
	}
	if !sawInstallGateStart || !sawInstallGateEnd {
		t.Fatalf("expected paired nested install_gate_only run_started/run_completed (start=%v end=%v):\n%s",
			sawInstallGateStart, sawInstallGateEnd, evBuf.String())
	}
	if streamCompleteCount != 1 || streamCompleteIdx != len(lines)-1 {
		t.Fatalf("expected exactly one stream_complete=true on last event (count=%d idx=%d len=%d):\n%s",
			streamCompleteCount, streamCompleteIdx, len(lines), evBuf.String())
	}
}

func TestFleetRejectsWhitespaceReportPathBeforeCreatingArtifacts(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "repo-ws")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("# test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "git", "-C", dir, "init", "-b", "main")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, string(out))
	}

	stateDir := filepath.Join(t.TempDir(), "fresh-state")
	_, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:  []string{dir},
		StateDir:   stateDir,
		ReportPath: " ",
	})
	if err == nil || !strings.Contains(err.Error(), "whitespace-only") {
		t.Fatalf("expected whitespace-only report path error, got %v", err)
	}
	if _, statErr := os.Stat(stateDir); statErr == nil {
		t.Fatalf("expected fresh state dir %s not to be created on invalid ReportPath", stateDir)
	}
}
