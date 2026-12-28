package fleet_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/fleet"
	"github.com/mattpjohnston/latis/internal/migrate"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/probe"
)

func parseNDJSONEvents(t *testing.T, buf *bytes.Buffer) []migrate.Event {
	t.Helper()
	var events []migrate.Event
	for line := range strings.Lines(buf.String()) {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev migrate.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse NDJSON event %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func countEvent(events []migrate.Event, want migrate.EventType) int {
	n := 0
	for _, ev := range events {
		if ev.Event == want {
			n++
		}
	}
	return n
}

func repoCommitTimestamp(t *testing.T, repoDir string) time.Time {
	t.Helper()
	raw := mustGit(t, repoDir, "show", "-s", "--format=%cI", "HEAD")
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		t.Fatalf("parse HEAD commit timestamp %q: %v", raw, err)
	}
	return ts.UTC()
}

func TestFleetLiveProbeMergesIntoPlanWithoutPollutingStaticScan(t *testing.T) {
	t.Parallel()
	host, port, cleanup := startDiscoverableTLSServer(t)
	defer cleanup()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state-live-plan")
	repo := initGitRepo(t, filepath.Join(root, "live-svc"), map[string]string{
		"nginx/live.conf": "http {\n  server {\n    listen 127.0.0.1:" + port + " ssl;\n    server_name " + host + ";\n    location / {\n      return 200 \"ok\";\n    }\n  }\n}\n",
	})

	rep, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         true,
		ProbeInsecure:     true,
		ProbeVantage:      probe.VantageExternal,
		ProbeTimeout:      3 * time.Second,
		ProbeConcurrency:  1,
		Now:               func() time.Time { return repoCommitTimestamp(t, repo).Add(10 * time.Second) },
	})
	if err != nil {
		t.Fatalf("fleet.Run(live probe): %v", err)
	}
	if rep.HasFailures() {
		t.Fatalf("expected awaiting_rollout without hard failure, got %+v", rep.Summary)
	}
	if rep.Summary.AwaitingRollout != 1 || rep.Summary.Completed != 0 || !rep.HasPendingRollout() {
		t.Fatalf("expected 1 awaiting_rollout and 0 completed, got summary=%+v pending=%v", rep.Summary, rep.HasPendingRollout())
	}

	rc := findRepoCheckpoint(t, rep.Repos, "live-svc")
	if rc.Status != fleet.RepoAwaitingRollout {
		t.Fatalf("rc.Status = %q, want %q", rc.Status, fleet.RepoAwaitingRollout)
	}
	if rc.PlanSteps != 0 {
		t.Fatalf("expected static repo PlanSteps = 0, got %d", rc.PlanSteps)
	}
	if rc.LivePlanSteps < 1 || !slices.Contains(rc.AwaitingRolloutSteps, "w3-live-exposure-drift") {
		t.Fatalf("expected live exposure drift step in awaiting_rollout_steps, got live_steps=%d awaiting=%v", rc.LivePlanSteps, rc.AwaitingRolloutSteps)
	}
	if rc.Probe == nil || rc.Probe.ObservedAt == "" || rc.Probe.ObservationMaxAgeSeconds <= 0 || rc.Probe.ActiveFindings < 1 || rc.Probe.Stale {
		t.Fatalf("expected populated live ProbeSummary metadata, got %+v", rc.Probe)
	}
	if len(rc.Probe.TargetSpecs) == 0 {
		t.Fatalf("expected recorded TargetSpecs on ProbeSummary, got %+v", rc.Probe)
	}

	// Static SARIF/CBOM must NOT be polluted by live wire exposure drift findings.
	staticRules := readSARIFRuleCounts(t, filepath.Join(stateDir, rc.Scan.SARIFPath))
	if staticRules[string(policy.RuleHardeningExposureDrift)] != 0 {
		t.Fatalf("static SARIF polluted with live exposure drift rule: %v", staticRules)
	}
	liveRules := readSARIFRuleCounts(t, filepath.Join(stateDir, rc.Probe.SARIFPath))
	if liveRules[string(policy.RuleHardeningExposureDrift)] < 1 {
		t.Fatalf("expected live SARIF to include %s: %v", policy.RuleHardeningExposureDrift, liveRules)
	}
	md := fleet.RenderMarkdown(rep)
	if !strings.Contains(md, "1 awaiting rollout") || !strings.Contains(md, "awaiting live rollout verification") {
		t.Fatalf("expected fleet markdown to surface awaiting_rollout status:\n%s", md)
	}
}

func TestVerifyRolloutFailClosedAndTransition(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	repo := initGitRepo(t, filepath.Join(root, "edge-rollout"), map[string]string{
		"nginx/edge.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name api.example.com;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n  }\n}\n",
	})
	commitTime := repoCommitTimestamp(t, repo)

	seedAwaiting := func(t *testing.T) string {
		t.Helper()
		stateDir := t.TempDir()
		ckpt := fleet.NewCheckpoint("rollout-fleet", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, commitTime.Add(5*time.Second))
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")
		ckpt.Repos["edge-rollout"] = fleet.RepoCheckpoint{
			RepoID:               "edge-rollout",
			RepoPath:             repo,
			BaseBranch:           "main",
			Policy:               string(policy.ProfileNSAHybrid2026),
			Pack:                 model.PackPQC,
			HeadSHA:              headSHA,
			Status:               fleet.RepoAwaitingRollout,
			LivePlanSteps:        1,
			AwaitingRolloutSteps: []string{"w2-live-tls"},
			Probe: &fleet.ProbeSummary{
				EndpointsDiscovered:      1,
				TargetsProbed:            1,
				Reachable:                1,
				ActiveFindings:           1,
				FindingRules:             []string{string(policy.RuleTLSKEX)},
				ObservedAt:               commitTime.Add(5 * time.Second).Format(time.RFC3339Nano),
				ObservationMaxAgeSeconds: 60,
				Vantage:                  string(probe.VantageExternal),
				TargetSpecs:              []string{"tls://api.example.com:443"},
			},
			UpdatedAt: commitTime.Add(5 * time.Second).Format(time.RFC3339),
		}
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatalf("seed checkpoint: %v", err)
		}
		return stateDir
	}

	cleanProbe := func(obsAt time.Time) fleet.ProbeFunc {
		return func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
			return &fleet.ProbeObservation{
				ObservedAt: obsAt,
				Report: &probe.Report{
					TargetsProbed: 1,
					Reachable:     1,
					Unreachable:   0,
					Scan: &model.ScanResult{
						Repo:           "edge-rollout",
						Policy:         string(pol.Profile),
						Pack:           pol.EffectivePack(),
						ActiveFindings: []model.Finding{},
						Assets:         []model.Asset{},
					},
				},
			}, nil
		}
	}

	t.Run("rejects_missing_timestamp", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc:   cleanProbe(time.Time{}),
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.ReposVerified != 0 || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected fail-closed on missing timestamp, got %+v", rep)
		}
		if !strings.Contains(rep.Outcomes[0].Reason, "missing or invalid observation timestamp") {
			t.Fatalf("unexpected reason: %q", rep.Outcomes[0].Reason)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on missing timestamp")
		}
	})

	t.Run("rejects_future_timestamp", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc:   cleanProbe(commitTime.Add(90 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected fail-closed on future timestamp, got %+v", rep)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on future timestamp")
		}
	})

	t.Run("rejects_stale_observation", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(180 * time.Second) },
			ProbeFunc:   cleanProbe(commitTime.Add(30 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.ReposVerified != 0 || !rep.Outcomes[0].ObservationStale || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected stale rejection, got %+v", rep)
		}
		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if !ckpt.Repos["edge-rollout"].Probe.Stale || ckpt.Repos["edge-rollout"].RolloutVerification != nil {
			t.Fatalf("expected stale probe persisted without verification, got %+v", ckpt.Repos["edge-rollout"])
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on stale observation")
		}
	})

	t.Run("rejects_pre_commit_observation", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      5 * time.Minute,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(10 * time.Second) },
			ProbeFunc:   cleanProbe(commitTime.Add(-10 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected pre-commit rejection, got %+v", rep)
		}
		if !strings.Contains(rep.Outcomes[0].Reason, "predates repo commit") {
			t.Fatalf("unexpected reason: %q", rep.Outcomes[0].Reason)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on pre-commit observation")
		}
	})

	t.Run("rejects_unreachable_endpoint", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(25 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     0,
						Unreachable:   1,
						Scan: &model.ScanResult{
							Repo:           "edge-rollout",
							Policy:         string(pol.Profile),
							Pack:           pol.EffectivePack(),
							ActiveFindings: []model.Finding{},
						},
					},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.ReposVerified != 0 || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout || rep.Outcomes[0].Unreachable != 1 {
			t.Fatalf("expected unreachable rejection, got %+v", rep)
		}
		if !strings.Contains(rep.Outcomes[0].Reason, "unreachable") {
			t.Fatalf("unexpected reason: %q", rep.Outcomes[0].Reason)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on unreachable endpoint")
		}
	})

	t.Run("rejects_probe_error", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, _ policy.Policy) (*fleet.ProbeObservation, error) {
				return nil, errors.New("dial timeout")
			},
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout || !strings.Contains(rep.Outcomes[0].Reason, "dial timeout") {
			t.Fatalf("expected probe error rejection, got %+v", rep)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on probe error")
		}
	})

	t.Run("rejects_remaining_live_findings", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(25 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Unreachable:   0,
						Scan: &model.ScanResult{
							Repo:   "edge-rollout",
							Policy: string(pol.Profile),
							Pack:   pol.EffectivePack(),
							ActiveFindings: []model.Finding{{
								Fingerprint:    "fp-live-kex",
								RuleID:         policy.RuleTLSKEX,
								File:           "tls://api.example.com:443",
								Line:           1,
								Message:        "classical KEX negotiated",
								Severity:       model.SeverityError,
								Posture:        model.PostureQuantumVulnerable,
								EvidenceSource: model.EvidenceWire,
							}},
						},
					},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.Outcomes[0].RemainingFindings != 1 || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected remaining findings rejection, got %+v", rep)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified when live findings remain")
		}
	})

	t.Run("promotes_fresh_reachable_zero_finding_and_downgrades_on_drift", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc:   cleanProbe(commitTime.Add(25 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if rep.HasFailures() || rep.ReposVerified != 1 || rep.ReposUnverified != 0 {
			t.Fatalf("expected clean rollout verification, got %+v", rep)
		}
		out := rep.Outcomes[0]
		if out.PreviousStatus != fleet.RepoAwaitingRollout || out.Status != fleet.RepoRuntimeVerified || !out.Verified || len(out.VerifiedObservationDigest) != 64 {
			t.Fatalf("unexpected verified outcome: %+v", out)
		}
		events := parseNDJSONEvents(t, &evBuf)
		if countEvent(events, migrate.EventRolloutVerified) != 1 {
			t.Fatalf("expected exactly 1 rollout_verified event, got %d (%+v)", countEvent(events, migrate.EventRolloutVerified), events)
		}

		ckpt, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatalf("LoadCheckpoint after verify-rollout: %v", loadErr)
		}
		rc := ckpt.Repos["edge-rollout"]
		if rc.Status != fleet.RepoRuntimeVerified || len(rc.AwaitingRolloutSteps) != 0 || !slices.Contains(rc.RuntimeVerifiedSteps, "w2-live-tls") {
			t.Fatalf("unexpected promoted checkpoint state: %+v", rc)
		}
		if rc.RolloutVerification == nil || rc.RolloutVerification.VerifiedObservationDigest != out.VerifiedObservationDigest {
			t.Fatalf("missing or mismatched RolloutVerification digest: %+v", rc.RolloutVerification)
		}
		if md := fleet.RenderRolloutMarkdown(rep); !strings.Contains(md, "1 verified, 0 unverified") || !strings.Contains(md, "awaiting_rollout -> runtime_verified") {
			t.Fatalf("unexpected rollout markdown:\n%s", md)
		}

		// Re-running verify-rollout with a stale observation must downgrade back to awaiting_rollout.
		var evBuf2 bytes.Buffer
		rep2, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf2,
			Now:         func() time.Time { return commitTime.Add(300 * time.Second) },
			ProbeFunc:   cleanProbe(commitTime.Add(25 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout downgrade: %v", err)
		}
		if !rep2.HasFailures() || rep2.Outcomes[0].PreviousStatus != fleet.RepoRuntimeVerified || rep2.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected downgrade runtime_verified -> awaiting_rollout on stale re-probe, got %+v", rep2)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf2), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on downgraded stale re-probe")
		}
		ckpt2, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		rc2 := ckpt2.Repos["edge-rollout"]
		if rc2.Status != fleet.RepoAwaitingRollout || rc2.RolloutVerification != nil || !slices.Contains(rc2.AwaitingRolloutSteps, "w2-live-tls") {
			t.Fatalf("expected downgraded checkpoint to restore awaiting_rollout_steps, got %+v", rc2)
		}
	})

	t.Run("checkpoint_invariants_reject_illegal_rollout_states", func(t *testing.T) {
		base := func() *fleet.Checkpoint {
			ckpt := fleet.NewCheckpoint("inv", string(policy.ProfileNSAHybrid2026), "/tmp/inv", fleet.Budget{}, commitTime.Add(10*time.Second))
			ckpt.Repos["r"] = fleet.RepoCheckpoint{
				RepoID:     "r",
				RepoPath:   repo,
				BaseBranch: "main",
				Policy:     string(policy.ProfileNSAHybrid2026),
				Status:     fleet.RepoCompleted,
				UpdatedAt:  commitTime.Add(10 * time.Second).Format(time.RFC3339),
			}
			return ckpt
		}

		c1 := base()
		r1 := c1.Repos["r"]
		r1.AwaitingRolloutSteps = []string{"w2-live-tls"}
		c1.Repos["r"] = r1
		if err := c1.ValidateInvariants(); err == nil {
			t.Fatal("expected ValidateInvariants to reject completed repo with awaiting_rollout_steps")
		}

		c2 := base()
		r2 := c2.Repos["r"]
		r2.Status = fleet.RepoRuntimeVerified
		c2.Repos["r"] = r2
		if err := c2.ValidateInvariants(); err == nil {
			t.Fatal("expected ValidateInvariants to reject runtime_verified without RolloutVerification")
		}

		// Tampering VerifiedObservationDigest, Target/Vantage metadata, or clearing HeadSHA must fail closed.
		verifiedDir := seedAwaiting(t)
		vRep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:  verifiedDir,
			MaxAge:    60 * time.Second,
			Now:       func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: cleanProbe(commitTime.Add(25 * time.Second)),
		})
		if err != nil || vRep.ReposVerified != 1 {
			t.Fatalf("seed verified checkpoint: err=%v rep=%+v", err, vRep)
		}
		vCkpt, err := fleet.LoadCheckpoint(verifiedDir)
		if err != nil {
			t.Fatalf("valid verified checkpoint failed load: %v", err)
		}

		badDigest := *vCkpt
		badDigest.Repos = map[string]fleet.RepoCheckpoint{}
		rd := vCkpt.Repos["edge-rollout"]
		rvCopy := *rd.RolloutVerification
		rvCopy.VerifiedObservationDigest = strings.Repeat("a", 64)
		rd.RolloutVerification = &rvCopy
		badDigest.Repos["edge-rollout"] = rd
		if err := badDigest.ValidateInvariants(); err == nil {
			t.Fatal("expected ValidateInvariants to reject mismatched VerifiedObservationDigest")
		}

		badVantage := *vCkpt
		badVantage.Repos = map[string]fleet.RepoCheckpoint{}
		rv := vCkpt.Repos["edge-rollout"]
		pCopy := *rv.Probe
		pCopy.Vantage = string(probe.VantageInternal)
		rv.Probe = &pCopy
		badVantage.Repos["edge-rollout"] = rv
		if err := badVantage.ValidateInvariants(); err == nil {
			t.Fatal("expected ValidateInvariants to reject mismatched Probe/RolloutVerification vantage")
		}

		noHead := *vCkpt
		noHead.Repos = map[string]fleet.RepoCheckpoint{}
		rh := vCkpt.Repos["edge-rollout"]
		rh.HeadSHA = ""
		noHead.Repos["edge-rollout"] = rh
		if err := noHead.ValidateInvariants(); err == nil {
			t.Fatal("expected ValidateInvariants to reject runtime_verified with empty HeadSHA")
		}
	})

	t.Run("rediscovery_unions_persisted_and_new_targets", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := ckpt.Repos["edge-rollout"]
		rc.Probe.TargetSpecs = []string{"tls://removed.example.com:443"}
		ckpt.Repos["edge-rollout"] = rc
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		var seen []string
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Now:      func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: func(_ context.Context, targets []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				for _, tgt := range targets {
					seen = append(seen, tgt.String())
				}
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(25 * time.Second),
					Report: &probe.Report{
						TargetsProbed: len(targets),
						Reachable:     len(targets),
						Scan: &model.ScanResult{
							Repo:           "edge-rollout",
							Policy:         string(pol.Profile),
							Pack:           pol.EffectivePack(),
							ActiveFindings: []model.Finding{},
						},
					},
				}, nil
			},
		})
		if err != nil || rep.ReposVerified != 1 {
			t.Fatalf("VerifyRollout union: err=%v rep=%+v", err, rep)
		}
		if !slices.Contains(seen, "tls://api.example.com:443") || !slices.Contains(seen, "tls://removed.example.com:443") {
			t.Fatalf("expected union of discovered and persisted targets, got %v", seen)
		}
	})

	t.Run("rejects_vantage_change", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		var evBuf bytes.Buffer
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    stateDir,
			MaxAge:      60 * time.Second,
			Vantage:     probe.VantageInternal,
			EventWriter: &evBuf,
			Now:         func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc:   cleanProbe(commitTime.Add(25 * time.Second)),
		})
		if err != nil {
			t.Fatalf("VerifyRollout: %v", err)
		}
		if !rep.HasFailures() || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout || !strings.Contains(rep.Outcomes[0].Reason, "vantage") {
			t.Fatalf("expected vantage mismatch rejection, got %+v", rep)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on vantage mismatch")
		}
	})

	t.Run("default_probe_timestamps_batch_start_before_probe_runs", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := ckpt.Repos["edge-rollout"]
		rc.Probe.TargetSpecs = []string{"tls://live.example.invalid:443"}
		ckpt.Repos["edge-rollout"] = rc
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		var calls atomic.Int32
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Timeout:  200 * time.Millisecond,
			Now: func() time.Time {
				if calls.Add(1) == 1 {
					return commitTime.Add(10 * time.Second)
				}
				return commitTime.Add(130 * time.Second)
			},
		})
		if err != nil {
			t.Fatalf("VerifyRollout default probeFn: %v", err)
		}
		if !rep.HasFailures() || !rep.Outcomes[0].ObservationStale || !strings.Contains(rep.Outcomes[0].Reason, "stale observation") {
			t.Fatalf("expected default probeFn pre-probe timestamp to fail closed as stale, got %+v", rep)
		}
	})

	t.Run("rejects_missing_head_sha_and_mid_probe_head_drift", func(t *testing.T) {
		missingHeadDir := seedAwaiting(t)
		c, err := fleet.LoadCheckpoint(missingHeadDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := c.Repos["edge-rollout"]
		rc.HeadSHA = ""
		c.Repos["edge-rollout"] = rc
		if saveErr := c.Save(missingHeadDir); saveErr != nil {
			t.Fatal(saveErr)
		}
		repMissing, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:  missingHeadDir,
			MaxAge:    60 * time.Second,
			Now:       func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: cleanProbe(commitTime.Add(25 * time.Second)),
		})
		if err != nil || !repMissing.HasFailures() || !strings.Contains(repMissing.Outcomes[0].Reason, "missing repo head_sha") {
			t.Fatalf("expected missing head_sha rejection, got err=%v rep=%+v", err, repMissing)
		}

		driftRepo := initGitRepo(t, filepath.Join(t.TempDir(), "drift-repo"), map[string]string{
			"nginx/edge.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name api.example.com;\n  }\n}\n",
		})
		driftCT := repoCommitTimestamp(t, driftRepo)
		driftHead := mustGit(t, driftRepo, "rev-parse", "HEAD")
		driftState := t.TempDir()
		dCkpt := fleet.NewCheckpoint("drift-fleet", string(policy.ProfileNSAHybrid2026), driftState, fleet.Budget{}, driftCT.Add(5*time.Second))
		dCkpt.Repos["drift-repo"] = fleet.RepoCheckpoint{
			RepoID:               "drift-repo",
			RepoPath:             driftRepo,
			BaseBranch:           "main",
			Policy:               string(policy.ProfileNSAHybrid2026),
			Pack:                 model.PackPQC,
			HeadSHA:              driftHead,
			Status:               fleet.RepoAwaitingRollout,
			LivePlanSteps:        1,
			AwaitingRolloutSteps: []string{"w2-live-tls"},
			Probe: &fleet.ProbeSummary{
				EndpointsDiscovered:      1,
				TargetsProbed:            1,
				Reachable:                1,
				ActiveFindings:           1,
				ObservedAt:               driftCT.Add(5 * time.Second).Format(time.RFC3339Nano),
				ObservationMaxAgeSeconds: 60,
				Vantage:                  string(probe.VantageExternal),
				TargetSpecs:              []string{"tls://api.example.com:443"},
			},
			UpdatedAt: driftCT.Add(5 * time.Second).Format(time.RFC3339),
		}
		if saveErr := dCkpt.Save(driftState); saveErr != nil {
			t.Fatal(saveErr)
		}
		var evBuf bytes.Buffer
		repDrift, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:    driftState,
			MaxAge:      60 * time.Second,
			EventWriter: &evBuf,
			Now:         func() time.Time { return driftCT.Add(30 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				writeRepoFile(t, driftRepo, "NOTE.txt", "mid-probe commit\n")
				mustGit(t, driftRepo, "add", "NOTE.txt")
				mustGit(t, driftRepo, "commit", "-m", "concurrent commit")
				return &fleet.ProbeObservation{
					ObservedAt: driftCT.Add(25 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Scan: &model.ScanResult{
							Repo:           "drift-repo",
							Policy:         string(pol.Profile),
							Pack:           pol.EffectivePack(),
							ActiveFindings: []model.Finding{},
						},
					},
				}, nil
			},
		})
		if err != nil {
			t.Fatalf("VerifyRollout mid-probe drift: %v", err)
		}
		if !repDrift.HasFailures() || repDrift.Outcomes[0].Status != fleet.RepoAwaitingRollout || !strings.Contains(repDrift.Outcomes[0].Reason, "HEAD changed during rollout verification") {
			t.Fatalf("expected mid-probe HEAD drift rejection, got %+v", repDrift)
		}
		if countEvent(parseNDJSONEvents(t, &evBuf), migrate.EventRolloutVerified) != 0 {
			t.Fatal("must not emit rollout_verified on mid-probe HEAD drift")
		}
	})

	// VerifyRollout must reject non-integral-second MaxAge so observation comparison and persisted max_age_seconds never disagree.
	t.Run("rejects_fractional_max_age_and_accepts_integral_seconds", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		for _, bad := range []time.Duration{1500 * time.Millisecond, 1001 * time.Millisecond, 2500 * time.Millisecond} {
			if _, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
				StateDir:  stateDir,
				MaxAge:    bad,
				Now:       func() time.Time { return commitTime.Add(30 * time.Second) },
				ProbeFunc: cleanProbe(commitTime.Add(28750 * time.Millisecond)),
			}); err == nil || !strings.Contains(err.Error(), "whole number of seconds") {
				t.Fatalf("expected fractional MaxAge %s rejection, got %v", bad, err)
			}
		}
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:  stateDir,
			MaxAge:    2 * time.Second,
			Insecure:  true,
			Now:       func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: cleanProbe(commitTime.Add(28750 * time.Millisecond)),
		})
		if err != nil {
			t.Fatalf("expected integral MaxAge 2s to succeed: %v", err)
		}
		if rep.HasFailures() || rep.ReposVerified != 1 || rep.MaxAgeSeconds != 2 {
			t.Fatalf("unexpected report for 2s MaxAge: %+v", rep)
		}
		after, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rv := after.Repos["edge-rollout"].RolloutVerification
		if rv == nil || !rv.InsecureSkipVerify || rv.MaxAgeSeconds != 2 {
			t.Fatalf("expected RolloutVerification with InsecureSkipVerify=true and max_age_seconds=2, got %+v", rv)
		}
	})

	// Rollout verification updating rc.Probe must rebuild estate rollup artifacts and readiness %,
	// and replace obsolete unreachable diagnostics in rc.Error for rollout-owned statuses.
	t.Run("rebuilds_estate_rollup_and_replaces_stale_rollout_error", func(t *testing.T) {
		stateDir := t.TempDir()
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")
		obs0 := commitTime.Add(5 * time.Second)
		seedRep, runErr := fleet.Run(t.Context(), fleet.Options{
			RepoPaths: []string{repo},
			StateDir:  stateDir,
			Pack:      model.PackPQC,
			Now:       func() time.Time { return obs0 },
		})
		if runErr != nil {
			t.Fatalf("seed inventory run: %v", runErr)
		}
		if seedRep.Summary.TotalRepos != 1 {
			t.Fatalf("unexpected seed report: %+v", seedRep.Summary)
		}

		// Attach a prior unreachable probe with a quantum-vulnerable live CBOM and obsolete error.
		badLiveCBOM := `{"bomFormat":"CycloneDX","specVersion":"1.7","metadata":{"component":{"type":"application","name":"edge-rollout"}},"components":[{"type":"cryptographic-asset","name":"tls-legacy","bom-ref":"live-1","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.2","cryptoRefArray":[]}}}]}`
		badRel := "cboms/live/edge-rollout.initial.cbom.json"
		badPath := filepath.Join(stateDir, filepath.FromSlash(badRel))
		if err := os.MkdirAll(filepath.Dir(badPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badPath, []byte(badLiveCBOM), 0o600); err != nil {
			t.Fatal(err)
		}
		badSum := sha256.Sum256([]byte(badLiveCBOM))
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := ckpt.Repos["edge-rollout"]
		rc.HeadSHA = headSHA
		rc.Status = fleet.RepoAwaitingRollout
		rc.Error = "1 of 1 live endpoint(s) unreachable"
		rc.LivePlanSteps = 1
		rc.AwaitingRolloutSteps = []string{"w2-live-tls"}
		rc.Probe = &fleet.ProbeSummary{
			EndpointsDiscovered:      1,
			TargetsProbed:            1,
			Reachable:                0,
			Unreachable:              1,
			ActiveFindings:           1,
			ObservedAt:               obs0.Format(time.RFC3339Nano),
			ObservationMaxAgeSeconds: 60,
			Vantage:                  string(probe.VantageExternal),
			TargetSpecs:              []string{"tls://api.example.com:443"},
			CBOMPath:                 badRel,
			CBOMSHA256:               hex.EncodeToString(badSum[:]),
		}
		ckpt.Repos["edge-rollout"] = rc
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// First re-probe reaches the endpoint but still has findings: rc.Error must replace the old unreachable error.
		repStillBad, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Now:      func() time.Time { return commitTime.Add(20 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(15 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Scan: &model.ScanResult{
							Repo:   "edge-rollout",
							Policy: string(pol.Profile),
							Pack:   pol.EffectivePack(),
							ActiveFindings: []model.Finding{{
								Fingerprint:    "fp-live-1",
								RuleID:         policy.RuleTLSKEX,
								File:           "tls://api.example.com:443",
								Line:           1,
								Message:        "classical kex remains",
								Severity:       model.SeverityError,
								Posture:        model.PostureQuantumVulnerable,
								EvidenceSource: model.EvidenceWire,
							}},
						},
					},
				}, nil
			},
		})
		if err != nil || !repStillBad.HasFailures() {
			t.Fatalf("expected reachable finding-bearing failure, got err=%v rep=%+v", err, repStillBad)
		}
		midStatus, err := fleet.Status(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		midRC := findRepoCheckpoint(t, midStatus.Repos, "edge-rollout")
		if strings.Contains(midRC.Error, "unreachable") || !strings.Contains(midRC.Error, "1 live finding(s) remain") {
			t.Fatalf("expected stale unreachable diagnostic replaced by current finding reason, got %q", midRC.Error)
		}

		// Clean re-probe promotes and rebuilds estate rollup with the new live CBOM path & readiness %.
		repOK, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Now:      func() time.Time { return commitTime.Add(35 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(30 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Scan: &model.ScanResult{
							Repo:           "edge-rollout",
							Policy:         string(pol.Profile),
							Pack:           pol.EffectivePack(),
							ActiveFindings: []model.Finding{},
							Assets: []model.Asset{{
								BomRef:    "tls-pqc-ready",
								AssetType: "protocol",
								Name:      "api.example.com:443",
								File:      "tls://api.example.com:443",
								Posture:   model.PostureQuantumSafe,
							}},
						},
					},
				}, nil
			},
		})
		if err != nil || repOK.HasFailures() {
			t.Fatalf("expected clean promotion, got err=%v rep=%+v", err, repOK)
		}
		finalStatus, err := fleet.Status(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		finalRC := findRepoCheckpoint(t, finalStatus.Repos, "edge-rollout")
		if finalRC.Status != fleet.RepoRuntimeVerified || finalRC.Error != "" {
			t.Fatalf("expected runtime_verified with empty Error, got %+v", finalRC)
		}
		if finalRC.RolloutVerification == nil || finalRC.RolloutVerification.InsecureSkipVerify {
			t.Fatalf("expected InsecureSkipVerify=false on default VerifyRollout, got %+v", finalRC.RolloutVerification)
		}
		if finalStatus.Rollup == nil || !slices.Contains(finalStatus.Rollup.CBOMFiles, finalRC.Probe.CBOMPath) {
			t.Fatalf("expected rebuilt rollup CBOMFiles to include %q, got %+v", finalRC.Probe.CBOMPath, finalStatus.Rollup)
		}
		if slices.Contains(finalStatus.Rollup.CBOMFiles, badRel) {
			t.Fatalf("expected stale live CBOM %q replaced in rebuilt rollup, got %+v", badRel, finalStatus.Rollup.CBOMFiles)
		}
		if !finalStatus.Summary.EstateReadinessAvailable || finalStatus.Summary.EstateReadinessPct != 100.0 {
			t.Fatalf("expected refreshed estate readiness 100.0%%, got %+v", finalStatus.Summary)
		}
		ndjsonBytes, err := os.ReadFile(filepath.Join(stateDir, filepath.FromSlash(finalStatus.Rollup.NDJSONPath)))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(ndjsonBytes), "api.example.com:443") || strings.Contains(string(ndjsonBytes), "tls-legacy") {
			t.Fatalf("expected estate NDJSON refreshed with new asset and without stale asset:\n%s", string(ndjsonBytes))
		}
	})

	t.Run("persists_downgrade_and_invalidates_rollup_when_rebuild_fails", func(t *testing.T) {
		stateDir := t.TempDir()
		headSHA := mustGit(t, repo, "rev-parse", "HEAD")
		obs0 := commitTime.Add(5 * time.Second)
		badCBOMRel := "cboms/other-svc.cbom.json"
		badCBOMFull := filepath.Join(stateDir, filepath.FromSlash(badCBOMRel))
		if err := os.MkdirAll(filepath.Dir(badCBOMFull), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badCBOMFull, []byte(`{"bomFormat":"CycloneDX"}`), 0o600); err != nil {
			t.Fatal(err)
		}

		ckpt := fleet.NewCheckpoint("downgrade-fleet", string(policy.ProfileNSAHybrid2026), stateDir, fleet.Budget{}, obs0)
		initProbe := &fleet.ProbeSummary{
			EndpointsDiscovered:      1,
			TargetsProbed:            1,
			Reachable:                1,
			ObservedAt:               obs0.Format(time.RFC3339Nano),
			ObservationMaxAgeSeconds: 60,
			Vantage:                  string(probe.VantageExternal),
			TargetSpecs:              []string{"tls://api.example.com:443"},
		}
		ckpt.Repos["edge-rollout"] = fleet.RepoCheckpoint{
			RepoID:               "edge-rollout",
			RepoPath:             repo,
			BaseBranch:           "main",
			Policy:               string(policy.ProfileNSAHybrid2026),
			Pack:                 model.PackPQC,
			HeadSHA:              headSHA,
			Status:               fleet.RepoRuntimeVerified,
			RuntimeVerifiedSteps: []string{"w2-live-tls"},
			Probe:                initProbe,
			RolloutVerification: &fleet.RolloutVerification{
				VerifiedAt:                obs0.Format(time.RFC3339Nano),
				ObservedAt:                obs0.Format(time.RFC3339Nano),
				VerifiedForHeadSHA:        headSHA,
				Vantage:                   string(probe.VantageExternal),
				MaxAgeSeconds:             60,
				TargetsProbed:             1,
				Reachable:                 1,
				VerifiedSteps:             []string{"w2-live-tls"},
				VerifiedObservationDigest: fleet.ObservationDigest(initProbe),
			},
			UpdatedAt: obs0.Format(time.RFC3339),
		}
		ckpt.Repos["other-svc"] = fleet.RepoCheckpoint{
			RepoID:     "other-svc",
			RepoPath:   repo,
			BaseBranch: "main",
			Policy:     string(policy.ProfileNSAHybrid2026),
			Status:     fleet.RepoCompleted,
			Scan: &fleet.ScanSummary{
				CBOMPath:   badCBOMRel,
				CBOMSHA256: strings.Repeat("0", 64),
			},
			UpdatedAt: obs0.Format(time.RFC3339),
		}
		ckpt.Rollup = &fleet.RollupArtifacts{NDJSONPath: "estate-assets.ndjson"}
		if err := ckpt.Save(stateDir); err != nil {
			t.Fatal(err)
		}

		_, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			RepoID:   "edge-rollout",
			MaxAge:   60 * time.Second,
			Now:      func() time.Time { return commitTime.Add(20 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(15 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Scan: &model.ScanResult{
							Repo:   "edge-rollout",
							Policy: string(pol.Profile),
							Pack:   pol.EffectivePack(),
							ActiveFindings: []model.Finding{{
								Fingerprint: "fp-reg", RuleID: policy.RuleTLSKEX, File: "tls://api.example.com:443", Line: 1,
								Message: "regression", Severity: model.SeverityError, EvidenceSource: model.EvidenceWire,
							}},
						},
					},
				}, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "digest mismatch") {
			t.Fatalf("expected digest mismatch error from rollup rebuild, got %v", err)
		}
		after, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		gotRC := after.Repos["edge-rollout"]
		if gotRC.Status != fleet.RepoAwaitingRollout || !gotRC.RolloutPending || gotRC.RolloutVerification != nil {
			t.Fatalf("expected downgrade persisted despite rollup rebuild error, got %+v", gotRC)
		}
		if after.Rollup != nil {
			t.Fatalf("expected stale rollup pointer invalidated, got %+v", after.Rollup)
		}
	})

	t.Run("rechecks_freshness_against_commit_lock_clock_before_promotion", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		obsAt := commitTime.Add(10 * time.Second)
		var nowCalls atomic.Int32
		rep, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Now: func() time.Time {
				// First call (Guard 3 outside lock) is fresh (+50s); commit lock call is stale (+65s).
				if nowCalls.Add(1) == 1 {
					return obsAt.Add(50 * time.Second)
				}
				return obsAt.Add(65 * time.Second)
			},
			ProbeFunc: cleanProbe(obsAt),
		})
		if err != nil {
			t.Fatalf("VerifyRollout returned unexpected error: %v", err)
		}
		if !rep.HasFailures() || rep.ReposVerified != 0 || !rep.Outcomes[0].ObservationStale || rep.Outcomes[0].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected stale rejection from lock clock recheck, got %+v", rep)
		}
		if rep.Outcomes[0].ObservationAgeSeconds == nil || *rep.Outcomes[0].ObservationAgeSeconds != 65 {
			t.Fatalf("expected recomputed observation_age_seconds=65 from lock clock, got %+v", rep.Outcomes[0].ObservationAgeSeconds)
		}
		after, loadErr := fleet.LoadCheckpoint(stateDir)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		if after.Repos["edge-rollout"].Status != fleet.RepoAwaitingRollout {
			t.Fatalf("expected repo to remain awaiting_rollout, got %+v", after.Repos["edge-rollout"])
		}
	})

	t.Run("artifact_write_failure_preserves_prior_checkpoint_and_failure_writes_matching_digests", func(t *testing.T) {
		stateDir := seedAwaiting(t)
		priorCBOMRel := "cboms/live/prior.cbom.json"
		priorSARIFRel := "sarif/live/prior.sarif"
		priorCBOMBytes := []byte("{\"bomFormat\":\"CycloneDX\"}\n")
		priorSARIFBytes := []byte("{\"version\":\"2.1.0\"}\n")
		for rel, data := range map[string][]byte{priorCBOMRel: priorCBOMBytes, priorSARIFRel: priorSARIFBytes} {
			full := filepath.Join(stateDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		sumCBOM := sha256.Sum256(priorCBOMBytes)
		sumSARIF := sha256.Sum256(priorSARIFBytes)
		ckpt, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		rc := ckpt.Repos["edge-rollout"]
		rc.Probe.CBOMPath = priorCBOMRel
		rc.Probe.CBOMSHA256 = hex.EncodeToString(sumCBOM[:])
		rc.Probe.SARIFPath = priorSARIFRel
		rc.Probe.SARIFSHA256 = hex.EncodeToString(sumSARIF[:])
		ckpt.Repos["edge-rollout"] = rc
		if saveErr := ckpt.Save(stateDir); saveErr != nil {
			t.Fatal(saveErr)
		}

		// Simulate a SARIF directory creation failure using a second stateDir where sarif/live is a regular file.
		failDir := seedAwaiting(t)
		if mkErr := os.MkdirAll(filepath.Join(failDir, "sarif"), 0o750); mkErr != nil {
			t.Fatal(mkErr)
		}
		if wErr := os.WriteFile(filepath.Join(failDir, "sarif", "live"), []byte("block-dir"), 0o600); wErr != nil {
			t.Fatal(wErr)
		}
		if _, verErr := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir:  failDir,
			MaxAge:    60 * time.Second,
			Now:       func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: cleanProbe(commitTime.Add(25 * time.Second)),
		}); verErr == nil {
			t.Fatal("expected VerifyRollout to fail when sarif/live cannot be created")
		}
		cbomEntries, _ := os.ReadDir(filepath.Join(failDir, "cboms", "live"))
		if len(cbomEntries) != 0 {
			t.Fatalf("expected orphaned CBOM cleaned up after SARIF write error, found %v", cbomEntries)
		}

		// On a finding-bearing failed re-probe, persisted ProbeSummary digests must match the new files on disk.
		repFail, err := fleet.VerifyRollout(t.Context(), fleet.VerifyRolloutOptions{
			StateDir: stateDir,
			MaxAge:   60 * time.Second,
			Now:      func() time.Time { return commitTime.Add(30 * time.Second) },
			ProbeFunc: func(_ context.Context, _ []probe.Target, _ probe.Options, pol policy.Policy) (*fleet.ProbeObservation, error) {
				return &fleet.ProbeObservation{
					ObservedAt: commitTime.Add(25 * time.Second),
					Report: &probe.Report{
						TargetsProbed: 1,
						Reachable:     1,
						Scan: &model.ScanResult{
							Repo:   "edge-rollout",
							Policy: string(pol.Profile),
							Pack:   pol.EffectivePack(),
							ActiveFindings: []model.Finding{{
								Fingerprint:    "fp-still-bad",
								RuleID:         policy.RuleTLSKEX,
								File:           "tls://api.example.com:443",
								Line:           1,
								Message:        "still classical",
								Severity:       model.SeverityError,
								Posture:        model.PostureQuantumVulnerable,
								EvidenceSource: model.EvidenceWire,
							}},
						},
					},
				}, nil
			},
		})
		if err != nil || !repFail.HasFailures() {
			t.Fatalf("expected fail-closed finding re-probe, got err=%v rep=%+v", err, repFail)
		}
		after, err := fleet.LoadCheckpoint(stateDir)
		if err != nil {
			t.Fatal(err)
		}
		gotCBOM, err := os.ReadFile(filepath.Join(stateDir, filepath.FromSlash(after.Repos["edge-rollout"].Probe.CBOMPath)))
		if err != nil {
			t.Fatal(err)
		}
		gotHash := sha256.Sum256(gotCBOM)
		if hex.EncodeToString(gotHash[:]) != after.Repos["edge-rollout"].Probe.CBOMSHA256 ||
			after.Repos["edge-rollout"].Probe.CBOMPath == priorCBOMRel {
			t.Fatalf("expected failed re-probe to persist fresh matching CBOM artifact, got %+v", after.Repos["edge-rollout"].Probe)
		}
	})
}

func TestFleetUnreachableProbeAndResumePreserveAwaitingRollout(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	stateDir := filepath.Join(root, "state-unreach")
	repo := initGitRepo(t, filepath.Join(root, "unreach-svc"), map[string]string{
		"nginx/live.conf": "http {\n  server {\n    listen 443 ssl;\n    server_name live.example.invalid;\n    location / { return 200 \"ok\"; }\n  }\n}\n",
	})
	ts := repoCommitTimestamp(t, repo).Add(10 * time.Second)

	// PackHardening emits no PQC probe-error finding for an unreachable endpoint, yet fleet must
	// still transition to RepoAwaitingRollout instead of falsely marking RepoCompleted.
	rep1, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         true,
		ProbeTimeout:      200 * time.Millisecond,
		ProbeConcurrency:  1,
		Now:               func() time.Time { return ts },
	})
	if err != nil {
		t.Fatalf("Pass 1 unreachable hardening probe: %v", err)
	}
	rc1 := findRepoCheckpoint(t, rep1.Repos, "unreach-svc")
	if rc1.Status != fleet.RepoAwaitingRollout || rc1.Probe == nil || rc1.Probe.Unreachable != 1 {
		t.Fatalf("expected unreachable probe to transition to awaiting_rollout, got %+v", rc1)
	}

	// Resuming with ProbeLive=false must preserve RepoAwaitingRollout and prior Probe metadata.
	rep2, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Resume:            true,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         false,
		Now:               func() time.Time { return ts.Add(5 * time.Second) },
	})
	if err != nil {
		t.Fatalf("Pass 2 resume without probe-live: %v", err)
	}
	rc2 := findRepoCheckpoint(t, rep2.Repos, "unreach-svc")
	if rc2.Status != fleet.RepoAwaitingRollout || rc2.Probe == nil || !slices.Contains(rc2.Probe.TargetSpecs, "tls://live.example.invalid:443") {
		t.Fatalf("expected resume without --probe-live to preserve awaiting_rollout and TargetSpecs, got %+v", rc2)
	}

	// Removing the last endpoint from working-tree config and resuming with --probe-live MUST still
	// re-probe the persisted target before deciding rollout status (never silently mark RepoCompleted).
	if rmErr := os.Remove(filepath.Join(repo, "nginx", "live.conf")); rmErr != nil {
		t.Fatalf("remove nginx/live.conf: %v", rmErr)
	}
	mustGit(t, repo, "add", "-A")
	mustGit(t, repo, "commit", "-m", "remove live config without verifying rollout")

	rep3, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Resume:            true,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         true,
		ProbeTimeout:      200 * time.Millisecond,
		ProbeConcurrency:  1,
		Now:               func() time.Time { return ts.Add(10 * time.Second) },
	})
	if err != nil {
		t.Fatalf("Pass 3 resume --probe-live after config removal: %v", err)
	}
	rc3 := findRepoCheckpoint(t, rep3.Repos, "unreach-svc")
	if rc3.Status != fleet.RepoAwaitingRollout || rc3.Probe == nil || rc3.Probe.TargetsProbed != 1 || rc3.Probe.Unreachable != 1 || !slices.Contains(rc3.Probe.TargetSpecs, "tls://live.example.invalid:443") {
		t.Fatalf("expected Pass 3 to re-probe persisted target and remain awaiting_rollout, got %+v", rc3)
	}

	// Corrupting a persisted TargetSpec must fail closed while preserving prior Probe/rollout metadata
	// so a subsequent run cannot lose the persisted targets and falsely complete the repo.
	corruptCkpt, err := fleet.LoadCheckpoint(stateDir)
	if err != nil {
		t.Fatalf("load checkpoint for Pass 4: %v", err)
	}
	corruptRC := corruptCkpt.Repos["unreach-svc"]
	corruptRC.Probe.TargetSpecs = []string{"tls://live.example.invalid:443", "://bad-spec"}
	corruptRC.LivePlanSteps = 1
	corruptRC.RolloutPending = true
	corruptRC.AwaitingRolloutSteps = []string{"w2-live-tls"}
	corruptRC.RuntimeVerifiedSteps = nil
	corruptRC.RolloutVerification = nil
	corruptCkpt.Repos["unreach-svc"] = corruptRC
	if saveErr := corruptCkpt.Save(stateDir); saveErr != nil {
		t.Fatalf("save corrupted TargetSpecs checkpoint: %v", saveErr)
	}
	rep4, err := fleet.Run(t.Context(), fleet.Options{
		RepoPaths:         []string{repo},
		StateDir:          stateDir,
		Resume:            true,
		Pack:              model.PackHardening,
		DiscoverEndpoints: true,
		ProbeLive:         true,
		ProbeTimeout:      200 * time.Millisecond,
		ProbeConcurrency:  1,
		Now:               func() time.Time { return ts.Add(15 * time.Second) },
	})
	if err != nil {
		t.Fatalf("Pass 4 corrupt TargetSpec run: %v", err)
	}
	rc4 := findRepoCheckpoint(t, rep4.Repos, "unreach-svc")
	if rc4.Status != fleet.RepoFailed || rc4.Probe == nil || !slices.Contains(rc4.Probe.TargetSpecs, "tls://live.example.invalid:443") || !slices.Contains(rc4.Probe.TargetSpecs, "://bad-spec") {
		t.Fatalf("expected Pass 4 to fail closed and preserve prior Probe.TargetSpecs, got %+v", rc4)
	}
	reloaded4, loadErr := fleet.LoadCheckpoint(stateDir)
	if loadErr != nil {
		t.Fatalf("reload checkpoint after Pass 4: %v", loadErr)
	}
	diskRC4 := reloaded4.Repos["unreach-svc"]
	if diskRC4.Status != fleet.RepoFailed || !diskRC4.RolloutPending || diskRC4.Probe == nil ||
		!slices.Contains(diskRC4.Probe.TargetSpecs, "tls://live.example.invalid:443") ||
		!slices.Contains(diskRC4.Probe.TargetSpecs, "://bad-spec") ||
		diskRC4.LivePlanSteps != 1 ||
		!slices.Equal(diskRC4.AwaitingRolloutSteps, []string{"w2-live-tls"}) ||
		len(diskRC4.RuntimeVerifiedSteps) != 0 ||
		diskRC4.RolloutVerification != nil {
		t.Fatalf("expected persisted Pass 4 checkpoint to retain Probe and rollout metadata, got %+v", diskRC4)
	}
}
