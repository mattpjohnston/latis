package fleet_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

func quintTaskMap[T int | uint64](m map[string]T) string {
	return fmt.Sprintf("Map(%q -> %d, %q -> %d)", taskA, m[taskA], taskB, m[taskB])
}

func (s traceState) quintFields() map[string]string {
	var leases, claims, verified []string
	for _, id := range slices.Sorted(maps.Keys(s.Leases)) {
		l := s.Leases[id]
		leases = append(leases, fmt.Sprintf("%q -> {owner:%q, token:%d, expiresAt:%d, resRepos:%d, resSteps:%d, resPRs:%d}",
			id, l.Owner, l.Token, l.ExpiresAt, l.ResRepos, l.ResSteps, l.ResPRs))
	}
	for _, c := range s.ActiveClaims {
		claims = append(claims, fmt.Sprintf("{task:%q, owner:%q, token:%d}", c.Task, c.Owner, c.Token))
	}
	for _, id := range s.RuntimeVerified {
		verified = append(verified, fmt.Sprintf("%q", id))
	}
	return map[string]string{
		"clock": fmt.Sprint(s.Clock), "nextFencingToken": fmt.Sprint(s.NextFencingToken),
		"leases": "Map(" + strings.Join(leases, ",") + ")", "activeClaims": "Set(" + strings.Join(claims, ",") + ")",
		"maxIssuedPerTask": quintTaskMap(s.MaxIssuedPerTask),
		"usedRepos":        fmt.Sprint(s.UsedRepos), "usedSteps": fmt.Sprint(s.UsedSteps), "usedPRs": fmt.Sprint(s.UsedPRs),
		"committedToken": quintTaskMap(s.CommittedToken), "commitTime": quintTaskMap(s.CommitTime),
		"observedAt": quintTaskMap(s.ObservedAt), "runtimeVerified": "Set(" + strings.Join(verified, ",") + ")",
	}
}

// Instantiate the nondeterministic choices in step and call the imported
// actions themselves. Check choice membership even for rejected requests.
func (r traceRequest) quintAction() (choice, action string) {
	c := r.Cost
	task := fmt.Sprintf("%q.in(TASKS)", r.Task)
	taskAndOwner := task + fmt.Sprintf(" and %q.in(WORKERS)", r.Owner)
	cost := fmt.Sprintf("{repos:%d,steps:%d,prs:%d}.in(costs)", c.Repos, c.Steps, c.PRs)
	ttl := fmt.Sprintf("%d == DEFAULT_TTL", r.TTL)
	token := fmt.Sprintf("%d.in(tokenChoices)", r.Token)
	switch r.Action {
	case "claim":
		return taskAndOwner + " and " + ttl + " and " + cost,
			fmt.Sprintf("claim(%q,%q,%d,%d,%d,%d)", r.Task, r.Owner, r.TTL, c.Repos, c.Steps, c.PRs)
	case "renew":
		return taskAndOwner + " and " + token + " and " + ttl,
			fmt.Sprintf("renew(%q,%q,%d,%d)", r.Task, r.Owner, r.Token, r.TTL)
	case "release":
		return taskAndOwner + " and " + token, fmt.Sprintf("release(%q,%q,%d)", r.Task, r.Owner, r.Token)
	case "reconcile":
		return taskAndOwner + " and " + token + " and " + cost,
			fmt.Sprintf("reconcile(%q,%q,%d,%d,%d,%d)", r.Task, r.Owner, r.Token, c.Repos, c.Steps, c.PRs)
	case "crash_recover":
		return task, fmt.Sprintf("crashAndRecover(%q)", r.Task)
	case "reap":
		return task, fmt.Sprintf("reap(%q)", r.Task)
	case "advance_clock":
		return "true", "tick"
	case "observe_rollout":
		return task + fmt.Sprintf(" and %d.in(0.to(clock + 1))", r.ObsTime),
			fmt.Sprintf("observeDeployment(%q,%d)", r.Task, r.ObsTime)
	default:
		panic("invalid trace action")
	}
}

// Quint 0.35.1 has no NDJSON input. Check adjacent states as individual
// tests starting from init, so long traces need no deep chain of then calls.
// For a rejection, compare the recorded successor to the unchanged state
// and require the attempted action to evaluate to false.
func writeQuintReplay(t *testing.T, path string, data []byte, steps int) {
	t.Helper()
	fields := slices.Sorted(maps.Keys(initialTraceState().quintFields()))
	var snapshot, assignments []string
	for _, f := range fields {
		snapshot = append(snapshot, f+": "+f)
		assignments = append(assignments, f+"' = s."+f)
	}
	var b strings.Builder
	b.WriteString("module Replay {\n  import FleetConcurrency.* from \"./fleet_concurrency\"\n")
	fmt.Fprintf(&b, "  def snapshot = {%s}\n  action restore(s) = all {%s}\n", strings.Join(snapshot, ", "), strings.Join(assignments, ", "))
	start := "init"
	for line := range bytes.Lines(data) {
		var r traceRecord
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		values := r.State.quintFields()
		var parts []string
		for _, f := range fields {
			parts = append(parts, f+": "+values[f])
		}
		fmt.Fprintf(&b, "  pure val s%d = {%s}\n", r.Step, strings.Join(parts, ", "))
		choice, action := r.quintAction()
		check := fmt.Sprintf("safetyInv and snapshot == s%d", r.Step)
		fmt.Fprintf(&b, "  run step%dTest = %s", r.Step, start)
		if r.Result == "ok" {
			fmt.Fprintf(&b, ".expect(%s).then(%s).expect(%s)\n", choice, action, check)
		} else {
			fmt.Fprintf(&b, ".expect(%s and %s).then(%s).fail()\n", choice, check, action)
		}
		if r.Step == steps {
			break
		}
		start = fmt.Sprintf("restore(s%d)", r.Step)
	}
	b.WriteString("}\n")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}
