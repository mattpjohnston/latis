package fleet_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

const (
	taskA    = "repo-a/w1"
	taskB    = "repo-b/w1"
	worker1  = "worker-1"
	worker2  = "worker-2"
	traceTTL = 3
)

type traceCost struct {
	Repos int `json:"repos"`
	Steps int `json:"steps"`
	PRs   int `json:"prs"`
}

var traceCosts = []traceCost{{1, 1, 1}, {0, 2, 0}, {2, 1, 0}}

type traceRequest struct {
	Action  string    `json:"action"`
	Task    string    `json:"task,omitempty"`
	Owner   string    `json:"owner,omitempty"`
	Token   uint64    `json:"token,omitempty"`
	TTL     int       `json:"ttl,omitempty"`
	Cost    traceCost `json:"cost,omitzero"`
	ObsTime int       `json:"obsTime,omitempty"`
}

type traceRecord struct {
	Step int `json:"step"`
	traceRequest
	Result string     `json:"result"`
	State  traceState `json:"state"`
}

type traceLease struct {
	Owner     string `json:"owner"`
	Token     uint64 `json:"token"`
	ExpiresAt int    `json:"expiresAt"`
	ResRepos  int    `json:"resRepos"`
	ResSteps  int    `json:"resSteps"`
	ResPRs    int    `json:"resPRs"`
}

type traceClaim struct {
	Task  string `json:"task"`
	Owner string `json:"owner"`
	Token uint64 `json:"token"`
}

type traceState struct {
	Clock            int                   `json:"clock"`
	NextFencingToken uint64                `json:"nextFencingToken"`
	Leases           map[string]traceLease `json:"leases"`
	ActiveClaims     []traceClaim          `json:"activeClaims"`
	MaxIssuedPerTask map[string]uint64     `json:"maxIssuedPerTask"`
	UsedRepos        int                   `json:"usedRepos"`
	UsedSteps        int                   `json:"usedSteps"`
	UsedPRs          int                   `json:"usedPRs"`
	CommittedToken   map[string]uint64     `json:"committedToken"`
	CommitTime       map[string]int        `json:"commitTime"`
	ObservedAt       map[string]int        `json:"observedAt"`
	RuntimeVerified  []string              `json:"runtimeVerified"`
}

func initialTraceState() traceState {
	return traceState{
		Clock: 1, Leases: map[string]traceLease{}, ActiveClaims: []traceClaim{},
		MaxIssuedPerTask: map[string]uint64{taskA: 0, taskB: 0},
		CommittedToken:   map[string]uint64{taskA: 0, taskB: 0},
		CommitTime:       map[string]int{taskA: 0, taskB: 0},
		ObservedAt:       map[string]int{taskA: 0, taskB: 0}, RuntimeVerified: []string{},
	}
}

// Restrict inputs to the choices of FleetConcurrency.step. A disabled
// action must return the corresponding Go rejection and preserve the projection.
func (s traceState) validRequest(r traceRequest) bool {
	if r.Action == "advance_clock" {
		return r == (traceRequest{Action: r.Action})
	}
	if r.Task != taskA && r.Task != taskB {
		return false
	}
	want := traceRequest{Action: r.Action, Task: r.Task}
	switch r.Action {
	case "observe_rollout":
		want.ObsTime = r.ObsTime
		return r == want && r.ObsTime >= 0 && r.ObsTime <= s.Clock+1
	case "reap", "crash_recover":
		return r == want
	case "claim", "renew", "release", "reconcile":
		if r.Owner != worker1 && r.Owner != worker2 {
			return false
		}
		want.Owner = r.Owner
	default:
		return false
	}
	if r.Action == "claim" || r.Action == "renew" {
		want.TTL = traceTTL
	}
	if r.Action == "claim" || r.Action == "reconcile" {
		if !slices.Contains(traceCosts, r.Cost) {
			return false
		}
		want.Cost = r.Cost
	}
	if r.Action != "claim" {
		if r.Token > 4 && r.Token != s.NextFencingToken && r.Token != s.Leases[taskA].Token && r.Token != s.Leases[taskB].Token {
			return false
		}
		want.Token = r.Token
	}
	return r == want
}

func (s traceState) fits(exclude string, cost traceCost) bool {
	for id, l := range s.Leases {
		if id != exclude && l.ExpiresAt > s.Clock {
			cost.Repos += l.ResRepos
			cost.Steps += l.ResSteps
			cost.PRs += l.ResPRs
		}
	}
	return s.UsedRepos+cost.Repos <= 2 && s.UsedSteps+cost.Steps <= 3 && s.UsedPRs+cost.PRs <= 1
}

// Standalone replay uses only the preceding model state and the recorded
// request. Never seed it with a checkpoint or a recorded successor.
func (s *traceState) apply(r traceRequest) string {
	id := r.Task
	l, held := s.Leases[id]
	switch r.Action {
	case "advance_clock":
		s.Clock++
	case "crash_recover":
		if !held {
			return "disabled"
		}
		s.Clock = max(s.Clock+1, l.ExpiresAt)
		delete(s.Leases, id)
	case "reap":
		if !held || l.ExpiresAt > s.Clock {
			return "disabled"
		}
		delete(s.Leases, id)
	case "observe_rollout":
		if s.CommitTime[id] == 0 || r.ObsTime < s.CommitTime[id] {
			return "stale"
		}
		if r.ObsTime > s.Clock {
			return "future"
		}
		s.ObservedAt[id] = r.ObsTime
		if !slices.Contains(s.RuntimeVerified, id) {
			s.RuntimeVerified = append(s.RuntimeVerified, id)
			slices.Sort(s.RuntimeVerified)
		}
	case "claim":
		if held && l.ExpiresAt > s.Clock {
			return "conflict"
		}
		if !s.fits(id, r.Cost) {
			return "budget"
		}
		s.NextFencingToken++
		s.MaxIssuedPerTask[id] = s.NextFencingToken
		s.Leases[id] = traceLease{r.Owner, s.NextFencingToken, s.Clock + r.TTL, r.Cost.Repos, r.Cost.Steps, r.Cost.PRs}
	case "renew", "release", "reconcile":
		if !held || r.Token == 0 || r.Token != l.Token {
			return "stale"
		}
		if l.Owner != r.Owner {
			return "conflict"
		}
		if l.ExpiresAt <= s.Clock {
			return "stale"
		}
		switch r.Action {
		case "renew":
			l.ExpiresAt = s.Clock + r.TTL
			s.Leases[id] = l
		case "release":
			delete(s.Leases, id)
		case "reconcile":
			if r.Token != s.MaxIssuedPerTask[id] || r.Token < s.CommittedToken[id] {
				return "stale"
			}
			if !s.fits(id, r.Cost) {
				return "budget"
			}
			delete(s.Leases, id)
			s.UsedRepos += r.Cost.Repos
			s.UsedSteps += r.Cost.Steps
			s.UsedPRs += r.Cost.PRs
			s.CommittedToken[id] = r.Token
			s.CommitTime[id] = s.Clock
			s.RuntimeVerified = slices.DeleteFunc(s.RuntimeVerified, func(task string) bool { return task == id })
		}
	}
	if r.Action == "claim" || r.Action == "reconcile" {
		maps.DeleteFunc(s.Leases, func(_ string, l traceLease) bool { return l.ExpiresAt <= s.Clock })
	}
	s.ActiveClaims = s.ActiveClaims[:0]
	for _, task := range slices.Sorted(maps.Keys(s.Leases)) {
		lease := s.Leases[task]
		s.ActiveClaims = append(s.ActiveClaims, traceClaim{task, lease.Owner, lease.Token})
	}
	return "ok"
}

func (s traceState) safe() bool {
	if !s.fits("", traceCost{}) || s.UsedRepos < 0 || s.UsedSteps < 0 || s.UsedPRs < 0 {
		return false
	}
	for _, id := range []string{taskA, taskB} {
		if s.MaxIssuedPerTask[id] > s.NextFencingToken || s.CommittedToken[id] > s.MaxIssuedPerTask[id] {
			return false
		}
		if l, ok := s.Leases[id]; ok && (l.Token == 0 || l.Token != s.MaxIssuedPerTask[id]) {
			return false
		}
		if slices.Contains(s.RuntimeVerified, id) && (s.CommitTime[id] <= 0 || s.ObservedAt[id] < s.CommitTime[id] || s.ObservedAt[id] > s.Clock) {
			return false
		}
	}
	// There is one claim per stored lease, including expired leases.
	a, b := s.Leases[taskA], s.Leases[taskB]
	return a.Token == 0 || a.Token != b.Token
}

type traceCoverage struct {
	EvidenceKind   string         `json:"evidence_kind"`
	MatchedSteps   int            `json:"matched_steps"`
	ActionCoverage map[string]int `json:"action_coverage"`
	FieldCoverage  map[string]int `json:"field_coverage"`
	Rejections     map[string]int `json:"rejections"`
}

func replayTrace(data []byte) (traceCoverage, error) {
	c := traceCoverage{ActionCoverage: map[string]int{}, FieldCoverage: map[string]int{}, Rejections: map[string]int{}}
	s := initialTraceState()
	for line := range bytes.Lines(data) {
		var r traceRecord
		n := c.MatchedSteps + 1
		if err := json.Unmarshal(line, &r); err != nil {
			return c, fmt.Errorf("step %d: %w", n, err)
		}
		if r.Step != n || !s.validRequest(r.traceRequest) {
			return c, fmt.Errorf("step %d: invalid sequence or request %+v", n, r.traceRequest)
		}
		if want := s.apply(r.traceRequest); r.Result != want || want == "disabled" {
			return c, fmt.Errorf("step %d %s: got %s, want %s", n, r.Action, r.Result, want)
		}
		if !s.safe() {
			return c, fmt.Errorf("step %d: safetyInv failed", n)
		}
		// Require canonical NDJSON. Comparing the entire predicted line also
		// rejects omitted zeroes, unknown/duplicate keys and truncated records.
		r.State = s
		want, err := json.Marshal(r)
		if err != nil || !bytes.Equal(line, append(want, '\n')) {
			return c, fmt.Errorf("step %d %s: state mismatch or noncanonical NDJSON, want %s", n, r.Action, want)
		}
		c.MatchedSteps++
		c.ActionCoverage[r.Action]++
		if r.Result != "ok" {
			c.Rejections[r.Action+"."+r.Result]++
		}
	}
	for _, action := range []string{"claim", "renew", "release", "reconcile", "advance_clock", "crash_recover", "reap", "observe_rollout"} {
		if c.ActionCoverage[action] == 0 {
			return c, fmt.Errorf("missing action %s", action)
		}
	}
	if c.MatchedSteps < 400 || c.Rejections["observe_rollout.stale"] == 0 || c.Rejections["observe_rollout.future"] == 0 || len(s.RuntimeVerified) == 0 {
		return c, fmt.Errorf("insufficient replay coverage: %+v", c)
	}
	for field := range s.quintFields() {
		c.FieldCoverage[field] = c.MatchedSteps
	}
	c.EvidenceKind = "passed_test"
	return c, nil
}
