package fleet

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
)

const (
	// DefaultLeaseTTL is the default duration for a claimed task lease.
	DefaultLeaseTTL = 5 * time.Minute
	// MaxLeaseTTL caps individual lease durations to prevent overflow and runaway locks.
	MaxLeaseTTL = 30 * 24 * time.Hour
	// MaxConcurrency caps bounded parallel repo workers in fleet run.
	MaxConcurrency = 64

	fleetWorkerLeaseTTL = 5 * time.Minute
	repoWideLeaseStepID = "repo"
)

var (
	// ErrStaleFencingToken indicates a lease operation presented a missing, expired, zero,
	// or superseded fencing token.
	ErrStaleFencingToken = errors.New("stale fencing token")
	// ErrLeaseConflict indicates an unexpired lease is already held or owned by a different worker.
	ErrLeaseConflict = errors.New("lease conflict")
	// ErrBudgetExceeded indicates committed usage plus active lease reservations would exceed a fleet budget limit.
	ErrBudgetExceeded = errors.New("budget exceeded")
	// ErrInvalidLeaseRequest indicates malformed lease request arguments or identifiers.
	ErrInvalidLeaseRequest = errors.New("invalid lease request")
)

// ClaimRequest configures claiming an exclusive fenced task lease in the fleet checkpoint.
type ClaimRequest struct {
	RepoID        string
	StepID        string
	OwnerID       string
	TTL           time.Duration
	ReservedRepos int
	ReservedSteps int
	ReservedPRs   int
	WorktreePath  string
	DefaultBudget *Budget
}

// RenewRequest configures extending an existing unexpired lease owned by OwnerID at FencingToken.
type RenewRequest struct {
	TaskID       string
	RepoID       string
	StepID       string
	OwnerID      string
	FencingToken uint64
	TTL          time.Duration
}

// CompleteRequest configures completing an active lease while committing its reserved budget usage.
type CompleteRequest struct {
	TaskID       string
	RepoID       string
	StepID       string
	OwnerID      string
	FencingToken uint64
}

// ReconcileRequest configures fenced completion/reconciliation of an active lease,
// releasing its reservation and committing actual usage counters deterministically.
type ReconcileRequest struct {
	TaskID                string
	RepoID                string
	StepID                string
	OwnerID               string
	FencingToken          uint64
	ReposUsed             int
	StepsUsed             int
	PRsUsed               int
	UseReserved           bool
	SkipStandalonePRCount bool
}

// ReleaseRequest configures releasing an active unexpired lease without committing usage.
type ReleaseRequest struct {
	TaskID       string
	RepoID       string
	StepID       string
	OwnerID      string
	FencingToken uint64
}

func validateLeaseStepID(stepID string) error {
	if strings.TrimSpace(stepID) != stepID || stepID == "" {
		return fmt.Errorf("lease step_id %q must be non-empty and trimmed", stepID)
	}
	if strings.ContainsRune(stepID, '/') {
		return fmt.Errorf("lease step_id %q must not contain '/'", stepID)
	}
	for i := 0; i < len(stepID); i++ {
		c := stepID[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("lease step_id %q contains disallowed control or whitespace character", stepID)
		}
	}
	return nil
}

func validateLeaseOwnerID(ownerID string) error {
	if strings.TrimSpace(ownerID) != ownerID || ownerID == "" {
		return fmt.Errorf("lease owner_id %q must be non-empty and trimmed", ownerID)
	}
	for i := 0; i < len(ownerID); i++ {
		c := ownerID[i]
		if c <= 0x20 || c == 0x7f {
			return fmt.Errorf("lease owner_id %q contains disallowed control or whitespace character", ownerID)
		}
	}
	return nil
}

func validateLeaseWorktreePath(wt string) error {
	if strings.ContainsRune(wt, '\x00') {
		return fmt.Errorf("lease worktree_path contains NUL byte")
	}
	if strings.TrimSpace(wt) != wt {
		return fmt.Errorf("lease worktree_path %q must be trimmed", wt)
	}
	return nil
}

func validateLeaseTTL(ttl time.Duration) error {
	if ttl <= 0 {
		return fmt.Errorf("invalid lease ttl %s (must be > 0)", ttl)
	}
	if ttl > MaxLeaseTTL {
		return fmt.Errorf("invalid lease ttl %s (must be <= %s)", ttl, MaxLeaseTTL)
	}
	return nil
}

func resolveLeaseTaskID(taskID, repoID, stepID string) (string, error) {
	if repoID != "" || stepID != "" {
		if err := ValidateRepoID(repoID); err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
		}
		if err := validateLeaseStepID(stepID); err != nil {
			return "", fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
		}
		want := PRKey(repoID, stepID)
		if taskID != "" && taskID != want {
			return "", fmt.Errorf("%w: lease task_id %q must equal %q", ErrInvalidLeaseRequest, taskID, want)
		}
		return want, nil
	}
	trimmed := strings.TrimSpace(taskID)
	if trimmed == "" || trimmed != taskID {
		return "", fmt.Errorf("%w: lease task_id (or repo_id + step_id) is required", ErrInvalidLeaseRequest)
	}
	return trimmed, nil
}

func (l TaskLease) isExpiredAt(now time.Time) bool {
	exp, err := time.Parse(time.RFC3339Nano, l.ExpiresAt)
	if err != nil {
		return true
	}
	return !now.UTC().Before(exp)
}

func addSumOverflow(used, reserved, add int) bool {
	if used < 0 || reserved < 0 || add < 0 {
		return true
	}
	if used > math.MaxInt-reserved {
		return true
	}
	return used+reserved > math.MaxInt-add
}

func addSumExceeds(used, reserved, add, limit int) bool {
	if addSumOverflow(used, reserved, add) {
		return true
	}
	return used+reserved+add > limit
}

func checkBoundedSum(label string, limit, used, reserved, add int) error {
	if addSumOverflow(used, reserved, add) {
		return fmt.Errorf("%w: %s counter overflow (used=%d reserved=%d requested=%d)", ErrBudgetExceeded, label, used, reserved, add)
	}
	if limit > 0 && addSumExceeds(used, reserved, add, limit) {
		return fmt.Errorf("%w: %s used=%d reserved=%d requested=%d limit=%d", ErrBudgetExceeded, label, used, reserved, add, limit)
	}
	return nil
}

func validateActiveLeaseHolder(cur TaskLease, exists bool, taskID, ownerID string, token uint64, now time.Time, requireUnexpired bool) error {
	if !exists {
		return fmt.Errorf("%w: no active lease for task %s", ErrStaleFencingToken, taskID)
	}
	if token == 0 || token != cur.FencingToken {
		return fmt.Errorf("%w: task %s expected token %d, got %d", ErrStaleFencingToken, taskID, cur.FencingToken, token)
	}
	if cur.OwnerID != ownerID {
		return fmt.Errorf("%w: task %s is owned by %q, not %q", ErrLeaseConflict, taskID, cur.OwnerID, ownerID)
	}
	if requireUnexpired && cur.isExpiredAt(now) {
		return fmt.Errorf("%w: lease for task %s expired at %s", ErrStaleFencingToken, taskID, cur.ExpiresAt)
	}
	return nil
}

func (c *Checkpoint) sumLeaseReservations(excludeTaskID string, now time.Time) (resRepos, resSteps, resPRs int, err error) {
	for id, lease := range c.Leases {
		if id == excludeTaskID {
			continue
		}
		if lease.isExpiredAt(now) {
			continue
		}
		if lease.ReservedRepos < 0 || lease.ReservedSteps < 0 || lease.ReservedPRs < 0 {
			return 0, 0, 0, fmt.Errorf("fleet checkpoint lease %q has negative reservation", id)
		}
		if resRepos > math.MaxInt-lease.ReservedRepos ||
			resSteps > math.MaxInt-lease.ReservedSteps ||
			resPRs > math.MaxInt-lease.ReservedPRs {
			return 0, 0, 0, fmt.Errorf("%w: lease reservation counter overflow", ErrBudgetExceeded)
		}
		resRepos += lease.ReservedRepos
		resSteps += lease.ReservedSteps
		resPRs += lease.ReservedPRs
	}
	return resRepos, resSteps, resPRs, nil
}

func (c *Checkpoint) repoHasConflictingLease(repoID string, steps []plan.Step, now time.Time) (TaskLease, bool) {
	if c == nil || len(c.Leases) == 0 {
		return TaskLease{}, false
	}
	nowUTC := now.UTC()
	stepSet := make(map[string]bool, len(steps))
	for _, s := range steps {
		stepSet[s.ID] = true
	}
	keys := make([]string, 0, len(c.Leases))
	for k := range c.Leases {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lease := c.Leases[k]
		if lease.RepoID != repoID || lease.isExpiredAt(nowUTC) {
			continue
		}
		if lease.StepID == repoWideLeaseStepID || len(stepSet) == 0 || stepSet[lease.StepID] {
			return lease, true
		}
	}
	return TaskLease{}, false
}

func conflictCheckSteps(repoSteps []plan.Step, pack model.PackID) []plan.Step {
	out := make([]plan.Step, 0, len(repoSteps)+2)
	out = append(out, repoSteps...)
	out = append(out, plan.Step{ID: installGateStepID})
	packGate := installGateStepIDForPack(pack)
	if packGate != installGateStepID {
		out = append(out, plan.Step{ID: packGate})
	}
	return out
}

func (c *Checkpoint) activePRBudgetUsed() int {
	tracked := c.CountActiveBudgetPRs()
	if tracked > math.MaxInt-c.StandalonePRsOpened {
		return math.MaxInt
	}
	return max(c.Usage.PRsOpened, tracked+c.StandalonePRsOpened)
}

// reapInternalLeases removes fleet-internal worker leases after stateDirRunLockRelPath
// proves no other fleet.Run process is alive, preserving all external leases and
// NextFencingToken.
func (c *Checkpoint) reapInternalLeases(now time.Time) []TaskLease {
	if c == nil || len(c.Leases) == 0 {
		return nil
	}
	var reaped []TaskLease
	for id, lease := range c.Leases {
		if lease.Internal {
			reaped = append(reaped, lease)
			delete(c.Leases, id)
		}
	}
	if len(reaped) == 0 {
		return nil
	}
	sort.Slice(reaped, func(i, j int) bool {
		return reaped[i].TaskID < reaped[j].TaskID
	})
	c.UpdatedAt = now.UTC().Format(time.RFC3339Nano)
	return reaped
}

// ReapExpiredLeases removes all leases expired at or before now, releasing their budget
// reservations without modifying NextFencingToken. Returned leases are sorted by TaskID.
func (c *Checkpoint) ReapExpiredLeases(now time.Time) []TaskLease {
	if c == nil || len(c.Leases) == 0 {
		return []TaskLease{}
	}
	nowUTC := now.UTC()
	var reaped []TaskLease
	for id, lease := range c.Leases {
		if lease.isExpiredAt(nowUTC) {
			reaped = append(reaped, lease)
			delete(c.Leases, id)
		}
	}
	if len(reaped) == 0 {
		return []TaskLease{}
	}
	sort.Slice(reaped, func(i, j int) bool {
		return reaped[i].TaskID < reaped[j].TaskID
	})
	c.UpdatedAt = nowUTC.Format(time.RFC3339Nano)
	return reaped
}

// ActiveLeases returns all unexpired leases at now sorted deterministically by TaskID.
func (c *Checkpoint) ActiveLeases(now time.Time) []TaskLease {
	if c == nil || len(c.Leases) == 0 {
		return []TaskLease{}
	}
	nowUTC := now.UTC()
	out := make([]TaskLease, 0, len(c.Leases))
	for _, lease := range c.Leases {
		if lease.isExpiredAt(nowUTC) {
			continue
		}
		out = append(out, lease)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].TaskID < out[j].TaskID
	})
	return out
}

func validateClaimRequest(req ClaimRequest) error {
	if err := ValidateRepoID(req.RepoID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	if err := validateLeaseStepID(req.StepID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	if err := validateLeaseOwnerID(req.OwnerID); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	if err := validateLeaseTTL(req.TTL); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	if err := validateLeaseWorktreePath(req.WorktreePath); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	if req.ReservedRepos < 0 || req.ReservedSteps < 0 || req.ReservedPRs < 0 {
		return fmt.Errorf("%w: lease reservations must be >= 0", ErrInvalidLeaseRequest)
	}
	return nil
}

func validateRenewRequest(req RenewRequest) (string, error) {
	if err := validateLeaseOwnerID(req.OwnerID); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	if err := validateLeaseTTL(req.TTL); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	return resolveLeaseTaskID(req.TaskID, req.RepoID, req.StepID)
}

func validateReconcileRequest(req ReconcileRequest) (string, error) {
	if err := validateLeaseOwnerID(req.OwnerID); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	taskID, err := resolveLeaseTaskID(req.TaskID, req.RepoID, req.StepID)
	if err != nil {
		return "", err
	}
	if !req.UseReserved && (req.ReposUsed < 0 || req.StepsUsed < 0 || req.PRsUsed < 0) {
		return "", fmt.Errorf("%w: committed usage counters must be >= 0", ErrInvalidLeaseRequest)
	}
	return taskID, nil
}

func validateReleaseRequest(req ReleaseRequest) (string, error) {
	if err := validateLeaseOwnerID(req.OwnerID); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalidLeaseRequest, err)
	}
	return resolveLeaseTaskID(req.TaskID, req.RepoID, req.StepID)
}

// ClaimTask validates exclusivity (including repo-wide "repo" leases vs step leases)
// and shared budget capacity (including CountActiveBudgetPRs and overflow checks even
// on unlimited dimensions), allocates a strictly monotonic FencingToken, and stores
// the lease. Expired leases are reaped only once all guards succeed; failed claims
// leave the Checkpoint completely unchanged.
func (c *Checkpoint) ClaimTask(req ClaimRequest, now time.Time) (TaskLease, error) {
	return c.claimTaskWithOrigin(req, now, false)
}

func (c *Checkpoint) claimTaskWithOrigin(req ClaimRequest, now time.Time, internal bool) (TaskLease, error) {
	if c == nil {
		return TaskLease{}, errors.New("cannot claim task on nil fleet checkpoint")
	}
	if err := validateClaimRequest(req); err != nil {
		return TaskLease{}, err
	}
	nowUTC := now.UTC()
	taskID := PRKey(req.RepoID, req.StepID)
	if existing, ok := c.Leases[taskID]; ok && !existing.isExpiredAt(nowUTC) {
		return TaskLease{}, fmt.Errorf("%w: task %s is already leased by %q until %s (token=%d)", ErrLeaseConflict, taskID, existing.OwnerID, existing.ExpiresAt, existing.FencingToken)
	}
	// A repo-wide lease ("repo") conflicts with any active step lease in the same repo, and vice versa.
	if req.StepID == repoWideLeaseStepID {
		if conflict, ok := c.repoHasConflictingLease(req.RepoID, nil, nowUTC); ok {
			return TaskLease{}, fmt.Errorf("%w: repo %s already has active lease %s held by %q until %s (token=%d)", ErrLeaseConflict, req.RepoID, conflict.TaskID, conflict.OwnerID, conflict.ExpiresAt, conflict.FencingToken)
		}
	} else if repoLease, ok := c.Leases[PRKey(req.RepoID, repoWideLeaseStepID)]; ok && !repoLease.isExpiredAt(nowUTC) {
		return TaskLease{}, fmt.Errorf("%w: repo %s has active repo-wide lease %s held by %q until %s (token=%d)", ErrLeaseConflict, req.RepoID, repoLease.TaskID, repoLease.OwnerID, repoLease.ExpiresAt, repoLease.FencingToken)
	}

	resRepos, resSteps, resPRs, sumErr := c.sumLeaseReservations(taskID, nowUTC)
	if sumErr != nil {
		return TaskLease{}, sumErr
	}
	if err := checkBoundedSum("max_repos", c.Budget.MaxRepos, c.Usage.ReposMigrated, resRepos, req.ReservedRepos); err != nil {
		return TaskLease{}, err
	}
	if err := checkBoundedSum("max_steps", c.Budget.MaxSteps, c.Usage.StepsExecuted, resSteps, req.ReservedSteps); err != nil {
		return TaskLease{}, err
	}
	if err := checkBoundedSum("max_open_prs", c.Budget.MaxOpenPRs, c.activePRBudgetUsed(), resPRs, req.ReservedPRs); err != nil {
		return TaskLease{}, err
	}
	if c.NextFencingToken == math.MaxUint64 {
		return TaskLease{}, errors.New("fencing token space exhausted")
	}

	// Only mutate checkpoint state (including initializing Leases or reaping expired leases)
	// once every guard succeeds.
	if c.Leases == nil {
		c.Leases = map[string]TaskLease{}
	}
	for id, lease := range c.Leases {
		if lease.isExpiredAt(nowUTC) {
			delete(c.Leases, id)
		}
	}
	c.NextFencingToken++
	ts := nowUTC.Format(time.RFC3339Nano)
	lease := TaskLease{
		TaskID:        taskID,
		RepoID:        req.RepoID,
		StepID:        req.StepID,
		OwnerID:       req.OwnerID,
		FencingToken:  c.NextFencingToken,
		AcquiredAt:    ts,
		ExpiresAt:     nowUTC.Add(req.TTL).Format(time.RFC3339Nano),
		ReservedRepos: req.ReservedRepos,
		ReservedSteps: req.ReservedSteps,
		ReservedPRs:   req.ReservedPRs,
		WorktreePath:  req.WorktreePath,
		Internal:      internal,
	}
	c.Leases[taskID] = lease
	c.UpdatedAt = ts
	return lease, nil
}

// RenewLease extends an active unexpired lease when owner, fencing token, and TTL are valid.
func (c *Checkpoint) RenewLease(req RenewRequest, now time.Time) (TaskLease, error) {
	if c == nil {
		return TaskLease{}, errors.New("cannot renew lease on nil fleet checkpoint")
	}
	taskID, err := validateRenewRequest(req)
	if err != nil {
		return TaskLease{}, err
	}
	nowUTC := now.UTC()
	cur, exists := c.Leases[taskID]
	if err := validateActiveLeaseHolder(cur, exists, taskID, req.OwnerID, req.FencingToken, nowUTC, true); err != nil {
		return TaskLease{}, err
	}
	cur.ExpiresAt = nowUTC.Add(req.TTL).Format(time.RFC3339Nano)
	c.Leases[taskID] = cur
	c.UpdatedAt = nowUTC.Format(time.RFC3339Nano)
	return cur, nil
}

// CompleteTask completes an active lease with matching owner and fencing token,
// releasing its reservation and committing its reserved budget counters.
func (c *Checkpoint) CompleteTask(req CompleteRequest, now time.Time) (TaskLease, error) {
	return c.ReconcileTaskResult(ReconcileRequest{
		TaskID:       req.TaskID,
		RepoID:       req.RepoID,
		StepID:       req.StepID,
		OwnerID:      req.OwnerID,
		FencingToken: req.FencingToken,
		UseReserved:  true,
	}, now)
}

// ReconcileTaskResult enforces strict fencing-token verification on an active unexpired lease,
// verifies committed usage fits within budget alongside remaining unexpired reservations,
// removes the lease reservation, and deterministically commits usage counters.
func (c *Checkpoint) ReconcileTaskResult(req ReconcileRequest, now time.Time) (TaskLease, error) {
	if c == nil {
		return TaskLease{}, errors.New("cannot reconcile task result on nil fleet checkpoint")
	}
	taskID, err := validateReconcileRequest(req)
	if err != nil {
		return TaskLease{}, err
	}
	nowUTC := now.UTC()
	cur, exists := c.Leases[taskID]
	if err := validateActiveLeaseHolder(cur, exists, taskID, req.OwnerID, req.FencingToken, nowUTC, true); err != nil {
		return TaskLease{}, err
	}
	usedRepos := req.ReposUsed
	usedSteps := req.StepsUsed
	usedPRs := req.PRsUsed
	if req.UseReserved {
		usedRepos = cur.ReservedRepos
		usedSteps = cur.ReservedSteps
		usedPRs = cur.ReservedPRs
	}
	if usedRepos < 0 || usedSteps < 0 || usedPRs < 0 {
		return TaskLease{}, fmt.Errorf("%w: committed usage counters must be >= 0", ErrInvalidLeaseRequest)
	}
	// Only active unexpired sibling reservations compete with reconciliation.
	otherRepos, otherSteps, otherPRs, sumErr := c.sumLeaseReservations(taskID, nowUTC)
	if sumErr != nil {
		return TaskLease{}, sumErr
	}
	if err := checkBoundedSum("max_repos", c.Budget.MaxRepos, c.Usage.ReposMigrated, otherRepos, usedRepos); err != nil {
		return TaskLease{}, err
	}
	if err := checkBoundedSum("max_steps", c.Budget.MaxSteps, c.Usage.StepsExecuted, otherSteps, usedSteps); err != nil {
		return TaskLease{}, err
	}
	if err := checkBoundedSum("max_open_prs", c.Budget.MaxOpenPRs, c.activePRBudgetUsed(), otherPRs, usedPRs); err != nil {
		return TaskLease{}, err
	}
	if addSumOverflow(c.Usage.ReposMigrated, 0, usedRepos) ||
		addSumOverflow(c.Usage.StepsExecuted, 0, usedSteps) ||
		addSumOverflow(c.Usage.PRsOpened, 0, usedPRs) ||
		(!req.SkipStandalonePRCount && addSumOverflow(c.StandalonePRsOpened, 0, usedPRs)) {
		return TaskLease{}, fmt.Errorf("%w: usage counter overflow", ErrBudgetExceeded)
	}
	// Reap expired sibling leases only after all validation and budget checks pass,
	// so Save()'s invariant check sees the exact unexpired reservation sum we verified
	// (taskID itself is already validated unexpired above).
	for id, lease := range c.Leases {
		if id != taskID && lease.isExpiredAt(nowUTC) {
			delete(c.Leases, id)
		}
	}
	delete(c.Leases, taskID)
	c.Usage.ReposMigrated += usedRepos
	c.Usage.StepsExecuted += usedSteps
	c.Usage.PRsOpened += usedPRs
	if !req.SkipStandalonePRCount {
		c.StandalonePRsOpened += usedPRs
	}
	c.UpdatedAt = nowUTC.Format(time.RFC3339Nano)
	return cur, nil
}

// ReleaseLease drops an unexpired lease matching owner and exact current fencing token
// without committing usage, freeing its budget reservations immediately. Expired leases
// fail closed with ErrStaleFencingToken and must be removed by ReapExpiredLeases.
func (c *Checkpoint) ReleaseLease(req ReleaseRequest, now time.Time) (TaskLease, error) {
	if c == nil {
		return TaskLease{}, errors.New("cannot release lease on nil fleet checkpoint")
	}
	taskID, err := validateReleaseRequest(req)
	if err != nil {
		return TaskLease{}, err
	}
	nowUTC := now.UTC()
	cur, exists := c.Leases[taskID]
	if err := validateActiveLeaseHolder(cur, exists, taskID, req.OwnerID, req.FencingToken, nowUTC, true); err != nil {
		return TaskLease{}, err
	}
	delete(c.Leases, taskID)
	c.UpdatedAt = nowUTC.Format(time.RFC3339Nano)
	return cur, nil
}

func validateBudgetAgainstReservations(ckpt *Checkpoint, now time.Time) error {
	if ckpt == nil {
		return nil
	}
	resRepos, resSteps, resPRs, err := ckpt.sumLeaseReservations("", now)
	if err != nil {
		return err
	}
	if err := checkBoundedSum("max_repos", ckpt.Budget.MaxRepos, ckpt.Usage.ReposMigrated, resRepos, 0); err != nil {
		return fmt.Errorf("configured fleet budget below active lease reservations: %w", err)
	}
	if err := checkBoundedSum("max_steps", ckpt.Budget.MaxSteps, ckpt.Usage.StepsExecuted, resSteps, 0); err != nil {
		return fmt.Errorf("configured fleet budget below active lease reservations: %w", err)
	}
	prBase := ckpt.Usage.PRsOpened
	if resPRs > 0 {
		prBase = ckpt.activePRBudgetUsed()
	}
	if err := checkBoundedSum("max_open_prs", ckpt.Budget.MaxOpenPRs, prBase, resPRs, 0); err != nil {
		return fmt.Errorf("configured fleet budget below active lease reservations: %w", err)
	}
	return nil
}

// withLockedCheckpoint acquires the state-dir advisory lock first, then evaluates nowFn()
// strictly inside the locked critical section so queue wait time never produces stale clocks.
func withLockedCheckpoint(ctx context.Context, stateDir string, createIfMissing bool, defaultBudget *Budget, nowFn func() time.Time, fn func(*Checkpoint, time.Time) error) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultStateDir
	}
	absStateDir, err := filepath.Abs(stateDir)
	if err != nil {
		return fmt.Errorf("resolve state dir: %w", err)
	}
	releaseLock, lockErr := acquireStateDirLock(ctx, absStateDir)
	if lockErr != nil {
		return lockErr
	}
	defer releaseLock()

	now := nowFn().UTC()
	ckpt, loadErr := LoadCheckpoint(absStateDir)
	if loadErr != nil {
		if !createIfMissing || !errors.Is(loadErr, os.ErrNotExist) {
			return loadErr
		}
		var budget Budget
		if defaultBudget != nil {
			if err := defaultBudget.Validate(); err != nil {
				return err
			}
			budget = *defaultBudget
		}
		ckpt = NewCheckpoint("latis-fleet", "", absStateDir, budget, now)
	}
	if err := fn(ckpt, now); err != nil {
		return err
	}
	return ckpt.Save(absStateDir)
}

// ClaimTask acquires a fenced task lease atomically inside stateDir under the fleet checkpoint lock.
// The clock function nowFn (default time.Now when nil) is sampled after acquiring the lock.
// If checkpoint.json does not yet exist, it is initialized cleanly with req.DefaultBudget (if set).
func ClaimTask(ctx context.Context, stateDir string, req ClaimRequest, nowFn func() time.Time) (TaskLease, error) {
	if err := validateClaimRequest(req); err != nil {
		return TaskLease{}, err
	}
	var lease TaskLease
	err := withLockedCheckpoint(ctx, stateDir, true, req.DefaultBudget, nowFn, func(ckpt *Checkpoint, now time.Time) error {
		var claimErr error
		lease, claimErr = ckpt.ClaimTask(req, now)
		return claimErr
	})
	return lease, err
}

// RenewLease extends an unexpired fenced task lease atomically under the fleet checkpoint lock.
func RenewLease(ctx context.Context, stateDir string, req RenewRequest, nowFn func() time.Time) (TaskLease, error) {
	if _, err := validateRenewRequest(req); err != nil {
		return TaskLease{}, err
	}
	var lease TaskLease
	err := withLockedCheckpoint(ctx, stateDir, false, nil, nowFn, func(ckpt *Checkpoint, now time.Time) error {
		var renewErr error
		lease, renewErr = ckpt.RenewLease(req, now)
		return renewErr
	})
	return lease, err
}

// CompleteTask completes an active fenced task lease atomically under the fleet checkpoint lock.
func CompleteTask(ctx context.Context, stateDir string, req CompleteRequest, nowFn func() time.Time) (TaskLease, error) {
	if _, err := validateReconcileRequest(ReconcileRequest{
		TaskID:       req.TaskID,
		RepoID:       req.RepoID,
		StepID:       req.StepID,
		OwnerID:      req.OwnerID,
		FencingToken: req.FencingToken,
		UseReserved:  true,
	}); err != nil {
		return TaskLease{}, err
	}
	var lease TaskLease
	err := withLockedCheckpoint(ctx, stateDir, false, nil, nowFn, func(ckpt *Checkpoint, now time.Time) error {
		var compErr error
		lease, compErr = ckpt.CompleteTask(req, now)
		return compErr
	})
	return lease, err
}

// ReconcileTaskResult verifies the fencing token, releases reservations, and commits usage
// atomically under the fleet checkpoint lock.
func ReconcileTaskResult(ctx context.Context, stateDir string, req ReconcileRequest, nowFn func() time.Time) (TaskLease, error) {
	if _, err := validateReconcileRequest(req); err != nil {
		return TaskLease{}, err
	}
	var lease TaskLease
	err := withLockedCheckpoint(ctx, stateDir, false, nil, nowFn, func(ckpt *Checkpoint, now time.Time) error {
		var recErr error
		lease, recErr = ckpt.ReconcileTaskResult(req, now)
		return recErr
	})
	return lease, err
}

// ReleaseLease releases a matching unexpired fenced task lease atomically under the fleet checkpoint lock.
func ReleaseLease(ctx context.Context, stateDir string, req ReleaseRequest, nowFn func() time.Time) (TaskLease, error) {
	if _, err := validateReleaseRequest(req); err != nil {
		return TaskLease{}, err
	}
	var lease TaskLease
	err := withLockedCheckpoint(ctx, stateDir, false, nil, nowFn, func(ckpt *Checkpoint, now time.Time) error {
		var relErr error
		lease, relErr = ckpt.ReleaseLease(req, now)
		return relErr
	})
	return lease, err
}

// ReapExpiredLeases removes expired leases atomically under the fleet checkpoint lock.
func ReapExpiredLeases(ctx context.Context, stateDir string, nowFn func() time.Time) ([]TaskLease, error) {
	var reaped []TaskLease
	err := withLockedCheckpoint(ctx, stateDir, false, nil, nowFn, func(ckpt *Checkpoint, now time.Time) error {
		reaped = ckpt.ReapExpiredLeases(now)
		return nil
	})
	return reaped, err
}

// LoadActiveLeases loads the confined checkpoint from stateDir and returns unexpired leases at now.
// Missing stateDir or checkpoint.json returns an error wrapping os.ErrNotExist.
func LoadActiveLeases(stateDir string, now time.Time) ([]TaskLease, error) {
	ckpt, err := LoadCheckpoint(stateDir)
	if err != nil {
		return nil, err
	}
	return ckpt.ActiveLeases(now), nil
}
