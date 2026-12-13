package fleet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	checkpointRelPath  = "checkpoint.json"
	maxCheckpointBytes = 32 * 1024 * 1024
)

// NewCheckpoint returns an initialized empty Checkpoint.
func NewCheckpoint(fleetName, policyName, stateDir string, budget Budget, now time.Time) *Checkpoint {
	ts := now.UTC().Format(time.RFC3339)
	return &Checkpoint{
		Version:   CheckpointVersion,
		FleetName: fleetName,
		Policy:    policyName,
		StateDir:  stateDir,
		CreatedAt: ts,
		UpdatedAt: ts,
		Budget:    budget,
		Repos:     map[string]RepoCheckpoint{},
		PRs:       map[string]TrackedPR{},
	}
}

// LoadCheckpoint reads and validates <stateDir>/checkpoint.json strictly confined within stateDir.
// Missing stateDir or missing checkpoint.json returns (nil, os.ErrNotExist).
func LoadCheckpoint(stateDir string) (*Checkpoint, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultStateDir
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state dir: %w", err)
	}
	dirInfo, err := os.Lstat(absDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("stat fleet state dir: %w", err)
	}
	if !dirInfo.IsDir() {
		return nil, errors.New("fleet state dir must be a regular directory (symlinks are not allowed)")
	}

	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, fmt.Errorf("open fleet state root: %w", err)
	}
	defer func() { _ = root.Close() }()

	fileInfo, err := root.Lstat(checkpointRelPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("stat fleet checkpoint: %w", err)
	}
	if !fileInfo.Mode().IsRegular() {
		return nil, errors.New("checkpoint.json must be a regular file (symlinks and special files are not allowed)")
	}

	f, err := root.Open(checkpointRelPath)
	if err != nil {
		return nil, fmt.Errorf("open fleet checkpoint: %w", err)
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened fleet checkpoint: %w", err)
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, errors.New("checkpoint.json must be a regular file (symlinks and special files are not allowed)")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read fleet checkpoint: %w", err)
	}
	if len(data) > maxCheckpointBytes {
		return nil, fmt.Errorf("fleet checkpoint exceeds maximum allowed size (%d bytes)", maxCheckpointBytes)
	}

	var ckpt Checkpoint
	if err := json.Unmarshal(data, &ckpt); err != nil {
		return nil, fmt.Errorf("parse fleet checkpoint: %w", err)
	}
	if ckpt.Version == "" {
		ckpt.Version = CheckpointVersion
	} else if ckpt.Version != CheckpointVersion {
		return nil, fmt.Errorf("unsupported fleet checkpoint version %q (supported: %q)", ckpt.Version, CheckpointVersion)
	}
	if ckpt.Repos == nil {
		ckpt.Repos = map[string]RepoCheckpoint{}
	}
	if ckpt.PRs == nil {
		ckpt.PRs = map[string]TrackedPR{}
	}
	for id, rc := range ckpt.Repos {
		if rc.RepoID == "" {
			rc.RepoID = id
			ckpt.Repos[id] = rc
		}
	}
	for key, pr := range ckpt.PRs {
		if pr.Key == "" {
			pr.Key = key
			ckpt.PRs[key] = pr
		}
	}
	if err := ckpt.ValidateInvariants(); err != nil {
		return nil, err
	}
	return &ckpt, nil
}

// Save validates invariants and writes checkpoint.json atomically inside stateDir.
func (c *Checkpoint) Save(stateDir string) error {
	if c == nil {
		return errors.New("cannot save nil fleet checkpoint")
	}
	if c.Version == "" {
		c.Version = CheckpointVersion
	}
	if c.Repos == nil {
		c.Repos = map[string]RepoCheckpoint{}
	}
	if c.PRs == nil {
		c.PRs = map[string]TrackedPR{}
	}
	if err := c.ValidateInvariants(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal fleet checkpoint: %w", err)
	}
	b = append(b, '\n')
	return writeConfinedArtifact(stateDir, checkpointRelPath, b)
}

func openConfinedStateRoot(stateDir string) (*os.Root, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultStateDir
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve fleet state dir: %w", err)
	}
	if info, statErr := os.Lstat(absDir); errors.Is(statErr, os.ErrNotExist) {
		if mkErr := os.MkdirAll(absDir, 0o750); mkErr != nil {
			return nil, fmt.Errorf("create fleet state dir %s: %w", absDir, mkErr)
		}
	} else if statErr != nil {
		return nil, fmt.Errorf("stat fleet state dir: %w", statErr)
	} else if !info.IsDir() {
		return nil, errors.New("fleet state dir must be a regular directory (symlinks are not allowed)")
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, fmt.Errorf("open fleet state root: %w", err)
	}
	return root, nil
}

// writeConfinedArtifact writes relPath atomically inside stateDir using os.OpenRoot,
// rejecting symlinks on any directory component or destination path.
func writeConfinedArtifact(stateDir, relPath string, data []byte) error {
	cleanRel := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")), "./")
	if cleanRel == "" || cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "../") {
		return fmt.Errorf("invalid state artifact path %q", relPath)
	}

	root, err := openConfinedStateRoot(stateDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	// Ensure parent directories inside root exist and are regular directories (never symlinks).
	dir := path.Dir(cleanRel)
	if dir != "." && dir != "" {
		parts := strings.Split(dir, "/")
		cur := ""
		for _, part := range parts {
			if cur == "" {
				cur = part
			} else {
				cur = cur + "/" + part
			}
			if info, statErr := root.Lstat(cur); errors.Is(statErr, os.ErrNotExist) {
				if mkErr := root.Mkdir(cur, 0o750); mkErr != nil {
					return fmt.Errorf("create state subdir %s: %w", cur, mkErr)
				}
			} else if statErr != nil {
				return fmt.Errorf("stat state subdir %s: %w", cur, statErr)
			} else if !info.IsDir() {
				return fmt.Errorf("state subdir %s must be a regular directory (symlinks are not allowed)", cur)
			}
		}
	}

	if info, statErr := root.Lstat(cleanRel); statErr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("state artifact %s must be a regular file (symlinks are not allowed)", cleanRel)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("stat state artifact %s: %w", cleanRel, statErr)
	}

	var randBytes [8]byte
	if _, randErr := rand.Read(randBytes[:]); randErr != nil {
		return fmt.Errorf("generate temp filename: %w", randErr)
	}
	tmpRel := path.Join(dir, "."+path.Base(cleanRel)+"-"+hex.EncodeToString(randBytes[:])+".tmp")
	tmpFile, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create temp state artifact: %w", err)
	}
	success := false
	defer func() {
		if !success {
			_ = root.Remove(tmpRel)
		}
	}()
	if _, writeErr := tmpFile.Write(data); writeErr != nil {
		_ = tmpFile.Close()
		return writeErr
	}
	if chmodErr := tmpFile.Chmod(0o600); chmodErr != nil {
		_ = tmpFile.Close()
		return chmodErr
	}
	if syncErr := tmpFile.Sync(); syncErr != nil {
		_ = tmpFile.Close()
		return syncErr
	}
	if closeErr := tmpFile.Close(); closeErr != nil {
		return closeErr
	}
	if renameErr := root.Rename(tmpRel, cleanRel); renameErr != nil {
		return renameErr
	}
	success = true
	return nil
}

// CanSkipRepo reports whether repoID can be safely skipped during a --resume run.
// A repository is only skippable when it previously reached RepoCompleted under the exact
// same git HEAD SHA and policy profile, its CBOM artifact still exists inside stateDir,
// and (when migrateEnabled is true) it already completed migration or had zero repo steps.
func (c *Checkpoint) CanSkipRepo(repoID, headSHA, policyName, stateDir string, migrateEnabled bool) bool {
	if c == nil || len(c.Repos) == 0 {
		return false
	}
	prev, ok := c.Repos[repoID]
	if !ok {
		return false
	}
	if prev.Status != RepoCompleted {
		return false
	}
	if prev.Policy != policyName {
		return false
	}
	// Require matching non-empty git HEAD SHA so uncommitted or moved checkouts always rescan.
	if headSHA == "" || prev.HeadSHA == "" || prev.HeadSHA != headSHA {
		return false
	}
	if prev.Scan == nil || prev.Scan.CBOMPath == "" {
		return false
	}
	if !confinedArtifactExists(stateDir, prev.Scan.CBOMPath) {
		return false
	}
	if migrateEnabled && prev.PlanSteps > 0 && prev.Migrate == nil {
		return false
	}
	if migrateEnabled && prev.Migrate != nil && prev.Migrate.DryRun {
		return false
	}
	return true
}

func confinedArtifactExists(stateDir, relPath string) bool {
	cleanRel := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relPath), "\\", "/")), "./")
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "/") || strings.HasPrefix(cleanRel, "..") {
		return false
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return false
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(cleanRel)
	return err == nil && info.Mode().IsRegular()
}

// UpsertPR records or updates a centrally tracked PR/branch keyed by (repo_id, step_id).
// Returns true if this upsert newly incremented the opened-PR count.
func (c *Checkpoint) UpsertPR(pr TrackedPR) (newlyOpened bool, err error) {
	if c == nil {
		return false, errors.New("cannot upsert PR on nil fleet checkpoint")
	}
	if err := ValidateRepoID(pr.RepoID); err != nil {
		return false, err
	}
	pr.StepID = strings.TrimSpace(pr.StepID)
	if pr.StepID == "" {
		return false, errors.New("tracked PR step_id is required")
	}
	if !pr.Status.IsValid() {
		return false, fmt.Errorf("invalid PR status %q", pr.Status)
	}
	if pr.Status == PRStatusOpened && strings.TrimSpace(pr.PRURL) == "" {
		return false, errors.New("tracked PR with status=opened requires non-empty pr_url")
	}
	pr.Key = PRKey(pr.RepoID, pr.StepID)
	if c.PRs == nil {
		c.PRs = map[string]TrackedPR{}
	}
	prev, existed := c.PRs[pr.Key]
	if existed && pr.PRURL == "" && prev.PRURL != "" {
		pr.PRURL = prev.PRURL
	}
	wasOpened := existed && prev.Status == PRStatusOpened
	c.PRs[pr.Key] = pr
	return pr.Status == PRStatusOpened && !wasOpened, nil
}

// CountOpenedPRs returns the number of centrally tracked PRs currently in PRStatusOpened.
func (c *Checkpoint) CountOpenedPRs() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, pr := range c.PRs {
		if pr.Status == PRStatusOpened {
			n++
		}
	}
	return n
}

// SortedRepos returns all repository checkpoints in deterministic RepoID order.
func (c *Checkpoint) SortedRepos() []RepoCheckpoint {
	if c == nil || len(c.Repos) == 0 {
		return []RepoCheckpoint{}
	}
	out := make([]RepoCheckpoint, 0, len(c.Repos))
	for _, rc := range c.Repos {
		out = append(out, rc)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].RepoID < out[j].RepoID
	})
	return out
}

// SortedPRs returns centrally tracked PRs filtered by status ("" or "all" returns all) in deterministic order.
func (c *Checkpoint) SortedPRs(statusFilter string) []TrackedPR {
	if c == nil || len(c.PRs) == 0 {
		return []TrackedPR{}
	}
	filter := strings.ToLower(strings.TrimSpace(statusFilter))
	out := make([]TrackedPR, 0, len(c.PRs))
	for _, pr := range c.PRs {
		if filter != "" && filter != "all" && string(pr.Status) != filter {
			continue
		}
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RepoID != out[j].RepoID {
			return out[i].RepoID < out[j].RepoID
		}
		if out[i].Wave != out[j].Wave {
			return out[i].Wave < out[j].Wave
		}
		return out[i].StepID < out[j].StepID
	})
	return out
}

// BuildReport projects a Checkpoint into a deterministic CLI/JSON Report.
func (c *Checkpoint) BuildReport(resumed, migrateEnabled, dryRun bool, elapsedMS float64) *Report {
	repos := c.SortedRepos()
	prs := c.SortedPRs("")
	var sum Summary
	sum.TotalRepos = len(repos)
	for _, r := range repos {
		switch r.Status {
		case RepoCompleted:
			sum.Completed++
		case RepoBudgetDeferred:
			sum.BudgetDeferred++
		case RepoPlateau:
			sum.Plateau++
		case RepoFailed:
			sum.Failed++
		case RepoPending:
			sum.Pending++
		}
		if r.ResumedFromCache {
			sum.Resumed++
		}
		if r.Scan != nil {
			sum.TotalFindings += r.Scan.ActiveFindings
			sum.ErrorFindings += r.Scan.ErrorFindings
		}
		if r.Probe != nil {
			sum.EndpointsDiscovered += r.Probe.EndpointsDiscovered
		}
	}
	sum.TotalTrackedPRs = len(prs)
	for _, pr := range prs {
		switch pr.Status {
		case PRStatusOpened:
			sum.OpenedPRs++
		case PRStatusLocalBranch:
			sum.LocalBranches++
		case PRStatusMerged:
			sum.MergedPRs++
		case PRStatusClosed:
			sum.ClosedPRs++
		}
	}
	if c.Rollup != nil && c.Rollup.Summary != nil {
		sum.EstateReadinessPct = c.Rollup.Summary.ReadinessPct
	} else {
		sum.EstateReadinessPct = 100.0
	}

	return &Report{
		FleetName:      c.FleetName,
		StateDir:       c.StateDir,
		Policy:         c.Policy,
		Resumed:        resumed,
		MigrateEnabled: migrateEnabled,
		DryRun:         dryRun,
		Budget:         c.Budget,
		Usage:          c.Usage,
		Summary:        sum,
		Repos:          repos,
		PRs:            prs,
		Rollup:         c.Rollup,
		ElapsedMS:      elapsedMS,
	}
}
