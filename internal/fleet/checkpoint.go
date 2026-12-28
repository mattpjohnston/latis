package fleet

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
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
		Leases:    map[string]TaskLease{},
	}
}

// LoadCheckpoint reads and validates <stateDir>/checkpoint.json strictly confined within stateDir.
// Missing stateDir or missing checkpoint.json returns an error wrapping os.ErrNotExist.
func LoadCheckpoint(stateDir string) (*Checkpoint, error) {
	if strings.TrimSpace(stateDir) == "" {
		stateDir = DefaultStateDir
	}
	absDir, err := filepath.Abs(stateDir)
	if err != nil {
		return nil, fmt.Errorf("resolve state dir: %w", err)
	}
	ckptDisplayPath := filepath.Join(absDir, checkpointRelPath)

	data, err := readConfinedArtifact(absDir, checkpointRelPath, maxCheckpointBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("fleet checkpoint %s: %w", ckptDisplayPath, os.ErrNotExist)
	}
	if err != nil {
		return nil, fmt.Errorf("read fleet checkpoint %s: %w", ckptDisplayPath, err)
	}

	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil, errors.New("parse fleet checkpoint: checkpoint must be a JSON object")
	}

	var ckpt Checkpoint
	if err := json.Unmarshal(trimmed, &ckpt); err != nil {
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
	if ckpt.Leases == nil {
		ckpt.Leases = map[string]TaskLease{}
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
	for key, lease := range ckpt.Leases {
		if lease.TaskID == "" {
			lease.TaskID = key
			ckpt.Leases[key] = lease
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
	if c.Leases == nil {
		c.Leases = map[string]TaskLease{}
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

func rejectSymlinkComponentsUnderBase(base, target string) error {
	rel, relErr := filepath.Rel(base, target)
	underBase := relErr == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	if !underBase {
		return nil
	}
	cur := base
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		cur = filepath.Join(cur, seg)
		info, statErr := os.Lstat(cur)
		if errors.Is(statErr, os.ErrNotExist) {
			break
		}
		if statErr != nil {
			return fmt.Errorf("stat fleet state ancestor %s: %w", cur, statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("fleet state dir ancestor %s must be a regular directory (symlinks are not allowed)", cur)
		}
		if !info.IsDir() {
			return fmt.Errorf("fleet state dir ancestor %s must be a regular directory", cur)
		}
	}
	return nil
}

func openConfinedRootNoFollow(stateDir string, create bool) (*os.Root, error) {
	if strings.ContainsRune(stateDir, '\x00') {
		return nil, errors.New("fleet state dir must not contain NUL byte")
	}
	raw := strings.TrimSpace(stateDir)
	if raw == "" {
		raw = DefaultStateDir
	}
	absDir, err := filepath.Abs(raw)
	if err != nil {
		return nil, fmt.Errorf("resolve fleet state dir: %w", err)
	}

	// Refuse symlinked components beneath cwd or os.TempDir (avoids false positives on OS prefixes like /var -> /private/var).
	if cwd, cwdErr := os.Getwd(); cwdErr == nil {
		if symErr := rejectSymlinkComponentsUnderBase(cwd, absDir); symErr != nil {
			return nil, symErr
		}
	}
	if tmpBase := filepath.Clean(os.TempDir()); tmpBase != "" {
		if symErr := rejectSymlinkComponentsUnderBase(tmpBase, absDir); symErr != nil {
			return nil, symErr
		}
	}
	if !filepath.IsAbs(raw) {
		cleanRaw := filepath.Clean(raw)
		parts := strings.Split(filepath.ToSlash(cleanRaw), "/")
		cur := ""
		for _, seg := range parts {
			if seg == "" || seg == "." {
				continue
			}
			if cur == "" {
				cur = seg
			} else {
				cur = filepath.Join(cur, seg)
			}
			if seg == ".." {
				continue
			}
			info, statErr := os.Lstat(cur)
			if errors.Is(statErr, os.ErrNotExist) {
				break
			}
			if statErr != nil {
				return nil, fmt.Errorf("stat fleet state dir component %s: %w", cur, statErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return nil, fmt.Errorf("fleet state dir component %s must be a regular directory (symlinks are not allowed)", cur)
			}
		}
	}

	dirInfo, statErr := os.Lstat(absDir)
	if errors.Is(statErr, os.ErrNotExist) {
		if !create {
			return nil, fmt.Errorf("fleet state dir %s: %w", absDir, os.ErrNotExist)
		}
		// Walk upward to the deepest existing ancestor without following symlinks, then create
		// missing segments strictly inside os.OpenRoot(ancestor).
		var missing []string
		anc := absDir
		var ancInfo os.FileInfo
		for {
			parent := filepath.Dir(anc)
			if parent == anc {
				return nil, fmt.Errorf("resolve existing ancestor for fleet state dir %s: %w", absDir, os.ErrNotExist)
			}
			missing = append(missing, filepath.Base(anc))
			anc = parent
			info, lstatErr := os.Lstat(anc)
			if errors.Is(lstatErr, os.ErrNotExist) {
				continue
			}
			if lstatErr != nil {
				return nil, fmt.Errorf("stat fleet state dir ancestor %s: %w", anc, lstatErr)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return nil, fmt.Errorf("fleet state dir ancestor %s must be a regular directory (symlinks are not allowed)", anc)
			}
			ancInfo = info
			break
		}

		ancRoot, openErr := os.OpenRoot(anc)
		if openErr != nil {
			return nil, fmt.Errorf("open fleet state ancestor root %s: %w", anc, openErr)
		}
		ancRootStat, rootStatErr := ancRoot.Stat(".")
		if rootStatErr != nil || !os.SameFile(ancInfo, ancRootStat) {
			_ = ancRoot.Close()
			return nil, fmt.Errorf("fleet state dir ancestor %s changed during open (symlinks are not allowed)", anc)
		}
		cur := ""
		for i := len(missing) - 1; i >= 0; i-- {
			if cur == "" {
				cur = missing[i]
			} else {
				cur = cur + "/" + missing[i]
			}
			if mkErr := ancRoot.Mkdir(cur, 0o750); mkErr != nil {
				if !errors.Is(mkErr, os.ErrExist) {
					_ = ancRoot.Close()
					return nil, fmt.Errorf("create fleet state dir %s: %w", absDir, mkErr)
				}
				subInfo, subErr := ancRoot.Lstat(cur)
				if subErr != nil || !subInfo.IsDir() {
					_ = ancRoot.Close()
					return nil, fmt.Errorf("fleet state dir component %s must be a regular directory (symlinks are not allowed)", cur)
				}
			}
		}
		createdRoot, subOpenErr := ancRoot.OpenRoot(cur)
		_ = ancRoot.Close()
		if subOpenErr != nil {
			return nil, fmt.Errorf("open created fleet state root %s: %w", absDir, subOpenErr)
		}
		return createdRoot, nil
	} else if statErr != nil {
		return nil, fmt.Errorf("stat fleet state dir: %w", statErr)
	}

	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return nil, errors.New("fleet state dir must be a regular directory (symlinks are not allowed)")
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, fmt.Errorf("open fleet state root: %w", err)
	}
	rootStat, err := root.Stat(".")
	if err != nil || !os.SameFile(dirInfo, rootStat) {
		_ = root.Close()
		return nil, errors.New("fleet state dir changed during open (symlinks are not allowed)")
	}
	return root, nil
}

func validateIntermediateDirsNoFollow(root *os.Root, cleanRel string) error {
	dir := path.Dir(cleanRel)
	if dir == "." || dir == "" {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, err := root.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("state subdir %s must be a regular directory (symlinks are not allowed)", cur)
		}
	}
	return nil
}

// readConfinedArtifact reads relPath strictly within stateDir using os.OpenRoot,
// rejecting symlinked roots, symlinked intermediate directories, symlinked/special target files,
// TOCTOU swaps (verified via os.SameFile), and payloads exceeding maxBytes.
func readConfinedArtifact(stateDir, relPath string, maxBytes int64) ([]byte, error) {
	cleanRel, err := validateArtifactRelPath(relPath)
	if err != nil {
		return nil, err
	}
	root, err := openConfinedRootNoFollow(stateDir, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	if dirErr := validateIntermediateDirsNoFollow(root, cleanRel); dirErr != nil {
		return nil, dirErr
	}

	lstatInfo, err := root.Lstat(cleanRel)
	if err != nil {
		return nil, err
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("state artifact %s must be a regular file (symlinks and special files are not allowed)", cleanRel)
	}

	f, err := root.Open(cleanRel)
	if err != nil {
		return nil, fmt.Errorf("open state artifact %s: %w", cleanRel, err)
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat opened state artifact %s: %w", cleanRel, err)
	}
	if !openedInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, openedInfo) {
		return nil, fmt.Errorf("state artifact %s must be a regular file (symlinks and special files are not allowed)", cleanRel)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read state artifact %s: %w", cleanRel, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("state artifact %s exceeds maximum allowed size (%d bytes)", cleanRel, maxBytes)
	}
	return data, nil
}

// writeConfinedArtifact writes relPath atomically inside stateDir using os.OpenRoot,
// rejecting symlinks on any directory component or destination path.
func writeConfinedArtifact(stateDir, relPath string, data []byte) error {
	cleanRel, err := validateArtifactRelPath(relPath)
	if err != nil {
		return err
	}

	root, err := openConfinedRootNoFollow(stateDir, true)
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
					if errors.Is(mkErr, os.ErrExist) {
						info2, statErr2 := root.Lstat(cur)
						if statErr2 != nil {
							return fmt.Errorf("stat state subdir %s: %w", cur, statErr2)
						}
						if info2.Mode()&os.ModeSymlink != 0 || !info2.IsDir() {
							return fmt.Errorf("state subdir %s must be a regular directory (symlinks are not allowed)", cur)
						}
						continue
					}
					return fmt.Errorf("create state subdir %s: %w", cur, mkErr)
				}
			} else if statErr != nil {
				return fmt.Errorf("stat state subdir %s: %w", cur, statErr)
			} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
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

// MigrationInputs extracts the committed migration-input key from a RepoResumeKey.
func (k RepoResumeKey) MigrationInputs() MigrationInputKey {
	return MigrationInputKey{
		RepoPath:       k.RepoPath,
		BaseBranch:     k.BaseBranch,
		BaseBranchSHA:  k.BaseBranchSHA,
		Policy:         k.Policy,
		PolicyDigest:   k.PolicyDigest,
		HeadSHA:        k.HeadSHA,
		TreeSHA:        k.TreeSHA,
		ToolVersion:    k.ToolVersion,
		IncludeTests:   k.IncludeTests,
		UseAuditState:  k.UseAuditState,
		Targets:        canonicalTargetFilters(k.Targets),
		FeedbackHash:   k.FeedbackHash,
		AuditStateHash: k.AuditStateHash,
		ChallengerKey:  k.ChallengerKey,
	}
}

// Matches reports whether two MigrationInputKey values describe the exact same committed
// git base/HEAD state, policy/tool identity, and static plan/remediation inputs.
func (k MigrationInputKey) Matches(other MigrationInputKey) bool {
	if k.RepoPath == "" || k.RepoPath != other.RepoPath {
		return false
	}
	if k.BaseBranch == "" || k.BaseBranch != other.BaseBranch {
		return false
	}
	if k.BaseBranchSHA != other.BaseBranchSHA {
		return false
	}
	if k.Policy == "" || k.Policy != other.Policy {
		return false
	}
	if k.PolicyDigest == "" || k.PolicyDigest != other.PolicyDigest {
		return false
	}
	if k.HeadSHA == "" || k.HeadSHA != other.HeadSHA {
		return false
	}
	if k.TreeSHA == "" || k.TreeSHA != other.TreeSHA {
		return false
	}
	if k.ToolVersion == "" || k.ToolVersion != other.ToolVersion {
		return false
	}
	if k.IncludeTests != other.IncludeTests || k.UseAuditState != other.UseAuditState {
		return false
	}
	if k.FeedbackHash != other.FeedbackHash || k.AuditStateHash != other.AuditStateHash {
		return false
	}
	if k.ChallengerKey != other.ChallengerKey {
		return false
	}
	return slices.Equal(canonicalTargetFilters(k.Targets), canonicalTargetFilters(other.Targets))
}

// MatchesMigrationInputs reports whether two RepoResumeKey values describe the exact same
// committed git base/HEAD state, policy/tool identity, and static plan/remediation inputs.
// Untracked working-tree files do not invalidate committed migration branches built in isolated worktrees.
func (k RepoResumeKey) MatchesMigrationInputs(other RepoResumeKey) bool {
	return k.MigrationInputs().Matches(other.MigrationInputs())
}

// Matches reports whether two RepoResumeKey values describe identical inputs across
// working-tree content, scanning, endpoint discovery/probing, planning, and migration.
func (k RepoResumeKey) Matches(other RepoResumeKey) bool {
	if !k.MatchesMigrationInputs(other) {
		return false
	}
	if k.ContentDigest == "" || k.ContentDigest != other.ContentDigest {
		return false
	}
	if k.ProbeLive && (k.ProbeTimeoutNS != other.ProbeTimeoutNS || k.ProbeVantage != other.ProbeVantage) {
		return false
	}
	return k.SaveAuditState == other.SaveAuditState &&
		k.DiscoverEndpoints == other.DiscoverEndpoints &&
		k.ProbeLive == other.ProbeLive &&
		k.ProbeInsecure == other.ProbeInsecure
}

func canonicalTargetFilters(raw []string) []string {
	norm := normalizeTargetFilters(raw)
	if len(norm) == 0 {
		return nil
	}
	slices.Sort(norm)
	return slices.Compact(norm)
}

// CanSkipRepo reports whether repoID can be safely skipped during a --resume run.
// A repository is only skippable when it previously reached RepoCompleted under the exact
// same clean git tree, policy, options, targets, and tool identity, its confined artifacts
// still exist inside stateDir, and (when migrateEnabled is true) it already completed
// non-dry-run migration or had zero repo steps.
func (c *Checkpoint) CanSkipRepo(repoID, stateDir string, key RepoResumeKey, migrateEnabled bool) bool {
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
	if prev.ResumeKey == nil || !prev.ResumeKey.Matches(key) {
		return false
	}
	if prev.Policy != key.Policy || prev.BaseBranch != key.BaseBranch {
		return false
	}
	if key.HeadSHA == "" || prev.HeadSHA == "" || prev.HeadSHA != key.HeadSHA {
		return false
	}
	if prev.Scan == nil || prev.Scan.CBOMPath == "" || prev.Scan.SARIFPath == "" {
		return false
	}
	if !confinedArtifactMatchesDigest(stateDir, prev.Scan.CBOMPath, prev.Scan.CBOMSHA256) {
		return false
	}
	if !confinedArtifactMatchesDigest(stateDir, prev.Scan.SARIFPath, prev.Scan.SARIFSHA256) {
		return false
	}
	if key.DiscoverEndpoints && prev.Probe == nil {
		return false
	}
	if prev.Probe != nil {
		if prev.Probe.CBOMPath != "" {
			if !confinedArtifactMatchesDigest(stateDir, prev.Probe.CBOMPath, prev.Probe.CBOMSHA256) {
				return false
			}
			if prev.Probe.SARIFPath == "" || !confinedArtifactMatchesDigest(stateDir, prev.Probe.SARIFPath, prev.Probe.SARIFSHA256) {
				return false
			}
		} else if prev.Probe.SARIFPath != "" {
			if !confinedArtifactMatchesDigest(stateDir, prev.Probe.SARIFPath, prev.Probe.SARIFSHA256) {
				return false
			}
		}
	}
	if migrateEnabled && prev.PlanSteps > 0 && prev.Migrate == nil {
		return false
	}
	if migrateEnabled && prev.Migrate != nil && prev.Migrate.DryRun {
		return false
	}
	if prev.Migrate != nil && prev.Migrate.ReportPath != "" {
		if !confinedArtifactMatchesDigest(stateDir, prev.Migrate.ReportPath, prev.Migrate.ReportSHA256) {
			return false
		}
	}
	return true
}

func sha256HexBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func confinedArtifactMatchesDigest(stateDir, relPath, wantSHA256 string) bool {
	want := strings.TrimSpace(wantSHA256)
	if want == "" {
		return false
	}
	cleanRel, err := validateArtifactRelPath(relPath)
	if err != nil {
		return false
	}
	root, err := openConfinedRootNoFollow(stateDir, false)
	if err != nil {
		return false
	}
	defer func() { _ = root.Close() }()
	if dirErr := validateIntermediateDirsNoFollow(root, cleanRel); dirErr != nil {
		return false
	}
	lstatInfo, err := root.Lstat(cleanRel)
	if err != nil || !lstatInfo.Mode().IsRegular() {
		return false
	}
	f, err := root.Open(cleanRel)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil || !fInfo.Mode().IsRegular() || !os.SameFile(lstatInfo, fInfo) {
		return false
	}
	h := sha256.New()
	if _, copyErr := io.Copy(h, f); copyErr != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == want
}

func mergeHistoricalPRs(existing []HistoricalPR, extra []HistoricalPR, activeURL string) []HistoricalPR {
	active := strings.TrimSpace(activeURL)
	byURL := make(map[string]string, len(existing)+len(extra))
	add := func(h HistoricalPR) {
		u := strings.TrimSpace(h.URL)
		if u == "" || u == active {
			return
		}
		b := strings.TrimSpace(h.BaseBranch)
		if cur, ok := byURL[u]; !ok || (cur == "" && b != "") {
			byURL[u] = b
		}
	}
	for _, h := range existing {
		add(h)
	}
	for _, h := range extra {
		add(h)
	}
	if len(byURL) == 0 {
		return nil
	}
	urls := make([]string, 0, len(byURL))
	for u := range byURL {
		urls = append(urls, u)
	}
	sort.Strings(urls)
	out := make([]HistoricalPR, 0, len(urls))
	for _, u := range urls {
		out = append(out, HistoricalPR{URL: u, BaseBranch: byURL[u]})
	}
	return out
}

// UpsertPR records or updates a centrally tracked PR/branch keyed by (repo_id, step_id).
// Returns true if this upsert newly incremented the opened-PR count.
// An already-opened PR is never silently downgraded back to PRStatusLocalBranch.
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
	if pr.Wave < 0 || pr.Wave > 3 {
		return false, fmt.Errorf("invalid PR wave %d (valid: 0..3)", pr.Wave)
	}
	if pr.Pack != "" && !pr.Pack.IsValid() {
		return false, fmt.Errorf("invalid PR pack %q", pr.Pack)
	}
	if pr.Branch != "" {
		if err := validateBranchName(pr.Branch); err != nil {
			return false, err
		}
	}
	if !pr.Status.IsValid() {
		return false, fmt.Errorf("invalid PR status %q", pr.Status)
	}
	pr.Key = PRKey(pr.RepoID, pr.StepID)
	if c.PRs == nil {
		c.PRs = map[string]TrackedPR{}
	}
	if c.Leases == nil {
		c.Leases = map[string]TaskLease{}
	}
	prev, existed := c.PRs[pr.Key]
	if existed && prev.RepoPath != "" && pr.RepoPath != "" && prev.RepoPath != pr.RepoPath {
		if prev.Status == PRStatusOpened {
			return false, fmt.Errorf("tracked PR %q is already opened for repo path %q (cannot reassign to %q; use distinct repo IDs or state directories)", pr.Key, prev.RepoPath, pr.RepoPath)
		}
		if strings.TrimSpace(prev.PendingCreateSHA) != "" {
			return false, fmt.Errorf("tracked PR %q has a pending PR creation for repo path %q (cannot reassign to %q; reconcile or use distinct repo IDs)", pr.Key, prev.RepoPath, pr.RepoPath)
		}
	}
	sameRepoPath := prev.RepoPath == "" || pr.RepoPath == "" || prev.RepoPath == pr.RepoPath
	sameBranch := false
	if existed && !sameRepoPath {
		prevHasRemoteHistory := len(prev.HistoricalPRs) > 0 ||
			strings.TrimSpace(prev.PRURL) != "" ||
			strings.TrimSpace(prev.PriorClosedPRURL) != "" ||
			strings.TrimSpace(prev.OriginCommitSHA) != ""
		if prevHasRemoteHistory {
			originMatches := strings.TrimSpace(pr.OriginRemoteURL) == "" ||
				strings.TrimSpace(prev.OriginRemoteURL) == "" ||
				strings.TrimSpace(pr.OriginRemoteURL) == strings.TrimSpace(prev.OriginRemoteURL)
			if !originMatches {
				return false, fmt.Errorf("tracked PR %q has remote PR history for origin %q on %q (cannot reassign to origin %q on %q; use distinct repo IDs or state directories)",
					pr.Key, prev.OriginRemoteURL, prev.RepoPath, pr.OriginRemoteURL, pr.RepoPath)
			}
			headMatches := pr.Branch == "" || prev.Branch == "" || pr.Branch == prev.Branch
			var extraHist []HistoricalPR
			if prevURL := strings.TrimSpace(prev.PRURL); prevURL != "" && prevURL != strings.TrimSpace(pr.PRURL) {
				extraHist = append(extraHist, HistoricalPR{
					URL:        prevURL,
					BaseBranch: strings.TrimSpace(prev.BaseBranch),
				})
			}
			if priorURL := strings.TrimSpace(prev.PriorClosedPRURL); priorURL != "" && priorURL != strings.TrimSpace(pr.PRURL) {
				extraHist = append(extraHist, HistoricalPR{
					URL:        priorURL,
					BaseBranch: strings.TrimSpace(prev.PriorClosedBaseBranch),
				})
			}
			pr.HistoricalPRs = mergeHistoricalPRs(prev.HistoricalPRs, append(extraHist, pr.HistoricalPRs...), pr.PRURL)
			prevNum := prev.LastRemotePRNum
			if n, ok := parsePRNumber(prev.PRURL); ok && n > prevNum {
				prevNum = n
			}
			if prevNum > pr.LastRemotePRNum {
				pr.LastRemotePRNum = prevNum
			}
			if strings.TrimSpace(pr.OriginRemoteURL) == "" && strings.TrimSpace(prev.OriginRemoteURL) != "" {
				pr.OriginRemoteURL = prev.OriginRemoteURL
			}
			if headMatches && strings.TrimSpace(pr.OriginCommitSHA) == "" {
				if prev.OriginCommitSHA != "" {
					pr.OriginCommitSHA = prev.OriginCommitSHA
				} else if (prev.Status == PRStatusClosed || prev.Status == PRStatusMerged) && prev.CommitSHA != "" {
					pr.OriginCommitSHA = prev.CommitSHA
				}
			}
		}
	}
	if existed && sameRepoPath {
		headMatches := pr.Branch == "" || prev.Branch == "" || pr.Branch == prev.Branch
		baseMatches := pr.BaseBranch == "" || prev.BaseBranch == "" || pr.BaseBranch == prev.BaseBranch
		sameBranch = headMatches && baseMatches

		if pr.RepoPath == "" {
			pr.RepoPath = prev.RepoPath
		}
		if pr.Policy == "" {
			pr.Policy = prev.Policy
		}
		if pr.Pack == "" {
			pr.Pack = prev.Pack
		}
		if pr.BaseCommitSHA == "" {
			pr.BaseCommitSHA = prev.BaseCommitSHA
		}
		if pr.Wave == 0 && prev.Wave > 0 {
			pr.Wave = prev.Wave
		}
		if pr.Branch == "" {
			pr.Branch = prev.Branch
		}
		if pr.BaseBranch == "" {
			pr.BaseBranch = prev.BaseBranch
		}
		originMatches := strings.TrimSpace(pr.OriginRemoteURL) == "" ||
			strings.TrimSpace(prev.OriginRemoteURL) == "" ||
			strings.TrimSpace(pr.OriginRemoteURL) == strings.TrimSpace(prev.OriginRemoteURL)
		if headMatches && originMatches {
			prevNum := prev.LastRemotePRNum
			if n, ok := parsePRNumber(prev.PRURL); ok && n > prevNum {
				prevNum = n
			}
			if prevNum > pr.LastRemotePRNum {
				pr.LastRemotePRNum = prevNum
			}
		}
		if sameBranch {
			if prev.Status == PRStatusOpened && !originMatches {
				return false, fmt.Errorf("cannot overwrite opened PR %q from origin %q with mismatched origin %q", pr.Key, prev.OriginRemoteURL, pr.OriginRemoteURL)
			}
			inheritRemoteMetadata := originMatches && (pr.Status != PRStatusLocalBranch || prev.Status == PRStatusOpened)
			if pr.CommitSHA == "" {
				pr.CommitSHA = prev.CommitSHA
			}
			if inheritRemoteMetadata && pr.OriginCommitSHA == "" {
				if prev.OriginCommitSHA != "" {
					pr.OriginCommitSHA = prev.OriginCommitSHA
				} else if prev.Status == PRStatusOpened && prev.CommitSHA != "" {
					pr.OriginCommitSHA = prev.CommitSHA
				}
			}
			if (inheritRemoteMetadata || (originMatches && strings.TrimSpace(pr.PendingCreateSHA) != "")) && pr.OriginRemoteURL == "" && prev.OriginRemoteURL != "" {
				pr.OriginRemoteURL = prev.OriginRemoteURL
			}
			if pr.VerifiedTreeSHA == "" {
				pr.VerifiedTreeSHA = prev.VerifiedTreeSHA
			}
			if pr.StepScopeDigest == "" && prev.StepScopeDigest != "" &&
				(pr.CommitSHA == "" || pr.CommitSHA == prev.CommitSHA) &&
				(pr.Pack == "" || effectivePack(pr.Pack) == effectivePack(prev.Pack)) {
				pr.StepScopeDigest = prev.StepScopeDigest
			}
			if pr.VerifiedInputs == nil && prev.VerifiedInputs != nil &&
				(pr.CommitSHA == "" || pr.CommitSHA == prev.CommitSHA) &&
				(pr.Pack == "" || effectivePack(pr.Pack) == effectivePack(prev.Pack)) {
				cp := *prev.VerifiedInputs
				pr.VerifiedInputs = &cp
			}
			if inheritRemoteMetadata && pr.PRURL == "" && prev.PRURL != "" {
				pr.PRURL = prev.PRURL
			}
			if prev.Status == PRStatusOpened && pr.Status == PRStatusLocalBranch {
				pr.Status = PRStatusOpened
			}
		}
		if headMatches && originMatches {
			var extraHist []HistoricalPR
			if prevURL := strings.TrimSpace(prev.PRURL); prevURL != "" && prevURL != strings.TrimSpace(pr.PRURL) {
				extraHist = append(extraHist, HistoricalPR{
					URL:        prevURL,
					BaseBranch: strings.TrimSpace(prev.BaseBranch),
				})
			}
			if priorURL := strings.TrimSpace(prev.PriorClosedPRURL); priorURL != "" && priorURL != strings.TrimSpace(pr.PRURL) {
				extraHist = append(extraHist, HistoricalPR{
					URL:        priorURL,
					BaseBranch: strings.TrimSpace(prev.PriorClosedBaseBranch),
				})
			}
			pr.HistoricalPRs = mergeHistoricalPRs(prev.HistoricalPRs, append(extraHist, pr.HistoricalPRs...), pr.PRURL)
		}
	}
	pr.HistoricalPRs = mergeHistoricalPRs(pr.HistoricalPRs, nil, pr.PRURL)
	if pr.Status == PRStatusOpened {
		pr.PendingCreateSHA = ""
		pr.PriorClosedPRURL = ""
		pr.PriorClosedBaseBranch = ""
	}
	if strings.TrimSpace(pr.PendingCreateSHA) == "" {
		pr.PriorClosedPRURL = ""
		pr.PriorClosedBaseBranch = ""
	}
	if n, ok := parsePRNumber(pr.PRURL); ok && n > pr.LastRemotePRNum {
		pr.LastRemotePRNum = n
	}
	if pr.Branch != "" {
		for otherKey, other := range c.PRs {
			if otherKey != pr.Key && other.RepoID == pr.RepoID && other.Branch == pr.Branch {
				return false, fmt.Errorf("tracked PR %q cannot reuse branch %q already tracked by %q", pr.Key, pr.Branch, otherKey)
			}
		}
	}
	if pr.Status == PRStatusOpened && strings.TrimSpace(pr.PRURL) == "" {
		return false, errors.New("tracked PR with status=opened requires non-empty pr_url")
	}
	wasOpened := existed && sameRepoPath && sameBranch && prev.Status == PRStatusOpened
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

// CountActiveBudgetPRs returns the number of tracked PRs currently occupying --max-open-prs
// capacity: both confirmed PRStatusOpened PRs and ambiguous PendingCreateSHA creations awaiting
// remote reconciliation.
func (c *Checkpoint) CountActiveBudgetPRs() int {
	if c == nil {
		return 0
	}
	n := 0
	for _, pr := range c.PRs {
		if pr.Status == PRStatusOpened || strings.TrimSpace(pr.PendingCreateSHA) != "" {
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
	return c.buildReportForRepos(resumed, migrateEnabled, dryRun, elapsedMS, nil)
}

func (c *Checkpoint) buildReportForRepos(resumed, migrateEnabled, dryRun bool, elapsedMS float64, activeIDs map[string]bool) *Report {
	allRepos := c.SortedRepos()
	repos := allRepos
	if len(activeIDs) > 0 {
		repos = make([]RepoCheckpoint, 0, len(activeIDs))
		for _, r := range allRepos {
			if activeIDs[r.RepoID] {
				repos = append(repos, r)
			}
		}
	}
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
		case RepoAwaitingRollout:
			sum.AwaitingRollout++
		case RepoRuntimeVerified:
			sum.RuntimeVerified++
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
	if c.Rollup != nil && c.Rollup.Summary != nil && c.Rollup.Summary.TotalAssets > 0 {
		sum.EstateReadinessAvailable = true
		sum.EstateReadinessPct = c.Rollup.Summary.ReadinessPct
	} else {
		sum.EstateReadinessAvailable = false
		sum.EstateReadinessPct = 0.0
	}

	return &Report{
		FleetName:      c.FleetName,
		StateDir:       c.StateDir,
		Policy:         c.Policy,
		Pack:           c.Pack,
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
