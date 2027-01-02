package scanner

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// MaxFileBytes is the maximum regular file size read by static repository and diff scans.
const MaxFileBytes = 2 * 1024 * 1024

const maxScanWorkers = 8

func defaultScanWorkers() int {
	return clampScanWorkers(runtime.GOMAXPROCS(0))
}

func clampScanWorkers(procs int) int {
	if procs < 1 {
		return 1
	}
	return min(procs, maxScanWorkers)
}

var (
	skipDirs = map[string]bool{
		".git": true, "node_modules": true, "vendor": true, ".venv": true,
		"dist": true, "build": true, "target": true, ".latis": true, ".latis-fleet": true,
	}
	reExempt       = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:\s*(.+)`)
	reExemptMarker = regexp.MustCompile(`(?i)(?:pqc|latis)-exempt\s*:`)
)

// IsIgnoredPath reports whether rel lies under any directory skipped by ScanRepo
// (.git, node_modules, vendor, .venv, dist, build, target, .latis).
func IsIgnoredPath(rel string) bool {
	cleaned := strings.TrimPrefix(filepath.ToSlash(rel), "./")
	for _, seg := range strings.Split(cleaned, "/") {
		if skipDirs[seg] {
			return true
		}
	}
	return false
}

// IsIgnoredPathForPack reports whether rel lies in a skipped directory for pack.
// When pack includes model.PackAgentSec, exact ".latis/agent-policy.json" is kept in scope.
func IsIgnoredPathForPack(rel string, pack model.PackID) bool {
	cleaned := path.Clean(strings.TrimPrefix(filepath.ToSlash(rel), "./"))
	if pack.Includes(model.PackAgentSec) && cleaned == agentpolicy.DefaultRelPath {
		return false
	}
	return IsIgnoredPath(rel)
}

// HasExemptionMarker reports whether line contains any inline Latis/PQC exemption marker,
// including bare markers without a note.
func HasExemptionMarker(line string) bool {
	return reExemptMarker.MatchString(line)
}

// NeutralizeExemptionMarkers rewrites inline Latis/PQC exemption markers in data so callers can
// re-evaluate underlying findings without altering line numbers.
func NeutralizeExemptionMarkers(data []byte) ([]byte, bool) {
	if !reExemptMarker.Match(data) {
		return data, false
	}
	return reExemptMarker.ReplaceAll(data, []byte("latis-exempt-checked:")), true
}

// ScanOptions configures optional audit-state coverage ledger reuse and persistence.
type ScanOptions struct {
	UseAuditState  bool
	SaveAuditState bool
}

// ScanRepo reads a repository through a symlink-confined os.Root and evaluates PQC posture.
func ScanRepo(ctx context.Context, repoRoot string, pol policy.Policy) (*model.ScanResult, error) {
	return ScanRepoWithOptions(ctx, repoRoot, pol, ScanOptions{})
}

// ScanRepoWithOptions reads a repository through a symlink-confined os.Root and evaluates PQC posture,
// optionally reusing and/or updating the .latis/audit-state.json coverage ledger.
func ScanRepoWithOptions(ctx context.Context, repoRoot string, pol policy.Policy, opts ScanOptions) (*model.ScanResult, error) {
	return scanRepoWithOptionsWorkers(ctx, repoRoot, pol, opts, defaultScanWorkers())
}

func scanRepoWithOptionsWorkers(ctx context.Context, repoRoot string, pol policy.Policy, opts ScanOptions, workers int) (*model.ScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if pol.Pack != "" && !pol.Pack.IsValid() {
		return nil, fmt.Errorf("unknown rule pack %q (valid: %s, %s, %s, %s, %s)", pol.Pack, model.PackPQC, model.PackHardening, model.PackAgentSec, model.PackSupplyChain, model.PackAll)
	}
	start := time.Now()
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	// Resolve symlinks on the repository root itself so symlinked checkouts and
	// deploy links are walked while symlinks inside the tree remain skipped/confined.
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}

	ledger, err := policy.LoadFeedback(resolvedRoot)
	if err != nil {
		return nil, err
	}

	auditLedger, err := policy.LoadAuditState(resolvedRoot)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	files := map[string][]byte{}
	var sizeSkippedPaths []string
	nonRegularSkipped := 0
	walkErr := filepath.WalkDir(resolvedRoot, func(walkPath string, d fs.DirEntry, inErr error) error {
		if inErr != nil {
			return inErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if d.IsDir() {
			if walkPath != resolvedRoot && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.Type().IsRegular() {
			nonRegularSkipped++
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		rel, relErr := filepath.Rel(resolvedRoot, walkPath)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)
		if !ShouldScanPathForPolicy(relSlash, pol) {
			return nil
		}
		if info.Size() > MaxFileBytes {
			sizeSkippedPaths = append(sizeSkippedPaths, relSlash)
			return nil
		}
		data, readErr := root.ReadFile(rel)
		if readErr != nil {
			return readErr
		}
		files[relSlash] = data
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	if pol.IncludesPack(model.PackAgentSec) {
		if dirInfo, dirErr := root.Lstat(".latis"); dirErr == nil && dirInfo.Mode()&os.ModeSymlink == 0 && dirInfo.IsDir() {
			if info, statErr := root.Lstat(agentpolicy.DefaultRelPath); statErr == nil && info.Mode()&os.ModeSymlink == 0 {
				switch {
				case !info.Mode().IsRegular():
					nonRegularSkipped++
				case info.Size() > MaxFileBytes:
					sizeSkippedPaths = append(sizeSkippedPaths, agentpolicy.DefaultRelPath)
				default:
					data, readErr := root.ReadFile(agentpolicy.DefaultRelPath)
					if readErr != nil {
						return nil, readErr
					}
					files[agentpolicy.DefaultRelPath] = data
				}
			}
		}
	}

	now := time.Now().UTC()
	res, fileRecords, evalErr := evaluateFilesWithAuditState(ctx, absRoot, files, pol, ledger, auditLedger, opts, now, NewRootSSHTree(resolvedRoot), workers)
	if evalErr != nil {
		return nil, evalErr
	}
	res.SizeSkipped, res.SizeSkippedFiles = model.CapDisclosedPaths(sizeSkippedPaths)
	res.NonRegularSkipped = nonRegularSkipped
	res.CommitSHA = gitHeadSHA(ctx, resolvedRoot)
	res.WorkingTreeDirty = gitWorkingTreeDirty(ctx, resolvedRoot)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	policy.AssignOccurrenceIDs(res.CommitSHA, res.ActiveFindings)

	if opts.SaveAuditState {
		agentPolicyStillOnDisk := false
		if !pol.IncludesPack(model.PackAgentSec) {
			if dirInfo, dirErr := root.Lstat(".latis"); dirErr == nil && dirInfo.Mode()&os.ModeSymlink == 0 && dirInfo.IsDir() {
				if info, statErr := root.Lstat(agentpolicy.DefaultRelPath); statErr == nil && info.Mode().IsRegular() {
					agentPolicyStillOnDisk = true
				}
			}
		}
		scannedFiles := make(map[string]bool, len(fileRecords))
		for _, rec := range fileRecords {
			scannedFiles[rec.File] = true
		}
		activeFPs := make(map[model.Fingerprint]bool, len(res.ActiveFindings))
		for _, f := range res.ActiveFindings {
			activeFPs[f.Fingerprint] = true
		}
		enabledRules := enabledRuleIDSet(pol)
		skippedSet := make(map[string]bool, len(sizeSkippedPaths))
		for _, sp := range sizeSkippedPaths {
			skippedSet[path.Clean(strings.TrimPrefix(filepath.ToSlash(sp), "./"))] = true
		}

		if _, updateErr := policy.UpdateAuditStateContext(ctx, resolvedRoot, func(latest *policy.AuditStateLedger) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			for rel := range latest.Files {
				if _, ok := files[rel]; !ok {
					if !pol.IncludesPack(model.PackSupplyChain) && supplyChainOnlyPath(rel) {
						continue
					}
					if rel == agentpolicy.DefaultRelPath && agentPolicyStillOnDisk {
						continue
					}
					if skippedSet[rel] {
						continue
					}
					delete(latest.Files, rel)
				}
			}
			for _, rec := range fileRecords {
				if recErr := latest.RecordFile(rec); recErr != nil {
					return recErr
				}
			}
			for fp, existing := range latest.Findings {
				if policy.IsLiveWireFileRef(existing.File) || activeFPs[fp] {
					continue
				}
				if existing.EvidenceSource != model.EvidenceStatic || existing.Status != model.AuditNeedsValidation || existing.IsManualAssertion() {
					continue
				}
				normFile := path.Clean(strings.TrimPrefix(filepath.ToSlash(existing.File), "./"))
				if _, ok := files[normFile]; !ok {
					if !pol.IncludesPack(model.PackSupplyChain) && supplyChainOnlyPath(normFile) {
						continue
					}
					if normFile == agentpolicy.DefaultRelPath && agentPolicyStillOnDisk {
						continue
					}
					if skippedSet[normFile] {
						continue
					}
					if normFile != "" && normFile != "." {
						delete(latest.Findings, fp)
					}
					continue
				}
				if scannedFiles[normFile] && enabledRules[existing.RuleID] {
					delete(latest.Findings, fp)
				}
			}
			staticFindings := make([]model.Finding, 0, len(res.ActiveFindings))
			for _, f := range res.ActiveFindings {
				if existing, ok := latest.LookupFinding(f.Fingerprint); ok &&
					(existing.EvidenceSource != model.EvidenceStatic || existing.Status != model.AuditNeedsValidation || existing.IsManualAssertion()) {
					continue
				}
				f.AuditStatus = ""
				f.EvidenceSource = ""
				staticFindings = append(staticFindings, f)
			}
			latest.RecordFindings(staticFindings, pol.AuditScopeKey(), res.CommitSHA, now)
			if err := ctx.Err(); err != nil {
				return err
			}
			return nil
		}); updateErr != nil {
			return nil, updateErr
		}
	}

	res.ElapsedMS = float64(time.Since(start).Microseconds()) / 1000.0
	return res, nil
}

// EvaluateFiles is the pure core engine over an in-memory file map with no filesystem or git I/O.
func EvaluateFiles(repoLabel string, files map[string][]byte, pol policy.Policy, ledger *policy.FeedbackLedger, now time.Time) *model.ScanResult {
	res, _, _ := evaluateFilesWithAuditState(context.Background(), repoLabel, files, pol, ledger, nil, ScanOptions{}, now, NewMapSSHTree(files), defaultScanWorkers())
	return res
}

type scannedFileMeta struct {
	rel                 string
	sha256              string
	rawFindingCount     int
	assetCount          int
	hasCrossFileSignals bool
	hasParseError       bool
}

type fileScanJob struct {
	rel                 string
	data                []byte
	sha256              string
	sshPath             bool
	hasHardeningCross   bool
	hasSupplyChainCross bool
}

type fileScanOutput struct {
	posture        model.FilePosture
	certsInspected int
	assets         []model.Asset
}

func runFileScanJobs(
	ctx context.Context,
	jobs []fileScanJob,
	pol policy.Policy,
	sshTree SSHFileTree,
	wafIdx *hardeningWAFIndex,
	actionsLock *actionsLockIndex,
	workers int,
) ([]fileScanOutput, error) {
	if len(jobs) == 0 {
		return nil, ctx.Err()
	}
	outputs := make([]fileScanOutput, len(jobs))
	if workers <= 1 || len(jobs) == 1 {
		for i, job := range jobs {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			var fileAssets []model.Asset
			fp, cCount := scanFileBytesWithContext(job.rel, job.data, pol, &fileAssets, sshTree, wafIdx, actionsLock)
			outputs[i] = fileScanOutput{
				posture:        fp,
				certsInspected: cCount,
				assets:         fileAssets,
			}
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return outputs, nil
	}

	poolSize := min(workers, len(jobs))
	var next atomic.Int64
	var wg sync.WaitGroup
	wg.Add(poolSize)
	for range poolSize {
		go func() {
			defer wg.Done()
			for {
				if ctx.Err() != nil {
					return
				}
				raw := next.Add(1) - 1
				if raw >= int64(len(jobs)) {
					return
				}
				idx := int(raw)
				job := jobs[idx]
				var fileAssets []model.Asset
				fp, cCount := scanFileBytesWithContext(job.rel, job.data, pol, &fileAssets, sshTree, wafIdx, actionsLock)
				outputs[idx] = fileScanOutput{
					posture:        fp,
					certsInspected: cCount,
					assets:         fileAssets,
				}
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return outputs, nil
}

func evaluateFilesWithAuditState(
	ctx context.Context,
	repoLabel string,
	files map[string][]byte,
	pol policy.Policy,
	ledger *policy.FeedbackLedger,
	auditLedger *policy.AuditStateLedger,
	opts ScanOptions,
	now time.Time,
	sshTree SSHFileTree,
	workers int,
) (*model.ScanResult, []policy.AuditedFileRecord, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if workers <= 0 {
		workers = defaultScanWorkers()
	}

	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	policyName := string(pol.Profile)
	auditScope := pol.AuditScopeKey()
	pack := pol.EffectivePack()
	runPQC := pol.IncludesPack(model.PackPQC)
	runHardening := pol.IncludesPack(model.PackHardening)
	runAgentSec := pol.IncludesPack(model.PackAgentSec)
	runSupplyChain := pol.IncludesPack(model.PackSupplyChain)

	var wafIdx *hardeningWAFIndex
	if runHardening {
		var wafErr error
		wafIdx, wafErr = collectRepoWAFAssociations(ctx, files)
		if wafErr != nil {
			return nil, nil, wafErr
		}
	}
	var actionsLock *actionsLockIndex
	if runSupplyChain {
		actionsLock = loadActionsLockFromFiles(files)
	}

	// Stage 1: evaluate audit-state skip eligibility serially before spawning workers
	// so ledger reads stay serialized and job order matches sorted paths.
	jobs := make([]fileScanJob, 0, len(paths))
	auditSkipped := 0
	for _, rel := range paths {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		data := files[rel]
		var sha string
		if opts.UseAuditState || opts.SaveAuditState {
			sha = policy.ContentSHA256(data)
		}
		sshPath := isSSHConfigPath(rel)
		hasHardeningCross := runHardening && wafIdx.fileHasCrossSignal(rel)
		hasSupplyChainCross := runSupplyChain && (isCIWorkflowPath(rel) || IsActionsLockPath(rel))
		if opts.UseAuditState && !sshPath && !hasHardeningCross && !hasSupplyChainCross && auditLedger.CanSkipCleanFile(rel, sha, auditScope) {
			auditSkipped++
			continue
		}
		jobs = append(jobs, fileScanJob{
			rel:                 rel,
			data:                data,
			sha256:              sha,
			sshPath:             sshPath,
			hasHardeningCross:   hasHardeningCross,
			hasSupplyChainCross: hasSupplyChainCross,
		})
	}

	// Stage 2: scan each file into a pre-sized slice indexed by sorted path order.
	outputs, runErr := runFileScanJobs(ctx, jobs, pol, sshTree, wafIdx, actionsLock, workers)
	if runErr != nil {
		return nil, nil, runErr
	}

	// Stage 3: aggregate per-file outputs in sorted path order so all downstream
	// findings, assets, cross-file checks, and audit records match sequential execution.
	var (
		certsInspected  int
		postures        = make([]model.FilePosture, 0, len(jobs))
		assets          = []model.Asset{}
		allFindings     = []model.Finding{}
		parseErrorPaths []string
		scannedMeta     []scannedFileMeta
	)
	if opts.SaveAuditState {
		scannedMeta = make([]scannedFileMeta, 0, len(jobs))
	}
	for i, job := range jobs {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		out := outputs[i]
		certsInspected += out.certsInspected
		postures = append(postures, out.posture)
		relIsTest := isTestPath(job.rel)
		for _, a := range out.assets {
			if relIsTest || isTestPath(a.File) {
				if !pol.FlagTestFiles {
					continue
				}
				a.IsTest = true
			}
			assets = append(assets, a)
		}
		allFindings = append(allFindings, out.posture.Findings...)
		if out.posture.HasParseError && (!relIsTest || pol.FlagTestFiles) {
			parseErrorPaths = append(parseErrorPaths, job.rel)
		}

		if opts.SaveAuditState {
			scannedMeta = append(scannedMeta, scannedFileMeta{
				rel:                 job.rel,
				sha256:              job.sha256,
				rawFindingCount:     len(out.posture.Findings),
				assetCount:          len(out.assets),
				hasCrossFileSignals: out.posture.Needs != 0 || out.posture.Pins != 0 || out.posture.SSH.HasInclude || job.sshPath || job.hasHardeningCross || job.hasSupplyChainCross,
				hasParseError:       out.posture.HasParseError,
			})
		}
	}

	if runPQC {
		allFindings = append(allFindings, CheckCrossFileCompat(postures)...)
	}

	type findingKey struct {
		rule model.RuleID
		file string
		line int
		fp   model.Fingerprint
	}
	seenFinding := make(map[findingKey]bool, len(allFindings))
	active := []model.Finding{}
	activeByFile := map[string]int{}
	activeHardeningByFile := map[string]int{}
	hardeningRules := hardeningRuleIDSet()
	agentSecRules := agentSecRuleIDSet()
	var (
		exemptedCount  int
		testSuppressed int
		feedbackMuted  int
		expiredWaivers int
	)
	for _, f := range allFindings {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if !runAgentSec && agentSecRules[f.RuleID] {
			continue
		}
		fk := findingKey{rule: f.RuleID, file: f.File, line: f.Line, fp: f.Fingerprint}
		if seenFinding[fk] {
			continue
		}
		seenFinding[fk] = true
		if f.Exempted {
			exemptedCount++
			continue
		}
		if f.IsTest && !pol.FlagTestFiles {
			testSuppressed++
			continue
		}
		if fb, ok := ledger.Lookup(f.Fingerprint, now); ok {
			f.Feedback = fb.Status
			if fb.Status == model.FeedbackFalsePos || fb.Status == model.FeedbackUnimportant {
				feedbackMuted++
				continue
			}
		} else if expDate, expired := ledger.LookupExpiredWaiver(f.Fingerprint, now); expired {
			f.ExpiredWaiverDate = expDate
			expiredWaivers++
		}
		auditLedger.ApplyFindingState(&f)
		activeByFile[f.File]++
		if hardeningRules[f.RuleID] {
			activeHardeningByFile[f.File]++
		}
		active = append(active, f)
	}

	sort.Slice(active, func(i, j int) bool {
		if active[i].File != active[j].File {
			return active[i].File < active[j].File
		}
		if active[i].Line != active[j].Line {
			return active[i].Line < active[j].Line
		}
		return active[i].RuleID < active[j].RuleID
	})
	assetIdxByRef := make(map[string]int, len(assets))
	dedupAssets := make([]model.Asset, 0, len(assets))
	for _, a := range assets {
		if idx, exists := assetIdxByRef[a.BomRef]; exists {
			if assetPostureSeverityRank(a.Posture) > assetPostureSeverityRank(dedupAssets[idx].Posture) {
				dedupAssets[idx] = a
			}
			continue
		}
		assetIdxByRef[a.BomRef] = len(dedupAssets)
		dedupAssets = append(dedupAssets, a)
	}
	assets = dedupAssets
	sort.Slice(assets, func(i, j int) bool {
		return assets[i].BomRef < assets[j].BomRef
	})

	var fileRecords []policy.AuditedFileRecord
	if opts.SaveAuditState {
		auditedAt := now.UTC().Format(time.RFC3339)
		fileRecords = make([]policy.AuditedFileRecord, 0, len(scannedMeta))
		for _, m := range scannedMeta {
			activeCount := activeByFile[m.rel]
			fileRecords = append(fileRecords, policy.AuditedFileRecord{
				File:                m.rel,
				ContentSHA256:       m.sha256,
				Policy:              auditScope,
				Clean:               m.rawFindingCount == 0 && activeCount == 0 && !m.hasParseError,
				FindingCount:        activeCount,
				AssetCount:          m.assetCount,
				HasCrossFileSignals: m.hasCrossFileSignals,
				AuditedAt:           auditedAt,
			})
		}
	}

	var hardeningControls map[string][]string
	if runHardening {
		for _, fp := range postures {
			if isTestPath(fp.File) || activeHardeningByFile[fp.File] > 0 {
				continue
			}
			keys := collectSortedHardeningControlKeys(fp.Hardening)
			if len(keys) == 0 {
				continue
			}
			if hardeningControls == nil {
				hardeningControls = make(map[string][]string)
			}
			hardeningControls[fp.File] = keys
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	parseErrors, parseErrorFiles := model.CapDisclosedPaths(parseErrorPaths)
	return &model.ScanResult{
		Repo:              repoLabel,
		Policy:            policyName,
		Pack:              pack,
		FilesScanned:      len(paths) - auditSkipped,
		CertsInspected:    certsInspected,
		ActiveFindings:    active,
		ExemptedCount:     exemptedCount,
		TestSuppressed:    testSuppressed,
		FeedbackMuted:     feedbackMuted,
		ExpiredWaivers:    expiredWaivers,
		AuditSkipped:      auditSkipped,
		ParseErrors:       parseErrors,
		ParseErrorFiles:   parseErrorFiles,
		Assets:            assets,
		HardeningControls: hardeningControls,
	}, fileRecords, nil
}

func packRuleIDSet(pack model.PackID) map[model.RuleID]bool {
	rules := policy.Rules()
	set := make(map[model.RuleID]bool, len(rules))
	for _, r := range rules {
		if r.Pack == pack {
			set[r.ID] = true
		}
	}
	return set
}

func hardeningRuleIDSet() map[model.RuleID]bool {
	return packRuleIDSet(model.PackHardening)
}

func agentSecRuleIDSet() map[model.RuleID]bool {
	return packRuleIDSet(model.PackAgentSec)
}

func enabledRuleIDSet(pol policy.Policy) map[model.RuleID]bool {
	rules := policy.Rules()
	set := make(map[model.RuleID]bool, len(rules))
	for _, r := range rules {
		if pol.IncludesPack(r.Pack) {
			set[r.ID] = true
		}
	}
	return set
}

func collectSortedHardeningControlKeys(hs model.HardeningState) []string {
	total := len(hs.WAFControls) + len(hs.AuthControls) + len(hs.APISchemaControls)
	if total == 0 {
		return nil
	}
	seen := make(map[string]bool, total)
	out := make([]string, 0, total)
	for _, group := range [][]string{hs.WAFControls, hs.AuthControls, hs.APISchemaControls} {
		for _, k := range group {
			if k == "" || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ScanFileBytes evaluates a single file's contents in memory (shared by EvaluateFiles and diffgate).
func ScanFileBytes(relPath string, data []byte, pol policy.Policy, assets *[]model.Asset) (model.FilePosture, int) {
	return ScanFileBytesWithTree(relPath, data, pol, assets, nil)
}

// ScanFileBytesWithTree evaluates a file's contents in memory and, when sshTree is non-nil,
// resolves OpenSSH Include directives strictly within that verified tree.
func ScanFileBytesWithTree(relPath string, data []byte, pol policy.Policy, assets *[]model.Asset, sshTree SSHFileTree) (model.FilePosture, int) {
	return scanFileBytesWithContext(relPath, data, pol, assets, sshTree, nil, nil)
}

// ScanFileBytesInModule evaluates relPath using moduleFiles to build the module-scoped
// Terraform WAF/throttling association index when hardening rules are active.
func ScanFileBytesInModule(relPath string, moduleFiles map[string][]byte, pol policy.Policy, assets *[]model.Asset) (model.FilePosture, int) {
	var wafIdx *hardeningWAFIndex
	if pol.IncludesPack(model.PackHardening) && len(moduleFiles) > 0 {
		wafIdx, _ = collectRepoWAFAssociations(context.Background(), moduleFiles)
	}
	var actionsLock *actionsLockIndex
	if pol.IncludesPack(model.PackSupplyChain) && len(moduleFiles) > 0 {
		actionsLock = loadActionsLockFromFiles(moduleFiles)
	}
	data := moduleFiles[filepath.ToSlash(relPath)]
	return scanFileBytesWithContext(relPath, data, pol, assets, nil, wafIdx, actionsLock)
}

// ScanModuleFiles evaluates every file in moduleFiles while building the module-scoped
// Terraform WAF/throttling association index once (O(N) per directory instead of O(N^2)).
func ScanModuleFiles(moduleFiles map[string][]byte, pol policy.Policy) map[string]model.FilePosture {
	out := make(map[string]model.FilePosture, len(moduleFiles))
	if len(moduleFiles) == 0 {
		return out
	}
	var wafIdx *hardeningWAFIndex
	if pol.IncludesPack(model.PackHardening) {
		wafIdx, _ = collectRepoWAFAssociations(context.Background(), moduleFiles)
	}
	var actionsLock *actionsLockIndex
	if pol.IncludesPack(model.PackSupplyChain) {
		actionsLock = loadActionsLockFromFiles(moduleFiles)
	}
	paths := make([]string, 0, len(moduleFiles))
	for p := range moduleFiles {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		var assets []model.Asset
		fp, _ := scanFileBytesWithContext(p, moduleFiles[p], pol, &assets, nil, wafIdx, actionsLock)
		out[p] = fp
	}
	return out
}

func scanFileBytesWithContext(relPath string, data []byte, pol policy.Policy, assets *[]model.Asset, sshTree SSHFileTree, wafIdx *hardeningWAFIndex, actionsLock *actionsLockIndex) (model.FilePosture, int) {
	relPath = filepath.ToSlash(relPath)
	fp := model.FilePosture{File: relPath}
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".pem" || ext == ".crt" || ext == ".cer" {
		if pol.IncludesPack(model.PackPQC) {
			return fp, scanCertFile(relPath, data, pol, &fp, assets)
		}
		return fp, 0
	}

	runPQC := pol.IncludesPack(model.PackPQC)
	runHardening := pol.IncludesPack(model.PackHardening)
	runAgentSec := pol.IncludesPack(model.PackAgentSec)
	runSupplyChain := pol.IncludesPack(model.PackSupplyChain)
	if !runPQC && !runHardening && !runAgentSec && !runSupplyChain {
		return fp, 0
	}

	content := string(data)
	lines := strings.Split(content, "\n")

	if runPQC {
		if isProxyConfigPath(relPath) {
			scanProxyTLSConfig(relPath, data, lines, &fp, assets)
		}
		if isSSHConfigPath(relPath) {
			var sshAssets []model.Asset
			sshFP := model.FilePosture{File: relPath}
			scanSSHConfig(relPath, lines, pol, &sshFP, &sshAssets)
			if sshFP.SSH.HasInclude && sshTree != nil {
				if resolved, resErr := ResolveSSHConfig(relPath, data, sshTree); resErr == nil {
					var resolvedAssets []model.Asset
					effFP := ScanResolvedSSHConfig(resolved, pol, &resolvedAssets)
					sshFP.SSH = effFP.SSH
					sshFP.Needs |= effFP.Needs
					sshFP.Findings = effFP.Findings
					sshAssets = resolvedAssets
				}
			}
			fp.SSH = sshFP.SSH
			fp.Needs |= sshFP.Needs
			fp.Findings = append(fp.Findings, sshFP.Findings...)
			if assets != nil {
				*assets = append(*assets, sshAssets...)
			}
		}
		if ext == ".go" {
			scanGoFile(relPath, content, lines, pol, &fp, assets)
		}
		scanAppSource(relPath, data, lines, pol, &fp, assets)
		scanRuntimeManifest(relPath, lines, pol, &fp)
		scanIaCAndK8s(relPath, data, lines, pol, &fp, assets)
	}

	if runHardening {
		scanHardeningFile(relPath, data, lines, pol, &fp, wafIdx)
	}

	if runAgentSec {
		scanAgentSecFile(relPath, data, lines, pol, &fp)
		scanAgentToolSource(relPath, data, lines, pol, &fp)
	}
	if runSupplyChain {
		lock := actionsLock
		if lock == nil && sshTree != nil && ((isCIWorkflowPath(relPath) && strings.HasPrefix(strings.ToLower(path.Clean(relPath)), ".github/")) || IsActionsLockPath(relPath)) {
			lock = loadActionsLockFromTree(sshTree)
		}
		scanSupplyChain(data, lines, &fp, lock)
	}

	return fp, 0
}

// ShouldScanPathForPolicy adds build and registry files only for supply-chain scans.
func ShouldScanPathForPolicy(rel string, pol policy.Policy) bool {
	return ShouldScanPath(rel) || (pol.IncludesPack(model.PackSupplyChain) && supplyChainOnlyPath(rel))
}

func supplyChainOnlyPath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return isRegistryConfig(base) || strings.HasSuffix(base, ".dockerfile") || IsActionsLockPath(rel)
}

// ShouldScanPath reports whether relPath is in scope for PQC static analysis.
func ShouldScanPath(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	ext := strings.ToLower(filepath.Ext(rel))
	if strings.HasPrefix(base, "dockerfile") || strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") {
		return true
	}
	switch base {
	case "go.mod", "package.json", "cargo.toml":
		return true
	case "package-lock.json", "tsconfig.json", "composer.lock":
		return false
	}
	switch ext {
	case ".pem", ".crt", ".cer", ".conf", ".cfg", ".haproxy", ".hcl", ".toml", ".go", ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".java", ".kt", ".rs", ".tf", ".yaml", ".yml", ".json", ".tpl":
		return true
	}
	return false
}

// IsTestPath reports whether rel lies within a conventional test or testdata path.
func IsTestPath(rel string) bool {
	lower := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(rel), "./"))
	return strings.HasPrefix(lower, "test/") ||
		strings.HasPrefix(lower, "tests/") ||
		strings.HasPrefix(lower, "testdata/") ||
		strings.Contains(lower, "/test/") ||
		strings.Contains(lower, "/tests/") ||
		strings.Contains(lower, "/testdata/") ||
		strings.HasPrefix(filepath.Base(lower), "test_") ||
		strings.HasSuffix(lower, "_test.go") ||
		strings.HasSuffix(lower, ".test.ts") ||
		strings.HasSuffix(lower, ".spec.ts")
}

func isTestPath(rel string) bool {
	return IsTestPath(rel)
}

func hasInlineExemption(line string) (bool, string) {
	if m := reExempt.FindStringSubmatch(line); m != nil {
		return true, strings.TrimSpace(m[1])
	}
	return false, ""
}

type lineExemption struct {
	exempt bool
	note   string
}

// fileExemptionCache computes inline exemption annotations at most once per source line
// so AST walks over single-line or minified files remain O(file_bytes) instead of quadratic.
type fileExemptionCache struct {
	lines []string
	cache map[int]lineExemption
}

func newFileExemptionCache(lines []string) *fileExemptionCache {
	return &fileExemptionCache{lines: lines}
}

func (c *fileExemptionCache) lookup(lineNo int) (bool, string) {
	if c == nil || lineNo < 1 || lineNo > len(c.lines) {
		return false, ""
	}
	if c.cache != nil {
		if hit, ok := c.cache[lineNo]; ok {
			return hit.exempt, hit.note
		}
	} else {
		c.cache = make(map[int]lineExemption, 4)
	}
	ex, note := hasInlineExemption(c.lines[lineNo-1])
	c.cache[lineNo] = lineExemption{exempt: ex, note: note}
	return ex, note
}

func assetPostureSeverityRank(p model.Posture) int {
	switch p {
	case model.PostureQuantumVulnerable:
		return 3
	case model.PostureStopgap:
		return 2
	case model.PostureQuantumSafe:
		return 1
	case model.PosturePQCReady:
		return 0
	default:
		return 0
	}
}

func gitHeadSHA(ctx context.Context, repoRoot string) string {
	cmd := gitutil.Command(ctx, repoRoot, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func gitWorkingTreeDirty(ctx context.Context, repoRoot string) bool {
	return gitutil.WorkingTreeDirty(ctx, repoRoot, ".latis/audit-state.json", ".latis/.ledger.lock")
}
