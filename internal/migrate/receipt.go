package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/gitutil"
	"github.com/mattpjohnston/latis/internal/lean4"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/plan"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/receipt"
)

// ReceiptVerifyOptions configures verification and optional deterministic replay of a receipt file.
type ReceiptVerifyOptions struct {
	ReceiptPath          string
	RepoRoot             string
	RequiredManifestPath string
	PublicKeyPath        string
	PublicKeyRoot        *os.Root // If set, PublicKeyPath is resolved entirely inside this root.
	RequireSignature     bool
	Replay               bool
	AllowExec            bool
	ApproveModelChanges  bool
	Now                  func() time.Time
	LookPath             func(string) (string, error)
}

type canonicalStepDigestInput struct {
	ID               string               `json:"id"`
	Scope            string               `json:"scope"`
	ApprovedTargets  []string             `json:"approved_targets,omitempty"`
	EffectiveTargets []string             `json:"effective_targets,omitempty"`
	Rules            []string             `json:"rules,omitempty"`
	VerifyCmds       []string             `json:"verify_cmds,omitempty"`
	StepFindings     []receipt.FindingRef `json:"step_findings,omitempty"`
}

func sortAndDedupFindingRefs(refs []receipt.FindingRef) []receipt.FindingRef {
	if len(refs) == 0 {
		return nil
	}
	type findingRefKey struct {
		occ    string
		fp     model.Fingerprint
		rule   model.RuleID
		sev    model.Severity
		msg    string
		file   string
		line   int
		audit  model.AuditStatus
		source model.EvidenceSource
	}
	seen := make(map[findingRefKey]bool, len(refs))
	out := make([]receipt.FindingRef, 0, len(refs))
	for _, ref := range refs {
		norm := receipt.FindingRef{
			OccurrenceID:   ref.OccurrenceID,
			Fingerprint:    ref.Fingerprint,
			RuleID:         ref.RuleID,
			Severity:       ref.Severity,
			Message:        ref.Message,
			File:           filepath.ToSlash(ref.File),
			Line:           ref.Line,
			AuditStatus:    ref.AuditStatus,
			EvidenceSource: ref.EvidenceSource,
		}
		key := findingRefKey{
			occ:    norm.OccurrenceID,
			fp:     norm.Fingerprint,
			rule:   norm.RuleID,
			sev:    norm.Severity,
			msg:    norm.Message,
			file:   norm.File,
			line:   norm.Line,
			audit:  norm.AuditStatus,
			source: norm.EvidenceSource,
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, norm)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		if out[i].Line != out[j].Line {
			return out[i].Line < out[j].Line
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		if out[i].Fingerprint != out[j].Fingerprint {
			return out[i].Fingerprint < out[j].Fingerprint
		}
		if out[i].Severity != out[j].Severity {
			return out[i].Severity < out[j].Severity
		}
		if out[i].Message != out[j].Message {
			return out[i].Message < out[j].Message
		}
		if out[i].AuditStatus != out[j].AuditStatus {
			return out[i].AuditStatus < out[j].AuditStatus
		}
		if out[i].EvidenceSource != out[j].EvidenceSource {
			return out[i].EvidenceSource < out[j].EvidenceSource
		}
		return out[i].OccurrenceID < out[j].OccurrenceID
	})
	return out
}

func toFindingRefs(findings []model.Finding) []receipt.FindingRef {
	if len(findings) == 0 {
		return nil
	}
	refs := make([]receipt.FindingRef, len(findings))
	for i, f := range findings {
		refs[i] = receipt.FindingRef{
			OccurrenceID:   f.OccurrenceID,
			Fingerprint:    f.Fingerprint,
			RuleID:         f.RuleID,
			Severity:       f.Severity,
			Message:        f.Message,
			File:           filepath.ToSlash(f.File),
			Line:           f.Line,
			AuditStatus:    f.AuditStatus,
			EvidenceSource: f.EvidenceSource,
		}
	}
	return sortAndDedupFindingRefs(refs)
}

func fromFindingRefs(refs []receipt.FindingRef) []model.Finding {
	if len(refs) == 0 {
		return nil
	}
	out := make([]model.Finding, len(refs))
	for i, ref := range refs {
		out[i] = model.Finding{
			OccurrenceID:   ref.OccurrenceID,
			Fingerprint:    ref.Fingerprint,
			RuleID:         ref.RuleID,
			Severity:       ref.Severity,
			Message:        ref.Message,
			File:           filepath.ToSlash(ref.File),
			Line:           ref.Line,
			AuditStatus:    ref.AuditStatus,
			EvidenceSource: ref.EvidenceSource,
		}
	}
	return out
}

func computeStepDigest(
	stepID, scope string,
	approvedTargets, effectiveTargets, rules, verifyCmds []string,
	stepFindings []receipt.FindingRef,
) (string, error) {
	return receipt.CanonicalDigest(canonicalStepDigestInput{
		ID:               stepID,
		Scope:            scope,
		ApprovedTargets:  sortedUniqueStrings(approvedTargets),
		EffectiveTargets: sortedUniqueStrings(effectiveTargets),
		Rules:            sortedUniqueStrings(rules),
		VerifyCmds:       slices.Clone(verifyCmds),
		StepFindings:     sortAndDedupFindingRefs(stepFindings),
	})
}

func relativePathInsideRepo(repoRoot, destPath string) (string, bool) {
	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", false
	}
	if resolved, rErr := filepath.EvalSymlinks(absRepo); rErr == nil {
		absRepo = resolved
	}
	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return "", false
	}
	destDir := filepath.Dir(absDest)
	if resolvedDir, rErr := filepath.EvalSymlinks(destDir); rErr == nil {
		absDest = filepath.Join(resolvedDir, filepath.Base(absDest))
	}
	rel, err := filepath.Rel(absRepo, absDest)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return filepath.ToSlash(rel), true
}

type comparableCheck struct {
	name        string
	passed      bool
	outcome     model.CheckOutcome
	failureCode model.FailureCode
	reasonCode  model.ReasonCode
}

func isEnvironmentalEvidenceMethod(m model.EvidenceMethod) bool {
	switch m {
	case model.MethodWorkingDirCommand, model.MethodLiveProbe, model.MethodAdversarialChallenger:
		return true
	default:
		return false
	}
}

// ReadBoundedRegularFile reads a regular file without following a final symlink outside its parent.
func ReadBoundedRegularFile(rawPath string, maxBytes int64) ([]byte, error) {
	if strings.TrimSpace(rawPath) == "" || strings.ContainsRune(rawPath, 0) {
		return nil, errors.New("file path must not be empty or contain NUL bytes")
	}
	absPath, err := filepath.Abs(rawPath)
	if err != nil {
		return nil, fmt.Errorf("resolve path %q: %w", rawPath, err)
	}
	base := filepath.Base(absPath)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("path %q is not a regular file", rawPath)
	}
	resolvedParent, err := filepath.EvalSymlinks(filepath.Dir(absPath))
	if err != nil {
		return nil, fmt.Errorf("resolve parent directory for %q: %w", rawPath, err)
	}
	return receipt.ReadConfinedFile(resolvedParent, base, maxBytes)
}

func loadRequiredManifestFile(path string) (*receipt.RequiredManifest, string, error) {
	data, err := ReadBoundedRegularFile(path, receipt.MaxManifestBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read required manifest %s: %w", path, os.ErrNotExist)
		}
		return nil, "", fmt.Errorf("read required manifest %s: %w", path, err)
	}
	manifest, err := receipt.ParseRequiredManifest(data)
	if err != nil {
		return nil, "", fmt.Errorf("load required manifest %q: %w", path, err)
	}
	return manifest, receipt.SHA256Digest(data), nil
}

func safeReceiptDestPath(receiptDir, stepID string) (string, error) {
	dir := strings.TrimSpace(receiptDir)
	if dir == "" || strings.ContainsRune(dir, 0) {
		return "", errors.New("invalid receipt directory")
	}
	id := strings.TrimSpace(stepID)
	if id == "" || strings.ContainsRune(id, 0) ||
		strings.Contains(id, "/") || strings.Contains(id, `\`) ||
		strings.Contains(id, "..") || id == "." {
		return "", fmt.Errorf("unsafe step id %q for receipt filename", stepID)
	}
	filename := id + ".receipt.json"
	if filepath.Base(filename) != filename {
		return "", fmt.Errorf("unsafe step id %q for receipt filename", stepID)
	}
	return filepath.Join(dir, filename), nil
}

func sortedUniqueStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := slices.Clone(items)
	sort.Strings(out)
	return slices.Compact(out)
}

func stringsFromRules(rules []model.RuleID) []string {
	if len(rules) == 0 {
		return nil
	}
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = string(r)
	}
	return out
}

func rulesFromStrings(rules []string) []model.RuleID {
	if len(rules) == 0 {
		return nil
	}
	out := make([]model.RuleID, len(rules))
	for i, r := range rules {
		out[i] = model.RuleID(r)
	}
	return out
}

func disambiguateCheckNames(checks []CheckResult) []string {
	counts := make(map[string]int, len(checks))
	for _, chk := range checks {
		counts[chk.Name]++
	}
	names := make([]string, len(checks))
	seen := make(map[string]int, len(checks))
	for i, chk := range checks {
		name := chk.Name
		if counts[name] > 1 {
			if cmd := strings.TrimSpace(chk.Command); cmd != "" {
				name = name + ":" + cmd
			}
		}
		seen[name]++
		if seen[name] > 1 {
			name = fmt.Sprintf("%s#%d", name, seen[name])
		}
		names[i] = name
	}
	return names
}

const (
	agentPolicyObligationID    = "agent.policy.non_expansion"
	agentPolicyObligationScope = "agent-policy/v1"
)

type agentPolicyObligationDigestInput struct {
	ID               string `json:"id"`
	Version          int    `json:"version"`
	Scope            string `json:"scope"`
	BasePolicyDigest string `json:"base_policy_digest"`
	HeadPolicyDigest string `json:"head_policy_digest"`
}

type agentPolicyEvidenceDigestInput struct {
	ObligationDigest     string             `json:"obligation_digest"`
	Outcome              model.CheckOutcome `json:"outcome"`
	ReasonCode           model.ReasonCode   `json:"reason_code,omitempty"`
	CounterexampleDigest string             `json:"counterexample_digest,omitempty"`
}

func cloneObligationEntry(ob receipt.ObligationEntry) receipt.ObligationEntry {
	ob.Coverage.Unsupported = slices.Clone(ob.Coverage.Unsupported)
	ob.Assumptions = slices.Clone(ob.Assumptions)
	return ob
}

func cloneProofConfig(cfg *receipt.ProofConfig) *receipt.ProofConfig {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	cp.LeanApprovedAxioms = slices.Clone(cfg.LeanApprovedAxioms)
	cp.QuintInvariants = slices.Clone(cfg.QuintInvariants)
	cp.VerusEntries = slices.Clone(cfg.VerusEntries)
	cp.KaniHarnesses = slices.Clone(cfg.KaniHarnesses)
	cp.SSHDConfigs = slices.Clone(cfg.SSHDConfigs)
	return &cp
}

func buildObligationsFromChecks(checks []CheckResult, policyDigest, latisVersion string) ([]receipt.ObligationEntry, error) {
	var out []receipt.ObligationEntry
	for _, chk := range checks {
		if chk.obligation != nil {
			ob := cloneObligationEntry(*chk.obligation)
			if ob.PolicyDigest == "" {
				ob.PolicyDigest = policyDigest
			}
			out = append(out, ob)
			continue
		}
		if chk.Name != "agent-policy-diff" {
			continue
		}
		outcome := chk.Outcome
		if outcome == "" {
			if chk.Passed {
				outcome = model.OutcomeProven
			} else {
				outcome = model.OutcomeFailed
			}
		}
		obDigest, err := receipt.CanonicalDigest(agentPolicyObligationDigestInput{
			ID:               agentPolicyObligationID,
			Version:          1,
			Scope:            agentPolicyObligationScope,
			BasePolicyDigest: chk.basePolicyDigest,
			HeadPolicyDigest: chk.headPolicyDigest,
		})
		if err != nil {
			return nil, fmt.Errorf("compute obligation_digest for %s: %w", agentPolicyObligationID, err)
		}
		var ceDigest string
		if chk.Counterexample != nil {
			ceDigest, err = receipt.CanonicalDigest(chk.Counterexample)
			if err != nil {
				return nil, fmt.Errorf("compute counterexample_digest for %s: %w", agentPolicyObligationID, err)
			}
		}
		evDigest, err := receipt.CanonicalDigest(agentPolicyEvidenceDigestInput{
			ObligationDigest:     obDigest,
			Outcome:              outcome,
			ReasonCode:           chk.ReasonCode,
			CounterexampleDigest: ceDigest,
		})
		if err != nil {
			return nil, fmt.Errorf("compute evidence digest for %s: %w", agentPolicyObligationID, err)
		}
		out = append(out, receipt.ObligationEntry{
			ID:               agentPolicyObligationID,
			Version:          1,
			ProvenanceClass:  model.ProvenanceIndependentlyVerified,
			Method:           model.MethodSymbolicContainment,
			Outcome:          outcome,
			ReasonCode:       chk.ReasonCode,
			Enforcement:      chk.Enforcement,
			Scope:            agentPolicyObligationScope,
			PolicyDigest:     policyDigest,
			SemanticsDigest:  receipt.SHA256Digest([]byte(agentPolicyObligationScope)),
			ObligationDigest: obDigest,
			Engine: receipt.ObligationEngine{
				Name:    "latis-native",
				Version: latisVersion,
			},
			Coverage: receipt.ObligationCoverage{
				CompleteForScope: outcome != model.OutcomeUnknown,
			},
			Evidence: receipt.ObligationEvidence{
				Kind:   model.EvidenceReplayableObligation,
				Digest: evDigest,
			},
			CounterexampleDigest: ceDigest,
		})
	}
	return out, nil
}

func normalizeObligationsForCompare(items []receipt.ObligationEntry) []receipt.ObligationEntry {
	if len(items) == 0 {
		return []receipt.ObligationEntry{}
	}
	out := slices.Clone(items)
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

func compareReplayObligations(want, got []receipt.ObligationEntry) (bool, string) {
	normWant := normalizeObligationsForCompare(want)
	normGot := normalizeObligationsForCompare(got)
	// Legacy latis-receipt/v1 receipts written before enforcement was recorded omit
	// the field; tolerate empty want.Enforcement while rejecting any non-empty mismatch.
	if len(normWant) == len(normGot) {
		for i := range normWant {
			if normWant[i].ID == normGot[i].ID && normWant[i].Enforcement == "" {
				normGot[i].Enforcement = ""
			}
		}
	}
	wantBytes, wantErr := receipt.CanonicalJSON(normWant)
	if wantErr != nil {
		return false, fmt.Sprintf("canonicalize receipt obligations: %v", wantErr)
	}
	gotBytes, gotErr := receipt.CanonicalJSON(normGot)
	if gotErr != nil {
		return false, fmt.Sprintf("canonicalize replayed obligations: %v", gotErr)
	}
	if !bytes.Equal(wantBytes, gotBytes) {
		return false, "replay obligations did not match receipt obligations"
	}
	return true, ""
}

func canonicalModelChanges(raw json.RawMessage, checks []CheckResult) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		for i := range checks {
			if b := bytes.TrimSpace(checks[i].modelChanges); len(b) > 0 {
				if len(trimmed) == 0 {
					trimmed = bytes.Clone(b)
				} else {
					trimmed = append(append(bytes.TrimSuffix(trimmed, []byte("]")), ','), bytes.TrimPrefix(b, []byte("["))...)
				}
			}
		}
	}
	if len(trimmed) == 0 {
		return nil, nil
	}
	canon, err := receipt.CanonicalJSON(json.RawMessage(trimmed))
	return json.RawMessage(canon), err
}

// BuildReceiptFromVerifyStep constructs, normalizes, and seals a canonical v1 receipt
// from a VerifyStepReport and its governing policy and evaluation timestamp.
func BuildReceiptFromVerifyStep(
	rep *VerifyStepReport,
	pol policy.Policy,
	latisVersion string,
	evalNow time.Time,
	requiredManifestDigest string,
) (*receipt.Receipt, error) {
	if rep == nil {
		return nil, errors.New("verify step report is nil")
	}

	now := time.Now().UTC()
	if evalNow.IsZero() {
		evalNow = now
	} else {
		evalNow = evalNow.UTC()
	}

	pack := rep.Pack
	if pack == "" {
		pack = pol.EffectivePack()
	}

	policyName := rep.Policy
	polForDigest := pol
	if polForDigest.Profile == "" && policyName != "" {
		loadedPol, err := policy.Default(policyName)
		if err != nil {
			return nil, fmt.Errorf("resolve policy %q for receipt digest: %w", policyName, err)
		}
		polForDigest = loadedPol
	}
	if policyName == "" {
		policyName = string(polForDigest.Profile)
	}
	polForDigest.Pack = pack

	ruleStrings := stringsFromRules(rep.Rules)
	stepFindings := sortAndDedupFindingRefs(rep.StepFindings)
	stepDigest, err := computeStepDigest(
		rep.StepID,
		string(rep.Scope),
		rep.ApprovedTargets,
		rep.EffectiveTargets,
		ruleStrings,
		rep.VerifyCmds,
		stepFindings,
	)
	if err != nil {
		return nil, fmt.Errorf("compute step_digest: %w", err)
	}

	hasEnv := false
	checkNames := disambiguateCheckNames(rep.Checks)
	checks := make([]receipt.CheckEntry, 0, len(rep.Checks))
	var findingRefs []receipt.FindingRef

	for i, chk := range rep.Checks {
		outcome := chk.Outcome
		if outcome == "" {
			if chk.Passed {
				outcome = model.OutcomePassed
			} else {
				outcome = model.OutcomeFailed
			}
		}
		method := chk.EvidenceMethod
		if method == "" {
			method = model.MethodDeterministicGitTree
		}
		env := isEnvironmentalEvidenceMethod(method)
		if env {
			hasEnv = true
		}
		outputSHA := ""
		if chk.Output != "" || chk.Error != "" {
			outputSHA = receipt.SHA256Digest([]byte(chk.Output + "\n" + chk.Error))
		}
		checks = append(checks, receipt.CheckEntry{
			Name:           checkNames[i],
			Passed:         chk.Passed,
			Outcome:        outcome,
			FailureCode:    chk.FailureCode,
			ReasonCode:     chk.ReasonCode,
			EvidenceMethod: method,
			Environmental:  env,
			OutputSHA256:   outputSHA,
		})

		findingRefs = append(findingRefs, toFindingRefs(chk.Findings)...)
	}

	findingRefs = sortAndDedupFindingRefs(findingRefs)

	execMode := "deterministic_git_tree"
	if hasEnv {
		execMode = "environmental_workdir"
	}

	var chalEntry *receipt.ChallengerEntry
	if rep.Challenger != nil {
		summarySHA := ""
		if rep.Challenger.Summary != "" {
			summarySHA = receipt.SHA256Digest([]byte(rep.Challenger.Summary))
		}
		chalEntry = &receipt.ChallengerEntry{
			Authoritative: false,
			Runner:        rep.Challenger.Runner,
			Model:         rep.Challenger.Model,
			Verdict:       string(rep.Challenger.Verdict),
			SummarySHA256: summarySHA,
		}
	}

	policyDigest := polForDigest.CanonicalDigest()
	obligations, obErr := buildObligationsFromChecks(rep.Checks, policyDigest, latisVersion)
	if obErr != nil {
		return nil, obErr
	}

	var agentActionsEntry *receipt.AgentActionsEntry
	if rep.AgentActions != nil {
		cp := *rep.AgentActions
		agentActionsEntry = &cp
	}

	verdict := rep.Verdict
	if verdict == "" {
		verdict = computeVerifyVerdict(rep.Checks)
	}

	var execAssumptions []string
	if rep.ProofConfig != nil && rep.ProofConfig.LRATExternal {
		execAssumptions = append(execAssumptions, "external_lrat_files")
	}
	if rep.ProofConfig != nil && rep.ProofConfig.TofuExternal {
		execAssumptions = append(execAssumptions, "external_tofu_plan_files")
	}
	if rep.ProofConfig != nil && rep.ProofConfig.SMTExternal {
		execAssumptions = append(execAssumptions, "external_smt_files")
	}

	modelChanges, mcErr := canonicalModelChanges(rep.ModelChanges, rep.Checks)
	if mcErr != nil {
		return nil, fmt.Errorf("canonicalize model_changes: %w", mcErr)
	}

	r := &receipt.Receipt{
		Schema:                 receipt.SchemaVersion,
		ProvenanceClass:        model.ProvenanceIndependentlyVerified,
		CreatedAt:              now.Format(time.RFC3339Nano),
		EvaluationTimestamp:    evalNow.Format(time.RFC3339Nano),
		LatisVersion:           latisVersion,
		Policy:                 policyName,
		PolicyDigest:           policyDigest,
		Pack:                   pack,
		Repo:                   rep.Repo,
		BaseRef:                rep.BaseRef,
		HeadRef:                rep.HeadRef,
		BaseSHA:                rep.BaseSHA,
		HeadCommitSHA:          rep.HeadCommitSHA,
		HeadTreeSHA:            rep.HeadTreeSHA,
		StepID:                 rep.StepID,
		StepDigest:             stepDigest,
		Scope:                  string(rep.Scope),
		ApprovedTargets:        slices.Clone(rep.ApprovedTargets),
		TargetFiles:            slices.Clone(rep.EffectiveTargets),
		ScopeOverridden:        rep.ScopeOverridden,
		Rules:                  ruleStrings,
		VerifyCmds:             slices.Clone(rep.VerifyCmds),
		StepFindings:           stepFindings,
		ChangedFiles:           slices.Clone(rep.ChangedFiles),
		RequiredManifestDigest: requiredManifestDigest,
		ProofConfig:            cloneProofConfig(rep.ProofConfig),
		ExecutionContext: receipt.ExecutionContext{
			Mode:                   execMode,
			SemanticsVersion:       receipt.SemanticsVersion,
			HasEnvironmentalChecks: hasEnv,
			Assumptions:            execAssumptions,
		},
		Checks:       checks,
		Obligations:  obligations,
		FindingRefs:  findingRefs,
		Challenger:   chalEntry,
		AgentActions: agentActionsEntry,
		Verdict:      verdict,
		ModelChanges: modelChanges,
	}

	if sealErr := receipt.NormalizeAndSeal(r); sealErr != nil {
		return nil, fmt.Errorf("seal receipt: %w", sealErr)
	}
	return r, nil
}

// WriteReceiptAtomic creates destPath's parent directory (0750) and writes r as indented
// JSON (0600) via a same-directory temporary file and atomic rename.
func WriteReceiptAtomic(destPath string, r *receipt.Receipt) error {
	if r == nil {
		return errors.New("cannot write nil receipt")
	}
	if strings.TrimSpace(destPath) == "" || strings.ContainsRune(destPath, 0) {
		return errors.New("invalid receipt destination path")
	}
	parent := filepath.Dir(destPath)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return fmt.Errorf("create receipt directory %q: %w", parent, err)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal receipt: %w", err)
	}
	data = append(data, '\n')
	if len(data) > receipt.MaxReceiptBytes {
		return fmt.Errorf("receipt exceeds maximum size of %d bytes", receipt.MaxReceiptBytes)
	}

	tmp, err := os.CreateTemp(parent, ".latis-receipt-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp receipt file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp receipt file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp receipt file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp receipt file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		return fmt.Errorf("rename receipt to %q: %w", destPath, err)
	}
	cleanup = false
	return nil
}

func sortComparableChecks(items []comparableCheck) {
	sort.Slice(items, func(i, j int) bool {
		if items[i].name != items[j].name {
			return items[i].name < items[j].name
		}
		if items[i].passed != items[j].passed {
			return !items[i].passed && items[j].passed
		}
		if items[i].outcome != items[j].outcome {
			return items[i].outcome < items[j].outcome
		}
		if items[i].failureCode != items[j].failureCode {
			return items[i].failureCode < items[j].failureCode
		}
		return items[i].reasonCode < items[j].reasonCode
	})
}

func extractComparableReceiptChecks(entries []receipt.CheckEntry) (det, all []comparableCheck, anyEnv bool) {
	det = make([]comparableCheck, 0, len(entries))
	all = make([]comparableCheck, 0, len(entries))
	for _, c := range entries {
		cc := comparableCheck{
			name:        c.Name,
			passed:      c.Passed,
			outcome:     c.Outcome,
			failureCode: c.FailureCode,
			reasonCode:  c.ReasonCode,
		}
		all = append(all, cc)
		if c.Environmental || isEnvironmentalEvidenceMethod(c.EvidenceMethod) {
			anyEnv = true
			continue
		}
		det = append(det, cc)
	}
	sortComparableChecks(det)
	sortComparableChecks(all)
	return det, all, anyEnv
}

func extractComparableResultChecks(results []CheckResult) (det, all []comparableCheck, anyEnv bool) {
	det = make([]comparableCheck, 0, len(results))
	all = make([]comparableCheck, 0, len(results))
	names := disambiguateCheckNames(results)
	for i, c := range results {
		outcome := c.Outcome
		if outcome == "" {
			if c.Passed {
				outcome = model.OutcomePassed
			} else {
				outcome = model.OutcomeFailed
			}
		}
		method := c.EvidenceMethod
		if method == "" {
			method = model.MethodDeterministicGitTree
		}
		cc := comparableCheck{
			name:        names[i],
			passed:      c.Passed,
			outcome:     outcome,
			failureCode: c.FailureCode,
			reasonCode:  c.ReasonCode,
		}
		all = append(all, cc)
		if isEnvironmentalEvidenceMethod(method) {
			anyEnv = true
			continue
		}
		det = append(det, cc)
	}
	sortComparableChecks(det)
	sortComparableChecks(all)
	return det, all, anyEnv
}

func verifyGitBindings(ctx context.Context, absRepo string, r *receipt.Receipt) (receipt.GitBindingStatus, []string) {
	var reasons []string
	if err := validateGitRefArg("base_sha", r.BaseSHA); err != nil {
		reasons = append(reasons, err.Error())
	} else {
		gotBase, revErr := gitRevParse(ctx, absRepo, r.BaseSHA+"^{commit}")
		if revErr != nil {
			reasons = append(reasons, fmt.Sprintf("base_sha %s not found in repository: %v", gitutil.ShortSHA(r.BaseSHA), revErr))
		} else if gotBase != r.BaseSHA {
			reasons = append(reasons, fmt.Sprintf("base_sha %q resolved to %q", r.BaseSHA, gotBase))
		}
	}

	if err := validateGitRefArg("head_commit_sha", r.HeadCommitSHA); err != nil {
		reasons = append(reasons, err.Error())
	} else {
		gotHead, revErr := gitRevParse(ctx, absRepo, r.HeadCommitSHA+"^{commit}")
		switch {
		case revErr != nil:
			reasons = append(reasons, fmt.Sprintf("head_commit_sha %s not found in repository: %v", gitutil.ShortSHA(r.HeadCommitSHA), revErr))
		case gotHead != r.HeadCommitSHA:
			reasons = append(reasons, fmt.Sprintf("head_commit_sha %q resolved to %q", r.HeadCommitSHA, gotHead))
		default:
			gotTree, treeErr := gitRevParse(ctx, absRepo, r.HeadCommitSHA+"^{tree}")
			switch {
			case treeErr != nil:
				reasons = append(reasons, fmt.Sprintf("resolve tree for head_commit_sha %s: %v", gitutil.ShortSHA(r.HeadCommitSHA), treeErr))
			case gotTree != r.HeadTreeSHA:
				reasons = append(reasons, fmt.Sprintf("head_tree_sha mismatch: commit %s has tree %s, receipt claims %s", gitutil.ShortSHA(r.HeadCommitSHA), gitutil.ShortSHA(gotTree), gitutil.ShortSHA(r.HeadTreeSHA)))
			}
		}
	}

	if len(reasons) > 0 {
		return receipt.GitBindingInvalid, reasons
	}
	return receipt.GitBindingValid, nil
}

const worktreeAddRetryBackoff = 50 * time.Millisecond

// isTransientWorktreeCommonDirError reports transient races inside .git/worktrees/
// when concurrent processes add or remove worktrees (missing commondir or missing
// .git/worktrees/ parent directory during mkdir).
func isTransientWorktreeCommonDirError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "worktrees") &&
		(strings.Contains(msg, "commondir") ||
			(strings.Contains(msg, "could not create directory of") && strings.Contains(msg, "no such file or directory")))
}

func retryTransientWorktreeAdd(ctx context.Context, backoff time.Duration, addFn func() error, cleanupFn func()) error {
	err := addFn()
	if err == nil || !isTransientWorktreeCommonDirError(err) {
		return err
	}
	if cleanupFn != nil {
		cleanupFn()
	}
	if backoff > 0 {
		timer := time.NewTimer(backoff)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		}
	}
	return addFn()
}

func gitAddDetachedWorktreeWithRetry(ctx context.Context, absRepo, wtDir, commitSHA string) error {
	return retryTransientWorktreeAdd(
		ctx,
		worktreeAddRetryBackoff,
		func() error {
			_, wtErr := runGit(ctx, absRepo, "worktree", "add", "--detach", wtDir, commitSHA)
			return wtErr
		},
		func() {
			gitRemoveWorktree(context.Background(), absRepo, wtDir)
			_ = os.RemoveAll(wtDir)
		},
	)
}

func collectEnvironmentalCheckNames(entries []receipt.CheckEntry, challengerOnly bool) []string {
	var names []string
	for _, c := range entries {
		if challengerOnly {
			if c.EvidenceMethod == model.MethodAdversarialChallenger {
				names = append(names, c.Name)
			}
			continue
		}
		if c.Environmental || isEnvironmentalEvidenceMethod(c.EvidenceMethod) {
			names = append(names, c.Name)
		}
	}
	return sortedUniqueStrings(names)
}

func replayReceiptChecks(
	ctx context.Context,
	absRepo string,
	r *receipt.Receipt,
	explicitManifest *receipt.RequiredManifest,
	allowExec bool,
	now time.Time,
	lookPath func(string) (string, error),
) (replayStatus receipt.ReplayStatus, detMatched bool, freshnessWarning string, skippedChecks, reasons []string, err error) {
	pol, polErr := policy.Default(r.Policy)
	if polErr != nil {
		return receipt.ReplayMismatch, false, "", nil, []string{fmt.Sprintf("replay policy %q invalid: %v", r.Policy, polErr)}, nil
	}
	pol.Pack = r.Pack
	if localDigest := pol.CanonicalDigest(); localDigest != r.PolicyDigest {
		return receipt.ReplayMismatch, false, "", nil, []string{fmt.Sprintf("replay policy_digest mismatch: local %s != receipt %s", localDigest, r.PolicyDigest)}, nil
	}

	evalTS, tsErr := time.Parse(time.RFC3339Nano, r.EvaluationTimestamp)
	if tsErr != nil {
		return receipt.ReplayMismatch, false, "", nil, []string{fmt.Sprintf("parse evaluation_timestamp %q: %v", r.EvaluationTimestamp, tsErr)}, nil
	}
	evalTS = evalTS.UTC()

	wtParent, mkErr := os.MkdirTemp("", "latis-receipt-replay-*")
	if mkErr != nil {
		return receipt.ReplayNotPerformed, false, "", nil, nil, fmt.Errorf("create replay temp worktree dir: %w", mkErr)
	}
	wtDir := filepath.Join(wtParent, filepath.Base(wtParent))
	defer func() {
		gitRemoveWorktree(context.Background(), absRepo, wtDir)
		_ = os.RemoveAll(wtParent)
	}()
	if wtErr := gitAddDetachedWorktreeWithRetry(ctx, absRepo, wtDir, r.HeadCommitSHA); wtErr != nil {
		return receipt.ReplayNotPerformed, false, "", nil, nil, fmt.Errorf("checkout replay worktree at %s: %w", gitutil.ShortSHA(r.HeadCommitSHA), wtErr)
	}

	wantStepDigest, stepDigestErr := computeStepDigest(
		r.StepID,
		r.Scope,
		r.ApprovedTargets,
		r.TargetFiles,
		r.Rules,
		r.VerifyCmds,
		r.StepFindings,
	)
	if stepDigestErr != nil {
		return receipt.ReplayMismatch, false, "", nil, []string{fmt.Sprintf("compute replay step_digest: %v", stepDigestErr)}, nil
	}
	if r.StepDigest == "" || r.StepDigest != wantStepDigest {
		return receipt.ReplayMismatch, false, "", nil, []string{fmt.Sprintf("replay step_digest mismatch: computed %s != receipt %s", wantStepDigest, r.StepDigest)}, nil
	}

	stepID := r.StepID
	if stepID == "" {
		stepID = "verify-step"
	}
	replayStep := plan.Step{
		ID:         stepID,
		Scope:      plan.Scope(r.Scope),
		Files:      slices.Clone(r.TargetFiles),
		Rules:      rulesFromStrings(r.Rules),
		Findings:   fromFindingRefs(r.StepFindings),
		VerifyCmds: slices.Clone(r.VerifyCmds),
		BaseBranch: r.BaseRef,
	}

	// Check historical waiver freshness on the clean detached checkout BEFORE verify commands
	// can modify wtDir, matching the real latis-diff preExistingCompat filtering.
	if !now.Equal(evalTS) {
		if _, hasFeedback, fbErr := readGitRegularBlob(ctx, absRepo, r.BaseSHA, ".latis/feedback.json"); fbErr != nil {
			freshnessWarning = fmt.Sprintf("historical waiver freshness check failed: read base feedback ledger: %v", fbErr)
		} else if hasFeedback {
			var warnings []string
			verifyPol := verificationPolicyForStep(pol, replayStep)
			nonPQCOnly := isNonPQCOnlyStep(replayStep, pol)
			var preExistingCompat map[model.Fingerprint]bool
			if nonPQCOnly {
				preExistingCompat = baseCompatFingerprints(ctx, wtDir, r.BaseSHA, verifyPol)
			}

			dgEval := checkDiffGateAtCommit(ctx, wtDir, r.BaseSHA, r.HeadCommitSHA, verifyPol, preExistingCompat, evalTS)
			dgNow := checkDiffGateAtCommit(ctx, wtDir, r.BaseSHA, r.HeadCommitSHA, verifyPol, preExistingCompat, now)
			switch {
			case dgEval.Outcome == model.OutcomeError:
				warnings = append(warnings, fmt.Sprintf("diff-gate freshness check at evaluation_timestamp errored: %s", dgEval.Error))
			case dgNow.Outcome == model.OutcomeError:
				warnings = append(warnings, fmt.Sprintf("diff-gate freshness check at current time errored: %s", dgNow.Error))
			case dgEval.Passed != dgNow.Passed || dgEval.Outcome != dgNow.Outcome:
				warnings = append(warnings, fmt.Sprintf("diff-gate outcome was %s (passed=%t) at evaluation_timestamp %s but is %s (passed=%t) at %s",
					dgEval.Outcome, dgEval.Passed, evalTS.Format(time.RFC3339), dgNow.Outcome, dgNow.Passed, now.Format(time.RFC3339)))
			}

			tfEval := checkTargetFindingsResolvedAtCommit(ctx, wtDir, replayStep, pol, verifyPol, r.BaseSHA, r.HeadCommitSHA, nonPQCOnly, preExistingCompat, evalTS)
			tfNow := checkTargetFindingsResolvedAtCommit(ctx, wtDir, replayStep, pol, verifyPol, r.BaseSHA, r.HeadCommitSHA, nonPQCOnly, preExistingCompat, now)
			switch {
			case tfEval.Outcome == model.OutcomeError:
				warnings = append(warnings, fmt.Sprintf("target-findings freshness check at evaluation_timestamp errored: %s", tfEval.Error))
			case tfNow.Outcome == model.OutcomeError:
				warnings = append(warnings, fmt.Sprintf("target-findings freshness check at current time errored: %s", tfNow.Error))
			case tfEval.Passed != tfNow.Passed || tfEval.Outcome != tfNow.Outcome:
				warnings = append(warnings, fmt.Sprintf("target-findings outcome was %s (passed=%t) at evaluation_timestamp %s but is %s (passed=%t) at %s",
					tfEval.Outcome, tfEval.Passed, evalTS.Format(time.RFC3339), tfNow.Outcome, tfNow.Passed, now.Format(time.RFC3339)))
			}
			if len(warnings) > 0 {
				freshnessWarning = "historical waiver expiry drift: " + strings.Join(warnings, "; ")
			}
		}
	}

	if r.ProofConfig != nil {
		if allowExec && r.ProofConfig.LRATExternal {
			return receipt.ReplayMismatch, false, "", nil, []string{"external LRAT files cannot satisfy git-bound receipt replay"}, nil
		}
		if allowExec && r.ProofConfig.TofuExternal {
			return receipt.ReplayMismatch, false, "", nil, []string{"external OpenTofu plan files cannot satisfy git-bound receipt replay"}, nil
		}
		if allowExec && r.ProofConfig.SMTExternal {
			return receipt.ReplayMismatch, false, "", nil, []string{"external SMT proof files cannot satisfy git-bound receipt replay"}, nil
		}
		if len(r.ProofConfig.LeanApprovedAxioms) > 0 {
			defaultAxioms := make(map[string]bool)
			for _, ax := range lean4.DefaultApprovedAxioms() {
				defaultAxioms[ax] = true
			}
			for _, ax := range r.ProofConfig.LeanApprovedAxioms {
				if !defaultAxioms[ax] {
					return receipt.ReplayMismatch, false, "", nil, []string{
						fmt.Sprintf("receipt proof_config.lean_approved_axioms includes non-default axiom %q which is not authorized for replay", ax),
					}, nil
				}
			}
		}
	}

	// Reproduce the receipt's recorded Quint/Lean approval state independently
	// of both r.Verdict and the caller's approveModelChanges flag: unapproved
	// runs that observe model changes record ModelChangedAssumption in
	// Coverage.Unsupported for both OutcomeProven and OutcomeUnknown, while
	// approved runs omit it.
	sawProofOb := false
	sawUnapproved := false
	if receipt.HasModelChanges(r) {
		for _, ob := range r.Obligations {
			if (strings.HasPrefix(ob.ID, "quint.") || strings.HasPrefix(ob.ID, "lean4.")) &&
				(ob.Outcome == model.OutcomeProven || ob.Outcome == model.OutcomeUnknown) {
				sawProofOb = true
				if slices.Contains(ob.Coverage.Unsupported, receipt.ModelChangedAssumption) {
					sawUnapproved = true
					break
				}
			}
		}
	}
	replayApproveModelChanges := sawProofOb && !sawUnapproved

	replayedChecks, replayedChanged, _ := verifyStepAtCommitWithOptions(ctx, wtDir, replayStep, pol, r.BaseSHA, r.HeadCommitSHA, r.HeadTreeSHA, verifyStepOptions{
		noExec:              !allowExec,
		approveModelChanges: replayApproveModelChanges,
		evalNow:             evalTS,
		requiredManifest:    explicitManifest,
		proofConfig:         cloneProofConfig(r.ProofConfig),
		latisVersion:        r.LatisVersion,
		lookPath:            lookPath,
	})

	wantChanged := sortedUniqueStrings(r.ChangedFiles)
	gotChanged := sortedUniqueStrings(replayedChanged)
	changedMatched := slices.Equal(wantChanged, gotChanged)
	if !changedMatched {
		reasons = append(reasons, fmt.Sprintf("replay changed_files mismatch: got %v, receipt %v", gotChanged, wantChanged))
	}

	wantDet, wantAll, receiptChecksEnv := extractComparableReceiptChecks(r.Checks)
	gotDet, gotAll, replayChecksEnv := extractComparableResultChecks(replayedChecks)

	hasChallengerCheck := false
	wantNonChallenger := make([]comparableCheck, 0, len(wantAll))
	for _, c := range r.Checks {
		if c.EvidenceMethod == model.MethodAdversarialChallenger {
			hasChallengerCheck = true
			continue
		}
		wantNonChallenger = append(wantNonChallenger, comparableCheck{
			name:        c.Name,
			passed:      c.Passed,
			outcome:     c.Outcome,
			failureCode: c.FailureCode,
			reasonCode:  c.ReasonCode,
		})
	}
	sortComparableChecks(wantNonChallenger)

	if receiptChecksEnv != r.ExecutionContext.HasEnvironmentalChecks {
		reasons = append(reasons, fmt.Sprintf("receipt execution_context.has_environmental_checks (%t) disagrees with checks (%t)", r.ExecutionContext.HasEnvironmentalChecks, receiptChecksEnv))
	}
	if replayChecksEnv && !r.ExecutionContext.HasEnvironmentalChecks {
		reasons = append(reasons, "replay discovered environmental checks not declared in receipt")
	}

	detChecksEqual := slices.Equal(wantDet, gotDet)
	if !detChecksEqual {
		reasons = append(reasons, "replay deterministic checks did not match receipt checks")
	}

	passiveEnvRefuted := false
	if !allowExec {
		receiptByName := make(map[string]comparableCheck, len(wantAll))
		for _, c := range wantAll {
			receiptByName[c.name] = c
		}
		for _, gc := range gotAll {
			if gc.outcome == model.OutcomeDisproven || gc.outcome == model.OutcomeFailed || gc.outcome == model.OutcomeError {
				if rc, ok := receiptByName[gc.name]; !ok || rc != gc {
					reasons = append(reasons, fmt.Sprintf("passive replay refuted check %q (replayed %s/%s)", gc.name, gc.outcome, gc.reasonCode))
					passiveEnvRefuted = true
				}
			}
		}
	}

	replayedObligations, obErr := buildObligationsFromChecks(replayedChecks, r.PolicyDigest, r.LatisVersion)
	wantDetObs, wantNonChallengerObs, receiptObsEnv := splitReplayObligations(r.Obligations)
	gotDetObs, gotAllObs, _ := splitReplayObligations(replayedObligations)

	if receiptObsEnv && !r.ExecutionContext.HasEnvironmentalChecks {
		reasons = append(reasons, "receipt contains environmental obligations without has_environmental_checks")
	}

	detObligationsEqual := false
	allObligationsEqual := false
	var allObligationsReason string
	if obErr != nil {
		reasons = append(reasons, fmt.Sprintf("build replay obligations: %v", obErr))
	} else {
		var detObReason string
		detObligationsEqual, detObReason = compareReplayObligations(wantDetObs, gotDetObs)
		if !detObligationsEqual {
			reasons = append(reasons, detObReason)
		}
		if allowExec {
			allObligationsEqual, allObligationsReason = compareReplayObligations(wantNonChallengerObs, gotAllObs)
		} else {
			allObligationsEqual = detObligationsEqual
		}
	}

	wantMC, wantMCErr := canonicalModelChanges(r.ModelChanges, nil)
	gotMC, gotMCErr := canonicalModelChanges(nil, replayedChecks)
	modelChangesMatched := wantMCErr == nil && gotMCErr == nil && bytes.Equal(wantMC, gotMC)
	switch {
	case wantMCErr != nil:
		reasons = append(reasons, fmt.Sprintf("canonicalize receipt model_changes: %v", wantMCErr))
	case gotMCErr != nil:
		reasons = append(reasons, fmt.Sprintf("collect replay model_changes: %v", gotMCErr))
	case !modelChangesMatched:
		reasons = append(reasons, "replay model_changes did not match receipt model_changes")
	}

	detOK := changedMatched &&
		detChecksEqual &&
		!passiveEnvRefuted &&
		detObligationsEqual &&
		modelChangesMatched &&
		(receiptChecksEnv == r.ExecutionContext.HasEnvironmentalChecks) &&
		(!receiptObsEnv || r.ExecutionContext.HasEnvironmentalChecks) &&
		(!replayChecksEnv || r.ExecutionContext.HasEnvironmentalChecks)

	switch {
	case !detOK:
		replayStatus = receipt.ReplayMismatch
		detMatched = false
	case r.ExecutionContext.HasEnvironmentalChecks && !allowExec:
		replayStatus = receipt.ReplayEnvironmentalSkipped
		detMatched = true
		skippedChecks = collectEnvironmentalCheckNames(r.Checks, false)
	case allowExec && hasChallengerCheck:
		if slices.Equal(wantNonChallenger, gotAll) && allObligationsEqual {
			replayStatus = receipt.ReplayEnvironmentalSkipped
			detMatched = true
			skippedChecks = collectEnvironmentalCheckNames(r.Checks, true)
			reasons = append(reasons, "challenger review check is not re-executed during replay")
		} else {
			replayStatus = receipt.ReplayMismatch
			detMatched = false
			if !slices.Equal(wantNonChallenger, gotAll) {
				reasons = append(reasons, "replay command/probe checks did not match receipt checks")
			}
			if !allObligationsEqual && allObligationsReason != "" {
				reasons = append(reasons, allObligationsReason)
			}
		}
	case allowExec:
		if slices.Equal(wantAll, gotAll) && allObligationsEqual {
			replayStatus = receipt.ReplayMatched
			detMatched = true
		} else {
			replayStatus = receipt.ReplayMismatch
			detMatched = false
			if !slices.Equal(wantAll, gotAll) {
				reasons = append(reasons, "replay environmental checks did not match receipt checks")
			}
			if !allObligationsEqual && allObligationsReason != "" {
				reasons = append(reasons, allObligationsReason)
			}
		}
	default:
		replayStatus = receipt.ReplayMatched
		detMatched = true
	}

	return replayStatus, detMatched, freshnessWarning, skippedChecks, reasons, nil
}

func splitReplayObligations(items []receipt.ObligationEntry) (det, nonChallenger []receipt.ObligationEntry, anyEnv bool) {
	det = make([]receipt.ObligationEntry, 0, len(items))
	nonChallenger = make([]receipt.ObligationEntry, 0, len(items))
	for _, ob := range items {
		if ob.Method == model.MethodAdversarialChallenger {
			anyEnv = true
			continue
		}
		nonChallenger = append(nonChallenger, ob)
		if isEnvironmentalEvidenceMethod(ob.Method) {
			anyEnv = true
			continue
		}
		det = append(det, ob)
	}
	return det, nonChallenger, anyEnv
}

func invalidParseVerifyResult(reason string) *receipt.VerifyResult {
	return &receipt.VerifyResult{
		Integrity:         receipt.IntegrityInvalid,
		GitBinding:        receipt.GitBindingNotChecked,
		Replay:            receipt.ReplayNotPerformed,
		ScopeCompleteness: receipt.ScopeNotChecked,
		TrustedProducer:   receipt.ProducerNotEstablished,
		ChangeAccepted:    false,
		Reasons:           []string{reason},
		ParseError:        reason,
	}
}

func scopeStatusSeverity(s receipt.ScopeStatus) int {
	switch s {
	case receipt.ScopeComplete:
		return 0
	case receipt.ScopeNotChecked:
		return 1
	case receipt.ScopeManifestUnmet:
		return 2
	case receipt.ScopeOverridden:
		return 3
	case receipt.ScopeNarrowed:
		return 4
	default:
		return 4
	}
}

func worstScopeStatus(a, b receipt.ScopeStatus) receipt.ScopeStatus {
	if scopeStatusSeverity(b) > scopeStatusSeverity(a) {
		return b
	}
	return a
}

// VerifyReceipt validates a receipt's canonical integrity, optional git commit/tree binding,
// base-ref anti-drift invariants, scope completeness, signatures, and optional independent replay.
// Go errors are returned only for invalid options, configuration failures, or local I/O errors;
// invalid or unaccepted receipts are returned as structured VerifyResult values with nil error.
func VerifyReceipt(ctx context.Context, opts ReceiptVerifyOptions) (*receipt.VerifyResult, error) {
	if strings.TrimSpace(opts.ReceiptPath) == "" {
		return nil, errors.New("receipt path is required")
	}
	if opts.Replay && strings.TrimSpace(opts.RepoRoot) == "" {
		return nil, errors.New("replay requires RepoRoot")
	}
	if opts.AllowExec && !opts.Replay {
		return nil, errors.New("AllowExec requires Replay")
	}
	if opts.RequiredManifestPath != "" && strings.TrimSpace(opts.RequiredManifestPath) == "" {
		return nil, errors.New("required manifest path must not be whitespace-only")
	}
	if opts.PublicKeyPath != "" && strings.TrimSpace(opts.PublicKeyPath) == "" {
		return nil, errors.New("public key path must not be whitespace-only")
	}

	var explicitManifest *receipt.RequiredManifest
	var explicitManifestDigest string
	if opts.RequiredManifestPath != "" {
		var manifestErr error
		explicitManifest, explicitManifestDigest, manifestErr = loadRequiredManifestFile(opts.RequiredManifestPath)
		if manifestErr != nil {
			return nil, manifestErr
		}
	}

	var trusted map[string]ed25519.PublicKey
	if opts.PublicKeyPath != "" {
		var keyErr error
		if opts.PublicKeyRoot != nil {
			trusted, keyErr = receipt.LoadTrustedPublicKeysInRoot(opts.PublicKeyRoot, opts.PublicKeyPath)
		} else {
			trusted, keyErr = receipt.LoadTrustedPublicKeys(opts.PublicKeyPath)
		}
		if keyErr != nil {
			return nil, fmt.Errorf("load trusted public keys: %w", keyErr)
		}
	}

	raw, readErr := ReadBoundedRegularFile(opts.ReceiptPath, receipt.MaxReceiptBytes)
	if readErr != nil {
		if errors.Is(readErr, os.ErrNotExist) {
			return nil, fmt.Errorf("read receipt %s: %w", opts.ReceiptPath, os.ErrNotExist)
		}
		return nil, fmt.Errorf("read receipt %s: %w", opts.ReceiptPath, readErr)
	}

	r, parseErr := receipt.ParseReceipt(raw)
	if parseErr != nil {
		msg := parseErr.Error()
		if trimmed, ok := strings.CutPrefix(msg, "parse receipt: "); ok {
			msg = fmt.Sprintf("parse receipt %s: %s", opts.ReceiptPath, trimmed)
		} else if trimmed, ok := strings.CutPrefix(msg, "validate receipt: "); ok {
			msg = fmt.Sprintf("validate receipt %s: %s", opts.ReceiptPath, trimmed)
		}
		return invalidParseVerifyResult(msg), nil
	}

	integrityStatus, integrityReasons := receipt.VerifyIntegrity(r)
	reasons := slices.Clone(integrityReasons)
	producer := receipt.ProducerNotEstablished
	if integrityStatus == receipt.IntegrityValid {
		var signatureReasons []string
		producer, signatureReasons = receipt.VerifySignature(r, trusted)
		reasons = append(reasons, signatureReasons...)
	}

	gitBinding := receipt.GitBindingNotChecked
	replayStatus := receipt.ReplayNotPerformed
	detReplayMatched := false
	var scopeStatus receipt.ScopeStatus
	var baseManifest *receipt.RequiredManifest
	var baseManifestDigest string
	var specDrift []receipt.SpecDriftViolation
	var freshnessWarning string
	var currentHeadSHA string
	var skippedChecks []string

	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn().UTC()

	evaluateCombinedScope := func() (receipt.ScopeStatus, []string) {
		status := receipt.ScopeComplete
		var scopeReasons []string
		checkOne := func(label string, m *receipt.RequiredManifest) {
			st, rs := receipt.EvaluateScopeCompletenessWithApproval(r, m, opts.ApproveModelChanges)
			status = worstScopeStatus(status, st)
			for _, reason := range rs {
				if label != "" {
					scopeReasons = append(scopeReasons, fmt.Sprintf("%s: %s", label, reason))
				} else {
					scopeReasons = append(scopeReasons, reason)
				}
			}
		}
		if baseManifest == nil && explicitManifest == nil {
			checkOne("", nil)
		} else {
			if baseManifest != nil {
				checkOne("base manifest", baseManifest)
			}
			if explicitManifest != nil {
				checkOne("explicit manifest", explicitManifest)
			}
		}
		if r.RequiredManifestDigest != "" {
			if strings.TrimSpace(opts.RepoRoot) == "" && explicitManifest == nil {
				status = worstScopeStatus(status, receipt.ScopeNotChecked)
				scopeReasons = append(scopeReasons, "cannot verify receipt required_manifest_digest without --repo or --required-manifest")
			} else if r.RequiredManifestDigest != baseManifestDigest && r.RequiredManifestDigest != explicitManifestDigest {
				status = worstScopeStatus(status, receipt.ScopeManifestUnmet)
				scopeReasons = append(scopeReasons, fmt.Sprintf("receipt required_manifest_digest %s does not match base or explicit manifest digest", r.RequiredManifestDigest))
			}
		}
		return status, scopeReasons
	}

	if strings.TrimSpace(opts.RepoRoot) != "" {
		absRepo, absErr := filepath.Abs(opts.RepoRoot)
		if absErr != nil {
			return nil, fmt.Errorf("resolve repo root %q: %w", opts.RepoRoot, absErr)
		}
		if headSHA, headErr := gitRevParse(ctx, absRepo, "HEAD^{commit}"); headErr == nil {
			currentHeadSHA = headSHA
		}

		var gitReasons []string
		gitBinding, gitReasons = verifyGitBindings(ctx, absRepo, r)
		reasons = append(reasons, gitReasons...)

		if gitBinding == receipt.GitBindingValid {
			changes, diffErr := gitDiffNameStatus(ctx, absRepo, r.BaseSHA, r.HeadCommitSHA)
			if diffErr != nil {
				return nil, fmt.Errorf("compute git diff %s..%s: %w", gitutil.ShortSHA(r.BaseSHA), gitutil.ShortSHA(r.HeadCommitSHA), diffErr)
			}
			changedPaths := make([]string, 0, len(changes))
			for _, ch := range changes {
				changedPaths = append(changedPaths, ch.Path)
			}

			var driftErr error
			specDrift, baseManifest, _, driftErr = evaluateSpecAntiDriftAtCommit(ctx, absRepo, r.BaseSHA, r.HeadCommitSHA, changedPaths, explicitManifest)
			if driftErr != nil {
				return nil, fmt.Errorf("evaluate spec anti-drift: %w", driftErr)
			}
			if baseRaw, present, blobErr := readGitRegularBlob(ctx, absRepo, r.BaseSHA, receipt.DefaultManifestRelPath); blobErr == nil && present {
				baseManifestDigest = receipt.SHA256Digest(baseRaw)
			}

			var scopeReasons []string
			scopeStatus, scopeReasons = evaluateCombinedScope()
			reasons = append(reasons, scopeReasons...)

			if opts.Replay {
				var replayReasons []string
				var replayErr error
				replayStatus, detReplayMatched, freshnessWarning, skippedChecks, replayReasons, replayErr = replayReceiptChecks(ctx, absRepo, r, explicitManifest, opts.AllowExec, now, opts.LookPath)
				if replayErr != nil {
					return nil, replayErr
				}
				reasons = append(reasons, replayReasons...)
			}
		} else {
			var scopeReasons []string
			scopeStatus, scopeReasons = evaluateCombinedScope()
			reasons = append(reasons, scopeReasons...)
		}
	} else {
		var scopeReasons []string
		scopeStatus, scopeReasons = evaluateCombinedScope()
		reasons = append(reasons, scopeReasons...)
	}

	allowEnvSkip := (baseManifest != nil || explicitManifest != nil) &&
		(baseManifest == nil || baseManifest.AllowEnvironmentalSkip) &&
		(explicitManifest == nil || explicitManifest.AllowEnvironmentalSkip)

	res := receipt.EvaluateAcceptance(receipt.AcceptanceInput{
		Receipt:                    r,
		Integrity:                  integrityStatus,
		GitBinding:                 gitBinding,
		Replay:                     replayStatus,
		DeterministicReplayMatched: detReplayMatched,
		ScopeCompleteness:          scopeStatus,
		TrustedProducer:            producer,
		RequireSignature:           opts.RequireSignature,
		AllowEnvironmentalSkip:     allowEnvSkip,
		ApproveModelChanges:        opts.ApproveModelChanges,
		CurrentHeadSHA:             currentHeadSHA,
		SkippedChecks:              skippedChecks,
		SpecDrift:                  specDrift,
		FreshnessWarning:           freshnessWarning,
		Reasons:                    reasons,
	})
	// Replay skips static file checks for wire findings. Rule coverage still
	// requires every target to exist in the bound commits.
	if res.ChangeAccepted && len(r.StepFindings) > 0 && len(r.TargetFiles) > 0 {
		res.TargetFilesBound = !slices.ContainsFunc(r.TargetFiles, func(file string) bool {
			return validateStaticTarget(ctx, opts.RepoRoot, r.BaseSHA, r.HeadCommitSHA, file) != nil
		})
	}
	return &res, nil
}
