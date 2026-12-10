package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
)

// AuditedFileRecord tracks one repository file's coverage state at a specific content hash and policy.
type AuditedFileRecord struct {
	File                string `json:"file"`
	ContentSHA256       string `json:"content_sha256"`
	Policy              string `json:"policy"`
	Clean               bool   `json:"clean"`
	FindingCount        int    `json:"finding_count"`
	AssetCount          int    `json:"asset_count"`
	HasCrossFileSignals bool   `json:"has_cross_file_signals,omitempty"`
	AuditedAt           string `json:"audited_at"`
}

// AuditFindingRecord tracks the verification state and evidence provenance of a finding fingerprint.
type AuditFindingRecord struct {
	Fingerprint    model.Fingerprint    `json:"fingerprint"`
	RuleID         model.RuleID         `json:"rule_id,omitempty"`
	File           string               `json:"file,omitempty"`
	Status         model.AuditStatus    `json:"status"`
	EvidenceSource model.EvidenceSource `json:"evidence_source"`
	Reason         string               `json:"reason,omitempty"`
	CommitSHA      string               `json:"commit_sha,omitempty"`
	UpdatedAt      string               `json:"updated_at"`
}

// AuditStateLedger persists file coverage and finding verification states in .latis/audit-state.json.
type AuditStateLedger struct {
	Version   string                                   `json:"version"`
	Policy    string                                   `json:"policy,omitempty"`
	CommitSHA string                                   `json:"commit_sha,omitempty"`
	UpdatedAt string                                   `json:"updated_at,omitempty"`
	Files     map[string]AuditedFileRecord             `json:"files"`
	Findings  map[model.Fingerprint]AuditFindingRecord `json:"findings"`
}

// AuditStatePath returns the canonical coverage ledger path inside a repository.
func AuditStatePath(repoRoot string) string {
	return filepath.Join(repoRoot, ".latis", "audit-state.json")
}

// ContentSHA256 returns the lowercase hex SHA-256 digest of file content.
func ContentSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// NewAuditStateLedger returns an initialized empty AuditStateLedger.
func NewAuditStateLedger() *AuditStateLedger {
	return &AuditStateLedger{
		Version:  "1",
		Files:    map[string]AuditedFileRecord{},
		Findings: map[model.Fingerprint]AuditFindingRecord{},
	}
}

// LoadAuditState reads and validates .latis/audit-state.json at the boundary.
// Missing files return an empty initialized ledger.
func LoadAuditState(repoRoot string) (*AuditStateLedger, error) {
	p := AuditStatePath(repoRoot)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return NewAuditStateLedger(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read audit state ledger: %w", err)
	}
	var ledger AuditStateLedger
	if err := json.Unmarshal(data, &ledger); err != nil {
		return nil, fmt.Errorf("parse audit state ledger %s: %w", p, err)
	}
	if ledger.Version == "" {
		ledger.Version = "1"
	}
	if ledger.Files == nil {
		ledger.Files = map[string]AuditedFileRecord{}
	}
	if ledger.Findings == nil {
		ledger.Findings = map[model.Fingerprint]AuditFindingRecord{}
	}
	for rel, rec := range ledger.Files {
		norm := normalizeLedgerRelPath(rel)
		if rel != norm {
			return nil, fmt.Errorf("audit state file key %q must be canonical relative path %q", rel, norm)
		}
		if err := validateAuditedFileRecord(rel, rec); err != nil {
			return nil, fmt.Errorf("audit state file entry %q: %w", rel, err)
		}
	}
	for fp, rec := range ledger.Findings {
		trimmedFP := model.Fingerprint(strings.TrimSpace(string(fp)))
		if trimmedFP == "" || trimmedFP != fp {
			return nil, fmt.Errorf("audit state finding key %q is empty or untrimmed", fp)
		}
		if rec.Fingerprint == "" {
			rec.Fingerprint = fp
			ledger.Findings[fp] = rec
		} else if rec.Fingerprint != fp {
			return nil, fmt.Errorf("audit state finding key %q mismatches entry fingerprint %q", fp, rec.Fingerprint)
		}
		if err := validateAuditFindingRecord(rec); err != nil {
			return nil, fmt.Errorf("audit state finding entry %q: %w", fp, err)
		}
	}
	return &ledger, nil
}

// Save writes the coverage ledger atomically to .latis/audit-state.json.
func (l *AuditStateLedger) Save(repoRoot string) error {
	if l == nil {
		return errors.New("cannot save nil audit state ledger")
	}
	p := AuditStatePath(repoRoot)
	dir := filepath.Dir(p)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("create .latis dir: %w", err)
	}
	l.Version = "1"
	if l.Files == nil {
		l.Files = map[string]AuditedFileRecord{}
	}
	if l.Findings == nil {
		l.Findings = map[model.Fingerprint]AuditFindingRecord{}
	}
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmpFile, err := os.CreateTemp(dir, ".audit-state-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmpFile.Write(b); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, p); err != nil {
		return err
	}
	success = true
	return nil
}

// CanSkipCleanFile reports whether relFile can be safely skipped during a follow-up scan.
// Only files proven clean under the exact same policy and content SHA-256, with zero findings,
// zero CBOM assets, and zero cross-file runtime/SSH signals, are eligible so CBOM and compat checks
// remain 100% lossless.
func (l *AuditStateLedger) CanSkipCleanFile(relFile, contentSHA256, policyName string) bool {
	if l == nil || len(l.Files) == 0 {
		return false
	}
	norm := normalizeLedgerRelPath(relFile)
	rec, ok := l.Files[norm]
	if !ok {
		return false
	}
	return rec.Clean &&
		rec.FindingCount == 0 &&
		!rec.HasCrossFileSignals &&
		rec.AssetCount == 0 &&
		rec.Policy == policyName &&
		rec.ContentSHA256 != "" &&
		strings.EqualFold(rec.ContentSHA256, contentSHA256)
}

// RecordFile validates and upserts one audited file coverage record.
func (l *AuditStateLedger) RecordFile(rec AuditedFileRecord) error {
	norm := normalizeLedgerRelPath(rec.File)
	rec.File = norm
	rec.ContentSHA256 = strings.ToLower(strings.TrimSpace(rec.ContentSHA256))
	if err := validateAuditedFileRecord(norm, rec); err != nil {
		return err
	}
	if rec.AuditedAt == "" {
		rec.AuditedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if l.Files == nil {
		l.Files = map[string]AuditedFileRecord{}
	}
	l.Files[norm] = rec
	return nil
}

// UpsertFinding validates and records a finding verification state by fingerprint.
func (l *AuditStateLedger) UpsertFinding(rec AuditFindingRecord) error {
	rec.Fingerprint = model.Fingerprint(strings.TrimSpace(string(rec.Fingerprint)))
	if err := validateAuditFindingRecord(rec); err != nil {
		return err
	}
	if rec.UpdatedAt == "" {
		rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if l.Findings == nil {
		l.Findings = map[model.Fingerprint]AuditFindingRecord{}
	}
	l.Findings[rec.Fingerprint] = rec
	return nil
}

// LookupFinding returns a stored finding verification record if present.
func (l *AuditStateLedger) LookupFinding(fp model.Fingerprint) (AuditFindingRecord, bool) {
	if l == nil || len(l.Findings) == 0 {
		return AuditFindingRecord{}, false
	}
	rec, ok := l.Findings[fp]
	return rec, ok
}

// ApplyFindingState annotates a finding with its audit-state status and evidence source.
// Explicit ledger records take precedence; otherwise pre-populated statuses are preserved,
// live wire findings default to confirmed/wire, and static repo findings default to needs_validation/static.
func (l *AuditStateLedger) ApplyFindingState(f *model.Finding) {
	if f == nil {
		return
	}
	if rec, ok := l.LookupFinding(f.Fingerprint); ok {
		f.AuditStatus = rec.Status
		f.EvidenceSource = rec.EvidenceSource
		return
	}
	if f.AuditStatus != "" && f.EvidenceSource != "" {
		return
	}
	if isLiveWireFileRef(f.File) {
		f.AuditStatus = model.AuditConfirmed
		f.EvidenceSource = model.EvidenceWire
		return
	}
	f.AuditStatus = model.AuditNeedsValidation
	f.EvidenceSource = model.EvidenceStatic
}

// RecordFindings updates the ledger from a scan or probe result while preserving higher-trust
// states (e.g. never downgrading an explicit confirmed/rejected or human/challenger/wire entry
// back to static needs_validation on a later static scan).
func (l *AuditStateLedger) RecordFindings(findings []model.Finding, policyName, commitSHA string, now time.Time) {
	if l == nil {
		return
	}
	ts := now.UTC().Format(time.RFC3339)
	if policyName != "" {
		l.Policy = policyName
	}
	if commitSHA != "" {
		l.CommitSHA = commitSHA
	}
	l.UpdatedAt = ts
	if l.Findings == nil {
		l.Findings = map[model.Fingerprint]AuditFindingRecord{}
	}

	for _, f := range findings {
		status := f.AuditStatus
		source := f.EvidenceSource
		if status == "" || source == "" {
			if isLiveWireFileRef(f.File) {
				status = model.AuditConfirmed
				source = model.EvidenceWire
			} else {
				status = model.AuditNeedsValidation
				source = model.EvidenceStatic
			}
		}

		reason := ""
		if existing, ok := l.Findings[f.Fingerprint]; ok {
			// Never downgrade explicit confirmed/rejected or non-static provenance on a static rescan.
			if source == model.EvidenceStatic &&
				(existing.EvidenceSource != model.EvidenceStatic || existing.Status != model.AuditNeedsValidation) {
				continue
			}
			// Never overwrite an explicit human or challenger rejection during automated wire recording.
			if existing.Status == model.AuditRejected &&
				(existing.EvidenceSource == model.EvidenceHuman || existing.EvidenceSource == model.EvidenceChallenger) {
				continue
			}
			// Never downgrade a previously confirmed finding with an unreachable probe error.
			if status == model.AuditNeedsValidation && existing.Status == model.AuditConfirmed {
				continue
			}
			reason = existing.Reason
		}

		l.Findings[f.Fingerprint] = AuditFindingRecord{
			Fingerprint:    f.Fingerprint,
			RuleID:         f.RuleID,
			File:           f.File,
			Status:         status,
			EvidenceSource: source,
			Reason:         reason,
			CommitSHA:      commitSHA,
			UpdatedAt:      ts,
		}
	}
}

// AuditStateSummary aggregates counts from AuditStateLedger for CLI reporting.
type AuditStateSummary struct {
	LedgerPath      string `json:"ledger_path"`
	Policy          string `json:"policy,omitempty"`
	CommitSHA       string `json:"commit_sha,omitempty"`
	UpdatedAt       string `json:"updated_at,omitempty"`
	TotalFiles      int    `json:"total_files"`
	CleanFiles      int    `json:"clean_files"`
	SkippableFiles  int    `json:"skippable_files"`
	TotalFindings   int    `json:"total_findings"`
	Confirmed       int    `json:"confirmed"`
	NeedsValidation int    `json:"needs_validation"`
	Rejected        int    `json:"rejected"`
}

// Summarize computes aggregate coverage and finding-state counts.
func (l *AuditStateLedger) Summarize(repoRoot string) AuditStateSummary {
	s := AuditStateSummary{
		LedgerPath: AuditStatePath(repoRoot),
	}
	if l == nil {
		return s
	}
	s.Policy = l.Policy
	s.CommitSHA = l.CommitSHA
	s.UpdatedAt = l.UpdatedAt
	s.TotalFiles = len(l.Files)
	for _, rec := range l.Files {
		if rec.Clean {
			s.CleanFiles++
			if !rec.HasCrossFileSignals && rec.AssetCount == 0 {
				s.SkippableFiles++
			}
		}
	}
	s.TotalFindings = len(l.Findings)
	for _, rec := range l.Findings {
		switch rec.Status {
		case model.AuditConfirmed:
			s.Confirmed++
		case model.AuditNeedsValidation:
			s.NeedsValidation++
		case model.AuditRejected:
			s.Rejected++
		}
	}
	return s
}

func isLiveWireFileRef(fileRef string) bool {
	return strings.HasPrefix(fileRef, "tls://") ||
		strings.HasPrefix(fileRef, "ssh://") ||
		strings.HasPrefix(fileRef, "jwks://") ||
		strings.HasPrefix(fileRef, "oidc://")
}

func normalizeLedgerRelPath(p string) string {
	replaced := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if replaced == "" {
		return ""
	}
	cleaned := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(replaced)), "./")
	return cleaned
}

func validateAuditedFileRecord(key string, rec AuditedFileRecord) error {
	norm := normalizeLedgerRelPath(key)
	if norm == "" || norm == "." || strings.HasPrefix(norm, "/") || norm == ".." || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/../") {
		return fmt.Errorf("invalid relative file path %q", key)
	}
	if rec.File != "" && normalizeLedgerRelPath(rec.File) != norm {
		return fmt.Errorf("record file %q does not match key %q", rec.File, key)
	}
	if rec.FindingCount < 0 {
		return fmt.Errorf("finding_count must be >= 0, got %d", rec.FindingCount)
	}
	if rec.AssetCount < 0 {
		return fmt.Errorf("asset_count must be >= 0, got %d", rec.AssetCount)
	}
	if rec.Clean && rec.FindingCount > 0 {
		return fmt.Errorf("inconsistent record: clean=true with finding_count=%d", rec.FindingCount)
	}
	if rec.ContentSHA256 == "" || len(rec.ContentSHA256) != 64 {
		return fmt.Errorf("content_sha256 must be a 64-char hex digest, got %q", rec.ContentSHA256)
	}
	if _, err := hex.DecodeString(rec.ContentSHA256); err != nil {
		return fmt.Errorf("content_sha256 is not valid hex: %w", err)
	}
	if strings.TrimSpace(rec.Policy) == "" {
		return errors.New("policy is required")
	}
	return nil
}

func validateAuditFindingRecord(rec AuditFindingRecord) error {
	if strings.TrimSpace(string(rec.Fingerprint)) == "" {
		return errors.New("fingerprint is required")
	}
	switch rec.Status {
	case model.AuditConfirmed, model.AuditNeedsValidation, model.AuditRejected:
	default:
		return fmt.Errorf("invalid audit status %q (valid: confirmed, needs_validation, rejected)", rec.Status)
	}
	switch rec.EvidenceSource {
	case model.EvidenceStatic, model.EvidenceWire, model.EvidenceRuntime, model.EvidenceChallenger, model.EvidenceHuman:
	default:
		return fmt.Errorf("invalid evidence source %q (valid: static, wire, runtime, challenger, human)", rec.EvidenceSource)
	}
	return nil
}
