package policy

import (
	"bytes"
	"context"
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
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
)

const (
	auditStateVersion = "1"
	// MaxAuditStateBytes bounds ledger reads and writes.
	MaxAuditStateBytes = 16 * 1024 * 1024
	auditStateRelPath  = ".latis/audit-state.json"
	ledgerLockRelPath  = ".latis/.ledger.lock"
)

var (
	auditStateTopKeys = map[string]bool{
		"version":    true,
		"policy":     true,
		"commit_sha": true,
		"updated_at": true,
		"files":      true,
		"findings":   true,
	}
	auditedFileRecordKeys = map[string]bool{
		"file":                   true,
		"content_sha256":         true,
		"policy":                 true,
		"clean":                  true,
		"finding_count":          true,
		"asset_count":            true,
		"has_cross_file_signals": true,
		"audited_at":             true,
		"scopes":                 true,
	}
	auditedScopeStateKeys = map[string]bool{
		"clean":                  true,
		"finding_count":          true,
		"asset_count":            true,
		"has_cross_file_signals": true,
		"audited_at":             true,
	}
	auditFindingRecordKeys = map[string]bool{
		"fingerprint":         true,
		"rule_id":             true,
		"file":                true,
		"status":              true,
		"evidence_source":     true,
		"manual_assertion":    true,
		"origin":              true,
		"reason":              true,
		"commit_sha":          true,
		"evidence_commit_sha": true,
		"receipt_sha256":      true,
		"updated_at":          true,
	}
)

// AuditedScopeState captures per-scope audit coverage for one file at AuditedFileRecord.ContentSHA256.
type AuditedScopeState struct {
	Clean               bool   `json:"clean"`
	FindingCount        int    `json:"finding_count"`
	AssetCount          int    `json:"asset_count"`
	HasCrossFileSignals bool   `json:"has_cross_file_signals,omitempty"`
	AuditedAt           string `json:"audited_at,omitempty"`
}

// AuditedFileRecord tracks one repository file's coverage state at a specific content hash and policy.
type AuditedFileRecord struct {
	File                string                       `json:"file"`
	ContentSHA256       string                       `json:"content_sha256"`
	Policy              string                       `json:"policy"`
	Clean               bool                         `json:"clean"`
	FindingCount        int                          `json:"finding_count"`
	AssetCount          int                          `json:"asset_count"`
	HasCrossFileSignals bool                         `json:"has_cross_file_signals,omitempty"`
	AuditedAt           string                       `json:"audited_at"`
	Scopes              map[string]AuditedScopeState `json:"scopes,omitempty"`
}

// IsCleanAcrossScopes reports whether the file record is clean across all recorded scopes.
func (r AuditedFileRecord) IsCleanAcrossScopes() bool {
	if !r.Clean || r.FindingCount > 0 {
		return false
	}
	for _, sc := range r.Scopes {
		if !sc.Clean || sc.FindingCount > 0 {
			return false
		}
	}
	return true
}

// AuditFindingRecord tracks the verification state and evidence provenance of a finding fingerprint.
type AuditFindingRecord struct {
	Fingerprint       model.Fingerprint    `json:"fingerprint"`
	RuleID            model.RuleID         `json:"rule_id,omitempty"`
	File              string               `json:"file,omitempty"`
	Status            model.AuditStatus    `json:"status"`
	EvidenceSource    model.EvidenceSource `json:"evidence_source"`
	ManualAssertion   bool                 `json:"manual_assertion,omitempty"`
	Origin            string               `json:"origin,omitempty"`
	Reason            string               `json:"reason,omitempty"`
	CommitSHA         string               `json:"commit_sha,omitempty"`
	EvidenceCommitSHA string               `json:"evidence_commit_sha,omitempty"`
	ReceiptSHA256     string               `json:"receipt_sha256,omitempty"`
	UpdatedAt         string               `json:"updated_at"`
}

// IsManualAssertion reports whether r was recorded as a manual caller-supplied assertion.
func (r AuditFindingRecord) IsManualAssertion() bool {
	return r.ManualAssertion || strings.EqualFold(strings.TrimSpace(r.Origin), "manual")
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

// decodeStrictObjectKeys parses a single JSON object from data, rejecting non-objects,
// duplicate keys, unknown or mis-cased keys outside allowedKeys (when non-nil), and
// any trailing JSON tokens.
func decodeStrictObjectKeys(data []byte, allowedKeys map[string]bool) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, fmt.Errorf("expected JSON object, got %v", tok)
	}
	fields := make(map[string]json.RawMessage)
	for dec.More() {
		keyTok, keyErr := dec.Token()
		if keyErr != nil {
			return nil, keyErr
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("expected JSON object key string, got %T", keyTok)
		}
		if _, exists := fields[key]; exists {
			return nil, fmt.Errorf("duplicate JSON key %q", key)
		}
		if allowedKeys != nil && !allowedKeys[key] {
			return nil, fmt.Errorf("unknown JSON key %q", key)
		}
		var raw json.RawMessage
		if valErr := dec.Decode(&raw); valErr != nil {
			return nil, valErr
		}
		fields[key] = raw
	}
	endTok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != '}' {
		return nil, fmt.Errorf("expected closing '}', got %v", endTok)
	}
	if extra, extraErr := dec.Token(); !errors.Is(extraErr, io.EOF) {
		if extraErr != nil {
			return nil, fmt.Errorf("trailing JSON data: %w", extraErr)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", extra)
	}
	return fields, nil
}

func openConfinedLatisRoot(repoRoot string, createDir bool) (*os.Root, bool, error) {
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, false, fmt.Errorf("open repo root %s: %w", repoRoot, err)
	}
	dirInfo, statErr := root.Lstat(".latis")
	if errors.Is(statErr, os.ErrNotExist) {
		if !createDir {
			return root, false, nil
		}
		if mkErr := root.Mkdir(".latis", 0o750); mkErr != nil {
			if !errors.Is(mkErr, os.ErrExist) {
				_ = root.Close()
				return nil, false, fmt.Errorf("create .latis dir: %w", mkErr)
			}
			dirInfo, statErr = root.Lstat(".latis")
		} else {
			return root, true, nil
		}
	}
	if statErr != nil {
		_ = root.Close()
		return nil, false, fmt.Errorf("stat .latis dir: %w", statErr)
	}
	if !dirInfo.IsDir() {
		_ = root.Close()
		return nil, false, errors.New(".latis must be a regular directory (symlinks are not allowed)")
	}
	return root, true, nil
}

func readConfinedLatisFileFromRoot(root *os.Root, relPath string, maxBytes int64) ([]byte, bool, error) {
	fileInfo, err := root.Lstat(relPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("stat %s: %w", relPath, err)
	}
	if !fileInfo.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s must be a regular file (symlinks and special files are not allowed)", relPath)
	}

	f, err := root.Open(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("open %s: %w", relPath, err)
	}
	defer func() { _ = f.Close() }()

	openedInfo, err := f.Stat()
	if err != nil {
		return nil, false, fmt.Errorf("stat opened %s: %w", relPath, err)
	}
	if !openedInfo.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s must be a regular file (symlinks and special files are not allowed)", relPath)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, fmt.Errorf("read %s: %w", relPath, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, false, fmt.Errorf("%s exceeds maximum allowed size (%d bytes)", relPath, maxBytes)
	}
	return data, true, nil
}

func readConfinedLatisFile(repoRoot, relPath string, maxBytes int64) ([]byte, bool, error) {
	root, hasLatisDir, err := openConfinedLatisRoot(repoRoot, false)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = root.Close() }()
	if !hasLatisDir {
		return nil, false, nil
	}
	return readConfinedLatisFileFromRoot(root, relPath, maxBytes)
}

func writeConfinedLatisFileAtomic(root *os.Root, relPath, tmpPrefix string, data []byte) error {
	return writeConfinedLatisFileAtomicContext(context.Background(), root, relPath, tmpPrefix, data)
}

func writeConfinedLatisFileAtomicContext(ctx context.Context, root *os.Root, relPath, tmpPrefix string, data []byte) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if fileInfo, statErr := root.Lstat(relPath); statErr == nil {
		if !fileInfo.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file (symlinks are not allowed)", relPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", relPath, statErr)
	}

	var randBytes [8]byte
	if _, randErr := rand.Read(randBytes[:]); randErr != nil {
		return fmt.Errorf("generate temp filename: %w", randErr)
	}
	tmpRel := ".latis/" + tmpPrefix + hex.EncodeToString(randBytes[:]) + ".tmp"
	tmpFile, err := root.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	success := false
	defer func() {
		if !success {
			_ = root.Remove(tmpRel)
		}
	}()
	if err := ctx.Err(); err != nil {
		_ = tmpFile.Close()
		return err
	}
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
	if err := ctx.Err(); err != nil {
		return err
	}
	if renameErr := root.Rename(tmpRel, relPath); renameErr != nil {
		return renameErr
	}
	success = true
	return nil
}

func withLedgerLock(repoRoot string, fn func(root *os.Root) error) error {
	root, _, err := openConfinedLatisRoot(repoRoot, true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	unlock, err := acquireLedgerLock(root, ledgerLockRelPath)
	if err != nil {
		return err
	}
	defer unlock()

	return fn(root)
}

// ParseAuditState validates a serialized coverage ledger using the repository ledger schema.
func ParseAuditState(data []byte) (*AuditStateLedger, error) {
	topFields, err := decodeStrictObjectKeys(data, auditStateTopKeys)
	if err != nil {
		return nil, err
	}
	if rawFiles, ok := topFields["files"]; ok {
		trimmed := bytes.TrimSpace(rawFiles)
		if !bytes.Equal(trimmed, []byte("null")) {
			fileMap, fErr := decodeStrictObjectKeys(trimmed, nil)
			if fErr != nil {
				return nil, fmt.Errorf("audit state files: %w", fErr)
			}
			for rel, rawRec := range fileMap {
				recFields, recErr := decodeStrictObjectKeys(rawRec, auditedFileRecordKeys)
				if recErr != nil {
					return nil, fmt.Errorf("audit state file entry %q: %w", rel, recErr)
				}
				if rawScopes, hasScopes := recFields["scopes"]; hasScopes {
					trimmedScopes := bytes.TrimSpace(rawScopes)
					if !bytes.Equal(trimmedScopes, []byte("null")) {
						scopeMap, sErr := decodeStrictObjectKeys(trimmedScopes, nil)
						if sErr != nil {
							return nil, fmt.Errorf("audit state file entry %q scopes: %w", rel, sErr)
						}
						for scopeKey, rawScope := range scopeMap {
							if strings.TrimSpace(scopeKey) == "" || strings.TrimSpace(scopeKey) != scopeKey {
								return nil, fmt.Errorf("audit state file entry %q has empty or untrimmed scope key %q", rel, scopeKey)
							}
							if _, scErr := decodeStrictObjectKeys(rawScope, auditedScopeStateKeys); scErr != nil {
								return nil, fmt.Errorf("audit state file entry %q scope %q: %w", rel, scopeKey, scErr)
							}
						}
					}
				}
			}
		}
	}
	if rawFindings, ok := topFields["findings"]; ok {
		trimmed := bytes.TrimSpace(rawFindings)
		if !bytes.Equal(trimmed, []byte("null")) {
			findingMap, fErr := decodeStrictObjectKeys(trimmed, nil)
			if fErr != nil {
				return nil, fmt.Errorf("audit state findings: %w", fErr)
			}
			for fp, rawRec := range findingMap {
				if _, recErr := decodeStrictObjectKeys(rawRec, auditFindingRecordKeys); recErr != nil {
					return nil, fmt.Errorf("audit state finding entry %q: %w", fp, recErr)
				}
			}
		}
	}

	var ledger AuditStateLedger
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ledger); err != nil {
		return nil, err
	}
	if ledger.Version == "" {
		ledger.Version = auditStateVersion
	} else if ledger.Version != auditStateVersion {
		return nil, fmt.Errorf("unsupported audit state ledger version %q (supported: %q)", ledger.Version, auditStateVersion)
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

func loadAuditStateFromRoot(root *os.Root, repoRoot string) (*AuditStateLedger, error) {
	data, exists, err := readConfinedLatisFileFromRoot(root, auditStateRelPath, MaxAuditStateBytes)
	if err != nil {
		return nil, err
	}
	if !exists {
		return NewAuditStateLedger(), nil
	}
	ledger, err := ParseAuditState(data)
	if err != nil {
		return nil, fmt.Errorf("parse audit state ledger %s: %w", AuditStatePath(repoRoot), err)
	}
	return ledger, nil
}

// LoadAuditState reads and validates .latis/audit-state.json confined within repoRoot.
// Missing files return an empty initialized ledger. Symlinks and oversized files are rejected.
func LoadAuditState(repoRoot string) (*AuditStateLedger, error) {
	data, exists, err := readConfinedLatisFile(repoRoot, auditStateRelPath, MaxAuditStateBytes)
	if err != nil {
		return nil, err
	}
	if !exists {
		return NewAuditStateLedger(), nil
	}
	ledger, err := ParseAuditState(data)
	if err != nil {
		return nil, fmt.Errorf("parse audit state ledger %s: %w", AuditStatePath(repoRoot), err)
	}
	return ledger, nil
}

func marshalAuditStateLedger(l *AuditStateLedger) ([]byte, error) {
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return nil, err
	}
	b = append(b, '\n')
	if len(b) <= MaxAuditStateBytes {
		return b, nil
	}
	compact, err := json.Marshal(l)
	if err != nil {
		return nil, err
	}
	if len(compact)+1 <= MaxAuditStateBytes {
		return append(compact, '\n'), nil
	}
	if len(compact) <= MaxAuditStateBytes {
		return compact, nil
	}
	return nil, fmt.Errorf("audit state ledger exceeds maximum allowed size (%d bytes)", MaxAuditStateBytes)
}

func prepareAuditStateSave(l *AuditStateLedger) ([]byte, string, AuditStateLedger, error) {
	if l == nil {
		return nil, "", AuditStateLedger{}, errors.New("cannot save nil audit state ledger")
	}
	targetVersion := l.Version
	if targetVersion == "" {
		targetVersion = auditStateVersion
	} else if targetVersion != auditStateVersion {
		return nil, "", AuditStateLedger{}, fmt.Errorf("unsupported audit state ledger version %q (supported: %q)", targetVersion, auditStateVersion)
	}
	toMarshal := *l
	toMarshal.Version = targetVersion
	if toMarshal.Files == nil {
		toMarshal.Files = map[string]AuditedFileRecord{}
	}
	if toMarshal.Findings == nil {
		toMarshal.Findings = map[model.Fingerprint]AuditFindingRecord{}
	}
	b, err := marshalAuditStateLedger(&toMarshal)
	if err != nil {
		return nil, "", AuditStateLedger{}, err
	}
	return b, targetVersion, toMarshal, nil
}

// Save writes the coverage ledger atomically under an exclusive lock to
// .latis/audit-state.json confined within repoRoot.
func (l *AuditStateLedger) Save(repoRoot string) error {
	b, targetVersion, toMarshal, err := prepareAuditStateSave(l)
	if err != nil {
		return err
	}
	if err := withLedgerLock(repoRoot, func(root *os.Root) error {
		return writeConfinedLatisFileAtomic(root, auditStateRelPath, ".audit-state-", b)
	}); err != nil {
		return err
	}
	l.Version = targetVersion
	if l.Files == nil {
		l.Files = toMarshal.Files
	}
	if l.Findings == nil {
		l.Findings = toMarshal.Findings
	}
	return nil
}

// UpdateAuditState acquires an exclusive ledger lock on .latis inside repoRoot,
// loads .latis/audit-state.json, applies fn, and atomically writes the result.
func UpdateAuditState(repoRoot string, fn func(*AuditStateLedger) error) (*AuditStateLedger, error) {
	return UpdateAuditStateContext(context.Background(), repoRoot, fn)
}

// UpdateAuditStateContext acquires an exclusive ledger lock on .latis inside repoRoot,
// loads .latis/audit-state.json, applies fn, and atomically writes the result while
// respecting context cancellation up to the final atomic rename.
func UpdateAuditStateContext(ctx context.Context, repoRoot string, fn func(*AuditStateLedger) error) (*AuditStateLedger, error) {
	if fn == nil {
		return nil, errors.New("audit state update function is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var updated *AuditStateLedger
	err := withLedgerLock(repoRoot, func(root *os.Root) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		ledger, loadErr := loadAuditStateFromRoot(root, repoRoot)
		if loadErr != nil {
			return loadErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if fnErr := fn(ledger); fnErr != nil {
			return fnErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		b, targetVersion, toMarshal, prepErr := prepareAuditStateSave(ledger)
		if prepErr != nil {
			return prepErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if writeErr := writeConfinedLatisFileAtomicContext(ctx, root, auditStateRelPath, ".audit-state-", b); writeErr != nil {
			return writeErr
		}
		ledger.Version = targetVersion
		if ledger.Files == nil {
			ledger.Files = toMarshal.Files
		}
		if ledger.Findings == nil {
			ledger.Findings = toMarshal.Findings
		}
		updated = ledger
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// CanSkipCleanFile reports whether relFile can be safely skipped during a follow-up scan.
// Only files proven clean under the exact same policy scope and content SHA-256, with zero findings,
// zero CBOM assets, and zero cross-file runtime/SSH signals, are eligible so CBOM and compat checks
// remain 100% lossless.
func (l *AuditStateLedger) CanSkipCleanFile(relFile, contentSHA256, policyName string) bool {
	if l == nil || len(l.Files) == 0 {
		return false
	}
	norm := normalizeLedgerRelPath(relFile)
	rec, ok := l.Files[norm]
	if !ok || rec.ContentSHA256 == "" || !strings.EqualFold(rec.ContentSHA256, contentSHA256) {
		return false
	}
	if len(rec.Scopes) > 0 {
		sc, hasScope := rec.Scopes[policyName]
		if !hasScope {
			return false
		}
		return sc.Clean &&
			sc.FindingCount == 0 &&
			!sc.HasCrossFileSignals &&
			sc.AssetCount == 0
	}
	return rec.Clean &&
		rec.FindingCount == 0 &&
		!rec.HasCrossFileSignals &&
		rec.AssetCount == 0 &&
		rec.Policy == policyName
}

func stripAuditScopeVersion(label string) string {
	idx := strings.LastIndex(label, "-v")
	if idx <= 0 || idx+2 >= len(label) {
		return label
	}
	for _, r := range label[idx+2:] {
		if r < '0' || r > '9' {
			return label
		}
	}
	return label[:idx]
}

func auditScopePackFamily(scope string) string {
	_, packPart, hasPlus := strings.Cut(strings.TrimSpace(scope), "+")
	if !hasPlus {
		return "pqc"
	}
	if base, _, hasCfg := strings.Cut(packPart, "+cfg-"); hasCfg {
		packPart = base
	}
	parts := strings.Split(packPart, "+")
	for i, part := range parts {
		parts[i] = stripAuditScopeVersion(part)
	}
	return strings.Join(parts, "+")
}

// RecordFile validates and upserts one audited file coverage record, preserving
// distinct pack-scope results when the file's ContentSHA256 has not changed.
func (l *AuditStateLedger) RecordFile(rec AuditedFileRecord) error {
	if l == nil {
		return errors.New("cannot record file on nil audit state ledger")
	}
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
	if existing, ok := l.Files[norm]; ok && len(rec.Scopes) == 0 && strings.EqualFold(existing.ContentSHA256, rec.ContentSHA256) {
		merged := make(map[string]AuditedScopeState, len(existing.Scopes)+2)
		if len(existing.Scopes) > 0 {
			for k, v := range existing.Scopes {
				merged[k] = v
			}
		} else if existing.Policy != "" {
			merged[existing.Policy] = AuditedScopeState{
				Clean:               existing.Clean,
				FindingCount:        existing.FindingCount,
				AssetCount:          existing.AssetCount,
				HasCrossFileSignals: existing.HasCrossFileSignals,
				AuditedAt:           existing.AuditedAt,
			}
		}
		targetFamily := auditScopePackFamily(rec.Policy)
		for k := range merged {
			if k != rec.Policy && auditScopePackFamily(k) == targetFamily {
				delete(merged, k)
			}
		}
		merged[rec.Policy] = AuditedScopeState{
			Clean:               rec.Clean,
			FindingCount:        rec.FindingCount,
			AssetCount:          rec.AssetCount,
			HasCrossFileSignals: rec.HasCrossFileSignals,
			AuditedAt:           rec.AuditedAt,
		}
		if len(merged) > 1 {
			rec.Scopes = merged
			allClean := true
			maxFindings := 0
			maxAssets := 0
			anyCross := false
			for _, sc := range merged {
				if !sc.Clean || sc.FindingCount > 0 {
					allClean = false
				}
				if sc.FindingCount > maxFindings {
					maxFindings = sc.FindingCount
				}
				if sc.AssetCount > maxAssets {
					maxAssets = sc.AssetCount
				}
				if sc.HasCrossFileSignals {
					anyCross = true
				}
			}
			rec.Clean = allClean
			rec.FindingCount = maxFindings
			rec.AssetCount = maxAssets
			rec.HasCrossFileSignals = anyCross
		}
	}
	l.Files[norm] = rec
	return nil
}

// UpsertFinding validates and records a finding verification state by fingerprint.
// Existing RuleID, File, and CommitSHA metadata are preserved when omitted on update.
func (l *AuditStateLedger) UpsertFinding(rec AuditFindingRecord) error {
	if l == nil {
		return errors.New("cannot upsert finding on nil audit state ledger")
	}
	rec.Fingerprint = model.Fingerprint(strings.TrimSpace(string(rec.Fingerprint)))
	rec.Origin = strings.TrimSpace(rec.Origin)
	rec.EvidenceCommitSHA = strings.TrimSpace(rec.EvidenceCommitSHA)
	if strings.EqualFold(rec.Origin, "manual") {
		rec.Origin = "manual"
		rec.ManualAssertion = true
	} else if rec.ManualAssertion && rec.Origin == "" {
		rec.Origin = "manual"
	}
	if err := validateAuditFindingRecord(rec); err != nil {
		return err
	}
	if rec.UpdatedAt == "" {
		rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if l.Findings == nil {
		l.Findings = map[model.Fingerprint]AuditFindingRecord{}
	}
	if existing, ok := l.Findings[rec.Fingerprint]; ok {
		if rec.RuleID == "" {
			rec.RuleID = existing.RuleID
		}
		if rec.File == "" {
			rec.File = existing.File
		}
		if rec.CommitSHA == "" {
			rec.CommitSHA = existing.CommitSHA
		}
	}
	l.Findings[rec.Fingerprint] = rec
	l.UpdatedAt = rec.UpdatedAt
	return nil
}

// ManualAssertions returns the number of finding records marked as caller-supplied manual assertions.
func (l *AuditStateLedger) ManualAssertions() int {
	if l == nil {
		return 0
	}
	count := 0
	for _, rec := range l.Findings {
		if rec.IsManualAssertion() {
			count++
		}
	}
	return count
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
		f.ManualAssertion = rec.IsManualAssertion()
		f.Origin = rec.Origin
		if f.ManualAssertion && f.Origin == "" {
			f.Origin = "manual"
		}
		if rec.EvidenceCommitSHA != "" {
			f.EvidenceCommitSHA = rec.EvidenceCommitSHA
		} else if f.ManualAssertion && rec.CommitSHA != "" {
			f.EvidenceCommitSHA = rec.CommitSHA
		}
		return
	}
	if f.AuditStatus != "" && f.EvidenceSource != "" {
		return
	}
	if IsLiveWireFileRef(f.File) {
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
		fp := model.Fingerprint(strings.TrimSpace(string(f.Fingerprint)))
		if fp == "" {
			continue
		}
		f.Fingerprint = fp
		status := f.AuditStatus
		source := f.EvidenceSource
		if status == "" || source == "" {
			if IsLiveWireFileRef(f.File) {
				status = model.AuditConfirmed
				source = model.EvidenceWire
			} else {
				status = model.AuditNeedsValidation
				source = model.EvidenceStatic
			}
		}

		reason := ""
		if existing, ok := l.Findings[f.Fingerprint]; ok {
			// Never downgrade explicit confirmed/rejected, non-static provenance, or manual
			// assertions on a static rescan.
			if source == model.EvidenceStatic &&
				(existing.EvidenceSource != model.EvidenceStatic || existing.Status != model.AuditNeedsValidation || existing.IsManualAssertion()) {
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
	LedgerPath       string `json:"ledger_path"`
	Policy           string `json:"policy,omitempty"`
	CommitSHA        string `json:"commit_sha,omitempty"`
	UpdatedAt        string `json:"updated_at,omitempty"`
	TotalFiles       int    `json:"total_files"`
	CleanFiles       int    `json:"clean_files"`
	SkippableFiles   int    `json:"skippable_files"`
	TotalFindings    int    `json:"total_findings"`
	Confirmed        int    `json:"confirmed"`
	NeedsValidation  int    `json:"needs_validation"`
	Rejected         int    `json:"rejected"`
	ManualAssertions int    `json:"manual_assertions,omitempty"`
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

	activeFindingFiles := make(map[string]bool, len(l.Findings))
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
		if rec.IsManualAssertion() {
			s.ManualAssertions++
		}
		if rec.File != "" && !IsLiveWireFileRef(rec.File) && rec.Status != model.AuditRejected {
			if norm := normalizeLedgerRelPath(rec.File); norm != "" {
				activeFindingFiles[norm] = true
			}
		}
	}

	s.TotalFiles = len(l.Files)
	for rel, rec := range l.Files {
		norm := normalizeLedgerRelPath(rel)
		if activeFindingFiles[norm] {
			continue
		}
		if rec.IsCleanAcrossScopes() {
			s.CleanFiles++
		}
		if l.Policy != "" {
			if l.CanSkipCleanFile(norm, rec.ContentSHA256, l.Policy) {
				s.SkippableFiles++
			}
		} else if rec.IsCleanAcrossScopes() && !rec.HasCrossFileSignals && rec.AssetCount == 0 {
			s.SkippableFiles++
		}
	}
	return s
}

// IsLiveWireFileRef reports whether fileRef denotes a live wire probe endpoint rather than a repository path.
func IsLiveWireFileRef(fileRef string) bool {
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
	cleaned := strings.TrimPrefix(path.Clean(replaced), "./")
	return cleaned
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 || s[1] != ':' {
		return false
	}
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func validateAuditedFileRecord(key string, rec AuditedFileRecord) error {
	if strings.ContainsRune(key, '\x00') || strings.ContainsRune(rec.File, '\x00') {
		return fmt.Errorf("invalid file path containing NUL byte %q", key)
	}
	norm := normalizeLedgerRelPath(key)
	if norm == "" || norm == "." || strings.HasPrefix(norm, "/") || norm == ".." || strings.HasPrefix(norm, "../") || strings.Contains(norm, "/../") || hasWindowsDrivePrefix(norm) || filepath.VolumeName(key) != "" {
		return fmt.Errorf("invalid relative file path %q", key)
	}
	if rec.File != "" && (hasWindowsDrivePrefix(normalizeLedgerRelPath(rec.File)) || filepath.VolumeName(rec.File) != "" || normalizeLedgerRelPath(rec.File) != norm) {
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
	for scopeKey, sc := range rec.Scopes {
		if strings.TrimSpace(scopeKey) == "" || strings.TrimSpace(scopeKey) != scopeKey {
			return fmt.Errorf("scope key %q must be non-empty and trimmed", scopeKey)
		}
		if sc.FindingCount < 0 {
			return fmt.Errorf("scope %q finding_count must be >= 0, got %d", scopeKey, sc.FindingCount)
		}
		if sc.AssetCount < 0 {
			return fmt.Errorf("scope %q asset_count must be >= 0, got %d", scopeKey, sc.AssetCount)
		}
		if sc.Clean && sc.FindingCount > 0 {
			return fmt.Errorf("inconsistent scope %q: clean=true with finding_count=%d", scopeKey, sc.FindingCount)
		}
		if rec.Clean && (!sc.Clean || sc.FindingCount > 0) {
			return fmt.Errorf("inconsistent record: clean=true while scope %q has clean=%v finding_count=%d", scopeKey, sc.Clean, sc.FindingCount)
		}
	}
	return nil
}

func validateAuditFindingRecord(rec AuditFindingRecord) error {
	if strings.TrimSpace(string(rec.Fingerprint)) == "" {
		return errors.New("fingerprint is required")
	}
	if strings.ContainsRune(rec.Origin, '\x00') || strings.ContainsRune(rec.EvidenceCommitSHA, '\x00') {
		return errors.New("audit finding metadata must not contain NUL bytes")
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
