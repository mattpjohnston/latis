package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
)

const (
	feedbackLedgerVersion = "1"
	maxFeedbackBytes      = 16 * 1024 * 1024
	feedbackRelPath       = ".latis/feedback.json"
)

var (
	feedbackTopKeys = map[string]bool{
		"version": true,
		"entries": true,
	}
	feedbackEntryKeys = map[string]bool{
		"fingerprint": true,
		"rule_id":     true,
		"file":        true,
		"status":      true,
		"reason":      true,
		"commit_sha":  true,
		"expires_at":  true,
		"updated_at":  true,
	}
)

// FeedbackEntry records human triage or a time-bounded waiver in .latis/feedback.json.
type FeedbackEntry struct {
	Fingerprint model.Fingerprint    `json:"fingerprint"`
	RuleID      model.RuleID         `json:"rule_id"`
	File        string               `json:"file"`
	Status      model.FeedbackStatus `json:"status"`
	Reason      string               `json:"reason,omitempty"`
	CommitSHA   string               `json:"commit_sha,omitempty"`
	ExpiresAt   string               `json:"expires_at,omitempty"`
	UpdatedAt   string               `json:"updated_at"`

	parsedExpiry time.Time
	hasExpiry    bool
}

// FeedbackLedger stores deterministic per-repo human triage signals and waivers.
type FeedbackLedger struct {
	Version string          `json:"version"`
	Entries []FeedbackEntry `json:"entries"`
}

// LedgerPath returns the canonical feedback ledger path inside a repository.
func LedgerPath(repoRoot string) string {
	return filepath.Join(repoRoot, ".latis", "feedback.json")
}

// ParseFeedback decodes and validates raw .latis/feedback.json bytes at the boundary.
func ParseFeedback(data []byte) (*FeedbackLedger, error) {
	topFields, err := decodeStrictObjectKeys(data, feedbackTopKeys)
	if err != nil {
		return nil, fmt.Errorf("parse feedback ledger: %w", err)
	}
	if rawEntries, ok := topFields["entries"]; ok {
		trimmed := bytes.TrimSpace(rawEntries)
		if !bytes.Equal(trimmed, []byte("null")) {
			var rawList []json.RawMessage
			if arrErr := json.Unmarshal(trimmed, &rawList); arrErr != nil {
				return nil, fmt.Errorf("parse feedback ledger entries: %w", arrErr)
			}
			for i, item := range rawList {
				if _, itemErr := decodeStrictObjectKeys(item, feedbackEntryKeys); itemErr != nil {
					return nil, fmt.Errorf("feedback ledger entry %d: %w", i, itemErr)
				}
			}
		}
	}

	var ledger FeedbackLedger
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ledger); err != nil {
		return nil, fmt.Errorf("parse feedback ledger: %w", err)
	}
	if ledger.Version == "" {
		ledger.Version = feedbackLedgerVersion
	} else if ledger.Version != feedbackLedgerVersion {
		return nil, fmt.Errorf("unsupported feedback ledger version %q (supported: %q)", ledger.Version, feedbackLedgerVersion)
	}
	if ledger.Entries == nil {
		ledger.Entries = []FeedbackEntry{}
	}
	for i := range ledger.Entries {
		if err := validateAndParseEntry(&ledger.Entries[i]); err != nil {
			return nil, fmt.Errorf("feedback ledger entry %d (%s): %w", i, ledger.Entries[i].Fingerprint, err)
		}
	}
	return &ledger, nil
}

func loadFeedbackFromRoot(root *os.Root, repoRoot string) (*FeedbackLedger, error) {
	data, exists, err := readConfinedLatisFileFromRoot(root, feedbackRelPath, maxFeedbackBytes)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &FeedbackLedger{Version: feedbackLedgerVersion, Entries: []FeedbackEntry{}}, nil
	}
	ledger, err := ParseFeedback(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", LedgerPath(repoRoot), err)
	}
	return ledger, nil
}

// LoadFeedback reads and validates .latis/feedback.json confined within repoRoot.
// Missing files return an empty ledger. Symlinks and oversized files are rejected.
func LoadFeedback(repoRoot string) (*FeedbackLedger, error) {
	data, exists, err := readConfinedLatisFile(repoRoot, feedbackRelPath, maxFeedbackBytes)
	if err != nil {
		return nil, err
	}
	if !exists {
		return &FeedbackLedger{Version: feedbackLedgerVersion, Entries: []FeedbackEntry{}}, nil
	}
	ledger, err := ParseFeedback(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", LedgerPath(repoRoot), err)
	}
	return ledger, nil
}

func prepareFeedbackSave(l *FeedbackLedger) ([]byte, string, []FeedbackEntry, error) {
	if l == nil {
		return nil, "", nil, errors.New("cannot save nil feedback ledger")
	}
	targetVersion := l.Version
	if targetVersion == "" {
		targetVersion = feedbackLedgerVersion
	} else if targetVersion != feedbackLedgerVersion {
		return nil, "", nil, fmt.Errorf("unsupported feedback ledger version %q (supported: %q)", targetVersion, feedbackLedgerVersion)
	}
	toMarshal := *l
	toMarshal.Version = targetVersion
	if toMarshal.Entries == nil {
		toMarshal.Entries = []FeedbackEntry{}
	}
	b, err := json.MarshalIndent(&toMarshal, "", "  ")
	if err != nil {
		return nil, "", nil, err
	}
	b = append(b, '\n')
	if len(b) > maxFeedbackBytes {
		return nil, "", nil, fmt.Errorf("feedback ledger exceeds maximum allowed size (%d bytes)", maxFeedbackBytes)
	}
	return b, targetVersion, toMarshal.Entries, nil
}

// Save writes the feedback ledger atomically under an exclusive lock to
// .latis/feedback.json confined within repoRoot.
func (l *FeedbackLedger) Save(repoRoot string) error {
	b, targetVersion, entries, err := prepareFeedbackSave(l)
	if err != nil {
		return err
	}
	if err := withLedgerLock(repoRoot, func(root *os.Root) error {
		return writeConfinedLatisFileAtomic(root, feedbackRelPath, ".feedback-", b)
	}); err != nil {
		return err
	}
	l.Version = targetVersion
	if l.Entries == nil {
		l.Entries = entries
	}
	return nil
}

// UpdateFeedback acquires an exclusive ledger lock on .latis inside repoRoot,
// loads .latis/feedback.json, applies fn, and atomically writes the result.
func UpdateFeedback(repoRoot string, fn func(*FeedbackLedger) error) (*FeedbackLedger, error) {
	if fn == nil {
		return nil, errors.New("feedback update function is required")
	}
	var updated *FeedbackLedger
	err := withLedgerLock(repoRoot, func(root *os.Root) error {
		ledger, loadErr := loadFeedbackFromRoot(root, repoRoot)
		if loadErr != nil {
			return loadErr
		}
		if fnErr := fn(ledger); fnErr != nil {
			return fnErr
		}
		b, targetVersion, entries, prepErr := prepareFeedbackSave(ledger)
		if prepErr != nil {
			return prepErr
		}
		if writeErr := writeConfinedLatisFileAtomic(root, feedbackRelPath, ".feedback-", b); writeErr != nil {
			return writeErr
		}
		ledger.Version = targetVersion
		if ledger.Entries == nil {
			ledger.Entries = entries
		}
		updated = ledger
		return nil
	})
	if err != nil {
		return nil, err
	}
	return updated, nil
}

// Upsert validates at the boundary and inserts or updates an entry by fingerprint.
func (l *FeedbackLedger) Upsert(entry FeedbackEntry) error {
	if err := validateAndParseEntry(&entry); err != nil {
		return err
	}
	if entry.UpdatedAt == "" {
		entry.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	for i := range l.Entries {
		if l.Entries[i].Fingerprint == entry.Fingerprint {
			l.Entries[i] = entry
			return nil
		}
	}
	l.Entries = append(l.Entries, entry)
	return nil
}

// Lookup returns an active (non-expired) feedback entry for a finding fingerprint.
func (l *FeedbackLedger) Lookup(fingerprint model.Fingerprint, now time.Time) (FeedbackEntry, bool) {
	if l == nil {
		return FeedbackEntry{}, false
	}
	for _, e := range l.Entries {
		if e.Fingerprint != fingerprint {
			continue
		}
		if e.hasExpiry && now.After(e.parsedExpiry) {
			return FeedbackEntry{}, false
		}
		return e, true
	}
	return FeedbackEntry{}, false
}

// LookupExpiredWaiver reports whether fingerprint had a muting waiver
// (false_positive or technically_correct_but_unimportant) whose expires_at
// timestamp is strictly before now, returning its recorded ExpiresAt value.
func (l *FeedbackLedger) LookupExpiredWaiver(fingerprint model.Fingerprint, now time.Time) (string, bool) {
	if l == nil {
		return "", false
	}
	for _, e := range l.Entries {
		if e.Fingerprint != fingerprint {
			continue
		}
		if (e.Status == model.FeedbackFalsePos || e.Status == model.FeedbackUnimportant) &&
			e.hasExpiry && now.After(e.parsedExpiry) {
			return e.ExpiresAt, true
		}
		return "", false
	}
	return "", false
}

func validateAndParseEntry(e *FeedbackEntry) error {
	if strings.TrimSpace(string(e.Fingerprint)) == "" {
		return errors.New("fingerprint is required")
	}
	switch e.Status {
	case model.FeedbackUseful, model.FeedbackFalsePos, model.FeedbackUnimportant:
	default:
		return fmt.Errorf("invalid feedback status %q (valid: useful, false_positive, technically_correct_but_unimportant)", e.Status)
	}
	if e.ExpiresAt != "" {
		exp, err := parseExpiry(e.ExpiresAt)
		if err != nil {
			return err
		}
		e.parsedExpiry = exp
		e.hasExpiry = true
	}
	return nil
}

func parseExpiry(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("invalid expires_at %q (expected RFC3339 or YYYY-MM-DD)", s)
}
