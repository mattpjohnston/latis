package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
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
	var ledger FeedbackLedger
	if err := json.Unmarshal(data, &ledger); err != nil {
		return nil, fmt.Errorf("parse feedback ledger: %w", err)
	}
	if ledger.Version == "" {
		ledger.Version = "1"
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

// LoadFeedback reads and validates .latis/feedback.json at the boundary.
// Missing files return an empty ledger.
func LoadFeedback(repoRoot string) (*FeedbackLedger, error) {
	p := LedgerPath(repoRoot)
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return &FeedbackLedger{Version: "1", Entries: []FeedbackEntry{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read feedback ledger: %w", err)
	}
	ledger, err := ParseFeedback(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return ledger, nil
}

// Save writes the feedback ledger atomically to .latis/feedback.json.
func (l *FeedbackLedger) Save(repoRoot string) error {
	p := LedgerPath(repoRoot)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return fmt.Errorf("create .latis dir: %w", err)
	}
	l.Version = "1"
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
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
