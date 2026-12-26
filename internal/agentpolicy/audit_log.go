package agentpolicy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"sync"
	"time"
)

const (
	redactedUnknownMarker = "<unknown>"
	redactedInvalidPath   = "<invalid>"
)

// ActionRecord stores a single secret-redacted agent policy decision event.
type ActionRecord struct {
	Seq        int    `json:"seq"`
	Tool       string `json:"tool"`
	TargetRel  string `json:"target_rel"`
	Decision   string `json:"decision"`
	ReasonCode string `json:"reason_code"`
	Bytes      int    `json:"bytes"`
	TS         string `json:"ts"`
}

// ActionSummary summarizes an ActionLog with its enforcement level and canonical SHA-256 digest.
type ActionSummary struct {
	EnforcementLevel EnforcementLevel `json:"enforcement_level"`
	Digest           string           `json:"digest"`
	Count            int              `json:"count"`
	DeniedCount      int              `json:"denied_count"`
}

// ActionLog is a concurrency-safe, append-only secret-redacted audit log of agent policy decisions.
type ActionLog struct {
	mu      sync.Mutex
	records []ActionRecord
}

// NewActionLog constructs an empty ActionLog.
func NewActionLog() *ActionLog {
	return &ActionLog{}
}

// Record appends a secret-redacted decision event. Raw file contents, environment values,
// tokens, unrecognized tool or reason strings, and unsafe paths are never persisted.
func (l *ActionLog) Record(tool, targetRel, decision, reasonCode string, fileBytes int, ts time.Time) {
	if l == nil {
		return
	}

	safeTool := redactedUnknownMarker
	if IsKnownTool(tool) {
		safeTool = tool
	}

	safeTarget := ""
	if targetRel != "" {
		if norm, err := NormalizeRelPath(targetRel); err == nil {
			safeTarget = norm
		} else {
			safeTarget = redactedInvalidPath
		}
	}

	safeDecision := "deny"
	if decision == "allow" {
		safeDecision = "allow"
	}

	safeReason := redactedUnknownMarker
	if isKnownReasonCode(reasonCode) {
		safeReason = reasonCode
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	rec := ActionRecord{
		Seq:        len(l.records) + 1,
		Tool:       safeTool,
		TargetRel:  safeTarget,
		Decision:   safeDecision,
		ReasonCode: safeReason,
		Bytes:      fileBytes,
		TS:         ts.UTC().Format(time.RFC3339Nano),
	}
	l.records = append(l.records, rec)
}

// Records returns a defensive copy of all recorded events in sequence order.
func (l *ActionLog) Records() []ActionRecord {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.records)
}

type canonicalActionRecord struct {
	Bytes      int    `json:"bytes"`
	Decision   string `json:"decision"`
	ReasonCode string `json:"reason_code"`
	Seq        int    `json:"seq"`
	TargetRel  string `json:"target_rel"`
	Tool       string `json:"tool"`
	TS         string `json:"ts"`
}

// Summary computes the enforcement summary and canonical SHA-256 digest of the action log.
func (l *ActionLog) Summary(level EnforcementLevel) ActionSummary {
	var snapshot []ActionRecord
	if l != nil {
		l.mu.Lock()
		snapshot = slices.Clone(l.records)
		l.mu.Unlock()
	}

	canonical := make([]canonicalActionRecord, len(snapshot))
	denied := 0
	for i, r := range snapshot {
		if r.Decision == "deny" {
			denied++
		}
		canonical[i] = canonicalActionRecord{
			Bytes:      r.Bytes,
			Decision:   r.Decision,
			ReasonCode: r.ReasonCode,
			Seq:        r.Seq,
			TargetRel:  r.TargetRel,
			Tool:       r.Tool,
			TS:         r.TS,
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(canonical)
	encoded := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	sum := sha256.Sum256(encoded)

	return ActionSummary{
		EnforcementLevel: level,
		Digest:           "sha256:" + hex.EncodeToString(sum[:]),
		Count:            len(snapshot),
		DeniedCount:      denied,
	}
}
