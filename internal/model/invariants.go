package model

import (
	"errors"
	"fmt"
	"strings"
)

// IsValid reports whether s is a defined GateStatus enum value.
func (s GateStatus) IsValid() bool {
	switch s {
	case GatePass, GateFail:
		return true
	default:
		return false
	}
}

// IsValid reports whether s is a defined FeedbackStatus enum value.
func (s FeedbackStatus) IsValid() bool {
	switch s {
	case FeedbackUseful, FeedbackFalsePos, FeedbackUnimportant:
		return true
	default:
		return false
	}
}

// IsValid reports whether s is a defined AuditStatus enum value.
func (s AuditStatus) IsValid() bool {
	switch s {
	case AuditConfirmed, AuditNeedsValidation, AuditRejected:
		return true
	default:
		return false
	}
}

// IsValid reports whether s is a defined EvidenceSource enum value.
func (s EvidenceSource) IsValid() bool {
	switch s {
	case EvidenceStatic, EvidenceWire, EvidenceRuntime, EvidenceChallenger, EvidenceHuman:
		return true
	default:
		return false
	}
}

// IsCryptoPosture reports whether p is one of the four cryptographic PQC readiness postures
// valid on inventoried CBOM Asset records.
func (p Posture) IsCryptoPosture() bool {
	switch p {
	case PosturePQCReady, PostureStopgap, PostureQuantumSafe, PostureQuantumVulnerable:
		return true
	case PostureNonCompliant:
		return false
	default:
		return false
	}
}

// IsValid reports whether p is a defined Posture enum value.
func (p Posture) IsValid() bool {
	return p.IsCryptoPosture() || p == PostureNonCompliant
}

// IsValid reports whether s is a defined Severity enum value.
func (s Severity) IsValid() bool {
	switch s {
	case SeverityError, SeverityWarning, SeverityNote:
		return true
	default:
		return false
	}
}

// IsValid reports whether k is a defined FindingSubkind enum value.
func (k FindingSubkind) IsValid() bool {
	switch k {
	case SubkindNone, SubkindSSHWarnWeakCrypto:
		return true
	default:
		return false
	}
}

// IsValid reports whether p is a defined PackID enum value.
func (p PackID) IsValid() bool {
	switch p {
	case PackPQC, PackHardening, PackAgentSec, PackSupplyChain, PackAll:
		return true
	default:
		return false
	}
}

// IsValid reports whether e is a defined ExposureClass enum value.
func (e ExposureClass) IsValid() bool {
	switch e {
	case ExposureUnknown, ExposurePublic, ExposurePrivate:
		return true
	default:
		return false
	}
}

// ValidateInvariants checks runtime domain invariants on a Finding.
func (f Finding) ValidateInvariants() error {
	if strings.TrimSpace(string(f.RuleID)) == "" {
		return errors.New("finding invariant violated: empty rule_id")
	}
	if strings.TrimSpace(string(f.Fingerprint)) == "" {
		return fmt.Errorf("finding invariant violated (%s): empty fingerprint", f.RuleID)
	}
	if strings.TrimSpace(f.File) == "" {
		return fmt.Errorf("finding invariant violated (%s): empty file", f.RuleID)
	}
	if f.Line < 0 {
		return fmt.Errorf("finding invariant violated (%s at %s): negative line %d", f.RuleID, f.File, f.Line)
	}
	if strings.TrimSpace(f.Message) == "" {
		return fmt.Errorf("finding invariant violated (%s at %s): empty message", f.RuleID, f.File)
	}
	if !f.Severity.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid severity %q", f.RuleID, f.Severity)
	}
	if !f.Posture.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid posture %q", f.RuleID, f.Posture)
	}
	if f.Feedback != "" && !f.Feedback.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid feedback %q", f.RuleID, f.Feedback)
	}
	if (f.AuditStatus == "") != (f.EvidenceSource == "") {
		return fmt.Errorf("finding invariant violated (%s): audit_status (%q) and evidence_source (%q) must be set together", f.RuleID, f.AuditStatus, f.EvidenceSource)
	}
	if f.AuditStatus != "" && !f.AuditStatus.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid audit_status %q", f.RuleID, f.AuditStatus)
	}
	if f.EvidenceSource != "" && !f.EvidenceSource.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid evidence_source %q", f.RuleID, f.EvidenceSource)
	}
	if f.DriftDetails != nil && f.Triage != "" && !f.Triage.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid triage %q", f.RuleID, f.Triage)
	}
	if !f.Subkind.IsValid() {
		return fmt.Errorf("finding invariant violated (%s): invalid subkind %q", f.RuleID, f.Subkind)
	}
	return nil
}

// ValidateInvariants checks runtime domain invariants on an Asset.
func (a Asset) ValidateInvariants() error {
	if strings.TrimSpace(a.BomRef) == "" {
		return errors.New("asset invariant violated: empty bom_ref")
	}
	if strings.TrimSpace(a.Name) == "" {
		return fmt.Errorf("asset invariant violated (%s): empty name", a.BomRef)
	}
	if strings.TrimSpace(a.AssetType) == "" {
		return fmt.Errorf("asset invariant violated (%s): empty asset_type", a.BomRef)
	}
	if strings.TrimSpace(a.File) == "" {
		return fmt.Errorf("asset invariant violated (%s): empty file", a.BomRef)
	}
	if a.Line < 0 {
		return fmt.Errorf("asset invariant violated (%s): negative line %d", a.BomRef, a.Line)
	}
	if !a.Posture.IsCryptoPosture() {
		return fmt.Errorf("asset invariant violated (%s): invalid posture %q", a.BomRef, a.Posture)
	}
	if a.NISTQuantumLevel < 0 || a.NISTQuantumLevel > 5 {
		return fmt.Errorf("asset invariant violated (%s): out-of-range NIST quantum level %d", a.BomRef, a.NISTQuantumLevel)
	}
	return nil
}

// ValidateInvariants checks runtime domain invariants on a ScanResult.
func (r *ScanResult) ValidateInvariants() error {
	if r == nil {
		return errors.New("scan result invariant violated: nil ScanResult")
	}
	if r.Pack != "" && !r.Pack.IsValid() {
		return fmt.Errorf("scan result invariant violated: invalid pack %q", r.Pack)
	}
	if r.FilesScanned < 0 || r.CertsInspected < 0 || r.ExemptedCount < 0 || r.TestSuppressed < 0 || r.FeedbackMuted < 0 || r.ExpiredWaivers < 0 || r.AuditSkipped < 0 || r.SizeSkipped < 0 || r.NonRegularSkipped < 0 || r.ParseErrors < 0 {
		return errors.New("scan result invariant violated: negative counter")
	}
	if (r.SizeSkipped == 0 && len(r.SizeSkippedFiles) > 0) || len(r.SizeSkippedFiles) > r.SizeSkipped || len(r.SizeSkippedFiles) > MaxDisclosedPaths {
		return fmt.Errorf("scan result invariant violated: size_skipped=%d inconsistent with %d size_skipped_files", r.SizeSkipped, len(r.SizeSkippedFiles))
	}
	if (r.ParseErrors == 0 && len(r.ParseErrorFiles) > 0) || len(r.ParseErrorFiles) > r.ParseErrors || len(r.ParseErrorFiles) > MaxDisclosedPaths {
		return fmt.Errorf("scan result invariant violated: parse_errors=%d inconsistent with %d parse_error_files", r.ParseErrors, len(r.ParseErrorFiles))
	}
	for i, f := range r.ActiveFindings {
		if f.Exempted {
			return fmt.Errorf("scan result invariant violated: active finding %d (%s) is marked exempted", i, f.Fingerprint)
		}
		if err := f.ValidateInvariants(); err != nil {
			return fmt.Errorf("active finding %d: %w", i, err)
		}
	}
	seenRefs := make(map[string]struct{}, len(r.Assets))
	for i, a := range r.Assets {
		if err := a.ValidateInvariants(); err != nil {
			return fmt.Errorf("asset %d: %w", i, err)
		}
		if _, dup := seenRefs[a.BomRef]; dup {
			return fmt.Errorf("scan result invariant violated: duplicate asset bom_ref %q", a.BomRef)
		}
		seenRefs[a.BomRef] = struct{}{}
	}
	return nil
}

// ValidateInvariants checks runtime domain invariants on an AgentPolicyDiffSummary.
func (s AgentPolicyDiffSummary) ValidateInvariants() error {
	if !s.Outcome.IsValid() {
		return fmt.Errorf("agent policy diff invariant violated: invalid outcome %q", s.Outcome)
	}
	if !s.ReasonCode.IsValid() {
		return fmt.Errorf("agent policy diff invariant violated: invalid reason_code %q", s.ReasonCode)
	}
	if s.Triage != "" && !s.Triage.IsValid() {
		return fmt.Errorf("agent policy diff invariant violated: invalid triage %q", s.Triage)
	}
	if s.Counterexample != nil {
		if err := s.Counterexample.ValidateInvariants(); err != nil {
			return fmt.Errorf("agent policy diff counterexample: %w", err)
		}
	}
	return nil
}

// ValidateInvariants checks runtime domain invariants on a DiffResult.
func (d *DiffResult) ValidateInvariants() error {
	if d == nil {
		return errors.New("diff result invariant violated: nil DiffResult")
	}
	if d.Pack != "" && !d.Pack.IsValid() {
		return fmt.Errorf("diff result invariant violated: invalid pack %q", d.Pack)
	}
	if d.SizeSkipped < 0 || d.ParseErrors < 0 {
		return errors.New("diff result invariant violated: negative counter")
	}
	if (d.SizeSkipped == 0 && len(d.SizeSkippedFiles) > 0) || len(d.SizeSkippedFiles) > d.SizeSkipped || len(d.SizeSkippedFiles) > MaxDisclosedPaths {
		return fmt.Errorf("diff result invariant violated: size_skipped=%d inconsistent with %d size_skipped_files", d.SizeSkipped, len(d.SizeSkippedFiles))
	}
	if (d.ParseErrors == 0 && len(d.ParseErrorFiles) > 0) || len(d.ParseErrorFiles) > d.ParseErrors || len(d.ParseErrorFiles) > MaxDisclosedPaths {
		return fmt.Errorf("diff result invariant violated: parse_errors=%d inconsistent with %d parse_error_files", d.ParseErrors, len(d.ParseErrorFiles))
	}
	if d.AgentPolicyDiff != nil {
		if err := d.AgentPolicyDiff.ValidateInvariants(); err != nil {
			return err
		}
	}
	if !d.GateStatus.IsValid() {
		return fmt.Errorf("diff result invariant violated: invalid gate_status %q", d.GateStatus)
	}
	if d.GateStatus == GatePass && len(d.Regressions) > 0 {
		return fmt.Errorf("diff result invariant violated: GatePass with %d regressions", len(d.Regressions))
	}
	if d.GateStatus == GateFail && len(d.Regressions) == 0 {
		return errors.New("diff result invariant violated: GateFail with zero regressions")
	}
	if d.Decision != "" && !d.Decision.IsValid() {
		return fmt.Errorf("diff result invariant violated: invalid decision %q", d.Decision)
	}
	if d.EvaluatedOptions != nil {
		wantDecision := GatePass
		if d.GateStatus == GateFail || (d.EvaluatedOptions.FailOnCompat && len(d.CompatIssues) > 0) || d.SizeSkipped > 0 {
			wantDecision = GateFail
		}
		if d.Decision != wantDecision {
			return fmt.Errorf("diff result invariant violated: decision %q does not match evaluated options (want %q)", d.Decision, wantDecision)
		}
		if d.Decision == GatePass && len(d.BlockingReasons) > 0 {
			return fmt.Errorf("diff result invariant violated: GatePass decision with blocking reasons %v", d.BlockingReasons)
		}
		if d.Decision == GateFail && len(d.BlockingReasons) == 0 {
			return errors.New("diff result invariant violated: GateFail decision with empty blocking reasons")
		}
	} else if d.SizeSkipped > 0 && d.Decision == GatePass {
		return errors.New("diff result invariant violated: GatePass decision with non-zero size_skipped")
	}
	for i, f := range d.Regressions {
		if err := f.ValidateInvariants(); err != nil {
			return fmt.Errorf("regression %d: %w", i, err)
		}
	}
	for i, f := range d.CompatIssues {
		if err := f.ValidateInvariants(); err != nil {
			return fmt.Errorf("compat issue %d: %w", i, err)
		}
	}
	return nil
}
