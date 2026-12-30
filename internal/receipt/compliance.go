package receipt

import (
	"fmt"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
)

// ComplianceStatus describes the evidence for a mapped control within the receipt's scope.
type ComplianceStatus string

// Compliance status values.
const (
	ComplianceSatisfied     ComplianceStatus = "satisfied"
	CompliancePartial       ComplianceStatus = "partial"
	ComplianceUnsatisfied   ComplianceStatus = "unsatisfied"
	ComplianceNotApplicable ComplianceStatus = "not_applicable"
)

// AuditControlFinding is a current or historical ledger observation about a rule.
type AuditControlFinding struct {
	RuleID    model.RuleID
	Status    model.AuditStatus
	CommitSHA string
}

// AuditControlInput supplies additional negative evidence for the evaluated revision and policy.
// Ledger state is mutable and can contain manual assertions, so it cannot establish coverage.
type AuditControlInput struct {
	Policy   string
	Findings []AuditControlFinding
}

// ComplianceEvidenceRefs identifies which receipt, obligations, and rules support the mapping.
type ComplianceEvidenceRefs struct {
	ReceiptID       string                `json:"receipt_id"`
	Policy          string                `json:"policy"`
	Pack            model.PackID          `json:"pack"`
	ProvenanceClass model.ProvenanceClass `json:"provenance_class"`
	TrustedProducer TrustedProducerStatus `json:"trusted_producer"`
	KeyID           string                `json:"key_id,omitempty"`
	ObligationIDs   []string              `json:"obligation_ids"`
	RuleIDs         []model.RuleID        `json:"rule_ids"`
	ActiveRuleIDs   []model.RuleID        `json:"active_rule_ids,omitempty"`
}

// ComplianceControl describes one technical check associated with a framework requirement.
type ComplianceControl struct {
	Framework    string                 `json:"framework"`
	ID           string                 `json:"id"`
	Title        string                 `json:"title"`
	Status       ComplianceStatus       `json:"status"`
	Reason       string                 `json:"reason"`
	EvidenceRefs ComplianceEvidenceRefs `json:"evidence_refs"`
}

// ComplianceReport describes the evidence for scoped checks on one evaluated change.
type ComplianceReport struct {
	ReceiptID      string              `json:"receipt_id"`
	HeadCommitSHA  string              `json:"head_commit_sha,omitempty"`
	StepID         string              `json:"step_id,omitempty"`
	ChangeAccepted bool                `json:"change_accepted"`
	Scope          string              `json:"scope"`
	SkippedChecks  []string            `json:"skipped_checks,omitempty"`
	Reasons        []string            `json:"reasons,omitempty"`
	Controls       []ComplianceControl `json:"controls"`
}

type complianceCheck struct {
	title          string
	pack           model.PackID
	rules          []model.RuleID
	obligationIDs  []string
	allObligations bool
	needsSignature bool
	needsLiveProbe bool
}

var (
	keyEstablishment = complianceCheck{
		title: "Post-quantum TLS key establishment",
		pack:  model.PackPQC,
		rules: []model.RuleID{"LATIS-TLS-001", "LATIS-TLS-002"},
	}
	cryptoReadiness = complianceCheck{
		title: "Runtime readiness for post-quantum cryptography",
		pack:  model.PackPQC,
		rules: []model.RuleID{"LATIS-COMPAT-001", "LATIS-DEP-001"},
	}
	signatureTransition = complianceCheck{
		title: "Asymmetric algorithm and certificate transition",
		pack:  model.PackPQC,
		rules: []model.RuleID{"LATIS-ASYM-001", "LATIS-CERT-001", "LATIS-SSH-002"},
	}
	accessControls = complianceCheck{
		title:         "Least-privilege access and API authentication",
		pack:          model.PackHardening,
		rules:         []model.RuleID{"LATIS-HARD-002", "LATIS-HARD-003"},
		obligationIDs: []string{"sshd.effective_config.non_regression", "tofu.effective_plan.non_regression"},
	}
	edgeProtection = complianceCheck{
		title: "Ingress filtering and request rate limits",
		pack:  model.PackHardening,
		rules: []model.RuleID{"LATIS-HARD-001"},
	}
	exposure = complianceCheck{
		title:          "Declared and observed network exposure",
		pack:           model.PackHardening,
		rules:          []model.RuleID{"LATIS-HARD-004"},
		needsLiveProbe: true,
	}
	transmission = complianceCheck{
		title: "TLS transport configuration",
		pack:  model.PackPQC,
		rules: []model.RuleID{"LATIS-IAC-001", "LATIS-TLS-001"},
	}
	changeVerification = complianceCheck{
		title:          "Verified change record",
		allObligations: true,
	}
	signedAttestation = complianceCheck{
		title:          "Trusted signature on a verified change record",
		needsSignature: true,
	}
	agentBoundary = complianceCheck{
		title:         "Third-party agent transport, credentials, and permissions",
		pack:          model.PackAgentSec,
		rules:         []model.RuleID{"LATIS-AGENT-001", "LATIS-AGENT-002", "LATIS-AGENT-003", "LATIS-AGENT-004", "LATIS-AGENT-005", "LATIS-AGENT-006"},
		obligationIDs: []string{"agent.policy.non_expansion", "policydiff.containment"},
	}
)

type complianceMapping struct {
	framework string
	id        string
	check     complianceCheck
}

// The IDs reference the associated framework clauses. A suffix identifies a
// narrower evidence check where a clause maps to multiple checks.
const cnsaFramework = "cnsa-2.0"

var complianceMappings = []complianceMapping{
	{cnsaFramework, "key-establishment", keyEstablishment}, // https://www.nsa.gov/Resources/CNSA-Suite/
	{cnsaFramework, "digital-signatures", signatureTransition},
	{cnsaFramework, "transition-readiness", cryptoReadiness},
	{"nist-ir-8547", "key-establishment", keyEstablishment}, // https://csrc.nist.gov/pubs/ir/8547/final
	{"nist-ir-8547", "digital-signatures", signatureTransition},
	{"nist-ir-8547", "transition-readiness", cryptoReadiness},
	{"soc2", "CC6.1", accessControls}, // https://www.aicpa-cima.com/resources/download/2017-trust-services-criteria-with-revised-points-of-focus-2022
	{"soc2", "CC6.6", edgeProtection},
	{"soc2", "CC6.7", transmission},
	{"soc2", "CC8.1", changeVerification},
	{"soc2", "CC8.1-attestation", signedAttestation},
	{"soc2", "CC9.2", agentBoundary},
	{"iso-27001", "A.5.19", agentBoundary}, // https://www.iso.org/standard/75652.html
	{"iso-27001", "A.8.20", exposure},
	{"iso-27001", "A.8.24", transmission},
	{"iso-27001", "A.8.32", changeVerification},
	{"dora", "9(4)(c)", accessControls}, // https://eur-lex.europa.eu/eli/reg/2022/2554/oj
	{"dora", "9(4)(d)", transmission},
	{"dora", "9(4)(e)", changeVerification},
	{"dora", "9(4)(e)-attestation", signedAttestation},
	{"dora", "28(1)(a)", agentBoundary},
	{"eu-cra", "Annex I I.2(d)", accessControls}, // https://eur-lex.europa.eu/eli/reg/2024/2847/oj
	{"eu-cra", "Annex I I.2(e)", transmission},
	{"eu-cra", "Annex I I.2(h)", edgeProtection},
	{"eu-cra", "Annex I I.2(j)", exposure},
	{"eu-cra", "13(5)", agentBoundary},
}

func selectedFrameworks(csv string) (map[string]bool, error) {
	selected := make(map[string]bool)
	if csv == "" {
		return selected, nil
	}
	for item := range strings.SplitSeq(csv, ",") {
		name := strings.ToLower(strings.TrimSpace(item))
		if !slices.ContainsFunc(complianceMappings, func(m complianceMapping) bool { return m.framework == name }) {
			return nil, fmt.Errorf("unknown compliance framework %q", name)
		}
		selected[name] = true
	}
	return selected, nil
}

// MapCompliance projects a receipt verification result onto technical checks within the
// evaluated change. An accepted receipt is required even when audit observations are supplied.
func MapCompliance(r *Receipt, verify VerifyResult, audit *AuditControlInput, frameworksCSV string) (ComplianceReport, error) {
	selected, err := selectedFrameworks(frameworksCSV)
	if err != nil {
		return ComplianceReport{}, err
	}
	report := ComplianceReport{
		ReceiptID:     verify.ReceiptID,
		HeadCommitSHA: verify.HeadCommitSHA,
		StepID:        verify.StepID,
		Scope:         "technical evidence for the evaluated change",
		SkippedChecks: slices.Clone(verify.SkippedChecks),
	}
	slices.Sort(report.SkippedChecks)
	integrity, integrityReasons := VerifyIntegrity(r)
	signatureMatches := integrity == IntegrityValid && complianceSignatureMatches(r.producerSignature(), verify)
	report.ChangeAccepted = signatureMatches && complianceReceiptAccepted(r, verify)
	if !report.ChangeAccepted {
		report.Reasons = dedupeTrimmedStrings(slices.Concat(verify.Reasons, integrityReasons))
		if len(report.Reasons) == 0 || verify.ChangeAccepted {
			report.Reasons = append(report.Reasons, "verification did not establish acceptance for this receipt")
		}
	}

	evidence := ComplianceEvidenceRefs{
		ReceiptID: verify.ReceiptID, Policy: verify.Policy, Pack: verify.Pack,
		ProvenanceClass: verify.ProvenanceClass, TrustedProducer: ProducerNotEstablished,
	}
	if signatureMatches {
		evidence.TrustedProducer = verify.TrustedProducer
		evidence.KeyID = verify.verifiedSignature.KeyID
	}
	coverage := complianceRuleCoverage(r, verify.TargetFilesBound)
	activeRules := activeComplianceRules(r, audit)
	hasLiveProbe := report.ChangeAccepted && checkedComplianceProbe(r, report.SkippedChecks)

	for _, m := range complianceMappings {
		if len(selected) != 0 && !selected[m.framework] {
			continue
		}
		c := ComplianceControl{Framework: m.framework, ID: m.id, Title: m.check.title, EvidenceRefs: evidence}
		c.EvidenceRefs.RuleIDs = append([]model.RuleID{}, m.check.rules...)
		c.EvidenceRefs.ObligationIDs = matchedComplianceObligations(r, m.check)
		for _, rule := range m.check.rules {
			if activeRules[rule] {
				c.EvidenceRefs.ActiveRuleIDs = append(c.EvidenceRefs.ActiveRuleIDs, rule)
			}
		}
		c.Status, c.Reason = classifyComplianceControl(m, c.EvidenceRefs, report.ChangeAccepted, hasLiveProbe, coverage)
		report.Controls = append(report.Controls, c)
	}
	return report, nil
}

func complianceReceiptAccepted(r *Receipt, verify VerifyResult) bool {
	return verify.ChangeAccepted && verify.ParseError == "" &&
		verify.Integrity == IntegrityValid && verify.GitBinding == GitBindingValid &&
		verify.Replay != ReplayMismatch && verify.ScopeCompleteness == ScopeComplete &&
		len(verify.SpecDrift) == 0 && verify.ReceiptID == r.ReceiptID && verify.Policy == r.Policy &&
		verify.Pack == r.Pack && verify.HeadCommitSHA == r.HeadCommitSHA &&
		verify.ProvenanceClass == r.ProvenanceClass && r.ProvenanceClass == model.ProvenanceIndependentlyVerified &&
		verify.Verdict == r.Verdict && r.Verdict == model.VerifyVerdictPassed
}

// Signature is excluded from ReceiptID, so the verification result must also
// correspond to the signature present on the receipt being mapped.
func complianceSignatureMatches(sig *SignatureEntry, verify VerifyResult) bool {
	if sig == nil {
		return verify.SignatureStatus == "" && verify.TrustedProducer == ProducerNotEstablished
	}
	return verify.SignatureStatus == SignatureVerified && verify.TrustedProducer == ProducerVerified &&
		*sig == verify.verifiedSignature
}

type ruleCoverage struct {
	allTargets    map[model.RuleID]bool
	hasGlobTarget bool
}

func complianceRuleCoverage(r *Receipt, targetsBound bool) ruleCoverage {
	var coverage ruleCoverage
	if r == nil || !targetsBound || len(r.TargetFiles) == 0 {
		return coverage
	}
	for _, file := range r.TargetFiles {
		clean, err := ValidateConfinedRelPath(file)
		if err != nil || file != clean {
			return coverage
		}
		// A bound file can have a literal glob character. Keep exact matches
		// so we can distinguish these paths from missing step findings.
		if strings.ContainsAny(file, "*?[") {
			coverage.hasGlobTarget = true
		}
	}

	// Rule-only checks filter out warnings. Only explicit file/rule pairs
	// are checked for remaining warnings as well as errors.
	filesByRule := make(map[model.RuleID]map[string]bool)
	for _, f := range r.StepFindings {
		if filesByRule[f.RuleID] == nil {
			filesByRule[f.RuleID] = make(map[string]bool)
		}
		filesByRule[f.RuleID][f.File] = true
	}
	coverage.allTargets = make(map[model.RuleID]bool)
	for rule, files := range filesByRule {
		coverage.allTargets[rule] = !slices.ContainsFunc(r.TargetFiles, func(file string) bool {
			return !files[file]
		})
	}
	return coverage
}

func activeComplianceRules(r *Receipt, audit *AuditControlInput) map[model.RuleID]bool {
	if r == nil {
		return nil
	}
	active := make(map[model.RuleID]bool)
	for _, f := range r.FindingRefs {
		// A receipt's reported violation is still evidence of a gap when a
		// mutable ledger annotation claims it was a false positive.
		active[f.RuleID] = true
	}
	// A known mismatch rules out applicability. With missing policy or revision
	// metadata, an unresolved state remains a possible gap for the mapped rule.
	if audit != nil && (audit.Policy == r.Policy || audit.Policy == "") {
		for _, f := range audit.Findings {
			if (f.CommitSHA == r.HeadCommitSHA || f.CommitSHA == "") && f.Status != model.AuditRejected {
				active[f.RuleID] = true
			}
		}
	}
	return active
}

func matchedComplianceObligations(r *Receipt, check complianceCheck) []string {
	matched := []string{}
	if r != nil {
		for _, ob := range r.Obligations {
			if check.allObligations || slices.Contains(check.obligationIDs, ob.ID) {
				matched = append(matched, ob.ID)
			}
		}
	}
	slices.Sort(matched)
	return matched
}

func checkedComplianceProbe(r *Receipt, skippedChecks []string) bool {
	return slices.ContainsFunc(r.Checks, func(c CheckEntry) bool {
		return c.EvidenceMethod == model.MethodLiveProbe && c.Passed && c.Outcome.IsSatisfied() &&
			!slices.Contains(skippedChecks, c.Name)
	})
}

func classifyComplianceControl(mapping complianceMapping, refs ComplianceEvidenceRefs, accepted, hasLiveProbe bool, coverage ruleCoverage) (ComplianceStatus, string) {
	check := mapping.check
	switch {
	case len(refs.ActiveRuleIDs) > 0:
		return ComplianceUnsatisfied, "mapped rules have active findings"
	case check.pack != "" && refs.Pack.IsValid() && !refs.Pack.Includes(check.pack):
		return ComplianceNotApplicable, "the receipt does not cover the required rule pack"
	case !accepted:
		return ComplianceUnsatisfied, "the receipt did not establish change acceptance"
	case mapping.framework == cnsaFramework && refs.Policy != cnsaFramework:
		return CompliancePartial, "the receipt was evaluated under a different policy"
	case check.needsLiveProbe && !hasLiveProbe:
		return CompliancePartial, "the receipt lacks a verified live exposure check"
	case check.needsSignature && refs.TrustedProducer != ProducerVerified:
		return CompliancePartial, "the change was accepted without a verified producer signature"
	case slices.ContainsFunc(check.rules, func(rule model.RuleID) bool { return !coverage.allTargets[rule] }):
		return CompliancePartial, "need verified step findings for each mapped rule on every target file"
	case len(check.rules) > 0 && coverage.hasGlobTarget:
		return CompliancePartial, "target path contains glob metacharacters and is conservatively held at partial"
	default:
		return ComplianceSatisfied, "verified evidence covers this check within the evaluated change"
	}
}
