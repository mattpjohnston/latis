package output

import (
	"encoding/json"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool       sarifTool           `json:"tool"`
	Results    []sarifResult       `json:"results"`
	Properties *sarifRunProperties `json:"properties,omitempty"`
}

type sarifRunProperties struct {
	CommitSHA        string `json:"commit_sha,omitempty"`
	BaseSHA          string `json:"base_sha,omitempty"`
	WorkingTreeDirty bool   `json:"working_tree_dirty,omitempty"`
}

// SARIFOptions configures rule-pack selection and optional revision metadata for SARIF 2.1.0 output.
type SARIFOptions struct {
	Pack             model.PackID
	CommitSHA        string
	BaseSHA          string
	WorkingTreeDirty bool
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	ShortDescription sarifMessage    `json:"shortDescription"`
	FullDescription  sarifMessage    `json:"fullDescription"`
	DefaultConfig    sarifRuleConfig `json:"defaultConfiguration"`
}

type sarifRuleConfig struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// RenderSARIF emits valid SARIF 2.1.0 JSON for default PQC scans or PR downgrade gates,
// automatically including any additional rule packs referenced by findings.
func RenderSARIF(findings []model.Finding, toolVersion string) ([]byte, error) {
	return RenderSARIFForPack(findings, toolVersion, model.PackPQC)
}

// RenderSARIFForPack emits valid SARIF 2.1.0 JSON declaring all rules in pack
// (defaulting empty pack to PackPQC) plus any rules explicitly referenced by findings.
func RenderSARIFForPack(findings []model.Finding, toolVersion string, pack model.PackID) ([]byte, error) {
	return RenderSARIFWithOptions(findings, toolVersion, SARIFOptions{Pack: pack})
}

// RenderSARIFWithOptions emits valid SARIF 2.1.0 JSON declaring all rules in opts.Pack
// plus any rules referenced by findings, attaching run.properties revision metadata
// only when opts.CommitSHA is non-empty.
func RenderSARIFWithOptions(findings []model.Finding, toolVersion string, opts SARIFOptions) ([]byte, error) {
	pack := opts.Pack
	if pack == "" {
		pack = model.PackPQC
	}
	catalog := policy.Rules()
	packByRule := make(map[model.RuleID]model.PackID, len(catalog))
	for _, r := range catalog {
		packByRule[r.ID] = r.Pack
	}
	includedPacks := map[model.PackID]bool{}
	referencedRules := make(map[model.RuleID]bool, len(findings))
	for _, f := range findings {
		referencedRules[f.RuleID] = true
		if p := packByRule[f.RuleID]; p != "" {
			includedPacks[p] = true
		}
	}

	rules := make([]sarifRule, 0, len(catalog))
	for _, r := range catalog {
		if r.Pack != "" && !pack.Includes(r.Pack) && !includedPacks[r.Pack] && !referencedRules[r.ID] {
			continue
		}
		rules = append(rules, sarifRule{
			ID:               string(r.ID),
			Name:             r.Name,
			ShortDescription: sarifMessage{Text: r.ShortDescription},
			FullDescription:  sarifMessage{Text: r.FullDescription},
			DefaultConfig:    sarifRuleConfig{Level: string(r.DefaultSeverity)},
		})
	}

	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		line := f.Line
		if line < 1 {
			line = 1
		}
		msg := f.Message
		if f.Remediation != "" {
			msg += " Remediation: " + f.Remediation
		}
		results = append(results, sarifResult{
			RuleID:  string(f.RuleID),
			Level:   string(f.Severity),
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: f.File},
					Region:           sarifRegion{StartLine: line},
				},
			}},
			PartialFingerprints: map[string]string{
				"latisFingerprint/v1": string(f.Fingerprint),
			},
		})
	}

	run := sarifRun{
		Tool: sarifTool{
			Driver: sarifDriver{
				Name:           "latis",
				Version:        toolVersion,
				InformationURI: "https://github.com/mattpjohnston/latis",
				Rules:          rules,
			},
		},
		Results: results,
	}
	if opts.CommitSHA != "" {
		run.Properties = &sarifRunProperties{
			CommitSHA:        opts.CommitSHA,
			BaseSHA:          opts.BaseSHA,
			WorkingTreeDirty: opts.WorkingTreeDirty,
		}
	}

	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
