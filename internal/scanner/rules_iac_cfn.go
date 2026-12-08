package scanner

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func scanCloudFormationYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		resNode := yamlMappingValue(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			resBody := resolveYAMLAlias(resNode.Content[i+1])
			if resBody == nil || resBody.Kind != yaml.MappingNode {
				continue
			}
			typeNode := yamlMappingValue(resBody, "Type")
			typeVal, ok := yamlPlainStringScalar(typeNode)
			if !ok {
				continue
			}
			propsNode := yamlMappingValue(resBody, "Properties")
			if propsNode != nil {
				propsNode = resolveYAMLAlias(propsNode)
			}
			condState := evalCFNYAMLResourceCondition(root, resBody)

			switch {
			case strings.EqualFold(typeVal, "AWS::ElasticLoadBalancingV2::Listener"):
				if propsNode == nil || propsNode.Kind != yaml.MappingNode {
					continue
				}
				protoVal, hasProto := yamlPlainStringScalar(yamlMappingValue(propsNode, "Protocol"))
				if !hasProto || (!strings.EqualFold(protoVal, "HTTPS") && !strings.EqualFold(protoVal, "TLS")) {
					continue
				}
				if sslVal, hasSSL := yamlPlainStringScalar(yamlMappingValue(propsNode, "SslPolicy")); hasSSL && strings.TrimSpace(sslVal) != "" {
					emitCFNListenerPolicy(relPath, typeNode.Line, sslVal, condState, fp, assets, isTest)
				} else {
					emitCFNListenerDefault(relPath, typeNode.Line, condState, fp, isTest)
				}

			case strings.EqualFold(typeVal, "AWS::KMS::Key"):
				if propsNode == nil || propsNode.Kind != yaml.MappingNode {
					continue
				}
				keySpecNode := yamlMappingValue(propsNode, "KeySpec")
				specVal, hasSpec := yamlPlainStringScalar(keySpecNode)
				if !hasSpec || strings.TrimSpace(specVal) == "" {
					continue
				}
				lineNo := keySpecNode.Line
				origLine := ""
				if lineNo >= 1 && lineNo <= len(origLines) {
					origLine = origLines[lineNo-1]
				}
				emitCFNKMSSpec(relPath, lineNo, specVal, origLine, condState, pol, fp, assets, isTest)
			}
		}
	}
}

func scanCloudFormationJSON(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	var doc struct {
		Conditions map[string]any            `json:"Conditions"`
		Resources  map[string]map[string]any `json:"Resources"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || len(doc.Resources) == 0 {
		return
	}

	names := make([]string, 0, len(doc.Resources))
	for name := range doc.Resources {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		res := doc.Resources[name]
		resType, _ := res["Type"].(string)
		props, _ := res["Properties"].(map[string]any)
		rawCond, hasCond := res["Condition"]
		condState := evalCFNJSONResourceCondition(doc.Conditions, rawCond, hasCond)
		switch {
		case strings.EqualFold(resType, "AWS::ElasticLoadBalancingV2::Listener"):
			protoStr, _ := props["Protocol"].(string)
			if !strings.EqualFold(protoStr, "HTTPS") && !strings.EqualFold(protoStr, "TLS") {
				continue
			}
			lineNo := findJSONKeyLine(origLines, name, "SslPolicy", "Type")
			if sslPol, ok := props["SslPolicy"].(string); ok && strings.TrimSpace(sslPol) != "" {
				emitCFNListenerPolicy(relPath, lineNo, sslPol, condState, fp, assets, isTest)
			} else {
				emitCFNListenerDefault(relPath, lineNo, condState, fp, isTest)
			}
		case strings.EqualFold(resType, "AWS::KMS::Key"):
			if spec, ok := props["KeySpec"].(string); ok && strings.TrimSpace(spec) != "" {
				lineNo := findJSONKeyLine(origLines, name, "KeySpec", "Type")
				origLine := ""
				if lineNo >= 1 && lineNo <= len(origLines) {
					origLine = origLines[lineNo-1]
				}
				emitCFNKMSSpec(relPath, lineNo, spec, origLine, condState, pol, fp, assets, isTest)
			}
		}
	}
}

func findJSONKeyLine(lines []string, resName string, keys ...string) int {
	resStart := 0
	needle := `"` + resName + `"`
	for i, l := range lines {
		if strings.Contains(l, needle) {
			resStart = i
			break
		}
	}
	for _, key := range keys {
		kNeedle := `"` + key + `"`
		for i := resStart; i < len(lines); i++ {
			if strings.Contains(lines[i], kNeedle) {
				return i + 1
			}
		}
	}
	return resStart + 1
}

func emitCFNListenerPolicy(relPath string, lineNo int, polName string, condState cfnCondVal, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if condState == cfnCondTrue {
		fp.IaC.HasUnconditionalCFNALB = true
	}
	if strings.Contains(polName, "-PQ-") {
		if condState == cfnCondFalse || condState == cfnCondInvalid {
			return
		}
		if condState == cfnCondTrue {
			fp.IaC.HasCompliantUnconditionalCFNALB = true
		}
		fp.TLS.HasHybridKEX = true
		*assets = append(*assets, model.Asset{
			BomRef:           fmt.Sprintf("proto:%s:%d:cfn-alb", relPath, lineNo),
			Name:             "AWS CFN ALB " + polName,
			AssetType:        "protocol",
			File:             relPath,
			Line:             lineNo,
			Posture:          model.PosturePQCReady,
			NISTQuantumLevel: 3,
			Protocol:         &model.ProtocolDetails{Type: "tls", Version: polName},
		})
		return
	}
	fp.TLS.HasClassicalOnlyKEX = true
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, fmt.Sprintf("cfn-alb:%d:%s", lineNo, polName)),
		RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
		Message:     fmt.Sprintf("CloudFormation ELB listener uses classical-only SslPolicy %q", polName),
		Remediation: "Set `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09`).",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
	})
}

func emitCFNListenerDefault(relPath string, lineNo int, condState cfnCondVal, fp *model.FilePosture, isTest bool) {
	if condState == cfnCondTrue {
		fp.IaC.HasUnconditionalCFNALB = true
	}
	fp.TLS.HasClassicalOnlyKEX = true
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, fmt.Sprintf("cfn-alb-default:%d", lineNo)),
		RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
		Message:     "CloudFormation HTTPS/TLS ELB listener omits SslPolicy (silently defaults to ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)",
		Remediation: "Set `SslPolicy: ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.",
		Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
	})
}

func emitCFNKMSSpec(relPath string, lineNo int, spec string, origLine string, condState cfnCondVal, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	d := pol.EvaluateAWSKMSSpec(spec)
	if d.Posture == "" {
		return
	}
	if condState == cfnCondTrue {
		fp.IaC.HasUnconditionalCFNKMS = true
	}
	// Statically false or invalid (undefined/cyclic/malformed) Condition resources are treated as absent for positive proof.
	if d.Reason == "" && (condState == cfnCondFalse || condState == cfnCondInvalid) {
		return
	}
	if d.Reason == "" && pol.IsCompliantPosture(d.Posture) && condState == cfnCondTrue {
		fp.IaC.HasCompliantUnconditionalCFNKMS = true
	}
	*assets = append(*assets, model.Asset{
		BomRef:    fmt.Sprintf("alg:%s:%d:cfn-kms-%s", relPath, lineNo, strings.ToLower(spec)),
		Name:      "AWS CFN KMS " + spec,
		AssetType: "algorithm",
		Primitive: "signature",
		File:      relPath,
		Line:      lineNo,
		Posture:   d.Posture,
	})
	if d.Reason != "" {
		exempt, exemptNote := hasInlineExemption(origLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "cfn-kms:"+spec),
			RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("CloudFormation AWS::KMS::Key KeySpec %q violates policy: %s", spec, d.Reason),
			Remediation: "Use `ML_DSA_65`/`ML_DSA_87` or interim `ECC_NIST_P384`/`RSA_3072`.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}
