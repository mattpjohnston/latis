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
	exempts := newFileExemptionCache(origLines)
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
			resKeyNode := resolveYAMLAlias(resNode.Content[i])
			resName := ""
			if resKeyNode != nil {
				resName = strings.TrimSpace(resKeyNode.Value)
			}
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

			case strings.EqualFold(typeVal, "AWS::CloudFront::Distribution"):
				scanCFNYAMLCloudFront(relPath, resName, typeNode.Line, propsNode, condState, exempts, fp, assets, isTest)

			case strings.EqualFold(typeVal, "AWS::ApiGateway::DomainName"):
				scanCFNYAMLAPIGatewayV1(relPath, resName, typeNode.Line, propsNode, condState, exempts, fp, assets, isTest)

			case strings.EqualFold(typeVal, "AWS::ApiGatewayV2::DomainName"):
				scanCFNYAMLAPIGatewayV2(relPath, resName, typeNode.Line, propsNode, condState, exempts, fp, assets, isTest)

			case strings.EqualFold(typeVal, "AWS::Transfer::Server"):
				scanCFNYAMLTransferServer(relPath, resName, typeNode.Line, propsNode, condState, exempts, fp, assets, isTest)
			}
		}
	}
}

func isYAMLNullScalar(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	return node != nil && node.Kind == yaml.ScalarNode && node.Tag == "!!null"
}

func scanCFNYAMLCloudFront(relPath, resName string, typeLine int, propsNode *yaml.Node, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if propsNode == nil || propsNode.Kind != yaml.MappingNode {
		emitCFNCloudFrontMinProtocol(relPath, resName, typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	vcParent := propsNode
	if distCfg := yamlMappingValue(propsNode, "DistributionConfig"); distCfg != nil && distCfg.Kind == yaml.MappingNode {
		vcParent = distCfg
	}
	vcNode := yamlMappingValue(vcParent, "ViewerCertificate")
	if vcNode == nil || vcNode.Kind != yaml.MappingNode {
		emitCFNCloudFrontMinProtocol(relPath, resName, typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	minNode := yamlMappingValue(vcNode, "MinimumProtocolVersion")
	if minNode == nil {
		lineNo := vcNode.Line
		if lineNo <= 0 {
			lineNo = typeLine
		}
		emitCFNCloudFrontMinProtocol(relPath, resName, lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	if val, ok := yamlPlainStringScalar(minNode); ok {
		trimmed := strings.TrimSpace(val)
		emitCFNCloudFrontMinProtocol(relPath, resName, minNode.Line, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
	} else if isYAMLNullScalar(minNode) {
		emitCFNCloudFrontMinProtocol(relPath, resName, minNode.Line, "", true, condState, exempts, fp, assets, isTest)
	}
}

func scanCFNYAMLAPIGatewayV1(relPath, resName string, typeLine int, propsNode *yaml.Node, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if propsNode == nil || propsNode.Kind != yaml.MappingNode {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v1", typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	spNode := yamlMappingValue(propsNode, "SecurityPolicy")
	if spNode == nil {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v1", typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	if val, ok := yamlPlainStringScalar(spNode); ok {
		trimmed := strings.TrimSpace(val)
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v1", spNode.Line, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
	} else if isYAMLNullScalar(spNode) {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v1", spNode.Line, "", true, condState, exempts, fp, assets, isTest)
	}
}

func scanCFNYAMLAPIGatewayV2(relPath, resName string, typeLine int, propsNode *yaml.Node, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if propsNode == nil || propsNode.Kind != yaml.MappingNode {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	cfgsNode := yamlMappingValue(propsNode, "DomainNameConfigurations")
	if cfgsNode == nil || cfgsNode.Kind != yaml.SequenceNode || len(cfgsNode.Content) == 0 {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	for _, elem := range cfgsNode.Content {
		cfg := resolveYAMLAlias(elem)
		if cfg == nil || cfg.Kind != yaml.MappingNode {
			continue
		}
		spNode := yamlMappingValue(cfg, "SecurityPolicy")
		if spNode == nil {
			lineNo := cfg.Line
			if lineNo <= 0 {
				lineNo = typeLine
			}
			emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", lineNo, "", true, condState, exempts, fp, assets, isTest)
			continue
		}
		if val, ok := yamlPlainStringScalar(spNode); ok {
			trimmed := strings.TrimSpace(val)
			emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", spNode.Line, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
		} else if isYAMLNullScalar(spNode) {
			emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", spNode.Line, "", true, condState, exempts, fp, assets, isTest)
		}
	}
}

func scanCFNYAMLTransferServer(relPath, resName string, typeLine int, propsNode *yaml.Node, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if propsNode == nil || propsNode.Kind != yaml.MappingNode {
		emitCFNTransferSecurityPolicy(relPath, resName, typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	spNode := yamlMappingValue(propsNode, "SecurityPolicyName")
	if spNode == nil {
		emitCFNTransferSecurityPolicy(relPath, resName, typeLine, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	if val, ok := yamlPlainStringScalar(spNode); ok {
		trimmed := strings.TrimSpace(val)
		emitCFNTransferSecurityPolicy(relPath, resName, spNode.Line, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
	} else if isYAMLNullScalar(spNode) {
		emitCFNTransferSecurityPolicy(relPath, resName, spNode.Line, "", true, condState, exempts, fp, assets, isTest)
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
	exempts := newFileExemptionCache(origLines)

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
		case strings.EqualFold(resType, "AWS::CloudFront::Distribution"):
			scanCFNJSONCloudFront(relPath, name, origLines, props, condState, exempts, fp, assets, isTest)
		case strings.EqualFold(resType, "AWS::ApiGateway::DomainName"):
			scanCFNJSONAPIGatewayV1(relPath, name, origLines, props, condState, exempts, fp, assets, isTest)
		case strings.EqualFold(resType, "AWS::ApiGatewayV2::DomainName"):
			scanCFNJSONAPIGatewayV2(relPath, name, origLines, props, condState, exempts, fp, assets, isTest)
		case strings.EqualFold(resType, "AWS::Transfer::Server"):
			scanCFNJSONTransferServer(relPath, name, origLines, props, condState, exempts, fp, assets, isTest)
		}
	}
}

func jsonMapLookup(m map[string]any, key string) (any, bool) {
	if m == nil {
		return nil, false
	}
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func scanCFNJSONCloudFront(relPath, resName string, origLines []string, props map[string]any, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	lineNo := findJSONKeyLine(origLines, resName, "MinimumProtocolVersion", "ViewerCertificate", "Type")
	vcParent := props
	if rawDist, ok := jsonMapLookup(props, "DistributionConfig"); ok {
		if distMap, okMap := rawDist.(map[string]any); okMap {
			vcParent = distMap
		}
	}
	rawVC, hasVC := jsonMapLookup(vcParent, "ViewerCertificate")
	if !hasVC {
		emitCFNCloudFrontMinProtocol(relPath, resName, lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	vcMap, okVC := rawVC.(map[string]any)
	if !okVC {
		emitCFNCloudFrontMinProtocol(relPath, resName, lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	rawMin, hasMin := jsonMapLookup(vcMap, "MinimumProtocolVersion")
	if !hasMin || rawMin == nil {
		emitCFNCloudFrontMinProtocol(relPath, resName, lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	if val, ok := rawMin.(string); ok {
		trimmed := strings.TrimSpace(val)
		emitCFNCloudFrontMinProtocol(relPath, resName, lineNo, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
	}
}

func scanCFNJSONAPIGatewayV1(relPath, resName string, origLines []string, props map[string]any, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	lineNo := findJSONKeyLine(origLines, resName, "SecurityPolicy", "Type")
	rawSP, hasSP := jsonMapLookup(props, "SecurityPolicy")
	if !hasSP || rawSP == nil {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v1", lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	if val, ok := rawSP.(string); ok {
		trimmed := strings.TrimSpace(val)
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v1", lineNo, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
	}
}

func scanCFNJSONAPIGatewayV2(relPath, resName string, origLines []string, props map[string]any, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	lineNo := findJSONKeyLine(origLines, resName, "SecurityPolicy", "DomainNameConfigurations", "Type")
	rawCfgs, hasCfgs := jsonMapLookup(props, "DomainNameConfigurations")
	cfgs, okSlice := rawCfgs.([]any)
	if !hasCfgs || !okSlice || len(cfgs) == 0 {
		emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	for _, elem := range cfgs {
		cfgMap, okMap := elem.(map[string]any)
		if !okMap {
			continue
		}
		rawSP, hasSP := jsonMapLookup(cfgMap, "SecurityPolicy")
		if !hasSP || rawSP == nil {
			emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", lineNo, "", true, condState, exempts, fp, assets, isTest)
			continue
		}
		if val, ok := rawSP.(string); ok {
			trimmed := strings.TrimSpace(val)
			emitCFNAPIGatewaySecurityPolicy(relPath, resName, "v2", lineNo, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
		}
	}
}

func scanCFNJSONTransferServer(relPath, resName string, origLines []string, props map[string]any, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	lineNo := findJSONKeyLine(origLines, resName, "SecurityPolicyName", "Type")
	rawSP, hasSP := jsonMapLookup(props, "SecurityPolicyName")
	if !hasSP || rawSP == nil {
		emitCFNTransferSecurityPolicy(relPath, resName, lineNo, "", true, condState, exempts, fp, assets, isTest)
		return
	}
	if val, ok := rawSP.(string); ok {
		trimmed := strings.TrimSpace(val)
		emitCFNTransferSecurityPolicy(relPath, resName, lineNo, trimmed, trimmed == "", condState, exempts, fp, assets, isTest)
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
		fp.IaC.HasUnconditionalCFNTLS = true
	}
	if strings.Contains(polName, "-PQ-") {
		if condState == cfnCondFalse || condState == cfnCondInvalid {
			return
		}
		if condState == cfnCondTrue {
			fp.IaC.HasCompliantUnconditionalCFNALB = true
			fp.IaC.HasCompliantUnconditionalCFNTLS = true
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
		fp.IaC.HasUnconditionalCFNTLS = true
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
