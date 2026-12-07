package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	// Fallback raw-line regexes used ONLY when a Helm/Go template (.tpl or templated YAML)
	// fails YAML parsing; fallback mode detects weak findings only and never grants positive posture.
	reK8sSSLProtos  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-protocols|ssl[-_]protocols)\s*:\s*["']?([^"'\n#]+)["']?`)
	reK8sSSLCurves  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-ecdh-curve|ssl[-_]ecdh[-_]curve|ecdhCurves)\s*:\s*["']?([^"'\n#]+)["']?`)
	reEnvoyMinProto = regexp.MustCompile(`(?i)(?:minimumProtocolVersion|tls_minimum_protocol_version)\s*:\s*["']?(TLSv1_3|TLSv1_2|TLSv1_1|TLSv1_0|TLS_AUTO)["']?`)

	utf8BOM = []byte{0xEF, 0xBB, 0xBF}
)

func stripUTF8BOM(b []byte) []byte {
	return bytes.TrimPrefix(b, utf8BOM)
}

func scanIaCAndK8s(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	ext := strings.ToLower(filepath.Ext(relPath))
	isTest := isTestPath(relPath)
	stripped := stripUTF8BOM(data)

	switch ext {
	case ".tf":
		scanTerraformAWS(relPath, stripped, origLines, pol, fp, assets, isTest)
	case ".json":
		content := string(stripped)
		if strings.Contains(content, "AWSTemplateFormatVersion") || strings.Contains(content, "AWS::ElasticLoadBalancingV2::Listener") || strings.Contains(content, "AWS::KMS::Key") {
			scanCloudFormationJSON(relPath, stripped, origLines, pol, fp, assets, isTest)
		}
	case ".yaml", ".yml", ".tpl":
		docs, parseErr := parseYAMLDocuments(stripped)
		if parseErr == nil && ext != ".tpl" {
			scanCloudFormationYAMLDocs(relPath, docs, origLines, pol, fp, assets, isTest)
			scanK8sAndHelmYAMLDocs(relPath, docs, origLines, fp, assets, isTest)
		} else {
			// Unparseable Helm/Go template fallback: detect weak K8s/Helm findings only, never emit positive posture.
			scanK8sAndHelmRawFindingsOnly(relPath, origLines, fp, isTest)
		}
	}
}

func parseYAMLDocuments(data []byte) ([]*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc.Kind != 0 {
			docs = append(docs, &doc)
		}
	}
	return docs, nil
}

// isValidStructuredIaC reports whether relPath parses cleanly with its real parser.
func isValidStructuredIaC(relPath string, data []byte) bool {
	ext := strings.ToLower(filepath.Ext(relPath))
	stripped := stripUTF8BOM(data)
	switch ext {
	case ".tf":
		_, diags := hclsyntax.ParseConfig(stripped, relPath, hcl.Pos{Line: 1, Column: 1})
		return !diags.HasErrors()
	case ".json":
		var v any
		return json.Unmarshal(stripped, &v) == nil
	case ".yaml", ".yml":
		_, err := parseYAMLDocuments(stripped)
		return err == nil
	default:
		return true
	}
}

func scanTerraformAWS(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	file, diags := hclsyntax.ParseConfig(data, relPath, hcl.Pos{Line: 1, Column: 1})
	if file == nil || file.Body == nil {
		return
	}
	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return
	}
	allowPositive := !diags.HasErrors()

	blocks := append([]*hclsyntax.Block(nil), body.Blocks...)
	sort.Slice(blocks, func(i, j int) bool {
		return blocks[i].TypeRange.Start.Line < blocks[j].TypeRange.Start.Line
	})

	for _, blk := range blocks {
		startLine := blk.TypeRange.Start.Line
		blockAllowPositive := allowPositive && !hclAttrStaticZero(blk.Body, "count")
		switch {
		case blk.Type == "resource" && len(blk.Labels) >= 2 && blk.Labels[0] == "aws_lb_listener":
			resName := blk.Labels[1]
			proto, _, hasProto := hclAttrStaticString(blk.Body, "protocol")
			if !hasProto || (!strings.EqualFold(proto, "HTTPS") && !strings.EqualFold(proto, "TLS")) {
				continue
			}
			if polName, _, hasPol := hclAttrStaticString(blk.Body, "ssl_policy"); hasPol && strings.TrimSpace(polName) != "" {
				if strings.Contains(polName, "-PQ-") {
					if blockAllowPositive {
						fp.TLS.HasHybridKEX = true
						*assets = append(*assets, model.Asset{
							BomRef:           fmt.Sprintf("proto:%s:%d:alb-%s", relPath, startLine, resName),
							Name:             "AWS ALB " + polName,
							AssetType:        "protocol",
							File:             relPath,
							Line:             startLine,
							Posture:          model.PosturePQCReady,
							NISTQuantumLevel: 3,
							Protocol:         &model.ProtocolDetails{Type: "tls", Version: polName},
						})
					}
				} else {
					fp.TLS.HasClassicalOnlyKEX = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-policy:"+resName+":"+polName),
						RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
						Message:     fmt.Sprintf("AWS ALB listener %q uses classical-only ssl_policy %q", resName, polName),
						Remediation: "Set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"` (or `ELBSecurityPolicy-TLS13-1-3-PQ-2025-09` for TLS 1.3 only).",
						Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			} else {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-default-policy:"+resName),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
					Message:     fmt.Sprintf("AWS ALB HTTPS/TLS listener %q omits ssl_policy (silently defaults to legacy ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)", resName),
					Remediation: "Explicitly set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"`.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}

		case (blk.Type == "resource" && len(blk.Labels) >= 2 && (blk.Labels[0] == "aws_kms_key" || blk.Labels[0] == "aws_kms_replica_key")) ||
			(blk.Type == "module" && len(blk.Labels) >= 1):
			if spec, lineNo, ok := hclAttrStaticString(blk.Body, "customer_master_key_spec"); ok && strings.TrimSpace(spec) != "" {
				emitTFKMSSpec(relPath, lineNo, spec, origLines, pol, fp, assets, isTest, blockAllowPositive)
			}
		}
	}
}

func hclAttrStaticZero(body *hclsyntax.Body, name string) bool {
	if body == nil {
		return false
	}
	attr, ok := body.Attributes[name]
	if !ok || attr == nil || attr.Expr == nil {
		return false
	}
	val, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || !val.IsKnown() || val.IsNull() || val.Type() != cty.Number {
		return false
	}
	bf := val.AsBigFloat()
	return bf.Sign() == 0
}

func hclAttrStaticString(body *hclsyntax.Body, name string) (string, int, bool) {
	if body == nil {
		return "", 0, false
	}
	attr, ok := body.Attributes[name]
	if !ok || attr == nil || attr.Expr == nil {
		return "", 0, false
	}
	val, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || !val.IsKnown() || val.IsNull() || val.Type() != cty.String {
		return "", 0, false
	}
	return val.AsString(), attr.SrcRange.Start.Line, true
}

func emitTFKMSSpec(relPath string, lineNo int, spec string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool, allowPositive bool) {
	d := pol.EvaluateAWSKMSSpec(spec)
	if d.Posture == "" {
		return
	}
	if d.Reason == "" && !allowPositive {
		return
	}
	*assets = append(*assets, model.Asset{
		BomRef:    fmt.Sprintf("alg:%s:%d:tf-kms-%s", relPath, lineNo, strings.ToLower(spec)),
		Name:      "AWS KMS " + spec,
		AssetType: "algorithm",
		Primitive: "signature",
		File:      relPath,
		Line:      lineNo,
		Posture:   d.Posture,
	})
	if d.Reason != "" {
		var exempt bool
		var exemptNote string
		if lineNo >= 1 && lineNo <= len(origLines) {
			exempt, exemptNote = hasInlineExemption(origLines[lineNo-1])
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "kms:"+spec),
			RuleID:      policy.RuleIaCWeak, File: relPath, Line: lineNo,
			Message:     fmt.Sprintf("AWS KMS key spec %q violates policy: %s", spec, d.Reason),
			Remediation: "Use AWS KMS ML-DSA (`ML_DSA_65`/`ML_DSA_87`) or interim `ECC_NIST_P384`/`RSA_3072`.",
			Severity:    model.SeverityError, Posture: d.Posture,
			Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
		})
	}
}

// scanCloudFormationYAMLDocs inspects parsed YAML AST documents for CloudFormation
// Resources entries without any hand-written lexer or line window cap.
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

func unwrapYAMLDocument(node *yaml.Node) *yaml.Node {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.DocumentNode {
		if len(node.Content) == 0 {
			return nil
		}
		return resolveYAMLAlias(node.Content[0])
	}
	return resolveYAMLAlias(node)
}

func resolveYAMLAlias(node *yaml.Node) *yaml.Node {
	if node != nil && node.Kind == yaml.AliasNode && node.Alias != nil {
		return node.Alias
	}
	return node
}

func yamlMappingValue(mapping *yaml.Node, wantKey string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveYAMLAlias(mapping.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), wantKey) {
			return resolveYAMLAlias(mapping.Content[i+1])
		}
	}
	return nil
}

// yamlPlainStringScalar extracts a string scalar only when it is a genuine string value
// (no custom CloudFormation tag such as !Sub or !Ref, and not a mapping/sequence).
func yamlPlainStringScalar(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if node.Tag != "" && node.Tag != "!!str" {
		return "", false
	}
	return strings.TrimSpace(node.Value), true
}

// scanCloudFormationJSON parses BOM-stripped CloudFormation JSON structurally via encoding/json.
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

func emitCFNListenerPolicy(relPath string, lineNo int, polName string, condState cfnCondState, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	switch condState {
	case cfnCondTrue:
		fp.IaC.HasUnconditionalCFNALB = true
	case cfnCondDynamic:
		fp.IaC.HasConditionalCFNALB = true
	case cfnCondFalse:
	}
	if strings.Contains(polName, "-PQ-") {
		if condState == cfnCondFalse {
			return
		}
		if condState == cfnCondTrue {
			fp.IaC.HasCompliantUnconditionalCFNALB = true
		} else {
			fp.IaC.HasCompliantConditionalCFNALB = true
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

func emitCFNListenerDefault(relPath string, lineNo int, condState cfnCondState, fp *model.FilePosture, isTest bool) {
	switch condState {
	case cfnCondTrue:
		fp.IaC.HasUnconditionalCFNALB = true
	case cfnCondDynamic:
		fp.IaC.HasConditionalCFNALB = true
	case cfnCondFalse:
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

func emitCFNKMSSpec(relPath string, lineNo int, spec string, origLine string, condState cfnCondState, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	d := pol.EvaluateAWSKMSSpec(spec)
	if d.Posture == "" {
		return
	}
	switch condState {
	case cfnCondTrue:
		fp.IaC.HasUnconditionalCFNKMS = true
	case cfnCondDynamic:
		fp.IaC.HasConditionalCFNKMS = true
	case cfnCondFalse:
	}
	// Statically false (or undefined/cyclic) Condition resources are treated as absent for positive proof.
	if d.Reason == "" && condState == cfnCondFalse {
		return
	}
	if d.Reason == "" && pol.IsCompliantPosture(d.Posture) {
		if condState == cfnCondTrue {
			fp.IaC.HasCompliantUnconditionalCFNKMS = true
		} else {
			fp.IaC.HasCompliantConditionalCFNKMS = true
		}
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

func scanK8sAndHelmYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for _, doc := range docs {
		walkYAMLK8sNode(relPath, doc, exempts, fp, assets, isTest)
	}
}

func walkYAMLK8sNode(relPath string, node *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			walkYAMLK8sNode(relPath, child, exempts, fp, assets, isTest)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := resolveYAMLAlias(node.Content[i])
			vNode := resolveYAMLAlias(node.Content[i+1])
			if kNode != nil && kNode.Kind == yaml.ScalarNode && vNode != nil {
				keyLower := strings.ToLower(strings.TrimSpace(kNode.Value))
				if val, ok := yamlPlainStringScalar(vNode); ok {
					inspectK8sKeyValue(relPath, vNode.Line, keyLower, val, exempts, isTest, true, fp, assets)
				} else if keyLower == "ecdh_curves" || keyLower == "ecdhcurves" {
					if seqVal, ok := yamlPlainStringSequence(vNode); ok {
						inspectK8sKeyValue(relPath, vNode.Line, keyLower, seqVal, exempts, isTest, true, fp, assets)
					} else {
						walkYAMLK8sNode(relPath, vNode, exempts, fp, assets, isTest)
					}
				} else {
					walkYAMLK8sNode(relPath, vNode, exempts, fp, assets, isTest)
				}
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
		// Scalars and aliases are inspected via their enclosing mapping pairs.
	}
}

func yamlPlainStringSequence(node *yaml.Node) (string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return "", false
	}
	parts := make([]string, 0, len(node.Content))
	for _, elem := range node.Content {
		if s, ok := yamlPlainStringScalar(elem); ok && s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, ":"), true
}

func inspectK8sKeyValue(relPath string, lineNo int, keyLower, val string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	val = strings.TrimSpace(val)
	if val == "" {
		return
	}
	switch keyLower {
	case "nginx.ingress.kubernetes.io/ssl-protocols", "ssl-protocols", "ssl_protocols":
		has13 := false
		hasLegacy := false
		for _, tok := range strings.Fields(strings.ReplaceAll(val, ",", " ")) {
			switch tok {
			case "TLSv1.3":
				has13 = true
			case "TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2":
				hasLegacy = true
			}
		}
		if has13 && allowPositive {
			fp.TLS.HasTLS13 = true
			if !hasLegacy && assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:k8s-tls", relPath, lineNo),
					Name:      "K8s TLS (" + val + ")",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PosturePQCReady,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
				})
			}
		}
		if hasLegacy {
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasLegacyTLS = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "k8s-ssl-protocols:"+val),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Kubernetes/Helm TLS configuration permits classical TLS < 1.3: %s", val),
				Remediation: "Restrict ingress/mesh TLS protocol to `TLSv1.3` where peers allow.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}

	case "nginx.ingress.kubernetes.io/ssl-ecdh-curve", "ssl-ecdh-curve", "ssl_ecdh_curve", "ecdhcurves", "ecdh_curves":
		if val == "[" {
			return
		}
		if isPQCTLSGroup(val) {
			if allowPositive {
				fp.TLS.HasHybridKEX = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("alg:%s:%d:k8s-kex", relPath, lineNo),
						Name:             val,
						AssetType:        "algorithm",
						Primitive:        "kem",
						File:             relPath,
						Line:             lineNo,
						Posture:          model.PosturePQCReady,
						NISTQuantumLevel: 3,
					})
				}
			}
		} else {
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasClassicalOnlyKEX = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:k8s-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "k8s-curves:"+val),
				RuleID:      policy.RuleTLSKEX, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Kubernetes/Helm TLS curve list restricts KEX to classical-only groups: %s", val),
				Remediation: "Set `X25519MLKEM768:SecP384r1MLKEM1024` on ingress controllers built with OpenSSL >= 3.5 or Envoy >= 1.34.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}

	case "minimumprotocolversion", "tls_minimum_protocol_version":
		switch strings.ToUpper(val) {
		case "TLSV1_3":
			if allowPositive {
				fp.TLS.HasTLS13 = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("proto:%s:%d:envoy-tls", relPath, lineNo),
						Name:      "Envoy TLS (" + val + ")",
						AssetType: "protocol",
						File:      relPath,
						Line:      lineNo,
						Posture:   model.PosturePQCReady,
						Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
					})
				}
			}
		case "TLSV1_2", "TLSV1_1", "TLSV1_0", "TLS_AUTO":
			exempt, exemptNote := exempts.lookup(lineNo)
			fp.TLS.HasLegacyTLS = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "envoy-min-proto:"+val),
				RuleID:      policy.RuleTLSVersion, File: relPath, Line: lineNo,
				Message:     fmt.Sprintf("Envoy/Istio TLS minimum protocol %q permits classical TLS < 1.3", val),
				Remediation: "Set `minimumProtocolVersion: TLSv1_3` (Envoy >= 1.34 enables X25519MLKEM768).",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
			})
		}
	}
}

// scanK8sAndHelmRawFindingsOnly scans unparseable Helm/Go templates for weak findings only.
// Positive posture is never granted from raw-line fallback.
func scanK8sAndHelmRawFindingsOnly(relPath string, origLines []string, fp *model.FilePosture, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for idx, line := range origLines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if m := reK8sSSLProtos.FindStringSubmatch(line); m != nil {
			inspectK8sKeyValue(relPath, lineNo, "ssl-protocols", m[1], exempts, isTest, false, fp, nil)
		}
		if m := reK8sSSLCurves.FindStringSubmatch(line); m != nil {
			inspectK8sKeyValue(relPath, lineNo, "ssl-ecdh-curve", m[1], exempts, isTest, false, fp, nil)
		}
		if m := reEnvoyMinProto.FindStringSubmatch(line); m != nil {
			inspectK8sKeyValue(relPath, lineNo, "minimumprotocolversion", m[1], exempts, isTest, false, fp, nil)
		}
	}
}
