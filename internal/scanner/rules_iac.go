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
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"
	tshcl "github.com/odvcencio/gotreesitter/grammars/hcl"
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
		tree, lang := parseHCLTree(stripped)
		return tree != nil && !tree.RootNode().HasError() && !hclTreeHasDuplicateAttrs(tree.RootNode(), lang, stripped)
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

func parseHCLTree(data []byte) (*gotreesitter.Tree, *gotreesitter.Language) {
	lang := tshcl.Language()
	parser := gotreesitter.NewParser(lang)
	tree, err := parser.Parse(data)
	if err != nil || tree == nil || tree.RootNode() == nil {
		return nil, lang
	}
	return tree, lang
}

func hclTreeHasDuplicateAttrs(root *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	found := false
	walkTS(root, func(n *gotreesitter.Node) bool {
		if found {
			return false
		}
		if n.Type(lang) != "body" {
			return true
		}
		seen := make(map[string]bool)
		for i := 0; i < n.ChildCount(); i++ {
			ch := n.Child(i)
			if ch.Type(lang) != "attribute" {
				continue
			}
			for j := 0; j < ch.ChildCount(); j++ {
				id := ch.Child(j)
				if id.Type(lang) == "identifier" {
					name := strings.TrimSpace(id.Text(src))
					if seen[name] {
						found = true
						return false
					}
					seen[name] = true
					break
				}
			}
		}
		return true
	})
	return found
}

func scanTerraformAWS(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	tree, lang := parseHCLTree(data)
	if tree == nil {
		return
	}
	root := tree.RootNode()
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, data)

	blocks := hclTopLevelBlocks(root, lang)
	for _, blk := range blocks {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, data)
		if blkType == "" || blkBody == nil {
			continue
		}
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyAttrStaticZero(blkBody, lang, data, "count")

		switch {
		case blkType == "resource" && len(labels) >= 2 && labels[0] == "aws_lb_listener":
			resName := labels[1]
			protoAttrs := hclBodyAttrs(blkBody, lang, data, "protocol")
			isHTTPSTLS := false
			for _, pa := range protoAttrs {
				if proto, ok := hclExprStaticString(pa.expr, lang, data); ok &&
					(strings.EqualFold(proto, "HTTPS") || strings.EqualFold(proto, "TLS")) {
					isHTTPSTLS = true
					break
				}
			}
			if !isHTTPSTLS {
				continue
			}
			polAttrs := hclBodyAttrs(blkBody, lang, data, "ssl_policy")
			emittedPol := false
			for _, pa := range polAttrs {
				polName, ok := hclExprStaticString(pa.expr, lang, data)
				if !ok || strings.TrimSpace(polName) == "" {
					continue
				}
				emittedPol = true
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
			}
			if !emittedPol {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, "alb-default-policy:"+resName),
					RuleID:      policy.RuleIaCWeak, File: relPath, Line: startLine,
					Message:     fmt.Sprintf("AWS ALB HTTPS/TLS listener %q omits ssl_policy (silently defaults to legacy ELBSecurityPolicy-2016-08 without TLS 1.3/PQC)", resName),
					Remediation: "Explicitly set `ssl_policy = \"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09\"`.",
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}

		case (blkType == "resource" && len(labels) >= 2 && (labels[0] == "aws_kms_key" || labels[0] == "aws_kms_replica_key")) ||
			(blkType == "module" && len(labels) >= 1):
			for _, attr := range hclBodyAttrs(blkBody, lang, data, "customer_master_key_spec") {
				if spec, ok := hclExprStaticString(attr.expr, lang, data); ok && strings.TrimSpace(spec) != "" {
					emitTFKMSSpec(relPath, attr.lineNo, spec, origLines, pol, fp, assets, isTest, blockAllowPositive)
				}
			}
		}
	}
}

type hclAttrMatch struct {
	expr   *gotreesitter.Node
	lineNo int
}

func hclTopLevelBlocks(root *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
	var blocks []*gotreesitter.Node
	for i := 0; i < root.ChildCount(); i++ {
		ch := root.Child(i)
		switch ch.Type(lang) {
		case "body":
			for j := 0; j < ch.ChildCount(); j++ {
				b := ch.Child(j)
				if b.Type(lang) == "block" {
					blocks = append(blocks, b)
				}
			}
		case "block":
			blocks = append(blocks, ch)
		}
	}
	return blocks
}

func hclBlockHeader(blk *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, []string, *gotreesitter.Node) {
	var blkType string
	var labels []string
	var blkBody *gotreesitter.Node
	inHeader := true

	for i := 0; i < blk.ChildCount(); i++ {
		ch := blk.Child(i)
		kind := ch.Type(lang)
		switch kind {
		case "block_start":
			inHeader = false
		case "body":
			blkBody = ch
		case "identifier":
			if !inHeader {
				continue
			}
			val := strings.TrimSpace(ch.Text(src))
			if blkType == "" {
				blkType = val
			} else {
				labels = append(labels, val)
			}
		case "string_lit":
			if !inHeader {
				continue
			}
			val, ok := hclExtractStringLit(ch, lang, src)
			if !ok {
				return "", nil, nil
			}
			labels = append(labels, val)
		}
	}
	return blkType, labels, blkBody
}

func hclBodyAttrs(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, wantName string) []hclAttrMatch {
	if body == nil {
		return nil
	}
	var out []hclAttrMatch
	for i := 0; i < body.ChildCount(); i++ {
		ch := body.Child(i)
		if ch.Type(lang) != "attribute" {
			continue
		}
		var attrName string
		var exprNode *gotreesitter.Node
		for j := 0; j < ch.ChildCount(); j++ {
			part := ch.Child(j)
			switch part.Type(lang) {
			case "identifier":
				if attrName == "" {
					attrName = strings.TrimSpace(part.Text(src))
				}
			case "expression":
				exprNode = part
			}
		}
		if attrName == wantName && exprNode != nil {
			out = append(out, hclAttrMatch{
				expr:   exprNode,
				lineNo: int(ch.StartPoint().Row) + 1,
			})
		}
	}
	return out
}

func hclBodyAttrStaticZero(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, attr := range hclBodyAttrs(body, lang, src, name) {
		if v, ok := hclEvalStaticNumber(attr.expr, lang, src); ok && v == 0 {
			return true
		}
	}
	return false
}

func hclUnwrapExpr(n *gotreesitter.Node, lang *gotreesitter.Language) *gotreesitter.Node {
	for n != nil && n.Type(lang) == "expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	return n
}

func hclExprStaticString(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return "", false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "string_lit" {
			return hclExtractStringLit(n.NamedChild(0), lang, src)
		}
	case "string_lit":
		return hclExtractStringLit(n, lang, src)
	case "template_expr":
		if n.NamedChildCount() == 1 {
			ch := n.NamedChild(0)
			switch ch.Type(lang) {
			case "quoted_template":
				return hclExtractStringLit(ch, lang, src)
			case "heredoc_template":
				return hclExtractHeredoc(ch, lang, src)
			}
		}
	}
	return "", false
}

func hclExtractStringLit(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.HasError() {
		return "", false
	}
	var raw strings.Builder
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(lang) {
		case "quoted_template_start", "quoted_template_end":
		case "template_literal":
			raw.WriteString(ch.Text(src))
		case "template_interpolation", "template_directive":
			return "", false
		default:
			if ch.IsError() || ch.HasError() {
				return "", false
			}
		}
	}
	return hclUnescapeQuoted(raw.String())
}

func hclExtractHeredoc(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
	if n == nil || n.HasError() {
		return "", false
	}
	var raw strings.Builder
	for i := 0; i < n.ChildCount(); i++ {
		ch := n.Child(i)
		switch ch.Type(lang) {
		case "heredoc_start", "heredoc_identifier":
		case "template_literal":
			raw.WriteString(ch.Text(src))
		case "template_interpolation", "template_directive":
			return "", false
		default:
			if ch.IsError() || ch.HasError() {
				return "", false
			}
		}
	}
	s := strings.ReplaceAll(raw.String(), "$${", "${")
	s = strings.ReplaceAll(s, "%%{", "%{")
	return s, true
}

func hclUnescapeQuoted(s string) (string, bool) {
	if !strings.ContainsAny(s, `\$%`) {
		return s, true
	}
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\\' {
			if i+1 >= len(s) {
				return "", false
			}
			switch s[i+1] {
			case 'n':
				out.WriteByte('\n')
				i += 2
			case 'r':
				out.WriteByte('\r')
				i += 2
			case 't':
				out.WriteByte('\t')
				i += 2
			case '"':
				out.WriteByte('"')
				i += 2
			case '\\':
				out.WriteByte('\\')
				i += 2
			case 'u':
				if i+6 > len(s) {
					return "", false
				}
				v, err := strconv.ParseInt(s[i+2:i+6], 16, 32)
				if err != nil || v < 0 || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) {
					return "", false
				}
				out.WriteRune(rune(v))
				i += 6
			case 'U':
				if i+10 > len(s) {
					return "", false
				}
				v, err := strconv.ParseInt(s[i+2:i+10], 16, 32)
				if err != nil || v < 0 || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF) {
					return "", false
				}
				out.WriteRune(rune(v))
				i += 10
			default:
				return "", false
			}
			continue
		}
		if s[i] == '$' && i+2 < len(s) && s[i+1] == '$' && s[i+2] == '{' {
			out.WriteString("${")
			i += 3
			continue
		}
		if s[i] == '%' && i+2 < len(s) && s[i+1] == '%' && s[i+2] == '{' {
			out.WriteString("%{")
			i += 3
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String(), true
}

func hclEvalStaticNumber(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (float64, bool) {
	n = hclUnwrapExpr(n, lang)
	if n == nil || n.HasError() {
		return 0, false
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "numeric_lit" {
			v, err := strconv.ParseFloat(strings.TrimSpace(n.NamedChild(0).Text(src)), 64)
			return v, err == nil
		}
	case "numeric_lit":
		v, err := strconv.ParseFloat(strings.TrimSpace(n.Text(src)), 64)
		return v, err == nil
	case "operation":
		if n.NamedChildCount() == 1 {
			return hclEvalStaticNumber(n.NamedChild(0), lang, src)
		}
	case "unary_operation":
		if n.ChildCount() >= 2 && n.NamedChildCount() == 1 {
			op := strings.TrimSpace(n.Child(0).Text(src))
			v, ok := hclEvalStaticNumber(n.NamedChild(0), lang, src)
			if !ok {
				return 0, false
			}
			switch op {
			case "-":
				return -v, true
			case "+":
				return v, true
			}
		}
	case "binary_operation":
		if n.NamedChildCount() == 2 {
			lhs, okL := hclEvalStaticNumber(n.NamedChild(0), lang, src)
			rhs, okR := hclEvalStaticNumber(n.NamedChild(1), lang, src)
			if !okL || !okR {
				return 0, false
			}
			for i := 0; i < n.ChildCount(); i++ {
				ch := n.Child(i)
				if ch.IsNamed() {
					continue
				}
				switch strings.TrimSpace(ch.Text(src)) {
				case "+":
					return lhs + rhs, true
				case "-":
					return lhs - rhs, true
				case "*":
					return lhs * rhs, true
				case "/":
					if rhs == 0 {
						return 0, false
					}
					return lhs / rhs, true
				}
			}
		}
	}
	return 0, false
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
