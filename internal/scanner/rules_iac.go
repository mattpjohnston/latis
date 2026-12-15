package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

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
	case ".hcl", ".conf":
		if strings.EqualFold(filepath.Base(relPath), "gpg.conf") {
			scanGPGConf(relPath, origLines, pol, fp, assets, isTest)
		} else {
			scanSPIREServerHCL(relPath, stripped, origLines, pol, fp, assets, isTest, 0, true)
		}
	case ".json":
		content := string(stripped)
		if isCloudFormationJSONContent(content) {
			scanCloudFormationJSON(relPath, stripped, origLines, pol, fp, assets, isTest)
		}
		if isEnvoyJSONContent(content) {
			scanEnvoyJSON(relPath, stripped, origLines, fp, assets, isTest)
		}
	case ".yaml", ".yml", ".tpl":
		docs, parseErr := parseYAMLDocuments(stripped)
		if parseErr == nil && ext != ".tpl" {
			scanCloudFormationYAMLDocs(relPath, docs, origLines, pol, fp, assets, isTest)
			scanK8sAndHelmYAMLDocs(relPath, docs, origLines, fp, assets, isTest)
			scanPKIAndMeshYAMLDocs(relPath, docs, origLines, pol, fp, assets, isTest)
			scanSigningYAMLDocs(relPath, docs, origLines, pol, fp, assets, isTest)
			scanEnvoyYAMLDocs(relPath, docs, origLines, fp, assets, isTest)
			scanTraefikYAMLDocs(relPath, docs, origLines, fp, assets, isTest)
		} else {
			// Unparseable Helm/Go template fallback: detect weak K8s/Helm findings only, never emit positive posture.
			scanK8sAndHelmRawFindingsOnly(relPath, origLines, fp, isTest)
		}
	}
}

func isCloudFormationJSONContent(content string) bool {
	return strings.Contains(content, "AWSTemplateFormatVersion") ||
		strings.Contains(content, "AWS::ElasticLoadBalancingV2::Listener") ||
		strings.Contains(content, "AWS::KMS::Key") ||
		strings.Contains(content, "AWS::CloudFront::Distribution") ||
		strings.Contains(content, "AWS::ApiGateway::DomainName") ||
		strings.Contains(content, "AWS::ApiGatewayV2::DomainName") ||
		strings.Contains(content, "AWS::Transfer::Server")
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
	case ".tf", ".hcl":
		tree, lang := parseHCLTree(stripped)
		return tree != nil && !tree.RootNode().HasError() && !hclTreeHasDuplicateAttrs(tree.RootNode(), lang, stripped)
	case ".json":
		var v any
		return json.Unmarshal(stripped, &v) == nil
	case ".yaml", ".yml":
		_, err := parseHardeningStructuredDocs(relPath, stripped)
		return err == nil
	default:
		return true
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
	var last *yaml.Node
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveYAMLAlias(mapping.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), wantKey) {
			last = resolveYAMLAlias(mapping.Content[i+1])
		}
	}
	return last
}

// yamlNodeHasDuplicateKeys reports whether any YAML mapping within node contains duplicate keys.
func yamlNodeHasDuplicateKeys(node *yaml.Node) bool {
	return walkYAMLDupKeys(node, make(map[*yaml.Node]bool), 0)
}

func walkYAMLDupKeys(node *yaml.Node, active map[*yaml.Node]bool, depth int) bool {
	if node == nil || depth > 64 {
		return false
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return false
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		return walkYAMLDupKeys(node.Alias, active, depth+1)
	}
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			if walkYAMLDupKeys(ch, active, depth+1) {
				return true
			}
		}
	case yaml.MappingNode:
		seen := make(map[string]bool, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			if k != nil && k.Kind == yaml.ScalarNode {
				key := strings.ToLower(strings.TrimSpace(k.Value))
				if seen[key] {
					return true
				}
				seen[key] = true
			}
			if walkYAMLDupKeys(node.Content[i+1], active, depth+1) {
				return true
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
	return false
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
