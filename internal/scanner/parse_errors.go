package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/agentpolicy"
	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reRawYAMLOpenAPILine = regexp.MustCompile(`^["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]\.`)
	reYAMLErrorLine      = regexp.MustCompile(`\bline\s+([1-9][0-9]*)\b`)
)

func extractParseErrorLine(err error) int {
	if err == nil {
		return 1
	}
	if m := reYAMLErrorLine.FindStringSubmatch(err.Error()); len(m) == 2 {
		if n, convErr := strconv.Atoi(m[1]); convErr == nil && n >= 1 {
			return n
		}
	}
	return 1
}

func isOpenAPIFilename(lowerRel string) bool {
	base := path.Base(lowerRel)
	ext := path.Ext(base)
	switch ext {
	case ".json", ".yaml", ".yml":
	default:
		return false
	}
	stem := strings.TrimSuffix(base, ext)
	return stem == "openapi" ||
		stem == "swagger" ||
		strings.HasSuffix(stem, ".openapi") ||
		strings.HasSuffix(stem, ".swagger") ||
		strings.HasPrefix(stem, "openapi.") ||
		strings.HasPrefix(stem, "openapi-") ||
		strings.HasPrefix(stem, "openapi_") ||
		strings.HasPrefix(stem, "swagger.") ||
		strings.HasPrefix(stem, "swagger-") ||
		strings.HasPrefix(stem, "swagger_")
}

func hasRawJSONTopLevelOpenAPIKey(stripped []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(stripped))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return false
	}
	depth := 1
	expectKeyAtDepth1 := true
	const maxPrefixTokens = 4096
	for range maxPrefixTokens {
		t, tokErr := dec.Token()
		if tokErr != nil {
			return false
		}
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				depth++
				if depth == 2 {
					expectKeyAtDepth1 = false
				}
			case '}', ']':
				depth--
				if depth <= 0 {
					return false
				}
				if depth == 1 {
					expectKeyAtDepth1 = true
				}
			}
			continue
		}
		if depth == 1 {
			if expectKeyAtDepth1 {
				if keyStr, ok := t.(string); ok && (keyStr == "openapi" || keyStr == "swagger") {
					return true
				}
				expectKeyAtDepth1 = false
			} else {
				expectKeyAtDepth1 = true
			}
		}
	}
	return false
}

func hasRawOpenAPIHeader(stripped []byte) bool {
	trimmed := bytes.TrimSpace(stripped)
	if len(trimmed) == 0 {
		return false
	}
	if trimmed[0] == '{' {
		return hasRawJSONTopLevelOpenAPIKey(trimmed)
	}
	const maxInspectBytes = 16384
	sample := stripped
	if len(sample) > maxInspectBytes {
		sample = sample[:maxInspectBytes]
	}
	for _, rawLine := range bytes.Split(sample, []byte{'\n'}) {
		line := bytes.TrimRight(rawLine, "\r")
		t := bytes.TrimSpace(line)
		if len(t) == 0 || t[0] == '#' || hasYAMLDirectivePrefix(line) {
			continue
		}
		if bytes.HasPrefix(line, []byte("---")) && (len(line) == 3 || line[3] == ' ' || line[3] == '\t') {
			after := bytes.TrimSpace(line[3:])
			if len(after) > 0 && after[0] == '{' && hasRawJSONTopLevelOpenAPIKey(after) {
				return true
			}
			continue
		}
		if t[0] == '{' && hasRawJSONTopLevelOpenAPIKey(t) {
			return true
		}
		// Top-level YAML mapping keys sit at column 0 without leading indentation.
		if line[0] != ' ' && line[0] != '\t' && reRawYAMLOpenAPILine.Match(line) {
			return true
		}
	}
	return false
}

func isMatchedOpenAPISpec(relPath string, stripped []byte) bool {
	lowerRel := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(relPath), "./"))
	base := path.Base(lowerRel)
	if base == "package.json" || base == "package-lock.json" || base == "tsconfig.json" {
		return false
	}
	if (strings.HasPrefix(lowerRel, "templates/") || strings.Contains(lowerRel, "/templates/")) &&
		bytes.Contains(stripped, []byte("{{")) {
		return false
	}
	if isOpenAPIFilename(lowerRel) {
		return true
	}
	return hasRawOpenAPIHeader(stripped)
}

func emitOpenAPIParseErrorFinding(relPath string, parseErr error, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	fp.HasParseError = true
	fp.Hardening.HasWeakAPISchema = true
	lineNo := extractParseErrorLine(parseErr)
	exempt, exemptNote := exempts.lookup(lineNo)
	detail := "syntax error"
	if parseErr != nil {
		detail = sanitizeFindingText(parseErr.Error())
	}
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningAPISchema, relPath, "openapi-parse-error"),
		RuleID:      policy.RuleHardeningAPISchema,
		File:        relPath,
		Line:        lineNo,
		Message:     fmt.Sprintf("OpenAPI specification %s failed strict JSON/YAML parsing and could not be statically verified: %s", relPath, detail),
		Remediation: "Fix syntax errors in the OpenAPI JSON/YAML specification so authentication, transport, and schema constraints can be statically verified.",
		Severity:    model.SeverityError,
		Posture:     model.PostureNonCompliant,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func agentSecPolicyInvalidRemediation(relPath string) string {
	norm := normalizeAgentSecRelPath(relPath)
	safePath := sanitizeFindingText(norm)
	lower := strings.ToLower(norm)
	switch {
	case norm == agentpolicy.DefaultRelPath:
		return "Fix .latis/agent-policy.json to satisfy latis-agent-policy/v1 strict schema validation (no duplicate/unknown keys, known tools, valid write_globs)."
	case isMCPConfigPath(norm):
		return fmt.Sprintf("Fix JSON/JSONC syntax in MCP configuration %s so server transport, credentials, and sandbox scopes can be statically verified.", safePath)
	case isClaudeSettingsPath(norm):
		return fmt.Sprintf("Fix JSON/JSONC syntax in Claude settings %s so permissions, sandbox settings, and MCP servers can be statically verified.", safePath)
	case isCodexConfigPath(norm):
		return fmt.Sprintf("Fix TOML syntax in Codex configuration %s so approval policy, sandbox mode, and MCP server definitions can be statically verified.", safePath)
	case lower == ".gitlab-ci.yml" || lower == ".gitlab-ci.yaml":
		return fmt.Sprintf("Fix YAML syntax in GitLab CI configuration %s so coding-agent job triggers, permissions, and secret exposures can be statically verified.", safePath)
	case isCIWorkflowPath(norm):
		return fmt.Sprintf("Fix YAML syntax in GitHub Actions workflow %s so trigger events, GITHUB_TOKEN permissions, and secret references can be statically verified.", safePath)
	default:
		return fmt.Sprintf("Fix syntax or schema errors in agent configuration %s so security boundaries can be statically verified.", safePath)
	}
}

func (e *agentSecEmitter) scanCIWorkflowFile(norm string, data []byte) {
	docs, err := parseHardeningStructuredDocs(norm, stripUTF8BOM(data))
	if err != nil {
		e.fp.HasParseError = true
		e.emit(policy.RuleAgentSecPolicyInvalid, "invalid-ci-workflow", extractParseErrorLine(err),
			fmt.Sprintf("CI workflow %s fails YAML parsing and could not be statically verified: %v", e.relPath, err))
		return
	}
	lowerNorm := strings.ToLower(norm)
	isGitLab := lowerNorm == ".gitlab-ci.yml" || lowerNorm == ".gitlab-ci.yaml"
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if isGitLab {
			e.scanGitLabCIWorkflow(root)
		} else {
			e.scanGitHubActionsWorkflow(root)
		}
	}
}
