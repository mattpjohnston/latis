package scanner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxHardeningYAMLDepth = 64

var (
	reTFResourceRef = regexp.MustCompile(`\b(aws_lb|aws_alb|aws_api_gateway_stage|aws_apigatewayv2_stage)\.([A-Za-z_][A-Za-z0-9_-]*)\b`)
	reCFNSubVar     = regexp.MustCompile(`\$\{([A-Za-z0-9_]+)(?:\.[A-Za-z0-9_]+)?\}`)
)

// hardeningWAFIndex stores repo-wide (or single-file) WAFv2 and API Gateway throttling
// associations so external ALBs and API Gateway stages protected in sibling IaC files
// are not falsely flagged under LATIS-HARD-001.
type hardeningWAFIndex struct {
	tfWAFTargets      map[string]bool // normalized "aws_lb.<name>" / "aws_api_gateway_stage.<name>"
	tfThrottleTargets map[string]bool // normalized "aws_api_gateway_stage.<name>" with method_settings/usage_plan throttling
	cfnWAFTargets     map[string]bool // lowercased CFN logical IDs referenced by AWS::WAFv2::WebACLAssociation
	crossFiles        map[string]bool // files participating in cross-file WAF/throttling associations
}

func newHardeningWAFIndex() *hardeningWAFIndex {
	return &hardeningWAFIndex{
		tfWAFTargets:      make(map[string]bool),
		tfThrottleTargets: make(map[string]bool),
		cfnWAFTargets:     make(map[string]bool),
		crossFiles:        make(map[string]bool),
	}
}

func (idx *hardeningWAFIndex) fileHasCrossSignal(relPath string) bool {
	if idx == nil {
		return false
	}
	return idx.crossFiles[filepath.ToSlash(relPath)]
}

func (idx *hardeningWAFIndex) isTFWAFProtected(resType, resName string) bool {
	if idx == nil {
		return false
	}
	key := strings.ToLower(resType + "." + resName)
	if idx.tfWAFTargets[key] {
		return true
	}
	// aws_lb and aws_alb are aliases in Terraform's AWS provider.
	switch strings.ToLower(resType) {
	case "aws_lb":
		return idx.tfWAFTargets[strings.ToLower("aws_alb."+resName)]
	case "aws_alb":
		return idx.tfWAFTargets[strings.ToLower("aws_lb."+resName)]
	}
	return false
}

func (idx *hardeningWAFIndex) isTFThrottleProtected(resType, resName string) bool {
	if idx == nil {
		return false
	}
	return idx.tfThrottleTargets[strings.ToLower(resType+"."+resName)]
}

func (idx *hardeningWAFIndex) isCFNWAFProtected(logicalID string) bool {
	if idx == nil {
		return false
	}
	return idx.cfnWAFTargets[strings.ToLower(strings.TrimSpace(logicalID))]
}

func collectRepoWAFAssociations(files map[string][]byte) *hardeningWAFIndex {
	idx := newHardeningWAFIndex()
	for rel, data := range files {
		collectFileWAFAssociations(filepath.ToSlash(rel), data, idx)
	}
	return idx
}

func collectFileWAFAssociations(relPath string, data []byte, idx *hardeningWAFIndex) {
	ext := strings.ToLower(filepath.Ext(relPath))
	stripped := stripUTF8BOM(data)

	switch ext {
	case ".tf":
		tree, lang := parseHCLTree(stripped)
		if tree == nil {
			return
		}
		collectTFWAFAssociationsFromRoot(relPath, tree.RootNode(), lang, stripped, idx)
	case ".yaml", ".yml":
		docs, err := parseYAMLDocuments(stripped)
		if err != nil {
			return
		}
		collectCFNWAFAssociationsFromDocs(relPath, docs, idx)
	case ".json":
		if !isCFNHardeningJSON(string(stripped)) || !json.Valid(stripped) {
			return
		}
		docs, err := parseYAMLDocuments(stripped)
		if err != nil {
			return
		}
		collectCFNWAFAssociationsFromDocs(relPath, docs, idx)
	}
}

func collectTFWAFAssociationsFromRoot(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, idx *hardeningWAFIndex) {
	if root == nil || idx == nil {
		return
	}
	allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, src)
	if !allowPositive {
		return
	}
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "resource" || len(labels) < 2 || blkBody == nil {
			continue
		}
		if hclBodyCountIsZero(blkBody, lang, src) {
			continue
		}
		switch labels[0] {
		case "aws_lb", "aws_alb", "aws_api_gateway_stage", "aws_apigatewayv2_stage":
			idx.crossFiles[relPath] = true
		case "aws_wafv2_web_acl_association":
			idx.crossFiles[relPath] = true
			if !hclBodyHasNonEmptyAttr(blkBody, lang, src, "web_acl_arn") {
				continue
			}
			for _, a := range hclBodyAttrs(blkBody, lang, src, "resource_arn") {
				rawText := a.expr.Text(src)
				for _, m := range reTFResourceRef.FindAllStringSubmatch(rawText, -1) {
					idx.tfWAFTargets[strings.ToLower(m[1]+"."+m[2])] = true
				}
			}
		case "aws_api_gateway_method_settings":
			idx.crossFiles[relPath] = true
			hasThrottle := false
			for _, sub := range hclSubBlocks(blkBody, lang, src, "settings") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				if hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_rate_limit") ||
					hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_burst_limit") {
					hasThrottle = true
					break
				}
			}
			if !hasThrottle {
				continue
			}
			for _, a := range hclBodyAttrs(blkBody, lang, src, "stage_name") {
				for _, m := range reTFResourceRef.FindAllStringSubmatch(a.expr.Text(src), -1) {
					idx.tfThrottleTargets[strings.ToLower(m[1]+"."+m[2])] = true
				}
			}
		case "aws_api_gateway_usage_plan":
			idx.crossFiles[relPath] = true
			hasThrottle := false
			for _, sub := range hclSubBlocks(blkBody, lang, src, "throttle_settings") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				if hclBodyHasPositiveNumberAttr(subBody, lang, src, "rate_limit") ||
					hclBodyHasPositiveNumberAttr(subBody, lang, src, "burst_limit") {
					hasThrottle = true
					break
				}
			}
			if !hasThrottle {
				continue
			}
			for _, sub := range hclSubBlocks(blkBody, lang, src, "api_stages") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				for _, a := range hclBodyAttrs(subBody, lang, src, "stage") {
					for _, m := range reTFResourceRef.FindAllStringSubmatch(a.expr.Text(src), -1) {
						idx.tfThrottleTargets[strings.ToLower(m[1]+"."+m[2])] = true
					}
				}
			}
		}
	}
}

func collectCFNWAFAssociationsFromDocs(relPath string, docs []*yaml.Node, idx *hardeningWAFIndex) {
	if idx == nil {
		return
	}
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode || yamlNodeHasDuplicateKeys(root) {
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
			typeVal, ok := yamlPlainStringScalar(yamlMappingValue(resBody, "Type"))
			if !ok {
				continue
			}
			switch {
			case strings.EqualFold(typeVal, "AWS::ElasticLoadBalancingV2::LoadBalancer"),
				strings.EqualFold(typeVal, "AWS::ApiGateway::Stage"),
				strings.EqualFold(typeVal, "AWS::ApiGatewayV2::Stage"):
				idx.crossFiles[relPath] = true
			case strings.EqualFold(typeVal, "AWS::WAFv2::WebACLAssociation"):
				idx.crossFiles[relPath] = true
				condState := evalCFNYAMLResourceCondition(root, resBody)
				if !cfnCondAllowsPositive(condState) {
					continue
				}
				props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
				if props == nil || props.Kind != yaml.MappingNode {
					continue
				}
				webACL := yamlMappingValue(props, "WebACLArn")
				resArn := yamlMappingValue(props, "ResourceArn")
				if !yamlHasNonEmptyValue(webACL) || !yamlHasNonEmptyValue(resArn) {
					continue
				}
				for _, target := range extractCFNReferencedLogicalIDs(resArn, 0) {
					idx.cfnWAFTargets[strings.ToLower(target)] = true
				}
			}
		}
	}
}

func extractCFNReferencedLogicalIDs(node *yaml.Node, depth int) []string {
	node = resolveYAMLAlias(node)
	if node == nil || depth > maxHardeningYAMLDepth {
		return nil
	}
	var out []string
	switch node.Tag {
	case "!Ref":
		if node.Kind == yaml.ScalarNode {
			if v := strings.TrimSpace(node.Value); v != "" {
				out = append(out, v)
			}
		}
		return out
	case "!GetAtt":
		if node.Kind == yaml.ScalarNode {
			parts := strings.SplitN(strings.TrimSpace(node.Value), ".", 2)
			if len(parts) > 0 && parts[0] != "" {
				out = append(out, parts[0])
			}
		} else if node.Kind == yaml.SequenceNode && len(node.Content) > 0 {
			if s, ok := yamlPlainStringScalar(node.Content[0]); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case "!Sub":
		if node.Kind == yaml.ScalarNode {
			out = append(out, extractCFNSubLogicalIDs(node.Value)...)
		} else if node.Kind == yaml.SequenceNode && len(node.Content) > 0 {
			if s, ok := yamlPlainStringScalar(node.Content[0]); ok {
				out = append(out, extractCFNSubLogicalIDs(s)...)
			}
			if len(node.Content) > 1 {
				out = append(out, extractCFNReferencedLogicalIDs(node.Content[1], depth+1)...)
			}
		}
		return out
	}

	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := resolveYAMLAlias(node.Content[i+1])
			if k == nil || k.Kind != yaml.ScalarNode || v == nil {
				continue
			}
			switch k.Value {
			case "Ref":
				if s, ok := yamlPlainStringScalar(v); ok && s != "" {
					out = append(out, s)
				}
			case "Fn::GetAtt":
				if s, ok := yamlPlainStringScalar(v); ok {
					parts := strings.SplitN(strings.TrimSpace(s), ".", 2)
					if len(parts) > 0 && parts[0] != "" {
						out = append(out, parts[0])
					}
				} else if v.Kind == yaml.SequenceNode && len(v.Content) > 0 {
					if s, ok := yamlPlainStringScalar(v.Content[0]); ok && s != "" {
						out = append(out, s)
					}
				}
			case "Fn::Sub":
				if s, ok := yamlPlainStringScalar(v); ok {
					out = append(out, extractCFNSubLogicalIDs(s)...)
				} else if v.Kind == yaml.SequenceNode && len(v.Content) > 0 {
					if s, ok := yamlPlainStringScalar(v.Content[0]); ok {
						out = append(out, extractCFNSubLogicalIDs(s)...)
					}
					if len(v.Content) > 1 {
						out = append(out, extractCFNReferencedLogicalIDs(v.Content[1], depth+1)...)
					}
				}
			default:
				out = append(out, extractCFNReferencedLogicalIDs(v, depth+1)...)
			}
		}
	case yaml.SequenceNode:
		for _, ch := range node.Content {
			out = append(out, extractCFNReferencedLogicalIDs(ch, depth+1)...)
		}
	case yaml.ScalarNode, yaml.DocumentNode, yaml.AliasNode:
	}
	return out
}

func extractCFNSubLogicalIDs(tmpl string) []string {
	var out []string
	for _, m := range reCFNSubVar.FindAllStringSubmatch(tmpl, -1) {
		name := strings.TrimSpace(m[1])
		if name != "" && !strings.HasPrefix(name, "AWS::") {
			out = append(out, name)
		}
	}
	return out
}

// scanHardeningFile dispatches Pillars 1 (WAF/rate-limit), 4 (Access/Zero-Trust/mTLS),
// and 5 (API Schema enforcement) over a single file's bytes.
func scanHardeningFile(relPath string, data []byte, lines []string, fp *model.FilePosture, wafIdx *hardeningWAFIndex) {
	isTest := isTestPath(relPath)
	exempts := newFileExemptionCache(lines)
	ext := strings.ToLower(filepath.Ext(relPath))
	base := strings.ToLower(filepath.Base(relPath))
	stripped := stripUTF8BOM(data)

	switch {
	case ext == ".tf":
		tree, lang := parseHCLTree(stripped)
		if tree == nil {
			return
		}
		root := tree.RootNode()
		allowPositive := !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, stripped)
		localIdx := wafIdx
		if localIdx == nil {
			localIdx = newHardeningWAFIndex()
			collectTFWAFAssociationsFromRoot(relPath, root, lang, stripped, localIdx)
		}
		scanTerraformEdgeHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive, localIdx)
		scanTerraformAccessHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive)
		scanTerraformAPIHardening(relPath, root, lang, stripped, exempts, fp, isTest, allowPositive)

	case ext == ".yaml" || ext == ".yml":
		docs, err := parseYAMLDocuments(stripped)
		if err != nil {
			return
		}
		localIdx := wafIdx
		if localIdx == nil {
			localIdx = newHardeningWAFIndex()
			collectCFNWAFAssociationsFromDocs(relPath, docs, localIdx)
		}
		scanCFNYAMLEdgeHardening(relPath, docs, exempts, fp, isTest, localIdx)
		scanCFNYAMLAccessHardening(relPath, docs, exempts, fp, isTest)
		scanCFNYAMLAPIHardening(relPath, docs, exempts, fp, isTest)
		scanEnvoyEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanEnvoyAccessHardening(relPath, docs, exempts, fp, isTest)
		scanTraefikYAMLEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanK8sIngressEdgeHardening(relPath, docs, exempts, fp, isTest)
		scanK8sIngressAccessHardening(relPath, docs, exempts, fp, isTest)
		scanIstioPeerAuthAccessHardening(relPath, docs, exempts, fp, isTest)
		scanOpenAPIHardeningDocs(relPath, docs, exempts, fp, isTest)

	case ext == ".json":
		if !json.Valid(stripped) {
			return
		}
		content := string(stripped)
		isCFN := isCFNHardeningJSON(content)
		isEnvoy := isEnvoyHardeningJSON(content)
		isOpenAPI := strings.Contains(content, `"openapi"`) || strings.Contains(content, `"swagger"`)
		if !isCFN && !isEnvoy && !isOpenAPI {
			return
		}
		docs, err := parseYAMLDocuments(stripped)
		if err != nil {
			return
		}
		if isCFN {
			localIdx := wafIdx
			if localIdx == nil {
				localIdx = newHardeningWAFIndex()
				collectCFNWAFAssociationsFromDocs(relPath, docs, localIdx)
			}
			scanCFNYAMLEdgeHardening(relPath, docs, exempts, fp, isTest, localIdx)
			scanCFNYAMLAccessHardening(relPath, docs, exempts, fp, isTest)
			scanCFNYAMLAPIHardening(relPath, docs, exempts, fp, isTest)
		}
		if isEnvoy {
			scanEnvoyEdgeHardening(relPath, docs, exempts, fp, isTest)
			scanEnvoyAccessHardening(relPath, docs, exempts, fp, isTest)
		}
		if isOpenAPI {
			scanOpenAPIHardeningDocs(relPath, docs, exempts, fp, isTest)
		}

	case isProxyConfigPath(relPath) && !isSSHConfigPath(relPath):
		if ext == ".conf" && (base == "gpg.conf" || isSPIREServerContent(stripped)) {
			return
		}
		switch {
		case isNginxConfigPath(relPath):
			dirs, parseOK := parseNginxASTWithCrossplane(stripped)
			scanNginxEdgeHardening(relPath, dirs, parseOK, exempts, fp, isTest)
			scanNginxAccessHardening(relPath, dirs, parseOK, exempts, fp, isTest)
		case isHAProxyConfig(relPath, stripped):
			scanHAProxyEdgeHardening(relPath, stripped, exempts, fp, isTest)
		case isTraefikHardeningTOML(relPath, stripped):
			scanTraefikTOMLEdgeHardening(relPath, stripped, exempts, fp, isTest)
		}
	}
}

func isCFNHardeningJSON(content string) bool {
	return strings.Contains(content, "AWSTemplateFormatVersion") ||
		(strings.Contains(content, `"Resources"`) && strings.Contains(content, `"AWS::`))
}

func isEnvoyHardeningJSON(content string) bool {
	return isEnvoyJSONContent(content) ||
		strings.Contains(content, "http_connection_manager") ||
		strings.Contains(content, "HttpConnectionManager") ||
		strings.Contains(content, "http_filters") ||
		strings.Contains(content, "DownstreamTlsContext") ||
		strings.Contains(content, "downstream_tls_context") ||
		strings.Contains(content, "require_client_certificate") ||
		strings.Contains(content, "requireClientCertificate")
}

// --- Nginx Pillar 1: WAF & Rate-Limiting ---

func parseNginxASTWithCrossplane(data []byte) (crossplane.Directives, bool) {
	src := stripUTF8BOM(data)
	opts := &crossplane.ParseOptions{
		SingleFile:                true,
		StopParsingOnError:        false,
		SkipDirectiveContextCheck: true,
		Open: func(p string) (io.ReadCloser, error) {
			if p != virtualNginxFilename {
				return nil, os.ErrNotExist
			}
			return io.NopCloser(bytes.NewReader(src)), nil
		},
		Glob: func(string) ([]string, error) {
			return nil, os.ErrNotExist
		},
	}

	payload, err := crossplane.Parse(virtualNginxFilename, opts)
	if err != nil || payload == nil {
		return nil, false
	}

	parseOK := payload.Status == "ok" && len(payload.Errors) == 0 && len(payload.Config) > 0
	var combined crossplane.Directives
	for _, cfg := range payload.Config {
		if cfg.Status != "ok" || len(cfg.Errors) > 0 {
			parseOK = false
		}
		combined = append(combined, cfg.Parsed...)
	}
	if parseOK && !hasValidNginxTokenStructure(src) {
		parseOK = false
	}
	return combined, parseOK
}

func isLoopbackBindAddr(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return false
	}
	if strings.HasPrefix(s, "unix:") || strings.HasPrefix(s, "unix@") || strings.HasPrefix(s, "abns@") || strings.HasPrefix(s, "/") {
		return true
	}
	// Strip HAProxy prefixes like ipv4@, ipv6@.
	s = strings.TrimPrefix(s, "ipv4@")
	s = strings.TrimPrefix(s, "ipv6@")
	if strings.HasPrefix(s, "localhost") && (len(s) == len("localhost") || s[len("localhost")] == ':') {
		return true
	}
	// Bracketed IPv6, e.g. [::1]:8080 or [::]:443.
	if strings.HasPrefix(s, "[") {
		end := strings.IndexByte(s, ']')
		if end > 1 {
			host := s[1:end]
			if addr, err := netip.ParseAddr(host); err == nil {
				return addr.IsLoopback()
			}
		}
		return false
	}
	// Bare IPv6 loopback like ::1:8080 or ::1.
	if strings.HasPrefix(s, "::1") && (len(s) == 3 || s[3] == ':') {
		return true
	}
	// Host:port (e.g. 127.0.0.1:8080) or bare host (127.0.0.1).
	host := s
	if idx := strings.LastIndexByte(s, ':'); idx >= 0 {
		host = s[:idx]
	}
	if host == "" || host == "*" || host == "0.0.0.0" {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func nginxDirectivesHaveRateLimit(list crossplane.Directives, recurseLocations bool) bool {
	for _, d := range list {
		if d == nil || d.IsComment() {
			continue
		}
		name := strings.ToLower(d.Directive)
		switch name {
		case "limit_req", "limit_conn":
			if len(d.Args) > 0 {
				return true
			}
		case "modsecurity":
			if len(d.Args) > 0 && strings.EqualFold(d.Args[0], "on") {
				return true
			}
		case "location", "if", "limit_except":
			if recurseLocations && d.IsBlock() && nginxDirectivesHaveRateLimit(d.Block, true) {
				return true
			}
		}
	}
	return false
}

func scanNginxEdgeHardening(relPath string, rootDirs crossplane.Directives, parseOK bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	serverIdx := 0
	var inspectServers func(list crossplane.Directives, inheritedRateLimit bool)
	inspectServers = func(list crossplane.Directives, inheritedRateLimit bool) {
		for _, d := range list {
			if d == nil || d.IsComment() || !d.IsBlock() {
				continue
			}
			name := strings.ToLower(d.Directive)
			switch name {
			case "http":
				httpRateLimit := inheritedRateLimit || nginxDirectivesHaveRateLimit(d.Block, false)
				inspectServers(d.Block, httpRateLimit)
			case "server":
				serverIdx++
				var publicListenLine int
				var publicListenArg string
				var serverName string
				for _, child := range d.Block {
					if child == nil || child.IsComment() || child.IsBlock() {
						continue
					}
					switch strings.ToLower(child.Directive) {
					case "listen":
						if len(child.Args) > 0 && !isLoopbackBindAddr(child.Args[0]) {
							if publicListenLine == 0 {
								publicListenLine = child.Line
								publicListenArg = strings.Join(child.Args, " ")
							}
						}
					case "server_name":
						if len(child.Args) > 0 && serverName == "" {
							serverName = child.Args[0]
						}
					}
				}
				if publicListenLine == 0 {
					continue
				}

				if inheritedRateLimit || nginxDirectivesHaveRateLimit(d.Block, true) {
					if parseOK {
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}

				fp.Hardening.HasMissingWAFOrRateLimit = true
				lineNo := maxLine(d.Line, publicListenLine)
				exempt, exemptNote := lookupExemptionLines(exempts, d.Line, publicListenLine)
				label := fmt.Sprintf("server#%d (%s)", serverIdx, publicListenArg)
				if serverName != "" {
					label = fmt.Sprintf("server %q (%s)", serverName, publicListenArg)
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("nginx-ratelimit:%d:%s", serverIdx, publicListenArg)),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Public Nginx %s lacks rate-limiting or WAF enforcement (`limit_req` / `limit_conn`)", label),
					Remediation: "Define a `limit_req_zone` in `http {}` and enforce `limit_req zone=<name> burst=<n> nodelay;` (or `limit_conn`) on public `server`/`location` blocks.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
	inspectServers(rootDirs, false)
}

// --- HAProxy Pillar 1: WAF & Rate-Limiting ---

type haproxySectionBlock struct {
	Kind    string
	Name    string
	Line    int
	Entries []haproxyEntry
}

func parseHAProxyBlocks(data []byte) ([]haproxySectionBlock, bool) {
	src := string(stripUTF8BOM(data))
	lines := strings.Split(src, "\n")

	var blocks []haproxySectionBlock
	curIdx := -1
	parseOK := true

	for i := 0; i < len(lines); i++ {
		startLine := i + 1
		combined := strings.TrimSuffix(lines[i], "\r")
		for hasHAProxyLineContinuation(combined) && i+1 < len(lines) {
			combined = strings.TrimSuffix(combined, `\`)
			i++
			combined += " " + strings.TrimSuffix(lines[i], "\r")
		}
		tokens, lineOK := tokenizeHAProxyLine(combined)
		if !lineOK {
			parseOK = false
			continue
		}
		if len(tokens) == 0 {
			continue
		}
		first := strings.ToLower(tokens[0])
		if isHAProxySectionKeyword(first) {
			secName := ""
			if len(tokens) > 1 {
				secName = tokens[1]
			}
			blocks = append(blocks, haproxySectionBlock{
				Kind: first,
				Name: secName,
				Line: startLine,
			})
			curIdx = len(blocks) - 1
			continue
		}
		if curIdx < 0 {
			continue
		}
		blocks[curIdx].Entries = append(blocks[curIdx].Entries, haproxyEntry{
			BlockID:   curIdx + 1,
			Section:   blocks[curIdx].Kind,
			Directive: first,
			Args:      tokens[1:],
			Line:      startLine,
		})
	}
	return blocks, parseOK
}

func scanHAProxyEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	blocks, parseOK := parseHAProxyBlocks(data)

	fileHasStickTable := false
	for _, blk := range blocks {
		for _, e := range blk.Entries {
			if e.Directive == "stick-table" {
				fileHasStickTable = true
				break
			}
		}
	}

	for _, blk := range blocks {
		if blk.Kind != "frontend" {
			continue
		}
		var publicBindLine int
		var publicBindAddr string
		hasStickTable := false
		hasTrackSC := false
		hasRateCheck := false
		hasDenyOrTarpit := false

		for _, e := range blk.Entries {
			joined := strings.ToLower(strings.Join(e.Args, " "))
			switch e.Directive {
			case "bind":
				if len(e.Args) > 0 && !isLoopbackBindAddr(e.Args[0]) && publicBindLine == 0 {
					publicBindLine = e.Line
					publicBindAddr = e.Args[0]
				}
			case "stick-table":
				hasStickTable = true
			case "http-request":
				if len(e.Args) > 0 {
					action := strings.ToLower(e.Args[0])
					switch {
					case strings.HasPrefix(action, "track-sc"):
						hasTrackSC = true
					case action == "deny" || action == "tarpit" || action == "silent-drop" || action == "reject":
						hasDenyOrTarpit = true
					}
				}
				if hasHAProxyRateToken(joined) {
					hasRateCheck = true
				}
			case "tcp-request":
				if strings.Contains(joined, "track-sc") {
					hasTrackSC = true
				}
				if strings.Contains(joined, "reject") || strings.Contains(joined, "silent-drop") {
					hasDenyOrTarpit = true
				}
				if hasHAProxyRateToken(joined) {
					hasRateCheck = true
				}
			case "acl":
				if hasHAProxyRateToken(joined) {
					hasRateCheck = true
				}
			}
		}

		if publicBindLine == 0 {
			continue
		}

		effectiveStickTable := hasStickTable || (fileHasStickTable && hasTrackSC)
		if effectiveStickTable && (hasRateCheck || hasDenyOrTarpit) {
			if parseOK {
				fp.Hardening.HasWAFOrRateLimit = true
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		exempt, exemptNote := lookupExemptionLines(exempts, blk.Line, publicBindLine)
		name := blk.Name
		if name == "" {
			name = publicBindAddr
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "haproxy-ratelimit:"+name),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        maxLine(blk.Line, publicBindLine),
			Message:     fmt.Sprintf("Public HAProxy frontend %q (%s) lacks stick-table rate-limiting enforcement", name, publicBindAddr),
			Remediation: "Add `stick-table type ip size 100k expire 30s store http_req_rate(10s)`, `http-request track-sc0 src`, and `http-request deny deny_status 429 if { sc_http_req_rate(0) gt <limit> }` (or `tarpit`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func hasHAProxyRateToken(lowerArgs string) bool {
	return strings.Contains(lowerArgs, "sc_http_req_rate") ||
		strings.Contains(lowerArgs, "sc0_http_req_rate") ||
		strings.Contains(lowerArgs, "sc1_http_req_rate") ||
		strings.Contains(lowerArgs, "sc2_http_req_rate") ||
		strings.Contains(lowerArgs, "table_http_req_rate") ||
		strings.Contains(lowerArgs, "sc_conn_rate") ||
		strings.Contains(lowerArgs, "sc0_conn_rate") ||
		strings.Contains(lowerArgs, "sc_gpc0_rate")
}

// --- Envoy Pillar 1: WAF & Rate-Limiting ---

func scanEnvoyEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		active := make(map[*yaml.Node]bool)
		hcmIdx := 0
		walkEnvoyEdgeNode(relPath, root, 0, active, false, &hcmIdx, exempts, fp, isTest, allowPositive)
	}
}

func isEnvoyListenerLoopback(listenerNode *yaml.Node) bool {
	addr := yamlMappingValue(listenerNode, "address")
	sock := yamlMappingValue(addr, "socket_address")
	if sock == nil {
		sock = yamlMappingValue(addr, "socketAddress")
	}
	if sock == nil {
		return false
	}
	ip, ok := yamlPlainStringScalar(yamlMappingValue(sock, "address"))
	return ok && isLoopbackBindAddr(ip)
}

func walkEnvoyEdgeNode(relPath string, node *yaml.Node, depth int, active map[*yaml.Node]bool, inLoopback bool, hcmIdx *int, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	if node == nil || depth > maxHardeningYAMLDepth {
		return
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		if active[node.Alias] {
			return
		}
		active[node.Alias] = true
		defer delete(active, node.Alias)
		walkEnvoyEdgeNode(relPath, node.Alias, depth+1, active, inLoopback, hcmIdx, exempts, fp, isTest, allowPositive)
		return
	}

	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, ch := range node.Content {
			walkEnvoyEdgeNode(relPath, ch, depth+1, active, inLoopback, hcmIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.MappingNode:
		// Detect Envoy listener address to avoid flagging loopback-only listeners.
		loopback := inLoopback
		if yamlMappingValue(node, "filter_chains") != nil || yamlMappingValue(node, "filterChains") != nil {
			loopback = isEnvoyListenerLoopback(node)
		}

		if isEnvoyHCMNode(node) {
			if loopback {
				return
			}
			*hcmIdx++
			inspectEnvoyHCM(relPath, *hcmIdx, node, exempts, fp, isTest, allowPositive)
			return
		}

		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveYAMLAlias(node.Content[i])
			v := node.Content[i+1]
			if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), "admin") {
				continue
			}
			walkEnvoyEdgeNode(relPath, v, depth+1, active, loopback, hcmIdx, exempts, fp, isTest, allowPositive)
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func isEnvoyHCMNode(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(m, "name")); ok {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "http_connection_manager") {
			return true
		}
	}
	if t, ok := yamlPlainStringScalar(yamlMappingValue(m, "@type")); ok {
		if strings.Contains(strings.ToLower(t), "httpconnectionmanager") {
			return true
		}
	}
	return yamlMappingValue(m, "http_filters") != nil || yamlMappingValue(m, "httpFilters") != nil
}

func inspectEnvoyHCM(relPath string, idx int, hcmNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool) {
	cfg := hcmNode
	if tc := yamlMappingValue(hcmNode, "typed_config"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if tc := yamlMappingValue(hcmNode, "typedConfig"); tc != nil && tc.Kind == yaml.MappingNode {
		cfg = tc
	} else if c := yamlMappingValue(hcmNode, "config"); c != nil && c.Kind == yaml.MappingNode {
		cfg = c
	}

	httpFilters := yamlMappingValue(cfg, "http_filters")
	if httpFilters == nil {
		httpFilters = yamlMappingValue(cfg, "httpFilters")
	}

	hasProtection := false
	if httpFilters != nil && httpFilters.Kind == yaml.SequenceNode {
		for _, elem := range httpFilters.Content {
			f := resolveYAMLAlias(elem)
			if f == nil || f.Kind != yaml.MappingNode {
				continue
			}
			if isEnvoyRateLimitOrWAFFilter(f) {
				hasProtection = true
				break
			}
		}
	}

	if hasProtection {
		if allowPositive {
			fp.Hardening.HasWAFOrRateLimit = true
		}
		return
	}

	fp.Hardening.HasMissingWAFOrRateLimit = true
	lineNo := hcmNode.Line
	secLine := lineNo
	if httpFilters != nil && httpFilters.Line > 0 {
		secLine = httpFilters.Line
	}
	if lineNo <= 0 {
		lineNo = maxLine(secLine, 1)
	}
	exempt, exemptNote := lookupExemptionLines(exempts, lineNo, secLine)
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("envoy-hcm-ratelimit:%d", idx)),
		RuleID:      policy.RuleHardeningWAF,
		File:        relPath,
		Line:        lineNo,
		Message:     fmt.Sprintf("Envoy HttpConnectionManager #%d lacks rate-limiting or WAF HTTP filter (`local_ratelimit`, `ratelimit`, or `wasm`)", idx),
		Remediation: "Add `envoy.filters.http.local_ratelimit`, `envoy.filters.http.ratelimit`, or a WAF `envoy.filters.http.wasm` filter to `http_filters` before `envoy.filters.http.router`.",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

func isEnvoyRateLimitOrWAFFilter(f *yaml.Node) bool {
	checkToken := func(s string) bool {
		l := strings.ToLower(strings.TrimSpace(s))
		return strings.Contains(l, "local_ratelimit") ||
			strings.Contains(l, ".ratelimit") ||
			strings.Contains(l, "rate_limit") ||
			strings.Contains(l, "envoy.filters.http.wasm") ||
			strings.Contains(l, "extensions.filters.http.wasm")
	}
	if name, ok := yamlPlainStringScalar(yamlMappingValue(f, "name")); ok && checkToken(name) {
		return true
	}
	for _, k := range []string{"typed_config", "typedConfig"} {
		if tc := yamlMappingValue(f, k); tc != nil && tc.Kind == yaml.MappingNode {
			if t, ok := yamlPlainStringScalar(yamlMappingValue(tc, "@type")); ok && checkToken(t) {
				return true
			}
		}
	}
	return false
}

// --- Traefik Pillar 1: WAF & Rate-Limiting (YAML & TOML) ---

type traefikHardeningRouter struct {
	Name        string
	Line        int
	Middlewares []string
}

type traefikHardeningData struct {
	Routers             []traefikHardeningRouter
	DefinedMiddlewares  map[string]bool // middleware name -> true
	RateLimitMiddleware map[string]bool // middleware name -> has rateLimit/WAF
}

func scanTraefikYAMLEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	data := traefikHardeningData{
		DefinedMiddlewares:  make(map[string]bool),
		RateLimitMiddleware: make(map[string]bool),
	}
	allowPositive := true

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if yamlNodeHasDuplicateKeys(root) {
			allowPositive = false
		}
		kindVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		apiVal, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kindLower := strings.ToLower(strings.TrimSpace(kindVal))
		apiLower := strings.ToLower(strings.TrimSpace(apiVal))

		// Traefik Kubernetes CRDs: Middleware and IngressRoute.
		if strings.Contains(apiLower, "traefik") {
			switch kindLower {
			case "middleware":
				name := strings.ToLower(k8sMetadataName(root, ""))
				if name != "" {
					data.DefinedMiddlewares[name] = true
					spec := yamlMappingValue(root, "spec")
					if yamlMappingValue(spec, "rateLimit") != nil {
						data.RateLimitMiddleware[name] = true
					}
				}
			case "ingressroute":
				spec := yamlMappingValue(root, "spec")
				routes := yamlMappingValue(spec, "routes")
				if routes != nil && routes.Kind == yaml.SequenceNode {
					baseName := k8sMetadataName(root, "ingressroute")
					for idx, elem := range routes.Content {
						rNode := resolveYAMLAlias(elem)
						if rNode == nil || rNode.Kind != yaml.MappingNode {
							continue
						}
						var mws []string
						if mwNode := yamlMappingValue(rNode, "middlewares"); mwNode != nil && mwNode.Kind == yaml.SequenceNode {
							for _, mwElem := range mwNode.Content {
								mwMap := resolveYAMLAlias(mwElem)
								if mwName, ok := yamlPlainStringScalar(yamlMappingValue(mwMap, "name")); ok && mwName != "" {
									mws = append(mws, mwName)
								}
							}
						}
						data.Routers = append(data.Routers, traefikHardeningRouter{
							Name:        fmt.Sprintf("%s[%d]", baseName, idx),
							Line:        maxLine(rNode.Line, root.Line),
							Middlewares: mws,
						})
					}
				}
			}
			continue
		}

		// Traefik dynamic YAML config: http.routers and http.middlewares.
		httpNode := yamlMappingValue(root, "http")
		if httpNode == nil || httpNode.Kind != yaml.MappingNode {
			continue
		}
		if mws := yamlMappingValue(httpNode, "middlewares"); mws != nil && mws.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(mws.Content); i += 2 {
				mk := resolveYAMLAlias(mws.Content[i])
				mv := resolveYAMLAlias(mws.Content[i+1])
				if mk == nil || mk.Kind != yaml.ScalarNode {
					continue
				}
				mwName := strings.ToLower(strings.TrimSpace(mk.Value))
				if mwName == "" {
					continue
				}
				data.DefinedMiddlewares[mwName] = true
				if mv != nil && mv.Kind == yaml.MappingNode && yamlMappingValue(mv, "rateLimit") != nil {
					data.RateLimitMiddleware[mwName] = true
				}
			}
		}
		if routers := yamlMappingValue(httpNode, "routers"); routers != nil && routers.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(routers.Content); i += 2 {
				rk := resolveYAMLAlias(routers.Content[i])
				rv := resolveYAMLAlias(routers.Content[i+1])
				if rk == nil || rk.Kind != yaml.ScalarNode || rv == nil || rv.Kind != yaml.MappingNode {
					continue
				}
				rName := strings.TrimSpace(rk.Value)
				if rName == "" {
					continue
				}
				var mws []string
				if mwNode := yamlMappingValue(rv, "middlewares"); mwNode != nil {
					if seq, ok := yamlPlainStringSlice(mwNode); ok {
						mws = seq
					} else if s, ok := yamlPlainStringScalar(mwNode); ok && s != "" {
						mws = []string{s}
					}
				}
				data.Routers = append(data.Routers, traefikHardeningRouter{
					Name:        rName,
					Line:        maxLine(rk.Line, rv.Line),
					Middlewares: mws,
				})
			}
		}
	}

	evalTraefikHardeningData(relPath, data, allowPositive, exempts, fp, isTest)
}

func isTraefikHardeningTOML(relPath string, data []byte) bool {
	if isTraefikTOML(relPath, data) {
		return true
	}
	base := strings.ToLower(filepath.Base(relPath))
	if strings.ToLower(filepath.Ext(relPath)) != ".toml" || base == "cargo.toml" || base == "pyproject.toml" {
		return false
	}
	src := string(stripUTF8BOM(data))
	for _, rawLine := range strings.Split(src, "\n") {
		trimmed := strings.ToLower(strings.TrimSpace(stripHashCommentOutsideQuotes(rawLine)))
		if strings.HasPrefix(trimmed, "[http.routers") || strings.HasPrefix(trimmed, "[http.middlewares") {
			return true
		}
	}
	return false
}

func parseTraefikHardeningTOML(data []byte) (traefikHardeningData, bool) {
	p := &tomlParser{
		src:  string(stripUTF8BOM(data)),
		pos:  0,
		line: 1,
		ok:   true,
	}
	out := traefikHardeningData{
		DefinedMiddlewares:  make(map[string]bool),
		RateLimitMiddleware: make(map[string]bool),
	}
	routerIdx := make(map[string]int)
	var (
		currentTable     []string
		seenTables       = map[string]bool{}
		seenKeys         = map[string]bool{}
		arrayTableCounts = map[string]int{}
	)

	canonicalPath := func(parts []string) string {
		var b strings.Builder
		for i, part := range parts {
			if i > 0 {
				b.WriteByte(0)
			}
			b.WriteString(part)
			if cnt, ok := arrayTableCounts[b.String()]; ok {
				b.WriteByte('#')
				b.WriteString(strconv.Itoa(cnt))
			}
		}
		return b.String()
	}

	ensureRouter := func(name string, lineNo int) int {
		if idx, ok := routerIdx[name]; ok {
			return idx
		}
		routerIdx[name] = len(out.Routers)
		out.Routers = append(out.Routers, traefikHardeningRouter{Name: name, Line: lineNo})
		return routerIdx[name]
	}

	var recordKV func(fullPath []string, keyLine int, val tomlValue)
	recordKV = func(fullPath []string, keyLine int, val tomlValue) {
		keyPath := canonicalPath(fullPath)
		if seenKeys[keyPath] {
			p.ok = false
		}
		seenKeys[keyPath] = true

		if val.kind == tomlInlineTable {
			for _, item := range val.table {
				nested := make([]string, 0, len(fullPath)+len(item.key))
				nested = append(nested, fullPath...)
				nested = append(nested, item.key...)
				recordKV(nested, item.keyLine, item.val)
			}
			return
		}
		if len(fullPath) < 4 || !strings.EqualFold(fullPath[0], "http") {
			return
		}
		switch strings.ToLower(fullPath[1]) {
		case "routers":
			rName := fullPath[2]
			idx := ensureRouter(rName, keyLine)
			if strings.EqualFold(fullPath[3], "middlewares") {
				switch val.kind {
				case tomlStringArray:
					out.Routers[idx].Middlewares = append(out.Routers[idx].Middlewares, val.arr...)
				case tomlString:
					if trimmed := strings.TrimSpace(val.str); trimmed != "" {
						out.Routers[idx].Middlewares = append(out.Routers[idx].Middlewares, trimmed)
					}
				case tomlOther, tomlInlineTable:
				}
			}
		case "middlewares":
			mwName := strings.ToLower(fullPath[2])
			out.DefinedMiddlewares[mwName] = true
			if strings.EqualFold(fullPath[3], "ratelimit") {
				out.RateLimitMiddleware[mwName] = true
			}
		}
	}

	for p.pos < len(p.src) {
		skipTOMLWSAndComments(p)
		if p.pos >= len(p.src) {
			break
		}
		startPos := p.pos
		if p.src[p.pos] == '[' {
			headerLine := p.line
			header, isArrayTable, headerOK := p.parseTableHeader()
			if !headerOK {
				p.ok = false
				p.skipToEOL()
				continue
			}
			if isArrayTable {
				var prefix strings.Builder
				for i, part := range header {
					if i > 0 {
						prefix.WriteByte(0)
					}
					prefix.WriteString(part)
					if i < len(header)-1 {
						if cnt, ok := arrayTableCounts[prefix.String()]; ok {
							prefix.WriteByte('#')
							prefix.WriteString(strconv.Itoa(cnt))
						}
					}
				}
				arrayTableCounts[prefix.String()]++
			} else {
				tableKey := canonicalPath(header)
				if seenTables[tableKey] {
					p.ok = false
				}
				seenTables[tableKey] = true
			}
			currentTable = header
			if len(header) >= 3 && strings.EqualFold(header[0], "http") {
				switch strings.ToLower(header[1]) {
				case "routers":
					ensureRouter(header[2], headerLine)
				case "middlewares":
					mwName := strings.ToLower(header[2])
					out.DefinedMiddlewares[mwName] = true
					if len(header) >= 4 && strings.EqualFold(header[3], "ratelimit") {
						out.RateLimitMiddleware[mwName] = true
					}
				}
			}
			continue
		}

		keyLine := p.line
		keyParts, keyOK := p.parseKey()
		if !keyOK {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.pos++
		p.skipHorizontalWS()
		val, valOK := p.parseValue(0)
		if !valOK {
			p.ok = false
			p.skipToEOL()
			continue
		}
		p.skipHorizontalWS()
		if p.pos < len(p.src) && p.src[p.pos] == '#' {
			p.skipComment()
		}
		if p.pos < len(p.src) && p.src[p.pos] != '\n' && p.src[p.pos] != '\r' {
			p.ok = false
			p.skipToEOL()
			continue
		}
		fullPath := make([]string, 0, len(currentTable)+len(keyParts))
		fullPath = append(fullPath, currentTable...)
		fullPath = append(fullPath, keyParts...)
		recordKV(fullPath, keyLine, val)

		if p.pos == startPos {
			p.ok = false
			p.skipToEOL()
		}
	}
	return out, p.ok
}

func scanTraefikTOMLEdgeHardening(relPath string, data []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	parsed, parseOK := parseTraefikHardeningTOML(data)
	evalTraefikHardeningData(relPath, parsed, parseOK, exempts, fp, isTest)
}

func evalTraefikHardeningData(relPath string, data traefikHardeningData, allowPositive bool, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	if len(data.Routers) == 0 {
		if allowPositive && len(data.RateLimitMiddleware) > 0 {
			fp.Hardening.HasWAFOrRateLimit = true
		}
		return
	}
	for _, r := range data.Routers {
		protected := false
		for _, mwRef := range r.Middlewares {
			mwBase := strings.ToLower(strings.TrimSpace(mwRef))
			if at := strings.IndexByte(mwBase, '@'); at >= 0 {
				mwBase = mwBase[:at]
			}
			if mwBase == "" {
				continue
			}
			if data.DefinedMiddlewares[mwBase] {
				if data.RateLimitMiddleware[mwBase] {
					protected = true
					break
				}
				continue
			}
			if strings.Contains(mwBase, "ratelimit") || strings.Contains(mwBase, "rate-limit") ||
				strings.Contains(mwBase, "rate_limit") || strings.Contains(mwBase, "throttle") ||
				strings.Contains(mwBase, "waf") {
				protected = true
				break
			}
		}

		if protected {
			if allowPositive {
				fp.Hardening.HasWAFOrRateLimit = true
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(r.Line, 1)
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "traefik-router-ratelimit:"+r.Name),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Traefik HTTP router %q lacks a `rateLimit` middleware", r.Name),
			Remediation: "Define a `rateLimit` middleware under `http.middlewares` (or a Traefik `Middleware` CRD) and attach it to the router's `middlewares` list.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Kubernetes Ingress Pillar 1: WAF & Rate-Limiting ---

func scanK8sIngressEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		kindNode := yamlMappingValue(root, "kind")
		kindVal, ok := yamlPlainStringScalar(kindNode)
		if !ok || !strings.EqualFold(kindVal, "Ingress") {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		meta := yamlMappingValue(root, "metadata")
		anns := yamlMappingValue(meta, "annotations")
		name := k8sMetadataName(root, "ingress")

		// Skip explicitly internal ALB ingresses.
		if scheme, hasScheme := yamlPlainStringScalar(yamlMappingValue(anns, "alb.ingress.kubernetes.io/scheme")); hasScheme && strings.EqualFold(scheme, "internal") {
			continue
		}

		hasProtection := false
		if anns != nil && anns.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(anns.Content); i += 2 {
				k := resolveYAMLAlias(anns.Content[i])
				v := resolveYAMLAlias(anns.Content[i+1])
				if k == nil || k.Kind != yaml.ScalarNode {
					continue
				}
				val, hasVal := yamlPlainStringScalar(v)
				if !hasVal || strings.TrimSpace(val) == "" {
					continue
				}
				switch strings.ToLower(strings.TrimSpace(k.Value)) {
				case "nginx.ingress.kubernetes.io/limit-rps",
					"nginx.ingress.kubernetes.io/limit-rpm",
					"nginx.ingress.kubernetes.io/limit-connections",
					"alb.ingress.kubernetes.io/wafv2-acl-arn",
					"alb.ingress.kubernetes.io/waf-acl-id",
					"traefik.ingress.kubernetes.io/router.middlewares",
					"haproxy.org/rate-limit-requests":
					hasProtection = true
				case "nginx.ingress.kubernetes.io/enable-modsecurity":
					if strings.EqualFold(val, "true") {
						hasProtection = true
					}
				}
			}
		}

		if hasProtection {
			if allowPositive {
				fp.Hardening.HasWAFOrRateLimit = true
			}
			continue
		}

		fp.Hardening.HasMissingWAFOrRateLimit = true
		lineNo := maxLine(kindNode.Line, root.Line)
		metaLine := lineNo
		if meta != nil && meta.Line > 0 {
			metaLine = meta.Line
		}
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, metaLine)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "k8s-ingress-waf:"+name),
			RuleID:      policy.RuleHardeningWAF,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Kubernetes Ingress %q lacks rate-limiting or WAF annotations", name),
			Remediation: "Add ingress rate-limiting or WAF annotations (e.g. `nginx.ingress.kubernetes.io/limit-rps`, `alb.ingress.kubernetes.io/wafv2-acl-arn`, `traefik.ingress.kubernetes.io/router.middlewares`, or `haproxy.org/rate-limit-requests`).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Terraform Pillar 1: WAF & Rate-Limiting ---

func scanTerraformEdgeHardening(relPath string, root *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, allowPositive bool, wafIdx *hardeningWAFIndex) {
	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, labels, blkBody := hclBlockHeader(blk, lang, src)
		if blkType != "resource" || len(labels) < 2 || blkBody == nil {
			continue
		}
		resType, resName := labels[0], labels[1]
		startLine := int(blk.StartPoint().Row) + 1
		blockAllowPositive := allowPositive && !hclBodyCountIsZero(blkBody, lang, src)

		switch resType {
		case "aws_wafv2_web_acl_association":
			if blockAllowPositive &&
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "resource_arn") &&
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "web_acl_arn") {
				fp.Hardening.HasWAFOrRateLimit = true
			}

		case "aws_lb", "aws_alb":
			// WAFv2 only applies to Application Load Balancers (default load_balancer_type is "application").
			if lbType, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancer_type"); ok &&
				!strings.EqualFold(lbType, "application") {
				continue
			}
			if isInternal, ok := hclBodyFirstStaticBool(blkBody, lang, src, "internal"); ok && isInternal {
				continue
			}
			if wafIdx.isTFWAFProtected(resType, resName) {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("tf-alb-waf:%s:%s", resType, resName)),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("External AWS ALB %s.%s lacks an associated WAFv2 Web ACL (`aws_wafv2_web_acl_association`)", resType, resName),
				Remediation: "Associate an AWS WAFv2 Web ACL using `aws_wafv2_web_acl_association` with `resource_arn = " + resType + "." + resName + ".arn`, or set `internal = true` if private.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "aws_cloudfront_distribution":
			if hclBodyHasNonEmptyAttr(blkBody, lang, src, "web_acl_id") {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-cloudfront-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("AWS CloudFront distribution %q lacks `web_acl_id` WAF protection", resName),
				Remediation: "Attach an AWS WAFv2 Web ACL via `web_acl_id = aws_wafv2_web_acl.<name>.arn`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "aws_api_gateway_stage", "aws_apigatewayv2_stage":
			hasInlineThrottle := tfStageHasInlineThrottle(blkBody, lang, src)
			hasInlineWAF := hclBodyHasNonEmptyAttr(blkBody, lang, src, "web_acl_arn") || hclBodyHasNonEmptyAttr(blkBody, lang, src, "web_acl_id")
			if hasInlineThrottle || hasInlineWAF || wafIdx.isTFWAFProtected(resType, resName) || wafIdx.isTFThrottleProtected(resType, resName) {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, fmt.Sprintf("tf-apigw-stage-waf:%s:%s", resType, resName)),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("AWS API Gateway stage %s.%s lacks throttling settings or WAFv2 Web ACL association", resType, resName),
				Remediation: "Configure `default_route_settings` / `aws_api_gateway_method_settings` throttling limits or attach an `aws_wafv2_web_acl_association`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "azurerm_application_gateway":
			hasFWPolicy := hclBodyHasNonEmptyAttr(blkBody, lang, src, "firewall_policy_id")
			hasEnabledWAFBlock := false
			for _, sub := range hclSubBlocks(blkBody, lang, src, "waf_configuration") {
				_, _, subBody := hclBlockHeader(sub, lang, src)
				if enabled, ok := hclBodyFirstStaticBool(subBody, lang, src, "enabled"); ok && !enabled {
					continue
				}
				hasEnabledWAFBlock = true
				break
			}
			if hasFWPolicy || hasEnabledWAFBlock {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-az-appgw-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("Azure Application Gateway %q lacks WAF protection (`waf_configuration` or `firewall_policy_id`)", resName),
				Remediation: "Attach `firewall_policy_id` (Azure WAF Policy) or enable `waf_configuration { enabled = true firewall_mode = \"Prevention\" }`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "google_compute_backend_service":
			if scheme, ok := hclBodyFirstStaticString(blkBody, lang, src, "load_balancing_scheme"); ok &&
				strings.HasPrefix(strings.ToUpper(scheme), "INTERNAL") {
				continue
			}
			if hclBodyHasNonEmptyAttr(blkBody, lang, src, "security_policy") ||
				hclBodyHasNonEmptyAttr(blkBody, lang, src, "edge_security_policy") {
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
				continue
			}
			fp.Hardening.HasMissingWAFOrRateLimit = true
			exempt, exemptNote := exempts.lookup(startLine)
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-gcp-backend-waf:"+resName),
				RuleID:      policy.RuleHardeningWAF,
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("GCP Compute backend service %q lacks Cloud Armor `security_policy`", resName),
				Remediation: "Attach a Google Cloud Armor policy via `security_policy = google_compute_security_policy.<name>.id`.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})

		case "cloudflare_zone_settings_override":
			scanTFCloudflareZoneWAF(relPath, resName, startLine, blkBody, lang, src, exempts, fp, isTest, blockAllowPositive)
		}
	}
}

func tfStageHasInlineThrottle(blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for _, blockName := range []string{"default_route_settings", "route_settings", "throttle_settings"} {
		for _, sub := range hclSubBlocks(blkBody, lang, src, blockName) {
			_, _, subBody := hclBlockHeader(sub, lang, src)
			if hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_rate_limit") ||
				hclBodyHasPositiveNumberAttr(subBody, lang, src, "throttling_burst_limit") ||
				hclBodyHasPositiveNumberAttr(subBody, lang, src, "rate_limit") ||
				hclBodyHasPositiveNumberAttr(subBody, lang, src, "burst_limit") {
				return true
			}
		}
	}
	return false
}

func scanTFCloudflareZoneWAF(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, isTest, blockAllowPositive bool) {
	bodies := []*gotreesitter.Node{blkBody}
	for _, sub := range hclSubBlocks(blkBody, lang, src, "settings") {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		if subBody != nil {
			bodies = append(bodies, subBody)
		}
	}
	for _, b := range bodies {
		for _, a := range hclBodyAttrs(b, lang, src, "waf") {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok {
				continue
			}
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "off":
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, a.lineNo, startLine)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "tf-cloudflare-waf-off:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        a.lineNo,
					Message:     fmt.Sprintf("Cloudflare zone settings %q explicitly disables WAF (`waf = \"off\"`)", resName),
					Remediation: "Enable Cloudflare WAF by setting `waf = \"on\"`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			case "on":
				if blockAllowPositive {
					fp.Hardening.HasWAFOrRateLimit = true
				}
			}
		}
	}
}

// --- CloudFormation Pillar 1: WAF & Rate-Limiting (YAML & JSON) ---

func scanCFNYAMLEdgeHardening(relPath string, docs []*yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, isTest bool, wafIdx *hardeningWAFIndex) {
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		docAllowPositive := !yamlNodeHasDuplicateKeys(root)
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
			props := resolveYAMLAlias(yamlMappingValue(resBody, "Properties"))
			condState := evalCFNYAMLResourceCondition(root, resBody)
			allowPositive := docAllowPositive && cfnCondAllowsPositive(condState)
			lineNo := maxLine(typeNode.Line, resBody.Line)

			switch {
			case strings.EqualFold(typeVal, "AWS::WAFv2::WebACLAssociation"):
				if allowPositive && props != nil &&
					yamlHasNonEmptyValue(yamlMappingValue(props, "ResourceArn")) &&
					yamlHasNonEmptyValue(yamlMappingValue(props, "WebACLArn")) {
					fp.Hardening.HasWAFOrRateLimit = true
				}

			case strings.EqualFold(typeVal, "AWS::ElasticLoadBalancingV2::LoadBalancer"):
				if props != nil {
					if lbType, hasType := yamlPlainStringScalar(yamlMappingValue(props, "Type")); hasType && !strings.EqualFold(lbType, "application") {
						continue
					}
					if scheme, hasScheme := yamlPlainStringScalar(yamlMappingValue(props, "Scheme")); hasScheme && strings.EqualFold(scheme, "internal") {
						continue
					}
				}
				if wafIdx.isCFNWAFProtected(resName) {
					if allowPositive {
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-alb-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation internet-facing LoadBalancer %q lacks an `AWS::WAFv2::WebACLAssociation`", resName),
					Remediation: "Associate a WAFv2 Web ACL with `AWS::WAFv2::WebACLAssociation` referencing this LoadBalancer, or set `Scheme: internal` if private.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})

			case strings.EqualFold(typeVal, "AWS::CloudFront::Distribution"):
				var webACL *yaml.Node
				if props != nil {
					if distCfg := yamlMappingValue(props, "DistributionConfig"); distCfg != nil && distCfg.Kind == yaml.MappingNode {
						webACL = yamlMappingValue(distCfg, "WebACLId")
					}
					if webACL == nil {
						webACL = yamlMappingValue(props, "WebACLId")
					}
				}
				if yamlHasNonEmptyValue(webACL) {
					if allowPositive {
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-cloudfront-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation AWS::CloudFront::Distribution %q omits `DistributionConfig.WebACLId`", resName),
					Remediation: "Set `DistributionConfig.WebACLId` to an AWS WAFv2 Web ACL ARN.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})

			case strings.EqualFold(typeVal, "AWS::ApiGateway::Stage"), strings.EqualFold(typeVal, "AWS::ApiGatewayV2::Stage"):
				hasThrottle := cfnStageHasThrottle(props)
				if hasThrottle || wafIdx.isCFNWAFProtected(resName) {
					if allowPositive {
						fp.Hardening.HasWAFOrRateLimit = true
					}
					continue
				}
				fp.Hardening.HasMissingWAFOrRateLimit = true
				exempt, exemptNote := lookupExemptionLines(exempts, lineNo, resKeyNode.Line)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleHardeningWAF, relPath, "cfn-apigw-stage-waf:"+resName),
					RuleID:      policy.RuleHardeningWAF,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("CloudFormation %s %q lacks throttling settings or WAFv2 association", typeVal, resName),
					Remediation: "Configure `MethodSettings` (`ThrottlingRateLimit` / `ThrottlingBurstLimit`) or `DefaultRouteSettings`, or attach an `AWS::WAFv2::WebACLAssociation`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
}

func cfnStageHasThrottle(props *yaml.Node) bool {
	if props == nil || props.Kind != yaml.MappingNode {
		return false
	}
	if ms := yamlMappingValue(props, "MethodSettings"); ms != nil && ms.Kind == yaml.SequenceNode {
		for _, elem := range ms.Content {
			m := resolveYAMLAlias(elem)
			if m == nil || m.Kind != yaml.MappingNode {
				continue
			}
			if v, ok := yamlPlainFloatScalar(yamlMappingValue(m, "ThrottlingRateLimit")); ok && v > 0 {
				return true
			}
			if v, ok := yamlPlainFloatScalar(yamlMappingValue(m, "ThrottlingBurstLimit")); ok && v > 0 {
				return true
			}
		}
	}
	if drs := yamlMappingValue(props, "DefaultRouteSettings"); drs != nil && drs.Kind == yaml.MappingNode {
		if v, ok := yamlPlainFloatScalar(yamlMappingValue(drs, "ThrottlingRateLimit")); ok && v > 0 {
			return true
		}
		if v, ok := yamlPlainFloatScalar(yamlMappingValue(drs, "ThrottlingBurstLimit")); ok && v > 0 {
			return true
		}
	}
	return false
}

// --- Shared HCL & YAML helpers for hardening scanners ---

func hclBodyCountIsZero(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for _, attr := range hclBodyAttrs(body, lang, src, "count") {
		if v, ok := hclEvalStaticNumber(attr.expr, lang, src); ok && v == 0 {
			return true
		}
	}
	return false
}

func skipTOMLWSAndComments(p *tomlParser) {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			p.pos++
			p.line++
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

func hclExprStaticBool(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false, false
	}
	if n.Type(lang) == "literal_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch strings.ToLower(strings.TrimSpace(n.Text(src))) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func hclExprIsNull(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return false
	}
	if n.Type(lang) == "literal_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	return strings.EqualFold(strings.TrimSpace(n.Text(src)), "null")
}

func hclExprHasNonEmptyValue(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	if expr == nil || expr.HasError() {
		return false
	}
	if hclExprIsNull(expr, lang, src) {
		return false
	}
	if s, ok := hclExprStaticString(expr, lang, src); ok {
		return strings.TrimSpace(s) != ""
	}
	return strings.TrimSpace(expr.Text(src)) != ""
}

func hclBodyHasNonEmptyAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if hclExprHasNonEmptyValue(a.expr, lang, src) {
			return true
		}
	}
	return false
}

func hclBodyFirstStaticString(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) (string, bool) {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if s, ok := hclExprStaticString(a.expr, lang, src); ok {
			return strings.TrimSpace(s), true
		}
	}
	return "", false
}

func hclBodyFirstStaticBool(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) (bool, bool) {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if b, ok := hclExprStaticBool(a.expr, lang, src); ok {
			return b, true
		}
	}
	return false, false
}

func hclBodyHasPositiveNumberAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, name string) bool {
	for _, a := range hclBodyAttrs(body, lang, src, name) {
		if v, ok := hclEvalStaticNumber(a.expr, lang, src); ok && v > 0 {
			return true
		}
	}
	return false
}

func hclExprStaticStrings(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte) ([]string, bool) {
	if s, ok := hclExprStaticString(expr, lang, src); ok {
		return []string{s}, true
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n.Type(lang) != "tuple" {
		return nil, false
	}
	var out []string
	for i := 0; i < n.NamedChildCount(); i++ {
		ch := n.NamedChild(i)
		if s, ok := hclExprStaticString(ch, lang, src); ok {
			out = append(out, s)
		}
	}
	return out, len(out) > 0
}

func hclExprToAny(expr *gotreesitter.Node, lang *gotreesitter.Language, src []byte, depth int) (any, bool) {
	if depth > maxHardeningYAMLDepth {
		return nil, false
	}
	n := hclUnwrapExpr(expr, lang)
	if n == nil || n.HasError() {
		return nil, false
	}
	if s, ok := hclExprStaticString(n, lang, src); ok {
		return s, true
	}
	if b, ok := hclExprStaticBool(n, lang, src); ok {
		return b, true
	}
	if hclExprIsNull(n, lang, src) {
		return nil, true
	}
	if num, ok := hclEvalStaticNumber(n, lang, src); ok {
		return num, true
	}
	if n.Type(lang) == "collection_value" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	switch n.Type(lang) {
	case "tuple":
		arr := make([]any, 0, n.NamedChildCount())
		for i := 0; i < n.NamedChildCount(); i++ {
			v, ok := hclExprToAny(n.NamedChild(i), lang, src, depth+1)
			if !ok {
				continue
			}
			arr = append(arr, v)
		}
		return arr, true
	case "object":
		obj := make(map[string]any, n.NamedChildCount())
		for i := 0; i < n.NamedChildCount(); i++ {
			elem := n.NamedChild(i)
			if elem.Type(lang) != "object_elem" || elem.NamedChildCount() < 2 {
				continue
			}
			keyNode := hclUnwrapExpr(elem.NamedChild(0), lang)
			var key string
			if s, ok := hclExprStaticString(keyNode, lang, src); ok {
				key = s
			} else if keyNode != nil {
				key = strings.TrimSpace(keyNode.Text(src))
				key = strings.Trim(key, `"`)
			}
			if key == "" {
				continue
			}
			val, ok := hclExprToAny(elem.NamedChild(1), lang, src, depth+1)
			if !ok {
				val = strings.TrimSpace(elem.NamedChild(1).Text(src))
			}
			obj[key] = val
		}
		return obj, true
	case "function_call":
		// Handle jsonencode(<expr>).
		var fnName string
		var argsNode *gotreesitter.Node
		for i := 0; i < n.NamedChildCount(); i++ {
			ch := n.NamedChild(i)
			switch ch.Type(lang) {
			case "identifier":
				if fnName == "" {
					fnName = strings.TrimSpace(ch.Text(src))
				}
			case "function_arguments":
				argsNode = ch
			}
		}
		if strings.EqualFold(fnName, "jsonencode") && argsNode != nil && argsNode.NamedChildCount() >= 1 {
			return hclExprToAny(argsNode.NamedChild(0), lang, src, depth+1)
		}
	}
	return nil, false
}

func yamlPlainBoolScalar(node *yaml.Node) (bool, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return false, false
	}
	if node.Tag != "" && node.Tag != "!!bool" {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(node.Value)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func yamlPlainFloatScalar(node *yaml.Node) (float64, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return 0, false
	}
	if node.Tag != "" && node.Tag != "!!int" && node.Tag != "!!float" && node.Tag != "!!str" {
		return 0, false
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(node.Value), 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func yamlHasNonEmptyValue(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || isYAMLNullScalar(node) {
		return false
	}
	if node.Kind == yaml.ScalarNode {
		return strings.TrimSpace(node.Value) != ""
	}
	return len(node.Content) > 0
}
