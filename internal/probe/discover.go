package probe

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"
	"github.com/odvcencio/gotreesitter"
	tshcl "github.com/odvcencio/gotreesitter/grammars/hcl"
	"go.yaml.in/yaml/v3"
)

const (
	maxDiscoverFileBytes = 2 * 1024 * 1024
	maxDiscoverYAMLDepth = 64
	virtualNginxConfName = "nginx.conf"
)

var (
	utf8BOMBytes = []byte{0xEF, 0xBB, 0xBF}

	skipDiscoverDirs = map[string]bool{
		".git":         true,
		"node_modules": true,
		"vendor":       true,
		".venv":        true,
		"dist":         true,
		"build":        true,
		"target":       true,
		".latis":       true,
		".latis-fleet": true,
	}

	nonHostDNSRecordTypes = map[string]bool{
		"TXT":   true,
		"MX":    true,
		"NS":    true,
		"SOA":   true,
		"CAA":   true,
		"SRV":   true,
		"PTR":   true,
		"SPF":   true,
		"NAPTR": true,
		"DS":    true,
		"SSHFP": true,
	}
)

// DiscoveredTarget records a live network endpoint discovered from repository configuration or IaC.
type DiscoveredTarget struct {
	Target     Target `json:"target"`
	SourceFile string `json:"source_file"`
	SourceKind string `json:"source_kind"` // nginx | haproxy | envoy | traefik | k8s-ingress | terraform | cloudformation | ssh
	Line       int    `json:"line,omitempty"`
}

type discoverExtractorFunc func(relPath string, data []byte) []DiscoveredTarget

type discoverExtractor struct {
	kind    string
	matches func(relPath string) bool
	extract discoverExtractorFunc
}

var discoverRegistry = []discoverExtractor{
	{kind: "nginx", matches: isDiscoverNginxPath, extract: extractNginxTargets},
	{kind: "haproxy", matches: isDiscoverHAProxyPath, extract: extractHAProxyTargets},
	{kind: "envoy", matches: isDiscoverYAMLOrJSONPath, extract: extractEnvoyTargets},
	{kind: "traefik", matches: isDiscoverTraefikPath, extract: extractTraefikTargets},
	{kind: "k8s-ingress", matches: isDiscoverYAMLOrJSONPath, extract: extractK8sIngressTargets},
	{kind: "terraform", matches: isDiscoverTerraformPath, extract: extractTerraformTargets},
	{kind: "cloudformation", matches: isDiscoverYAMLOrJSONPath, extract: extractCloudFormationTargets},
	{kind: "ssh", matches: isDiscoverSSHPath, extract: extractSSHTargets},
	{kind: "jwks", matches: isDiscoverYAMLOrJSONPath, extract: extractJWKSTargets},
}

// Discover walks rootDir through a symlink-confined os.Root, runs format-specific
// extractors across proxy, Kubernetes, Terraform, CloudFormation, and SSH configs,
// and returns normalized, validated, deterministically deduplicated targets sorted by (Kind, Addr).
func Discover(rootDir string) ([]DiscoveredTarget, error) {
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var raw []DiscoveredTarget
	walkErr := filepath.WalkDir(absRoot, func(p string, d fs.DirEntry, inErr error) error {
		if inErr != nil {
			return inErr
		}
		if d.IsDir() {
			if p != absRoot && skipDiscoverDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		if info.Size() > maxDiscoverFileBytes {
			return nil
		}
		rel, relErr := filepath.Rel(absRoot, p)
		if relErr != nil {
			return relErr
		}
		relSlash := filepath.ToSlash(rel)

		var matched []discoverExtractor
		for _, ext := range discoverRegistry {
			if ext.matches(relSlash) {
				matched = append(matched, ext)
			}
		}
		if len(matched) == 0 {
			return nil
		}

		data, readErr := root.ReadFile(rel)
		if readErr != nil {
			return readErr
		}
		stripped := bytes.TrimPrefix(data, utf8BOMBytes)
		for _, ext := range matched {
			raw = append(raw, ext.extract(relSlash, stripped)...)
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	return deduplicateDiscoveredTargets(raw), nil
}

func deduplicateDiscoveredTargets(in []DiscoveredTarget) []DiscoveredTarget {
	if len(in) == 0 {
		return []DiscoveredTarget{}
	}
	sort.Slice(in, func(i, j int) bool {
		if in[i].Target.Kind != in[j].Target.Kind {
			return in[i].Target.Kind < in[j].Target.Kind
		}
		if in[i].Target.Addr != in[j].Target.Addr {
			return in[i].Target.Addr < in[j].Target.Addr
		}
		if in[i].SourceFile != in[j].SourceFile {
			return in[i].SourceFile < in[j].SourceFile
		}
		if in[i].Line != in[j].Line {
			return in[i].Line < in[j].Line
		}
		return in[i].SourceKind < in[j].SourceKind
	})

	out := make([]DiscoveredTarget, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, item := range in {
		key := item.Target.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, item)
	}
	return out
}

func isDiscoverSSHPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(lower)
	ext := path.Ext(base)
	if strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") {
		return true
	}
	if lower == ".ssh/config" || strings.HasSuffix(lower, "/.ssh/config") {
		return true
	}
	if strings.HasPrefix(lower, ".ssh/config.d/") || strings.Contains(lower, "/.ssh/config.d/") ||
		strings.HasPrefix(lower, "sshd_config.d/") || strings.Contains(lower, "/sshd_config.d/") ||
		strings.HasPrefix(lower, "ssh_config.d/") || strings.Contains(lower, "/ssh_config.d/") {
		return ext == ".conf" || ext == ""
	}
	if strings.HasPrefix(lower, "ssh/") || strings.Contains(lower, "/ssh/") {
		return ext == ".conf" || ext == "" || base == "config"
	}
	return false
}

func isDiscoverNginxPath(relPath string) bool {
	if isDiscoverSSHPath(relPath) {
		return false
	}
	base := strings.ToLower(path.Base(filepath.ToSlash(relPath)))
	ext := path.Ext(base)
	if strings.Contains(base, "haproxy") || strings.Contains(base, "envoy") || strings.Contains(base, "traefik") {
		return false
	}
	switch ext {
	case ".yaml", ".yml", ".json", ".tf", ".toml", ".cfg":
		return false
	}
	return ext == ".conf" || strings.Contains(base, "nginx")
}

func isDiscoverHAProxyPath(relPath string) bool {
	if isDiscoverSSHPath(relPath) {
		return false
	}
	base := strings.ToLower(path.Base(filepath.ToSlash(relPath)))
	ext := path.Ext(base)
	switch ext {
	case ".yaml", ".yml", ".json", ".tf", ".toml":
		return false
	}
	return ext == ".cfg" || strings.Contains(base, "haproxy")
}

func isDiscoverYAMLOrJSONPath(relPath string) bool {
	ext := strings.ToLower(path.Ext(relPath))
	return ext == ".yaml" || ext == ".yml" || ext == ".json"
}

func isDiscoverTraefikPath(relPath string) bool {
	base := strings.ToLower(path.Base(filepath.ToSlash(relPath)))
	if base == "cargo.toml" || base == "pyproject.toml" {
		return false
	}
	ext := path.Ext(base)
	return ext == ".yaml" || ext == ".yml" || ext == ".toml"
}

func isDiscoverTerraformPath(relPath string) bool {
	return strings.EqualFold(path.Ext(relPath), ".tf")
}

func buildDiscoveredTarget(kind TargetKind, rawHost, rawPort, relPath, sourceKind string, line int) (DiscoveredTarget, bool) {
	host, ok := normalizeDiscoveredHost(rawHost)
	if !ok {
		return DiscoveredTarget{}, false
	}
	port := strings.TrimSpace(rawPort)
	if port == "" {
		if kind == TargetSSH {
			port = "22"
		} else {
			port = "443"
		}
	}
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return DiscoveredTarget{}, false
	}
	canonicalPort := strconv.Itoa(portNum)
	t, err := ParseTarget(string(kind) + "://" + net.JoinHostPort(host, canonicalPort))
	if err != nil {
		return DiscoveredTarget{}, false
	}
	return DiscoveredTarget{
		Target:     t,
		SourceFile: relPath,
		SourceKind: sourceKind,
		Line:       line,
	}, true
}

func normalizeDiscoveredHost(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, "\"'`")
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = s[1 : len(s)-1]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "${") || strings.Contains(s, "{{") || strings.Contains(s, "}}") || strings.Contains(s, "%{") {
		return "", false
	}
	if strings.ContainsAny(s, "*?$%<>/\\ \t\r\n;,()\"'`#@~") {
		return "", false
	}
	s = strings.ToLower(s)
	if s == "_" || s == "localhost" || s == "localhost.localdomain" || s == "ip6-localhost" || s == "ip6-loopback" || strings.HasSuffix(s, ".localhost") {
		return "", false
	}
	if ip := net.ParseIP(s); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			return "", false
		}
		return ip.String(), true
	}
	if !isValidDNSName(s) {
		return "", false
	}
	return s, true
}

func isValidDNSName(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	hasAlpha := false
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			switch {
			case c >= 'a' && c <= 'z':
				hasAlpha = true
			case c >= '0' && c <= '9', c == '-':
			default:
				return false
			}
		}
	}
	return hasAlpha
}

func splitHostPortExplicit(raw string) (host, port string, hasPort bool) {
	s := strings.TrimSpace(strings.Trim(raw, "\"'"))
	if s == "" {
		return "", "", false
	}
	if ip := net.ParseIP(s); ip != nil {
		return s, "", false
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p, true
	}
	return strings.Trim(s, "[]"), "", false
}

func stripAddressPrefix(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "ipv4@"):
		return s[len("ipv4@"):], true
	case strings.HasPrefix(lower, "ipv6@"):
		return s[len("ipv6@"):], true
	case strings.HasPrefix(lower, "unix@"),
		strings.HasPrefix(lower, "abns@"),
		strings.HasPrefix(lower, "fd@"),
		strings.HasPrefix(lower, "sockpair@"),
		strings.HasPrefix(s, "/"),
		strings.HasPrefix(s, "./"):
		return "", false
	default:
		return s, true
	}
}

// --- 1. Nginx extractor (nginx-go-crossplane) ---

func extractNginxTargets(relPath string, data []byte) []DiscoveredTarget {
	opts := &crossplane.ParseOptions{
		SingleFile:                true,
		StopParsingOnError:        false,
		SkipDirectiveContextCheck: true,
		Open: func(p string) (io.ReadCloser, error) {
			if p != virtualNginxConfName {
				return nil, os.ErrNotExist
			}
			return io.NopCloser(bytes.NewReader(data)), nil
		},
		Glob: func(string) ([]string, error) {
			return nil, os.ErrNotExist
		},
	}
	payload, err := crossplane.Parse(virtualNginxConfName, opts)
	if err != nil || payload == nil {
		return nil
	}
	var out []DiscoveredTarget
	for _, cfg := range payload.Config {
		walkNginxBlocks(cfg.Parsed, relPath, &out)
	}
	return out
}

func walkNginxBlocks(list crossplane.Directives, relPath string, out *[]DiscoveredTarget) {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		if strings.EqualFold(d.Directive, "server") {
			extractNginxServerBlock(d.Block, relPath, out)
			continue
		}
		walkNginxBlocks(d.Block, relPath, out)
	}
}

func extractNginxServerBlock(block crossplane.Directives, relPath string, out *[]DiscoveredTarget) {
	type namedHost struct {
		host string
		line int
	}
	var (
		serverNames  []namedHost
		sslPorts     []string
		nonHTTPPorts []string
		seenSSLPort  = map[string]bool{}
		seenPort     = map[string]bool{}
		hasSSLConfig bool
	)

	for _, d := range block {
		if d == nil || d.IsComment() || d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "listen":
			if len(d.Args) == 0 {
				continue
			}
			port := extractNginxListenPort(d.Args[0])
			isSSL := port == "443"
			for _, arg := range d.Args[1:] {
				if strings.EqualFold(arg, "ssl") || strings.EqualFold(arg, "quic") {
					isSSL = true
				}
			}
			if port != "" {
				if isSSL && !seenSSLPort[port] {
					seenSSLPort[port] = true
					sslPorts = append(sslPorts, port)
				}
				if port != "80" && !seenPort[port] {
					seenPort[port] = true
					nonHTTPPorts = append(nonHTTPPorts, port)
				}
			}
		case "ssl_certificate", "ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers":
			hasSSLConfig = true
		case "ssl":
			if len(d.Args) > 0 && strings.EqualFold(d.Args[0], "on") {
				hasSSLConfig = true
			}
		case "server_name":
			for _, arg := range d.Args {
				serverNames = append(serverNames, namedHost{host: arg, line: d.Line})
			}
		}
	}

	var tlsPorts []string
	switch {
	case len(sslPorts) > 0:
		tlsPorts = sslPorts
	case hasSSLConfig && len(nonHTTPPorts) > 0:
		tlsPorts = nonHTTPPorts
	case hasSSLConfig:
		tlsPorts = []string{"443"}
	default:
		return
	}

	for _, sn := range serverNames {
		for _, port := range tlsPorts {
			if dt, ok := buildDiscoveredTarget(TargetTLS, sn.host, port, relPath, "nginx", sn.line); ok {
				*out = append(*out, dt)
			}
		}
	}
}

func extractNginxListenPort(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(strings.ToLower(s), "unix:") {
		return ""
	}
	if _, err := strconv.Atoi(s); err == nil {
		return s
	}
	if _, port, err := net.SplitHostPort(s); err == nil {
		return port
	}
	if idx := strings.LastIndexByte(s, ':'); idx != -1 {
		cand := s[idx+1:]
		if _, err := strconv.Atoi(cand); err == nil {
			return cand
		}
	}
	return ""
}

// --- 2. HAProxy extractor ---

func extractHAProxyTargets(relPath string, data []byte) []DiscoveredTarget {
	lines := strings.Split(string(data), "\n")
	var out []DiscoveredTarget
	for idx, rawLine := range lines {
		lineNo := idx + 1
		code := stripHashCommentOutsideQuotes(rawLine)
		fields := strings.Fields(code)
		if len(fields) < 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "bind":
			if !hasTokenFold(fields[2:], "ssl") || hasTokenFold(fields[2:], "no-ssl") {
				continue
			}
			for _, rawAddr := range strings.Split(fields[1], ",") {
				cleaned, ok := stripAddressPrefix(rawAddr)
				if !ok {
					continue
				}
				host, port, _ := splitHostPortExplicit(cleaned)
				if dash := strings.IndexByte(port, '-'); dash != -1 {
					port = port[:dash]
				}
				if dt, valid := buildDiscoveredTarget(TargetTLS, host, port, relPath, "haproxy", lineNo); valid {
					out = append(out, dt)
				}
			}
		case "server":
			if len(fields) < 4 {
				continue
			}
			if !hasTokenFold(fields[3:], "ssl") || hasTokenFold(fields[3:], "no-ssl") {
				continue
			}
			cleaned, ok := stripAddressPrefix(fields[2])
			if !ok {
				continue
			}
			host, port, _ := splitHostPortExplicit(cleaned)
			if dt, valid := buildDiscoveredTarget(TargetTLS, host, port, relPath, "haproxy", lineNo); valid {
				out = append(out, dt)
			}
		}
	}
	return out
}

func hasTokenFold(tokens []string, want string) bool {
	for _, tok := range tokens {
		if strings.EqualFold(tok, want) {
			return true
		}
	}
	return false
}

func stripHashCommentOutsideQuotes(line string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '\\' && (inSingle || inDouble) && i+1 < len(line) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			return line[:i]
		}
	}
	return line
}

// --- YAML helpers shared by Envoy, Traefik, K8s Ingress, CloudFormation ---

func parseDiscoverYAMLDocs(data []byte) []*yaml.Node {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []*yaml.Node
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil
		}
		if doc.Kind != 0 {
			docs = append(docs, &doc)
		}
	}
	return docs
}

func unwrapDiscoverYAML(node *yaml.Node) *yaml.Node {
	for depth := 0; depth < maxDiscoverYAMLDepth && node != nil; depth++ {
		if node.Kind == yaml.DocumentNode {
			if len(node.Content) == 0 {
				return nil
			}
			node = node.Content[0]
			continue
		}
		if node.Kind == yaml.AliasNode {
			node = resolveDiscoverAlias(node)
			continue
		}
		return node
	}
	return nil
}

func resolveDiscoverAlias(node *yaml.Node) *yaml.Node {
	if node == nil || node.Kind != yaml.AliasNode {
		return node
	}
	seen := map[*yaml.Node]bool{node: true}
	for hops := 0; hops < maxDiscoverYAMLDepth && node != nil && node.Kind == yaml.AliasNode && node.Alias != nil; hops++ {
		next := node.Alias
		if seen[next] {
			return nil
		}
		seen[next] = true
		node = next
	}
	if node != nil && node.Kind == yaml.AliasNode {
		return nil
	}
	return node
}

func yamlMapVal(mapping *yaml.Node, wantKey string) *yaml.Node {
	mapping = resolveDiscoverAlias(mapping)
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := resolveDiscoverAlias(mapping.Content[i])
		if k != nil && k.Kind == yaml.ScalarNode && strings.EqualFold(strings.TrimSpace(k.Value), wantKey) {
			return resolveDiscoverAlias(mapping.Content[i+1])
		}
	}
	return nil
}

func yamlPlainString(node *yaml.Node) (string, bool) {
	node = resolveDiscoverAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if node.Tag != "" && node.Tag != "!!str" {
		return "", false
	}
	return strings.TrimSpace(node.Value), true
}

func yamlPortString(node *yaml.Node) string {
	node = resolveDiscoverAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	if node.Tag != "" && node.Tag != "!!str" && node.Tag != "!!int" {
		return ""
	}
	return strings.TrimSpace(node.Value)
}

// --- 3. Envoy extractor (yaml/v3) ---

func extractEnvoyTargets(relPath string, data []byte) []DiscoveredTarget {
	docs := parseDiscoverYAMLDocs(data)
	var out []DiscoveredTarget
	for _, doc := range docs {
		walkEnvoyNode(unwrapDiscoverYAML(doc), relPath, &out, 0, map[*yaml.Node]bool{})
	}
	return out
}

func walkEnvoyNode(node *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool) {
	if depth > maxDiscoverYAMLDepth {
		return
	}
	node = resolveDiscoverAlias(node)
	if node == nil || active[node] {
		return
	}
	active[node] = true
	defer delete(active, node)

	switch node.Kind {
	case yaml.SequenceNode:
		for _, item := range node.Content {
			walkEnvoyNode(item, relPath, out, depth+1, active)
		}
	case yaml.MappingNode:
		// Envoy static_resources / listeners / clusters containers.
		if listeners := yamlMapVal(node, "listeners"); listeners != nil && listeners.Kind == yaml.SequenceNode {
			for _, l := range listeners.Content {
				extractEnvoyListener(l, relPath, out, depth+1)
			}
		}
		if clusters := yamlMapVal(node, "clusters"); clusters != nil && clusters.Kind == yaml.SequenceNode {
			for _, c := range clusters.Content {
				extractEnvoyCluster(c, relPath, out, depth+1)
			}
		}
		// Standalone listener or cluster document.
		if yamlMapVal(node, "address") != nil && (yamlMapVal(node, "filter_chains") != nil || yamlMapVal(node, "transport_socket") != nil) {
			extractEnvoyListener(node, relPath, out, depth+1)
		}
		if yamlMapVal(node, "load_assignment") != nil || yamlMapVal(node, "hosts") != nil {
			extractEnvoyCluster(node, relPath, out, depth+1)
		}
		// Recurse into static_resources or nested wrappers, avoiding double-walking already handled keys.
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveDiscoverAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			keyLower := strings.ToLower(strings.TrimSpace(k.Value))
			if keyLower == "listeners" || keyLower == "clusters" || keyLower == "filter_chains" || keyLower == "load_assignment" || keyLower == "hosts" {
				continue
			}
			walkEnvoyNode(node.Content[i+1], relPath, out, depth+1, active)
		}
	default:
	}
}

func extractEnvoyListener(listener *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int) {
	if depth > maxDiscoverYAMLDepth {
		return
	}
	listener = resolveDiscoverAlias(listener)
	if listener == nil || listener.Kind != yaml.MappingNode {
		return
	}
	if !hasEnvoyTLS(listener, depth+1, map[*yaml.Node]bool{}) {
		return
	}
	if addr := yamlMapVal(listener, "address"); addr != nil {
		collectEnvoySocketAddresses(addr, relPath, out, depth+1, map[*yaml.Node]bool{})
	}
	if extra := yamlMapVal(listener, "additional_addresses"); extra != nil {
		collectEnvoySocketAddresses(extra, relPath, out, depth+1, map[*yaml.Node]bool{})
	}
}

func extractEnvoyCluster(cluster *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int) {
	if depth > maxDiscoverYAMLDepth {
		return
	}
	cluster = resolveDiscoverAlias(cluster)
	if cluster == nil || cluster.Kind != yaml.MappingNode {
		return
	}
	if !hasEnvoyTLS(cluster, depth+1, map[*yaml.Node]bool{}) {
		return
	}
	if la := yamlMapVal(cluster, "load_assignment"); la != nil {
		collectEnvoySocketAddresses(la, relPath, out, depth+1, map[*yaml.Node]bool{})
	}
	if hosts := yamlMapVal(cluster, "hosts"); hosts != nil {
		collectEnvoySocketAddresses(hosts, relPath, out, depth+1, map[*yaml.Node]bool{})
	}
}

func hasEnvoyTLS(node *yaml.Node, depth int, active map[*yaml.Node]bool) bool {
	if depth > maxDiscoverYAMLDepth {
		return false
	}
	node = resolveDiscoverAlias(node)
	if node == nil || active[node] {
		return false
	}
	active[node] = true
	defer delete(active, node)

	switch node.Kind {
	case yaml.SequenceNode:
		for _, item := range node.Content {
			if hasEnvoyTLS(item, depth+1, active) {
				return true
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveDiscoverAlias(node.Content[i])
			v := resolveDiscoverAlias(node.Content[i+1])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			keyLower := strings.ToLower(strings.TrimSpace(k.Value))
			switch keyLower {
			case "common_tls_context":
				return true
			case "transport_socket":
				if envoyTransportSocketIsTLS(v, depth+1, active) {
					return true
				}
			default:
				if hasEnvoyTLS(v, depth+1, active) {
					return true
				}
			}
		}
	default:
	}
	return false
}

func envoyTransportSocketIsTLS(ts *yaml.Node, depth int, active map[*yaml.Node]bool) bool {
	if depth > maxDiscoverYAMLDepth {
		return false
	}
	ts = resolveDiscoverAlias(ts)
	if ts == nil || ts.Kind != yaml.MappingNode || active[ts] {
		return false
	}
	active[ts] = true
	defer delete(active, ts)

	if name, ok := yamlPlainString(yamlMapVal(ts, "name")); ok {
		lower := strings.ToLower(name)
		if strings.Contains(lower, "tls") {
			return true
		}
		if strings.Contains(lower, "raw_buffer") {
			return false
		}
	}
	if tc := yamlMapVal(ts, "typed_config"); tc != nil {
		if typ, ok := yamlPlainString(yamlMapVal(tc, "@type")); ok && strings.Contains(strings.ToLower(typ), "tlscontext") {
			return true
		}
		if hasEnvoyTLS(tc, depth+1, active) {
			return true
		}
	}
	return false
}

func collectEnvoySocketAddresses(node *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool) {
	if depth > maxDiscoverYAMLDepth {
		return
	}
	node = resolveDiscoverAlias(node)
	if node == nil || active[node] {
		return
	}
	active[node] = true
	defer delete(active, node)

	switch node.Kind {
	case yaml.SequenceNode:
		for _, item := range node.Content {
			collectEnvoySocketAddresses(item, relPath, out, depth+1, active)
		}
	case yaml.MappingNode:
		if sa := yamlMapVal(node, "socket_address"); sa != nil && sa.Kind == yaml.MappingNode {
			addrNode := yamlMapVal(sa, "address")
			if addr, ok := yamlPlainString(addrNode); ok {
				port := yamlPortString(yamlMapVal(sa, "port_value"))
				line := sa.Line
				if addrNode != nil && addrNode.Line > 0 {
					line = addrNode.Line
				}
				if dt, valid := buildDiscoveredTarget(TargetTLS, addr, port, relPath, "envoy", line); valid {
					*out = append(*out, dt)
				}
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			collectEnvoySocketAddresses(node.Content[i+1], relPath, out, depth+1, active)
		}
	default:
	}
}

// --- 4. Traefik extractor (YAML + TOML) ---

func extractTraefikTargets(relPath string, data []byte) []DiscoveredTarget {
	ext := strings.ToLower(path.Ext(relPath))
	if ext == ".toml" {
		return extractTraefikTOMLTargets(relPath, data)
	}
	docs := parseDiscoverYAMLDocs(data)
	var out []DiscoveredTarget
	for _, doc := range docs {
		walkTraefikYAML(unwrapDiscoverYAML(doc), relPath, &out, 0, map[*yaml.Node]bool{})
	}
	return out
}

func walkTraefikYAML(node *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool) {
	if depth > maxDiscoverYAMLDepth {
		return
	}
	node = resolveDiscoverAlias(node)
	if node == nil || active[node] {
		return
	}
	active[node] = true
	defer delete(active, node)

	switch node.Kind {
	case yaml.SequenceNode:
		for _, item := range node.Content {
			walkTraefikYAML(item, relPath, out, depth+1, active)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveDiscoverAlias(node.Content[i])
			v := resolveDiscoverAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				keyLower := strings.ToLower(strings.TrimSpace(k.Value))
				if keyLower == "rule" || keyLower == "match" {
					if ruleVal, ok := yamlPlainString(v); ok {
						for _, host := range extractTraefikHostsFromRule(ruleVal) {
							if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "traefik", v.Line); valid {
								*out = append(*out, dt)
							}
						}
						continue
					}
				}
			}
			walkTraefikYAML(v, relPath, out, depth+1, active)
		}
	default:
	}
}

func extractTraefikTOMLTargets(relPath string, data []byte) []DiscoveredTarget {
	kvs := parseTOMLStringAssignments(string(data))
	var out []DiscoveredTarget
	for _, kv := range kvs {
		key := strings.ToLower(kv.key)
		if idx := strings.LastIndexByte(key, '.'); idx != -1 {
			key = key[idx+1:]
		}
		if key != "rule" && key != "match" {
			continue
		}
		for _, host := range extractTraefikHostsFromRule(kv.val) {
			if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "traefik", kv.line); valid {
				out = append(out, dt)
			}
		}
	}
	return out
}

type tomlStringKV struct {
	key  string
	val  string
	line int
}

// parseTOMLStringAssignments parses TOML key = string assignments while respecting
// single/double/multiline strings and ignoring comments and table headers.
func parseTOMLStringAssignments(src string) []tomlStringKV {
	var out []tomlStringKV
	line := 1
	i := 0
	n := len(src)

	skipSpaces := func() {
		for i < n && (src[i] == ' ' || src[i] == '\t') {
			i++
		}
	}
	skipToEOL := func() {
		for i < n && src[i] != '\n' {
			i++
		}
		if i < n && src[i] == '\n' {
			i++
			line++
		}
	}

	for i < n {
		skipSpaces()
		if i >= n {
			break
		}
		if src[i] == '\n' {
			i++
			line++
			continue
		}
		if src[i] == '\r' {
			i++
			continue
		}
		if src[i] == '#' || src[i] == '[' {
			skipToEOL()
			continue
		}

		startLine := line
		keyStart := i
		for i < n && src[i] != '=' && src[i] != '\n' && src[i] != '#' {
			i++
		}
		if i >= n || src[i] != '=' {
			skipToEOL()
			continue
		}
		key := strings.TrimSpace(src[keyStart:i])
		key = strings.Trim(key, "\"'")
		i++ // consume '='
		skipSpaces()
		if i >= n {
			break
		}

		switch {
		case i+2 < n && src[i:i+3] == `"""`:
			i += 3
			valStart := i
			for i < n {
				if src[i] == '\\' && i+1 < n {
					if src[i+1] == '\n' {
						line++
					}
					i += 2
					continue
				}
				if i+2 < n && src[i:i+3] == `"""` {
					out = append(out, tomlStringKV{key: key, val: src[valStart:i], line: startLine})
					i += 3
					break
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			skipToEOL()
		case i+2 < n && src[i:i+3] == `'''`:
			i += 3
			valStart := i
			for i < n {
				if i+2 < n && src[i:i+3] == `'''` {
					out = append(out, tomlStringKV{key: key, val: src[valStart:i], line: startLine})
					i += 3
					break
				}
				if src[i] == '\n' {
					line++
				}
				i++
			}
			skipToEOL()
		case src[i] == '"':
			i++
			var sb strings.Builder
			for i < n && src[i] != '\n' {
				if src[i] == '\\' && i+1 < n {
					sb.WriteByte(src[i+1])
					i += 2
					continue
				}
				if src[i] == '"' {
					i++
					out = append(out, tomlStringKV{key: key, val: sb.String(), line: startLine})
					break
				}
				sb.WriteByte(src[i])
				i++
			}
			skipToEOL()
		case src[i] == '\'':
			i++
			valStart := i
			for i < n && src[i] != '\n' {
				if src[i] == '\'' {
					out = append(out, tomlStringKV{key: key, val: src[valStart:i], line: startLine})
					i++
					break
				}
				i++
			}
			skipToEOL()
		default:
			skipToEOL()
		}
	}
	return out
}

func extractTraefikHostsFromRule(rule string) []string {
	var hosts []string
	lower := strings.ToLower(rule)
	for i := 0; i < len(lower); {
		matchLen := 0
		if strings.HasPrefix(lower[i:], "hostsni(") {
			matchLen = len("hostsni(")
		} else if strings.HasPrefix(lower[i:], "host(") {
			matchLen = len("host(")
		}
		if matchLen == 0 || (i > 0 && isIdentChar(lower[i-1])) {
			i++
			continue
		}
		j := i + matchLen
		for j < len(rule) && rule[j] != ')' {
			if rule[j] == '`' || rule[j] == '\'' || rule[j] == '"' {
				quote := rule[j]
				j++
				start := j
				for j < len(rule) && rule[j] != quote {
					j++
				}
				if j < len(rule) {
					hosts = append(hosts, rule[start:j])
					j++
				}
				continue
			}
			j++
		}
		i = j + 1
	}
	return hosts
}

func isIdentChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

// --- 5. Kubernetes Ingress extractor (yaml/v3) ---

func extractK8sIngressTargets(relPath string, data []byte) []DiscoveredTarget {
	docs := parseDiscoverYAMLDocs(data)
	var out []DiscoveredTarget
	for _, doc := range docs {
		extractK8sIngressNode(unwrapDiscoverYAML(doc), relPath, &out, 0, map[*yaml.Node]bool{})
	}
	return out
}

func extractK8sIngressNode(root *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool) {
	if depth > maxDiscoverYAMLDepth {
		return
	}
	root = resolveDiscoverAlias(root)
	if root == nil || root.Kind != yaml.MappingNode || active[root] {
		return
	}
	active[root] = true
	defer delete(active, root)

	kind, ok := yamlPlainString(yamlMapVal(root, "kind"))
	if !ok {
		return
	}
	if strings.EqualFold(kind, "List") {
		if items := yamlMapVal(root, "items"); items != nil && items.Kind == yaml.SequenceNode {
			for _, item := range items.Content {
				extractK8sIngressNode(item, relPath, out, depth+1, active)
			}
		}
		return
	}
	if !strings.EqualFold(kind, "Ingress") {
		return
	}
	spec := yamlMapVal(root, "spec")
	if spec == nil || spec.Kind != yaml.MappingNode {
		return
	}

	if tlsSeq := yamlMapVal(spec, "tls"); tlsSeq != nil && tlsSeq.Kind == yaml.SequenceNode {
		for _, item := range tlsSeq.Content {
			hostsSeq := yamlMapVal(item, "hosts")
			if hostsSeq == nil || hostsSeq.Kind != yaml.SequenceNode {
				continue
			}
			for _, hNode := range hostsSeq.Content {
				if h, ok := yamlPlainString(hNode); ok {
					if dt, valid := buildDiscoveredTarget(TargetTLS, h, "443", relPath, "k8s-ingress", hNode.Line); valid {
						*out = append(*out, dt)
					}
				}
			}
		}
	}

	if rulesSeq := yamlMapVal(spec, "rules"); rulesSeq != nil && rulesSeq.Kind == yaml.SequenceNode {
		for _, item := range rulesSeq.Content {
			hostNode := yamlMapVal(item, "host")
			if h, ok := yamlPlainString(hostNode); ok {
				if dt, valid := buildDiscoveredTarget(TargetTLS, h, "443", relPath, "k8s-ingress", hostNode.Line); valid {
					*out = append(*out, dt)
				}
			}
		}
	}
}

// --- 6. Terraform extractor (gotreesitter/grammars/hcl) ---

type hclStringLiteral struct {
	val  string
	line int
}

func extractTerraformTargets(relPath string, data []byte) []DiscoveredTarget {
	lang := tshcl.Language()
	parser := gotreesitter.NewParser(lang)
	tree, err := parser.Parse(data)
	if err != nil || tree == nil || tree.RootNode() == nil {
		return nil
	}

	var out []DiscoveredTarget
	for _, blk := range discoverHCLTopBlocks(tree.RootNode(), lang) {
		blkType, labels, body := discoverHCLBlockHeader(blk, lang, data)
		if blkType != "resource" || len(labels) < 2 || body == nil {
			continue
		}
		resType := labels[0]
		var found []hclStringLiteral

		switch resType {
		case "aws_route53_record", "google_dns_record_set":
			if isNonHostHCLDNSRecord(body, lang, data) {
				continue
			}
			found = append(found, discoverHCLAttrStrings(body, lang, data, "name")...)
		case "aws_cloudfront_distribution":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "aliases")...)
		case "aws_api_gateway_domain_name", "aws_apigatewayv2_domain_name":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "domain_name")...)
		case "azurerm_cdn_frontdoor_custom_domain":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_name")...)
		case "azurerm_application_gateway":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_name")...)
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_names")...)
			for _, listenerBody := range discoverHCLChildBlocks(body, lang, data, "http_listener") {
				found = append(found, discoverHCLAttrStrings(listenerBody, lang, data, "host_name")...)
				found = append(found, discoverHCLAttrStrings(listenerBody, lang, data, "host_names")...)
			}
		case "google_compute_managed_ssl_certificate":
			for _, managedBody := range discoverHCLChildBlocks(body, lang, data, "managed") {
				found = append(found, discoverHCLAttrStrings(managedBody, lang, data, "domains")...)
			}
		}

		for _, item := range found {
			if dt, valid := buildDiscoveredTarget(TargetTLS, item.val, "443", relPath, "terraform", item.line); valid {
				out = append(out, dt)
			}
		}
	}
	return out
}

func isNonHostHCLDNSRecord(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) bool {
	for _, t := range discoverHCLAttrStrings(body, lang, src, "type") {
		if nonHostDNSRecordTypes[strings.ToUpper(strings.TrimSpace(t.val))] {
			return true
		}
	}
	return false
}

func discoverHCLTopBlocks(root *gotreesitter.Node, lang *gotreesitter.Language) []*gotreesitter.Node {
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

func discoverHCLBlockHeader(blk *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, []string, *gotreesitter.Node) {
	var blkType string
	var labels []string
	var blkBody *gotreesitter.Node
	inHeader := true

	for i := 0; i < blk.ChildCount(); i++ {
		ch := blk.Child(i)
		switch ch.Type(lang) {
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
			val, ok := discoverHCLStringLit(ch, lang, src)
			if !ok {
				return "", nil, nil
			}
			labels = append(labels, val)
		}
	}
	return blkType, labels, blkBody
}

func discoverHCLChildBlocks(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, wantType string) []*gotreesitter.Node {
	if body == nil {
		return nil
	}
	var out []*gotreesitter.Node
	for i := 0; i < body.ChildCount(); i++ {
		ch := body.Child(i)
		if ch.Type(lang) != "block" {
			continue
		}
		blkType, _, childBody := discoverHCLBlockHeader(ch, lang, src)
		if blkType == wantType && childBody != nil {
			out = append(out, childBody)
		}
	}
	return out
}

func discoverHCLAttrStrings(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, wantAttr string) []hclStringLiteral {
	if body == nil {
		return nil
	}
	var out []hclStringLiteral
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
		if attrName == wantAttr && exprNode != nil {
			collectHCLExprStrings(exprNode, lang, src, &out)
		}
	}
	return out
}

func collectHCLExprStrings(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, out *[]hclStringLiteral) {
	for n != nil && n.Type(lang) == "expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n == nil || n.HasError() {
		return
	}
	switch n.Type(lang) {
	case "literal_value":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "string_lit" {
			if s, ok := discoverHCLStringLit(n.NamedChild(0), lang, src); ok {
				*out = append(*out, hclStringLiteral{val: s, line: int(n.StartPoint().Row) + 1})
			}
		}
	case "string_lit":
		if s, ok := discoverHCLStringLit(n, lang, src); ok {
			*out = append(*out, hclStringLiteral{val: s, line: int(n.StartPoint().Row) + 1})
		}
	case "template_expr":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "quoted_template" {
			if s, ok := discoverHCLStringLit(n.NamedChild(0), lang, src); ok {
				*out = append(*out, hclStringLiteral{val: s, line: int(n.StartPoint().Row) + 1})
			}
		}
	case "collection_value", "tuple":
		for i := 0; i < n.NamedChildCount(); i++ {
			collectHCLExprStrings(n.NamedChild(i), lang, src, out)
		}
	}
}

func discoverHCLStringLit(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (string, bool) {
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
	return strings.TrimSpace(raw.String()), true
}

// --- 7. CloudFormation extractor (YAML + JSON via yaml/v3) ---

func extractCloudFormationTargets(relPath string, data []byte) []DiscoveredTarget {
	docs := parseDiscoverYAMLDocs(data)
	var out []DiscoveredTarget
	for _, doc := range docs {
		root := unwrapDiscoverYAML(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		resNode := yamlMapVal(root, "Resources")
		if resNode == nil || resNode.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(resNode.Content); i += 2 {
			resBody := resolveDiscoverAlias(resNode.Content[i+1])
			if resBody == nil || resBody.Kind != yaml.MappingNode {
				continue
			}
			resType, ok := yamlPlainString(yamlMapVal(resBody, "Type"))
			if !ok {
				continue
			}
			props := yamlMapVal(resBody, "Properties")
			if props == nil || props.Kind != yaml.MappingNode {
				continue
			}

			switch strings.ToLower(resType) {
			case "aws::route53::recordset":
				if recType, hasType := yamlPlainString(yamlMapVal(props, "Type")); hasType {
					if nonHostDNSRecordTypes[strings.ToUpper(recType)] {
						continue
					}
				}
				nameNode := yamlMapVal(props, "Name")
				if host, ok := yamlPlainString(nameNode); ok {
					if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", nameNode.Line); valid {
						out = append(out, dt)
					}
				}
			case "aws::cloudfront::distribution":
				distCfg := yamlMapVal(props, "DistributionConfig")
				aliases := yamlMapVal(distCfg, "Aliases")
				if aliases != nil && aliases.Kind == yaml.SequenceNode {
					for _, aNode := range aliases.Content {
						if host, ok := yamlPlainString(aNode); ok {
							if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", aNode.Line); valid {
								out = append(out, dt)
							}
						}
					}
				}
			case "aws::apigateway::domainname", "aws::apigatewayv2::domainname":
				domNode := yamlMapVal(props, "DomainName")
				if host, ok := yamlPlainString(domNode); ok {
					if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", domNode.Line); valid {
						out = append(out, dt)
					}
				}
			}
		}
	}
	return out
}

// --- 8. SSH config extractor (client HostName + server ListenAddress) ---

func extractSSHTargets(relPath string, data []byte) []DiscoveredTarget {
	type listenEntry struct {
		raw  string
		line int
	}

	lines := strings.Split(string(data), "\n")
	var (
		out             []DiscoveredTarget
		inClientStanza  bool
		curHostName     string
		curHostNameLine int
		curPort         string
		serverPorts     []string
		seenServerPort  = map[string]bool{}
		listenEntries   []listenEntry
	)

	flushClientStanza := func() {
		if curHostName != "" {
			port := curPort
			if port == "" {
				port = "22"
			}
			if dt, valid := buildDiscoveredTarget(TargetSSH, curHostName, port, relPath, "ssh", curHostNameLine); valid {
				out = append(out, dt)
			}
		}
		curHostName = ""
		curHostNameLine = 0
		curPort = ""
	}

	for idx, rawLine := range lines {
		lineNo := idx + 1
		kw, val, ok := parseDiscoverSSHDirective(rawLine)
		if !ok {
			continue
		}
		switch kw {
		case "host", "match":
			flushClientStanza()
			inClientStanza = kw == "host"
		case "hostname":
			if curHostName == "" {
				curHostName = val
				curHostNameLine = lineNo
			}
		case "port":
			if p, err := strconv.Atoi(val); err == nil && p >= 1 && p <= 65535 {
				pStr := strconv.Itoa(p)
				if inClientStanza {
					if curPort == "" {
						curPort = pStr
					}
				} else {
					if curPort == "" {
						curPort = pStr
					}
					if !seenServerPort[pStr] {
						seenServerPort[pStr] = true
						serverPorts = append(serverPorts, pStr)
					}
				}
			}
		case "listenaddress":
			listenEntries = append(listenEntries, listenEntry{raw: val, line: lineNo})
		}
	}
	flushClientStanza()

	if len(serverPorts) == 0 {
		serverPorts = []string{"22"}
	}
	for _, entry := range listenEntries {
		host, port, hasPort := splitHostPortExplicit(entry.raw)
		if hasPort {
			if dt, valid := buildDiscoveredTarget(TargetSSH, host, port, relPath, "ssh", entry.line); valid {
				out = append(out, dt)
			}
			continue
		}
		for _, p := range serverPorts {
			if dt, valid := buildDiscoveredTarget(TargetSSH, host, p, relPath, "ssh", entry.line); valid {
				out = append(out, dt)
			}
		}
	}
	return out
}

func parseDiscoverSSHDirective(line string) (keyword, value string, ok bool) {
	s := strings.TrimFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", false
	}

	isWS := func(b byte) bool { return b == ' ' || b == '\t' || b == '\r' || b == '\n' }

	i := 0
	for i < len(s) && !isWS(s[i]) && s[i] != '=' {
		i++
	}
	if i == 0 || i >= len(s) {
		return "", "", false
	}
	keyword = strings.ToLower(s[:i])
	rest := s[i:]

	j := 0
	for j < len(rest) && isWS(rest[j]) {
		j++
	}
	if j < len(rest) && rest[j] == '=' {
		j++
		for j < len(rest) && isWS(rest[j]) {
			j++
		}
	} else if j == 0 {
		return "", "", false
	}
	if j >= len(rest) {
		return "", "", false
	}
	rest = rest[j:]

	if rest[0] == '"' {
		end := strings.IndexByte(rest[1:], '"')
		if end >= 0 {
			return keyword, strings.TrimSpace(rest[1 : 1+end]), true
		}
		return keyword, strings.TrimSpace(rest[1:]), true
	}

	k := 0
	for k < len(rest) && !isWS(rest[k]) && rest[k] != '#' {
		k++
	}
	value = strings.TrimSpace(rest[:k])
	if value == "" {
		return "", "", false
	}
	return keyword, value, true
}
