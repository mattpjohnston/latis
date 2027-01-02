package probe

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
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

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/verify"
)

const (
	maxDiscoverFileBytes    = 2 * 1024 * 1024
	maxDiscoverYAMLDepth    = 64
	maxDiscoverNginxDepth   = 64
	maxDiscoverCFNRefVisits = 4096
	maxDiscoveredTargets    = 1024
	virtualNginxConfName    = "nginx.conf"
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
	Target            Target              `json:"target"`
	SourceFile        string              `json:"source_file"`
	SourceKind        string              `json:"source_kind"` // nginx | haproxy | envoy | traefik | k8s-ingress | terraform | cloudformation | ssh | jwks
	Line              int                 `json:"line,omitempty"`
	DeclaredExposure  model.ExposureClass `json:"declared_exposure,omitempty"`
	ExposureLayer     string              `json:"exposure_layer,omitempty"` // transport | http-acl (defaults to transport)
	DeclaredCleartext bool                `json:"declared_cleartext,omitempty"`
}

// DiscoverOptions configures pack-aware repository endpoint discovery.
type DiscoverOptions struct {
	// Pack selects pack-aware discovery rules. When Pack includes PackHardening,
	// non-redirecting cleartext HTTP Nginx listeners (including implicit port 80)
	// are included so live probing can confirm cleartext exposure on the wire.
	Pack model.PackID
	// IncludeCleartextHTTP explicitly enables discovery of non-redirecting cleartext
	// HTTP listeners regardless of Pack.
	IncludeCleartextHTTP bool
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
	return (DiscoverOptions{}).Discover(rootDir)
}

// Discover walks rootDir using opts through a symlink-confined os.Root and returns
// normalized, validated, deterministically deduplicated targets sorted by (Kind, Addr).
func (opts DiscoverOptions) Discover(rootDir string) ([]DiscoveredTarget, error) {
	if opts.Pack != "" && !opts.Pack.IsValid() {
		return nil, fmt.Errorf("invalid discovery pack %q (valid: pqc, hardening, agent-sec, supply-chain, all)", opts.Pack)
	}
	includeCleartext := opts.IncludeCleartextHTTP || opts.Pack.Includes(model.PackHardening)

	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	resolvedRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(resolvedRoot)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var raw []DiscoveredTarget
	tfFilesByDir := make(map[string][]tfDiscoverFile)
	walkErr := filepath.WalkDir(resolvedRoot, func(p string, d fs.DirEntry, inErr error) error {
		if inErr != nil {
			return inErr
		}
		if d.IsDir() {
			if p != resolvedRoot && skipDiscoverDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, infoErr := d.Info()
		if infoErr != nil {
			return infoErr
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if info.Size() > maxDiscoverFileBytes {
			return nil
		}
		rel, relErr := filepath.Rel(resolvedRoot, p)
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
			if ext.kind == "terraform" {
				dir := path.Dir(relSlash)
				tfFilesByDir[dir] = append(tfFilesByDir[dir], tfDiscoverFile{
					relPath: relSlash,
					data:    stripped,
				})
				continue
			}
			var extracted []DiscoveredTarget
			if ext.kind == "nginx" && includeCleartext {
				extracted = extractNginxTargetsWithOptions(relSlash, stripped, true)
			} else {
				extracted = ext.extract(relSlash, stripped)
			}
			for i := range extracted {
				if !extracted[i].DeclaredExposure.IsValid() {
					extracted[i].DeclaredExposure = classifyTargetHostExposure(extracted[i].Target)
				}
			}
			raw = append(raw, extracted...)
		}
		return nil
	})
	if walkErr != nil {
		return nil, walkErr
	}

	if len(tfFilesByDir) > 0 {
		dirs := make([]string, 0, len(tfFilesByDir))
		for dir := range tfFilesByDir {
			dirs = append(dirs, dir)
		}
		sort.Strings(dirs)
		for _, dir := range dirs {
			files := tfFilesByDir[dir]
			sort.Slice(files, func(i, j int) bool {
				return files[i].relPath < files[j].relPath
			})
			raw = append(raw, extractTerraformModuleTargets(files)...)
		}
	}

	return deduplicateDiscoveredTargets(raw), nil
}

func deduplicateDiscoveredTargets(in []DiscoveredTarget) []DiscoveredTarget {
	if len(in) == 0 {
		return []DiscoveredTarget{}
	}
	byKey := make(map[string]DiscoveredTarget, len(in))
	for _, item := range in {
		item.DeclaredExposure = normalizeExposureClass(item.DeclaredExposure)
		item.ExposureLayer = effectiveExposureLayer(item.ExposureLayer)
		key := item.Target.CanonicalKey()
		if key == "" {
			continue
		}
		if prev, exists := byKey[key]; exists {
			if !shouldPreferDiscovered(item, prev) {
				continue
			}
		}
		byKey[key] = item
	}

	out := make([]DiscoveredTarget, 0, len(byKey))
	for _, item := range byKey {
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Target.Kind != out[j].Target.Kind {
			return out[i].Target.Kind < out[j].Target.Kind
		}
		if out[i].Target.Addr != out[j].Target.Addr {
			return out[i].Target.Addr < out[j].Target.Addr
		}
		return out[i].Target.CanonicalKey() < out[j].Target.CanonicalKey()
	})
	if len(out) > maxDiscoveredTargets {
		out = out[:maxDiscoveredTargets]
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

var (
	deniedMetadataIPs = []netip.Addr{
		netip.MustParseAddr("169.254.169.254"), // AWS/GCP/Azure/DO/Oracle IPv4 IMDS
		netip.MustParseAddr("fd00:ec2::253"),   // AWS EC2 IPv6 DNS / VPC metadata service
		netip.MustParseAddr("fd00:ec2::254"),   // AWS EC2 IPv6 IMDS
		netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud IMDS
	}

	deniedDiscoveredIPv4Prefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),   // "this network" (routes to loopback on Linux)
		netip.MustParsePrefix("240.0.0.0/4"), // reserved / broadcast
	}

	nat64WellKnownPrefix  = netip.MustParsePrefix("64:ff9b::/96")
	nat64LocalUsePrefix   = netip.MustParsePrefix("64:ff9b:1::/48")
	siitIPv4TranslatedPfx = netip.MustParsePrefix("::ffff:0:0:0/96")
	ipv4CompatibleIPv6Pfx = netip.MustParsePrefix("::/96")
	teredoPrefix          = netip.MustParsePrefix("2001::/32")
	sixToFourPrefix       = netip.MustParsePrefix("2002::/16")
)

func isDeniedMetadataIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	unmapped := addr.Unmap()
	for _, blocked := range deniedMetadataIPs {
		if unmapped == blocked {
			return true
		}
	}
	return false
}

func isDeniedDiscoveredIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return true
	}
	unmapped := addr.WithZone("").Unmap()
	if unmapped.IsLoopback() || unmapped.IsUnspecified() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() || unmapped.IsMulticast() {
		return true
	}
	if isDeniedMetadataIP(unmapped) {
		return true
	}
	if unmapped.Is4() {
		for _, pfx := range deniedDiscoveredIPv4Prefixes {
			if pfx.Contains(unmapped) {
				return true
			}
		}
		return false
	}
	// Unconditionally deny RFC 8215 local-use NAT64 (/48 allows embedded IPv4 at arbitrary
	// prefix lengths) and RFC 4380 Teredo tunneling (2001::/32) to match jwks.go SSRF rules.
	if nat64LocalUsePrefix.Contains(unmapped) || teredoPrefix.Contains(unmapped) {
		return true
	}
	// Inspect embedded IPv4 addresses in IPv6 translation/tunneling prefixes (NAT64, SIIT,
	// IPv4-compatible, and 6to4) so link-local, loopback, 0.0.0.0/8, and cloud metadata IPs
	// cannot bypass the IPv4 denylist.
	b := unmapped.As16()
	switch {
	case nat64WellKnownPrefix.Contains(unmapped),
		siitIPv4TranslatedPfx.Contains(unmapped),
		ipv4CompatibleIPv6Pfx.Contains(unmapped):
		embedded := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return isDeniedDiscoveredIP(embedded)
	case sixToFourPrefix.Contains(unmapped):
		embedded := netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]})
		return isDeniedDiscoveredIP(embedded)
	}
	return false
}

func isDeniedMetadataHost(host string) bool {
	return verify.IsBlockedIMDSHostname(host)
}

func isNonCanonicalNumericIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !isCIntegerLabel(p) {
			return false
		}
	}
	return true
}

func isCIntegerLabel(p string) bool {
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "0x") {
		if len(p) == 2 {
			return false
		}
		for i := 2; i < len(p); i++ {
			c := p[i]
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
		return true
	}
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
	}
	return true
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
	if isDeniedMetadataHost(s) {
		return "", false
	}
	if ip := net.ParseIP(s); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok || isDeniedDiscoveredIP(addr) {
			return "", false
		}
		return addr.Unmap().String(), true
	}
	if isNonCanonicalNumericIPv4(s) {
		return "", false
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
	return extractNginxTargetsWithOptions(relPath, data, false)
}

func extractNginxTargetsWithOptions(relPath string, data []byte, includeCleartext bool) []DiscoveredTarget {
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
		walkNginxBlocks(cfg.Parsed, relPath, includeCleartext, false, &out)
	}
	return out
}

func walkNginxBlocks(list crossplane.Directives, relPath string, includeCleartext, inHTTP bool, out *[]DiscoveredTarget) {
	for _, d := range list {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "http":
			walkNginxBlocks(d.Block, relPath, includeCleartext, true, out)
		case "server":
			extractNginxServerBlock(d.Block, relPath, includeCleartext, inHTTP, out)
		case "stream", "mail":
			walkNginxBlocks(d.Block, relPath, includeCleartext, false, out)
		default:
			walkNginxBlocks(d.Block, relPath, includeCleartext, inHTTP, out)
		}
	}
}

func extractNginxServerBlock(block crossplane.Directives, relPath string, includeCleartext, inHTTP bool, out *[]DiscoveredTarget) {
	type namedHost struct {
		host string
		line int
	}
	var (
		serverNames          []namedHost
		sslPorts             []string
		plainPorts           []string
		nonHTTPPorts         []string
		seenSSLPort          = map[string]bool{}
		seenPlainPort        = map[string]bool{}
		seenPort             = map[string]bool{}
		portHasPublicListen  = map[string]bool{}
		portHasPrivateListen = map[string]bool{}
		hasAnyListen         bool
		hasLocation          bool
		hasSSLConfig         bool
	)

	for _, d := range block {
		if d == nil || d.IsComment() {
			continue
		}
		if d.IsBlock() {
			if strings.EqualFold(d.Directive, "location") {
				hasLocation = true
			}
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "listen":
			if len(d.Args) == 0 {
				continue
			}
			hasAnyListen = true
			listenHost, port := extractNginxListenHostPort(d.Args[0])
			isSSL := port == "443"
			for _, arg := range d.Args[1:] {
				if strings.EqualFold(arg, "ssl") || strings.EqualFold(arg, "quic") {
					isSSL = true
				}
			}
			if port != "" {
				if classifyBindAddressExposure(listenHost) == model.ExposurePrivate {
					portHasPrivateListen[port] = true
				} else {
					portHasPublicListen[port] = true
				}
				if isSSL && !seenSSLPort[port] {
					seenSSLPort[port] = true
					sslPorts = append(sslPorts, port)
				}
				if !isSSL && !seenPlainPort[port] {
					seenPlainPort[port] = true
					plainPorts = append(plainPorts, port)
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

	// Mirror Nginx's implicit default port-80 listener for cleartext discovery when
	// a non-TLS HTTP server block omits listen directives.
	if includeCleartext &&
		!hasAnyListen &&
		len(sslPorts) == 0 && len(plainPorts) == 0 && len(nonHTTPPorts) == 0 &&
		!hasSSLConfig &&
		len(serverNames) > 0 &&
		(inHTTP || hasLocation) {
		plainPorts = append(plainPorts, "80")
		portHasPublicListen["80"] = true
	}

	var probePorts []string
	addedPort := map[string]bool{}
	appendPorts := func(ports []string) {
		for _, p := range ports {
			if !addedPort[p] {
				addedPort[p] = true
				probePorts = append(probePorts, p)
			}
		}
	}

	switch {
	case len(sslPorts) > 0:
		appendPorts(sslPorts)
	case hasSSLConfig && len(nonHTTPPorts) > 0:
		appendPorts(nonHTTPPorts)
	case hasSSLConfig:
		appendPorts([]string{"443"})
	}
	plainPortSet := map[string]bool{}
	if includeCleartext && len(plainPorts) > 0 && !nginxServerRedirectsToHTTPS(block) {
		for _, p := range plainPorts {
			if !addedPort[p] {
				plainPortSet[p] = true
			}
		}
		appendPorts(plainPorts)
	}
	if len(probePorts) == 0 {
		return
	}

	serverACLPrivate := nginxBlockRestrictsToPrivate(block) || nginxAllLocationsRestrictToPrivate(block)

	for _, sn := range serverNames {
		for _, port := range probePorts {
			if dt, ok := buildDiscoveredTarget(TargetTLS, sn.host, port, relPath, "nginx", sn.line); ok {
				dt.DeclaredCleartext = plainPortSet[port]
				switch {
				case portHasPrivateListen[port] && !portHasPublicListen[port]:
					dt.DeclaredExposure = model.ExposurePrivate
					dt.ExposureLayer = ExposureLayerTransport
				case serverACLPrivate:
					dt.DeclaredExposure = model.ExposurePrivate
					if portHasPublicListen[port] || (!portHasPrivateListen[port] && classifyHostExposure(sn.host) != model.ExposurePrivate) {
						dt.ExposureLayer = ExposureLayerHTTPACL
					} else {
						dt.ExposureLayer = ExposureLayerTransport
					}
				case portHasPublicListen[port]:
					dt.DeclaredExposure = model.ExposurePublic
					dt.ExposureLayer = ExposureLayerTransport
				default:
					dt.DeclaredExposure = classifyHostExposure(sn.host)
					dt.ExposureLayer = ExposureLayerTransport
				}
				*out = append(*out, dt)
			}
		}
	}
}

func nginxServerRedirectsToHTTPS(block crossplane.Directives) bool {
	hasRootRedirect := false
	hasNonRedirectLocation := false
	for _, d := range block {
		if d == nil || d.IsComment() {
			continue
		}
		if !d.IsBlock() {
			if nginxDirectiveRedirectsToHTTPS(d) {
				return true
			}
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "if":
			if nginxIfMatchesPlaintextHTTP(d.Args) && nginxBlockHasHTTPSRedirect(d.Block) {
				return true
			}
		case "location":
			if nginxBlockHasHTTPSRedirect(d.Block) {
				if nginxLocationIsCatchAllRoot(d.Args) {
					hasRootRedirect = true
				}
			} else if !nginxLocationIsACMEChallenge(d.Args) || !nginxNestedLocationsAllowRedirectSuppression(d.Block, 1) {
				hasNonRedirectLocation = true
			}
		}
	}
	return hasRootRedirect && !hasNonRedirectLocation
}

// nginxIfMatchesPlaintextHTTP returns true only when an Nginx `if (...)`
// condition matches cleartext HTTP using connection-level variables ($scheme or
// $https). Client-controlled headers such as $http_x_forwarded_proto are
// intentionally excluded because a client can spoof them over plaintext HTTP.
func nginxIfMatchesPlaintextHTTP(args []string) bool {
	tokens := normalizeNginxIfTokens(args)
	if len(tokens) != 3 {
		return false
	}
	lhs := strings.ToLower(unquoteNginxToken(tokens[0]))
	op := tokens[1]
	rhs := unquoteNginxToken(tokens[2])

	switch lhs {
	case "$scheme":
		switch op {
		case "=":
			return rhs == "http"
		case "!=":
			return rhs == "https"
		case "~":
			return rhs == "^http$"
		case "~*":
			return strings.EqualFold(rhs, "^http$")
		case "!~":
			return rhs == "^https$"
		case "!~*":
			return strings.EqualFold(rhs, "^https$")
		}
	case "$https":
		switch op {
		case "=":
			return rhs == ""
		case "!=":
			return rhs == "on"
		case "~", "~*":
			return rhs == "^$"
		case "!~":
			return rhs == "^on$"
		case "!~*":
			return strings.EqualFold(rhs, "^on$")
		}
	}
	return false
}

func normalizeNginxIfTokens(args []string) []string {
	if len(args) == 0 {
		return nil
	}
	tokens := make([]string, len(args))
	copy(tokens, args)
	if strings.HasPrefix(tokens[0], "(") && strings.HasSuffix(tokens[len(tokens)-1], ")") {
		tokens[0] = strings.TrimLeft(strings.TrimPrefix(tokens[0], "("), " \t")
		last := len(tokens) - 1
		tokens[last] = strings.TrimRight(strings.TrimSuffix(tokens[last], ")"), " \t")
		if tokens[0] == "" {
			tokens = tokens[1:]
		}
		if len(tokens) > 0 && tokens[len(tokens)-1] == "" {
			tokens = tokens[:len(tokens)-1]
		}
	}
	return tokens
}

func unquoteNginxToken(tok string) string {
	if len(tok) >= 2 {
		if (tok[0] == '"' && tok[len(tok)-1] == '"') || (tok[0] == '\'' && tok[len(tok)-1] == '\'') {
			return tok[1 : len(tok)-1]
		}
	}
	return tok
}

// nginxBlockHasHTTPSRedirect reports whether block directly redirects plaintext
// HTTP traffic to HTTPS AND has no nested location block that serves unredirected
// cleartext traffic (Nginx does not inherit a parent location's `return`/`rewrite`
// into nested locations).
func nginxBlockHasHTTPSRedirect(block crossplane.Directives) bool {
	return nginxBlockHasHTTPSRedirectDepth(block, 0)
}

func nginxBlockHasHTTPSRedirectDepth(block crossplane.Directives, depth int) bool {
	if depth > maxDiscoverNginxDepth {
		return false
	}
	hasDirectRedirect := false
	for _, d := range block {
		if d == nil || d.IsComment() {
			continue
		}
		if !d.IsBlock() {
			if nginxDirectiveRedirectsToHTTPS(d) {
				hasDirectRedirect = true
			}
			continue
		}
		if strings.EqualFold(d.Directive, "location") {
			if !nginxLocationBlockAllowsRedirectSuppression(d, depth+1) {
				return false
			}
			continue
		}
		if !nginxNestedLocationsAllowRedirectSuppression(d.Block, depth+1) {
			return false
		}
	}
	return hasDirectRedirect
}

func nginxLocationBlockAllowsRedirectSuppression(loc *crossplane.Directive, depth int) bool {
	if loc == nil || depth > maxDiscoverNginxDepth {
		return false
	}
	if nginxBlockHasHTTPSRedirectDepth(loc.Block, depth) {
		return true
	}
	return nginxLocationIsACMEChallenge(loc.Args) && nginxNestedLocationsAllowRedirectSuppression(loc.Block, depth)
}

func nginxNestedLocationsAllowRedirectSuppression(block crossplane.Directives, depth int) bool {
	if depth > maxDiscoverNginxDepth {
		return false
	}
	for _, d := range block {
		if d == nil || d.IsComment() || !d.IsBlock() {
			continue
		}
		if strings.EqualFold(d.Directive, "location") {
			if !nginxLocationBlockAllowsRedirectSuppression(d, depth+1) {
				return false
			}
			continue
		}
		if !nginxNestedLocationsAllowRedirectSuppression(d.Block, depth+1) {
			return false
		}
	}
	return true
}

func nginxDirectiveRedirectsToHTTPS(d *crossplane.Directive) bool {
	if d == nil || len(d.Args) < 2 {
		return false
	}
	switch strings.ToLower(d.Directive) {
	case "return":
		switch strings.TrimSpace(d.Args[0]) {
		case "301", "302", "307", "308":
			return strings.HasPrefix(strings.ToLower(unquoteNginxToken(strings.TrimSpace(d.Args[1]))), "https://")
		}
	case "rewrite":
		if !nginxRewritePatternIsCatchAll(d.Args[0]) {
			return false
		}
		target := strings.ToLower(unquoteNginxToken(strings.TrimSpace(d.Args[1])))
		if !strings.HasPrefix(target, "https://") {
			return false
		}
		if len(d.Args) == 2 {
			return true
		}
		if len(d.Args) != 3 {
			return false
		}
		flag := strings.ToLower(strings.TrimSpace(d.Args[2]))
		return flag == "permanent" || flag == "redirect"
	}
	return false
}

// nginxLocationIsCatchAllRoot reports whether a location block's arguments match all
// request URIs (`location /` or `location ^~ /`), excluding exact-match `location = /`
// and scoped regex locations that leave other paths cleartext.
func nginxLocationIsCatchAllRoot(args []string) bool {
	switch len(args) {
	case 1:
		return unquoteNginxToken(strings.TrimSpace(args[0])) == "/"
	case 2:
		mod := strings.TrimSpace(args[0])
		uri := unquoteNginxToken(strings.TrimSpace(args[1]))
		return mod == "^~" && uri == "/"
	default:
		return false
	}
}

// nginxRewritePatternIsCatchAll reports whether an Nginx rewrite regex matches every
// normalized request URI so a path-scoped rewrite (such as `^/login$`) does not
// suppress cleartext port-80 discovery for the rest of the server block.
func nginxRewritePatternIsCatchAll(raw string) bool {
	pat := unquoteNginxToken(strings.TrimSpace(raw))
	switch pat {
	case "^", "^/", "^/(.*)$", "^/(.*)", "^/.*$", "^/.*", "^(.*)$", "^(.*)", "^.*$", "^.*", "(.*)", ".*":
		return true
	default:
		return false
	}
}

func nginxLocationIsACMEChallenge(args []string) bool {
	for _, arg := range args {
		if strings.Contains(strings.ToLower(strings.TrimSpace(arg)), "/.well-known/acme-challenge") {
			return true
		}
	}
	return false
}

func nginxBlockRestrictsToPrivate(block crossplane.Directives) bool {
	hasDenyAll := false
	hasPublicAllow := false
	for _, d := range block {
		if d == nil || d.IsComment() || d.IsBlock() || len(d.Args) == 0 {
			continue
		}
		switch strings.ToLower(d.Directive) {
		case "deny":
			if strings.EqualFold(strings.TrimSpace(d.Args[0]), "all") {
				hasDenyAll = true
			}
		case "allow":
			if !isPrivateIPOrCIDR(d.Args[0]) {
				hasPublicAllow = true
			}
		}
	}
	return hasDenyAll && !hasPublicAllow
}

func nginxAllLocationsRestrictToPrivate(block crossplane.Directives) bool {
	locationCount := 0
	hasRootLocation := false
	for _, d := range block {
		if d == nil || d.IsComment() || !d.IsBlock() || !strings.EqualFold(d.Directive, "location") {
			continue
		}
		locationCount++
		if !nginxBlockRestrictsToPrivate(d.Block) {
			return false
		}
		for _, arg := range d.Args {
			if strings.TrimSpace(arg) == "/" {
				hasRootLocation = true
				break
			}
		}
	}
	return locationCount > 0 && hasRootLocation
}

func extractNginxListenHostPort(raw string) (host, port string) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(strings.ToLower(s), "unix:") {
		return "", ""
	}
	if _, err := strconv.Atoi(s); err == nil {
		return "", s
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return h, p
	}
	if idx := strings.LastIndexByte(s, ':'); idx != -1 {
		cand := s[idx+1:]
		if _, err := strconv.Atoi(cand); err == nil {
			return strings.Trim(s[:idx], "[]"), cand
		}
	}
	return "", ""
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
					dt.DeclaredExposure = classifyBindAddressExposure(host)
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
				dt.DeclaredExposure = classifyHostExposure(host)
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

func yamlScalarString(node *yaml.Node) (string, bool) {
	node = resolveDiscoverAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return "", false
	}
	if node.Tag != "" && node.Tag != "!!str" && node.Tag != "!!bool" {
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
	visited := 0
	for _, doc := range docs {
		walkEnvoyNode(unwrapDiscoverYAML(doc), relPath, &out, 0, map[*yaml.Node]bool{}, &visited)
	}
	return out
}

func walkEnvoyNode(node *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	if visited != nil {
		*visited++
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
			walkEnvoyNode(item, relPath, out, depth+1, active, visited)
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
		}
	case yaml.MappingNode:
		// Envoy static_resources / listeners / clusters containers.
		if listeners := yamlMapVal(node, "listeners"); listeners != nil && listeners.Kind == yaml.SequenceNode {
			for _, l := range listeners.Content {
				extractEnvoyListener(l, relPath, out, depth+1, visited)
				if visited != nil && *visited >= maxDiscoverYAMLNodes {
					break
				}
			}
		}
		if clusters := yamlMapVal(node, "clusters"); clusters != nil && clusters.Kind == yaml.SequenceNode {
			for _, c := range clusters.Content {
				extractEnvoyCluster(c, relPath, out, depth+1, visited)
				if visited != nil && *visited >= maxDiscoverYAMLNodes {
					break
				}
			}
		}
		// Standalone listener or cluster document.
		if yamlMapVal(node, "address") != nil && (yamlMapVal(node, "filter_chains") != nil || yamlMapVal(node, "transport_socket") != nil) {
			extractEnvoyListener(node, relPath, out, depth+1, visited)
		}
		if yamlMapVal(node, "load_assignment") != nil || yamlMapVal(node, "hosts") != nil {
			extractEnvoyCluster(node, relPath, out, depth+1, visited)
		}
		// Recurse into static_resources or nested wrappers, avoiding double-walking already handled keys.
		for i := 0; i+1 < len(node.Content); i += 2 {
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
			k := resolveDiscoverAlias(node.Content[i])
			if k == nil || k.Kind != yaml.ScalarNode {
				continue
			}
			keyLower := strings.ToLower(strings.TrimSpace(k.Value))
			if keyLower == "listeners" || keyLower == "clusters" || keyLower == "filter_chains" || keyLower == "load_assignment" || keyLower == "hosts" {
				continue
			}
			walkEnvoyNode(node.Content[i+1], relPath, out, depth+1, active, visited)
		}
	default:
	}
}

func extractEnvoyListener(listener *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	listener = resolveDiscoverAlias(listener)
	if listener == nil || listener.Kind != yaml.MappingNode {
		return
	}
	if !hasEnvoyTLS(listener, depth+1, map[*yaml.Node]bool{}, visited) {
		return
	}
	if addr := yamlMapVal(listener, "address"); addr != nil {
		collectEnvoySocketAddresses(addr, relPath, out, depth+1, map[*yaml.Node]bool{}, visited)
	}
	if extra := yamlMapVal(listener, "additional_addresses"); extra != nil {
		collectEnvoySocketAddresses(extra, relPath, out, depth+1, map[*yaml.Node]bool{}, visited)
	}
}

func extractEnvoyCluster(cluster *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	cluster = resolveDiscoverAlias(cluster)
	if cluster == nil || cluster.Kind != yaml.MappingNode {
		return
	}
	if !hasEnvoyTLS(cluster, depth+1, map[*yaml.Node]bool{}, visited) {
		return
	}
	if la := yamlMapVal(cluster, "load_assignment"); la != nil {
		collectEnvoySocketAddresses(la, relPath, out, depth+1, map[*yaml.Node]bool{}, visited)
	}
	if hosts := yamlMapVal(cluster, "hosts"); hosts != nil {
		collectEnvoySocketAddresses(hosts, relPath, out, depth+1, map[*yaml.Node]bool{}, visited)
	}
}

func hasEnvoyTLS(node *yaml.Node, depth int, active map[*yaml.Node]bool, visited *int) bool {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return false
	}
	if visited != nil {
		*visited++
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
			if hasEnvoyTLS(item, depth+1, active, visited) {
				return true
			}
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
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
				if envoyTransportSocketIsTLS(v, depth+1, active, visited) {
					return true
				}
			default:
				if hasEnvoyTLS(v, depth+1, active, visited) {
					return true
				}
			}
		}
	default:
	}
	return false
}

func envoyTransportSocketIsTLS(ts *yaml.Node, depth int, active map[*yaml.Node]bool, visited *int) bool {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return false
	}
	if visited != nil {
		*visited++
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
		if hasEnvoyTLS(tc, depth+1, active, visited) {
			return true
		}
	}
	return false
}

func collectEnvoySocketAddresses(node *yaml.Node, relPath string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	if visited != nil {
		*visited++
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
			collectEnvoySocketAddresses(item, relPath, out, depth+1, active, visited)
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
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
					dt.DeclaredExposure = classifyBindAddressExposure(addr)
					*out = append(*out, dt)
				}
			}
		}
		for i := 0; i+1 < len(node.Content); i += 2 {
			collectEnvoySocketAddresses(node.Content[i+1], relPath, out, depth+1, active, visited)
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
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
	staticEntrypoints := collectTraefikYAMLEntrypoints(docs)
	var out []DiscoveredTarget
	visited := 0
	for _, doc := range docs {
		walkTraefikYAML(unwrapDiscoverYAML(doc), relPath, staticEntrypoints, &out, 0, map[*yaml.Node]bool{}, &visited)
	}
	return out
}

func collectTraefikYAMLEntrypoints(docs []*yaml.Node) map[string]model.ExposureClass {
	eps := map[string]model.ExposureClass{}
	for _, doc := range docs {
		root := unwrapDiscoverYAML(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		epMap := yamlMapVal(root, "entryPoints")
		if epMap == nil || epMap.Kind != yaml.MappingNode {
			continue
		}
		for i := 0; i+1 < len(epMap.Content); i += 2 {
			k := resolveDiscoverAlias(epMap.Content[i])
			v := resolveDiscoverAlias(epMap.Content[i+1])
			if k == nil || k.Kind != yaml.ScalarNode || v == nil || v.Kind != yaml.MappingNode {
				continue
			}
			epName := strings.ToLower(strings.TrimSpace(k.Value))
			if epName == "" {
				continue
			}
			if addr, ok := yamlPlainString(yamlMapVal(v, "address")); ok {
				eps[epName] = classifyTraefikAddressExposure(addr)
			}
		}
	}
	return eps
}

func classifyTraefikAddressExposure(addr string) model.ExposureClass {
	s := strings.TrimSpace(addr)
	if s == "" || strings.HasPrefix(s, ":") {
		return model.ExposurePublic
	}
	host, _, _ := splitHostPortExplicit(s)
	return classifyBindAddressExposure(host)
}

func extractTraefikYAMLEntrypointNames(routerNode *yaml.Node) []string {
	epNode := yamlMapVal(routerNode, "entryPoints")
	if epNode == nil {
		return nil
	}
	var names []string
	switch epNode.Kind {
	case yaml.SequenceNode:
		for _, item := range epNode.Content {
			if s, ok := yamlPlainString(item); ok && s != "" {
				names = append(names, s)
			}
		}
	case yaml.ScalarNode:
		if s, ok := yamlPlainString(epNode); ok && s != "" {
			for _, part := range strings.Split(s, ",") {
				if p := strings.TrimSpace(part); p != "" {
					names = append(names, p)
				}
			}
		}
	default:
	}
	return names
}

func classifyTraefikRouterExposure(epNames []string, staticEntrypoints map[string]model.ExposureClass, host string) model.ExposureClass {
	if len(epNames) > 0 {
		allPrivate := true
		for _, ep := range epNames {
			epLower := strings.ToLower(strings.TrimSpace(ep))
			if staticExp, ok := staticEntrypoints[epLower]; ok {
				if staticExp != model.ExposurePrivate {
					allPrivate = false
					break
				}
				continue
			}
			if !isPrivateTraefikEntrypointName(epLower) {
				allPrivate = false
				break
			}
		}
		if allPrivate {
			return model.ExposurePrivate
		}
	}
	if classifyHostExposure(host) == model.ExposurePrivate {
		return model.ExposurePrivate
	}
	return model.ExposurePublic
}

func walkTraefikYAML(node *yaml.Node, relPath string, staticEntrypoints map[string]model.ExposureClass, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	if visited != nil {
		*visited++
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
			walkTraefikYAML(item, relPath, staticEntrypoints, out, depth+1, active, visited)
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
		}
	case yaml.MappingNode:
		routerEPs := extractTraefikYAMLEntrypointNames(node)
		for i := 0; i+1 < len(node.Content); i += 2 {
			if visited != nil && *visited >= maxDiscoverYAMLNodes {
				break
			}
			k := resolveDiscoverAlias(node.Content[i])
			v := resolveDiscoverAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				keyLower := strings.ToLower(strings.TrimSpace(k.Value))
				if keyLower == "rule" || keyLower == "match" {
					if ruleVal, ok := yamlPlainString(v); ok {
						for _, host := range extractTraefikHostsFromRule(ruleVal) {
							if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "traefik", v.Line); valid {
								dt.DeclaredExposure = classifyTraefikRouterExposure(routerEPs, staticEntrypoints, host)
								*out = append(*out, dt)
							}
						}
						continue
					}
				}
			}
			walkTraefikYAML(v, relPath, staticEntrypoints, out, depth+1, active, visited)
		}
	default:
	}
}

func extractTraefikTOMLTargets(relPath string, data []byte) []DiscoveredTarget {
	kvs := parseTOMLStringAssignments(string(data))
	staticEntrypoints := map[string]model.ExposureClass{}
	routerEntrypoints := map[string][]string{}

	for _, kv := range kvs {
		secLower := strings.ToLower(kv.section)
		key := strings.ToLower(kv.key)
		if idx := strings.LastIndexByte(key, '.'); idx != -1 {
			key = key[idx+1:]
		}
		if key == "address" && strings.HasPrefix(secLower, "entrypoints.") {
			epName := strings.TrimPrefix(secLower, "entrypoints.")
			if epName != "" && !strings.Contains(epName, ".") {
				staticEntrypoints[epName] = classifyTraefikAddressExposure(kv.val)
			}
		}
		if key == "entrypoints" {
			if len(kv.listVal) > 0 {
				routerEntrypoints[secLower] = append(routerEntrypoints[secLower], kv.listVal...)
			} else if kv.val != "" {
				routerEntrypoints[secLower] = append(routerEntrypoints[secLower], kv.val)
			}
		}
	}

	var out []DiscoveredTarget
	for _, kv := range kvs {
		key := strings.ToLower(kv.key)
		if idx := strings.LastIndexByte(key, '.'); idx != -1 {
			key = key[idx+1:]
		}
		if key != "rule" && key != "match" {
			continue
		}
		secLower := strings.ToLower(kv.section)
		epNames := routerEntrypoints[secLower]
		for _, host := range extractTraefikHostsFromRule(kv.val) {
			if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "traefik", kv.line); valid {
				dt.DeclaredExposure = classifyTraefikRouterExposure(epNames, staticEntrypoints, host)
				out = append(out, dt)
			}
		}
	}
	return out
}

type tomlStringKV struct {
	section string
	key     string
	val     string
	listVal []string
	line    int
}

// parseTOMLStringAssignments parses TOML key = string / string-array assignments while respecting
// single/double/multiline strings, tracking table headers, and ignoring comments.
func parseTOMLStringAssignments(src string) []tomlStringKV {
	var out []tomlStringKV
	curSection := ""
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
		if src[i] == '#' {
			skipToEOL()
			continue
		}
		if src[i] == '[' {
			lineStart := i
			for i < n && src[i] != '\n' {
				i++
			}
			hdr := strings.TrimSpace(stripHashCommentOutsideQuotes(src[lineStart:i]))
			hdr = strings.Trim(hdr, "[] ")
			parts := strings.Split(hdr, ".")
			for idx, p := range parts {
				parts[idx] = strings.Trim(strings.TrimSpace(p), "\"'")
			}
			curSection = strings.Join(parts, ".")
			if i < n && src[i] == '\n' {
				i++
				line++
			}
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
		case src[i] == '[':
			i++ // consume '['
			var items []string
			for i < n && src[i] != ']' {
				switch src[i] {
				case '\n':
					line++
					i++
				case '#':
					for i < n && src[i] != '\n' {
						i++
					}
				case '"':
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
							items = append(items, sb.String())
							break
						}
						sb.WriteByte(src[i])
						i++
					}
				case '\'':
					i++
					valStart := i
					for i < n && src[i] != '\n' {
						if src[i] == '\'' {
							items = append(items, src[valStart:i])
							i++
							break
						}
						i++
					}
				default:
					i++
				}
			}
			if i < n && src[i] == ']' {
				i++
			}
			if len(items) > 0 {
				out = append(out, tomlStringKV{section: curSection, key: key, listVal: items, line: startLine})
			}
			skipToEOL()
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
					out = append(out, tomlStringKV{section: curSection, key: key, val: src[valStart:i], line: startLine})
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
					out = append(out, tomlStringKV{section: curSection, key: key, val: src[valStart:i], line: startLine})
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
					out = append(out, tomlStringKV{section: curSection, key: key, val: sb.String(), line: startLine})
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
					out = append(out, tomlStringKV{section: curSection, key: key, val: src[valStart:i], line: startLine})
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

const (
	k8sIngressNginxController = "k8s.io/ingress-nginx"
	k8sIngressALBController   = "ingress.k8s.aws/alb"
)

func extractK8sIngressTargets(relPath string, data []byte) []DiscoveredTarget {
	docs := parseDiscoverYAMLDocs(data)
	ingressClasses := make(map[string]string)
	classVisited := 0
	for _, doc := range docs {
		collectK8sIngressClasses(unwrapDiscoverYAML(doc), ingressClasses, 0, map[*yaml.Node]bool{}, &classVisited)
	}
	var out []DiscoveredTarget
	ingressVisited := 0
	for _, doc := range docs {
		extractK8sIngressNode(unwrapDiscoverYAML(doc), relPath, ingressClasses, &out, 0, map[*yaml.Node]bool{}, &ingressVisited)
	}
	return out
}

func collectK8sIngressClasses(root *yaml.Node, classes map[string]string, depth int, active map[*yaml.Node]bool, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	if visited != nil {
		*visited++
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
	if strings.EqualFold(kind, "List") || strings.EqualFold(kind, "IngressClassList") {
		if items := yamlMapVal(root, "items"); items != nil && items.Kind == yaml.SequenceNode {
			for _, item := range items.Content {
				collectK8sIngressClasses(item, classes, depth+1, active, visited)
				if visited != nil && *visited >= maxDiscoverYAMLNodes {
					break
				}
			}
		}
		return
	}
	if !strings.EqualFold(kind, "IngressClass") {
		return
	}
	meta := yamlMapVal(root, "metadata")
	name, ok := yamlPlainString(yamlMapVal(meta, "name"))
	if !ok || name == "" {
		return
	}
	spec := yamlMapVal(root, "spec")
	controller, _ := yamlPlainString(yamlMapVal(spec, "controller"))
	nameLower := strings.ToLower(name)
	ctrlLower := strings.ToLower(controller)
	if existing, exists := classes[nameLower]; exists && existing != ctrlLower {
		// Fail closed on conflicting same-file IngressClass definitions.
		classes[nameLower] = ""
		return
	}
	classes[nameLower] = ctrlLower
}

func extractK8sIngressNode(root *yaml.Node, relPath string, ingressClasses map[string]string, out *[]DiscoveredTarget, depth int, active map[*yaml.Node]bool, visited *int) {
	if depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverYAMLNodes) {
		return
	}
	if visited != nil {
		*visited++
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
	if strings.EqualFold(kind, "List") || strings.EqualFold(kind, "IngressList") {
		if items := yamlMapVal(root, "items"); items != nil && items.Kind == yaml.SequenceNode {
			for _, item := range items.Content {
				extractK8sIngressNode(item, relPath, ingressClasses, out, depth+1, active, visited)
				if visited != nil && *visited >= maxDiscoverYAMLNodes {
					break
				}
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

	ingressExp, ingressLayer := classifyK8sIngressExposure(root, spec, ingressClasses)
	resolveExp := func(host string) (model.ExposureClass, string) {
		if ingressExp != "" {
			return ingressExp, ingressLayer
		}
		if classifyHostExposure(host) == model.ExposurePrivate {
			return model.ExposurePrivate, ExposureLayerTransport
		}
		return model.ExposurePublic, ExposureLayerTransport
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
						dt.DeclaredExposure, dt.ExposureLayer = resolveExp(h)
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
					dt.DeclaredExposure, dt.ExposureLayer = resolveExp(h)
					*out = append(*out, dt)
				}
			}
		}
	}
}

func classifyK8sIngressExposure(root, spec *yaml.Node, ingressClasses map[string]string) (model.ExposureClass, string) {
	meta := yamlMapVal(root, "metadata")
	annotations := yamlMapVal(meta, "annotations")
	specClassName, _ := yamlPlainString(yamlMapVal(spec, "ingressClassName"))

	transportPrivate := false
	transportPublic := false
	albSchemeInternal := false
	httpACLPrivate := false
	classAnnotationPrivate := false
	classAnnotationName := ""

	if annotations != nil && annotations.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(annotations.Content); i += 2 {
			kNode := resolveDiscoverAlias(annotations.Content[i])
			vNode := resolveDiscoverAlias(annotations.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode {
				continue
			}
			val, ok := yamlScalarString(vNode)
			if !ok {
				continue
			}
			keyLower := strings.ToLower(strings.TrimSpace(kNode.Value))
			valLower := strings.ToLower(strings.TrimSpace(val))

			switch keyLower {
			case "alb.ingress.kubernetes.io/scheme":
				switch valLower {
				case "internal":
					albSchemeInternal = true
				case "internet-facing":
					transportPublic = true
				}
			case "service.beta.kubernetes.io/aws-load-balancer-scheme":
				switch valLower {
				case "internal":
					transportPrivate = true
				case "internet-facing":
					transportPublic = true
				}
			case "service.beta.kubernetes.io/aws-load-balancer-internal", "service.beta.kubernetes.io/azure-load-balancer-internal":
				switch valLower {
				case "true":
					transportPrivate = true
				case "false":
					transportPublic = true
				}
			case "networking.gke.io/load-balancer-type", "cloud.google.com/load-balancer-type":
				switch valLower {
				case "internal":
					transportPrivate = true
				case "external":
					transportPublic = true
				}
			case "kubernetes.io/ingress.class":
				classAnnotationName = valLower
				if hasPrivateIdentifierToken(valLower) {
					classAnnotationPrivate = true
				}
			case "nginx.ingress.kubernetes.io/whitelist-source-range":
				parts := strings.Split(val, ",")
				hasCIDR := false
				allPrivate := true
				for _, p := range parts {
					p = strings.TrimSpace(p)
					if p == "" {
						continue
					}
					hasCIDR = true
					if !isPrivateIPOrCIDR(p) {
						allPrivate = false
						break
					}
				}
				if hasCIDR && allPrivate {
					httpACLPrivate = true
				}
			}
		}
	}

	// Ignore alb.ingress.kubernetes.io/scheme: internal when an explicit non-ALB ingress
	// controller class is declared (e.g. nginx, haproxy, traefik, gce, or a same-file
	// IngressClass targeting a non-ALB controller) so dead ALB annotations cannot mask
	// public exposure.
	if albSchemeInternal && !hasExplicitNonALBIngressClass(specClassName, classAnnotationName, ingressClasses) {
		transportPrivate = true
	}

	// Explicit transport-layer LB annotations take precedence over ingressClassName / ingress.class heuristics
	// and prevent non-NGINX public cloud controllers (e.g. internet-facing ALB) from being masked by ignored NGINX ACLs.
	if transportPrivate {
		return model.ExposurePrivate, ExposureLayerTransport
	}
	if transportPublic {
		return model.ExposurePublic, ExposureLayerTransport
	}

	if hasPrivateIdentifierToken(specClassName) {
		return model.ExposurePrivate, ExposureLayerTransport
	}
	if classAnnotationPrivate {
		return model.ExposurePrivate, ExposureLayerTransport
	}
	if httpACLPrivate && isVerifiedK8sNGINXIngress(specClassName, classAnnotationName, ingressClasses) {
		return model.ExposurePrivate, ExposureLayerHTTPACL
	}
	return "", ExposureLayerTransport
}

func hasExplicitNonALBIngressClass(specClassName, classAnnotationName string, ingressClasses map[string]string) bool {
	if specClass := strings.ToLower(strings.TrimSpace(specClassName)); specClass != "" {
		if isExplicitNonALBIngressClass(specClass, ingressClasses) {
			return true
		}
	}
	if annotClass := strings.ToLower(strings.TrimSpace(classAnnotationName)); annotClass != "" {
		if isExplicitNonALBIngressClass(annotClass, ingressClasses) {
			return true
		}
	}
	return false
}

func isExplicitNonALBIngressClass(className string, ingressClasses map[string]string) bool {
	if controller, defined := ingressClasses[className]; defined {
		return controller != k8sIngressALBController
	}
	tokens := strings.FieldsFunc(className, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == '/'
	})
	for _, tok := range tokens {
		switch tok {
		case "nginx", "haproxy", "traefik", "gce", "gke", "kong", "istio", "envoy",
			"contour", "ambassador", "emissary", "gloo", "cilium", "caddy", "apisix", "bigip":
			return true
		}
	}
	return false
}

func isVerifiedK8sNGINXIngress(specClassName, classAnnotationName string, ingressClasses map[string]string) bool {
	specClass := strings.ToLower(strings.TrimSpace(specClassName))
	annotClass := strings.ToLower(strings.TrimSpace(classAnnotationName))
	if specClass == "" && annotClass == "" {
		return false
	}
	if specClass != "" && !isVerifiedK8sNGINXClass(specClass, ingressClasses) {
		return false
	}
	if annotClass != "" && !isVerifiedK8sNGINXClass(annotClass, ingressClasses) {
		return false
	}
	return true
}

func isVerifiedK8sNGINXClass(className string, ingressClasses map[string]string) bool {
	if controller, defined := ingressClasses[className]; defined {
		return controller == k8sIngressNginxController
	}
	return className == "nginx" || className == "ingress-nginx"
}

// --- 6. Terraform extractor (gotreesitter/grammars/hcl) ---

type tfDiscoverFile struct {
	relPath string
	data    []byte
}

type hclStringLiteral struct {
	val  string
	line int
}

type parsedTFResource struct {
	relPath string
	data    []byte
	resType string
	resName string
	body    *gotreesitter.Node
}

func extractTerraformTargets(relPath string, data []byte) []DiscoveredTarget {
	return extractTerraformModuleTargets([]tfDiscoverFile{{relPath: relPath, data: data}})
}

func extractTerraformModuleTargets(files []tfDiscoverFile) []DiscoveredTarget {
	lang := tshcl.Language()
	parser := gotreesitter.NewParser(lang)

	var resources []parsedTFResource
	resourceExposure := make(map[string]model.ExposureClass)
	listenerLBRefs := make(map[string][]string)

	for _, f := range files {
		tree, err := parser.Parse(f.data)
		if err != nil || tree == nil || tree.RootNode() == nil {
			continue
		}
		for _, blk := range discoverHCLTopBlocks(tree.RootNode(), lang) {
			blkType, labels, body := discoverHCLBlockHeader(blk, lang, f.data)
			if blkType != "resource" || len(labels) < 2 || body == nil {
				continue
			}
			res := parsedTFResource{
				relPath: f.relPath,
				data:    f.data,
				resType: labels[0],
				resName: labels[1],
				body:    body,
			}
			resources = append(resources, res)
			resKey := res.resType + "." + res.resName

			switch res.resType {
			case "aws_lb", "aws_alb", "aws_elb":
				if isInternal, found := discoverHCLInternalAttr(body, lang, f.data); found && isInternal {
					resourceExposure[resKey] = model.ExposurePrivate
				} else {
					resourceExposure[resKey] = model.ExposurePublic
				}
			case "aws_route53_zone":
				if len(discoverHCLChildBlocks(body, lang, f.data, "vpc")) > 0 {
					resourceExposure[resKey] = model.ExposurePrivate
				} else {
					resourceExposure[resKey] = model.ExposurePublic
				}
			case "google_dns_managed_zone":
				exp := model.ExposurePublic
				for _, vis := range discoverHCLAttrStrings(body, lang, f.data, "visibility") {
					if strings.EqualFold(strings.TrimSpace(vis.val), "private") {
						exp = model.ExposurePrivate
						break
					}
				}
				resourceExposure[resKey] = exp
			case "aws_lb_listener", "aws_alb_listener":
				listenerLBRefs[resKey] = discoverHCLAttrResourceRefs(body, lang, f.data, "load_balancer_arn")
			}
		}
	}

	// Propagate load balancer exposure to listener resources.
	for listenerKey, refs := range listenerLBRefs {
		if exp := resolveReferencedExposure(refs, resourceExposure); exp != "" {
			resourceExposure[listenerKey] = exp
		}
	}

	var out []DiscoveredTarget
	for _, res := range resources {
		body := res.body
		data := res.data
		var found []hclStringLiteral
		var explicitExp model.ExposureClass

		switch res.resType {
		case "aws_route53_record", "google_dns_record_set":
			if isNonHostHCLDNSRecord(body, lang, data) {
				continue
			}
			found = append(found, discoverHCLAttrStrings(body, lang, data, "name")...)
			explicitExp = resolveTerraformRecordExposure(body, lang, data, resourceExposure)
		case "aws_lb", "aws_alb", "aws_elb":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "dns_name")...)
			found = append(found, discoverHCLAttrStrings(body, lang, data, "domain_name")...)
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_name")...)
			explicitExp = resourceExposure[res.resType+"."+res.resName]
		case "aws_lb_listener_rule", "aws_alb_listener_rule":
			for _, condBody := range discoverHCLChildBlocks(body, lang, data, "condition") {
				for _, hhBody := range discoverHCLChildBlocks(condBody, lang, data, "host_header") {
					found = append(found, discoverHCLAttrStrings(hhBody, lang, data, "values")...)
				}
			}
			if isInternal, hasBool := discoverHCLInternalAttr(body, lang, data); hasBool {
				if isInternal {
					explicitExp = model.ExposurePrivate
				} else {
					explicitExp = model.ExposurePublic
				}
			} else {
				refs := discoverHCLAttrResourceRefs(body, lang, data, "listener_arn")
				explicitExp = resolveReferencedExposure(refs, resourceExposure)
			}
		case "aws_cloudfront_distribution":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "aliases")...)
			explicitExp = model.ExposurePublic
		case "aws_api_gateway_domain_name", "aws_apigatewayv2_domain_name":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "domain_name")...)
			explicitExp = resolveTerraformAPIGWExposure(body, lang, data)
		case "azurerm_cdn_frontdoor_custom_domain":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_name")...)
			explicitExp = model.ExposurePublic
		case "azurerm_application_gateway":
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_name")...)
			found = append(found, discoverHCLAttrStrings(body, lang, data, "host_names")...)
			for _, listenerBody := range discoverHCLChildBlocks(body, lang, data, "http_listener") {
				found = append(found, discoverHCLAttrStrings(listenerBody, lang, data, "host_name")...)
				found = append(found, discoverHCLAttrStrings(listenerBody, lang, data, "host_names")...)
			}
			explicitExp = resolveTerraformAzureAppGWExposure(body, lang, data)
		case "google_compute_managed_ssl_certificate":
			for _, managedBody := range discoverHCLChildBlocks(body, lang, data, "managed") {
				found = append(found, discoverHCLAttrStrings(managedBody, lang, data, "domains")...)
			}
			if isInternal, hasBool := discoverHCLInternalAttr(body, lang, data); hasBool {
				if isInternal {
					explicitExp = model.ExposurePrivate
				} else {
					explicitExp = model.ExposurePublic
				}
			}
		}

		for _, item := range found {
			if dt, valid := buildDiscoveredTarget(TargetTLS, item.val, "443", res.relPath, "terraform", item.line); valid {
				if explicitExp != "" {
					dt.DeclaredExposure = explicitExp
				} else {
					dt.DeclaredExposure = classifyHostExposure(item.val)
				}
				out = append(out, dt)
			}
		}
	}
	return out
}

func resolveTerraformRecordExposure(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, resourceExposure map[string]model.ExposureClass) model.ExposureClass {
	if isInternal, found := discoverHCLInternalAttr(body, lang, src); found {
		if isInternal {
			return model.ExposurePrivate
		}
		return model.ExposurePublic
	}
	var refs []string
	refs = append(refs, discoverHCLAttrResourceRefs(body, lang, src, "records")...)
	refs = append(refs, discoverHCLAttrResourceRefs(body, lang, src, "rrdatas")...)
	refs = append(refs, discoverHCLAttrResourceRefs(body, lang, src, "zone_id")...)
	refs = append(refs, discoverHCLAttrResourceRefs(body, lang, src, "managed_zone")...)
	for _, aliasBody := range discoverHCLChildBlocks(body, lang, src, "alias") {
		refs = append(refs, discoverHCLAttrResourceRefs(aliasBody, lang, src, "name")...)
	}
	return resolveReferencedExposure(refs, resourceExposure)
}

func resolveTerraformAPIGWExposure(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) model.ExposureClass {
	if isInternal, found := discoverHCLInternalAttr(body, lang, src); found {
		if isInternal {
			return model.ExposurePrivate
		}
		return model.ExposurePublic
	}
	epBlocks := discoverHCLChildBlocks(body, lang, src, "endpoint_configuration")
	if len(epBlocks) > 0 {
		hasType := false
		allPrivate := true
		for _, epBody := range epBlocks {
			for _, t := range discoverHCLAttrStrings(epBody, lang, src, "types") {
				hasType = true
				if !strings.EqualFold(strings.TrimSpace(t.val), "PRIVATE") {
					allPrivate = false
				}
			}
		}
		if hasType && allPrivate {
			return model.ExposurePrivate
		}
	}
	return model.ExposurePublic
}

func resolveTerraformAzureAppGWExposure(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) model.ExposureClass {
	if isInternal, found := discoverHCLInternalAttr(body, lang, src); found {
		if isInternal {
			return model.ExposurePrivate
		}
		return model.ExposurePublic
	}
	feBlocks := discoverHCLChildBlocks(body, lang, src, "frontend_ip_configuration")
	if len(feBlocks) > 0 {
		hasPrivate := false
		hasPublic := false
		for _, feBody := range feBlocks {
			if hasHCLAttr(feBody, lang, src, "public_ip_address_id") {
				hasPublic = true
			}
			if hasHCLAttr(feBody, lang, src, "private_ip_address") || hasHCLAttr(feBody, lang, src, "private_ip_address_allocation") {
				hasPrivate = true
			}
		}
		if hasPrivate && !hasPublic {
			return model.ExposurePrivate
		}
	}
	return model.ExposurePublic
}

func resolveReferencedExposure(refs []string, resourceExposure map[string]model.ExposureClass) model.ExposureClass {
	var best model.ExposureClass
	for _, ref := range refs {
		exp, ok := resourceExposure[ref]
		if !ok || exp == "" {
			continue
		}
		if best == "" || exposureStrictnessRank(exp) > exposureStrictnessRank(best) {
			best = exp
		}
	}
	return best
}

func hasHCLAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, wantAttr string) bool {
	if body == nil {
		return false
	}
	for i := 0; i < body.ChildCount(); i++ {
		ch := body.Child(i)
		if ch.Type(lang) != "attribute" {
			continue
		}
		for j := 0; j < ch.ChildCount(); j++ {
			part := ch.Child(j)
			if part.Type(lang) == "identifier" {
				if strings.TrimSpace(part.Text(src)) == wantAttr {
					return true
				}
				break
			}
		}
	}
	return false
}

func discoverHCLInternalAttr(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	if body == nil {
		return false, false
	}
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
		if attrName != "internal" || exprNode == nil {
			continue
		}
		if v, ok := extractHCLExprBool(exprNode, lang, src); ok {
			return v, true
		}
	}
	return false, false
}

func extractHCLExprBool(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte) (bool, bool) {
	for n != nil && n.Type(lang) == "expression" && n.NamedChildCount() == 1 {
		n = n.NamedChild(0)
	}
	if n == nil || n.HasError() {
		return false, false
	}
	switch n.Type(lang) {
	case "literal_value", "bool_lit":
		switch strings.ToLower(strings.TrimSpace(n.Text(src))) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "string_lit" {
			if s, ok := discoverHCLStringLit(n.NamedChild(0), lang, src); ok {
				switch strings.ToLower(strings.TrimSpace(s)) {
				case "true":
					return true, true
				case "false":
					return false, true
				}
			}
		}
	case "string_lit":
		if s, ok := discoverHCLStringLit(n, lang, src); ok {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "true":
				return true, true
			case "false":
				return false, true
			}
		}
	case "template_expr":
		if n.NamedChildCount() == 1 && n.NamedChild(0).Type(lang) == "quoted_template" {
			if s, ok := discoverHCLStringLit(n.NamedChild(0), lang, src); ok {
				switch strings.ToLower(strings.TrimSpace(s)) {
				case "true":
					return true, true
				case "false":
					return false, true
				}
			}
		}
	}
	return false, false
}

func discoverHCLAttrResourceRefs(body *gotreesitter.Node, lang *gotreesitter.Language, src []byte, wantAttr string) []string {
	if body == nil {
		return nil
	}
	var refs []string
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
			collectHCLExprResourceRefs(exprNode, lang, src, &refs)
		}
	}
	return refs
}

func collectHCLExprResourceRefs(n *gotreesitter.Node, lang *gotreesitter.Language, src []byte, out *[]string) {
	if n == nil || n.HasError() {
		return
	}
	t := n.Type(lang)
	switch t {
	case "comment", "template_literal", "heredoc_template":
		return
	case "expression":
		if ref, ok := parseHCLResourceRefPrefix(n.Text(src)); ok {
			*out = append(*out, ref)
			return
		}
	}
	for i := 0; i < n.ChildCount(); i++ {
		collectHCLExprResourceRefs(n.Child(i), lang, src, out)
	}
}

func parseHCLResourceRefPrefix(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.ContainsAny(s, "\"'` \t\r\n(){}#,") {
		return "", false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return "", false
	}
	resType := parts[0]
	resName := parts[1]
	if bracket := strings.IndexByte(resName, '['); bracket != -1 {
		resName = resName[:bracket]
	}
	if !isHCLIdentifier(resType) || !isHCLIdentifier(resName) {
		return "", false
	}
	return resType + "." + resName, true
}

func isHCLIdentifier(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		if i == 0 {
			if !isLetter {
				return false
			}
			continue
		}
		isDigit := c >= '0' && c <= '9'
		if !isLetter && !isDigit && c != '-' {
			return false
		}
	}
	return true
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

		type cfnResourceEntry struct {
			logicalID string
			resType   string
			props     *yaml.Node
		}
		var entries []cfnResourceEntry
		resourceExposure := make(map[string]model.ExposureClass)
		listenerLBRefs := make(map[string][]string)

		for i := 0; i+1 < len(resNode.Content); i += 2 {
			idNode := resolveDiscoverAlias(resNode.Content[i])
			resBody := resolveDiscoverAlias(resNode.Content[i+1])
			if idNode == nil || idNode.Kind != yaml.ScalarNode || resBody == nil || resBody.Kind != yaml.MappingNode {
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
			logicalID := strings.TrimSpace(idNode.Value)
			resTypeLower := strings.ToLower(resType)
			entries = append(entries, cfnResourceEntry{
				logicalID: logicalID,
				resType:   resTypeLower,
				props:     props,
			})

			switch resTypeLower {
			case "aws::elasticloadbalancingv2::loadbalancer", "aws::elasticloadbalancing::loadbalancer":
				exp := model.ExposurePublic
				if scheme, hasScheme := yamlPlainString(yamlMapVal(props, "Scheme")); hasScheme {
					if strings.EqualFold(scheme, "internal") {
						exp = model.ExposurePrivate
					}
				}
				resourceExposure[logicalID] = exp
			case "aws::route53::hostedzone":
				vpcs := yamlMapVal(props, "VPCs")
				if vpcs != nil && vpcs.Kind == yaml.SequenceNode && len(vpcs.Content) > 0 {
					resourceExposure[logicalID] = model.ExposurePrivate
				} else {
					resourceExposure[logicalID] = model.ExposurePublic
				}
			case "aws::elasticloadbalancingv2::listener":
				visited := 0
				listenerLBRefs[logicalID] = cfnReferencedLogicalIDs(yamlMapVal(props, "LoadBalancerArn"), 0, map[*yaml.Node]bool{}, &visited)
			}
		}

		for listenerID, refs := range listenerLBRefs {
			if exp := resolveReferencedExposure(refs, resourceExposure); exp != "" {
				resourceExposure[listenerID] = exp
			}
		}

		for _, entry := range entries {
			props := entry.props
			switch entry.resType {
			case "aws::elasticloadbalancingv2::loadbalancer", "aws::elasticloadbalancing::loadbalancer":
				exp := resourceExposure[entry.logicalID]
				for _, key := range []string{"DNSName", "DomainName"} {
					domNode := yamlMapVal(props, key)
					if host, ok := yamlPlainString(domNode); ok {
						if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", domNode.Line); valid {
							dt.DeclaredExposure = exp
							out = append(out, dt)
						}
					}
				}
			case "aws::elasticloadbalancingv2::listenerrule":
				exp := resolveCFNSchemeOrRefExposure(props, []string{"ListenerArn"}, resourceExposure)
				conds := yamlMapVal(props, "Conditions")
				if conds != nil && conds.Kind == yaml.SequenceNode {
					for _, cond := range conds.Content {
						cMap := resolveDiscoverAlias(cond)
						if cMap == nil || cMap.Kind != yaml.MappingNode {
							continue
						}
						field, _ := yamlPlainString(yamlMapVal(cMap, "Field"))
						if !strings.EqualFold(field, "host-header") {
							continue
						}
						var valNodes []*yaml.Node
						if vals := yamlMapVal(cMap, "Values"); vals != nil && vals.Kind == yaml.SequenceNode {
							valNodes = append(valNodes, vals.Content...)
						}
						if hhCfg := yamlMapVal(cMap, "HostHeaderConfig"); hhCfg != nil && hhCfg.Kind == yaml.MappingNode {
							if vals := yamlMapVal(hhCfg, "Values"); vals != nil && vals.Kind == yaml.SequenceNode {
								valNodes = append(valNodes, vals.Content...)
							}
						}
						for _, vNode := range valNodes {
							if host, ok := yamlPlainString(vNode); ok {
								if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", vNode.Line); valid {
									if exp != "" {
										dt.DeclaredExposure = exp
									} else {
										dt.DeclaredExposure = classifyHostExposure(host)
									}
									out = append(out, dt)
								}
							}
						}
					}
				}
			case "aws::route53::recordset":
				if recType, hasType := yamlPlainString(yamlMapVal(props, "Type")); hasType {
					if nonHostDNSRecordTypes[strings.ToUpper(recType)] {
						continue
					}
				}
				nameNode := yamlMapVal(props, "Name")
				if host, ok := yamlPlainString(nameNode); ok {
					if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", nameNode.Line); valid {
						if exp := resolveCFNSchemeOrRefExposure(props, []string{"AliasTarget", "ResourceRecords", "HostedZoneId"}, resourceExposure); exp != "" {
							dt.DeclaredExposure = exp
						} else {
							dt.DeclaredExposure = classifyHostExposure(host)
						}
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
								dt.DeclaredExposure = model.ExposurePublic
								out = append(out, dt)
							}
						}
					}
				}
			case "aws::apigateway::domainname", "aws::apigatewayv2::domainname":
				domNode := yamlMapVal(props, "DomainName")
				if host, ok := yamlPlainString(domNode); ok {
					if dt, valid := buildDiscoveredTarget(TargetTLS, host, "443", relPath, "cloudformation", domNode.Line); valid {
						dt.DeclaredExposure = resolveCFNAPIGWExposure(props)
						out = append(out, dt)
					}
				}
			}
		}
	}
	return out
}

func resolveCFNSchemeOrRefExposure(props *yaml.Node, refKeys []string, resourceExposure map[string]model.ExposureClass) model.ExposureClass {
	if scheme, hasScheme := yamlPlainString(yamlMapVal(props, "Scheme")); hasScheme {
		switch strings.ToLower(scheme) {
		case "internal":
			return model.ExposurePrivate
		case "internet-facing":
			return model.ExposurePublic
		}
	}
	var refs []string
	visited := 0
	for _, key := range refKeys {
		if sub := yamlMapVal(props, key); sub != nil {
			refs = append(refs, cfnReferencedLogicalIDs(sub, 0, map[*yaml.Node]bool{}, &visited)...)
		}
	}
	return resolveReferencedExposure(refs, resourceExposure)
}

func resolveCFNAPIGWExposure(props *yaml.Node) model.ExposureClass {
	epCfg := yamlMapVal(props, "EndpointConfiguration")
	typesNode := yamlMapVal(epCfg, "Types")
	if typesNode != nil && typesNode.Kind == yaml.SequenceNode && len(typesNode.Content) > 0 {
		allPrivate := true
		hasType := false
		for _, item := range typesNode.Content {
			if t, ok := yamlPlainString(item); ok && t != "" {
				hasType = true
				if !strings.EqualFold(t, "PRIVATE") {
					allPrivate = false
				}
			}
		}
		if hasType && allPrivate {
			return model.ExposurePrivate
		}
	}
	return model.ExposurePublic
}

func cfnReferencedLogicalIDs(node *yaml.Node, depth int, active map[*yaml.Node]bool, visited *int) []string {
	if node == nil || depth > maxDiscoverYAMLDepth || (visited != nil && *visited >= maxDiscoverCFNRefVisits) {
		return nil
	}
	if visited != nil {
		*visited++
	}
	node = resolveDiscoverAlias(node)
	if node == nil || active[node] {
		return nil
	}
	active[node] = true
	defer delete(active, node)

	var refs []string
	tagLower := strings.ToLower(strings.TrimSpace(node.Tag))
	switch tagLower {
	case "!ref":
		if node.Kind == yaml.ScalarNode {
			if id := strings.TrimSpace(node.Value); id != "" {
				refs = append(refs, id)
			}
		}
	case "!getatt":
		switch node.Kind {
		case yaml.ScalarNode:
			if id, _, ok := strings.Cut(strings.TrimSpace(node.Value), "."); ok && id != "" {
				refs = append(refs, strings.TrimSpace(id))
			}
		case yaml.SequenceNode:
			if len(node.Content) > 0 {
				if id, ok := yamlPlainString(node.Content[0]); ok && id != "" {
					refs = append(refs, id)
				}
			}
		default:
		}
	case "!sub":
		if node.Kind == yaml.ScalarNode {
			refs = append(refs, extractCFNSubRefs(node.Value)...)
		} else if node.Kind == yaml.SequenceNode && len(node.Content) > 0 {
			if tmpl, ok := yamlPlainString(node.Content[0]); ok {
				refs = append(refs, extractCFNSubRefs(tmpl)...)
			}
		}
	}

	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			k := resolveDiscoverAlias(node.Content[i])
			v := resolveDiscoverAlias(node.Content[i+1])
			if k != nil && k.Kind == yaml.ScalarNode {
				switch strings.TrimSpace(k.Value) {
				case "Ref":
					if id, ok := yamlPlainString(v); ok && id != "" {
						refs = append(refs, id)
						continue
					}
				case "Fn::GetAtt":
					if v != nil {
						switch v.Kind {
						case yaml.ScalarNode:
							if id, _, ok := strings.Cut(strings.TrimSpace(v.Value), "."); ok && id != "" {
								refs = append(refs, strings.TrimSpace(id))
								continue
							}
						case yaml.SequenceNode:
							if len(v.Content) > 0 {
								if id, ok := yamlPlainString(v.Content[0]); ok && id != "" {
									refs = append(refs, id)
									continue
								}
							}
						default:
						}
					}
				case "Fn::Sub":
					if v != nil {
						if v.Kind == yaml.ScalarNode {
							refs = append(refs, extractCFNSubRefs(v.Value)...)
						} else if v.Kind == yaml.SequenceNode && len(v.Content) > 0 {
							if tmpl, ok := yamlPlainString(v.Content[0]); ok {
								refs = append(refs, extractCFNSubRefs(tmpl)...)
							}
						}
					}
				}
			}
			refs = append(refs, cfnReferencedLogicalIDs(v, depth+1, active, visited)...)
			if visited != nil && *visited >= maxDiscoverCFNRefVisits {
				break
			}
		}
	case yaml.SequenceNode:
		for _, item := range node.Content {
			refs = append(refs, cfnReferencedLogicalIDs(item, depth+1, active, visited)...)
			if visited != nil && *visited >= maxDiscoverCFNRefVisits {
				break
			}
		}
	default:
	}
	return refs
}

func extractCFNSubRefs(tmpl string) []string {
	var refs []string
	for i := 0; i < len(tmpl); {
		idx := strings.Index(tmpl[i:], "${")
		if idx == -1 {
			break
		}
		start := i + idx + 2
		end := strings.IndexByte(tmpl[start:], '}')
		if end == -1 {
			break
		}
		expr := strings.TrimSpace(tmpl[start : start+end])
		if expr != "" && !strings.HasPrefix(expr, "!") {
			if id, _, hasDot := strings.Cut(expr, "."); hasDot {
				expr = id
			}
			if expr != "" && !strings.HasPrefix(expr, "AWS::") {
				refs = append(refs, expr)
			}
		}
		i = start + end + 1
	}
	return refs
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
				dt.DeclaredExposure = classifyHostExposure(curHostName)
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
				dt.DeclaredExposure = classifyHostExposure(host)
				out = append(out, dt)
			}
			continue
		}
		for _, p := range serverPorts {
			if dt, valid := buildDiscoveredTarget(TargetSSH, host, p, relPath, "ssh", entry.line); valid {
				dt.DeclaredExposure = classifyHostExposure(host)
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
