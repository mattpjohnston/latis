package scanner

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const maxProxyYAMLDepth = 64

// haproxyEntry represents a single parsed directive inside an HAProxy config section.
type haproxyEntry struct {
	BlockID   int
	Section   string
	Directive string
	Args      []string
	Line      int
}

// haproxyConfig holds the structured representation of an HAProxy configuration file.
type haproxyConfig struct {
	Entries     []haproxyEntry
	HasSections bool
}

// envoyTLSParams represents TLS protocol and ECDH curve parameters extracted from
// Envoy YAML/JSON or Kubernetes Envoy/Gateway configuration nodes.
type envoyTLSParams struct {
	MinProtocolVersion string
	MinProtocolLine    int
	MinProtocolKeyLine int
	ECDHCurves         []string
	ECDHCurvesLine     int
	ECDHCurvesKeyLine  int
}

// traefikTLSOptions represents a Traefik TLS option profile extracted from
// Traefik dynamic YAML, Kubernetes TLSOption CRDs, or Traefik TOML configs.
type traefikTLSOptions struct {
	Profile              string
	MinVersion           string
	MinVersionLine       int
	MinVersionKeyLine    int
	CurvePreferences     []string
	CurvePreferencesLine int
	CurveKeyLine         int
}

func isHAProxySectionKeyword(tok string) bool {
	switch strings.ToLower(tok) {
	case "global", "defaults", "frontend", "listen", "backend",
		"resolvers", "peers", "mailers", "ring", "cache",
		"userlist", "program", "crt-store", "traces", "fcgi-app",
		"http-errors", "log-forward", "log-profile", "acme":
		return true
	default:
		return false
	}
}

func isHAProxyConfig(relPath string, data []byte) bool {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext == ".haproxy" || strings.Contains(base, "haproxy") {
		return true
	}
	if ext != ".cfg" {
		return false
	}
	return hasHAProxyMarkers(data)
}

func hasHAProxyMarkers(data []byte) bool {
	src := string(stripUTF8BOM(data))
	for _, rawLine := range strings.Split(src, "\n") {
		tokens, ok := tokenizeHAProxyLine(rawLine)
		if !ok || len(tokens) == 0 {
			continue
		}
		first := strings.ToLower(tokens[0])
		switch first {
		case "global", "defaults", "frontend", "listen", "backend",
			"bind", "ssl-default-bind-options", "ssl-default-server-options",
			"ssl-default-bind-curves", "ssl-default-server-curves":
			return true
		}
	}
	return false
}

// parseHAProxyConfig tokenizes HAProxy configuration syntax with quote-aware comment
// stripping, section tracking, and 1-based line numbers.
// It returns ok=false on syntax errors such as unclosed quotes; valid entries on other
// lines are still returned so weak findings survive syntax errors while positive posture
// is withheld.
func parseHAProxyConfig(data []byte) (haproxyConfig, bool) {
	src := string(stripUTF8BOM(data))
	lines := strings.Split(src, "\n")

	var cfg haproxyConfig
	section := ""
	blockID := 0
	parseOK := true

	for i := 0; i < len(lines); i++ {
		startLine := i + 1
		combined := strings.TrimSuffix(lines[i], "\r")

		// Join explicit backslash line continuations that occur outside quotes and comments.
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
			section = first
			blockID++
			cfg.HasSections = true
			continue
		}

		cfg.Entries = append(cfg.Entries, haproxyEntry{
			BlockID:   blockID,
			Section:   section,
			Directive: first,
			Args:      tokens[1:],
			Line:      startLine,
		})
	}

	return cfg, parseOK
}

// hasHAProxyLineContinuation reports whether line ends with an unescaped, unquoted
// backslash before any comment.
func hasHAProxyLineContinuation(line string) bool {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '#':
			return false
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '\\':
			if i == len(line)-1 {
				return true
			}
			escaped = true
		}
	}
	return false
}

// tokenizeHAProxyLine splits a single HAProxy config line into tokens, stripping `#`
// comments outside quotes and unquoting single- and double-quoted strings.
// Returns ok=false if the line has an unclosed quote or dangling escape inside quotes.
func tokenizeHAProxyLine(line string) ([]string, bool) {
	var tokens []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(line); i++ {
		c := line[i]
		if inSingle {
			if c == '\'' {
				inSingle = false
				continue
			}
			cur.WriteByte(c)
			continue
		}
		if inDouble {
			if c == '\\' {
				if i+1 >= len(line) {
					return nil, false
				}
				i++
				cur.WriteByte(line[i])
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			cur.WriteByte(c)
			continue
		}

		switch c {
		case '#':
			if inToken {
				tokens = append(tokens, cur.String())
			}
			return tokens, true
		case ' ', '\t', '\r':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		case '\'':
			inSingle = true
			inToken = true
		case '"':
			inDouble = true
			inToken = true
		case '\\':
			inToken = true
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			} else {
				cur.WriteByte(c)
			}
		default:
			inToken = true
			cur.WriteByte(c)
		}
	}

	if inSingle || inDouble {
		return nil, false
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens, true
}

func isValidHAProxySection(directive, section string) bool {
	switch directive {
	case "ssl-default-bind-options", "ssl-default-server-options",
		"ssl-default-bind-curves", "ssl-default-server-curves":
		return section == "global" || section == ""
	case "bind":
		return section == "frontend" || section == "listen" || section == ""
	case "default-server", "server":
		return section == "backend" || section == "listen" || section == "defaults" || section == ""
	default:
		return false
	}
}

func isHAProxyLegacyTLSVersion(ver string) bool {
	switch strings.ToLower(strings.TrimSpace(ver)) {
	case "sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2":
		return true
	default:
		return false
	}
}

func scanHAProxyConfig(relPath string, data []byte, exempts *fileExemptionCache, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	cfg, parseOK := parseHAProxyConfig(data)

	// Pre-scan blocks for explicit TLS 1.3 downgrades (e.g. ssl-max-ver < TLSv1.3,
	// no-tlsv13, force-tlsv12) so a sibling ssl-min-ver TLSv1.3 in the same block
	// cannot grant positive TLS 1.3 posture.
	blockHasTLSDowngrade := map[int]bool{}
	for _, entry := range cfg.Entries {
		switch entry.Directive {
		case "ssl-default-bind-options", "ssl-default-server-options", "bind", "default-server", "server":
			for i := 0; i < len(entry.Args); i++ {
				opt := strings.ToLower(entry.Args[i])
				switch opt {
				case "ssl-max-ver":
					if i+1 < len(entry.Args) {
						i++
						if isHAProxyLegacyTLSVersion(entry.Args[i]) {
							blockHasTLSDowngrade[entry.BlockID] = true
						}
					}
				case "no-tlsv13", "force-tlsv12", "force-tlsv11", "force-tlsv10", "force-sslv3":
					blockHasTLSDowngrade[entry.BlockID] = true
				}
			}
		}
	}

	for _, entry := range cfg.Entries {
		validCtx := parseOK && isValidHAProxySection(entry.Directive, entry.Section)

		switch entry.Directive {
		case "ssl-default-bind-options", "ssl-default-server-options", "bind", "default-server", "server":
			var (
				tls13Ver     string
				legacyTokens []string
				curvesList   []string
			)
			for i := 0; i < len(entry.Args); i++ {
				opt := strings.ToLower(entry.Args[i])
				switch opt {
				case "ssl-min-ver":
					if i+1 < len(entry.Args) {
						i++
						ver := strings.TrimSpace(entry.Args[i])
						switch {
						case strings.EqualFold(ver, "TLSv1.3"):
							tls13Ver = ver
						case isHAProxyLegacyTLSVersion(ver):
							legacyTokens = append(legacyTokens, "ssl-min-ver "+ver)
						}
					}
				case "ssl-max-ver":
					if i+1 < len(entry.Args) {
						i++
						ver := strings.TrimSpace(entry.Args[i])
						if isHAProxyLegacyTLSVersion(ver) {
							legacyTokens = append(legacyTokens, "ssl-max-ver "+ver)
						}
					}
				case "no-tlsv13", "force-tlsv12", "force-tlsv11", "force-tlsv10", "force-sslv3":
					legacyTokens = append(legacyTokens, entry.Args[i])
				case "curves":
					if i+1 < len(entry.Args) {
						i++
						if c := strings.TrimSpace(entry.Args[i]); c != "" {
							curvesList = append(curvesList, c)
						}
					}
				}
			}

			if len(legacyTokens) > 0 {
				val := strings.Join(legacyTokens, " ")
				exempt, exemptNote := exempts.lookup(entry.Line)
				fp.TLS.HasLegacyTLS = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("proto:%s:%d:haproxy-tls", relPath, entry.Line),
						Name:      "HAProxy TLS (" + val + ")",
						AssetType: "protocol",
						File:      relPath,
						Line:      entry.Line,
						Posture:   model.PostureQuantumVulnerable,
						Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
					})
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "haproxy-tls:"+val),
					RuleID:      policy.RuleTLSVersion,
					File:        relPath,
					Line:        entry.Line,
					Message:     fmt.Sprintf("HAProxy TLS configuration permits classical TLS < 1.3: %s", val),
					Remediation: "Configure `ssl-min-ver TLSv1.3` (and remove `no-tlsv13`/`force-tlsv12`/`ssl-max-ver` < TLSv1.3) on HAProxy >= 3.2 with OpenSSL >= 3.5.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if tls13Ver != "" && validCtx && !blockHasTLSDowngrade[entry.BlockID] {
				fp.TLS.HasTLS13 = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("proto:%s:%d:haproxy-tls", relPath, entry.Line),
						Name:      "HAProxy TLS (" + tls13Ver + ")",
						AssetType: "protocol",
						File:      relPath,
						Line:      entry.Line,
						Posture:   model.PosturePQCReady,
						Protocol:  &model.ProtocolDetails{Type: "tls", Version: tls13Ver},
					})
				}
			}

			for _, curves := range curvesList {
				inspectHAProxyCurves(relPath, entry.Line, curves, validCtx, exempts, isTest, fp, assets)
			}

		case "ssl-default-bind-curves", "ssl-default-server-curves":
			if len(entry.Args) == 0 {
				continue
			}
			val := strings.TrimSpace(strings.Join(entry.Args, ":"))
			if val == "" {
				continue
			}
			inspectHAProxyCurves(relPath, entry.Line, val, validCtx, exempts, isTest, fp, assets)
		}
	}
}

func inspectHAProxyCurves(relPath string, lineNo int, val string, allowPositive bool, exempts *fileExemptionCache, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	if isPQCTLSGroup(val) {
		if allowPositive {
			fp.TLS.HasHybridKEX = true
			fp.Needs |= model.NeedOpenSSL35
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:           fmt.Sprintf("alg:%s:%d:haproxy-kex", relPath, lineNo),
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
		return
	}

	exempt, exemptNote := exempts.lookup(lineNo)
	fp.TLS.HasClassicalOnlyKEX = true
	if assets != nil {
		*assets = append(*assets, model.Asset{
			BomRef:    fmt.Sprintf("alg:%s:%d:haproxy-kex", relPath, lineNo),
			Name:      val,
			AssetType: "algorithm",
			Primitive: "key-agree",
			File:      relPath,
			Line:      lineNo,
			Posture:   model.PostureQuantumVulnerable,
		})
	}
	fp.Findings = append(fp.Findings, model.Finding{
		Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "haproxy-curves:"+val),
		RuleID:      policy.RuleTLSKEX,
		File:        relPath,
		Line:        lineNo,
		Message:     fmt.Sprintf("HAProxy TLS curve list restricts KEX to classical-only groups (suppresses PQC defaults): %s", val),
		Remediation: "Configure `X25519MLKEM768:SecP384r1MLKEM1024` (with HAProxy >= 3.2 and OpenSSL >= 3.5).",
		Severity:    model.SeverityError,
		Posture:     model.PostureQuantumVulnerable,
		Exempted:    exempt,
		ExemptNote:  exemptNote,
		IsTest:      isTest,
	})
}

// --- Envoy structured TLS scanner (YAML & JSON via yaml.v3) ---

func isEnvoyJSONContent(content string) bool {
	return strings.Contains(content, "common_tls_context") ||
		strings.Contains(content, "commonTlsContext") ||
		strings.Contains(content, "tls_params") ||
		strings.Contains(content, "tlsParams") ||
		strings.Contains(content, "tls_minimum_protocol_version") ||
		strings.Contains(content, "tlsMinimumProtocolVersion") ||
		strings.Contains(content, "minimumProtocolVersion") ||
		strings.Contains(content, "ecdh_curves") ||
		strings.Contains(content, "ecdhCurves")
}

func scanEnvoyJSON(relPath string, data []byte, origLines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if !json.Valid(data) {
		return
	}
	docs, err := parseYAMLDocuments(data)
	if err != nil {
		return
	}
	scanEnvoyYAMLDocs(relPath, docs, origLines, fp, assets, isTest)
}

func scanEnvoyYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	var params []envoyTLSParams
	hasDuplicateKey := false
	for _, doc := range docs {
		extractEnvoyTLSParams(doc, 0, &params, &hasDuplicateKey)
	}
	if len(params) == 0 {
		return
	}
	exempts := newFileExemptionCache(origLines)
	allowPositive := !hasDuplicateKey
	for _, p := range params {
		evalEnvoyTLSParams(relPath, p, exempts, isTest, allowPositive, fp, assets)
	}
}

func extractEnvoyTLSParams(node *yaml.Node, depth int, out *[]envoyTLSParams, hasDup *bool) {
	if node == nil || depth > maxProxyYAMLDepth {
		return
	}
	node = resolveYAMLAlias(node)
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			extractEnvoyTLSParams(child, depth+1, out, hasDup)
		}
	case yaml.MappingNode:
		seenKeys := make(map[string]bool, len(node.Content)/2)
		var seenMinProto, seenECDHCurves bool
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := resolveYAMLAlias(node.Content[i])
			vNode := resolveYAMLAlias(node.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil {
				continue
			}
			rawKey := strings.TrimSpace(kNode.Value)
			if seenKeys[rawKey] {
				*hasDup = true
			}
			seenKeys[rawKey] = true

			keyLower := strings.ToLower(rawKey)
			switch keyLower {
			case "tls_minimum_protocol_version", "tlsminimumprotocolversion", "minimumprotocolversion":
				if seenMinProto {
					*hasDup = true
				}
				seenMinProto = true
				if val, ok := yamlPlainStringScalar(vNode); ok && val != "" {
					*out = append(*out, envoyTLSParams{
						MinProtocolVersion: val,
						MinProtocolLine:    vNode.Line,
						MinProtocolKeyLine: kNode.Line,
					})
				}
			case "ecdh_curves", "ecdhcurves":
				if seenECDHCurves {
					*hasDup = true
				}
				seenECDHCurves = true
				if val, ok := yamlPlainStringScalar(vNode); ok && val != "" && val != "[" {
					*out = append(*out, envoyTLSParams{
						ECDHCurves:        []string{val},
						ECDHCurvesLine:    vNode.Line,
						ECDHCurvesKeyLine: kNode.Line,
					})
				} else if seq, ok := yamlPlainStringSlice(vNode); ok {
					*out = append(*out, envoyTLSParams{
						ECDHCurves:        seq,
						ECDHCurvesLine:    vNode.Line,
						ECDHCurvesKeyLine: kNode.Line,
					})
				}
			default:
				if vNode.Kind == yaml.MappingNode || vNode.Kind == yaml.SequenceNode {
					extractEnvoyTLSParams(vNode, depth+1, out, hasDup)
				}
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func yamlPlainStringSlice(node *yaml.Node) ([]string, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return nil, false
	}
	parts := make([]string, 0, len(node.Content))
	for _, elem := range node.Content {
		if s, ok := yamlPlainStringScalar(elem); ok && s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return nil, false
	}
	return parts, true
}

func lookupExemptionLines(exempts *fileExemptionCache, primaryLine, secondaryLine int) (bool, string) {
	if ex, note := exempts.lookup(primaryLine); ex {
		return ex, note
	}
	if secondaryLine > 0 && secondaryLine != primaryLine {
		return exempts.lookup(secondaryLine)
	}
	return false, ""
}

func evalEnvoyTLSParams(relPath string, p envoyTLSParams, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	if p.MinProtocolVersion != "" {
		inspectEnvoyMinProtocol(relPath, p.MinProtocolLine, p.MinProtocolKeyLine, p.MinProtocolVersion, exempts, isTest, allowPositive, fp, assets)
	}
	if len(p.ECDHCurves) > 0 {
		val := strings.Join(p.ECDHCurves, ":")
		lineNo := p.ECDHCurvesLine
		if isPQCTLSGroup(val) {
			if allowPositive {
				fp.TLS.HasHybridKEX = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("alg:%s:%d:envoy-kex", relPath, lineNo),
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
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, p.ECDHCurvesKeyLine)
			fp.TLS.HasClassicalOnlyKEX = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:envoy-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "envoy-curves:"+val),
				RuleID:      policy.RuleTLSKEX,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Envoy TLS ecdh_curves restricts KEX to classical-only groups (suppresses PQC defaults): %s", val),
				Remediation: "Configure `X25519MLKEM768` (or `SecP384r1MLKEM1024`) on Envoy >= 1.34.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}
}

func inspectEnvoyMinProtocol(relPath string, lineNo, keyLine int, val string, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	switch strings.ToUpper(strings.TrimSpace(val)) {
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
		exempt, exemptNote := lookupExemptionLines(exempts, lineNo, keyLine)
		fp.TLS.HasLegacyTLS = true
		if assets != nil {
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("proto:%s:%d:envoy-tls", relPath, lineNo),
				Name:      "Envoy TLS (" + val + ")",
				AssetType: "protocol",
				File:      relPath,
				Line:      lineNo,
				Posture:   model.PostureQuantumVulnerable,
				Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
			})
		}
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "envoy-min-proto:"+val),
			RuleID:      policy.RuleTLSVersion,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Envoy/Istio TLS minimum protocol %q permits classical TLS < 1.3", val),
			Remediation: "Set `minimumProtocolVersion: TLSv1_3` (Envoy >= 1.34 enables X25519MLKEM768).",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

// --- Traefik structured TLS scanner (YAML, K8s TLSOption CRD, and TOML) ---

func scanTraefikYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	var opts []traefikTLSOptions
	hasDuplicateKey := false
	for _, doc := range docs {
		extractTraefikYAMLOptions(doc, 0, &opts, &hasDuplicateKey)
	}
	if len(opts) == 0 {
		return
	}
	exempts := newFileExemptionCache(origLines)
	allowPositive := !hasDuplicateKey
	for _, opt := range opts {
		evalTraefikTLSOptions(relPath, opt, exempts, isTest, allowPositive, fp, assets)
	}
}

func yamlMappingHasDuplicateKey(m *yaml.Node) bool {
	if m == nil || m.Kind != yaml.MappingNode {
		return false
	}
	seen := make(map[string]bool, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode := resolveYAMLAlias(m.Content[i])
		if kNode == nil || kNode.Kind != yaml.ScalarNode {
			continue
		}
		rawKey := strings.TrimSpace(kNode.Value)
		if seen[rawKey] {
			return true
		}
		seen[rawKey] = true
	}
	return false
}

func extractTraefikYAMLOptions(node *yaml.Node, depth int, out *[]traefikTLSOptions, hasDup *bool) {
	if node == nil || depth > maxProxyYAMLDepth {
		return
	}
	node = resolveYAMLAlias(node)
	switch node.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, child := range node.Content {
			extractTraefikYAMLOptions(child, depth+1, out, hasDup)
		}
	case yaml.MappingNode:
		// K8s TLSOption CRD (traefik.io/v1alpha1 or traefik.containo.us/v1alpha1).
		if kindVal, ok := yamlPlainStringScalar(yamlMappingValue(node, "kind")); ok && strings.EqualFold(kindVal, "TLSOption") {
			if yamlMappingHasDuplicateKey(node) {
				*hasDup = true
			}
			profile := "default"
			if meta := yamlMappingValue(node, "metadata"); meta != nil && meta.Kind == yaml.MappingNode {
				if yamlMappingHasDuplicateKey(meta) {
					*hasDup = true
				}
				if name, hasName := yamlPlainStringScalar(yamlMappingValue(meta, "name")); hasName && name != "" {
					profile = name
				}
			}
			for i := 0; i+1 < len(node.Content); i += 2 {
				kNode := resolveYAMLAlias(node.Content[i])
				vNode := resolveYAMLAlias(node.Content[i+1])
				if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil || vNode.Kind != yaml.MappingNode {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(kNode.Value), "spec") {
					extractTraefikOptionMapping(profile, vNode, out, hasDup)
				}
			}
			return
		}

		seenKeys := make(map[string]bool, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			kNode := resolveYAMLAlias(node.Content[i])
			vNode := resolveYAMLAlias(node.Content[i+1])
			if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil {
				continue
			}
			rawKey := strings.TrimSpace(kNode.Value)
			if seenKeys[rawKey] {
				*hasDup = true
			}
			seenKeys[rawKey] = true

			keyLower := strings.ToLower(rawKey)
			switch keyLower {
			case "tls":
				if vNode.Kind == yaml.MappingNode {
					seenTLSKeys := make(map[string]bool, len(vNode.Content)/2)
					for j := 0; j+1 < len(vNode.Content); j += 2 {
						tk := resolveYAMLAlias(vNode.Content[j])
						tv := resolveYAMLAlias(vNode.Content[j+1])
						if tk == nil || tk.Kind != yaml.ScalarNode || tv == nil {
							continue
						}
						tRaw := strings.TrimSpace(tk.Value)
						if seenTLSKeys[tRaw] {
							*hasDup = true
						}
						seenTLSKeys[tRaw] = true
						if strings.EqualFold(tRaw, "options") && tv.Kind == yaml.MappingNode {
							extractTraefikOptionsMap(tv, out, hasDup)
						} else if tv.Kind == yaml.MappingNode || tv.Kind == yaml.SequenceNode {
							extractTraefikYAMLOptions(tv, depth+1, out, hasDup)
						}
					}
				}
			case "tlsoptions":
				if vNode.Kind == yaml.MappingNode {
					extractTraefikOptionsMap(vNode, out, hasDup)
					continue
				}
			default:
				if vNode.Kind == yaml.MappingNode || vNode.Kind == yaml.SequenceNode {
					extractTraefikYAMLOptions(vNode, depth+1, out, hasDup)
				}
			}
		}
	case yaml.ScalarNode, yaml.AliasNode:
	}
}

func extractTraefikOptionsMap(optionsNode *yaml.Node, out *[]traefikTLSOptions, hasDup *bool) {
	seenKeys := make(map[string]bool, len(optionsNode.Content)/2)
	for i := 0; i+1 < len(optionsNode.Content); i += 2 {
		kNode := resolveYAMLAlias(optionsNode.Content[i])
		vNode := resolveYAMLAlias(optionsNode.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil {
			continue
		}
		rawKey := strings.TrimSpace(kNode.Value)
		if seenKeys[rawKey] {
			*hasDup = true
		}
		seenKeys[rawKey] = true
		if vNode.Kind != yaml.MappingNode {
			continue
		}
		profile := rawKey
		if profile == "" {
			profile = "default"
		}
		extractTraefikOptionMapping(profile, vNode, out, hasDup)
	}
}

func extractTraefikOptionMapping(profile string, m *yaml.Node, out *[]traefikTLSOptions, hasDup *bool) {
	seenKeys := make(map[string]bool, len(m.Content)/2)
	var seenMinVersion, seenCurves bool
	for i := 0; i+1 < len(m.Content); i += 2 {
		kNode := resolveYAMLAlias(m.Content[i])
		vNode := resolveYAMLAlias(m.Content[i+1])
		if kNode == nil || kNode.Kind != yaml.ScalarNode || vNode == nil {
			continue
		}
		rawKey := strings.TrimSpace(kNode.Value)
		if seenKeys[rawKey] {
			*hasDup = true
		}
		seenKeys[rawKey] = true

		switch strings.ToLower(rawKey) {
		case "minversion":
			if seenMinVersion {
				*hasDup = true
			}
			seenMinVersion = true
			if val, ok := yamlPlainStringScalar(vNode); ok && val != "" {
				*out = append(*out, traefikTLSOptions{
					Profile:           profile,
					MinVersion:        val,
					MinVersionLine:    vNode.Line,
					MinVersionKeyLine: kNode.Line,
				})
			}
		case "curvepreferences":
			if seenCurves {
				*hasDup = true
			}
			seenCurves = true
			if seq, ok := yamlPlainStringSlice(vNode); ok {
				*out = append(*out, traefikTLSOptions{
					Profile:              profile,
					CurvePreferences:     seq,
					CurvePreferencesLine: vNode.Line,
					CurveKeyLine:         kNode.Line,
				})
			} else if val, ok := yamlPlainStringScalar(vNode); ok && val != "" {
				*out = append(*out, traefikTLSOptions{
					Profile:              profile,
					CurvePreferences:     []string{val},
					CurvePreferencesLine: vNode.Line,
					CurveKeyLine:         kNode.Line,
				})
			}
		}
	}
}

func isTraefikTOML(relPath string, data []byte) bool {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	if ext != ".toml" {
		return false
	}
	if base == "cargo.toml" || base == "pyproject.toml" {
		return false
	}
	if strings.Contains(base, "traefik") {
		return true
	}
	return hasTraefikTOMLSection(data)
}

func hasTraefikTOMLSection(data []byte) bool {
	src := string(stripUTF8BOM(data))
	for _, rawLine := range strings.Split(src, "\n") {
		trimmed := strings.TrimSpace(stripHashCommentOutsideQuotes(rawLine))
		lower := strings.ToLower(trimmed)
		if strings.HasPrefix(lower, "[tls.options") {
			return true
		}
	}
	return false
}

func scanTraefikTOML(relPath string, data []byte, exempts *fileExemptionCache, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	opts, parseOK := parseTraefikTOML(data)
	for _, opt := range opts {
		evalTraefikTLSOptions(relPath, opt, exempts, isTest, parseOK, fp, assets)
	}
}

func evalTraefikTLSOptions(relPath string, opt traefikTLSOptions, exempts *fileExemptionCache, isTest, allowPositive bool, fp *model.FilePosture, assets *[]model.Asset) {
	profile := opt.Profile
	if profile == "" {
		profile = "default"
	}

	if opt.MinVersion != "" {
		lineNo := opt.MinVersionLine
		switch strings.ToLower(strings.TrimSpace(opt.MinVersion)) {
		case "versiontls13":
			if allowPositive {
				fp.TLS.HasTLS13 = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("proto:%s:%d:traefik-tls", relPath, lineNo),
						Name:      "Traefik TLS (" + opt.MinVersion + ")",
						AssetType: "protocol",
						File:      relPath,
						Line:      lineNo,
						Posture:   model.PosturePQCReady,
						Protocol:  &model.ProtocolDetails{Type: "tls", Version: opt.MinVersion},
					})
				}
			}
		case "versiontls10", "versiontls11", "versiontls12":
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, opt.MinVersionKeyLine)
			fp.TLS.HasLegacyTLS = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:traefik-tls", relPath, lineNo),
					Name:      "Traefik TLS (" + opt.MinVersion + ")",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: opt.MinVersion},
				})
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "traefik-min-version:"+profile+":"+opt.MinVersion),
				RuleID:      policy.RuleTLSVersion,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Traefik TLS option %q sets minVersion %q (< VersionTLS13)", profile, opt.MinVersion),
				Remediation: "Set `minVersion` to `VersionTLS13` (Traefik built with Go >= 1.24 enables X25519MLKEM768 by default under TLS 1.3).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}

	if len(opt.CurvePreferences) > 0 {
		val := strings.Join(opt.CurvePreferences, ":")
		lineNo := opt.CurvePreferencesLine
		if isPQCTLSGroup(val) {
			if allowPositive {
				fp.TLS.HasHybridKEX = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("alg:%s:%d:traefik-kex", relPath, lineNo),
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
			exempt, exemptNote := lookupExemptionLines(exempts, lineNo, opt.CurveKeyLine)
			fp.TLS.HasClassicalOnlyKEX = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:traefik-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "traefik-curves:"+profile+":"+val),
				RuleID:      policy.RuleTLSKEX,
				File:        relPath,
				Line:        lineNo,
				Message:     fmt.Sprintf("Traefik TLS option %q curvePreferences restricts KEX to classical-only groups: %s", profile, val),
				Remediation: "Configure `X25519MLKEM768` or `SecP384r1MLKEM1024` in `curvePreferences` (Traefik built with Go >= 1.24 / >= 1.26).",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}
}

// --- Pure-Go focused TOML parser for Traefik configs ---

type tomlValueKind uint8

const (
	tomlOther tomlValueKind = iota
	tomlString
	tomlStringArray
	tomlInlineTable
)

type tomlKV struct {
	key     []string
	keyLine int
	val     tomlValue
}

type tomlValue struct {
	kind  tomlValueKind
	str   string
	arr   []string
	table []tomlKV
	line  int
}

type tomlParser struct {
	src  string
	pos  int
	line int
	ok   bool
}

// parseTraefikTOML parses Traefik TOML files without external dependencies, tracking
// `[tls.options.*]` table headers, inline tables, string scalars, string arrays (single-
// and multi-line), multiline string literals, `#` comments outside strings, and 1-based
// line numbers. Returns ok=false on syntax errors so malformed TOML never grants positive
// TLS posture.
func parseTraefikTOML(data []byte) ([]traefikTLSOptions, bool) {
	p := &tomlParser{
		src:  string(stripUTF8BOM(data)),
		pos:  0,
		line: 1,
		ok:   true,
	}

	var (
		currentTable      []string
		out               []traefikTLSOptions
		seenTables        = map[string]bool{}
		seenKeys          = map[string]bool{}
		seenTraefikFields = map[string]bool{}
		arrayTableCounts  = map[string]int{}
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
		if len(fullPath) < 4 || !strings.EqualFold(fullPath[0], "tls") || !strings.EqualFold(fullPath[1], "options") {
			return
		}
		profile := strings.Join(fullPath[2:len(fullPath)-1], ".")
		if profile == "" {
			profile = "default"
		}
		field := strings.ToLower(fullPath[len(fullPath)-1])
		switch field {
		case "minversion":
			fieldKey := profile + "\x00minversion"
			if seenTraefikFields[fieldKey] {
				p.ok = false
			}
			seenTraefikFields[fieldKey] = true
			if val.kind == tomlString && strings.TrimSpace(val.str) != "" {
				out = append(out, traefikTLSOptions{
					Profile:           profile,
					MinVersion:        strings.TrimSpace(val.str),
					MinVersionLine:    val.line,
					MinVersionKeyLine: keyLine,
				})
			}
		case "curvepreferences":
			fieldKey := profile + "\x00curvepreferences"
			if seenTraefikFields[fieldKey] {
				p.ok = false
			}
			seenTraefikFields[fieldKey] = true
			if val.kind == tomlStringArray && len(val.arr) > 0 {
				out = append(out, traefikTLSOptions{
					Profile:              profile,
					CurvePreferences:     val.arr,
					CurvePreferencesLine: val.line,
					CurveKeyLine:         keyLine,
				})
			} else if val.kind == tomlString && strings.TrimSpace(val.str) != "" {
				out = append(out, traefikTLSOptions{
					Profile:              profile,
					CurvePreferences:     []string{strings.TrimSpace(val.str)},
					CurvePreferencesLine: val.line,
					CurveKeyLine:         keyLine,
				})
			}
		}
	}

	for p.pos < len(p.src) {
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			break
		}
		startPos := p.pos

		if p.src[p.pos] == '[' {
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
		p.pos++ // consume '='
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

func (p *tomlParser) skipHorizontalWS() {
	for p.pos < len(p.src) && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t') {
		p.pos++
	}
}

func (p *tomlParser) skipComment() {
	for p.pos < len(p.src) && p.src[p.pos] != '\n' {
		p.pos++
	}
}

func (p *tomlParser) skipWSAndComments(allowNewlines bool) {
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case ' ', '\t', '\r':
			p.pos++
		case '\n':
			if !allowNewlines {
				return
			}
			p.pos++
			p.line++
		case '#':
			p.skipComment()
		default:
			return
		}
	}
}

func (p *tomlParser) skipToEOL() {
	for p.pos < len(p.src) {
		if p.src[p.pos] == '\n' {
			p.pos++
			p.line++
			return
		}
		p.pos++
	}
}

func (p *tomlParser) parseTableHeader() ([]string, bool, bool) {
	isArrayTable := false
	p.pos++ // consume '['
	if p.pos < len(p.src) && p.src[p.pos] == '[' {
		isArrayTable = true
		p.pos++
	}
	p.skipHorizontalWS()
	parts, ok := p.parseKey()
	if !ok || len(parts) == 0 {
		return nil, false, false
	}
	p.skipHorizontalWS()
	if p.pos >= len(p.src) || p.src[p.pos] != ']' {
		return nil, false, false
	}
	p.pos++
	if isArrayTable {
		if p.pos >= len(p.src) || p.src[p.pos] != ']' {
			return nil, false, false
		}
		p.pos++
	}
	p.skipHorizontalWS()
	if p.pos < len(p.src) && p.src[p.pos] == '#' {
		p.skipComment()
	}
	if p.pos < len(p.src) && p.src[p.pos] != '\n' && p.src[p.pos] != '\r' {
		return nil, false, false
	}
	return parts, isArrayTable, true
}

func (p *tomlParser) parseKey() ([]string, bool) {
	var parts []string
	for {
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return nil, false
		}
		var seg string
		var ok bool
		switch p.src[p.pos] {
		case '"':
			seg, ok = p.parseBasicString()
		case '\'':
			seg, ok = p.parseLiteralString()
		default:
			seg, ok = p.parseBareKey()
		}
		if !ok {
			return nil, false
		}
		parts = append(parts, seg)
		p.skipHorizontalWS()
		if p.pos < len(p.src) && p.src[p.pos] == '.' {
			p.pos++
			continue
		}
		return parts, true
	}
}

func (p *tomlParser) parseBareKey() (string, bool) {
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
			p.pos++
			continue
		}
		break
	}
	if p.pos == start {
		return "", false
	}
	return p.src[start:p.pos], true
}

func (p *tomlParser) parseBasicString() (string, bool) {
	if strings.HasPrefix(p.src[p.pos:], `"""`) {
		return p.parseMultilineBasicString()
	}
	p.pos++ // consume opening '"'
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '\n' || c == '\r' {
			return "", false
		}
		if c == '\\' {
			if p.pos+1 >= len(p.src) {
				return "", false
			}
			p.pos++
			b.WriteByte(unescapeTOMLByte(p.src[p.pos]))
			p.pos++
			continue
		}
		if c == '"' {
			p.pos++
			return b.String(), true
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", false
}

func (p *tomlParser) parseMultilineBasicString() (string, bool) {
	p.pos += 3 // consume `"""`
	// TOML trims an immediate newline right after the opening delimiter.
	if p.pos < len(p.src) && p.src[p.pos] == '\r' {
		p.pos++
	}
	if p.pos < len(p.src) && p.src[p.pos] == '\n' {
		p.pos++
		p.line++
	}
	var b strings.Builder
	for p.pos < len(p.src) {
		if strings.HasPrefix(p.src[p.pos:], `"""`) {
			p.pos += 3
			return b.String(), true
		}
		c := p.src[p.pos]
		if c == '\\' {
			if p.pos+1 >= len(p.src) {
				return "", false
			}
			p.pos++
			if p.src[p.pos] == '\n' || p.src[p.pos] == '\r' {
				for p.pos < len(p.src) {
					switch p.src[p.pos] {
					case ' ', '\t', '\r':
						p.pos++
					case '\n':
						p.pos++
						p.line++
					default:
						goto doneTrim
					}
				}
			doneTrim:
				continue
			}
			b.WriteByte(unescapeTOMLByte(p.src[p.pos]))
			p.pos++
			continue
		}
		if c == '\n' {
			p.line++
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", false
}

func (p *tomlParser) parseLiteralString() (string, bool) {
	if strings.HasPrefix(p.src[p.pos:], `'''`) {
		return p.parseMultilineLiteralString()
	}
	p.pos++ // consume opening '\''
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '\n' || c == '\r' {
			return "", false
		}
		if c == '\'' {
			s := p.src[start:p.pos]
			p.pos++
			return s, true
		}
		p.pos++
	}
	return "", false
}

func (p *tomlParser) parseMultilineLiteralString() (string, bool) {
	p.pos += 3 // consume `'''`
	if p.pos < len(p.src) && p.src[p.pos] == '\r' {
		p.pos++
	}
	if p.pos < len(p.src) && p.src[p.pos] == '\n' {
		p.pos++
		p.line++
	}
	start := p.pos
	for p.pos < len(p.src) {
		if strings.HasPrefix(p.src[p.pos:], `'''`) {
			s := p.src[start:p.pos]
			p.pos += 3
			return s, true
		}
		if p.src[p.pos] == '\n' {
			p.line++
		}
		p.pos++
	}
	return "", false
}

func unescapeTOMLByte(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case 'b':
		return '\b'
	case 'f':
		return '\f'
	default:
		return c
	}
}

func (p *tomlParser) parseValue(depth int) (tomlValue, bool) {
	if depth > maxProxyYAMLDepth || p.pos >= len(p.src) {
		return tomlValue{}, false
	}
	valLine := p.line
	switch p.src[p.pos] {
	case '"':
		s, ok := p.parseBasicString()
		if !ok {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlString, str: s, line: valLine}, true
	case '\'':
		s, ok := p.parseLiteralString()
		if !ok {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlString, str: s, line: valLine}, true
	case '[':
		return p.parseArray(depth + 1)
	case '{':
		return p.parseInlineTable(depth + 1)
	default:
		// Bare scalar (boolean, TOML number, or RFC 3339 date/time).
		start := p.pos
		for p.pos < len(p.src) {
			c := p.src[p.pos]
			if c == '\n' || c == '\r' || c == '#' || c == ',' || c == ']' || c == '}' {
				break
			}
			p.pos++
		}
		raw := strings.TrimSpace(p.src[start:p.pos])
		if !isValidTOMLBareScalar(raw) {
			return tomlValue{}, false
		}
		return tomlValue{kind: tomlOther, line: valLine}, true
	}
}

func isValidTOMLBareScalar(s string) bool {
	if s == "" {
		return false
	}
	if s == "true" || s == "false" {
		return true
	}
	if isValidTOMLNumber(s) {
		return true
	}
	return isValidTOMLDateTime(s)
}

func isValidTOMLNumber(s string) bool {
	switch s {
	case "inf", "+inf", "-inf", "nan", "+nan", "-nan":
		return true
	}
	if strings.HasPrefix(s, "0x") {
		return isTOMLDigitRun(s[2:], isHexDigit)
	}
	if strings.HasPrefix(s, "0o") {
		return isTOMLDigitRun(s[2:], isOctDigit)
	}
	if strings.HasPrefix(s, "0b") {
		return isTOMLDigitRun(s[2:], isBinDigit)
	}

	rest := s
	if rest[0] == '+' || rest[0] == '-' {
		rest = rest[1:]
		if rest == "" {
			return false
		}
	}

	mantissa := rest
	if idx := strings.IndexAny(rest, "eE"); idx >= 0 {
		mantissa = rest[:idx]
		exp := rest[idx+1:]
		if exp == "" {
			return false
		}
		if exp[0] == '+' || exp[0] == '-' {
			exp = exp[1:]
		}
		if !isTOMLDigitRun(exp, isDecDigit) {
			return false
		}
	}

	if dot := strings.IndexByte(mantissa, '.'); dot >= 0 {
		intPart := mantissa[:dot]
		fracPart := mantissa[dot+1:]
		return isTOMLDecInt(intPart) && isTOMLDigitRun(fracPart, isDecDigit)
	}
	return isTOMLDecInt(mantissa)
}

func isTOMLDecInt(s string) bool {
	if s == "0" {
		return true
	}
	if len(s) == 0 || s[0] < '1' || s[0] > '9' {
		return false
	}
	return isTOMLDigitRun(s, isDecDigit)
}

func isTOMLDigitRun(s string, pred func(byte) bool) bool {
	if len(s) == 0 || !pred(s[0]) || !pred(s[len(s)-1]) {
		return false
	}
	prevUnderscore := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' {
			if prevUnderscore {
				return false
			}
			prevUnderscore = true
			continue
		}
		if !pred(c) {
			return false
		}
		prevUnderscore = false
	}
	return true
}

func isDecDigit(c byte) bool { return c >= '0' && c <= '9' }
func isBinDigit(c byte) bool { return c == '0' || c == '1' }
func isOctDigit(c byte) bool { return c >= '0' && c <= '7' }
func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func isValidTOMLDateTime(s string) bool {
	if isTOMLDate(s) || isTOMLTime(s) {
		return true
	}
	if len(s) < 19 || !isTOMLDate(s[:10]) {
		return false
	}
	sep := s[10]
	if sep != 'T' && sep != 't' && sep != ' ' {
		return false
	}
	rest := s[11:]
	if idx := strings.IndexAny(rest, "Zz+-"); idx >= 0 {
		return isTOMLTime(rest[:idx]) && isTOMLOffset(rest[idx:])
	}
	return isTOMLTime(rest)
}

func isTOMLDate(s string) bool {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return false
	}
	for _, i := range []int{0, 1, 2, 3, 5, 6, 8, 9} {
		if !isDecDigit(s[i]) {
			return false
		}
	}
	month := int(s[5]-'0')*10 + int(s[6]-'0')
	day := int(s[8]-'0')*10 + int(s[9]-'0')
	return month >= 1 && month <= 12 && day >= 1 && day <= 31
}

func isTOMLTime(s string) bool {
	if len(s) < 8 || s[2] != ':' || s[5] != ':' {
		return false
	}
	for _, i := range []int{0, 1, 3, 4, 6, 7} {
		if !isDecDigit(s[i]) {
			return false
		}
	}
	hour := int(s[0]-'0')*10 + int(s[1]-'0')
	minVal := int(s[3]-'0')*10 + int(s[4]-'0')
	sec := int(s[6]-'0')*10 + int(s[7]-'0')
	if hour > 23 || minVal > 59 || sec > 60 {
		return false
	}
	if len(s) == 8 {
		return true
	}
	if s[8] != '.' || len(s) == 9 {
		return false
	}
	for i := 9; i < len(s); i++ {
		if !isDecDigit(s[i]) {
			return false
		}
	}
	return true
}

func isTOMLOffset(s string) bool {
	if s == "Z" || s == "z" {
		return true
	}
	if len(s) != 6 || (s[0] != '+' && s[0] != '-') || s[3] != ':' {
		return false
	}
	for _, i := range []int{1, 2, 4, 5} {
		if !isDecDigit(s[i]) {
			return false
		}
	}
	hour := int(s[1]-'0')*10 + int(s[2]-'0')
	minVal := int(s[4]-'0')*10 + int(s[5]-'0')
	return hour <= 23 && minVal <= 59
}

func (p *tomlParser) parseArray(depth int) (tomlValue, bool) {
	valLine := p.line
	p.pos++ // consume '['
	var items []string
	allStrings := true
	for p.pos < len(p.src) {
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == ']' {
			p.pos++
			if allStrings {
				return tomlValue{kind: tomlStringArray, arr: items, line: valLine}, true
			}
			return tomlValue{kind: tomlOther, line: valLine}, true
		}
		elem, ok := p.parseValue(depth)
		if !ok {
			return tomlValue{}, false
		}
		if elem.kind == tomlString {
			if trimmed := strings.TrimSpace(elem.str); trimmed != "" {
				items = append(items, trimmed)
			}
		} else {
			allStrings = false
		}
		p.skipWSAndComments(true)
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == ']' {
			p.pos++
			if allStrings {
				return tomlValue{kind: tomlStringArray, arr: items, line: valLine}, true
			}
			return tomlValue{kind: tomlOther, line: valLine}, true
		}
		return tomlValue{}, false
	}
	return tomlValue{}, false
}

func (p *tomlParser) parseInlineTable(depth int) (tomlValue, bool) {
	valLine := p.line
	p.pos++ // consume '{'
	var entries []tomlKV
	seen := map[string]bool{}
	for p.pos < len(p.src) {
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return tomlValue{kind: tomlInlineTable, table: entries, line: valLine}, true
		}
		kLine := p.line
		keyParts, ok := p.parseKey()
		if !ok {
			return tomlValue{}, false
		}
		p.skipHorizontalWS()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return tomlValue{}, false
		}
		p.pos++
		p.skipHorizontalWS()
		v, ok := p.parseValue(depth)
		if !ok {
			return tomlValue{}, false
		}
		inlineKey := strings.Join(keyParts, "\x00")
		if seen[inlineKey] {
			p.ok = false
		}
		seen[inlineKey] = true
		entries = append(entries, tomlKV{key: keyParts, keyLine: kLine, val: v})
		p.skipHorizontalWS()
		if p.pos >= len(p.src) {
			return tomlValue{}, false
		}
		if p.src[p.pos] == ',' {
			p.pos++
			continue
		}
		if p.src[p.pos] == '}' {
			p.pos++
			return tomlValue{kind: tomlInlineTable, table: entries, line: valLine}, true
		}
		return tomlValue{}, false
	}
	return tomlValue{}, false
}
