package scanner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	crossplane "github.com/nginxinc/nginx-go-crossplane"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

const virtualNginxFilename = "nginx.conf"

var (
	// Fallback line regexes for non-nginx proxy configs (HAProxy / non-YAML Envoy).
	// These detect weak findings only and never grant positive TLS proof.
	reHAProxyCurve = regexp.MustCompile(`(?i)\b(?:ssl-default-bind-curves|curves)\s+([^\s;#]+)`)
	reEnvoyCurve   = regexp.MustCompile(`(?i)\becdh_curves\s*:\s*(.+)`)
)

func isPQCTLSGroup(s string) bool {
	u := strings.ToUpper(s)
	return strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER")
}

type nginxDirective struct {
	Name    string
	Args    []string
	Line    int
	Context []string
}

// parseNginxWithCrossplane parses nginx configuration syntax strictly in memory using
// nginx-go-crossplane without ever accessing the host filesystem.
// It returns ok=false on any crossplane parse/syntax error. When a fatal syntax error
// causes crossplane.Parse to return an empty AST, it falls back to crossplane.Lex for
// weak-finding recovery while still returning ok=false so positive TLS proof is never granted.
func parseNginxWithCrossplane(data []byte) ([]nginxDirective, bool) {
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
		return recoverNginxDirectivesFromLex(src), false
	}

	parseOK := payload.Status == "ok" && len(payload.Errors) == 0 && len(payload.Config) > 0
	var dirs []nginxDirective
	for _, cfg := range payload.Config {
		if cfg.Status != "ok" || len(cfg.Errors) > 0 {
			parseOK = false
		}
		collectCrossplaneDirectives(cfg.Parsed, nil, &dirs)
	}
	if parseOK && !hasValidNginxTokenStructure(src) {
		parseOK = false
	}

	if !parseOK && len(dirs) == 0 {
		dirs = recoverNginxDirectivesFromLex(src)
	}
	return dirs, parseOK
}

// hasValidNginxTokenStructure verifies statement terminators using crossplane's lexer
// for contexts where crossplane skips directive analysis (such as top-level `server {}`
// snippet files outside an enclosing `http {}` block).
func hasValidNginxTokenStructure(src []byte) bool {
	inStatement := false
	ok := true
	for tok := range crossplane.Lex(bytes.NewReader(src)) {
		if !ok {
			continue
		}
		if tok.Error != nil {
			ok = false
			continue
		}
		if !tok.IsQuoted && strings.HasPrefix(tok.Value, "#") {
			continue
		}
		if !tok.IsQuoted {
			switch tok.Value {
			case ";":
				inStatement = false
				continue
			case "{":
				if !inStatement {
					ok = false
				}
				inStatement = false
				continue
			case "}":
				if inStatement {
					ok = false
				}
				inStatement = false
				continue
			}
		}
		inStatement = true
	}
	return ok && !inStatement
}

func collectCrossplaneDirectives(list crossplane.Directives, ctx []string, out *[]nginxDirective) {
	for _, d := range list {
		if d == nil || d.IsComment() {
			continue
		}
		name := strings.ToLower(d.Directive)
		if d.IsBlock() {
			nextCtx := make([]string, len(ctx)+1)
			copy(nextCtx, ctx)
			nextCtx[len(ctx)] = name
			collectCrossplaneDirectives(d.Block, nextCtx, out)
			continue
		}
		*out = append(*out, nginxDirective{
			Name:    name,
			Args:    append([]string(nil), d.Args...),
			Line:    d.Line,
			Context: slices.Clone(ctx),
		})
	}
}

func recoverNginxDirectivesFromLex(src []byte) []nginxDirective {
	var dirs []nginxDirective
	var cur []string
	stmtLine := 0
	stopped := false
	for tok := range crossplane.Lex(bytes.NewReader(src)) {
		if stopped {
			continue
		}
		if tok.Error != nil {
			stopped = true
			continue
		}
		if !tok.IsQuoted && strings.HasPrefix(tok.Value, "#") {
			continue
		}
		if !tok.IsQuoted && (tok.Value == ";" || tok.Value == "{" || tok.Value == "}") {
			if tok.Value == ";" && len(cur) > 0 {
				dirs = append(dirs, nginxDirective{
					Name: strings.ToLower(cur[0]),
					Args: append([]string(nil), cur[1:]...),
					Line: stmtLine,
				})
			}
			cur = cur[:0]
			stmtLine = 0
			continue
		}
		if len(cur) == 0 {
			stmtLine = tok.Line
		}
		cur = append(cur, tok.Value)
	}
	return dirs
}

func isValidNginxConfig(data []byte) bool {
	_, ok := parseNginxWithCrossplane(data)
	return ok
}

// isValidNginxTLSContext reports whether ssl_protocols and ssl_ecdh_curve are valid in ctx.
// Empty ctx is permitted for included nginx snippet files (for example nginx/ssl.conf);
// blocks such as map, geo, types, upstream, location, and if cannot configure server TLS.
func isValidNginxTLSContext(ctx []string) bool {
	for _, blk := range ctx {
		switch blk {
		case "http", "server", "mail", "stream":
		default:
			return false
		}
	}
	return true
}

func isNginxConfigPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	if strings.Contains(base, "haproxy") || strings.Contains(base, "envoy") {
		return false
	}
	ext := strings.ToLower(filepath.Ext(relPath))
	return ext == ".conf" || strings.Contains(base, "nginx")
}

func isValidProxyConfig(relPath string, data []byte) bool {
	if !isProxyConfigPath(relPath) {
		return true
	}
	if isNginxConfigPath(relPath) {
		return isValidNginxConfig(data)
	}
	return true
}

func scanProxyTLSConfig(relPath string, data []byte, lines []string, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath)
	exempts := newFileExemptionCache(lines)

	if isNginxConfigPath(relPath) {
		scanNginxConfig(relPath, data, exempts, isTest, fp, assets)
		return
	}

	// Non-nginx fallback proxy configs (HAProxy / non-YAML Envoy):
	// detect weak findings only; never grant positive TLS proof from line regexes.
	for idx, line := range lines {
		lineNo := idx + 1
		code := stripHashCommentOutsideQuotes(line)
		trimmed := strings.TrimSpace(code)
		if trimmed == "" {
			continue
		}
		for _, rx := range []*regexp.Regexp{reHAProxyCurve, reEnvoyCurve} {
			if m := rx.FindStringSubmatch(trimmed); m != nil {
				val := strings.TrimSpace(m[1])
				if val == "" || isPQCTLSGroup(val) {
					continue
				}
				exempt, exemptNote := exempts.lookup(lineNo)
				fp.TLS.HasClassicalOnlyKEX = true
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:tls-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "curve:"+val),
					RuleID:      policy.RuleTLSKEX,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Proxy TLS curve list restricts KEX to classical-only groups (suppresses PQC defaults): %s", val),
					Remediation: "Configure `X25519MLKEM768:SecP384r1MLKEM1024` (with OpenSSL >= 3.5 / Envoy >= 1.34 / HAProxy >= 3.2).",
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

func scanNginxConfig(relPath string, data []byte, exempts *fileExemptionCache, isTest bool, fp *model.FilePosture, assets *[]model.Asset) {
	dirs, parseOK := parseNginxWithCrossplane(data)

	for _, d := range dirs {
		lineNo := d.Line
		validCtx := parseOK && isValidNginxTLSContext(d.Context)

		switch d.Name {
		case "ssl_protocols":
			if len(d.Args) == 0 {
				continue
			}
			val := strings.TrimSpace(strings.Join(d.Args, " "))
			has13 := false
			hasLegacy := false
			for _, tok := range d.Args {
				for _, part := range strings.Fields(tok) {
					switch part {
					case "TLSv1.3":
						has13 = true
					case "TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2", "SSLv2", "SSLv3":
						hasLegacy = true
					}
				}
			}
			if has13 && validCtx {
				fp.TLS.HasTLS13 = true
			}
			if hasLegacy {
				fp.TLS.HasLegacyTLS = true
			}
			if hasLegacy || validCtx {
				posture := model.PosturePQCReady
				if hasLegacy || !has13 {
					posture = model.PostureQuantumVulnerable
				}
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
					Name:      "TLS (" + val + ")",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   posture,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: val},
				})
			}
			if hasLegacy {
				exempt, exemptNote := exempts.lookup(lineNo)
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "ssl_protocols:"+val),
					RuleID:      policy.RuleTLSVersion,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Proxy ssl_protocols permits classical TLS < 1.3: %s", val),
					Remediation: "Upgrade to `ssl_protocols TLSv1.3;` after confirming OpenSSL >= 3.5 and partner client compatibility.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}

		case "ssl_ecdh_curve":
			if len(d.Args) == 0 {
				continue
			}
			val := strings.TrimSpace(strings.Join(d.Args, " "))
			if isPQCTLSGroup(val) {
				if validCtx {
					fp.TLS.HasHybridKEX = true
					fp.Needs |= model.NeedOpenSSL35
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("alg:%s:%d:tls-kex", relPath, lineNo),
						Name:             val,
						AssetType:        "algorithm",
						Primitive:        "kem",
						File:             relPath,
						Line:             lineNo,
						Posture:          model.PosturePQCReady,
						NISTQuantumLevel: 3,
					})
				}
			} else {
				exempt, exemptNote := exempts.lookup(lineNo)
				fp.TLS.HasClassicalOnlyKEX = true
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:tls-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "curve:"+val),
					RuleID:      policy.RuleTLSKEX,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Proxy TLS curve list restricts KEX to classical-only groups (suppresses PQC defaults): %s", val),
					Remediation: "Configure `X25519MLKEM768:SecP384r1MLKEM1024` (with OpenSSL >= 3.5 / Envoy >= 1.34 / HAProxy >= 3.2).",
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

func isProxyConfigPath(relPath string) bool {
	if isSSHConfigPath(relPath) {
		return false
	}
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".yaml", ".yml", ".json", ".tpl", ".tf", ".go", ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".java", ".kt", ".rs", ".pem", ".crt", ".cer":
		return false
	}
	return ext == ".conf" || strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "envoy")
}
