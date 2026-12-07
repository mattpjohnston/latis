package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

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

// parseNginxConfig parses nginx configuration syntax per ngx_conf_read_token:
// whitespace separates tokens, '#' starts a comment when outside quotes at a token
// boundary, single and double quoted strings are single tokens (with backslash escapes),
// ';' terminates simple directives, and '{' / '}' delimit blocks.
// It returns ok=false on syntax errors (unclosed quotes, unbalanced braces, or trailing tokens).
func parseNginxConfig(data []byte) ([]nginxDirective, bool) {
	src := stripUTF8BOM(data)
	var dirs []nginxDirective
	var blockStack []string
	var curTokens []string
	stmtLine := 0
	line := 1
	lastSpace := true
	ok := true

	flushDirective := func() {
		if len(curTokens) == 0 {
			return
		}
		dirs = append(dirs, nginxDirective{
			Name:    strings.ToLower(curTokens[0]),
			Args:    append([]string(nil), curTokens[1:]...),
			Line:    stmtLine,
			Context: slices.Clone(blockStack),
		})
		curTokens = curTokens[:0]
		stmtLine = 0
	}

	i := 0
	n := len(src)
	for i < n {
		b := src[i]
		switch b {
		case ' ', '\t', '\r':
			lastSpace = true
			i++
		case '\n':
			line++
			lastSpace = true
			i++
		case '#':
			if lastSpace {
				for i < n && src[i] != '\n' {
					i++
				}
				continue
			}
			// '#' inside an unquoted word is part of the word.
			if len(curTokens) == 0 {
				stmtLine = line
			}
			tok, next, nextLine := readNginxUnquotedToken(src, i, line)
			curTokens = append(curTokens, tok)
			i = next
			line = nextLine
			lastSpace = false
		case ';':
			flushDirective()
			lastSpace = true
			i++
		case '{':
			if len(curTokens) == 0 {
				ok = false
			} else {
				blockStack = append(blockStack, strings.ToLower(curTokens[0]))
				curTokens = curTokens[:0]
				stmtLine = 0
			}
			lastSpace = true
			i++
		case '}':
			if len(curTokens) > 0 || len(blockStack) == 0 {
				ok = false
				curTokens = curTokens[:0]
				stmtLine = 0
			}
			if len(blockStack) > 0 {
				blockStack = blockStack[:len(blockStack)-1]
			}
			lastSpace = true
			i++
		case '"', '\'':
			if len(curTokens) == 0 {
				stmtLine = line
			}
			tok, next, nextLine, closed := readNginxQuotedToken(src, i, line)
			if !closed {
				ok = false
			}
			curTokens = append(curTokens, tok)
			i = next
			line = nextLine
			lastSpace = false
		default:
			if len(curTokens) == 0 {
				stmtLine = line
			}
			tok, next, nextLine := readNginxUnquotedToken(src, i, line)
			curTokens = append(curTokens, tok)
			i = next
			line = nextLine
			lastSpace = false
		}
	}

	if len(curTokens) > 0 || len(blockStack) > 0 {
		ok = false
	}
	return dirs, ok
}

func readNginxQuotedToken(src []byte, start, line int) (string, int, int, bool) {
	quote := src[start]
	var sb strings.Builder
	i := start + 1
	n := len(src)
	for i < n {
		b := src[i]
		if b == '\\' && i+1 < n {
			next := src[i+1]
			if next == '\n' {
				line++
			}
			sb.WriteByte(next)
			i += 2
			continue
		}
		if b == quote {
			return sb.String(), i + 1, line, true
		}
		if b == '\n' {
			line++
		}
		sb.WriteByte(b)
		i++
	}
	return sb.String(), i, line, false
}

func readNginxUnquotedToken(src []byte, start, line int) (string, int, int) {
	var sb strings.Builder
	i := start
	n := len(src)
	for i < n {
		b := src[i]
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == ';' || b == '{' || b == '}' {
			break
		}
		if b == '\\' && i+1 < n {
			next := src[i+1]
			if next == '\n' {
				line++
			}
			sb.WriteByte(next)
			i += 2
			continue
		}
		sb.WriteByte(b)
		i++
	}
	return sb.String(), i, line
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
		_, ok := parseNginxConfig(data)
		return ok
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
	dirs, parseOK := parseNginxConfig(data)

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
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	switch ext {
	case ".yaml", ".yml", ".json", ".tpl", ".tf", ".go", ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", ".java", ".kt", ".rs", ".pem", ".crt", ".cer":
		return false
	}
	return ext == ".conf" || strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "envoy")
}
