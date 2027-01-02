package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reGoModVer      = regexp.MustCompile(`(?m)^go\s+(\d+)\.(\d+)(?:\.(\d+))?`)
	reGoModDefault  = regexp.MustCompile(`^default=go(\d+)\.(\d+)(?:\.\d+)?$`)
	reDockerGo      = regexp.MustCompile(`(?i)\bgolang:(\d+)\.(\d+)`)
	reDockerAlpine  = regexp.MustCompile(`(?i)\balpine:(\d+)\.(\d+)`)
	reDockerOpenSSL = regexp.MustCompile(`(?i)\bopenssl=(\d+)\.(\d+)`)
	reDockerOpenSSH = regexp.MustCompile(`(?i)\bopenssh(?:-[a-z0-9-]+)?(?:[=:](?:\d+:)?(\d+)\.(\d+)|-(?:\d+:)?(\d+)\.(\d+)p)`)
	reDockerNode    = regexp.MustCompile(`(?i)\bnode:(\d+)`)
	rePkgNodeEngine = regexp.MustCompile(`"node"\s*:\s*"[^0-9]*(\d+)(?:\.(\d+))?`)
	rePkgJose       = regexp.MustCompile(`"jose"\s*:\s*"[^0-9]*(\d+)\.(\d+)`)
	rePkgJSONWebTok = regexp.MustCompile(`"jsonwebtoken"\s*:`)
	reCargoRustls   = regexp.MustCompile(`rustls\s*=\s*(?:"[^0-9]*(\d+)\.(\d+)\.(\d+)|\{[^}]*version\s*=\s*"[^0-9]*(\d+)\.(\d+)\.(\d+))`)
	reCargoRingFeat = regexp.MustCompile(`rustls\s*=\s*\{[^}]*"ring"`)
)

func scanRuntimeManifest(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture) {
	base := strings.ToLower(filepath.Base(relPath))
	isTest := isTestPath(relPath)

	switch {
	case base == "go.mod":
		inGodebugBlock := false
		var (
			explicitState  goMLKEMSetting
			explicitLine   int
			explicitExempt bool
			explicitNote   string
			defaultTok     string
			defaultLine    int
			defaultExempt  bool
			defaultNote    string
		)
		recordGoModGodebugTokens := func(tokens []string, lineNo int, exempt bool, exemptNote string) {
			for _, tok := range tokens {
				if unq, err := strconv.Unquote(tok); err == nil {
					tok = unq
				}
				for _, part := range strings.Split(tok, ",") {
					if eff := effectiveTLSMLKEMSetting(part); eff != goMLKEMUnset {
						explicitState = eff
						explicitLine = lineNo
						explicitExempt = exempt
						explicitNote = exemptNote
					}
					if maj, minVer, ok := parseGoDebugDefaultVersion(part); ok {
						if maj == 1 && minVer < pol.MinGoMinor {
							defaultTok = part
							defaultLine = lineNo
							defaultExempt = exempt
							defaultNote = exemptNote
						} else {
							defaultTok = ""
						}
					}
				}
			}
		}
		for idx, line := range lines {
			lineNo := idx + 1
			exempt, exemptNote := hasInlineExemption(line)
			if m := reGoModVer.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj == 1 && minVer < pol.MinGoMinor {
					fp.Pins |= model.PinGoModPre124
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("go-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Go %d.%d predates Go 1.%d default X25519MLKEM768 TLS support", maj, minVer, pol.MinGoMinor),
						Remediation: fmt.Sprintf("Upgrade `go.mod` to `go 1.%d` or newer (Go 1.26+ adds SecP384r1MLKEM1024).", pol.MinGoMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			}
			code := line
			if cIdx := strings.Index(code, "//"); cIdx >= 0 {
				code = code[:cIdx]
			}
			code = strings.TrimSpace(code)
			if code == "" {
				continue
			}
			if inGodebugBlock {
				if closeIdx := strings.Index(code, ")"); closeIdx >= 0 {
					inGodebugBlock = false
					before := strings.TrimSpace(code[:closeIdx])
					if before != "" {
						recordGoModGodebugTokens(strings.Fields(before), lineNo, exempt, exemptNote)
					}
					continue
				}
				recordGoModGodebugTokens(strings.Fields(code), lineNo, exempt, exemptNote)
				continue
			}
			fields := strings.Fields(code)
			if len(fields) == 0 || fields[0] != "godebug" {
				continue
			}
			rest := strings.TrimSpace(code[len("godebug"):])
			if strings.HasPrefix(rest, "(") {
				inner := rest[1:]
				if closeIdx := strings.Index(inner, ")"); closeIdx >= 0 {
					recordGoModGodebugTokens(strings.Fields(inner[:closeIdx]), lineNo, exempt, exemptNote)
				} else {
					inGodebugBlock = true
					recordGoModGodebugTokens(strings.Fields(inner), lineNo, exempt, exemptNote)
				}
				continue
			}
			recordGoModGodebugTokens(strings.Fields(rest), lineNo, exempt, exemptNote)
		}
		// In Go, explicit godebug settings override default=go1.x regardless of order.
		if explicitState.disables() {
			fp.TLS.HasClassicalOnlyKEX = true
			msg := "go.mod godebug directive disables Go's post-quantum X25519MLKEM768 key exchange (`tlsmlkem=0`)"
			if explicitState == goMLKEMBisectConditional {
				msg = "go.mod godebug directive sets a stack-dependent `tlsmlkem=0` bisect pattern, conditionally disabling Go's post-quantum X25519MLKEM768 key exchange"
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "gomod-godebug-tlsmlkem0"),
				RuleID:      policy.RuleTLSKEX, File: relPath, Line: explicitLine,
				Message:     msg,
				Remediation: "Remove `tlsmlkem=0` from `go.mod` `godebug` directives unless tied to a time-bounded waiver.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: explicitExempt, ExemptNote: explicitNote, IsTest: isTest,
			})
		} else if explicitState == goMLKEMUnset && defaultTok != "" {
			fp.TLS.HasClassicalOnlyKEX = true
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "gomod-godebug-"+defaultTok),
				RuleID:      policy.RuleTLSKEX, File: relPath, Line: defaultLine,
				Message:     fmt.Sprintf("go.mod `godebug %s` reverts Go TLS defaults to pre-1.%d behavior (disables default X25519MLKEM768)", defaultTok, pol.MinGoMinor),
				Remediation: fmt.Sprintf("Remove `godebug %s` or raise it to `default=go1.%d` or newer.", defaultTok, pol.MinGoMinor),
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: defaultExempt, ExemptNote: defaultNote, IsTest: isTest,
			})
		}

	case strings.HasPrefix(base, "dockerfile"):
		var (
			stageState  goMLKEMSetting
			stageLine   int
			stageExempt bool
			stageNote   string
		)
		flushDockerStageGoDebug := func() {
			if !stageState.disables() {
				return
			}
			fp.TLS.HasClassicalOnlyKEX = true
			msg := "Dockerfile ENV sets GODEBUG with `tlsmlkem=0`, disabling Go's post-quantum X25519MLKEM768 key exchange"
			if stageState == goMLKEMBisectConditional {
				msg = "Dockerfile ENV sets GODEBUG with a stack-dependent `tlsmlkem=0` bisect pattern, conditionally disabling Go's post-quantum X25519MLKEM768 key exchange"
			}
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleTLSKEX, relPath, "docker-godebug-tlsmlkem0"),
				RuleID:      policy.RuleTLSKEX, File: relPath, Line: stageLine,
				Message:     msg,
				Remediation: "Remove `tlsmlkem=0` from Dockerfile `ENV GODEBUG` unless tied to a time-bounded waiver.",
				Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable,
				Exempted: stageExempt, ExemptNote: stageNote, IsTest: isTest,
			})
			stageState = goMLKEMUnset
			stageLine = 0
			stageExempt = false
			stageNote = ""
		}
		escapeChar, instructions := parseDockerfileLogicalInstructions(lines)
		for _, inst := range instructions {
			trimmed := strings.TrimSpace(inst.text)
			keyword, rest, hasRest := cutDockerfileKeyword(trimmed)
			switch {
			case strings.EqualFold(keyword, "FROM"):
				flushDockerStageGoDebug()
			case strings.EqualFold(keyword, "ENV") && hasRest:
				for _, val := range dockerfileEnvGODEBUGValues(rest, escapeChar) {
					eff := effectiveTLSMLKEMSetting(val)
					switch {
					case eff.disables():
						stageState = eff
						stageLine = inst.startLine
						stageExempt = inst.exempt
						stageNote = inst.exemptNote
					case eff == goMLKEMEnabled:
						stageState = goMLKEMEnabled
						stageLine = 0
						stageExempt = false
						stageNote = ""
					case !strings.Contains(val, "$GODEBUG") && !strings.Contains(val, "${GODEBUG}"):
						stageState = goMLKEMUnset
						stageLine = 0
						stageExempt = false
						stageNote = ""
					}
				}
			}
		}
		flushDockerStageGoDebug()

		for idx, line := range lines {
			lineNo := idx + 1
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "#") {
				continue
			}
			exempt, exemptNote := hasInlineExemption(line)
			if m := reDockerGo.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj == 1 && minVer < pol.MinGoMinor {
					fp.Pins |= model.PinDockerGoPre124
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-go-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile uses golang:%d.%d (< golang:1.%d PQC TLS default)", maj, minVer, pol.MinGoMinor),
						Remediation: fmt.Sprintf("Upgrade base image to `golang:1.%d+`.", pol.MinGoMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerAlpine.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < 3 || (maj == 3 && minVer < pol.MinAlpineMinor) {
					fp.Pins |= model.PinOpenSSLPre35
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-alpine-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile base alpine:%d.%d ships OpenSSL < 3.%d", maj, minVer, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade to `alpine:3.%d+` (OpenSSL 3.%d LTS with native ML-KEM and ML-DSA).", pol.MinAlpineMinor, pol.MinOpenSSLMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			if m := reDockerOpenSSL.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < 3 || (maj == 3 && minVer < pol.MinOpenSSLMinor) {
					fp.Pins |= model.PinOpenSSLPre35
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-openssl-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile pins OpenSSL %d.%d (< OpenSSL 3.%d ML-KEM/ML-DSA)", maj, minVer, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade OpenSSL pin to `>= 3.%d.0`.", pol.MinOpenSSLMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
			for _, m := range reDockerOpenSSH.FindAllStringSubmatch(line, -1) {
				sMaj, sMin := m[1], m[2]
				if sMaj == "" {
					sMaj, sMin = m[3], m[4]
				}
				maj, _ := strconv.Atoi(sMaj)
				minVer, _ := strconv.Atoi(sMin)
				if maj < pol.MinOpenSSHMajor || (maj == pol.MinOpenSSHMajor && minVer < pol.MinOpenSSHMinor) {
					fp.Pins |= model.PinOpenSSHPre106
				}
			}
			if m := reDockerNode.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				if maj < pol.MinNodeMajor {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("docker-node-%d", maj)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dockerfile uses node:%d (< Node %d / OpenSSL 3.%d)", maj, pol.MinNodeMajor, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade to Node %d.%d+ (OpenSSL 3.%d + native ML-KEM/ML-DSA APIs).", pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinOpenSSLMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable,
						Exempted: exempt, ExemptNote: exemptNote, IsTest: isTest,
					})
				}
			}
		}

	case base == "package.json":
		for idx, line := range lines {
			lineNo := idx + 1
			if m := rePkgNodeEngine.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < pol.MinNodeMajor {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("node-engine-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("package.json targets Node %d.%d (< Node %d.%d OpenSSL 3.%d + ML-DSA support)", maj, minVer, pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinOpenSSLMinor),
						Remediation: fmt.Sprintf("Upgrade Node engine floor to `>=%d.%d.0`.", pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				} else if maj == pol.MinNodeMajor && minVer < pol.MinNodeMLDSAMinor {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, "node-engine-24-pre-7"),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("package.json Node >=%d floor permits <%d.%d.0 (native ML-DSA WebCrypto/crypto APIs landed in Node %d.%d.0)", pol.MinNodeMajor, pol.MinNodeMajor, pol.MinNodeMLDSAMinor, pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Remediation: fmt.Sprintf("Raise engines.node floor to `>=%d.%d.0` if using ML-DSA signing.", pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
						Severity:    model.SeverityNote, Posture: model.PostureStopgap, IsTest: isTest,
					})
				}
			}
			if rePkgJSONWebTok.MatchString(line) {
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, "pkg-jsonwebtoken"),
					RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
					Message:     "Dependency `jsonwebtoken` has no ML-DSA support (classical asymmetric JWS only)",
					Remediation: fmt.Sprintf("Migrate asymmetric JWT signing to `jose >= %d.%d.0` on Node >= %d.%d.0.", pol.MinJoseMajor, pol.MinJoseMinor, pol.MinNodeMajor, pol.MinNodeMLDSAMinor),
					Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
			if m := rePkgJose.FindStringSubmatch(line); m != nil {
				maj, _ := strconv.Atoi(m[1])
				minVer, _ := strconv.Atoi(m[2])
				if maj < pol.MinJoseMajor || (maj == pol.MinJoseMajor && minVer < pol.MinJoseMinor) {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("pkg-jose-%d.%d", maj, minVer)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("Dependency `jose` floor %d.%d allows < %d.%d.0 (ML-DSA JWS support landed in jose %d.%d.0)", maj, minVer, pol.MinJoseMajor, pol.MinJoseMinor, pol.MinJoseMajor, pol.MinJoseMinor),
						Remediation: fmt.Sprintf("Pin `jose` to `>=%d.%d.0` and commit a lockfile.", pol.MinJoseMajor, pol.MinJoseMinor),
						Severity:    model.SeverityNote, Posture: model.PostureStopgap, IsTest: isTest,
					})
				}
			}
		}

	case base == "cargo.toml":
		for idx, line := range lines {
			lineNo := idx + 1
			if reCargoRingFeat.MatchString(line) {
				fp.TLS.HasClassicalOnlyKEX = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, "cargo-rustls-ring"),
					RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
					Message:     "Cargo.toml enables rustls `ring` feature (no post-quantum ML-KEM support)",
					Remediation: fmt.Sprintf("Use rustls >= 0.%d.%d with default `aws-lc-rs` crypto provider.", pol.MinRustlsMinor, pol.MinRustlsPatch),
					Severity:    model.SeverityError, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
				})
			}
			if m := reCargoRustls.FindStringSubmatch(line); m != nil {
				s1, s2, s3 := m[1], m[2], m[3]
				if s1 == "" {
					s1, s2, s3 = m[4], m[5], m[6]
				}
				maj, _ := strconv.Atoi(s1)
				minVer, _ := strconv.Atoi(s2)
				pat, _ := strconv.Atoi(s3)
				if maj == 0 && (minVer < pol.MinRustlsMinor || (minVer == pol.MinRustlsMinor && pat < pol.MinRustlsPatch)) {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleDepFloor, relPath, fmt.Sprintf("rustls-%d.%d.%d", maj, minVer, pat)),
						RuleID:      policy.RuleDepFloor, File: relPath, Line: lineNo,
						Message:     fmt.Sprintf("rustls %d.%d.%d predates 0.%d.%d default X25519MLKEM768 support", maj, minVer, pat, pol.MinRustlsMinor, pol.MinRustlsPatch),
						Remediation: fmt.Sprintf("Upgrade `rustls` to `>= 0.%d.%d` with `aws-lc-rs`.", pol.MinRustlsMinor, pol.MinRustlsPatch),
						Severity:    model.SeverityWarning, Posture: model.PostureQuantumVulnerable, IsTest: isTest,
					})
				}
			}
		}
	}
}

type dockerfileInstruction struct {
	startLine  int
	text       string
	exempt     bool
	exemptNote string
}

// parseDockerfileLogicalInstructions joins BuildKit-style line continuations
// (trailing escape character followed by optional spaces/tabs, skipping
// intermediate blank and comment lines) while preserving inner argument
// whitespace and the starting physical line number of each instruction.
func parseDockerfileLogicalInstructions(lines []string) (byte, []dockerfileInstruction) {
	escapeChar := byte('\\')
	inDirectives := true
	sawEscapeDirective := false

	var instructions []dockerfileInstruction
	var cur strings.Builder
	inCont := false
	startLine := 0
	exempt := false
	exemptNote := ""

	stripContinuation := func(raw string) (string, bool) {
		end := len(raw)
		for end > 0 && (raw[end-1] == ' ' || raw[end-1] == '\t') {
			end--
		}
		if end > 0 && raw[end-1] == escapeChar {
			return raw[:end-1], true
		}
		return raw, false
	}

	flush := func() {
		if cur.Len() == 0 {
			return
		}
		instructions = append(instructions, dockerfileInstruction{
			startLine:  startLine,
			text:       cur.String(),
			exempt:     exempt,
			exemptNote: exemptNote,
		})
		cur.Reset()
		inCont = false
		startLine = 0
		exempt = false
		exemptNote = ""
	}

	for idx, rawLine := range lines {
		lineNo := idx + 1
		line := strings.TrimSuffix(rawLine, "\r")
		trimmed := strings.TrimSpace(line)

		if inDirectives {
			if strings.HasPrefix(trimmed, "#") {
				body := strings.TrimSpace(trimmed[1:])
				if k, v, ok := strings.Cut(body, "="); ok {
					key := strings.TrimSpace(k)
					switch {
					case strings.EqualFold(key, "escape"):
						v = strings.TrimSpace(v)
						if !sawEscapeDirective && (v == `\` || v == "`") {
							escapeChar = v[0]
							sawEscapeDirective = true
						}
						continue
					case strings.EqualFold(key, "syntax"), strings.EqualFold(key, "check"):
						continue
					}
				}
			}
			inDirectives = false
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if inCont {
				if ex, note := hasInlineExemption(line); ex && !exempt {
					exempt = true
					exemptNote = note
				}
			}
			continue
		}

		if ex, note := hasInlineExemption(line); ex && !exempt {
			exempt = true
			exemptNote = note
		}
		frag, continues := stripContinuation(line)
		if !inCont {
			startLine = lineNo
			cur.WriteString(strings.TrimLeft(frag, " \t"))
		} else {
			cur.WriteString(frag)
		}
		if continues {
			inCont = true
			continue
		}
		flush()
	}
	flush()
	return escapeChar, instructions
}

func cutDockerfileKeyword(s string) (keyword, rest string, hasRest bool) {
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, "", false
	}
	rest = strings.TrimLeft(s[i:], " \t")
	return s[:i], rest, rest != ""
}

func dockerfileEnvGODEBUGValues(body string, escapeChar byte) []string {
	firstTok, afterFirst, hasAfter := cutDockerfileKeyword(body)
	if firstTok == "" {
		return nil
	}
	if !strings.Contains(firstTok, "=") {
		if firstTok == "GODEBUG" && hasAfter {
			return []string{afterFirst}
		}
		return nil
	}
	tokens := splitDockerfileEnvTokens(body, escapeChar)
	var vals []string
	for _, tok := range tokens {
		k, v, ok := strings.Cut(tok, "=")
		if ok && k == "GODEBUG" {
			vals = append(vals, v)
		}
	}
	return vals
}

func splitDockerfileEnvTokens(s string, escapeChar byte) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == escapeChar && quote == '"' && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
				continue
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '"', '\'':
			quote = c
			inTok = true
		case ' ', '\t':
			if inTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			if c == escapeChar && i+1 < len(s) {
				i++
				cur.WriteByte(s[i])
				inTok = true
				continue
			}
			cur.WriteByte(c)
			inTok = true
		}
	}
	if inTok {
		tokens = append(tokens, cur.String())
	}
	return tokens
}
