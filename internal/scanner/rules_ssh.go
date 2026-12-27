package scanner

import (
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func isSSHConfigPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(lower)
	return strings.HasPrefix(base, "sshd_config") ||
		strings.HasPrefix(base, "ssh_config") ||
		strings.HasPrefix(lower, "ssh/") ||
		strings.Contains(lower, "/ssh/") ||
		strings.HasPrefix(lower, "sshd_config.d/") ||
		strings.Contains(lower, "/sshd_config.d/") ||
		strings.HasPrefix(lower, "ssh_config.d/") ||
		strings.Contains(lower, "/ssh_config.d/")
}

// SplitSSHKeyword extracts the leading directive keyword from an OpenSSH
// sshd_config line, matching OpenSSH's servconf.c/strdelim tokenizer: servconf.c
// strips leading whitespace before calling strdelim, then scans unquoted text up
// to whitespace, '=', or '"', joins an inline double-quoted segment
// (`"Match" ...`, `M"atch" ...`, `I"nclude"/path`), stops at the closing quote,
// retries at most once when the first token is empty (`""` or a leading `=`,
// matching servconf.c's `if (*arg == '\0') arg = strdelim(&cp)`), and fails closed
// on unclosed quotes.
//
// Client ssh_config (readconf.c) differs when a line has leading whitespace:
// readconf.c does not trim leading whitespace first, so leading whitespace (plus
// at most one following '=') consumes the single empty-token retry and causes
// indented `""Keyword` lines to be ignored. Use splitSSHKeyword with isClient=true
// for client configs.
func SplitSSHKeyword(s string) (keyword, rest string, quoted bool, ok bool) {
	return splitSSHKeyword(s, false)
}

func splitSSHKeyword(s string, isClient bool) (keyword, rest string, quoted bool, ok bool) {
	retried := false
	if isClient && len(s) > 0 && isSSHWhitespace(s[0]) {
		// In OpenSSH readconf.c, the initial strdelim(&s) call sees leading
		// whitespace, skips it plus at most one following '=' and trailing
		// whitespace, and returns an empty token — consuming readconf.c's single
		// empty-token retry before parsing the next token.
		s = strings.TrimLeftFunc(s, isSSHWhitespaceRune)
		if len(s) > 0 && s[0] == '=' {
			s = strings.TrimLeftFunc(s[1:], isSSHWhitespaceRune)
		}
		retried = true
	}
	for {
		s = strings.TrimLeftFunc(s, isSSHWhitespaceRune)
		if s == "" || s[0] == '#' {
			return "", "", false, false
		}
		if s[0] == '=' {
			if retried {
				return "", "", false, false
			}
			retried = true
			s = s[1:]
			continue
		}
		i := 0
		for i < len(s) && !isSSHWhitespace(s[i]) && s[i] != '=' && s[i] != '"' {
			i++
		}
		if i == len(s) || isSSHWhitespace(s[i]) || s[i] == '=' {
			if i == 0 {
				return "", "", false, false
			}
			return s[:i], s[i:], false, true
		}
		// Hit '"' at index i: OpenSSH strdelim strips the opening quote, consumes
		// through the matching closing quote, and terminates the token there.
		prefix := s[:i]
		closeRel := strings.IndexByte(s[i+1:], '"')
		if closeRel < 0 {
			return "", "", true, false
		}
		kw := prefix + s[i+1:i+1+closeRel]
		rest = s[i+1+closeRel+1:]
		if kw == "" {
			if retried {
				return "", "", false, false
			}
			retried = true
			s = rest
			continue
		}
		return kw, rest, true, true
	}
}

// isSSHIncludeLine reports whether line begins with the OpenSSH Include keyword
// (case-insensitive, unquoted or double-quoted) as a standalone directive token,
// BEFORE '#' comment stripping, so malformed forms like `Include # /etc/...`,
// `Include =`, or bare `Include` are never silently skipped or copied verbatim
// into materialized configs.
func isSSHIncludeLine(line string, isClient bool) bool {
	s := strings.TrimRightFunc(line, isSSHWhitespaceRune)
	kw, _, _, ok := splitSSHKeyword(s, isClient)
	return ok && strings.EqualFold(kw, "include")
}

func isSSHWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func isSSHWhitespaceRune(r rune) bool {
	return r == ' ' || r == '\t' || r == '\r' || r == '\n'
}

// hasSSHControlChar reports whether line contains any ASCII control byte other than tab
// (after stripping at most one trailing CR for standard CRLF line endings).
func hasSSHControlChar(line string) bool {
	trimmed := strings.TrimSuffix(line, "\r")
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return true
		}
	}
	return false
}

// parseSSHDirective parses an OpenSSH config line according to sshd_config(5)/ssh_config(5)
// and OpenSSH's WHITESPACE (" \t\r\n") tokenizer: keywords are case-insensitive and
// separated from arguments by whitespace (including CR) or optional whitespace around '='.
func parseSSHDirective(line string, isClient bool) (keyword, value string, ok bool) {
	s := strings.TrimRightFunc(line, isSSHWhitespaceRune)
	kw, rest, quoted, kwOK := splitSSHKeyword(s, isClient)
	if !kwOK || rest == "" {
		return "", "", false
	}
	keyword = strings.ToLower(kw)

	j := 0
	for j < len(rest) && isSSHWhitespace(rest[j]) {
		j++
	}
	if j < len(rest) && rest[j] == '=' {
		j++
		for j < len(rest) && isSSHWhitespace(rest[j]) {
			j++
		}
	} else if j == 0 && !quoted {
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
	for k < len(rest) && !isSSHWhitespace(rest[k]) && rest[k] != '#' {
		k++
	}
	value = strings.TrimSpace(rest[:k])
	if value == "" {
		return "", "", false
	}
	return keyword, value, true
}

func isSSHServerConfigPath(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	base := path.Base(lower)
	return strings.HasPrefix(base, "sshd_config") ||
		strings.HasPrefix(lower, "sshd_config.d/") ||
		strings.Contains(lower, "/sshd_config.d/")
}

func sshAuthFindingSeverity(pol policy.Policy, d policy.Decision) model.Severity {
	sev := pol.AuthFindingSeverity(model.SeverityWarning)
	if d.Severity == model.SeverityError {
		return model.SeverityError
	}
	return sev
}

func formatSSHAuthMessage(directive, reason string) string {
	if strings.HasPrefix(reason, "SSH-ML-DSA ") {
		return fmt.Sprintf("OpenSSH %s uses %s", directive, reason)
	}
	return fmt.Sprintf("OpenSSH %s permits %s", directive, reason)
}

func sshKexRemediation(pol policy.Policy) string {
	if !pol.AllowSntrupFallback || !pol.AllowClassicalStopgap {
		return "Set `KexAlgorithms mlkem768x25519-sha256` (OpenSSH >= 9.9)."
	}
	return "Set `KexAlgorithms mlkem768x25519-sha256` (OpenSSH >= 9.9; optionally keep `sntrup761x25519-sha512` only for OpenSSH 9.0-9.8 transition peers)."
}

func sshHostKeyRemediation(pol policy.Policy) string {
	switch {
	case pol.MinPQCSigLevel > 2 && !pol.AllowClassicalStopgap:
		return "Migrate `HostKeyAlgorithms` to composite `ssh-mldsa87-p384`."
	case !pol.AllowClassicalStopgap:
		return "Migrate to OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`."
	case pol.MinPQCSigLevel > 2:
		return "Migrate to composite `ssh-mldsa87-p384`, or use `ecdsa-sha2-nistp384` / verified 3072-bit RSA stopgap where peers lag."
	default:
		return "Migrate to OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`, or use `ecdsa-sha2-nistp384` / verified 3072-bit RSA stopgap where peers lag."
	}
}

func sshPubkeyRemediation(pol policy.Policy) string {
	switch {
	case pol.MinPQCSigLevel > 2 && !pol.AllowClassicalStopgap:
		return "Pin `PubkeyAcceptedAlgorithms` to composite `ssh-mldsa87-p384`."
	case !pol.AllowClassicalStopgap:
		return "Pin `PubkeyAcceptedAlgorithms` to OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`."
	case pol.MinPQCSigLevel > 2:
		return "Pin `PubkeyAcceptedAlgorithms` to composite `ssh-mldsa87-p384` or `ecdsa-sha2-nistp384` interim stopgap."
	default:
		return "Pin `PubkeyAcceptedAlgorithms` to composite ML-DSA (OpenSSH 10.6+) or `ecdsa-sha2-nistp384` interim stopgap."
	}
}

func sshCASigRemediation(pol policy.Policy) string {
	if pol.MinPQCSigLevel > 2 {
		return "Remove obsolete `@openssh.com` ML-DSA names from `CASignatureAlgorithms` and use `ssh-mldsa87-p384`."
	}
	return "Remove obsolete `@openssh.com` ML-DSA names from `CASignatureAlgorithms` and use OpenSSH 10.6 `ssh-mldsa44-ed25519`."
}

func sshPubkeyOmittedRemediation(pol policy.Policy) string {
	switch {
	case pol.MinPQCSigLevel > 2 && !pol.AllowClassicalStopgap:
		return "Add explicit `PubkeyAcceptedAlgorithms ssh-mldsa87-p384`."
	case !pol.AllowClassicalStopgap:
		return "Add explicit `PubkeyAcceptedAlgorithms` pinned to OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`."
	default:
		return "Add explicit `PubkeyAcceptedAlgorithms` once client fleet supports composite ML-DSA or P-384 user keys."
	}
}

type sshEvalState struct {
	hasAnySSHDirective       bool
	hasGlobalPubkeyDirective bool
	seenGlobalInclude        bool
	seenGlobalKex            bool
	seenGlobalHostKey        bool
	seenGlobalPubkey         bool
	seenGlobalCASig          bool
	seenGlobalWarnWeakCrypto bool
}

// isUnconditionalHostWildcard reports whether an OpenSSH `Host ...` line matches
// all hosts unconditionally (e.g. `Host *`). Any specific pattern or negation
// (such as `Host * !legacy.example.com` or `Host bastion`) returns false.
func isUnconditionalHostWildcard(line string, isClient bool) bool {
	s := strings.TrimRightFunc(line, isSSHWhitespaceRune)
	_, rest, _, ok := splitSSHKeyword(s, isClient)
	if !ok {
		return false
	}
	j := 0
	for j < len(rest) && isSSHWhitespace(rest[j]) {
		j++
	}
	if j < len(rest) && rest[j] == '=' {
		j++
	}
	rest = rest[j:]

	count := 0
	for len(rest) > 0 {
		k := 0
		for k < len(rest) && isSSHWhitespace(rest[k]) {
			k++
		}
		rest = rest[k:]
		if len(rest) == 0 || rest[0] == '#' {
			break
		}
		var tok string
		if rest[0] == '"' {
			end := strings.IndexByte(rest[1:], '"')
			if end >= 0 {
				tok = rest[1 : 1+end]
				rest = rest[end+2:]
			} else {
				tok = rest[1:]
				rest = ""
			}
		} else {
			end := 0
			for end < len(rest) && !isSSHWhitespace(rest[end]) && rest[end] != '#' {
				end++
			}
			tok = rest[:end]
			rest = rest[end:]
		}
		if tok != "*" {
			return false
		}
		count++
	}
	return count > 0
}

func scanSSHConfig(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	state := &sshEvalState{}
	evalSSHDirectives(relPath, lines, false, false, false, isSSHServerConfigPath(relPath), pol, state, fp, assets, func(_ int, inMatchBlock, inScopedHostBlock bool) {
		fp.SSH.HasInclude = true
		if !inMatchBlock && !inScopedHostBlock {
			state.seenGlobalInclude = true
		}
	})
	finalizeSSHPubkeyOmitted(relPath, pol, state, fp)
}

func evalSSHDirectives(
	relPath string,
	lines []string,
	parentInMatch bool,
	parentScopedHost bool,
	isIncluded bool,
	isServerConfig bool,
	pol policy.Policy,
	state *sshEvalState,
	fp *model.FilePosture,
	assets *[]model.Asset,
	onInclude func(lineIdx int, inMatchBlock, inScopedHostBlock bool),
) {
	isTest := isTestPath(relPath)
	isClient := !isServerConfig
	inMatchBlock := parentInMatch
	inScopedHostBlock := parentScopedHost

	for idx, line := range lines {
		lineNo := idx + 1
		lineHasCtrl := hasSSHControlChar(line)
		if isSSHIncludeLine(line, isClient) {
			if lineHasCtrl {
				fp.SSH.HasControlChar = true
			}
			if onInclude != nil {
				onInclude(idx, inMatchBlock, inScopedHostBlock)
			}
			continue
		}
		kw, val, ok := parseSSHDirective(line, isClient)
		if !ok {
			if lineHasCtrl && strings.TrimSpace(line) != "" && !strings.HasPrefix(strings.TrimSpace(line), "#") {
				fp.SSH.HasControlChar = true
			}
			continue
		}
		if lineHasCtrl {
			fp.SSH.HasControlChar = true
		}
		if kw == "match" {
			inMatchBlock = true
			continue
		}
		if kw == "host" {
			// Per ssh_config(5), a conditional Include keeps its enclosing Host/Match predicate
			// across the included file even if the included file contains `Host *`.
			inScopedHostBlock = parentScopedHost || !isUnconditionalHostWildcard(line, isClient)
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)
		allowPositive := !lineHasCtrl && !state.seenGlobalInclude

		switch kw {
		case "kexalgorithms":
			state.hasAnySSHDirective = true
			isScoped := inMatchBlock || inScopedHostBlock
			isFirstGlobal := !isScoped && !state.seenGlobalKex
			if isFirstGlobal {
				state.seenGlobalKex = true
			}
			trimmedVal := strings.TrimSpace(val)
			hasDefaultModifier := strings.HasPrefix(trimmedVal, "-") || strings.HasPrefix(trimmedVal, "+") || strings.HasPrefix(trimmedVal, "^")
			hasMLKEM := false
			hasSntrup := false
			if !hasDefaultModifier {
				for _, a := range strings.Split(val, ",") {
					la := strings.ToLower(strings.TrimSpace(a))
					if la == "" || strings.HasPrefix(la, "-") {
						continue
					}
					if strings.Contains(la, "mlkem") {
						hasMLKEM = true
					} else if strings.Contains(la, "sntrup761") {
						hasSntrup = true
					}
				}
			}

			if hasMLKEM {
				if isFirstGlobal && allowPositive {
					fp.SSH.HasMLKEMKEX = true
					if assets != nil {
						*assets = append(*assets, model.Asset{
							BomRef:           fmt.Sprintf("alg:%s:%d:ssh-kex", relPath, lineNo),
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
				if hasSntrup && !pol.AllowSntrupFallback && (isFirstGlobal || isScoped || isIncluded) {
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, relPath, "ssh-sntrup:"+val),
						RuleID:      policy.RuleSSHKEX,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("OpenSSH KexAlgorithms includes non-NIST fallback sntrup761x25519-sha512 under strict policy: %s", val),
						Remediation: "Remove `sntrup761x25519-sha512` once all peers run OpenSSH >= 9.9 (`mlkem768x25519-sha256`).",
						Severity:    model.SeverityWarning,
						Posture:     model.PostureStopgap,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
			} else if isFirstGlobal || isScoped || isIncluded {
				fp.SSH.HasClassicalOnlyKEX = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("alg:%s:%d:ssh-kex", relPath, lineNo),
						Name:      val,
						AssetType: "algorithm",
						Primitive: "key-agree",
						File:      relPath,
						Line:      lineNo,
						Posture:   model.PostureQuantumVulnerable,
					})
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, relPath, "ssh-kex:"+val),
					RuleID:      policy.RuleSSHKEX,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenSSH KexAlgorithms uses classical-only KEX: %s", val),
					Remediation: sshKexRemediation(pol),
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}

		case "hostkeyalgorithms":
			state.hasAnySSHDirective = true
			if policy.HasValidSSHMLDSA(val) {
				fp.Needs |= model.NeedOpenSSH106
			}
			isScoped := inMatchBlock || inScopedHostBlock
			isFirstGlobal := !isScoped && !state.seenGlobalHostKey
			if isFirstGlobal {
				state.seenGlobalHostKey = true
			}
			// OpenSSH first-value-wins: ignore duplicate global directives after the first one
			// in the main file, except obsolete @openssh.com ML-DSA names which sshd/ssh reject at parse time.
			if !isScoped && !isFirstGlobal && !isIncluded {
				if obs := policy.EvaluateObsoleteSSHMLDSA(val); obs.Reason != "" {
					fp.SSH.HasWeakAuth = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-hostkey:"+val),
						RuleID:      policy.RuleSSHAuth,
						File:        relPath,
						Line:        lineNo,
						Message:     formatSSHAuthMessage("HostKeyAlgorithms", obs.Reason),
						Remediation: sshHostKeyRemediation(pol),
						Severity:    sshAuthFindingSeverity(pol, obs),
						Posture:     obs.Posture,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
				continue
			}
			d := pol.EvaluateSSHHostKey(val)
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:ssh-hostkey", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "signature",
					File:      relPath,
					Line:      lineNo,
					Posture:   d.Posture,
				})
			}
			if d.Reason != "" {
				fp.SSH.HasWeakAuth = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-hostkey:"+val),
					RuleID:      policy.RuleSSHAuth,
					File:        relPath,
					Line:        lineNo,
					Message:     formatSSHAuthMessage("HostKeyAlgorithms", d.Reason),
					Remediation: sshHostKeyRemediation(pol),
					Severity:    sshAuthFindingSeverity(pol, d),
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if isFirstGlobal && allowPositive && pol.IsCompliantPosture(d.Posture) {
				fp.SSH.HasCompliantHostKey = true
			}

		case "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes":
			state.hasAnySSHDirective = true
			if policy.HasValidSSHMLDSA(val) {
				fp.Needs |= model.NeedOpenSSH106
			}
			isScoped := inMatchBlock || inScopedHostBlock
			isFirstGlobal := !isScoped && !state.seenGlobalPubkey
			if isFirstGlobal {
				state.seenGlobalPubkey = true
				state.hasGlobalPubkeyDirective = true
			}
			if !isScoped && !isFirstGlobal && !isIncluded {
				if obs := policy.EvaluateObsoleteSSHMLDSA(val); obs.Reason != "" {
					fp.SSH.HasWeakAuth = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-pubkey:"+val),
						RuleID:      policy.RuleSSHAuth,
						File:        relPath,
						Line:        lineNo,
						Message:     formatSSHAuthMessage("PubkeyAcceptedAlgorithms", obs.Reason),
						Remediation: sshPubkeyRemediation(pol),
						Severity:    sshAuthFindingSeverity(pol, obs),
						Posture:     obs.Posture,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
				continue
			}
			d := pol.EvaluateSSHPubkey(val)
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:ssh-pubkey", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "signature",
					File:      relPath,
					Line:      lineNo,
					Posture:   d.Posture,
				})
			}
			if d.Reason != "" {
				fp.SSH.HasWeakAuth = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-pubkey:"+val),
					RuleID:      policy.RuleSSHAuth,
					File:        relPath,
					Line:        lineNo,
					Message:     formatSSHAuthMessage("PubkeyAcceptedAlgorithms", d.Reason),
					Remediation: sshPubkeyRemediation(pol),
					Severity:    sshAuthFindingSeverity(pol, d),
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if isFirstGlobal && allowPositive && pol.IsCompliantPosture(d.Posture) {
				fp.SSH.HasCompliantPubkey = true
			}

		case "casignaturealgorithms":
			if policy.HasValidSSHMLDSA(val) {
				fp.Needs |= model.NeedOpenSSH106
			}
			isScoped := inMatchBlock || inScopedHostBlock
			isFirstGlobal := !isScoped && !state.seenGlobalCASig
			if isFirstGlobal {
				state.seenGlobalCASig = true
			}
			if !isScoped && !isFirstGlobal && !isIncluded {
				if d := policy.EvaluateObsoleteSSHMLDSA(val); d.Reason != "" {
					state.hasAnySSHDirective = true
					fp.SSH.HasWeakAuth = true
					fp.Findings = append(fp.Findings, model.Finding{
						Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-casig:"+val),
						RuleID:      policy.RuleSSHAuth,
						File:        relPath,
						Line:        lineNo,
						Message:     fmt.Sprintf("OpenSSH CASignatureAlgorithms permits %s", d.Reason),
						Remediation: sshCASigRemediation(pol),
						Severity:    d.Severity,
						Posture:     d.Posture,
						Exempted:    exempt,
						ExemptNote:  exemptNote,
						IsTest:      isTest,
					})
				}
				continue
			}
			if d := policy.EvaluateObsoleteSSHMLDSA(val); d.Reason != "" {
				state.hasAnySSHDirective = true
				fp.SSH.HasWeakAuth = true
				if assets != nil {
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("alg:%s:%d:ssh-casig", relPath, lineNo),
						Name:      val,
						AssetType: "algorithm",
						Primitive: "signature",
						File:      relPath,
						Line:      lineNo,
						Posture:   d.Posture,
					})
				}
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-casig:"+val),
					RuleID:      policy.RuleSSHAuth,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenSSH CASignatureAlgorithms permits %s", d.Reason),
					Remediation: sshCASigRemediation(pol),
					Severity:    d.Severity,
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}

		case "warnweakcrypto":
			state.hasAnySSHDirective = true
			if isServerConfig {
				fp.Needs |= model.NeedOpenSSH106
			}
			isGlobal := !inMatchBlock && !inScopedHostBlock
			isFirstGlobal := isGlobal && !state.seenGlobalWarnWeakCrypto
			if isFirstGlobal {
				state.seenGlobalWarnWeakCrypto = true
			}
			if isGlobal && !isFirstGlobal && !isIncluded {
				continue
			}
			d := pol.EvaluateSSHWarnWeakCrypto(val)
			if d.Reason != "" {
				fp.SSH.HasWarnWeakCryptoDisabled = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleSSHKEX, relPath, "ssh-warn-weak-crypto:"+strings.ToLower(strings.TrimSpace(val))),
					RuleID:      policy.RuleSSHKEX,
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("OpenSSH %s", d.Reason),
					Remediation: "Remove `WarnWeakCrypto no` or set `WarnWeakCrypto yes` so OpenSSH logs non-post-quantum key agreement fallbacks.",
					Severity:    d.Severity,
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
					Subkind:     model.SubkindSSHWarnWeakCrypto,
				})
			}
		}
	}
}

func finalizeSSHPubkeyOmitted(relPath string, pol policy.Policy, state *sshEvalState, fp *model.FilePosture) {
	if state.hasAnySSHDirective && !state.hasGlobalPubkeyDirective && pol.RequireSSHPubkeyPinning &&
		strings.Contains(strings.ToLower(filepath.Base(relPath)), "sshd_config") {
		fp.SSH.PubkeyOmitted = true
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleSSHAuth, relPath, "ssh-pubkey-omitted"),
			RuleID:      policy.RuleSSHAuth,
			File:        relPath,
			Line:        1,
			Message:     "OpenSSH sshd_config omits PubkeyAcceptedAlgorithms (user-key authentication defaults to classical algorithms)",
			Remediation: sshPubkeyOmittedRemediation(pol),
			Severity:    pol.AuthFindingSeverity(model.SeverityNote),
			Posture:     model.PostureStopgap,
			IsTest:      isTestPath(relPath),
		})
	}
}
