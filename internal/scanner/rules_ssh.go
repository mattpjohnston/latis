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

// isSSHIncludeLine reports whether line begins with the OpenSSH Include keyword
// (case-insensitive) as a standalone directive token, BEFORE '#' comment stripping,
// so malformed forms like `Include # /etc/...`, `Include =`, or bare `Include`
// are never silently skipped or copied verbatim into materialized configs.
func isSSHIncludeLine(line string) bool {
	s := strings.TrimLeftFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	if len(s) < len("include") || !strings.EqualFold(s[:len("include")], "include") {
		return false
	}
	if len(s) == len("include") {
		return true
	}
	next := s[len("include")]
	return isSSHWhitespace(next) || next == '='
}

func isSSHWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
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

// parseSSHDirective parses an OpenSSH config line according to sshd_config(5) and
// OpenSSH's WHITESPACE (" \t\r\n") tokeniser: keywords are case-insensitive and
// separated from arguments by whitespace (including CR) or optional whitespace around '='.
func parseSSHDirective(line string) (keyword, value string, ok bool) {
	s := strings.TrimFunc(line, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	if s == "" || strings.HasPrefix(s, "#") {
		return "", "", false
	}

	i := 0
	for i < len(s) && !isSSHWhitespace(s[i]) && s[i] != '=' {
		i++
	}
	if i == 0 || i >= len(s) {
		return "", "", false
	}
	keyword = strings.ToLower(s[:i])
	rest := s[i:]

	// Skip whitespace before optional '='.
	j := 0
	for j < len(rest) && isSSHWhitespace(rest[j]) {
		j++
	}
	if j < len(rest) && rest[j] == '=' {
		j++
		for j < len(rest) && isSSHWhitespace(rest[j]) {
			j++
		}
	} else if j == 0 {
		return "", "", false
	}
	if j >= len(rest) {
		return "", "", false
	}
	rest = rest[j:]

	// Quoted argument value.
	if rest[0] == '"' {
		end := strings.IndexByte(rest[1:], '"')
		if end >= 0 {
			return keyword, strings.TrimSpace(rest[1 : 1+end]), true
		}
		return keyword, strings.TrimSpace(rest[1:]), true
	}

	// Unquoted single-token value (stops at OpenSSH whitespace or '#').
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

type sshEvalState struct {
	hasAnySSHDirective       bool
	hasGlobalPubkeyDirective bool
	seenGlobalInclude        bool
	seenGlobalKex            bool
	seenGlobalHostKey        bool
	seenGlobalPubkey         bool
}

func scanSSHConfig(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	state := &sshEvalState{}
	evalSSHDirectives(relPath, lines, false, false, pol, state, fp, assets, func(_ int, inMatchBlock bool) {
		fp.SSH.HasInclude = true
		if !inMatchBlock {
			state.seenGlobalInclude = true
		}
	})
	finalizeSSHPubkeyOmitted(relPath, pol, state, fp)
}

func evalSSHDirectives(
	relPath string,
	lines []string,
	parentInMatch bool,
	isIncluded bool,
	pol policy.Policy,
	state *sshEvalState,
	fp *model.FilePosture,
	assets *[]model.Asset,
	onInclude func(lineIdx int, inMatchBlock bool),
) {
	isTest := isTestPath(relPath)
	inMatchBlock := parentInMatch

	for idx, line := range lines {
		lineNo := idx + 1
		lineHasCtrl := hasSSHControlChar(line)
		if isSSHIncludeLine(line) {
			if lineHasCtrl {
				fp.SSH.HasControlChar = true
			}
			if onInclude != nil {
				onInclude(idx, inMatchBlock)
			}
			continue
		}
		kw, val, ok := parseSSHDirective(line)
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
		exempt, exemptNote := hasInlineExemption(line)
		allowPositive := !lineHasCtrl && !state.seenGlobalInclude

		switch kw {
		case "kexalgorithms":
			state.hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !state.seenGlobalKex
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
				if hasSntrup && !pol.AllowSntrupFallback && (isFirstGlobal || inMatchBlock || isIncluded) {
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
			} else if isFirstGlobal || inMatchBlock || isIncluded {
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
					Remediation: "Set `KexAlgorithms mlkem768x25519-sha256` (OpenSSH >= 9.9; optionally keep `sntrup761x25519-sha512` only for OpenSSH 9.0-9.8 transition peers).",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}

		case "hostkeyalgorithms":
			state.hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !state.seenGlobalHostKey
			if isFirstGlobal {
				state.seenGlobalHostKey = true
			}
			// OpenSSH first-value-wins: ignore duplicate global directives after the first one
			// in the main file, while still inspecting included files to fail closed on weak drop-ins.
			if !inMatchBlock && !isFirstGlobal && !isIncluded {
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
					Message:     fmt.Sprintf("OpenSSH HostKeyAlgorithms permits %s", d.Reason),
					Remediation: "Migrate to OpenSSH 10.6+ composite `ssh-mldsa44-ed25519` / `ssh-mldsa87-p384`, or use `ecdsa-sha2-nistp384` / verified 3072-bit RSA stopgap where peers lag.",
					Severity:    model.SeverityWarning,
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
			isFirstGlobal := !inMatchBlock && !state.seenGlobalPubkey
			if isFirstGlobal {
				state.seenGlobalPubkey = true
				state.hasGlobalPubkeyDirective = true
			}
			if !inMatchBlock && !isFirstGlobal && !isIncluded {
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
					Message:     fmt.Sprintf("OpenSSH PubkeyAcceptedAlgorithms permits %s", d.Reason),
					Remediation: "Pin `PubkeyAcceptedAlgorithms` to composite ML-DSA (OpenSSH 10.6+) or `ecdsa-sha2-nistp384` interim stopgap.",
					Severity:    model.SeverityWarning,
					Posture:     d.Posture,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			} else if isFirstGlobal && allowPositive && pol.IsCompliantPosture(d.Posture) {
				fp.SSH.HasCompliantPubkey = true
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
			Remediation: "Add explicit `PubkeyAcceptedAlgorithms` once client fleet supports composite ML-DSA or P-384 user keys.",
			Severity:    model.SeverityNote,
			Posture:     model.PostureStopgap,
			IsTest:      isTestPath(relPath),
		})
	}
}
