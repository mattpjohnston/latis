package scanner

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

func isSSHConfigPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	return strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") || strings.Contains(strings.ToLower(relPath), "/ssh/")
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

func scanSSHConfig(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath)
	hasGlobalPubkeyDirective := false
	hasAnySSHDirective := false
	inMatchBlock := false
	seenGlobalInclude := false
	seenGlobalKex := false
	seenGlobalHostKey := false
	seenGlobalPubkey := false

	for idx, line := range lines {
		lineNo := idx + 1
		lineHasCtrl := hasSSHControlChar(line)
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
		if kw == "include" {
			fp.SSH.HasInclude = true
			if !inMatchBlock {
				seenGlobalInclude = true
			}
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)
		allowPositive := !lineHasCtrl && !seenGlobalInclude

		switch kw {
		case "kexalgorithms":
			hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !seenGlobalKex
			if isFirstGlobal {
				seenGlobalKex = true
			}
			algos := strings.Split(val, ",")
			hasMLKEM := false
			hasSntrup := false
			for _, a := range algos {
				la := strings.ToLower(strings.TrimSpace(a))
				if strings.Contains(la, "mlkem") {
					hasMLKEM = true
				} else if strings.Contains(la, "sntrup761") {
					hasSntrup = true
				}
			}

			if hasMLKEM {
				if isFirstGlobal && allowPositive {
					fp.SSH.HasMLKEMKEX = true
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
				if hasSntrup && !pol.AllowSntrupFallback && (isFirstGlobal || inMatchBlock) {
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
			} else if isFirstGlobal || inMatchBlock {
				fp.SSH.HasClassicalOnlyKEX = true
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:ssh-kex", relPath, lineNo),
					Name:      val,
					AssetType: "algorithm",
					Primitive: "key-agree",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumVulnerable,
				})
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
			hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !seenGlobalHostKey
			if isFirstGlobal {
				seenGlobalHostKey = true
			}
			// OpenSSH first-value-wins: ignore duplicate global directives after the first one.
			if !inMatchBlock && !isFirstGlobal {
				continue
			}
			d := pol.EvaluateSSHHostKey(val)
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("alg:%s:%d:ssh-hostkey", relPath, lineNo),
				Name:      val,
				AssetType: "algorithm",
				Primitive: "signature",
				File:      relPath,
				Line:      lineNo,
				Posture:   d.Posture,
			})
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
			hasAnySSHDirective = true
			isFirstGlobal := !inMatchBlock && !seenGlobalPubkey
			if isFirstGlobal {
				seenGlobalPubkey = true
				hasGlobalPubkeyDirective = true
			}
			// OpenSSH first-value-wins: ignore duplicate global directives after the first one.
			if !inMatchBlock && !isFirstGlobal {
				continue
			}
			d := pol.EvaluateSSHPubkey(val)
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("alg:%s:%d:ssh-pubkey", relPath, lineNo),
				Name:      val,
				AssetType: "algorithm",
				Primitive: "signature",
				File:      relPath,
				Line:      lineNo,
				Posture:   d.Posture,
			})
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

	if hasAnySSHDirective && !hasGlobalPubkeyDirective && pol.RequireSSHPubkeyPinning && strings.Contains(strings.ToLower(filepath.Base(relPath)), "sshd_config") {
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
			IsTest:      isTest,
		})
	}
}
