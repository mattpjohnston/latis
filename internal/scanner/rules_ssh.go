package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reSSHKex    = regexp.MustCompile(`(?i)^\s*KexAlgorithms\s+([^\s#]+)`)
	reSSHHost   = regexp.MustCompile(`(?i)^\s*HostKeyAlgorithms\s+([^\s#]+)`)
	reSSHPubkey = regexp.MustCompile(`(?i)^\s*PubkeyAccepted(?:Algorithms|KeyTypes)\s+([^\s#]+)`)
	reSSHMatch  = regexp.MustCompile(`(?i)^\s*Match\b`)
)

func isSSHConfigPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	return strings.HasPrefix(base, "sshd_config") || strings.HasPrefix(base, "ssh_config") || strings.Contains(strings.ToLower(relPath), "/ssh/")
}

func scanSSHConfig(relPath string, lines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath)
	hasGlobalPubkeyDirective := false
	hasAnySSHDirective := false
	inMatchBlock := false

	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if reSSHMatch.MatchString(line) {
			inMatchBlock = true
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)

		if m := reSSHKex.FindStringSubmatch(line); m != nil {
			hasAnySSHDirective = true
			val := strings.TrimSpace(m[1])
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
				if hasSntrup && !pol.AllowSntrupFallback {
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
			} else {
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
		}

		if m := reSSHHost.FindStringSubmatch(line); m != nil {
			hasAnySSHDirective = true
			val := strings.TrimSpace(m[1])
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
			} else if !inMatchBlock && pol.IsCompliantPosture(d.Posture) {
				fp.SSH.HasCompliantHostKey = true
			}
		}

		if m := reSSHPubkey.FindStringSubmatch(line); m != nil {
			hasAnySSHDirective = true
			if !inMatchBlock {
				hasGlobalPubkeyDirective = true
			}
			val := strings.TrimSpace(m[1])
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
			} else if !inMatchBlock && pol.IsCompliantPosture(d.Posture) {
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
