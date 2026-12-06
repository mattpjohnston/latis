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
	reNginxProtocols = regexp.MustCompile(`(?i)\bssl_protocols\s+([^;#]+)`)
	reNginxCurve     = regexp.MustCompile(`(?i)\bssl_ecdh_curve\s+([^;#]+)`)
	reHAProxyCurve   = regexp.MustCompile(`(?i)\b(?:ssl-default-bind-curves|curves)\s+([^\s;#]+)`)
	reEnvoyCurve     = regexp.MustCompile(`(?i)\becdh_curves\s*:\s*(.+)`)
)

func isPQCTLSGroup(s string) bool {
	u := strings.ToUpper(s)
	return strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER")
}

func scanProxyTLSConfig(relPath string, lines []string, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath)
	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)

		if m := reNginxProtocols.FindStringSubmatch(line); m != nil {
			val := strings.TrimSpace(m[1])
			has13 := false
			hasLegacy := false
			for _, tok := range strings.Fields(val) {
				switch tok {
				case "TLSv1.3":
					has13 = true
				case "TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1.2", "SSLv2", "SSLv3":
					hasLegacy = true
				}
			}
			if has13 {
				fp.TLS.HasTLS13 = true
			}
			if hasLegacy {
				fp.TLS.HasLegacyTLS = true
			}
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
			if hasLegacy {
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
		}

		for _, rx := range []*regexp.Regexp{reNginxCurve, reHAProxyCurve, reEnvoyCurve} {
			if m := rx.FindStringSubmatch(line); m != nil {
				val := strings.TrimSpace(m[1])
				if isPQCTLSGroup(val) {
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
				} else {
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
}

func isProxyConfigPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	return ext == ".conf" || strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "envoy")
}
