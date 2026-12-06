package scanner

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/policy"
)

var (
	reNginxProtocols = regexp.MustCompile(`(?i)\bssl_protocols\s+([^;#]+)`)
	reNginxCurve     = regexp.MustCompile(`(?i)\bssl_ecdh_curve\s+([^;#]+)`)
	reHAProxyCurve   = regexp.MustCompile(`(?i)\b(?:ssl-default-bind-curves|curves)\s+([^\s;#]+)`)
	reEnvoyCurve     = regexp.MustCompile(`(?i)\becdh_curves\s*:\s*(.+)`)

	reGoMinVersion   = regexp.MustCompile(`\bMinVersion\s*:\s*tls\.(VersionTLS1[0-3])\b`)
	reGoCurveBlock   = regexp.MustCompile(`(?s)CurvePreferences\s*:\s*\[\]tls\.CurveID\s*\{([^}]*)\}`)
	reGoCurveSym     = regexp.MustCompile(`\btls\.(CurveP256|CurveP384|CurveP521|X25519|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM1024)\b`)
	reGoDebugNoMLKEM = regexp.MustCompile(`GODEBUG[^"\n]*tlsmlkem=0`)
	reGoTLSConfig    = regexp.MustCompile(`&tls\.Config\s*\{`)

	reSymCrypto = regexp.MustCompile(`\b(AES-256-GCM|aes\.NewCipher|cipher\.NewGCM|sha512\.Sum384|sha256\.New|hmac\.New)\b`)
)

func isPQCTLSGroup(s string) bool {
	u := strings.ToUpper(s)
	return strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER")
}

func scanProxyTLSConfig(relPath string, lines []string, cfg policy.Config, fp *model.FilePosture, assets *[]model.Asset) {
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
				fp.HasTLS13 = true
			}
			if hasLegacy {
				fp.HasLegacyTLS = true
			}
			posture := model.PosturePQCReady
			if hasLegacy || !has13 {
				posture = model.PostureQuantumVulnerable
			}
			*assets = append(*assets, model.Asset{
				BomRef:          fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
				Name:            "TLS (" + val + ")",
				AssetType:       "protocol",
				ProtocolType:    "tls",
				ProtocolVersion: val,
				File:            relPath,
				Line:            lineNo,
				Posture:         posture,
			})
			if hasLegacy {
				addFinding(fp, model.Finding{
					Fingerprint: policy.Fingerprint("LATIS-TLS-001", relPath, "ssl_protocols:"+val),
					RuleID:      "LATIS-TLS-001",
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
					fp.HasPQCKEX = true
					fp.HasNginxPQCKEX = true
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
					fp.HasClassicalOnlyTLSKEX = true
					*assets = append(*assets, model.Asset{
						BomRef:    fmt.Sprintf("alg:%s:%d:tls-kex", relPath, lineNo),
						Name:      val,
						AssetType: "algorithm",
						Primitive: "key-agree",
						File:      relPath,
						Line:      lineNo,
						Posture:   model.PostureQuantumVulnerable,
					})
					addFinding(fp, model.Finding{
						Fingerprint: policy.Fingerprint("LATIS-TLS-002", relPath, "curve:"+val),
						RuleID:      "LATIS-TLS-002",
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

func scanGoFile(relPath string, content string, lines []string, cfg policy.Config, fp *model.FilePosture, assets *[]model.Asset) {
	isTest := isTestPath(relPath) || strings.HasSuffix(relPath, "_test.go")

	// Inventory benign symmetric primitives without flagging them.
	if strings.Contains(content, "crypto/aes") || strings.Contains(content, "crypto/hmac") || strings.Contains(content, "crypto/sha512") {
		seenSym := map[string]bool{}
		for idx, line := range lines {
			for _, m := range reSymCrypto.FindAllString(line, -1) {
				if !seenSym[m] {
					seenSym[m] = true
					*assets = append(*assets, model.Asset{
						BomRef:           fmt.Sprintf("alg:%s:%d:%s", relPath, idx+1, strings.ToLower(m)),
						Name:             m,
						AssetType:        "algorithm",
						Primitive:        "ae",
						File:             relPath,
						Line:             idx + 1,
						Posture:          model.PostureQuantumSafe,
						NISTQuantumLevel: 1,
					})
				}
			}
		}
	}

	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		exempt, exemptNote := hasInlineExemption(line)

		if reGoDebugNoMLKEM.MatchString(line) {
			fp.HasClassicalOnlyTLSKEX = true
			addFinding(fp, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-TLS-002", relPath, "godebug-tlsmlkem0"),
				RuleID:      "LATIS-TLS-002",
				File:        relPath,
				Line:        lineNo,
				Message:     "GODEBUG=tlsmlkem=0 explicitly disables Go's post-quantum X25519MLKEM768 key exchange",
				Remediation: "Remove `tlsmlkem=0` from GODEBUG unless tied to a time-bounded middlebox incident waiver.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}

		if m := reGoMinVersion.FindStringSubmatch(line); m != nil {
			ver := m[1]
			if ver == "VersionTLS13" {
				fp.HasTLS13 = true
				*assets = append(*assets, model.Asset{
					BomRef:          fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
					Name:            "Go TLS 1.3",
					AssetType:       "protocol",
					ProtocolType:    "tls",
					ProtocolVersion: "1.3",
					File:            relPath,
					Line:            lineNo,
					Posture:         model.PosturePQCReady,
				})
			} else {
				fp.HasLegacyTLS = true
				*assets = append(*assets, model.Asset{
					BomRef:          fmt.Sprintf("proto:%s:%d:tls", relPath, lineNo),
					Name:            "Go " + ver,
					AssetType:       "protocol",
					ProtocolType:    "tls",
					ProtocolVersion: ver,
					File:            relPath,
					Line:            lineNo,
					Posture:         model.PostureQuantumVulnerable,
				})
				addFinding(fp, model.Finding{
					Fingerprint: policy.Fingerprint("LATIS-TLS-001", relPath, "minver:"+ver),
					RuleID:      "LATIS-TLS-001",
					File:        relPath,
					Line:        lineNo,
					Message:     fmt.Sprintf("Go tls.Config permits classical TLS < 1.3: %s", strings.TrimSpace(line)),
					Remediation: "Set `MinVersion: tls.VersionTLS13`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}

	// Inspect CurvePreferences slices (handles multi-line declarations cleanly).
	matches := reGoCurveBlock.FindAllStringSubmatchIndex(content, -1)
	for _, loc := range matches {
		blockBody := content[loc[2]:loc[3]]
		startLine := 1 + strings.Count(content[:loc[0]], "\n")
		curves := reGoCurveSym.FindAllStringSubmatch(blockBody, -1)
		if len(curves) == 0 {
			continue
		}
		var names []string
		hasPQC := false
		for _, c := range curves {
			names = append(names, c[1])
			if isPQCTLSGroup(c[1]) {
				hasPQC = true
			}
		}
		joined := strings.Join(names, ",")
		exempt, exemptNote := hasInlineExemption(content[loc[0]:loc[1]])

		if hasPQC {
			fp.HasPQCKEX = true
			fp.HasGoPQCKEX = true
			*assets = append(*assets, model.Asset{
				BomRef:           fmt.Sprintf("alg:%s:%d:go-kex", relPath, startLine),
				Name:             joined,
				AssetType:        "algorithm",
				Primitive:        "kem",
				File:             relPath,
				Line:             startLine,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: 3,
			})
		} else {
			fp.HasClassicalOnlyTLSKEX = true
			*assets = append(*assets, model.Asset{
				BomRef:    fmt.Sprintf("alg:%s:%d:go-kex", relPath, startLine),
				Name:      joined,
				AssetType: "algorithm",
				Primitive: "key-agree",
				File:      relPath,
				Line:      startLine,
				Posture:   model.PostureQuantumVulnerable,
			})
			addFinding(fp, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-TLS-002", relPath, "go-curves:"+joined),
				RuleID:      "LATIS-TLS-002",
				File:        relPath,
				Line:        startLine,
				Message:     fmt.Sprintf("Go CurvePreferences restricts TLS KEX to classical curves (suppresses Go 1.24+ X25519MLKEM768 default): %s", joined),
				Remediation: "Include `tls.X25519MLKEM768` (or `tls.SecP384r1MLKEM1024` on Go 1.26+) and ensure `go.mod` targets Go >= 1.24.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
				Exempted:    exempt,
				ExemptNote:  exemptNote,
				IsTest:      isTest,
			})
		}
	}

	// Under strict CNSA 2.0, warn if tls.Config omits CurvePreferences (Go 1.24+ default still offers classical X25519 fallback).
	if cfg.WarnNilGoCurvePrefs && reGoTLSConfig.MatchString(content) && len(matches) == 0 && !strings.Contains(content, "CurvePreferences") {
		addFinding(fp, model.Finding{
			Fingerprint: policy.Fingerprint("LATIS-TLS-002", relPath, "go-nil-curveprefs"),
			RuleID:      "LATIS-TLS-002",
			File:        relPath,
			Line:        1,
			Message:     "Go tls.Config leaves CurvePreferences nil (Go 1.24+ default advertises classical X25519 fallback alongside hybrid KEX)",
			Remediation: "Set explicit `CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}` or `{tls.X25519MLKEM768}` when dropping classical fallbacks.",
			Severity:    model.SeverityWarning,
			Posture:     model.PostureStopgap,
			IsTest:      isTest,
		})
	}
}

func isProxyConfigPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(relPath))
	return ext == ".conf" || strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "envoy")
}
