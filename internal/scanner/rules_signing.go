package scanner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

var (
	reCosignAlgFlag = regexp.MustCompile(`(?i)--(?:key-algorithm|signing-algorithm|default-signing-algorithm|algorithm)(?:=|\s+)([^\s"'` + "`" + `]+)`)
	reGPGAlgoToken  = regexp.MustCompile(`(?i)\b(ml-?dsa-?(?:44|65|87)|slh-?dsa-[a-z0-9-]+|rsa-?(?:1024|2048|3072|4096)|ed25519|ed448|nistp(?:256|384|521)|brainpoolp(?:256|384|512)r1|cv25519|default|future-default)\b`)
	reGPGKeyType    = regexp.MustCompile(`(?i)\bKey-Type\s*:\s*([A-Za-z0-9_-]+)`)
	reGPGKeyLength  = regexp.MustCompile(`(?i)\bKey-Length\s*:\s*(\d+)`)
	reGPGKeyCurve   = regexp.MustCompile(`(?i)\bKey-Curve\s*:\s*([A-Za-z0-9_-]+)`)
)

// scanSigningYAMLDocs inspects Sigstore ClusterImagePolicy, Kyverno verifyImages policies,
// and GitHub Actions workflow signing steps (cosign / Sigstore / GPG).
func scanSigningYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	slashPath := strings.ToLower(filepath.ToSlash(relPath))
	isGHAWorkflow := strings.Contains(slashPath, ".github/workflows/")

	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		if isGHAWorkflow {
			scanGitHubActionsSigningDoc(relPath, root, pol, exempts, fp, assets, isTest)
		}

		apiVersion, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kind, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		apiLower := strings.ToLower(strings.TrimSpace(apiVersion))
		kindLower := strings.ToLower(strings.TrimSpace(kind))

		switch {
		case strings.HasPrefix(apiLower, "policy.sigstore.dev/") && kindLower == "clusterimagepolicy":
			scanSigstoreClusterImagePolicy(relPath, root, pol, exempts, fp, assets, isTest)
		case strings.HasPrefix(apiLower, "kyverno.io/") && (kindLower == "clusterpolicy" || kindLower == "policy"):
			scanKyvernoVerifyImagesPolicy(relPath, root, pol, exempts, fp, assets, isTest)
		}
	}
}

func scanSigstoreClusterImagePolicy(relPath string, root *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	spec := yamlMappingValue(root, "spec")
	if spec == nil {
		return
	}
	resName := k8sMetadataName(root, "clusterimagepolicy")
	authorities := yamlMappingValue(spec, "authorities")
	if authorities == nil || authorities.Kind != yaml.SequenceNode {
		return
	}
	for idx, auth := range authorities.Content {
		auth = resolveYAMLAlias(auth)
		if auth == nil || auth.Kind != yaml.MappingNode {
			continue
		}
		if keyNode := yamlMappingValue(auth, "key"); keyNode != nil && keyNode.Kind == yaml.MappingNode {
			if dataNode := yamlMappingValue(keyNode, "data"); dataNode != nil {
				if pemText, ok := yamlPlainStringScalar(dataNode); ok && strings.Contains(pemText, "BEGIN ") {
					inspectEmbeddedSigningPEM(relPath, "Sigstore", fmt.Sprintf("%s[%d]", resName, idx), dataNode.Line, pemText, pol, exempts, fp, assets, isTest)
				}
			}
			if hashNode := yamlMappingValue(keyNode, "hashAlgorithm"); hashNode != nil {
				if hashAlg, ok := yamlPlainStringScalar(hashNode); ok {
					lowerHash := strings.ToLower(strings.TrimSpace(hashAlg))
					if lowerHash == "sha1" || lowerHash == "md5" {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "Sigstore signing",
							RawSpec:       hashAlg,
							Spec:          cloudAsymSpec{Kind: cloudAsymRSA, Algo: "weak-hash-" + lowerHash, Bits: 1024, Primitive: "signature"},
							Line:          hashNode.Line,
							BomRefKey:     fmt.Sprintf("signing-sigstore-%s-%d-hash", resName, idx),
							FingerprintID: fmt.Sprintf("signing-sigstore-hash:%s:%d:%s", resName, idx, lowerHash),
							WeakPrefix:    fmt.Sprintf("Sigstore ClusterImagePolicy %q signing authority uses weak hashAlgorithm %q", resName, hashAlg),
							Remediation:   "Upgrade Sigstore signing key to ML-DSA-65/87 (once supported) or ECDSA P-384 with `hashAlgorithm: sha384`.",
							AllowPositive: true,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}
			}
		}
		if keylessNode := yamlMappingValue(auth, "keyless"); keylessNode != nil {
			emitCloudAsymSpec(relPath, cloudAsymCheck{
				Provider:      "Sigstore signing",
				RawSpec:       "keyless-fulcio-p256",
				Spec:          cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"},
				Line:          maxLine(keylessNode.Line, auth.Line),
				BomRefKey:     fmt.Sprintf("signing-sigstore-%s-%d-keyless", resName, idx),
				FingerprintID: fmt.Sprintf("signing-sigstore-keyless:%s:%d", resName, idx),
				WeakPrefix:    fmt.Sprintf("Sigstore ClusterImagePolicy %q keyless Fulcio signing defaults to classical ECDSA P-256 ephemeral certs", resName),
				Remediation:   "Plan migration to PQ Sigstore trust roots (ML-DSA-65/87) or explicit P-384/ML-DSA signing keys.",
				Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
				AllowPositive: true,
				IsTest:        isTest,
			}, pol, exempts, fp, assets)
		}
	}
}

func scanKyvernoVerifyImagesPolicy(relPath string, root *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	spec := yamlMappingValue(root, "spec")
	if spec == nil {
		return
	}
	resName := k8sMetadataName(root, "kyverno-policy")
	rules := yamlMappingValue(spec, "rules")
	if rules == nil || rules.Kind != yaml.SequenceNode {
		return
	}
	for rIdx, rule := range rules.Content {
		rule = resolveYAMLAlias(rule)
		verifyImages := yamlMappingValue(rule, "verifyImages")
		if verifyImages == nil || verifyImages.Kind != yaml.SequenceNode {
			continue
		}
		for vIdx, vi := range verifyImages.Content {
			vi = resolveYAMLAlias(vi)
			attestors := yamlMappingValue(vi, "attestors")
			if attestors == nil || attestors.Kind != yaml.SequenceNode {
				continue
			}
			for aIdx, att := range attestors.Content {
				att = resolveYAMLAlias(att)
				entries := yamlMappingValue(att, "entries")
				if entries == nil || entries.Kind != yaml.SequenceNode {
					continue
				}
				for eIdx, entry := range entries.Content {
					entry = resolveYAMLAlias(entry)
					tag := fmt.Sprintf("%s-r%d-v%d-a%d-e%d", resName, rIdx, vIdx, aIdx, eIdx)
					if keysNode := yamlMappingValue(entry, "keys"); keysNode != nil {
						if pubNode := yamlMappingValue(keysNode, "publicKeys"); pubNode != nil {
							if pemText, ok := yamlPlainStringScalar(pubNode); ok && strings.Contains(pemText, "BEGIN ") {
								inspectEmbeddedSigningPEM(relPath, "Kyverno", tag, pubNode.Line, pemText, pol, exempts, fp, assets, isTest)
							}
						}
					}
					if keylessNode := yamlMappingValue(entry, "keyless"); keylessNode != nil {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "Kyverno signing",
							RawSpec:       "keyless-fulcio-p256",
							Spec:          cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"},
							Line:          maxLine(keylessNode.Line, entry.Line),
							BomRefKey:     "signing-kyverno-" + tag,
							FingerprintID: "signing-kyverno-keyless:" + tag,
							WeakPrefix:    fmt.Sprintf("Kyverno verifyImages policy %q keyless signing defaults to classical ECDSA P-256 ephemeral certs", resName),
							Remediation:   "Migrate container image signing verification to PQ ML-DSA-65/87 keys or P-384 stopgap keys.",
							Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
							AllowPositive: true,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}
			}
		}
	}
}

func inspectEmbeddedSigningPEM(relPath, provider, tag string, lineNo int, pemText string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	rest := []byte(pemText)
	idx := 0
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if !strings.Contains(block.Type, "PUBLIC KEY") {
			continue
		}
		spec, rawSpec, ok := parseSPKIPublicKeySpec(block.Bytes)
		if !ok {
			continue
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      provider + " signing",
			RawSpec:       rawSpec,
			Spec:          spec,
			Line:          lineNo,
			BomRefKey:     fmt.Sprintf("signing-%s-%s-%d", strings.ToLower(provider), tag, idx),
			FingerprintID: fmt.Sprintf("signing-%s-key:%s:%d:%s", strings.ToLower(provider), tag, idx, rawSpec),
			WeakPrefix:    fmt.Sprintf("%s container signing policy %q pins %s public key", provider, tag, rawSpec),
			Remediation:   "Rotate container signing keys to ML-DSA-65/87 (once supported) or interim ECDSA P-384 / RSA-3072.",
			AllowPositive: true,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
		idx++
	}
}

func parseSPKIPublicKeySpec(der []byte) (cloudAsymSpec, string, bool) {
	var spki rawSPKI
	if _, err := asn1.Unmarshal(der, &spki); err == nil {
		oid := spki.Algorithm.Algorithm.String()
		if pqc, ok := pqcSigOIDs[oid]; ok {
			return cloudAsymSpec{
				Kind:      cloudAsymPQCSig,
				Algo:      pqc.Name,
				NISTLevel: pqc.Level,
				Primitive: "signature",
			}, pqc.Name, true
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return cloudAsymSpec{}, "", false
	}
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		name := fmt.Sprintf("RSA-%d", bits)
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: name, Bits: bits, Primitive: "signature"}, name, true
	case *ecdsa.PublicKey:
		curve := canonicalCurveName(k.Curve)
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: curve, Curve: curve, Primitive: "signature"}, "ECDSA-" + curve, true
	case ed25519.PublicKey:
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "Ed25519", Curve: "Ed25519", Primitive: "signature"}, "Ed25519", true
	default:
		return cloudAsymSpec{}, "", false
	}
}

func scanGitHubActionsSigningDoc(relPath string, root *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	jobs := yamlMappingValue(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		jobKey := resolveYAMLAlias(jobs.Content[i])
		jobVal := resolveYAMLAlias(jobs.Content[i+1])
		if jobKey == nil || jobVal == nil || jobVal.Kind != yaml.MappingNode {
			continue
		}
		jobName := strings.TrimSpace(jobKey.Value)
		steps := yamlMappingValue(jobVal, "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		for sIdx, step := range steps.Content {
			step = resolveYAMLAlias(step)
			if step == nil || step.Kind != yaml.MappingNode {
				continue
			}
			if usesNode := yamlMappingValue(step, "uses"); usesNode != nil {
				if usesVal, ok := yamlPlainStringScalar(usesNode); ok {
					usesLower := strings.ToLower(strings.TrimSpace(usesVal))
					if strings.HasPrefix(usesLower, "crazy-max/ghaction-import-gpg@") {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "GitHub Actions GPG signing",
							RawSpec:       "gpg-import",
							Spec:          cloudAsymSpec{Kind: cloudAsymRSA, Algo: "GPG-classical", Bits: 2048, Primitive: "signature"},
							Line:          usesNode.Line,
							BomRefKey:     fmt.Sprintf("signing-gha-gpg-%s-%d", jobName, sIdx),
							FingerprintID: fmt.Sprintf("signing-gha-gpg-action:%s:%d", jobName, sIdx),
							WeakPrefix:    fmt.Sprintf("GitHub Actions job %q imports classical GPG signing key via %s", jobName, usesVal),
							Remediation:   "Migrate release signing from classical GPG keys to PQ ML-DSA-65/87 signing (e.g. cosign with ML-DSA or PQC OpenPGP).",
							Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
							AllowPositive: true,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}
			}

			if runNode := yamlMappingValue(step, "run"); runNode != nil {
				if runScript, ok := yamlPlainStringScalar(runNode); ok {
					scanSigningShellCommands(relPath, jobName, sIdx, runNode.Line, runScript, pol, exempts, fp, assets, isTest)
				}
			}
		}
	}
}

func scanSigningShellCommands(relPath, jobName string, stepIdx, baseLine int, script string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	// Check batch GPG key-generation blocks first across the script.
	if strings.Contains(script, "Key-Type:") && strings.Contains(strings.ToLower(script), "gpg") {
		ktMatch := reGPGKeyType.FindStringSubmatch(script)
		klMatch := reGPGKeyLength.FindStringSubmatch(script)
		kcMatch := reGPGKeyCurve.FindStringSubmatch(script)
		if ktMatch != nil {
			spec, rawSpec, ok := parseGPGKeySpec(ktMatch[1], klMatch, kcMatch)
			if ok {
				emitCloudAsymSpec(relPath, cloudAsymCheck{
					Provider:      "GPG signing",
					RawSpec:       rawSpec,
					Spec:          spec,
					Line:          baseLine,
					BomRefKey:     fmt.Sprintf("signing-gpg-batch-%s-%d", jobName, stepIdx),
					FingerprintID: fmt.Sprintf("signing-gpg-batch:%s:%d:%s", jobName, stepIdx, rawSpec),
					WeakPrefix:    fmt.Sprintf("GitHub Actions job %q generates GPG signing key (%s)", jobName, rawSpec),
					Remediation:   "Use ML-DSA-65/87 signing keys or interim ECDSA P-384 / RSA-3072+.",
					AllowPositive: true,
					IsTest:        isTest,
				}, pol, exempts, fp, assets)
			}
		}
	}

	// Join backslash-continued lines for command parsing.
	rawLines := strings.Split(script, "\n")
	for i := 0; i < len(rawLines); i++ {
		lineNo := baseLine + i
		cmdLine := strings.TrimSpace(rawLines[i])
		if cmdLine == "" || strings.HasPrefix(cmdLine, "#") {
			continue
		}
		for strings.HasSuffix(cmdLine, `\`) && i+1 < len(rawLines) {
			i++
			cmdLine = strings.TrimSuffix(cmdLine, `\`) + " " + strings.TrimSpace(rawLines[i])
		}
		lower := strings.ToLower(cmdLine)

		// cosign signing / key generation
		if hasShellCommand(lower, "cosign") {
			switch {
			case strings.Contains(lower, "generate-key-pair"):
				algSpec := "ecdsa-p256"
				if m := reCosignAlgFlag.FindStringSubmatch(cmdLine); m != nil {
					algSpec = m[1]
				}
				if spec, raw, ok := parseSigningAlgoToken(algSpec); ok {
					emitCloudAsymSpec(relPath, cloudAsymCheck{
						Provider:      "cosign signing",
						RawSpec:       raw,
						Spec:          spec,
						Line:          lineNo,
						BomRefKey:     fmt.Sprintf("signing-cosign-%s-%d-%d", jobName, stepIdx, lineNo),
						FingerprintID: fmt.Sprintf("signing-cosign-gen:%s:%d:%s", jobName, stepIdx, raw),
						WeakPrefix:    fmt.Sprintf("GitHub Actions job %q runs cosign generate-key-pair (%s)", jobName, raw),
						Remediation:   "Pass `--key-algorithm ml-dsa-65` (once supported) or interim `ecdsa-p384` / `rsa-3072`.",
						AllowPositive: true,
						IsTest:        isTest,
					}, pol, exempts, fp, assets)
				}
			case strings.Contains(lower, "cosign sign") || strings.Contains(lower, "cosign attest"):
				if m := reCosignAlgFlag.FindStringSubmatch(cmdLine); m != nil {
					if spec, raw, ok := parseSigningAlgoToken(m[1]); ok {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "cosign signing",
							RawSpec:       raw,
							Spec:          spec,
							Line:          lineNo,
							BomRefKey:     fmt.Sprintf("signing-cosign-%s-%d-%d", jobName, stepIdx, lineNo),
							FingerprintID: fmt.Sprintf("signing-cosign-sign:%s:%d:%s", jobName, stepIdx, raw),
							WeakPrefix:    fmt.Sprintf("GitHub Actions job %q signs artifact with cosign (%s)", jobName, raw),
							Remediation:   "Configure cosign signing with ML-DSA-65/87 (once supported) or interim ECDSA P-384.",
							AllowPositive: true,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				} else if !strings.Contains(lower, "--key") && !strings.Contains(lower, " -k ") {
					// Keyless Fulcio OIDC signing defaults to classical ECDSA P-256 ephemeral certs.
					emitCloudAsymSpec(relPath, cloudAsymCheck{
						Provider:      "cosign signing",
						RawSpec:       "keyless-fulcio-p256",
						Spec:          cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"},
						Line:          lineNo,
						BomRefKey:     fmt.Sprintf("signing-cosign-%s-%d-%d", jobName, stepIdx, lineNo),
						FingerprintID: fmt.Sprintf("signing-cosign-keyless:%s:%d", jobName, stepIdx),
						WeakPrefix:    fmt.Sprintf("GitHub Actions job %q uses keyless cosign/Fulcio signing (defaults to classical ECDSA P-256)", jobName),
						Remediation:   "Migrate to PQ Sigstore trust roots or pass `--signing-algorithm ml-dsa-65` with a PQC KMS/key.",
						Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
						AllowPositive: true,
						IsTest:        isTest,
					}, pol, exempts, fp, assets)
				}
			}
		}

		// gpg quick-generate-key
		if hasShellCommand(lower, "gpg") || hasShellCommand(lower, "gpg2") {
			if strings.Contains(lower, "--quick-generate-key") || strings.Contains(lower, "--quick-gen-key") {
				algTok := "rsa2048"
				if m := reGPGAlgoToken.FindStringSubmatch(cmdLine); m != nil {
					algTok = m[1]
				}
				if spec, raw, ok := parseSigningAlgoToken(algTok); ok {
					emitCloudAsymSpec(relPath, cloudAsymCheck{
						Provider:      "GPG signing",
						RawSpec:       raw,
						Spec:          spec,
						Line:          lineNo,
						BomRefKey:     fmt.Sprintf("signing-gpg-%s-%d-%d", jobName, stepIdx, lineNo),
						FingerprintID: fmt.Sprintf("signing-gpg-quick:%s:%d:%s", jobName, stepIdx, raw),
						WeakPrefix:    fmt.Sprintf("GitHub Actions job %q generates GPG signing key (%s)", jobName, raw),
						Remediation:   "Use ML-DSA-65/87 signing keys or interim `nistp384` / `rsa3072`+.",
						AllowPositive: true,
						IsTest:        isTest,
					}, pol, exempts, fp, assets)
				}
			}
		}
	}
}

func hasShellCommand(lowerLine, bin string) bool {
	fields := strings.FieldsFunc(lowerLine, func(r rune) bool {
		return r == ' ' || r == '\t' || r == ';' || r == '&' || r == '|' || r == '(' || r == ')'
	})
	for _, f := range fields {
		if f == bin || strings.HasSuffix(f, "/"+bin) {
			return true
		}
	}
	return false
}

// scanGPGConf inspects standalone gpg.conf configuration files.
func scanGPGConf(relPath string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for idx, raw := range origLines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 {
			continue
		}
		directive := strings.ToLower(fields[0])
		val := strings.Join(fields[1:], " ")

		switch directive {
		case "default-new-key-algo":
			if spec, rawSpec, ok := parseSigningAlgoToken(fields[1]); ok {
				emitCloudAsymSpec(relPath, cloudAsymCheck{
					Provider:      "GPG signing",
					RawSpec:       rawSpec,
					Spec:          spec,
					Line:          lineNo,
					BomRefKey:     fmt.Sprintf("signing-gpg-conf-%d", lineNo),
					FingerprintID: "signing-gpg-default-algo:" + rawSpec,
					WeakPrefix:    fmt.Sprintf("gpg.conf sets default-new-key-algo %q for code/commit signing", rawSpec),
					Remediation:   "Set `default-new-key-algo ml-dsa-65` (once supported) or interim `nistp384` / `rsa3072`.",
					AllowPositive: true,
					IsTest:        isTest,
				}, pol, exempts, fp, assets)
			}
		case "personal-digest-preferences", "cert-digest-algo", "default-preference-list":
			upper := strings.ToUpper(val)
			for _, tok := range strings.Fields(upper) {
				if tok == "SHA1" || tok == "MD5" {
					emitCloudAsymSpec(relPath, cloudAsymCheck{
						Provider:      "GPG signing",
						RawSpec:       tok,
						Spec:          cloudAsymSpec{Kind: cloudAsymRSA, Algo: "weak-digest-" + tok, Bits: 1024, Primitive: "signature"},
						Line:          lineNo,
						BomRefKey:     fmt.Sprintf("signing-gpg-digest-%d", lineNo),
						FingerprintID: fmt.Sprintf("signing-gpg-digest:%s:%s", directive, tok),
						WeakPrefix:    fmt.Sprintf("gpg.conf %s permits legacy digest %s for signing", directive, tok),
						Remediation:   "Restrict GPG signing digest preferences to `SHA384` or `SHA512`.",
						AllowPositive: true,
						IsTest:        isTest,
					}, pol, exempts, fp, assets)
					break
				}
			}
		}
	}
}

func parseGPGKeySpec(keyType string, keyLenMatch, keyCurveMatch []string) (cloudAsymSpec, string, bool) {
	upper := strings.ToUpper(strings.TrimSpace(keyType))
	switch upper {
	case "RSA":
		bits := 2048
		if len(keyLenMatch) >= 2 {
			if v, err := strconv.Atoi(keyLenMatch[1]); err == nil && v > 0 {
				bits = v
			}
		}
		name := fmt.Sprintf("RSA-%d", bits)
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: name, Bits: bits, Primitive: "signature"}, name, true
	case "DSA", "ELG", "ELG-E":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: upper, Bits: 1024, Primitive: "signature"}, upper, true
	case "ECDSA", "ECDH", "EDDSA":
		curve := "P-256"
		if upper == "EDDSA" {
			curve = "Ed25519"
		}
		if len(keyCurveMatch) >= 2 {
			curve = normalizeCloudCurve(keyCurveMatch[1])
		}
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: curve, Curve: curve, Primitive: "signature"}, curve, true
	default:
		return parseSigningAlgoToken(keyType)
	}
}

func parseSigningAlgoToken(raw string) (cloudAsymSpec, string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return cloudAsymSpec{}, "", false
	}
	norm := strings.ToUpper(strings.ReplaceAll(trimmed, "_", "-"))
	switch {
	case strings.HasPrefix(norm, "ML-DSA") || strings.HasPrefix(norm, "MLDSA") ||
		strings.HasPrefix(norm, "SLH-DSA") || strings.HasPrefix(norm, "SLHDSA"):
		return parsePQCSigCloudSpec(norm, trimmed), trimmed, true
	case norm == "RSA-1024" || norm == "RSA1024":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-1024", Bits: 1024, Primitive: "signature"}, "RSA-1024", true
	case norm == "RSA-2048" || norm == "RSA2048" || norm == "RSA" || norm == "DEFAULT" || norm == "FUTURE-DEFAULT":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-2048", Bits: 2048, Primitive: "signature"}, trimmed, true
	case norm == "RSA-3072" || norm == "RSA3072":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-3072", Bits: 3072, Primitive: "signature"}, "RSA-3072", true
	case norm == "RSA-4096" || norm == "RSA4096":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-4096", Bits: 4096, Primitive: "signature"}, "RSA-4096", true
	case norm == "ECDSA-P256" || norm == "P-256" || norm == "P256" || norm == "NISTP256" || norm == "SECP256R1" || norm == "ES256":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"}, "ECDSA-P256", true
	case norm == "ECDSA-P384" || norm == "P-384" || norm == "P384" || norm == "NISTP384" || norm == "SECP384R1" || norm == "ES384":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-384", Curve: "P-384", Primitive: "signature"}, "ECDSA-P384", true
	case norm == "ECDSA-P521" || norm == "P-521" || norm == "P521" || norm == "NISTP521" || norm == "SECP521R1" || norm == "ES512":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-521", Curve: "P-521", Primitive: "signature"}, "ECDSA-P521", true
	case norm == "ED25519" || norm == "ED448" || norm == "EDDSA" || norm == "CV25519":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: trimmed, Curve: trimmed, Primitive: "signature"}, trimmed, true
	default:
		return cloudAsymSpec{}, "", false
	}
}
