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
	reGPGAlgoToken  = regexp.MustCompile(`(?i)^(ml-?dsa-?(?:44|65|87)|slh-?dsa-[a-z0-9-]+|rsa-?(?:1024|2048|3072|4096)|ed25519|ed448|nistp(?:256|384|521)|brainpoolp(?:256|384|512)r1|cv25519|default|future-default)$`)
	reGPGKeyType    = regexp.MustCompile(`(?i)\bKey-Type\s*:\s*([A-Za-z0-9_-]+)`)
	reGPGKeyLength  = regexp.MustCompile(`(?i)\bKey-Length\s*:\s*(\d+)`)
	reGPGKeyCurve   = regexp.MustCompile(`(?i)\bKey-Curve\s*:\s*([A-Za-z0-9_-]+)`)
	reShellHeredoc  = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_-]*)['"]?`)
	gpgValueOptFlag = map[string]bool{
		"--passphrase": true, "--passphrase-fd": true, "--passphrase-file": true,
		"--homedir": true, "-u": true, "--local-user": true,
		"--pinentry-mode": true, "--status-fd": true, "--command-fd": true,
		"--keyid-format": true, "--digest-algo": true, "--cipher-algo": true,
		"--cert-digest-algo": true, "--s2k-digest-algo": true, "--s2k-cipher-algo": true,
		"--options": true, "--keyring": true, "--secret-keyring": true,
		"--output": true, "-o": true,
	}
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
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		if isGHAWorkflow {
			scanGitHubActionsSigningDoc(relPath, root, pol, exempts, fp, assets, isTest, allowPositive)
		}

		apiVersion, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kind, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		apiLower := strings.ToLower(strings.TrimSpace(apiVersion))
		kindLower := strings.ToLower(strings.TrimSpace(kind))

		switch {
		case strings.HasPrefix(apiLower, "policy.sigstore.dev/") && kindLower == "clusterimagepolicy":
			scanSigstoreClusterImagePolicy(relPath, root, pol, exempts, fp, assets, isTest, allowPositive)
		case strings.HasPrefix(apiLower, "kyverno.io/") && (kindLower == "clusterpolicy" || kindLower == "policy"):
			scanKyvernoVerifyImagesPolicy(relPath, root, pol, exempts, fp, assets, isTest, allowPositive)
		}
	}
}

func scanSigstoreClusterImagePolicy(relPath string, root *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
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
					inspectEmbeddedSigningPEM(relPath, "Sigstore", fmt.Sprintf("%s[%d]", resName, idx), dataNode.Line, pemText, pol, exempts, fp, assets, isTest, allowPositive)
				}
			}
			if hashNode := yamlMappingValue(keyNode, "hashAlgorithm"); hashNode != nil {
				if hashAlg, ok := yamlPlainStringScalar(hashNode); ok {
					lowerHash := strings.ToLower(strings.TrimSpace(hashAlg))
					switch lowerHash {
					case "sha1", "md5":
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "Sigstore signing",
							RawSpec:       hashAlg,
							Spec:          cloudAsymSpec{Kind: cloudAsymDigest, Algo: hashAlg, Primitive: "hash"},
							Line:          hashNode.Line,
							BomRefKey:     fmt.Sprintf("signing-digest-sigstore-%s-%d", resName, idx),
							FingerprintID: fmt.Sprintf("signing-sigstore-hash:%s:%d:%s", resName, idx, lowerHash),
							WeakPrefix:    fmt.Sprintf("Sigstore ClusterImagePolicy %q signing authority uses weak hashAlgorithm %q", resName, hashAlg),
							Remediation:   "Upgrade Sigstore signing key to ML-DSA-65/87 (once supported) or ECDSA P-384 with `hashAlgorithm: sha384`.",
							AllowPositive: allowPositive,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					case "sha384", "sha512":
						if allowPositive && assets != nil {
							*assets = append(*assets, model.Asset{
								BomRef:    fmt.Sprintf("alg:%s:%d:signing-digest-sigstore-%s-%d", relPath, hashNode.Line, resName, idx),
								Name:      "Sigstore signing hash " + hashAlg,
								AssetType: "algorithm",
								Primitive: "hash",
								File:      relPath,
								Line:      hashNode.Line,
								Posture:   model.PostureQuantumSafe,
							})
						}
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
				BomRefKey:     fmt.Sprintf("signing-key-sigstore-%s-%d-keyless", resName, idx),
				FingerprintID: fmt.Sprintf("signing-sigstore-keyless:%s:%d", resName, idx),
				WeakPrefix:    fmt.Sprintf("Sigstore ClusterImagePolicy %q keyless Fulcio signing defaults to classical ECDSA P-256 ephemeral certs", resName),
				Remediation:   "Plan migration to PQ Sigstore trust roots (ML-DSA-65/87) or explicit P-384/ML-DSA signing keys.",
				Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, pol, exempts, fp, assets)
		}
	}
}

func scanKyvernoVerifyImagesPolicy(relPath string, root *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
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
								inspectEmbeddedSigningPEM(relPath, "Kyverno", tag, pubNode.Line, pemText, pol, exempts, fp, assets, isTest, allowPositive)
							}
						}
					}
					if keylessNode := yamlMappingValue(entry, "keyless"); keylessNode != nil {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "Kyverno signing",
							RawSpec:       "keyless-fulcio-p256",
							Spec:          cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"},
							Line:          maxLine(keylessNode.Line, entry.Line),
							BomRefKey:     "signing-key-kyverno-" + tag,
							FingerprintID: "signing-kyverno-keyless:" + tag,
							WeakPrefix:    fmt.Sprintf("Kyverno verifyImages policy %q keyless signing defaults to classical ECDSA P-256 ephemeral certs", resName),
							Remediation:   "Migrate container image signing verification to PQ ML-DSA-65/87 keys or P-384 stopgap keys.",
							Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
							AllowPositive: allowPositive,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}
			}
		}
	}
}

func inspectEmbeddedSigningPEM(relPath, provider, tag string, lineNo int, pemText string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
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
		spec, rawSpec, ok := parseSPKIPublicKeySpec(block.Type, block.Bytes)
		if !ok {
			continue
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      provider + " signing",
			RawSpec:       rawSpec,
			Spec:          spec,
			Line:          lineNo,
			BomRefKey:     fmt.Sprintf("signing-key-%s-%s-%d", strings.ToLower(provider), tag, idx),
			FingerprintID: fmt.Sprintf("signing-%s-key:%s:%d:%s", strings.ToLower(provider), tag, idx, rawSpec),
			WeakPrefix:    fmt.Sprintf("%s container signing policy %q pins %s public key", provider, tag, rawSpec),
			Remediation:   "Rotate container signing keys to ML-DSA-65/87 (once supported) or interim ECDSA P-384 / RSA-3072.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
		idx++
	}
}

func parseSPKIPublicKeySpec(blockType string, der []byte) (cloudAsymSpec, string, bool) {
	if blockType == "RSA PUBLIC KEY" {
		if rsaKey, err := x509.ParsePKCS1PublicKey(der); err == nil {
			bits := rsaKey.N.BitLen()
			name := fmt.Sprintf("RSA-%d", bits)
			return cloudAsymSpec{Kind: cloudAsymRSA, Algo: name, Bits: bits, Primitive: "signature"}, name, true
		}
	}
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

func isStaticFalseGHAIf(node *yaml.Node) bool {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return false
	}
	s := strings.ToLower(strings.TrimSpace(node.Value))
	s = strings.TrimPrefix(s, "${{")
	s = strings.TrimSuffix(s, "}}")
	s = strings.TrimSpace(s)
	return s == "false" || s == "0"
}

func scanGitHubActionsSigningDoc(relPath string, root *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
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
		jobAllowPositive := allowPositive && !isStaticFalseGHAIf(yamlMappingValue(jobVal, "if"))
		steps := yamlMappingValue(jobVal, "steps")
		if steps == nil || steps.Kind != yaml.SequenceNode {
			continue
		}
		for sIdx, step := range steps.Content {
			step = resolveYAMLAlias(step)
			if step == nil || step.Kind != yaml.MappingNode {
				continue
			}
			stepAllowPositive := jobAllowPositive && !isStaticFalseGHAIf(yamlMappingValue(step, "if"))
			if usesNode := yamlMappingValue(step, "uses"); usesNode != nil {
				if usesVal, ok := yamlPlainStringScalar(usesNode); ok {
					usesLower := strings.ToLower(strings.TrimSpace(usesVal))
					if strings.HasPrefix(usesLower, "crazy-max/ghaction-import-gpg@") {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "GitHub Actions GPG signing",
							RawSpec:       "gpg-import",
							Spec:          cloudAsymSpec{Kind: cloudAsymLegacy, Algo: "GPG-classical", Primitive: "signature"},
							Line:          usesNode.Line,
							BomRefKey:     fmt.Sprintf("signing-key-gha-gpg-%s-%d", jobName, sIdx),
							FingerprintID: fmt.Sprintf("signing-gha-gpg-action:%s:%d", jobName, sIdx),
							WeakPrefix:    fmt.Sprintf("GitHub Actions job %q imports classical GPG signing key via %s", jobName, usesVal),
							Remediation:   "Migrate release signing from classical GPG keys to PQ ML-DSA-65/87 signing (e.g. cosign with ML-DSA or PQC OpenPGP).",
							Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
							AllowPositive: stepAllowPositive,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}
			}

			if runNode := yamlMappingValue(step, "run"); runNode != nil {
				if runScript, ok := yamlPlainStringScalar(runNode); ok {
					scanSigningShellCommands(relPath, jobName, sIdx, runNode.Line, runScript, pol, exempts, fp, assets, isTest, stepAllowPositive)
				}
			}
		}
	}
}

// stripShellInlineComment removes an unquoted `# ...` shell comment from a line.
func stripShellInlineComment(line string) string {
	var inSingle, inDouble, escaped bool
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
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
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

type shellSegment struct {
	text  string
	sepOp string // operator immediately preceding this segment ("", ";", "&&", "||", "|")
}

// splitShellSegments splits a shell line into command segments at unquoted `;`, `&&`, `||`, `|`.
func splitShellSegments(line string) []shellSegment {
	var segs []shellSegment
	var cur strings.Builder
	var inSingle, inDouble, escaped bool
	nextOp := ""
	push := func(op string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, sepOp: nextOp})
		}
		cur.Reset()
		nextOp = op
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			if c == ';' {
				push(";")
				continue
			}
			if c == '&' && i+1 < len(line) && line[i+1] == '&' {
				push("&&")
				i++
				continue
			}
			if c == '|' && i+1 < len(line) && line[i+1] == '|' {
				push("||")
				i++
				continue
			}
			if c == '|' {
				push("|")
				continue
			}
		}
		cur.WriteByte(c)
	}
	push("")
	return segs
}

// segmentCommandBin returns the executable basename at command position (skipping leading env assignments and sudo/env).
func segmentCommandBin(seg string) (string, []string) {
	tokens := tokenizeShellWords(seg)
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			i++
			continue
		}
		base := strings.ToLower(filepath.Base(tok))
		if base == "sudo" || base == "env" || base == "time" || base == "nohup" {
			i++
			continue
		}
		return base, tokens[i+1:]
	}
	return "", nil
}

func tokenizeShellWords(s string) []string {
	var words []string
	var cur strings.Builder
	var inSingle, inDouble, escaped bool
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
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
		if !inSingle && !inDouble && (c == ' ' || c == '\t') {
			flush()
			continue
		}
		cur.WriteByte(c)
	}
	flush()
	return words
}

func scanSigningShellCommands(relPath, jobName string, stepIdx, baseLine int, script string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	rawLines := strings.Split(script, "\n")
	var gpgBatchLines []string
	hasGPGBatchCmd := false
	inDeadIfDepth := 0
	heredocDelim := ""
	heredocForGPG := false

	for i := 0; i < len(rawLines); i++ {
		lineNo := baseLine + i
		if heredocDelim != "" {
			if strings.TrimSpace(rawLines[i]) == heredocDelim {
				heredocDelim = ""
				heredocForGPG = false
				continue
			}
			if heredocForGPG {
				gpgBatchLines = append(gpgBatchLines, rawLines[i])
			}
			continue
		}

		cmdLine := stripShellInlineComment(rawLines[i])
		if cmdLine == "" {
			continue
		}
		for strings.HasSuffix(cmdLine, `\`) && i+1 < len(rawLines) {
			i++
			nextPart := stripShellInlineComment(rawLines[i])
			cmdLine = strings.TrimSuffix(cmdLine, `\`) + " " + nextPart
		}

		// Track heredoc start (e.g. `: <<'EOF'` or `gpg --batch --gen-key <<EOF`).
		if m := reShellHeredoc.FindStringSubmatch(cmdLine); m != nil {
			heredocDelim = m[1]
			lowerLine := strings.ToLower(cmdLine)
			heredocForGPG = (strings.Contains(lowerLine, "gpg") &&
				(strings.Contains(lowerLine, "--gen-key") || strings.Contains(lowerLine, "--full-generate-key") ||
					strings.Contains(lowerLine, "--full-gen-key") || strings.Contains(lowerLine, "--batch")))
		}

		segs := splitShellSegments(cmdLine)
		prevWasFalse := false
		for _, seg := range segs {
			trimmedSeg := strings.TrimSpace(seg.text)
			lowerTrim := strings.ToLower(trimmedSeg)

			if lowerTrim == "fi" {
				if inDeadIfDepth > 0 {
					inDeadIfDepth--
				}
				prevWasFalse = false
				continue
			}
			if lowerTrim == "if false" || strings.HasPrefix(lowerTrim, "if false ") {
				inDeadIfDepth++
				prevWasFalse = true
				continue
			}
			if lowerTrim == "false" {
				prevWasFalse = true
				continue
			}
			if strings.HasPrefix(lowerTrim, "then ") {
				trimmedSeg = strings.TrimSpace(trimmedSeg[len("then "):])
			}

			segAllowPositive := allowPositive && inDeadIfDepth == 0 && (!prevWasFalse || seg.sepOp != "&&")
			if seg.sepOp == ";" {
				prevWasFalse = false
			}

			bin, args := segmentCommandBin(trimmedSeg)
			if bin == "" {
				continue
			}

			switch bin {
			case "cosign":
				subcmd, subArgs := extractCosignSubcommand(args)
				switch subcmd {
				case "generate-key-pair":
					algs := extractCosignAlgoFlags(subArgs)
					if len(algs) == 0 {
						algs = []string{"ecdsa-p256"}
					}
					emitCosignAlgoFindings(relPath, jobName, stepIdx, lineNo, "generate-key-pair", algs, pol, exempts, fp, assets, isTest, segAllowPositive)
				case "sign", "sign-blob", "attest":
					algs := extractCosignAlgoFlags(subArgs)
					if len(algs) > 0 {
						emitCosignAlgoFindings(relPath, jobName, stepIdx, lineNo, subcmd, algs, pol, exempts, fp, assets, isTest, segAllowPositive)
					} else if !hasCosignKeyFlag(subArgs) {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "cosign signing",
							RawSpec:       "keyless-fulcio-p256",
							Spec:          cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"},
							Line:          lineNo,
							BomRefKey:     fmt.Sprintf("signing-key-cosign-%s-%d-%d", jobName, stepIdx, lineNo),
							FingerprintID: fmt.Sprintf("signing-cosign-keyless:%s:%d", jobName, stepIdx),
							WeakPrefix:    fmt.Sprintf("GitHub Actions job %q uses keyless cosign/Fulcio signing (defaults to classical ECDSA P-256)", jobName),
							Remediation:   "Migrate to PQ Sigstore trust roots or pass `--signing-algorithm ml-dsa-65` with a PQC KMS/key.",
							Severity:      pol.AuthFindingSeverity(model.SeverityWarning),
							AllowPositive: segAllowPositive,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}

			case "gpg", "gpg2":
				if hasGPGBatchFlag(args) {
					hasGPGBatchCmd = true
				}
				if hasGPGQuickGenFlag(args) {
					algTok := extractGPGQuickGenAlgo(args)
					if spec, raw, ok := parseSigningAlgoToken(algTok); ok {
						emitCloudAsymSpec(relPath, cloudAsymCheck{
							Provider:      "GPG signing",
							RawSpec:       raw,
							Spec:          spec,
							Line:          lineNo,
							BomRefKey:     fmt.Sprintf("signing-key-gpg-%s-%d-%d", jobName, stepIdx, lineNo),
							FingerprintID: fmt.Sprintf("signing-gpg-quick:%s:%d:%s", jobName, stepIdx, raw),
							WeakPrefix:    fmt.Sprintf("GitHub Actions job %q generates GPG signing key (%s)", jobName, raw),
							Remediation:   "Use ML-DSA-65/87 signing keys or interim `nistp384` / `rsa3072`+.",
							AllowPositive: segAllowPositive,
							IsTest:        isTest,
						}, pol, exempts, fp, assets)
					}
				}
			}
		}
	}

	// Only evaluate GPG batch Key-Type blocks captured from an actual gpg batch key-gen heredoc.
	if hasGPGBatchCmd && len(gpgBatchLines) > 0 {
		batchText := strings.Join(gpgBatchLines, "\n")
		ktMatch := reGPGKeyType.FindStringSubmatch(batchText)
		klMatch := reGPGKeyLength.FindStringSubmatch(batchText)
		kcMatch := reGPGKeyCurve.FindStringSubmatch(batchText)
		if ktMatch != nil {
			spec, rawSpec, ok := parseGPGKeySpec(ktMatch[1], klMatch, kcMatch)
			if ok {
				emitCloudAsymSpec(relPath, cloudAsymCheck{
					Provider:      "GPG signing",
					RawSpec:       rawSpec,
					Spec:          spec,
					Line:          baseLine,
					BomRefKey:     fmt.Sprintf("signing-key-gpg-batch-%s-%d", jobName, stepIdx),
					FingerprintID: fmt.Sprintf("signing-gpg-batch:%s:%d:%s", jobName, stepIdx, rawSpec),
					WeakPrefix:    fmt.Sprintf("GitHub Actions job %q generates GPG signing key (%s)", jobName, rawSpec),
					Remediation:   "Use ML-DSA-65/87 signing keys or interim ECDSA P-384 / RSA-3072+.",
					AllowPositive: allowPositive && inDeadIfDepth == 0,
					IsTest:        isTest,
				}, pol, exempts, fp, assets)
			}
		}
	}
}

func extractCosignSubcommand(args []string) (string, []string) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			// Skip global flags with separate value argument when applicable.
			if a == "-t" || a == "--timeout" || a == "--output-file" {
				i++
			}
			continue
		}
		return strings.ToLower(a), args[i+1:]
	}
	return "", nil
}

func isCosignAlgoFlagName(flagName string) bool {
	switch strings.ToLower(flagName) {
	case "--key-algorithm", "--signing-algorithm", "--default-signing-algorithm", "--algorithm":
		return true
	}
	return false
}

func extractCosignAlgoFlags(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if eq := strings.IndexByte(a, '='); eq != -1 && strings.HasPrefix(a, "--") {
			if isCosignAlgoFlagName(a[:eq]) {
				val := strings.TrimSpace(a[eq+1:])
				if val != "" {
					out = append(out, val)
				}
			}
			continue
		}
		if isCosignAlgoFlagName(a) && i+1 < len(args) {
			i++
			val := strings.TrimSpace(args[i])
			if val != "" {
				out = append(out, val)
			}
			continue
		}
		// Skip value of unrelated flags that take a separate argument (e.g. -a "note=...").
		if a == "-a" || a == "--annotations" || a == "--key" || a == "-k" || a == "--output-signature" || a == "--output-certificate" {
			i++
		}
	}
	return out
}

func emitCosignAlgoFindings(relPath, jobName string, stepIdx, lineNo int, subcmd string, algs []string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	// If multiple conflicting algorithm flags are supplied, disallow positive posture and evaluate every flag.
	effectiveAllowPos := allowPositive && len(algs) == 1
	for algIdx, rawAlg := range algs {
		spec, canon, ok := parseSigningAlgoToken(rawAlg)
		if !ok {
			continue
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "cosign signing",
			RawSpec:       canon,
			Spec:          spec,
			Line:          lineNo,
			BomRefKey:     fmt.Sprintf("signing-key-cosign-%s-%d-%d-%d", jobName, stepIdx, lineNo, algIdx),
			FingerprintID: fmt.Sprintf("signing-cosign-%s:%s:%d:%s", subcmd, jobName, stepIdx, canon),
			WeakPrefix:    fmt.Sprintf("GitHub Actions job %q runs cosign signing %s (%s)", jobName, subcmd, canon),
			Remediation:   "Configure cosign signing with ML-DSA-65/87 (once supported) or interim `ecdsa-p384` / `rsa-3072`.",
			AllowPositive: effectiveAllowPos,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
	}
}

func hasCosignKeyFlag(args []string) bool {
	for _, a := range args {
		lower := strings.ToLower(a)
		if lower == "--key" || strings.HasPrefix(lower, "--key=") || lower == "-k" || strings.HasPrefix(lower, "-k=") {
			return true
		}
	}
	return false
}

func hasGPGBatchFlag(args []string) bool {
	hasGen := false
	for _, a := range args {
		switch strings.ToLower(a) {
		case "--gen-key", "--generate-key", "--full-generate-key", "--full-gen-key":
			hasGen = true
		}
	}
	return hasGen
}

func hasGPGQuickGenFlag(args []string) bool {
	for _, a := range args {
		lower := strings.ToLower(a)
		if lower == "--quick-generate-key" || lower == "--quick-gen-key" {
			return true
		}
	}
	return false
}

// extractGPGQuickGenAlgo extracts the algorithm positional argument after the UID in
// `gpg [opts...] --quick-generate-key <uid> [algo] [usage] [expire]`, defaulting to rsa2048.
func extractGPGQuickGenAlgo(args []string) string {
	var posArgs []string
	skipNext := false
	seenQuickFlag := false
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		lower := strings.ToLower(a)
		if lower == "--quick-generate-key" || lower == "--quick-gen-key" {
			seenQuickFlag = true
			continue
		}
		if strings.HasPrefix(a, "-") {
			if !strings.Contains(a, "=") && gpgValueOptFlag[lower] {
				skipNext = true
			}
			continue
		}
		if seenQuickFlag {
			posArgs = append(posArgs, a)
		}
	}
	// posArgs[0] is the UID; posArgs[1] (if present) is the algorithm.
	if len(posArgs) >= 2 {
		tok := strings.TrimSpace(posArgs[1])
		if !strings.Contains(tok, "<") && !strings.Contains(tok, "@") && reGPGAlgoToken.MatchString(tok) {
			return tok
		}
	}
	return "rsa2048"
}

// scanGPGConf inspects standalone gpg.conf configuration files.
func scanGPGConf(relPath string, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for idx, raw := range origLines {
		lineNo := idx + 1
		trimmed := stripShellInlineComment(raw)
		if trimmed == "" {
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
			// Support compound specs like `rsa2048/cert,sign+rsa2048/encr`.
			for partIdx, part := range strings.Split(fields[1], "+") {
				algTok := strings.Split(part, "/")[0]
				if spec, rawSpec, ok := parseSigningAlgoToken(algTok); ok {
					emitCloudAsymSpec(relPath, cloudAsymCheck{
						Provider:      "GPG signing",
						RawSpec:       rawSpec,
						Spec:          spec,
						Line:          lineNo,
						BomRefKey:     fmt.Sprintf("signing-key-gpg-conf-%d-%d", lineNo, partIdx),
						FingerprintID: fmt.Sprintf("signing-gpg-default-algo:%d:%s", partIdx, rawSpec),
						WeakPrefix:    fmt.Sprintf("gpg.conf sets default-new-key-algo %q for code/commit signing", rawSpec),
						Remediation:   "Set `default-new-key-algo ml-dsa-65` (once supported) or interim `nistp384` / `rsa3072`.",
						AllowPositive: true,
						IsTest:        isTest,
					}, pol, exempts, fp, assets)
				}
			}
		case "personal-digest-preferences", "cert-digest-algo", "default-preference-list":
			upper := strings.ToUpper(strings.ReplaceAll(val, ",", " "))
			weakTok := ""
			hasStrongDigest := false
			for _, tok := range strings.Fields(upper) {
				switch tok {
				case "SHA1", "MD5":
					if weakTok == "" {
						weakTok = tok
					}
				case "SHA384", "SHA512":
					hasStrongDigest = true
				}
			}
			if weakTok != "" {
				emitCloudAsymSpec(relPath, cloudAsymCheck{
					Provider:      "GPG signing",
					RawSpec:       weakTok,
					Spec:          cloudAsymSpec{Kind: cloudAsymDigest, Algo: weakTok, Primitive: "hash"},
					Line:          lineNo,
					BomRefKey:     fmt.Sprintf("signing-digest-gpg-%d", lineNo),
					FingerprintID: fmt.Sprintf("signing-gpg-digest:%s:%s", directive, weakTok),
					WeakPrefix:    fmt.Sprintf("gpg.conf %s permits legacy digest %s for signing", directive, weakTok),
					Remediation:   "Restrict GPG signing digest preferences to `SHA384` or `SHA512`.",
					AllowPositive: true,
					IsTest:        isTest,
				}, pol, exempts, fp, assets)
			} else if hasStrongDigest && assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("alg:%s:%d:signing-digest-gpg", relPath, lineNo),
					Name:      "GPG signing digest " + val,
					AssetType: "algorithm",
					Primitive: "hash",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PostureQuantumSafe,
				})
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
		return cloudAsymSpec{Kind: cloudAsymLegacy, Algo: upper, Primitive: "signature"}, upper, true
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
	if spec, ok := parsePQCSigCloudSpec(trimmed); ok {
		return spec, spec.Algo, true
	}
	norm := strings.ToUpper(strings.ReplaceAll(trimmed, "_", "-"))
	switch {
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
	case norm == "ED25519" || norm == "ED448" || norm == "EDDSA" || norm == "CV25519" || strings.HasPrefix(norm, "BRAINPOOLP"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: trimmed, Curve: trimmed, Primitive: "signature"}, trimmed, true
	default:
		return cloudAsymSpec{}, "", false
	}
}
