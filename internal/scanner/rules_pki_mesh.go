package scanner

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"
	"go.yaml.in/yaml/v3"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// scanPKIAndMeshYAMLDocs inspects Kubernetes cert-manager, Istio service-mesh mTLS,
// and SPIRE Server ConfigMap manifests from parsed YAML documents.
func scanPKIAndMeshYAMLDocs(relPath string, docs []*yaml.Node, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	exempts := newFileExemptionCache(origLines)
	for _, doc := range docs {
		root := unwrapYAMLDocument(doc)
		if root == nil || root.Kind != yaml.MappingNode {
			continue
		}
		allowPositive := !yamlNodeHasDuplicateKeys(root)
		apiVersion, _ := yamlPlainStringScalar(yamlMappingValue(root, "apiVersion"))
		kind, _ := yamlPlainStringScalar(yamlMappingValue(root, "kind"))
		apiLower := strings.ToLower(strings.TrimSpace(apiVersion))
		kindLower := strings.ToLower(strings.TrimSpace(kind))

		switch {
		case strings.HasPrefix(apiLower, "cert-manager.io/"):
			scanCertManagerDoc(relPath, root, kindLower, pol, exempts, fp, assets, isTest, allowPositive)
		case strings.Contains(apiLower, "istio.io/"):
			scanIstioDoc(relPath, root, kindLower, pol, exempts, fp, assets, isTest, allowPositive)
		case kindLower == "configmap":
			scanMeshConfigMapDoc(relPath, root, origLines, pol, exempts, fp, assets, isTest, allowPositive)
		}
	}
}

func k8sMetadataName(root *yaml.Node, fallback string) string {
	meta := yamlMappingValue(root, "metadata")
	if name, ok := yamlPlainStringScalar(yamlMappingValue(meta, "name")); ok && name != "" {
		return name
	}
	return fallback
}

func yamlPlainIntScalar(node *yaml.Node) (int, bool) {
	node = resolveYAMLAlias(node)
	if node == nil || node.Kind != yaml.ScalarNode {
		return 0, false
	}
	if node.Tag != "" && node.Tag != "!!int" && node.Tag != "!!str" {
		return 0, false
	}
	v, err := strconv.Atoi(strings.TrimSpace(node.Value))
	if err != nil {
		return 0, false
	}
	return v, true
}

func scanCertManagerDoc(relPath string, root *yaml.Node, kindLower string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	spec := yamlMappingValue(root, "spec")
	if spec == nil || spec.Kind != yaml.MappingNode {
		return
	}
	resName := k8sMetadataName(root, kindLower)

	switch kindLower {
	case "certificate":
		pk := yamlMappingValue(spec, "privateKey")
		lineNo := spec.Line
		alg := "RSA"
		size := 0
		hasSize := false
		if pk != nil && pk.Kind == yaml.MappingNode {
			if pk.Line > 0 {
				lineNo = pk.Line
			}
			if aNode := yamlMappingValue(pk, "algorithm"); aNode != nil {
				if v, ok := yamlPlainStringScalar(aNode); ok && v != "" {
					alg = v
					if aNode.Line > 0 {
						lineNo = aNode.Line
					}
				}
			}
			if sNode := yamlMappingValue(pk, "size"); sNode != nil {
				if v, ok := yamlPlainIntScalar(sNode); ok && v > 0 {
					size = v
					hasSize = true
				}
			}
		}
		asymSpec, rawSpec, ok := parseCertManagerKeySpec(alg, size, hasSize)
		if !ok {
			return
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "cert-manager",
			RawSpec:       rawSpec,
			Spec:          asymSpec,
			Line:          maxLine(lineNo, root.Line),
			BomRefKey:     "cert-manager-" + resName,
			FingerprintID: "cert-manager-cert:" + resName + ":" + rawSpec,
			WeakPrefix:    fmt.Sprintf("cert-manager Certificate %q configures %s privateKey", resName, rawSpec),
			Remediation:   "Configure `spec.privateKey` with ML-DSA-65/87 (once supported by your issuer) or interim ECDSA P-384 (`algorithm: ECDSA`, `size: 384`) / RSA-3072.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)

	case "issuer", "clusterissuer":
		inspectCertManagerIssuerKey(relPath, resName, kindLower, spec, pol, exempts, fp, assets, isTest, allowPositive)
	}
}

func inspectCertManagerIssuerKey(relPath, resName, kindLower string, spec *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	var containers []*yaml.Node
	for _, subKey := range []string{"privateKey", "acme", "ca", "vault", "selfSigned", "venafi"} {
		if sub := yamlMappingValue(spec, subKey); sub != nil && sub.Kind == yaml.MappingNode {
			containers = append(containers, sub)
			if nestedPK := yamlMappingValue(sub, "privateKey"); nestedPK != nil && nestedPK.Kind == yaml.MappingNode {
				containers = append(containers, nestedPK)
			}
		}
	}

	seenLine := make(map[int]bool)
	for _, container := range containers {
		var alg string
		var lineNo int
		for _, algKey := range []string{"algorithm", "privateKeyAlgorithm", "keyAlgorithm"} {
			if aNode := yamlMappingValue(container, algKey); aNode != nil {
				if v, ok := yamlPlainStringScalar(aNode); ok && v != "" {
					alg = v
					lineNo = aNode.Line
					break
				}
			}
		}
		if alg == "" {
			continue
		}
		if seenLine[lineNo] {
			continue
		}
		seenLine[lineNo] = true

		size := 0
		hasSize := false
		for _, sizeKey := range []string{"size", "keySize", "privateKeySize"} {
			if sNode := yamlMappingValue(container, sizeKey); sNode != nil {
				if v, ok := yamlPlainIntScalar(sNode); ok && v > 0 {
					size = v
					hasSize = true
					break
				}
			}
		}
		asymSpec, rawSpec, ok := parseCertManagerKeySpec(alg, size, hasSize)
		if !ok {
			continue
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "cert-manager",
			RawSpec:       rawSpec,
			Spec:          asymSpec,
			Line:          maxLine(lineNo, spec.Line),
			BomRefKey:     "cert-manager-" + resName,
			FingerprintID: fmt.Sprintf("cert-manager-%s:%s:%s", kindLower, resName, rawSpec),
			WeakPrefix:    fmt.Sprintf("cert-manager %s %q configures %s key algorithm", kindLower, resName, rawSpec),
			Remediation:   "Configure cert-manager issuer key algorithm to ML-DSA-65/87 (once supported) or interim ECDSA P-384 / RSA-3072.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
	}
}

func parseCertManagerKeySpec(alg string, size int, hasSize bool) (cloudAsymSpec, string, bool) {
	norm := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(alg), "_", "-"))
	switch {
	case norm == "RSA":
		bits := size
		if !hasSize || bits <= 0 {
			bits = 2048
		}
		return cloudAsymSpec{
			Kind:      cloudAsymRSA,
			Algo:      fmt.Sprintf("RSA-%d", bits),
			Bits:      bits,
			Primitive: "signature",
		}, fmt.Sprintf("RSA-%d", bits), true
	case norm == "ECDSA" || norm == "EC":
		curve := "P-256"
		if hasSize {
			switch size {
			case 384:
				curve = "P-384"
			case 521:
				curve = "P-521"
			case 256:
				curve = "P-256"
			default:
				curve = fmt.Sprintf("EC-%d", size)
			}
		}
		return cloudAsymSpec{
			Kind:      cloudAsymEC,
			Algo:      curve,
			Curve:     curve,
			Primitive: "signature",
		}, "ECDSA-" + curve, true
	case norm == "ED25519":
		return cloudAsymSpec{
			Kind:      cloudAsymEC,
			Algo:      "Ed25519",
			Curve:     "Ed25519",
			Primitive: "signature",
		}, "Ed25519", true
	case strings.HasPrefix(norm, "ML-DSA") || strings.HasPrefix(norm, "MLDSA") ||
		strings.HasPrefix(norm, "SLH-DSA") || strings.HasPrefix(norm, "SLHDSA"):
		if spec, ok := parsePQCSigCloudSpec(alg); ok {
			return spec, spec.Algo, true
		}
		return cloudAsymSpec{}, "", false
	default:
		return cloudAsymSpec{}, "", false
	}
}

func parsePQCSigCloudSpec(raw string) (cloudAsymSpec, bool) {
	canon, level, ok := policy.LookupPQCSigLevel(raw)
	if !ok {
		return cloudAsymSpec{}, false
	}
	return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: canon, NISTLevel: level, Primitive: "signature"}, true
}

// scanTFVaultPKI inspects HashiCorp Vault PKI Terraform resources.
func scanTFVaultPKI(
	relPath, resType, resName string,
	startLine int,
	blkBody *gotreesitter.Node,
	lang *gotreesitter.Language,
	src []byte,
	exempts *fileExemptionCache,
	pol policy.Policy,
	fp *model.FilePosture,
	assets *[]model.Asset,
	isTest, allowPositive bool,
) {
	keyType := "rsa"
	lineNo := startLine
	if attrs := hclBodyAttrs(blkBody, lang, src, "key_type"); len(attrs) > 0 {
		val, ok := hclExprStaticString(attrs[0].expr, lang, src)
		if !ok {
			return
		}
		if trimmed := strings.TrimSpace(val); trimmed != "" {
			keyType = trimmed
			lineNo = attrs[0].lineNo
		}
	}

	keyBits := 0
	hasBits := false
	if attrs := hclBodyAttrs(blkBody, lang, src, "key_bits"); len(attrs) > 0 {
		v, ok := hclEvalStaticNumber(attrs[0].expr, lang, src)
		if !ok || v < 0 || math.Trunc(v) != v {
			return
		}
		if v > 0 {
			keyBits = int(v)
			hasBits = true
		}
	}

	spec, rawSpec, ok := parseVaultPKIKeySpec(keyType, keyBits, hasBits)
	if !ok {
		return
	}

	emitCloudAsymSpec(relPath, cloudAsymCheck{
		Provider:      "Vault PKI",
		RawSpec:       rawSpec,
		Spec:          spec,
		Line:          lineNo,
		BomRefKey:     "vault-pki-" + resName,
		FingerprintID: fmt.Sprintf("vault-pki:%s:%s:%s", resType, resName, rawSpec),
		WeakPrefix:    fmt.Sprintf("Vault PKI %s %q configures %s", resType, resName, rawSpec),
		Remediation:   "Configure Vault PKI with `key_type = \"ec\"` and `key_bits = 384` (or `key_type = \"rsa\"`, `key_bits = 3072`) as interim stopgap, or ML-DSA-65/87 when supported.",
		AllowPositive: allowPositive,
		IsTest:        isTest,
	}, pol, exempts, fp, assets)
}

func parseVaultPKIKeySpec(keyType string, keyBits int, hasBits bool) (cloudAsymSpec, string, bool) {
	lower := strings.ToLower(strings.TrimSpace(keyType))
	normUpper := strings.ToUpper(strings.ReplaceAll(lower, "_", "-"))
	switch {
	case lower == "any":
		return cloudAsymSpec{
			Kind:      cloudAsymRSA,
			Algo:      "RSA-2048",
			Bits:      2048,
			Primitive: "signature",
		}, "any (permits classical RSA-2048/EC-256)", true
	case lower == "rsa":
		bits := keyBits
		if !hasBits || bits <= 0 {
			bits = 2048
		}
		return cloudAsymSpec{
			Kind:      cloudAsymRSA,
			Algo:      fmt.Sprintf("RSA-%d", bits),
			Bits:      bits,
			Primitive: "signature",
		}, fmt.Sprintf("rsa-%d", bits), true
	case lower == "ec":
		curve := "P-256"
		if hasBits {
			switch keyBits {
			case 384:
				curve = "P-384"
			case 521:
				curve = "P-521"
			case 256:
				curve = "P-256"
			default:
				curve = fmt.Sprintf("EC-%d", keyBits)
			}
		}
		return cloudAsymSpec{
			Kind:      cloudAsymEC,
			Algo:      curve,
			Curve:     curve,
			Primitive: "signature",
		}, "ec-" + strings.ToLower(curve), true
	case lower == "ed25519":
		return cloudAsymSpec{
			Kind:      cloudAsymEC,
			Algo:      "Ed25519",
			Curve:     "Ed25519",
			Primitive: "signature",
		}, "ed25519", true
	case strings.HasPrefix(normUpper, "ML-DSA") || strings.HasPrefix(normUpper, "MLDSA") ||
		strings.HasPrefix(normUpper, "SLH-DSA") || strings.HasPrefix(normUpper, "SLHDSA"):
		if spec, ok := parsePQCSigCloudSpec(keyType); ok {
			return spec, spec.Algo, true
		}
		return cloudAsymSpec{}, "", false
	default:
		return cloudAsymSpec{}, "", false
	}
}

func scanIstioDoc(relPath string, root *yaml.Node, kindLower string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	spec := yamlMappingValue(root, "spec")
	if spec == nil || spec.Kind != yaml.MappingNode {
		return
	}
	resName := k8sMetadataName(root, kindLower)

	switch kindLower {
	case "peerauthentication":
		if mtls := yamlMappingValue(spec, "mtls"); mtls != nil {
			if modeNode := yamlMappingValue(mtls, "mode"); modeNode != nil {
				if mode, ok := yamlPlainStringScalar(modeNode); ok {
					inspectIstioPeerAuthMode(relPath, resName, modeNode.Line, mode, exempts, fp, assets, isTest, allowPositive)
				}
			}
		}
		if portMap := yamlMappingValue(spec, "portLevelMtls"); portMap != nil && portMap.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(portMap.Content); i += 2 {
				portVal := resolveYAMLAlias(portMap.Content[i+1])
				if modeNode := yamlMappingValue(portVal, "mode"); modeNode != nil {
					if mode, ok := yamlPlainStringScalar(modeNode); ok {
						inspectIstioPeerAuthMode(relPath, resName, modeNode.Line, mode, exempts, fp, assets, isTest, allowPositive)
					}
				}
			}
		}

	case "destinationrule":
		if tp := yamlMappingValue(spec, "trafficPolicy"); tp != nil {
			inspectIstioTLSBlock(relPath, "DestinationRule", resName, yamlMappingValue(tp, "tls"), exempts, fp, assets, isTest, allowPositive)
		}
		if subsets := yamlMappingValue(spec, "subsets"); subsets != nil && subsets.Kind == yaml.SequenceNode {
			for _, sub := range subsets.Content {
				sub = resolveYAMLAlias(sub)
				if tp := yamlMappingValue(sub, "trafficPolicy"); tp != nil {
					inspectIstioTLSBlock(relPath, "DestinationRule", resName, yamlMappingValue(tp, "tls"), exempts, fp, assets, isTest, allowPositive)
				}
			}
		}

	case "gateway":
		if servers := yamlMappingValue(spec, "servers"); servers != nil && servers.Kind == yaml.SequenceNode {
			for _, srv := range servers.Content {
				srv = resolveYAMLAlias(srv)
				inspectIstioTLSBlock(relPath, "Gateway", resName, yamlMappingValue(srv, "tls"), exempts, fp, assets, isTest, allowPositive)
			}
		}

	case "istiooperator":
		if meshCfg := yamlMappingValue(spec, "meshConfig"); meshCfg != nil {
			inspectIstioMeshConfigNode(relPath, resName, meshCfg, 0, exempts, fp, assets, isTest, allowPositive)
		}
		inspectIstioOperatorPilotEnv(relPath, resName, spec, pol, exempts, fp, assets, isTest, allowPositive)
	}
}

func inspectIstioPeerAuthMode(relPath, resName string, lineNo int, mode string, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	upper := strings.ToUpper(strings.TrimSpace(mode))
	switch upper {
	case "STRICT":
		if allowPositive {
			fp.TLS.HasTLS13 = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:istio-mtls-%s", relPath, lineNo, resName),
					Name:      "Istio PeerAuthentication STRICT mTLS",
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PosturePQCReady,
					Protocol:  &model.ProtocolDetails{Type: "mtls", Version: "STRICT"},
				})
			}
		}
	case "PERMISSIVE", "DISABLE":
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.TLS.HasLegacyTLS = true
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, "istio-peerauth:"+resName+":"+upper),
			RuleID:      policy.RuleTLSVersion,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Istio PeerAuthentication %q sets mTLS mode %s (permits plaintext or non-strict service-mesh traffic)", resName, upper),
			Remediation: "Set `spec.mtls.mode: STRICT` and enforce `meshMTLS.minProtocolVersion: TLSV1_3` with hybrid ML-KEM curves in Istio meshConfig.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func inspectIstioTLSBlock(relPath, kind, resName string, tlsNode *yaml.Node, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	tlsNode = resolveYAMLAlias(tlsNode)
	if tlsNode == nil || tlsNode.Kind != yaml.MappingNode {
		return
	}
	if modeNode := yamlMappingValue(tlsNode, "mode"); modeNode != nil {
		if mode, ok := yamlPlainStringScalar(modeNode); ok {
			upper := strings.ToUpper(strings.TrimSpace(mode))
			if upper == "DISABLE" {
				exempt, exemptNote := exempts.lookup(modeNode.Line)
				fp.TLS.HasLegacyTLS = true
				fp.Findings = append(fp.Findings, model.Finding{
					Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, fmt.Sprintf("istio-%s-tls-disable:%s", strings.ToLower(kind), resName)),
					RuleID:      policy.RuleTLSVersion,
					File:        relPath,
					Line:        modeNode.Line,
					Message:     fmt.Sprintf("Istio %s %q disables TLS/mTLS (`mode: DISABLE`)", kind, resName),
					Remediation: "Enable `ISTIO_MUTUAL` or `MUTUAL` TLS with `minProtocolVersion: TLSV1_3`.",
					Severity:    model.SeverityError,
					Posture:     model.PostureQuantumVulnerable,
					Exempted:    exempt,
					ExemptNote:  exemptNote,
					IsTest:      isTest,
				})
			}
		}
	}
	if minNode := yamlMappingValue(tlsNode, "minProtocolVersion"); minNode != nil {
		if minProto, ok := yamlPlainStringScalar(minNode); ok {
			inspectIstioMinProtocol(relPath, kind, resName, minNode.Line, minProto, exempts, fp, assets, isTest, allowPositive)
		}
	}
}

func inspectIstioMinProtocol(relPath, kind, resName string, lineNo int, rawVal string, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	upper := strings.ToUpper(strings.TrimSpace(rawVal))
	switch upper {
	case "TLSV1_3", "TLSV1.3":
		if allowPositive {
			fp.TLS.HasTLS13 = true
			if assets != nil {
				*assets = append(*assets, model.Asset{
					BomRef:    fmt.Sprintf("proto:%s:%d:istio-%s-tls", relPath, lineNo, strings.ToLower(kind)),
					Name:      fmt.Sprintf("Istio %s TLSv1.3", kind),
					AssetType: "protocol",
					File:      relPath,
					Line:      lineNo,
					Posture:   model.PosturePQCReady,
					Protocol:  &model.ProtocolDetails{Type: "tls", Version: "1.3"},
				})
			}
		}
	case "TLSV1_0", "TLSV1_1", "TLSV1_2", "TLSV1.0", "TLSV1.1", "TLSV1.2", "TLS_AUTO":
		exempt, exemptNote := exempts.lookup(lineNo)
		fp.TLS.HasLegacyTLS = true
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleTLSVersion, relPath, fmt.Sprintf("istio-%s-minproto:%s:%s", strings.ToLower(kind), resName, upper)),
			RuleID:      policy.RuleTLSVersion,
			File:        relPath,
			Line:        lineNo,
			Message:     fmt.Sprintf("Istio %s %q permits legacy TLS protocol %s (< TLSV1_3)", kind, resName, rawVal),
			Remediation: "Set `minProtocolVersion: TLSV1_3` on Istio meshMTLS, Gateway, and DestinationRule TLS configs.",
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      isTest,
		})
	}
}

func inspectIstioMeshConfigNode(relPath, resName string, meshCfg *yaml.Node, baseLineOffset int, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	meshMTLS := yamlMappingValue(meshCfg, "meshMTLS")
	if meshMTLS == nil {
		return
	}
	if minNode := yamlMappingValue(meshMTLS, "minProtocolVersion"); minNode != nil {
		if minProto, ok := yamlPlainStringScalar(minNode); ok {
			lineNo := minNode.Line
			if baseLineOffset > 0 {
				lineNo = baseLineOffset + minNode.Line
			}
			inspectIstioMinProtocol(relPath, "meshMTLS", resName, lineNo, minProto, exempts, fp, assets, isTest, allowPositive)
		}
	}
}

func inspectIstioOperatorPilotEnv(relPath, resName string, spec *yaml.Node, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	values := yamlMappingValue(spec, "values")
	pilot := yamlMappingValue(values, "pilot")
	env := yamlMappingValue(pilot, "env")
	if env == nil || env.Kind != yaml.MappingNode {
		return
	}
	if sigNode := yamlMappingValue(env, "ECC_SIGNATURE_ALGORITHM"); sigNode != nil {
		if val, ok := yamlPlainStringScalar(sigNode); ok && val != "" {
			var asymSpec cloudAsymSpec
			if pqcSpec, pqcOK := parsePQCSigCloudSpec(val); pqcOK {
				asymSpec = pqcSpec
			} else {
				switch strings.ToUpper(strings.TrimSpace(val)) {
				case "ECDSA", "P256", "P-256":
					asymSpec = cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"}
				case "ECDSA_P384", "P384", "P-384":
					asymSpec = cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-384", Curve: "P-384", Primitive: "signature"}
				case "ECDSA_P521", "P521", "P-521":
					asymSpec = cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-521", Curve: "P-521", Primitive: "signature"}
				default:
					return
				}
			}
			emitCloudAsymSpec(relPath, cloudAsymCheck{
				Provider:      "Istio CA",
				RawSpec:       val,
				Spec:          asymSpec,
				Line:          sigNode.Line,
				BomRefKey:     "istio-ca-" + resName,
				FingerprintID: "istio-ca-ecc:" + resName + ":" + val,
				WeakPrefix:    fmt.Sprintf("Istio CA (%s) sets ECC_SIGNATURE_ALGORITHM=%q", resName, val),
				Remediation:   "Configure Istio CA workload certificates with ECDSA P-384 stopgap or ML-DSA-65/87 once supported.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, pol, exempts, fp, assets)
		}
	}
}

func scanMeshConfigMapDoc(relPath string, root *yaml.Node, origLines []string, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	dataNode := yamlMappingValue(root, "data")
	if dataNode == nil || dataNode.Kind != yaml.MappingNode {
		return
	}
	resName := k8sMetadataName(root, "configmap")

	// Istio mesh ConfigMap (`data.mesh` embedded YAML)
	if meshValNode := yamlMappingValue(dataNode, "mesh"); meshValNode != nil {
		if meshText, ok := yamlPlainStringScalar(meshValNode); ok && strings.Contains(meshText, "meshMTLS") {
			if subDocs, err := parseYAMLDocuments([]byte(meshText)); err == nil {
				for _, subDoc := range subDocs {
					if subRoot := unwrapYAMLDocument(subDoc); subRoot != nil {
						subAllow := allowPositive && !yamlNodeHasDuplicateKeys(subRoot)
						inspectIstioMeshConfigNode(relPath, resName, subRoot, meshValNode.Line, exempts, fp, assets, isTest, subAllow)
					}
				}
			}
		}
	}

	// SPIRE Server ConfigMap (`data["server.conf"]` embedded HCL)
	if spireNode := yamlMappingValue(dataNode, "server.conf"); spireNode != nil {
		if spireHCL, ok := yamlPlainStringScalar(spireNode); ok && spireHCL != "" {
			scanSPIREServerHCL(relPath, []byte(spireHCL), origLines, pol, fp, assets, isTest, spireNode.Line, allowPositive)
		}
	}
}

// isSPIREServerContent reports whether data is a SPIRE Server HCL configuration
// (either cleanly parsed with a top-level `server { trust_domain = ... }` block, or
// a syntactically broken HCL file with uncommented `server {` and `trust_domain =` tokens).
// Comments or Nginx directives mentioning "trust_domain" do not match.
func isSPIREServerContent(data []byte) bool {
	stripped := stripUTF8BOM(data)
	s := string(stripped)
	if !strings.Contains(s, "trust_domain") {
		return false
	}
	if tree, lang := parseHCLTree(stripped); tree != nil {
		for _, blk := range hclTopLevelBlocks(tree.RootNode(), lang) {
			blkType, _, blkBody := hclBlockHeader(blk, lang, stripped)
			if blkType == "server" && len(hclBodyAttrs(blkBody, lang, stripped, "trust_domain")) > 0 {
				return true
			}
		}
	}
	hasServerBlock := false
	hasTrustDomainAssign := false
	for _, rawLine := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.HasPrefix(trimmed, "server") {
			rest := strings.TrimSpace(trimmed[len("server"):])
			if strings.HasPrefix(rest, "{") {
				hasServerBlock = true
			}
		}
		if idx := strings.Index(trimmed, "trust_domain"); idx != -1 {
			before := trimmed[:idx]
			if !strings.Contains(before, "#") && !strings.Contains(before, "//") {
				after := strings.TrimSpace(trimmed[idx+len("trust_domain"):])
				if strings.HasPrefix(after, "=") && !strings.HasSuffix(trimmed, ";") {
					hasTrustDomainAssign = true
				}
			}
		}
	}
	return hasServerBlock && hasTrustDomainAssign
}

// scanSPIREServerHCL parses standalone SPIRE server.conf / server.hcl files (or embedded ConfigMap snippets).
// It requires a `server { trust_domain = ... }` block to prevent false positives on unrelated HCL/conf files.
func scanSPIREServerHCL(relPath string, data []byte, origLines []string, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest bool, baseLineOffset int, outerAllowPositive bool) {
	if !isSPIREServerContent(data) {
		return
	}
	tree, lang := parseHCLTree(data)
	if tree == nil {
		return
	}
	root := tree.RootNode()
	allowPositive := outerAllowPositive && !root.HasError() && !hclTreeHasDuplicateAttrs(root, lang, data)
	exempts := newFileExemptionCache(origLines)

	for _, blk := range hclTopLevelBlocks(root, lang) {
		blkType, _, blkBody := hclBlockHeader(blk, lang, data)
		if blkType != "server" || blkBody == nil {
			continue
		}
		tdAttrs := hclBodyAttrs(blkBody, lang, data, "trust_domain")
		if len(tdAttrs) == 0 {
			continue
		}
		trustDomain, ok := hclExprStaticString(tdAttrs[0].expr, lang, data)
		if !ok || strings.TrimSpace(trustDomain) == "" {
			continue
		}

		// SPIRE Server defaults ca_key_type to "ec-p256" when omitted.
		caKeyType := "ec-p256"
		lineNo := int(blk.StartPoint().Row) + 1
		if ktAttrs := hclBodyAttrs(blkBody, lang, data, "ca_key_type"); len(ktAttrs) > 0 {
			val, ktOK := hclExprStaticString(ktAttrs[0].expr, lang, data)
			if !ktOK {
				continue
			}
			if trimmed := strings.TrimSpace(val); trimmed != "" {
				caKeyType = trimmed
				lineNo = ktAttrs[0].lineNo
			}
		}
		if baseLineOffset > 0 {
			lineNo = baseLineOffset + lineNo
		}

		spec, rawSpec, ok := parseSPIRECAKeyType(caKeyType)
		if !ok {
			continue
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "SPIRE Server",
			RawSpec:       rawSpec,
			Spec:          spec,
			Line:          lineNo,
			BomRefKey:     "spire-ca-" + trustDomain,
			FingerprintID: fmt.Sprintf("spire-ca:%s:%s", trustDomain, rawSpec),
			WeakPrefix:    fmt.Sprintf("SPIRE Server (trust_domain=%s) configures ca_key_type=%q", trustDomain, rawSpec),
			Remediation:   "Set `ca_key_type = \"ec-p384\"` or `\"rsa-4096\"` as interim stopgap, or ML-DSA-65/87 once supported by SPIRE.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
	}
}

func parseSPIRECAKeyType(raw string) (cloudAsymSpec, string, bool) {
	lower := strings.ToLower(strings.TrimSpace(raw))
	normUpper := strings.ToUpper(strings.ReplaceAll(lower, "_", "-"))
	switch {
	case lower == "rsa-1024":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-1024", Bits: 1024, Primitive: "signature"}, lower, true
	case lower == "rsa-2048":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-2048", Bits: 2048, Primitive: "signature"}, lower, true
	case lower == "rsa-3072":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-3072", Bits: 3072, Primitive: "signature"}, lower, true
	case lower == "rsa-4096":
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: "RSA-4096", Bits: 4096, Primitive: "signature"}, lower, true
	case lower == "ec-p256":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"}, lower, true
	case lower == "ec-p384":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-384", Curve: "P-384", Primitive: "signature"}, lower, true
	case lower == "ec-p521":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-521", Curve: "P-521", Primitive: "signature"}, lower, true
	case strings.HasPrefix(normUpper, "ML-DSA") || strings.HasPrefix(normUpper, "MLDSA") ||
		strings.HasPrefix(normUpper, "SLH-DSA") || strings.HasPrefix(normUpper, "SLHDSA"):
		if spec, ok := parsePQCSigCloudSpec(raw); ok {
			return spec, spec.Algo, true
		}
		return cloudAsymSpec{}, "", false
	default:
		return cloudAsymSpec{}, "", false
	}
}

func maxLine(a, b int) int {
	if a > 0 {
		return a
	}
	if b > 0 {
		return b
	}
	return 1
}
