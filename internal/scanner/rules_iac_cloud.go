package scanner

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/odvcencio/gotreesitter"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

type cloudTLSPosture uint8

const (
	cloudTLSWeak cloudTLSPosture = iota
	cloudTLSTLS13
	cloudTLSPQC
)

type cloudTLSCheck struct {
	Provider      string
	PolicyValue   string
	Posture       cloudTLSPosture
	Line          int
	BomRefKey     string
	FingerprintID string
	WeakMessage   string
	Remediation   string
	AllowPositive bool
	IsTest        bool
}

func emitCloudTLSPolicy(relPath string, chk cloudTLSCheck, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset) {
	switch chk.Posture {
	case cloudTLSPQC, cloudTLSTLS13:
		if !chk.AllowPositive {
			return
		}
		fp.TLS.HasTLS13 = true
		nistLevel := 0
		if chk.Posture == cloudTLSPQC {
			fp.TLS.HasHybridKEX = true
			nistLevel = 3
		}
		if assets != nil {
			*assets = append(*assets, model.Asset{
				BomRef:           fmt.Sprintf("proto:%s:%d:%s", relPath, chk.Line, chk.BomRefKey),
				Name:             strings.TrimSpace(chk.Provider + " " + chk.PolicyValue),
				AssetType:        "protocol",
				File:             relPath,
				Line:             chk.Line,
				Posture:          model.PosturePQCReady,
				NISTQuantumLevel: nistLevel,
				Protocol:         &model.ProtocolDetails{Type: "tls", Version: chk.PolicyValue},
			})
		}
	case cloudTLSWeak:
		fp.TLS.HasLegacyTLS = true
		fp.TLS.HasClassicalOnlyKEX = true
		exempt, exemptNote := exempts.lookup(chk.Line)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleIaCWeak, relPath, chk.FingerprintID),
			RuleID:      policy.RuleIaCWeak,
			File:        relPath,
			Line:        chk.Line,
			Message:     chk.WeakMessage,
			Remediation: chk.Remediation,
			Severity:    model.SeverityError,
			Posture:     model.PostureQuantumVulnerable,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      chk.IsTest,
		})
	}
}

type cloudAsymKind uint8

const (
	cloudAsymNone cloudAsymKind = iota
	cloudAsymRSA
	cloudAsymEC
	cloudAsymPQCSig
	cloudAsymSymmetric
	cloudAsymDigest
	cloudAsymLegacy
)

// cloudAsymSpec normalizes provider-specific asymmetric algorithm identifiers into
// canonical parameters evaluated exclusively through internal/policy decisions.
type cloudAsymSpec struct {
	Kind      cloudAsymKind
	Algo      string // canonical display name (e.g. "RSA-2048", "P-384", "ML-DSA-65")
	Bits      int    // RSA bit length when Kind == cloudAsymRSA
	Curve     string // curve name when Kind == cloudAsymEC
	NISTLevel int    // NIST security category when Kind == cloudAsymPQCSig
	Primitive string // CycloneDX primitive ("signature", "pke", "ae")
}

func (s cloudAsymSpec) evaluate(pol policy.Policy) policy.Decision {
	switch s.Kind {
	case cloudAsymRSA:
		return pol.EvaluateRSA(s.Bits)
	case cloudAsymEC:
		return pol.EvaluateECDSACurve(s.Curve)
	case cloudAsymPQCSig:
		return pol.EvaluatePQCSig(s.Algo, s.NISTLevel)
	case cloudAsymSymmetric:
		return policy.Decision{Posture: model.PostureQuantumSafe}
	case cloudAsymDigest:
		return pol.EvaluateDigestAlg(s.Algo)
	case cloudAsymLegacy:
		return policy.Decision{
			Posture: model.PostureQuantumVulnerable,
			Reason:  fmt.Sprintf("classical/legacy signing algorithm %q is quantum-vulnerable", s.Algo),
		}
	default:
		return policy.Decision{}
	}
}

type cloudAsymCheck struct {
	Provider      string
	RawSpec       string
	Spec          cloudAsymSpec
	Line          int
	BomRefKey     string
	FingerprintID string
	WeakPrefix    string
	Remediation   string
	Severity      model.Severity // optional; defaults to SeverityError
	AllowPositive bool
	IsTest        bool
}

func emitCloudAsymSpec(relPath string, chk cloudAsymCheck, pol policy.Policy, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset) {
	d := chk.Spec.evaluate(pol)
	if d.Posture == "" {
		return
	}
	if d.Reason == "" && !chk.AllowPositive {
		return
	}
	primitive := chk.Spec.Primitive
	if primitive == "" {
		primitive = "signature"
	}
	if assets != nil {
		*assets = append(*assets, model.Asset{
			BomRef:           fmt.Sprintf("alg:%s:%d:%s", relPath, chk.Line, chk.BomRefKey),
			Name:             strings.TrimSpace(chk.Provider + " " + chk.RawSpec),
			AssetType:        "algorithm",
			Primitive:        primitive,
			File:             relPath,
			Line:             chk.Line,
			Posture:          d.Posture,
			NISTQuantumLevel: chk.Spec.NISTLevel,
		})
	}
	if d.Reason != "" {
		sev := chk.Severity
		if sev == "" {
			sev = model.SeverityError
		}
		exempt, exemptNote := exempts.lookup(chk.Line)
		fp.Findings = append(fp.Findings, model.Finding{
			Fingerprint: policy.Fingerprint(policy.RuleAsymWeak, relPath, chk.FingerprintID),
			RuleID:      policy.RuleAsymWeak,
			File:        relPath,
			Line:        chk.Line,
			Message:     fmt.Sprintf("%s: %s", chk.WeakPrefix, d.Reason),
			Remediation: chk.Remediation,
			Severity:    sev,
			Posture:     d.Posture,
			Exempted:    exempt,
			ExemptNote:  exemptNote,
			IsTest:      chk.IsTest,
		})
	}
}

func hasPQToken(upper string) bool {
	return strings.Contains(upper, "-PQ-") ||
		strings.Contains(upper, "_PQ_") ||
		strings.HasSuffix(upper, "-PQ") ||
		strings.HasSuffix(upper, "_PQ") ||
		strings.Contains(upper, "MLKEM") ||
		strings.Contains(upper, "ML-KEM") ||
		strings.Contains(upper, "ML_KEM") ||
		strings.Contains(upper, "PQC")
}

func classifyCloudFrontMinProtocol(val string) cloudTLSPosture {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if hasPQToken(upper) {
		return cloudTLSPQC
	}
	if strings.HasPrefix(upper, "TLSV1.3") || strings.HasPrefix(upper, "TLS1.3") || strings.HasPrefix(upper, "TLSV1_3") {
		return cloudTLSTLS13
	}
	return cloudTLSWeak
}

func classifyAPIGatewaySecurityPolicy(val string) cloudTLSPosture {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if hasPQToken(upper) {
		return cloudTLSPQC
	}
	if strings.Contains(upper, "_1_2_") || strings.Contains(upper, "-1-2-") ||
		strings.HasSuffix(upper, "_1_2") || strings.HasSuffix(upper, "-1-2") ||
		strings.Contains(upper, "TLS_1_2") || strings.Contains(upper, "TLS_1_0") {
		return cloudTLSWeak
	}
	if strings.Contains(upper, "TLS13_1_3") || strings.Contains(upper, "TLS13-1-3") ||
		strings.Contains(upper, "TLS_1_3") || strings.Contains(upper, "TLS13_2025") {
		return cloudTLSTLS13
	}
	return cloudTLSWeak
}

func classifyTransferSecurityPolicy(val string) cloudTLSPosture {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if hasPQToken(upper) {
		return cloudTLSPQC
	}
	return cloudTLSWeak
}

func classifyOpenSearchTLSPolicy(val string) cloudTLSPosture {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if hasPQToken(upper) {
		return cloudTLSPQC
	}
	if strings.Contains(upper, "TLS-1-3") || strings.Contains(upper, "TLS13") ||
		strings.Contains(upper, "TLS_1_3") || strings.Contains(upper, "TLSV1.3") {
		return cloudTLSTLS13
	}
	return cloudTLSWeak
}

func classifyAzureAppGwSSLPolicy(minProto, policyName string) cloudTLSPosture {
	minUpper := strings.ToUpper(strings.TrimSpace(minProto))
	nameUpper := strings.ToUpper(strings.TrimSpace(policyName))

	if hasPQToken(nameUpper) || hasPQToken(minUpper) {
		return cloudTLSPQC
	}
	if strings.HasPrefix(nameUpper, "APPGWSSLPOLICY2015") || strings.HasPrefix(nameUpper, "APPGWSSLPOLICY2017") {
		return cloudTLSWeak
	}
	if minUpper != "" {
		if minUpper == "TLSV1_3" || minUpper == "TLSV1.3" || minUpper == "TLS1_3" || minUpper == "TLS13" {
			return cloudTLSTLS13
		}
		return cloudTLSWeak
	}
	if strings.Contains(nameUpper, "TLS13") || strings.Contains(nameUpper, "TLSV1_3") || strings.Contains(nameUpper, "TLS1_3") {
		return cloudTLSTLS13
	}
	return cloudTLSWeak
}

func classifyAzureFrontDoorMinTLS(val string) cloudTLSPosture {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if hasPQToken(upper) {
		return cloudTLSPQC
	}
	if upper == "TLS13" || upper == "TLSV1_3" || upper == "TLSV1.3" || upper == "TLS_1_3" {
		return cloudTLSTLS13
	}
	return cloudTLSWeak
}

func classifyGCPSSLPolicyMinTLS(val string) cloudTLSPosture {
	upper := strings.ToUpper(strings.TrimSpace(val))
	if hasPQToken(upper) {
		return cloudTLSPQC
	}
	if upper == "TLS_1_3" || upper == "TLSV1_3" || upper == "TLSV1.3" || upper == "TLS13" {
		return cloudTLSTLS13
	}
	return cloudTLSWeak
}

var awsACMAsymTable = map[string]cloudAsymSpec{
	"RSA_1024":      {Kind: cloudAsymRSA, Algo: "RSA-1024", Bits: 1024, Primitive: "signature"},
	"RSA_2048":      {Kind: cloudAsymRSA, Algo: "RSA-2048", Bits: 2048, Primitive: "signature"},
	"RSA_3072":      {Kind: cloudAsymRSA, Algo: "RSA-3072", Bits: 3072, Primitive: "signature"},
	"RSA_4096":      {Kind: cloudAsymRSA, Algo: "RSA-4096", Bits: 4096, Primitive: "signature"},
	"EC_PRIME256V1": {Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"},
	"EC_SECP384R1":  {Kind: cloudAsymEC, Algo: "P-384", Curve: "P-384", Primitive: "signature"},
	"EC_SECP521R1":  {Kind: cloudAsymEC, Algo: "P-521", Curve: "P-521", Primitive: "signature"},
	"ML_DSA_44":     {Kind: cloudAsymPQCSig, Algo: "ML-DSA-44", NISTLevel: 2, Primitive: "signature"},
	"ML_DSA_65":     {Kind: cloudAsymPQCSig, Algo: "ML-DSA-65", NISTLevel: 3, Primitive: "signature"},
	"ML_DSA_87":     {Kind: cloudAsymPQCSig, Algo: "ML-DSA-87", NISTLevel: 5, Primitive: "signature"},
}

func parseAWSACMKeyAlgorithm(raw string) (cloudAsymSpec, bool) {
	spec, ok := awsACMAsymTable[strings.ToUpper(strings.TrimSpace(raw))]
	return spec, ok
}

func parseAzureKeyVaultKey(keyType string, keySize int, hasKeySize bool, curve string, hasCurve bool) (cloudAsymSpec, string, bool) {
	upperType := strings.ToUpper(strings.TrimSpace(keyType))
	switch upperType {
	case "RSA", "RSA-HSM":
		bits := keySize
		if !hasKeySize {
			bits = 2048
		}
		if bits <= 0 {
			return cloudAsymSpec{}, "", false
		}
		raw := fmt.Sprintf("%s-%d", upperType, bits)
		return cloudAsymSpec{
			Kind:      cloudAsymRSA,
			Algo:      fmt.Sprintf("RSA-%d", bits),
			Bits:      bits,
			Primitive: "signature",
		}, raw, true
	case "EC", "EC-HSM":
		c := strings.TrimSpace(curve)
		if !hasCurve || c == "" {
			c = "P-256"
		}
		canon := normalizeCloudCurve(c)
		raw := fmt.Sprintf("%s-%s", upperType, canon)
		return cloudAsymSpec{
			Kind:      cloudAsymEC,
			Algo:      canon,
			Curve:     canon,
			Primitive: "signature",
		}, raw, true
	case "OCT", "OCT-HSM":
		return cloudAsymSpec{
			Kind:      cloudAsymSymmetric,
			Algo:      upperType,
			Primitive: "ae",
		}, upperType, true
	default:
		return cloudAsymSpec{}, "", false
	}
}

func normalizeCloudCurve(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "P-256", "P256", "PRIME256V1", "SECP256R1":
		return "P-256"
	case "P-256K", "SECP256K1":
		return "P-256K"
	case "P-384", "P384", "SECP384R1":
		return "P-384"
	case "P-521", "P521", "SECP521R1":
		return "P-521"
	case "ED25519":
		return "Ed25519"
	default:
		return strings.TrimSpace(raw)
	}
}

func parseGCPKMSAlgorithm(raw string) (cloudAsymSpec, bool) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return cloudAsymSpec{}, false
	}
	switch {
	case strings.HasPrefix(upper, "PQ_SIGN_ML_DSA_87") || upper == "ML_DSA_87":
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "ML-DSA-87", NISTLevel: 5, Primitive: "signature"}, true
	case strings.HasPrefix(upper, "PQ_SIGN_ML_DSA_65") || upper == "ML_DSA_65":
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "ML-DSA-65", NISTLevel: 3, Primitive: "signature"}, true
	case strings.HasPrefix(upper, "PQ_SIGN_ML_DSA_44") || upper == "ML_DSA_44":
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "ML-DSA-44", NISTLevel: 2, Primitive: "signature"}, true
	case strings.HasPrefix(upper, "PQ_SIGN_SLH_DSA_") || strings.HasPrefix(upper, "PQ_SIGN_HASH_SLH_DSA_"):
		return parseSLHDSASpec(upper), true
	case strings.HasPrefix(upper, "RSA_SIGN_") || strings.HasPrefix(upper, "RSA_DECRYPT_"):
		bits := extractRSABitsFromToken(upper)
		if bits == 0 {
			return cloudAsymSpec{}, false
		}
		prim := "signature"
		if strings.HasPrefix(upper, "RSA_DECRYPT_") {
			prim = "pke"
		}
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: fmt.Sprintf("RSA-%d", bits), Bits: bits, Primitive: prim}, true
	case strings.HasPrefix(upper, "EC_SIGN_P384"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-384", Curve: "P-384", Primitive: "signature"}, true
	case strings.HasPrefix(upper, "EC_SIGN_P521"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-521", Curve: "P-521", Primitive: "signature"}, true
	case strings.HasPrefix(upper, "EC_SIGN_P256") || strings.HasPrefix(upper, "EC_SIGN_SECP256K1"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"}, true
	case upper == "EC_SIGN_ED25519":
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "Ed25519", Curve: "Ed25519", Primitive: "signature"}, true
	case upper == "GOOGLE_SYMMETRIC_ENCRYPTION" || upper == "EXTERNAL_SYMMETRIC_ENCRYPTION" ||
		strings.HasPrefix(upper, "HMAC_") || strings.HasPrefix(upper, "AES_"):
		return cloudAsymSpec{Kind: cloudAsymSymmetric, Algo: upper, Primitive: "ae"}, true
	default:
		return cloudAsymSpec{}, false
	}
}

func parseSLHDSASpec(upper string) cloudAsymSpec {
	switch {
	case strings.Contains(upper, "_256"):
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "SLH-DSA-256", NISTLevel: 5, Primitive: "signature"}
	case strings.Contains(upper, "_192"):
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "SLH-DSA-192", NISTLevel: 3, Primitive: "signature"}
	case strings.Contains(upper, "_128"):
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "SLH-DSA-128", NISTLevel: 1, Primitive: "signature"}
	default:
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "SLH-DSA", NISTLevel: 3, Primitive: "signature"}
	}
}

func parseGCPPrivateCAAlgorithm(raw string) (cloudAsymSpec, bool) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if upper == "" {
		return cloudAsymSpec{}, false
	}
	switch {
	case strings.HasPrefix(upper, "RSA_PKCS1_") || strings.HasPrefix(upper, "RSA_PSS_"):
		bits := extractRSABitsFromToken(upper)
		if bits == 0 {
			return cloudAsymSpec{}, false
		}
		return cloudAsymSpec{Kind: cloudAsymRSA, Algo: fmt.Sprintf("RSA-%d", bits), Bits: bits, Primitive: "signature"}, true
	case strings.HasPrefix(upper, "EC_P256"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-256", Curve: "P-256", Primitive: "signature"}, true
	case strings.HasPrefix(upper, "EC_P384"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-384", Curve: "P-384", Primitive: "signature"}, true
	case strings.HasPrefix(upper, "EC_P521"):
		return cloudAsymSpec{Kind: cloudAsymEC, Algo: "P-521", Curve: "P-521", Primitive: "signature"}, true
	case strings.Contains(upper, "ML_DSA_87"):
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "ML-DSA-87", NISTLevel: 5, Primitive: "signature"}, true
	case strings.Contains(upper, "ML_DSA_65"):
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "ML-DSA-65", NISTLevel: 3, Primitive: "signature"}, true
	case strings.Contains(upper, "ML_DSA_44"):
		return cloudAsymSpec{Kind: cloudAsymPQCSig, Algo: "ML-DSA-44", NISTLevel: 2, Primitive: "signature"}, true
	default:
		return cloudAsymSpec{}, false
	}
}

func extractRSABitsFromToken(upper string) int {
	for _, part := range strings.Split(upper, "_") {
		switch part {
		case "1024":
			return 1024
		case "2048":
			return 2048
		case "3072":
			return 3072
		case "4096":
			return 4096
		}
	}
	return 0
}

func scanTerraformCloudResource(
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
	switch resType {
	case "aws_cloudfront_distribution":
		scanTFCloudFront(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "aws_api_gateway_domain_name":
		scanTFAPIGatewayV1Domain(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "aws_apigatewayv2_domain_name":
		scanTFAPIGatewayV2Domain(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "aws_transfer_server":
		scanTFTransferServer(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "aws_opensearch_domain":
		scanTFOpenSearchDomain(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "aws_acm_certificate":
		scanTFACMCertificate(relPath, resName, startLine, blkBody, lang, src, exempts, pol, fp, assets, isTest, allowPositive)
	case "aws_acmpca_certificate_authority":
		scanTFACMPCACA(relPath, resName, blkBody, lang, src, exempts, pol, fp, assets, isTest, allowPositive)
	case "azurerm_application_gateway":
		scanTFAzureAppGateway(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "azurerm_cdn_frontdoor_custom_domain":
		scanTFAzureFrontDoorDomain(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "azurerm_key_vault_key":
		scanTFAzureKeyVaultKey(relPath, resName, startLine, blkBody, lang, src, exempts, pol, fp, assets, isTest, allowPositive)
	case "google_compute_ssl_policy":
		scanTFGCPSSLPolicy(relPath, resName, startLine, blkBody, lang, src, exempts, fp, assets, isTest, allowPositive)
	case "google_kms_crypto_key":
		scanTFGCPKMSCryptoKey(relPath, resName, blkBody, lang, src, exempts, pol, fp, assets, isTest, allowPositive)
	case "google_privateca_certificate_authority":
		scanTFGCPPrivateCA(relPath, resName, blkBody, lang, src, exempts, pol, fp, assets, isTest, allowPositive)
	case "vault_pki_secret_backend_role",
		"vault_pki_secret_backend_root_cert",
		"vault_pki_secret_backend_intermediate_cert_request",
		"vault_pki_secret_backend_cert":
		scanTFVaultPKI(relPath, resType, resName, startLine, blkBody, lang, src, exempts, pol, fp, assets, isTest, allowPositive)
	}
}

func scanTFCloudFront(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "viewer_certificate")
	if len(subBlocks) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS CloudFront",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "cloudfront-" + resName,
			FingerprintID: "tf-cloudfront-default:" + resName,
			WeakMessage:   fmt.Sprintf("AWS CloudFront distribution %q omits viewer_certificate.minimum_protocol_version (defaults to legacy TLSv1)", resName),
			Remediation:   "Set `viewer_certificate { minimum_protocol_version = \"TLSv1.3_2025\" }` (or PQC TLS 1.3 policy when available).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, sub := range subBlocks {
		subLine := int(sub.StartPoint().Row) + 1
		_, _, subBody := hclBlockHeader(sub, lang, src)
		attrs := hclBodyAttrs(subBody, lang, src, "minimum_protocol_version")
		if len(attrs) == 0 {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS CloudFront",
				Posture:       cloudTLSWeak,
				Line:          subLine,
				BomRefKey:     "cloudfront-" + resName,
				FingerprintID: "tf-cloudfront-default:" + resName,
				WeakMessage:   fmt.Sprintf("AWS CloudFront distribution %q omits viewer_certificate.minimum_protocol_version (defaults to legacy TLSv1)", resName),
				Remediation:   "Set `minimum_protocol_version = \"TLSv1.3_2025\"` in `viewer_certificate`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		for _, a := range attrs {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if val == "" {
				emitCloudTLSPolicy(relPath, cloudTLSCheck{
					Provider:      "AWS CloudFront",
					Posture:       cloudTLSWeak,
					Line:          a.lineNo,
					BomRefKey:     "cloudfront-" + resName,
					FingerprintID: "tf-cloudfront-default:" + resName,
					WeakMessage:   fmt.Sprintf("AWS CloudFront distribution %q sets empty viewer_certificate.minimum_protocol_version (defaults to legacy TLSv1)", resName),
					Remediation:   "Set `minimum_protocol_version = \"TLSv1.3_2025\"` in `viewer_certificate`.",
					AllowPositive: allowPositive,
					IsTest:        isTest,
				}, exempts, fp, assets)
				continue
			}
			posture := classifyCloudFrontMinProtocol(val)
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS CloudFront",
				PolicyValue:   val,
				Posture:       posture,
				Line:          a.lineNo,
				BomRefKey:     "cloudfront-" + resName,
				FingerprintID: "tf-cloudfront:" + resName + ":" + val,
				WeakMessage:   fmt.Sprintf("AWS CloudFront distribution %q sets viewer_certificate.minimum_protocol_version = %q (< TLS 1.3)", resName, val),
				Remediation:   "Set `minimum_protocol_version = \"TLSv1.3_2025\"` in `viewer_certificate`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
		}
	}
}

func scanTFAPIGatewayV1Domain(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	attrs := hclBodyAttrs(blkBody, lang, src, "security_policy")
	if len(attrs) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS API Gateway",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "apigw-" + resName,
			FingerprintID: "tf-apigw-default:" + resName,
			WeakMessage:   fmt.Sprintf("AWS API Gateway domain %q omits security_policy (defaults to legacy TLS_1_0)", resName),
			Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` (or a `SecurityPolicy_TLS13_1_3_*` policy).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, a := range attrs {
		val, ok := hclExprStaticString(a.expr, lang, src)
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS API Gateway",
				Posture:       cloudTLSWeak,
				Line:          a.lineNo,
				BomRefKey:     "apigw-" + resName,
				FingerprintID: "tf-apigw-default:" + resName,
				WeakMessage:   fmt.Sprintf("AWS API Gateway domain %q sets empty security_policy (defaults to legacy TLS_1_0)", resName),
				Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` (or a `SecurityPolicy_TLS13_1_3_*` policy).",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS API Gateway",
			PolicyValue:   val,
			Posture:       classifyAPIGatewaySecurityPolicy(val),
			Line:          a.lineNo,
			BomRefKey:     "apigw-" + resName,
			FingerprintID: "tf-apigw:" + resName + ":" + val,
			WeakMessage:   fmt.Sprintf("AWS API Gateway domain %q uses classical security_policy %q", resName, val),
			Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` (or a `SecurityPolicy_TLS13_1_3_*` policy).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
	}
}

func scanTFAPIGatewayV2Domain(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "domain_name_configuration")
	if len(subBlocks) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS API Gateway v2",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "apigwv2-" + resName,
			FingerprintID: "tf-apigwv2-default:" + resName,
			WeakMessage:   fmt.Sprintf("AWS API Gateway v2 domain %q omits domain_name_configuration.security_policy (defaults to classical TLS_1_2)", resName),
			Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` in `domain_name_configuration`.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, sub := range subBlocks {
		subLine := int(sub.StartPoint().Row) + 1
		_, _, subBody := hclBlockHeader(sub, lang, src)
		attrs := hclBodyAttrs(subBody, lang, src, "security_policy")
		if len(attrs) == 0 {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS API Gateway v2",
				Posture:       cloudTLSWeak,
				Line:          subLine,
				BomRefKey:     "apigwv2-" + resName,
				FingerprintID: "tf-apigwv2-default:" + resName,
				WeakMessage:   fmt.Sprintf("AWS API Gateway v2 domain %q omits domain_name_configuration.security_policy (defaults to classical TLS_1_2)", resName),
				Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` in `domain_name_configuration`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		for _, a := range attrs {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if val == "" {
				emitCloudTLSPolicy(relPath, cloudTLSCheck{
					Provider:      "AWS API Gateway v2",
					Posture:       cloudTLSWeak,
					Line:          a.lineNo,
					BomRefKey:     "apigwv2-" + resName,
					FingerprintID: "tf-apigwv2-default:" + resName,
					WeakMessage:   fmt.Sprintf("AWS API Gateway v2 domain %q sets empty domain_name_configuration.security_policy (defaults to classical TLS_1_2)", resName),
					Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` in `domain_name_configuration`.",
					AllowPositive: allowPositive,
					IsTest:        isTest,
				}, exempts, fp, assets)
				continue
			}
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS API Gateway v2",
				PolicyValue:   val,
				Posture:       classifyAPIGatewaySecurityPolicy(val),
				Line:          a.lineNo,
				BomRefKey:     "apigwv2-" + resName,
				FingerprintID: "tf-apigwv2:" + resName + ":" + val,
				WeakMessage:   fmt.Sprintf("AWS API Gateway v2 domain %q uses classical security_policy %q", resName, val),
				Remediation:   "Set `security_policy = \"SecurityPolicy_TLS13_1_3_PQ_2025_09\"` in `domain_name_configuration`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
		}
	}
}

func scanTFTransferServer(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	attrs := hclBodyAttrs(blkBody, lang, src, "security_policy_name")
	if len(attrs) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS Transfer",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "transfer-" + resName,
			FingerprintID: "tf-transfer-default:" + resName,
			WeakMessage:   fmt.Sprintf("AWS Transfer server %q omits security_policy_name (defaults to legacy TransferSecurityPolicy-2018-11 without PQC)", resName),
			Remediation:   "Set `security_policy_name` to an AWS Transfer PQC security policy (e.g. `TransferSecurityPolicy-2025-03-PQ`).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, a := range attrs {
		val, ok := hclExprStaticString(a.expr, lang, src)
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS Transfer",
				Posture:       cloudTLSWeak,
				Line:          a.lineNo,
				BomRefKey:     "transfer-" + resName,
				FingerprintID: "tf-transfer-default:" + resName,
				WeakMessage:   fmt.Sprintf("AWS Transfer server %q sets empty security_policy_name (defaults to legacy TransferSecurityPolicy-2018-11 without PQC)", resName),
				Remediation:   "Set `security_policy_name` to an AWS Transfer PQC security policy (e.g. `TransferSecurityPolicy-2025-03-PQ`).",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS Transfer",
			PolicyValue:   val,
			Posture:       classifyTransferSecurityPolicy(val),
			Line:          a.lineNo,
			BomRefKey:     "transfer-" + resName,
			FingerprintID: "tf-transfer:" + resName + ":" + val,
			WeakMessage:   fmt.Sprintf("AWS Transfer server %q uses classical security_policy_name %q", resName, val),
			Remediation:   "Set `security_policy_name` to an AWS Transfer PQC security policy (e.g. `TransferSecurityPolicy-2025-03-PQ`).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
	}
}

func scanTFOpenSearchDomain(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "domain_endpoint_options")
	if len(subBlocks) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS OpenSearch",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "opensearch-" + resName,
			FingerprintID: "tf-opensearch-default:" + resName,
			WeakMessage:   fmt.Sprintf("AWS OpenSearch domain %q omits domain_endpoint_options.tls_security_policy (defaults to legacy TLS < 1.3)", resName),
			Remediation:   "Set `domain_endpoint_options { tls_security_policy = \"Policy-Min-TLS-1-3-PQ-2025-09\" }` (or a TLS 1.3 / PQC policy).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, sub := range subBlocks {
		subLine := int(sub.StartPoint().Row) + 1
		_, _, subBody := hclBlockHeader(sub, lang, src)
		attrs := hclBodyAttrs(subBody, lang, src, "tls_security_policy")
		if len(attrs) == 0 {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS OpenSearch",
				Posture:       cloudTLSWeak,
				Line:          subLine,
				BomRefKey:     "opensearch-" + resName,
				FingerprintID: "tf-opensearch-default:" + resName,
				WeakMessage:   fmt.Sprintf("AWS OpenSearch domain %q omits domain_endpoint_options.tls_security_policy (defaults to legacy TLS < 1.3)", resName),
				Remediation:   "Set `tls_security_policy` to a TLS 1.3 / PQC policy in `domain_endpoint_options`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		for _, a := range attrs {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if val == "" {
				emitCloudTLSPolicy(relPath, cloudTLSCheck{
					Provider:      "AWS OpenSearch",
					Posture:       cloudTLSWeak,
					Line:          a.lineNo,
					BomRefKey:     "opensearch-" + resName,
					FingerprintID: "tf-opensearch-default:" + resName,
					WeakMessage:   fmt.Sprintf("AWS OpenSearch domain %q sets empty domain_endpoint_options.tls_security_policy (defaults to legacy TLS < 1.3)", resName),
					Remediation:   "Set `tls_security_policy` to a TLS 1.3 / PQC policy in `domain_endpoint_options`.",
					AllowPositive: allowPositive,
					IsTest:        isTest,
				}, exempts, fp, assets)
				continue
			}
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "AWS OpenSearch",
				PolicyValue:   val,
				Posture:       classifyOpenSearchTLSPolicy(val),
				Line:          a.lineNo,
				BomRefKey:     "opensearch-" + resName,
				FingerprintID: "tf-opensearch:" + resName + ":" + val,
				WeakMessage:   fmt.Sprintf("AWS OpenSearch domain %q uses classical tls_security_policy %q", resName, val),
				Remediation:   "Set `tls_security_policy` to a TLS 1.3 / PQC policy in `domain_endpoint_options`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
		}
	}
}

func scanTFACMCertificate(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	attrs := hclBodyAttrs(blkBody, lang, src, "key_algorithm")
	if len(attrs) == 0 {
		// Imported ACM certificates provide certificate_body and do not use key_algorithm.
		if len(hclBodyAttrs(blkBody, lang, src, "certificate_body")) > 0 {
			return
		}
		spec, _ := parseAWSACMKeyAlgorithm("RSA_2048")
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "AWS ACM",
			RawSpec:       "RSA_2048 (default)",
			Spec:          spec,
			Line:          startLine,
			BomRefKey:     "acm-" + resName + "-rsa_2048",
			FingerprintID: "tf-acm-default:" + resName,
			WeakPrefix:    fmt.Sprintf("AWS ACM certificate %q omits key_algorithm (defaults to RSA_2048)", resName),
			Remediation:   "Set `key_algorithm = \"EC_secp384r1\"` or `\"RSA_3072\"` (interim stopgap until ML-DSA public WebPKI certificates are available).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
		return
	}
	for _, a := range attrs {
		val, ok := hclExprStaticString(a.expr, lang, src)
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		spec, known := parseAWSACMKeyAlgorithm(val)
		if !known {
			continue
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "AWS ACM",
			RawSpec:       val,
			Spec:          spec,
			Line:          a.lineNo,
			BomRefKey:     "acm-" + resName + "-" + strings.ToLower(val),
			FingerprintID: "tf-acm:" + resName + ":" + val,
			WeakPrefix:    fmt.Sprintf("AWS ACM certificate %q key_algorithm %q violates policy", resName, val),
			Remediation:   "Set `key_algorithm = \"EC_secp384r1\"` or `\"RSA_3072\"` (interim stopgap until ML-DSA certificates are available).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
	}
}

func scanTFACMPCACA(relPath, resName string, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "certificate_authority_configuration")
	for _, sub := range subBlocks {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		for _, a := range hclBodyAttrs(subBody, lang, src, "key_algorithm") {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok || strings.TrimSpace(val) == "" {
				continue
			}
			spec, known := parseAWSACMKeyAlgorithm(val)
			if !known {
				continue
			}
			emitCloudAsymSpec(relPath, cloudAsymCheck{
				Provider:      "AWS ACM PCA",
				RawSpec:       val,
				Spec:          spec,
				Line:          a.lineNo,
				BomRefKey:     "acmpca-" + resName + "-" + strings.ToLower(val),
				FingerprintID: "tf-acmpca:" + resName + ":" + val,
				WeakPrefix:    fmt.Sprintf("AWS ACM PCA authority %q key_algorithm %q violates policy", resName, val),
				Remediation:   "Use `ML_DSA_65`/`ML_DSA_87` where supported or interim `EC_secp384r1`/`RSA_3072` in `certificate_authority_configuration`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, pol, exempts, fp, assets)
		}
	}
}

type hclStaticString struct {
	val    string
	lineNo int
}

type hclStaticInt struct {
	val    int
	lineNo int
}

func scanTFAzureAppGateway(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "ssl_policy")
	if len(subBlocks) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "Azure Application Gateway",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "az-appgw-" + resName,
			FingerprintID: "tf-az-appgw-default:" + resName,
			WeakMessage:   fmt.Sprintf("Azure Application Gateway %q omits TLS policy configuration (defaults to legacy TLS < 1.3)", resName),
			Remediation:   "Add an `ssl_policy` block with `policy_type = \"CustomV2\"` (or `\"Custom\"`) and `min_protocol_version = \"TLSv1_3\"`.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, sub := range subBlocks {
		subLine := int(sub.StartPoint().Row) + 1
		_, _, subBody := hclBlockHeader(sub, lang, src)

		minAttrs := hclBodyAttrs(subBody, lang, src, "min_protocol_version")
		nameAttrs := hclBodyAttrs(subBody, lang, src, "policy_name")
		if len(minAttrs) == 0 && len(nameAttrs) == 0 {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "Azure Application Gateway",
				Posture:       cloudTLSWeak,
				Line:          subLine,
				BomRefKey:     "az-appgw-" + resName,
				FingerprintID: "tf-az-appgw-empty:" + resName,
				WeakMessage:   fmt.Sprintf("Azure Application Gateway %q omits min_protocol_version and policy_name (defaults to legacy TLS < 1.3)", resName),
				Remediation:   "Set `policy_type = \"CustomV2\"` (or `\"Custom\"`) with `min_protocol_version = \"TLSv1_3\"` in `ssl_policy`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}

		var minVals, nameVals []hclStaticString
		for _, a := range minAttrs {
			if s, ok := hclExprStaticString(a.expr, lang, src); ok {
				minVals = append(minVals, hclStaticString{val: strings.TrimSpace(s), lineNo: a.lineNo})
			}
		}
		for _, a := range nameAttrs {
			if s, ok := hclExprStaticString(a.expr, lang, src); ok {
				nameVals = append(nameVals, hclStaticString{val: strings.TrimSpace(s), lineNo: a.lineNo})
			}
		}
		if len(minVals) == 0 && len(nameVals) == 0 {
			continue
		}

		emitPair := func(mv, nv *hclStaticString) {
			var minVal, nameVal string
			lineNo := subLine
			if mv != nil {
				minVal = mv.val
				lineNo = mv.lineNo
			}
			if nv != nil {
				nameVal = nv.val
				if mv == nil {
					lineNo = nv.lineNo
				}
			}
			displayVal := minVal
			if nameVal != "" && minVal != "" {
				displayVal = nameVal + "/" + minVal
			} else if nameVal != "" {
				displayVal = nameVal
			}
			fpID := "tf-az-appgw:" + resName + ":" + displayVal
			weakMsg := fmt.Sprintf("Azure Application Gateway %q uses classical TLS policy %q (< TLS 1.3)", resName, displayVal)
			if displayVal == "" {
				fpID = "tf-az-appgw-empty:" + resName
				weakMsg = fmt.Sprintf("Azure Application Gateway %q sets empty TLS policy configuration (defaults to legacy TLS < 1.3)", resName)
			}
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "Azure Application Gateway",
				PolicyValue:   displayVal,
				Posture:       classifyAzureAppGwSSLPolicy(minVal, nameVal),
				Line:          lineNo,
				BomRefKey:     "az-appgw-" + resName,
				FingerprintID: fpID,
				WeakMessage:   weakMsg,
				Remediation:   "Set `policy_type = \"CustomV2\"` (or `\"Custom\"`) with `min_protocol_version = \"TLSv1_3\"` in `ssl_policy`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
		}

		switch {
		case len(minVals) > 0 && len(nameVals) == 0:
			for i := range minVals {
				emitPair(&minVals[i], nil)
			}
		case len(minVals) == 0 && len(nameVals) > 0:
			for i := range nameVals {
				emitPair(nil, &nameVals[i])
			}
		default:
			for i := range minVals {
				for j := range nameVals {
					emitPair(&minVals[i], &nameVals[j])
				}
			}
		}
	}
}

func scanTFAzureFrontDoorDomain(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "tls")
	if len(subBlocks) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "Azure Front Door",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "az-frontdoor-" + resName,
			FingerprintID: "tf-az-frontdoor-default:" + resName,
			WeakMessage:   fmt.Sprintf("Azure Front Door custom domain %q omits tls.minimum_tls_version (defaults to TLS12)", resName),
			Remediation:   "Set `tls { minimum_tls_version = \"TLS13\" }`.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, sub := range subBlocks {
		subLine := int(sub.StartPoint().Row) + 1
		_, _, subBody := hclBlockHeader(sub, lang, src)
		attrs := hclBodyAttrs(subBody, lang, src, "minimum_tls_version")
		if len(attrs) == 0 {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "Azure Front Door",
				Posture:       cloudTLSWeak,
				Line:          subLine,
				BomRefKey:     "az-frontdoor-" + resName,
				FingerprintID: "tf-az-frontdoor-default:" + resName,
				WeakMessage:   fmt.Sprintf("Azure Front Door custom domain %q omits tls.minimum_tls_version (defaults to TLS12)", resName),
				Remediation:   "Set `minimum_tls_version = \"TLS13\"` in the `tls` block.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		for _, a := range attrs {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok {
				continue
			}
			val = strings.TrimSpace(val)
			if val == "" {
				emitCloudTLSPolicy(relPath, cloudTLSCheck{
					Provider:      "Azure Front Door",
					Posture:       cloudTLSWeak,
					Line:          a.lineNo,
					BomRefKey:     "az-frontdoor-" + resName,
					FingerprintID: "tf-az-frontdoor-default:" + resName,
					WeakMessage:   fmt.Sprintf("Azure Front Door custom domain %q sets empty tls.minimum_tls_version (defaults to TLS12)", resName),
					Remediation:   "Set `minimum_tls_version = \"TLS13\"` in the `tls` block.",
					AllowPositive: allowPositive,
					IsTest:        isTest,
				}, exempts, fp, assets)
				continue
			}
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "Azure Front Door",
				PolicyValue:   val,
				Posture:       classifyAzureFrontDoorMinTLS(val),
				Line:          a.lineNo,
				BomRefKey:     "az-frontdoor-" + resName,
				FingerprintID: "tf-az-frontdoor:" + resName + ":" + val,
				WeakMessage:   fmt.Sprintf("Azure Front Door custom domain %q sets minimum_tls_version = %q (< TLS 1.3)", resName, val),
				Remediation:   "Set `minimum_tls_version = \"TLS13\"` in the `tls` block.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
		}
	}
}

func scanTFAzureKeyVaultKey(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	typeAttrs := hclBodyAttrs(blkBody, lang, src, "key_type")
	var keyTypes []hclStaticString
	for _, a := range typeAttrs {
		if s, ok := hclExprStaticString(a.expr, lang, src); ok && strings.TrimSpace(s) != "" {
			keyTypes = append(keyTypes, hclStaticString{val: strings.TrimSpace(s), lineNo: a.lineNo})
		}
	}
	if len(keyTypes) == 0 {
		return
	}

	sizeAttrs := hclBodyAttrs(blkBody, lang, src, "key_size")
	var keySizes []hclStaticInt
	for _, a := range sizeAttrs {
		if v, ok := hclEvalStaticNumber(a.expr, lang, src); ok && v > 0 && math.Trunc(v) == v {
			keySizes = append(keySizes, hclStaticInt{val: int(v), lineNo: a.lineNo})
		} else if s, ok := hclExprStaticString(a.expr, lang, src); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && n > 0 {
				keySizes = append(keySizes, hclStaticInt{val: n, lineNo: a.lineNo})
			}
		}
	}

	curveAttrs := hclBodyAttrs(blkBody, lang, src, "curve")
	var curves []hclStaticString
	for _, a := range curveAttrs {
		if s, ok := hclExprStaticString(a.expr, lang, src); ok && strings.TrimSpace(s) != "" {
			curves = append(curves, hclStaticString{val: strings.TrimSpace(s), lineNo: a.lineNo})
		}
	}

	emitKey := func(keyType string, keySize int, hasKeySize bool, curve string, hasCurve bool, lineNo int) {
		if lineNo <= 0 {
			lineNo = startLine
		}
		spec, raw, ok := parseAzureKeyVaultKey(keyType, keySize, hasKeySize, curve, hasCurve)
		if !ok {
			return
		}
		emitCloudAsymSpec(relPath, cloudAsymCheck{
			Provider:      "Azure Key Vault",
			RawSpec:       raw,
			Spec:          spec,
			Line:          lineNo,
			BomRefKey:     "az-kv-" + resName + "-" + strings.ToLower(raw),
			FingerprintID: "tf-az-kv:" + resName + ":" + raw,
			WeakPrefix:    fmt.Sprintf("Azure Key Vault key %q (%s) violates policy", resName, raw),
			Remediation:   "Use `key_type = \"EC\"` with `curve = \"P-384\"` or `key_type = \"RSA\"` with `key_size = 3072` (interim stopgap until Azure Key Vault ML-DSA support).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, pol, exempts, fp, assets)
	}

	for _, kt := range keyTypes {
		upperType := strings.ToUpper(kt.val)
		switch upperType {
		case "RSA", "RSA-HSM":
			if len(sizeAttrs) > 0 && len(keySizes) == 0 {
				continue
			}
			if len(keySizes) == 0 {
				emitKey(kt.val, 0, false, "", false, kt.lineNo)
			} else {
				for _, ks := range keySizes {
					emitKey(kt.val, ks.val, true, "", false, ks.lineNo)
				}
			}
		case "EC", "EC-HSM":
			if len(curveAttrs) > 0 && len(curves) == 0 {
				continue
			}
			if len(curves) == 0 {
				emitKey(kt.val, 0, false, "", false, kt.lineNo)
			} else {
				for _, cv := range curves {
					emitKey(kt.val, 0, false, cv.val, true, cv.lineNo)
				}
			}
		default:
			emitKey(kt.val, 0, false, "", false, kt.lineNo)
		}
	}
}

func scanTFGCPSSLPolicy(relPath, resName string, startLine int, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	attrs := hclBodyAttrs(blkBody, lang, src, "min_tls_version")
	if len(attrs) == 0 {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "GCP SSL Policy",
			Posture:       cloudTLSWeak,
			Line:          startLine,
			BomRefKey:     "gcp-ssl-" + resName,
			FingerprintID: "tf-gcp-ssl-default:" + resName,
			WeakMessage:   fmt.Sprintf("GCP Compute SSL policy %q omits min_tls_version (defaults to legacy TLS_1_0)", resName),
			Remediation:   "Set `min_tls_version = \"TLS_1_3\"` on `google_compute_ssl_policy`.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	for _, a := range attrs {
		val, ok := hclExprStaticString(a.expr, lang, src)
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		if val == "" {
			emitCloudTLSPolicy(relPath, cloudTLSCheck{
				Provider:      "GCP SSL Policy",
				Posture:       cloudTLSWeak,
				Line:          a.lineNo,
				BomRefKey:     "gcp-ssl-" + resName,
				FingerprintID: "tf-gcp-ssl-default:" + resName,
				WeakMessage:   fmt.Sprintf("GCP Compute SSL policy %q sets empty min_tls_version (defaults to legacy TLS_1_0)", resName),
				Remediation:   "Set `min_tls_version = \"TLS_1_3\"` on `google_compute_ssl_policy`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, exempts, fp, assets)
			continue
		}
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "GCP SSL Policy",
			PolicyValue:   val,
			Posture:       classifyGCPSSLPolicyMinTLS(val),
			Line:          a.lineNo,
			BomRefKey:     "gcp-ssl-" + resName,
			FingerprintID: "tf-gcp-ssl:" + resName + ":" + val,
			WeakMessage:   fmt.Sprintf("GCP Compute SSL policy %q sets min_tls_version = %q (< TLS 1.3)", resName, val),
			Remediation:   "Set `min_tls_version = \"TLS_1_3\"` on `google_compute_ssl_policy`.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
	}
}

func scanTFGCPKMSCryptoKey(relPath, resName string, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "version_template")
	for _, sub := range subBlocks {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		for _, a := range hclBodyAttrs(subBody, lang, src, "algorithm") {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok || strings.TrimSpace(val) == "" {
				continue
			}
			spec, known := parseGCPKMSAlgorithm(val)
			if !known {
				continue
			}
			emitCloudAsymSpec(relPath, cloudAsymCheck{
				Provider:      "GCP Cloud KMS",
				RawSpec:       val,
				Spec:          spec,
				Line:          a.lineNo,
				BomRefKey:     "gcp-kms-" + resName + "-" + strings.ToLower(val),
				FingerprintID: "tf-gcp-kms:" + resName + ":" + val,
				WeakPrefix:    fmt.Sprintf("GCP Cloud KMS key %q algorithm %q violates policy", resName, val),
				Remediation:   "Use `PQ_SIGN_ML_DSA_65`/`PQ_SIGN_ML_DSA_87` (or `PQ_SIGN_SLH_DSA_*`) or interim `EC_SIGN_P384_SHA384`/`RSA_SIGN_PSS_3072_SHA256`.",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, pol, exempts, fp, assets)
		}
	}
}

func scanTFGCPPrivateCA(relPath, resName string, blkBody *gotreesitter.Node, lang *gotreesitter.Language, src []byte, exempts *fileExemptionCache, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset, isTest, allowPositive bool) {
	subBlocks := hclSubBlocks(blkBody, lang, src, "key_spec")
	for _, sub := range subBlocks {
		_, _, subBody := hclBlockHeader(sub, lang, src)
		for _, a := range hclBodyAttrs(subBody, lang, src, "algorithm") {
			val, ok := hclExprStaticString(a.expr, lang, src)
			if !ok || strings.TrimSpace(val) == "" {
				continue
			}
			spec, known := parseGCPPrivateCAAlgorithm(val)
			if !known {
				continue
			}
			emitCloudAsymSpec(relPath, cloudAsymCheck{
				Provider:      "GCP PrivateCA",
				RawSpec:       val,
				Spec:          spec,
				Line:          a.lineNo,
				BomRefKey:     "gcp-privateca-" + resName + "-" + strings.ToLower(val),
				FingerprintID: "tf-gcp-privateca:" + resName + ":" + val,
				WeakPrefix:    fmt.Sprintf("GCP PrivateCA authority %q key_spec.algorithm %q violates policy", resName, val),
				Remediation:   "Use `EC_P384_SHA384` or `RSA_PSS_3072_SHA256`/`RSA_PKCS1_3072_SHA256` (interim stopgap until ML-DSA CA keys are available).",
				AllowPositive: allowPositive,
				IsTest:        isTest,
			}, pol, exempts, fp, assets)
		}
	}
}

func cfnCondAllowsPositive(condState cfnCondVal) bool {
	return condState != cfnCondFalse && condState != cfnCondInvalid
}

func emitCFNCloudFrontMinProtocol(relPath, resName string, lineNo int, val string, omitted bool, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if condState == cfnCondTrue {
		fp.IaC.HasUnconditionalCFNTLS = true
		fp.IaC.HasUnconditionalCFNCloudFront = true
	}
	allowPositive := cfnCondAllowsPositive(condState)
	if omitted {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS CFN CloudFront",
			Posture:       cloudTLSWeak,
			Line:          lineNo,
			BomRefKey:     "cfn-cloudfront-" + resName,
			FingerprintID: fmt.Sprintf("cfn-cloudfront-default:%s:%d", resName, lineNo),
			WeakMessage:   fmt.Sprintf("CloudFormation AWS::CloudFront::Distribution %q omits ViewerCertificate.MinimumProtocolVersion (defaults to legacy TLSv1)", resName),
			Remediation:   "Set `ViewerCertificate.MinimumProtocolVersion: TLSv1.3_2025`.",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	posture := classifyCloudFrontMinProtocol(val)
	if condState == cfnCondTrue && (posture == cloudTLSPQC || posture == cloudTLSTLS13) {
		fp.IaC.HasCompliantUnconditionalCFNTLS = true
		fp.IaC.HasCompliantUnconditionalCFNCloudFront = true
	}
	emitCloudTLSPolicy(relPath, cloudTLSCheck{
		Provider:      "AWS CFN CloudFront",
		PolicyValue:   val,
		Posture:       posture,
		Line:          lineNo,
		BomRefKey:     "cfn-cloudfront-" + resName,
		FingerprintID: fmt.Sprintf("cfn-cloudfront:%s:%d:%s", resName, lineNo, val),
		WeakMessage:   fmt.Sprintf("CloudFormation AWS::CloudFront::Distribution %q sets MinimumProtocolVersion %q (< TLS 1.3)", resName, val),
		Remediation:   "Set `ViewerCertificate.MinimumProtocolVersion: TLSv1.3_2025`.",
		AllowPositive: allowPositive,
		IsTest:        isTest,
	}, exempts, fp, assets)
}

func emitCFNAPIGatewaySecurityPolicy(relPath, resName, apiVersion string, lineNo int, val string, omitted bool, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if condState == cfnCondTrue {
		fp.IaC.HasUnconditionalCFNTLS = true
		if apiVersion == "v2" {
			fp.IaC.HasUnconditionalCFNAPIGWV2 = true
		} else {
			fp.IaC.HasUnconditionalCFNAPIGW = true
		}
	}
	allowPositive := cfnCondAllowsPositive(condState)
	provider := "AWS CFN API Gateway"
	keyPrefix := "cfn-apigw"
	defaultDesc := "TLS_1_0"
	if apiVersion == "v2" {
		provider = "AWS CFN API Gateway v2"
		keyPrefix = "cfn-apigwv2"
		defaultDesc = "TLS_1_2"
	}
	if omitted {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      provider,
			Posture:       cloudTLSWeak,
			Line:          lineNo,
			BomRefKey:     keyPrefix + "-" + resName,
			FingerprintID: fmt.Sprintf("%s-default:%s:%d", keyPrefix, resName, lineNo),
			WeakMessage:   fmt.Sprintf("CloudFormation %s domain %q omits SecurityPolicy (defaults to legacy %s)", provider, resName, defaultDesc),
			Remediation:   "Set `SecurityPolicy: SecurityPolicy_TLS13_1_3_PQ_2025_09` (or a `SecurityPolicy_TLS13_1_3_*` policy).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	posture := classifyAPIGatewaySecurityPolicy(val)
	if condState == cfnCondTrue && (posture == cloudTLSPQC || posture == cloudTLSTLS13) {
		fp.IaC.HasCompliantUnconditionalCFNTLS = true
		if apiVersion == "v2" {
			fp.IaC.HasCompliantUnconditionalCFNAPIGWV2 = true
		} else {
			fp.IaC.HasCompliantUnconditionalCFNAPIGW = true
		}
	}
	emitCloudTLSPolicy(relPath, cloudTLSCheck{
		Provider:      provider,
		PolicyValue:   val,
		Posture:       posture,
		Line:          lineNo,
		BomRefKey:     keyPrefix + "-" + resName,
		FingerprintID: fmt.Sprintf("%s:%s:%d:%s", keyPrefix, resName, lineNo, val),
		WeakMessage:   fmt.Sprintf("CloudFormation %s domain %q uses classical SecurityPolicy %q", provider, resName, val),
		Remediation:   "Set `SecurityPolicy: SecurityPolicy_TLS13_1_3_PQ_2025_09` (or a `SecurityPolicy_TLS13_1_3_*` policy).",
		AllowPositive: allowPositive,
		IsTest:        isTest,
	}, exempts, fp, assets)
}

func emitCFNTransferSecurityPolicy(relPath, resName string, lineNo int, val string, omitted bool, condState cfnCondVal, exempts *fileExemptionCache, fp *model.FilePosture, assets *[]model.Asset, isTest bool) {
	if condState == cfnCondTrue {
		fp.IaC.HasUnconditionalCFNTLS = true
		fp.IaC.HasUnconditionalCFNTransfer = true
	}
	allowPositive := cfnCondAllowsPositive(condState)
	if omitted {
		emitCloudTLSPolicy(relPath, cloudTLSCheck{
			Provider:      "AWS CFN Transfer",
			Posture:       cloudTLSWeak,
			Line:          lineNo,
			BomRefKey:     "cfn-transfer-" + resName,
			FingerprintID: fmt.Sprintf("cfn-transfer-default:%s:%d", resName, lineNo),
			WeakMessage:   fmt.Sprintf("CloudFormation AWS::Transfer::Server %q omits SecurityPolicyName (defaults to legacy TransferSecurityPolicy-2018-11 without PQC)", resName),
			Remediation:   "Set `SecurityPolicyName` to an AWS Transfer PQC security policy (e.g. `TransferSecurityPolicy-2025-03-PQ`).",
			AllowPositive: allowPositive,
			IsTest:        isTest,
		}, exempts, fp, assets)
		return
	}
	posture := classifyTransferSecurityPolicy(val)
	if condState == cfnCondTrue && (posture == cloudTLSPQC || posture == cloudTLSTLS13) {
		fp.IaC.HasCompliantUnconditionalCFNTLS = true
		fp.IaC.HasCompliantUnconditionalCFNTransfer = true
	}
	emitCloudTLSPolicy(relPath, cloudTLSCheck{
		Provider:      "AWS CFN Transfer",
		PolicyValue:   val,
		Posture:       posture,
		Line:          lineNo,
		BomRefKey:     "cfn-transfer-" + resName,
		FingerprintID: fmt.Sprintf("cfn-transfer:%s:%d:%s", resName, lineNo, val),
		WeakMessage:   fmt.Sprintf("CloudFormation AWS::Transfer::Server %q uses classical SecurityPolicyName %q", resName, val),
		Remediation:   "Set `SecurityPolicyName` to an AWS Transfer PQC security policy (e.g. `TransferSecurityPolicy-2025-03-PQ`).",
		AllowPositive: allowPositive,
		IsTest:        isTest,
	}, exempts, fp, assets)
}
