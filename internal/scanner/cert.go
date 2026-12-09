package scanner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
)

// NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) OIDs.
var pqcSigOIDs = map[string]struct {
	Name  string
	Level int
}{
	"2.16.840.1.101.3.4.3.17": {Name: "ML-DSA-44", Level: 2},
	"2.16.840.1.101.3.4.3.18": {Name: "ML-DSA-65", Level: 3},
	"2.16.840.1.101.3.4.3.19": {Name: "ML-DSA-87", Level: 5},
	"2.16.840.1.101.3.4.3.20": {Name: "SLH-DSA-SHA2-128s", Level: 1},
	"2.16.840.1.101.3.4.3.21": {Name: "SLH-DSA-SHA2-128f", Level: 1},
	"2.16.840.1.101.3.4.3.22": {Name: "SLH-DSA-SHA2-192s", Level: 3},
	"2.16.840.1.101.3.4.3.23": {Name: "SLH-DSA-SHA2-192f", Level: 3},
	"2.16.840.1.101.3.4.3.24": {Name: "SLH-DSA-SHA2-256s", Level: 5},
	"2.16.840.1.101.3.4.3.25": {Name: "SLH-DSA-SHA2-256f", Level: 5},
	"2.16.840.1.101.3.4.3.26": {Name: "SLH-DSA-SHAKE-128s", Level: 1},
	"2.16.840.1.101.3.4.3.27": {Name: "SLH-DSA-SHAKE-128f", Level: 1},
	"2.16.840.1.101.3.4.3.28": {Name: "SLH-DSA-SHAKE-192s", Level: 3},
	"2.16.840.1.101.3.4.3.29": {Name: "SLH-DSA-SHAKE-192f", Level: 3},
	"2.16.840.1.101.3.4.3.30": {Name: "SLH-DSA-SHAKE-256s", Level: 5},
	"2.16.840.1.101.3.4.3.31": {Name: "SLH-DSA-SHAKE-256f", Level: 5},
}

type rawCertificate struct {
	TBS       rawTBSCertificate
	SigAlg    pkix.AlgorithmIdentifier
	SigBitStr asn1.BitString
}

type rawTBSCertificate struct {
	Raw           asn1.RawContent
	Version       int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber  asn1.RawValue
	SigAlg        pkix.AlgorithmIdentifier
	Issuer        pkix.RDNSequence
	Validity      rawValidity
	Subject       pkix.RDNSequence
	SPKI          rawSPKI
	IssuerUnique  asn1.BitString   `asn1:"optional,tag:1"`
	SubjectUnique asn1.BitString   `asn1:"optional,tag:2"`
	Extensions    []pkix.Extension `asn1:"optional,explicit,tag:3"`
}

type rawValidity struct {
	NotBefore time.Time
	NotAfter  time.Time
}

type rawSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// CertInfo captures parsed X.509 metadata independent of external OpenSSL binaries.
type CertInfo struct {
	Subject       string
	Issuer        string
	NotBefore     time.Time
	NotAfter      time.Time
	KeyAlgo       string
	KeyOID        string
	SigAlgo       string
	SigOID        string
	Posture       model.Posture
	NISTLevel     int
	IsMLDSA       bool
	IsSLHDSA      bool
	IsMTC         bool
	MTCOIDs       []string
	ExtensionOIDs []string
	Vulnerability string
}

// isMTCOID identifies Merkle Tree Certificate (IETF PLANTS / Let's Encrypt TAI / Cloudflare MTC) OIDs.
func isMTCOID(oid string) bool {
	return strings.HasPrefix(oid, "1.3.6.1.4.1.44947.2.") ||
		strings.HasPrefix(oid, "1.3.6.1.4.1.44363.47.")
}

// InspectPEMCertificates parses all CERTIFICATE PEM blocks in data natively in Go.
func InspectPEMCertificates(data []byte, pol policy.Policy) []CertInfo {
	var out []CertInfo
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if info, ok := InspectDERCertificate(block.Bytes, pol); ok {
			out = append(out, info)
		}
	}
	return out
}

// InspectDERCertificate parses one DER-encoded X.509 certificate natively in Go,
// including FIPS 204 ML-DSA, FIPS 205 SLH-DSA, and Merkle Tree Certificate (MTC) OIDs.
func InspectDERCertificate(der []byte, pol policy.Policy) (CertInfo, bool) {
	var raw rawCertificate
	var info CertInfo
	var keyOID, sigOID string
	seenMTC := make(map[string]bool)
	recordMTC := func(oid string) {
		if isMTCOID(oid) && !seenMTC[oid] {
			seenMTC[oid] = true
			info.MTCOIDs = append(info.MTCOIDs, oid)
			info.IsMTC = true
		}
	}

	if _, err := asn1.Unmarshal(der, &raw); err == nil {
		keyOID = raw.TBS.SPKI.Algorithm.Algorithm.String()
		sigOID = raw.SigAlg.Algorithm.String()

		var subj, iss pkix.Name
		subj.FillFromRDNSequence(&raw.TBS.Subject)
		iss.FillFromRDNSequence(&raw.TBS.Issuer)

		info = CertInfo{
			Subject:   subj.String(),
			Issuer:    iss.String(),
			NotBefore: raw.TBS.Validity.NotBefore.UTC(),
			NotAfter:  raw.TBS.Validity.NotAfter.UTC(),
			KeyOID:    keyOID,
			SigOID:    sigOID,
			SigAlgo:   sigOID,
		}
		recordMTC(sigOID)
		recordMTC(raw.TBS.SigAlg.Algorithm.String())
		for _, ext := range raw.TBS.Extensions {
			oid := ext.Id.String()
			info.ExtensionOIDs = append(info.ExtensionOIDs, oid)
			recordMTC(oid)
		}

		if pqc, ok := pqcSigOIDs[keyOID]; ok {
			info.KeyAlgo = pqc.Name
			info.NISTLevel = pqc.Level
			info.IsMLDSA = strings.HasPrefix(pqc.Name, "ML-DSA")
			info.IsSLHDSA = strings.HasPrefix(pqc.Name, "SLH-DSA")
			d := pol.EvaluatePQCSig(pqc.Name, pqc.Level)
			info.Posture = d.Posture
			info.Vulnerability = d.Reason

			if sigPQC, ok := pqcSigOIDs[sigOID]; ok {
				info.SigAlgo = sigPQC.Name
				if info.Vulnerability == "" {
					if sigDec := pol.EvaluatePQCSig(sigPQC.Name, sigPQC.Level); sigDec.Reason != "" {
						info.Posture = sigDec.Posture
						info.Vulnerability = "issuer signature " + sigDec.Reason
					}
				}
			} else if isMTCOID(sigOID) {
				info.SigAlgo = "MTC-Signatureless(" + sigOID + ")"
			} else if info.Vulnerability == "" && !pol.AllowClassicalStopgap && sigOID != "" {
				info.Posture = model.PostureQuantumVulnerable
				info.Vulnerability = fmt.Sprintf("PQC certificate signed by non-PQC issuer signature OID %s under %s", sigOID, pol.Profile)
			}
			return info, true
		}
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		if keyOID == "" {
			return CertInfo{}, false
		}
		info.KeyAlgo = "OID:" + keyOID
		info.Posture = model.PostureQuantumVulnerable
		info.Vulnerability = fmt.Sprintf("unrecognized public key OID %s", keyOID)
		return info, true
	}

	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.NotBefore = cert.NotBefore.UTC()
	info.NotAfter = cert.NotAfter.UTC()
	for _, ext := range cert.Extensions {
		recordMTC(ext.Id.String())
	}
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		info.SigAlgo = cert.SignatureAlgorithm.String()
	} else if sigPQC, ok := pqcSigOIDs[sigOID]; ok {
		info.SigAlgo = sigPQC.Name
	} else if isMTCOID(sigOID) {
		info.SigAlgo = "MTC-Signatureless(" + sigOID + ")"
	}

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		info.KeyAlgo = fmt.Sprintf("RSA-%d", bits)
		d := pol.EvaluateRSA(bits)
		info.Posture = d.Posture
		info.Vulnerability = d.Reason
	case *ecdsa.PublicKey:
		curveName := canonicalCurveName(pub.Curve)
		info.KeyAlgo = "ECDSA-" + curveName
		d := pol.EvaluateECDSACurve(curveName)
		info.Posture = d.Posture
		info.Vulnerability = d.Reason
	case ed25519.PublicKey:
		info.KeyAlgo = "Ed25519"
		info.Posture = model.PostureQuantumVulnerable
		info.Vulnerability = "classical Ed25519 public key (flagged by NSA PP-26-4956)"
	default:
		info.KeyAlgo = fmt.Sprintf("%T", pub)
		info.Posture = model.PostureQuantumVulnerable
		info.Vulnerability = "classical public key type"
	}

	return info, true
}

func canonicalCurveName(curve elliptic.Curve) string {
	switch curve {
	case elliptic.P384():
		return "P-384"
	case elliptic.P521():
		return "P-521"
	case elliptic.P256():
		return "P-256"
	default:
		if name := curve.Params().Name; name != "" {
			return name
		}
		return fmt.Sprintf("%d-bit", curve.Params().BitSize)
	}
}

func scanCertFile(relPath string, data []byte, pol policy.Policy, fp *model.FilePosture, assets *[]model.Asset) int {
	certs := InspectPEMCertificates(data, pol)
	for i, c := range certs {
		if c.IsMLDSA || c.IsSLHDSA {
			fp.Needs |= model.NeedMLDSADecode
		}
		algRef := fmt.Sprintf("alg:%s:%d:%s", relPath, i, strings.ToLower(c.KeyAlgo))
		certRef := fmt.Sprintf("cert:%s:%d", relPath, i)

		*assets = append(*assets,
			model.Asset{
				BomRef:           algRef,
				Name:             c.KeyAlgo,
				AssetType:        "algorithm",
				Primitive:        "signature",
				OID:              c.KeyOID,
				File:             relPath,
				Line:             1,
				Posture:          c.Posture,
				NISTQuantumLevel: c.NISTLevel,
			},
			model.Asset{
				BomRef:           certRef,
				Name:             fmt.Sprintf("%s (%s)", relPath, c.Subject),
				AssetType:        "certificate",
				File:             relPath,
				Line:             1,
				Posture:          c.Posture,
				NISTQuantumLevel: c.NISTLevel,
				Cert: &model.CertDetails{
					Subject:   c.Subject,
					Issuer:    c.Issuer,
					NotBefore: c.NotBefore.Format(time.RFC3339),
					NotAfter:  c.NotAfter.Format(time.RFC3339),
					SigAlgRef: algRef,
					PubKeyRef: algRef,
				},
			},
		)

		if c.Vulnerability != "" {
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint(policy.RuleCertWeak, relPath, c.KeyAlgo+"|"+c.Subject),
				RuleID:      policy.RuleCertWeak,
				File:        relPath,
				Line:        1,
				Message:     fmt.Sprintf("X.509 certificate '%s' uses %s (sig=%s, expires=%s)", c.Subject, c.Vulnerability, c.SigAlgo, c.NotAfter.Format("2006-01-02")),
				Remediation: "Reissue private PKI/mTLS certificates with ML-DSA-65/87 (OpenSSL 3.5+); for public WebPKI prior to MTC GA (Feb 2027), use P-384 or RSA-3072 stopgap and track under NSA Action 6.",
				Severity:    model.SeverityError,
				Posture:     c.Posture,
			})
		}
	}
	return len(certs)
}
