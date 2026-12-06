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

	"github.com/latis-sh/latis/internal/model"
	"github.com/latis-sh/latis/internal/policy"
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

// rawTBSCertificate lets us parse X.509 SubjectPublicKeyInfo & signature OIDs even when
// a certificate uses a brand-new PQC OID that an older stdlib key decoder does not unpack.
type rawCertificate struct {
	TBS        rawTBSCertificate
	SigAlg     pkix.AlgorithmIdentifier
	SigBitStr  asn1.BitString
}

type rawTBSCertificate struct {
	Raw          asn1.RawContent
	Version      int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber asn1.RawValue
	SigAlg       pkix.AlgorithmIdentifier
	Issuer       pkix.RDNSequence
	Validity     rawValidity
	Subject      pkix.RDNSequence
	SPKI         rawSPKI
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
	Subject     string
	Issuer      string
	NotBefore   time.Time
	NotAfter    time.Time
	KeyAlgo     string
	KeyOID      string
	SigAlgo     string
	SigOID      string
	Posture     model.Posture
	NISTLevel   int
	IsMLDSA     bool
	Vulnerability string
}

// InspectPEMCertificates parses all CERTIFICATE PEM blocks in data natively in Go.
func InspectPEMCertificates(data []byte, cfg policy.Config) []CertInfo {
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
		if info, ok := inspectDERCertificate(block.Bytes, cfg); ok {
			out = append(out, info)
		}
	}
	return out
}

func inspectDERCertificate(der []byte, cfg policy.Config) (CertInfo, bool) {
	var raw rawCertificate
	if _, err := asn1.Unmarshal(der, &raw); err != nil {
		return CertInfo{}, false
	}

	keyOID := raw.TBS.SPKI.Algorithm.Algorithm.String()
	sigOID := raw.SigAlg.Algorithm.String()

	var subj, iss pkix.Name
	subj.FillFromRDNSequence(&raw.TBS.Subject)
	iss.FillFromRDNSequence(&raw.TBS.Issuer)

	info := CertInfo{
		Subject:   subj.String(),
		Issuer:    iss.String(),
		NotBefore: raw.TBS.Validity.NotBefore.UTC(),
		NotAfter:  raw.TBS.Validity.NotAfter.UTC(),
		KeyOID:    keyOID,
		SigOID:    sigOID,
		SigAlgo:   sigOID,
	}

	// Check FIPS 204 / 205 PQC OIDs first (works regardless of Go x509 version support).
	if pqc, ok := pqcSigOIDs[keyOID]; ok {
		info.KeyAlgo = pqc.Name
		info.NISTLevel = pqc.Level
		info.IsMLDSA = strings.HasPrefix(pqc.Name, "ML-DSA")
		if sigPQC, ok := pqcSigOIDs[sigOID]; ok {
			info.SigAlgo = sigPQC.Name
		}
		if cfg.Profile == policy.ProfileCNSA20 && pqc.Level < 5 {
			info.Posture = model.PostureStopgap
			info.Vulnerability = fmt.Sprintf("%s is NIST level %d (< CNSA 2.0 ML-DSA-87 level 5)", pqc.Name, pqc.Level)
		} else {
			info.Posture = model.PosturePQCReady
		}
		return info, true
	}

	// Standard classical X.509 parsing via crypto/x509.
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		// Unrecognized key OID fallback.
		info.KeyAlgo = "OID:" + keyOID
		info.Posture = model.PostureQuantumVulnerable
		info.Vulnerability = fmt.Sprintf("unrecognized public key OID %s", keyOID)
		return info, true
	}

	info.Subject = cert.Subject.String()
	info.Issuer = cert.Issuer.String()
	info.NotBefore = cert.NotBefore.UTC()
	info.NotAfter = cert.NotAfter.UTC()
	info.SigAlgo = cert.SignatureAlgorithm.String()

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		info.KeyAlgo = fmt.Sprintf("RSA-%d", bits)
		if bits < 3072 {
			info.Posture = model.PostureQuantumVulnerable
			info.Vulnerability = fmt.Sprintf("RSA-%d key (< 3072-bit stopgap minimum)", bits)
		} else if cfg.Profile == policy.ProfileCNSA20 {
			info.Posture = model.PostureQuantumVulnerable
			info.Vulnerability = fmt.Sprintf("classical RSA-%d disallowed under strict CNSA 2.0", bits)
		} else {
			info.Posture = model.PostureStopgap
		}
	case *ecdsa.PublicKey:
		curve := pub.Curve
		switch curve {
		case elliptic.P384():
			info.KeyAlgo = "ECDSA-P-384"
			if cfg.Profile == policy.ProfileCNSA20 {
				info.Posture = model.PostureQuantumVulnerable
				info.Vulnerability = "classical ECDSA P-384 disallowed under strict CNSA 2.0"
			} else {
				info.Posture = model.PostureStopgap
			}
		case elliptic.P521():
			info.KeyAlgo = "ECDSA-P-521"
			if cfg.Profile == policy.ProfileCNSA20 {
				info.Posture = model.PostureQuantumVulnerable
				info.Vulnerability = "classical ECDSA P-521 disallowed under strict CNSA 2.0"
			} else {
				info.Posture = model.PostureStopgap
			}
		default:
			name := curve.Params().Name
			if name == "" {
				name = fmt.Sprintf("%d-bit", curve.Params().BitSize)
			}
			info.KeyAlgo = "ECDSA-" + name
			info.Posture = model.PostureQuantumVulnerable
			info.Vulnerability = fmt.Sprintf("quantum-vulnerable curve %s (not P-384/P-521 or ML-DSA)", name)
		}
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

func scanCertFile(relPath string, data []byte, cfg policy.Config, fp *model.FilePosture, assets *[]model.Asset) int {
	certs := InspectPEMCertificates(data, cfg)
	for i, c := range certs {
		if c.IsMLDSA {
			fp.HasMLDSACert = true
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
				CertSubject:      c.Subject,
				CertIssuer:       c.Issuer,
				CertNotBefore:    c.NotBefore.Format(time.RFC3339),
				CertNotAfter:     c.NotAfter.Format(time.RFC3339),
				CertSigAlgRef:    algRef,
				CertPubKeyRef:    algRef,
			},
		)

		if c.Posture == model.PostureQuantumVulnerable {
			fp.Findings = append(fp.Findings, model.Finding{
				Fingerprint: policy.Fingerprint("LATIS-CERT-001", relPath, c.KeyAlgo+"|"+c.Subject),
				RuleID:      "LATIS-CERT-001",
				File:        relPath,
				Line:        1,
				Message:     fmt.Sprintf("X.509 certificate '%s' uses %s (sig=%s, expires=%s)", c.Subject, c.Vulnerability, c.SigAlgo, c.NotAfter.Format("2006-01-02")),
				Remediation: "Reissue private PKI/mTLS certificates with ML-DSA-65/87 (OpenSSL 3.5+); for public WebPKI prior to MTC GA (Feb 2027), use P-384 or RSA-3072 stopgap and track under NSA Action 6.",
				Severity:    model.SeverityError,
				Posture:     model.PostureQuantumVulnerable,
			})
		}
	}
	return len(certs)
}
