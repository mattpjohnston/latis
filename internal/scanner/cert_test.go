package scanner_test

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/mattpjohnston/latis/internal/model"
	"github.com/mattpjohnston/latis/internal/policy"
	"github.com/mattpjohnston/latis/internal/scanner"
)

func buildSyntheticPQCDERCert(t *testing.T, cn string, keyOID, sigOID asn1.ObjectIdentifier, exts []pkix.Extension) []byte {
	t.Helper()
	type validity struct {
		NotBefore time.Time
		NotAfter  time.Time
	}
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	type tbsCert struct {
		Version      int `asn1:"optional,explicit,default:0,tag:0"`
		SerialNumber *big.Int
		SigAlg       pkix.AlgorithmIdentifier
		Issuer       pkix.RDNSequence
		Validity     validity
		Subject      pkix.RDNSequence
		SPKI         spki
		Extensions   []pkix.Extension `asn1:"optional,explicit,tag:3"`
	}
	type fullCert struct {
		TBS       tbsCert
		SigAlg    pkix.AlgorithmIdentifier
		SigBitStr asn1.BitString
	}

	name := pkix.Name{CommonName: cn}.ToRDNSequence()
	now := time.Now().UTC().Truncate(time.Second)
	cert := fullCert{
		TBS: tbsCert{
			Version:      2,
			SerialNumber: big.NewInt(42),
			SigAlg:       pkix.AlgorithmIdentifier{Algorithm: sigOID},
			Issuer:       name,
			Validity:     validity{NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
			Subject:      name,
			SPKI: spki{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: keyOID},
				PublicKey: asn1.BitString{Bytes: []byte{0x01, 0x02, 0x03, 0x04}, BitLength: 32},
			},
			Extensions: exts,
		},
		SigAlg:    pkix.AlgorithmIdentifier{Algorithm: sigOID},
		SigBitStr: asn1.BitString{Bytes: []byte{0x05, 0x06}, BitLength: 16},
	}
	der, err := asn1.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal synthetic PQC cert: %v", err)
	}
	return der
}

func TestInspectMLDSASLHDSAAndMTCCertificates(t *testing.T) {
	t.Parallel()
	ql2027, _ := policy.Default("quantum-leap-2027")
	cnsa, _ := policy.Default("cnsa-2.0")

	mldsa65OID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	slh192fOID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 23}
	slh128fOID := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 21}
	mtcTAIOID := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 44947, 2, 1}

	// 1. ML-DSA-65 + MTC extension
	mtcDER := buildSyntheticPQCDERCert(t, "mtc.latis.local", mldsa65OID, mldsa65OID, []pkix.Extension{
		{Id: mtcTAIOID, Value: []byte{0x04, 0x02, 0xaa, 0xbb}},
	})
	info, ok := scanner.InspectDERCertificate(mtcDER, ql2027)
	if !ok {
		t.Fatal("failed to inspect synthetic ML-DSA-65 MTC cert")
	}
	if !info.IsMLDSA || info.IsSLHDSA || !info.IsMTC || info.KeyAlgo != "ML-DSA-65" || info.Posture != model.PosturePQCReady {
		t.Fatalf("unexpected ML-DSA-65 MTC cert info: %+v", info)
	}
	if len(info.MTCOIDs) != 1 || info.MTCOIDs[0] != "1.3.6.1.4.1.44947.2.1" {
		t.Fatalf("unexpected MTC OIDs: %+v", info.MTCOIDs)
	}

	// Under CNSA 2.0 (level 5 required), ML-DSA-65 PEM cert must emit RuleCertWeak (non-empty Vulnerability).
	mtcPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: mtcDER})
	fpCNSA, certs := scanner.ScanFileBytes("certs/mldsa65.pem", mtcPEM, cnsa, &[]model.Asset{})
	if certs != 1 || len(fpCNSA.Findings) != 1 || fpCNSA.Findings[0].RuleID != policy.RuleCertWeak {
		t.Fatalf("expected ML-DSA-65 cert to emit RuleCertWeak under cnsa-2.0, got certs=%d findings=%+v", certs, fpCNSA.Findings)
	}

	// 2. SLH-DSA-SHA2-192f (level 3 -> compliant under quantum-leap-2027)
	slh192DER := buildSyntheticPQCDERCert(t, "slh192.latis.local", slh192fOID, slh192fOID, nil)
	info192, ok := scanner.InspectDERCertificate(slh192DER, ql2027)
	if !ok || !info192.IsSLHDSA || info192.IsMLDSA || info192.Posture != model.PosturePQCReady || info192.Vulnerability != "" {
		t.Fatalf("unexpected SLH-DSA-SHA2-192f cert info under quantum-leap-2027: %+v", info192)
	}

	// 3. SLH-DSA-SHA2-128f (level 1 -> rejected under quantum-leap-2027)
	slh128DER := buildSyntheticPQCDERCert(t, "slh128.latis.local", slh128fOID, slh128fOID, nil)
	info128, ok := scanner.InspectDERCertificate(slh128DER, ql2027)
	if !ok || !info128.IsSLHDSA || info128.Vulnerability == "" {
		t.Fatalf("expected SLH-DSA-SHA2-128f to be flagged under quantum-leap-2027, got %+v", info128)
	}
}
